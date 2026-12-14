//! Direct transfer through a private executor's already-open files.
//!
//! No caller-supplied path is ever reopened by the daemon. A datagram is
//! queued before its control-plane request and correlated by a monotonic
//! token. Receive is nonblocking, so a failed executor cannot strand an
//! actor waiting for an ancillary descriptor message.
use super::super::result_target::ResultTarget;
use std::{
    collections::BTreeSet,
    fs::File,
    os::unix::{fs::MetadataExt, net::UnixDatagram},
    sync::atomic::{AtomicU64, Ordering},
};

use anyhow::{Context, Result, ensure};
use rustix::fs::{OFlags, fcntl_getfl};

use crate::build_runtime::{
    BlobRef,
    descriptor_wire::{self, Mode},
};
use sccache_build::process_spawn::ProtectedFile;

/// A descriptor grants access to an open kernel file, not to the
/// credential-restricted operations of a userspace filesystem. In particular
/// Cargo's private FUSE mounts reject the root daemon's `fstat` and `setattr`
/// even after `SCM_RIGHTS`. Keep those operations in the caller's namespace.
pub(super) fn can_transfer(file: &File) -> Result<bool> {
    Ok(!crate::build_runtime::intermediate_fs::is_fuse(file)?)
}

pub struct NativeDescriptors {
    socket: UnixDatagram,
    next: AtomicU64,
}

impl NativeDescriptors {
    #[must_use = "the returned channel owns the private socket"]
    pub const fn new(socket: UnixDatagram) -> Self {
        Self {
            socket,
            next: AtomicU64::new(1),
        }
    }

    /// Enqueue the exact descriptors before sending the corresponding request.
    pub(super) fn send(&self, files: &[(BlobRef, ResultTarget)]) -> Result<u64> {
        ensure!(
            !files.is_empty() && files.len() <= super::super::client::RESULT_BATCH_WIDTH,
            "invalid result descriptor count"
        );
        let descriptors = files
            .iter()
            .map(|(_, target)| {
                Ok(&**target
                    .as_file()
                    .context("memory result has no descriptor")?)
            })
            .collect::<Result<Vec<_>>>()?;
        self.send_files(&descriptors)
    }

    pub fn send_input(&self, file: &File) -> Result<u64> {
        self.send_files(&[file])
    }

    fn send_files(&self, descriptors: &[&File]) -> Result<u64> {
        let token = self
            .next
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |value| {
                value.checked_add(1)
            })
            .ok()
            .context("native descriptor sequence exhausted")?;
        descriptor_wire::send(
            &self.socket,
            &token.to_le_bytes(),
            descriptors,
            Mode::Nonblocking,
        )?;
        Ok(token)
    }

    fn receive_files(&self, token: u64, count: usize) -> Result<Vec<File>> {
        let mut marker = [0; 8];
        let (bytes, files) =
            descriptor_wire::receive(&self.socket, &mut marker, Mode::Nonblocking)?;
        ensure!(
            bytes == marker.len() && token != 0 && u64::from_le_bytes(marker) == token,
            "unexpected native descriptor token"
        );
        ensure!(
            count != 0 && count <= super::super::client::RESULT_BATCH_WIDTH && files.len() == count,
            "native descriptor count mismatch"
        );
        Ok(files)
    }

    /// Accept a read-only regular source of the declared length. The
    /// downstream upload remains responsible for verifying its content hash.
    pub fn receive_input(&self, token: u64, blob: BlobRef) -> Result<File> {
        use std::io::Seek;
        let mut files = self.receive_files(token, 1)?;
        let mut file = files.pop().context("missing input descriptor")?;
        ensure!(
            can_transfer(&file)?,
            "private filesystem input requires caller-side streaming"
        );
        let metadata = file
            .metadata()
            .context("stat direct native transfer descriptor")?;
        let flags = fcntl_getfl(&file)?;
        ensure!(
            metadata.is_file()
                && metadata.len() == blob.size
                && flags & OFlags::ACCMODE == OFlags::RDONLY
                && !flags.contains(OFlags::PATH)
                && file.stream_position()? == 0,
            "invalid private input descriptor"
        );
        Ok(file)
    }

    /// Accept only the next explicitly requested batch, and only distinct,
    /// empty regular files opened for read/write (not append) by the executor.
    pub(super) fn receive(
        &self,
        token: u64,
        blobs: Vec<BlobRef>,
    ) -> Result<Vec<(BlobRef, ResultTarget)>> {
        let files = ProtectedFile::batch(|| self.receive_files(token, blobs.len()))?;
        let mut inodes = BTreeSet::new();
        for file in &files {
            ensure!(
                can_transfer(file)?,
                "private filesystem result requires caller-side streaming"
            );
            let metadata = file
                .metadata()
                .context("stat direct native transfer descriptor")?;
            let flags = fcntl_getfl(file)?;
            ensure!(
                metadata.is_file()
                    && metadata.len() == 0
                    && metadata.nlink() <= 1
                    && flags & OFlags::ACCMODE == OFlags::RDWR
                    && !flags.contains(OFlags::APPEND)
                    && inodes.insert((metadata.dev(), metadata.ino())),
                "invalid private result staging descriptor"
            );
        }
        Ok(blobs
            .into_iter()
            .zip(files.into_iter().map(ResultTarget::from_file))
            .collect())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::build_runtime::ContentId;
    use std::{
        fs::OpenOptions,
        io::{Read, Seek, Write},
    };

    fn blob(bytes: &[u8]) -> BlobRef {
        BlobRef {
            id: ContentId::of(bytes),
            size: bytes.len() as u64,
        }
    }

    fn pair() -> Result<(NativeDescriptors, NativeDescriptors)> {
        let (sender, receiver) = UnixDatagram::pair()?;
        Ok((
            NativeDescriptors::new(sender),
            NativeDescriptors::new(receiver),
        ))
    }

    #[test]
    fn native_descriptors_preserve_exact_file_identity_and_order() -> Result<()> {
        let (sender, daemon) = pair()?;
        let temp = tempfile::tempdir()?;
        let a = tempfile::NamedTempFile::new_in(temp.path())?;
        let b = ProtectedFile::open(tempfile::tempfile)?;
        let files = [
            (
                blob(b"first"),
                ResultTarget::from_file(ProtectedFile::open(|| a.reopen())?),
            ),
            (blob(b"second"), ResultTarget::from_file(b)),
        ];
        let token = sender.send(&files)?;
        let mut received = daemon.receive(token, files.iter().map(|(blob, _)| *blob).collect())?;
        for ((expected, file), (actual, received)) in files.iter().zip(&mut received) {
            assert_eq!(expected, actual);
            let file = file.as_file().context("missing file")?;
            let received = received.as_file().context("missing file")?;
            assert_eq!(file.metadata()?.dev(), received.metadata()?.dev());
            assert_eq!(file.metadata()?.ino(), received.metadata()?.ino());
            assert!(rustix::io::fcntl_getfd(received)?.contains(rustix::io::FdFlags::CLOEXEC));
        }
        for ((_, file), bytes) in received
            .iter_mut()
            .zip([b"first".as_slice(), b"second".as_slice()])
        {
            file.write_all(bytes)?;
        }
        drop(received);
        for ((_, file), expected) in files
            .into_iter()
            .zip([b"first".as_slice(), b"second".as_slice()])
        {
            assert_eq!(file.into_bytes()?, expected);
        }
        assert_eq!(std::fs::read(a.path())?, b"first");
        Ok(())
    }

    #[test]
    fn received_result_writers_are_closed_in_children_before_exec() -> Result<()> {
        use crate::output_staging::StageDirectories;
        use std::{
            os::{
                fd::AsRawFd,
                unix::{fs::PermissionsExt, process::CommandExt},
            },
            process::Command,
        };
        let (sender, daemon) = pair()?;
        let temp = tempfile::tempdir()?;
        let mut directories = StageDirectories::default();
        let (stage, writer) = directories.create(temp.path())?;
        let payload = b"#!/bin/sh\nexit 0\n";
        let token =
            sender.send(&[(blob(payload), ResultTarget::from_file(writer.try_clone()?))])?;
        let received = daemon.receive(token, vec![blob(payload)])?;
        let received_file = received[0].1.as_file().context("missing file")?;
        let mut decoder = received_file.try_clone()?;
        decoder.write_all(payload)?;
        decoder.set_permissions(std::fs::Permissions::from_mode(0o700))?;
        let descriptors = [
            writer.as_raw_fd(),
            received_file.as_raw_fd(),
            decoder.as_raw_fd(),
        ];
        let mut command = Command::new("/bin/true");
        let status = sccache_build::process_spawn::launch(|guard| {
            guard.prepare(&mut command);
            // SAFETY: this callback inspects only the child descriptor table,
            // using an async-signal-safe syscall before exec.
            unsafe {
                command.pre_exec(move || {
                    for fd in descriptors {
                        if libc::fcntl(fd, libc::F_GETFD) != -1 {
                            return Err(std::io::Error::from_raw_os_error(libc::ETXTBSY));
                        }
                    }
                    Ok(())
                });
            }
            command.spawn()
        })?
        .wait()?;
        assert!(status.success());
        drop(decoder);
        drop(received);
        drop(writer);
        let output = temp.path().join("executable");
        stage.persist(&output)?;
        assert!(Command::new(output).status()?.success());
        Ok(())
    }

    #[test]
    fn input_descriptor_is_read_only_exact_length_and_at_start() -> Result<()> {
        let (sender, daemon) = pair()?;
        let temp = tempfile::NamedTempFile::new()?;
        std::fs::write(temp.path(), b"payload")?;
        let expected = blob(b"payload");
        let mut source = File::open(temp.path())?;
        let token = sender.send_input(&source)?;
        let mut received = daemon.receive_input(token, expected)?;
        assert_eq!(source.metadata()?.ino(), received.metadata()?.ino());
        let mut bytes = Vec::new();
        received.read_to_end(&mut bytes)?;
        assert_eq!(bytes, b"payload");
        assert_eq!(source.stream_position()?, expected.size);
        let token = sender.send_input(&source)?;
        assert!(daemon.receive_input(token, expected).is_err());
        source.rewind()?;
        let token = sender.send_input(&source)?;
        assert!(daemon.receive_input(token, blob(b"wrong")).is_err());
        let token = sender.send_input(temp.as_file())?;
        assert!(daemon.receive_input(token, expected).is_err());
        Ok(())
    }

    #[test]
    fn native_descriptors_reject_unmatched_missing_and_invalid_files() -> Result<()> {
        let (sender, daemon) = pair()?;
        let content = blob(b"content");
        assert!(daemon.receive(1, vec![content]).is_err());
        let file = ProtectedFile::open(tempfile::tempfile)?;
        let token = sender.send(&[(content, ResultTarget::from_file(file.try_clone()?))])?;
        assert!(daemon.receive(token + 1, vec![content]).is_err());
        let token = sender.send(&[(content, ResultTarget::from_file(file.try_clone()?))])?;
        assert!(daemon.receive(token, vec![content, content]).is_err());
        let token = sender.send(&[
            (content, ResultTarget::from_file(file.try_clone()?)),
            (content, ResultTarget::from_file(file.try_clone()?)),
        ])?;
        assert!(daemon.receive(token, vec![content, content]).is_err());
        let temp = tempfile::NamedTempFile::new()?;
        let read_only = ProtectedFile::open(|| File::open(temp.path()))?;
        let token = sender.send(&[(content, ResultTarget::from_file(read_only))])?;
        assert!(daemon.receive(token, vec![content]).is_err());
        let append =
            ProtectedFile::open(|| OpenOptions::new().read(true).append(true).open(temp.path()))?;
        let token = sender.send(&[(content, ResultTarget::from_file(append))])?;
        assert!(daemon.receive(token, vec![content]).is_err());
        file.set_len(1)?;
        let token = sender.send(&[(content, ResultTarget::from_file(file.try_clone()?))])?;
        assert!(daemon.receive(token, vec![content]).is_err());
        let directory = tempfile::tempdir()?;
        let token = sender.send(&[(
            content,
            ResultTarget::from_file(ProtectedFile::open(|| File::open(directory.path()))?),
        )])?;
        assert!(daemon.receive(token, vec![content]).is_err());
        assert!(sender.send(&[]).is_err());
        assert!(daemon.receive(99, vec![content]).is_err());
        Ok(())
    }
}
