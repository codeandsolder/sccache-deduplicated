//! Direct delivery into a private executor's already-open output files.
//!
//! No caller-supplied path is ever reopened by the daemon. A datagram is
//! queued before its control-plane request and correlated by a monotonic
//! token. Receive is nonblocking, so a failed executor cannot strand an
//! actor waiting for an ancillary descriptor message.
use std::{
    collections::BTreeSet,
    fs::File,
    os::unix::{fs::MetadataExt, net::UnixDatagram},
    sync::atomic::{AtomicU64, Ordering},
};

use anyhow::{Context, Result, ensure};
use rustix::{
    fs::{OFlags, fcntl_getfl},
    net::{RecvFlags, SendFlags},
};

use crate::build_runtime::BlobRef;

pub struct ResultDescriptors {
    socket: UnixDatagram,
    next: AtomicU64,
}

impl ResultDescriptors {
    pub fn new(socket: UnixDatagram) -> Self {
        Self {
            socket,
            next: AtomicU64::new(1),
        }
    }

    /// Enqueue the exact descriptors before sending the corresponding request.
    pub fn send(&self, files: &[(BlobRef, File)]) -> Result<u64> {
        ensure!(
            !files.is_empty() && files.len() <= super::super::client::RESULT_BATCH_WIDTH,
            "invalid result descriptor count"
        );
        let token = self
            .next
            .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |value| {
                value.checked_add(1)
            })
            .ok()
            .context("result descriptor sequence exhausted")?;
        let descriptors = files.iter().map(|(_, file)| file).collect::<Vec<_>>();
        crate::server::shared::descriptor_wire::send(
            &self.socket,
            &token.to_le_bytes(),
            &descriptors,
            SendFlags::DONTWAIT,
        )?;
        Ok(token)
    }

    /// Accept only the next explicitly requested batch, and only distinct,
    /// empty regular files opened for read/write (not append) by the executor.
    pub fn receive(&self, token: u64, blobs: Vec<BlobRef>) -> Result<Vec<(BlobRef, File)>> {
        let mut marker = [0; 8];
        let (bytes, files) = crate::server::shared::descriptor_wire::receive(
            &self.socket,
            &mut marker,
            RecvFlags::DONTWAIT,
        )?;
        ensure!(
            bytes == marker.len() && token != 0 && u64::from_le_bytes(marker) == token,
            "unexpected result descriptor token"
        );
        ensure!(
            !blobs.is_empty()
                && blobs.len() <= super::super::client::RESULT_BATCH_WIDTH
                && files.len() == blobs.len(),
            "result descriptor count mismatch"
        );
        let mut inodes = BTreeSet::new();
        for file in &files {
            let metadata = file.metadata()?;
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
        Ok(blobs.into_iter().zip(files).collect())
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

    fn pair() -> Result<(ResultDescriptors, ResultDescriptors)> {
        let (sender, receiver) = UnixDatagram::pair()?;
        Ok((
            ResultDescriptors::new(sender),
            ResultDescriptors::new(receiver),
        ))
    }

    #[test]
    fn result_descriptors_preserve_exact_file_identity_and_order() -> Result<()> {
        let (sender, receiver) = pair()?;
        let temp = tempfile::tempdir()?;
        let a = tempfile::NamedTempFile::new_in(temp.path())?;
        let b = tempfile::tempfile()?;
        let mut files = [(blob(b"first"), a.reopen()?), (blob(b"second"), b)];
        let token = sender.send(&files)?;
        let mut received =
            receiver.receive(token, files.iter().map(|(blob, _)| *blob).collect())?;
        for ((expected, file), (actual, received)) in files.iter().zip(&mut received) {
            assert_eq!(expected, actual);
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
            .iter_mut()
            .zip([b"first".as_slice(), b"second".as_slice()])
        {
            file.rewind()?;
            let mut actual = Vec::new();
            file.read_to_end(&mut actual)?;
            assert_eq!(actual, expected);
        }
        assert_eq!(std::fs::read(a.path())?, b"first");
        Ok(())
    }

    #[test]
    fn result_descriptors_reject_unmatched_missing_and_invalid_files() -> Result<()> {
        let (sender, receiver) = pair()?;
        let content = blob(b"content");
        assert!(receiver.receive(1, vec![content]).is_err());
        let file = tempfile::tempfile()?;
        let token = sender.send(&[(content, file.try_clone()?)])?;
        assert!(receiver.receive(token + 1, vec![content]).is_err());
        let token = sender.send(&[(content, file.try_clone()?)])?;
        assert!(receiver.receive(token, vec![content, content]).is_err());
        let token = sender.send(&[(content, file.try_clone()?), (content, file.try_clone()?)])?;
        assert!(receiver.receive(token, vec![content, content]).is_err());
        let temp = tempfile::NamedTempFile::new()?;
        let read_only = File::open(temp.path())?;
        let token = sender.send(&[(content, read_only)])?;
        assert!(receiver.receive(token, vec![content]).is_err());
        let append = OpenOptions::new()
            .read(true)
            .append(true)
            .open(temp.path())?;
        let token = sender.send(&[(content, append)])?;
        assert!(receiver.receive(token, vec![content]).is_err());
        file.set_len(1)?;
        let token = sender.send(&[(content, file.try_clone()?)])?;
        assert!(receiver.receive(token, vec![content]).is_err());
        let directory = tempfile::tempdir()?;
        let token = sender.send(&[(content, File::open(directory.path())?)])?;
        assert!(receiver.receive(token, vec![content]).is_err());
        assert!(sender.send(&[]).is_err());
        assert!(receiver.receive(99, vec![content]).is_err());
        Ok(())
    }
}
