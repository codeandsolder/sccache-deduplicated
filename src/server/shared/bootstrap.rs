//! Transfer the trusted executor's private descriptors after the executable
//! has started. The socket is its standard input until credentials and the
//! job are decoded, then replaced by the requester's original stdin.
use crate::build_runtime::descriptor_wire::{self, Mode};
use anyhow::{Context, Result, ensure};
use std::os::fd::{AsFd, OwnedFd};

const MARKER: [u8; 1] = [1];
const COUNT: usize = if cfg!(feature = "dist-client") { 9 } else { 6 };

pub(super) struct Descriptors<F> {
    pub broker: F,
    pub mount: F,
    pub root: F,
    pub stdin: F,
    pub permit: F,
    pub pid_namespace: F,
    #[cfg(feature = "dist-client")]
    pub digest: F,
    #[cfg(feature = "dist-client")]
    pub preparation: F,
    #[cfg(feature = "dist-client")]
    pub native_descriptors: F,
}

impl<F: AsFd> Descriptors<F> {
    pub(super) fn send(&self, socket: impl AsFd) -> Result<()> {
        descriptor_wire::send(
            socket,
            &MARKER,
            &[
                self.broker.as_fd(),
                self.mount.as_fd(),
                self.root.as_fd(),
                self.stdin.as_fd(),
                self.permit.as_fd(),
                self.pid_namespace.as_fd(),
                #[cfg(feature = "dist-client")]
                self.digest.as_fd(),
                #[cfg(feature = "dist-client")]
                self.preparation.as_fd(),
                #[cfg(feature = "dist-client")]
                self.native_descriptors.as_fd(),
            ],
            Mode::Blocking,
        )
    }
}

impl Descriptors<OwnedFd> {
    pub(super) fn receive(socket: impl AsFd) -> Result<Self> {
        let mut marker = [0];
        let (bytes, files) = descriptor_wire::receive(socket, &mut marker, Mode::Blocking)?;
        ensure!(
            bytes == MARKER.len() && marker == MARKER && files.len() == COUNT,
            "invalid private executor bootstrap descriptors"
        );
        let mut files = files.into_iter().map(OwnedFd::from);
        let mut next = || files.next().context("missing executor descriptor");
        Ok(Self {
            broker: next()?,
            mount: next()?,
            root: next()?,
            stdin: next()?,
            permit: next()?,
            pid_namespace: next()?,
            #[cfg(feature = "dist-client")]
            digest: next()?,
            #[cfg(feature = "dist-client")]
            preparation: next()?,
            #[cfg(feature = "dist-client")]
            native_descriptors: next()?,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        fs::File,
        io::{Read, Seek, Write},
        os::{fd::AsRawFd, unix::net::UnixStream},
    };

    #[test]
    fn bootstrap_preserves_descriptor_identity_and_following_frames() -> Result<()> {
        let (mut sender, mut receiver) = UnixStream::pair()?;
        let file = |label: &[u8]| -> Result<File> {
            let mut file = tempfile::tempfile()?;
            file.write_all(label)?;
            file.rewind()?;
            Ok(file)
        };
        let descriptors = Descriptors {
            broker: file(b"broker")?,
            mount: file(b"mount")?,
            root: file(b"root")?,
            stdin: file(b"stdin")?,
            permit: file(b"permit")?,
            pid_namespace: file(b"pid")?,
            #[cfg(feature = "dist-client")]
            digest: file(b"digest")?,
            #[cfg(feature = "dist-client")]
            preparation: file(b"preparation")?,
            #[cfg(feature = "dist-client")]
            native_descriptors: file(b"native descriptors")?,
        };
        descriptors.send(&sender)?;
        drop(descriptors);
        sender.write_all(&crate::ipc::frame(&42_u32)?)?;
        let descriptors = Descriptors::receive(&receiver)?;
        assert_eq!(crate::ipc::read_sync::<u32>(&mut receiver)?, 42);
        for (fd, expected) in [
            (descriptors.broker, "broker"),
            (descriptors.mount, "mount"),
            (descriptors.root, "root"),
            (descriptors.stdin, "stdin"),
            (descriptors.permit, "permit"),
            (descriptors.pid_namespace, "pid"),
            #[cfg(feature = "dist-client")]
            (descriptors.digest, "digest"),
            #[cfg(feature = "dist-client")]
            (descriptors.preparation, "preparation"),
            #[cfg(feature = "dist-client")]
            (descriptors.native_descriptors, "native descriptors"),
        ] {
            // SAFETY: fd is an owned, live descriptor.
            let flags = unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_GETFD) };
            assert!(flags >= 0 && flags & libc::FD_CLOEXEC != 0);
            let mut actual = String::new();
            File::from(fd).read_to_string(&mut actual)?;
            assert_eq!(actual, expected);
        }
        Ok(())
    }

    #[test]
    fn bootstrap_rejects_missing_or_unexpected_descriptors() -> Result<()> {
        let file = tempfile::tempfile()?;
        for (marker, count) in [(MARKER, COUNT - 1), (MARKER, COUNT + 1), ([0], COUNT)] {
            let (sender, receiver) = UnixStream::pair()?;
            descriptor_wire::send(&sender, &marker, &vec![&file; count], Mode::Blocking)?;
            assert!(Descriptors::receive(&receiver).is_err());
        }
        Ok(())
    }
}
