//! Owned FUSE service lifetime, independent of external mount references.
use std::{
    io,
    path::Path,
    thread::{self, JoinHandle},
};

// fuser may spawn a mount helper during teardown. Keep that operation
// inside the same descriptor gate as mount, even on event-loop failure.
struct OwnedUnmount(fuser::SessionUnmounter);

impl Drop for OwnedUnmount {
    fn drop(&mut self) {
        if let Err(error) = crate::process_spawn::launch(|_| self.0.unmount()) {
            log::warn!("FUSE unmount failed: {error}");
        }
    }
}

pub struct FuseSession {
    shutdown: Option<io::PipeWriter>,
    thread: Option<JoinHandle<io::Result<()>>>,
}

impl FuseSession {
    pub(crate) fn mount(
        filesystem: impl fuser::Filesystem + 'static,
        mountpoint: &Path,
        config: &fuser::Config,
    ) -> io::Result<Self> {
        let (reader, writer) = io::pipe()?;
        let (session, unmount) = crate::process_spawn::launch(|_| -> io::Result<_> {
            let mut session = fuser::Session::new(filesystem, mountpoint, config)?;
            let unmount = OwnedUnmount(session.take_unmounter());
            Ok((session, unmount))
        })?;
        let thread = thread::Builder::new()
            .name("sccache-fuse".into())
            .spawn(move || {
                let _unmount = unmount;
                session.run_until(reader.into())
            })?;
        Ok(Self {
            shutdown: Some(writer),
            thread: Some(thread),
        })
    }
}

impl Drop for FuseSession {
    fn drop(&mut self) {
        // A lazy unmount alone cannot terminate a FUSE connection retained
        // by another mount namespace or an open descriptor. Close the
        // shutdown pipe so every reader exits; join before releasing the
        // backing storage, leases or mountpoint directory.
        drop(self.shutdown.take());
        if let Some(thread) = self.thread.take() {
            match thread.join() {
                Ok(Ok(())) => {}
                Ok(Err(error)) => log::warn!("FUSE service failed: {error}"),
                Err(_) => log::error!("FUSE service panicked"),
            }
        }
    }
}
