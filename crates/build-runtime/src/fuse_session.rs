//! Owned FUSE service lifetime, independent of external mount references.
use std::{
    io,
    path::Path,
    thread::{self, JoinHandle},
};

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
        let session =
            crate::process_spawn::launch(|_| fuser::Session::new(filesystem, mountpoint, config))?;
        let thread = thread::Builder::new()
            .name("sccache-fuse".into())
            .spawn(move || session.run_until(reader.into()))?;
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
