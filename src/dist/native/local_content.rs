//! An in-process worker endpoint, scoped to the same exact-content grants
//! and recipient policy as its network listener.
use std::sync::{Arc, RwLock};

use crate::{
    build_runtime::{
        BlobRef, PeerId,
        wire::{BlobRecipient, BlobSource},
    },
    dist::WorkerBlobSource,
    errors::Result,
};

type OpenContent =
    dyn Fn(BlobRef, BlobRecipient, &str) -> Result<Option<WorkerBlobSource>> + Send + Sync;

#[derive(Clone)]
pub struct LocalContent {
    peer: PeerId,
    open: Arc<RwLock<Option<Box<OpenContent>>>>,
}

impl LocalContent {
    pub(crate) fn new(
        peer: PeerId,
        open: impl Fn(BlobRef, BlobRecipient, &str) -> Result<Option<WorkerBlobSource>>
        + Send
        + Sync
        + 'static,
    ) -> Self {
        Self {
            peer,
            open: Arc::new(RwLock::new(Some(Box::new(open)))),
        }
    }

    pub(super) fn owns(&self, source: &BlobSource) -> bool {
        self.peer == source.peer
    }

    // Keep the worker alive only while a synchronous content open is
    // admitted. Closing waits for these readers and revokes all clones.
    pub(crate) fn close(&self) {
        drop(
            self.open
                .write()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .take(),
        );
    }

    pub(crate) fn open(
        &self,
        source: &BlobSource,
        blob: BlobRef,
        recipient: BlobRecipient,
    ) -> Result<Option<WorkerBlobSource>> {
        if !self.owns(source) {
            return Ok(None);
        }
        let open = self
            .open
            .read()
            .map_err(|_| anyhow::anyhow!("local worker content admission poisoned"))?;
        match open.as_ref() {
            Some(open) => open(blob, recipient, &source.token),
            None => Ok(None),
        }
    }
}
