//! An in-process worker endpoint, scoped to the same exact-content grants
//! and recipient policy as its network listener.
use std::sync::Arc;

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
    open: Arc<OpenContent>,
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
            open: Arc::new(open),
        }
    }

    pub(super) fn owns(&self, source: &BlobSource) -> bool {
        self.peer == source.peer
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
        (self.open)(blob, recipient, &source.token)
    }
}
