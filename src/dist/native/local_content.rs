//! An in-process worker endpoint, scoped to the same exact-content grants
//! and recipient policy as its network listener.
use std::{
    sync::{
        Arc, RwLock,
        atomic::{AtomicU64, Ordering},
    },
    time::Duration,
};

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
    read_rate: Arc<AtomicU64>,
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
            read_rate: Arc::new(AtomicU64::new(0)),
        }
    }

    pub(super) fn rates(&self) -> crate::build_runtime::wire::LocalCasRates {
        let read = self.read_rate.load(Ordering::Relaxed);
        crate::build_runtime::wire::LocalCasRates {
            read_bytes_per_second: (read != 0).then_some(read),
            write_bytes_per_second: None,
        }
    }

    pub(super) fn observe_read(&self, bytes: u64, duration: Duration) {
        if bytes < 1 << 20 || duration.is_zero() {
            return;
        }
        let rate = u64::try_from(
            (u128::from(bytes) * 1_000_000_000 / duration.as_nanos()).clamp(1, 1_000_000_000_000),
        )
        .unwrap_or(1_000_000_000_000);
        let _ = self
            .read_rate
            .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |old| {
                Some(if old == 0 {
                    rate
                } else {
                    (3 * old + rate).div_ceil(4)
                })
            });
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
        open.as_ref()
            .map_or_else(|| Ok(None), |open| open(blob, recipient, &source.token))
    }
}
