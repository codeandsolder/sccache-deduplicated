use super::{
    LinkInfo, RemotePeer,
    wire::{Fault, Frame, MAX_BODY, Reply},
};
use crate::PeerId;
use anyhow::{Result, ensure};
use std::{
    collections::HashMap,
    io,
    sync::{
        Arc, Mutex, PoisonError,
        atomic::{AtomicU64, Ordering},
    },
    time::Duration,
};
use tokio::sync::{Semaphore, mpsc, oneshot};
use tokio_util::sync::CancellationToken;

pub(super) const MAX_CALLS: usize = 1024;
const QUEUE_DEPTH: usize = 64;
pub(super) type Queues = (mpsc::Receiver<Frame>, mpsc::Receiver<Frame>);
type Rank = (bool, [u8; 16]);

/// A duplex authenticated path. RPCs are multiplexed and may complete out of
/// order. Dropping a call cancels its remote waiter rather than leaving a poll.
pub struct Link {
    pub(super) remote: RemotePeer,
    pub(super) rank: Rank,
    initiated_by: PeerId,
    pub(super) stop: CancellationToken,
    pub(super) out: mpsc::Sender<Frame>,
    pub(super) control: mpsc::Sender<Frame>,
    pending: Mutex<HashMap<u64, oneshot::Sender<Reply>>>,
    slots: Semaphore,
    next_id: AtomicU64,
    rtt_ns: AtomicU64,
}

fn disconnected() -> io::Error {
    io::Error::new(io::ErrorKind::ConnectionAborted, "mesh connection closed")
}

impl Link {
    pub(super) fn new(
        local: PeerId,
        remote: RemotePeer,
        initiated_by: PeerId,
        nonce: [u8; 16],
    ) -> (Arc<Self>, Queues) {
        let (out, data) = mpsc::channel(QUEUE_DEPTH);
        let (control, priority) = mpsc::channel(QUEUE_DEPTH);
        let rank = (initiated_by != local.min(remote.id), nonce);
        (
            Arc::new(Self {
                remote,
                rank,
                initiated_by,
                stop: CancellationToken::new(),
                out,
                control,
                pending: Mutex::default(),
                slots: Semaphore::new(MAX_CALLS),
                next_id: AtomicU64::new(1),
                rtt_ns: AtomicU64::new(0),
            }),
            (data, priority),
        )
    }

    /// This path's current socket evidence and measured round-trip time.
    #[must_use = "link state determines whether the authenticated path is usable"]
    pub fn info(&self) -> LinkInfo {
        let ns = self.rtt_ns.load(Ordering::Relaxed);
        LinkInfo {
            remote: self.remote,
            initiated_by: self.initiated_by,
            connection: self.rank.1,
            round_trip: (ns != 0).then(|| Duration::from_nanos(ns)),
        }
    }

    /// Whether this path has been disconnected or superseded.
    #[must_use = "link state determines whether the authenticated path is usable"]
    pub fn closed(&self) -> bool {
        self.stop.is_cancelled()
    }

    /// Wait until this exact connection is no longer usable.
    pub async fn disconnected(&self) {
        self.stop.cancelled().await;
    }

    pub(super) fn close(&self) {
        self.stop.cancel();
    }

    pub(super) fn record_rtt(&self, duration: Duration) -> bool {
        self.rtt_ns.swap(
            u64::try_from(duration.as_nanos())
                .unwrap_or(u64::MAX)
                .max(1),
            Ordering::Relaxed,
        ) == 0
    }

    pub(super) fn reply(&self, id: u64, reply: Reply) {
        let sender = self
            .pending
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(&id);
        if let Some(sender) = sender {
            let _ = sender.send(reply);
        }
    }

    /// Send one bounded control request. Caller cancellation drops the remote
    /// wait; ambiguous mutation outcomes must still be reconciled by the application.
    /// # Errors
    /// Returns an error on disconnect, remote rejection or invalid message size.
    pub async fn call(&self, method: u16, body: Vec<u8>) -> Result<Vec<u8>> {
        ensure!(body.len() <= MAX_BODY, "mesh RPC body exceeds limit");
        let _slot = tokio::select! { () = self.stop.cancelled() => return Err(disconnected().into()), permit = self.slots.acquire() => permit? };
        let id = self
            .next_id
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |id| id.checked_add(1))
            .map_err(|_| io::Error::other("mesh RPC identifier exhausted"))?;
        let permit = tokio::select! { () = self.stop.cancelled() => return Err(disconnected().into()), result = self.out.reserve() => result.map_err(|_| disconnected())? };
        let (sender, receiver) = oneshot::channel();
        self.pending
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(id, sender);
        let _pending = Pending { link: self, id };
        permit.send(Frame::Call { id, method, body });
        let reply = tokio::select! { () = self.stop.cancelled() => return Err(disconnected().into()), result = receiver => result.map_err(|_| disconnected())? };
        match reply {
            Ok(bytes) => Ok(bytes),
            Err(Fault::Busy) => Err(io::Error::new(
                io::ErrorKind::WouldBlock,
                "mesh peer RPC capacity exhausted",
            )
            .into()),
            Err(Fault::Rejected(message)) => Err(anyhow::anyhow!("mesh RPC rejected: {message}")),
        }
    }
}

struct Pending<'a> {
    link: &'a Link,
    id: u64,
}
impl Drop for Pending<'_> {
    fn drop(&mut self) {
        let pending = self
            .link
            .pending
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(&self.id)
            .is_some();
        // Cancel shares the Call queue, so it can never overtake that call.
        // If backpressure prevents cancellation, close the link instead of
        // leaving an unbounded remote operation with no owner.
        if pending && self.link.out.try_send(Frame::Cancel(self.id)).is_err() {
            self.link.close();
        }
    }
}
