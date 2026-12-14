use super::{
    Lane, LinkInfo, RemotePeer,
    queue::{Credit, FrameQueue, QueuedFrame},
    wire::{CHUNK, Fault, FragmentKind, Frame, MAX_BODY, MAX_MESSAGE, Reply},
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
use tokio::sync::{Notify, Semaphore, mpsc, oneshot};
use tokio_util::sync::CancellationToken;

pub(super) const MAX_CALLS: usize = 1024;
pub(super) const MAX_CONTROL_CALLS: usize = 64;
pub(super) const MAX_CONTROL_BODY: usize = 4096;
const QUEUE_DEPTH: usize = 16;
pub(super) const LARGE_CALLS: usize = 4;
static REPLY_BYTES: Semaphore = Semaphore::const_new(256 * 1024 * 1024);
pub(super) type Queues = (
    mpsc::UnboundedReceiver<QueuedFrame>,
    mpsc::UnboundedReceiver<QueuedFrame>,
    mpsc::Receiver<Frame>,
);
type Rank = (bool, [u8; 16]);

/// A duplex authenticated path. RPCs are multiplexed and may complete out of
/// order. Dropping a call cancels its remote waiter rather than leaving a poll.
pub struct Link {
    pub(super) remote: RemotePeer,
    pub(super) incarnation: [u8; 16],
    pub(super) rank: Rank,
    initiated_by: PeerId,
    pub(super) stop: CancellationToken,
    out: FrameQueue,
    pub(super) control: mpsc::Sender<Frame>,
    lifecycle: FrameQueue,
    pending: Mutex<HashMap<u64, oneshot::Sender<Reply>>>,
    slots: Arc<Semaphore>,
    control_slots: Arc<Semaphore>,
    large: Semaphore,
    pub(super) pending_changed: Notify,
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
        incarnation: [u8; 16],
    ) -> (Arc<Self>, Queues) {
        let (out, data) = FrameQueue::new(QUEUE_DEPTH);
        let (control, priority) = mpsc::channel(QUEUE_DEPTH);
        let (lifecycle, urgent) = FrameQueue::new(MAX_CONTROL_CALLS);
        let rank = (initiated_by != local.min(remote.id), nonce);
        (
            Arc::new(Self {
                remote,
                incarnation,
                rank,
                initiated_by,
                stop: CancellationToken::new(),
                out,
                control,
                lifecycle,
                pending: Mutex::default(),
                slots: Arc::new(Semaphore::new(MAX_CALLS)),
                control_slots: Arc::new(Semaphore::new(MAX_CONTROL_CALLS)),
                large: Semaphore::new(LARGE_CALLS),
                pending_changed: Notify::new(),
                next_id: AtomicU64::new(1),
                rtt_ns: AtomicU64::new(0),
            }),
            (data, urgent, priority),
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

    /// A child token canceled with this exact connection. Canceling the child
    /// ends the consumer's ownership without closing unrelated RPCs.
    #[must_use = "the token scopes subscription ownership to this connection"]
    pub fn subscription_lifetime(&self) -> CancellationToken {
        self.stop.child_token()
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

    pub(super) fn has_pending(&self, id: u64) -> bool {
        self.pending
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .contains_key(&id)
    }

    pub(super) const fn queue(&self, lane: Lane) -> &FrameQueue {
        match lane {
            Lane::Ordinary => &self.out,
            Lane::Control => &self.lifecycle,
        }
    }

    async fn send(&self, frame: Frame, lane: Lane) -> Result<()> {
        tokio::select! {
            () = self.stop.cancelled() => Err(disconnected().into()),
            result = self.queue(lane).send(frame) => result.map_err(|_| disconnected().into()),
        }
    }

    async fn parts(&self, id: u64, reply: bool, bytes: &[u8]) -> Result<()> {
        for part in bytes.chunks(CHUNK) {
            self.send(
                Frame::Part {
                    id,
                    reply,
                    bytes: part.to_vec(),
                },
                Lane::Ordinary,
            )
            .await?;
        }
        Ok(())
    }

    pub(super) async fn send_reply(&self, id: u64, reply: Reply, lane: Lane) -> Result<()> {
        if lane == Lane::Control {
            let reply = match reply {
                Ok(bytes) if bytes.len() > MAX_CONTROL_BODY => Err(Fault::Rejected(
                    "mesh lifecycle reply exceeds limit".to_owned(),
                )),
                reply => reply,
            };
            return self.send(Frame::Reply { id, reply }, lane).await;
        }
        match reply {
            Ok(bytes) if bytes.len() > MAX_BODY => {
                ensure!(
                    bytes.len() <= MAX_MESSAGE,
                    "mesh reply exceeds message limit"
                );
                let _budget = REPLY_BYTES.try_acquire_many(u32::try_from(bytes.len())?)?;
                let _large = self.large.acquire().await?;
                self.send(
                    Frame::Start {
                        id,
                        kind: FragmentKind::Reply,
                        length: u32::try_from(bytes.len())?,
                    },
                    lane,
                )
                .await?;
                self.parts(id, true, &bytes).await
            }
            reply => self.send(Frame::Reply { id, reply }, lane).await,
        }
    }

    /// Send one bounded control request. Caller cancellation drops the remote
    /// wait; ambiguous mutation outcomes must still be reconciled by the application.
    /// # Errors
    /// Returns an error on disconnect, remote rejection or invalid message size.
    pub async fn call(&self, method: u16, body: Vec<u8>) -> Result<Vec<u8>> {
        self.call_lane(method, body, Lane::Ordinary).await
    }

    /// Send a small lifecycle request using capacity reserved independently of watches.
    /// # Errors
    /// Returns an error on disconnect, remote rejection or oversized request.
    pub async fn call_control(&self, method: u16, body: Vec<u8>) -> Result<Vec<u8>> {
        ensure!(
            body.len() <= MAX_CONTROL_BODY,
            "mesh lifecycle request exceeds limit"
        );
        self.call_lane(method, body, Lane::Control).await
    }

    async fn call_lane(&self, method: u16, body: Vec<u8>, lane: Lane) -> Result<Vec<u8>> {
        ensure!(body.len() <= MAX_MESSAGE, "mesh RPC body exceeds limit");
        let slots = match lane {
            Lane::Ordinary => &self.slots,
            Lane::Control => &self.control_slots,
        };
        let slot = tokio::select! { () = self.stop.cancelled() => return Err(disconnected().into()), permit = Credit::acquire(slots) => permit? };
        let id = self
            .next_id
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |id| id.checked_add(1))
            .map_err(|_| io::Error::other("mesh RPC identifier exhausted"))?;
        let large = if body.len() > MAX_BODY {
            Some(tokio::select! {
                () = self.stop.cancelled() => return Err(disconnected().into()),
                permit = self.large.acquire() => permit?,
            })
        } else {
            None
        };
        let permit = tokio::select! { () = self.stop.cancelled() => return Err(disconnected().into()), result = self.queue(lane).reserve() => result? };
        let (sender, receiver) = oneshot::channel();
        self.pending
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(id, sender);
        let _pending = Pending {
            link: self,
            id,
            lane,
            credit: Some(slot),
        };
        if large.is_some() {
            self.queue(lane).enqueue(
                Frame::Start {
                    id,
                    kind: FragmentKind::Call(method),
                    length: u32::try_from(body.len())?,
                },
                permit,
            )?;
            self.parts(id, false, &body).await?;
            drop(body);
            drop(large);
        } else {
            self.queue(lane)
                .enqueue(Frame::Call { id, method, body }, permit)?;
        }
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
    lane: Lane,
    credit: Option<Credit>,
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
        // The cancellation retains the call credit until it has been written.
        // This reserves room for every admitted call even when the data queue
        // is full, without allowing an unbounded cancellation backlog.
        if pending && let Some(credit) = self.credit.take() {
            self.link.pending_changed.notify_one();
            if self
                .link
                .queue(self.lane)
                .enqueue(Frame::Cancel(self.id), credit)
                .is_err()
            {
                self.link.close();
            }
        }
    }
}
