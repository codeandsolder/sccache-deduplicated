use super::{
    ExchangeReply, INVOKE, INVOKE_CONTROL, Invoke, MAX_CONTROL_PAYLOAD, MAX_PAYLOAD, MAX_SESSIONS,
    Nonce, OPEN, RETIRE, ReliableSessionLost, Retirement, Sequence, Session, WINDOW, decode,
    encode, idle_lifetime, nonce,
};
use crate::{PeerId, Role, mesh::Mesh};
use anyhow::{Context, Result, ensure};
use futures::{StreamExt as _, stream::FuturesUnordered};
use std::{
    collections::{BTreeSet, HashMap, HashSet},
    io,
    sync::{Arc, Mutex, PoisonError, Weak},
    time::Duration,
};
use tokio::{
    sync::{OnceCell, watch},
    time::Instant,
};

const MAX_HEDGES: usize = 8;
const RETRY_MIN: Duration = Duration::from_millis(25);
const RETRY_MAX: Duration = Duration::from_millis(250);
type Principal = (PeerId, Role);

struct SendWindow {
    next: u64,
    active: BTreeSet<u64>,
    touched: Instant,
    retired: BTreeSet<u64>,
    acknowledged: u64,
}

impl SendWindow {
    fn floor(&self) -> u64 {
        self.active.first().copied().unwrap_or(self.next)
    }
}

struct SenderSession {
    client: Nonce,
    receiver: OnceCell<Session>,
    window: Mutex<SendWindow>,
    changes: watch::Sender<()>,
    retirement: Mutex<Option<tokio::task::JoinHandle<()>>>,
}

impl SenderSession {
    fn new() -> Result<Self> {
        Ok(Self {
            client: nonce()?,
            receiver: OnceCell::new(),
            window: Mutex::new(SendWindow {
                next: 0,
                active: BTreeSet::new(),
                touched: Instant::now(),
                retired: BTreeSet::new(),
                acknowledged: 0,
            }),
            changes: watch::Sender::default(),
            retirement: Mutex::default(),
        })
    }

    fn alive(&self) -> bool {
        let window = self.window.lock().unwrap_or_else(PoisonError::into_inner);
        let alive = !window.active.is_empty() || window.touched.elapsed() < idle_lifetime() / 2;
        drop(window);
        alive
    }

    fn allocate(&self) -> Result<Option<u64>> {
        let mut window = self.window.lock().unwrap_or_else(PoisonError::into_inner);
        if window.next - window.floor() >= WINDOW {
            return Ok(None);
        }
        let number = window.next;
        window.next = number
            .checked_add(1)
            .context("reliable RPC sequence exhausted")?;
        window.active.insert(number);
        window.touched = Instant::now();
        drop(window);
        Ok(Some(number))
    }

    fn sequence(&self, receiver: Session, number: u64) -> Sequence {
        let window = self.window.lock().unwrap_or_else(PoisonError::into_inner);
        let acknowledge_before = window.floor().min(number);
        drop(window);
        Sequence {
            session: receiver,
            number,
            acknowledge_before,
        }
    }

    fn release(&self, number: u64) {
        let mut window = self.window.lock().unwrap_or_else(PoisonError::into_inner);
        window.active.remove(&number);
        let floor = window.floor();
        window.retired.retain(|&number| number >= floor);
        if number >= floor {
            window.retired.insert(number);
        }
        window.touched = Instant::now();
        drop(window);
        self.changes.send_replace(());
    }

    fn retirement_batch(&self, receiver: Session) -> Option<Retirement> {
        let window = self.window.lock().unwrap_or_else(PoisonError::into_inner);
        let floor = window.floor();
        let batch = if floor > window.acknowledged || !window.retired.is_empty() {
            let mut retired = [0; 4];
            for &number in &window.retired {
                let offset = number - floor;
                let word = usize::try_from(offset / 64).ok()?;
                retired[word] |= 1 << (offset % 64);
            }
            Some(Retirement {
                session: receiver,
                floor,
                retired,
            })
        } else {
            None
        };
        drop(window);
        batch
    }

    fn acknowledged(&self, batch: &Retirement) {
        let mut window = self.window.lock().unwrap_or_else(PoisonError::into_inner);
        window.acknowledged = window.acknowledged.max(batch.floor);
        for number in batch.numbers() {
            window.retired.remove(&number);
        }
    }

    fn start_retirement(self: &Arc<Self>, mesh: &Arc<Mesh>, peer: Principal, receiver: Session) {
        let mut task = self
            .retirement
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if task
            .as_ref()
            .is_none_or(tokio::task::JoinHandle::is_finished)
        {
            *task = Some(tokio::spawn(retire_completed(
                Arc::downgrade(mesh),
                Arc::downgrade(self),
                peer,
                receiver,
                self.changes.subscribe(),
            )));
        }
    }

    async fn reserve(self: &Arc<Self>, receiver: Session) -> Result<Call> {
        let mut changes = self.changes.subscribe();
        loop {
            if let Some(number) = self.allocate()? {
                return Ok(Call {
                    session: Arc::clone(self),
                    receiver,
                    number,
                });
            }
            changes.changed().await?;
        }
    }
}

impl Drop for SenderSession {
    fn drop(&mut self) {
        if let Some(task) = self
            .retirement
            .get_mut()
            .unwrap_or_else(PoisonError::into_inner)
            .take()
        {
            task.abort();
        }
    }
}

async fn retire_completed(
    owner: Weak<Mesh>,
    session: Weak<SenderSession>,
    peer: Principal,
    receiver: Session,
    mut changes: watch::Receiver<()>,
) {
    loop {
        let Some(current) = session.upgrade() else {
            break;
        };
        let batch = current.retirement_batch(receiver);
        drop(current);
        if let Some(batch) = batch {
            let Some(mesh) = owner.upgrade() else {
                break;
            };
            let Ok(body) = encode(&batch) else {
                break;
            };
            let result = tokio::time::timeout(
                sccache_timing::timeouts().cluster_control(),
                mesh.exchange(peer, RETIRE, &body),
            )
            .await;
            drop(mesh);
            if matches!(result, Ok(Ok(_))) {
                if let Some(current) = session.upgrade() {
                    current.acknowledged(&batch);
                }
            } else {
                tokio::time::sleep(RETRY_MAX).await;
            }
        } else if changes.changed().await.is_err() {
            break;
        }
    }
}

struct Call {
    session: Arc<SenderSession>,
    receiver: Session,
    number: u64,
}

impl Call {
    fn sequence(&self) -> Sequence {
        self.session.sequence(self.receiver, self.number)
    }
}

impl Drop for Call {
    fn drop(&mut self) {
        // Both normal acknowledgement and logical cancellation retire the
        // exact exchange. A shared event-driven worker batches these notices.
        self.session.release(self.number);
    }
}

#[derive(Default)]
pub(super) struct Client {
    sessions: Mutex<HashMap<Principal, Arc<SenderSession>>>,
}

impl Client {
    fn session(&self, peer: Principal) -> Result<Arc<SenderSession>> {
        let mut sessions = self.sessions.lock().unwrap_or_else(PoisonError::into_inner);
        sessions.retain(|_, session| Arc::strong_count(session) > 1 || session.alive());
        if let Some(session) = sessions.get(&peer) {
            let session = Arc::clone(session);
            drop(sessions);
            return Ok(session);
        }
        ensure!(
            sessions.len() < MAX_SESSIONS,
            "reliable RPC sender session capacity exhausted"
        );
        let session = Arc::new(SenderSession::new()?);
        sessions.insert(peer, Arc::clone(&session));
        drop(sessions);
        Ok(session)
    }

    fn invalidate(&self, peer: Principal, session: &Arc<SenderSession>) {
        let mut sessions = self.sessions.lock().unwrap_or_else(PoisonError::into_inner);
        if sessions
            .get(&peer)
            .is_some_and(|current| Arc::ptr_eq(current, session))
        {
            sessions.remove(&peer);
        }
    }
}

fn transient(error: &anyhow::Error) -> bool {
    error.downcast_ref::<io::Error>().is_some_and(|error| {
        matches!(
            error.kind(),
            io::ErrorKind::ConnectionAborted
                | io::ErrorKind::ConnectionReset
                | io::ErrorKind::BrokenPipe
                | io::ErrorKind::TimedOut
                | io::ErrorKind::UnexpectedEof
                | io::ErrorKind::WouldBlock
        )
    })
}

impl Mesh {
    /// Execute a registered logical unary operation. The same exchange can
    /// be hedged across or resumed on authenticated paths without a second
    /// execution. A receiver restart is not a new authorization to replay.
    ///
    /// # Errors
    /// The caller's budget expired, the receiver lost the session, or the
    /// operation was rejected. An indeterminate outcome is never retried as
    /// a new logical operation.
    pub async fn call_reliable(
        self: &Arc<Self>,
        peer: PeerId,
        role: Role,
        method: u16,
        body: Vec<u8>,
        timeout: Duration,
    ) -> Result<Vec<u8>> {
        ensure!(
            !super::reserved(method) && body.len() <= MAX_PAYLOAD,
            "invalid reliable RPC request"
        );
        tokio::time::timeout(
            timeout,
            self.logical_call((peer, role), INVOKE, method, body),
        )
        .await?
    }

    /// Reliably execute a registered small lifecycle RPC on reserved capacity.
    /// # Errors
    /// The request is oversized, the deadline expires or the operation fails.
    pub async fn call_reliable_control(
        self: &Arc<Self>,
        peer: PeerId,
        role: Role,
        method: u16,
        body: Vec<u8>,
        timeout: Duration,
    ) -> Result<Vec<u8>> {
        ensure!(
            !super::reserved(method) && body.len() <= MAX_CONTROL_PAYLOAD,
            "invalid reliable control RPC request"
        );
        tokio::time::timeout(
            timeout,
            self.logical_call((peer, role), INVOKE_CONTROL, method, body),
        )
        .await?
    }

    async fn logical_call(
        self: &Arc<Self>,
        peer: Principal,
        transport_method: u16,
        method: u16,
        body: Vec<u8>,
    ) -> Result<Vec<u8>> {
        let session = self.reliable.client.session(peer)?;
        let receiver = *session
            .receiver
            .get_or_try_init(|| async {
                let reply = self.exchange(peer, OPEN, &encode(&session.client)?).await?;
                let receiver: Session = decode(&reply)?;
                ensure!(
                    receiver.client == session.client,
                    "reliable RPC session response mismatch"
                );
                Ok::<_, anyhow::Error>(receiver)
            })
            .await?;
        session.start_retirement(self, peer, receiver);
        let call = session.reserve(receiver).await?;
        let mut request = Invoke {
            sequence: call.sequence(),
            method,
            body,
        };
        let mut backoff = RETRY_MIN;
        loop {
            request.sequence = call.sequence();
            let reply: ExchangeReply = decode(
                &self
                    .exchange(peer, transport_method, &encode(&request)?)
                    .await?,
            )?;
            match reply {
                ExchangeReply::Capacity => {
                    tokio::time::sleep(backoff).await;
                    backoff = (backoff * 2).min(RETRY_MAX);
                }
                ExchangeReply::Complete(bytes) => {
                    return Ok(bytes);
                }
                ExchangeReply::SessionLost => {
                    self.reliable.client.invalidate(peer, &session);
                    return Err(ReliableSessionLost.into());
                }
                ExchangeReply::ApplicationBusy => {
                    return Err(io::Error::new(
                        io::ErrorKind::WouldBlock,
                        "reliable RPC operation busy",
                    )
                    .into());
                }
                ExchangeReply::Rejected(message) => {
                    anyhow::bail!("reliable RPC rejected: {message}");
                }
                ExchangeReply::Retired | ExchangeReply::Indeterminate => {
                    anyhow::bail!("reliable RPC outcome is indeterminate or retired");
                }
            }
        }
    }

    async fn exchange(&self, peer: Principal, method: u16, body: &[u8]) -> Result<Vec<u8>> {
        let mut revision = self.subscribe();
        let mut pending = FuturesUnordered::new();
        let mut attempted = HashSet::new();
        let mut hedge = Instant::now();
        let mut backoff = RETRY_MIN;
        let mut lost = None;
        loop {
            ensure!(
                self.authorized(peer.0, peer.1),
                "reliable RPC peer authorization revoked"
            );
            let mut links = self.links_to(peer.0, peer.1);
            links.sort_unstable_by_key(|link| {
                let info = link.info();
                (info.round_trip.unwrap_or(Duration::MAX), info.connection)
            });
            attempted.retain(|connection| {
                links
                    .iter()
                    .any(|link| link.info().connection == *connection)
            });
            let candidate = links
                .iter()
                .find(|link| !attempted.contains(&link.info().connection));
            if let Some(link) = candidate
                && pending.len() < MAX_HEDGES
                && (pending.is_empty() || Instant::now() >= hedge)
            {
                let info = link.info();
                attempted.insert(info.connection);
                let link = Arc::clone(link);
                let payload = body.to_vec();
                pending.push(Box::pin(async move {
                    if method == INVOKE {
                        link.call(method, payload).await
                    } else {
                        link.call_control(method, payload).await
                    }
                }));
                // A healthy low-latency path completes before any hedge.
                // A stalled path cannot hold the other paths hostage.
                let rtt = info
                    .round_trip
                    .unwrap_or(sccache_timing::timeouts().peer_probe() / 3);
                hedge = Instant::now()
                    + (rtt * 3).clamp(
                        RETRY_MIN,
                        sccache_timing::timeouts().peer_probe().max(RETRY_MIN),
                    );
                continue;
            }
            let can_hedge = candidate.is_some() && pending.len() < MAX_HEDGES;
            let exhausted = pending.is_empty() && candidate.is_none();
            if exhausted && let Some(reply) = lost.take() {
                return Ok(reply);
            }
            tokio::select! {
                Some(result) = pending.next(), if !pending.is_empty() => match result {
                    Ok(reply) => {
                        // A different receiver incarnation may have accepted
                        // another path under the same peer identity. Prefer a
                        // surviving session; never replay in a new session.
                        if matches!(method, INVOKE | INVOKE_CONTROL) && matches!(decode::<ExchangeReply>(&reply), Ok(ExchangeReply::SessionLost)) {
                            lost = Some(reply);
                            hedge = Instant::now();
                        } else {
                            return Ok(reply);
                        }
                    }
                    Err(error) if transient(&error) => hedge = Instant::now(),
                    Err(error) => return Err(error),
                },
                changed = revision.changed() => { changed?; },
                () = tokio::time::sleep_until(hedge), if can_hedge => {},
                () = tokio::time::sleep(backoff), if exhausted && !links.is_empty() => {
                    attempted.clear();
                    backoff = (backoff * 2).min(RETRY_MAX);
                }
            }
        }
    }
}
