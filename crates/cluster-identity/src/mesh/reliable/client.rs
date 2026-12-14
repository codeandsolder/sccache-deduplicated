use super::{
    ExchangeReply, INVOKE, INVOKE_CONTROL, Invoke, MAX_CONTROL_PAYLOAD, MAX_PAYLOAD, MAX_SESSIONS,
    Nonce, OPEN, RETIRE, ReliableSessionLost, Retirement, Sequence, Session, WINDOW, decode,
    encode, idle_lifetime, nonce,
};
use crate::{
    PeerId, Role,
    mesh::{Lane, Mesh},
};
use anyhow::{Context, Result, ensure};
use futures::{
    StreamExt as _,
    future::{AbortHandle, Abortable},
    stream::FuturesUnordered,
};
use std::{
    collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque},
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
type Receiver = (Principal, Nonce);
type ConnectivityOwner = Arc<dyn Send + Sync>;

#[derive(Debug)]
struct ReceiverReplacedBeforeDispatch;

impl std::fmt::Display for ReceiverReplacedBeforeDispatch {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("reliable RPC receiver changed before dispatch")
    }
}

impl std::error::Error for ReceiverReplacedBeforeDispatch {}

fn receiver_lost(error: &anyhow::Error) -> bool {
    error.is::<ReliableSessionLost>() || error.is::<ReceiverReplacedBeforeDispatch>()
}

struct Disposition {
    accepted: bool,
    // Preserve the caller's actual path-maintenance lifetime after the
    // foreground exchange returns or is cancelled. Different callers can
    // own different path maintainers for this authenticated principal.
    _connectivity: Option<ConnectivityOwner>,
}

struct SendWindow {
    next: u64,
    active: BTreeSet<u64>,
    users: usize,
    touched: Instant,
    released: BTreeMap<u64, Disposition>,
    floor: u64,
    invalid: bool,
}

impl SendWindow {
    fn advance(&mut self) {
        self.floor = self.active.first().copied().unwrap_or(self.next).min(
            self.released
                .first_key_value()
                .map_or(self.next, |(&number, _)| number),
        );
    }

    fn invalidate(&mut self) -> BTreeMap<u64, Disposition> {
        self.invalid = true;
        std::mem::take(&mut self.released)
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
                users: 0,
                touched: Instant::now(),
                released: BTreeMap::new(),
                floor: 0,
                invalid: false,
            }),
            changes: watch::Sender::default(),
            retirement: Mutex::default(),
        })
    }

    // Idle retirement and acquiring a session for a new call must be
    // serialized. In particular OPEN and waiting for window capacity are
    // already users even though they have not allocated a sequence yet.
    fn keep_alive(window: &SendWindow) -> bool {
        !window.invalid
            && (window.users != 0
                || !window.active.is_empty()
                || window.touched.elapsed() < idle_lifetime() / 2)
    }

    fn expire_idle(&self) -> Option<BTreeMap<u64, Disposition>> {
        let mut window = self.window.lock().unwrap_or_else(PoisonError::into_inner);
        (!Self::keep_alive(&window)).then(|| window.invalidate())
    }

    fn alive(&self) -> bool {
        self.expire_idle().is_none()
    }

    fn acquire(self: &Arc<Self>) -> std::result::Result<SessionUse, BTreeMap<u64, Disposition>> {
        let mut window = self.window.lock().unwrap_or_else(PoisonError::into_inner);
        if !Self::keep_alive(&window) {
            return Err(window.invalidate());
        }
        window.users += 1;
        drop(window);
        Ok(SessionUse(Arc::clone(self)))
    }

    fn allocate(&self) -> Result<Option<u64>> {
        let mut window = self.window.lock().unwrap_or_else(PoisonError::into_inner);
        ensure!(!window.invalid, ReliableSessionLost);
        if window.next - window.floor >= WINDOW {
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

    fn release(&self, number: u64, accepted: bool, mut connectivity: Option<ConnectivityOwner>) {
        let mut window = self.window.lock().unwrap_or_else(PoisonError::into_inner);
        if window.active.remove(&number) && !window.invalid {
            window.released.insert(
                number,
                Disposition {
                    accepted,
                    _connectivity: connectivity.take(),
                },
            );
        }
        window.touched = Instant::now();
        drop(window);
        drop(connectivity);
        self.changes.send_replace(());
    }

    fn retirement_batch(&self, receiver: Session) -> Option<Retirement> {
        let window = self.window.lock().unwrap_or_else(PoisonError::into_inner);
        if window.invalid || window.released.is_empty() {
            return None;
        }
        let mut batch = Retirement {
            session: receiver,
            floor: window.floor,
            accepted: [0; 4],
            cancelled: [0; 4],
        };
        for (&number, disposition) in &window.released {
            let offset = number - window.floor;
            let word = usize::try_from(offset / 64).ok()?;
            let bitmap = if disposition.accepted {
                &mut batch.accepted
            } else {
                &mut batch.cancelled
            };
            bitmap[word] |= 1 << (offset % 64);
        }
        drop(window);
        Some(batch)
    }

    fn acknowledged(&self, batch: &Retirement) {
        let mut window = self.window.lock().unwrap_or_else(PoisonError::into_inner);
        let retired = batch
            .numbers()
            .filter_map(|(number, _)| window.released.remove(&number))
            .collect::<Vec<_>>();
        window.advance();
        drop(window);
        // Path owners may own tasks or other application resources.
        // Never destroy them under the send-window lock.
        drop(retired);
        self.changes.send_replace(());
    }

    fn invalidate(&self) {
        let mut window = self.window.lock().unwrap_or_else(PoisonError::into_inner);
        let released = window.invalidate();
        drop(window);
        drop(released);
        self.changes.send_replace(());
    }

    fn start_retirement(self: &Arc<Self>, mesh: &Arc<Mesh>, peer: Receiver, receiver: Session) {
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

    async fn reserve(
        self: &Arc<Self>,
        receiver: Session,
        connectivity: Option<ConnectivityOwner>,
    ) -> Result<Call> {
        let mut changes = self.changes.subscribe();
        loop {
            if let Some(number) = self.allocate()? {
                return Ok(Call {
                    session: Arc::clone(self),
                    receiver,
                    number,
                    accepted: false,
                    connectivity,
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
    peer: Receiver,
    receiver: Session,
    mut changes: watch::Receiver<()>,
) {
    loop {
        let Some(current) = session.upgrade() else {
            break;
        };
        if !current.alive() {
            break;
        }
        let batch = current.retirement_batch(receiver);
        drop(current);
        if let Some(batch) = batch {
            let Some(mesh) = owner.upgrade() else {
                break;
            };
            let Ok(body) = encode(&batch) else {
                if let Some(current) = session.upgrade() {
                    current.invalidate();
                }
                break;
            };
            let result = tokio::time::timeout(
                sccache_timing::timeouts().cluster_control(),
                mesh.exchange(peer, RETIRE, &body),
            )
            .await;
            drop(mesh);
            match result {
                Ok(Ok(reply)) => match decode::<ExchangeReply>(&reply) {
                    Ok(ExchangeReply::Complete(_)) => {
                        if let Some(current) = session.upgrade() {
                            current.acknowledged(&batch);
                        }
                    }
                    Ok(ExchangeReply::SessionLost) => {
                        if let Some(current) = session.upgrade() {
                            current.invalidate();
                        }
                        break;
                    }
                    _ => tokio::time::sleep(RETRY_MAX).await,
                },
                Ok(Err(error)) if receiver_lost(&error) => {
                    if let Some(current) = session.upgrade() {
                        current.invalidate();
                    }
                    break;
                }
                _ => tokio::time::sleep(RETRY_MAX).await,
            }
        } else if changes.changed().await.is_err() {
            break;
        }
    }
}

struct SessionUse(Arc<SenderSession>);

impl Drop for SessionUse {
    fn drop(&mut self) {
        let mut window = self.0.window.lock().unwrap_or_else(PoisonError::into_inner);
        window.users -= 1;
        window.touched = Instant::now();
    }
}

struct Call {
    session: Arc<SenderSession>,
    receiver: Session,
    number: u64,
    accepted: bool,
    connectivity: Option<ConnectivityOwner>,
}

impl Call {
    const fn sequence(&self) -> Sequence {
        Sequence {
            session: self.receiver,
            number: self.number,
        }
    }
}

impl Drop for Call {
    fn drop(&mut self) {
        // Both normal acknowledgement and logical cancellation retire the
        // exact exchange. A shared event-driven worker batches these notices.
        self.session
            .release(self.number, self.accepted, self.connectivity.take());
    }
}

#[derive(Default)]
pub(super) struct Client {
    sessions: Mutex<HashMap<(Receiver, Lane), Arc<SenderSession>>>,
}

impl Client {
    fn session(&self, peer: Receiver, lane: Lane) -> Result<SessionUse> {
        // Retiring a sender can release application-owned connectivity.
        // Destroy those owners only after releasing the session-map lock.
        let mut retired = Vec::new();
        let mut sessions = self.sessions.lock().unwrap_or_else(PoisonError::into_inner);
        sessions.retain(|_, session| {
            session.expire_idle().is_none_or(|released| {
                retired.push(released);
                false
            })
        });
        if let Some(session) = sessions.get(&(peer, lane)) {
            match session.acquire() {
                Ok(acquired) => {
                    drop(sessions);
                    drop(retired);
                    return Ok(acquired);
                }
                Err(released) => retired.push(released),
            }
        }
        sessions.remove(&(peer, lane));
        ensure!(
            sessions.keys().filter(|key| key.1 == lane).count() < MAX_SESSIONS,
            "reliable RPC sender session capacity exhausted"
        );
        let session = Arc::new(SenderSession::new()?);
        let acquired = session
            .acquire()
            .ok()
            .context("new reliable RPC session expired")?;
        sessions.insert((peer, lane), session);
        drop(sessions);
        drop(retired);
        Ok(acquired)
    }

    fn invalidate(&self, peer: Receiver, lane: Lane, session: &Arc<SenderSession>) {
        session.invalidate();
        let mut sessions = self.sessions.lock().unwrap_or_else(PoisonError::into_inner);
        if sessions
            .get(&(peer, lane))
            .is_some_and(|current| Arc::ptr_eq(current, session))
        {
            sessions.remove(&(peer, lane));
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
    /// An optional connectivity owner keeps caller-provided path maintenance
    /// alive until retirement is confirmed or the sender session expires.
    /// Use None when path maintenance is independently process-owned.
    ///
    /// # Errors
    /// The caller's budget expired, the receiver lost the session, or the
    /// operation was rejected. An indeterminate outcome is never retried as
    /// a new logical operation.
    pub async fn call_reliable(
        self: &Arc<Self>,
        peer: (PeerId, Role),
        lane: Lane,
        method: u16,
        body: Vec<u8>,
        timeout: Duration,
        connectivity: Option<Arc<dyn Send + Sync>>,
    ) -> Result<Vec<u8>> {
        let limit = match lane {
            Lane::Control => MAX_CONTROL_PAYLOAD,
            Lane::Ordinary => MAX_PAYLOAD,
        };
        ensure!(
            !super::reserved(method) && body.len() <= limit,
            "invalid reliable RPC request"
        );
        tokio::time::timeout(
            timeout,
            Box::pin(self.logical_call(peer, lane, method, body, connectivity)),
        )
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "reliable RPC deadline expired"))?
    }

    async fn logical_call(
        self: &Arc<Self>,
        peer: Principal,
        lane: Lane,
        method: u16,
        body: Vec<u8>,
        connectivity: Option<ConnectivityOwner>,
    ) -> Result<Vec<u8>> {
        // Select the live receiver before allocating a logical sequence.
        // A new call after a process restart must not inherit the previous
        // process's replay window; an already issued call must never migrate.
        loop {
            let scope = (peer, self.receiver_incarnation(peer).await?);
            match self
                .invoke_fresh(scope, lane, method, &body, connectivity.clone())
                .await
            {
                Err(error) if error.is::<ReceiverReplacedBeforeDispatch>() => {}
                result => return result,
            }
        }
    }

    async fn invoke_fresh(
        self: &Arc<Self>,
        receiver_scope: Receiver,
        lane: Lane,
        method: u16,
        body: &[u8],
        connectivity: Option<ConnectivityOwner>,
    ) -> Result<Vec<u8>> {
        let transport_method = match lane {
            Lane::Control => INVOKE_CONTROL,
            Lane::Ordinary => INVOKE,
        };
        let usage = self.reliable.client.session(receiver_scope, lane)?;
        let session = &usage.0;
        let receiver = *session
            .receiver
            .get_or_try_init(|| async {
                let reply = self
                    .exchange(receiver_scope, OPEN, &encode(&(session.client, lane))?)
                    .await?;
                let receiver: Session = decode(&reply)?;
                ensure!(
                    receiver.client == session.client && receiver.lane == lane,
                    "reliable RPC session response mismatch"
                );
                Ok::<_, anyhow::Error>(receiver)
            })
            .await
            .map_err(|error| {
                if receiver_lost(&error) {
                    self.reliable
                        .client
                        .invalidate(receiver_scope, lane, session);
                    ReceiverReplacedBeforeDispatch.into()
                } else {
                    error
                }
            })?;
        session.start_retirement(self, receiver_scope, receiver);
        let mut call = session
            .reserve(receiver, connectivity)
            .await
            .map_err(|error| {
                if receiver_lost(&error) {
                    ReceiverReplacedBeforeDispatch.into()
                } else {
                    error
                }
            })?;
        let request = encode(&Invoke {
            sequence: call.sequence(),
            method,
            body: body.to_vec(),
        })?;
        let mut backoff = RETRY_MIN;
        let mut issued = false;
        loop {
            let response = self
                .exchange(receiver_scope, transport_method, &request)
                .await;
            let response = match response {
                Err(error) if receiver_lost(&error) => {
                    self.reliable
                        .client
                        .invalidate(receiver_scope, lane, session);
                    if !issued && error.is::<ReceiverReplacedBeforeDispatch>() {
                        return Err(error);
                    }
                    return Err(ReliableSessionLost.into());
                }
                result => result?,
            };
            issued = true;
            let reply: ExchangeReply = decode(&response)?;
            match reply {
                ExchangeReply::Capacity => {
                    tokio::time::sleep(backoff).await;
                    backoff = (backoff * 2).min(RETRY_MAX);
                }
                ExchangeReply::Complete(bytes) => {
                    call.accepted = true;
                    return Ok(bytes);
                }
                ExchangeReply::SessionLost => {
                    self.reliable
                        .client
                        .invalidate(receiver_scope, lane, session);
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

    async fn receiver_incarnation(&self, peer: Principal) -> Result<Nonce> {
        let mut revision = self.subscribe();
        loop {
            ensure!(
                self.authorized(peer.0, peer.1),
                "reliable RPC peer authorization revoked"
            );
            if let Some(link) = self.best_link(peer.0, peer.1) {
                return Ok(link.incarnation);
            }
            revision.changed().await?;
        }
    }

    fn receiver_links(
        &self,
        (peer, incarnation): Receiver,
        no_pending: bool,
        dispatched: bool,
    ) -> Result<Vec<Arc<super::super::Link>>> {
        let mut links = self.links_to(peer.0, peer.1);
        let replaced = links.iter().any(|link| link.incarnation != incarnation);
        links.retain(|link| link.incarnation == incarnation);
        // Do not discard an already pending reply from the original
        // receiver, but never transmit its operation to a replacement.
        if replaced && links.is_empty() && no_pending {
            return Err(if dispatched {
                ReliableSessionLost.into()
            } else {
                ReceiverReplacedBeforeDispatch.into()
            });
        }
        Ok(links)
    }

    async fn exchange(&self, receiver: Receiver, method: u16, body: &[u8]) -> Result<Vec<u8>> {
        let (peer, _) = receiver;
        let mut revision = self.subscribe();
        let mut pending = FuturesUnordered::new();
        let mut active: VecDeque<(Nonce, AbortHandle)> = VecDeque::new();
        let mut attempted = HashSet::new();
        let mut hedge = Instant::now();
        let mut backoff = RETRY_MIN;
        let mut lost = None;
        let mut dispatched = false;
        loop {
            ensure!(
                self.authorized(peer.0, peer.1),
                "reliable RPC peer authorization revoked"
            );
            let mut links = self.receiver_links(receiver, pending.is_empty(), dispatched)?;
            // Heartbeats update RTT concurrently. Capture each ranking key
            // once; reevaluating it during a comparison violates total order.
            links.sort_by_cached_key(|link| {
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
            let due = pending.is_empty() || Instant::now() >= hedge;
            // Keep the number of copies bounded, not the number of paths
            // that can ever be attempted. A full window of stalled physical
            // waiters must not prevent a later live interface from being used.
            if candidate.is_some()
                && due
                && pending.len() == MAX_HEDGES
                && active.len() == pending.len()
                && let Some((_, oldest)) = active.pop_front()
            {
                oldest.abort();
            }
            if let Some(link) = candidate
                && pending.len() < MAX_HEDGES
                && due
            {
                let info = link.info();
                attempted.insert(info.connection);
                let link = Arc::clone(link);
                let payload = body.to_vec();
                let (abort, registration) = AbortHandle::new_pair();
                active.push_back((info.connection, abort));
                // Conservatively treat a queued physical attempt as issued:
                // the receiver may have accepted it even if the reply is lost.
                dispatched = true;
                pending.push(Box::pin(async move {
                    let result = Abortable::new(
                        async move {
                            if method == INVOKE {
                                link.call(method, payload).await
                            } else {
                                link.call_control(method, payload).await
                            }
                        },
                        registration,
                    )
                    .await;
                    (info.connection, result)
                }));
                // A healthy low-latency path completes before any hedge.
                // A stalled path cannot hold the other paths hostage.
                let rtt = info
                    .round_trip
                    .unwrap_or_else(|| sccache_timing::timeouts().peer_probe() / 3);
                hedge = Instant::now()
                    + (rtt * 3).clamp(
                        RETRY_MIN,
                        sccache_timing::timeouts().peer_probe().max(RETRY_MIN),
                    );
                continue;
            }
            let can_hedge = candidate.is_some() && active.len() == pending.len();
            let exhausted = pending.is_empty() && candidate.is_none();
            if exhausted && let Some(reply) = lost.take() {
                return Ok(reply);
            }
            tokio::select! {
                Some((connection, result)) = pending.next(), if !pending.is_empty() => {
                    active.retain(|(id, _)| *id != connection);
                    match result {
                    Ok(Ok(reply)) => {
                        // A different receiver incarnation may have accepted
                        // another path under the same peer identity. Prefer a
                        // surviving session; never replay in a new session.
                        if matches!(method, INVOKE | INVOKE_CONTROL | RETIRE) && matches!(decode::<ExchangeReply>(&reply), Ok(ExchangeReply::SessionLost)) {
                            lost = Some(reply);
                            hedge = Instant::now();
                        } else {
                            return Ok(reply);
                        }
                    }
                    Ok(Err(error)) if transient(&error) => hedge = Instant::now(),
                    Ok(Err(error)) => return Err(error),
                    Err(_) => {},
                    }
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

#[cfg(test)]
mod tests;
