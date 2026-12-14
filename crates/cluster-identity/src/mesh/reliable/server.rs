use super::{
    ExchangeReply, Invoke, MAX_SESSIONS, Nonce, PreparedReply, Retirement, Rollback, Sequence,
    Session, WINDOW, encode, idle_lifetime, nonce,
};
use crate::{
    PeerId, Role,
    mesh::{Lane, Mesh, RemotePeer, Service},
};
use anyhow::{Result, ensure};
use std::{
    collections::{BTreeMap, HashMap},
    io,
    sync::{Arc, Mutex, PoisonError},
};
use tokio::{sync::watch, time::Instant};
use tokio_util::sync::CancellationToken;

const MAX_EXCHANGES: usize = 4096;
const MAX_BYTES: usize = 128 * 1024 * 1024;
const CONTROL_BYTES: usize = 32 * 1024 * 1024;
type Principal = (PeerId, Role, Lane, Nonce);

#[derive(Clone)]
struct Outcome {
    reply: watch::Receiver<Option<Arc<ExchangeReply>>>,
    // A concurrent physical waiter can outlive replay-cache retirement.
    // Charge its reply until the waiter finishes serializing it.
    _budget: Arc<Budget>,
}

// Replay admission is non-blocking: reserve both resources atomically,
// without a queue or a transient partial reservation.
struct Quota {
    limit: Usage,
    used: Mutex<Usage>,
}

#[derive(Clone, Copy, Default)]
struct Usage {
    slots: usize,
    bytes: usize,
}

impl Quota {
    fn new(slots: usize, bytes: usize) -> Self {
        Self {
            limit: Usage { slots, bytes },
            used: Mutex::default(),
        }
    }

    fn reserve(self: &Arc<Self>, slots: usize, bytes: usize) -> Option<Budget> {
        let mut used = self.used.lock().unwrap_or_else(PoisonError::into_inner);
        if slots > self.limit.slots - used.slots || bytes > self.limit.bytes - used.bytes {
            return None;
        }
        used.slots += slots;
        used.bytes += bytes;
        drop(used);
        Some(Budget {
            quota: Arc::clone(self),
            charge: Usage { slots, bytes },
        })
    }
}

/// A retained outcome owns its entire charge, including while physical
/// reply waiters are still serializing the result after retirement.
struct Budget {
    quota: Arc<Quota>,
    charge: Usage,
}

impl Drop for Budget {
    fn drop(&mut self) {
        let mut used = self
            .quota
            .used
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        used.slots -= self.charge.slots;
        used.bytes -= self.charge.bytes;
    }
}

#[derive(Default)]
enum OwnershipState {
    #[default]
    Pending,
    Prepared(Option<Rollback>),
    Finalized,
}

#[derive(Default)]
struct Ownership(Mutex<OwnershipState>);

impl Ownership {
    fn prepare(&self, rollback: Option<Rollback>) {
        let mut state = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        if matches!(*state, OwnershipState::Pending) {
            *state = OwnershipState::Prepared(rollback);
        } else {
            // Cancellation won the race with completion.
            drop(state);
            drop(rollback);
        }
    }

    fn finalize(&self, accepted: bool) {
        let previous = {
            let mut state = self.0.lock().unwrap_or_else(PoisonError::into_inner);
            std::mem::replace(&mut *state, OwnershipState::Finalized)
        };
        if let OwnershipState::Prepared(Some(rollback)) = previous
            && accepted
        {
            rollback.accept();
        }
    }
}

struct Live {
    lane: Lane,
    method: u16,
    digest: [u8; 32],
    outcome: Outcome,
    cancel: CancellationToken,
    ownership: Arc<Ownership>,
}

enum Entry {
    Live(Live),
    Retired,
}

impl Drop for Entry {
    fn drop(&mut self) {
        if let Self::Live(live) = self {
            live.cancel.cancel();
            live.ownership.finalize(false);
        }
    }
}

struct Window {
    touched: Instant,
    expired: bool,
    floor: u64,
    entries: BTreeMap<u64, Entry>,
}

impl Window {
    const fn new(now: Instant) -> Self {
        Self {
            touched: now,
            expired: false,
            floor: 0,
            entries: BTreeMap::new(),
        }
    }

    // Once expired, a receiver can never be revived by another lookup.
    fn expire_if_idle(&mut self, now: Instant) -> bool {
        if self.expired || now.saturating_duration_since(self.touched) >= idle_lifetime() {
            self.expired = true;
            self.entries.clear();
        }
        self.expired
    }

    const fn accepts(&self, sequence: Sequence) -> bool {
        sequence.number >= self.floor && sequence.number - self.floor < WINDOW
    }

    fn retire(&mut self, retirement: &Retirement) -> bool {
        if retirement.floor > self.floor || !retirement.valid() {
            return false;
        }
        // Validate the entire packet before applying any final disposition.
        if retirement
            .numbers()
            .any(|(number, _)| number >= self.floor && number - self.floor >= WINDOW)
        {
            return false;
        }
        for (number, accepted) in retirement.numbers() {
            if number < self.floor {
                continue;
            }
            if let Some(Entry::Live(live)) = self.entries.get(&number) {
                live.ownership.finalize(accepted);
            }
            self.entries.insert(number, Entry::Retired);
        }
        while matches!(self.entries.get(&self.floor), Some(Entry::Retired)) {
            self.entries.remove(&self.floor);
            let Some(next) = self.floor.checked_add(1) else {
                break;
            };
            self.floor = next;
        }
        true
    }
}

struct ReceiverSession {
    token: Nonce,
    window: Mutex<Window>,
}

impl ReceiverSession {
    fn expire_if_idle(&self, now: Instant) -> bool {
        let mut window = self.window.lock().unwrap_or_else(PoisonError::into_inner);
        let expired = window.expire_if_idle(now);
        drop(window);
        expired
    }

    fn touch(&self, now: Instant) -> bool {
        let mut window = self.window.lock().unwrap_or_else(PoisonError::into_inner);
        if window.expire_if_idle(now) {
            return false;
        }
        window.touched = now;
        true
    }
}

pub(super) struct Server {
    sessions: Mutex<HashMap<Principal, Arc<ReceiverSession>>>,
    ordinary: Arc<Quota>,
    control: Arc<Quota>,
}

impl Default for Server {
    fn default() -> Self {
        Self {
            sessions: Mutex::default(),
            ordinary: Arc::new(Quota::new(MAX_EXCHANGES, MAX_BYTES)),
            control: Arc::new(Quota::new(MAX_EXCHANGES, CONTROL_BYTES)),
        }
    }
}

fn busy() -> io::Error {
    io::Error::new(
        io::ErrorKind::WouldBlock,
        "reliable RPC receiver capacity exhausted",
    )
}

impl Server {
    pub(super) fn open(
        &self,
        mesh: &Arc<Mesh>,
        peer: RemotePeer,
        client: Nonce,
        lane: Lane,
    ) -> Result<Session> {
        let now = Instant::now();
        let mut sessions = self.sessions.lock().unwrap_or_else(PoisonError::into_inner);
        sessions.retain(|_, session| !session.expire_if_idle(now));
        let key = (peer.id, peer.role, lane, client);
        if let Some(session) = sessions.get(&key) {
            ensure!(
                session.touch(now),
                "reliable RPC session expired while opening"
            );
            let receiver = session.token;
            drop(sessions);
            return Ok(Session {
                lane,
                client,
                receiver,
            });
        }
        ensure!(
            sessions.keys().filter(|key| key.2 == lane).count() < MAX_SESSIONS,
            busy()
        );
        let receiver = nonce()?;
        let session = Arc::new(ReceiverSession {
            token: receiver,
            window: Mutex::new(Window::new(now)),
        });
        sessions.insert(key, Arc::clone(&session));
        drop(sessions);
        let owner = Arc::downgrade(mesh);
        let session = Arc::downgrade(&session);
        tokio::spawn(async move {
            loop {
                let Some(current) = session.upgrade() else {
                    break;
                };
                let deadline = {
                    let window = current
                        .window
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner);
                    window.touched + idle_lifetime()
                };
                drop(current);
                tokio::time::sleep_until(deadline).await;
                let Some(mesh) = owner.upgrade() else {
                    break;
                };
                if mesh.reliable.server.expire(key, receiver) {
                    break;
                }
            }
        });
        Ok(Session {
            lane,
            client,
            receiver,
        })
    }

    fn expire(&self, key: Principal, token: Nonce) -> bool {
        let mut sessions = self.sessions.lock().unwrap_or_else(PoisonError::into_inner);
        let Some(current) = sessions.get(&key) else {
            return true;
        };
        if current.token != token {
            return true;
        }
        if !current.expire_if_idle(Instant::now()) {
            return false;
        }
        let expired = sessions.remove(&key);
        drop(sessions);
        drop(expired);
        true
    }

    fn lookup(&self, peer: RemotePeer, session: Session) -> Option<Arc<ReceiverSession>> {
        let now = Instant::now();
        let mut sessions = self.sessions.lock().unwrap_or_else(PoisonError::into_inner);
        let key = (peer.id, peer.role, session.lane, session.client);
        let current = sessions.get(&key)?;
        if current.token != session.receiver {
            return None;
        }
        if !current.touch(now) {
            let expired = sessions.remove(&key);
            drop(sessions);
            drop(expired);
            return None;
        }
        let result = Arc::clone(current);
        drop(sessions);
        Some(result)
    }

    fn reserve(&self, lane: Lane, request: usize, reply: usize) -> Option<Arc<Budget>> {
        let bytes = request.checked_add(reply)?.checked_add(1024)?;
        let quota = match lane {
            Lane::Ordinary => &self.ordinary,
            Lane::Control => &self.control,
        };
        quota.reserve(1, bytes).map(Arc::new)
    }

    pub(super) fn retire(&self, peer: RemotePeer, retirement: &Retirement) -> ExchangeReply {
        let Some(session) = self.lookup(peer, retirement.session) else {
            return ExchangeReply::SessionLost;
        };
        let mut window = session
            .window
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if window.expired {
            return ExchangeReply::SessionLost;
        }
        let applied = window.retire(retirement);
        drop(window);
        if applied {
            ExchangeReply::Complete(Vec::new())
        } else {
            ExchangeReply::Rejected("invalid reliable RPC retirement".into())
        }
    }

    pub(super) async fn invoke(
        &self,
        mesh: &Arc<Mesh>,
        peer: RemotePeer,
        request: Invoke,
        lane: Lane,
    ) -> Result<Vec<u8>> {
        if request.sequence.session.lane != lane {
            return encode(&ExchangeReply::Rejected(
                "wrong reliable RPC session lane".into(),
            ));
        }
        let Some(session) = self.lookup(peer, request.sequence.session) else {
            return encode(&ExchangeReply::SessionLost);
        };
        let outcome = match self.claim(mesh, peer, &session, request, lane) {
            Ok(outcome) => outcome,
            Err(reply) => return encode(&reply),
        };
        drop(session);
        wait(outcome).await
    }

    fn claim(
        &self,
        mesh: &Arc<Mesh>,
        peer: RemotePeer,
        session: &ReceiverSession,
        request: Invoke,
        lane: Lane,
    ) -> std::result::Result<Outcome, ExchangeReply> {
        let digest = btls::sha::sha256(&request.body);
        let mut window = session
            .window
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let number = request.sequence.number;
        if window.expired {
            return Err(ExchangeReply::SessionLost);
        }
        if !window.accepts(request.sequence) {
            return Err(ExchangeReply::Retired);
        }
        if let Some(entry) = window.entries.get(&number) {
            return match entry {
                Entry::Live(live)
                    if live.lane == lane
                        && live.method == request.method
                        && live.digest == digest =>
                {
                    Ok(live.outcome.clone())
                }
                Entry::Live(_) => Err(ExchangeReply::Rejected(
                    "conflicting logical RPC identity".into(),
                )),
                Entry::Retired => Err(ExchangeReply::Retired),
            };
        }
        let Some(service) = mesh.handler(request.method, true) else {
            window.entries.insert(number, Entry::Retired);
            return Err(ExchangeReply::Rejected(
                "unknown reliable RPC method".into(),
            ));
        };
        let Some(policy) = service.reliable else {
            window.entries.insert(number, Entry::Retired);
            return Err(ExchangeReply::Rejected(
                "method is not a reliable RPC".into(),
            ));
        };
        if service.lane != lane {
            return Err(ExchangeReply::Rejected("wrong reliable RPC lane".into()));
        }
        if request.body.len() > policy.max_request {
            window.entries.insert(number, Entry::Retired);
            return Err(ExchangeReply::Rejected(
                "reliable RPC request exceeds limit".into(),
            ));
        }
        let Some(budget) = self.reserve(lane, request.body.len(), policy.max_reply) else {
            return Err(ExchangeReply::Capacity);
        };
        let (send, reply) = watch::channel(None);
        let outcome = Outcome {
            reply,
            _budget: Arc::clone(&budget),
        };
        let cancel = CancellationToken::new();
        let ownership = Arc::new(Ownership::default());
        window.entries.insert(
            number,
            Entry::Live(Live {
                lane,
                method: request.method,
                digest,
                outcome: outcome.clone(),
                cancel: cancel.clone(),
                ownership: Arc::clone(&ownership),
            }),
        );
        drop(window);
        // No await between publishing the claim and spawning its unique
        // execution. Dropping the physical RPC waiter cannot cancel it.
        let owner = Arc::downgrade(mesh);
        let mut authorization = mesh.subscribe();
        tokio::spawn(async move {
            let revoked = async {
                loop {
                    if owner
                        .upgrade()
                        .is_none_or(|mesh| !mesh.authorized(peer.id, peer.role))
                    {
                        break;
                    }
                    if authorization.changed().await.is_err() {
                        break;
                    }
                }
            };
            let reply = tokio::select! {
                biased;
                () = cancel.cancelled() => ExchangeReply::Retired,
                () = revoked => ExchangeReply::Rejected("reliable RPC authorization revoked".into()),
                result = tokio::time::timeout(policy.timeout, execute(service, peer, request.body, &ownership)) => {
                    result.unwrap_or(ExchangeReply::Indeterminate)
                }
            };
            send.send_replace(Some(Arc::new(reply)));
            drop(budget);
        });
        Ok(outcome)
    }
}

async fn execute(
    service: Service,
    peer: RemotePeer,
    body: Vec<u8>,
    ownership: &Ownership,
) -> ExchangeReply {
    let Some(policy) = service.reliable else {
        return ExchangeReply::Rejected("method is not a reliable RPC".into());
    };
    match (service.handler)(peer, None, body).await {
        Ok(PreparedReply { body, rollback }) if body.len() <= policy.max_reply => {
            ownership.prepare(rollback);
            ExchangeReply::Complete(body)
        }
        Ok(_) => ExchangeReply::Rejected("reliable RPC reply exceeds limit".into()),
        Err(error)
            if error
                .downcast_ref::<io::Error>()
                .is_some_and(|error| error.kind() == io::ErrorKind::WouldBlock) =>
        {
            ExchangeReply::ApplicationBusy
        }
        Err(error) => {
            let mut message = format!("{error:#}");
            message.truncate(message.floor_char_boundary(2048));
            ExchangeReply::Rejected(message)
        }
    }
}

async fn wait(mut outcome: Outcome) -> Result<Vec<u8>> {
    loop {
        let current = outcome.reply.borrow_and_update().clone();
        if let Some(reply) = current {
            return encode(reply.as_ref());
        }
        if outcome.reply.changed().await.is_err() {
            // A panicked or stopped executor never grants a second execution.
            return encode(&ExchangeReply::Indeterminate);
        }
    }
}

#[cfg(test)]
mod tests;
