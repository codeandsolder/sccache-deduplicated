//! Advisory, directional HTTP-body transfer measurements and shared-resource
//! predictions. Logical CAS bytes and encoded transport bytes are not equivalent.

use std::{
    collections::{BTreeMap, BTreeSet},
    io::{self, Read},
    sync::{
        Arc, Mutex, PoisonError,
        atomic::{AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};

#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, serde::Serialize, serde::Deserialize,
)]
pub enum Peer {
    Node(crate::PeerId),
    Upstream,
    Other,
    NodePath(crate::PeerId, NetworkPath),
    UpstreamPath(NetworkPath),
}

pub use sccache_peer_identity::NetworkPath;

impl Peer {
    /// Actual scheduler-local socket endpoints, when known.
    #[must_use = "capacity constraints require a concrete path"]
    pub const fn path(self) -> Option<NetworkPath> {
        match self {
            Self::NodePath(_, path) | Self::UpstreamPath(path) => Some(path),
            _ => None,
        }
    }

    /// The stable principal; path changes must not change job ownership.
    #[must_use = "principal identity groups the same member's outstanding demand"]
    pub const fn principal(self) -> Self {
        match self {
            Self::NodePath(id, _) => Self::Node(id),
            Self::UpstreamPath(_) => Self::Upstream,
            peer => peer,
        }
    }

    /// Attribute one observation to a concrete scheduler-relative route.
    #[must_use = "the route-specific peer keys capacity evidence"]
    pub const fn on_path(self, path: NetworkPath) -> Self {
        if !path.valid() {
            return self.principal();
        }
        match self.principal() {
            Self::Node(id) => Self::NodePath(id, path),
            Self::Upstream => Self::UpstreamPath(path),
            peer => peer,
        }
    }
}

#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, serde::Serialize, serde::Deserialize,
)]
pub enum Direction {
    Send,
    Receive,
}

const MAX_PEERS: usize = 512;
const MAX_GROUPS: usize = 64;
const MIN_RATE: u64 = 64 * 1024;
const MAX_RATE: u64 = 1_000_000_000_000;
const MAX_AGE: Duration = Duration::from_mins(30);

#[derive(Default)]
struct Activity {
    active: usize,
    idle_epoch: u64,
}

impl Activity {
    const fn start(&mut self) {
        self.active += 1;
    }

    const fn finish(&mut self) {
        self.active -= 1;
        if self.active == 0 {
            self.idle_epoch = self.idle_epoch.wrapping_add(1);
        }
    }
}

/// Byte counters and a coherent active-transfer epoch shared by peer and
/// endpoint estimators. Going idle invalidates continuity even if another
/// transfer starts before the next sample.
#[derive(Default)]
pub struct FlowCounters {
    activity: Mutex<Activity>,
    bytes: AtomicU64,
}

impl FlowCounters {
    /// Register a new active transfer.
    pub fn start(&self) {
        self.activity
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .start();
    }

    /// Record bytes consumed by an active transfer.
    pub fn bytes(&self, bytes: u64) {
        self.bytes.fetch_add(bytes, Ordering::Relaxed);
    }

    /// Release a registered transfer, including aborted transfers.
    pub fn finish(&self) {
        self.activity
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .finish();
    }

    fn snapshot(&self, activity: &Activity) -> FlowSample {
        FlowSample {
            bytes: self.bytes.load(Ordering::Relaxed),
            active: activity.active,
            idle_epoch: activity.idle_epoch,
        }
    }

    /// Number of currently registered transfers.
    #[must_use = "active flows describe current traffic"]
    pub fn active_count(&self) -> u64 {
        self.activity
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .active as u64
    }

    /// Snapshot the byte total and active-transfer epoch.
    #[must_use = "use the observation to measure a complete window"]
    pub fn sample(&self) -> FlowSample {
        self.snapshot(&self.activity.lock().unwrap_or_else(PoisonError::into_inner))
    }
}

/// One endpoint or peer observation, not a measured capacity by itself.
#[derive(Clone, Copy, Default)]
pub struct FlowSample {
    bytes: u64,
    active: usize,
    idle_epoch: u64,
}

/// Common measurement evidence; the callers decide expiry and forecast policy.
pub struct FlowWindow {
    pub bytes: u64,
    pub rate: u64,
    pub active: bool,
    pub sustained: bool,
}

impl FlowSample {
    /// Evaluate only uninterrupted active windows as sustained traffic.
    #[must_use = "use the measured traffic window"]
    pub fn window(self, previous: Self, elapsed: Duration) -> FlowWindow {
        let bytes = self.bytes.wrapping_sub(previous.bytes);
        let rate = u64::try_from(u128::from(bytes) * 1_000_000_000 / elapsed.as_nanos().max(1))
            .unwrap_or(MAX_RATE)
            .min(MAX_RATE);
        let active = self.active != 0 || previous.active != 0 || bytes != 0;
        let sustained = self.active != 0
            && previous.active != 0
            && self.idle_epoch == previous.idle_epoch
            && rate >= MIN_RATE;
        FlowWindow {
            bytes,
            rate,
            active,
            sustained,
        }
    }
}

#[derive(Default)]
struct Counters {
    flow: FlowCounters,
    remaining: AtomicU64,
    completed_wire: AtomicU64,
    completed_logical: AtomicU64,
}

#[derive(Clone, Copy, Default)]
struct Sample {
    flow: FlowSample,
    completed_wire: u64,
    completed_logical: u64,
}

impl Counters {
    fn sample(&self) -> Sample {
        let activity = self
            .flow
            .activity
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        Sample {
            flow: self.flow.snapshot(&activity),
            completed_wire: self.completed_wire.load(Ordering::Relaxed),
            completed_logical: self.completed_logical.load(Ordering::Relaxed),
        }
    }
}

/// A streaming body observation. Lifetime and active-flow counters are released
/// even when the transport aborts before the body has been consumed.
pub struct MeteredReader<R> {
    reader: R,
    transfer: TransferMeter,
}

/// An active body observation independent of its transport.
pub struct TransferMeter {
    counters: Arc<Counters>,
    logical_size: u64,
    exact_wire_size: Option<u64>,
    remaining: u64,
    read: u64,
    complete: bool,
    #[cfg(all(unix, feature = "mapping"))]
    trace: (Direction, &'static str, Option<crate::ContentId>),
}

impl TransferMeter {
    fn finish(&mut self) {
        if !self.complete {
            self.complete = true;
            #[cfg(all(unix, feature = "mapping"))]
            self.trace_observation();
            let _activity = self
                .counters
                .flow
                .activity
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            self.counters
                .completed_wire
                .fetch_add(self.read, Ordering::Relaxed);
            self.counters
                .completed_logical
                .fetch_add(self.logical_size, Ordering::Relaxed);
        }
    }
}

impl TransferMeter {
    /// Associate a CAS body with its immutable content identity for transfer traces.
    #[cfg(all(unix, feature = "mapping"))]
    #[must_use = "the tagged meter must be used for the body"]
    pub const fn with_blob(mut self, id: crate::ContentId) -> Self {
        self.trace.2 = Some(id);
        self
    }

    #[cfg(all(unix, feature = "mapping"))]
    fn trace_observation(&self) {
        if log::log_enabled!(target: "native_body_transfer", log::Level::Trace) {
            let (direction, role, blob) = self.trace;
            let identity = blob.map_or_else(
                || "-".to_owned(),
                |id| blake3::Hash::from_bytes(id.0).to_hex().to_string(),
            );
            log::trace!(target: "native_body_transfer",
                "direction={direction:?} role={role} blob={identity} bytes={} complete={}",
                self.read, self.complete);
        }
    }

    /// Account for bytes consumed from the physical body.
    pub fn observe(&mut self, bytes: u64) {
        self.read = self.read.saturating_add(bytes);
        let consumed = self.remaining.min(bytes);
        self.remaining -= consumed;
        self.counters
            .remaining
            .fetch_sub(consumed, Ordering::Relaxed);
        self.counters.flow.bytes(bytes);
        if self.exact_wire_size == Some(self.read) {
            self.finish();
        }
    }

    /// Mark a fully consumed body, without treating cancellation as EOF.
    pub fn eof(&mut self) {
        if self.exact_wire_size.is_none() || self.exact_wire_size == Some(self.read) {
            self.finish();
        }
    }
}

impl<R: Read> Read for MeteredReader<R> {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        let count = self.reader.read(buffer)?;
        self.transfer
            .observe(u64::try_from(count).unwrap_or(u64::MAX));
        if count == 0 && !buffer.is_empty() {
            self.transfer.eof();
        }
        Ok(count)
    }
}

impl Drop for TransferMeter {
    fn drop(&mut self) {
        #[cfg(all(unix, feature = "mapping"))]
        if !self.complete {
            self.trace_observation();
        }
        let mut activity = self
            .counters
            .flow
            .activity
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        self.counters
            .remaining
            .fetch_sub(self.remaining, Ordering::Relaxed);
        activity.finish();
    }
}

struct PeerRecord {
    counters: Arc<Counters>,
    previous: Sample,
    peak: u64,
    peak_at: Instant,
    isolated: u64,
    isolated_at: Instant,
    wire_per_mille: u64,
    last_active: Instant,
}

impl PeerRecord {
    fn new(now: Instant) -> Self {
        Self {
            counters: Arc::new(Counters::default()),
            previous: Sample::default(),
            peak: 0,
            peak_at: now,
            isolated: 0,
            isolated_at: now,
            wire_per_mille: 1000,
            last_active: now,
        }
    }
    fn sample(&mut self, now: Instant, elapsed: Duration) -> PeerWindow {
        let current = self.counters.sample();
        let FlowWindow {
            bytes,
            rate,
            active,
            sustained,
        } = current.flow.window(self.previous.flow, elapsed);
        let wire = current
            .completed_wire
            .wrapping_sub(self.previous.completed_wire);
        let logical = current
            .completed_logical
            .wrapping_sub(self.previous.completed_logical);
        if logical >= 1 << 20 {
            let ratio = (u128::from(wire) * 1000 / u128::from(logical)).clamp(1, 1100);
            let ratio = u64::try_from(ratio).unwrap_or(1000);
            self.wire_per_mille = (3 * self.wire_per_mille + ratio).div_ceil(4);
        }
        if now.duration_since(self.peak_at) > MAX_AGE {
            self.peak = 0;
        }
        if now.duration_since(self.isolated_at) > MAX_AGE {
            self.isolated = 0;
        }
        if bytes != 0 || current.flow.active != 0 {
            self.last_active = now;
        }
        if sustained && rate >= self.peak {
            self.peak = rate;
            self.peak_at = now;
        }
        let partial = !sustained && active;
        self.previous = current;
        PeerWindow {
            bytes,
            rate,
            isolated: self.isolated,
            sustained,
            partial,
        }
    }
}

struct PeerWindow {
    bytes: u64,
    rate: u64,
    isolated: u64,
    sustained: bool,
    partial: bool,
}

struct Evidence {
    count: u8,
    minimum: u64,
    maximum: u64,
    seen: Instant,
}

/// A sustained effective body-throughput constraint, not a claim about the
/// physical location of a bottleneck.
#[derive(Debug, Clone)]
pub struct SharedCapacity {
    pub members: BTreeSet<Peer>,
    pub bytes_per_second: u64,
}

#[derive(Debug, Clone, Copy)]
pub struct PeerCapacity {
    /// Largest recent sustained observation; an observed lower bound, not a
    /// proven physical link ceiling.
    pub observed_bytes_per_second: u64,
    pub isolated_bytes_per_second: u64,
    pub wire_per_mille: u64,
    pub active_remaining_bytes: u64,
    pub body_bytes: u64,
}

#[derive(Debug, Clone, Default)]
pub struct DirectionSnapshot {
    pub peers: BTreeMap<Peer, PeerCapacity>,
    pub shared: Vec<SharedCapacity>,
    pub independent: Vec<ConcurrentCapacity>,
}

impl DirectionSnapshot {
    #[must_use = "placement converts logical demand to estimated transport bytes"]
    pub fn wire_bytes(&self, peer: Peer, logical_bytes: u128) -> u128 {
        let ratio = self
            .peers
            .get(&peer)
            .map_or(1000, |entry| entry.wire_per_mille);
        logical_bytes
            .saturating_mul(u128::from(ratio))
            .div_ceil(1000)
    }

    /// Aggregate effective logical goodput from sustained encoded-body windows.
    #[must_use = "the estimate supplements per-request delivery samples"]
    pub fn logical_rate(&self, peer: Peer, fallback: u64) -> u64 {
        self.peers
            .get(&peer)
            .map_or(fallback, |entry| {
                let rate = u128::from(entry.observed_bytes_per_second) * 1000
                    / u128::from(entry.wire_per_mille.max(1));
                u64::try_from(rate)
                    .unwrap_or(MAX_RATE)
                    .min(MAX_RATE)
                    .max(fallback)
            })
            .max(1)
    }

    /// Estimate transport service rate from sustained observations, using the
    /// configured/effective fallback until there is better evidence.
    #[must_use = "the rate is an advisory placement estimate"]
    pub fn rate(&self, peer: Peer, fallback: u64) -> u64 {
        self.peers
            .get(&peer)
            .map_or(fallback, |entry| {
                entry.observed_bytes_per_second.max(fallback)
            })
            .max(1)
    }
}

#[derive(Debug, Clone, Default)]
pub struct NetworkSnapshot {
    pub send: DirectionSnapshot,
    pub receive: DirectionSnapshot,
    pub interfaces: crate::wire::InterfaceReport,
}

#[derive(Default)]
struct DirectionMeter {
    peers: BTreeMap<Peer, PeerRecord>,
    evidence: BTreeMap<BTreeSet<Peer>, Evidence>,
    independent: BTreeMap<BTreeSet<Peer>, overlap::IndependentEvidence>,
}

impl DirectionMeter {
    fn record(&mut self, mut peer: Peer, now: Instant) -> &mut PeerRecord {
        if self.peers.len() >= MAX_PEERS && !self.peers.contains_key(&peer) {
            peer = Peer::Other;
        }
        self.peers
            .entry(peer)
            .or_insert_with(|| PeerRecord::new(now))
    }

    fn sample(
        &mut self,
        now: Instant,
        elapsed: Duration,
        clean: impl FnOnce(&BTreeMap<Peer, u64>) -> bool,
    ) {
        let mut sustained = BTreeMap::new();
        let mut partial = elapsed > Duration::from_secs(3);
        let mut current_rates = BTreeMap::new();
        let mut current_bytes = BTreeMap::new();
        for (&peer, record) in &mut self.peers {
            let window = record.sample(now, elapsed);
            if window.bytes > 0 {
                current_bytes.insert(peer, window.bytes);
                current_rates.insert(peer, window.rate);
            }
            if window.sustained {
                sustained.insert(peer, (window.rate, window.isolated));
            }
            partial |= window.partial;
        }

        partial |= !clean(&current_bytes);
        self.peers.retain(|_, record| {
            record.previous.flow.active != 0 || now.duration_since(record.last_active) <= MAX_AGE
        });
        // Any observation that exceeds a prior group ceiling contradicts that
        // ceiling, even if the active set has changed.
        self.evidence.retain(|members, evidence| {
            let total = members
                .iter()
                .map(|peer| current_rates.get(peer).copied().unwrap_or(0))
                .sum::<u64>();
            now.duration_since(evidence.seen) <= MAX_AGE
                && total <= evidence.maximum.saturating_mul(115) / 100
        });

        self.independent
            .retain(|_, evidence| now.duration_since(evidence.seen) <= MAX_AGE);
        if !partial
            && sustained.len() == 1
            && let Some((peer, &(rate, _))) = sustained.first_key_value()
            && let Some(record) = self.peers.get_mut(peer)
            && rate >= record.isolated
        {
            record.isolated = rate;
            record.isolated_at = now;
        }
        // Only infer contention from aligned, continuously backlogged body
        // windows with evidence that every participant can go faster.
        if partial || sustained.len() < 2 || sustained.contains_key(&Peer::Other) {
            return;
        }
        let members: BTreeSet<_> = sustained.keys().copied().collect();
        let total: u64 = sustained.values().map(|(rate, _)| *rate).sum();
        let independent: u64 = sustained.values().map(|(_, peak)| *peak).sum();
        let slowed = sustained
            .values()
            .all(|&(rate, peak)| peak > 0 && rate.saturating_mul(100) <= peak.saturating_mul(85));
        if !slowed || total.saturating_mul(100) > independent.saturating_mul(80) {
            self.observe_independence(&members, &sustained, now);
            return;
        }
        if self.evidence.len() >= MAX_GROUPS
            && !self.evidence.contains_key(&members)
            && let Some(oldest) = self
                .evidence
                .iter()
                .min_by_key(|(_, entry)| entry.seen)
                .map(|(key, _)| key.clone())
        {
            self.evidence.remove(&oldest);
        }
        self.independent
            .retain(|cohort, _| !members.is_subset(cohort));
        let evidence = self.evidence.entry(members).or_insert(Evidence {
            count: 0,
            minimum: total,
            maximum: total,
            seen: now,
        });
        let minimum = evidence.minimum.min(total);
        let maximum = evidence.maximum.max(total);
        if maximum.saturating_mul(100) > minimum.saturating_mul(120) {
            *evidence = Evidence {
                count: 1,
                minimum: total,
                maximum: total,
                seen: now,
            };
        } else {
            evidence.count = evidence.count.saturating_add(1);
            evidence.minimum = minimum;
            evidence.maximum = maximum;
            evidence.seen = now;
        }
    }

    fn snapshot(&self) -> DirectionSnapshot {
        DirectionSnapshot {
            peers: self
                .peers
                .iter()
                .map(|(&peer, record)| {
                    (
                        peer,
                        PeerCapacity {
                            observed_bytes_per_second: record.peak,
                            isolated_bytes_per_second: record.isolated,
                            wire_per_mille: record.wire_per_mille,
                            active_remaining_bytes: record
                                .counters
                                .remaining
                                .load(Ordering::Relaxed),
                            body_bytes: record.counters.flow.bytes.load(Ordering::Relaxed),
                        },
                    )
                })
                .collect(),
            independent: self
                .independent
                .values()
                .filter(|evidence| evidence.count >= 3)
                .map(|evidence| ConcurrentCapacity {
                    rates: evidence.rates.clone(),
                })
                .collect(),
            shared: self
                .evidence
                .iter()
                .filter(|(_, evidence)| evidence.count >= 3)
                .map(|(members, evidence)| SharedCapacity {
                    members: members.clone(),
                    bytes_per_second: evidence.maximum,
                })
                .collect(),
        }
    }
}

struct State {
    last_sample: Instant,
    send: DirectionMeter,
    receive: DirectionMeter,
}

impl State {
    const fn direction(&mut self, direction: Direction) -> &mut DirectionMeter {
        match direction {
            Direction::Send => &mut self.send,
            Direction::Receive => &mut self.receive,
        }
    }
}

/// One scheduler-wide meter across all authenticated native body transfers.
/// Byte accounting is per-peer and atomic; no global lock during I/O.
pub struct NetworkMeter {
    state: Mutex<State>,
}

impl Default for NetworkMeter {
    fn default() -> Self {
        Self {
            state: Mutex::new(State {
                last_sample: Instant::now(),
                send: DirectionMeter::default(),
                receive: DirectionMeter::default(),
            }),
        }
    }
}

impl NetworkMeter {
    /// Observe encoded bytes and the logical size of a streaming body.
    /// For compressed bodies the total wire size is not known until EOF.
    pub fn meter<R>(
        &self,
        direction: Direction,
        peer: Peer,
        reader: R,
        logical_size: u64,
        exact_wire_size: Option<u64>,
    ) -> MeteredReader<R> {
        MeteredReader {
            reader,
            transfer: self.transfer(direction, peer, logical_size, exact_wire_size),
        }
    }

    /// Observe bytes supplied by a streaming transport.
    #[must_use = "the meter must stay alive while the transfer is active"]
    pub fn transfer(
        &self,
        direction: Direction,
        peer: Peer,
        logical_size: u64,
        exact_wire_size: Option<u64>,
    ) -> TransferMeter {
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        let record = state.direction(direction).record(peer, Instant::now());
        let remaining = exact_wire_size.unwrap_or_else(|| {
            u64::try_from(u128::from(logical_size) * u128::from(record.wire_per_mille) / 1000)
                .unwrap_or(u64::MAX)
        });
        // Registration and activation are atomic with respect to sampling/pruning.
        let counters = Arc::clone(&record.counters);
        let remaining = remaining.min(1 << 40);
        {
            let mut activity = counters
                .flow
                .activity
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            counters.remaining.fetch_add(remaining, Ordering::Relaxed);
            activity.start();
        }
        drop(state);
        TransferMeter {
            counters,
            logical_size,
            exact_wire_size,
            remaining,
            read: 0,
            complete: false,
            #[cfg(all(unix, feature = "mapping"))]
            trace: (
                direction,
                match peer.principal() {
                    Peer::Node(_) => "node",
                    _ => "other",
                },
                None,
            ),
        }
    }

    /// Advance the estimator on synchronized windows from a maintenance thread.
    pub fn sample(&self, mut clean: impl FnMut(Direction, &BTreeMap<Peer, u64>) -> bool) {
        let now = Instant::now();
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        let elapsed = now.duration_since(state.last_sample);
        if elapsed < Duration::from_millis(200) {
            return;
        }
        state
            .send
            .sample(now, elapsed, |bytes| clean(Direction::Send, bytes));
        state
            .receive
            .sample(now, elapsed, |bytes| clean(Direction::Receive, bytes));
        state.last_sample = now;
    }

    #[must_use = "the snapshot is used for advisory scheduling"]
    pub fn snapshot(&self) -> NetworkSnapshot {
        let state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        NetworkSnapshot {
            send: state.send.snapshot(),
            receive: state.receive.snapshot(),
            interfaces: crate::wire::InterfaceReport::default(),
        }
    }
}

mod overlap;
pub use overlap::ConcurrentCapacity;
mod checkpoint;
pub use checkpoint::NetworkCheckpoint;
mod simulation;
pub use simulation::{TransferDemand, transfer_seconds};

#[cfg(test)]
mod tests;
