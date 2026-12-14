//! Short-lived, authenticated path measurements. A peer's identity remains
//! independent of the currently preferred interface.
pub(super) mod interface;

use crate::build_runtime::wire::{MAX_PEER_TRANSFER_RATES, PeerTransferRate};
use crate::build_runtime::{ObservedReader, ReadObserver, wire::CachePathRate};
use sccache_peer_identity::{NetworkPath, PeerId, Role, RouteSet};
use std::{
    collections::HashMap,
    io,
    net::{IpAddr, SocketAddr},
    sync::{
        Arc, Mutex, PoisonError,
        atomic::{AtomicUsize, Ordering},
    },
    time::{Duration, Instant},
};

pub const PROBE_PATH: &str = "/api/v1/cluster/probe";

const RECOVERY_PROBE_INTERVAL: Duration = Duration::from_secs(1);
const MAX_PATHS: usize = 4096;
const MAX_PROBES: usize = 16;

const MIN_SAMPLE_BYTES: u64 = 1024 * 1024;
const DEFAULT_RATE: u64 = 16 * 1024 * 1024;
static PROBES: AtomicUsize = AtomicUsize::new(0);

/// A concrete outbound transport candidate. Source-bound routes are only
/// discovered for local on-link networks; unbound routes preserve policy
/// routing, VPN and routed fallbacks.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq, PartialOrd, Ord)]
pub struct Route {
    pub address: SocketAddr,
    pub source: Option<IpAddr>,
}

impl Route {
    #[must_use = "the route preserves kernel routing and fallback semantics"]
    pub const fn unbound(address: SocketAddr) -> Self {
        Self {
            address,
            source: None,
        }
    }
}

fn candidates(routes: &RouteSet) -> Vec<Route> {
    let mut candidates = routes.iter().map(Route::unbound).collect::<Vec<_>>();
    interface::extend_bound_routes(routes, &mut candidates);
    candidates
}

#[derive(Clone, Copy, Default)]
pub struct ConnectionPath {
    /// The accepting peer's authenticated socket view.
    pub reported: Option<NetworkPath>,
    /// The initiating endpoint's kernel socket view, not a reversed peer view.
    pub caller_path: Option<NetworkPath>,
    pub local: Option<IpAddr>,
    pub quality: interface::Quality,
}

impl ConnectionPath {
    pub fn from_response(response: &wreq::Response) -> Self {
        Self::from_endpoints(
            reported_path(response.headers()),
            response.local_addr(),
            response.remote_addr(),
        )
    }

    fn from_endpoints(
        reported: Option<NetworkPath>,
        local: Option<SocketAddr>,
        remote: Option<SocketAddr>,
    ) -> Self {
        let local = local.map(|address| address.ip().to_canonical());
        let caller_path = local
            .zip(remote)
            .map(|(local, remote)| NetworkPath::new(local, remote.ip()))
            .filter(|path| path.valid());
        Self {
            reported,
            caller_path,
            local,
            quality: interface::Quality::Unknown,
        }
    }

    #[cfg(test)]
    fn reported(path: Option<NetworkPath>) -> Self {
        Self {
            local: path.map(|path| path.remote),
            caller_path: path.map(|path| NetworkPath::new(path.remote, path.local)),
            reported: path,
            quality: interface::Quality::Unknown,
        }
    }
}

/// Global admission for probe tasks, released on cancellation as well.
pub struct Probe {
    pub address: Route,
}

impl Probe {
    fn acquire(address: Route) -> Option<Self> {
        let mut count = PROBES.load(Ordering::Relaxed);
        while count < MAX_PROBES {
            match PROBES.compare_exchange_weak(
                count,
                count + 1,
                Ordering::Relaxed,
                Ordering::Relaxed,
            ) {
                Ok(_) => return Some(Self { address }),
                Err(actual) => count = actual,
            }
        }
        None
    }
}

impl Drop for Probe {
    fn drop(&mut self) {
        PROBES.fetch_sub(1, Ordering::Relaxed);
    }
}

#[derive(Clone, Copy)]
pub enum Transfer {
    UploadWire(u64),
    /// Logical CAS bytes which may be compressed on upload.
    UploadCas(u64),
    /// Logical uncompressed CAS bytes; a worker may encode them on the wire.
    DownloadCas(u64),
    /// Known encoded body length, including an already compressed original.
    DownloadWire(u64),
}

impl Transfer {
    const fn index(self) -> usize {
        match self {
            Self::UploadWire(_) | Self::UploadCas(_) => 0,
            Self::DownloadCas(_) | Self::DownloadWire(_) => 1,
        }
    }

    const fn is_cas(self) -> bool {
        matches!(self, Self::UploadCas(_) | Self::DownloadCas(_))
    }

    const fn bytes(self) -> u64 {
        match self {
            Self::UploadWire(bytes)
            | Self::UploadCas(bytes)
            | Self::DownloadCas(bytes)
            | Self::DownloadWire(bytes) => bytes,
        }
    }
}

#[derive(Clone, Copy)]
struct Rate {
    path: Option<NetworkPath>,
    caller_path: Option<NetworkPath>,
    local: Option<IpAddr>,
    quality: interface::Quality,
    wire_per_mille: u64,
    bytes_per_second: u64,
    expires: Instant,
}

impl Rate {
    fn same_route(self, connection: ConnectionPath) -> bool {
        (self.path, self.caller_path, self.local)
            == (
                connection.reported,
                connection.caller_path,
                connection.local,
            )
    }

    /// Missing socket evidence is not evidence that an established path changed.
    fn conflicts_with(self, connection: ConnectionPath) -> bool {
        connection
            .reported
            .is_some_and(|path| self.path != Some(path))
            || connection
                .caller_path
                .is_some_and(|path| self.caller_path != Some(path))
            || connection
                .local
                .is_some_and(|local| self.local != Some(local))
    }
}

fn updated_rate(
    previous: Option<Rate>,
    connection: ConnectionPath,
    observed: u64,
    now: Instant,
) -> Rate {
    let previous = previous.filter(|rate| rate.expires > now && rate.same_route(connection));
    if let Some(prior) = previous
        && prior.quality == interface::Quality::Clean
        && connection.quality != interface::Quality::Clean
        && observed <= prior.bytes_per_second
    {
        // Do not extend an old clean estimate indefinitely with busy samples.
        return prior;
    }
    let rate = previous.map_or(observed, |prior| {
        if connection.quality == interface::Quality::Clean
            && prior.quality != interface::Quality::Clean
        {
            observed
        } else {
            (prior.bytes_per_second + observed).div_ceil(2)
        }
    });
    Rate {
        path: connection.reported,
        caller_path: connection.caller_path,
        local: connection.local,
        quality: connection.quality,
        wire_per_mille: previous.map_or(1000, |rate| rate.wire_per_mille),
        bytes_per_second: rate,
        expires: now + sccache_timing::timeouts().route_rate_lifetime(),
    }
}

#[cfg(any(
    feature = "dist-server",
    all(target_os = "linux", feature = "native-store")
))]
pub(in crate::dist) use origin::DownloadObservation;
#[cfg(any(
    feature = "dist-server",
    all(target_os = "linux", feature = "native-store")
))]
mod origin;

fn observed_body_rate(bytes: u64, elapsed: Duration) -> Option<u64> {
    if bytes < MIN_SAMPLE_BYTES || elapsed < Duration::from_millis(2) {
        return None;
    }
    u64::try_from(
        (u128::from(bytes) * 1_000_000_000 / elapsed.as_nanos())
            .clamp(64 * 1024, 1_000_000_000_000),
    )
    .ok()
}

#[derive(Clone, Copy, Eq, Hash, PartialEq)]
struct Key {
    peer: PeerId,
    role: Role,
    address: Route,
}

#[derive(Clone, Copy)]
struct Sample {
    measured: Option<Duration>,
    local: Option<IpAddr>,
    caller_path: Option<NetworkPath>,
    expires: Instant,
    pending_until: Instant,
    recovering: bool,
    rates: [Option<Rate>; 2],
    verified: [Option<Rate>; 2],
}

impl Sample {
    fn suppresses_delivery(&self, now: Instant) -> bool {
        self.measured.is_none() && self.expires > now
    }

    fn needs_probe(&self, now: Instant) -> bool {
        self.pending_until <= now && (self.recovering || self.expires <= now)
    }

    fn fresh_rate(&self, transfer: Transfer, now: Instant) -> Option<Rate> {
        self.rates[transfer.index()].filter(|rate| rate.expires > now)
    }

    fn estimated_rate(&self, role: Role, transfer: Transfer, now: Instant) -> Option<u64> {
        let verified = (role == Role::Node && transfer.is_cas())
            .then_some(self.verified[transfer.index()])
            .flatten()
            .filter(|rate| rate.expires > now);
        verified
            .or_else(|| self.fresh_rate(transfer, now))
            .map(|rate| rate.bytes_per_second)
    }

    fn loaded_cost(
        &self,
        interfaces: &interface::Snapshot,
        address: Route,
        role: Role,
        transfer: Transfer,
        nominal: u128,
        now: Instant,
    ) -> u128 {
        let rate = self.fresh_rate(transfer, now);
        let local = address
            .source
            .or_else(|| rate.map_or(self.local, |rate| rate.local));
        let clean_wire = rate
            .filter(|rate| rate.quality == interface::Quality::Clean)
            .map(|rate| rate.bytes_per_second);
        let encoded = if role == Role::Node && transfer.is_cas() {
            self.verified[transfer.index()]
                .filter(|rate| rate.expires > now)
                .map_or_else(
                    || transfer.bytes(),
                    |rate| {
                        transfer
                            .bytes()
                            .saturating_mul(rate.wire_per_mille)
                            .div_ceil(1000)
                    },
                )
        } else {
            transfer.bytes()
        };
        let endpoint = rate
            .map_or(self.caller_path, |rate| rate.caller_path)
            .or_else(|| {
                address
                    .source
                    .map(|local| NetworkPath::new(local, address.address.ip()))
            })
            .filter(|path| Some(path.local) == local && path.valid());
        let load = interfaces.cost(local, transfer, clean_wire, nominal);
        interfaces.overlap_cost(endpoint, transfer, encoded, load)
    }
}

struct RankedRoute {
    address: Route,
    cost: u128,
    setup: Duration,
    exploration_priority: bool,
    wire_rate: Option<CachePathRate>,
    verified: bool,
}

/// A live measurement or an explicit cold-route estimate. A probe is
/// advisory; only an actual failed transfer temporarily suppresses a route.
#[derive(Clone, Copy, Debug)]
pub(super) struct DeliveryRoute {
    pub address: Route,
    pub cost: u128,
    pub setup: Duration,
    pub measured: bool,
    /// A fresh, verified logical CAS service sample on this exact route.
    pub verified: bool,
}

#[derive(Default)]
pub struct RouteBook {
    samples: Mutex<HashMap<Key, Sample>>,
    transfers: AtomicUsize,
    changes: tokio::sync::watch::Sender<()>,
}

impl RouteBook {
    /// Reserve only stale candidates, preventing parallel requests from
    /// generating duplicate probe batches.
    pub fn reserve(&self, peer: PeerId, role: Role, routes: &RouteSet) -> Vec<Probe> {
        self.reserve_at(peer, role, routes, Instant::now())
    }

    fn reserve_at(&self, peer: PeerId, role: Role, routes: &RouteSet, now: Instant) -> Vec<Probe> {
        if !routes.valid() {
            return Vec::new();
        }
        let candidates = candidates(routes);
        let mut samples = self.samples.lock().unwrap_or_else(PoisonError::into_inner);
        if samples.len() >= MAX_PATHS {
            samples.retain(|_, sample| {
                sample.expires > now
                    || sample.pending_until > now
                    || sample.rates.iter().flatten().any(|rate| rate.expires > now)
                    || sample
                        .verified
                        .iter()
                        .flatten()
                        .any(|rate| rate.expires > now)
            });
        }
        let mut pending = Vec::new();
        for address in candidates {
            let key = Key {
                peer,
                role,
                address,
            };
            if samples
                .get(&key)
                .is_some_and(|sample| !sample.needs_probe(now))
                || (samples.len() >= MAX_PATHS && !samples.contains_key(&key))
            {
                continue;
            }
            let Some(probe) = Probe::acquire(address) else {
                break;
            };
            let sample = samples.entry(key).or_insert(Sample {
                measured: None,
                local: None,
                caller_path: None,
                expires: now,
                pending_until: now,
                recovering: false,
                rates: [None; 2],
                verified: [None; 2],
            });
            sample.pending_until = now + sccache_timing::timeouts().route_failure_lifetime();
            pending.push(probe);
        }
        drop(samples);
        pending
    }

    pub(super) fn probe_failed(&self, peer: PeerId, role: Role, address: Route) {
        let mut samples = self.samples.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(sample) = samples.get_mut(&Key {
            peer,
            role,
            address,
        }) {
            // A probe timeout (including initial TLS setup) is not evidence
            // that a real transfer with a larger deadline is impossible.
            let now = Instant::now();
            let interval = if sample.recovering && sample.expires > now {
                RECOVERY_PROBE_INTERVAL
            } else {
                sccache_timing::timeouts().route_failure_lifetime()
            };
            sample.pending_until = now + interval;
        }
        drop(samples);
        self.changes.send_replace(());
    }

    pub fn observe(&self, peer: PeerId, role: Role, address: Route, elapsed: Option<Duration>) {
        self.observe_path(peer, role, address, elapsed, ConnectionPath::default());
    }

    pub fn observe_path(
        &self,
        peer: PeerId,
        role: Role,
        address: Route,
        elapsed: Option<Duration>,
        connection: ConnectionPath,
    ) {
        let mut samples = self.samples.lock().unwrap_or_else(PoisonError::into_inner);
        let key = Key {
            peer,
            role,
            address,
        };
        if samples.len() < MAX_PATHS || samples.contains_key(&key) {
            let sample = samples.entry(key).or_insert_with(|| Sample {
                measured: None,
                local: None,
                caller_path: None,
                expires: Instant::now(),
                pending_until: Instant::now(),
                recovering: false,
                rates: [None; 2],
                verified: [None; 2],
            });
            // Probes sample downloads, not the independent upload path.
            let download = Transfer::DownloadWire(0).index();
            if sample.rates[download].is_some_and(|rate| rate.conflicts_with(connection)) {
                sample.rates[download] = None;
            }
            if elapsed.is_none() {
                sample.verified = [None; 2];
            } else if sample.verified[download].is_some_and(|rate| rate.conflicts_with(connection))
            {
                sample.verified[download] = None;
            }
            let now = Instant::now();
            if elapsed.is_some() {
                sample.recovering = false;
                sample.pending_until = now;
            } else if sample.measured.is_some() {
                // A previously reachable route may only be temporarily
                // congested. Suppress bulk traffic until an authenticated
                // recovery probe succeeds, without a blind ten-second wait.
                sample.recovering = true;
                sample.pending_until = sample.pending_until.max(now + RECOVERY_PROBE_INTERVAL);
            }
            // Concurrent transfer failures must not shorten an outstanding
            // probe reservation or restart the recovery probe interval.
            sample.measured = elapsed;
            sample.local = connection.local;
            sample.caller_path = connection.caller_path;
            sample.expires = now
                + if elapsed.is_some() {
                    sccache_timing::timeouts().route_success_lifetime()
                } else {
                    sccache_timing::timeouts().route_failure_lifetime()
                };
        }
        drop(samples);
        self.changes.send_replace(());
    }

    /// Record completed encoded-body goodput, separately in each direction.
    /// Short transfers are too dominated by setup/scheduling to estimate bandwidth.
    pub fn transferred(
        &self,
        peer: PeerId,
        role: Role,
        address: Route,
        transfer: Transfer,
        elapsed: Duration,
        connection: ConnectionPath,
    ) {
        let Some(observed) = observed_body_rate(transfer.bytes(), elapsed) else {
            return;
        };
        let now = Instant::now();
        let mut samples = self.samples.lock().unwrap_or_else(PoisonError::into_inner);
        let key = Key {
            peer,
            role,
            address,
        };
        if samples.len() >= MAX_PATHS && !samples.contains_key(&key) {
            return;
        }
        let sample = samples.entry(key).or_insert(Sample {
            measured: None,
            local: None,
            caller_path: None,
            expires: now,
            pending_until: now,
            recovering: false,
            rates: [None; 2],
            verified: [None; 2],
        });
        if sample.measured.is_some() {
            sample.expires = now + sccache_timing::timeouts().route_success_lifetime();
        }
        let slot = &mut sample.rates[transfer.index()];
        *slot = Some(updated_rate(*slot, connection, observed, now));
        drop(samples);
    }

    /// Only successful content verification supplies a logical service rate.
    pub(super) fn verified_transfer(
        &self,
        peer: PeerId,
        address: Route,
        connection: ConnectionPath,
        transfer: Transfer,
        encoded_length: Option<u64>,
        elapsed: Duration,
    ) {
        debug_assert!(transfer.is_cas());
        let bytes = transfer.bytes();
        let Some(observed) = observed_body_rate(bytes, elapsed)
            .filter(|_| connection.reported.is_some_and(NetworkPath::valid))
        else {
            return;
        };
        let now = Instant::now();
        let mut samples = self.samples.lock().unwrap_or_else(PoisonError::into_inner);
        let Some(sample) = samples.get_mut(&Key {
            peer,
            role: Role::Node,
            address,
        }) else {
            return;
        };
        let slot = &mut sample.verified[transfer.index()];
        let mut rate = updated_rate(*slot, connection, observed, now);
        if let Some(wire) = encoded_length {
            let ratio = u64::try_from((u128::from(wire) * 1000 / u128::from(bytes)).clamp(1, 1100))
                .unwrap_or(1000);
            rate.wire_per_mille = if slot
                .is_some_and(|previous| previous.expires > now && previous.same_route(connection))
            {
                (rate.wire_per_mille + ratio).div_ceil(2)
            } else {
                ratio
            };
        }
        *slot = Some(rate);
        drop(samples);
    }

    pub(super) fn peer_transfer_rates(&self, transfer: Transfer) -> Vec<PeerTransferRate> {
        debug_assert!(transfer.is_cas());
        let now = Instant::now();
        let observations = {
            let samples = self.samples.lock().unwrap_or_else(PoisonError::into_inner);
            samples
                .iter()
                .filter_map(|(key, sample)| {
                    if key.role != Role::Node || sample.expires <= now {
                        return None;
                    }
                    let rtt = sample.measured?;
                    let rate =
                        sample.verified[transfer.index()].filter(|rate| rate.expires > now)?;
                    let path = rate.path?;
                    let clean_wire = sample
                        .fresh_rate(transfer, now)
                        .filter(|rate| rate.quality == interface::Quality::Clean)
                        .map(|rate| rate.bytes_per_second);
                    Some((key.peer, rtt, rate, path, clean_wire))
                })
                .collect::<Vec<_>>()
        };
        if observations.is_empty() {
            return Vec::new();
        }
        let interfaces = interface::snapshot();
        let mut best = std::collections::BTreeMap::<PeerId, (u128, PeerTransferRate)>::new();
        for (peer, rtt, rate, path, clean_wire) in observations {
            let observed = PeerTransferRate {
                peer,
                path,
                caller_path: rate.caller_path,
                logical_bytes_per_second: rate.bytes_per_second,
                wire_per_mille: rate.wire_per_mille,
            };
            let nominal = (u128::from(transfer.bytes()) * 1_000_000_000)
                .div_ceil(u128::from(rate.bytes_per_second));

            let wire = transfer
                .bytes()
                .saturating_mul(rate.wire_per_mille)
                .div_ceil(1000);
            let load = interfaces.cost(rate.local, transfer, clean_wire, nominal);
            let endpoint = rate.caller_path;
            let cost = rtt.as_nanos() + interfaces.overlap_cost(endpoint, transfer, wire, load);
            best.entry(peer)
                .and_modify(|current| {
                    if (cost, observed.path) < (current.0, current.1.path) {
                        *current = (cost, observed);
                    }
                })
                .or_insert((cost, observed));
        }
        let mut best = best.into_values().map(|(_, rate)| rate).collect::<Vec<_>>();
        best.sort_unstable_by_key(|rate| {
            (std::cmp::Reverse(rate.logical_bytes_per_second), rate.peer)
        });
        best.truncate(MAX_PEER_TRANSFER_RATES);
        best.sort_unstable_by_key(|rate| rate.peer);
        best
    }

    pub fn best_rate(
        &self,
        peer: PeerId,
        role: Role,
        routes: &RouteSet,
        transfer: Transfer,
    ) -> Option<CachePathRate> {
        let representative = match transfer {
            Transfer::UploadWire(_) => Transfer::UploadWire(4 << 20),
            Transfer::UploadCas(_) => Transfer::UploadCas(4 << 20),
            Transfer::DownloadCas(_) => Transfer::DownloadCas(4 << 20),
            Transfer::DownloadWire(_) => Transfer::DownloadWire(4 << 20),
        };
        self.ranked(peer, role, routes, Some(representative), false)
            .into_iter()
            .find_map(|route| route.wire_rate)
    }

    pub(super) fn local_source(&self, peer: PeerId, role: Role, address: Route) -> Option<IpAddr> {
        address.source.or_else(|| {
            self.samples
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .get(&Key {
                    peer,
                    role,
                    address,
                })
                .and_then(|sample| {
                    let now = Instant::now();
                    sample.fresh_rate(Transfer::UploadWire(0), now).map_or_else(
                        || {
                            (sample.expires > now && sample.measured.is_some())
                                .then_some(sample.local)
                                .flatten()
                        },
                        |rate| rate.local,
                    )
                })
        })
    }

    /// Rank by authenticated RTT for control messages, or estimated
    /// completion time for real bulk transfers. Occasionally use an
    /// unmeasured authenticated candidate to learn its bandwidth.
    pub fn ordered(
        &self,
        peer: PeerId,
        role: Role,
        routes: &RouteSet,
        transfer: Option<Transfer>,
    ) -> Vec<Route> {
        let explore = transfer.is_some_and(|transfer| transfer.bytes() >= MIN_SAMPLE_BYTES)
            && self
                .transfers
                .fetch_add(1, Ordering::Relaxed)
                .is_multiple_of(16);
        let candidates = candidates(routes);
        let mut result = self
            .rank_candidates(peer, role, &candidates, transfer, explore)
            .into_iter()
            .map(|route| route.address)
            .collect::<Vec<_>>();
        // A missing measurement is not a failed route. Try every eligible
        // source/destination pair, with explicit failures last, including the
        // configured primary. No single preferred interface is mandatory.
        for route in candidates {
            if !result.contains(&route) {
                result.push(route);
            }
        }
        let (mut ready, cold, failed) = {
            let samples = self.samples.lock().unwrap_or_else(PoisonError::into_inner);
            let now = Instant::now();
            let (mut ready, mut cold, mut failed) = (Vec::new(), Vec::new(), Vec::new());
            for address in result {
                match samples.get(&Key {
                    peer,
                    role,
                    address,
                }) {
                    Some(sample) if sample.expires > now && sample.measured.is_some() => {
                        ready.push(address);
                    }
                    Some(sample) if sample.suppresses_delivery(now) => failed.push(address),
                    _ => cold.push(address),
                }
            }
            drop(samples);
            (ready, cold, failed)
        };
        ready.extend(cold);
        ready.extend(failed);
        ready
    }

    pub(super) fn subscribe(&self) -> tokio::sync::watch::Receiver<()> {
        self.changes.subscribe()
    }

    pub(super) fn reachable(&self, peer: PeerId, role: Role, address: Route) -> bool {
        self.samples
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(&Key {
                peer,
                role,
                address,
            })
            .is_some_and(|sample| sample.measured.is_some() && sample.expires > Instant::now())
    }

    /// Compare alternative sources without consuming an exploration slot.
    #[cfg(test)]
    fn estimated_cost(
        &self,
        peer: PeerId,
        role: Role,
        routes: &RouteSet,
        transfer: Transfer,
    ) -> Option<u128> {
        self.ranked(peer, role, routes, Some(transfer), false)
            .first()
            .map(|route| route.cost)
    }

    /// Revalidate a candidate immediately before attempting delivery: another
    /// concurrent transfer may have invalidated it since the ranking snapshot.
    pub(super) fn delivery_allowed(&self, peer: PeerId, role: Role, address: Route) -> bool {
        !self
            .samples
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(&Key {
                peer,
                role,
                address,
            })
            .is_some_and(|sample| sample.suppresses_delivery(Instant::now()))
    }

    /// Enumerate actual authorized delivery routes, including cold paths
    /// that have not obtained a probe slot. Never turn missing telemetry into
    /// a missing blob. Keep real transfer failures in their cooldown.
    pub(super) fn delivery_routes(
        &self,
        peer: PeerId,
        role: Role,
        routes: &RouteSet,
        transfer: Transfer,
    ) -> Vec<DeliveryRoute> {
        if !routes.valid() {
            return Vec::new();
        }
        let mut cold = candidates(routes);
        let mut result = self
            .rank_candidates(peer, role, &cold, Some(transfer), false)
            .into_iter()
            .map(|rank| DeliveryRoute {
                address: rank.address,
                cost: rank.cost,
                setup: rank.setup,
                measured: true,
                verified: rank.verified,
            })
            .collect::<Vec<_>>();
        let now = Instant::now();
        {
            let samples = self.samples.lock().unwrap_or_else(PoisonError::into_inner);
            cold.retain(|address| {
                !result.iter().any(|route| route.address == *address)
                    && !samples
                        .get(&Key {
                            peer,
                            role,
                            address: *address,
                        })
                        .is_some_and(|sample| sample.suppresses_delivery(now))
            });
        }
        // Do not assume that a fast route to this peer predicts another
        // interface or address family. Cold rates are independent priors.
        result.extend(cold.into_iter().map(|address| {
            let (setup, rate) = if address.address.ip().is_loopback() {
                (Duration::from_millis(5), 256_u64 << 20)
            } else {
                (Duration::from_millis(250), DEFAULT_RATE)
            };
            DeliveryRoute {
                address,
                cost: setup.as_nanos()
                    + (u128::from(transfer.bytes()) * 1_000_000_000).div_ceil(u128::from(rate)),
                setup,
                measured: false,
                verified: false,
            }
        }));
        result
    }

    fn ranked(
        &self,
        peer: PeerId,
        role: Role,
        routes: &RouteSet,
        transfer: Option<Transfer>,
        explore: bool,
    ) -> Vec<RankedRoute> {
        self.rank_candidates(peer, role, &candidates(routes), transfer, explore)
    }

    fn rank_candidates(
        &self,
        peer: PeerId,
        role: Role,
        candidates: &[Route],
        transfer: Option<Transfer>,
        explore: bool,
    ) -> Vec<RankedRoute> {
        // Copy only the small requested set; never hold the route book while
        // acquiring interface statistics, computing costs or sorting results.
        let observed = {
            let samples = self.samples.lock().unwrap_or_else(PoisonError::into_inner);
            candidates
                .iter()
                .copied()
                .filter_map(|address| {
                    samples
                        .get(&Key {
                            peer,
                            role,
                            address,
                        })
                        .copied()
                        .map(|sample| (address, sample))
                })
                .collect::<Vec<_>>()
        };
        if observed.is_empty() {
            return Vec::new();
        }
        let now = Instant::now();
        let interfaces = transfer.map(|_| interface::snapshot());
        let baseline = transfer.map_or(DEFAULT_RATE, |transfer| {
            observed
                .iter()
                .filter_map(|(_, sample)| sample.estimated_rate(role, transfer, now))
                .max()
                .unwrap_or(DEFAULT_RATE)
        });
        let mut ranked = observed
            .into_iter()
            .filter_map(|(address, sample)| {
                let rtt = (sample.expires > now
                    || (sample.pending_until > now
                        && now.saturating_duration_since(sample.expires)
                            < sccache_timing::timeouts().route_failure_lifetime()))
                .then_some(sample.measured)
                .flatten()?;
                let known =
                    transfer.and_then(|transfer| sample.estimated_rate(role, transfer, now));
                let cost = rtt.as_nanos()
                    + transfer
                        .zip(interfaces.as_ref())
                        .map_or(0, |(transfer, interfaces)| {
                            let rate = known.unwrap_or_else(|| {
                                if address.address.ip().is_loopback() {
                                    baseline.max(256 << 20)
                                } else {
                                    baseline
                                }
                            });
                            let nominal = (u128::from(transfer.bytes()) * 1_000_000_000)
                                .div_ceil(u128::from(rate));
                            sample.loaded_cost(interfaces, address, role, transfer, nominal, now)
                        });
                let wire_rate = transfer.and_then(|transfer| {
                    let rate = sample.fresh_rate(transfer, now)?;
                    Some(CachePathRate {
                        path: rate.path?,
                        caller_path: rate.caller_path,
                        bytes_per_second: rate.bytes_per_second,
                    })
                });
                Some(RankedRoute {
                    address,
                    cost,
                    setup: rtt,
                    exploration_priority: !explore || known.is_some(),
                    wire_rate,
                    verified: transfer.is_some_and(|transfer| {
                        transfer.is_cas()
                            && role == Role::Node
                            && sample.verified[transfer.index()]
                                .is_some_and(|rate| rate.expires > now)
                    }),
                })
            })
            .collect::<Vec<_>>();
        ranked.sort_unstable_by_key(|route| {
            (
                route.exploration_priority,
                route.cost,
                route.address.source.is_none(),
                route.address,
            )
        });
        ranked
    }
}

pub(super) fn reported_path(headers: &http::header::HeaderMap) -> Option<NetworkPath> {
    headers
        .get(sccache_cluster_identity::PATH_HEADER)?
        .to_str()
        .ok()?
        .parse()
        .ok()
}

/// Final body evidence is published once, including chunked responses whose
/// encoded size was unknowable before the first byte was received.
#[cfg(all(target_os = "linux", feature = "native-store"))]
#[derive(Clone, Copy)]
pub(super) struct CompletedBody {
    pub encoded_bytes: u64,
    pub connection: ConnectionPath,
}

/// Measure completed wire bodies, never truncated or abandoned ones.
pub struct RouteMeasurement {
    book: Arc<RouteBook>,
    key: Key,
    length: Option<u64>,
    bytes: u64,
    start: Instant,
    finished: bool,
    connection: ConnectionPath,
    interface: Option<interface::Activity>,
    #[cfg(all(target_os = "linux", feature = "native-store"))]
    completed: Option<Arc<std::sync::OnceLock<CompletedBody>>>,
}

pub type MeasuredReader<R> = ObservedReader<R, RouteMeasurement>;

impl RouteMeasurement {
    pub fn reader<R>(
        reader: R,
        book: Arc<RouteBook>,
        peer: PeerId,
        role: Role,
        address: Route,
        size: (Option<u64>, u64),
        connection: ConnectionPath,
    ) -> MeasuredReader<R> {
        let (length, estimate) = size;
        ObservedReader::new(
            reader,
            Self {
                book,
                key: Key {
                    peer,
                    role,
                    address,
                },
                length,
                bytes: 0,
                start: Instant::now(),
                finished: false,
                connection,
                interface: interface::activity(
                    connection.local,
                    Transfer::DownloadWire(length.unwrap_or(estimate)),
                    connection.caller_path,
                ),
                #[cfg(all(target_os = "linux", feature = "native-store"))]
                completed: None,
            },
        )
    }

    #[cfg(all(target_os = "linux", feature = "native-store"))]
    pub(super) fn completion(&mut self) -> Arc<std::sync::OnceLock<CompletedBody>> {
        Arc::clone(self.completed.get_or_insert_with(Default::default))
    }
}

impl ReadObserver for RouteMeasurement {
    fn failed(&mut self, error: &io::Error) {
        if error.kind() != io::ErrorKind::Interrupted {
            self.book
                .observe(self.key.peer, self.key.role, self.key.address, None);
        }
    }

    fn observed(&mut self, count: u64, eof: bool) {
        if eof && self.length.is_some_and(|length| self.bytes < length) {
            self.book
                .observe(self.key.peer, self.key.role, self.key.address, None);
        }
        self.bytes = self.bytes.saturating_add(count);
        if let Some(activity) = &mut self.interface {
            activity.bytes(count);
        }
        if !self.finished && (self.length == Some(self.bytes) || (self.length.is_none() && eof)) {
            self.finished = true;
            if let Some(activity) = self.interface.take() {
                let evidence = activity.evidence();
                drop(activity);
                self.connection.quality = evidence.quality();
            }
            #[cfg(all(target_os = "linux", feature = "native-store"))]
            if let Some(completed) = &self.completed {
                let _ = completed.set(CompletedBody {
                    encoded_bytes: self.bytes,
                    connection: self.connection,
                });
            }
            self.book.transferred(
                self.key.peer,
                self.key.role,
                self.key.address,
                Transfer::DownloadWire(self.bytes),
                self.start.elapsed(),
                self.connection,
            );
        }
    }
}

/// An explicit external advertisement is authoritative, even when the local
/// listener cannot see the forwarding host's addresses or address families.
#[cfg(feature = "dist-server")]
pub(super) fn advertise(
    primary: SocketAddr,
    bind: SocketAddr,
    explicit: Option<&RouteSet>,
) -> RouteSet {
    explicit.cloned().unwrap_or_else(|| discover(primary, bind))
}

/// Discover only addresses covered by the actual listener. No DNS or
/// multicast infrastructure is required; the configured address is retained.
#[cfg(feature = "dist-server")]
pub fn discover(primary: SocketAddr, bind: SocketAddr) -> RouteSet {
    if !bind.ip().is_unspecified() {
        return RouteSet::new(primary, [bind]);
    }
    #[cfg(target_os = "linux")]
    {
        interface::advertised_routes(primary, bind)
    }
    #[cfg(target_os = "freebsd")]
    {
        freebsd_routes(primary, bind)
    }
    #[cfg(not(any(target_os = "linux", target_os = "freebsd")))]
    {
        RouteSet::new(primary, [bind])
    }
}

#[cfg(all(
    feature = "dist-server",
    any(target_os = "linux", target_os = "freebsd")
))]
fn ranked_interface_routes<N: Ord + Clone>(
    primary: SocketAddr,
    bind: SocketAddr,
    addresses: impl IntoIterator<Item = (SocketAddr, N, u8)>,
) -> RouteSet {
    use std::collections::BTreeSet;
    let ipv4_only = bind.is_ipv4();
    let mut candidates = addresses
        .into_iter()
        .filter(|(socket, _, _)| {
            *socket != primary && (!ipv4_only || socket.is_ipv4()) && RouteSet::eligible(*socket)
        })
        .collect::<Vec<_>>();
    candidates.sort_unstable_by(|(a, an, ap), (b, bn, bp)| (ap, an, a).cmp(&(bp, bn, b)));
    // Give each interface/family one slot before considering its additional
    // addresses. Duplicate endpoints must not consume the bounded budget.
    let mut endpoints = BTreeSet::new();
    candidates.retain(|(socket, _, _)| endpoints.insert(*socket));
    let mut seen = BTreeSet::new();
    let (first, rest): (Vec<_>, Vec<_>) = candidates
        .into_iter()
        .partition(|(socket, name, _)| seen.insert((name.clone(), socket.is_ipv4())));
    RouteSet::from_ranked(
        primary,
        first.into_iter().chain(rest).map(|(socket, _, _)| socket),
    )
}

#[cfg(all(feature = "dist-server", target_os = "freebsd"))]
fn freebsd_routes(primary: SocketAddr, bind: SocketAddr) -> RouteSet {
    use nix::{ifaddrs::getifaddrs, net::if_::InterfaceFlags};
    use std::net::SocketAddrV6;
    let candidates = getifaddrs().into_iter().flatten().filter_map(|interface| {
        if !interface.flags.contains(InterfaceFlags::IFF_UP) {
            return None;
        }
        let address = interface.address?;
        let socket = if let Some(v4) = address.as_sockaddr_in() {
            SocketAddr::new(IpAddr::V4(v4.ip()), bind.port())
        } else {
            let v6 = address.as_sockaddr_in6()?;
            SocketAddr::V6(SocketAddrV6::new(v6.ip(), bind.port(), 0, v6.scope_id()))
        };
        // FreeBSD has no local physical-device priority measurement here.
        Some((socket, interface.interface_name, 0))
    });
    ranked_interface_routes(primary, bind, candidates)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn busy_samples_do_not_replace_clean_rate_or_extend_its_lifetime() {
        let now = Instant::now();
        let clean = ConnectionPath {
            quality: interface::Quality::Clean,
            ..ConnectionPath::default()
        };
        let busy = ConnectionPath {
            quality: interface::Quality::Busy,
            ..clean
        };
        let fast = updated_rate(None, clean, 100 << 20, now);
        let later = now + Duration::from_secs(1);
        let observed = updated_rate(Some(fast), busy, 5 << 20, later);
        assert_eq!(observed.bytes_per_second, fast.bytes_per_second);
        assert_eq!(observed.expires, fast.expires);
        let expired = updated_rate(Some(fast), busy, 5 << 20, fast.expires);
        assert_eq!(expired.bytes_per_second, 5 << 20);
        let recovered = updated_rate(Some(expired), clean, 100 << 20, fast.expires);
        assert_eq!(recovered.bytes_per_second, 100 << 20);
    }

    #[test]
    fn route_selection_is_identity_bound_and_retains_fallback() -> anyhow::Result<()> {
        let primary = "192.0.2.1:10501".parse()?;
        let lan = "198.51.100.1:10501".parse()?;
        let routes = RouteSet::new(primary, [lan, lan, "0.0.0.0:10501".parse()?]);
        assert!(routes.valid());
        let peer = PeerId::from_digest([1; 32]);
        let other = PeerId::from_digest([2; 32]);
        let book = RouteBook::default();
        assert_eq!(
            book.ordered(peer, Role::Node, &routes, None),
            [Route::unbound(primary), Route::unbound(lan)]
        );
        assert_eq!(
            book.reserve(peer, Role::Node, &routes)
                .iter()
                .map(|probe| probe.address)
                .collect::<Vec<_>>(),
            [Route::unbound(primary), Route::unbound(lan)]
        );
        assert!(book.reserve(peer, Role::Node, &routes).is_empty());
        book.observe(
            peer,
            Role::Node,
            Route::unbound(primary),
            Some(Duration::from_millis(20)),
        );
        book.observe(
            peer,
            Role::Node,
            Route::unbound(lan),
            Some(Duration::from_millis(2)),
        );
        assert_eq!(
            book.ordered(peer, Role::Node, &routes, None),
            [Route::unbound(lan), Route::unbound(primary)]
        );
        assert_eq!(
            book.ordered(other, Role::Node, &routes, None),
            [Route::unbound(primary), Route::unbound(lan)]
        );
        book.observe(peer, Role::Node, Route::unbound(lan), None);
        assert_eq!(
            book.ordered(peer, Role::Node, &routes, None),
            [Route::unbound(primary), Route::unbound(lan)]
        );
        Ok(())
    }
    #[test]
    fn cold_alternate_precedes_failed_primary_for_every_request_class() -> anyhow::Result<()> {
        let primary = Route::unbound("127.0.0.1:10501".parse()?);
        let alternate = Route::unbound("127.0.0.2:10501".parse()?);
        let routes = RouteSet::new(primary.address, [alternate.address]);
        let peer = PeerId::from_digest([3; 32]);
        let book = RouteBook::default();
        for role in [Role::Node, Role::Scheduler] {
            book.observe(peer, role, primary, None);
            for transfer in [
                None,
                Some(Transfer::UploadWire(4096)),
                Some(Transfer::DownloadCas(4096)),
            ] {
                assert_eq!(
                    book.ordered(peer, role, &routes, transfer),
                    [alternate, primary]
                );
            }
            book.observe(peer, role, primary, Some(Duration::from_millis(1)));
            assert_eq!(
                book.ordered(peer, role, &routes, None),
                [primary, alternate]
            );
        }
        Ok(())
    }

    #[cfg(feature = "dist-server")]
    #[cfg(all(
        feature = "dist-server",
        any(target_os = "linux", target_os = "freebsd")
    ))]
    #[test]
    fn interface_advertisement_balances_families_and_prefers_distinct_interfaces()
    -> anyhow::Result<()> {
        let primary = "198.51.100.1:10501".parse()?;
        let v4 = |last| SocketAddr::from(([192, 0, 2, last], 10501));
        let v6 = |last| {
            SocketAddr::new(
                std::net::Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, last).into(),
                10501,
            )
        };
        let addresses = (1..=10)
            .map(|last| (v4(last), "eth0", 0))
            .chain((1..=10).map(|last| (v6(last), "eth0", 0)))
            .chain([
                (v4(20), "eth1", 0),
                (v4(30), "wlan0", 1),
                (v4(40), "vpn0", 2),
                (v6(20), "eth1", 0),
                (v6(30), "wlan0", 1),
                (v6(40), "vpn0", 2),
                (v4(1), "duplicate", 3),
                (primary, "eth2", 0),
                ("[fe80::1%1]:10501".parse()?, "eth3", 0),
            ])
            .collect::<Vec<_>>();
        let routes =
            ranked_interface_routes(primary, "[::]:10501".parse()?, addresses.iter().copied());
        assert!(routes.valid());
        assert_eq!(
            routes.alternatives,
            [v4(1), v4(20), v4(30), v4(40), v6(1), v6(20), v6(30), v6(40)]
        );
        let ipv4 = ranked_interface_routes(primary, "0.0.0.0:10501".parse()?, addresses);
        assert_eq!(
            ipv4.alternatives,
            [v4(1), v4(2), v4(3), v4(4), v4(5), v4(20), v4(30), v4(40)]
        );
        let bound = v4(55);
        assert_eq!(discover(primary, bound), RouteSet::new(primary, [bound]));
        Ok(())
    }

    #[cfg(feature = "dist-server")]
    #[test]
    fn externally_forwarded_routes_override_listener_discovery() -> anyhow::Result<()> {
        let primary = "100.64.0.1:10501".parse()?;
        let bind = "127.0.0.1:5000".parse()?;
        let forwarded = "[fd7a:115c:a1e0::1]:10502".parse()?;
        let explicit = crate::config::explicit_routes(primary, Some(&[forwarded]))?
            .ok_or_else(|| anyhow::anyhow!("missing override"))?;
        assert_eq!(advertise(primary, bind, Some(&explicit)), explicit);
        assert_eq!(
            advertise(primary, bind, None),
            RouteSet::new(primary, [bind])
        );
        Ok(())
    }

    #[test]
    fn cold_routes_and_probe_failures_are_not_content_misses() -> anyhow::Result<()> {
        let primary = Route::unbound("192.0.2.1:10501".parse()?);
        let alternate = Route::unbound("[2001:db8::1]:10501".parse()?);
        let routes = RouteSet::new(primary.address, [alternate.address]);
        let peer = PeerId::from_digest([3; 32]);
        let other = PeerId::from_digest([4; 32]);
        let book = RouteBook::default();
        let transfer = Transfer::DownloadCas(16 << 20);
        let plans = || book.delivery_routes(peer, Role::Node, &routes, transfer);
        let cold = plans();
        assert_eq!(cold.len(), 2);
        assert!(cold.iter().all(|route| !route.measured));
        assert!(
            book.estimated_cost(peer, Role::Node, &routes, transfer)
                .is_none()
        );
        book.observe(peer, Role::Node, primary, Some(Duration::from_millis(90)));
        book.probe_failed(peer, Role::Node, primary);
        assert_eq!(plans()[0].address, primary);
        assert!(plans()[0].measured);
        // An actual transport failure suppresses only that concrete peer
        // path, not its alternatives or another identity at the same address.
        book.observe(peer, Role::Node, primary, None);
        // A caller may still have the original ranking in flight.
        assert!(!book.delivery_allowed(peer, Role::Node, primary));
        assert!(book.delivery_allowed(peer, Role::Node, alternate));
        assert!(book.delivery_allowed(other, Role::Node, primary));
        let remaining = plans();
        assert_eq!(remaining.len(), 1);
        assert_eq!(remaining[0].address, alternate);
        assert!(!remaining[0].measured);
        assert_eq!(
            book.delivery_routes(other, Role::Node, &routes, transfer)
                .len(),
            2
        );
        book.observe(peer, Role::Node, primary, Some(Duration::from_millis(90)));
        assert!(plans()[0].measured);
        assert!(book.delivery_allowed(peer, Role::Node, primary));
        Ok(())
    }

    #[test]
    fn previously_working_route_can_recover_during_transfer_cooldown() -> anyhow::Result<()> {
        let primary = Route::unbound("192.0.2.1:10501".parse()?);
        let cold = Route::unbound("192.0.2.2:10501".parse()?);
        let routes = RouteSet::new(primary.address, [cold.address]);
        let peer = PeerId::from_digest([3; 32]);
        let book = RouteBook::default();
        let role = Role::Node;
        let transfer = Transfer::DownloadCas(16 << 20);
        book.observe(peer, role, primary, Some(Duration::from_millis(5)));
        book.observe(peer, role, cold, None);
        book.observe(peer, role, primary, None);
        let key = Key {
            peer,
            role,
            address: primary,
        };
        let recovery_at = book
            .samples
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(&key)
            .ok_or_else(|| anyhow::anyhow!("missing recovery sample"))?
            .pending_until;
        assert!(
            book.delivery_routes(peer, role, &routes, transfer)
                .is_empty()
        );
        assert!(
            book.reserve_at(
                peer,
                role,
                &routes,
                recovery_at
                    .checked_sub(Duration::from_millis(1))
                    .ok_or_else(|| anyhow::anyhow!("recovery time underflow"))?
            )
            .is_empty()
        );
        let probes = book.reserve_at(peer, role, &routes, recovery_at);
        assert_eq!(probes.len(), 1);
        assert_eq!(probes[0].address, primary);
        book.observe(peer, role, primary, None);
        assert!(book.reserve_at(peer, role, &routes, recovery_at).is_empty());
        book.observe(peer, role, primary, Some(Duration::from_millis(5)));
        let recovered = book.delivery_routes(peer, role, &routes, transfer);
        assert_eq!(recovered.len(), 1);
        assert_eq!(recovered[0].address, primary);
        assert!(recovered[0].measured);
        Ok(())
    }

    #[cfg(all(target_os = "linux", feature = "native-store"))]
    #[test]
    fn chunked_body_completion_reports_encoded_bytes_only_after_eof() -> anyhow::Result<()> {
        use std::io::Read as _;
        let peer = PeerId::from_digest([9; 32]);
        let address = Route::unbound("192.0.2.1:10501".parse()?);
        let book = Arc::new(RouteBook::default());
        let make = |length| {
            RouteMeasurement::reader(
                io::Cursor::new([1_u8, 2, 3, 4]),
                Arc::clone(&book),
                peer,
                Role::Node,
                address,
                (length, 1024 * 1024),
                ConnectionPath::default(),
            )
        };
        let mut reader = make(None);
        let completion = reader.observer_mut().completion();
        reader.read_exact(&mut [0; 4])?;
        assert_eq!(reader.read(&mut [])?, 0);
        assert!(completion.get().is_none());
        assert_eq!(reader.read(&mut [0; 1])?, 0);
        assert_eq!(completion.get().map(|body| body.encoded_bytes), Some(4));
        let mut truncated = make(Some(5));
        let completion = truncated.observer_mut().completion();
        let mut bytes = Vec::new();
        truncated.read_to_end(&mut bytes)?;
        assert!(completion.get().is_none());
        let mut abandoned = make(None);
        let completion = abandoned.observer_mut().completion();
        abandoned.read_exact(&mut [0; 1])?;
        drop(abandoned);
        assert!(completion.get().is_none());
        Ok(())
    }

    #[test]
    fn route_selection_distinguishes_latency_and_direction() -> anyhow::Result<()> {
        let primary = "192.0.2.1:10501".parse()?;
        let lan = "198.51.100.1:10501".parse()?;
        let routes = RouteSet::new(primary, [lan]);
        let peer = PeerId::from_digest([1; 32]);
        let book = RouteBook::default();
        book.observe(
            peer,
            Role::Node,
            Route::unbound(primary),
            Some(Duration::from_millis(1)),
        );
        book.observe(
            peer,
            Role::Node,
            Route::unbound(lan),
            Some(Duration::from_millis(10)),
        );
        for (address, upload, download) in [(primary, 2, 100), (lan, 100, 2)] {
            book.transferred(
                peer,
                Role::Node,
                Route::unbound(address),
                Transfer::UploadWire(upload << 20),
                Duration::from_secs(1),
                ConnectionPath::reported(None),
            );
            book.transferred(
                peer,
                Role::Node,
                Route::unbound(address),
                Transfer::DownloadWire(download << 20),
                Duration::from_secs(1),
                ConnectionPath::reported(None),
            );
        }
        assert_eq!(
            book.ordered(peer, Role::Node, &routes, None),
            [Route::unbound(primary), Route::unbound(lan)]
        );
        assert_eq!(
            book.ordered(
                peer,
                Role::Node,
                &routes,
                Some(Transfer::UploadWire(100 << 20))
            ),
            [Route::unbound(lan), Route::unbound(primary)]
        );
        assert_eq!(
            book.ordered(
                peer,
                Role::Node,
                &routes,
                Some(Transfer::DownloadWire(100 << 20))
            ),
            [Route::unbound(primary), Route::unbound(lan)]
        );
        Ok(())
    }
    #[test]
    fn translated_socket_views_are_independent_and_missing_metadata_stays_unknown()
    -> anyhow::Result<()> {
        // Both source and destination translation, with no address in common.
        let peer_path = "10.1.0.4,198.51.100.7".parse()?;
        let caller_path = "10.2.0.9,203.0.113.8".parse()?;
        let connection = ConnectionPath::from_endpoints(
            Some(peer_path),
            Some("10.2.0.9:43210".parse()?),
            Some("203.0.113.8:10501".parse()?),
        );
        assert_eq!(connection.reported, Some(peer_path));
        assert_eq!(connection.caller_path, Some(caller_path));
        assert_eq!(connection.local, Some(caller_path.local));
        let unknown = ConnectionPath::from_endpoints(Some(peer_path), None, None);
        assert!(unknown.local.is_none());
        assert!(unknown.caller_path.is_none());
        let now = Instant::now();
        let rate = updated_rate(None, connection, 100 << 20, now);
        let moved = ConnectionPath::from_endpoints(
            Some(peer_path),
            Some("10.3.0.9:43210".parse()?),
            Some("203.0.113.8:10501".parse()?),
        );
        assert!(rate.conflicts_with(moved));
        assert!(!rate.conflicts_with(unknown));
        assert_eq!(
            updated_rate(Some(rate), moved, 10 << 20, now).bytes_per_second,
            10 << 20
        );
        Ok(())
    }

    #[test]
    fn peer_report_and_caller_route_changes_invalidate_only_matching_direction()
    -> anyhow::Result<()> {
        let endpoint = "203.0.113.8:10501".parse()?;
        let routes = RouteSet::new(endpoint, []);
        let address = Route::unbound(endpoint);
        let peer = PeerId::from_digest([9; 32]);
        let book = RouteBook::default();
        let reported = Some("10.1.0.4,198.51.100.7".parse()?);
        let original = ConnectionPath::from_endpoints(
            reported,
            Some("10.2.0.9:43210".parse()?),
            Some(endpoint),
        );
        let moved = ConnectionPath::from_endpoints(
            reported,
            Some("10.3.0.9:43210".parse()?),
            Some(endpoint),
        );
        book.observe_path(
            peer,
            Role::Scheduler,
            address,
            Some(Duration::from_millis(90)),
            original,
        );
        for transfer in [
            Transfer::DownloadWire(16 << 20),
            Transfer::UploadWire(16 << 20),
        ] {
            book.transferred(
                peer,
                Role::Scheduler,
                address,
                transfer,
                Duration::from_secs(1),
                original,
            );
        }
        let download = book.best_rate(peer, Role::Scheduler, &routes, Transfer::DownloadWire(0));
        assert_eq!(
            download.and_then(|rate| rate.caller_path),
            original.caller_path
        );
        book.observe_path(
            peer,
            Role::Scheduler,
            address,
            Some(Duration::from_millis(90)),
            moved,
        );
        assert!(
            book.best_rate(peer, Role::Scheduler, &routes, Transfer::DownloadWire(0))
                .is_none()
        );
        // A download probe cannot infer that an independent upload path changed.
        assert_eq!(
            book.best_rate(peer, Role::Scheduler, &routes, Transfer::UploadWire(0)),
            download
        );
        book.transferred(
            peer,
            Role::Scheduler,
            address,
            Transfer::UploadWire(4 << 20),
            Duration::from_secs(1),
            moved,
        );
        let changed = book
            .best_rate(peer, Role::Scheduler, &routes, Transfer::UploadWire(0))
            .ok_or_else(|| anyhow::anyhow!("missing translated upload rate"))?;
        assert_eq!(changed.caller_path, moved.caller_path);
        assert_eq!(changed.bytes_per_second, 4 << 20);
        Ok(())
    }

    #[test]
    fn ranked_route_keeps_the_wire_rate_from_its_own_snapshot() -> anyhow::Result<()> {
        let endpoint = "192.0.2.1:10501".parse()?;
        let address = Route::unbound(endpoint);
        let routes = RouteSet::new(endpoint, []);
        let peer = PeerId::from_digest([1; 32]);
        let book = RouteBook::default();
        let first = "192.0.2.1,192.0.2.2".parse()?;
        let second = "192.0.2.1,192.0.2.3".parse()?;
        book.observe_path(
            peer,
            Role::Scheduler,
            address,
            Some(Duration::from_millis(1)),
            ConnectionPath::reported(Some(first)),
        );
        book.transferred(
            peer,
            Role::Scheduler,
            address,
            Transfer::DownloadWire(16 << 20),
            Duration::from_secs(1),
            ConnectionPath::reported(Some(first)),
        );
        let ranked = book.ranked(
            peer,
            Role::Scheduler,
            &routes,
            Some(Transfer::DownloadWire(4 << 20)),
            false,
        );
        book.observe_path(
            peer,
            Role::Scheduler,
            address,
            Some(Duration::from_millis(1)),
            ConnectionPath::reported(Some(second)),
        );
        assert_eq!(
            ranked.first().and_then(|route| route.wire_rate),
            Some(CachePathRate {
                path: first,
                caller_path: Some(NetworkPath::new(first.remote, first.local)),
                bytes_per_second: 16 << 20
            })
        );
        assert!(
            book.best_rate(peer, Role::Scheduler, &routes, Transfer::DownloadWire(0))
                .is_none()
        );
        Ok(())
    }

    #[test]
    fn changed_source_does_not_reuse_rate_or_invalidate_other_pool() -> anyhow::Result<()> {
        let primary = "192.0.2.1:10501".parse()?;
        let peer = PeerId::from_digest([1; 32]);
        let routes = RouteSet::new(primary, []);
        let book = RouteBook::default();
        let first = "192.0.2.1,192.0.2.2".parse()?;
        let second = "192.0.2.1,192.0.2.3".parse()?;
        book.observe_path(
            peer,
            Role::Scheduler,
            Route::unbound(primary),
            Some(Duration::from_millis(1)),
            ConnectionPath::reported(Some(first)),
        );
        for transfer in [
            Transfer::UploadWire(32 << 20),
            Transfer::DownloadWire(32 << 20),
        ] {
            book.transferred(
                peer,
                Role::Scheduler,
                Route::unbound(primary),
                transfer,
                Duration::from_secs(1),
                ConnectionPath::reported(Some(first)),
            );
        }
        assert_eq!(
            book.best_rate(peer, Role::Scheduler, &routes, Transfer::DownloadWire(0))
                .map(|rate| rate.path),
            Some(first)
        );
        book.observe_path(
            peer,
            Role::Scheduler,
            Route::unbound(primary),
            Some(Duration::from_millis(1)),
            ConnectionPath::reported(Some(second)),
        );
        assert!(
            book.best_rate(peer, Role::Scheduler, &routes, Transfer::DownloadWire(0))
                .is_none()
        );
        assert_eq!(
            book.best_rate(peer, Role::Scheduler, &routes, Transfer::UploadWire(0)),
            Some(CachePathRate {
                path: first,
                caller_path: Some(NetworkPath::new(first.remote, first.local)),
                bytes_per_second: 32 << 20
            })
        );
        book.transferred(
            peer,
            Role::Scheduler,
            Route::unbound(primary),
            Transfer::UploadWire(4 << 20),
            Duration::from_secs(1),
            ConnectionPath::reported(Some(second)),
        );
        assert_eq!(
            book.best_rate(peer, Role::Scheduler, &routes, Transfer::UploadWire(0)),
            Some(CachePathRate {
                path: second,
                caller_path: Some(NetworkPath::new(second.remote, second.local)),
                bytes_per_second: 4 << 20
            })
        );
        Ok(())
    }
    #[test]
    fn adaptive_delivery_requires_verified_body_not_only_rtt_or_wire_rate() -> anyhow::Result<()> {
        let peer = PeerId::from_digest([9; 32]);
        let address = Route::unbound("192.0.2.1:10501".parse()?);
        let routes = RouteSet::new(address.address, []);
        let connection = ConnectionPath::reported(Some("192.0.2.1,192.0.2.2".parse()?));
        let book = RouteBook::default();
        let transfer = Transfer::DownloadCas(16 << 20);
        let current = || book.delivery_routes(peer, Role::Node, &routes, transfer);
        assert!(current().iter().all(|route| !route.verified));
        book.observe_path(
            peer,
            Role::Node,
            address,
            Some(Duration::from_millis(90)),
            connection,
        );
        book.transferred(
            peer,
            Role::Node,
            address,
            Transfer::DownloadWire(8 << 20),
            Duration::from_secs(1),
            connection,
        );
        assert!(current().iter().all(|route| !route.verified));
        book.verified_transfer(
            peer,
            address,
            connection,
            transfer,
            Some(8 << 20),
            Duration::from_secs(1),
        );
        let priced = current()
            .into_iter()
            .find(|route| route.address == address)
            .ok_or_else(|| anyhow::anyhow!("no measured route"))?;
        assert!(priced.verified);
        assert_eq!(priced.cost, 1_090_000_000);
        // Actual caller-route change invalidates the logical service sample.
        let moved = ConnectionPath {
            caller_path: Some("192.0.2.3,192.0.2.1".parse()?),
            local: Some("192.0.2.3".parse()?),
            ..connection
        };
        book.observe_path(
            peer,
            Role::Node,
            address,
            Some(Duration::from_millis(90)),
            moved,
        );
        assert!(current().iter().all(|route| !route.verified));
        Ok(())
    }

    #[test]
    fn upload_and_download_logical_service_are_independent() -> anyhow::Result<()> {
        let peer = PeerId::from_digest([9; 32]);
        let address = Route::unbound("192.0.2.1:10501".parse()?);
        let routes = RouteSet::new(address.address, []);
        let path = "192.0.2.1,192.0.2.2".parse()?;
        let connection = ConnectionPath::reported(Some(path));
        let book = RouteBook::default();
        book.observe_path(
            peer,
            Role::Node,
            address,
            Some(Duration::from_millis(90)),
            connection,
        );
        book.transferred(
            peer,
            Role::Node,
            address,
            Transfer::UploadWire(4 << 20),
            Duration::from_secs(2),
            connection,
        );
        assert_eq!(book.peer_transfer_rates(Transfer::UploadCas(4 << 20)), []);
        book.verified_transfer(
            peer,
            address,
            connection,
            Transfer::UploadCas(16 << 20),
            Some(4 << 20),
            Duration::from_secs(2),
        );
        book.verified_transfer(
            peer,
            address,
            connection,
            Transfer::DownloadCas(16 << 20),
            Some(8 << 20),
            Duration::from_secs(1),
        );
        assert_eq!(
            book.peer_transfer_rates(Transfer::UploadCas(4 << 20)),
            [PeerTransferRate {
                peer,
                path,
                caller_path: Some(NetworkPath::new(path.remote, path.local)),
                logical_bytes_per_second: 8 << 20,
                wire_per_mille: 250,
            }]
        );
        assert_eq!(
            book.peer_transfer_rates(Transfer::DownloadCas(4 << 20)),
            [PeerTransferRate {
                peer,
                path,
                caller_path: Some(NetworkPath::new(path.remote, path.local)),
                logical_bytes_per_second: 16 << 20,
                wire_per_mille: 500,
            }]
        );
        assert_eq!(
            book.estimated_cost(peer, Role::Node, &routes, Transfer::UploadCas(16 << 20)),
            Some(2_090_000_000)
        );
        assert_eq!(
            book.estimated_cost(peer, Role::Node, &routes, Transfer::UploadWire(16 << 20)),
            Some(8_090_000_000)
        );
        // A probe that follows a different caller-local route invalidates
        // download evidence, not the independently verified upload service.
        let moved = ConnectionPath {
            caller_path: Some("10.2.0.7,203.0.113.8".parse()?),
            local: Some("10.2.0.7".parse()?),
            ..connection
        };
        book.observe_path(
            peer,
            Role::Node,
            address,
            Some(Duration::from_millis(90)),
            moved,
        );
        assert_eq!(
            book.peer_transfer_rates(Transfer::DownloadCas(4 << 20)),
            [] as [crate::build_runtime::wire::PeerTransferRate; 0]
        );
        assert_eq!(
            book.peer_transfer_rates(Transfer::UploadCas(4 << 20))[0].caller_path,
            connection.caller_path
        );
        Ok(())
    }

    #[cfg(all(target_os = "linux", feature = "native-store"))]
    #[test]
    fn original_archive_cost_does_not_inherit_cas_compression_ratio() -> anyhow::Result<()> {
        let peer = PeerId::from_digest([9; 32]);
        let address = Route::unbound("192.0.2.1:10501".parse()?);
        let routes = RouteSet::new(address.address, []);
        let connection = ConnectionPath::reported(Some("192.0.2.1,192.0.2.2".parse()?));
        let book = RouteBook::default();
        book.observe_path(
            peer,
            Role::Node,
            address,
            Some(Duration::from_millis(90)),
            connection,
        );
        book.transferred(
            peer,
            Role::Node,
            address,
            Transfer::DownloadWire(4 << 20),
            Duration::from_secs(1),
            connection,
        );
        book.verified_transfer(
            peer,
            address,
            connection,
            Transfer::DownloadCas(16 << 20),
            Some(4 << 20),
            Duration::from_secs(1),
        );

        let bytes = 16 << 20;
        assert_eq!(
            book.estimated_cost(peer, Role::Node, &routes, Transfer::DownloadCas(bytes)),
            Some(1_090_000_000)
        );
        assert_eq!(
            book.estimated_cost(peer, Role::Node, &routes, Transfer::DownloadWire(bytes)),
            Some(4_090_000_000)
        );
        Ok(())
    }

    #[cfg(all(target_os = "linux", feature = "native-store"))]
    #[test]
    fn only_verified_current_peer_rates_enter_the_snapshot() -> anyhow::Result<()> {
        let peer = PeerId::from_digest([1; 32]);
        let endpoint = "192.168.76.1:10501".parse()?;
        let path = "192.168.76.1,192.168.76.2".parse()?;
        let book = RouteBook::default();
        book.observe_path(
            peer,
            Role::Node,
            Route::unbound(endpoint),
            Some(Duration::from_millis(2)),
            ConnectionPath::reported(Some(path)),
        );
        book.transferred(
            peer,
            Role::Node,
            Route::unbound(endpoint),
            Transfer::DownloadWire(4 << 20),
            Duration::from_secs(1),
            ConnectionPath::reported(Some(path)),
        );
        assert_eq!(
            book.peer_transfer_rates(Transfer::DownloadCas(4 << 20)),
            [] as [sccache_build::wire::PeerTransferRate; 0]
        );
        book.verified_transfer(
            peer,
            Route::unbound(endpoint),
            ConnectionPath::reported(Some(path)),
            Transfer::DownloadCas(8 << 20),
            Some(4 << 20),
            Duration::from_secs(1),
        );
        assert_eq!(
            book.peer_transfer_rates(Transfer::DownloadCas(4 << 20)),
            [PeerTransferRate {
                peer,
                path,
                caller_path: Some(NetworkPath::new(path.remote, path.local)),
                logical_bytes_per_second: 8 << 20,
                wire_per_mille: 500,
            }]
        );
        book.observe_path(
            peer,
            Role::Node,
            Route::unbound(endpoint),
            Some(Duration::from_millis(2)),
            ConnectionPath::reported(Some("192.168.76.1,192.168.76.3".parse()?)),
        );
        assert_eq!(
            book.peer_transfer_rates(Transfer::DownloadCas(4 << 20)),
            [] as [sccache_build::wire::PeerTransferRate; 0]
        );
        Ok(())
    }
}
