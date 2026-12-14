//! Native placement prediction over verified content, worker timing and
//! directional shared-link observations.
use super::{ServerDetails, ServerRegistry};
mod cost;
pub use cost::DeliveryMix;
mod delivery;
use delivery::{DeliveryRates, DirectInputs, InputTraffic};
mod exploration;
pub use cost::{ActionClass, ActionCost, AssignedNative, CostBook, WorkerScope, start_checkpoint};
mod milestone;
pub use milestone::Milestone;
pub(super) mod pipeline;
mod retained;
pub use exploration::{Exploration, choose_worker};
pub use retained::RecentResidency;
use sccache::{
    build_runtime::{
        Direction, DirectionSnapshot, NetworkPath, NetworkSnapshot, PackageCatalog, Peer,
        SharedCapacity, TransferDemand, transfer_seconds,
        wire::{
            CachePathRate, ClientDeliveryRates, InterfaceReport, InterfaceTraffic, PeerTransferRate,
        },
    },
    dist::{self, ServerId},
};
use std::collections::{BTreeMap, BTreeSet};

const LOCAL_CAS_PRIOR: u64 = 128 << 20;

fn local_cas_for(
    receiver: Option<&(ServerId, ClientDeliveryRates)>,
    worker: Peer,
) -> Option<sccache::build_runtime::wire::LocalCasRates> {
    let (requester, rates) = receiver?;
    (worker.principal() == Peer::Node(*requester))
        .then_some(rates.local_cas)
        .flatten()
}

pub(super) fn local_write_rate(
    receiver: Option<&(ServerId, ClientDeliveryRates)>,
    worker: Peer,
) -> Option<u64> {
    local_cas_for(receiver, worker)
        .map(|local| local.write_bytes_per_second.unwrap_or(LOCAL_CAS_PRIOR))
}

pub struct NativeTransferPlan<'a> {
    packages: Option<&'a PackageCatalog>,
    send: DirectionSnapshot,
    send_demands: BTreeMap<Peer, TransferDemand>,
    send_baseline: BTreeMap<Peer, f64>,
    path_rates: BTreeMap<Peer, PlacementPathRates>,
    direct_inputs: BTreeMap<Peer, DirectInputs>,
    worker_interfaces: BTreeMap<Peer, InterfaceReport>,
    receiver: Option<&'a (ServerId, ClientDeliveryRates)>,
    remote_fraction: u64,
    delivery_fractions: BTreeMap<ServerId, DeliveryMix>,
    existing: BTreeMap<Peer, pipeline::ExistingServices>,
    observed_at: std::time::Instant,
}

const fn directional_rate(
    rates: PlacementPathRates,
    direction: Direction,
) -> Option<PlacementPathRate> {
    match direction {
        Direction::Send => rates.download,
        Direction::Receive => rates.upload,
    }
}

fn predicted_peer(peer: Peer, rate: Option<PlacementPathRate>) -> Peer {
    rate.and_then(|rate| rate.path)
        .map_or(peer, |path| peer.on_path(path))
}

#[derive(Clone, Copy)]
struct PlacementPathRate {
    path: Option<NetworkPath>,
    bytes_per_second: u64,
}

#[derive(Clone, Copy)]
pub(super) struct PlacementPathRates {
    download: Option<PlacementPathRate>,
    upload: Option<PlacementPathRate>,
}

fn duration(seconds: f64) -> std::time::Duration {
    std::time::Duration::try_from_secs_f64(seconds).unwrap_or(std::time::Duration::MAX)
}

fn active_on_other_paths(network: &DirectionSnapshot, peer: Peer) -> u128 {
    network
        .peers
        .iter()
        .filter(|(other, _)| **other != peer && other.principal() == peer.principal())
        .map(|(_, capacity)| u128::from(capacity.active_remaining_bytes))
        .sum()
}

fn active_demands(network: &DirectionSnapshot) -> BTreeMap<Peer, TransferDemand> {
    network
        .peers
        .iter()
        .filter(|(_, capacity)| capacity.active_remaining_bytes > 0)
        .map(|(&peer, capacity)| {
            (
                peer,
                TransferDemand {
                    bytes: u128::from(capacity.active_remaining_bytes),
                    bytes_per_second: if capacity.observed_bytes_per_second == 0 {
                        128 << 20
                    } else {
                        capacity.observed_bytes_per_second
                    },
                },
            )
        })
        .collect()
}

fn marginal_completion(
    network: &DirectionSnapshot,
    demands: &BTreeMap<Peer, TransferDemand>,
    baseline: &BTreeMap<Peer, f64>,
    peer: Peer,
    demand: TransferDemand,
    direction: Direction,
) -> (f64, f64) {
    let relevant = |other: Peer| {
        other == peer
            || (direction == Direction::Send
                && matches!(peer.principal(), Peer::Node(_))
                && other.principal() == peer.principal())
    };
    if network.shared.is_empty() {
        let completion = transfer_seconds(demand.bytes, demand.bytes_per_second);
        let other_completion = demands
            .iter()
            .filter(|(other, _)| **other != peer && relevant(**other))
            .map(|(_, other)| transfer_seconds(other.bytes, other.bytes_per_second))
            .fold(0.0, f64::max);
        return (completion.max(other_completion), 0.0);
    }
    let mut updated = demands.clone();
    updated.insert(peer, demand);
    let after = network.finish_times(&updated);
    let externality = baseline
        .iter()
        .filter(|(other, _)| other.principal() != peer.principal())
        .map(|(other, before)| (after.get(other).copied().unwrap_or(*before) - before).max(0.0))
        .sum();
    let completion = after
        .iter()
        .filter(|(other, _)| relevant(**other))
        .map(|(_, &seconds)| seconds)
        .fold(0.0, f64::max);
    (completion, externality)
}

/// Turn known physical interface capacity and observed local path cohorts
/// into the same simultaneous resource constraints as the existing meter.
fn scheduler_constraints(
    snapshot: &mut DirectionSnapshot,
    report: &InterfaceReport,
    direction: Direction,
    candidates: impl Iterator<Item = Peer>,
) {
    let peers = snapshot
        .peers
        .keys()
        .copied()
        .chain(candidates)
        .filter(|peer| peer.path().is_some())
        .collect::<BTreeSet<_>>();
    let mut add = |members: BTreeSet<Peer>, capacity: u64| {
        if members.len() < 2 {
            return;
        }
        if let Some(group) = snapshot
            .shared
            .iter_mut()
            .find(|group| group.members == members)
        {
            group.bytes_per_second = group.bytes_per_second.min(capacity);
        } else {
            snapshot.shared.push(SharedCapacity {
                members,
                bytes_per_second: capacity,
            });
        }
    };
    for interface in &report.interfaces {
        if let Some(capacity) = interface.available(direction) {
            add(
                peers
                    .iter()
                    .copied()
                    .filter(|peer| {
                        peer.path()
                            .is_some_and(|path| interface.addresses.contains(&path.local))
                    })
                    .collect(),
                capacity,
            );
        }
    }
    for overlap in &report.overlaps {
        if overlap.flows.iter().all(|flow| flow.direction == direction) {
            add(
                peers
                    .iter()
                    .copied()
                    .filter(|peer| {
                        peer.path()
                            .is_some_and(|path| overlap.flows.iter().any(|flow| flow.path == path))
                    })
                    .collect(),
                overlap.bytes_per_second,
            );
        }
    }
}

fn interface_rate(
    report: &InterfaceReport,
    address: std::net::IpAddr,
    direction: Direction,
    rate: u64,
) -> u64 {
    report
        .at(address)
        .and_then(|interface| interface.available(direction))
        .map_or(rate, |available| rate.min(available))
}

// Each endpoint supplies its own socket view. In particular, never infer a
// caller interface by reversing the accepting endpoint's path through NAT.
struct PathEndpoints<'a> {
    sender: Option<&'a InterfaceTraffic>,
    receiver: Option<&'a InterfaceTraffic>,
}

impl<'a> PathEndpoints<'a> {
    fn new(
        path: NetworkPath,
        caller_path: Option<NetworkPath>,
        acceptor: Option<&'a InterfaceReport>,
        caller: Option<&'a InterfaceReport>,
        direction: Direction,
    ) -> Self {
        let accepting = acceptor.and_then(|report| report.at(path.local));
        let initiating =
            caller_path.and_then(|path| caller.and_then(|report| report.at(path.local)));
        match direction {
            Direction::Send => Self {
                sender: accepting,
                receiver: initiating,
            },
            Direction::Receive => Self {
                sender: initiating,
                receiver: accepting,
            },
        }
    }

    fn capacity(&self) -> u64 {
        self.sender
            .and_then(|link| link.available(Direction::Send))
            .unwrap_or(u64::MAX)
            .min(
                self.receiver
                    .and_then(|link| link.available(Direction::Receive))
                    .unwrap_or(u64::MAX),
            )
    }

    fn stream_pressure(&self) -> u32 {
        self.sender
            .map_or(0, |link| link.send.active_streams)
            .max(self.receiver.map_or(0, |link| link.receive.active_streams))
    }
}

fn peer_logical_rate(
    rate: PeerTransferRate,
    source: Option<&InterfaceReport>,
    receiver: &InterfaceReport,
) -> u64 {
    let endpoints = PathEndpoints::new(
        rate.path,
        rate.caller_path,
        source,
        Some(receiver),
        Direction::Send,
    );
    let logical = (u128::from(endpoints.capacity()) * 1000
        / u128::from(rate.wire_per_mille.max(1)))
    .min(u128::from(rate.logical_bytes_per_second));
    u64::try_from(logical)
        .unwrap_or(rate.logical_bytes_per_second)
        .max(1)
}

/// Query package coverage only for blobs that could contribute to an
/// eligible receiver's transfer estimate. Each fresh snapshot can change
/// this subset; the actual delivery path still discovers its own misses.
pub(super) fn package_placement_inputs<'a>(
    candidates: impl Iterator<Item = &'a ServerDetails>,
    requested: &dist::NativeInputClosure,
    requested_count: u64,
) -> std::sync::Arc<dist::NativeInputBlobs> {
    let mut missing = dist::NativeInputBlobs::new();
    for details in candidates {
        let residency = pipeline::WorkerResidency::for_worker(details);
        residency.extend_missing(
            dist::NativeInputClosure::distinct_trees([requested]),
            &mut missing,
        );
        if u64::try_from(missing.len()).ok() == Some(requested_count) {
            break;
        }
    }
    std::sync::Arc::new(missing)
}

/// Build the bounded direct-source forecast from the exact input unions,
/// current receiver measurements and the source's authenticated residency.
fn direct_input_forecasts(
    servers: &ServerRegistry,
    requested: Option<&dist::NativeInputClosure>,
) -> BTreeMap<Peer, DirectInputs> {
    let mut forecasts = BTreeMap::new();
    let now = std::time::Instant::now();
    for (&receiver, details) in servers.iter() {
        let placement = &details.capabilities.native_placement;
        if placement.peer_download_rates.is_empty()
            || now.duration_since(details.last_seen)
                >= sccache_timing::timeouts().scheduler_placement_freshness()
        {
            continue;
        }
        let receiver_residency = pipeline::WorkerResidency::for_worker(details);
        let mut inputs = dist::NativeInputBlobs::new();
        receiver_residency.extend_missing(
            dist::NativeInputClosure::distinct_trees(requested).chain(
                pipeline::queued_input_trees(&details.jobs_assigned, placement),
            ),
            &mut inputs,
        );
        if inputs.is_empty() {
            continue;
        }
        let mut direct = DirectInputs::new();
        for rate in &placement.peer_download_rates {
            let Some(source) = servers.get(&rate.peer) else {
                continue;
            };
            if rate.peer == receiver
                || source.last_error.is_some()
                || now.duration_since(source.last_seen)
                    >= sccache_timing::timeouts().scheduler_placement_freshness()
            {
                continue;
            }
            let source_placement = &source.capabilities.native_placement;
            let residency = pipeline::WorkerResidency::for_worker(source);
            let logical_rate = peer_logical_rate(
                *rate,
                Some(&source_placement.interfaces),
                &placement.interfaces,
            );
            for (&id, &size) in &inputs {
                if residency.contains(id, size) {
                    direct
                        .entry(id)
                        .and_modify(|best| *best = (*best).max(logical_rate))
                        .or_insert(logical_rate);
                }
            }
        }
        if !direct.is_empty() {
            forecasts.insert(Peer::Node(receiver), direct);
        }
    }
    forecasts
}

fn path_rates(
    servers: &ServerRegistry,
    worker_interfaces: &BTreeMap<Peer, InterfaceReport>,
    scheduler: &InterfaceReport,
) -> BTreeMap<Peer, PlacementPathRates> {
    servers
        .iter()
        .filter_map(|(&id, details)| {
            let rates = details.capabilities.native_placement.cache_path_rates;
            if !rates.valid() {
                return None;
            }
            let peer = Peer::Node(id);
            let worker = worker_interfaces.get(&peer);
            let cap = |rate: CachePathRate, direction| {
                let endpoints = PathEndpoints::new(
                    rate.path,
                    rate.caller_path,
                    Some(scheduler),
                    worker,
                    direction,
                );
                PlacementPathRate {
                    path: Some(rate.path),
                    bytes_per_second: rate.bytes_per_second.min(endpoints.capacity()),
                }
            };
            // Original telemetry was validated at admission; the capped
            // rates may be smaller than the minimum measurement size.
            Some((
                peer,
                PlacementPathRates {
                    download: rates.download.map(|rate| cap(rate, Direction::Send)),
                    upload: rates.upload.map(|rate| cap(rate, Direction::Receive)),
                },
            ))
        })
        .collect()
}

/// Rank scheduler recovery candidates using the same measured directional
/// transport costs as ordinary publication. Direct peer delivery uses the
/// receiver's measurements instead, not scheduler-relative path rates.
pub struct PeerRecoveryPlan {
    receive: DirectionSnapshot,
    demands: BTreeMap<Peer, TransferDemand>,
    baseline: BTreeMap<Peer, f64>,
    rates: BTreeMap<Peer, PlacementPathRates>,
}

impl PeerRecoveryPlan {
    pub(super) fn rates(
        network: &NetworkSnapshot,
        servers: &ServerRegistry,
    ) -> BTreeMap<Peer, PlacementPathRates> {
        path_rates(servers, &worker_interfaces(servers), &network.interfaces)
    }

    pub(super) fn new(
        network: &NetworkSnapshot,
        rates: BTreeMap<Peer, PlacementPathRates>,
    ) -> Self {
        let (receive, demands) = scheduler_traffic(network, &rates, Direction::Receive);
        let baseline = receive.finish_times(&demands);
        Self {
            receive,
            demands,
            baseline,
            rates,
        }
    }

    pub(super) fn score(&self, id: ServerId, size: u64) -> f64 {
        let principal = Peer::Node(id);
        let rate = self.rates.get(&principal).and_then(|rates| rates.upload);
        let peer = predicted_peer(principal, rate);
        let fallback = u64::try_from(self.receive.wire_bytes(peer, 128_u128 << 20))
            .unwrap_or(u64::MAX)
            .max(1);
        let observed = self
            .receive
            .peers
            .get(&peer)
            .map_or(0, |capacity| capacity.observed_bytes_per_second);
        let bytes_per_second = rate
            .map_or(if observed == 0 { fallback } else { observed }, |rate| {
                rate.bytes_per_second
            });
        let pending = self.demands.get(&peer).map_or(0, |demand| demand.bytes);
        let (completion, externality) = marginal_completion(
            &self.receive,
            &self.demands,
            &self.baseline,
            peer,
            TransferDemand {
                bytes: pending.saturating_add(self.receive.wire_bytes(peer, u128::from(size))),
                bytes_per_second,
            },
            Direction::Receive,
        );
        completion + externality + 0.002
    }
}

fn worker_interfaces(servers: &ServerRegistry) -> BTreeMap<Peer, InterfaceReport> {
    servers
        .iter()
        .filter_map(|(&id, details)| {
            let placement = &details.capabilities.native_placement;
            (details.last_seen.elapsed()
                < sccache_timing::timeouts().scheduler_placement_freshness())
            .then(|| (Peer::Node(id), placement.interfaces.clone()))
        })
        .collect()
}

// One scheduler-relative forecast in either direction. Only the exact
// measured route receives its measured rate; other active paths retain
// their own service estimate and interface ceiling.
fn scheduler_traffic(
    network: &NetworkSnapshot,
    rates: &BTreeMap<Peer, PlacementPathRates>,
    direction: Direction,
) -> (DirectionSnapshot, BTreeMap<Peer, TransferDemand>) {
    let mut snapshot = match direction {
        Direction::Send => network.send.clone(),
        Direction::Receive => network.receive.clone(),
    };
    scheduler_constraints(
        &mut snapshot,
        &network.interfaces,
        direction,
        rates.iter().filter_map(|(&peer, rates)| {
            directional_rate(*rates, direction).map(|rate| predicted_peer(peer, Some(rate)))
        }),
    );
    let mut demands = active_demands(&snapshot);
    for (&peer, demand) in &mut demands {
        if let Some(path) = peer.path() {
            demand.bytes_per_second = interface_rate(
                &network.interfaces,
                path.local,
                direction,
                demand.bytes_per_second,
            );
        }
        if let Some(rate) = rates
            .get(&peer.principal())
            .and_then(|rates| directional_rate(*rates, direction))
            && peer.path() == rate.path
        {
            demand.bytes_per_second = rate.bytes_per_second;
        }
    }
    (snapshot, demands)
}

/// A requester uploads directly to the chosen worker. Never substitute
/// scheduler-relative observations for this link, even when it is unknown.
fn requester_upload_paths(
    requester: &ClientDeliveryRates,
    workers: &ServerRegistry,
    worker_interfaces: &BTreeMap<Peer, InterfaceReport>,
) -> (DirectionSnapshot, BTreeMap<Peer, PlacementPathRates>) {
    let mut snapshot = DirectionSnapshot::default();
    let mut paths = BTreeMap::new();
    for rate in &requester.uploads {
        let peer = Peer::Node(rate.peer);
        if !workers.contains_key(&rate.peer) || !rate.valid() {
            continue;
        }
        let path = rate.caller_path;
        // Both factors are bounded by PeerTransferRate::valid above.
        let wire = rate.logical_bytes_per_second * rate.wire_per_mille / 1000;
        let endpoints = PathEndpoints::new(
            rate.path,
            path,
            worker_interfaces.get(&peer),
            Some(&requester.interfaces),
            Direction::Receive,
        );
        let effective =
            wire.min(endpoints.capacity()).max(1) / (u64::from(endpoints.stream_pressure()) + 1);
        let effective = effective.max(1);
        snapshot.peers.insert(
            path.map_or(peer, |path| peer.on_path(path)),
            sccache::build_runtime::PeerCapacity {
                observed_bytes_per_second: effective,
                isolated_bytes_per_second: wire,
                wire_per_mille: rate.wire_per_mille,
                active_remaining_bytes: 0,
                body_bytes: 0,
            },
        );
        paths.insert(
            peer,
            PlacementPathRates {
                download: Some(PlacementPathRate {
                    path,
                    bytes_per_second: effective,
                }),
                upload: None,
            },
        );
    }
    scheduler_constraints(
        &mut snapshot,
        &requester.interfaces,
        Direction::Send,
        paths.iter().filter_map(|(&peer, rates)| {
            rates.download.map(|rate| predicted_peer(peer, Some(rate)))
        }),
    );
    (snapshot, paths)
}

impl<'a> NativeTransferPlan<'a> {
    pub(super) fn new(
        network: &'a NetworkSnapshot,
        servers: &ServerRegistry,
        packages: Option<&'a PackageCatalog>,
        requested: Option<&dist::NativeInputClosure>,
        receiver: Option<&'a (ServerId, ClientDeliveryRates)>,
    ) -> Self {
        let observed_at = std::time::Instant::now();
        let worker_interfaces = worker_interfaces(servers);
        if let Some((_, rates)) = receiver {
            let (send, path_rates) = requester_upload_paths(rates, servers, &worker_interfaces);
            // The other workers' queued jobs need not belong to this requester.
            // Their actual traffic is reflected in endpoint stream pressure;
            // the candidate's existing queue is modeled by publication_forecast.
            return Self {
                packages,
                send,
                path_rates,
                worker_interfaces,
                receiver,
                send_demands: BTreeMap::new(),
                send_baseline: BTreeMap::new(),
                direct_inputs: direct_input_forecasts(servers, requested),
                remote_fraction: 1_000_000,
                delivery_fractions: BTreeMap::new(),
                existing: BTreeMap::new(),
                observed_at,
            };
        }
        let path_rates = path_rates(servers, &worker_interfaces, &network.interfaces);
        let direct_inputs = direct_input_forecasts(servers, requested);
        let mut existing = BTreeMap::new();
        let (send, mut send_demands) = scheduler_traffic(network, &path_rates, Direction::Send);
        // Other workers' predicted input closures are only needed if they can
        // contend for a known shared resource. Avoid scanning them otherwise.
        if !send.shared.is_empty() {
            for (&id, details) in servers.iter() {
                let placement = &details.capabilities.native_placement;
                let rate = path_rates
                    .get(&Peer::Node(id))
                    .and_then(|rates| rates.download);
                let peer = predicted_peer(Peer::Node(id), rate);
                let Some(mut forecast) = WorkerForecast::new(details, None) else {
                    continue;
                };
                let rates = DeliveryRates::new(
                    &send,
                    peer,
                    placement.timing.transfer,
                    rate.map(|rate| rate.bytes_per_second),
                );
                forecast.observed = Some((details, observed_at));
                let services = pipeline::ExistingServices::new(
                    forecast,
                    rates,
                    direct_inputs.get(&Peer::Node(id)),
                );
                let traffic = services.traffic;
                existing.insert(Peer::Node(id), services);
                if traffic.wire_bytes > 0 {
                    let demand = Self::input_demand(
                        &send,
                        peer,
                        traffic,
                        rate.map(|rate| rate.bytes_per_second),
                    );
                    send_demands.insert(peer, demand);
                }
            }
        }
        let send_baseline = send.finish_times(&send_demands);
        Self {
            packages,
            send,
            send_demands,
            send_baseline,
            path_rates,
            direct_inputs,
            worker_interfaces,
            receiver,
            remote_fraction: 1_000_000,
            delivery_fractions: BTreeMap::new(),
            existing,
            observed_at,
        }
    }

    // With no shared paths or direct-source evidence, another worker's
    // reservation does not affect an unchanged candidate's placement cost.
    pub(super) fn independent_candidates(&self) -> bool {
        self.send.shared.is_empty() && self.direct_inputs.is_empty()
    }

    pub(super) const fn with_remote_fraction(mut self, fraction: u64) -> Self {
        self.remote_fraction = fraction;
        self
    }

    pub(super) fn with_delivery_fractions(
        mut self,
        fractions: BTreeMap<ServerId, DeliveryMix>,
    ) -> Self {
        self.delivery_fractions = fractions;
        self
    }

    fn local_cas(&self, worker: Peer) -> Option<sccache::build_runtime::wire::LocalCasRates> {
        local_cas_for(self.receiver, worker)
    }

    /// The same authenticated node may serve the selected result in process.
    /// Keep that service time separate from actual peer network traffic.
    fn client_completion(&self, worker: Peer, cost: ActionCost) -> f64 {
        let Some((_, rates)) = self.receiver else {
            return 0.0;
        };
        let prior =
            DeliveryMix::for_candidate(self.remote_fraction, self.local_cas(worker).is_some());
        let mix = match worker.principal() {
            Peer::Node(producer) => self
                .delivery_fractions
                .get(&producer)
                .copied()
                .unwrap_or(prior),
            _ => prior,
        };
        let (local, remote) = if rates.local_cas.is_some() {
            (mix.local, mix.remote)
        } else {
            (0, mix.remote + mix.local)
        };
        let bytes =
            |fraction| (u128::from(cost.result_bytes) * u128::from(fraction)).div_ceil(1_000_000);
        // Explicit unmeasured local prior, never an observed network path.
        let local_rate = rates
            .local_cas
            .and_then(|cas| cas.read_bytes_per_second)
            .unwrap_or(LOCAL_CAS_PRIOR);
        let direct_rate = match worker.principal() {
            Peer::Node(source) => rates
                .peers
                .binary_search_by_key(&source, |rate| rate.peer)
                .ok()
                .map(|index| rates.peers[index]),
            _ => None,
        };
        let rate = direct_rate.map_or(16 << 20, |route| {
            peer_logical_rate(
                route,
                self.worker_interfaces.get(&worker.principal()),
                &rates.interfaces,
            )
        });
        transfer_seconds(bytes(remote), rate) + transfer_seconds(bytes(local), local_rate)
    }

    fn input_demand(
        network: &DirectionSnapshot,
        peer: Peer,
        traffic: InputTraffic,
        current_wire_rate: Option<u64>,
    ) -> TransferDemand {
        let bytes = traffic
            .wire_bytes
            .saturating_sub(active_on_other_paths(network, peer));
        let active = network
            .peers
            .get(&peer)
            .map_or(0, |capacity| capacity.active_remaining_bytes);
        let fallback = traffic.effective_rate();
        TransferDemand {
            // Active worker input bytes already belong to the reserved input union.
            bytes: bytes.max(u128::from(active)),
            bytes_per_second: current_wire_rate.unwrap_or_else(|| network.rate(peer, fallback)),
        }
    }

    fn path_rate(&self, peer: Peer, direction: Direction) -> Option<PlacementPathRate> {
        self.path_rates
            .get(&peer.principal())
            .and_then(|rates| directional_rate(*rates, direction))
    }

    fn path_peer(&self, peer: Peer, direction: Direction) -> Peer {
        predicted_peer(peer, self.path_rate(peer, direction))
    }

    fn input_completion(&self, peer: Peer, traffic: InputTraffic) -> (f64, f64) {
        if traffic.wire_bytes == 0 {
            return (0.0, 0.0);
        }
        let rate = self.path_rate(peer, Direction::Send);
        let peer = predicted_peer(peer, rate);
        let demand = Self::input_demand(
            &self.send,
            peer,
            traffic,
            rate.map(|rate| rate.bytes_per_second),
        );
        // All paths already carrying this input union remain in the model.
        marginal_completion(
            &self.send,
            &self.send_demands,
            &self.send_baseline,
            peer,
            demand,
            Direction::Send,
        )
    }
}

#[derive(Debug, Clone, Copy, serde::Serialize)]
pub struct PlacementEstimate {
    pub(super) seconds: f64,
    pub(super) completion_seconds: f64,
    missing_input_union_bytes: u128,
    input_wire_bytes: u128,
    direct_input_bytes: u128,
    local_input_bytes: u128,
    pub(super) archive_bytes: u128,
    pub(super) inputs_ready_at: f64,
    pub(super) ready_at: f64,
    pub(super) negotiation_at: f64,
    pub(super) publication_at: f64,
    post_negotiation_seconds: f64,
    pub(super) cost: ActionCost,
}

/// Overlap compiler queue waiting
/// and input delivery. Include the measured
/// effective application service time and the marginal delay to other peers.
#[derive(Clone, Copy)]
pub struct WorkerForecast<'a> {
    pub capacity: f64,
    pub assigned: &'a pipeline::Assignments,
    pub placement: &'a dist::NativePlacement,
    pub recent: &'a RecentResidency,
    pub cost: ActionCost,
    pub(super) observed: Option<(&'a ServerDetails, std::time::Instant)>,
}

impl<'a> WorkerForecast<'a> {
    pub(super) fn new(details: &'a ServerDetails, cost: Option<ActionCost>) -> Option<Self> {
        details.capabilities.native_platform?;
        let placement = &details.capabilities.native_placement;
        Some(Self {
            capacity: details.cpu_capacity,
            assigned: &details.jobs_assigned,
            placement,
            recent: &details.recent_residency,
            cost: cost.unwrap_or_else(|| ActionCost::baseline(placement)),
            observed: Some((details, std::time::Instant::now())),
        })
    }
}

pub fn native_estimate(
    mut forecast: WorkerForecast<'_>,
    requested: &dist::NativeInputClosure,
    peer: Peer,
    plan: &NativeTransferPlan<'_>,
) -> PlacementEstimate {
    if let Some((worker, _)) = forecast.observed {
        forecast.observed = Some((worker, plan.observed_at));
    }
    let WorkerForecast {
        assigned,
        placement,
        recent,
        cost: action,
        ..
    } = forecast;
    let bytes = pipeline::missing_input_bytes(assigned, placement, recent, requested);
    let mut rates = DeliveryRates::new(
        &plan.send,
        plan.path_peer(peer, Direction::Send),
        placement.timing.transfer,
        plan.path_rate(peer, Direction::Send)
            .map(|rate| rate.bytes_per_second),
    );
    if plan.receiver.is_some() {
        // Retained archive and upstream reconstruction do not use the
        // requester's upload path. Unknown raw routes use the neutral peer prior.
        rates.archive = placement.timing.transfer.archive_download_bytes_per_second;
        if plan.path_rate(peer, Direction::Send).is_none() {
            rates.raw = 16 << 20;
        }
    }
    rates.local = local_write_rate(plan.receiver, peer);
    let direct = plan.direct_inputs.get(&peer.principal());
    let prepared = pipeline::PreparedPipeline::new(
        forecast,
        requested,
        plan.packages,
        rates,
        direct,
        plan.existing.get(&peer.principal()),
    );
    let (network, externality) = plan.input_completion(peer, prepared.traffic);
    let unconstrained = prepared.traffic.wire_time.as_secs_f64();
    if unconstrained > 0.0 {
        rates.contention = (network / unconstrained).max(1.0);
    }
    let adjusted = prepared.simulate(rates.contention);
    let ready_at = adjusted.ready_at;
    let negotiation_at = ready_at + action.phase.publication().as_secs_f64();
    // Already resident candidates do not increase the existing backlog.
    let externality = if bytes == 0 { 0.0 } else { externality };
    // The verified worker payload may arrive while metadata commits, but
    // final delivery is not successful until the receipt is authoritative.
    let commit = action.phase.commit().as_secs_f64();
    let delivery = plan.client_completion(peer, action).max(commit);
    let completion_seconds = negotiation_at + delivery;
    PlacementEstimate {
        ready_at,
        negotiation_at,
        inputs_ready_at: adjusted.inputs_ready_at,
        completion_seconds,
        publication_at: negotiation_at + commit,
        post_negotiation_seconds: delivery,
        missing_input_union_bytes: bytes,
        input_wire_bytes: adjusted.traffic.wire_bytes,
        direct_input_bytes: adjusted.traffic.direct_bytes,
        local_input_bytes: adjusted.traffic.local_bytes,
        archive_bytes: adjusted.traffic.archive_bytes,
        cost: action,
        seconds: completion_seconds + externality,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::peer::{
        Scheduler,
        scheduler_tests::{TestJobAuthorizer, fixture_compute_placement},
    };
    use sccache::build_runtime::PeerCapacity;
    use sccache::build_runtime::wire::EndpointFlow;
    use std::time::Duration;

    fn worker(port: u16) -> Peer {
        Peer::Node(ServerId::from_digest(std::array::from_fn(|index| {
            port.to_le_bytes()[index % 2]
        })))
    }

    fn constrained(a: Peer, b: Peer) -> DirectionSnapshot {
        DirectionSnapshot {
            peers: BTreeMap::from([(
                a,
                PeerCapacity {
                    observed_bytes_per_second: 100_000_000,
                    isolated_bytes_per_second: 100_000_000,
                    wire_per_mille: 1000,
                    active_remaining_bytes: 100_000_000,
                    body_bytes: 0,
                },
            )]),
            independent: Vec::new(),
            shared: vec![SharedCapacity {
                members: [a, b].into_iter().collect(),
                bytes_per_second: 100_000_000,
            }],
        }
    }

    #[test]
    fn native_shared_send_penalizes_new_contention_not_reusing_existing_backlog() {
        let a = worker(1);
        let b = worker(2);
        let c = worker(3);
        let network = NetworkSnapshot {
            send: constrained(a, b),
            receive: DirectionSnapshot::default(),
            interfaces: InterfaceReport::default(),
        };
        let plan = NativeTransferPlan::new(&network, &ServerRegistry::default(), None, None, None);
        assert_eq!(
            plan.input_completion(
                a,
                InputTraffic {
                    wire_bytes: 100_000_000,
                    archive_bytes: 0,
                    wire_time: Duration::from_secs(1),
                    ..InputTraffic::default()
                }
            ),
            (1.0, 0.0)
        );
        assert_eq!(
            plan.input_completion(
                b,
                InputTraffic {
                    wire_bytes: 100_000_000,
                    archive_bytes: 0,
                    wire_time: Duration::from_secs(1),
                    ..InputTraffic::default()
                }
            ),
            (2.0, 1.0)
        );
        assert_eq!(
            plan.input_completion(
                c,
                InputTraffic {
                    wire_bytes: 100_000_000,
                    archive_bytes: 0,
                    wire_time: Duration::from_secs(1),
                    ..InputTraffic::default()
                }
            ),
            (1.0, 0.0)
        );
        assert_eq!(
            plan.input_completion(b, InputTraffic::default()),
            (0.0, 0.0)
        );
    }

    #[test]
    fn changing_route_does_not_inherit_old_path_contention() -> anyhow::Result<()> {
        let a = worker(1);
        let b = worker(2);
        let overlay = "100.64.0.1,100.64.0.2".parse()?;
        let ethernet = "192.168.76.2,192.168.76.1".parse()?;
        let other_overlay = "100.64.0.1,100.64.0.3".parse()?;
        let network = NetworkSnapshot {
            send: constrained(a.on_path(overlay), b.on_path(other_overlay)),
            receive: DirectionSnapshot::default(),
            interfaces: InterfaceReport::default(),
        };
        let mut plan =
            NativeTransferPlan::new(&network, &ServerRegistry::default(), None, None, None);
        let traffic = InputTraffic {
            wire_bytes: 100_000_000,
            archive_bytes: 0,
            wire_time: Duration::from_secs(1),
            ..InputTraffic::default()
        };
        let rate = |path| PlacementPathRate {
            path: Some(path),
            bytes_per_second: 100_000_000,
        };
        plan.path_rates.insert(
            b,
            PlacementPathRates {
                download: Some(rate(other_overlay)),
                upload: None,
            },
        );
        assert_eq!(plan.input_completion(b, traffic), (2.0, 1.0));
        plan.path_rates.insert(
            b,
            PlacementPathRates {
                download: Some(rate(ethernet)),
                upload: None,
            },
        );
        assert_eq!(plan.input_completion(b, traffic), (1.0, 0.0));

        plan.path_rates.insert(
            a,
            PlacementPathRates {
                download: Some(rate(ethernet)),
                upload: None,
            },
        );
        assert_eq!(plan.input_completion(a, traffic), (1.0, 0.0));
        // 100 MB are already arriving over the overlay. Only the extra
        // 100 MB belongs to the newly selected route, not all 200 MB.
        let extra = InputTraffic {
            wire_bytes: 200_000_000,
            ..traffic
        };
        assert_eq!(plan.input_completion(a, extra), (1.0, 0.0));
        Ok(())
    }
    #[test]
    fn requester_upload_uses_direct_path_and_endpoint_pressure() -> anyhow::Result<()> {
        use sccache::{
            build_runtime::wire::{InterfaceDirection, InterfaceTraffic},
            dist::{SchedulerIncoming, ServerNonce},
        };
        let scheduler = Scheduler::new();
        let Peer::Node(id) = worker(1) else {
            unreachable!()
        };
        scheduler.handle_heartbeat_server(
            id,
            ServerNonce::new(),
            4.0,
            &[],
            Box::new(TestJobAuthorizer),
            dist::WorkerCapabilities {
                native_platform: Some(sccache::build_runtime::ContentId::of(b"test")),
                nonrandomized_address_space: false,
                native_placement: fixture_compute_placement(),
            },
        )?;
        let workers = scheduler.servers.lock().unwrap();
        let path: NetworkPath = "10.1.0.4,198.51.100.7".parse()?;
        let caller: NetworkPath = "10.2.0.9,203.0.113.8".parse()?;
        let mut rates = ClientDeliveryRates::default();
        rates.uploads.push(PeerTransferRate {
            peer: id,
            path,
            caller_path: Some(caller),
            logical_bytes_per_second: 40_000_000,
            wire_per_mille: 500,
        });
        rates.interfaces.interfaces.push(InterfaceTraffic {
            index: 1,
            addresses: vec![caller.local],
            nominal_capacity: Some(10_000_000),
            send: InterfaceDirection {
                active_streams: 1,
                ..InterfaceDirection::default()
            },
            receive: InterfaceDirection::default(),
        });
        // A decoy matching the caller's public destination must not be used
        // for the accepting worker. Its actual local address is authoritative.
        let worker_report = InterfaceReport {
            interfaces: vec![
                InterfaceTraffic {
                    index: 1,
                    addresses: vec![path.local],
                    nominal_capacity: Some(12_000_000),
                    send: InterfaceDirection::default(),
                    receive: InterfaceDirection::default(),
                },
                InterfaceTraffic {
                    index: 2,
                    addresses: vec![caller.remote],
                    nominal_capacity: Some(1_000_000),
                    send: InterfaceDirection::default(),
                    receive: InterfaceDirection::default(),
                },
            ],
            overlaps: Vec::new(),
        };
        let worker_interfaces = BTreeMap::from([(worker(1), worker_report)]);
        let (snapshot, paths) = requester_upload_paths(&rates, &workers, &worker_interfaces);
        let upload = paths[&worker(1)].download.unwrap();
        assert_eq!(upload.path, Some(caller));
        assert_eq!(upload.bytes_per_second, 5_000_000);
        assert_eq!(
            snapshot.wire_bytes(worker(1).on_path(caller), 40_000_000),
            20_000_000
        );
        let mut unknown = rates.clone();
        unknown.uploads[0].caller_path = None;
        let (unknown_snapshot, unknown_paths) =
            requester_upload_paths(&unknown, &workers, &worker_interfaces);
        assert_eq!(unknown_paths[&worker(1)].download.unwrap().path, None);
        assert!(unknown_snapshot.peers.contains_key(&worker(1)));
        assert_eq!(
            unknown_paths[&worker(1)].download.unwrap().bytes_per_second,
            12_000_000
        );
        let network = NetworkSnapshot {
            send: constrained(worker(1), worker(2)),
            ..NetworkSnapshot::default()
        };
        let requester = (ServerId::from_digest([9; 32]), rates);
        let plan = NativeTransferPlan::new(&network, &workers, None, None, Some(&requester));
        drop(workers);
        assert_eq!(
            plan.input_completion(
                worker(1),
                InputTraffic {
                    wire_bytes: 20_000_000,
                    ..InputTraffic::default()
                }
            ),
            (4.0, 0.0)
        );
        assert!(plan.path_rate(worker(2), Direction::Send).is_none());
        Ok(())
    }

    #[test]
    fn scheduler_forecasts_use_the_actual_direction_and_endpoint_views() -> anyhow::Result<()> {
        use sccache::{
            build_runtime::wire::{CachePathRates, InterfaceDirection, InterfaceTraffic},
            dist::{SchedulerIncoming, ServerNonce},
        };
        let scheduler = Scheduler::new();
        let Peer::Node(id) = worker(1) else {
            unreachable!()
        };
        let path: NetworkPath = "192.0.2.1,198.51.100.1".parse()?;
        let caller: NetworkPath = "10.0.0.4,203.0.113.1".parse()?;
        let old_path: NetworkPath = "192.0.2.2,198.51.100.1".parse()?;
        let mut placement = fixture_compute_placement();
        let measured = CachePathRate {
            path,
            caller_path: Some(caller),
            bytes_per_second: 100_000_000,
        };
        placement.cache_path_rates = CachePathRates {
            download: Some(measured),
            upload: Some(measured),
        };
        placement.interfaces.interfaces.push(InterfaceTraffic {
            index: 1,
            addresses: vec![caller.local],
            nominal_capacity: Some(100_000_000),
            send: InterfaceDirection {
                external_bytes_per_second: 80_000_000,
                total_bytes_per_second: 80_000_000,
                ..InterfaceDirection::default()
            },
            receive: InterfaceDirection {
                external_bytes_per_second: 60_000_000,
                total_bytes_per_second: 60_000_000,
                ..InterfaceDirection::default()
            },
        });
        scheduler.handle_heartbeat_server(
            id,
            ServerNonce::new(),
            4.0,
            &[],
            Box::new(TestJobAuthorizer),
            dist::WorkerCapabilities {
                native_platform: Some(sccache::build_runtime::ContentId::of(b"test")),
                nonrandomized_address_space: false,
                native_placement: placement,
            },
        )?;
        let workers = scheduler.servers.lock().unwrap();
        let peer = worker(1);
        let capacity = PeerCapacity {
            observed_bytes_per_second: 100_000_000,
            isolated_bytes_per_second: 100_000_000,
            wire_per_mille: 1000,
            active_remaining_bytes: 20_000_000,
            body_bytes: 0,
        };
        let direction = DirectionSnapshot {
            peers: BTreeMap::from([(peer.on_path(old_path), capacity)]),
            ..DirectionSnapshot::default()
        };
        let network = NetworkSnapshot {
            send: direction.clone(),
            receive: direction,
            interfaces: InterfaceReport {
                interfaces: vec![InterfaceTraffic {
                    index: 1,
                    addresses: vec![path.local],
                    nominal_capacity: Some(100_000_000),
                    send: InterfaceDirection {
                        external_bytes_per_second: 50_000_000,
                        total_bytes_per_second: 50_000_000,
                        ..InterfaceDirection::default()
                    },
                    receive: InterfaceDirection::default(),
                }],
                overlaps: Vec::new(),
            },
        };
        let plan = NativeTransferPlan::new(&network, &workers, None, None, None);
        // 20 MB are already in flight on another route, leaving 40 MB on
        // the selected worker receive link (40 MB/s).
        let (completion, externality) = plan.input_completion(
            peer,
            InputTraffic {
                wire_bytes: 60_000_000,
                ..InputTraffic::default()
            },
        );
        assert!((completion - 1.0).abs() < 1e-9);
        assert!(externality.abs() < 1e-9);
        let recovery = PeerRecoveryPlan::new(&network, PeerRecoveryPlan::rates(&network, &workers));
        drop(workers);
        // Recovery uses the worker send link (20 MB/s) and does not
        // substitute the worker's download rate or the old route's rate.
        assert!((recovery.score(id, 40_000_000) - 2.002).abs() < 1e-9);
        Ok(())
    }

    #[test]
    fn direct_client_delivery_ignores_scheduler_relay_and_respects_selection() -> anyhow::Result<()>
    {
        use sccache::build_runtime::wire::{
            ClientDeliveryRates, InterfaceDirection, InterfaceTraffic, PeerTransferRate,
        };
        let network = NetworkSnapshot::default();
        let server = ServerId::from_digest(std::array::from_fn(|i| 1_u16.to_le_bytes()[i % 2]));
        let requester = ServerId::from_digest([7; 32]);
        let path: NetworkPath = "10.1.0.4,198.51.100.7".parse()?;
        let caller: NetworkPath = "10.2.0.9,203.0.113.8".parse()?;
        let mut rates = ClientDeliveryRates {
            local_cas: None,
            scheduler: Some(CachePathRate {
                path,
                caller_path: Some(caller),
                bytes_per_second: 10 << 20,
            }),
            peers: Vec::new(),
            uploads: Vec::new(),
            interfaces: InterfaceReport::default(),
        };
        let cost = ActionCost {
            phase: crate::peer::placement::cost::PhaseCost::default(),
            execution_nanoseconds: 1,
            result_bytes: 100 << 20,
        };
        let receiver = (requester, rates.clone());
        let plan = NativeTransferPlan::new(
            &network,
            &ServerRegistry::default(),
            None,
            None,
            Some(&receiver),
        );
        assert_eq!(plan.client_completion(worker(1), cost), 6.25);
        rates.peers.push(PeerTransferRate {
            peer: server,
            path,
            caller_path: Some(caller),
            logical_bytes_per_second: 100 << 20,
            wire_per_mille: 1000,
        });
        rates.interfaces.interfaces.push(InterfaceTraffic {
            index: 1,
            addresses: vec![caller.local],
            nominal_capacity: Some(50 << 20),
            send: InterfaceDirection::default(),
            receive: InterfaceDirection::default(),
        });
        let receiver = (requester, rates);
        let plan = NativeTransferPlan::new(
            &network,
            &ServerRegistry::default(),
            None,
            None,
            Some(&receiver),
        );
        assert_eq!(plan.client_completion(worker(1), cost), 2.0);
        let plan = plan.with_delivery_fractions(BTreeMap::from([(
            server,
            DeliveryMix::for_candidate(250_000, false),
        )]));
        assert_eq!(plan.client_completion(worker(1), cost), 0.5);
        assert_eq!(plan.client_completion(worker(2), cost), 6.25);
        let plan = plan
            .with_delivery_fractions(BTreeMap::new())
            .with_remote_fraction(250_000);
        assert_eq!(plan.client_completion(worker(1), cost), 0.5);
        assert_eq!(
            plan.with_remote_fraction(0)
                .client_completion(worker(1), cost),
            0.0
        );
        Ok(())
    }
    #[test]
    fn only_authenticated_co_resident_node_gets_local_delivery_prior() {
        use sccache::build_runtime::wire::LocalCasRates;
        let network = NetworkSnapshot::default();
        let Peer::Node(requester) = worker(1) else {
            unreachable!()
        };
        let rates = ClientDeliveryRates {
            local_cas: Some(LocalCasRates {
                read_bytes_per_second: Some(100 << 20),
                write_bytes_per_second: Some(200 << 20),
            }),
            ..ClientDeliveryRates::default()
        };
        let receiver = (requester, rates);
        let plan = NativeTransferPlan::new(
            &network,
            &ServerRegistry::default(),
            None,
            None,
            Some(&receiver),
        );
        let cost = ActionCost {
            phase: crate::peer::placement::cost::PhaseCost::default(),
            execution_nanoseconds: 1,
            result_bytes: 100 << 20,
        };
        assert_eq!(plan.client_completion(worker(1), cost), 1.0);
        assert_eq!(plan.client_completion(worker(2), cost), 6.25);
        let plan = plan.with_delivery_fractions(BTreeMap::from([(
            requester,
            DeliveryMix {
                local: 500_000,
                remote: 250_000,
            },
        )]));
        assert_eq!(plan.client_completion(worker(1), cost), 2.0625);
    }

    #[test]
    fn scheduler_constraints_include_candidate_paths_and_interface_aliases() -> anyhow::Result<()> {
        use sccache::build_runtime::wire::{EndpointOverlap, InterfaceDirection, InterfaceTraffic};
        let a = worker(1).on_path("192.0.2.1,192.0.2.2".parse()?);
        let b = worker(2).on_path("192.0.2.3,192.0.2.4".parse()?);
        let c = worker(3).on_path("198.51.100.1,198.51.100.2".parse()?);
        let interface = InterfaceTraffic {
            index: 1,
            addresses: vec!["192.0.2.1".parse()?, "192.0.2.3".parse()?],
            nominal_capacity: Some(100_000_000),
            send: InterfaceDirection {
                total_bytes_per_second: 20_000_000,
                external_bytes_per_second: 20_000_000,
                active_streams: 0,
            },
            receive: InterfaceDirection::default(),
        };
        let other = InterfaceTraffic {
            index: 2,
            addresses: vec!["198.51.100.1".parse()?],
            nominal_capacity: None,
            send: InterfaceDirection::default(),
            receive: InterfaceDirection::default(),
        };
        let flows = [
            EndpointFlow {
                path: a.path().unwrap(),
                direction: Direction::Send,
            },
            EndpointFlow {
                path: c.path().unwrap(),
                direction: Direction::Send,
            },
        ];
        let report = InterfaceReport {
            interfaces: vec![interface, other],
            overlaps: vec![EndpointOverlap {
                flows,
                bytes_per_second: 120_000_000,
            }],
        };
        assert!(report.valid());
        let mut snapshot = DirectionSnapshot::default();
        scheduler_constraints(
            &mut snapshot,
            &report,
            Direction::Send,
            [a, b, c].into_iter(),
        );
        assert_eq!(snapshot.shared.len(), 2);
        assert_eq!(snapshot.shared[0].members, BTreeSet::from([a, b]));
        assert_eq!(snapshot.shared[0].bytes_per_second, 80_000_000);
        assert_eq!(snapshot.shared[1].members, BTreeSet::from([a, c]));
        let mut receiving = DirectionSnapshot::default();
        scheduler_constraints(
            &mut receiving,
            &report,
            Direction::Receive,
            [a, b, c].into_iter(),
        );
        assert_eq!(receiving.shared.len(), 1);
        assert_eq!(receiving.shared[0].bytes_per_second, 100_000_000);
        Ok(())
    }
}
