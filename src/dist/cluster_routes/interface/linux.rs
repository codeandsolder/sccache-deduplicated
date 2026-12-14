//! Linux interface counters include traffic from every process. Local address
//! ownership is refreshed asynchronously on demand; ambiguous addresses supply no evidence.
#[cfg(feature = "dist-server")]
mod meter_window;
mod overlap;
use super::super::Route;
use super::{Binding, Evidence, Quality, SAMPLE_INTERVAL, Transfer};
use crate::build_runtime::{
    Direction, FlowCounters, NetworkPath,
    wire::{EndpointFlow, EndpointOverlap},
};
#[cfg(feature = "dist-server")]
pub(in crate::dist) use meter_window::MeterSampler;
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    net::IpAddr,
    path::{Path, PathBuf},
    sync::{
        Arc, LazyLock, Mutex, PoisonError,
        atomic::{AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};

const MAX_INTERFACES: usize = 256;
const SCALE: u64 = 1000;

#[derive(Default)]
struct Counters {
    active: AtomicU64,
    generation: AtomicU64,
    unattributed: AtomicU64,
    unknown_epoch: AtomicU64,
    managed: AtomicU64,
}
struct Sample {
    total: u64,
    managed: u64,
    rate: u64,
    external: u64,
    peak: u64,
    peak_at: Instant,
    aligned: bool,
    unknown_epoch: u64,
    counters: Arc<Counters>,
}

impl Sample {
    fn new(total: u64, now: Instant) -> Self {
        Self {
            total,
            managed: 0,
            rate: 0,
            external: 0,
            peak: 0,
            peak_at: now,
            aligned: false,
            unknown_epoch: 0,
            counters: Arc::default(),
        }
    }

    fn update(&mut self, total: u64, now: Instant, elapsed: Duration) {
        let managed = self.counters.managed.load(Ordering::Relaxed);
        let unknown_epoch = self.counters.unknown_epoch.load(Ordering::Relaxed);
        // Link replacement, counter reset or suspended sampling invalidates
        // this window rather than introducing a huge unsigned delta.
        if let Some(bytes) = total
            .checked_sub(self.total)
            .filter(|_| elapsed <= sccache_timing::timeouts().route_interface_lifetime())
        {
            let own = managed.wrapping_sub(self.managed);
            self.rate = per_second(bytes, elapsed);
            self.external = per_second(bytes.saturating_sub(own), elapsed);
            self.aligned = bytes >= own.saturating_mul(9) / 10
                && bytes.saturating_sub(own) <= own / 8 + (64 << 10)
                && self.counters.unattributed.load(Ordering::Relaxed) == 0
                && unknown_epoch == self.unknown_epoch;
            if now.duration_since(self.peak_at)
                >= sccache_timing::timeouts().route_interface_lifetime()
                || self.rate >= self.peak
            {
                self.peak = self.rate;
                self.peak_at = now;
            }
        } else {
            self.rate = 0;
            self.external = 0;
            self.peak = 0;
            self.aligned = false;
            self.peak_at = now;
        }
        self.total = total;
        self.managed = managed;
        self.unknown_epoch = unknown_epoch;
    }
}

fn per_second(bytes: u64, elapsed: Duration) -> u64 {
    u64::try_from(u128::from(bytes) * 1_000_000_000 / elapsed.as_nanos().max(1)).unwrap_or(u64::MAX)
}

struct Link {
    index: u32,
    // Reported nominal speed is only available for real, non-wireless
    // Ethernet devices. Never infer an independent physical capacity
    // from a TUN, bridge, VLAN, or other virtual interface.
    ceiling: Option<u64>,
    directions: [Sample; 2],
}

#[derive(Default)]
struct Book {
    updated: Option<Instant>,
    refresh_pending: bool,
    addresses: Arc<BTreeMap<IpAddr, LocalAddress>>,
    links: BTreeMap<String, Link>,
    bindings: BTreeMap<IpAddr, Binding>,
    binding_generation: u64,
    overlap: overlap::Learner,
}

static BOOK: LazyLock<Mutex<Book>> = LazyLock::new(|| Mutex::new(Book::default()));

struct LocalAddress {
    name: String,
    mask: IpAddr,
    priority: u8,
}

fn interface_priority(name: &str) -> u8 {
    if name == "lo" {
        0
    } else if Path::new("/sys/class/net")
        .join(name)
        .join("device")
        .exists()
    {
        1
    } else {
        2
    }
}

fn on_link(source: IpAddr, mask: IpAddr, destination: IpAddr) -> bool {
    match (source, mask, destination) {
        (IpAddr::V4(source), IpAddr::V4(mask), IpAddr::V4(destination)) => {
            let mask = u32::from(mask);
            u32::from(source) & mask == u32::from(destination) & mask
        }
        (IpAddr::V6(source), IpAddr::V6(mask), IpAddr::V6(destination)) => {
            let mask = u128::from(mask);
            u128::from(source) & mask == u128::from(destination) & mask
        }
        _ => false,
    }
}

fn interface_addresses() -> BTreeMap<IpAddr, LocalAddress> {
    use nix::{ifaddrs::getifaddrs, net::if_::InterfaceFlags};
    let mut addresses = BTreeMap::<IpAddr, LocalAddress>::new();
    let mut ambiguous = BTreeSet::new();
    let mut priorities = BTreeMap::new();
    for entry in getifaddrs().into_iter().flatten() {
        if !entry
            .flags
            .contains(InterfaceFlags::IFF_UP | InterfaceFlags::IFF_RUNNING)
        {
            continue;
        }
        let Some(address) = entry.address else {
            continue;
        };
        let Some(mask) = entry.netmask else {
            continue;
        };
        let (ip, mask) = if let (Some(v4), Some(mask)) =
            (address.as_sockaddr_in(), mask.as_sockaddr_in())
        {
            (IpAddr::V4(v4.ip()), IpAddr::V4(mask.ip()))
        } else if let (Some(v6), Some(mask)) = (address.as_sockaddr_in6(), mask.as_sockaddr_in6()) {
            (IpAddr::V6(v6.ip()), IpAddr::V6(mask.ip()))
        } else {
            continue;
        };
        if addresses
            .get(&ip)
            .is_some_and(|old| old.name != entry.interface_name)
        {
            ambiguous.insert(ip);
        }
        let priority = *priorities
            .entry(entry.interface_name.clone())
            .or_insert_with(|| interface_priority(&entry.interface_name));
        addresses.insert(
            ip,
            LocalAddress {
                priority,
                name: entry.interface_name,
                mask,
            },
        );
    }
    addresses.retain(|ip, _| !ambiguous.contains(ip));
    addresses
}

fn counters(contents: &str) -> impl Iterator<Item = (&str, [u64; 2])> {
    contents.lines().filter_map(|line| {
        let (name, fields) = line.split_once(':')?;
        let mut fields = fields.split_whitespace();
        let rx = fields.next()?.parse().ok()?;
        let tx = fields.nth(7)?.parse().ok()?;
        Some((name.trim(), [tx, rx]))
    })
}

fn read_number<T: std::str::FromStr>(path: &Path) -> Option<T> {
    fs::read_to_string(path).ok()?.trim().parse().ok()
}

fn ethernet_ceiling(path: &Path) -> Option<u64> {
    if !path.join("device").exists()
        || path.join("wireless").exists()
        || path.join("phy80211").exists()
        || read_number::<u32>(&path.join("type"))? != 1
        || fs::read_to_string(path.join("duplex")).ok()?.trim() != "full"
    {
        return None;
    }
    let speed = read_number::<u64>(&path.join("speed"))?;
    (speed > 0 && speed <= 1_000_000).then_some(speed.saturating_mul(125_000))
}

struct KernelLink {
    index: u32,
    total: [u64; 2],
    ceiling: Option<u64>,
}

struct KernelSample {
    at: Instant,
    links: BTreeMap<String, KernelLink>,
    addresses: BTreeMap<IpAddr, LocalAddress>,
}

impl KernelSample {
    fn capture() -> Option<Self> {
        let contents = fs::read_to_string("/proc/net/dev").ok()?;
        let at = Instant::now();
        let links = counters(&contents)
            .take(MAX_INTERFACES)
            .filter_map(|(name, total)| {
                let path = Path::new("/sys/class/net").join(name);
                Some((
                    name.to_owned(),
                    KernelLink {
                        index: read_number(&path.join("ifindex"))?,
                        total,
                        ceiling: ethernet_ceiling(&path),
                    },
                ))
            })
            .collect();
        Some(Self {
            at,
            links,
            addresses: interface_addresses(),
        })
    }
}

impl Book {
    fn reconcile_bindings(&mut self) {
        let mut previous = std::mem::take(&mut self.bindings);
        for (&ip, address) in self.addresses.iter() {
            let Some(link) = self.links.get(&address.name) else {
                continue;
            };
            let binding = previous
                .remove(&ip)
                .filter(|binding| binding.name == address.name && binding.index == link.index)
                .unwrap_or_else(|| {
                    self.binding_generation = self.binding_generation.wrapping_add(1);
                    Binding {
                        name: address.name.clone(),
                        index: link.index,
                        generation: self.binding_generation,
                    }
                });
            self.bindings.insert(ip, binding);
        }
    }

    fn begin_refresh(&mut self, now: Instant) -> bool {
        if self.refresh_pending
            || self
                .updated
                .is_some_and(|updated| now.saturating_duration_since(updated) < SAMPLE_INTERVAL)
        {
            return false;
        }
        self.refresh_pending = true;
        true
    }

    fn refresh(&mut self, now: Instant) {
        if !self.begin_refresh(now) {
            return;
        }
        // Kernel interface enumeration can block in the driver or netlink.
        // Leave the last completed observation available to every route
        // reader while one blocking-pool task collects its replacement.
        match crate::http_client::io_runtime() {
            Ok(runtime) => {
                drop(runtime.spawn_blocking(|| {
                    let sample = KernelSample::capture();
                    let mut book = BOOK.lock().unwrap_or_else(PoisonError::into_inner);
                    book.complete_refresh(sample, Instant::now());
                }));
            }
            Err(error) => {
                self.refresh_pending = false;
                debug!("interface sampler unavailable: {error:#}");
            }
        }
    }

    fn complete_refresh(&mut self, sample: Option<KernelSample>, completed: Instant) {
        self.refresh_pending = false;
        let Some(KernelSample {
            at: now,
            links,
            addresses,
        }) = sample
        else {
            self.links.clear();
            self.addresses = Arc::default();
            self.bindings.clear();
            self.updated = Some(completed);
            self.overlap = overlap::Learner::default();
            return;
        };
        let elapsed = self.updated.map_or(Duration::ZERO, |updated| {
            now.saturating_duration_since(updated)
        });
        self.links.retain(|name, _| links.contains_key(name));
        for (
            name,
            KernelLink {
                index,
                total,
                ceiling,
            },
        ) in links
        {
            match self.links.entry(name) {
                std::collections::btree_map::Entry::Occupied(mut entry)
                    if entry.get().index == index =>
                {
                    let link = entry.get_mut();
                    if !elapsed.is_zero() {
                        for (sample, bytes) in link.directions.iter_mut().zip(total) {
                            sample.update(bytes, now, elapsed);
                        }
                    }
                    link.ceiling = ceiling;
                }
                entry => {
                    entry.insert_entry(Link {
                        index,
                        ceiling,
                        directions: total.map(|bytes| Sample::new(bytes, now)),
                    });
                }
            }
        }
        self.addresses = Arc::new(addresses);
        self.reconcile_bindings();
        if !elapsed.is_zero() {
            let addresses = &self.addresses;
            let links = &self.links;
            self.overlap.sample(now, elapsed, |flow| {
                let index = match flow.direction {
                    Direction::Send => 0,
                    Direction::Receive => 1,
                };
                addresses
                    .get(&flow.path.local)
                    .and_then(|address| links.get(&address.name))
                    .is_some_and(|link| link.directions[index].aligned)
            });
        }
        self.updated = Some(now);
    }
}

/// A body stream increments its managed payload bytes and releases its
/// active reservation on EOF, early response, cancellation or error.
pub(in crate::dist) struct Activity {
    counters: Arc<Counters>,
    stat: PathBuf,
    start_total: Option<u64>,
    start_active: u64,
    generation: u64,
    bytes: u64,
    evidence: Evidence,
    flow: Option<Arc<FlowCounters>>,
    next_sample: Instant,
}

fn classify(start: Option<u64>, end: Option<u64>, bytes: u64, overlapped: bool) -> Quality {
    if overlapped {
        return Quality::Busy;
    }
    let Some(total) = start
        .zip(end)
        .and_then(|(start, end)| end.checked_sub(start))
    else {
        return Quality::Unknown;
    };
    // Socket buffering, offload and protocol overhead make body byte and
    // interface counter boundaries approximate. Only classify substantial,
    // aligned windows; never infer an isolated rate from missing counters.
    if bytes < 1 << 20 || total < bytes.saturating_mul(9) / 10 {
        return Quality::Unknown;
    }
    if total.saturating_sub(bytes) > bytes / 8 + (64 << 10) {
        Quality::Busy
    } else {
        Quality::Clean
    }
}

impl Activity {
    pub(in crate::dist) fn bytes(&mut self, bytes: u64) {
        self.bytes = self.bytes.saturating_add(bytes);
        self.counters.managed.fetch_add(bytes, Ordering::Relaxed);
        if let Some(flow) = &self.flow {
            flow.bytes(bytes);
        }
        let now = Instant::now();
        if now >= self.next_sample {
            self.next_sample = now + SAMPLE_INTERVAL;
            if let Ok(mut book) = BOOK.try_lock() {
                book.refresh(now);
            }
        }
    }

    pub(in crate::dist) fn evidence(&self) -> Evidence {
        self.evidence.clone()
    }
}

impl Drop for Activity {
    fn drop(&mut self) {
        let overlapped = self.start_active != 0
            || self.counters.generation.load(Ordering::Relaxed) != self.generation;
        self.evidence.record(classify(
            self.start_total,
            self.start_total.and_then(|_| read_number(&self.stat)),
            self.bytes,
            overlapped,
        ));
        // Synchronize lifecycle transitions with the aligned window sampler.
        let mut book = BOOK.lock().unwrap_or_else(PoisonError::into_inner);
        book.refresh(Instant::now());
        if let Some(flow) = &self.flow {
            flow.finish();
        } else {
            self.counters.unattributed.fetch_sub(1, Ordering::Relaxed);
        }
        self.counters.active.fetch_sub(1, Ordering::Relaxed);
        drop(book);
    }
}

pub(in crate::dist) fn activity(
    local: Option<IpAddr>,
    transfer: Transfer,
    path: Option<NetworkPath>,
) -> Option<Activity> {
    let local = local?;
    if transfer.bytes() < 256 * 1024 {
        return None;
    }
    let mut book = BOOK.lock().unwrap_or_else(PoisonError::into_inner);
    let now = Instant::now();
    book.refresh(now);
    let name = &book.addresses.get(&local)?.name;
    let link = book.links.get(name)?;
    let counters = Arc::clone(&link.directions[transfer.index()].counters);
    let stat = Path::new("/sys/class/net")
        .join(name)
        .join("statistics")
        .join(match transfer {
            Transfer::UploadWire(_) | Transfer::UploadCas(_) => "tx_bytes",
            Transfer::DownloadCas(_) | Transfer::DownloadWire(_) => "rx_bytes",
        });
    let start_active = counters.active.fetch_add(1, Ordering::Relaxed);
    let generation = counters
        .generation
        .fetch_add(1, Ordering::Relaxed)
        .wrapping_add(1);
    let direction = match transfer {
        Transfer::UploadWire(_) | Transfer::UploadCas(_) => Direction::Send,
        Transfer::DownloadCas(_) | Transfer::DownloadWire(_) => Direction::Receive,
    };
    let flow = path
        .filter(|path| {
            path.local == local
                && path.valid()
                && !path.local.is_loopback()
                && !path.remote.is_loopback()
        })
        .and_then(|path| book.overlap.start(EndpointFlow { path, direction }, now));
    if flow.is_none() {
        counters.unattributed.fetch_add(1, Ordering::Relaxed);
        counters.unknown_epoch.fetch_add(1, Ordering::Relaxed);
    }
    drop(book);
    let start_total = (transfer.bytes() >= 1 << 20)
        .then(|| read_number(&stat))
        .flatten();
    Some(Activity {
        counters,
        stat,
        start_total,
        start_active,
        generation,
        bytes: 0,
        evidence: Evidence::default(),
        flow,
        next_sample: now + SAMPLE_INTERVAL,
    })
}

#[derive(Clone, Copy)]
struct Load {
    active: u64,
    rate: u64,
    external: u64,
    observed: u64,
    ceiling: Option<u64>,
}

/// A single coherent local snapshot is reused for every competing route.
pub(in crate::dist) struct Snapshot {
    addresses: BTreeMap<IpAddr, [Load; 2]>,
    active: BTreeMap<EndpointFlow, u64>,
    overlaps: Vec<EndpointOverlap>,
}

impl Load {
    fn cost(self, clean_wire_rate: Option<u64>, predicted: u128) -> u128 {
        // Do not infer a capacity from an idle or lightly utilized link.
        // An observed peak is merely a conservative service prior; nominal
        // Ethernet line rate, when known, bounds the available headroom.
        let Some(capacity) = self
            .ceiling
            .or_else(|| clean_wire_rate.map(|rate| rate.max(self.observed)))
        else {
            return predicted.saturating_mul(u128::from(self.active.saturating_add(1)));
        };
        let external = self.external.min(self.rate).min(capacity);
        let remaining = capacity.saturating_sub(external).max(capacity / 8).max(1);
        let penalty = u64::try_from(
            (u128::from(capacity) * u128::from(SCALE)).div_ceil(u128::from(remaining)),
        )
        .unwrap_or(u64::MAX);
        // Managed bytes have already been subtracted from external load.
        // Competing active streams share the remaining service, not the
        // entire interface rate a second time.
        predicted
            .saturating_mul(u128::from(penalty))
            .saturating_mul(u128::from(self.active.saturating_add(1)))
            .div_ceil(u128::from(SCALE))
    }
}

impl Snapshot {
    pub(in crate::dist) fn cost(
        &self,
        local: Option<IpAddr>,
        transfer: Transfer,
        clean_wire_rate: Option<u64>,
        predicted: u128,
    ) -> u128 {
        local
            .and_then(|local| self.addresses.get(&local))
            .map_or(predicted, |load| {
                load[transfer.index()].cost(clean_wire_rate, predicted)
            })
    }

    /// A learned cross-interface bottleneck is charged only while its
    /// actual peer flow is active. It is an additional lower bound, not
    /// an additive penalty on the already-accounted local interface.
    pub(in crate::dist) fn overlap_cost(
        &self,
        path: Option<NetworkPath>,
        transfer: Transfer,
        wire_bytes: u64,
        predicted: u128,
    ) -> u128 {
        let Some(path) = path else {
            return predicted;
        };
        let direction = match transfer {
            Transfer::UploadWire(_) | Transfer::UploadCas(_) => Direction::Send,
            Transfer::DownloadCas(_) | Transfer::DownloadWire(_) => Direction::Receive,
        };
        let flow = EndpointFlow { path, direction };
        let own = self.active.get(&flow).copied().unwrap_or(0);
        self.overlaps
            .iter()
            .filter_map(|overlap| {
                let other = overlap
                    .flows
                    .iter()
                    .copied()
                    .find(|&key| key != flow && overlap.flows.contains(&flow))?;
                let active = self.active.get(&other).copied()?;
                let participants = own.saturating_add(active).saturating_add(1);
                Some(
                    (u128::from(wire_bytes) * 1_000_000_000 * u128::from(participants))
                        .div_ceil(u128::from(overlap.bytes_per_second)),
                )
            })
            .fold(predicted, u128::max)
    }
}

pub(in crate::dist) fn snapshot() -> Snapshot {
    let mut book = BOOK.lock().unwrap_or_else(PoisonError::into_inner);
    book.refresh(Instant::now());
    let addresses = book
        .addresses
        .iter()
        .filter_map(|(&address, name)| {
            let link = book.links.get(&name.name)?;
            Some((
                address,
                link.directions.each_ref().map(|sample| Load {
                    active: sample.counters.active.load(Ordering::Relaxed),
                    rate: sample.rate,
                    external: sample.external,
                    observed: sample.peak,
                    ceiling: link.ceiling,
                }),
            ))
        })
        .collect();
    let active = book.overlap.active();
    let overlaps = book.overlap.report(Instant::now());
    drop(book);
    Snapshot {
        addresses,
        active,
        overlaps,
    }
}

pub(in crate::dist) fn report() -> crate::build_runtime::wire::InterfaceReport {
    use crate::build_runtime::wire::{InterfaceDirection, InterfaceReport, InterfaceTraffic};
    let mut book = BOOK.lock().unwrap_or_else(PoisonError::into_inner);
    book.refresh(Instant::now());
    let mut groups = BTreeMap::<(&str, u8), Vec<IpAddr>>::new();
    for (&ip, address) in book.addresses.iter() {
        if sccache_peer_identity::RouteSet::eligible(std::net::SocketAddr::new(ip, 1)) {
            groups
                .entry((&address.name, address.priority))
                .or_default()
                .push(ip);
        }
    }
    let mut groups = groups.into_iter().collect::<Vec<_>>();
    groups.sort_unstable_by_key(|((name, priority), _)| (*priority, *name));
    let direction = |sample: &Sample| InterfaceDirection {
        total_bytes_per_second: sample.rate.min(1_000_000_000_000),
        external_bytes_per_second: sample.external.min(sample.rate).min(1_000_000_000_000),
        active_streams: u32::try_from(sample.counters.active.load(Ordering::Relaxed).min(4096))
            .unwrap_or(4096),
    };
    let mut interfaces = groups
        .into_iter()
        .take(16)
        .filter_map(|((name, _), mut addresses)| {
            let link = book.links.get(name)?;
            addresses.truncate(8);
            Some(InterfaceTraffic {
                index: link.index,
                addresses,
                nominal_capacity: link.ceiling,
                send: direction(&link.directions[0]),
                receive: direction(&link.directions[1]),
            })
        })
        .collect::<Vec<_>>();
    let mut overlaps = book.overlap.report(Instant::now());
    drop(book);
    interfaces.sort_unstable_by_key(|interface| interface.index);
    overlaps.retain(|overlap| {
        overlap.flows.iter().all(|flow| {
            interfaces
                .iter()
                .any(|interface| interface.addresses.binary_search(&flow.path.local).is_ok())
        })
    });
    InterfaceReport {
        interfaces,
        overlaps,
    }
}

pub(in crate::dist) fn binding(ip: IpAddr) -> Option<Binding> {
    let mut book = BOOK.lock().unwrap_or_else(PoisonError::into_inner);
    book.refresh(Instant::now());
    book.bindings.get(&ip).cloned()
}

/// Enumerate all advertised endpoints against one immutable topology view.
/// Sorting and subnet checks run outside the traffic-book lock; interface
/// priorities are computed once during topology refresh.
pub(in crate::dist) fn extend_bound_routes(
    routes: &sccache_peer_identity::RouteSet,
    candidates: &mut Vec<Route>,
) {
    if routes.iter().all(|route| route.ip().is_loopback()) {
        return;
    }
    let addresses = {
        let mut book = BOOK.lock().unwrap_or_else(PoisonError::into_inner);
        book.refresh(Instant::now());
        Arc::clone(&book.addresses)
    };
    append_bound_routes(&addresses, routes, candidates);
}

fn append_bound_routes(
    addresses: &BTreeMap<IpAddr, LocalAddress>,
    routes: &sccache_peer_identity::RouteSet,
    candidates: &mut Vec<Route>,
) {
    use sccache_peer_identity::RouteSet;
    // Sort once for the whole advertisement. Preserve the existing preference
    // for physical interfaces, then address order, with one source per NIC.
    let mut sources = addresses
        .iter()
        .filter(|(source, _)| {
            !source.is_loopback() && RouteSet::eligible(std::net::SocketAddr::new(**source, 1))
        })
        .collect::<Vec<_>>();
    sources.sort_unstable_by_key(|(source, address)| (address.priority, **source));
    for address in routes.iter().filter(|route| !route.ip().is_loopback()) {
        let mut names = BTreeSet::new();
        candidates.extend(
            sources
                .iter()
                .filter_map(|&(&source, local)| {
                    (source != address.ip()
                        && on_link(source, local.mask, address.ip())
                        && names.insert(local.name.as_str()))
                    .then_some(Route {
                        address,
                        source: Some(source),
                    })
                })
                .take(4),
        );
    }
}

#[cfg(feature = "dist-server")]
pub(in crate::dist) fn advertised_routes(
    primary: std::net::SocketAddr,
    bind: std::net::SocketAddr,
) -> sccache_peer_identity::RouteSet {
    let addresses = interface_addresses();
    super::super::ranked_interface_routes(
        primary,
        bind,
        addresses.iter().map(|(&ip, address)| {
            (
                std::net::SocketAddr::new(ip, bind.port()),
                address.name.as_str(),
                address.priority,
            )
        }),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pending_kernel_refresh_keeps_the_last_topology_available() -> anyhow::Result<()> {
        let now = Instant::now();
        let ip = "192.0.2.10".parse::<IpAddr>()?;
        let mask = "255.255.255.0".parse()?;
        let sample = |at, index| KernelSample {
            at,
            links: BTreeMap::from([(
                "eth0".into(),
                KernelLink {
                    index,
                    total: [0; 2],
                    ceiling: None,
                },
            )]),
            addresses: BTreeMap::from([(
                ip,
                LocalAddress {
                    name: "eth0".into(),
                    mask,
                    priority: 1,
                },
            )]),
        };
        let mut book = Book::default();
        assert!(book.begin_refresh(now));
        assert!(!book.begin_refresh(now));
        book.complete_refresh(Some(sample(now, 2)), now);
        let original = book.bindings[&ip].clone();
        assert!(!book.begin_refresh(now));
        let next = now + SAMPLE_INTERVAL;
        assert!(book.begin_refresh(next));
        assert!(!book.begin_refresh(next + SAMPLE_INTERVAL));
        assert_eq!(book.bindings[&ip], original);
        book.complete_refresh(Some(sample(next, 3)), next);
        assert_eq!(book.bindings[&ip].index, 3);
        assert_ne!(book.bindings[&ip].generation, original.generation);
        assert!(!book.begin_refresh(next));
        Ok(())
    }

    #[test]
    fn source_binding_generations_track_device_changes_and_address_reappearance()
    -> anyhow::Result<()> {
        let first = "192.0.2.10".parse::<IpAddr>()?;
        let second = "198.51.100.10".parse::<IpAddr>()?;
        let mut book = Book::default();
        let now = Instant::now();
        let link = |index| Link {
            index,
            ceiling: None,
            directions: [Sample::new(0, now), Sample::new(0, now)],
        };
        let local = |name: &str| LocalAddress {
            name: name.into(),
            mask: IpAddr::V4(std::net::Ipv4Addr::new(255, 255, 255, 0)),
            priority: 1,
        };
        book.links.insert("eth0".into(), link(3));
        book.links.insert("eth1".into(), link(4));
        book.addresses = Arc::new(BTreeMap::from([
            (first, local("eth0")),
            (second, local("eth1")),
        ]));
        book.reconcile_bindings();
        let original = book.bindings[&first].clone();
        let unaffected = book.bindings[&second].clone();
        book.reconcile_bindings();
        assert_eq!(book.bindings[&first], original);

        book.links.insert("lan0".into(), link(3));
        book.addresses = Arc::new(BTreeMap::from([
            (first, local("lan0")),
            (second, local("eth1")),
        ]));
        book.reconcile_bindings();
        let renamed = book.bindings[&first].clone();
        assert_eq!(renamed.name, "lan0");
        assert_ne!(renamed.generation, original.generation);

        book.links.insert("lan0".into(), link(9));
        book.reconcile_bindings();
        let recreated = book.bindings[&first].clone();
        assert_eq!(recreated.index, 9);
        assert_ne!(recreated.generation, renamed.generation);

        book.addresses = Arc::new(BTreeMap::from([(second, local("eth1"))]));
        book.reconcile_bindings();
        assert!(!book.bindings.contains_key(&first));
        book.addresses = Arc::new(BTreeMap::from([
            (first, local("eth0")),
            (second, local("eth1")),
        ]));
        book.reconcile_bindings();
        let returned = &book.bindings[&first];
        assert_eq!((returned.name.as_str(), returned.index), ("eth0", 3));
        assert_ne!(returned.generation, original.generation);
        assert_eq!(book.bindings[&second], unaffected);
        Ok(())
    }

    #[test]
    fn batched_topology_preserves_bound_route_order_and_interface_identity() -> anyhow::Result<()> {
        let local = |ip: &str,
                     mask: &str,
                     name: &str,
                     priority|
         -> anyhow::Result<(IpAddr, LocalAddress)> {
            Ok((
                ip.parse()?,
                LocalAddress {
                    name: name.into(),
                    mask: mask.parse()?,
                    priority,
                },
            ))
        };
        let topology = BTreeMap::from([
            local("192.0.2.10", "255.255.255.0", "eth0", 1)?,
            local("192.0.2.11", "255.255.255.0", "eth0", 1)?,
            local("192.0.2.3", "255.255.255.0", "tun0", 2)?,
            local("198.51.100.10", "255.255.255.0", "eth1", 1)?,
            local("2001:db8:1::1", "ffff:ffff:ffff:ffff::", "eth0", 1)?,
            local("127.0.0.1", "255.0.0.0", "lo", 0)?,
        ]);
        let primary = "192.0.2.99:4226".parse()?;
        let second = "198.51.100.99:4226".parse()?;
        let ipv6 = "[2001:db8:1::99]:4226".parse()?;
        let routes = sccache_peer_identity::RouteSet::new(
            primary,
            [second, ipv6, "127.0.0.2:4226".parse()?],
        );
        let mut candidates = routes.iter().map(Route::unbound).collect::<Vec<_>>();
        let initial = candidates.len();
        append_bound_routes(&topology, &routes, &mut candidates);
        assert_eq!(
            &candidates[initial..],
            &[
                Route {
                    address: primary,
                    source: Some("192.0.2.10".parse()?)
                },
                Route {
                    address: primary,
                    source: Some("192.0.2.3".parse()?)
                },
                Route {
                    address: second,
                    source: Some("198.51.100.10".parse()?)
                },
                Route {
                    address: ipv6,
                    source: Some("2001:db8:1::1".parse()?)
                },
            ]
        );
        Ok(())
    }

    #[test]
    fn all_interface_traffic_is_sampled_without_double_counting_managed_payload() {
        let now = Instant::now();
        let mut sample = Sample::new(10, now);
        sample.counters.managed.store(40 << 20, Ordering::Relaxed);
        sample.update(
            10 + (100 << 20),
            now + Duration::from_secs(1),
            Duration::from_secs(1),
        );
        assert_eq!(sample.rate, 100 << 20);
        assert_eq!(sample.external, 60 << 20);
        let loaded = Load {
            active: 1,
            rate: sample.rate,
            external: sample.external,
            observed: sample.peak,
            ceiling: Some(120 << 20),
        };
        assert_eq!(loaded.cost(None, 1000), 4000);
        assert_eq!(
            Load {
                active: 0,
                external: 0,
                ..loaded
            }
            .cost(None, 1000),
            1000
        );
        sample.update(1, now + Duration::from_secs(2), Duration::from_secs(1));
        assert_eq!(sample.rate, 0);
        assert_eq!(sample.external, 0);
    }

    #[test]
    fn learned_overlap_only_penalizes_active_matching_pair() -> anyhow::Result<()> {
        let a = EndpointFlow {
            path: "192.0.2.1,192.0.2.2".parse()?,
            direction: Direction::Send,
        };
        let b = EndpointFlow {
            path: "198.51.100.1,198.51.100.2".parse()?,
            direction: Direction::Receive,
        };
        let mut snapshot = Snapshot {
            addresses: BTreeMap::new(),
            active: BTreeMap::from([(b, 1)]),
            overlaps: vec![EndpointOverlap {
                flows: [a, b],
                bytes_per_second: 100 << 20,
            }],
        };
        assert_eq!(
            snapshot.overlap_cost(Some(a.path), Transfer::UploadWire(100 << 20), 100 << 20, 1),
            2_000_000_000
        );
        assert_eq!(
            snapshot.overlap_cost(
                Some(a.path),
                Transfer::DownloadWire(100 << 20),
                100 << 20,
                1
            ),
            1
        );
        snapshot.active.clear();
        assert_eq!(
            snapshot.overlap_cost(Some(a.path), Transfer::UploadWire(100 << 20), 100 << 20, 1),
            1
        );
        Ok(())
    }

    #[test]
    fn same_subnet_candidate_matching_distinguishes_ip_families() -> anyhow::Result<()> {
        assert!(on_link(
            "192.168.1.2".parse()?,
            "255.255.255.0".parse()?,
            "192.168.1.3".parse()?
        ));
        assert!(!on_link(
            "192.168.76.2".parse()?,
            "255.255.255.0".parse()?,
            "192.168.1.3".parse()?
        ));
        assert!(on_link(
            "fd01::2".parse()?,
            "ffff:ffff:ffff:ffff::".parse()?,
            "fd01::3".parse()?
        ));
        assert!(!on_link(
            "fd01::2".parse()?,
            "ffff:ffff:ffff:ffff::".parse()?,
            "192.168.1.3".parse()?
        ));
        Ok(())
    }

    #[test]
    fn isolated_measurement_rejects_external_and_concurrent_traffic() {
        assert_eq!(
            classify(Some(0), Some((10 << 20) + 1000), 10 << 20, false),
            Quality::Clean
        );
        assert_eq!(
            classify(Some(0), Some(15 << 20), 10 << 20, false),
            Quality::Busy
        );
        assert_eq!(
            classify(Some(0), Some(10 << 20), 10 << 20, true),
            Quality::Busy
        );
        assert_eq!(
            classify(Some(100), Some(0), 10 << 20, false),
            Quality::Unknown
        );
        assert_eq!(
            classify(None, Some(10 << 20), 10 << 20, false),
            Quality::Unknown
        );
    }

    #[test]
    fn proc_counters_use_correct_direction_and_ignore_headers() {
        let text = "Inter-| Receive | Transmit\neth0: 100 2 0 0 0 0 0 0 200 3 0 0 0 0 0 0\nwlan0: 400 2 0 0 0 0 0 0 800 3 0 0 0 0 0 0\n";
        assert_eq!(
            counters(text).collect::<Vec<_>>(),
            [("eth0", [200, 100]), ("wlan0", [800, 400])]
        );
    }
}
