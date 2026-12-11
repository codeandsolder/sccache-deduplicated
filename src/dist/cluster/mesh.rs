//! Scheduler-mediated endpoint discovery, direct verified interface-pair links.
//! Discovery is only a hint: the authenticated duplex connection is the
//! authority for visibility. Subscriptions are resumed after reconnect.
use super::{ClusterRoutes, Route};
use anyhow::Result;
#[cfg(feature = "dist-server")]
use sccache_cluster_identity::PeerCredentials;
use sccache_cluster_identity::{MeshDialPurpose, PeerId, Role};
use sccache_peer_identity::RouteSet;
use serde::{Deserialize, Serialize};
use std::{
    collections::{HashMap, HashSet},
    net::{IpAddr, SocketAddr},
    sync::{Arc, Mutex, PoisonError},
    time::Duration,
};
use tokio::{sync::watch, task::JoinHandle};

#[cfg(feature = "dist-server")]
const ROSTER_WATCH: u16 = 3;
#[cfg(feature = "dist-server")]
const ADVERTISE: u16 = 4;
#[cfg(feature = "dist-server")]
const PAGE_SIZE: usize = 128;
const MAX_CANDIDATES: usize = 16_384;

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub(in crate::dist) struct Advertisement {
    pub peer: PeerId,
    pub role: Role,
    pub routes: RouteSet,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[cfg(feature = "dist-server")]
struct Revision {
    incarnation: u64,
    sequence: u64,
}

#[derive(Clone, Copy, Serialize, Deserialize)]
#[cfg(feature = "dist-server")]
struct Query {
    since: Option<Revision>,
    after: Option<PeerId>,
}

#[derive(Serialize, Deserialize)]
#[cfg(feature = "dist-server")]
struct Page {
    revision: Revision,
    entries: Vec<Advertisement>,
    next: Option<PeerId>,
}

mod interface_events;
use interface_events::InterfaceEvents;
#[cfg(feature = "dist-server")]
mod topology;
#[cfg(feature = "dist-server")]
pub(in crate::dist) use topology::Topology;
#[cfg(feature = "dist-server")]
mod roster;
#[cfg(feature = "dist-server")]
pub(in crate::dist) use roster::Roster;

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
struct Candidate {
    peer: PeerId,
    role: Role,
    route: Route,
}

#[cfg(unix)]
fn local_interfaces() -> Result<Vec<sccache_cluster_identity::mesh::MeshInterfaceAddress>> {
    use nix::{
        ifaddrs::getifaddrs,
        net::if_::{InterfaceFlags, if_nametoindex},
    };
    use sccache_cluster_identity::mesh::MeshInterfaceAddress;
    let mut addresses = Vec::new();
    for entry in getifaddrs()? {
        if !entry
            .flags
            .contains(InterfaceFlags::IFF_UP | InterfaceFlags::IFF_RUNNING)
        {
            continue;
        }
        let Some(address) = entry.address else {
            continue;
        };
        let Some(address) = address
            .as_sockaddr_in()
            .map(|addr| IpAddr::V4(addr.ip()))
            .or_else(|| address.as_sockaddr_in6().map(|addr| IpAddr::V6(addr.ip())))
        else {
            continue;
        };
        if RouteSet::eligible(SocketAddr::new(address, 1)) {
            // If a device disappeared during enumeration, retry the whole
            // observation rather than publishing an incomplete snapshot.
            let index = if_nametoindex(entry.interface_name.as_str())?;
            addresses.push(MeshInterfaceAddress {
                address,
                index,
                name: entry.interface_name,
            });
        }
    }
    Ok(addresses)
}

fn candidates(local: PeerId, peers: &[Advertisement], sources: &[IpAddr]) -> HashSet<Candidate> {
    let mut result = HashSet::new();
    for peer in peers
        .iter()
        .filter(|peer| peer.peer != local && peer.routes.valid())
    {
        for address in peer.routes.iter() {
            let routes = std::iter::once(Route::unbound(address)).chain(
                sources
                    .iter()
                    .copied()
                    .filter(|source| {
                        source.is_ipv4() == address.is_ipv4()
                            && source.is_loopback() == address.ip().is_loopback()
                    })
                    .map(|source| Route {
                        address,
                        source: Some(source),
                    }),
            );
            for route in routes {
                result.insert(Candidate {
                    peer: peer.peer,
                    role: peer.role,
                    route,
                });
                if result.len() >= MAX_CANDIDATES {
                    warn!("mesh interface candidate budget exhausted");
                    return result;
                }
            }
        }
    }
    result
}

async fn maintain_path(
    routes: Arc<ClusterRoutes>,
    candidate: Candidate,
    purpose: MeshDialPurpose,
    mut interface_changes: watch::Receiver<()>,
) {
    let mut delay = Duration::from_millis(100);
    loop {
        let connection = async {
            let mesh = (routes.current)()?.mesh()?;
            if let Some(link) = mesh.find(
                candidate.peer,
                candidate.role,
                candidate.route.address.ip(),
                candidate.route.source,
            ) {
                return Ok(link);
            }
            routes
                .endpoint(candidate.peer, candidate.role, candidate.route)?
                .mesh_link_for(purpose)
                .await
        }
        .await;
        match connection {
            Ok(link) => {
                let started = tokio::time::Instant::now();
                link.disconnected().await;
                // Do not turn repeated failed handshakes into a hot reconnect loop.
                if started.elapsed() > delay {
                    delay = Duration::from_millis(100);
                }
            }
            Err(error) => trace!("mesh path {candidate:?} unavailable: {error:#}"),
        }
        let jitter = delay.mul_f64(rand::random::<f64>().mul_add(0.5, 0.5));
        tokio::select! {
            () = tokio::time::sleep(jitter) => {
                delay = (delay * 2).min(Duration::from_secs(30));
            }
            result = interface_changes.changed() => {
                if result.is_err() { return; }
                delay = Duration::from_millis(100);
                // Coalesce a burst of routing notifications before retrying.
                tokio::time::sleep(delay).await;
            }
        }
    }
}

pub(in crate::dist) struct PathTask(JoinHandle<()>);
impl Drop for PathTask {
    fn drop(&mut self) {
        self.0.abort();
    }
}

async fn maintain(
    routes: Arc<ClusterRoutes>,
    mut roster: watch::Receiver<Vec<Advertisement>>,
    publish_roster: bool,
    purpose: MeshDialPurpose,
) -> Result<()> {
    #[cfg(not(feature = "dist-server"))]
    let _ = publish_roster;
    let credential = (routes.current)()?;
    // Keep ownership even when the LRU has no active HTTP client slots.
    let mesh = credential.mesh()?;
    #[cfg(not(unix))]
    let _mesh = mesh;
    let local = credential.id()?;
    let mut tasks: HashMap<Candidate, PathTask> = HashMap::new();
    let mut interfaces = InterfaceEvents::new();
    let (interface_changes, _) = watch::channel(());
    #[cfg(unix)]
    let mut sources = Vec::new();
    #[cfg(not(unix))]
    let sources = Vec::new();
    let mut roster_changed = true;
    let mut peers = Vec::new();
    loop {
        #[cfg(unix)]
        let refresh_failed = match mesh.reconcile_local_interfaces(local_interfaces) {
            Ok(snapshot) => {
                sources = snapshot;
                false
            }
            Err(error) => {
                // Enumeration failure is not proof that all interfaces vanished.
                debug!("mesh local topology enumeration interrupted: {error:#}");
                true
            }
        };
        #[cfg(not(unix))]
        let refresh_failed = false;
        let updated = {
            let snapshot = roster.borrow_and_update();
            (roster_changed || snapshot.has_changed()).then(|| snapshot.clone())
        };
        roster_changed = false;
        if let Some(snapshot) = updated {
            peers = snapshot;
            #[cfg(feature = "dist-server")]
            if publish_roster {
                routes.update_roster_routes(
                    peers
                        .iter()
                        .map(|entry| ((entry.peer, entry.role), entry.routes.clone()))
                        .collect(),
                );
            }
        }
        let desired = candidates(local, &peers, &sources);
        tasks.retain(|candidate, task| desired.contains(candidate) && !task.0.is_finished());
        for candidate in desired {
            tasks.entry(candidate).or_insert_with(|| {
                PathTask(tokio::spawn(maintain_path(
                    Arc::clone(&routes),
                    candidate,
                    purpose,
                    interface_changes.subscribe(),
                )))
            });
        }
        tokio::select! {
            result = roster.changed() => { result?; roster_changed = true; }
            () = interfaces.changed() => { interface_changes.send_replace(()); }
            () = tokio::time::sleep(Duration::from_secs(1)), if refresh_failed => {}
        }
    }
}

#[derive(Default)]
struct DemandRoutes {
    hints: Option<RouteSet>,
    membership: Option<RouteSet>,
}

impl DemandRoutes {
    fn effective(&self, role: Role) -> Option<RouteSet> {
        match (&self.hints, &self.membership) {
            (Some(hints), Some(membership)) if role == Role::Scheduler => {
                // A native client may have a different configured listener
                // from the scheduler control listener in the roster. Both
                // are authenticated mesh routes. Keep the configured fallback
                // but use the latest membership, not old discovered aliases.
                Some(RouteSet::new(hints.primary, membership.iter()))
            }
            (_, Some(membership)) => Some(membership.clone()),
            (hints, None) => hints.clone(),
        }
    }
}

/// Coalesce all outstanding reliable calls to one peer onto the same
/// event-driven path maintainer, including clients without a listener.
pub(in crate::dist) struct Demand {
    peer: PeerId,
    role: Role,
    routes: Mutex<DemandRoutes>,
    hints: watch::Sender<Vec<Advertisement>>,
    _task: PathTask,
}

impl Demand {
    pub(super) fn new(
        routes: Arc<ClusterRoutes>,
        peer: PeerId,
        role: Role,
        hints: Option<&RouteSet>,
    ) -> Result<Self> {
        // The caller holds the demand-map lock. Membership publication
        // uses the same lock, so the first snapshot cannot miss an update.
        let initial = DemandRoutes {
            hints: hints.filter(|hints| hints.valid()).cloned(),
            membership: routes.advertised_routes(peer, role),
        };
        let (send, receive) = watch::channel(
            initial
                .effective(role)
                .into_iter()
                .map(|routes| Advertisement { peer, role, routes })
                .collect(),
        );
        Ok(Self {
            peer,
            role,
            routes: Mutex::new(initial),
            hints: send,
            _task: PathTask(crate::http_client::io_runtime()?.spawn(async move {
                if let Err(error) = maintain(routes, receive, false, MeshDialPurpose::Active).await
                {
                    debug!("reliable peer path maintenance stopped: {error:#}");
                }
            })),
        })
    }

    fn update_routes(&self, update: impl FnOnce(&mut DemandRoutes)) {
        let mut routes = self.routes.lock().unwrap_or_else(PoisonError::into_inner);
        update(&mut routes);
        let current = routes.effective(self.role);
        self.hints.send_if_modified(|previous| {
            if previous.first().map(|entry| &entry.routes) == current.as_ref() {
                false
            } else {
                *previous = current
                    .into_iter()
                    .map(|routes| Advertisement {
                        peer: self.peer,
                        role: self.role,
                        routes,
                    })
                    .collect();
                true
            }
        });
        drop(routes);
    }

    pub(super) fn update(&self, hints: &RouteSet, verified: bool) {
        if hints.valid() {
            self.update_routes(|routes| {
                if verified || routes.hints.is_none() {
                    routes.hints = Some(hints.clone());
                }
            });
        }
    }

    #[cfg(feature = "dist-server")]
    pub(super) fn update_membership(&self, membership: Option<&RouteSet>) {
        // Missing membership is not proof of revocation or that an existing
        // capability is dead. Preserve the last authenticated endpoints as
        // advisory hints, allowing subsequent discovery to supersede them.
        self.update_routes(|routes| match membership {
            Some(membership) if membership.valid() => {
                routes.membership = Some(membership.clone());
            }
            None if routes.membership.is_some() => {
                routes.hints = routes.effective(self.role);
                routes.membership = None;
            }
            _ => {}
        });
    }
}

#[cfg(feature = "dist-server")]
fn scheduler_routes(routes: &ClusterRoutes, peer: &PeerCredentials) -> RouteSet {
    let primary = peer.scheduler_address();
    routes
        .advertised_routes(peer.scheduler_id(), Role::Scheduler)
        .map_or_else(
            || RouteSet::new(primary, []),
            |advertisement| RouteSet::new(primary, advertisement.iter()),
        )
}

#[cfg(feature = "dist-server")]
async fn read_roster(
    routes: &ClusterRoutes,
    peer: &PeerCredentials,
    output: &watch::Sender<Vec<Advertisement>>,
) -> Result<()> {
    let mut since = None;
    let mut delay = Duration::from_millis(100);
    loop {
        let attempt = async {
            let link = routes
                .mesh_link(
                    peer.scheduler_id(),
                    Role::Scheduler,
                    &scheduler_routes(routes, peer),
                )
                .await?;
            let mut query = Query { since, after: None };
            let mut entries = Vec::new();
            loop {
                let bytes = link
                    .call(
                        ROSTER_WATCH,
                        sccache_cluster_identity::mesh::encode(&query)?,
                    )
                    .await?;
                let page: Page = sccache_cluster_identity::mesh::decode(&bytes)?;
                anyhow::ensure!(
                    page.entries.len() <= PAGE_SIZE,
                    "oversized mesh roster page"
                );
                if query.since != Some(page.revision) {
                    entries.clear();
                }
                anyhow::ensure!(
                    page.entries.iter().all(|entry| entry.routes.valid()),
                    "invalid mesh roster endpoint"
                );
                entries.extend(page.entries);
                query = Query {
                    since: Some(page.revision),
                    after: page.next,
                };
                if query.after.is_none() {
                    anyhow::ensure!(
                        entries.windows(2).all(|pair| pair[0].peer < pair[1].peer)
                            && entries.iter().any(|entry| {
                                entry.peer == peer.scheduler_id() && entry.role == Role::Scheduler
                            }),
                        "invalid mesh roster membership"
                    );
                    since = query.since;
                    output.send_if_modified(|previous| {
                        if *previous == entries {
                            false
                        } else {
                            *previous = entries;
                            true
                        }
                    });
                    return Ok::<(), anyhow::Error>(());
                }
            }
        }
        .await;
        match attempt {
            Ok(()) => delay = Duration::from_millis(100),
            Err(error) => {
                debug!("mesh roster subscription interrupted: {error:#}");
                tokio::time::sleep(delay).await;
                delay = (delay * 2).min(Duration::from_secs(5));
            }
        }
    }
}

/// A process-owned outbound membership task. It is not scoped to a compile.
#[cfg(feature = "dist-server")]
pub(in crate::dist) struct Membership {
    _task: PathTask,
}

#[cfg(feature = "dist-server")]
impl Membership {
    #[cfg(feature = "dist-server")]
    pub(in crate::dist) fn scheduler(
        routes: Arc<ClusterRoutes>,
        roster: Arc<Roster>,
        advertise: impl Fn() -> RouteSet + Send + Sync + 'static,
    ) -> Result<Self> {
        let credential = (routes.current)()?;
        let scheduler = credential.id()?;
        let mesh = credential.mesh()?;
        routes.enable_roster_routes();
        Ok(Self {
            _task: PathTask(crate::http_client::io_runtime()?.spawn(async move {
                let result = tokio::select! {
                    result = maintain(routes, roster.subscribe(), true, MeshDialPurpose::Background) => result,
                    result = roster.watch_connections(&mesh) => result,
                    result = async {
                        let mut interfaces = InterfaceEvents::new();
                        loop {
                            roster.update_scheduler_routes(scheduler, advertise())?;
                            interfaces.changed().await;
                        }
                    } => result,
                };
                if let Err(error) = result {
                    warn!("scheduler mesh membership stopped: {error:#}");
                }
            })),
        })
    }
}

#[cfg(feature = "dist-server")]
pub(in crate::dist) async fn worker(
    routes: Arc<ClusterRoutes>,
    peer: Arc<PeerCredentials>,
    advertise: impl Fn() -> RouteSet,
) -> Result<()> {
    let (send, receive) = watch::channel(Vec::new());
    let _topology = topology::register(&peer.current()?.mesh()?)?;
    tokio::select! {
        result = read_roster(&routes, &peer, &send) => result,
        result = maintain(Arc::clone(&routes), receive, true, MeshDialPurpose::Background) => result,
        result = publish(&routes, &peer, advertise) => result,
    }
}

#[cfg(feature = "dist-server")]
async fn publish(
    routes: &ClusterRoutes,
    peer: &PeerCredentials,
    advertise: impl Fn() -> RouteSet,
) -> Result<()> {
    let mut delay = Duration::from_millis(100);
    let mut interfaces = InterfaceEvents::new();
    loop {
        let attempt = async {
            let link = routes
                .mesh_link(
                    peer.scheduler_id(),
                    Role::Scheduler,
                    &scheduler_routes(routes, peer),
                )
                .await?;
            let published = advertise();
            let response = link
                .call_control(
                    ADVERTISE,
                    sccache_cluster_identity::mesh::encode(&published)?,
                )
                .await?;
            sccache_cluster_identity::mesh::decode::<()>(&response)?;
            loop {
                tokio::select! {
                    () = link.disconnected() => return Ok::<(), anyhow::Error>(()),
                    () = interfaces.changed() => {
                        if advertise() != published {
                            return Ok(());
                        }
                    }
                }
            }
        }
        .await;
        match attempt {
            Ok(()) => delay = Duration::from_millis(100),
            Err(error) => {
                debug!("mesh advertisement interrupted: {error:#}");
                tokio::time::sleep(delay).await;
                delay = (delay * 2).min(Duration::from_secs(5));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn candidates_include_routed_cross_subnet_interface_pairs() -> Result<()> {
        let local = PeerId::from_digest([1; 32]);
        let remote = PeerId::from_digest([2; 32]);
        let peers = vec![Advertisement {
            peer: remote,
            role: Role::Node,
            routes: RouteSet::new("10.2.0.1:10501".parse()?, ["[fd01::1]:10501".parse()?]),
        }];
        let sources = [
            "10.1.0.1".parse()?,
            "100.64.1.1".parse()?,
            "fd02::1".parse()?,
        ];
        let found = candidates(local, &peers, &sources);
        assert_eq!(found.len(), 5);
        assert!(found.contains(&Candidate {
            peer: remote,
            role: Role::Node,
            route: Route {
                address: "10.2.0.1:10501".parse()?,
                source: Some(sources[1])
            },
        }));
        Ok(())
    }
}
