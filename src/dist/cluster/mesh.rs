//! Scheduler-mediated endpoint discovery, direct verified interface-pair links.
//! Discovery is only a hint: the authenticated duplex connection is the
//! authority for visibility. Subscriptions are resumed after reconnect.
use super::{ClusterRoutes, Route};
use anyhow::Result;
use sccache_cluster_identity::{PeerCredentials, PeerId, Role};
use sccache_peer_identity::RouteSet;
use serde::{Deserialize, Serialize};
use std::{
    collections::{HashMap, HashSet},
    net::{IpAddr, SocketAddr},
    sync::{Arc, Mutex, OnceLock, PoisonError, Weak},
    time::Duration,
};
use tokio::{
    sync::{Semaphore, watch},
    task::JoinHandle,
};

const ROSTER_WATCH: u16 = 3;
#[cfg(feature = "dist-server")]
const ADVERTISE: u16 = 4;
const PAGE_SIZE: usize = 128;
const MAX_CANDIDATES: usize = 16_384;
static DIALS: Semaphore = Semaphore::const_new(16);

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub(in crate::dist) struct Advertisement {
    pub peer: PeerId,
    pub role: Role,
    pub routes: RouteSet,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
struct Revision {
    incarnation: u64,
    sequence: u64,
}

#[derive(Clone, Copy, Serialize, Deserialize)]
struct Query {
    since: Option<Revision>,
    after: Option<PeerId>,
}

#[derive(Serialize, Deserialize)]
struct Page {
    revision: Revision,
    entries: Vec<Advertisement>,
    next: Option<PeerId>,
}

mod interface_events;
use interface_events::InterfaceEvents;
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

fn local_addresses() -> Vec<IpAddr> {
    #[cfg(unix)]
    {
        use nix::{ifaddrs::getifaddrs, net::if_::InterfaceFlags};
        let mut addresses = getifaddrs()
            .into_iter()
            .flatten()
            .filter_map(|entry| {
                if !entry
                    .flags
                    .contains(InterfaceFlags::IFF_UP | InterfaceFlags::IFF_RUNNING)
                {
                    return None;
                }
                let address = entry.address?;
                address
                    .as_sockaddr_in()
                    .map(|addr| IpAddr::V4(addr.ip()))
                    .or_else(|| address.as_sockaddr_in6().map(|addr| IpAddr::V6(addr.ip())))
            })
            .filter(|&ip| RouteSet::eligible(SocketAddr::new(ip, 1)))
            .collect::<Vec<_>>();
        addresses.sort_unstable();
        addresses.dedup();
        addresses
    }
    #[cfg(not(unix))]
    Vec::new()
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
            let permit = DIALS.acquire().await?;
            let result = routes
                .endpoint(candidate.peer, candidate.role, candidate.route)?
                .mesh_link()
                .await;
            drop(permit);
            result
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
) -> Result<()> {
    let credential = (routes.current)()?;
    // Keep ownership even when the LRU has no active HTTP client slots.
    let _mesh = credential.mesh()?;
    let local = credential.id()?;
    let mut tasks: HashMap<Candidate, PathTask> = HashMap::new();
    let mut interfaces = InterfaceEvents::new();
    let (interface_changes, _) = watch::channel(());
    loop {
        let desired = candidates(local, &roster.borrow_and_update(), &local_addresses());
        tasks.retain(|candidate, task| desired.contains(candidate) && !task.0.is_finished());
        for candidate in desired {
            tasks.entry(candidate).or_insert_with(|| {
                PathTask(tokio::spawn(maintain_path(
                    Arc::clone(&routes),
                    candidate,
                    interface_changes.subscribe(),
                )))
            });
        }
        tokio::select! {
            result = roster.changed() => result?,
            () = interfaces.changed() => { interface_changes.send_replace(()); }
        }
    }
}

async fn read_roster(
    routes: &ClusterRoutes,
    peer: &PeerCredentials,
    output: &watch::Sender<Vec<Advertisement>>,
) -> Result<()> {
    let bootstrap = RouteSet::new(peer.scheduler_address(), []);
    let mut since = None;
    let mut delay = Duration::from_millis(100);
    loop {
        let attempt = async {
            let link = routes
                .mesh_link(peer.scheduler_id(), Role::Scheduler, &bootstrap)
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
pub(in crate::dist) struct Membership {
    _task: PathTask,
}

impl Membership {
    pub(in crate::dist) fn client(
        routes: Arc<ClusterRoutes>,
        peer: Arc<PeerCredentials>,
    ) -> Result<Arc<Self>> {
        type Memberships = Mutex<HashMap<(PeerId, PeerId), Weak<Membership>>>;
        static MEMBERS: OnceLock<Memberships> = OnceLock::new();
        let key = (peer.current()?.id()?, peer.scheduler_id());
        let runtime = crate::http_client::io_runtime()?;
        let mut members = MEMBERS
            .get_or_init(Memberships::default)
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        members.retain(|_, member| member.strong_count() > 0);
        if let Some(member) = members.get(&key).and_then(Weak::upgrade) {
            return Ok(member);
        }
        let member = Arc::new(Self {
            _task: PathTask(runtime.spawn(async move {
                let (send, receive) = watch::channel(Vec::new());
                let _topology = match peer
                    .current()
                    .and_then(|current| current.mesh())
                    .and_then(|mesh| topology::register(&mesh))
                {
                    Ok(registration) => registration,
                    Err(error) => {
                        warn!("mesh topology service unavailable: {error:#}");
                        return;
                    }
                };
                tokio::select! {
                    result = read_roster(&routes, &peer, &send) => result,
                    result = maintain(Arc::clone(&routes), receive) => result,
                }
                .unwrap_or_else(|error| warn!("mesh membership stopped: {error:#}"));
            })),
        });
        members.insert(key, Arc::downgrade(&member));
        drop(members);
        Ok(member)
    }

    #[cfg(feature = "dist-server")]
    pub(in crate::dist) fn scheduler(
        routes: Arc<ClusterRoutes>,
        roster: watch::Receiver<Vec<Advertisement>>,
    ) -> Result<Self> {
        Ok(Self {
            _task: PathTask(crate::http_client::io_runtime()?.spawn(async move {
                if let Err(error) = maintain(routes, roster).await {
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
        result = maintain(Arc::clone(&routes), receive) => result,
        result = publish(&routes, &peer, advertise) => result,
    }
}

#[cfg(feature = "dist-server")]
async fn publish(
    routes: &ClusterRoutes,
    peer: &PeerCredentials,
    advertise: impl Fn() -> RouteSet,
) -> Result<()> {
    let bootstrap = RouteSet::new(peer.scheduler_address(), []);
    let mut delay = Duration::from_millis(100);
    let mut interfaces = InterfaceEvents::new();
    loop {
        let attempt = async {
            let link = routes
                .mesh_link(peer.scheduler_id(), Role::Scheduler, &bootstrap)
                .await?;
            let published = advertise();
            let advertisement = link.call(
                ADVERTISE,
                sccache_cluster_identity::mesh::encode(&published)?,
            );
            tokio::pin!(advertisement);
            loop {
                tokio::select! {
                    result = &mut advertisement => {
                        result?;
                        anyhow::bail!("mesh advertisement ended unexpectedly");
                    }
                    () = interfaces.changed() => {
                        if advertise() != published {
                            return Ok::<(), anyhow::Error>(());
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
            role: Role::Worker,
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
            role: Role::Worker,
            route: Route {
                address: "10.2.0.1:10501".parse()?,
                source: Some(sources[1])
            },
        }));
        Ok(())
    }
}
