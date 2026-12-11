//! Cluster transport shared by the legacy archive and native CAS RPCs.
use std::{
    borrow::Cow,
    collections::HashMap,
    num::NonZeroUsize,
    sync::{Arc, Mutex, OnceLock, PoisonError, Weak},
    time::{Duration, Instant},
};

#[cfg(feature = "dist-server")]
use std::net::SocketAddr;

use crate::http_client::io_runtime;
use anyhow::{Context, Result};
use lru::LruCache;
use sccache_cluster_identity::{
    ClusterHttpClient, PeerConfig, PeerCredentials, PeerId, Role, TlsCredentials,
};

pub use super::cluster_routes::Route;
use super::cluster_routes::{
    ConnectionPath, MeasuredReader, PROBE_PATH, Probe, RouteBook, Transfer, interface,
};
use sccache_peer_identity::RouteSet;

#[cfg(any(
    feature = "dist-server",
    all(target_os = "linux", feature = "native-store")
))]
type AsyncResponseStream =
    std::pin::Pin<Box<dyn futures::Stream<Item = std::io::Result<bytes::Bytes>> + Send>>;
#[cfg(any(
    feature = "dist-server",
    all(target_os = "linux", feature = "native-store")
))]
pub(super) type AsyncResponseReader =
    tokio_util::io::StreamReader<AsyncResponseStream, bytes::Bytes>;

pub(in crate::dist) mod mesh;

type Current = dyn Fn() -> Result<Arc<TlsCredentials>> + Send + Sync;
pub(super) type RosterRoutes = HashMap<(PeerId, Role), RouteSet>;

/// Total interface traffic and learned directional path overlap on this host.
#[must_use = "the report supplies endpoint network forecasts"]
pub fn interface_report() -> crate::build_runtime::wire::InterfaceReport {
    super::cluster_routes::interface::report()
}

/// A default data listener is dual-stack, including when its configured
/// reliable route is IPv4. Loopback-only endpoints remain loopback-only.
#[cfg(feature = "dist-server")]
#[must_use = "the returned address defines the listener bind"]
pub const fn wildcard(address: SocketAddr) -> SocketAddr {
    if address.ip().is_loopback() {
        address
    } else {
        SocketAddr::new(
            std::net::IpAddr::V6(std::net::Ipv6Addr::UNSPECIFIED),
            address.port(),
        )
    }
}

/// Open a persisted peer from synchronous daemon/worker initialization.
///
/// # Errors
/// Returns an error when scheduler resolution, runtime initialization or enrollment fails.
pub fn open_peer(
    config: PeerConfig,
    scheduler: &url::Url,
    role: Role,
    enrollment_token: impl Fn() -> Result<String> + Send + Sync + 'static,
) -> Result<Arc<PeerCredentials>> {
    let address = sccache_cluster_identity::endpoint(scheduler)?;
    let runtime = io_runtime()?;
    let peer = runtime.block_on(PeerCredentials::open(
        config,
        address,
        role,
        enrollment_token,
    ))?;
    if let Err(error) = runtime.block_on(peer.refresh()) {
        warn!("Cluster certificate renewal will be retried: {error:#}");
    }
    Ok(Arc::new(peer))
}

#[derive(Clone, Debug, Eq, Hash, PartialEq)]
struct PathKey {
    peer: PeerId,
    role: Role,
    address: Route,
    // A source address may survive a device rename, move or recreation.
    binding: Option<interface::Binding>,
    // The slot owns this exact Arc, so its address cannot be recycled while
    // the key is resident. A stale renewal snapshot cannot replace a newer pool.
    credential_generation: usize,
}

struct TransportPath {
    credentials: Arc<TlsCredentials>,
    client: OnceLock<Arc<ClusterHttpClient>>,
    initialize: Mutex<()>,
}

impl TransportPath {
    fn new(credentials: Arc<TlsCredentials>) -> Self {
        Self {
            credentials,
            client: OnceLock::new(),
            initialize: Mutex::default(),
        }
    }

    fn client(
        &self,
        initialize: impl FnOnce(&TlsCredentials) -> Result<ClusterHttpClient>,
    ) -> Result<Arc<ClusterHttpClient>> {
        if let Some(client) = self.client.get() {
            return Ok(Arc::clone(client));
        }
        let guard = self
            .initialize
            .lock()
            .map_err(|_| anyhow::anyhow!("cluster route initialization poisoned"))?;
        if let Some(client) = self.client.get() {
            return Ok(Arc::clone(client));
        }
        // Only a successful construction is published; later callers can retry
        // a failed attempt without locking already established paths.
        let client = Arc::new(initialize(&self.credentials)?);
        let published = self.client.get_or_init(|| client);
        drop(guard);
        Ok(Arc::clone(published))
    }
}

const ROUTE_POOL_CAPACITY: NonZeroUsize = NonZeroUsize::MIN.saturating_add(255);

/// One authenticated outbound transport context for a member.
///
/// Every service using this identity shares its credential generation, path
/// pool and observations. Different identities never share TLS sessions.
#[derive(Clone)]
pub struct PeerTransport {
    peer: Arc<PeerCredentials>,
    routes: Arc<ClusterRoutes>,
}

impl PeerTransport {
    #[must_use = "retain and clone the transport for services using this peer"]
    pub fn new(peer: Arc<PeerCredentials>) -> Self {
        let routes = ClusterRoutes::for_peer(Arc::clone(&peer));
        Self { peer, routes }
    }

    pub(super) fn into_parts(self) -> (Arc<PeerCredentials>, Arc<ClusterRoutes>) {
        (self.peer, self.routes)
    }
}

/// Reusable per-path pools, scoped to the exact credential generation.
pub struct ClusterRoutes {
    current: Arc<Current>,
    paths: Mutex<LruCache<PathKey, Arc<TransportPath>>>,
    book: Arc<RouteBook>,
    demands: Mutex<HashMap<(PeerId, Role), Weak<mesh::Demand>>>,
    roster_routes: OnceLock<tokio::sync::watch::Sender<RosterRoutes>>,
}

impl ClusterRoutes {
    pub fn new(current: impl Fn() -> Result<Arc<TlsCredentials>> + Send + Sync + 'static) -> Self {
        Self {
            current: Arc::new(current),
            paths: Mutex::new(LruCache::new(ROUTE_POOL_CAPACITY)),
            book: Arc::default(),
            demands: Mutex::default(),
            roster_routes: OnceLock::new(),
        }
    }

    /// One transport and measurement pool for every operation using this
    /// process-owned credential lifecycle. The pool keeps the credential
    /// alive, so its address cannot be recycled while the weak entry upgrades.
    pub fn for_peer(peer: Arc<PeerCredentials>) -> Arc<Self> {
        static POOLS: OnceLock<Mutex<HashMap<usize, Weak<ClusterRoutes>>>> = OnceLock::new();
        let key = Arc::as_ptr(&peer).addr();
        let mut pools = POOLS
            .get_or_init(Mutex::default)
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        pools.retain(|_, pool| pool.strong_count() != 0);
        if let Some(pool) = pools.get(&key).and_then(Weak::upgrade) {
            drop(pools);
            return pool;
        }
        let pool = Arc::new(Self::new(move || {
            let current = peer.current()?;
            anyhow::ensure!(
                !current.renewal_due(Duration::ZERO),
                "cluster credential expired"
            );
            Ok(current)
        }));
        pools.insert(key, Arc::downgrade(&pool));
        drop(pools);
        pool
    }

    #[cfg(feature = "dist-server")]
    pub(super) fn enable_roster_routes(&self) {
        self.roster_routes
            .get_or_init(|| tokio::sync::watch::channel(RosterRoutes::new()).0);
    }

    /// Live endpoint snapshots come from authenticated membership, not another
    /// discovery loop.
    pub(super) fn roster_routes(&self) -> Option<tokio::sync::watch::Receiver<RosterRoutes>> {
        self.roster_routes
            .get()
            .map(tokio::sync::watch::Sender::subscribe)
    }

    #[cfg(feature = "dist-server")]
    pub(super) fn update_roster_routes(&self, routes: RosterRoutes) {
        if let Some(sender) = self.roster_routes.get() {
            // Serialize publication with demand creation. A later roster
            // update must reach existing demands even when no foreground
            // caller reads or refreshes the route cache again.
            let mut demands = self.demands.lock().unwrap_or_else(PoisonError::into_inner);
            sender.send_if_modified(|previous| {
                if *previous == routes {
                    false
                } else {
                    demands.retain(|principal, demand| {
                        if let Some(demand) = demand.upgrade() {
                            demand.update_membership(routes.get(principal));
                            true
                        } else {
                            false
                        }
                    });
                    *previous = routes;
                    true
                }
            });
            drop(demands);
        }
    }

    /// The latest authenticated advertisement for this exact peer and role.
    /// The route snapshot does not confer any job or blob authorization.
    pub(super) fn advertised_routes(&self, peer: PeerId, role: Role) -> Option<RouteSet> {
        self.roster_routes
            .get()?
            .borrow()
            .get(&(peer, role))
            .cloned()
    }

    fn current_worker_routes<'a>(
        &self,
        peer: PeerId,
        role: Role,
        supplied: &'a RouteSet,
    ) -> Cow<'a, RouteSet> {
        // A Node's listener handles its mesh and data RPCs. The Scheduler
        // has separate control/data listeners; callers select that service.
        // Missing membership is not proof that an active ticket was revoked.
        if role == Role::Node
            && supplied.valid()
            && let Some(current) = self.advertised_routes(peer, role)
        {
            return Cow::Owned(current);
        }
        Cow::Borrowed(supplied)
    }

    async fn probe(&self, peer: PeerId, role: Role, probe: Probe) {
        let address = probe.address;
        let start = Instant::now();
        let result = async {
            let client = self.endpoint(peer, role, address)?;
            let response = client
                .request(http::Method::GET, PROBE_PATH)?
                .timeout(sccache_timing::timeouts().peer_probe())
                .send()
                .await?;
            Ok::<_, anyhow::Error>((
                response.status() == http::StatusCode::NO_CONTENT,
                ConnectionPath::from_response(&response),
            ))
        }
        .await;
        drop(probe);
        match result {
            Ok((true, path)) => {
                self.book
                    .observe_path(peer, role, address, Some(start.elapsed()), path);
            }
            _ => self.book.probe_failed(peer, role, address),
        }
    }

    /// Refresh measurements outside the heartbeat and allocation request pools.
    pub fn prime(self: &Arc<Self>, peer: PeerId, role: Role, routes: &RouteSet) {
        let Ok(runtime) = io_runtime() else {
            return;
        };
        let routes = self.current_worker_routes(peer, role, routes);
        for probe in self.book.reserve(peer, role, &routes) {
            let this = Arc::clone(self);
            runtime.spawn(async move {
                this.probe(peer, role, probe).await;
            });
        }
    }

    pub fn ordered(&self, peer: PeerId, role: Role, routes: &RouteSet) -> Vec<Route> {
        let routes = self.current_worker_routes(peer, role, routes);
        self.ordered_snapshot(peer, role, &routes)
    }

    fn ordered_snapshot(&self, peer: PeerId, role: Role, routes: &RouteSet) -> Vec<Route> {
        self.book.ordered(peer, role, routes, None)
    }

    /// Prefer an authenticated ready path without delaying the healthy fast
    /// path. When no remaining route is measured, share the bounded parallel
    /// probes rather than serially waiting for dead TCP endpoints.
    pub(super) async fn ordered_for_request(
        self: &Arc<Self>,
        peer: PeerId,
        role: Role,
        routes: &RouteSet,
        transfer: Option<Transfer>,
        attempted: &[Route],
        budget: Duration,
    ) -> Vec<Route> {
        let routes = self.current_worker_routes(peer, role, routes);
        let mut changes = self.book.subscribe();
        let rank = || {
            let mut ordered = self.book.ordered(peer, role, &routes, transfer);
            ordered.retain(|route| !attempted.contains(route));
            ordered
        };
        self.prime(peer, role, &routes);
        let mut ordered = rank();
        let _ = tokio::time::timeout(budget.min(sccache_timing::timeouts().peer_probe()), async {
            while ordered.len() > 1
                && !ordered
                    .first()
                    .is_some_and(|&route| self.book.reachable(peer, role, route))
            {
                if changes.changed().await.is_err() {
                    break;
                }
                self.prime(peer, role, &routes);
                ordered = rank();
            }
        })
        .await;
        ordered
    }

    pub(super) fn ordered_transfer(
        &self,
        peer: PeerId,
        role: Role,
        routes: &RouteSet,
        transfer: Transfer,
    ) -> Vec<Route> {
        let routes = self.current_worker_routes(peer, role, routes);
        self.book.ordered(peer, role, &routes, Some(transfer))
    }

    pub(super) fn delivery_allowed(&self, peer: PeerId, role: Role, address: Route) -> bool {
        self.book.delivery_allowed(peer, role, address)
    }

    pub(super) fn delivery_routes(
        &self,
        peer: PeerId,
        role: Role,
        routes: &RouteSet,
        transfer: Transfer,
    ) -> Vec<super::cluster_routes::DeliveryRoute> {
        let routes = self.current_worker_routes(peer, role, routes);
        self.book.delivery_routes(peer, role, &routes, transfer)
    }

    pub(super) fn observe_response(
        &self,
        peer: PeerId,
        role: Role,
        address: Route,
        elapsed: Duration,
        response: &wreq::Response,
    ) {
        self.book.observe_path(
            peer,
            role,
            address,
            Some(elapsed),
            ConnectionPath::from_response(response),
        );
    }

    #[cfg(all(target_os = "linux", feature = "native-store"))]
    pub(super) fn verified_download(
        &self,
        peer: PeerId,
        address: Route,
        path: ConnectionPath,
        bytes: u64,
        encoded_length: Option<u64>,
        elapsed: Duration,
    ) {
        self.book.verified_transfer(
            peer,
            address,
            path,
            Transfer::DownloadCas(bytes),
            encoded_length,
            elapsed,
        );
    }

    #[cfg(all(target_os = "linux", feature = "native-store"))]
    pub(super) fn peer_download_rates(&self) -> Vec<crate::build_runtime::wire::PeerTransferRate> {
        self.book
            .peer_transfer_rates(Transfer::DownloadCas(4 << 20))
    }

    pub(super) fn verified_upload(
        &self,
        peer: PeerId,
        address: Route,
        path: ConnectionPath,
        bytes: u64,
        encoded_length: u64,
        elapsed: Duration,
    ) {
        self.book.verified_transfer(
            peer,
            address,
            path,
            Transfer::UploadCas(bytes),
            Some(encoded_length),
            elapsed,
        );
    }

    pub(super) fn peer_upload_rates(&self) -> Vec<crate::build_runtime::wire::PeerTransferRate> {
        self.book.peer_transfer_rates(Transfer::UploadCas(4 << 20))
    }

    pub(super) fn best_rate(
        &self,
        peer: PeerId,
        role: Role,
        routes: &RouteSet,
        transfer: Transfer,
    ) -> Option<crate::build_runtime::wire::CachePathRate> {
        let routes = self.current_worker_routes(peer, role, routes);
        self.book.best_rate(peer, role, &routes, transfer)
    }

    pub(super) fn transferred(
        &self,
        peer: PeerId,
        role: Role,
        address: Route,
        transfer: Transfer,
        elapsed: Duration,
        path: ConnectionPath,
    ) {
        self.book
            .transferred(peer, role, address, transfer, elapsed, path);
    }

    #[cfg(any(
        feature = "dist-server",
        all(target_os = "linux", feature = "native-store")
    ))]
    pub(super) fn measure_response_async(
        &self,
        peer: PeerId,
        role: Role,
        address: Route,
        response: wreq::Response,
        logical_size: u64,
    ) -> MeasuredReader<AsyncResponseReader> {
        use futures::TryStreamExt;
        let length = response.content_length();
        let path = ConnectionPath::from_response(&response);
        let stream: AsyncResponseStream = Box::pin(
            response
                .bytes_stream()
                .map_err(|error| std::io::Error::other(error.without_uri())),
        );
        let reader = tokio_util::io::StreamReader::new(stream);
        MeasuredReader::new(
            reader,
            Arc::clone(&self.book),
            peer,
            role,
            address,
            (length, logical_size),
            path,
        )
    }

    pub(super) fn local_source(
        &self,
        peer: PeerId,
        role: Role,
        address: Route,
    ) -> Option<std::net::IpAddr> {
        self.book.local_source(peer, role, address)
    }

    pub fn failed(&self, peer: PeerId, role: Role, address: Route) {
        self.book.observe(peer, role, address, None);
        // Keep surviving interface pools intact. A failed pool may contain
        // other idle sockets on the same dead route; never reuse those.
        let mut paths = self.paths.lock().unwrap_or_else(PoisonError::into_inner);
        let keys = paths
            .iter()
            .filter(|(key, _)| key.peer == peer && key.role == role && key.address == address)
            .map(|(key, _)| key.clone())
            .collect::<Vec<_>>();
        let retired = keys
            .iter()
            .filter_map(|key| paths.pop(key))
            .collect::<Vec<_>>();
        drop(paths);
        drop(retired);
    }

    pub(super) fn note_http_failure(
        &self,
        peer: PeerId,
        role: Role,
        address: Route,
        error: &wreq::Error,
    ) {
        if error.status().is_none() && super::native::interrupted_http(error) {
            self.failed(peer, role, address);
        }
    }

    fn path_slot(
        &self,
        peer: PeerId,
        role: Role,
        address: Route,
        binding: Option<interface::Binding>,
        credentials: Arc<TlsCredentials>,
    ) -> Result<Arc<TransportPath>> {
        let key = PathKey {
            peer,
            role,
            address,
            binding,
            credential_generation: Arc::as_ptr(&credentials).addr(),
        };
        let mut paths = self
            .paths
            .lock()
            .map_err(|_| anyhow::anyhow!("cluster route pool poisoned"))?;
        let (path, evicted) = paths.get_or_push(key, || Arc::new(TransportPath::new(credentials)));
        let path = Arc::clone(path);
        drop(paths);
        // Dropping an idle HTTP pool must not hold the shared index lock.
        drop(evicted);
        Ok(path)
    }

    /// Reuse authenticated connectivity even when a route advertisement has
    /// expired or never contained an inbound route to this member.
    /// # Errors
    /// Local credentials or transport state are unavailable.
    pub(super) fn existing_mesh_link(
        &self,
        peer: PeerId,
        role: Role,
    ) -> Result<Option<Arc<sccache_cluster_identity::mesh::Link>>> {
        Ok((self.current)()?.mesh()?.best_link(peer, role))
    }

    /// Reuse an established bidirectional link, or race a bounded set of
    /// source-specific connection candidates. No application request is sent
    /// until a single authenticated link has been selected.
    /// # Errors
    /// All available paths failed or the local credential is invalid.
    pub async fn mesh_link(
        &self,
        peer: PeerId,
        role: Role,
        routes: &RouteSet,
    ) -> Result<Arc<sccache_cluster_identity::mesh::Link>> {
        use futures::{StreamExt as _, stream};
        if let Some(link) = self.existing_mesh_link(peer, role)? {
            return Ok(link);
        }
        let routes = self.current_worker_routes(peer, role, routes);
        let candidates = self.ordered_snapshot(peer, role, &routes);
        let mut attempts = stream::iter(candidates)
            .map(|route| async move { self.endpoint(peer, role, route)?.mesh_link().await })
            .buffer_unordered(8);
        let mut last = None;
        while let Some(result) = attempts.next().await {
            match result {
                Ok(link) => return Ok(link),
                Err(error) => last = Some(error),
            }
        }
        Err(last.context("no authenticated mesh route available")?)
    }

    /// Publish current authenticated route hints to a live reliable RPC demand.
    pub(super) fn update_demand(&self, peer: PeerId, role: Role, hints: &RouteSet, verified: bool) {
        let demand = self
            .demands
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(&(peer, role))
            .and_then(Weak::upgrade);
        if let Some(demand) = demand {
            demand.update(hints, verified);
        }
    }

    pub(super) fn demand(
        self: &Arc<Self>,
        peer: PeerId,
        role: Role,
        hints: Option<&RouteSet>,
    ) -> Result<Arc<mesh::Demand>> {
        let mut demands = self.demands.lock().unwrap_or_else(PoisonError::into_inner);
        demands.retain(|_, demand| demand.strong_count() > 0);
        if let Some(demand) = demands.get(&(peer, role)).and_then(Weak::upgrade) {
            drop(demands);
            if let Some(hints) = hints {
                demand.update(hints, true);
            }
            return Ok(demand);
        }
        let demand = Arc::new(mesh::Demand::new(Arc::clone(self), peer, role, hints)?);
        demands.insert((peer, role), Arc::downgrade(&demand));
        drop(demands);
        Ok(demand)
    }

    /// Keep a logical control exchange alive independently of any one
    /// authenticated physical link. The shared demand dials every eligible
    /// path and reacts to address changes while the exchange is outstanding.
    pub(super) async fn reliable_control(
        self: &Arc<Self>,
        peer: PeerId,
        role: Role,
        hints: Option<&RouteSet>,
        method: u16,
        body: Vec<u8>,
        timeout: Duration,
    ) -> Result<Vec<u8>> {
        let mesh = (self.current)()?.mesh()?;
        let demand = self.demand(peer, role, hints)?;
        mesh.call_reliable(
            (peer, role),
            sccache_cluster_identity::mesh::Lane::Control,
            method,
            body,
            timeout,
            Some(demand),
        )
        .await
    }

    /// Open or reuse a client pinned to the enrolled peer and chosen endpoint.
    ///
    /// # Errors
    /// Returns an error if credential lookup or transport initialization fails.
    pub fn endpoint(
        &self,
        peer: PeerId,
        role: Role,
        address: Route,
    ) -> Result<Arc<ClusterHttpClient>> {
        let binding = address.source.and_then(interface::binding);
        self.endpoint_with_binding(peer, role, address, binding.as_ref())
    }

    fn endpoint_with_binding(
        &self,
        peer: PeerId,
        role: Role,
        address: Route,
        binding: Option<&interface::Binding>,
    ) -> Result<Arc<ClusterHttpClient>> {
        // Use the same immutable topology observation for both indexing and
        // constructing the client. A concurrent topology refresh cannot
        // publish a different device under the old path key.
        let path = self.path_slot(peer, role, address, binding.cloned(), (self.current)()?)?;
        path.client(|credentials| {
            address.source.map_or_else(
                || ClusterHttpClient::new(credentials, peer, role, address.address),
                |ip| {
                    ClusterHttpClient::new_bound(
                        credentials,
                        peer,
                        role,
                        address.address,
                        (ip, binding.map(|device| device.name.as_str())),
                    )
                },
            )
        })
    }
}

/// Refresh the member certificate outside the asynchronous request path.
///
/// # Errors
/// Returns an error when runtime initialization or renewal fails.
pub fn refresh_blocking(peer: &PeerCredentials) -> Result<Arc<TlsCredentials>> {
    let runtime = io_runtime()?;
    runtime
        .block_on(peer.refresh())
        .context("renew cluster credential")
}

#[cfg(test)]
mod tests {
    use super::*;
    use sccache_cluster_identity::{ClusterCa, Identity};

    fn credentials(ca: &ClusterCa, path: &std::path::Path) -> Result<Arc<TlsCredentials>> {
        let identity = Identity::open(path)?;
        let leaf = ca.issue(&identity.request()?, Role::Node, 1)?;
        Ok(Arc::new(TlsCredentials::new(
            identity,
            leaf,
            ca.certificate().clone(),
            Role::Node,
        )?))
    }

    #[test]
    fn credential_renewal_initializes_a_new_pool_without_displacing_live_requests() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let ca = ClusterCa::open(&directory.path().join("ca.pem"))?;
        let key = directory.path().join("key.pem");
        let old = credentials(&ca, &key)?;
        let renewed = credentials(&ca, &key)?;
        let current = Arc::clone(&renewed);
        let pool = ClusterRoutes::new(move || Ok(Arc::clone(&current)));
        let peer = old.id()?;
        assert_eq!(renewed.id()?, peer);
        let route = Route::unbound("127.0.0.1:1234".parse()?);
        let before = directory.path().join("before.der");
        let after = directory.path().join("after.der");
        old.persist(&before)?;
        renewed.persist(&after)?;
        assert_ne!(std::fs::read(&before)?, std::fs::read(&after)?);
        for (credentials, expected) in [(Arc::clone(&old), before), (Arc::clone(&renewed), after)] {
            let slot = pool.path_slot(peer, Role::Node, route, None, credentials)?;
            let initialized = expected.with_extension("observed");
            slot.client(|actual| {
                actual.persist(&initialized)?;
                ClusterHttpClient::new(actual, peer, Role::Node, route.address)
            })?;
            assert_eq!(std::fs::read(&initialized)?, std::fs::read(&expected)?);
        }
        // A stale request racing renewal must not rebuild either pool or
        // replace the renewed credentials with its older certificate.
        for credentials in [old, renewed] {
            pool.path_slot(peer, Role::Node, route, None, credentials)?
                .client(|_| anyhow::bail!("live credential pool was rebuilt"))?;
        }
        Ok(())
    }

    #[test]
    fn unchanged_source_moves_to_new_device_without_reusing_old_client() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let ca = ClusterCa::open(&directory.path().join("ca.pem"))?;
        let credential = credentials(&ca, &directory.path().join("key.pem"))?;
        let peer = credential.id()?;
        let pool = ClusterRoutes::new(move || Ok(Arc::clone(&credential)));
        let destination = "192.0.2.99:1234".parse()?;
        let bound = Route {
            address: destination,
            source: Some("192.0.2.10".parse()?),
        };
        let unbound = Route::unbound(destination);
        let unrelated = pool.endpoint(peer, Role::Node, unbound)?;
        let device = |name: &str, index, generation| {
            Some(interface::Binding {
                name: name.into(),
                index,
                generation,
            })
        };
        let endpoint = |binding: Option<interface::Binding>| {
            pool.endpoint_with_binding(peer, Role::Node, bound, binding.as_ref())
        };
        let original = endpoint(device("eth0", 3, 1))?;
        assert!(Arc::ptr_eq(&original, &endpoint(device("eth0", 3, 1))?));
        let renamed = endpoint(device("lan0", 3, 2))?;
        assert!(!Arc::ptr_eq(&original, &renamed));
        let recreated = endpoint(device("lan0", 9, 3))?;
        assert!(!Arc::ptr_eq(&renamed, &recreated));
        let no_device = endpoint(None)?;
        assert!(!Arc::ptr_eq(&recreated, &no_device));
        assert!(Arc::ptr_eq(&no_device, &endpoint(None)?));
        assert!(Arc::ptr_eq(&recreated, &endpoint(device("lan0", 9, 3))?));
        // Returning to the original interface must not revive its stale
        // connection pool. In-flight users still own their old transport.
        let returned = endpoint(device("eth0", 3, 4))?;
        assert!(!Arc::ptr_eq(&original, &returned));
        assert!(Arc::ptr_eq(&returned, &endpoint(device("eth0", 3, 4))?));
        assert!(Arc::ptr_eq(
            &unrelated,
            &pool.endpoint(peer, Role::Node, unbound)?
        ));
        Ok(())
    }

    #[test]
    fn route_capacity_reuses_recent_transport_and_rebuilds_evicted_transport() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let ca = ClusterCa::open(&directory.path().join("ca.pem"))?;
        let credential = credentials(&ca, &directory.path().join("key.pem"))?;
        let current = Arc::clone(&credential);
        let pool = ClusterRoutes::new(move || Ok(Arc::clone(&current)));
        let peer = credential.id()?;
        let slot = |port: u16| {
            pool.path_slot(
                peer,
                Role::Node,
                Route::unbound(([127, 0, 0, 1], port).into()),
                None,
                Arc::clone(&credential),
            )
        };
        let initialize = |port: u16| -> Result<()> {
            slot(port)?.client(|credentials| {
                ClusterHttpClient::new(credentials, peer, Role::Node, ([127, 0, 0, 1], port).into())
            })?;
            Ok(())
        };
        initialize(1)?;
        initialize(2)?;
        for port in 3..=u16::try_from(ROUTE_POOL_CAPACITY.get())? {
            slot(port)?;
        }
        slot(1)?.client(|_| anyhow::bail!("recent route was rebuilt"))?;
        slot(u16::try_from(ROUTE_POOL_CAPACITY.get())? + 1)?;
        slot(1)?.client(|_| anyhow::bail!("recent route was evicted"))?;
        let rebuilt = std::cell::Cell::new(false);
        slot(2)?.client(|credentials| {
            rebuilt.set(true);
            ClusterHttpClient::new(credentials, peer, Role::Node, ([127, 0, 0, 1], 2).into())
        })?;
        assert!(rebuilt.get(), "old idle route was not evicted");
        Ok(())
    }

    #[cfg(feature = "dist-server")]
    #[tokio::test]
    async fn allocated_worker_uses_renumbered_authenticated_routes() -> Result<()> {
        use sccache_cluster_identity::ClusterListener;
        let directory = tempfile::tempdir()?;
        let ca = ClusterCa::open(&directory.path().join("ca.pem"))?;
        let origin = credentials(&ca, &directory.path().join("origin.pem"))?;
        let remote = credentials(&ca, &directory.path().join("worker.pem"))?;
        let worker = remote.id()?;
        let current = Arc::clone(&origin);
        let pool = ClusterRoutes::new(move || Ok(Arc::clone(&current)));
        let dormant = tokio::net::TcpSocket::new_v4()?;
        dormant.bind("127.0.0.2:0".parse()?)?;
        let old_address = dormant.local_addr()?;
        let allocated = RouteSet::new(old_address, []);
        pool.enable_roster_routes();
        pool.update_roster_routes([((worker, Role::Node), allocated.clone())].into());
        assert_eq!(
            pool.ordered(worker, Role::Node, &allocated),
            [Route::unbound(old_address)]
        );

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let new_address = listener.local_addr()?;
        let advertised = RouteSet::new(new_address, []);
        let mesh = remote.mesh()?;
        let _echo = mesh.register(7, |_, body| async move { Ok(body) })?;
        let tls = ClusterListener::new(&remote)?;
        let router = tls.worker_router(|_| true, axum::Router::new())?;
        let _server = crate::util::spawn(async move {
            let (socket, _) = listener.accept().await?;
            tls.serve(socket, router).await
        });

        // An existing job or blob plan retains the old address. The latest
        // roster must drive control and data selection without waiting for RTT.
        pool.update_roster_routes([((worker, Role::Node), advertised)].into());
        assert_eq!(
            pool.ordered(worker, Role::Node, &allocated),
            [Route::unbound(new_address)]
        );
        let delivery =
            pool.delivery_routes(worker, Role::Node, &allocated, Transfer::DownloadCas(4096));
        assert_eq!(delivery.len(), 1);
        assert_eq!(delivery[0].address, Route::unbound(new_address));
        let link = pool.mesh_link(worker, Role::Node, &allocated).await?;
        assert_eq!(link.call(7, vec![42]).await?, [42]);

        // Membership never changes an unrelated peer's endpoints or confers
        // authorization to a different role/service.
        assert_eq!(
            pool.ordered(origin.id()?, Role::Node, &allocated),
            [Route::unbound(old_address)]
        );
        assert_eq!(
            pool.ordered(worker, Role::Scheduler, &allocated),
            [Route::unbound(old_address)]
        );
        pool.update_roster_routes(RosterRoutes::new());
        assert_eq!(
            pool.ordered(worker, Role::Node, &allocated),
            [Route::unbound(old_address)]
        );
        Ok(())
    }

    #[test]
    fn initialized_route_bypasses_the_initialization_lock() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let ca = ClusterCa::open(&directory.path().join("ca.pem"))?;
        let credential = credentials(&ca, &directory.path().join("key.pem"))?;
        let peer = credential.id()?;
        let slot = TransportPath::new(credential);
        assert!(
            slot.client(|_| anyhow::bail!("test initialization failure"))
                .is_err()
        );
        slot.client(|credentials| {
            ClusterHttpClient::new(credentials, peer, Role::Node, ([127, 0, 0, 1], 1234).into())
        })?;
        let guard = slot
            .initialize
            .lock()
            .map_err(|_| anyhow::anyhow!("test route poisoned"))?;
        let (done, received) = std::sync::mpsc::channel();
        std::thread::scope(|scope| {
            scope.spawn(|| {
                let result = slot
                    .client(|_| anyhow::bail!("initialized path must not be rebuilt"))
                    .map(|_| ());
                let _ = done.send(result);
            });
            let result = received.recv_timeout(Duration::from_secs(5));
            drop(guard);
            result
        })??;
        Ok(())
    }

    #[test]
    fn blocked_route_initialization_does_not_block_another_route() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let ca = ClusterCa::open(&directory.path().join("ca.pem"))?;
        let credential = credentials(&ca, &directory.path().join("key.pem"))?;
        let current = Arc::clone(&credential);
        let pool = ClusterRoutes::new(move || Ok(Arc::clone(&current)));
        let peer = credential.id()?;
        let blocked = pool.path_slot(
            peer,
            Role::Node,
            Route::unbound(([127, 0, 0, 1], 1234).into()),
            None,
            credential,
        )?;
        let guard = blocked
            .initialize
            .lock()
            .map_err(|_| anyhow::anyhow!("test route poisoned"))?;
        let route = Route::unbound(([127, 0, 0, 1], 1235).into());
        let (done, received) = std::sync::mpsc::channel();
        std::thread::scope(|scope| {
            scope.spawn(|| {
                let result = pool.endpoint(peer, Role::Node, route).map(|_| ());
                let _ = done.send(result);
            });
            let result = received.recv_timeout(Duration::from_secs(5));
            drop(guard);
            result
        })??;
        Ok(())
    }
}
