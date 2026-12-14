//! An authenticated duplex control plane, scoped to actual endpoint pairs.
//! Route advertisements are dial hints; only successful authenticated sockets
//! and their round-trip responses establish visibility.
use crate::{NetworkPath, PeerId, Role, TlsCredentials};
use anyhow::{Result, ensure};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, HashMap},
    future::Future,
    net::IpAddr,
    pin::Pin,
    sync::{Arc, Mutex, OnceLock, PoisonError, Weak},
    time::Duration,
};
use tokio::sync::watch;

mod fragments;
mod link;
mod local_topology;
mod queue;
mod reliable;
mod session;
mod wire;
pub use link::Link;
use local_topology::LocalTopology;
pub use local_topology::MeshInterfaceAddress;
pub use reliable::{PreparedReply, ReliablePolicy, ReliableSessionLost};
pub(crate) use wire::{MAX_FRAME, PATH, PROTOCOL};
pub use wire::{MAX_MESSAGE, decode, encode};

/// The two authenticated interfaces, excluding ephemeral TCP ports and
/// allowing the two socket views to differ across a NAT.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct LinkKey {
    pub peer: PeerId,
    pub local: IpAddr,
    pub remote: IpAddr,
}

/// The verified principal and both actual socket perspectives.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct RemotePeer {
    pub id: PeerId,
    pub role: Role,
    pub local_path: NetworkPath,
    pub remote_path: NetworkPath,
}

impl RemotePeer {
    const fn key(self) -> LinkKey {
        LinkKey {
            peer: self.id,
            local: self.local_path.local,
            remote: self.remote_path.local,
        }
    }
}

/// A currently connected path; RTT becomes available after a matching pong.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct LinkInfo {
    pub remote: RemotePeer,
    pub initiated_by: PeerId,
    /// A shared random identifier for this exact connection incarnation.
    pub connection: [u8; 16],
    pub round_trip: Option<Duration>,
}

#[derive(Clone, Copy, Debug)]
pub(crate) struct Policy {
    pub heartbeat: Duration,
    pub handshake: Duration,
    pub response_ceiling: Duration,
}

impl Default for Policy {
    fn default() -> Self {
        let timeouts = sccache_timing::timeouts();
        let heartbeat = timeouts.cluster_heartbeat();
        Self {
            heartbeat,
            handshake: timeouts.cluster_handshake(),
            response_ceiling: timeouts
                .cluster_state_update()
                .max(heartbeat.saturating_mul(2)),
        }
    }
}

type PeerGate = dyn Fn(PeerId, Role) -> bool + Send + Sync;
type HandlerFuture = Pin<Box<dyn Future<Output = Result<PreparedReply>> + Send>>;
type Handler = dyn Fn(RemotePeer, Option<Arc<Link>>, Vec<u8>) -> HandlerFuture + Send + Sync;
/// Independent RPC admission lanes; lifecycle traffic retains reserved capacity.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum Lane {
    Ordinary,
    Control,
}
#[derive(Clone)]
struct Service {
    handler: Arc<Handler>,
    lane: Lane,
    reliable: Option<ReliablePolicy>,
}
type Identity = (PeerId, Role, [u8; 32]);
type SharedMeshes = Mutex<HashMap<Identity, Weak<Mesh>>>;
const MAX_LINKS: usize = 4096;

#[derive(Default)]
struct LinkTable {
    paths: BTreeMap<LinkKey, Arc<Link>>,
    topology: LocalTopology,
}

/// All control consumers of the same enrolled identity share this path table.
/// A link never owns the mesh; destroying the final owner closes its links.
pub struct Mesh {
    local: PeerId,
    role: Role,
    incarnation: [u8; 16],
    pub(crate) policy: Policy,
    links: Mutex<LinkTable>,
    handlers: Mutex<HashMap<u16, Service>>,
    reliable: reliable::Reliable,
    authorization: OnceLock<Box<PeerGate>>,
    changed: watch::Sender<u64>,
}

impl Mesh {
    pub(crate) fn shared(credentials: &TlsCredentials) -> Result<Arc<Self>> {
        static MESHES: OnceLock<SharedMeshes> = OnceLock::new();
        let key = (
            credentials.id()?,
            credentials.role,
            btls::sha::sha256(&credentials.ca.to_der()?),
        );
        let mut meshes = MESHES
            .get_or_init(SharedMeshes::default)
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        meshes.retain(|_, mesh| mesh.strong_count() != 0);
        if let Some(mesh) = meshes.get(&key).and_then(Weak::upgrade) {
            return Ok(mesh);
        }
        let mesh = Arc::new(Self::new(
            key.0,
            key.1,
            Policy::default(),
            reliable::nonce()?,
        ));
        meshes.insert(key, Arc::downgrade(&mesh));
        drop(meshes);
        Ok(mesh)
    }

    fn new(local: PeerId, role: Role, policy: Policy, incarnation: [u8; 16]) -> Self {
        Self {
            local,
            role,
            incarnation,
            policy,
            links: Mutex::default(),
            handlers: Mutex::default(),
            reliable: reliable::Reliable::default(),
            authorization: OnceLock::new(),
            changed: watch::channel(0).0,
        }
    }

    /// Install process-wide authorization for both accepted and dialed links.
    /// This complements the certificate and socket-specific checks.
    /// # Errors
    /// A policy has already been installed for this identity.
    pub fn install_authorizer(
        &self,
        policy: impl Fn(PeerId, Role) -> bool + Send + Sync + 'static,
    ) -> Result<()> {
        self.authorization
            .set(Box::new(policy))
            .map_err(|_| anyhow::anyhow!("mesh authorizer already installed"))?;
        self.recheck_authorization();
        Ok(())
    }

    fn authorized(&self, peer: PeerId, role: Role) -> bool {
        self.authorization
            .get()
            .is_none_or(|policy| policy(peer, role))
    }

    /// Close paths invalidated by an authorization revision immediately.
    pub fn recheck_authorization(&self) {
        let links = self.links.lock().unwrap_or_else(PoisonError::into_inner);
        for link in links.paths.values() {
            if !link.closed() && !self.authorized(link.remote.id, link.remote.role) {
                link.close();
            }
        }
        drop(links);
        // Logical exchanges can survive a disconnected physical path.
        // Notify their authorization watches even when no socket remains.
        self.changed();
    }

    /// Reconcile an authoritative local topology observation. Enumeration
    /// and publication are serialized across all maintainers of this mesh,
    /// so an old snapshot cannot overwrite a newer observation. Retire only
    /// paths whose local address disappeared or changed device identity.
    ///
    /// # Errors
    /// The interface observation failed; the prior snapshot is retained.
    pub fn reconcile_local_interfaces(
        &self,
        observe: impl FnOnce() -> Result<Vec<MeshInterfaceAddress>>,
    ) -> Result<Vec<IpAddr>> {
        let mut table = self.links.lock().unwrap_or_else(PoisonError::into_inner);
        let snapshot = observe()?;
        let LinkTable { paths, topology } = &mut *table;
        let previous = topology.reconcile(&snapshot);
        let before = paths.len();
        paths.retain(|_, link| {
            let keep = previous.preserves(topology, link.remote.local_path.local);
            if !keep {
                link.close();
            }
            keep
        });
        let changed = before != paths.len();
        drop(table);
        if changed {
            self.changed();
        }
        let mut addresses = snapshot
            .into_iter()
            .map(|entry| entry.address.to_canonical())
            .collect::<Vec<_>>();
        addresses.sort_unstable();
        addresses.dedup();
        Ok(addresses)
    }

    pub(crate) fn topology_epoch(&self) -> u64 {
        self.links
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .topology
            .epoch()
    }

    /// Register a role-specific bounded RPC handler until the registration is dropped.
    /// # Errors
    /// Returns an error if another handler already owns the method.
    pub fn register<F, Fut>(
        self: &Arc<Self>,
        method: u16,
        handler: F,
    ) -> Result<ServiceRegistration>
    where
        F: Fn(RemotePeer, Vec<u8>) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = Result<Vec<u8>>> + Send + 'static,
    {
        self.register_lane(method, handler, Lane::Ordinary, None)
    }

    /// Register a bounded, short-lived lifecycle operation with reserved capacity.
    /// Long-running watches must use ordinary registration instead.
    /// # Errors
    /// Returns an error if another handler already owns the method.
    pub fn register_control<F, Fut>(
        self: &Arc<Self>,
        method: u16,
        handler: F,
    ) -> Result<ServiceRegistration>
    where
        F: Fn(RemotePeer, Vec<u8>) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = Result<Vec<u8>>> + Send + 'static,
    {
        self.register_lane(method, handler, Lane::Control, None)
    }

    /// Register a bounded unary operation whose execution and result are
    /// owned by the authenticated logical exchange, not a physical socket.
    /// # Errors
    /// The policy is invalid or the method already has a registration.
    pub fn register_reliable<F, Fut, R>(
        self: &Arc<Self>,
        method: u16,
        policy: ReliablePolicy,
        handler: F,
    ) -> Result<ServiceRegistration>
    where
        F: Fn(RemotePeer, Vec<u8>) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = Result<R>> + Send + 'static,
        R: Into<PreparedReply> + Send + 'static,
    {
        policy.validate()?;
        self.register_lane(method, handler, policy.lane, Some(policy))
    }

    fn register_lane<F, Fut, R>(
        self: &Arc<Self>,
        method: u16,
        handler: F,
        lane: Lane,
        reliable: Option<ReliablePolicy>,
    ) -> Result<ServiceRegistration>
    where
        F: Fn(RemotePeer, Vec<u8>) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = Result<R>> + Send + 'static,
        R: Into<PreparedReply> + Send + 'static,
    {
        let handler: Arc<Handler> = Arc::new(move |peer, _, bytes| {
            let future = handler(peer, bytes);
            Box::pin(async move { future.await.map(Into::into) })
        });
        self.register_handler(method, handler, lane, reliable)
    }

    /// Register an RPC that belongs to the exact authenticated physical link.
    /// Unlike reliable peer-scoped RPCs, a connection-owned subscription may
    /// use this link to acknowledge registration and scope all later requests.
    /// # Errors
    /// Returns an error if another handler already owns the method.
    pub fn register_connected<F, Fut>(
        self: &Arc<Self>,
        method: u16,
        lane: Lane,
        handler: F,
    ) -> Result<ServiceRegistration>
    where
        F: Fn(RemotePeer, Arc<Link>, Vec<u8>) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = Result<Vec<u8>>> + Send + 'static,
    {
        let handler = Arc::new(handler);
        let handler: Arc<Handler> = Arc::new(move |peer, link, bytes| {
            let handler = Arc::clone(&handler);
            Box::pin(async move {
                let link = link.ok_or_else(|| {
                    anyhow::anyhow!("connection-owned RPC requires its physical link")
                })?;
                handler(peer, link, bytes).await.map(Into::into)
            })
        });
        self.register_handler(method, handler, lane, None)
    }

    fn register_handler(
        self: &Arc<Self>,
        method: u16,
        handler: Arc<Handler>,
        lane: Lane,
        reliable: Option<ReliablePolicy>,
    ) -> Result<ServiceRegistration> {
        ensure!(
            !reliable::reserved(method),
            "reserved mesh transport method"
        );
        let mut handlers = self.handlers.lock().unwrap_or_else(PoisonError::into_inner);
        ensure!(
            !handlers.contains_key(&method),
            "mesh RPC method already registered"
        );
        handlers.insert(
            method,
            Service {
                handler,
                lane,
                reliable,
            },
        );
        drop(handlers);
        Ok(ServiceRegistration {
            mesh: Arc::downgrade(self),
            method,
        })
    }

    fn handler(self: &Arc<Self>, method: u16, reliable: bool) -> Option<Service> {
        if reliable::reserved(method) {
            // Reserved methods are the transport itself, never a nested
            // reliable application invocation.
            return (!reliable).then(|| reliable::service(self, method));
        }
        self.handlers
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(&method)
            .filter(|service| service.reliable.is_some() == reliable)
            .cloned()
    }

    /// Subscribe to connection additions, verified round trips and removals. Read the current
    /// snapshot after subscribing, then await revisions without a lost wakeup.
    #[must_use = "link observations identify usable authenticated paths"]
    pub fn subscribe(&self) -> watch::Receiver<u64> {
        self.changed.subscribe()
    }

    /// Current authenticated interface-pair connections.
    #[must_use = "link observations identify usable authenticated paths"]
    pub fn links(&self) -> Vec<LinkInfo> {
        self.links
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .paths
            .values()
            .filter(|link| !link.closed() && self.authorized(link.remote.id, link.remote.role))
            .map(|link| link.info())
            .collect()
    }

    fn live_paths<'a>(
        &'a self,
        links: &'a LinkTable,
        peer: PeerId,
        role: Role,
    ) -> impl Iterator<Item = &'a Arc<Link>> {
        let start = LinkKey {
            peer,
            local: std::net::Ipv4Addr::UNSPECIFIED.into(),
            remote: std::net::Ipv4Addr::UNSPECIFIED.into(),
        };
        links
            .paths
            .range(start..)
            .take_while(move |(key, _)| key.peer == peer)
            .map(|(_, link)| link)
            .filter(move |link| {
                !link.closed() && link.remote.role == role && self.authorized(peer, role)
            })
    }

    /// A live, directly verified round trip is required for new assignments.
    /// This does not revoke leases owned by already admitted operations.
    #[must_use = "new work requires a live control path"]
    pub fn peer_visible(&self, peer: PeerId, role: Role) -> bool {
        let links = self.links.lock().unwrap_or_else(PoisonError::into_inner);
        self.live_paths(&links, peer, role)
            .any(|link| link.info().round_trip.is_some())
    }

    /// All current authorized connections to an exact principal.
    #[must_use = "each path has an independent subscription lifetime"]
    pub fn links_to(&self, peer: PeerId, role: Role) -> Vec<Arc<Link>> {
        let links = self.links.lock().unwrap_or_else(PoisonError::into_inner);
        self.live_paths(&links, peer, role).cloned().collect()
    }

    fn select_link(
        &self,
        peer: PeerId,
        role: Role,
        matches: impl Fn(&RemotePeer) -> bool,
    ) -> Option<Arc<Link>> {
        let links = self.links.lock().unwrap_or_else(PoisonError::into_inner);
        self.live_paths(&links, peer, role)
            .filter(|link| matches(&link.remote))
            .min_by_key(|link| link.info().round_trip.unwrap_or(Duration::MAX))
            .cloned()
    }

    /// Select a verified path to this principal, independently of discovery
    /// hints. An established inbound link is just as useful as an outbound one.
    #[must_use = "link observations identify usable authenticated paths"]
    pub fn best_link(&self, peer: PeerId, role: Role) -> Option<Arc<Link>> {
        self.select_link(peer, role, |_| true)
    }

    /// Find a live link by authenticated peer and actual source/destination.
    #[must_use = "link observations identify usable authenticated paths"]
    pub fn find(
        &self,
        peer: PeerId,
        role: Role,
        target: IpAddr,
        source: Option<IpAddr>,
    ) -> Option<Arc<Link>> {
        self.select_link(peer, role, |remote| {
            (remote.local_path.remote == target || remote.remote_path.local == target)
                && source.is_none_or(|source| remote.local_path.local == source)
        })
    }

    fn changed(&self) {
        self.changed
            .send_modify(|revision| *revision = revision.wrapping_add(1));
    }

    fn install(&self, candidate: Arc<Link>, epoch: u64) -> Result<Arc<Link>> {
        ensure!(
            self.authorized(candidate.remote.id, candidate.remote.role),
            "mesh peer is not authorized"
        );
        let key = candidate.remote.key();
        let mut links = self.links.lock().unwrap_or_else(PoisonError::into_inner);
        ensure!(
            links
                .topology
                .valid_since(candidate.remote.local_path.local, epoch),
            std::io::Error::new(
                std::io::ErrorKind::AddrNotAvailable,
                "mesh handshake completed on a changed or removed local interface binding",
            )
        );
        // A newly authenticated process incarnation replaces the prior
        // incarnation's paths. Interface failover within a process retains
        // its session and normal deterministic path arbitration.
        let start = LinkKey {
            peer: candidate.remote.id,
            local: std::net::Ipv4Addr::UNSPECIFIED.into(),
            remote: std::net::Ipv4Addr::UNSPECIFIED.into(),
        };
        let obsolete = links
            .paths
            .range(start..)
            .take_while(|(path, _)| path.peer == candidate.remote.id)
            .filter(|(_, current)| {
                current.remote.role == candidate.remote.role
                    && current.incarnation != candidate.incarnation
            })
            .map(|(path, _)| *path)
            .collect::<Vec<_>>();
        for path in obsolete {
            if let Some(current) = links.paths.remove(&path) {
                current.close();
            }
        }
        if let Some(current) = links.paths.get(&key) {
            if !current.closed() && current.rank <= candidate.rank {
                return Ok(Arc::clone(current));
            }
            current.close();
        } else {
            ensure!(
                links.paths.len() < MAX_LINKS,
                "mesh path capacity exhausted"
            );
        }
        links.paths.insert(key, Arc::clone(&candidate));
        drop(links);
        self.changed();
        Ok(candidate)
    }

    fn remove(&self, link: &Arc<Link>) {
        let mut links = self.links.lock().unwrap_or_else(PoisonError::into_inner);
        let key = link.remote.key();
        if links
            .paths
            .get(&key)
            .is_some_and(|current| Arc::ptr_eq(current, link))
        {
            links.paths.remove(&key);
            drop(links);
            self.changed();
        }
    }
}

impl Drop for Mesh {
    fn drop(&mut self) {
        for link in self
            .links
            .get_mut()
            .unwrap_or_else(PoisonError::into_inner)
            .paths
            .values()
        {
            link.close();
        }
    }
}

/// Owns the registration of an application control method.
pub struct ServiceRegistration {
    mesh: Weak<Mesh>,
    method: u16,
}
impl Drop for ServiceRegistration {
    fn drop(&mut self) {
        if let Some(mesh) = self.mesh.upgrade() {
            mesh.handlers
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .remove(&self.method);
        }
    }
}
