//! An authenticated duplex control plane, scoped to actual endpoint pairs.
//! Route advertisements are dial hints; only successful authenticated sockets
//! and their round-trip responses establish visibility.
use crate::{NetworkPath, PeerId, Role, TlsCredentials};
use anyhow::{Result, ensure};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet, HashMap},
    future::Future,
    net::IpAddr,
    pin::Pin,
    sync::{Arc, Mutex, OnceLock, PoisonError, Weak},
    time::Duration,
};
use tokio::sync::watch;

mod fragments;
mod link;
mod queue;
mod reliable;
mod session;
mod wire;
pub use link::Link;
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
type Handler = dyn Fn(RemotePeer, Vec<u8>) -> HandlerFuture + Send + Sync;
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
    // None until the platform has supplied its first authoritative snapshot.
    local_addresses: Option<BTreeSet<IpAddr>>,
}

fn local_address_available(addresses: &BTreeSet<IpAddr>, address: IpAddr) -> bool {
    addresses.contains(&address)
        // IPv4 loopback can use the whole routed 127/8, not only the address
        // returned by getifaddrs. Losing lo still retires all of those paths.
        || (address.is_ipv4()
            && address.is_loopback()
            && addresses.iter().any(|ip| ip.is_ipv4() && ip.is_loopback()))
}

/// All control consumers of the same enrolled identity share this path table.
/// A link never owns the mesh; destroying the final owner closes its links.
pub struct Mesh {
    local: PeerId,
    role: Role,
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
        let mesh = Arc::new(Self::new(key.0, key.1, Policy::default()));
        meshes.insert(key, Arc::downgrade(&mesh));
        drop(meshes);
        Ok(mesh)
    }

    fn new(local: PeerId, role: Role, policy: Policy) -> Self {
        Self {
            local,
            role,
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

    /// Apply a successful snapshot of currently usable local interface addresses.
    /// Retire only affected sockets, including inbound links, and reject a
    /// concurrently completing handshake on a removed address. An unrelated
    /// interface change never tears down surviving sessions.
    pub fn reconcile_local_addresses(&self, addresses: &[IpAddr]) {
        let available = addresses.iter().map(IpAddr::to_canonical).collect();
        let mut table = self.links.lock().unwrap_or_else(PoisonError::into_inner);
        if table.local_addresses.as_ref() == Some(&available) {
            return;
        }
        let before = table.paths.len();
        table.paths.retain(|_, link| {
            let keep = local_address_available(&available, link.remote.local_path.local);
            if !keep {
                link.close();
            }
            keep
        });
        let changed = before != table.paths.len();
        table.local_addresses = Some(available);
        drop(table);
        if changed {
            self.changed();
        }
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
                handler: Arc::new(move |peer, bytes| {
                    let future = handler(peer, bytes);
                    Box::pin(async move { future.await.map(Into::into) })
                }),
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

    fn handler(self: &Arc<Self>, method: u16) -> Option<Service> {
        if reliable::reserved(method) {
            return Some(reliable::service(self, method));
        }
        self.handlers
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(&method)
            .filter(|service| service.reliable.is_none())
            .cloned()
    }

    fn reliable_handler(&self, method: u16) -> Option<Service> {
        self.handlers
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(&method)
            .filter(|service| service.reliable.is_some())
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

    /// A live, directly verified round trip is required for new assignments.
    /// This does not revoke leases owned by already admitted operations.
    #[must_use = "new work requires a live control path"]
    pub fn peer_visible(&self, peer: PeerId, role: Role) -> bool {
        let start = LinkKey {
            peer,
            local: std::net::Ipv4Addr::UNSPECIFIED.into(),
            remote: std::net::Ipv4Addr::UNSPECIFIED.into(),
        };
        let links = self.links.lock().unwrap_or_else(PoisonError::into_inner);
        let visible = links
            .paths
            .range(start..)
            .take_while(|(key, _)| key.peer == peer)
            .any(|(_, link)| {
                !link.closed()
                    && self.authorized(peer, role)
                    && link.remote.role == role
                    && link.info().round_trip.is_some()
            });
        drop(links);
        visible
    }

    /// All current authorized connections to an exact principal.
    #[must_use = "each path has an independent subscription lifetime"]
    pub fn links_to(&self, peer: PeerId, role: Role) -> Vec<Arc<Link>> {
        self.links
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .paths
            .values()
            .filter(|link| {
                !link.closed()
                    && link.remote.id == peer
                    && link.remote.role == role
                    && self.authorized(peer, role)
            })
            .cloned()
            .collect()
    }

    /// Select a verified path to this principal, independently of discovery
    /// hints. An established inbound link is just as useful as an outbound one.
    #[must_use = "link observations identify usable authenticated paths"]
    pub fn best_link(&self, peer: PeerId, role: Role) -> Option<Arc<Link>> {
        self.links
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .paths
            .values()
            .filter(|link| {
                !link.closed()
                    && self.authorized(peer, role)
                    && link.remote.id == peer
                    && link.remote.role == role
            })
            .min_by_key(|link| link.info().round_trip.unwrap_or(Duration::MAX))
            .cloned()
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
        self.links
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .paths
            .values()
            .filter(|link| {
                let remote = link.remote;
                !link.closed()
                    && self.authorized(peer, role)
                    && remote.id == peer
                    && remote.role == role
                    && (remote.local_path.remote == target || remote.remote_path.local == target)
                    && source.is_none_or(|source| remote.local_path.local == source)
            })
            .min_by_key(|link| link.info().round_trip.unwrap_or(Duration::MAX))
            .cloned()
    }

    fn changed(&self) {
        self.changed
            .send_modify(|revision| *revision = revision.wrapping_add(1));
    }

    fn install(&self, candidate: Arc<Link>) -> Result<Arc<Link>> {
        ensure!(
            self.authorized(candidate.remote.id, candidate.remote.role),
            "mesh peer is not authorized"
        );
        let key = candidate.remote.key();
        let mut links = self.links.lock().unwrap_or_else(PoisonError::into_inner);
        ensure!(
            links.local_addresses.as_ref().is_none_or(|addresses| {
                local_address_available(addresses, candidate.remote.local_path.local)
            }),
            std::io::Error::new(
                std::io::ErrorKind::AddrNotAvailable,
                "mesh handshake completed on a removed local interface address",
            )
        );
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
