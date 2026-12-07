//! Independent, connection-owned registry subscription. No telemetry poll is
//! required to notice a revoked credential, and authorization fails closed
//! when the exact subscription transport is lost.
use super::{ClusterRoutes, PeerCredentials, SchedulerEnrollment, cluster_http::Revocations};
use anyhow::{Result, ensure};
use sccache_cluster_identity::{
    Role,
    mesh::{Mesh, ServiceRegistration},
};
use sccache_peer_identity::RouteSet;
use std::{sync::Arc, time::Duration};

const WATCH: u16 = 9;

pub(super) fn register(
    mesh: &Arc<Mesh>,
    enrollment: Arc<SchedulerEnrollment>,
) -> Result<ServiceRegistration> {
    mesh.register(WATCH, move |peer, request| {
        let enrollment = Arc::clone(&enrollment);
        async move {
            ensure!(
                peer.role == Role::Worker,
                "revocation subscription requires worker identity"
            );
            let after = sccache_cluster_identity::mesh::decode(&request)?;
            let snapshot = enrollment
                .authority()
                .registry()
                .watch_revocations(after)
                .await?;
            sccache_cluster_identity::mesh::encode(&snapshot)
        }
    })
}

pub(super) struct Subscriber {
    routes: Arc<ClusterRoutes>,
    peer: Arc<PeerCredentials>,
    mesh: Arc<Mesh>,
    state: Arc<Revocations>,
}

impl Subscriber {
    pub(super) fn new(
        routes: &Arc<ClusterRoutes>,
        peer: &Arc<PeerCredentials>,
        mesh: &Arc<Mesh>,
    ) -> Result<(Arc<Revocations>, Self)> {
        let state = Arc::new(Revocations::default());
        let authorized = Arc::clone(&state);
        let scheduler = peer.scheduler_id();
        mesh.install_authorizer(move |id, role| match role {
            Role::Scheduler => id == scheduler,
            Role::Worker | Role::Client => authorized.permits(id),
        })?;
        let subscriber = Self {
            routes: Arc::clone(routes),
            peer: Arc::clone(peer),
            mesh: Arc::clone(mesh),
            state: Arc::clone(&state),
        };
        Ok((state, subscriber))
    }

    pub(super) async fn run(self) {
        subscribe(&self.routes, &self.peer, &self.mesh, &self.state).await;
    }
}

async fn subscribe(
    routes: &ClusterRoutes,
    peer: &PeerCredentials,
    mesh: &Mesh,
    revocations: &Revocations,
) {
    let hints = RouteSet::new(peer.scheduler_address(), []);
    let mut delay = Duration::from_millis(100);
    loop {
        let result = match routes
            .mesh_link(peer.scheduler_id(), Role::Scheduler, &hints)
            .await
        {
            Ok(link) => receive(&link, mesh, revocations, &mut delay).await,
            Err(error) => Err(error),
        };
        mesh.recheck_authorization();
        if let Err(error) = result {
            debug!("revocation subscription interrupted: {error:#}");
        }
        tokio::time::sleep(delay).await;
        delay = (delay * 2).min(Duration::from_secs(5));
    }
}

async fn receive(
    link: &sccache_cluster_identity::mesh::Link,
    mesh: &Mesh,
    revocations: &Revocations,
    delay: &mut Duration,
) -> Result<()> {
    let lifetime = link.subscription_lifetime();
    let _guard = lifetime.clone().drop_guard();
    let mut revision = None;
    loop {
        let bytes = link
            .call(WATCH, sccache_cluster_identity::mesh::encode(&revision)?)
            .await?;
        let (next, revoked): (u64, Vec<_>) = sccache_cluster_identity::mesh::decode(&bytes)?;
        revocations.update(&lifetime, revoked);
        mesh.recheck_authorization();
        revision = Some(next);
        *delay = Duration::from_millis(100);
    }
}
