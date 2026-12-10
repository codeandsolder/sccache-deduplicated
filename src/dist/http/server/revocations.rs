//! Independent, connection-owned registry subscription. No telemetry poll is
//! required to notice a revoked credential, and authorization fails closed
//! when the exact subscription transport is lost.
use super::{PeerCredentials, SchedulerEnrollment, cluster_http::Revocations};
use anyhow::{Result, ensure};
use sccache_cluster_identity::{
    PeerId, Role,
    mesh::{Link, Mesh, ServiceRegistration},
};
use std::{collections::HashSet, sync::Arc, time::Duration};
use tokio::task::JoinSet;

const WATCH: u16 = 9;

pub(super) fn register(
    mesh: &Arc<Mesh>,
    enrollment: Arc<SchedulerEnrollment>,
) -> Result<ServiceRegistration> {
    mesh.register(WATCH, move |peer, request| {
        let enrollment = Arc::clone(&enrollment);
        async move {
            ensure!(
                peer.role == Role::Node,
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
    scheduler: PeerId,
    mesh: Arc<Mesh>,
    state: Arc<Revocations>,
}

impl Subscriber {
    pub(super) fn new(
        peer: &Arc<PeerCredentials>,
        mesh: &Arc<Mesh>,
    ) -> Result<(Arc<Revocations>, Self)> {
        let state = Arc::new(Revocations::default());
        let authorized = Arc::clone(&state);
        let scheduler = peer.scheduler_id();
        mesh.install_authorizer(move |id, role| match role {
            Role::Scheduler => id == scheduler,
            Role::Node => authorized.permits(id),
        })?;
        let subscriber = Self {
            scheduler,
            mesh: Arc::clone(mesh),
            state: Arc::clone(&state),
        };
        Ok((state, subscriber))
    }

    pub(super) async fn run(self) {
        let mut revisions = self.mesh.subscribe();
        let mut connections = HashSet::new();
        let mut tasks = JoinSet::new();
        loop {
            revisions.borrow_and_update();
            for link in self.mesh.links_to(self.scheduler, Role::Scheduler) {
                let connection = link.info().connection;
                if connections.insert(connection) {
                    let mesh = Arc::clone(&self.mesh);
                    let state = Arc::clone(&self.state);
                    tasks.spawn(async move {
                        subscribe(&link, &mesh, &state).await;
                        connection
                    });
                }
            }
            tokio::select! {
                result = revisions.changed() => {
                    if result.is_err() { return; }
                }
                Some(result) = tasks.join_next(), if !tasks.is_empty() => {
                    match result {
                        Ok(connection) => { connections.remove(&connection); }
                        Err(error) => {
                            warn!("revocation subscription task failed: {error:#}");
                            return;
                        }
                    }
                }
            }
        }
    }
}

async fn subscribe(link: &Link, mesh: &Mesh, revocations: &Revocations) {
    let mut delay = Duration::from_millis(100);
    loop {
        let result = receive(link, mesh, revocations, &mut delay).await;
        mesh.recheck_authorization();
        if let Err(error) = result {
            debug!("revocation subscription interrupted: {error:#}");
        }
        tokio::select! {
            () = link.disconnected() => return,
            () = tokio::time::sleep(delay) => {},
        }
        delay = (delay * 2).min(Duration::from_secs(5));
    }
}

async fn receive(
    link: &Link,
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
        revocations.update(link.info().connection, &lifetime, revoked);
        mesh.recheck_authorization();
        revision = Some(next);
        *delay = Duration::from_millis(100);
    }
}
