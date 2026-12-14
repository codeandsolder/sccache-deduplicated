//! Queue revisions travel immediately; slower advisory storage/network/CPU
//! samples are independent and are not used as a control-plane polling loop.
use super::{
    ClusterListener, LoadAwareCapacity, PeerCredentials, SchedulerRequester, ServerRequester,
};
use crate::dist::{
    HeartbeatServerResult, JobId, NativePlacement, NativeQueueDelta, NativeQueueSnapshot,
    SchedulerIncoming, ServerId, ServerIncoming, ServerNonce, WorkerCapabilities,
};
use anyhow::{Context, Result};
use sccache_cluster_identity::{
    Role,
    mesh::{Link, Mesh, ServiceRegistration},
};
use sccache_peer_identity::RouteSet;
use serde::{Deserialize, Serialize};
use std::{
    net::SocketAddr,
    sync::Arc,
    time::{Duration, Instant},
};
use tokio::sync::watch;

mod receive;
pub(super) use receive::register;

const REPORT: u16 = 8;
const COALESCE: Duration = Duration::from_millis(10);

#[derive(Serialize, Deserialize)]
struct Sample {
    jwt_key: Vec<u8>,
    cpu_capacity: f64,
    native_platform: Option<crate::build_runtime::ContentId>,
    nonrandomized_address_space: bool,
    native_placement: NativePlacement,
    routes: RouteSet,
    worker_name: Option<String>,
    incremental_pending: bool,
}

#[derive(Serialize, Deserialize)]
enum Payload {
    Sample(Box<Sample>),
    Queue { base: u64, delta: NativeQueueDelta },
}

#[derive(Serialize, Deserialize)]
struct Update {
    nonce: ServerNonce,
    revision: u64,
    payload: Payload,
}

#[derive(Serialize, Deserialize)]
enum Reconciliation {
    Full(HeartbeatServerResult),
    Delta(Vec<JobId>),
}

#[derive(Serialize, Deserialize)]
struct Reply {
    scheduler_incarnation: u64,
    result: Option<Reconciliation>,
}

struct Baseline {
    revision: u64,
    scheduler_incarnation: u64,
    header: NativeQueueSnapshot,
}

pub(super) struct Publisher<S> {
    pub handler: Arc<S>,
    pub requester: Arc<ServerRequester>,
    pub peer: Arc<PeerCredentials>,
    pub tls: Arc<ClusterListener>,
    pub registered: watch::Sender<bool>,
    pub public_addr: SocketAddr,
    pub bind_address: SocketAddr,
    pub advertised: Option<RouteSet>,
    pub jwt_key: Vec<u8>,
    pub nonce: ServerNonce,
    pub worker_name: Option<String>,
}

impl<S: ServerIncoming> Publisher<S> {
    pub async fn run(self) {
        tokio::select! {
            () = self.publish_loop() => {},
            () = self.renew_credentials() => {},
        }
    }

    async fn publish_loop(&self) {
        let mut revision = 0;
        let mut capacity = LoadAwareCapacity::new();
        let mut changes = self.handler.subscribe_worker_queue();
        let mut delay = Duration::from_millis(100);
        loop {
            let scheduler = self.peer.scheduler_id();
            let routes = RouteSet::new(self.peer.scheduler_address(), []);
            let started = Instant::now();
            let result = async {
                let link = self
                    .requester
                    .routes
                    .mesh_link(scheduler, Role::Scheduler, &routes)
                    .await?;
                Box::pin(self.connected(&link, &mut revision, &mut capacity, &mut changes)).await
            }
            .await;
            if let Err(error) = result {
                debug!("worker report interrupted: {error:#}");
            }
            if started.elapsed() >= sccache_timing::timeouts().cluster_heartbeat() {
                delay = Duration::from_millis(100);
            }
            tokio::time::sleep(delay).await;
            delay = (delay * 2).min(Duration::from_secs(5));
        }
    }

    async fn connected(
        &self,
        link: &Link,
        revision: &mut u64,
        capacity: &mut LoadAwareCapacity,
        changes: &mut Option<watch::Receiver<()>>,
    ) -> Result<()> {
        let mut baseline: Option<Baseline> = None;
        let mut samples = tokio::time::interval(sccache_timing::timeouts().cluster_heartbeat());
        samples.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            let sample = tokio::select! {
                biased;
                () = link.disconnected() => return Ok(()),
                _ = samples.tick() => true,
                () = queue_changed(changes) => {
                    tokio::time::sleep(COALESCE).await;
                    baseline.is_none()
                }
            };
            if let Some(changes) = changes.as_mut() {
                changes.borrow_and_update();
            }
            let captured = Instant::now();
            let (payload, header) = if sample {
                self.sample(capacity)
            } else if let Some(delta) = self.handler.take_worker_queue_delta() {
                let previous = baseline.as_ref().context("missing worker queue baseline")?;
                if delta.empty(&previous.header) {
                    continue;
                }
                let header = delta.header.header();
                (
                    Payload::Queue {
                        base: previous.revision,
                        delta,
                    },
                    header,
                )
            } else {
                // Journal overflow: establish a new baseline on this link.
                self.sample(capacity)
            };
            *revision = revision
                .checked_add(1)
                .context("worker report revision exhausted")?;
            let update = Update {
                nonce: self.nonce.clone(),
                revision: *revision,
                payload,
            };
            let bytes = sccache_cluster_identity::mesh::encode(&update)?;
            drop(update);
            let reply = tokio::time::timeout(
                sccache_timing::timeouts().cluster_heartbeat_request(),
                link.call(REPORT, bytes),
            )
            .await??;
            let Reply {
                scheduler_incarnation,
                result,
            } = sccache_cluster_identity::mesh::decode(&reply)?;
            let Some(result) = result else {
                baseline = None;
                samples.reset_immediately();
                continue;
            };
            self.registered.send_if_modified(|ready| {
                let became_ready = !*ready;
                *ready = true;
                became_ready
            });
            match result {
                Reconciliation::Full(result) => {
                    self.handler.handle_reconcile_assignments(
                        scheduler_incarnation,
                        &result.assigned_job_ids,
                        captured,
                    )?;
                }
                Reconciliation::Delta(forgotten) => {
                    if baseline.as_ref().is_none_or(|previous| {
                        previous.scheduler_incarnation != scheduler_incarnation
                    }) {
                        baseline = None;
                        samples.reset_immediately();
                        continue;
                    }
                    self.handler.handle_reconcile_delta(
                        scheduler_incarnation,
                        &forgotten,
                        captured,
                    )?;
                }
            }
            baseline = Some(Baseline {
                revision: *revision,
                scheduler_incarnation,
                header,
            });
        }
    }

    async fn renew_credentials(&self) {
        let mut interval = tokio::time::interval(Duration::from_hours(1));
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        let mut installed = None;
        loop {
            interval.tick().await;
            let result = async {
                let next = self.peer.refresh().await?;
                if installed
                    .as_ref()
                    .is_none_or(|old| !Arc::ptr_eq(old, &next))
                {
                    self.tls.reload(&next)?;
                    installed = Some(next);
                }
                Ok::<_, anyhow::Error>(())
            }
            .await;
            if let Err(error) = result {
                warn!("worker credential refresh failed: {error:#}");
            }
        }
    }

    fn sample(&self, capacity: &mut LoadAwareCapacity) -> (Payload, NativeQueueSnapshot) {
        let WorkerCapabilities {
            native_platform,
            nonrandomized_address_space,
            native_placement,
        } = self.handler.sample_worker_report();
        let cpu_capacity = if native_platform.is_some() {
            capacity
                .advertised_cpus(self.handler.executing_jobs())
                .min(f64::from(native_placement.queue.compiler_slots))
        } else {
            0.0
        };
        let header = native_placement.queue.header();
        let sample = Sample {
            jwt_key: self.jwt_key.clone(),
            cpu_capacity,
            native_platform,
            nonrandomized_address_space,
            native_placement,
            routes: crate::dist::cluster_routes::advertise(
                self.public_addr,
                self.bind_address,
                self.advertised.as_ref(),
            ),
            worker_name: self.worker_name.clone(),
            incremental_pending: self.handler.tree_ingress().has_incremental_announcements(),
        };
        (Payload::Sample(Box::new(sample)), header)
    }
}

async fn queue_changed(changes: &mut Option<watch::Receiver<()>>) {
    if let Some(receiver) = changes {
        if receiver.changed().await.is_ok() {
            return;
        }
        *changes = None;
    }
    std::future::pending::<()>().await;
}
