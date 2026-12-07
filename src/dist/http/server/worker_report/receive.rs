use super::{
    Mesh, NativeQueueSnapshot, Payload, REPORT, Reply, Sample, SchedulerEnrollment,
    SchedulerIncoming, SchedulerRequester, ServerId, ServerNonce, ServiceRegistration, Update,
    WorkerCapabilities,
};
use crate::dist::http::server::JWTJobAuthorizer;
use anyhow::{Context, Result, ensure};
use sccache_cluster_identity::Role;
use std::{
    collections::{HashMap, HashSet},
    sync::{Arc, Mutex, PoisonError, Weak},
};

const MAX_WORKERS: usize = 4096;
const MAX_RETIRED_EPOCHS: usize = 4096;

struct Baseline {
    nonce: ServerNonce,
    revision: u64,
    queue: NativeQueueSnapshot,
}
#[derive(Default)]
struct State {
    baseline: Option<Baseline>,
    retired: HashSet<ServerNonce>,
}

type Reports = Mutex<HashMap<ServerId, Arc<Mutex<State>>>>;

struct Receiver<S> {
    handler: Weak<S>,
    requester: Arc<SchedulerRequester>,
    registry: Arc<SchedulerEnrollment>,
    reports: Reports,
}

pub(in crate::dist::http::server) fn register<S: SchedulerIncoming>(
    mesh: &Arc<Mesh>,
    handler: &Arc<S>,
    requester: &Arc<SchedulerRequester>,
    registry: &Arc<SchedulerEnrollment>,
) -> Result<ServiceRegistration> {
    let receiver = Arc::new(Receiver {
        handler: Arc::downgrade(handler),
        requester: Arc::clone(requester),
        registry: Arc::clone(registry),
        reports: Mutex::default(),
    });
    mesh.register(REPORT, move |peer, body| {
        let receiver = Arc::clone(&receiver);
        async move {
            ensure!(
                peer.role == Role::Worker,
                "worker report requires worker identity"
            );
            let update: Update = bincode::deserialize(&body)?;
            drop(body);
            let reply =
                tokio::task::spawn_blocking(move || receiver.receive(peer.id, update)).await??;
            Ok(bincode::serialize(&reply)?)
        }
    })
}

impl<S: SchedulerIncoming> Receiver<S> {
    fn slot(&self, id: ServerId) -> Result<Arc<Mutex<State>>> {
        let mut reports = self.reports.lock().unwrap_or_else(PoisonError::into_inner);
        ensure!(
            reports.contains_key(&id) || reports.len() < MAX_WORKERS,
            "worker report registry exhausted"
        );
        let state = Arc::clone(reports.entry(id).or_default());
        drop(reports);
        Ok(state)
    }

    fn receive(&self, id: ServerId, update: Update) -> Result<Reply> {
        let handler = self
            .handler
            .upgrade()
            .context("scheduler is shutting down")?;
        let slot = self.slot(id)?;
        let mut state = slot.lock().unwrap_or_else(PoisonError::into_inner);
        let Update {
            nonce,
            revision,
            payload,
        } = update;
        ensure!(
            revision != 0 && !state.retired.contains(&nonce),
            "stale worker incarnation"
        );
        if state
            .baseline
            .as_ref()
            .is_some_and(|baseline| baseline.nonce == nonce && revision <= baseline.revision)
        {
            return Ok(Reply {
                result: None,
                revoked: None,
            });
        }
        let reply =
            match payload {
                Payload::Sample(sample) => {
                    if state
                        .baseline
                        .as_ref()
                        .is_some_and(|previous| previous.nonce != nonce)
                    {
                        ensure!(
                            state.retired.len() < MAX_RETIRED_EPOCHS,
                            "worker incarnation registry exhausted"
                        );
                    }
                    let (queue, result) = self.sample(&handler, id, &nonce, *sample)?;
                    if let Some(previous) = state
                        .baseline
                        .take()
                        .filter(|previous| previous.nonce != nonce)
                    {
                        state.retired.insert(previous.nonce);
                    }
                    state.baseline = Some(Baseline {
                        nonce,
                        revision,
                        queue,
                    });
                    Reply {
                        result: Some(result),
                        revoked: Some(self.registry.authority().registry().revoked()?),
                    }
                }
                Payload::Queue(patch) => {
                    let Some(baseline) = state.baseline.as_mut().filter(|baseline| {
                        baseline.nonce == nonce && baseline.revision == patch.base
                    }) else {
                        return Ok(Reply {
                            result: None,
                            revoked: None,
                        });
                    };
                    let queue = patch.apply(&baseline.queue)?;
                    let result = handler.handle_worker_queue(id, &nonce, queue.clone())?;
                    if result.is_some() {
                        baseline.queue = queue;
                        baseline.revision = revision;
                    }
                    Reply {
                        result,
                        revoked: None,
                    }
                }
            };
        drop(state);
        Ok(reply)
    }

    fn sample(
        &self,
        handler: &S,
        id: ServerId,
        nonce: &ServerNonce,
        sample: Sample,
    ) -> Result<(NativeQueueSnapshot, super::HeartbeatServerResult)> {
        let Sample {
            jwt_key,
            cpu_capacity,
            native_platform,
            native_placement,
            routes,
            worker_name,
        } = sample;
        let queue = native_placement.queue.clone();
        let active = queue
            .jobs
            .iter()
            .filter_map(|(&id, progress)| progress.phase.active().then_some(id))
            .collect::<Vec<_>>();
        let authorizer = JWTJobAuthorizer::boxed(&jwt_key)?;
        self.requester.register(id, &routes)?;
        let result = handler.handle_heartbeat_server(
            id,
            nonce.clone(),
            cpu_capacity,
            &active,
            authorizer,
            WorkerCapabilities {
                native_platform,
                native_placement,
            },
        )?;
        if let Some(name) = worker_name
            && let Err(error) = handler.handle_update_worker_name(id, nonce.clone(), name)
        {
            warn!("Could not register display name for {id:?}: {error:#}");
        }
        Ok((queue, result))
    }
}
