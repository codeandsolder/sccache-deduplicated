//! Action lifecycle operations are small, authenticated unary mutations.
//! Keep their admission fence and ownership checks independent of transport.
use super::{ClusterListener, MaintenanceGate, NativeSessions, ResultObserver, lease_control};
use crate::{
    build_runtime::{
        NativeLeaseRejected,
        wire::{
            ActionLifecycle, ActionLifecycleRequest, ClientDeliveryObservation,
            LeaseRenewalFailure, MESH_ACTION_LIFECYCLE, MESH_RESERVATION_CONTROL, Publisher,
            ReservationControl, Ticket,
        },
    },
    dist::{JobId, NativeLifecycleEvent},
};
use anyhow::{Context, Result, ensure};
use sccache_cluster_identity::{
    PeerId, Role,
    mesh::{PreparedReply, ReliablePolicy, ServiceRegistration, decode, encode},
};
use serde::{Serialize, de::DeserializeOwned};
use std::sync::Arc;

pub(super) fn register_reservation(
    tls: &ClusterListener,
    sessions: &Arc<NativeSessions>,
    gate: &Arc<MaintenanceGate>,
) -> Result<ServiceRegistration> {
    register::<ReservationControl, Option<Ticket>>(
        tls,
        sessions,
        gate,
        MESH_RESERVATION_CONTROL,
        |sessions, peer, request| {
            let (ticket, admission) = match request {
                ReservationControl::OpenAdmission => (sessions.open_admission(peer)?, true),
                ReservationControl::OpenRetention => (sessions.open_retention(peer)?, false),
                ReservationControl::OpenTreeDelivery {
                    action,
                    job,
                    target,
                } => {
                    let reader = Publisher::Worker { peer, job };
                    let ticket = sessions.reserve_tree_delivery(action, reader, target)?;
                    let sessions = Arc::downgrade(&sessions);
                    return PreparedReply::owned(
                        encode(&Ok::<_, LeaseRenewalFailure>(Some(ticket))),
                        move || {
                            if let Some(sessions) = sessions.upgrade()
                                && let Err(error) = sessions.abandon_tree_delivery(ticket, reader)
                            {
                                debug!("abandoned tree reservation cleanup failed: {error:#}");
                            }
                        },
                    );
                }
                ReservationControl::OpenTreeOffer => {
                    let ticket = sessions.reserve_remote_tree(peer)?;
                    let sessions = Arc::downgrade(&sessions);
                    return PreparedReply::owned(
                        encode(&Ok::<_, LeaseRenewalFailure>(Some(ticket))),
                        move || {
                            if let Some(sessions) = sessions.upgrade()
                                && let Err(error) = sessions.abandon_remote_tree(ticket, peer)
                            {
                                debug!(
                                    "abandoned explicit tree reservation cleanup failed: {error:#}"
                                );
                            }
                        },
                    );
                }
                ReservationControl::CancelTreeOffer(ticket) => {
                    sessions.abandon_remote_tree(ticket, peer)?;
                    return encode(&Ok::<Option<Ticket>, LeaseRenewalFailure>(None))
                        .map(Into::into);
                }
                ReservationControl::CancelAdmission(ticket) => {
                    sessions.cancel_admission(ticket, peer)?;
                    return encode(&Ok::<Option<Ticket>, LeaseRenewalFailure>(None))
                        .map(Into::into);
                }
                ReservationControl::CloseRetention(ticket) => {
                    sessions.close_retention(ticket, peer)?;
                    return encode(&Ok::<Option<Ticket>, LeaseRenewalFailure>(None))
                        .map(Into::into);
                }
            };
            let sessions = Arc::downgrade(&sessions);
            PreparedReply::owned(
                encode(&Ok::<_, LeaseRenewalFailure>(Some(ticket))),
                move || {
                    if let Some(sessions) = sessions.upgrade() {
                        let result = if admission {
                            sessions.abandon_admission(ticket, peer)
                        } else {
                            sessions.abandon_retention(ticket, peer)
                        };
                        if let Err(error) = result {
                            debug!("abandoned reservation cleanup failed: {error:#}");
                        }
                    }
                },
            )
        },
    )
}

pub(super) fn register_action(
    tls: &ClusterListener,
    sessions: &Arc<NativeSessions>,
    gate: &Arc<MaintenanceGate>,
    observe: &Arc<ResultObserver<'static>>,
) -> Result<ServiceRegistration> {
    let observe = Arc::clone(observe);
    register::<ActionLifecycleRequest, ()>(
        tls,
        sessions,
        gate,
        MESH_ACTION_LIFECYCLE,
        move |sessions, peer, request| {
            let publisher = request
                .job
                .map_or(Publisher::Client, |job| Publisher::Worker { peer, job });
            execute(
                &sessions,
                peer,
                publisher,
                request.operation,
                observe.as_ref(),
            )?;
            encode(&Ok::<(), LeaseRenewalFailure>(())).map(Into::into)
        },
    )
}

fn register<T, R>(
    tls: &ClusterListener,
    sessions: &Arc<NativeSessions>,
    gate: &Arc<MaintenanceGate>,
    method: u16,
    operation: impl Fn(Arc<NativeSessions>, PeerId, T) -> Result<PreparedReply> + Send + Sync + 'static,
) -> Result<ServiceRegistration>
where
    T: DeserializeOwned + Send + 'static,
    R: Serialize + Send + 'static,
{
    let sessions = Arc::downgrade(sessions);
    let gate = Arc::downgrade(gate);
    let operation = Arc::new(operation);
    tls.mesh().register_reliable(
        method,
        ReliablePolicy {
            // Fixed-size tickets and acknowledgements do not carry manifests.
            max_request: 256,
            max_reply: 128,
            ..ReliablePolicy::control()
        },
        move |peer, body| {
            let sessions = sessions.clone();
            let gate = gate.clone();
            let operation = Arc::clone(&operation);
            async move {
                if peer.role != Role::Node {
                    return encode(&Err::<R, _>(LeaseRenewalFailure::Unauthorized)).map(Into::into);
                }
                let request = decode(&body)?;
                let sessions = sessions
                    .upgrade()
                    .context("native cache is shutting down")?;
                let gate = gate
                    .upgrade()
                    .context("maintenance gate is shutting down")?;
                let result = gate
                    .control(move || operation(sessions, peer.id, request))
                    .await;
                drop(gate);
                match result {
                    Ok(reply) => Ok(reply),
                    Err(error) => {
                        encode(&Err::<R, _>(lease_control::classify(&error))).map(Into::into)
                    }
                }
            }
        },
    )
}

fn execute(
    sessions: &NativeSessions,
    peer: PeerId,
    publisher: Publisher,
    operation: ActionLifecycle,
    observe: &ResultObserver<'_>,
) -> Result<()> {
    match operation {
        ActionLifecycle::Fail(ticket) => {
            if publisher == Publisher::Client {
                sessions.check_action_origin(ticket, peer)?;
            }
            sessions.fail(ticket, publisher)
        }
        ActionLifecycle::Close { ticket, delivery } => {
            if publisher == Publisher::Client {
                sessions.check_action_origin(ticket, peer)?;
                if let Some(delivery) = delivery {
                    record_delivery(sessions, peer, ticket, delivery, observe);
                }
            } else {
                ensure!(delivery.is_none(), NativeLeaseRejected::Unauthorized);
            }
            sessions.close(ticket, publisher)
        }
        ActionLifecycle::CloseTreeDelivery(ticket) => {
            ensure!(
                matches!(publisher, Publisher::Worker { .. }),
                NativeLeaseRejected::Unauthorized
            );
            sessions.close_tree_delivery(ticket, publisher)
        }
        ActionLifecycle::InputsStaged(ticket) => {
            let Publisher::Worker { peer, job } = publisher else {
                return Err(NativeLeaseRejected::Unauthorized.into());
            };
            if sessions.inputs_staged(ticket, publisher)? {
                observe(peer, JobId(job), NativeLifecycleEvent::InputsStaged);
            }
            Ok(())
        }
        ActionLifecycle::InputReceived { ticket, blob } => {
            ensure!(
                matches!(publisher, Publisher::Worker { .. }),
                NativeLeaseRejected::Unauthorized
            );
            sessions.input_received(ticket, publisher, blob)
        }
        ActionLifecycle::InputUnavailable { ticket, demand } => {
            ensure!(
                publisher == Publisher::Client,
                NativeLeaseRejected::Unauthorized
            );
            sessions.input_unavailable(ticket, peer, demand)
        }
    }
}

fn record_delivery(
    sessions: &NativeSessions,
    peer: PeerId,
    ticket: Ticket,
    delivery: ClientDeliveryObservation,
    observe: &ResultObserver<'_>,
) {
    match sessions.record_client_delivery(ticket, peer, delivery) {
        Ok(Some(receipt)) => {
            observe(
                receipt.worker,
                JobId(receipt.job),
                NativeLifecycleEvent::Delivered(receipt),
            );
            trace!(target: "native_placement_replay", "{}", serde_json::json!({
                "kind": "delivered", "job": receipt.job, "worker": receipt.worker,
                "requester": receipt.requester,
                "actual_client_completion_seconds": receipt.elapsed.as_secs_f64(),
                "staging_nanoseconds": receipt.observation.staging_nanoseconds,
                "selected_bytes": receipt.observation.selected_bytes,
                "direct_bytes": receipt.observation.direct_bytes,
                "local_bytes": receipt.observation.local_bytes,
                "unique_blobs": receipt.observation.unique_blobs,
            }));
        }
        Ok(None) => {}
        Err(error) => debug!("native delivery observation rejected: {error:#}"),
    }
}
