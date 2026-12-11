//! Scheduler-side lease renewal over the authenticated mesh. A structured
//! reply distinguishes authoritative rejection from uncertain downstream I/O.
use super::{
    ClusterListener, NativeLeaseRejected, NativeServiceBusy, NativeSessions, ResultObserver,
};
use crate::{
    build_runtime::{
        OwnerLeaseError, TreeIngress,
        wire::{
            LeaseRenewal, LeaseRenewalFailure, LeaseRenewalRequest, MESH_RENEW_LEASE,
            MESH_WORKER_OWNER_LEASE, MESH_WORKER_TREE_LEASE, OwnerLeaseReply, OwnerLeaseRequest,
            Publisher, TreeIngressReply, TreeIngressRequest, WorkerLeaseControl,
        },
    },
    dist::{JobId, NativeLifecycleEvent},
};
use anyhow::{Context, Result};
use sccache_cluster_identity::{
    Role,
    mesh::{Mesh, ReliablePolicy, RemotePeer, ServiceRegistration, decode, encode},
};
use std::sync::Arc;

pub(super) fn register(
    tls: &ClusterListener,
    sessions: &Arc<NativeSessions>,
    observe: &Arc<ResultObserver<'static>>,
) -> Result<ServiceRegistration> {
    let sessions = Arc::downgrade(sessions);
    let observe = Arc::clone(observe);
    tls.mesh().register_reliable(
        MESH_RENEW_LEASE,
        ReliablePolicy::control(),
        move |peer, body| {
            let sessions = sessions.clone();
            let observe = Arc::clone(&observe);
            async move {
                let request: LeaseRenewalRequest = decode(&body)?;
                let sessions = sessions
                    .upgrade()
                    .context("native cache is shutting down")?;
                let result = renew(&sessions, peer, request, observe.as_ref()).await;
                drop(sessions);
                encode(&result.map_err(|error| classify(&error)))
            }
        },
    )
}

pub(in crate::dist::http::server) fn register_worker(
    mesh: &Arc<Mesh>,
    ingress: Arc<TreeIngress>,
    owner: impl Fn(OwnerLeaseRequest) -> Result<OwnerLeaseReply> + Send + Sync + 'static,
) -> Result<[ServiceRegistration; 2]> {
    let owner = Arc::new(owner);
    let owner_registration = mesh.register_reliable(
        MESH_WORKER_OWNER_LEASE,
        ReliablePolicy::control(),
        move |peer, body| {
            let owner = Arc::clone(&owner);
            async move {
                if peer.role != Role::Scheduler {
                    return encode(&Err::<OwnerLeaseReply, _>(
                        LeaseRenewalFailure::Unauthorized,
                    ));
                }
                let request = match decode(&body)? {
                    WorkerLeaseControl::Renew(group) => OwnerLeaseRequest::Renew { group },
                    WorkerLeaseControl::Release(group) => OwnerLeaseRequest::Release { group },
                };
                let result = tokio::task::spawn_blocking(move || owner(request))
                    .await
                    .map_err(anyhow::Error::from)
                    .and_then(std::convert::identity);
                encode(&result.map_err(|error| classify(&error)))
            }
        },
    )?;
    let ingress_registration = mesh.register_reliable(
        MESH_WORKER_TREE_LEASE,
        ReliablePolicy::control(),
        move |peer, body| {
            let ingress = Arc::clone(&ingress);
            async move {
                if peer.role != Role::Scheduler {
                    return encode(&Err::<TreeIngressReply, _>(
                        LeaseRenewalFailure::Unauthorized,
                    ));
                }
                let request = match decode(&body)? {
                    WorkerLeaseControl::Renew(ticket) => TreeIngressRequest::Renew { ticket },
                    WorkerLeaseControl::Release(ticket) => TreeIngressRequest::Release { ticket },
                };
                let result = ingress.handle(request).await;
                drop(ingress);
                encode(&result.map_err(|error| classify(&error)))
            }
        },
    )?;
    Ok([owner_registration, ingress_registration])
}

async fn renew(
    sessions: &NativeSessions,
    peer: RemotePeer,
    request: LeaseRenewalRequest,
    observe: &ResultObserver<'_>,
) -> Result<LeaseRenewal> {
    match (peer.role, request) {
        (Role::Node, LeaseRenewalRequest::Action { ticket, job: None }) => {
            sessions.check_action_origin(ticket, peer.id)?;
            sessions.renew(ticket, Publisher::Client)
        }
        (
            Role::Node,
            LeaseRenewalRequest::Action {
                ticket,
                job: Some(job),
            },
        ) => {
            let reply = sessions.renew(ticket, Publisher::Worker { peer: peer.id, job })?;
            observe(peer.id, JobId(job), NativeLifecycleEvent::Renewed);
            Ok(reply)
        }
        (Role::Node, LeaseRenewalRequest::Retention { group }) => {
            sessions.renew_retention(group, peer.id)
        }
        (Role::Node, LeaseRenewalRequest::Tree { ticket }) => {
            sessions.renew_remote_tree(ticket, peer.id).await
        }
        (
            Role::Node,
            LeaseRenewalRequest::Input {
                ticket,
                demand,
                remote,
            },
        ) => sessions.renew_input(ticket, peer.id, demand, remote).await,
        _ => Err(NativeLeaseRejected::Unauthorized.into()),
    }
}

pub(super) fn classify(error: &anyhow::Error) -> LeaseRenewalFailure {
    if let Some(failure) = error.downcast_ref::<LeaseRenewalFailure>() {
        return *failure;
    }
    match error.downcast_ref::<NativeLeaseRejected>() {
        Some(NativeLeaseRejected::Expired) => LeaseRenewalFailure::Expired,
        Some(NativeLeaseRejected::Unauthorized) => LeaseRenewalFailure::Unauthorized,
        None if error.downcast_ref::<OwnerLeaseError>() == Some(&OwnerLeaseError::Expired) => {
            LeaseRenewalFailure::Expired
        }
        None if error.is::<NativeServiceBusy>()
            || error.downcast_ref::<OwnerLeaseError>() == Some(&OwnerLeaseError::Capacity) =>
        {
            LeaseRenewalFailure::Busy
        }
        None => {
            debug!("native lease renewal unavailable: {error:#}");
            LeaseRenewalFailure::Unavailable
        }
    }
}
