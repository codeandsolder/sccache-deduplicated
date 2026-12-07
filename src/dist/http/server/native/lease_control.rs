//! Scheduler-side lease renewal over the authenticated mesh. A structured
//! reply distinguishes authoritative rejection from uncertain downstream I/O.
use super::{
    ClusterListener, NativeLeaseRejected, NativeServiceBusy, NativeSessions, ResultObserver,
};
use crate::{
    build_runtime::{
        OwnerLeaseError,
        wire::{
            LeaseRenewal, LeaseRenewalFailure, LeaseRenewalRequest, MESH_RENEW_LEASE, Publisher,
        },
    },
    dist::{JobId, NativeLifecycleEvent},
};
use anyhow::{Context, Result};
use sccache_cluster_identity::{
    Role,
    mesh::{RemotePeer, ServiceRegistration, decode, encode},
};
use std::sync::Arc;

pub(super) fn register(
    tls: &ClusterListener,
    sessions: &Arc<NativeSessions>,
    observe: &Arc<ResultObserver<'static>>,
) -> Result<ServiceRegistration> {
    let sessions = Arc::downgrade(sessions);
    let observe = Arc::clone(observe);
    tls.mesh().register(MESH_RENEW_LEASE, move |peer, body| {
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
    })
}

async fn renew(
    sessions: &NativeSessions,
    peer: RemotePeer,
    request: LeaseRenewalRequest,
    observe: &ResultObserver<'_>,
) -> Result<LeaseRenewal> {
    match (peer.role, request) {
        (Role::Client, LeaseRenewalRequest::Action { ticket, job: None }) => {
            sessions.renew(ticket, Publisher::Client)
        }
        (
            Role::Worker,
            LeaseRenewalRequest::Action {
                ticket,
                job: Some(job),
            },
        ) => {
            let reply = sessions.renew(ticket, Publisher::Worker { peer: peer.id, job })?;
            observe(peer.id, JobId(job), NativeLifecycleEvent::Renewed);
            Ok(reply)
        }
        (Role::Client, LeaseRenewalRequest::Retention { group }) => {
            sessions.renew_retention(group, peer.id)
        }
        (Role::Client, LeaseRenewalRequest::Tree { ticket }) => {
            sessions.renew_remote_tree(ticket, peer.id).await
        }
        (
            Role::Client,
            LeaseRenewalRequest::Input {
                ticket,
                demand,
                remote,
            },
        ) => sessions.renew_input(ticket, peer.id, demand, remote).await,
        _ => Err(NativeLeaseRejected::Unauthorized.into()),
    }
}

fn classify(error: &anyhow::Error) -> LeaseRenewalFailure {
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
