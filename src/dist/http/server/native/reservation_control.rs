//! Reliable reservation lifecycle operations. The transport owns request
//! deduplication; the native session owner and maintenance fence remain the
//! authoritative admission policy.
use super::{ClusterListener, MaintenanceGate, NativeSessions, lease_control};
use crate::build_runtime::wire::{
    LeaseRenewalFailure, MESH_RESERVATION_CONTROL, ReservationControl, Ticket,
};
use anyhow::{Context, Result};
use sccache_cluster_identity::{
    Role,
    mesh::{Lane, ReliablePolicy, ServiceRegistration, decode, encode},
};
use std::sync::Arc;

pub(super) fn register(
    tls: &ClusterListener,
    sessions: &Arc<NativeSessions>,
    gate: &Arc<MaintenanceGate>,
) -> Result<ServiceRegistration> {
    let sessions = Arc::downgrade(sessions);
    let gate = Arc::downgrade(gate);
    tls.mesh().register_reliable(
        MESH_RESERVATION_CONTROL,
        ReliablePolicy {
            lane: Lane::Control,
            timeout: sccache_timing::timeouts().cluster_control(),
            max_request: 128,
            max_reply: 128,
        },
        move |peer, body| {
            let sessions = sessions.clone();
            let gate = gate.clone();
            async move {
                if peer.role != Role::Node {
                    return encode(&Err::<Option<Ticket>, _>(LeaseRenewalFailure::Unauthorized));
                }
                let request = decode(&body)?;
                let sessions = sessions
                    .upgrade()
                    .context("native cache is shutting down")?;
                let gate = gate
                    .upgrade()
                    .context("maintenance gate is shutting down")?;
                let result = gate
                    .control(move || match request {
                        ReservationControl::OpenAdmission => {
                            sessions.open_admission(peer.id).map(Some)
                        }
                        ReservationControl::CancelAdmission(ticket) => {
                            sessions.cancel_admission(ticket, peer.id)?;
                            Ok(None)
                        }
                        ReservationControl::OpenRetention => {
                            sessions.open_retention(peer.id).map(Some)
                        }
                        ReservationControl::CloseRetention(ticket) => {
                            sessions.close_retention(ticket, peer.id)?;
                            Ok(None)
                        }
                    })
                    .await;
                encode(&result.map_err(|error| lease_control::classify(&error)))
            }
        },
    )
}
