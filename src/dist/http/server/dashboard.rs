//! Read-only projection of the existing CAS and transport measurements.
use crate::build_runtime::{NativeSessions, NetworkMeter, SessionStatus, SpaceStatus};
use sccache_dashboard::{
    AdmissionCounts, CacheSpace, ManifestCache, NativeService, NativeTelemetry,
    ResultCatalogStatus, TicketCounts,
};

fn service(status: SessionStatus) -> NativeService {
    NativeService {
        max_sessions: status.max_sessions,
        max_uploads: status.max_uploads,
        active_uploads: status.active_uploads,
        manifest_budget_bytes: status.manifest_budget_bytes,
        tickets: status.tickets.map(|tickets| TicketCounts {
            registered: tickets.registered,
            action: tickets.action,
            tree: tickets.tree,
            pending: tickets.pending,
            publishing: tickets.publishing,
            ready: tickets.ready,
            failed: tickets.failed,
            expired: tickets.expired,
            busy: tickets.busy,
        }),
        manifests: status.manifests.map(|manifest| ManifestCache {
            entries: manifest.entries,
            bytes: manifest.bytes,
        }),
    }
}

fn space(status: SpaceStatus) -> CacheSpace {
    CacheSpace {
        available: status.available_bytes,
        reserved: status.reserved_bytes,
        forecast: status.forecast_bytes,
        staged: status.staged_bytes,
        min_available: status.policy.map(|policy| policy.min_available_bytes),
        target_available: status.policy.map(|policy| policy.target_available_bytes),
        max_resident: status.policy.and_then(|policy| policy.max_resident_bytes),
        target_resident: status
            .policy
            .and_then(|policy| policy.target_resident_bytes),
    }
}

pub(super) fn snapshot(sessions: &NativeSessions, network: &NetworkMeter) -> NativeTelemetry {
    let admissions = sessions.admission_stats();
    let mut snapshot = NativeTelemetry {
        admission: Some(AdmissionCounts {
            hits: admissions.hits,
            misses: admissions.misses,
            refreshes: admissions.refreshes,
            in_flight: admissions.in_flight,
            missing_inputs: admissions.missing_inputs,
            busy: admissions.busy,
            errors: admissions.errors,
        }),
        live_traces: sessions.live_traces().ok(),
        duplicate_misses: sessions
            .results()
            .duplicate_misses()
            .map_err(|error| warn!("dashboard duplicate miss counter unavailable: {error:#}"))
            .ok(),
        result_catalog: sessions
            .results()
            .stats()
            .map(|stats| ResultCatalogStatus {
                entries: stats.entries,
                metadata_bytes: stats.metadata_bytes,
                allocated_bytes: stats.allocated_bytes,
                metadata_limit: stats.metadata_limit,
            })
            .map_err(|error| warn!("dashboard result catalog unavailable: {error:#}"))
            .ok(),
        ..Default::default()
    };
    match sessions.store().stats() {
        Ok(stats) => {
            snapshot.cache = Some(sccache_dashboard::Cache {
                actions: stats.actions,
                results: stats.results,
                trees: stats.trees,
                blobs: stats.blobs,
                logical_bytes: stats.logical_bytes,
                allocated_bytes: stats.allocated_bytes,
                pending_gc_blobs: stats.pending_gc_blobs,
                pending_gc_bytes: stats.pending_gc_bytes,
                pending_gc_allocated_bytes: stats.pending_gc_allocated_bytes,
            });
        }
        Err(error) => {
            warn!("dashboard CAS stats unavailable: {error:#}");
            snapshot.cache_error = Some(
                "CAS statistics unavailable; showing last successful sample if present".into(),
            );
        }
    }
    match sessions.store().space_status() {
        Ok(status) => snapshot.space = Some(space(status)),
        Err(error) => {
            warn!("dashboard CAS space unavailable: {error:#}");
            snapshot.space_error = Some("CAS space observation unavailable".into());
        }
    }
    match sessions.telemetry() {
        Ok(status) => snapshot.service = Some(service(status)),
        Err(error) => {
            warn!("dashboard native service telemetry unavailable: {error:#}");
            snapshot.service_error = Some("Native service observation unavailable".into());
        }
    }
    let network = network.snapshot();
    for (name, direction) in [("Send", network.send), ("Receive", network.receive)] {
        for (peer, capacity) in direction.peers {
            snapshot.network.push(sccache_dashboard::NetworkPeer {
                peer: format!("{peer:?}"),
                direction: name.into(),
                observed_bytes_per_second: capacity.observed_bytes_per_second,
                isolated_bytes_per_second: capacity.isolated_bytes_per_second,
                wire_per_mille: capacity.wire_per_mille,
                remaining_bytes: capacity.active_remaining_bytes,
                body_bytes: capacity.body_bytes,
            });
        }
        for group in direction.independent {
            snapshot
                .independent_capacity
                .push(sccache_dashboard::ConcurrentGroup {
                    direction: name.into(),
                    rates: group
                        .rates
                        .into_iter()
                        .map(|(peer, rate)| (format!("{peer:?}"), rate))
                        .collect(),
                });
        }
        for capacity in direction.shared {
            snapshot
                .shared_capacity
                .push(sccache_dashboard::NetworkGroup {
                    direction: name.into(),
                    peers: capacity
                        .members
                        .iter()
                        .map(|peer| format!("{peer:?}"))
                        .collect::<Vec<_>>()
                        .join(", "),
                    bytes_per_second: capacity.bytes_per_second,
                });
        }
    }
    snapshot
}

mod topology;
pub(super) use topology::enrich;
