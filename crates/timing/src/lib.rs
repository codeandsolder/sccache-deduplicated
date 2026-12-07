//! Immutable process-wide policy for operational deadlines shared across crates.
use serde::{Deserialize, Serialize};
use std::{
    sync::OnceLock,
    time::{Duration, Instant},
};

macro_rules! policy {
    ($($field:ident, $getter:ident, $default:literal;)*) => {
        /// Millisecond timeout settings. Missing keys retain their defaults.
        #[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
        #[serde(default, deny_unknown_fields)]
        pub struct Timeouts {
            $(pub $field: u64,)*
        }

        impl Timeouts {
            const DEFAULT: Self = Self { $($field: $default,)* };

            $(
                #[must_use = "the duration is the configured timeout"]
                pub const fn $getter(&self) -> Duration {
                    Duration::from_millis(self.$field)
                }
            )*

            /// Validate duration bounds and relationships before starting services.
            /// # Errors
            /// Returns the invalid key or inconsistent timing policy.
            pub fn validate(&self) -> Result<(), &'static str> {
                let now = Instant::now();
                for (key, duration) in [$( (stringify!($field), self.$getter()), )*] {
                    if (duration.is_zero() && key != "daemon_idle_ms") || now.checked_add(duration).is_none() {
                        return Err(key);
                    }
                }
                if self.ipc_heartbeat_ms >= self.ipc_inactivity_ms {
                    return Err("ipc_heartbeat_ms must be less than ipc_inactivity_ms");
                }
                if self.cluster_heartbeat_ms >= self.cluster_peer_expiry_ms
                    || self.cluster_heartbeat_failure_ms >= self.cluster_peer_expiry_ms {
                    return Err("cluster heartbeat intervals must be less than cluster_peer_expiry_ms");
                }
                if self.peer_header_min_ms > self.peer_header_max_ms {
                    return Err("peer_header_min_ms must not exceed peer_header_max_ms");
                }
                if self.native_route_refresh_ms >= self.native_route_lifetime_ms {
                    return Err("native_route_refresh_ms must be less than native_route_lifetime_ms");
                }
                Ok(())
            }
        }

        impl Default for Timeouts {
            fn default() -> Self {
                Self::DEFAULT
            }
        }
    };
}

policy! {
    ipc_connect_ms, ipc_connect, 5_000;
    ipc_inactivity_ms, ipc_inactivity, 90_000;
    ipc_heartbeat_ms, ipc_heartbeat, 15_000;
    ipc_observer_report_ms, ipc_observer_report, 1_000;
    daemon_idle_ms, daemon_idle, 600_000;
    daemon_shutdown_ms, daemon_shutdown, 10_000;
    cluster_control_ms, cluster_control, 15_000;
    cluster_body_idle_ms, cluster_body_idle, 90_000;
    cluster_pool_idle_ms, cluster_pool_idle, 10_000;
    cluster_heartbeat_ms, cluster_heartbeat, 5_000;
    cluster_heartbeat_request_ms, cluster_heartbeat_request, 5_000;
    cluster_state_update_ms, cluster_state_update, 90_000;
    cluster_heartbeat_failure_ms, cluster_heartbeat_failure, 10_000;
    cluster_peer_expiry_ms, cluster_peer_expiry, 90_000;
    cluster_assignment_ms, cluster_assignment, 20_000;
    cluster_status_ms, cluster_status, 5_000;
    http_body_idle_ms, http_body_idle, 90_000;
    http_metadata_body_ms, http_metadata_body, 90_000;
    http_control_body_ms, http_control_body, 10_000;
    legacy_control_ms, legacy_control, 90_000;
    auth_request_ms, auth_request, 15_000;
    oauth_shutdown_ms, oauth_shutdown, 2_000;
    native_cleanup_ms, native_cleanup, 5_000;
    native_renewal_request_ms, native_renewal_request, 10_000;
    native_trace_report_ms, native_trace_report, 2_000;
    native_route_discovery_ms, native_route_discovery, 500;
    native_route_refresh_ms, native_route_refresh, 30_000;
    native_route_lifetime_ms, native_route_lifetime, 90_000;
    peer_probe_ms, peer_probe, 350;
    peer_header_min_ms, peer_header_min, 1_000;
    peer_header_max_ms, peer_header_max, 5_000;
    peer_header_unmeasured_ms, peer_header_unmeasured, 2_000;
    peer_header_margin_ms, peer_header_margin, 250;
    peer_transfer_margin_ms, peer_transfer_margin, 5_000;
    peer_source_lifetime_ms, peer_source_lifetime, 45_000;
    scheduler_allocation_ms, scheduler_allocation, 7_200_000;
    scheduler_placement_freshness_ms, scheduler_placement_freshness, 20_000;
    scheduler_live_trace_lifetime_ms, scheduler_live_trace_lifetime, 10_000;
    scheduler_unclaimed_pending_ms, scheduler_unclaimed_pending, 900_000;
    scheduler_unclaimed_ready_ms, scheduler_unclaimed_ready, 300_000;
    scheduler_completion_replay_ms, scheduler_completion_replay, 600_000;
    scheduler_admission_idle_ms, scheduler_admission_idle, 30_000;
    scheduler_peer_discovery_ms, scheduler_peer_discovery, 25;
    scheduler_package_placement_ms, scheduler_package_placement, 1_000;
    scheduler_package_discovery_ms, scheduler_package_discovery, 2_000;
    scheduler_package_pin_ms, scheduler_package_pin, 2_000;
    worker_result_replay_ms, worker_result_replay, 300_000;
    worker_completion_ack_ms, worker_completion_ack, 250;
    package_upstream_connect_ms, package_upstream_connect, 10_000;
    compiler_discovery_ms, compiler_discovery, 7_200_000;
    zfs_settlement_ms, zfs_settlement, 30_000;
    metrics_request_ms, metrics_request, 1_000;
    registry_index_request_ms, registry_index_request, 60_000;
    trace_export_request_ms, trace_export_request, 5_000;
    trace_flush_ms, trace_flush, 5_000;
    dashboard_request_ms, dashboard_request, 10_000;
    dashboard_trace_search_ms, dashboard_trace_search, 30_000;
    dashboard_status_request_ms, dashboard_status_request, 5_000;
    route_interface_lifetime_ms, route_interface_lifetime, 30_000;
    route_overlap_lifetime_ms, route_overlap_lifetime, 600_000;
    scheduler_delivery_sample_lifetime_ms, scheduler_delivery_sample_lifetime, 3_600_000;
    route_success_lifetime_ms, route_success_lifetime, 60_000;
    route_failure_lifetime_ms, route_failure_lifetime, 10_000;
    route_rate_lifetime_ms, route_rate_lifetime, 180_000;
    scheduler_input_hint_lifetime_ms, scheduler_input_hint_lifetime, 20_000;
    scheduler_result_hint_lifetime_ms, scheduler_result_hint_lifetime, 1_800_000;
}

static CONFIGURED: OnceLock<Timeouts> = OnceLock::new();
static DEFAULTS: Timeouts = Timeouts::DEFAULT;

/// Install the validated policy before opening listeners or starting work.
/// # Errors
/// Returns an error for invalid values or conflicting process configuration.
pub fn install(policy: Timeouts) -> Result<(), &'static str> {
    policy.validate()?;
    if let Err(policy) = CONFIGURED.set(policy)
        && CONFIGURED.get() != Some(&policy)
    {
        return Err("conflicting process-wide timeout configuration");
    }
    Ok(())
}

/// Get the installed policy; library callers without configuration use defaults.
#[must_use = "the policy controls operational deadlines"]
pub fn timeouts() -> &'static Timeouts {
    CONFIGURED.get().unwrap_or(&DEFAULTS)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_invalid_and_inconsistent_policy() {
        let defaults = Timeouts::default();
        assert!(defaults.validate().is_ok());
        assert!(
            Timeouts {
                ipc_connect_ms: 0,
                ..defaults
            }
            .validate()
            .is_err()
        );
        assert!(
            Timeouts {
                ipc_heartbeat_ms: defaults.ipc_inactivity_ms,
                ..defaults
            }
            .validate()
            .is_err()
        );
        assert!(
            Timeouts {
                peer_header_min_ms: defaults.peer_header_max_ms + 1,
                ..defaults
            }
            .validate()
            .is_err()
        );
    }
}
