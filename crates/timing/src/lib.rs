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
                if self.cluster_assignment_freshness_ms <= self.cluster_heartbeat_ms
                    || self.cluster_assignment_freshness_ms >= self.cluster_peer_expiry_ms {
                    return Err("assignment freshness must be between heartbeat cadence and peer expiry");
                }
                if self.cluster_pool_idle_ms >= self.cluster_header_ms {
                    return Err("cluster_pool_idle_ms must be less than cluster_header_ms");
                }
                if self.cluster_heartbeat_request_ms.saturating_add(self.cluster_heartbeat_failure_ms)
                    >= self.cluster_peer_expiry_ms {
                    return Err("heartbeat attempt and recovery must fit in peer expiry");
                }
                if self.scheduler_allocation_ms >= self.cluster_body_idle_ms {
                    return Err("scheduler allocation window must be shorter than cluster body idle timeout");
                }
                if self.native_authorization_ms > self.native_staging_ms {
                    return Err("authorization must fit within staging");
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
    ipc_connect_ms, ipc_connect, 3_000;
    ipc_inactivity_ms, ipc_inactivity, 120_000;
    ipc_heartbeat_ms, ipc_heartbeat, 5_000;
    ipc_observer_report_ms, ipc_observer_report, 500;
    daemon_idle_ms, daemon_idle, 0;
    daemon_shutdown_ms, daemon_shutdown, 30_000;
    cluster_connect_ms, cluster_connect, 3_000;
    cluster_handshake_ms, cluster_handshake, 10_000;
    cluster_header_ms, cluster_header, 120_000;
    cluster_assignment_freshness_ms, cluster_assignment_freshness, 15_000;
    cluster_control_ms, cluster_control, 20_000;
    cluster_body_idle_ms, cluster_body_idle, 60_000;
    cluster_pool_idle_ms, cluster_pool_idle, 90_000;
    cluster_heartbeat_ms, cluster_heartbeat, 3_000;
    cluster_heartbeat_request_ms, cluster_heartbeat_request, 8_000;
    cluster_state_update_ms, cluster_state_update, 30_000;
    cluster_heartbeat_failure_ms, cluster_heartbeat_failure, 2_000;
    cluster_peer_expiry_ms, cluster_peer_expiry, 120_000;
    cluster_assignment_ms, cluster_assignment, 12_000;
    cluster_status_ms, cluster_status, 5_000;
    http_body_idle_ms, http_body_idle, 60_000;
    http_metadata_body_ms, http_metadata_body, 120_000;
    http_control_body_ms, http_control_body, 5_000;
    legacy_control_ms, legacy_control, 30_000;
    auth_request_ms, auth_request, 20_000;
    oauth_shutdown_ms, oauth_shutdown, 2_000;
    native_authorization_ms, native_authorization, 30_000;
    native_staging_ms, native_staging, 900_000;
    native_publication_ms, native_publication, 300_000;
    native_cleanup_ms, native_cleanup, 3_000;
    native_renewal_request_ms, native_renewal_request, 8_000;
    native_trace_report_ms, native_trace_report, 1_000;
    native_route_discovery_ms, native_route_discovery, 1_000;
    native_route_refresh_ms, native_route_refresh, 10_000;
    native_route_lifetime_ms, native_route_lifetime, 120_000;
    peer_probe_ms, peer_probe, 500;
    peer_header_min_ms, peer_header_min, 500;
    peer_header_max_ms, peer_header_max, 4_000;
    peer_header_unmeasured_ms, peer_header_unmeasured, 2_000;
    peer_header_margin_ms, peer_header_margin, 250;
    peer_transfer_margin_ms, peer_transfer_margin, 15_000;
    peer_source_lifetime_ms, peer_source_lifetime, 30_000;
    scheduler_allocation_ms, scheduler_allocation, 45_000;
    scheduler_placement_freshness_ms, scheduler_placement_freshness, 12_000;
    scheduler_live_trace_lifetime_ms, scheduler_live_trace_lifetime, 15_000;
    scheduler_unclaimed_pending_ms, scheduler_unclaimed_pending, 120_000;
    scheduler_unclaimed_ready_ms, scheduler_unclaimed_ready, 60_000;
    scheduler_completion_replay_ms, scheduler_completion_replay, 900_000;
    scheduler_admission_idle_ms, scheduler_admission_idle, 120_000;
    scheduler_peer_discovery_ms, scheduler_peer_discovery, 100;
    scheduler_package_placement_ms, scheduler_package_placement, 300;
    scheduler_package_discovery_ms, scheduler_package_discovery, 3_000;
    scheduler_package_pin_ms, scheduler_package_pin, 5_000;
    worker_result_replay_ms, worker_result_replay, 600_000;
    worker_completion_ack_ms, worker_completion_ack, 500;
    package_upstream_connect_ms, package_upstream_connect, 5_000;
    compiler_discovery_ms, compiler_discovery, 120_000;
    compiler_launcher_ms, compiler_launcher, 5_000;
    zfs_settlement_ms, zfs_settlement, 60_000;
    metrics_request_ms, metrics_request, 2_000;
    registry_index_request_ms, registry_index_request, 60_000;
    trace_export_request_ms, trace_export_request, 2_000;
    trace_flush_ms, trace_flush, 3_000;
    dashboard_request_ms, dashboard_request, 5_000;
    dashboard_trace_search_ms, dashboard_trace_search, 20_000;
    dashboard_status_request_ms, dashboard_status_request, 3_000;
    route_interface_lifetime_ms, route_interface_lifetime, 5_000;
    route_overlap_lifetime_ms, route_overlap_lifetime, 120_000;
    scheduler_delivery_sample_lifetime_ms, scheduler_delivery_sample_lifetime, 900_000;
    route_success_lifetime_ms, route_success_lifetime, 30_000;
    route_failure_lifetime_ms, route_failure_lifetime, 2_000;
    route_rate_lifetime_ms, route_rate_lifetime, 60_000;
    scheduler_input_hint_lifetime_ms, scheduler_input_hint_lifetime, 12_000;
    scheduler_result_hint_lifetime_ms, scheduler_result_hint_lifetime, 1_800_000;
}

impl Timeouts {
    /// Connection and response-header budget before the action deadline is applied.
    /// Both measured estimates and cold-route defaults obey the configured bounds.
    #[must_use = "the header budget bounds the response setup phase"]
    pub fn peer_header_budget(&self, measured_setup: Option<Duration>) -> Duration {
        measured_setup
            .map_or_else(
                || self.peer_header_unmeasured(),
                |setup| {
                    setup
                        .saturating_mul(4)
                        .saturating_add(self.peer_header_margin())
                },
            )
            .max(self.peer_header_min())
            .min(self.peer_header_max())
    }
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
    fn both_cold_and_measured_routes_obey_header_budget() {
        let policy = Timeouts {
            peer_header_min_ms: 100,
            peer_header_max_ms: 300,
            peer_header_margin_ms: 20,
            peer_header_unmeasured_ms: 2000,
            ..Timeouts::default()
        };
        assert!(policy.validate().is_ok());
        assert_eq!(policy.peer_header_budget(None), Duration::from_millis(300));
        assert_eq!(
            policy.peer_header_budget(Some(Duration::ZERO)),
            Duration::from_millis(100)
        );
        assert_eq!(
            policy.peer_header_budget(Some(Duration::from_millis(50))),
            Duration::from_millis(220)
        );
        assert_eq!(
            policy.peer_header_budget(Some(Duration::MAX)),
            Duration::from_millis(300)
        );
        let policy = Timeouts {
            peer_header_unmeasured_ms: 10,
            ..policy
        };
        assert_eq!(policy.peer_header_budget(None), Duration::from_millis(100));
        let policy = Timeouts::default();
        assert_eq!(policy.peer_header_budget(None), Duration::from_secs(2));
    }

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
