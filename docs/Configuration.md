# Available Configuration Options

## file

```toml
# If specified, wait this long for the server to start up.
server_startup_timeout_ms = 10000

# Base directories to strip from source paths during cache key
# computation.
#
# Similar to ccache's CCACHE_BASEDIR, but supports multiple paths.
#
# 'basedirs' enables cache hits across different absolute root
# paths when compiling the same source code, such as between
# parallel checkouts of the same project, Git worktrees, or different
# users in a shared environment.
# When multiple matching paths are provided, the longest prefix
# is used.
#
# Path matching is case-insensitive on Windows and case-sensitive on other OSes.
#
# Applies to the preprocessed source and to the compiler arguments
# alike, so that a flag naming the tree, such as
# -ffile-prefix-map=/home/user/project=., does not tie the cache
# entry to one checkout. In an argument only the places expected to
# spell a pathname are considered: the whole argument, the value of
# an =-separated option, and the value glued to a short option.
#
# Example:
#   basedir = ["/home/user/project"] results in the path prefix rewrite:
#   "/home/user/project/src/main.c" -> "src/main.c"
basedirs = ["/home/user/project"]
# basedirs = ["/home/user/project", "/home/user/workspace"]

[connection_limits]
# Omit max_connections for the capacity-derived default.
# max_connections = 1024
idle_request_timeout_secs = 30

[dist]
# where to find the scheduler
scheduler_url = "https://1.2.3.4:10600"

[dist.auth]
type = "token"
token = "secrettoken"

[dist.cluster]
directory = "/home/user/.local/state/sccache-cluster"
ca_certificate = "/etc/sccache/cluster-ca.pem"
scheduler_id = "<64-digit scheduler peer ID>"

[dist.native]
endpoint = "https://1.2.3.4:10502"
platform_contract = "site-defined-linux-execution-contract-v1"
request_timeout_secs = 180
build_timeout_secs = 3600
renewal_interval_secs = 10
scheduler_recovery_state = "/run/sccache-shared/scheduler-state"
max_metadata_bytes = 67108864
max_result_bytes = 1073741824

```

The native scheduler and CAS endpoint are required for compilation. Legacy
`[cache]` tables, per-backend settings, direct preprocessor caching and local
fallback are not supported. The scheduler owns admission and result storage;
workers consume verified CAS trees and publish results under native action keys.
See [native CAS](NativeCache.md) for storage and worker configuration.

The optional Linux submission-daemon recovery state path must be absolute, in
the daemon-owned runtime directory. Node submissions default to `scheduler-state`
beside their configured socket. Managed build supervisors read this same
file. The daemon atomically publishes its local incarnation, the authenticated
scheduler incarnation and readiness after a compute worker registers. A
transport outage alone does not invalidate work; a confirmed replacement
does. An authenticated loss of a job or indispensable build-retention lease
also advances the local attempt generation, without changing scheduler
identity. The managed supervisor restarts affected in-progress work on that
origin; late failures belonging to the previous generation are coalesced.
The state is regenerated at every submission-daemon start.

### Operational timeouts

All client, scheduler and worker TOML files accept an optional top-level
`[timeouts]` table (JSON uses the equivalent `timeouts` object). For a
combined node, put this table at the node root, not in its nested role
configuration. Only override the values you need; missing keys use the
defaults shown below. Values are milliseconds, positive except that
`daemon_idle_ms = 0` disables idle shutdown. Unknown keys and inconsistent
heartbeat/expiry or header bounds are rejected during startup. Restart the
affected processes to apply changes. A private shared-daemon executor uses
its parent's validated policy, not the submitting user's policy.

The defaults favor rapid failure detection without expiring owned work:

- IPC connections and cluster TCP connections have three-second limits; daemon
  startup gets 30 seconds. Managed daemons do not shut themselves down when idle.
- TLS handshakes get ten seconds including admission. The HTTP header/idle
  connection limit is two minutes, with a 90-second client keepalive pool.
- Healthy heartbeats run every three seconds. New placement stops after 15 seconds
  of silence, but existing assignments and peer identity are retained for 120
  seconds. Lease renewal is independent of this freshness test.
- Advisory routing/package probes are subsecond or low-single-digit seconds.
  Actual transfers have progress-based idle timers and cost-dependent budgets.
  Both measured and unmeasured peer response-header budgets obey
  `peer_header_min_ms` and `peer_header_max_ms`, subject to the remaining action deadline.
- Native action lifetime defaults to 3600 seconds; worker execution defaults to
  2700 seconds. Worker authorization, staging and publication have separate
  30-second, 15-minute and five-minute caps. A client action can expire earlier.
  Native request budget defaults to 180 seconds, scheduler idle lease to 300
  seconds, and renewal cadence to ten seconds.

These are phase-specific budgets, not independent extensions of an action's
absolute deadline. The separately configurable `server_startup_timeout_ms` (default 30000),
`connection_limits.idle_request_timeout_secs` (default 30), `[compile_limits]`
(default 900-second phase / 3600-second execution limits), native
request/build/worker execution deadlines and lease durations still apply.
When changing peer lifetimes, keep heartbeat intervals and lease policies
compatible across the cluster. Existing `SCCACHE_IDLE_TIMEOUT` and
`SCCACHE_METRICS_TIMEOUT_MS` settings, if present, override their respective
file defaults. No new environment variables are needed.

```toml
[timeouts]
ipc_connect_ms = 3_000
ipc_inactivity_ms = 120_000
ipc_heartbeat_ms = 5_000
ipc_observer_report_ms = 500
daemon_idle_ms = 0
daemon_shutdown_ms = 30_000
cluster_connect_ms = 3_000
cluster_handshake_ms = 10_000
cluster_header_ms = 120_000
cluster_assignment_freshness_ms = 15_000
cluster_control_ms = 20_000
cluster_body_idle_ms = 60_000
cluster_pool_idle_ms = 90_000
cluster_heartbeat_ms = 3_000
cluster_heartbeat_request_ms = 8_000
cluster_state_update_ms = 30_000
cluster_heartbeat_failure_ms = 2_000
cluster_peer_expiry_ms = 120_000
cluster_assignment_ms = 12_000
cluster_status_ms = 5_000
http_body_idle_ms = 60_000
http_metadata_body_ms = 120_000
http_control_body_ms = 5_000
legacy_control_ms = 30_000
auth_request_ms = 20_000
oauth_shutdown_ms = 2_000
native_authorization_ms = 30_000
native_staging_ms = 900_000
native_publication_ms = 300_000
native_cleanup_ms = 3_000
native_renewal_request_ms = 8_000
native_trace_report_ms = 1_000
native_route_discovery_ms = 1_000
native_route_refresh_ms = 10_000
native_route_lifetime_ms = 120_000
peer_probe_ms = 500
peer_header_min_ms = 500
peer_header_max_ms = 4_000
peer_header_unmeasured_ms = 2_000
peer_header_margin_ms = 250
peer_transfer_margin_ms = 15_000
peer_source_lifetime_ms = 30_000
scheduler_allocation_ms = 45_000
scheduler_placement_freshness_ms = 12_000
scheduler_live_trace_lifetime_ms = 15_000
scheduler_unclaimed_pending_ms = 120_000
scheduler_unclaimed_ready_ms = 60_000
scheduler_completion_replay_ms = 900_000
scheduler_admission_idle_ms = 120_000
scheduler_peer_discovery_ms = 100
scheduler_package_placement_ms = 300
scheduler_package_discovery_ms = 3_000
scheduler_package_pin_ms = 5_000
worker_result_replay_ms = 600_000
worker_completion_ack_ms = 500
package_upstream_connect_ms = 5_000
compiler_discovery_ms = 120_000
compiler_launcher_ms = 5_000
zfs_settlement_ms = 60_000
metrics_request_ms = 2_000
registry_index_request_ms = 60_000
trace_export_request_ms = 2_000
trace_flush_ms = 3_000
dashboard_request_ms = 5_000
dashboard_trace_search_ms = 20_000
dashboard_status_request_ms = 3_000
route_interface_lifetime_ms = 5_000
route_overlap_lifetime_ms = 120_000
scheduler_delivery_sample_lifetime_ms = 900_000
route_success_lifetime_ms = 30_000
route_failure_lifetime_ms = 2_000
route_rate_lifetime_ms = 60_000
scheduler_input_hint_lifetime_ms = 12_000
scheduler_result_hint_lifetime_ms = 1_800_000
```

The allocation budget also bounds scheduler-side waiting for placement,
including a stalled worker allocation request; on expiry, the dispatch
reservation is released and the client receives a retryable service-busy
response within its own deadline. The 45-second default bounds one allocation RPC, not total queue time.
The client retries saturation within the build deadline.

Offline `native-import-rust` accepts `--decoder-timeout-secs` (default 600).
Retry backoff, polling cadence, immutable filesystem coherence policies, and
unit-test watchdogs are not operator deadlines.

### Daemon connection admission

The public listener accepts at most `connection_limits.max_connections`
connections concurrently. If omitted, the limit is
`max(256, 4 * execution_capacity + 32)`, where execution capacity is the local
jobserver capacity or the configured maximum shared private executor count.
Excess connections remain in the operating system's listen backlog until
admitted. Size an explicit override to leave room for compile observation,
control and transfer connections as well as compilers. Both settings must be
positive when specified.

Initial daemon TCP and Unix-domain connection attempts and post-start
reconnection each use `timeouts.ipc_connect_ms` (default three seconds), including retry waits.
This is separate from the server startup notification timeout and the
connected IPC inactivity timeout. A connection timeout does not trigger
an automatic daemon startup: an existing listener may be saturated.

The idle request deadline applies while waiting for a complete next request
frame, including the first frame. Partial data does not renew the deadline.
Active compile and control operations use their existing phase deadlines;
private shared-daemon executor connections remain owned by their parent
compile and do not consume public connection slots. A public connection
that successfully opens an intermediate retention lease remains admitted
until its owner disconnects, even if it sends no further requests; it
continues to consume a connection slot. The daemon-wide idle shutdown timer
starts a fresh idle window only after the last active request and
intermediate lease finish. On explicit shutdown, the listener stops accepting, idle public
connections close, and already active work has the existing shutdown grace
period.

sccache looks for its configuration file at the path indicated by env variable `SCCACHE_CONF`.

If no such env variable is set, sccache looks at default locations as below:
- Linux: `~/.config/sccache/config`
- macOS: `~/Library/Application Support/Mozilla.sccache/config`
- Windows: `%APPDATA%\Mozilla\sccache\config\config`



## Deployment and CI timeouts

The shell wrapper reads its existing wrapper configuration file:
`connect_timeout_seconds=2` bounds one TCP connection attempt.
The wrapper waits for an authoritative ready generation before starting its
readiness budget; a maintenance marker is never bypassed based on age.
A changed generation starts a fresh readiness budget.

The release updater reads `/etc/sccache/update-timeouts.conf` if present,
or a file selected using `--timeouts FILE` before the operation flag.
The format is positive integer seconds, one key/value pair per line.
Defaults:

```ini
metrics_connect_seconds=2
metrics_request_seconds=3
github_connect_seconds=10
github_request_seconds=30
download_stall_seconds=60
tcp_probe_seconds=2
dashboard_probe_seconds=5
service_probe_seconds=15
readiness_seconds=30
distributed_readiness_seconds=120
```

Readiness budgets cover probes as well as retry waits.

Repository Actions variables override the workflow deadlines without modifying
workflow code. The prefix for all keys below is `SCCACHE_CI_`.

| Key suffix | Default |
| --- | ---: |
| `ROUTINE_TIMEOUT_MINUTES` | 15 |
| `FOCUSED_TIMEOUT_MINUTES` | 30 |
| `RELEASE_TIMEOUT_MINUTES` | 90 |
| `WINDOWS_TIMEOUT_MINUTES` | 20 |
| `SNAP_TIMEOUT_MINUTES` | 45 |
| `CLOSE_SNAP_TIMEOUT_MINUTES` | 5 |
| `PUBLISH_PREPARE_TIMEOUT_MINUTES` | 5 |
| `PUBLISH_GATE_TIMEOUT_MINUTES` | 30 |
| `PUBLISH_BUILD_TIMEOUT_MINUTES` | 90 |
| `PUBLISH_RELEASE_TIMEOUT_MINUTES` | 10 |
| `BENCHMARKS_TIMEOUT_MINUTES` | 45 |
| `BENCHMARK_CASE_TIMEOUT_SECONDS` | 180 |

Use positive integer values. The native performance comparison script also
accepts the per-case timeout in seconds as its optional final argument.

## env

Whatever is set by a file based configuration, it is overruled by the env
configuration variables

Note that some env variables may need sccache server restart to take effect.

### misc

* `SCCACHE_ALLOW_CORE_DUMPS` to enable core dumps by the server
* `SCCACHE_CONF` configuration file path
* `SCCACHE_BASEDIRS` base directory (or directories) to strip from paths for cache key computation. This is similar to ccache's `CCACHE_BASEDIR` and enables cache hits across different absolute paths when compiling the same source code. Multiple directories can be separated by `;` on Windows hosts and by `:` on any other operating system. When multiple directories are specified, the longest matching prefix is used. Path matching is **case-insensitive** on Windows and **case-sensitive** on other operating systems. Environment variable takes precedence over file configuration. Only absolute paths are supported; relative paths will cause an error and prevent the server from start.
* `SCCACHE_CACHED_CONF`
* `SCCACHE_DIST_WORKER_NAME` stable distributed worker display name used by client statistics and telemetry. Workers default to their OS hostname. The scheduler propagates registered worker names with assignments. The `server` label on `sccache_dist_compiles_total` and the `sccache.worker` trace attribute use the display name; `sccache.worker_id` retains the authenticated peer ID on compile and stage spans for correlation.
* `SCCACHE_MIN_JOBS` minimum local compiler jobserver capacity, default `12`. Higher detected CPU counts are preserved; `0` disables the floor. Restart an existing daemon to change its capacity. The native Rust build frontend ignores caller job counts (including `-j` / `--jobs`) and submits ready actions up to the managed IPC admission budget; the daemon and workers own actual execution capacity. Source acquisition chooses its concurrency locally. An external build tool that does not use the native frontend still controls how many requests it submits.
* `SCCACHE_IDLE_TIMEOUT` how long the local daemon process waits for more client requests before exiting, in seconds. Set to `0` to run sccache permanently
* `SCCACHE_STARTUP_NOTIFY` specify a path to a socket which will be used for server completion notification
* `SCCACHE_NO_DAEMON` set to `1` to disable putting the server to the background
* `SCCACHE_CLIENT_SIDE` set to `1` to discover inputs in the client process and use the daemon as a gateway to the native scheduler (see [the architecture doc](Architecture.md)). This mode is forbidden on a shared multi-UID daemon. Managed shared hosts use server-owned credential-isolated execution; their private executor alone uses the cache broker.
* `SCCACHE_LOG_MILLIS` when set (to any value), enables millisecond precision timestamps in log output instead of the default second precision.
* `SCCACHE_ERROR_LOG` path to a file where sccache will log errors
* `SCCACHE_LOG` log level, accepting standard env_logger values, see [env_logger documentation](https://docs.rs/env_logger/latest/env_logger/#enabling-logging) for details
* `SCCACHE_NONCACHEABLE_LOG` explicitly opt in to a JSONL diagnostic file containing the raw arguments, working directory and rejection details for non-cacheable compiler invocations. Treat the file as sensitive; ordinary debug/trace logging does not dump these arguments or environment variables.

Request trace export requires the `trace-export` build feature (enabled in default and managed release builds), independently of the HTTP client.

When request trace export is configured, failed compile and declared command root spans include the reported exit code or signal and a bounded (4 KiB) excerpt of stderr; abandoned requests include the bounded abort reason. Caller-owned requests transmit this evidence only on their final observation, not on phase heartbeats. These diagnostics may include source excerpts or paths. Trace storage should have the same access controls as compiler logs. Successful compiler output and compiler stdout are not exported. The dashboard exposes the diagnostic only in request detail.

### Transparent compiler launchers

A wrapper that only executes a known compiler with the original arguments can be
declared explicitly in the daemon configuration. A compiler alias is an
administrator assertion about the wrapper's semantics, not a general shell
script parser. Use absolute executable paths and the BLAKE3 digest of the
wrapper file:

```toml
[compiler_aliases."/usr/local/libexec/compiler-wrap/cc"]
compiler = "/usr/bin/cc"
blake3 = "<64 hexadecimal digits from b3sum of the wrapper>"
```

The launcher is verified before compiler detection and cache key generation.
Editing the wrapper requires updating or removing its alias configuration.
Unlisted wrappers are not automatically unwrapped. Supported Linux script
compilers are packaged as exact native drivers, including their interpreter
chain, and retain their own execution identity and environment. They do not
inherit the cache identity of the compiler they invoke. Aliases cannot point
to other configured aliases.
