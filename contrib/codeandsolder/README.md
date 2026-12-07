# codeandsolder host wrappers

These are the source-of-truth copies of the machine-wide Cargo/sccache wrappers, release updater, and service provisioning templates used on the codeandsolder build nodes.

## Contract

- `cargo-wrapper` invokes the native Linux sccache launcher with `--cargo-final` and passes Cargo arguments unchanged. The launcher uses the unmodified upstream Cargo selected by rustup, and leases a unique temporary build directory via Cargo's standard `CARGO_BUILD_BUILD_DIR` workspace template. Final Cargo target-directory semantics remain unchanged. An explicit standard `CARGO_BUILD_BUILD_DIR` is respected instead of creating a per-command lease; the caller owns its lifetime and cleanup (for example, one multi-command CI transaction). Explicit command-line Cargo configuration also takes precedence. Use `sccache --cargo-all -- <Cargo arguments>` for normal persistent intermediate retention and project build-dir configuration. Neither explicit directory selection changes the mandatory remote compiler routing.
- The scratch lease is held across the Cargo process tree and reclaimed after exit or on a subsequent invocation after an interrupted build. Physical paths need not be deterministic: the distributed compiler maps the actual output tree to canonical paths. External Cargo subcommands inherit the standard build-dir configuration.
- Configure upstream Cargo's `build.jobs` (site default 16) and managed `rustc-wrapper` in Cargo configuration. The launcher does not alter Cargo's resolver, explicit job settings or inherited jobserver. Remove the fork-only `ephemeral-intermediates` setting when migrating hosts.
- `rustup-wrapper` routes `rustup run <toolchain> cargo ...` to the site Cargo launcher; non-Cargo commands remain ordinary rustup behavior.
- `sccache-client` is also the public `/usr/local/bin/sccache` router (install as a symlink). The root-owned plain key/value `/etc/sccache/wrapper.conf` selects managed TCP or Unix endpoints by EUID; explicit caller endpoints always take precedence. Automatically selected endpoints wait for service readiness for compilations, never administrative commands. Both entrypoints disable implicit daemon starts in the actual client. Compiler-wrapper mode only opts into canonical Rust when target-layout context is available (`SCCACHE_CANONICAL_TARGET_ROOT`, `CARGO_TARGET_DIR`, `CARGO_BUILD_BUILD_DIR`, or `OUT_DIR`). Direct rustc without Cargo target context remains ordinary sccache.
- Native Cargo dependencies use the actual build-script `OUT_DIR` and shared Cargo root discovery, not a guessed temporary-directory naming pattern. With canonical Cargo context and a supported Linux GCC/Clang compiler, sccache applies real compiler `-ffile-prefix-map` options to both preprocessing and local/distributed compilation. The per-package output root has stable identity independent of the temporary build directory or Cargo fingerprint. Generated map options do not leak their physical paths into the object-cache key: genuine preprocessor filename directives and compiler-visible paths are hashed with the corresponding canonical identity; source literals remain data.
- The native path policy always fully preprocesses the source before cache lookup, generating dependency files with the actual local paths on both hits and misses. It does not use the filename-sensitive direct preprocessor cache or directives-only worker reprocessing. Explicit compiler path mappings/compilation-directory overrides remain authoritative, and profiling/coverage and PCH generation retain their ordinary compiler semantics. Ordinary non-Cargo cache keys are unchanged.
- Canonical Rust inside sccache is fail-open: if the discovered cwd, output, source, extern, staticlib, or target-JSON path cannot be represented safely by the canonical map, that compilation uses ordinary sccache instead of failing the build.
- The core compiler owns assembler dependency discovery, including literal `.incbin`/`.include`; there is no separate public-router regexp-based compiler policy. Unresolvable assembly inputs use the core safe fallback.
- `sccache-cmake-launcher` avoids double wrapping strict launchers; explicit compiler aliases must be attested in the daemon configuration using the installed wrapper digest.
- Planned updates are deliberately disruptive. No compiler queue, retention group, host load or whole build lifetime is drained. The updater prepares and verifies the candidate, migrated configurations, assets, rollback snapshot and release receipt before changing the generation.
- The root-owned file `/etc/sccache/update-state/state` contains `ready GENERATION` or `updating GENERATION`. Every cutover publishes a fresh generation atomically on every build origin. Managed runtime and direct Cargo/native-build supervisors terminate their old attempt, remove its container if applicable, and wait for the ready generation. Standalone compiler wrappers retry failed invocations only when the planned or scheduler generation changed. Unrelated failures are propagated normally.
- Restart reuses materialized target outputs and persistent worker CAS results. Build-scoped ephemeral intermediates and unpublished actions are reconstructed. An arbitrary command executed within a managed build runtime can be replayed; do not use that runtime for non-repeatable interactive operations. Processes started before the supervisor was installed, or outside managed entrypoints, cannot be transparently replayed.
- The updater validates release capabilities, toolchain, ABI and checksums, requires the accepted rollout epoch, queues systemd stop before forcibly interrupting affected service cgroups, and replaces the binary and prepared configurations. It reopens admission immediately after readiness and durable receipt publication. Telemetry, dashboard HTTP verification and forced compilation smoke are post-commit diagnostics and cannot roll back a generation once unrelated work has resumed.
- Distributed replacement is a coordinated fleet transaction. Every origin prepares the same release before any interruption, even if its own binary is already current. All generation markers close before service replacement; activation proceeds concurrently and all participants commit before origins reopen concurrently. An unfinished transaction or incompatible protocol is an explicit recovery/migration condition, never a reason to drain active builds.
- The scheduler's optional quiescence endpoint is diagnostic/manual maintenance infrastructure, not an update prerequisite. The updater never waits for it.
- The scheduler configuration no longer accepts `job_slack`; worker configuration no longer accepts `builder`. Install the matching updater on every applicable fleet host before deploying releases advertising `scheduler-config-v2` or `worker-config-v2`. It validates both configurations using the candidate's migration commands before stopping services, retains the original files and metadata, and atomically installs or rolls back each configuration together with the binary. These schema-only migrations do not require a rollout/CAS epoch bump. They reserialize the TOML or JSON document without changing unrelated values and refuse non-native legacy worker builders.
- Peer logging uses the existing stderr/journal logger, with an explicit optional `--log-filter FILTER` argument. The ineffective `--syslog` flag is removed. Before installing a candidate advertising `peer-log-filter-v1`, remove `--syslog info` from managed peer ExecStart arguments and reload the unit definitions. This can be done without restarting the old process; it never successfully installed a second logger. The updater refuses obsolete arguments before stopping services.
- Canonical bundles also carry a `rollout_epoch`. The updater requires it to match `SCCACHE_AUTOUPDATE_EXPECTED_ROLLOUT_EPOCH` (default `2`) before touching live binaries. Increment the release epoch for any change that needs coordinated host-side migration; old hosts then refuse the release until the migration is performed and their expected epoch is advanced. The separate `cache_epoch` records the persistent storage/identity generation and changes only for incompatible stored data; wire-only upgrades preserve the CAS and result catalog.

## Fleet release promotion

Ordinary commits to `main` and pull requests are tested but **never published
as fleet releases**. After the routine CI, Strict Rust and duplicate-code push checks pass for
current `main`, explicitly run:

```sh
gh workflow run publish-ci-client.yml \
  --repo codeandsolder/sccache-deduplicated \
  --ref main -f ref=main
```

The workflow rechecks every required push gate on the exact selected commit
in main's history, builds the optimized test archive and final LTO peer and
dashboard bundle from one shared compilation directory, then executes the
archived tests with the production dashboard assets on the test runner.
After both pass, publication creates an immutable
`sccache-ci-<full source SHA>` GitHub Release. Explicitly selecting a previously
verified main ancestor is supported; if main advances during packaging, the
artifact is still published as an explicit-tag-only prerelease rather than
discarded. Only current main receives automatic release promotion. Only the
publication jobs are serialized, with all pending candidates queued; tests
and builds can proceed independently. Older candidates cannot supersede a
newer publication.
The existing updater excludes prereleases and refuses non-forward updates;
an operator can select a verified historical bundle by its exact tag subject
to the same protocol, rollout epoch, ABI, health and host-native bundle checks.
Ordinary `v*` source tags do not promote fleet releases.

## Acer installation

The live paths are:

```text
/usr/local/bin/cargo
/usr/local/bin/rustup
/usr/local/libexec/sccache-client
/usr/local/bin/sccache -> ../libexec/sccache-client
/usr/local/libexec/sccache-cmake-launcher
/etc/sccache/wrapper.conf
/usr/local/libexec/sccache-release-update
```

Install atomically as root after validating these repository copies. Install the tracked `wrapper.conf` as the host-specific configuration (change endpoint/service settings explicitly on TCP-only hosts). Do not install the new wrapper until the matching binary supports no-autostart. Keep the prior live files as timestamped backups; binary rollouts are handled by the tracked `sccache-release-update`.

## Generation-aware update provisioning

Configure `scheduler_recovery_state = "/run/sccache-shared/scheduler-state"`
in the submission daemon's native distribution configuration. The directory
must be writable by that daemon and readable by build origins. The daemon
writes the file; do not bootstrap it manually. Both the router and runtime
supervisor default to this path (router `scheduler_state=` and runtime
`--scheduler-state` override it). Install the matching configuration and
binary together before enabling the wrappers. Scheduler replacement invalidates
old build leases and cancels orphaned worker reservations, not committed CAS
results. Temporary connectivity loss does not change the incarnation.

Before enabling the new updater, provision the root-owned directory
`/etc/sccache/update-state` (0755) and a regular root-owned state file (0644)
containing `ready bootstrap` if no generation state exists. Never overwrite
an existing updating state to force recovery. Install the matching
`sccache-resume` as `/usr/local/libexec/sccache-resume` before installing the
reviewed `sccache-client` router and `runtime/run` launcher. Install the
router at both managed entrypoints, the runtime launcher as
`/usr/local/bin/sccache-runtime`, `fleet/update` as
`/usr/local/libexec/sccache-fleet-update`, and the matching
`sccache-release-update` and `host-native-metadata` beside it. Preserve
host-specific endpoint settings; the wrapper configuration accepts
`rustup=/absolute/path/to/rustup` for the host toolchain selector.
The immutable container bind-mounts the generation **directory**, not the
state file or its old inode.

Each participant needs a root-owned regular
`/etc/sccache/release-update.conf` (0600 or 0644). Values are literal,
not shell syntax. Populate the current authorized host settings, for example:

```text
EXPECTED_ROLLOUT_EPOCH=18
EXPECTED_RUST_TOOLCHAIN=nightly-2026-11-26
NATIVE_BUNDLE_ROOT=/var/lib/sccache-native-bundles
LIVE=/usr/local/libexec/sccache-bin/sccache
CLIENT_UDS=/run/sccache-shared/sccache.sock
CLIENT_PORT=
SMOKE_RUSTC=/absolute/path/to/qualified/rustc
VERIFY_DIST_SMOKE=1
```

This example is not a permanent epoch/toolchain prescription. Use the
actual qualified release and the host's supported compiler. The file
overrides existing service environment defaults and is read identically by
the local and remote participant.

On the designated controller only, install a root-owned inventory
`/etc/sccache/fleet-update.conf` with exactly one scheduler and every build
origin, one `scheduler HOST` or `origin HOST` per line. Use `local` for
the controller itself, or root SSH aliases with noninteractive
authentication. The existing update service then invokes the coordinator;
do not enable independent release timers on the remaining nodes. Review
and install the tooling on **all** origins before the first transaction.
The initial installation cannot retroactively supervise builds already
running under the old launcher.

## Service provisioning

Install the release updater service and timer from this directory under
`/etc/systemd/system/`. Use systemd drop-ins for host-specific settings such
as managed endpoints; keep the service and timer templates shared.

## Shared multi-UID daemon (Linux)

The opt-in shared daemon serves normal compiler requests from multiple local
UIDs using one cache and one distributed-client connection authority. The
public client never executes the compiler: the daemon launches a private
executor, reproduces the caller's mount view, root, supplementary groups and
umask, and drops to the kernel-authenticated caller credentials before
compiler detection, preprocessing, local compilation or materialization.
The executor uses a private IPC channel for cache and scheduler operations.
The creation mask is part of both legacy and native Linux cache identity,
and is carried to isolated remote execution. Cache hits do not reuse
outputs captured with a different creation mask.

The server requires Linux 6.5+ (SO_PEERPIDFD), a root-owned non-setuid binary,
a pathname Unix socket under canonical root-owned non-writable directories,
and a service with the namespace/credential/ptrace capabilities required
for its authorized users. Initial support is restricted to the daemon's user
namespace; a separate mount namespace is supported. Remapped user namespaces
fail closed. Native actions execute exclusively on scheduler-assigned workers.

Example service configuration (replace both numbers with the actual local
authorized UID and socket-access group):

```toml
[shared_daemon]
socket_gid = 1000
allowed_uids = [1000]
# Optional: bound outstanding executors separately from local compiler jobs.
# Defaults to six times the local jobserver capacity.
# max_executors = 72
# Independent limit for local input discovery and planning.
# Defaults to the local jobserver capacity; remote waits do not occupy it.
# max_preparations = 12
```

Run the managed server as root with a root-owned runtime directory such as
`/run/sccache-shared` (mode 0755), and its existing cache/distribution
configuration and service startup policy. The socket is created root:group
with mode 0660. Root is implicitly authorized; other users must pass both
filesystem access and the explicit UID allowlist. Only root can reset
statistics, cancel arbitrary jobs, enumerate active compile details or shut
down the daemon. Neither root nor ordinary public clients can use the raw
cache broker or caller-owned compilation mode.

Configure both routes in the host-specific wrapper configuration:

```ini
user_endpoint=unix:/run/sccache-shared/sccache.sock
root_endpoint=unix:/run/sccache-shared/sccache.sock
user_service=sccache-local.service
root_service=sccache-local.service
readiness_seconds=300
```

Retain verified compiler aliases for installed strict compiler launchers;
they are resolved within the requester's filesystem and apply to uncached
fallback too. The old per-root service must be stopped/disabled as part of
the coordinated migration; do not start another persistent daemon. Verify
cross-UID cache reuse, ownership, local fallback and distributed execution
before removing its previous configuration or restoring automatic updates.
The isolated root regression in `tests/native_dist.rs` is for disposable CI
only, not for starting test daemons in the managed fleet.

## Immutable build runtime

For common compiler/runtime identities across Linux hosts, use the
[digest-pinned resident build image](runtime/README.md). Each build session
uses the existing managed daemon through its authenticated namespace
interface; no additional cache or resident service is started.

## Host-native release policy

The portable GitHub release is the source-revision and protocol authority.
Run the checked-out revision's build-host-native as the normal managed
build user, with the existing sccache wrappers (never as an unmanaged
root Cargo invocation). This stages both binaries with native Rust and
C/C++ code generation, the machine/CPU fingerprint and checksums. On the
scheduler host invoke `build-host-native ABSENT_OUTPUT_DIRECTORY --scheduler-dashboard`
instead: that builds the dashboard-enabled scheduler/worker binary and matching
WASM/JS/CSS package with the exact publisher toolchain. Ordinary worker bundles
do not build UI dependencies.

After verifying the build, an administrator copies its four regular files
(sccache, build.txt, SHA256SUMS), and the complete `pkg/` directory
for a scheduler bundle, into a root-owned,
non-group/world-writable directory /var/lib/sccache-native-bundles/<full source SHA>.
Install host-native-metadata beside the managed sccache-release-update.
Set SCCACHE_AUTOUPDATE_NATIVE_BUNDLE_ROOT=/var/lib/sccache-native-bundles
in the updater service environment, and coordinate the protocol epoch separately.
The updater waits for a matching native build rather than reverting to
the portable binary. It checks the local checksum manifest, source SHA,
protocol, toolchain, feature set, capabilities and machine/CPU identity
against the published release before using its immediate restart/rollback logic.
The scheduler bundle must be readable by the scheduler service account; all
files and directories must be root-owned and non-group/world-writable.
On the managed fleet, `[dashboard]` uses loopback port 10604 and
`/var/lib/sccache-dashboard/current`. The fleet metrics source is
`https://liberta.onhir.eu`, with ingress metrics scoped to
`sccache.onhir.eu`; both are part of the managed scheduler configuration.
Activation and automatic update verify
the role-specific feature set and complete asset manifest, including the
generation identity embedded in the candidate executable and optimized WASM,
before stopping the scheduler. They select that immutable generation atomically
alongside the executable and verify HTTP/cluster readiness by comparing all
three entry assets at generation-specific URLs. Rollback restores the old asset
symlink and binary and checks service reachability.
A configured dashboard never falls back to an ordinary portable worker bundle.
Keep the old selected generation until rollback is no longer needed.
Build provisioning is separate from the root updater: no automatic root
compilation and no extra cache daemons.


## Protocol 3 → 5 / epoch 4 → 6 cutover

This is a coordinated migration, not an ordinary release update. Keep automatic
updates held throughout preparation, and finish the runtime and browser gates
on the exact release revision before changing services.

### Prepare without interrupting the fleet

1. Publish the validated `main` revision using the release workflow above.
   Record the full SHA, immutable release tag, published `build.txt` and release
   publication timestamp. Check that the revision declares protocol 5 and epoch
   6. Build that exact clean revision locally on each host using the managed
   daemon. Use `--scheduler-dashboard` on Asus and the ordinary native bundle
   elsewhere. Install the resulting files into the trusted SHA directory as
   described in the host-native policy. Do not overwrite a previous generation.
2. On Asus, create the private scheduler directory as root, and initialize the
   identity using the newly staged scheduler binary, as the service account:

   ```sh
   sudo install -d -o sccache-scheduler -g sccache-scheduler -m 0700 /var/lib/sccache-cluster/scheduler
   sudo -u sccache-scheduler /var/lib/sccache-native-bundles/RELEASE_SHA/sccache --peer cluster-init --directory /var/lib/sccache-cluster/scheduler
   ```

   Replace `RELEASE_SHA` with the exact full revision. Save the printed peer ID
   and distribute only `ca.pem` via an independently authenticated provisioning
   channel. If worker enrollment uses JWTs, provision the worker keys and new
   key-bound JWTs first; old address-bound tokens cannot authenticate new peer
   IDs. Preserve and back up the CA key, scheduler key and enrollment registry
   together. Do not reset established identities.
3. Verify the active worker/client bootstrap auth policy and Tailscale endpoint
   reachability. The existing control listener remains on the configured address;
   the native data and worker listeners can advertise authenticated LAN routes.
   Never broaden access to the enrollment endpoint when using an insecure
   bootstrap policy. Check cache capacity, native filesystem support, kernel
   shared-daemon support and the actual host service accounts.
4. From the release checkout, run `sudo contrib/codeandsolder/fleet/prepare-host
   ROLE CA_PEM SCHEDULER_ID` on each host (`acer`, `asus`, `cold-storage`, `wsl`).
   Preparation produces a private stage and records checksums of the original
   configurations without replacing the live files. Install the authenticated
   release metadata as `published-build.txt` and its publication timestamp as
   `published-at.txt` in `/var/lib/sccache-managed-rollout/epoch6-20261125`.
   Never use locally generated metadata as the published release authority.

### Activate using fleet-wide barriers

Run each phase on **every participating host** before advancing to the next
phase. The following is the command for one host, with the phase and full SHA
substituted; do not run a whole loop on a single host independently.

```sh
sudo /var/lib/sccache-managed-rollout/epoch6-20261125/activate-host PHASE RELEASE_SHA
```

| Phase | Fleet-wide acceptance before advancing |
| --- | --- |
| `verify` | All staged checksums, installed protocol and native bundles match. |
| `snapshot` | Rollback files captured; automatic updaters and Asus watchdog quiesced. |
| `stop-clients` | All ordinary compiler entrypoints gated and client services stopped. |
| `stop-dist` | Old workers, scheduler and loopback proxy stopped. |
| `install` | Unified executable, identity configuration, shared daemon and dashboard assets installed everywhere. |
| `start-scheduler` | Asus native mTLS status and exact served WASM verified. Other hosts no-op. |
| `start-worker` | Previously active workers running matching binaries. Cold-storage's intentionally disabled worker stays stopped. |
| `provision-rust` | Host toolchain catalogs synchronized over authenticated native CAS. |
| `start-clients` | Root-owned shared service and socket readiness verified. |
| `smoke` | Real native remote C compile, cross-UID cache hit, output identity and fresh metrics verified. |
| `commit` | Active executable hashes, selected dashboard and release metadata recorded. |
| `open-clients` | Only after **all** hosts have committed; reopen ordinary compilation while retaining the automatic updater guard. |
| `resume-updates` | Only after fleet acceptance below succeeds; restore timers and remove the updater guard. |

Before releasing the hold, check scheduler workers and capabilities, real
Rust/Clippy/C/C++ builds and BoringSSL/container workloads through the shared
daemon, direct and scheduler fallback result delivery, and the dashboard via
its loopback endpoint (SSH forwarding if accessing remotely). Confirm direct
route measurements rather than assuming advertised addresses are usable.
After the coordinated change, measure throughput, cache reuse, transfer bytes
and failure recovery under actual load.

The epoch-6 commit publishes the complete installed release receipt atomically
as `/var/lib/sccache-autoupdate/release.json` (schema 2). The receipt contains
one executable digest, protocol, source revision, release metadata and the
complete checksum manifest. Use this single record for operational checks
(e.g. `jq -r .source_sha /var/lib/sccache-autoupdate/release.json`).
The old flat metadata is removed only during the coordinated commit; the
pre-cutover snapshot retains it for protocol-3 rollback. Subsequent
same-protocol updates save the previous receipt with the executable backups
and restore it if any part of activation fails.

### Rollback

If any activation or smoke phase fails, stop advancing. For hosts that have
successfully captured their rollback snapshots, run the following phases with
the same fleet-wide barriers: `rollback-stop`, `rollback-restore`,
`rollback-start-scheduler`, `rollback-start-worker`, `rollback-start-clients`.
Restore all old binaries and configurations before starting any old transport.
The previous dashboard link, updater state and Asus watchdog are restored from
the snapshots. Verify the original protocol, endpoints and active executable
hashes. Keep new CA/key/registry state private for a subsequent attempt; do not
remove it as a side effect of rolling back the executable. Preserve snapshots
and both native bundle generations until acceptance is complete.

## Full native-cache acceptance

`test-native-cache-reuse` is an operator regression test for the actual native
stage of `boring-sys`. Supply the patched BoringSSL source tree copied by the
build script, an existing dedicated scratch workspace, the expected number of
compiled objects, and the real CMake compiler/launcher/flags options. Export the
original Cargo manifest/target environment (`CARGO_MANIFEST_DIR`,
`SCCACHE_CANONICAL_TARGET_ROOT`, and where used `CARGO_HOME`, `CARGO_TARGET_DIR`,
`TARGET`). Use the production compiler wrappers; the existing managed daemon
must be available over its Unix socket. Example for the x86-64 BoringSSL 5.5.0
workload (407 objects; flags should match the real build):

```sh
flags=' -ffunction-sections -fdata-sections -fPIC -m64 -march=x86-64 -w'
contrib/codeandsolder/test-native-cache-reuse "$copied_boringssl" "$scratch" 407 \
  -DCMAKE_BUILD_TYPE=Debug -DCMAKE_EXPORT_COMPILE_COMMANDS=ON \
  -DCMAKE_C_COMPILER=/usr/local/libexec/sccache-strict-wrappers/cc \
  -DCMAKE_CXX_COMPILER=/usr/local/libexec/sccache-strict-wrappers/c++ \
  -DCMAKE_ASM_COMPILER=/usr/local/libexec/sccache-strict-wrappers/cc \
  -DCMAKE_C_COMPILER_LAUNCHER=/usr/local/libexec/sccache-cmake-launcher \
  -DCMAKE_CXX_COMPILER_LAUNCHER=/usr/local/libexec/sccache-cmake-launcher \
  -DCMAKE_C_FLAGS="$flags" -DCMAKE_CXX_FLAGS="$flags" -DCMAKE_ASM_FLAGS="$flags"
```

The harness creates two independent Cargo build-unit roots, compiles every
object in the real CMake crypto/fipsmodule/ssl targets, and records each
managed-cache lookup separately using the client-side IPC protocol and `strace`.
The first build may hit or miss; the second must hit every object with exactly
the same key. It verifies byte-identical objects/archives and actual dependency
paths, then forces a fresh compile in normal managed mode and compares all
artifacts. A real source mutation must produce a new key and symbol.
The lookup parser deliberately fails on unexpected protocol frames. This needs
Linux, GNU Make, CMake, strace, ripgrep, awk, sha256sum and nm. No daemon or
additional cache directory is started, and shared hit counters are not reset.
The full forced-recache stage consumes production compilation capacity; run it
when doing acceptance, not periodically. The harness removes its own copied
source/build trees and keeps the compact lookup and SHA-256 manifests and logs
in its unique scratch directory.

## Unified peer deployment

The client, worker, scheduler and native administration commands now use one
executable. The release contains `sccache-linux-x86_64-v2`; a dashboard host
uses the dashboard-enabled build of that same executable, not an additional
worker binary. The native bundle has one `sccache` file and one binary digest.

An installed split-binary fleet must undergo a coordinated migration before
using this release updater. The updater intentionally rejects schema-1
receipts and legacy split-binary releases. The older epoch-6 staging
instructions above describe a historical protocol-3 migration, not a
migration from the current deployed fleet.

For the current migration, stage and verify each host-native bundle, snapshot
the installed binaries, receipt, updater, systemd overrides, worker and
scheduler configurations and dashboard link, then stop admission and
automatic updates across all hosts. Stop clients before workers and scheduler.
Install the unified executable at
`/usr/local/libexec/sccache-bin/sccache`, switch service commands to:

- Worker: `/usr/local/libexec/sccache-bin/sccache --peer server --config /etc/sccache-dist/server.conf`
- Scheduler: `/usr/local/libexec/sccache-bin/sccache --peer scheduler --config /etc/sccache-dist/scheduler.conf`

Replace the worker's old executable existence check as well. Preserve its
other prerequisite checks, credentials, service user, limits and scheduling
policy. Remove the retired executable only after stopping its consumers.
Select the verified dashboard asset generation on the scheduler.
Apply any separately required configuration or protocol migration before
starting the new services. Start scheduler, workers and clients in that order.
Verify the actual running executable digest for every active managed service
and a real native compile followed by a cache hit before committing a schema-2
receipt with `host-native-metadata state-publish STATE BUNDLE TAG PUBLISHED_AT BINARY_HASH`.
Do not convert a receipt in place as a substitute for this migration.

The wire protocol and release epoch are not changed solely for CLI packaging.
This does not require purging existing CAS data. On failure, restore all
snapshotted binaries, configurations, unit overrides, dashboard link and
receipt across the fleet before reopening admission.
