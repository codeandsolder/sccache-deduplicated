# codeandsolder host wrappers

These are the source-of-truth copies of the machine-wide Cargo/sccache wrappers, release updater, and service provisioning templates used on the codeandsolder build nodes.

## Contract

- `cargo-wrapper` routes ordinary Rust commands to the native Rust frontend. The outer invocation selects the immutable runtime using the resolved native dependency graph and transfers its resolution snapshot to the primary build. A nested invocation goes directly to `--native-rust`: the same planner checks the active dependency requirements against the provisioned runtime, without a separate Cargo unit-graph query. Toolchain selection belongs to the native frontend, not the shell wrapper. Explicit destination export uses native publication records and preserves the exact retained executable and generated-output paths.
- Native builds own their intermediate leases and release them when the build and its descendants exit. Their final outputs are published to the native target directory. Cargo-specific build-directory settings and Cargo jobserver configuration are not the native build scheduling interface.
- `rustup-wrapper` routes both `rustup run <toolchain> cargo ...` and `rustup run --install <toolchain> cargo ...` to the native Rust frontend. The frontend acquires the selected toolchain through CAS; there is no stock Cargo bypass or separate Rustup installation. Non-Cargo commands remain ordinary Rustup behavior.
- `sccache-client` is also the public `/usr/local/bin/sccache` router (install as a symlink). The root-owned plain key/value `/etc/sccache/wrapper.conf` selects managed TCP or Unix endpoints by EUID; explicit caller endpoints always take precedence. Automatically selected endpoints wait for service readiness for compilations, never administrative commands. Both entrypoints disable implicit daemon starts in the actual client. Compiler-wrapper mode only opts into canonical Rust when target-layout context is available (`SCCACHE_CANONICAL_TARGET_ROOT`, `CARGO_TARGET_DIR`, `CARGO_BUILD_BUILD_DIR`, or `OUT_DIR`). Direct rustc without Cargo target context remains ordinary sccache.
- Native Cargo dependencies use the actual build-script `OUT_DIR` and shared Cargo root discovery, not a guessed temporary-directory naming pattern. With canonical Cargo context and a supported Linux GCC/Clang compiler, sccache applies real compiler `-ffile-prefix-map` options to both preprocessing and native worker compilation. The per-package output root has stable identity independent of the temporary build directory or Cargo fingerprint. Generated map options do not leak their physical paths into the object-cache key: genuine preprocessor filename directives and compiler-visible paths are hashed with the corresponding canonical identity; source literals remain data.
- The native path policy always fully preprocesses the source before cache lookup, generating dependency files with the actual local paths on both hits and misses. It does not use the filename-sensitive direct preprocessor cache or directives-only worker reprocessing. Explicit compiler path mappings/compilation-directory overrides remain authoritative, and profiling/coverage and PCH generation retain their ordinary compiler semantics. Ordinary non-Cargo cache keys are unchanged.
- Canonical Rust uses the physical native path layout when the discovered cwd, output, source, extern, staticlib, or target-JSON path cannot safely be represented by the canonical map. Both layouts use native worker execution and verified cache identity.
- The core compiler owns assembler dependency discovery, including literal `.incbin`/`.include`; there is no separate public-router regexp-based compiler policy. Unresolvable assembly inputs reject the native plan rather than silently dropping dependencies.
- `sccache-cmake-launcher` avoids double wrapping strict launchers; explicit compiler aliases must be attested in the daemon configuration using the installed wrapper digest.
- Planned updates are deliberately disruptive. No compiler queue, retention group, host load or whole build lifetime is drained. The updater prepares and verifies the candidate, migrated configurations, assets, rollback snapshot and release receipt before changing the generation.
- The root-owned file `/etc/sccache/update-state/state` contains `ready GENERATION` or `updating GENERATION`. Every cutover publishes a fresh generation atomically on every build origin. Managed runtime and direct Cargo/native-build supervisors terminate their old attempt, remove its container if applicable, and wait for the ready generation. Standalone compiler wrappers retry failed invocations only when the planned or scheduler generation changed. Unrelated failures are propagated normally.
- Restart reuses materialized target outputs and persistent worker CAS results. Build-scoped ephemeral intermediates and unpublished actions are reconstructed. An arbitrary command executed within a managed build runtime can be replayed; do not use that runtime for non-repeatable interactive operations. Processes started before the supervisor was installed, or outside managed entrypoints, cannot be transparently replayed.
- The updater validates release capabilities, toolchain, ABI and checksums, requires the accepted rollout epoch, queues systemd stop before forcibly interrupting affected service cgroups, and replaces the binary and prepared configurations. It reopens admission immediately after readiness and durable receipt publication. Telemetry, dashboard HTTP verification and forced compilation smoke are post-commit diagnostics and cannot roll back a generation once unrelated work has resumed.
- Distributed replacement is a coordinated fleet transaction. Every origin prepares the same release before any interruption, even if its own binary is already current. All generation markers close before service replacement; activation proceeds concurrently and all participants commit before origins reopen concurrently. An unfinished transaction is recovered from its durable decision, never by draining active builds. Incompatible wire protocols require an explicit fleet transition (below).
- The scheduler's optional quiescence endpoint is diagnostic/manual maintenance infrastructure, not an update prerequisite. The updater never waits for it.
- The scheduler configuration no longer accepts `job_slack`; worker configuration no longer accepts `builder`. Install the matching updater on every applicable fleet host before deploying releases advertising `scheduler-config-v3` or `worker-config-v2`. It validates both configurations using the candidate's migration commands before stopping services, retains the original files and metadata, and atomically installs or rolls back each configuration together with the binary. These schema-only migrations do not require a rollout/CAS epoch bump. They reserialize the TOML or JSON document without changing unrelated values and refuse non-native legacy worker builders.
- Peer logging uses the existing stderr/journal logger, with an explicit optional `--log-filter FILTER` argument. The ineffective `--syslog` flag is removed. Before installing a candidate advertising `peer-log-filter-v1`, remove `--syslog info` from managed peer ExecStart arguments and reload the unit definitions. This can be done without restarting the old process; it never successfully installed a second logger. The updater refuses obsolete arguments before stopping services.
- Canonical bundles declare independent wire and persistent cache identities and the immutable set of migration requirements from the source revision. They do not carry a deployment generation. The updater derives `rollout_epoch` from the exact installed receipt: ordinary updates retain it, and one coordinated migration advances it once for all pending requirements. `EXPECTED_ROLLOUT_EPOCH` is used only for initial enrollment, not for updates. The independent `cache_epoch` changes only for incompatible stored data; wire-only upgrades preserve the CAS and result catalog.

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
in main's history. Three independent jobs compile the optimized test archive,
link the native ELF and build the browser assets. Packaging verifies and
attaches the assets to the native ELF without relinking. Core tests run as
soon as their archive is ready; final dashboard and executable tests require
the assembled binary.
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

Install atomically as root after validating these repository copies. The fix workspace aliases select the corresponding router mode; the managed runtime binds the installed router under both names directly. Install the tracked `wrapper.conf` as the host-specific configuration (change endpoint/service settings explicitly on TCP-only hosts). Do not install the new wrapper until the matching binary supports no-autostart. Keep the prior live files as timestamped backups; binary rollouts are handled by the tracked `sccache-release-update`.

### Same-wire runtime launcher updates

A portable release with `runtime_launcher_sha256` binds the managed runtime
script to its exact qualified source. If an existing image-enabled host needs
new runtime bytes, the coordinated exact-tag updater requires a root-approved
stage before READY. Use the protected generation directory, manifest and
ownership rules below, with exactly one record, `runtime OLD_SHA256 NEW_SHA256`,
and only the reviewed `runtime` payload. The updater verifies both the installed
preimage and the published candidate digest and switches the script under the
same admission fence and rollback snapshot as the ELF. Do not stage a runtime
on an origin without a configured image. No OCI selector, broker, Cargo router,
role, migration ledger or epoch changes; do not pass transition flags. This
path requires an installed participant updater supporting the field, and does
not admit independently installed, offline-approved or same-binary repairs.
Post-commit workload failures require an explicit recovery decision.

### Matched launchers in a wire transition

The fleet updater can fence the reviewed managed launchers together with the
binary, retaining the original bytes and permissions in its ordinary transaction
snapshot. On each participating host an operator can provision a root-owned
0700 directory under the updater’s state directory, `launcher-generations/<exact source SHA>`.
Its root-owned 0600 `manifest` has one record per existing placement:
`COMPONENT OLD_SHA256 NEW_SHA256`. Files named for the components are root-owned
0600 candidate bytes verified from that release's immutable Git tree. Components
are `cargo`, `client`, `sccache` (omit when it already links to `client`),
`runtime`, `profile`, and `rustup` only if already provisioned. On an existing Cargo runtime host, include the
`image` entry for `/etc/sccache/runtime-image`, its installed profile `broker`
and profile Dockerfile `recipe`; a digest may remain unchanged. The participant
checks both images are resident, without building or pulling. Qualify the exact
candidate image first, including its managed acceptance;
never provision a new runtime role or remove the previous image during cutover.
No file names from the manifest are executed or used as paths.

A stage is admitted only by an exact-tag coordinated wire transition. Preparation
checks the entire set before READY. The unchanged old set stays live until the
fleet has stopped. Activation and recovery pair the reviewed files with the binary
before services reopen; an unexpected live edit blocks recovery rather than
overwriting it. Host-specific endpoint and service configuration stays untouched.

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
host-specific endpoint settings. For combined-node conversion, also install
`fleet/activate-node` and `fleet/node-storage-ownership` in
`/usr/local/libexec/fleet/`, and `native-action-report.awk` in
`/usr/local/libexec/`. These helpers must match the reviewed updater.
The wrapper configuration accepts
Rust compiler names select the project’s managed release directly.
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
the local and remote participant. On selected dual-role hosts,
`NODE_TRACE_SOURCE=submission` or `NODE_TRACE_SOURCE=worker` requests
same-release topology conversion on the next coordinated transaction after
the qualified binary is installed everywhere. `NODE_COMPILER_CGROUP=cpu-io`
(default) uses both delegated controllers; set `cpu` for hosts without an
effective I/O weight policy. Omit NODE_TRACE_SOURCE on submission-only
hosts. See [combined node activation](../../docs/Releasing.md#combined-node-activation).

On the designated controller only, install a root-owned inventory
`/etc/sccache/fleet-update.conf` with exactly one scheduler and every build
origin, one `scheduler HOST` or `origin HOST` per line. For NAT-isolated origins, see the [restricted outbound SSH transport](fleet-transport/README.md). Use `local` for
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
worker execution too. The old per-root service must be stopped/disabled as part of
the coordinated migration; do not start another persistent daemon. Verify
cross-UID cache reuse, ownership, rejection of local execution and distributed execution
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
Run the exact checked-out revision's `build-host-native ABSENT_OUTPUT_DIRECTORY`
as the normal managed build user. Native Rust/C/C++ compilation and the browser
build run independently through the existing managed compiler cache. The
packager then attaches the verified dashboard resources to the same executable
used by all roles. The output contains three regular files: `sccache`,
`build.txt`, and `SHA256SUMS`.

An administrator installs the verified bundle under the root-owned,
non-group/world-writable directory
`/var/lib/sccache-native-bundles/<full source SHA>`. Install
`host-native-metadata` beside `sccache-release-update` and set
`SCCACHE_AUTOUPDATE_NATIVE_BUNDLE_ROOT=/var/lib/sccache-native-bundles` in
its service environment. The updater verifies all checksums, CPU identity,
source, protocol, toolchain, features, capabilities and embedded generation
against the published metadata before activation. It never silently falls
back to the portable binary when native bundles are configured.

The scheduler uses loopback port 10604, with the fleet metrics source
`https://liberta.onhir.eu` scoped to `sccache.onhir.eu`. Its assets come
from its executing ELF. The generation manifest is validated before service
interruption and HTTP readiness checks compare all served resource digests.
Rollback restores the executable and configuration as one generation.

## Explicit offline fleet deployment

An operator may stage an exact locally built portable bundle in the
root-owned release cache directory for its full source tag. This is not a
GitHub publication: build.txt must identify the local qualification as
`qualification=operator-authorized-offline`. Verify source ancestry against
each installed predecessor, the binary's embedded revision and dashboard
generation, the supported native ABI, and both bundle checksums first.
Create root-owned, non-group/world-writable `offline-approval.json` in the
same protected directory:

```json
{"schema":1,"source_sha":"FULL_CANDIDATE_SHA","previous_source_sha":"FULL_INSTALLED_SHA","manifest_sha256":"SHA256_OF_SHA256SUMS","approved_at":"YYYY-MM-DDTHH:MM:SSZ"}
```

The cache directory contains exactly the normal three release assets and
the explicit local approval (the updater may create its normal symlink
and checksum helper). Check each host with
`sccache-release-update --check-offline sccache-ci-FULL_CANDIDATE_SHA`.
Only an explicitly selected exact tag can use the offline approval; automatic
discovery still uses GitHub. The approval is tied to the installed receipt
and actual live binary hash. No release discovery, download, or ancestry API
call is made for an approved local bundle. The local approval timestamp is
the local publication time in the installed receipt, and the build metadata
distinguishes it from a qualified public release. The standard fleet
transaction still enforces the protocol transition and rollback barriers.

## Coordinated compatibility transition

For an incompatible wire or host-only release, add an immutable migration
declaration under [migrations](migrations/README), and independently advance
the relevant wire identity. The source manifest contains the sorted set of
all requirements, not a rollout counter. The existing wire transaction
continues to reject persistent-cache changes until a separate coordinated
storage migration is available.

Provision the matching updater, metadata helper, coordinator and forced
SSH command together on every origin while no fleet transaction is active.
Do not edit installed receipts or preconfigure a candidate rollout epoch.
Verify the inventory contains the scheduler and every managed origin.
From the controller, select the exact qualified tag and installed/candidate
wire versions (equal versions are valid for a host-only migration):

```sh
/usr/local/libexec/sccache-fleet-update /etc/sccache/fleet-update.conf \
    --tag sccache-ci-RELEASE_SHA --protocol-transition 17:18
```

The updater validates the installed executable digest, existing migration
requirements and unchanged cache identity before preparing any service
mutation. Each participant proposes the same old generation and its next
generation, plus the old and new complete compatibility contracts. The
coordinator requires agreement before CLOSE, records the transition in its
durable journal, and retains the committed migration receipt under
`STATE_DIR/migrations/TRANSACTION.json`. All accumulated requirements
consume exactly one generation. A rollback restores the original receipt
byte-for-byte, including its generation; it consumes no new epoch.

All participants must match the specified installed wire version, old compatibility contract, and the same candidate. The coordinator closes every origin before requesting STOP. Each
participant persists a transaction-specific systemd condition fence, stops
all managed compiler/peer services and activation sockets, and acknowledges
STOPPED. No new-generation service is started until every participant has
acknowledged. The scheduler host activates first; remaining hosts activate
only after its readiness acknowledgement. The fence survives reboot while
that host remains stopped. Each host removes its fence marker only after
installing the accepted executable and configuration. Commit and gate opening
remain separate durable rounds. When crossing the split-to-node enrollment
boundary (wire 22), the updater additionally snapshots the scheduler registry
and node/worker leaves after STOP, converts the registry offline, preserves
its ownership, and retires the old leaves while keeping the existing keys.
These identity snapshots are part of durable abort recovery, not an
independent operator migration.

For an interrupted/failed transition, the coordinator decides abort durably,
requests a reverse stop barrier across all participants, and only then
restores the original scheduler followed by the other original peers. A
failed reverse barrier leaves admission closed. Rerun the same coordinator
against its journal to recover; do not independently remove fences, rewrite
receipts, or restart incompatible peers. The coordinator cleans up its own
systemd condition overrides before reopening. The expected epoch remains the
operator-approved target, so retry the same transition or explicitly restore
the previous expected epoch if the migration is abandoned. Cache-epoch changes
are intentionally refused and require a separately qualified storage migration.
Once the new release is committed everywhere, run a normal same-release
combined-node activation without `--protocol-transition`.

### Coordinated cache format changes

A cache-format advance requires both the exact wire and cache approvals:

```sh
sccache-fleet-update /etc/sccache/fleet-update.conf \
    --tag sccache-ci-RELEASE_SHA --protocol-transition 21:26 --cache-transition 17:18
```

On every participant, provision a root-owned 0600
`/etc/sccache/cache-transition.json` with schema 1, the exact
`previous_source_sha`, `source_sha`, `cache_transition` (e.g. `17:18`),
and `roles` keyed by active native storage role (`node`, `worker`,
`scheduler`). Each role has `previous_sha256` for its live service
configuration and a `paths` object. Node/worker require `directory` and
`index_directory`, optionally `scratch`; scheduler requires
`index_directory`. Each field is `{"old":"/absolute/old","new":"/absolute/new"}`.
Provide canonical managed TOML role configurations and root-owned
destination parents on appropriate capacity domains. New paths must be
empty and disjoint from the predecessor stores. The participant verifies
the exact config preimage, changes only these declared storage coordinates
in the candidate's migrated configuration, validates it with the candidate,
and provisions matching directory ownership/mode before closing admission.

After all participants stop, the updater verifies fresh roots again,
excludes live predecessor store owners and synchronizes their filesystems.
The old content and catalog paths remain untouched as offline rollback
preimages. The ordinary durable configuration and enrollment rollback
restores the original paths and registry before restarting the old
generation. A commit leaves old stores offline; reclaim them only after
post-commit verification and the rollback retention period. Never relabel
a populated store or automatically discard a predecessor.


## Historical protocol migration

The protocol-3-to-5 / rollout-4-to-6 procedure and frozen helpers are retained
in [the historical revision](https://github.com/codeandsolder/sccache-deduplicated/tree/c9cbf0023d9a9d78f47c142bd6413b164341b8b1/contrib/codeandsolder).
They are not current rollout tools. Use the generation-aware fleet transaction
and the explicitly reviewed migration for the target epoch instead.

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

Install the same executable for every role at
`/usr/local/libexec/sccache-bin/sccache`. The release contains the native ELF
and its embedded browser generation, never a separate scheduler variant.
The service commands are:

- Worker: `/usr/local/libexec/sccache-bin/sccache --peer server --config /etc/sccache-dist/server.conf`
- Scheduler: `/usr/local/libexec/sccache-bin/sccache --peer scheduler --config /etc/sccache-dist/scheduler.conf`

Epoch 20 is a packaging/configuration migration from epoch 19. Stage and verify
all exact-source bundles, snapshot the executable, configuration, updater,
receipt and old asset link, and close every origin generation before stopping
services. The new scheduler configuration migration removes `dashboard.assets`.
Install the new tooling and binary, start scheduler, workers and clients, verify
readiness and commit on every host before reopening origins. Retain the old
asset link and files only in the rollback generation until acceptance. Restore
all old binaries and configurations before restarting the old generation on
failure. Neither wire protocol nor CAS epoch changes solely for this migration.

## Automatic LAN IPv6 firewall (UFW hosts)

For trusted LAN links, install `fleet/lan6-firewall` as
`/usr/local/libexec/sccache-lan6-firewall` and create
`/etc/sccache/lan6-firewall.conf` with one trusted interface name per line.
Do not include arbitrary WAN-facing or overlay interfaces. The helper accepts
TCP 10501 and 10602 only from direct IPv6 networks containing a valid assigned
address on that ingress interface, including DHCPv6 /128 addresses with a
covering on-link route. No address prefix is configured manually.

Declare `:sccache-lan6 - [0:0]` in the filter table of
`/etc/ufw/before6.rules` and add
`-A ufw6-before-input -j sccache-lan6` after invalid-packet rejection.
In the executable `/etc/ufw/after.init` start case, run
`/usr/local/libexec/sccache-lan6-firewall sync /etc/sccache/lan6-firewall.conf`
to reapply the rules after UFW loads. Enable a systemd service with
`ExecStart=/usr/local/libexec/sccache-lan6-firewall watch /etc/sccache/lan6-firewall.conf`,
`After=ufw.service`, `Restart=on-failure`, and `WantedBy=multi-user.target`.
The watcher uses kernel link/address/route notifications plus periodic
reconciliation; it changes only the dedicated chain atomically.
Existing IPv4, overlay and default firewall policies remain in force.

Requires Bash, iproute2, jq, iptables and util-linux. As root,
`fleet/test-lan6-firewall` verifies policy and renumbering inside an isolated
network namespace.
