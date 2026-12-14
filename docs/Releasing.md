# Native release process

Ordinary main commits and pull requests run strict lint, duplicate-code checks
and the uninstrumented routine Linux test gate. Pull requests also run the
selected host validation when relevant files change; unrelated changes and
ordinary main pushes skip these jobs. Windows library regression runs only
as part of explicit release qualification, never in routine CI. Host validation
independently selects dependency identities, managed scripts, and runtime-image
discovery. Selection uses the complete PR merge diff (including deletions and
both sides of renames); a selection error runs all routine host checks. A small
allowlist of real compiler, process-discovery, sandbox, FUSE and authenticated
worker-execution contracts also runs from the same routine test binaries. Full distributed compiler, browser and
expensive integration tests run during explicit release qualification. Neither
gate collects coverage.
Qualify and publish an exact main revision using the repository's workflow:

```sh
gh workflow run publish-ci-client.yml \
  --repo codeandsolder/sccache-deduplicated \
  --ref main -f ref=main
```

The workflow resolves an immutable main-history revision and immediately
starts release compilation and full host and Windows validation against
that exact source SHA, independently of routine push CI. Once release
qualification completes, the exact main push gates must all be green;
unfinished gates are awaited, and failed gates prevent publication. The
publisher rechecks the latest exact-SHA CI results after its publication
queue. This also applies when reusing release build artifacts. The
selected source must contain the release validation scripts.
The Ubuntu 24.04 BTLS producer restores an exact native package by locked
BTLS revision (including its locked generator), hosted runner image, target
CPU/CRT profile and package-format version. On a miss it builds and link-tests the package
once with managed sccache. Both the optimized test archive and the final
native executable consume that same artifact, without compiling bindgen or
CMake. The browser WASM, JS and CSS build is independent of the native
package lane. All compiler jobs use mandatory managed sccache. The package
job attaches the verified browser generation to a non-loadable ELF resource
section without relinking. Every fleet role receives that same portable
executable. Core integration tests start as soon as the test archive is ready;
the dashboard tests and final-executable smoke wait only for the assembled
binary and test archive. The final smoke uses the published bytes and checks
CLI identity, real distributed execution and verified cache replay. It also runs the
transparent/opaque wrapper contract (also mandatory on ordinary PRs) and
the Wave7 external-toolchain regression: five distinct object destinations
must share a single action key and deliver identical AArch64 ELF objects.
The latter uses the actual generated launcher logic with a checksum-pinned
OpenWrt 25.12.0 AArch64 musl GCC 14.3.0 distribution; only the toolchain
installation path is substituted. The original host used GCC 14.4.0, so
this is a portable regression for its launcher behavior, not a byte-for-byte
copy of that SDK. A missing fixture fails release qualification. No
deployed peer version is used as the executable under test.
Publication requires both the build and execution jobs to
pass and verifies the embedded source revision, ABI, capabilities and asset
generation before publishing an immutable `sccache-ci-<full source SHA>` GitHub Release. Only the
current main revision is promoted automatically; historical candidates are
explicit-tag prereleases. Multiple candidates can qualify and build concurrently;
only immutable publication is queued. Successful exact-source build artifacts are retained for two days. Resume
qualification and publication without recompiling using `-f resume_run=RUN_ID`
with the same verified source SHA. The workflow validates the original run
and artifact identities before reusing them. The workspace is
not published to crates.io.

For a fresh full-suite timing or integration qualification without publishing
any GitHub Release or triggering automatic fleet promotion, use the same
build and execution jobs with publication disabled:

```sh
gh workflow run publish-ci-client.yml \
  --repo codeandsolder/sccache-deduplicated \
  --ref main -f ref=<verified-main-sha> -F qualification_only=true
```

This mode still requires every routine push gate and main ancestry check for
the exact source SHA, and executes the full host and Windows validation. It retains the optimized test archive and verified
build bundle as short-lived workflow artifacts, but skips release tag checks
and the publication job. The Actions run records the actual qualified source
and both build and integration execution times.

For a targeted integration change, run only its test target and an explicit
Nextest selection on a branch (including a PR branch), without the production
build, archive or release gates:

```sh
gh workflow run linux-tests.yml \
  --repo codeandsolder/sccache-deduplicated \
  --ref <branch> -f test_binary=system \
  -f 'test_filter=test(=test_sccache_command)'
```

This manual-only job checks the exact dispatched revision, compiles the chosen
integration target once with mandatory sccache, and executes the filter in the
isolated Linux namespace harness. It does not replace routine or complete
release qualification. Dashboard browser tests still require the verified
production assets and use the release workflow.

Use the [fleet release promotion and host-native deployment instructions](../contrib/codeandsolder/README.md#fleet-release-promotion)
for the update transaction, compatible configuration migration, protocol and
rollout-epoch checks, and rollback policy. For incompatible wire-only releases, use the
[explicit coordinated protocol transition](../contrib/codeandsolder/README.md#coordinated-wire-protocol-transition)
before same-release topology conversion.


## Pinning a qualification candidate under continuous development

Routine main pushes coalesce pending work; do not queue every obsolete main
revision. If the three required push checks for an intended release source
were superseded, select that **exact main-history SHA** and explicitly rerun
its canceled or failed push workflows:

```sh
gh run list --repo codeandsolder/sccache-deduplicated --branch main --event push --commit FULL_SHA --json databaseId,workflowName,status,conclusion,headSha
gh run rerun RUN_ID --repo codeandsolder/sccache-deduplicated
```

Select the canceled or failed runs of `ci`, `Strict Rust` and
`Duplicate-code regression`; keep their successful results and allow any
currently running checks for that SHA to finish. Reruns preserve the original
source and push event. On revisions containing the release-rerun concurrency
policy, they occupy a separate bounded lane, so new main pushes do not
replace their pending slot. Qualify one explicit release candidate at a
time; do not rerun every superseded commit. Dispatch publication with `-f ref=FULL_SHA` while those gates run. The usual exact-SHA ancestry,
CI and full release qualification checks still apply. If main advances
during qualification, publication produces the existing explicit-tag
historical release rather than promoting it automatically.

## Combined node activation

First publish and install a qualified release containing
`node-config-v1`, `node-compiler-cgroup-v2`, `node-ready-notify-v1`,
`node-storage-plan-v1` and `node-reclaim-worker-mounts-v1` under the split
units on all fleet participants. Install the matching generation-aware
updater, coordinator and topology helpers as described in the
[host provisioning instructions](../contrib/codeandsolder/README.md#generation-aware-update-provisioning).
All roles use the same executable; the scheduler remains an independent
service.

The topology conversion is a **same-release fleet transaction**. It does
not replace the binary, restart the scheduler, change the wire protocol
or change the cache epoch. Review each dual-role host's plan as root:

```sh
/usr/local/libexec/fleet/activate-node plan RELEASE_SHA submission cpu-io
```

Replace `RELEASE_SHA` with the exact installed source SHA. Choose
`submission` or `worker` explicitly to select the shared trace settings.
Select `cpu` instead of `cpu-io` on hosts without an effective I/O weight
interface (such as WSL kernels using unweighted virtual disks). Set
`NODE_COMPILER_CGROUP=cpu` for that profile. Set
`NODE_TRACE_SOURCE=submission` (or `worker`) in the root-owned
`/etc/sccache/release-update.conf` only on the dual-role hosts to convert.
With the complete fleet inventory configured, execute on the coordinator:

```sh
/usr/local/libexec/sccache-fleet-update /etc/sccache/fleet-update.conf --tag sccache-ci-RELEASE_SHA
```

All build origins close the same generation before any selected host
changes its services. Managed attempts are interrupted and automatically
resumed after the durable commit or abort decision. The coordinator
retains admission ownership; never independently invoke the topology
mutation phases. During preparation the helper checks release receipts,
running executable hashes, unit commands and composition. During activation
it retires the standalone worker and watchdog, installs the composed
configuration and unit overrides, and verifies readiness of the combined
node. Compiler subprocesses have their own delegated cgroup.

If activation fails, the transaction reverses the topology and restores
the original services and enablement. If the controller disappears, rerun
the fleet coordinator; it resolves the original journal and decision
rather than choosing a new release. Failed recovery leaves admission closed.
The original role files remain untouched. Evidence is retained under
`/var/lib/sccache-autoupdate/backups/node-topology.*/topology`.

After the committed generation reopens, qualify each converted host as root:

```sh
/usr/local/libexec/fleet/activate-node smoke SNAPSHOT TRANSACTION_UUID jan
```

Use the topology snapshot path printed by the participant, its recorded
transaction UUID, and an authorized non-root submission user. This
diagnostic checks a distributed cache miss, a byte-identical cache hit,
output ownership and mode, and unchanged node PID and generation. A
failed diagnostic is an operational failure, not authorization to reverse
an already committed fleet transaction.

For a non-root worker, the native storage plan reads the actual role
configurations and rejects overlaps with protected scheduler and submission
paths, including bind mounts. After stopping the worker, activation repeats
the plan and detaches only abandoned native CAS FUSE views under the
exclusive store lock. It checks for remaining nested mounts, unexpected inode
owners, external hard links and set-ID files, and transfers only dedicated
worker directories. Rollback reverses ownership before restoring the
original worker. Neither scheduler ownership nor stored bytes change.
Submission-only hosts participate in the generation transaction but do not
require dual-role migration.

## Native performance contracts

The [native performance workflow](../.github/workflows/benchmarks.yml) is
independent of release publication and routine PR qualification. It runs
weekly on main and can also compare the selected workflow revision against
an explicitly supplied full baseline SHA. Both revisions must use the same
pinned Rust toolchain and release profile. The scheduled run compares the
previous first-parent commit; on a toolchain transition it measures the same
revision twice as a noise control.

Only the `sccache-build` library test binary is built per revision, using
managed sccache and the existing optimized `release-shared` profile. The
explicit workload inventory in `scripts/native-performance-cases.txt`
includes prepared tree composition, result validation, CAS publication and
metadata contention, package lookup, and directory pagination. The driver
requires every case to exist in both binaries and to pass its correctness
assertions, then executes them serially with alternating revision order.

The workflow summary contains the median of three process wall/CPU samples
per workload and revision. The retained artifact includes exact commits,
toolchain, target, runner CPU/filesystem, profile, per-sample TSV and the
workload-specific native metrics. Process timings include fixture setup;
use the inner workload measurements when attributing a regression. Timing
noise is not a CI failure threshold, and the synthetic workloads are not a
substitute for fleet measurements. Workloads requiring a real ZFS pool,
FUSE or an external compiler fleet remain separately qualified on suitable
hosts. No CodSpeed service or additional profiling dependency is required.
