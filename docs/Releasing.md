# Native release process

Ordinary main commits and pull requests run strict lint, host/Windows checks,
duplicate-code checks and the uninstrumented routine Linux test gate. A small
allowlist of real compiler, process-discovery, sandbox, FUSE and authenticated
worker-execution contracts also runs from the same routine test binaries. Full distributed compiler, browser and
expensive integration tests run during explicit release qualification. Neither
gate collects coverage.
Publish an exact CI-verified main revision using the repository's workflow:

```sh
gh workflow run publish-ci-client.yml \
  --repo codeandsolder/sccache-deduplicated \
  --ref main -f ref=main
```

The workflow verifies the required routine push gates for the selected
immutable main revision. Three independent Ubuntu 24.04 jobs compile the optimized test archive,
link the native executable with final-target fat LTO, and compile the browser
WASM, JS and CSS. All compiler jobs use mandatory managed sccache. The package
job attaches the verified browser generation to a non-loadable ELF resource
section without relinking. Every fleet role receives that same portable
executable. Core integration tests start as soon as the test archive is ready;
the dashboard tests and final-executable smoke wait only for the assembled
binary and test archive. The final smoke uses the published bytes and checks
CLI identity, real distributed execution and verified cache replay.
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
the exact source SHA. It retains the optimized test archive and verified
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
rollout-epoch checks, and rollback policy.


## Combined node activation

First publish and install a release containing `node-config-v1`,
`node-compiler-cgroup-v1`, `node-ready-notify-v1`, and `node-storage-plan-v1` under the existing
split units, following normal release qualification and rollout.
The process-topology change itself is a same-release transaction: it does
not change the wire protocol, scheduler service, cache epoch or stored
content. Use the host tooling from the same reviewed release checkout.

On a host with both roles, run as root after coordinating a fleet-wide
build-lifetime drain (tracked in #1034; do not activate while incomplete):

```sh
contrib/codeandsolder/fleet/activate-node plan RELEASE_SHA jan
contrib/codeandsolder/fleet/activate-node apply RELEASE_SHA jan
```

Replace `RELEASE_SHA` with the full installed, qualified source SHA and
`jan` with an authorized non-root submission user. If the role trace
configurations differ, supply a fourth argument (`submission` or `worker`)
to choose the shared trace configuration. The plan checks the installed
receipt, binary, running process hashes, and composition without altering
services. The apply transaction holds the update lock and fleet admission
guard, disables the separate worker and its watchdog, installs the
composed configuration, node service override and node-aware updater,
then starts the combined unit. A successful worker/miss and byte-identical
cache/hit from the existing managed endpoint are required before admission
reopens. The node uses a separate delegated compiler cgroup and explicit
systemd readiness notification.

The old role files remain untouched. If any step fails, the transaction
restores the old updater and split services, including their enablement
and watchdog state. Failed rollback leaves admission closed and prints
the snapshot location. Successful transaction evidence is retained under
`/var/lib/sccache-managed-rollout/node-daemon.*`.

For a non-root worker, the native storage plan reads the actual role
configurations and rejects overlaps with protected scheduler and submission
paths, including bind mounts. After stopping the worker, activation repeats
the plan, checks for nested mounts, unexpected inode owners, external hard
links and set-ID files, and transfers only dedicated worker directories.
Rollback reverses ownership before restoring the original worker. Review
the printed plan; neither scheduler ownership nor stored bytes change.
Submission-only hosts do not require this dual-role migration.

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
