# Native release process

Ordinary main commits and pull requests run strict lint, host/Windows checks,
duplicate-code checks and the uninstrumented routine Linux unit-test gate.
Real distributed compiler, ignored, browser and expensive integration tests
run only during explicit release qualification. Neither gate collects coverage.
Publish an exact CI-verified main revision using the repository's workflow:

```sh
gh workflow run publish-ci-client.yml \
  --repo codeandsolder/sccache-deduplicated \
  --ref main -f ref=main
```

The workflow verifies the required routine push gates for the selected
immutable main revision. A single Ubuntu 24.04 build runner compiles the full
optimized test graph in the shared release profile with embedded bitcode,
archives the test binaries, and builds the two production targets with
final-target fat LTO using the retained dependency intermediates. Dashboard
WASM is built only once. The Ubuntu 26.04 execution runner runs the archived
test graph against the same production browser assets without recompiling
the application. The same extracted harness then smoke-tests both final LTO
executables, including real distributed assembler execution and cache reuse.
Publication requires both the build and execution jobs to
pass and verifies the embedded source revision, ABI, capabilities and asset
generation before publishing an immutable `sccache-ci-<full source SHA>` GitHub Release. Only the
current main revision is promoted automatically; historical candidates are
explicit-tag prereleases. Multiple candidates can qualify and build concurrently;
only immutable publication is queued. A verified build bundle is retained for
two days so publication can be retried without rebuilding. The workspace is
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

Use the [fleet release promotion and host-native deployment instructions](../contrib/codeandsolder/README.md#fleet-release-promotion)
for the update transaction, compatible configuration migration, protocol and
rollout-epoch checks, and rollback policy.


## Combined node activation

First publish and install a release containing `node-config-v1`,
`node-compiler-cgroup-v1`, and `node-ready-notify-v1` under the existing
split units, following normal release qualification and rollout.
The process-topology change itself is a same-release transaction: it does
not change the wire protocol, scheduler service, cache epoch or stored
content. Use the host tooling from the same reviewed release checkout.

On a host with both roles and root-owned worker storage, run as root:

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

Hosts with a non-root worker require a separate, operator-reviewed
ownership migration of the actual dedicated CAS, index, execution scratch
and worker identity paths before this procedure. Verify those paths from
the worker configuration, stop the worker while changing ownership, and
qualify the same split service as root first. Do not change scheduler-owned
directories or guess paths from a different host. The activation script
rejects a non-root split worker instead of performing a recursive chown.
Submission-only hosts do not require this dual-role migration.
