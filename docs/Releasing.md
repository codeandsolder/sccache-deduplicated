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
executables, checking CLI identity, one real distributed assembler execution
and verified cache replay. The full assembler contract is executed once in
the archived integration suite, not repeated for each final executable.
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
