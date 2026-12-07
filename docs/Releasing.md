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

Use the [fleet release promotion and host-native deployment instructions](../contrib/codeandsolder/README.md#fleet-release-promotion)
for the update transaction, compatible configuration migration, protocol and
rollout-epoch checks, and rollback policy.
