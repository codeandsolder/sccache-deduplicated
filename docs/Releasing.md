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
immutable main revision, then runs its full Linux integration inventory in
parallel with building the native Linux peer and scheduler-dashboard bundles
using the pinned nightly. It verifies the embedded source revision, ABI,
capabilities and asset generation, and after both jobs pass publishes an immutable `sccache-ci-<full source SHA>` GitHub Release. Only the
current main revision is promoted automatically; historical candidates are
explicit-tag prereleases. Multiple candidates can qualify and build concurrently;
only immutable publication is queued. A verified build bundle is retained for
two days so publication can be retried without rebuilding. The workspace is
not published to crates.io.

Use the [fleet release promotion and host-native deployment instructions](../contrib/codeandsolder/README.md#fleet-release-promotion)
for the update transaction, compatible configuration migration, protocol and
rollout-epoch checks, and rollback policy.
