# Integration fixtures

These compiler and build-system fixtures are available for native integration
tests. The `randomize_readdir` crate remains a workspace member. The retired
Docker Compose harness depended on upstream storage plugins and a standalone
local compiler cache; neither exists in this fork.

The active distributed integration tests are in `tests/native_dist.rs` and
`tests/dist.rs`. Their shared harness provisions the native scheduler, worker
CAS, and client configuration. CI runs the native workspace test scope defined
in `.github/workflows/ci.yml`. Use the managed compiler wrapper for local
validation; do not start an independent compiler cache.
