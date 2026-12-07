# Integration fixtures

These compiler and build-system fixtures are available for native integration
tests. The retired Docker Compose harness and its unused libc readdir
interposer are removed; the active native tests do not preload a directory
iteration shim.

The active distributed integration tests are in `tests/native_dist.rs` and
`tests/dist.rs`. Their shared harness provisions the native scheduler, worker
CAS, and client configuration. CI runs the native workspace test scope defined
in `.github/workflows/ci.yml`. Use the managed compiler wrapper for local
validation; do not start an independent compiler cache.
