# Opaque split-link producer identities

Split-link discovery identifies the verified codegen action and its working
placements, rather than normalizing compiler-private intermediate bytes.
Working-runtime discovery carries the historical immutable working manifests
for lookup-only dependency replay; execution continues to use the current
physical inputs and exact action identity. No compiler revision allowlist or
private intermediate decoder remains.

Drain active jobs and coordinate scheduler, workers, clients, and local IPC
participants across wire 42 and namespace protocol 38. Rollback likewise
requires a coordinated transition. CAS and catalog storage epochs do not
change; old normalized incremental split-link results and previous link keys
are isolated by the changed key components. Provenance journals use format 2;
start a fresh journal rather than reopening an older run.

Schema-change: ca00a6e24a5668d6b506885be6164b6a2e7eec4346c812d991a2b4cf29ef7b30
