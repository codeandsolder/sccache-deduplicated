# Rust source-access provenance companion

Pinned rustc-private driver for #1335. Wraps the compiler's actual
`FileLoader` calls, preserving the stock loader and returned results.
Thread-scoped begin/end markers carry the exact requested byte pathname and
operation (existence, text, binary); opaque native file accesses do not run
inside these scopes. The marker syscall is emitted in the companion image,
allowing an observer to verify its instruction pointer and admitted executable.
The reserved prctl option is otherwise a kernel no-op (EINVAL).

This is a provenance producer, not an incremental reuse authorization.
The worker must validate the exact executable, scope pairing, and matching
lookup operands; source-only observations must be separated from independent
opaque access to the same inode. The existing complete-action guard remains
mandatory until compiler-owned work-product invalidation and prior opaque
dependency retention are qualified end to end.

Build with the pinned toolchain's rustc-dev component through managed Cargo.
Do not replace the stock rustc executable.
