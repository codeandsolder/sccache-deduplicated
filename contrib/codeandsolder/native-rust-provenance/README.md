# Rust source-access provenance companion

Pinned rustc-private driver for #1335. Wraps the compiler's actual
`FileLoader` calls, preserving the stock loader and returned results.
Thread-scoped begin/end markers carry the exact requested byte pathname and
operation (existence, text, binary); opaque native file accesses do not run
inside these scopes. The marker syscall is emitted in the companion image,
allowing an observer to verify its instruction pointer and admitted executable.
The reserved prctl option is otherwise a kernel no-op (EINVAL).

After analysis, the LLVM incremental compiler enumerates successfully
loaded local sources registered in its source map, excluding imported
diagnostic sources. A separate marker records successful compilation
completion. The primary compiler thread group owns these markers; a child
process running the same image is not the authority.

This is a provenance producer, not an incremental reuse authorization.
Source-map registration is not itself a per-work-product dependency proof.
The worker must validate the exact executable, scope pairing, and matching
lookup operands; source-only observations must be separated from independent
opaque access to the same inode. The existing complete-action guard remains
mandatory until compiler-owned work-product invalidation and prior opaque
dependency retention are qualified end to end.

Build with the pinned toolchain's rustc-dev component through managed Cargo.
Install the companion next to the stock rustc executable in its matching\nsysroot. The relative ELF runpath selects that toolchain's own libraries.\nDo not replace stock rustc.
