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

## Incremental proof contract

The compiler owns the invalidation of parsed source queries and work products
through its LLVM incremental dependency graph. The source inventory only
qualifies successful pre-analysis loader reads of local registered sources.
It does not exempt arbitrary dep-info entries or independent native reads.
A source inode consumed independently by native code retains its opaque
content edge; independently observed metadata retains length and attributes.
Hardlink members share dependency roles. All other admitted topology,
negative witnesses, external bytes, linker contexts, immutable toolchain,
normalized command/environment, output contract and independent mounts are
bound by the retained external guard.

The origin replays the retained cold receipt against current caller bytes
before restoring its session, then independently reconciles the warm receipt
with that same retained obligation. The full current result evidence must
match the full current preflight replay, and the external guard must remain
unchanged. If the warm execution introduces different dependencies or cannot
complete the compiler inventory, a cold execution establishes a replacement
proof. This keeps one bounded replay rather than a history of warm receipts;
source-only edits are rehashed for the result identity, not for the external
guard. Warm early artifacts wait for completed proof. Unqualified stock
compilers continue using the complete-action guard.

The companion inherits the repository's canonical Rust nightly, with no
independent compiler pin. Build with that exact toolchain's rustc-dev
component through managed Cargo (the prepare script installs the component).
Install the companion next to the stock rustc executable in its matching
sysroot. The relative ELF runpath selects that toolchain's own libraries.
Do not replace stock rustc.

Release-core qualification provisions the companion from the exact selected
source revision using `prepare PINNED_TOOLCHAIN ABSOLUTE_SCRATCH_DIRECTORY`.
The managed Cargo build is temporary, and installation verifies the full
compiler version, sysroot and source-access ABI before atomic publication.
Use it on the matching pinned installation; it never replaces stock rustc.
The production planner selects an installed regular companion only for
observed incremental stock Rust invocations, verifies its ABI and full
compiler version through the managed query path, and binds its packaged
bytes to the source authority. The ordinary split-link stage uses stock rustc.
The routine Linux gate exercises the synthetic dual-role observer fixture;
the release-core inventory additionally exercises real rustc analysis.
