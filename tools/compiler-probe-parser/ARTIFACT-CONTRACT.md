# Native probe artifact contract

## Current API

`artifact::synthesize(source, Language::C, profile, ObjectConfig)` returns
an optional genuine ELF64 relocatable object, its defined names and its
unresolved external call names. No compiler or assembler executes. The
backend uses the same object crate version as the production workspace.
Targets are little-endian x86-64 SysV and AArch64 AAPCS64. The caller
specifies common versus BSS definitions and PLT versus GOT-indirect
calls. This is a semantic object-generation contract, not a byte-for-byte
reproduction of GCC's arbitrary output.

The front end lowers a complete, preprocessed and supported C translation
unit to typed functions, integer/scalar storage, constant arguments,
strings, and direct call/return operations. It preserves external call
relocations and global/local/default ELF visibility, merges compatible
tentative definitions, initializes integer objects, and emits ordinary
non-executable-stack metadata. Local storage can be elided only when no
emitted operation can observe or escape it. Unsupported AST, declaration,
layout, linkage or preprocessing semantics produce no artifact. The
separate semantic decision API must not be interpreted as an object
admission proof.

The JSONL tool accepts an optional `object` request, for example
`{"target":"aarch64","common":false,"no_plt":true}`. Its output is an
`object` record with `elf_hex`, `defined` and `undefined`, or null.
It is an explicit experiment, independent of the reported driver-option
observations; it does not implicitly validate the original argv.

## Production integration boundary

Inspected sccache main f90646dc7 (2026-12-14). There are two separate
paths:

- `src/compiler/probe_memo.rs` and `compiler_query.rs` capture explicit
  information/discovery queries; they return process streams/status, not
  the compile output requested by a build system.
- Ordinary configure compile/link invocations use `src/compiler/c.rs`
  and the native action planner in `src/compiler/native.rs`. Compound
  driver link planning is in `native/direct_link.rs` and
  `native/link_inputs/compile/projection.rs`; it already discovers
  actual linker operands, startup objects, and final link closure.

A production implementation should use a single typed artifact admission
in that latter path. After resolving the exact compiler installation
and effective driver options, bind the evaluator/profile version,
target, invocation semantics, source and complete included-file
dependencies into the existing action identity. Use the existing
managed-installation identity for immutable toolchain headers and the
native input identity/witness for caller-owned files. Do not retain or
reuse exploratory host-derived predefines as authoritative profiles.
Use the normal output descriptor/publication path for the synthesized
object, not direct writes from a discovery-probe memo.

For a link action, materialize the generated relocatable as an admitted
input to the existing native linker plan, replacing the compiler/assembler
subaction only; keep linker flags, startup objects, ordered libraries,
archive extraction, relocations and output ownership unchanged. A linker
success or failure is then a real result. A runtime-output prediction is
separate from link success and must not replace an executable unless
the execution contract is explicitly modeled.

Before enabling automatic admission, extend the typed option contract to
cover all relevant target options, diagnostics/Werror, instrumentation,
unwind/debug sections, TLS and attributes; pin the initial macro model
to the exact installed toolchain and add an include lookup witness.
The present research implementation is intentionally not called by
production compilation. This avoids conflating a matching historical
exit status with a correct arbitrary compiler artifact.
