# Native probe artifact contract

## Current API

`artifact::synthesize(source, Language::C, profile, ObjectConfig)` returns
an optional genuine ELF64 relocatable object, its defined names and its
unresolved external call names. No compiler or assembler executes. The
backend uses the same object crate version as the production workspace.
Targets are little-endian x86-64 SysV and AArch64 AAPCS64. The caller
specifies common versus BSS definitions and PLT versus GOT-indirect
calls. Optional asynchronous DWARF CFI describes the actual generated frame, including entry, saved registers and the common epilogue on both targets. This is a semantic object-generation contract, not a byte-for-byte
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

## Managed driver admission

`admission::BoundProfile` binds a release-supplied `DriverProfile` to the
compiler executable content digest, immutable installation generation and
profile content digest. Each context declares exact effective option vectors,
complete predefined object/function macros, ordered include search roots, ABI
and object configuration. Do not mark the exploratory corpus inventories
complete or install them as release profiles. Ordered -D/-U operations are
applied independently of the selected context. Unsupported options decline
admission, even if they are valid GCC options.

The caller supplies a `namespace::Namespace` for the actual invocation.
Header resolution records successful canonical file identities and failed
lookups, including source-relative quoted includes, __has_include and exact
#include_next search positions. Unknown lookups decline artifact admission.
The receipt includes source, driver, generation, profile, options, input
witness and output digest; its identity domain is distinct from byte-exact
compiler actions. The caller must validate mutable observations immediately
before publication. Input and macro expansion limits bound evaluator work.

The managed adapter is in `src/compiler/static_probe_artifact.rs`. It
uses the ordinary parsed C action and the existing private output staging.
A selected installation may contain
`/usr/share/sccache/probe-profiles/<driver-blake3-hex>.json`.
The generation caches the decoded bound profile. Explicit quiet (-w)
GCC C object requests may synthesize a file, stdout or discarded result.
The actual input namespace is checked, including precompiled-header
candidates, source aliases and positive/negative header lookups, and
revalidated before publication. No generated object is entered under an
ordinary compiler action identity. Static results have their own reporting
category. Unknown requests retain the existing compiler pipeline and its
global result cache. Forced refresh and graph-owned plans use the ordinary
compiler path.

## Release profile producer

`compiler-probe-parser --emit-driver-profile DRIVER EVIDENCE_JSON OUTPUT_DIR`
writes the exact driver BLAKE3-digest-named profile for an image producer.
The output directory must already exist. The emit-only mode never starts GCC. The explicit release capture mode
`--capture-driver-profile DRIVER CONTEXTS_JSON OUTPUT_DIR` obtains the same
facts directly from the selected compiler, once per release context.
The release owns the provenance of the captures and their association with
the driver/option context.

Evidence JSON contains optional `catalog` (installed option inventory),
and a `contexts` array with:

- `options`: actual normalized driver option vector (excluding action,
  source, output, and dynamic -D/-U operands).
- `predefines`: complete output from the selected GCC -nostdinc -dM -E
  -x c /dev/null under this context. Suppress the implicit standard header
  to avoid freezing its post-command-line macro effects.
- `search`: stderr from -v -E -x c /dev/null under the same options,
  **without** -nostdinc.
- `option_state`: effective -Q --help=common --help=target output for the
  same context. The managed driver route supports obtaining this with
  -c -x c /dev/null -o /dev/null.
- `implicit_headers`: ordered preinclude names supplied by the release;
  for standard hosted GNU/Linux this can be checked against the line
  markers in the normal empty preprocessing output.
- Optional `operators`, `builtins`, `attributes`: known feature facts
  for this release. Unknown special compiler predicates stay unresolved.

The producer derives little-endian Linux LP64 target and scalar sizes from
the predefines, derives plain char signedness and internal size/intmax/wchar
types, parses object/function macros and complete ordered search roots,
and derives common and PLT defaults from the option state. Schema 3 derives unwind-table emission from effective unwind flags and a function policy from the actual stack-protector and instrumentation modes. Ordinary/strong stack protection accepts scalar-only frames; automatic opaque arrays/aggregates decline. All-function canary/instrumentation modes decline functions but permit data-only objects. Unsupported coverage and control-flow properties still reject the context.
C header typedefs such as size_t are not installed as builtin C types.
The actual implicit headers are processed after applying -D/-U.
A supplied full option catalog may classify other options; otherwise the
exact captured vectors supply positive option facts only, without claiming
that unobserved spellings are unsupported.

Example managed capture (GCC 14.2.0) is retained on Asus at
`/home/jan/projects/compiler-probe-corpus/20261214/release-profile/`.
This context explicitly disables stack protection and unwind tables and
uses -O0 -std=gnu17. The raw captures comprise 393 predefines, 655 Boolean
option states, four include roots, and one implicit stdc-predef.h.
Use these captures as the first real producer fixture, not as evidence
that the default compiler context supports all generated objects.

## Remaining integration

Unadmitted file-based C compilation still uses `src/compiler/c.rs` and the
native action planner in `src/compiler/native.rs`. Compound driver links use
`native/direct_link.rs` and `native/link_inputs/compile/projection.rs`.
For a link action, materialize the generated relocatable as an admitted
input to the existing native linker plan, replacing only compiler/assembler
subactions; preserve flags, startup objects, ordered libraries, relocations,
and output ownership. A runtime prediction cannot replace an executable.

The runtime add-probe-profiles tool provisions the immutable profile layer. The capture uses the runtime system PATH prefix, resolves cc1 and as, and accepts only matching managed requests with absolute trailing project helper paths. Before broadening automatic admission, validate end-to-end managed delivery and model diagnostic/Werror, remaining instrumentation, debug, TLS and attributes. Profile contexts must
not authorize flags or compiler defaults whose output contract is absent.
