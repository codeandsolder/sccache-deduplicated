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

The research branch incorporates main df7816c84 and attaches admission to
`src/compiler/native/driver_probe/static_probe.rs`. An admitted installation
may contain `/usr/share/sccache/probe-profiles/<driver-blake3-hex>.json`.
The managed environment resolves this file via the immutable image manifest,
reads the content through its blob provider, verifies the digest, and caches
the decoded profile by driver identity. The initial route is explicit closed
GCC C object compilation from stdin or /dev/null, with one declared output.
Live header resolution must agree with the managed manifest and is rechecked
before using existing `deliver_probe` staged publication. No compiler or
assembler process is needed for an admitted object. A missing or unsuitable
profile or unmodelled invocation continues through the normal native driver
route; no profile is installed by this change.

Profile JSON shape is `{"schema":1,"driver":[32 digest bytes],"catalog":
<complete OptionCatalog>,"contexts":[{"options":[...],"profile":<Profile>,
"object":{"target":"x86_64","common":false,"no_plt":false}}]}`.
The release producer must obtain authoritative predefines, search paths and
ABI metadata for each context and certify the supported output semantics.
The compiler and profile identities are derived from actual installed bytes,
not the compiler version string. No heuristic corpus profile is authorized.

## Remaining integration

Regular file-based C compilation still uses `src/compiler/c.rs` and the
native action planner in `src/compiler/native.rs`. Compound driver links use
`native/direct_link.rs` and `native/link_inputs/compile/projection.rs`.
For a link action, materialize the generated relocatable as an admitted
input to the existing native linker plan, replacing only compiler/assembler
subactions; preserve flags, startup objects, ordered libraries, relocations,
and output ownership. A runtime prediction cannot replace an executable.

Before expanding automatic admission, provide real release profiles,
validate end-to-end managed delivery, and model diagnostic/Werror,
instrumentation, unwind/debug, TLS and attributes. Profile contexts must
not authorize flags or compiler defaults whose output contract is absent.
