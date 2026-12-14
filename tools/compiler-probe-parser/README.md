# Compiler capability probe parser (research)

This standalone Rust executable parses C and C++ configure probes without invoking a compiler at evaluation time. It uses Tree-sitter for the concrete syntax tree and a target-aware semantic layer for preprocessor and integer expressions. It is not connected to the production sccache request path.

## Interface

```sh
cargo run --locked --manifest-path tools/compiler-probe-parser/Cargo.toml -- --profile target.json --catalogs gcc-catalogs.json < probes.jsonl > results.jsonl
```

Each input line contains `id`, `source`, `language` (`c` or `c++`), `mode` (`compile`, `preprocess`, `link`, `run`, `inspect_object`), optional `argv` (compiler arguments without the executable), optional `catalog` (a key in the supplied catalogs JSON object), and optionally a complete per-input `profile`. The latter replaces the default profile. `--print-lp64` emits an illustrative profile; `--lp64` uses that profile. Production callers must supply the actual toolchain, ABI, include paths and option context rather than inferring them from the host.

The output has raw syntax error count and definitely-active syntax error count, conditional and required semantic facts (boolean and/or integer value), and known active failures. A fact's false answer is not necessarily a compilation failure: a false preprocessor condition, for example, selects the other branch. Preprocessor directives are parsed separately from source declarations: the known-active projection removes inactive or unresolved branch bodies, and facts recovered from unresolved arms are marked conditional. Macro snapshots preserve state at the point of use after branch merging. The raw syntax count still reports recovery errors in the original source. Unresolved guards remain conditional. Absence of rejection is not an acceptance result.

The semantic layer supports object-like macro expansion, scalar typedef-aware casts, C integer promotions/conversions, arithmetic, `sizeof`, `alignof`, constant array bounds and static assertions. It queries header presence, compiler feature operators, language features, declarations, function arities and link exports from the supplied model. Unknown builtins, macros, functions and unsupported expressions remain explicit. Syntax recovery is not compiler diagnostics. The parser does not yet implement full header preprocessing, C++ template instantiation, complete typechecking, complete option interactions, aggregate/object byte generation or native runtime execution.

## Corpus

The initial corpus is on Asus at `/home/jan/projects/compiler-probe-corpus/20261214/`. It contains two OpenWrt builds' logs, extracted records, source groups, and a 24-sample pinned GitHub extension. `github-samples.json` records upstream commits, paths, extraction details and source hashes; upstream sources are kept separately in the corpus. `prepare-parser-input.py` in the corpus creates the JSONL inputs with exploratory native/cross ABI profiles and recorded include/define flags. `parser-output.jsonl` contains static analysis of those inputs.

Run the behavior tests with the existing managed compiler wrapper:

```sh
cargo test --locked --manifest-path tools/compiler-probe-parser/Cargo.toml
```


## Toolchain metadata and capability decisions

The offline research helpers are preserved on the [`research/static-probe-parser-20261214` branch](https://github.com/codeandsolder/sccache-deduplicated/tree/research/static-probe-parser-20261214/tools/compiler-probe-parser); they are not required to build or provision the production evaluator.

`build-gcc-catalog.py` extracts the installed GCC option inventory from the generated plugin `options.h`, enriches spellings from the corresponding GCC `.opt` sources and target CPU tables, and extracts builtin/attribute registration candidates. Invoke it with `uv run --no-project build-gcc-catalog.py --help`. The catalog records input SHA-256s. The installed inventory is authoritative for spellings; upstream source rules for a neighboring patch release remain versioned approximations.

`index-link-symbols.py` reads ELF dynamic symbols, relocatable/archive symbols and simple GNU ld INPUT/GROUP scripts using readelf. It selects libraries from caller-supplied search paths and default inputs derived from the driver's specs; unresolved inputs and unsupported link modifiers mark discovery incomplete. It is not a full linker.

Invocation analysis returns option observations and an optional semantic decision for recognized probe forms. A decision answers the capability, not the creation of a compiler's object file or executable. It is not connected to production request interception. The experimental corpus enriches ordinary builtin names using generic registration and frontend literal-name inventories; target-generated builtin families remain unknown. Header existence is captured on the actual host, including OpenWrt's specs-added staging include directory. Library symbol absence is used for direct external calls, not discarded calls or functions defined in the same translation unit.

Latest measured corpus: 481/499 source groups parse cleanly after active preprocessor projection (332/334 Meson). Of 696 non-infrastructure Meson records, 486 semantic decisions matched recorded exit statuses, zero disagreed, 210 remained unresolved. All 16 focused tests passed. Corpus run including all 1277 inputs took about 5 seconds using the unoptimized executable. These numbers measure yes/no semantic answers, not artifact synthesis or production hit rate.

On Asus, `gcc-catalogs.json`, `parser-input-metadata.jsonl`, `parser-output-metadata.jsonl`, `parser-summary-metadata.json`, and `parser-unanswered-metadata.jsonl` are retained in the corpus directory. The corpus-specific enrichment script accepts the checked-out tool directory as its argument.

## Header-aware semantic analysis

An optional profile header_index configuration enables recursive preprocessing of the supplied include roots, including include_next, object/function macros, nested conditions, typedefs, enum constants, ordinary aggregate layouts and member lookup. Initially undefined macro names must be supplied by the target context; unknown conditions and syntax recovery prevent a complete header answer. Header reports retain include files and unresolved conditions/syntax issues. The probe evaluator checks small C translation units structurally (declarations, scalar/array bounds, type and member existence and simple expressions). Full C/C++ typechecking, signature compatibility, runtime evaluation, and artifact synthesis remain separate work. The exploratory corpus uses target ABI and static initial macro inventories derived from the installed toolchain and reachable header graph; these are not a complete authoritative predefine dump.

Latest regression: 594/696 valid Meson invocations answered correctly, zero mismatches or regressions, 102 unresolved across 39 distinct sources. 108 newly answered via header semantics. All 18 focused tests pass. Full 1,277-row replay took 9.5 seconds. Corpus prepare-header-input.py and verify-header-output.py reproduce the enrichment and replay; parser-summary-header.json and parser-unanswered-header.jsonl retain the results. Remaining syntax diagnostics expose comments spanning directive boundaries, native GCC/glibc macro conditions and unmodelled signature/type operations.

## Preprocessing and structural function types

Header-aware preprocessing performs physical line splicing before comment replacement, expands GNU named variadic macros with comma deletion, and normalizes GNU keyword aliases for AST indexing. The structural C type model preserves pointee qualifiers, typedefs, pointer and function nesting, parameter types, and variadic signatures, enabling _Generic prototype assertions. Preprocessing reports can emit expanded source tokens, with formatting not intended to match GCC byte-for-byte; invalid macro parameter lists and active #error directives are negative preprocessing constraints. The runtime-output predictor evaluates constant integer expressions in small hosted main functions, validates basic integer printf conversions and computes stdout and exit status; it is deliberately separate from proof of linking and does not synthesize executable artifacts.

Latest checkpoint: 674/696 valid Meson decisions correct (96.8%), 80 new correct decisions, zero mismatches or regressions, all 140 genuine negative outcomes resolved. 22 unresolved successful invocations across eight source programs. Both emitted successful preprocessing outputs match all 210 lexical tokens of recorded GCC output; both deterministic integer stdout predictions match the original run logs. 21 focused Rust tests pass; 1,277-row full replay 11.35 s. Corpus prepare-header-input.py, focused-next.py, verify-header-v2.py, parser-summary-header-v2.json and parser-unanswered-header-v2.jsonl retain current inputs and results. Initial predefines remain exploratory, and output prediction is not yet a production replacement for executable or relocatable artifacts. Remaining probes are primarily linking/library selection and small general C statement/expression cases, not header preprocessing.

## Actual ELF artifact generation

See [ARTIFACT-CONTRACT.md](ARTIFACT-CONTRACT.md) for the typed codegen API and production integration boundary. The parser now emits real ELF64 relocatables directly for x86-64 SysV and AArch64 AAPCS64 using object 0.41.0, with scalar/array storage, initialized integer data, common symbols, direct integer/string calls, PLT/GOT relocations, and signed return conversion. Explicit output contract rather than arbitrary driver compatibility. 22/22 focused tests pass. Eight executable cases (both architectures, both relocation styles) and two native shared-library/data/common-symbol cases pass real linker and execution checks. Recorded corpus replay: 198/216 successful compile-only records and 164/166 successful link records produce objects, 362/382 total (94.8%), 600–904 bytes; 338 AArch64 and 24 x86-64. Semantic baseline unchanged, zero mismatches or regressions. All 12 generated previously unresolved link probes link with actual startup objects/libraries and recorded explicit link flags; ten also execute and match predicted stdout/exit. Two previously unresolved macro-only compile probes emit valid empty objects. Eight original invocations remain outside the combined semantic/artifact results. Two invalid-driver-option records produce source objects under the explicit codegen API but are correctly rejected by the separate driver analyzer; production admission must unite the option and artifact contracts. Replay 19.3 seconds for 696 valid invocations. Corpus artifacts: parser-input-artifacts.jsonl, verify-artifacts.py, parser-artifact-summary.json. No compiler or assembler invoked for generated object creation.

## Bound artifact admission

The typed admission API binds exact driver and profile identities to an installation generation, applies ordered macro options, selects effective context, and returns an ELF artifact with a revalidatable namespace witness. The managed driver-probe integration is described in ARTIFACT-CONTRACT.md. The initial route is closed GCC stdin/null C object probes; authoritative profiles are release metadata, not the exploratory corpus profiles. All 24 evaluator tests passed; the 696-case corpus replay retained 362 successful objects, 10/10 executable behavioral fixtures, 12/12 previously unresolved link replays, and zero semantic regressions or mismatches.

## Release metadata and file-backed probe admission

The release profile producer consumes a managed compiler's actual predefines,
include search output and effective option state, and writes a BLAKE3-driver-
digest-named profile. See ARTIFACT-CONTRACT.md for the input contract and
capture commands. The first captured GCC 14.2.0 context contains 383 object-like
and 10 function-like predefines, 655 Boolean option states and four include
roots; it processes stdc-predef.h before source tokens, after command-line
macro changes. The producer correctly distinguishes ABI-internal size/intmax/
wchar types from public header typedefs. Current profile contexts must disable
unmodelled function instrumentation and unwind features.

The managed driver adapter now admits ordinary single-file explicit object
requests as well as closed stdin/null probes; admission and revalidation
happen before staged output delivery, and ordinary unadmitted requests keep
their existing native planner. No release profile is installed by these
research commits. The runtime adapter and compound-link integration still
need integrated validation before deployment.

## Typed scalar code generation

The source lowering now includes typed integer/pointer expressions, scalar
local frame slots, definite initialization across branches, assignments,
external symbol addresses and indirect loads, dynamic call arguments,
conditional and short-circuit evaluation, and early returns. The backend
shares one IR across x86-64 and AArch64. Canonical C specifier normalization
and scoped typedef cast disambiguation are shared by the parser/layout path.
Constant unreachable code does not introduce link dependencies.

Validation on the 696 valid recorded Meson invocations: every previously
unresolved case now has a generated object (22/22). Combined experimental
coverage is 696/696; 370/382 successful compile/link records emit objects
(204/216 compile, 166/166 link). No semantic regression or mismatch.
26/26 Rust tests, 40/40 new native/QEMU executable cases, 10/10 earlier
behavior cases, 14/14 previously unresolved link replays, six additional
recorded compile probes linked and executed successfully, including
wide-character input/output and EOF. All four actual managed GCC profile
fixtures emit objects without synthetic type aliases. Replay 25.86 seconds.

These are explicit evaluator artifact-contract results, not full production
admission rates. The parallel capability handler owns integration; no
dispatcher or profile-provisioning changes were made in this round.
