# Compiler capability probe parser (research)

This standalone Rust executable parses C and C++ configure probes without invoking a compiler at evaluation time. It uses Tree-sitter for the concrete syntax tree and a target-aware semantic layer for preprocessor and integer expressions. It is not connected to the production sccache request path.

## Interface

```sh
cargo run --locked --manifest-path tools/compiler-probe-parser/Cargo.toml -- --profile target.json < probes.jsonl > results.jsonl
```

Each input line contains `id`, `source`, `language` (`c` or `c++`), `mode` (`compile`, `preprocess`, `link`, `run`, `inspect_object`), and optionally a complete per-input `profile`. The latter replaces the default profile. `--print-lp64` emits an illustrative profile; `--lp64` uses that profile. Production callers must supply the actual toolchain, ABI, include paths and option context rather than inferring them from the host.

The output has raw syntax error count and definitely-active syntax error count, conditional and required semantic facts (boolean and/or integer value), and known active failures. A fact's false answer is not necessarily a compilation failure: a false preprocessor condition, for example, selects the other branch. Preprocessor directives are parsed separately from source declarations: the known-active projection removes inactive or unresolved branch bodies, and facts recovered from unresolved arms are marked conditional. Macro snapshots preserve state at the point of use after branch merging. The raw syntax count still reports recovery errors in the original source. Unresolved guards remain conditional. Absence of rejection is not an acceptance result.

The semantic layer supports object-like macro expansion, scalar typedef-aware casts, C integer promotions/conversions, arithmetic, `sizeof`, `alignof`, constant array bounds and static assertions. It queries header presence, compiler feature operators, language features, declarations, function arities and link exports from the supplied model. Unknown builtins, macros, functions and unsupported expressions remain explicit. Syntax recovery is not compiler diagnostics. The parser does not yet implement full header preprocessing, C++ template instantiation, complete typechecking, compiler-option semantics, aggregate/object byte generation or native runtime execution.

## Corpus

The initial corpus is on Asus at `/home/jan/projects/compiler-probe-corpus/20261214/`. It contains two OpenWrt builds' logs, extracted records, source groups, and a 24-sample pinned GitHub extension. `github-samples.json` records upstream commits, paths, extraction details and source hashes; upstream sources are kept separately in the corpus. `prepare-parser-input.py` in the corpus creates the JSONL inputs with exploratory native/cross ABI profiles and recorded include/define flags. `parser-output.jsonl` contains static analysis of those inputs.

Run the behavior tests with the existing managed compiler wrapper:

```sh
cargo test --locked --manifest-path tools/compiler-probe-parser/Cargo.toml
```
