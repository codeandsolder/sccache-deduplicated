# AGENTS.md

Writing this file is not a statement for or against using AI coding agents.
People are using them on this repository either way, so this file exists to make
sure that when they do, the rules of the project are actually followed.

If you are driving an agent here, you are responsible for its output. Read the
diff before you send it.

Answers to the reviewers should be done by a human, not an agent.

## 1. A PR needs tests

New behavior or a bug fix comes with a test:

- compiler argument parsing, hashing, cache key computation: a unit test in the
  `mod test` block of the file you changed (`src/compiler/gcc.rs`,
  `src/compiler/nvcc.rs`, `src/compiler/native.rs`, ...)
- end-to-end behavior (real compiler invocation, cache hit/miss, server
  lifecycle): `tests/system.rs`, `tests/native_dist.rs`,
  `tests/sccache_cargo.rs`, `tests/dist.rs`, ...

A new compiler flag is not "just a one-liner": if it changes what ends up in the
cache key, it needs a test that would catch getting it wrong. A wrong cache key
silently hands users someone else's object file.

Tests should assert externally meaningful behavior and contractual resource
bounds, not incidental implementation details. Do not freeze private field
layouts, pipeline stage counts, exact reference counts, or storage filenames
unless they are themselves required contracts. Prefer artifact comparisons,
semantic cache outcomes, and observable failure and recovery behavior.
Consolidate redundant coverage while retaining distinct edge cases.

No tests, no merge.

## Cache policy

Cache reuse and preparation latency are functional requirements. Construct
managed actions from immutable input identities and track actual changes to
mutable dependencies. Do not require repeated qualification of immutable
inputs, hypothetical host changes, arbitrary timestamp maturity, or byte
reproducibility of incidental outputs. Host CPU capabilities are stable for
the lifetime of the host-local memo. Normal requests retain the first valid
result, including incidental clocks, random names, and profiling reports;
explicit recache requests execute again. Do not conflate an inability to
normalize an action across coordinates with an inability to cache that exact
action or execute it remotely.

Diagnostic paths, verbose diagnostics and informational reports are incidental
result data. Never replay a compilation, split cache identity, or reject
normalization to preserve their spelling. Cached diagnostics may use canonical
or producer paths. Preserve exit status, actual dependencies, program-visible
paths and output delivery semantics.

New cache bypasses must have a concrete supported-use-case reason and a test
of the desired externally visible behavior. Warm-hit regressions should test
the absence of unnecessary compiler launches, not merely the final hit count.

## 2. Keep the PR description short

Describe the problem being solved and what changed. That is all.

- No generated walls of text, no bullet-point summaries of every hunk, no
  emoji-headed sections.
- Title: `<area>: <what changed>`, e.g. `nvcc: fix dryrun parsing for CUDA 13.3`.
- Write issue reports, PR descriptions and replies to reviewers in your own
  words. The point of review is to check that a human understands the change.

## 3. Keep the code quiet too

Comments explain why, not what. Do not narrate the diff in the source, do not
leave "// Step 1: ..." scaffolding behind, and do not add doc comments that only
restate the function signature. Match the density of the surrounding file.

## 4. Run what CI runs

Use the dated nightly in `rust-toolchain.toml` and the existing managed sccache.
Run formatting and the relevant regression tests locally; the required shared
single-pass checks are defined in `.github/workflows/rust-skills2-strict.yml`
and `.github/workflows/ci.yml`. Use their exact feature/target scopes for
whole-workspace validation. Do not add blanket lint overrides or independent
redundant compile lanes. Fix strict lint diagnostics or document a narrow
`#[expect]` when a specific exception is justified.

Also keep in mind:

- All product workspace crates inherit edition and compiler-release metadata.
  The dated nightly is the supported toolchain; no independent stable MSRV is
  promised. Advance the workspace compiler release line with a toolchain bump.
- Native execution is mandatory for compilation. Preserve the supported
  client/peer feature combinations and the Windows response-file tests.
  The scheduler catalog and worker CAS are not interchangeable stores.
- New dependencies need a reason in the PR description. `Cargo.lock` is
  committed and CI builds `--locked`.
- Some tests need real compilers (gcc, clang, msvc, nvcc) or a running server;
  if you skipped a test locally, say so instead of claiming it passed.

## 5. Read the docs already in this repo

Before changing anything, look at the Markdown files here - they are the actual
rules, this file is only a pointer:

- `README.md` - usage, supported compilers, build and install, toolchain
- `docs/Architecture.md` - client/server split, how a compilation is cached
- `docs/Caching.md`, `docs/Configuration.md`, `docs/NativeCache.md` - cache
  layout and configuration; update these when you add or change a config knob
- `docs/Distributed.md`, `docs/DistributedQuickstart.md` - the scheduler/server
  side, read before touching `src/dist`
- `docs/Rust.md`, `docs/Xcode.md`, `docs/ResponseFiles.md` - compiler-specific
  behavior
- `docs/Releasing.md`
