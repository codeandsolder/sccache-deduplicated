# Rust compilation

Rust invocations use the same scheduler-owned execution and native CAS as C
and C++. There is no local compiler-result or link fallback. The client
performs compiler queries and dependency-information discovery; the actual
artifact-producing compiler invocation runs on a worker.

The native path supports Rust library and metadata outputs, executables, tests,
procedural macros, static libraries and dynamic libraries. Production compilation
and linking use one rustc invocation on both stable and nightly toolchains. The native worker supports an advisory
rustc incremental session, independent of exact output caching. The native
planner enables it for mutable development/test/check/Clippy packages and
honors profile/configuration overrides; immutable package sources and
bitcode/LTO-consuming actions use ordinary compilation. Stock Cargo selects
its own incremental policy; the native compiler adapter consumes the
incremental directory argument without materializing it on the caller.
Use the managed Cargo launcher, which supplies the compiler/runtime contract
and handles intermediate artifact leases.

The native planner validates the complete mutable path dependency closure
against the lockfile before acquiring registry or Git package trees. It
propagates workspace feature requests across path edges, includes inactive
target declarations, excludes non-member dev dependencies, and rejects
obsolete locked edges consistently with its exact workspace lock policy.
For path patches reached through immutable packages, preflight validates
required and declared edges without guessing the immutable parents' feature
requests; the active graph resolves those requests after source acquisition.

Cargo-owned manifest lints in `[lints.cargo]` are not compiler arguments.
The native planner suppresses them for consumed immutable registry and Git
dependencies, while preserving all compiler lint namespaces and ordering.
Affirmative Cargo-owned policy on a selected or active path package is reported
as unsupported before compilation until native package-level lint evaluation
is implemented; the planner does not silently claim to enforce that policy.
Explicit allow-only Cargo policy does not require such an evaluator.

## Compiler identity in telemetry

Rust compile and key-component traces report the compiler version, release,
commit, LLVM version, compiler host and effective target as readable
attributes. Key-component spans additionally describe the selected compiler
executable and library basenames with their exact content digests. These
attributes do not enter the cache key; content-based fingerprints still
distinguish different compiler implementations and dependencies.

## Inputs and result identity

For qualified modern rustc library/metadata invocations without opaque compiler
code or native linking, caller job limits are validated during dependency
discovery but worker execution uses its own default scheduling. Both the
semantic key and declared execution therefore describe the same invocation.
Codegen partitioning and opaque or linker scheduling options remain inputs.
Older rustc versions use stable ordering for independent `--cfg` predicates
without rewriting their codegen or scheduling options.

Ordinary Rust library codegen uses a private, fixed worker output directory.
Only the typed output-directory operand and declared artifact destinations
are relocated; dependency search paths and other input operands retain their
original mapping. Opaque compiler code, exact output naming, native linking,
and path-sensitive coverage retain their execution layout.

- The compiler's dependency information declares selected source and binary
  inputs. Explicit extern paths and name-only extern search operands retain
  their distinct meanings. Unselected files in dependency search directories
  are not copied merely because they exist.
- With stable rustc, a dependency-only query cannot expand source-level
  `#[link]` attributes. When bundling archives into rlibs/staticlibs, the
  fallback admits the first `.a` or `.lib` of each name found in explicit
  native search paths. It does not hash shadowed files or scan recursively.
  Qualified nightly invocations retain exact compiler-expanded selection.
- Additional files consumed by a build can be declared in
  `[package.metadata.sccache]` using `inputs = ["path/to/file"]` (relative to
  the package manifest). Undeclared ambient filesystem contents are not
  supplied to the compiler. Untracked environment inputs of direct compiler
  extensions can likewise be declared with `environment = ["VARIABLE"]` in
  that metadata. Ordinary `env!` and `option_env!` observations need no
  declaration. Ambient orchestration variables are not implicit macro inputs.
- Environment observations reported by rustc distinguish absent, empty and
  populated values. The managed canonical layout intentionally realizes
  Cargo build paths in the worker's stable filesystem namespace; the key
  describes those realized values, including the managed Clippy policy
  directory. The pinned Clippy driver tracks its configuration for Cargo's
  rebuild decisions independently of explicit source environment observations.
  One frontend-only dependency probe separates these roles for non-opaque
  compilations; driver bookkeeping is reconstructed for Cargo while result
  identity uses effective
  lint arguments, driver mode and selected policy files. Disabled lint passes
  do not consume policy or workspace metadata. Explicit `clippy-driver --rustc`
  passthrough does not consume driver-only arguments or synthetic environment
  tracking; real Rust source environment observations are retained. Clippy's nearest policy directory
  is discovered starting from
  `CLIPPY_CONF_DIR`, then `CARGO_MANIFEST_DIR`, then the working directory.
  The nearest configuration and competing filename at that directory are
  included in the inputs. Cargo's `CARGO_PKG_RUST_VERSION` is part of Clippy's
  execution environment and identity even if dep-info does not report it.
  Other explicitly observed variables, including temporary paths,
  retain the original value, using a physical input layout where necessary. Without canonical
  execution, the original paths are retained.
- Rust argument relocation is operand-aware: source paths, externs, search
  directories, explicit targets and profile inputs use the same path mapping
  for identity and execution. Literal cfg predicates, crate metadata, runtime
  profile destinations and user remap destinations retain their exact bytes.
  Only the source side of an absolute remap prefix is relocated. A prefix
  crossing independently relocated roots or indistinguishable aliases retains
  the physical namespace unless the substitution commutes with the layout.
  Opaque linker and LLVM argument languages retain the exact physical
  namespace rather than having embedded strings guessed to be file operands.
  Compiler result identity follows this argument contract.
- Expanded Rust arguments remain in the action declaration. The worker lowers
  large command lines and literal at-sign operands to deterministic private
  response files after verifying the declared root. Incremental identities,
  archive normalization and early artifact delivery therefore observe logical
  compiler arguments rather than response-file names.
- Delivery timestamps in declared Cargo generated-artifact roots are
  normalized in the actual worker input tree. Other source metadata is
  preserved. Worker service environment variables are not inherited.
- The native input tree can mix relocated workspace, sysroot and Cargo
  roots with system files at their literal paths. Procedural macro discovery
  observes dynamic loader inputs; their contents and paths remain inputs
  without forcing an unrelated Cargo intermediate lease into the result
  identity. Unmapped Unix inputs retain their symlink topology.
- Managed Clippy uses the stock driver and Cargo from the selected Rust
  distribution. The frontend prepares the workspace-level Cargo metadata
  inputs before dispatching lint actions. Only these actions receive Cargo,
  the necessary workspace/cache inputs, and a private writable Cargo home.
  Cargo resolves metadata offline on the worker; the native planner still
  schedules compiler actions. Ordinary Rust compilation does not depend on
  Cargo, including opaque procedural-macro actions.
- Dep-info and artifact notifications are delivery metadata constructed at
  the caller for normalized Cargo invocations. A link-aware dependency query
  also supplies the compiler-selected linked output basenames, avoiding a
  separate filename query. Exact-output invocations instead
  retain the requested emit destinations, including dependency files, in the
  remote output contract. Explicit sysroots use exact physical path identity;
  compiler-selected binary dependencies are packaged by content, without
  replacing the caller’s sysroot with the installed compiler sysroot. This
  includes Kbuild’s intentionally empty `--sysroot=/dev/null`. Kbuild’s
  explicitly supplied `RUST_MODFILE` is a literal compiler input: Linux’s
  module procedural macro reads it without recording a rustc environment
  dependency. Preserve the value for discovery and remote execution and
  distinguish different module paths in result identity. The compiler’s
  implicit codegen directory remains privately writable even when all final
  outputs have explicit destinations; temporary objects are not published.

## LLVM coverage source paths

Native Rust compilations with `-C instrument-coverage` retain the canonical
source-map working directory instead of collapsing it to `/sccache/cwd`.
The same logical source has the same path in an equivalent relocated checkout.
Coverage consumers must use the following inverse mappings:

| Logical root | Source on the reporting host |
| --- | --- |
| `/build` | Workspace root (including nested member paths) |
| `/cargo/registry/src` | Cargo registry source tree (or the corresponding ephemeral registry source root) |
| `/cargo/git/checkouts` | Cargo git checkout tree |
| `/target` | Cargo target directory |
| `/intermediate` | Separate Cargo build directory, when present |
| `/rust` | Compiler sysroot |

In particular, map `/build` to the workspace root, not to the current
package directory. For example, `llvm-cov show -path-equivalence=/build,/path/to/workspace`
resolves workspace source files. Registry and git sources are not workspace
coverage; use separate mappings to display them. Generated Rust files retain
their Cargo unit directory rather than the ordinary per-invocation
`/generated` alias.

If the compiler must preserve physical input paths (for example because a
source explicitly observes a physical environment value), coverage also
preserves those paths and the cache key distinguishes that layout. Explicit
compiler remaps retain their normal rustc precedence.

## Native compiler provenance

For a build whose test-impact evidence will be collected, select a fresh
caller-owned directory in the compiler configuration:

```toml
client_side_mode = true

[dist]
native_provenance_directory = "/absolute/path/to/this-build/provenance"
```

This caller-owned mode uses the existing native daemon connection and its
execution policy. A direct, non-caller-owned daemon may instead configure
the same option in its own startup configuration. Do not mix observation
sessions in one directory or load a graph while compilers are still running.
Shared-daemon jobs currently do not receive per-build provenance configuration.

With the option unset, the compiler does not capture additional evidence.
With it set, every successfully delivered native stage records its exact
admitted execution contract and result manifest, even on a semantic cache
hit. The journal stores immutable input-tree and result metadata once by
content identity and publishes action records atomically. It does not retain
source or artifact payloads, raw arguments, or environment values. A cache
hit describes the current admitted request, not the original execution.

The provenance graph verifies all referenced manifests, reconstructs actual
root composition, mounts and stdin, and joins artifact inputs to candidate
producers by content digest and length. It includes immutable reference
observations for leased intermediates. Identical bytes can have multiple
producers or also be an ordinary source file: a matching digest alone is
not proof of a causal producer. The observation records the actual compiler
namespace aliases and typed Rust extern operands. Ordinary Rust library
outputs are recognized from the parsed crate/emit contract, not filename
suffixes alone. A consumer can refine their bytes only at a declared extern
operand and when every matching producer agrees on the artifact role.
Split-codegen inputs additionally require the exact verified generated tree
admitted as the link action's working layer. Compile-time executables,
implicit or unclassified output roles, and conflicting candidates stay
content-sensitive. Missing evidence must never authorize test exclusion. The journal is an observation input for the native test-impact
runner, not a separate compiler cache or a complete-run attestation.

## Managed Nextest discovery in CI

Inside a managed Linux runtime, the native Cargo entrypoint supports the canonical providers' exact pinned Nextest 0.9.154 or 0.9.155 `list --list-type binaries-only --message-format json` and `run --binaries-metadata FILE`. Nextest chooses the package/target/filter scope, reads the resolved package graph, and consumes actual native compiler publications. Its Cargo and compiler subprocesses use the managed frontend; there is no stock Cargo build. This route does not implement other plugins or standalone Nextest outside a leased runtime.

Set an isolated `CARGO_TARGET_DIR` per independent suite. The bridge owns its marked `sccache-nextest` child and marks a genuinely empty target root before creating that child, so later persistent Cargo commands such as `cargo doc` may use the same target. Keep the inventory metadata outside the target when mixing those commands. A nonempty unmarked caller-owned root (including a legacy inventory) is never retroactively claimed; Nextest still owns only its private child there. The shared target-directory lock serializes list/run with persistent output and clean. A successful list replaces the previous inventory under that target. Failed lists do not discard the last successful inventory. Prebuilt runs retain build-script data, runtime libraries and integration-test child executables. Ordinary compiler intermediates still expire with the compiler lease. Doctests remain a separate `cargo test --doc` pass.

## Authoritative Nextest observation

The native observer understands the structured `libtest-json-plus` 0.1
stream from the pinned Nextest 0.9.152 release. It does not interpret
Nextest's filter DSL, reschedule tests or execute a second test pass.

The optional observer consumes a **prebuilt** Nextest inventory and its
matching package metadata. It never starts Cargo or builds a second graph.
The managed native frontend is the ordinary build/test execution path.
For a separately prepared Nextest inventory, a diagnostic invocation is:

```sh
cargo-nextest nextest list --cargo-metadata metadata.json --binaries-metadata binaries.json --message-format json [filter arguments] > listing.json
sccache --native-nextest-observe listing.json report.json 67108864 metadata.json binaries.json -- [same filter arguments]
```

Use a fresh report path and the same prebuilt metadata, profile and filter
selection for listing and execution. Inventory paths must remain live for
the entire run. The observer invokes the standalone Nextest executable once
with its structured reporter, forwarding stdout/stderr and returning its
actual exit code. The optional JSON observation retains exact admitted
test IDs, terminal status, retry count, final-attempt duration and missing
outcomes; a parser error is reported separately. Reporter aliases and retry
suffixes that cannot be uniquely attributed are rejected. The CLI report
is not bound to a native action inventory and is diagnostic only; the Rust
API can bind an exact inventory before launch for shadow comparison.
It does not synthesize native successful execution receipts, publish a
baseline or change the authoritative execution policy.

## Native test baseline persistence

A successful authoritative test inventory can be sealed into a versioned
baseline archive. It retains the original admitted action declarations,
scope/attempt identity, complete success receipts, mapped function extents,
optional coverage observations and deduplicated source dependency maps.

The native store can publish this archive and the previous exact source tree
as one immutable result, using existing CAS staging, publication and
eviction. Already resident source blobs are referenced rather than uploaded
again. A coordinator supplies the trusted action/result handle; restoration
verifies the archive digest, complete inventory, source identity and coverage
bindings. The loaded source tree retains a result lease and exposes old
bytes on demand for verified line diffs. Evicted evidence is a miss, not
permission to omit tests.

The archive is not an attestation from an untrusted runner, a new mutable
cache index, or a selection gate. Cross-run transport of the trusted handle
and actual Nextest orchestration are separate integration steps.

## Linking

When no crate type is passed, rustc's root parser supplies the effective
crate attributes (including injected attributes), and its target query
filters unsupported crate types. The linker invocation count is carried
with the compilation plan rather than reconstructed from argv.
The complete source action declares the selected toolchain, native linker
inputs, and companion outputs before admission. The worker runs rustc and its
normal linker invocation once. Whole-source execution needs no unstable flags
or bootstrap override.

Internal compiler introspection may use unstable print-only options to
discover crate types, target properties and output names. Source dependency
discovery retains the caller's compiler permission.

Origin preparation resolves declared native inputs, including response files,
linker scripts and thin-archive references. Private generated files remain
worker-owned. COFF targets such as UEFI use the selected linker's grammar and
response-file quoting. Explicit search paths, input files, and output operands
are classified separately; original linker arguments are retained.

Planned mutable packages select the crate source operand and its module/include
closure before execution. Other targets in the same package do not implicitly
participate. The package manifest, explicitly declared auxiliary inputs and
graph-owned prerequisite artifacts are separate inputs; generated build output
directories are separate graph edges. File-local, textually scoped single-arm
`macro_rules!` literal captures can forward file names through nested calls to
`include!`, `include_bytes!` and `include_str!`. A single flat repeated list
of `identifier => literal` pairs can expand a single repeated body. Identical
explicit `cfg` guards on a definition and invocation are supported without
assuming feature values or resolving unmatched shadows. Substitution and list
size are bounded; paths requiring unsupported expansion (including qualified,
imported, nested or other repeated macro patterns) must still be declared in
package metadata. Immutable registry
packages retain their selected source tree, and their reachable Rust sources
select the program environment inputs.
Native link candidates and the selected toolchain are inputs to the action.

Metadata-only API checks issued by a build script can reuse the same declared
worker action without an origin compiler pass. Admission requires a source
from the authenticated immutable registry package, a managed host toolchain,
and a bounded leaf source without module loading, user macros or unknown
attributes. Literal environment reads are explicit inputs. Both metadata and
dep-info come from the real worker compilation. Changes to source or the
environment change the action; opaque source, mutable checkouts and unsupported
options keep ordinary discovery. No crate names or known source hashes select
this path.

One cold whole-source compilation has one compiler execution, regardless of
the number of linker operands. Cache lookup uses the declared result identity;
there is no linker discovery receipt or replay. Statistics count completed actions.

See [native compilation architecture](Architecture.md) and
[native cache](NativeCache.md).

### Metadata pipelining

The native planner requests metadata alongside the archive for Rust library
producers that have metadata-compatible consumers. Such consumers may start
after the required immutable `.rmeta` has been verified, retained by the
build lease and atomically installed on the private intermediate filesystem.
Executable links, proc macros and other full-artifact dependencies still wait
for terminal success. A speculative consumer cannot release a terminal
dependency before its upstream producers succeed; producer failure fails the
build. Cache hits or unavailable early observations use normal completion.
Internal artifact notifications are excluded from cached diagnostics.

For comparison or troubleshooting, `--no-metadata-pipelining` selects complete
library dependencies and omits the additional early metadata outputs. It does
not disable distributed execution or the CAS.

## Incremental sessions

An exact action lookup always precedes execution. On an exact miss the worker
derives two advisory identities:

- The retention family describes the logical crate, target, phase, effective
  compiler options, canonical source coordinate and stable environment.
  Versioned dependency and generated-output paths, crate versions, compiler
  revisions and rustc metadata disambiguators do not themselves create
  additional retained families.
- The compatibility identity includes the toolchain tree, rustc metadata
  disambiguators. A changed
  content-addressed lint projection replaces the old retention family head
  without restoring its incompatible seed. An incompatible predecessor is
  retired when a successful successor is published.

All actual compiler inputs remain in the exact result identity. Native
planning uses version-independent disambiguators for local workspace
packages, including equivalent worktrees, and retains distinct identities
for external package versions that can coexist in a dependency graph.
Stock Cargo may change its disambiguator on a version change; this still
supersedes the old advisory head without assuming warm reuse. Extern binding
names and modifiers remain significant. A worker keeps one active session
per family. Concurrent builds have private workspaces; a late completion
cannot replace a head published by a more recently started build on that
worker. Publication generation, not semantic version order or Git ancestry,
determines supersession.

A selected CAS tree is leased, materialized as a private writable directory,
and bound to the reserved incremental path in the sandbox. The compiler
validates its own query and work-product cache. Neither this tree nor its
contents become part of the result manifest. Successful executions may
retain a new immutable session tree in the same worker CAS after exact
publication. The replacement and prior-tree invalidation are recorded
atomically. Superseded roots are immediately evicted unless leased or
still shared by another family or package; a durable retirement queue
retries pinned roots on maintenance, including after restart. Normal CAS
garbage collection reclaims unreferenced blobs without touching shared
exact results. Ordinary tree eviction removes the corresponding advisory
head. Reclaimable advisory sessions rank below exact results and ordinary
input trees under cache pressure. Retention and seed restoration failures do
not replace exact results.
There is no shared mutable compiler session or separate payload cache.

For recognized GNU Rust archives, the incremental output contract normalizes
the random invocation suffix in Rust object member names and their structured
rmeta-link references together, preserving member lengths, object contents
and symbol offsets. Unrecognized layouts and explicit split-debuginfo or
save-temps modes retain their original bytes.

Real sandbox tests verify cross-version query-graph loading, byte-identical
warm/cold metadata and rlibs, and a fat-LTO consumer of a normalized archive.
Stock Clippy also loads the previous query graph and produces identical
warm/cold current-source diagnostics. Split-link codegen publishes the original compiler-generated tree, including
the opaque .rlink and all referenced files. The link action uses the actual declared generated tree and native linker
inputs. All linker operands are declared before execution. No private serialization, filename or compiler revision qualification
is involved. Byte-level intermediate reproducibility is not a cache contract.
Stock Clippy integration, dependency-change workloads and workload
speedup require further qualification.
On a local compatible-head miss, the assigned worker can request a remote
seed. The scheduler probes live workers for the compatible identity and
leases the verified manifest and its closure; the receiver transfers only
missing CAS blobs directly from the owner. Discovery and transfer have a
separate advisory budget bounded by the estimated cold execution cost. A
missing, incompatible or uneconomic seed does not prevent cold execution.
Successful imports supersede the receiver’s older head using its local
generation ordering. A compatible local head avoids remote payload discovery,
but the worker observes remote predecessor stamps before compilation.
Previously verified stamps are also retained in the scheduler's bounded
metadata directory, so an offline worker need not respond to be superseded.
The snapshot stamp includes the persistent CAS incarnation, tree ID and
node-local generation; delayed/replayed invalidations and CAS resets cannot
delete a different incarnation.

Worker head publication and its outgoing notice are one durable transaction.
The scheduler verifies the producer and durably journals observed
predecessors before attempting compare-and-retire RPCs. Existing worker
heartbeats advertise pending announcements and trigger bounded retries of
unacknowledged retirement notices. The scheduler does not retire a still-
current predecessor without a verifiable successor. An imported replica
advertises its stamp but cannot retire another worker's head merely by being
imported. Ordinary cache pressure may evict these advisory heads and their
announcements. The scheduler directory has a bounded record count tied to
the result-catalog budget; stamps not yet announced or forgotten under
metadata pressure require a later live observation. Scheduler affinity
remains separate work.
