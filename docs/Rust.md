# Rust compilation

Rust invocations use the same scheduler-owned execution and native CAS as C
and C++. There is no local compiler-result or link fallback. The client
performs compiler queries and dependency-information discovery; the actual
artifact-producing compiler invocation runs on a worker.

The native path supports Rust library and metadata outputs and, with unstable compiler
options enabled (nightly or caller-authorized bootstrap), split linking for executables, tests, procedural macros,
static libraries and dynamic libraries. The native worker supports an advisory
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
semantic key and runtime receipt therefore describe the same invocation.
Codegen partitioning and opaque or linker scheduling options remain inputs.

Ordinary Rust library codegen uses a private, fixed worker output directory.
Only the typed output-directory operand and declared artifact destinations
are relocated; dependency search paths and other input operands retain their
original mapping. Opaque compiler code, exact output naming, native linking,
and path-sensitive coverage retain their execution layout.

- The compiler's dependency information declares selected source and binary
  inputs. Explicit extern paths and name-only extern search operands retain
  their distinct meanings. Unselected files in dependency search directories
  are not copied merely because they exist.
- Additional files consumed by a build can be declared in
  `[package.metadata.sccache]` using `inputs = ["path/to/file"]` (relative to
  the package manifest). Undeclared ambient filesystem contents are not
  supplied to the compiler.
- Environment observations reported by rustc distinguish absent, empty and
  populated values. The managed canonical layout intentionally realizes
  Cargo build paths in the worker's stable filesystem namespace; the key
  describes those realized values, including the managed Clippy policy
  directory. The pinned Clippy driver tracks its configuration for Cargo's
  rebuild decisions independently of explicit source environment observations.
  A frontend-only probe separates these roles for non-opaque compilations:
  Cargo receives the original dep-info, while result identity uses effective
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
- When active Clippy lints consume Cargo metadata, discover the actual
  manifest graph with the effective compiler environment. Verify that Cargo
  produces the same graph in a sparse, relocated filesystem namespace before
  using relocated metadata identity. Compare all metadata fields, translating
  only Cargo's typed paths and path package IDs; workspace-relative output
  defaults can be recomputed at the relocated root. Hash the graph actually
  realized by the projection. Metadata discovery has no procfs mount, so
  masked procfs entries in rootful caller containers cannot prevent the
  nested sandbox from starting. A seccomp filter seals namespace creation
  without writing the caller's read-only /proc/sys. Worker compiler isolation
  is unchanged.
  If the projection cannot be verified (for
  example, an absolute dependency path names the original checkout), retain
  the literal graph and independently canonicalize compiler leases where
  possible. Presence-only files do not contribute unrelated contents to
  compiler identity; independently read files still contribute their bytes.
  Different selected extern contents remain distinct compiler inputs.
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

## Authoritative Nextest observation

The native observer understands the structured `libtest-json-plus` 0.1
stream from the pinned Nextest 0.9.152 release. It does not interpret
Nextest's filter DSL, reschedule tests or execute a second test pass.

A diagnostic invocation is:

```sh
cargo nextest list --message-format json [shared build and filter arguments] > listing.json
sccache --native-nextest-observe listing.json report.json 67108864 -- [same build and filter arguments]
```

Use a fresh report path. Supply the actual profile, features, target and
filter arguments to both commands. Managed Cargo may place test binaries in
leases outside its nominal target directory; their reported absolute paths
are delivery coordinates, not native execution authority. The second command invokes Nextest once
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
With caller-authorized unstable options, rustc codegen produces a leased
and independently reusable generated tree. Its final `-Zlink-only` action
uses the same live linker continuation as a complete source action on stable
rustc: the compiler waits at a relay while the origin resolves the actual
native dependency closure. No separate linker planning action is admitted.
When an observed continuation changes the immutable root or output contract,
the worker restarts that action against the newly verified namespace before
approving its receipt. A split-link restart retains the generated codegen
lease; it does not rerun code generation. Whole-source execution needs no
unstable flags or bootstrap override.

Internal compiler introspection may use unstable print-only options to
discover crate types, target properties and output names. Source dependency
discovery retains the caller's compiler permission.

Discovery records precisely selected operands, including driver-wrapped
options. Private generated files remain worker-owned; the caller does not
search for them. The driver's print-only planning query represents verified
worker-generated operands with private, existence-only placeholders; a query
that reads their contents is rejected, and the reported operands are mapped
back into the worker namespace before closure discovery. COFF targets such
as UEFI use the selected linker's case-insensitive slash/dash option grammar
and response-file quoting, not GNU ld path heuristics. Explicit search paths,
input files, and output operands are classified separately; original linker
arguments are retained.

Compiler-qualified split-link metadata and archive candidates need not be
admitted provisionally. Actual linker selection and runtime observations
establish required caller inputs. Rust archives may use a qualified
native-link representation only when their current compiler and linker roles
permit it; opaque and independently used inputs retain exact bytes. The
receipt records final caller input ownership and archive representation, and
replay requalifies them against current caller inputs. Both split and whole
linking deliver the actual verified output contract, including linker
companions.

A live continuation publishes its approved linker invocation snapshots,
runtime observations and final admitted input seed as a discovery receipt.
The final result is keyed by the fully resolved evidence. A warm discovery
is revalidated against the current origin before the result is reused. An
ordinary cold split compile has two independently reported actions (codegen
and link); whole-source linking has one. Completed action reports survive
namespace replanning, physical replay and later failures. Statistics count
completed actions, not just compiler invocations.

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
  disambiguators and the native Clippy metadata operand. A changed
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
warm/cold current-source diagnostics. For qualified rustc private split-link schemas, incremental codegen normalizes
the invocation nonce in serialized module paths and generated filenames
together, canonicalizes unordered metadata collections and removes only
source-map positions unused by link-time native-library configuration.
Embedded crate metadata, library ordering, diagnostic provenance, dependency
paths and object bytes remain intact. The downstream link action hashes and
materializes the actual normalized intermediate tree. Unknown compiler
schemas, explicit split-debug/save-temps modes and conflicting output
namespaces retain exact original bytes. Normalization has a scoped action
and result identity version; unrelated cache entries remain reusable. The
release requires a coordinated worker/scheduler/client upgrade so older
workers cannot publish unnormalized trees under the new contract.
Patched native Clippy integration, dependency-change workloads and workload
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
