# Rust compilation

Rust invocations use the same scheduler-owned execution and native CAS as C
and C++. There is no local compiler-result or link fallback. The client
performs compiler queries and dependency-information discovery; the actual
artifact-producing compiler invocation runs on a worker.

The native path supports Rust library and metadata outputs and, on the pinned
nightly toolchain, split linking for executables, tests, procedural macros,
static libraries and dynamic libraries. Incremental rustc is not supported.
Use the managed Cargo launcher, which supplies the compiler/runtime contract
and handles intermediate artifact leases.

## Inputs and result identity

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
  directory. Clippy records that directory in dep-info; the worker receives
  the canonical path and the selected policy files, whose contents remain
  inputs. Clippy's nearest policy directory is discovered starting from
  `CLIPPY_CONF_DIR`, then `CARGO_MANIFEST_DIR`, then the working directory.
  The nearest configuration and competing filename at that directory are
  included in the inputs. Cargo's `CARGO_PKG_RUST_VERSION` is part of Clippy's
  execution environment and identity even if dep-info does not report it.
  Other explicitly observed variables, including temporary paths,
  retain the original value, using a physical input layout where necessary. Without canonical
  execution, the original paths are retained.
- Delivery timestamps in declared Cargo generated-artifact roots are
  normalized in the actual worker input tree. Other source metadata is
  preserved. Worker service environment variables are not inherited.
- Dep-info and artifact notifications are delivery metadata constructed at
  the caller. The cached artifact-producing emit set excludes dep-info.

## Linking

When no crate type is passed, rustc's root parser supplies the effective
crate attributes (including injected attributes), and its target query
filters unsupported crate types. The linker invocation count is carried
with the compilation plan rather than reconstructed from argv.
Rustc codegen produces a leased generated tree. A scheduler-owned planning
action captures rustc's linker invocation and precisely selected file
operands, including driver-wrapped options. Rustc's private generated files
are recreated during the final link action; the caller does not search for
them. The final link action consumes the codegen result and declared native
linker inputs through the same CAS, and publishes only the requested outputs.
Codegen, link planning and linking each have independently reported action
identities. Statistics count actions, not just compiler invocations.

See [native compilation architecture](Architecture.md) and
[native cache](NativeCache.md).
