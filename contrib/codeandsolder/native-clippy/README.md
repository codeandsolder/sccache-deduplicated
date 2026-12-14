# Native Clippy metadata consumer

The native Rust planner resolves the workspace once. For a selected compilation unit it projects the metadata consumed by Clippy's Cargo lints: workspace publication metadata and feature names, wildcard registry requirements in that unit's own package, and duplicate versions reachable through normal dependencies of that unit. Build/dev edges cannot create a normal dependency path. Package identities are deduplicated after traversing the actual host/target units. The JSON is location independent and content addressed in the build lease.

The driver receives `--sccache-clippy-metadata PATH`. Its input is included in compiler discovery, cache identity, and worker inputs; the rustc-only link stage does not see this option. The driver consumes the metadata without spawning Cargo, including when a workspace has multiple members. The wildcard check uses the compiled package, not the first workspace package; duplicate versions reflect the selected unit rather than unrelated resolution edges. Other Clippy passes are unchanged. Without metadata, enabled Cargo lints explicitly report the missing context.

## Building the pinned driver

`build RUST_SOURCE_CHECKOUT RUSTUP_TOOLCHAIN SCRATCH_DIRECTORY ABSENT_OUTPUT_DIRECTORY` creates a standalone driver bundle through the managed Cargo launcher. It verifies the pinned Rust revision and toolchain commit, extracts the upstream Clippy sources into a temporary directory, applies `driver.patch`, copies the shared schema, and uses the checked-in standalone `Cargo.lock` (seeded from the pinned upstream Rust lockfile; independent security updates are resolved with Cargo against the extracted Clippy manifests). It builds with the installation-relative ELF runpath and emits a checksummed driver, ELF metadata and build receipt. Temporary sources and target directories are removed. The selected Linux Rustup installation must contain the matching `rustc-dev` component and Cargo; it is not modified by the script.

The detached lockfile must be resolved against the patched upstream manifests, not the repository root workspace. To update a dependency without compiling the driver, run:

```sh
contrib/codeandsolder/native-clippy/update-lock /path/to/pinned/rust /path/to/scratch -p url --precise 2.5.9
```

The update and build share `prepare-source`, including revision verification, patch application, and schema installation. The update verifies the complete locked Cargo metadata graph before atomically replacing the checked-in lockfile. Arguments after the scratch directory are forwarded to `cargo update`.

`apply` is also available for developing against a checkout at the source commit derived from the native dated pin in `rust-toolchain.toml`. It applies the patch and copies the shared input schema.

## Installing and selecting the companion

`install BUNDLE_DIRECTORY RUST_SYSROOT` validates the bundle's exact hashes, source receipt, pinned compiler version and host, native metadata ABI, and reported sysroot before atomically installing `bin/sccache-clippy-driver` beside `bin/rustc`. It does not replace `bin/clippy-driver`, alter Rustup's selection, or duplicate the installed target libraries. Use the actual compiler installation, e.g.:

```sh
toolchain=$(scripts/repository-rust-toolchain contrib/codeandsolder/native-clippy)
rustc_path=$(rustup which --toolchain "$toolchain" rustc)
contrib/codeandsolder/native-clippy/install /path/to/qualified/bundle "$(dirname "$(dirname "$rustc_path")")"
```

The native frontend selects the companion from the exact selected compiler's sysroot and requires its ABI and full verbose compiler version to match. It always supplies native metadata; a missing or incompatible companion is an error, not permission to invoke Cargo. Stock `cargo clippy` remains independent and uses the original stock Clippy. When the pinned Rust revision changes, rebuild and qualify the matching companion before native Clippy use.

`qualify SCCACHE_BINARY RUSTUP_TOOLCHAIN EVIDENCE_DIRECTORY` exercises normal managed `native-rust` toolchain selection in an isolated two-member workspace: lint from an unselected sibling, cache replay, deny behavior, and sibling-only metadata invalidation. It requires the matching installed release on the shared daemon and workers. It never uses a local compiler fallback or a separate daemon.

### CAS-managed installations

Package an already qualified bundle against the official channel manifest for its exact compiler:

```sh
sccache --peer native-package-clippy \
  --bundle /path/to/qualified/bundle \
  --manifest /path/to/channel-rust.toml \
  --archive /path/to/native-clippy.tar.zst \
  --upstream toolchains --path native-clippy.tar.zst
```

Publish the archive at the configured upstream and install the command's TOML output into a root-owned companion catalog on the build daemon. Combine records for different compiler archives in the same catalog.

```toml
[dist]
native_clippy_catalog = "/etc/sccache/native-clippy.toml"
```

The catalog binds the exact rustc archive checksum to the companion archive checksum, compression and origin. The daemon imports the component through its existing CAS acquisition path only when Clippy is requested. Ordinary Rust compilation does not need the companion or stock Clippy. Packaging validates the bundle checksums and compiler receipt without executing either compiler. Qualification remains a separate required release step.
