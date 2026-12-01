//! One immutable compiler-input inventory per compiled test workspace.
//!
//! The seed resides beside the test executables, in Cargo's disposable build
//! directory. Nextest runs a separate process for each test, so an OS lock
//! protects preparation and reopening. The input store has no result mappings.

use std::{
    env,
    fs::{self, File, OpenOptions},
    path::{Path, PathBuf},
    process::Command,
    time::Instant,
};

use anyhow::{Context, Result, ensure};
use sccache::{
    RELEASE_EPOCH,
    build_runtime::{NativeStore, SpacePolicy, TreeId},
    dist::pkg::ToolchainPackageBuilder,
};

/// Discover actual compiler installations, not the checkout or its build
/// outputs. Only installed compiler binaries and libraries are retained.
/// The receiver still discovers its own exact tree and checks content IDs.
fn toolchain_inputs() -> Result<ToolchainPackageBuilder> {
    let mut builder = ToolchainPackageBuilder::new();
    for compiler in ["gcc", "g++", "clang", "clang++", "cc", "c++"] {
        let Ok(path) = which::which(compiler) else {
            continue;
        };
        builder.add_executable_and_deps(path.clone())?;
        // GCC may invoke separate frontends, assembler and linker. Query
        // the installed driver; do not assume a distribution-specific path.
        for helper in ["cc1", "cc1plus", "as", "ld", "collect2"] {
            let output = Command::new(&path)
                .arg(format!("-print-prog-name={helper}"))
                .output()?;
            if !output.status.success() {
                continue;
            }
            let name = String::from_utf8(output.stdout)?;
            let name = name.trim();
            let candidate = Path::new(name);
            let resolved = if candidate.is_absolute() {
                candidate.is_file().then(|| candidate.to_owned())
            } else {
                which::which(name).ok()
            };
            if let Some(resolved) = resolved {
                builder.add_executable_and_deps(resolved)?;
            }
        }
    }

    // Rustup's proxy is not the selected compiler. Its real sysroot includes
    // the host LLVM/rustc DSOs and every installed target's standard libraries.
    let rustc = env::var_os("RUSTC").unwrap_or_else(|| "rustc".into());
    let output = Command::new(rustc).args(["--print", "sysroot"]).output()?;
    ensure!(output.status.success(), "discover installed Rust sysroot");
    let sysroot = PathBuf::from(String::from_utf8(output.stdout)?.trim()).canonicalize()?;
    for name in ["rustc", "clippy-driver"] {
        let path = sysroot.join("bin").join(name);
        if path.is_file() {
            builder.add_file(path)?;
        }
    }
    let lib = sysroot.join("lib");
    for entry in fs::read_dir(&lib)? {
        let path = entry?.path();
        if path.is_file() {
            builder.add_file(path)?;
        }
    }
    for entry in fs::read_dir(lib.join("rustlib"))? {
        let target = entry?.path();
        for name in ["bin/rust-lld", "bin/rust-objcopy"] {
            let path = target.join(name);
            if path.is_file() {
                builder.add_file(path)?;
            }
        }
        for name in ["lib", "bin/gcc-ld"] {
            let path = target.join(name);
            if path.is_dir() {
                builder.add_dir_contents(&path)?;
            }
        }
    }
    Ok(builder)
}

fn prepare(seed: &Path) -> Result<TreeId> {
    let start = Instant::now();
    if seed.exists() {
        fs::remove_dir_all(seed)?;
    }
    fs::create_dir_all(seed)?;
    let store = NativeStore::open(&seed.join("store"))?;
    let mapping = toolchain_inputs()?.into_native_mapping()?.prepare()?;
    let lease = mapping.import(&store)?;
    let id = lease.id();
    let stats = store.stats()?;
    ensure!(
        stats.actions == 0 && stats.results == 0,
        "seed contains action results"
    );
    eprintln!(
        "prepared compiler input seed: {} blobs, {} logical bytes in {:.2?}",
        stats.blobs,
        stats.logical_bytes,
        start.elapsed()
    );
    drop(lease);
    drop(store);
    // A killed preparation has no ready marker. The next lock owner rebuilds
    // it instead of treating a partial store as the reusable inventory.
    let mut marker = tempfile::NamedTempFile::new_in(seed)?;
    serde_json::to_writer(&mut marker, &id)?;
    marker.persist(seed.join("ready.json"))?;
    Ok(id)
}

fn build_directory() -> Result<PathBuf> {
    Ok(env::current_exe()?
        .parent()
        .context("test executable has no directory")?
        .to_owned())
}

/// Keep fixture stores and worker scratch on the seed's filesystem even
/// when source fixtures and their short Unix socket paths live on tmpfs.
pub(super) fn fixture_storage() -> Result<tempfile::TempDir> {
    Ok(tempfile::Builder::new()
        .prefix("fixture-store-")
        .tempdir_in(build_directory()?)?)
}

pub(super) fn service_command(binary: impl AsRef<Path>) -> Command {
    let mut command = Command::new(binary.as_ref());
    command.env_clear();
    for key in ["PATH", "LLVM_PROFILE_FILE", "LD_LIBRARY_PATH"] {
        if let Some(value) = env::var_os(key) {
            command.env(key, value);
        }
    }
    command
}

pub(super) fn initialize(destination: &Path, space: SpacePolicy) -> Result<()> {
    let start = Instant::now();
    let build = build_directory()?;
    let seed = build.join(format!("fixture-toolchain-inputs-{RELEASE_EPOCH}"));
    let lock = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(build.join(format!("fixture-toolchain-inputs-{RELEASE_EPOCH}.lock")))?;
    lock.lock()?;
    let marker = seed.join("ready.json");
    let id = if marker.is_file() {
        serde_json::from_reader(File::open(marker)?)?
    } else {
        prepare(&seed)?
    };
    let source = NativeStore::open(&seed.join("store"))?;
    let lease = source
        .lookup_tree(id)?
        .context("missing verified toolchain seed")?;
    let target = NativeStore::open_managed(RELEASE_EPOCH, destination, destination, space)?;
    target.seed_input_tree(&lease)?;
    ensure!(
        target.stats()?.actions == 0,
        "new fixture must start with an empty action index"
    );
    eprintln!(
        "initialized independent input store in {:.2?}",
        start.elapsed()
    );
    Ok(())
}
