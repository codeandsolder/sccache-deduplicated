//! One immutable compiler-input inventory per compiled test workspace.
//!
//! The seed resides beside the delivered application under the active test
//! build directory, including when Nextest remaps an archived build. The
//! test harness itself can live on a leased intermediate mount, which is not
//! necessarily the delivered application's filesystem. Nextest runs separate
//! processes, so an OS lock protects seed preparation and reopening. The
//! input store has no result mappings.

use std::{
    env,
    fs::{self, File, OpenOptions},
    path::{Path, PathBuf},
    process::Command,
    time::Instant,
};

use anyhow::{Context, Result, ensure};
use sccache::{
    CACHE_EPOCH,
    build_runtime::{InstallationCatalog, NativeStore, SpacePolicy, TreeId},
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
        builder.add_executable_and_deps(path.clone(), &[], Path::new("/"))?;
        // GCC may invoke separate frontends, assembler and linker. Query
        // the installed driver; do not assume a distribution-specific path.
        for helper in [
            "cc1",
            "cc1plus",
            "as",
            "ld",
            "collect2",
            "lto-wrapper",
            "lto1",
        ] {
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
                builder.add_executable_and_deps(resolved, &[], Path::new("/"))?;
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
    let root = seed.join("store");
    let store = if let Some(connection) = garage_config() {
        let owner = sccache_peer_identity::PeerId::from_digest(
            *blake3::hash(seed.as_os_str().as_encoded_bytes()).as_bytes(),
        );
        let policy = SpacePolicy {
            min_available_bytes: 1 << 20,
            target_available_bytes: 2 << 20,
            max_resident_bytes: Some(u64::MAX),
            target_resident_bytes: Some(u64::MAX),
            max_evictions_per_pass: 8,
            gc_batch: 128,
        };
        NativeStore::open_managed_garage(
            CACHE_EPOCH,
            &root,
            &root,
            policy,
            sccache::build_runtime::GarageStoreConfig { connection, owner },
        )?
    } else {
        NativeStore::open(&root)?
    };
    let mapping = toolchain_inputs()?.into_native_mapping()?.prepare()?;
    let lease = mapping.import(&store)?;
    let id = lease.id();
    let (catalog, report) = InstallationCatalog::from_prepared(&mapping)?;
    catalog.write(File::create(seed.join("installation.catalog"))?)?;
    eprintln!(
        "attested {} installed files, {} bytes without rehashing",
        report.verified_files, report.verified_bytes
    );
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

fn fixture_directory() -> Result<PathBuf> {
    let subject = super::executable::sccache();
    ensure!(
        subject.is_absolute(),
        "test subject must be an absolute path"
    );
    let directory = subject
        .parent()
        .context("test subject must have a build directory")?
        .join("native-fixtures");
    fs::create_dir_all(&directory)?;
    Ok(directory)
}

/// Own disposable fixture stores on the seed's filesystem. Reopen abandoned
/// worker views after the service processes have exited, using the same
/// exclusive-lock recovery as a real worker restart.
pub struct FixtureStorage {
    root: Option<tempfile::TempDir>,
    stores: Vec<(PathBuf, Option<PathBuf>)>,
}

impl FixtureStorage {
    pub(super) fn path(&self) -> &Path {
        self.root.as_ref().expect("live fixture storage").path()
    }

    pub(super) fn track_store(&mut self, store: PathBuf, scratch: Option<PathBuf>) {
        assert!(store.starts_with(self.path()));
        assert!(
            scratch
                .as_ref()
                .is_none_or(|path| path.starts_with(self.path()))
        );
        self.stores.push((store, scratch));
    }

    fn cleanup(&mut self) -> Result<()> {
        for (directory, scratch) in &self.stores {
            let orphan_views = has_entries(&directory.join("mounts"))?;
            let orphan_scratch = scratch.as_deref().map_or(Ok(false), has_entries)?;
            if orphan_views || orphan_scratch {
                let store = NativeStore::open(directory).with_context(|| {
                    format!("recover stopped fixture store {}", directory.display())
                })?;
                if orphan_scratch {
                    drop(store.claim_execution_scratch(
                        scratch.as_deref().context("missing scratch path")?,
                    )?);
                }
            }
        }
        self.root
            .take()
            .context("missing fixture storage")?
            .close()?;
        Ok(())
    }
}

fn has_entries(directory: &Path) -> Result<bool> {
    match fs::read_dir(directory) {
        Ok(mut entries) => Ok(entries.next().transpose()?.is_some()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(error.into()),
    }
}

impl Drop for FixtureStorage {
    fn drop(&mut self) {
        if let Err(error) = self.cleanup() {
            if std::thread::panicking() {
                eprintln!("fixture storage cleanup failed: {error:#}");
            } else {
                panic!("fixture storage cleanup failed: {error:#}");
            }
        }
    }
}

pub fn fixture_storage() -> Result<FixtureStorage> {
    let directory = fixture_directory()?;
    // If the delivered application is on a leased filesystem, the worker
    // still needs a physical mountpoint. Keep the seed build-scoped and own
    // the disposable worker directory with a temporary-directory guard.
    #[cfg(target_os = "linux")]
    let directory = if rustix::fs::statfs(&directory)?.f_type == 0x6573_5546 {
        PathBuf::from("/tmp")
    } else {
        directory
    };
    Ok(FixtureStorage {
        root: Some(
            tempfile::Builder::new()
                .prefix("fixture-store-")
                .tempdir_in(directory)?,
        ),
        stores: Vec::new(),
    })
}

/// Prepare a complete zero-core origin for the fixture. The caller retains
/// its storage and listener until the node process has exited.
#[cfg(all(target_os = "linux", feature = "dist-client"))]
pub fn zero_core_node(
    mut config: sccache::config::FileConfig,
    socket: PathBuf,
    cluster: sccache_peer_identity::PeerConfig,
    token: &str,
    address: std::net::SocketAddr,
    storage: &mut FixtureStorage,
    space: SpacePolicy,
) -> Result<sccache::config::node::NodeConfig> {
    use sccache::config::{
        node::{NodeConfig, Submission},
        server,
    };
    let mut space = space;
    if garage_config().is_some() && space.max_resident_bytes.is_none() {
        space.max_resident_bytes = Some(u64::MAX);
        space.target_resident_bytes = Some(u64::MAX);
    }
    let native = config
        .dist
        .native
        .as_ref()
        .context("native origin settings")?;
    let directory = storage.path().join("origin");
    storage.track_store(directory.clone(), None);
    let worker = server::Config {
        timeouts: None,
        cas_codec: None,
        traces: None,
        cluster,
        public_addr: address,
        bind_address: Some(address),
        advertised_routes: None,
        scheduler_url: config
            .dist
            .scheduler_url
            .clone()
            .context("origin scheduler")?,
        scheduler_auth: server::SchedulerAuth::Token {
            token: token.to_owned(),
        },
        native_worker: server::NativeWorkerConfig {
            cache_url: native.endpoint.clone(),
            directory: directory.clone(),
            index_directory: directory,
            garage: garage_config(),
            space,
            request_timeout_secs: native.request_timeout_secs,
            max_metadata_bytes: native.max_metadata_bytes,
            execution_cores: Some(0),
            execution: None,
            package_import: None,
            package_upstreams: std::collections::BTreeMap::new(),
            package_transfer: sccache::build_runtime::PackageTransferCost::default(),
            replication: sccache::build_runtime::wire::ReplicaPolicy::default(),
        },
    };
    config.dist.cluster = None;
    config.dist.auth = sccache::config::DistAuth::default();
    NodeConfig::compose(Submission { socket, config }, worker, None)
}

/// Copy the small host-specific digest catalog into the private caller
/// fixture, including callers that run inside a mount namespace.
pub fn copy_catalog(fixture: &Path) -> Result<PathBuf> {
    let source = seed_directory()?.join("installation.catalog");
    let destination = fixture.join("fixture-installation.catalog");
    fs::copy(source, &destination)?;
    Ok(destination)
}

/// The parent retains its sockets until spawn, including restartable fixtures.
pub fn inherit_listeners(command: &mut Command, listeners: &[std::net::TcpListener]) {
    use std::os::{fd::AsRawFd, unix::process::CommandExt};
    let fds = listeners.iter().map(AsRawFd::as_raw_fd).collect::<Vec<_>>();
    // SAFETY: only async-signal-safe fcntl is invoked in the child, and
    // the caller retains ownership of every socket across spawn.
    unsafe {
        command.pre_exec(move || {
            for &fd in &fds {
                if libc::fcntl(fd, libc::F_SETFD, 0) < 0 {
                    return Err(std::io::Error::last_os_error());
                }
            }
            Ok(())
        });
    }
}

pub fn listener_args(command: &mut Command, listeners: &[std::net::TcpListener]) {
    use std::os::fd::AsRawFd;
    for listener in listeners {
        command
            .arg("--listen-fd")
            .arg(listener.as_raw_fd().to_string());
    }
}

pub fn service_command(binary: impl AsRef<Path>) -> Command {
    let mut command = Command::new(binary.as_ref());
    command.env_clear();
    for key in ["PATH", "LLVM_PROFILE_FILE", "LD_LIBRARY_PATH"] {
        if let Some(value) = env::var_os(key) {
            command.env(key, value);
        }
    }
    command
}

pub fn garage_config() -> Option<PathBuf> {
    let job = std::env::var_os("RUNNER_TEMP")
        .map(PathBuf::from)
        .map(|path| path.join("garage-cas-experiment/fixture.json"));
    job.filter(|path| path.is_file()).or_else(|| {
        let path = std::env::temp_dir().join(".sccache-garage.json");
        path.is_file().then_some(path)
    })
}

fn seed_directory() -> Result<PathBuf> {
    let root = match garage_config() {
        Some(config) => config.parent().context("Garage fixture parent")?.to_owned(),
        None => fixture_directory()?,
    };
    Ok(root.join(format!("fixture-toolchain-inputs-{CACHE_EPOCH}")))
}

pub fn initialize(
    destination: &Path,
    space: SpacePolicy,
    owner: sccache_peer_identity::PeerId,
) -> Result<()> {
    let start = Instant::now();
    let seed = seed_directory()?;
    let build = seed.parent().context("seed directory parent")?;
    // Independent destination setup does not need exclusive seed access.
    let target_started = Instant::now();
    let target = if let Some(connection) = garage_config() {
        NativeStore::open_managed_garage(
            CACHE_EPOCH,
            destination,
            destination,
            space,
            sccache::build_runtime::GarageStoreConfig { connection, owner },
        )?
    } else {
        NativeStore::open_managed(CACHE_EPOCH, destination, destination, space)?
    };
    let target_open = target_started.elapsed();
    let lock_started = Instant::now();
    let lock = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(build.join(format!("fixture-toolchain-inputs-{CACHE_EPOCH}.lock")))?;
    lock.lock()?;
    let lock_wait = lock_started.elapsed();
    let source_started = Instant::now();
    let marker = seed.join("ready.json");
    let id = if marker.is_file() && seed.join("installation.catalog").is_file() {
        serde_json::from_reader(File::open(marker)?)?
    } else {
        prepare(&seed)?
    };
    let source = NativeStore::open(&seed.join("store"))?;
    let source_open = source_started.elapsed();
    let import_started = Instant::now();
    target.seed_input_tree(&source, id)?;
    let seed_import = import_started.elapsed();
    // The source database is exclusive too; close it before releasing the
    // external lock so the next process can open it immediately.
    drop(source);
    drop(lock);
    ensure!(
        target.stats()?.actions == 0,
        "new fixture must start with an empty action index"
    );
    eprintln!(
        "initialized independent input store in {:.2?} (target open {target_open:.2?}, seed lock wait {lock_wait:.2?}, source open/preparation {source_open:.2?}, seed import {seed_import:.2?})",
        start.elapsed()
    );
    Ok(())
}
