mod executable;

use fs_err as fs;
use log::trace;
#[cfg(feature = "dist-server")]
use sccache::config::HTTPUrl;
#[cfg(feature = "dist-server")]
use sccache::dist::{self, SchedulerStatusResult, ServerId};
use sccache::server::ServerInfo;
use std::env;
use std::io::Write;
#[cfg(feature = "dist-server")]
use std::net::{self, SocketAddr};
use std::path::{Path, PathBuf};
#[cfg(feature = "dist-server")]
use std::process::Child;
use std::process::{Command, Stdio};
#[cfg(feature = "dist-server")]
use std::thread;
#[cfg(feature = "dist-server")]
use std::time::{Duration, Instant};

use serde::Serialize;

#[cfg(feature = "dist-server")]
const MAX_STARTUP_WAIT: Duration = Duration::from_secs(30);

#[cfg(feature = "dist-server")]
const DIST_SERVER_TOKEN: &str = "THIS IS THE TEST TOKEN";

pub const CUSTOM_SERVER_LISTENER_ENV: &str = "SCCACHE_TEST_CUSTOM_SERVER_LISTENER";
pub const CUSTOM_SERVER_SCHEDULER_ENV: &str = "SCCACHE_TEST_CUSTOM_SERVER_SCHEDULER";
pub const CUSTOM_SERVER_CLUSTER_ENV: &str = "SCCACHE_TEST_CUSTOM_SERVER_CLUSTER";
pub const CUSTOM_SERVER_TOKEN_ENV: &str = "SCCACHE_TEST_CUSTOM_SERVER_TOKEN";

#[cfg(feature = "dist-server")]
mod seed;
// Per-fixture endpoints avoid touching the managed build cache or other
// distributed test processes on the host.
#[cfg(all(unix, feature = "dist-server"))]
thread_local! {
    static EMPTY_DAEMON_DIRECTORY: tempfile::TempDir = tempfile::tempdir().expect("private test daemon directory");
    static DIST_DAEMON_SOCKET: std::cell::RefCell<Option<PathBuf>> = const {
        std::cell::RefCell::new(None)
    };
}

#[cfg(all(unix, feature = "dist-server"))]
struct DistDaemonSocket;

#[cfg(all(unix, feature = "dist-server"))]
impl DistDaemonSocket {
    fn new(path: PathBuf) -> Self {
        DIST_DAEMON_SOCKET.with(|socket| {
            assert!(socket.borrow().is_none(), "nested distributed test fixture");
            socket.replace(Some(path));
        });
        Self
    }
}

#[cfg(all(unix, feature = "dist-server"))]
impl Drop for DistDaemonSocket {
    fn drop(&mut self) {
        let _ = stop_local_daemon();
        DIST_DAEMON_SOCKET.with(|socket| {
            socket.replace(None);
        });
    }
}

#[cfg(feature = "dist-server")]
fn loopback_listener() -> net::TcpListener {
    net::TcpListener::bind("127.0.0.1:0").unwrap()
}

#[cfg(feature = "dist-server")]
pub const TEST_PLATFORM: &str = "native-distributed-regression";

#[cfg(all(target_os = "linux", feature = "dist-server", feature = "dist-client"))]
thread_local! {
    static FIXTURE_ORIGIN: std::cell::RefCell<Option<FixtureOrigin>> = const { std::cell::RefCell::new(None) };
}

#[cfg(all(target_os = "linux", feature = "dist-server", feature = "dist-client"))]
struct FixtureOrigin {
    process: FixtureProcess,
    _storage: seed::FixtureStorage,
    _root: tempfile::TempDir,
}

#[cfg(all(target_os = "linux", feature = "dist-server", feature = "dist-client"))]
impl FixtureOrigin {
    fn start(config: sccache::config::FileConfig, cfg_path: &Path) -> Self {
        let socket = DIST_DAEMON_SOCKET
            .with(|socket| socket.borrow().clone().expect("fixture origin socket"));
        let listener = loopback_listener();
        let root = tempfile::tempdir().expect("fixture origin configuration");
        let (node, storage) = prepare_origin_node(config, socket, listener.local_addr().unwrap())
            .expect("fixture origin config");
        let path = root.path().join("node.json");
        fs::write(&path, serde_json::to_vec(&node).unwrap()).unwrap();
        let ready_path = root.path().join("ready.sock");
        let notification = std::os::unix::net::UnixDatagram::bind(&ready_path).unwrap();
        notification
            .set_read_timeout(Some(MAX_STARTUP_WAIT))
            .unwrap();
        let mut command = seed::service_command(sccache_path());
        command
            .args(["--peer", "node", "--config"])
            .arg(path)
            .env("NOTIFY_SOCKET", ready_path)
            .env(
                "SCCACHE_LOG",
                "warn,sccache::peer::node=info,sccache::compiler::rust=debug,sccache::compiler::c=debug,sccache::compiler::native=debug,native_command_arguments=trace",
            );
        seed::listener_args(&mut command, std::slice::from_ref(&listener));
        let process =
            FixtureProcess::start(command, cfg_path.with_extension("log"), vec![listener]);
        let origin = Self {
            process,
            _storage: storage,
            _root: root,
        };
        let mut message = [0; 128];
        let count = notification
            .recv(&mut message)
            .expect("origin node readiness");
        assert!(
            std::str::from_utf8(&message[..count])
                .unwrap()
                .lines()
                .any(|line| line == "READY=1")
        );
        origin
    }

    fn wait(&mut self) -> bool {
        let deadline = Instant::now() + MAX_STARTUP_WAIT;
        while Instant::now() < deadline {
            match self.process.child.try_wait() {
                Ok(Some(status)) => return status.success(),
                Ok(None) => thread::sleep(Duration::from_millis(50)),
                Err(_) => return false,
            }
        }
        false
    }
}

/// Prepare an isolated origin without starting it or taking a listener.
///
/// # Errors
/// Missing cluster configuration, invalid node settings or fixture storage failure.
#[cfg(all(target_os = "linux", feature = "dist-server", feature = "dist-client"))]
pub fn prepare_origin_node(
    config: sccache::config::FileConfig,
    socket: PathBuf,
    address: SocketAddr,
) -> anyhow::Result<(sccache::config::node::NodeConfig, seed::FixtureStorage)> {
    use anyhow::Context as _;
    let mut cluster = config
        .dist
        .cluster
        .clone()
        .context("fixture origin trust")?;
    cluster.directory = cluster.directory.with_file_name("origin-identity");
    let mut storage = seed::fixture_storage()?;
    let node = seed::zero_core_node(
        config,
        socket,
        cluster,
        DIST_SERVER_TOKEN,
        address,
        &mut storage,
        test_space(),
    )?;
    Ok((node, storage))
}

/// Start the fixture-owned daemon.
///
/// # Panics
/// Panics if the command cannot be started or exits unsuccessfully.
pub fn start_local_daemon(cfg_path: &Path, cached_cfg_path: &Path) {
    #[cfg(all(target_os = "linux", feature = "dist-server", feature = "dist-client"))]
    {
        let config: sccache::config::FileConfig = sccache::config::try_read_config_file(cfg_path)
            .expect("read fixture config")
            .expect("fixture config exists");
        if config.dist.native.is_some() {
            FIXTURE_ORIGIN.with(|origin| {
                assert!(
                    origin.borrow().is_none(),
                    "stop previous origin before starting another"
                );
                origin.replace(Some(FixtureOrigin::start(config, cfg_path)));
            });
            return;
        }
    }
    // Don't run this with run() because on Windows `wait_with_output`
    // will hang because the internal server process is not detached.
    if !sccache_command()
        .arg("--start-server")
        .env(
            "SCCACHE_LOG",
            "warn,sccache::compiler::rust=debug,sccache::compiler::c=debug,sccache::compiler::native::link_inputs=debug",
        )
        .env("SCCACHE_ERROR_LOG", cfg_path.with_extension("log"))
        .env("SCCACHE_CONF", cfg_path)
        .env("SCCACHE_CACHED_CONF", cached_cfg_path)
        .status()
        .unwrap()
        .success()
    {
        panic!("Failed to start local daemon");
    }
}

#[must_use = "the result indicates whether daemon shutdown succeeded"]
pub fn stop_local_daemon() -> bool {
    trace!("sccache --stop-server");
    let stopped = sccache_command()
        .arg("--stop-server")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|status| status.success());
    #[cfg(all(target_os = "linux", feature = "dist-server", feature = "dist-client"))]
    if let Some(mut origin) = FIXTURE_ORIGIN.with(std::cell::RefCell::take) {
        return stopped && origin.wait();
    }
    stopped
}

/// Read a real client statistics snapshot.
/// # Errors
/// Returns an error if the client command or JSON decoding fails.
pub fn read_stats() -> anyhow::Result<ServerInfo> {
    let output = sccache_command()
        .args(["--show-stats", "--stats-format=json"])
        .output()?;
    anyhow::ensure!(
        output.status.success(),
        "statistics request failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    Ok(serde_json::from_slice(&output.stdout)?)
}

/// Assert behavior against a statistics snapshot.
/// # Panics
/// Panics if the fixture statistics cannot be read.
pub fn get_stats(f: impl FnOnce(ServerInfo)) {
    let stats = read_stats().expect("read test client statistics");
    eprintln!("get server stats: {stats:?}");
    f(stats);
}

pub fn zero_stats() {
    trace!("sccache --zero-stats");
    drop(
        sccache_command()
            .arg("--zero-stats")
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status(),
    );
}

/// Write the fixture configuration.
///
/// # Panics
/// Panics if serialization or writing the file fails.
pub fn write_json_cfg<T: Serialize>(path: &Path, filename: &str, contents: &T) {
    let p = path.join(filename);
    let mut f = fs::File::create(p).unwrap();
    f.write_all(&serde_json::to_vec(contents).unwrap()).unwrap();
}

/// Write a source file in the fixture.
///
/// # Panics
/// Panics if the file cannot be created or written.
pub fn write_source(path: &Path, filename: &str, contents: &str) {
    let p = path.join(filename);
    let mut f = fs::File::create(p).unwrap();
    f.write_all(contents.as_bytes()).unwrap();
}

/// Create the Cargo fixture source directory.
///
/// # Panics
/// Panics if directory creation fails.
#[must_use = "the returned path is the initialized test project directory"]
pub fn init_cargo(path: &Path, cargo_name: &str) -> PathBuf {
    let cargo_path = path.join(cargo_name);
    let source_path = "src";
    fs::create_dir_all(cargo_path.join(source_path)).unwrap();
    cargo_path
}

// Prune any environment variables that could adversely affect test execution.
#[must_use = "the returned command contains the filtered environment"]
pub fn prune_command(mut cmd: Command) -> Command {
    use sccache::util::OsStrExt;

    for (var, _) in env::vars_os() {
        if var.starts_with("SCCACHE_") {
            cmd.env_remove(var);
        }
    }
    #[cfg(all(unix, feature = "dist-server"))]
    DIST_DAEMON_SOCKET.with(|socket| {
        let socket = socket.borrow();
        let path = socket.as_ref().cloned().unwrap_or_else(|| {
            EMPTY_DAEMON_DIRECTORY.with(|directory| directory.path().join("client.sock"))
        });
        cmd.env("SCCACHE_SERVER_UDS", path);
    });
    cmd
}

#[must_use = "the returned path identifies the test client"]
pub fn sccache_path() -> PathBuf {
    executable::sccache().to_path_buf()
}

#[must_use = "the returned command must be executed to invoke the test client"]
pub fn sccache_command() -> Command {
    prune_command(Command::new(sccache_path()))
}

#[must_use = "the returned configuration must be used to configure the test client"]
pub fn sccache_client_cfg() -> sccache::config::FileConfig {
    sccache::config::FileConfig {
        timeouts: None,
        dist: sccache::config::DistConfig {
            cluster: None,
            auth: sccache::config::DistAuth::default(), // dangerously_insecure
            scheduler_url: None,
            native: None,
            native_installation_catalogs: Vec::new(),
            native_installation_mounts: Vec::new(),
            native_provenance_directory: None,
            cas_codec: None,
        },
        server_startup_timeout_ms: None,
        basedirs: vec![],
        client_side_mode: false,
        shared_daemon: None,
        compiler_aliases: sccache::config::CompilerAliases::default(),
        compile_limits: sccache::server::activity::CompileLimits::default(),
        connection_limits: sccache::server::ConnectionLimits::default(),
        traces: None,
    }
}

#[cfg(feature = "dist-server")]
fn test_space() -> sccache::build_runtime::SpacePolicy {
    sccache::build_runtime::SpacePolicy {
        min_available_bytes: 1024 * 1024,
        target_available_bytes: 2 * 1024 * 1024,
        max_resident_bytes: seed::garage_config().map(|_| u64::MAX),
        target_resident_bytes: seed::garage_config().map(|_| u64::MAX),
        max_evictions_per_pass: 8,
        gc_batch: 128,
    }
}

#[cfg(feature = "dist-server")]
fn sccache_scheduler_cfg(
    root: &Path,
    address: SocketAddr,
    cache_addr: SocketAddr,
) -> sccache::config::scheduler::Config {
    sccache::config::scheduler::Config {
        timeouts: None,
        cas_codec: None,
        cluster_directory: root.join("cluster"),
        maintenance_drain_file: None,
        dashboard: None,
        native_cache: sccache::config::scheduler::NativeCacheConfig {
            public_addr: cache_addr,
            bind_address: Some(cache_addr),
            advertised_routes: None,
            index_directory: root.join("scheduler-index"),
            idle_timeout_secs: 300,
            max_sessions: 128,
            max_result_bytes: 512 * 1024 * 1024,
            max_result_blobs: 4096,
            max_tree_bytes: 8 * 1024 * 1024 * 1024,
            max_tree_blobs: 65_536,
            http_threads: 16,
            max_metadata_bytes: 64 * 1024 * 1024,
            replica_receivers: std::collections::BTreeSet::new(),
            result_catalog_bytes: 64 * 1024 * 1024,
        },
        traces: None,
        public_addr: address,
        node_token_auth: Some(sccache::config::scheduler::NodeTokenAuth::Insecure),
        node_identity_auth: sccache::config::scheduler::NodeIdentityAuth::Token {
            token: DIST_SERVER_TOKEN.to_owned(),
        },
    }
}

#[cfg(feature = "dist-server")]
fn sccache_server_cfg(
    tmpdir: &Path,
    storage: &Path,
    scheduler_url: HTTPUrl,
    server_addr: SocketAddr,
    cache_addr: SocketAddr,
) -> sccache::config::server::Config {
    let relpath = format!("worker-store-{}", server_addr.port());
    let scheduler_id = sccache_cluster_identity::Identity::open(&tmpdir.join("cluster/key.pem"))
        .unwrap()
        .id()
        .unwrap();

    sccache::config::server::Config {
        timeouts: None,
        cas_codec: None,
        cluster: sccache_peer_identity::PeerConfig {
            directory: tmpdir.join(format!("worker-{}", server_addr.port())),
            ca_certificate: tmpdir.join("cluster/ca.pem"),
            scheduler_id,
        },
        public_addr: server_addr,
        bind_address: Some(server_addr),
        advertised_routes: None,
        scheduler_url,
        scheduler_auth: sccache::config::server::SchedulerAuth::Token {
            token: DIST_SERVER_TOKEN.to_owned(),
        },
        native_worker: sccache::config::server::NativeWorkerConfig {
            cache_url: HTTPUrl::from_url(
                url::Url::parse(&format!("https://{cache_addr}")).unwrap(),
            ),
            directory: storage.join(&relpath),
            index_directory: storage.join(&relpath),
            garage: seed::garage_config(),
            space: test_space(),
            request_timeout_secs: 60,
            max_metadata_bytes: 64 * 1024 * 1024,
            execution_cores: None,
            execution: Some(sccache::config::server::NativeExecutionConfig {
                scratch: storage.join(format!("scratch-{}", server_addr.port())),
                bubblewrap: which::which("bwrap").expect("installed bubblewrap"),
                platform_contract: TEST_PLATFORM.into(),
                renewal_interval_secs: 1,
                execution_timeout_secs: 180,
                max_result_bytes: 512 * 1024 * 1024,
                artifact_grace_secs: 300,
                artifact_grace_bytes: None,
                max_inflight_jobs: None,
                priority: None,
                compiler_cgroup: None,
            }),
            package_import: None,
            package_upstreams: std::collections::BTreeMap::new(),
            package_transfer: sccache::build_runtime::PackageTransferCost::default(),
            replication: sccache::build_runtime::wire::ReplicaPolicy::default(),
        },
        traces: None,
    }
}

// TODO: this is copied from the peer module - it's not clear where would be a better place to put the
// code so that it can be included here
#[cfg(feature = "dist-server")]
fn create_server_token(server_id: ServerId, auth_token: &str) -> String {
    format!("{server_id} {auth_token}")
}

/// A fixture-owned foreground process, including its restart recipe and log.
#[cfg(feature = "dist-server")]
struct FixtureProcess {
    command: Command,
    _listeners: Vec<net::TcpListener>,
    child: Child,
    log: PathBuf,
}

#[cfg(feature = "dist-server")]
impl FixtureProcess {
    fn start(mut command: Command, log: PathBuf, listeners: Vec<net::TcpListener>) -> Self {
        let output = std::fs::File::create(&log).unwrap();
        command
            .stdin(Stdio::null())
            .stdout(output.try_clone().unwrap())
            .stderr(output);
        seed::inherit_listeners(&mut command, &listeners);
        let child = command.spawn().unwrap();
        Self {
            command,
            _listeners: listeners,
            child,
            log,
        }
    }

    fn stop(&mut self) -> std::io::Result<()> {
        if self.child.try_wait()?.is_none() {
            if let Err(error) = self.child.kill()
                && self.child.try_wait()?.is_none()
            {
                return Err(error);
            }
            self.child.wait()?;
        }
        Ok(())
    }

    fn restart(&mut self) {
        self.stop().expect("stop fixture process");
        self.child = self.command.spawn().unwrap();
    }
}

#[cfg(feature = "dist-server")]
impl Drop for FixtureProcess {
    fn drop(&mut self) {
        use std::io::{Read, Seek, SeekFrom};
        if let Err(error) = self.stop() {
            eprintln!("fixture process cleanup failed: {error}");
        }
        // Keep useful failure evidence without repeatedly copying megabytes
        // of successful compiler traces into Nextest's captured output.
        if let Ok(mut file) = fs::File::open(&self.log) {
            let start = file
                .metadata()
                .map_or(0, |metadata| metadata.len().saturating_sub(65536));
            let mut tail = Vec::new();
            if file.seek(SeekFrom::Start(start)).is_ok() && file.read_to_end(&mut tail).is_ok() {
                eprintln!(
                    "{} (last 64 KiB):\n{}",
                    self.log.display(),
                    String::from_utf8_lossy(&tail)
                );
            }
        }
    }
}

#[cfg(feature = "dist-server")]
pub struct ServerHandle {
    index: usize,
    url: HTTPUrl,
}

#[cfg(feature = "dist-server")]
pub struct DistSystem {
    binary: PathBuf,
    tmpdir: PathBuf,
    warm_inputs: bool,
    scheduler_addr: SocketAddr,
    scheduler_listener: Option<net::TcpListener>,
    cache_listener: Option<net::TcpListener>,
    cache_addr: SocketAddr,
    #[cfg(unix)]
    daemon_socket: Option<DistDaemonSocket>,
    scheduler: Option<FixtureProcess>,
    servers: Vec<FixtureProcess>,
    storage: seed::FixtureStorage,
}

#[cfg(feature = "dist-server")]
impl DistSystem {
    #[must_use = "retain the fixture to keep its scheduler and workers alive"]
    pub fn new(binary: &Path, tmpdir: &Path) -> Self {
        Self::with_inputs(binary, tmpdir, true)
    }

    /// The small number of tests that exercise cold provisioning deliberately
    /// start with empty content as well as an empty result index.
    #[must_use = "retain the cold fixture throughout the test"]
    pub fn new_cold(binary: &Path, tmpdir: &Path) -> Self {
        Self::with_inputs(binary, tmpdir, false)
    }

    fn with_inputs(binary: &Path, tmpdir: &Path, warm_inputs: bool) -> Self {
        let tmpdir = tmpdir.join("distsystem");
        fs::create_dir(&tmpdir).unwrap();
        let cluster = tmpdir.join("cluster");
        fs::create_dir_all(&cluster).unwrap();
        drop(sccache_cluster_identity::scheduler_registry(&cluster).unwrap());
        let ca = sccache_cluster_identity::ClusterCa::open(&cluster.join("ca-key.pem")).unwrap();
        sccache_cluster_identity::Identity::open(&cluster.join("key.pem")).unwrap();
        sccache_cluster_identity::publish_trust_anchor(ca.certificate(), &cluster.join("ca.pem"))
            .unwrap();

        let scheduler_listener = loopback_listener();
        let scheduler_addr = scheduler_listener.local_addr().unwrap();
        let cache_listener = loopback_listener();
        let cache_addr = cache_listener.local_addr().unwrap();
        #[cfg(unix)]
        let daemon_socket = Some(DistDaemonSocket::new(tmpdir.join("client.sock")));
        Self {
            scheduler_addr,
            scheduler_listener: Some(scheduler_listener),
            cache_listener: Some(cache_listener),
            cache_addr,
            #[cfg(unix)]
            daemon_socket,
            binary: binary.to_owned(),
            tmpdir,
            warm_inputs,

            scheduler: None,
            servers: vec![],
            storage: seed::fixture_storage().expect("fixture storage"),
        }
    }

    /// Start and wait for the fixture scheduler.
    ///
    /// # Panics
    /// Panics if configuration, fixture storage, process startup or readiness fails.
    pub fn add_scheduler(&mut self) {
        let config = sccache_scheduler_cfg(&self.tmpdir, self.scheduler_addr, self.cache_addr);
        let config_path = self.tmpdir.join("scheduler.json");
        fs::write(&config_path, serde_json::to_vec(&config).unwrap()).unwrap();
        let mut command = seed::service_command(&self.binary);
        command
            .args(["--peer", "scheduler", "--config"])
            .arg(config_path)
            .env("SCCACHE_NO_DAEMON", "1")
            .env("SCCACHE_LOG", "info")
            .env("RUST_BACKTRACE", "1");
        let listeners = vec![
            self.scheduler_listener.take().unwrap(),
            self.cache_listener.take().unwrap(),
        ];
        seed::listener_args(&mut command, &listeners);
        self.scheduler = Some(FixtureProcess::start(
            command,
            self.tmpdir.join("scheduler.log"),
            listeners,
        ));

        let scheduler_url = self.scheduler_url();
        wait_for_http(&scheduler_url, Duration::from_millis(100), MAX_STARTUP_WAIT);
        wait_for(
            || {
                let status = self.scheduler_status()?;
                if matches!(
                    status,
                    SchedulerStatusResult {
                        num_servers: 0,
                        num_cpus: _,
                        in_progress: 0,
                        ..
                    }
                ) {
                    Ok(())
                } else {
                    Err(format!("{status:?}"))
                }
            },
            Duration::from_millis(100),
            MAX_STARTUP_WAIT,
        );
    }

    /// Start a worker and wait until the scheduler observes it.
    ///
    /// # Panics
    /// Panics if socket allocation, configuration, process startup or readiness fails.
    pub fn add_server(&mut self, environment: &[(&str, &str)]) -> ServerHandle {
        self.add_peer(environment, |worker, path| {
            fs::write(path, serde_json::to_vec(&worker).unwrap()).unwrap();
            "server"
        })
    }

    /// Terminate a worker through the service manager's normal signal.
    /// # Panics
    /// Panics if the process cannot be signalled or does not exit successfully.
    #[cfg(all(target_os = "linux", feature = "dist-client"))]
    pub fn terminate_worker(&mut self, handle: &ServerHandle) {
        let pid = self.servers[handle.index].child.id();
        nix::sys::signal::kill(
            nix::unistd::Pid::from_raw(i32::try_from(pid).unwrap()),
            nix::sys::signal::Signal::SIGTERM,
        )
        .unwrap();
        self.wait_service_exit(handle);
    }

    /// Start a single process exposing both submission and worker services.
    /// # Panics
    /// Panics if startup fails or the submission socket belongs to a different process.
    #[cfg(all(target_os = "linux", feature = "dist-client"))]
    pub fn add_node(&mut self, config: sccache::config::FileConfig, cores: usize) -> ServerHandle {
        let index = self.servers.len();
        let socket = self.tmpdir.join(if index == 0 {
            "client.sock".to_owned()
        } else {
            format!("client-{index}.sock")
        });
        let notification_path = self.tmpdir.join(format!("node-{index}-ready.sock"));
        let notification = std::os::unix::net::UnixDatagram::bind(&notification_path).unwrap();
        notification
            .set_read_timeout(Some(MAX_STARTUP_WAIT))
            .unwrap();
        let handle = self.add_peer(
            &[("NOTIFY_SOCKET", notification_path.to_str().unwrap())],
            |mut worker, path| {
                use sccache::config::node::{NodeConfig, Submission};
                worker.native_worker.execution_cores = Some(cores);
                let node = NodeConfig::compose(
                    Submission {
                        socket: socket.clone(),
                        config,
                    },
                    worker,
                    None,
                )
                .unwrap();
                fs::write(path, serde_json::to_vec(&node).unwrap()).unwrap();
                "node"
            },
        );
        let mut message = [0; 128];
        let count = notification
            .recv(&mut message)
            .expect("node readiness notification");
        assert!(
            std::str::from_utf8(&message[..count])
                .unwrap()
                .lines()
                .any(|line| line == "READY=1")
        );
        let pid = self.servers[handle.index].child.id();
        // Observe the actual service process after both roles are ready.
        // A separate network reactor would leave its own threads alive.
        let names: Vec<_> = fs::read_dir(format!("/proc/{pid}/task"))
            .unwrap()
            .map(|entry| fs::read_to_string(entry.unwrap().path().join("comm")))
            .filter_map(|name| match name {
                Ok(name) => Some(name),
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
                Err(error) => panic!("cannot inspect node thread: {error}"),
            })
            .collect();
        assert!(names.iter().any(|name| name.trim() == "sccache-node-io"));
        assert!(!names.iter().any(|name| name.trim() == "sccache-http-io"));
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        wait_for(
            || {
                runtime.block_on(async {
                    let stream = tokio::net::UnixStream::connect(&socket)
                        .await
                        .map_err(|error| error.to_string())?;
                    let peer = stream.peer_cred().map_err(|error| error.to_string())?;
                    assert_eq!(
                        peer.pid().and_then(|pid| u32::try_from(pid).ok()),
                        Some(pid)
                    );
                    Ok(())
                })
            },
            Duration::from_millis(100),
            MAX_STARTUP_WAIT,
        );
        handle
    }

    /// Verify that the service terminates successfully.
    /// # Panics
    /// Panics if the process cannot be reaped or fails to exit successfully in time.
    #[cfg(all(target_os = "linux", feature = "dist-client"))]
    pub fn wait_service_exit(&mut self, handle: &ServerHandle) {
        let child = &mut self.servers[handle.index].child;
        let deadline = Instant::now() + MAX_STARTUP_WAIT;
        loop {
            if let Some(status) = child.try_wait().unwrap() {
                assert!(status.success(), "service failed: {status}");
                return;
            }
            assert!(
                Instant::now() < deadline,
                "service did not exit after shutdown"
            );
            thread::sleep(Duration::from_millis(100));
        }
    }

    fn add_peer(
        &mut self,
        environment: &[(&str, &str)],
        configure: impl FnOnce(sccache::config::server::Config, &Path) -> &'static str,
    ) -> ServerHandle {
        let listener = loopback_listener();
        let server_addr = listener.local_addr().unwrap();
        let server_cfg = sccache_server_cfg(
            &self.tmpdir,
            self.storage.path(),
            self.scheduler_url(),
            server_addr,
            self.cache_addr,
        );
        let config = self
            .tmpdir
            .join(format!("worker-{}.json", server_addr.port()));
        let owner = sccache_cluster_identity::open_identity(&server_cfg.cluster)
            .expect("fixture identity")
            .id()
            .expect("fixture peer ID");
        let role = configure(server_cfg, &config);
        let directory = self
            .storage
            .path()
            .join(format!("worker-store-{}", server_addr.port()));
        let scratch = self
            .storage
            .path()
            .join(format!("scratch-{}", server_addr.port()));
        self.storage.track_store(directory.clone(), Some(scratch));
        if self.warm_inputs {
            seed::initialize(&directory, test_space(), owner)
                .expect("initialize isolated worker inputs");
        }
        let mut command = seed::service_command(&self.binary);
        command
            .args(["--peer", role, "--config"])
            .arg(config)
            .env("SCCACHE_NO_DAEMON", "1")
            .env("SCCACHE_LOG", "info")
            .env("RUST_BACKTRACE", "1")
            .envs(environment.iter().copied());
        let listeners = vec![listener];
        seed::listener_args(&mut command, &listeners);
        let index = self.servers.len();
        self.servers.push(FixtureProcess::start(
            command,
            self.tmpdir
                .join(format!("worker-{}.log", server_addr.port())),
            listeners,
        ));
        let handle = ServerHandle {
            index,
            url: HTTPUrl::from_url(url::Url::parse(&format!("https://{server_addr}")).unwrap()),
        };
        self.wait_server_ready(&handle);
        handle
    }

    /// Launch a test binary as a custom worker.
    ///
    /// # Panics
    /// Panics if fixture identity, socket allocation, executable discovery or startup fails.
    pub fn add_custom_server_process(&mut self, test_name: &str) -> ServerHandle {
        use std::os::fd::AsRawFd;
        let listener = loopback_listener();
        let server_addr = listener.local_addr().unwrap();
        let cluster = sccache_peer_identity::PeerConfig {
            directory: self
                .tmpdir
                .join(format!("custom-worker-{}", server_addr.port())),
            ..self.cluster_config()
        };
        let peer_id = sccache_cluster_identity::open_identity(&cluster)
            .unwrap()
            .id()
            .unwrap();
        let token = create_server_token(peer_id, DIST_SERVER_TOKEN);
        let scheduler_url = self.scheduler_url().to_url().to_string();
        let mut command = seed::service_command(env::current_exe().unwrap());
        command
            .args(["--exact", test_name, "--nocapture"])
            .env(CUSTOM_SERVER_LISTENER_ENV, listener.as_raw_fd().to_string())
            .env(CUSTOM_SERVER_SCHEDULER_ENV, scheduler_url)
            .env(CUSTOM_SERVER_TOKEN_ENV, token)
            .env(
                CUSTOM_SERVER_CLUSTER_ENV,
                serde_json::to_string(&cluster).unwrap(),
            )
            .env("SCCACHE_LOG", "sccache=trace");
        let index = self.servers.len();
        self.servers.push(FixtureProcess::start(
            command,
            self.tmpdir
                .join(format!("custom-worker-{}.log", server_addr.port())),
            vec![listener],
        ));
        let handle = ServerHandle {
            index,
            url: HTTPUrl::from_url(url::Url::parse(&format!("https://{server_addr}")).unwrap()),
        };
        self.wait_server_ready(&handle);
        handle
    }

    pub fn restart_server(&mut self, handle: &ServerHandle) {
        self.servers[handle.index].restart();
        self.wait_server_ready(handle);
    }

    pub fn wait_server_ready(&self, handle: &ServerHandle) {
        let url = handle.url.clone();
        wait_for_http(&url, Duration::from_millis(100), MAX_STARTUP_WAIT);
        wait_for(
            || {
                let status = self.scheduler_status()?;
                if status.num_servers >= self.servers.len() && status.in_progress == 0 {
                    Ok(())
                } else {
                    Err(format!("{status:?}"))
                }
            },
            Duration::from_millis(100),
            MAX_STARTUP_WAIT,
        );
    }

    /// Return the fixture scheduler endpoint.
    ///
    /// # Panics
    /// Panics if the socket address cannot be represented as an HTTPS URL.
    #[must_use = "the returned endpoint identifies the fixture scheduler"]
    pub fn scheduler_url(&self) -> HTTPUrl {
        let url = format!("https://{}", self.scheduler_addr);
        HTTPUrl::from_url(url::Url::parse(&url).unwrap())
    }

    /// Bind the client to the fixture endpoints and installation catalog.
    ///
    /// # Panics
    /// Panics if the fixture catalog, endpoint URL or identity cannot be loaded.
    pub fn configure_client(&self, config: &mut sccache::config::FileConfig) {
        if self.warm_inputs {
            config
                .dist
                .native_installation_catalogs
                .push(seed::copy_catalog(&self.tmpdir).expect("fixture installation catalog"));
        }
        config.dist.scheduler_url = Some(self.scheduler_url());
        config.dist.cluster = Some(self.cluster_config());
        config.dist.native = Some(sccache::config::NativeClientConfig {
            endpoint: HTTPUrl::from_url(
                url::Url::parse(&format!("https://{}", self.cache_addr)).unwrap(),
            ),
            platform_contract: TEST_PLATFORM.into(),
            request_timeout_secs: 60,
            build_timeout_secs: 300,
            renewal_interval_secs: 1,
            scheduler_recovery_state: None,
            max_metadata_bytes: 64 * 1024 * 1024,
            max_result_bytes: 512 * 1024 * 1024,
        });
    }

    /// Return the fixture client identity configuration.
    ///
    /// # Panics
    /// Panics if the scheduler identity cannot be opened or decoded.
    #[must_use = "the returned configuration is needed to join the fixture cluster"]
    pub fn cluster_config(&self) -> sccache_peer_identity::PeerConfig {
        sccache_peer_identity::PeerConfig {
            directory: self.tmpdir.join("client-identity"),
            ca_certificate: self.tmpdir.join("cluster/ca.pem"),
            scheduler_id: sccache_cluster_identity::Identity::open(
                &self.tmpdir.join("cluster/key.pem"),
            )
            .unwrap()
            .id()
            .unwrap(),
        }
    }

    /// Read the authenticated live scheduler status.
    /// # Errors
    /// The scheduler is unreachable or its status is invalid.
    pub fn scheduler_status(&self) -> Result<SchedulerStatusResult, String> {
        let config = self.cluster_config();
        let id = config.scheduler_id;
        let peer = sccache::dist::cluster::open_peer(
            config,
            &self.scheduler_url().to_url(),
            sccache_cluster_identity::Role::Node,
            || Ok(sccache::config::INSECURE_DIST_CLIENT_TOKEN.to_owned()),
        )
        .map_err(|error| error.to_string())?;
        let credentials = peer.current().map_err(|error| error.to_string())?;
        let transport = sccache_cluster_identity::ClusterHttpClient::new(
            &credentials,
            id,
            sccache_cluster_identity::Role::Scheduler,
            self.scheduler_addr,
        )
        .map_err(|error| error.to_string())?;
        let runtime = sccache::http_client::io_runtime().map_err(|error| error.to_string())?;
        let res = runtime
            .block_on(
                transport
                    .request(http::Method::GET, dist::http::paths::SCHEDULER_STATUS)
                    .map_err(|error| error.to_string())?
                    .timeout(Duration::from_secs(2))
                    .send(),
            )
            .map_err(|error| error.to_string())?;
        if !res.status().is_success() {
            return Err(format!("scheduler status request failed: {}", res.status()));
        }
        let bytes = runtime
            .block_on(res.bytes())
            .map_err(|error| error.to_string())?;
        sccache_binary_codec::encoding()
            .decode(&bytes)
            .map_err(|error| error.to_string())
    }
}

#[cfg(feature = "dist-server")]
impl Drop for DistSystem {
    fn drop(&mut self) {
        // Stop clients while their scheduler is still alive, then workers,
        // then the scheduler. All child processes are waited on before the
        // caller removes the fixture's temporary directory.
        #[cfg(unix)]
        drop(self.daemon_socket.take());
        self.servers.clear();
        drop(self.scheduler.take());
    }
}

#[cfg(feature = "dist-server")]
fn wait_for_http(url: &HTTPUrl, interval: Duration, max_wait: Duration) {
    // TODO: after upgrading to reqwest >= 0.9, use 'danger_accept_invalid_certs' and stick with that rather than tcp
    wait_for(
        || {
            let url = url.to_url();
            let url = url.socket_addrs(|| None).unwrap();
            match net::TcpStream::connect(url.as_slice()) {
                Ok(_) => Ok(()),
                Err(e) => Err(e.to_string()),
            }
        },
        interval,
        max_wait,
    );
}

#[cfg(feature = "dist-server")]
fn wait_for<F: Fn() -> Result<(), String>>(f: F, interval: Duration, max_wait: Duration) {
    let start = Instant::now();
    let mut lasterr;
    loop {
        match f() {
            Ok(()) => return,
            Err(e) => lasterr = e,
        }
        if start.elapsed() > max_wait {
            break;
        }
        thread::sleep(interval);
    }
    panic!("wait timed out, last error result: {lasterr}")
}

/// One worker per compatible group, with a fresh client daemon per case.
///
/// Keeping the worker alive also retains verified extracted toolchains.
/// Tests that require a cold result index or installation use their own fleet.
#[cfg(all(unix, feature = "dist-server"))]
pub struct WarmDistFixture {
    system: DistSystem,
    _root: tempfile::TempDir,
}

#[cfg(all(unix, feature = "dist-server"))]
/// Exclusive, fresh client session on a retained worker and scheduler.
pub struct WarmDistCase<'a> {
    pub root: tempfile::TempDir,
    pub config: PathBuf,
    pub cached_config: PathBuf,
    _fleet: &'a mut WarmDistFixture,
}

#[cfg(all(unix, feature = "dist-server"))]
impl WarmDistFixture {
    /// Start a warm-input fleet.
    /// # Errors
    /// Returns an error if its private root cannot be created.
    /// # Panics
    /// Panics if scheduler or worker startup fails.
    pub fn new(environment: &[(&str, &str)]) -> anyhow::Result<Self> {
        let root = tempfile::tempdir()?;
        let mut system = DistSystem::new(&sccache_path(), root.path());
        system.add_scheduler();
        let _worker = system.add_server(environment);
        Ok(Self {
            system,
            _root: root,
        })
    }

    /// Start an independent client session with fresh counters and output root.
    /// # Errors
    /// Returns an error if the case root cannot be created.
    /// # Panics
    /// Panics if fixture configuration or daemon startup fails.
    pub fn case(&mut self) -> anyhow::Result<WarmDistCase<'_>> {
        self.case_configured(|_, _| Ok(()))
    }

    /// Start a fresh client after preparing its private configuration.
    ///
    /// # Errors
    /// Returns an error if creating or configuring the case fails.
    /// # Panics
    /// Panics if fixture configuration or daemon startup fails.
    pub fn case_configured(
        &mut self,
        configure: impl FnOnce(&Path, &mut sccache::config::FileConfig) -> anyhow::Result<()>,
    ) -> anyhow::Result<WarmDistCase<'_>> {
        let root = tempfile::tempdir()?;
        let path = root.path();
        let mut cfg = sccache_client_cfg();
        self.system.configure_client(&mut cfg);
        configure(path, &mut cfg)?;
        let config = path.join("sccache-cfg.json");
        let cached_config = path.join("sccache-cached-cfg");
        write_json_cfg(path, "sccache-cfg.json", &cfg);
        let _ = stop_local_daemon();
        start_local_daemon(&config, &cached_config);
        Ok(WarmDistCase {
            root,
            config,
            cached_config,
            _fleet: self,
        })
    }
}

#[cfg(all(unix, feature = "dist-server"))]
impl Drop for WarmDistCase<'_> {
    fn drop(&mut self) {
        let _ = stop_local_daemon();
        if std::thread::panicking()
            && let Ok(log) = std::fs::read_to_string(self.config.with_extension("log"))
        {
            eprintln!("{log}");
        }
    }
}

/// Named independent stages that share a worker and retain its result index.
#[cfg(all(unix, feature = "dist-server"))]
pub type WarmRegression = (&'static str, fn(&mut WarmDistFixture) -> anyhow::Result<()>);

#[cfg(all(unix, feature = "dist-server"))]
/// Execute compatible cases in order while recording setup and stage timings.
/// # Errors
/// Returns the first failing case or fixture setup error.
pub fn run_warm_regressions(cases: &[WarmRegression]) -> anyhow::Result<()> {
    use anyhow::Context as _;
    let start = std::time::Instant::now();
    let mut fixture = WarmDistFixture::new(&[])?;
    eprintln!("distributed fixture setup: {:.2?}", start.elapsed());
    for (name, case) in cases {
        let start = std::time::Instant::now();
        let result = case(&mut fixture).with_context(|| format!("distributed regression: {name}"));
        eprintln!("{name}: {:.2?}", start.elapsed());
        result?;
    }
    Ok(())
}

/// Invoke the Cargo executable selected by the outer test runner, not a
/// PATH-resolved managed launcher. Fixture compilations use their own test
/// cache wrapper, socket and target directory.
/// # Panics
/// Panics if Cargo did not supply its executable to the test process.
#[must_use = "the returned command must be executed to invoke Cargo"]
pub fn cargo_command() -> Command {
    let cargo = env::var_os("CARGO").expect("Cargo test runner executable");
    let mut command = prune_command(Command::new(cargo));
    for name in [
        "RUSTFLAGS",
        "CARGO_ENCODED_RUSTFLAGS",
        "CARGO_BUILD_BUILD_DIR",
        "CARGO_TARGET_DIR",
        "OUT_DIR",
    ] {
        command.env_remove(name);
    }
    command
}
