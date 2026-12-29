//! Real scheduler and native-only worker subprocesses on loopback.
//! No Docker, root, production daemon, or archive cache is involved.
#![cfg(all(target_os = "linux", feature = "dist-server", feature = "dist-client"))]

use std::{
    collections::{BTreeMap, BTreeSet},
    fs::{self, File},
    net::{SocketAddr, TcpListener},
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    thread,
    time::{Duration, Instant},
};

use anyhow::{Context, Result, ensure};
use sccache::server::ConnectionLimits;
use sccache::{
    build_runtime::{
        ActionMode, Artifact, BuildPath, CommandSpec, ContentId, ExecutionRoot, ExecutionSpec,
        InstallationManifest, MappedMetadata, MappedTree, NativeStore, OutputSpec, SpacePolicy,
        TreeLayer, TreePath, TreeRecipe,
        wire::{NativeAdmission, NativeRunResult, NativeStatus, ScheduleReply},
    },
    config::{
        CompilerAlias, CompilerAliases, DistAuth, FileConfig, HTTPUrl, NativeClientConfig,
        scheduler, server,
    },
    dist::{
        SchedulerStatusResult,
        native::{NativeBuildPolicy, NativeBuildSource, NativeCacheClient},
        pkg::ToolchainPackageBuilder,
    },
};

#[path = "harness/cargo_ownership.rs"]
mod cargo_ownership;
#[path = "harness/cargo_traffic.rs"]
mod cargo_traffic;
#[path = "harness/executable.rs"]
mod executable;
#[path = "harness/managed_rust.rs"]
mod managed_rust;
#[path = "harness/metadata_pipeline.rs"]
mod metadata_pipeline;

#[path = "harness/namespace.rs"]
mod namespace;
#[path = "harness/seed.rs"]
mod seed;

const CLIENT_TOKEN: &str = "native-integration-client";
const WORKER_TOKEN: &str = "native-integration-worker";
const PLATFORM: &str = "native-integration-platform-v1";

fn package_limits(retain_original: bool) -> sccache::build_runtime::PackageImportLimits {
    sccache::build_runtime::PackageImportLimits {
        retain_original,
        max_concurrent_imports: 2,
        max_archive_bytes: 1 << 30,
        max_entries: 100_000,
        max_expanded_bytes: 4 << 30,
        max_tar_bytes: 5 << 30,
        max_metadata_bytes: 64 << 20,
        decoder_memory_bytes: 512 << 20,
        decoder_timeout_secs: 120,
    }
}

fn space() -> SpacePolicy {
    SpacePolicy {
        min_available_bytes: 1024 * 1024,
        target_available_bytes: 2 * 1024 * 1024,
        max_resident_bytes: Some(u64::MAX),
        target_resident_bytes: Some(u64::MAX),
        max_evictions_per_pass: 8,
        gc_batch: 128,
    }
}

struct Process {
    child: Child,
    log: PathBuf,
}

impl Process {
    fn start(
        root: &Path,
        role: &str,
        config: &impl serde::Serialize,
        listeners: &[TcpListener],
        profile: bool,
    ) -> Result<Self> {
        let file = root.join(format!("{role}.json"));
        fs::write(&file, serde_json::to_vec(config)?)?;
        let log = root.join(format!("{role}.log"));
        let output = File::create(&log)?;
        let mut command = seed::service_command(executable::sccache());
        let mut filter = if role == "node" {
            "info,sccache::server=debug,sccache::compiler=debug,sccache_build::discovery=debug,native_command_arguments=trace,native_placement_replay=trace,native_body_transfer=trace".to_owned()
        } else {
            "info,native_placement_replay=trace,native_body_transfer=trace,native_link_continuation=debug,sccache_build::execution=debug".to_owned()
        };
        if profile {
            filter.push_str(",native_digest_read=trace,sccache::compiler::probe_memo=trace");
        }
        command
            .arg("--peer")
            .args([role, "--config"])
            .arg(file)
            .env("SCCACHE_NO_DAEMON", "1")
            .env("SCCACHE_LOG", filter)
            .env("RUST_BACKTRACE", "1")
            .stdin(Stdio::null())
            .stdout(output.try_clone()?)
            .stderr(output);
        if role == "server" {
            command.env("SCCACHE_DIST_WORKER_NAME", fixture_worker_name(root)?);
        }
        seed::listener_args(&mut command, listeners);
        seed::inherit_listeners(&mut command, listeners);
        let child = command.spawn()?;
        Ok(Self { child, log })
    }

    fn check(&mut self) -> Result<()> {
        if let Some(status) = self.child.try_wait()? {
            anyhow::bail!(
                "native subprocess exited {status}: {}",
                fs::read_to_string(&self.log)?
            );
        }
        Ok(())
    }
}

fn fixture_worker_name(root: &Path) -> Result<String> {
    let name = root
        .file_name()
        .and_then(std::ffi::OsStr::to_str)
        .context("invalid fixture directory")?;
    Ok(format!("fixture-{name}"))
}

impl Drop for Process {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        if std::thread::panicking() {
            eprintln!(
                "{}: {}",
                self.log.display(),
                fs::read_to_string(&self.log).unwrap_or_default()
            );
        }
    }
}

fn wait_for<T>(mut ready: impl FnMut() -> Result<Option<T>>) -> Result<T> {
    let start = Instant::now();
    loop {
        if let Some(result) = ready()? {
            return Ok(result);
        }
        ensure!(
            start.elapsed() < Duration::from_secs(20),
            "native subprocess readiness timed out"
        );
        thread::sleep(Duration::from_millis(50));
    }
}

fn fetch_status(
    transport: &sccache_cluster_identity::ClusterHttpClient,
) -> Result<SchedulerStatusResult> {
    sccache::http_client::io_runtime()?.block_on(async {
        Ok(transport
            .request(
                http::Method::GET,
                sccache::dist::http::paths::SCHEDULER_STATUS,
            )?
            .header("Accept", "application/json")
            .send()
            .await?
            .error_for_status()?
            .json()
            .await?)
    })
}

fn native_worker_config(
    root: &Path,
    cluster: sccache_peer_identity::PeerConfig,
    worker_address: SocketAddr,
    scheduler_url: url::Url,
    cache_url: url::Url,
    platform: &str,
    transfer: sccache::build_runtime::PackageTransferCost,
) -> server::Config {
    server::Config {
        timeouts: None,
        cas_codec: None,
        traces: None,
        cluster,
        public_addr: worker_address,
        bind_address: Some(worker_address),
        advertised_routes: None,
        scheduler_url: HTTPUrl::from_url(scheduler_url),
        scheduler_auth: server::SchedulerAuth::Token {
            token: WORKER_TOKEN.into(),
        },
        native_worker: server::NativeWorkerConfig {
            cache_url: HTTPUrl::from_url(cache_url),
            directory: root.join("worker-store"),
            index_directory: root.join("worker-store"),
            space: space(),
            request_timeout_secs: 60,
            max_metadata_bytes: 64 * 1024 * 1024,
            execution_cores: None,
            execution: Some(server::NativeExecutionConfig {
                scratch: root.join("scratch"),
                bubblewrap: "/usr/bin/bwrap".into(),
                platform_contract: platform.into(),
                renewal_interval_secs: 1,
                execution_timeout_secs: 120,
                max_result_bytes: 64 * 1024 * 1024,
                artifact_grace_secs: 300,
                artifact_grace_bytes: None,
                max_inflight_jobs: None,
                priority: None,
                compiler_cgroup: None,
            }),
            package_import: Some(package_limits(true)),
            package_upstreams: BTreeMap::new(),
            package_transfer: transfer,
            replication: sccache::build_runtime::wire::ReplicaPolicy::default(),
        },
    }
}

#[test]
fn explicit_forwarded_routes_are_advertised_over_authenticated_control() -> Result<()> {
    use sccache_peer_identity::RouteSet;

    #[derive(serde::Deserialize)]
    struct RouteResponse {
        routes: RouteSet,
    }

    let dir = tempfile::tempdir()?;
    let root = dir.path();
    let scheduler_listener = TcpListener::bind("127.0.0.1:0")?;
    let cache_listener = TcpListener::bind("127.0.0.1:0")?;
    let worker_listener = TcpListener::bind("127.0.0.1:0")?;
    let scheduler_address = scheduler_listener.local_addr()?;
    let cache_address = cache_listener.local_addr()?;
    let worker_address = worker_listener.local_addr()?;
    let scheduler_url = url::Url::parse(&format!("https://{scheduler_address}/"))?;
    let cache_url = url::Url::parse(&format!("https://{cache_address}/"))?;
    let cluster_directory = root.join("cluster");
    let (cluster, worker_cluster, worker_id) = fixture_cluster_identity(root, &cluster_directory)?;
    let worker_forwarded = "[fd7a:115c:a1e0::1]:10501".parse()?;
    let cache_forwarded = "[fd7a:115c:a1e0::2]:10602".parse()?;
    let mut native = fixture_native_cache_config(cache_address, &root.join("scheduler-index"));
    native.advertised_routes = Some(vec![cache_forwarded]);
    let scheduler_config =
        fixture_scheduler_config(root, None, cluster_directory, scheduler_address, native);
    let mut worker_config = native_worker_config(
        root,
        worker_cluster,
        worker_address,
        scheduler_url.clone(),
        cache_url,
        PLATFORM,
        sccache::build_runtime::PackageTransferCost::default(),
    );
    worker_config.advertised_routes = Some(vec![worker_forwarded]);
    let (mut scheduler, _peer, transport) = start_fixture_scheduler(
        root,
        &scheduler_config,
        &cluster,
        &scheduler_url,
        [scheduler_listener, cache_listener],
    )?;
    let _worker = start_fixture_worker(
        root,
        &worker_config,
        worker_listener,
        &mut scheduler,
        &transport,
    )?;
    let routes = |path: &str| -> Result<RouteSet> {
        sccache::http_client::io_runtime()?.block_on(async {
            let response: RouteResponse = transport
                .request(http::Method::GET, path)?
                .header("Accept", "application/json")
                .send()
                .await?
                .error_for_status()?
                .json()
                .await?;
            Ok(response.routes)
        })
    };
    assert_eq!(
        routes("/api/v1/scheduler/native_routes")?,
        RouteSet::new(cache_address, [cache_forwarded])
    );
    assert_eq!(
        routes(&format!("/api/v1/scheduler/worker_route/{worker_id}"))?,
        RouteSet::new(worker_address, [worker_forwarded])
    );
    Ok(())
}

struct Fleet {
    worker: Option<Process>,
    scheduler: Process,
    // Mirror the socket-activation launcher: keep ephemeral ports reserved across
    // real child exits, so another parallel fixture cannot claim them.
    worker_listener: TcpListener,
    scheduler_listeners: [TcpListener; 2],
    worker_directory: PathBuf,
    scheduler_directory: PathBuf,
    worker_address: SocketAddr,
    worker_id: sccache_peer_identity::PeerId,
    cluster: sccache_peer_identity::PeerConfig,
    worker_cluster: sccache_peer_identity::PeerConfig,
    peer: std::sync::Arc<sccache_cluster_identity::PeerCredentials>,
    cache_url: url::Url,
    scheduler_url: url::Url,
    transport: sccache_cluster_identity::ClusterHttpClient,
    execution_timeout_secs: u64,
    storage: Option<seed::FixtureStorage>,
}

fn require_reserved_restart_listener(listener: &TcpListener) -> Result<()> {
    let address = listener.local_addr()?;
    match TcpListener::bind(address) {
        Err(error) if error.kind() == std::io::ErrorKind::AddrInUse => Ok(()),
        Err(error) => {
            Err(error).with_context(|| format!("checking restart reservation for {address}"))
        }
        Ok(_) => anyhow::bail!("restart listener lost reservation: {address}"),
    }
}

impl Fleet {
    fn start(
        root: &Path,
        package_upstreams: BTreeMap<String, server::PackageUpstream>,
    ) -> Result<Self> {
        Self::start_with_transfer(
            root,
            package_upstreams,
            sccache::build_runtime::PackageTransferCost {
                download_bytes_per_second: 1 << 20,
                archive_download_bytes_per_second: 1 << 20,
                decode_xz_bytes_per_second: 1 << 30,
                decode_zstd_bytes_per_second: 1 << 30,
                per_entry_nanoseconds: 0,
                startup_nanoseconds: 0,
                ..Default::default()
            },
        )
    }

    fn start_with_transfer(
        root: &Path,
        package_upstreams: BTreeMap<String, server::PackageUpstream>,
        transfer: sccache::build_runtime::PackageTransferCost,
    ) -> Result<Self> {
        Self::start_with_trace(root, package_upstreams, transfer, None, 120)
    }

    fn start_with_trace(
        root: &Path,
        package_upstreams: BTreeMap<String, server::PackageUpstream>,
        transfer: sccache::build_runtime::PackageTransferCost,
        trace_endpoint: Option<&str>,
        execution_timeout_secs: u64,
    ) -> Result<Self> {
        Self::start_isolated(
            root,
            package_upstreams,
            transfer,
            trace_endpoint,
            execution_timeout_secs,
            None,
        )
    }

    /// Compiler semantics require a cold action index, not a cold installation.
    fn start_warm(root: &Path, execution_timeout_secs: u64) -> Result<Self> {
        Self::start_isolated(
            root,
            BTreeMap::new(),
            sccache::build_runtime::PackageTransferCost::default(),
            None,
            execution_timeout_secs,
            Some(seed::fixture_storage()?),
        )
    }

    fn start_isolated(
        root: &Path,
        package_upstreams: BTreeMap<String, server::PackageUpstream>,
        transfer: sccache::build_runtime::PackageTransferCost,
        trace_endpoint: Option<&str>,
        execution_timeout_secs: u64,
        mut storage: Option<seed::FixtureStorage>,
    ) -> Result<Self> {
        let scheduler_listener = TcpListener::bind("127.0.0.1:0")?;
        let cache_listener = TcpListener::bind("127.0.0.1:0")?;
        let worker_listener = TcpListener::bind("127.0.0.1:0")?;
        let scheduler_address = scheduler_listener.local_addr()?;
        let cache_address = cache_listener.local_addr()?;
        let worker_address = worker_listener.local_addr()?;
        let scheduler_url = url::Url::parse(&format!("https://{scheduler_address}/"))?;
        let cache_url = url::Url::parse(&format!("https://{cache_address}/"))?;
        let store_root = storage.as_ref().map_or(root, seed::FixtureStorage::path);
        let scheduler_directory = root.join("scheduler-index");
        let worker_directory = store_root.join("worker-store");
        let cluster_directory = root.join("cluster");
        let (cluster, worker_cluster, worker_id) =
            fixture_cluster_identity(root, &cluster_directory)?;
        let worker_config = native_worker_config(
            store_root,
            worker_cluster.clone(),
            worker_address,
            scheduler_url.clone(),
            cache_url.clone(),
            PLATFORM,
            transfer,
        );
        let mut worker_config =
            configure_fixture_worker(worker_config, execution_timeout_secs, trace_endpoint, root)?;
        worker_config.native_worker.package_upstreams = package_upstreams;
        let scratch = store_root.join("scratch");
        if let Some(storage) = &mut storage {
            prepare_fixture_stores(storage, &worker_directory, scratch)?;
        }
        let scheduler_config = fixture_scheduler_config(
            root,
            trace_endpoint,
            cluster_directory,
            scheduler_address,
            fixture_native_cache_config(cache_address, &scheduler_directory),
        );
        let scheduler_listeners = [scheduler_listener, cache_listener];
        let (mut scheduler_process, peer, transport) = start_fixture_scheduler(
            root,
            &scheduler_config,
            &cluster,
            &scheduler_url,
            [
                scheduler_listeners[0].try_clone()?,
                scheduler_listeners[1].try_clone()?,
            ],
        )?;
        let worker_process = start_fixture_worker(
            root,
            &worker_config,
            worker_listener.try_clone()?,
            &mut scheduler_process,
            &transport,
        )?;
        Ok(Self {
            worker: Some(worker_process),
            scheduler: scheduler_process,
            worker_listener,
            scheduler_listeners,
            worker_directory,
            scheduler_directory,
            worker_address,
            worker_id,
            cluster,
            worker_cluster,
            peer,
            cache_url,
            scheduler_url,
            transport,
            execution_timeout_secs,
            storage,
        })
    }

    fn restart_worker(&mut self, root: &Path) -> Result<()> {
        let mut old_worker = self.worker.take().context("missing worker")?;
        old_worker.child.kill()?;
        old_worker.child.wait()?;
        drop(old_worker);
        let config: server::Config = serde_json::from_slice(&fs::read(root.join("server.json"))?)?;
        require_reserved_restart_listener(&self.worker_listener)?;
        self.worker = Some(Process::start(
            root,
            "server",
            &config,
            std::slice::from_ref(&self.worker_listener),
            config.traces.is_some(),
        )?);
        Ok(())
    }

    fn restart_scheduler(&mut self, root: &Path, expected_nodes: usize) -> Result<()> {
        self.scheduler.child.kill()?;
        self.scheduler.child.wait()?;
        let config: scheduler::Config =
            serde_json::from_slice(&fs::read(root.join("scheduler.json"))?)?;
        for listener in &self.scheduler_listeners {
            require_reserved_restart_listener(listener)?;
        }
        self.scheduler = Process::start(
            root,
            "scheduler",
            &config,
            &self.scheduler_listeners,
            config.traces.is_some(),
        )?;
        wait_for(|| {
            self.scheduler.check()?;
            self.worker
                .as_mut()
                .context("missing live worker")?
                .check()?;
            Ok(self
                .status()
                .ok()
                .filter(|status| status.num_servers == expected_nodes && status.available_jobs > 0))
        })
        .with_context(|| {
            format!(
                "surviving worker did not re-register: scheduler={}, worker={}",
                fs::read_to_string(&self.scheduler.log).unwrap_or_default(),
                self.worker
                    .as_ref()
                    .and_then(|worker| fs::read_to_string(&worker.log).ok())
                    .unwrap_or_default()
            )
        })?;
        Ok(())
    }

    fn start_peer(&self, root: &Path) -> Result<Process> {
        let listener = TcpListener::bind("127.0.0.1:0")?;
        let address = listener.local_addr()?;
        let before = self.status()?;
        let mut config = native_worker_config(
            root,
            sccache_peer_identity::PeerConfig {
                directory: root.join("worker-identity"),
                ..self.cluster.clone()
            },
            address,
            self.scheduler_url.clone(),
            self.cache_url.clone(),
            PLATFORM,
            sccache::build_runtime::PackageTransferCost::default(),
        );
        let native = &mut config.native_worker;
        native.execution = None;
        native.package_import = None;
        let mut peer = Process::start(
            root,
            "server",
            &config,
            std::slice::from_ref(&listener),
            config.traces.is_some(),
        )?;
        drop(listener);
        let after = wait_for(|| {
            peer.check()?;
            Ok(self.status().ok().filter(|status| status.num_servers == 2))
        })?;
        assert_eq!(after.max_jobs, before.max_jobs);
        assert_eq!(after.available_jobs, before.available_jobs);
        assert!(!root.join("scratch").exists());
        Ok(peer)
    }

    fn status(&self) -> Result<SchedulerStatusResult> {
        fetch_status(&self.transport)
    }

    fn finish(
        self,
    ) -> Result<(
        sccache::build_runtime::ResultCatalogStats,
        sccache::build_runtime::CacheStats,
    )> {
        let Self {
            worker,
            scheduler,
            worker_directory,
            scheduler_directory,
            storage,
            ..
        } = self;
        drop(worker);
        drop(scheduler);
        let scheduler_stats = open_scheduler_catalog(&scheduler_directory)?.stats()?;
        let worker_stats = NativeStore::open(&worker_directory)?.stats()?;
        drop(storage);
        Ok((scheduler_stats, worker_stats))
    }
}

// The shared daemon regression deliberately mounts as the non-root test
// user. Ordinary generated files must never be treated as retained CAS
// references, and the root daemon must not attempt to open/stat their FDs.
struct PrivateFuseFixture;

impl sccache::build_runtime::intermediate_fs::IntermediateContent for PrivateFuseFixture {
    fn authorize(
        &self,
        _: sccache::build_runtime::intermediate_fs::IntermediateReference,
    ) -> Result<()> {
        anyhow::bail!("unexpected retained fixture content")
    }

    fn fetch(
        &self,
        _: sccache::build_runtime::intermediate_fs::IntermediateReference,
        _: &mut dyn std::io::Write,
    ) -> Result<()> {
        anyhow::bail!("unexpected retained fixture content")
    }
}

fn shared_command_fixture(
    root: &Path,
    collector: &TraceCollector,
) -> Result<(PathBuf, PathBuf, PathBuf)> {
    let declared = root.join("declared-action");
    fs::create_dir(&declared)?;
    let (_, manifest) = declared_command_manifest(&declared)?;
    let manifest_path = declared.join("action.json");
    fs::write(&manifest_path, serde_json::to_vec(&manifest)?)?;
    let trace_path = root.join("shared-traces.json");
    fs::write(
        &trace_path,
        serde_json::to_vec(&trace_config(
            root,
            &collector.endpoint,
            "shared-command-client",
        ))?,
    )?;
    Ok((declared, manifest_path, trace_path))
}

fn shared_origin_configuration(root: &Path, fleet: &Fleet) -> Result<(TcpListener, PathBuf)> {
    let listener = TcpListener::bind("127.0.0.1:0")?;
    let mut worker = native_worker_config(
        root,
        fleet.cluster.clone(),
        listener.local_addr()?,
        fleet.scheduler_url.clone(),
        fleet.cache_url.clone(),
        PLATFORM,
        sccache::build_runtime::PackageTransferCost::default(),
    );
    worker.native_worker.execution_cores = Some(0);
    worker.native_worker.execution = None;
    worker.native_worker.package_import = None;
    let worker_path = root.join("shared-worker.json");
    fs::write(&worker_path, serde_json::to_vec(&worker)?)?;
    Ok((listener, worker_path))
}

/// This explicit root test is run only in the disposable hosted CI lane.
#[test]
#[ignore = "requires sudo and Linux host namespace capabilities on a disposable CI runner"]
fn shared_daemon_credential_isolation() -> Result<()> {
    let script = std::env::current_dir()?.join("contrib/codeandsolder/test-shared-daemon");
    let binary = executable::sccache();
    let wrapper = b"#!/bin/sh\nexec \"$(dirname -- \"$0\")/sccache\" /usr/bin/gcc \"$@\"\n";
    let digest = blake3::hash(wrapper).to_hex().to_string();
    let temporary = tempfile::tempdir()?;
    let collector = TraceCollector::start()?;
    let fleet = Fleet::start_with_trace(
        temporary.path(),
        BTreeMap::new(),
        sccache::build_runtime::PackageTransferCost::default(),
        Some(&collector.endpoint),
        120,
    )?;
    let (declared, manifest_path, trace_path) =
        shared_command_fixture(temporary.path(), &collector)?;
    let config = sccache::config::DistConfig {
        cluster: Some(fleet.cluster.clone()),
        scheduler_url: Some(HTTPUrl::from_url(fleet.scheduler_url.clone())),
        auth: DistAuth::Token {
            token: CLIENT_TOKEN.into(),
        },
        native: Some(NativeClientConfig {
            endpoint: HTTPUrl::from_url(fleet.cache_url.clone()),
            platform_contract: PLATFORM.into(),
            request_timeout_secs: 60,
            build_timeout_secs: 180,
            renewal_interval_secs: 1,
            scheduler_recovery_state: None,
            max_metadata_bytes: 64 * 1024 * 1024,
            max_result_bytes: 64 * 1024 * 1024,
        }),
        ..Default::default()
    };
    let path = temporary.path().join("shared-distribution.json");
    fs::write(&path, serde_json::to_vec(&config)?)?;
    let (listener, worker_path) = shared_origin_configuration(temporary.path(), &fleet)?;
    let mount = temporary.path().join("private-fuse");
    let backing = temporary.path().join("fuse-backing");
    let spool = temporary.path().join("fuse-spool");
    for directory in [&mount, &backing, &spool] {
        fs::create_dir(directory)?;
    }
    let filesystem = sccache::build_runtime::intermediate_fs::mount_intermediates(
        &mount,
        &backing,
        &spool,
        sccache::build_runtime::wire::Ticket([41; 32]),
        std::sync::Arc::new(PrivateFuseFixture),
    )?;
    fs::write(
        mount.join("source.rs"),
        b"pub const PRIVATE_FUSE_BYTES: &[u8] = include_bytes!(\"payload.bin\");\n",
    )?;
    fs::write(
        mount.join("payload.bin"),
        b"credential restricted origin content",
    )?;
    drop(listener);
    let mut distributed = Command::new("sudo")
        .args(["-n", "bash"])
        .arg(script)
        .arg(binary)
        .arg(path)
        .arg(&digest)
        .arg(compiler()?)
        .arg(&mount)
        .arg(&manifest_path)
        .arg(&trace_path)
        .arg(&worker_path)
        .spawn()?;
    // The node's shutdown barrier guarantees local spool publication,
    // not remote delivery. Receive the final traces before letting the
    // fixture stop its node. Release the fixture even on a collector error.
    let received = collect_shared_source_evidence(&mut distributed, &declared, &collector);
    let release = fs::write(declared.join("source-proof-collected"), b"");
    let status = distributed.wait()?;
    drop(filesystem);
    if !status.success() {
        report_fleet_logs(&fleet)?;
    }
    ensure!(
        status.success(),
        "shared native daemon regression failed: {status}"
    );
    release?;
    let (declared_action, proof_keys, spans) = received?;
    let keys = proof_keys.lines().collect::<Vec<_>>();
    assert_declared_command_traces(
        &spans,
        &declared_action,
        &fixture_worker_name(temporary.path())?,
        fleet.worker_id,
    )?;
    shared_source_proof_traces(&spans, &keys);
    let (scheduler, worker) = fleet.finish()?;
    ensure!(
        scheduler.entries > 0 && worker.actions > 0,
        "no remote native action persisted"
    );
    Ok(())
}

fn collect_shared_source_evidence(
    distributed: &mut std::process::Child,
    declared: &Path,
    collector: &TraceCollector,
) -> Result<(
    String,
    String,
    Vec<opentelemetry_proto::tonic::trace::v1::Span>,
)> {
    let proof_keys_path = declared.join("source-proof-keys");
    let start = Instant::now();
    while !proof_keys_path.is_file() {
        if let Some(status) = distributed.try_wait()? {
            anyhow::bail!(
                "shared native daemon regression exited before trace collection: {status}"
            );
        }
        ensure!(
            start.elapsed() < Duration::from_secs(240),
            "shared proof fixture did not finish"
        );
        thread::sleep(Duration::from_millis(50));
    }
    let receipt: serde_json::Value =
        serde_json::from_slice(&fs::read(declared.join("first.json"))?)?;
    let declared_action = receipt["action"]
        .as_str()
        .context("missing shared action receipt")?;
    let proof_keys = fs::read_to_string(&proof_keys_path)?;
    let keys = proof_keys.lines().collect::<Vec<_>>();
    let spans = collector
        .collect(|spans| {
            declared_command_trace_ready(spans, declared_action)
                && failed_command_trace_ready(spans)
                && shared_source_proof_roots(spans, &keys).len() >= 4
        })
        .with_context(|| format!("shared compilation traces for {keys:?}"))?;
    Ok((declared_action.to_owned(), proof_keys, spans))
}

fn report_fleet_logs(fleet: &Fleet) -> Result<()> {
    for process in fleet.worker.iter().chain(std::iter::once(&fleet.scheduler)) {
        eprintln!(
            "{}:\n{}",
            process.log.display(),
            fs::read_to_string(&process.log)?
        );
    }
    Ok(())
}

fn rust_installer_fixture(component: &str, file: &str, contents: &[u8]) -> Result<Vec<u8>> {
    let mut archive = tar::Builder::new(Vec::new());
    let components = format!("{component}\n");
    let manifest = format!("file:{file}\n");
    for (path, bytes) in [
        ("release/rust-installer-version".to_owned(), &b"3\n"[..]),
        ("release/components".to_owned(), components.as_bytes()),
        (
            format!("release/{component}/manifest.in"),
            manifest.as_bytes(),
        ),
        (format!("release/{component}/{file}"), contents),
    ] {
        let mut header = tar::Header::new_gnu();
        header.set_mode(0o755);
        header.set_size(u64::try_from(bytes.len())?);
        header.set_cksum();
        archive.append_data(&mut header, path, bytes)?;
    }
    Ok(archive.into_inner()?)
}

fn provisioning_config(root: &Path, fleet: &Fleet) -> Result<PathBuf> {
    let config = sccache::config::FileConfig {
        dist: sccache::config::DistConfig {
            cluster: Some(fleet.cluster.clone()),
            scheduler_url: Some(HTTPUrl::from_url(fleet.scheduler_url.clone())),
            auth: DistAuth::Token {
                token: CLIENT_TOKEN.into(),
            },
            native: Some(NativeClientConfig {
                endpoint: HTTPUrl::from_url(fleet.cache_url.clone()),
                platform_contract: PLATFORM.into(),
                request_timeout_secs: 30,
                build_timeout_secs: 30,
                renewal_interval_secs: 1,
                scheduler_recovery_state: None,
                max_metadata_bytes: 1024 * 1024,
                max_result_bytes: 1024 * 1024,
            }),
            ..Default::default()
        },
        ..Default::default()
    };
    let config_path = root.join("provision.json");
    fs::write(&config_path, serde_json::to_vec(&config)?)?;
    Ok(config_path)
}

struct OriginalUpstream {
    origin: url::Url,
    requests: std::sync::Arc<std::sync::atomic::AtomicUsize>,
    peak: std::sync::Arc<std::sync::atomic::AtomicUsize>,
    stop: Option<tokio::sync::oneshot::Sender<()>>,
    thread: Option<thread::JoinHandle<()>>,
}

impl OriginalUpstream {
    fn start(archives: std::collections::BTreeMap<String, Vec<u8>>) -> Result<Self> {
        use axum::{Router, body::Body, response::IntoResponse};
        use http::{Method, StatusCode, header};
        use std::sync::{
            Arc,
            atomic::{AtomicUsize, Ordering},
        };
        let requests = Arc::new(AtomicUsize::new(0));
        let count = Arc::clone(&requests);
        let archives = archives
            .into_iter()
            .map(|(path, bytes)| (path, Arc::<[u8]>::from(bytes)))
            .collect::<std::collections::BTreeMap<_, _>>();
        let peak = Arc::new(AtomicUsize::new(0));
        let maximum = Arc::clone(&peak);
        let active = AtomicUsize::new(0);
        let listener = std::net::TcpListener::bind("127.0.0.1:0")?;
        listener.set_nonblocking(true)?;
        let origin = url::Url::parse(&format!("http://{}/", listener.local_addr()?))?;
        let (stop, shutdown) = tokio::sync::oneshot::channel();
        let archives = Arc::new(archives);
        let active = Arc::new(active);
        let admission = Arc::new(tokio::sync::Semaphore::new(2));
        let router = Router::new().fallback(move |request: axum::extract::Request| {
            let archives = Arc::clone(&archives);
            let count = Arc::clone(&count);
            let active = Arc::clone(&active);
            let maximum = Arc::clone(&maximum);
            let admission = Arc::clone(&admission);
            async move {
                if request.method() != Method::GET
                    || request.headers().contains_key(header::AUTHORIZATION)
                {
                    return StatusCode::NOT_FOUND.into_response();
                }
                let Some(bytes) = archives.get(request.uri().path()).cloned() else {
                    return StatusCode::NOT_FOUND.into_response();
                };
                let Ok(_permit) = admission.acquire().await else {
                    return StatusCode::SERVICE_UNAVAILABLE.into_response();
                };
                count.fetch_add(1, Ordering::Relaxed);
                let concurrent = active.fetch_add(1, Ordering::SeqCst) + 1;
                maximum.fetch_max(concurrent, Ordering::SeqCst);
                // Allow independent acquisitions to overlap.
                tokio::time::sleep(Duration::from_millis(800)).await;
                active.fetch_sub(1, Ordering::SeqCst);
                // An unknown-size stream intentionally omits Content-Length.
                let body = Body::from_stream(futures::stream::once(async move {
                    Ok::<_, std::convert::Infallible>(bytes::Bytes::from_owner(bytes))
                }));
                ([(header::CONTENT_TYPE, "application/octet-stream")], body).into_response()
            }
        });
        let worker = thread::spawn(move || {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .expect("fixture runtime");
            runtime.block_on(async {
                let listener =
                    tokio::net::TcpListener::from_std(listener).expect("fixture listener");
                axum::serve(listener, router)
                    .with_graceful_shutdown(async {
                        let _ = shutdown.await;
                    })
                    .await
                    .expect("fixture HTTP server");
            });
        });
        Ok(Self {
            origin,
            requests,
            peak,
            stop: Some(stop),
            thread: Some(worker),
        })
    }

    fn count(&self) -> usize {
        self.requests.load(std::sync::atomic::Ordering::Relaxed)
    }
}

impl Drop for OriginalUpstream {
    fn drop(&mut self) {
        if let Some(stop) = self.stop.take() {
            let _ = stop.send(());
        }
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

fn peer_command() -> Command {
    let mut command = Command::new(executable::sccache());
    command.arg("--peer");
    command
}

fn sync_rustup_command(root: &Path, config: &Path, catalog: &Path, recipe: &Path) -> Command {
    let mut command = peer_command();
    command
        .args(["native-sync-rust", "--root"])
        .arg(root)
        .arg("--client-config")
        .arg(config)
        .arg("--output")
        .arg(catalog)
        .arg("--recipe-output")
        .arg(recipe);
    command
}

fn json_output(output: &std::process::Output) -> Result<serde_json::Value> {
    ensure!(
        output.status.success(),
        "command failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    Ok(serde_json::from_slice(&output.stdout)?)
}

#[test]
#[ignore = "requires actual scheduler, worker subprocesses and xz"]
fn rustup_sync_acquires_once_and_reuses_portable_recipe_and_catalog() -> Result<()> {
    use sccache::build_runtime::InstallationRecipe;

    let temp = tempfile::tempdir()?;
    let root = temp.path();
    let sysroot = root.join("sysroot");
    let (archives, archive_bytes) = prepare_rustup_fixture(root, &sysroot)?;
    let upstream = OriginalUpstream::start(archives)?;
    let fleet = Fleet::start(
        root,
        BTreeMap::from([(
            "rust".into(),
            server::PackageUpstream {
                origin: upstream.origin.clone(),
                timeout_secs: 10,
            },
        )]),
    )?;
    // Installed files must be older than the source digest race window before
    // metadata-only attestation can safely remember them.
    std::thread::sleep(Duration::from_secs(3));
    let config = provisioning_config(root, &fleet)?;
    let catalog = root.join("installation.catalog");
    let recipe = root.join("installation.recipe");
    let catalog2 = root.join("installation-second.catalog");
    let recipe2 = root.join("installation-second.recipe");
    let first = sync_rustup_command(&sysroot, &config, &catalog, &recipe)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    let second = sync_rustup_command(&sysroot, &config, &catalog2, &recipe2)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    let first = json_output(&first.wait_with_output()?)?;
    let second = json_output(&second.wait_with_output()?)?;
    for field in ["acquired_packages", "reused_packages"] {
        assert_eq!(
            first["packages"][field].as_u64().unwrap_or(0)
                + second["packages"][field].as_u64().unwrap_or(0),
            2
        );
    }
    assert_eq!(
        first["packages"]["downloaded_archive_bytes"]
            .as_u64()
            .unwrap_or(0)
            + second["packages"]["downloaded_archive_bytes"]
                .as_u64()
                .unwrap_or(0),
        u64::try_from(archive_bytes)?
    );
    assert_eq!(upstream.count(), 2);
    assert_eq!(upstream.peak.load(std::sync::atomic::Ordering::SeqCst), 2);
    assert_eq!(fs::read(&recipe)?, fs::read(&recipe2)?);
    let installation = InstallationRecipe::read(File::open(&recipe)?)?;
    assert_eq!(installation.components["rustc-host"].component, "rustc");
    assert_eq!(installation.tree_recipe()?.layers.len(), 2);
    assert_eq!(first["attestation"]["verified_files"], 2);
    assert_eq!(second["attestation"]["verified_files"], 2);
    let warm = json_output(&sync_rustup_command(&sysroot, &config, &catalog, &recipe).output()?)?;
    assert_eq!(warm["packages"]["downloaded_archive_bytes"], 0);
    assert_eq!(warm["packages"]["reused_packages"], 2);
    assert_eq!(warm["attestation"]["reused_files"], 2);
    assert_eq!(upstream.count(), 2);
    let (scheduler, worker) = fleet.finish()?;
    assert_eq!(scheduler.entries, 0);
    assert_eq!(worker.blobs, 9);
    assert_eq!(worker.trees, 4);
    drop(upstream);

    // Offline reattestation needs neither scheduler nor upstream, and a
    // changed installed file cannot inherit the original content identity.
    fs::write(sysroot.join("bin/rustc"), b"modified compiler bytes")?;
    let report = json_output(
        &peer_command()
            .args(["native-attest-installation", "--root"])
            .arg(&sysroot)
            .arg("--recipe")
            .arg(&recipe)
            .arg("--output")
            .arg(&catalog)
            .output()?,
    )?;
    assert_eq!(report["reused_files"], 1);
    assert_eq!(report["differing_files"], 1);
    Ok(())
}

#[test]
#[ignore = "requires actual scheduler and worker subprocesses"]
fn live_original_package_provisioning_reuses_verified_content() -> Result<()> {
    use sccache::build_runtime::{PackageCompression, PackageIdentity, PackageSource};
    use sha2::{Digest, Sha256};

    let temp = tempfile::tempdir()?;
    let root = temp.path();
    let fleet = Fleet::start(root, BTreeMap::new())?;
    let bytes = rust_installer_fixture("compiler", "bin/rustc", b"original compiler bytes")?;
    let archive = root.join("package.tar");
    fs::write(&archive, &bytes)?;
    let source = PackageSource {
        identity: PackageIdentity {
            sha256: Sha256::digest(&bytes).into(),
            compression: PackageCompression::Tar,
        },
        size: u64::try_from(bytes.len())?,
    };
    let client = NativeCacheClient::new(
        &fleet.cache_url,
        sccache::dist::cluster::PeerTransport::new(std::sync::Arc::clone(&fleet.peer)),
        Duration::from_secs(30),
        1024 * 1024,
    )?;
    let runtime = sccache::http_client::io_runtime()?;
    verify_invalid_rust_package(&client, source, &archive)?;
    let worker_id = fleet.worker_id;
    let worker = NativeCacheClient::new(
        &fleet.cache_url,
        sccache::dist::cluster::PeerTransport::new(sccache::dist::cluster::open_peer(
            fleet.worker_cluster.clone(),
            &fleet.scheduler_url,
            sccache_cluster_identity::Role::Node,
            move || Ok(format!("{worker_id} {WORKER_TOKEN}")),
        )?),
        Duration::from_secs(5),
        1024 * 1024,
    )?
    .for_worker(sccache::dist::JobId(123));
    assert!(
        runtime
            .block_on(worker.lookup_rust_package(source.identity))
            .is_err()
    );
    let config_path = provisioning_config(root, &fleet)?;
    let manifest_path = root.join("package.manifest");
    let sha256 = source.identity.checksum_hex();
    let command = || {
        let mut command = peer_command();
        command
            .args(["native-provision-rust", "--client-config"])
            .arg(&config_path)
            .args([
                "--sha256",
                &sha256,
                "--size",
                &source.size.to_string(),
                "--compression",
                "tar",
                "--manifest-output",
            ])
            .arg(&manifest_path);
        command
    };
    let cold = command().arg("--archive").arg(&archive).output()?;
    ensure!(
        cold.status.success(),
        "cold provisioning failed: {}",
        String::from_utf8_lossy(&cold.stderr)
    );
    let report: serde_json::Value = serde_json::from_slice(&cold.stdout)?;
    assert_eq!(report["reused_original_package"], false);
    let installed = InstallationManifest::read(File::open(&manifest_path)?)?;
    assert_eq!(installed.source, source);
    assert_eq!(installed.files()?.len(), 1);
    let warm = command().output()?;
    ensure!(
        warm.status.success(),
        "warm provisioning failed: {}",
        String::from_utf8_lossy(&warm.stderr)
    );
    let report: serde_json::Value = serde_json::from_slice(&warm.stdout)?;
    assert_eq!(report["reused_original_package"], true);
    verify_provisioned_package_lookup(&client, &worker, &installed)?;

    let projected = verify_package_payload_reuse(&client, &installed)?;
    assert_eq!(fleet.status()?.num_servers, 1);
    let worker_directory = fleet.worker_directory.clone();
    let (scheduler, worker) = fleet.finish()?;
    assert_eq!(scheduler.entries, 0);
    assert_eq!(worker.blobs, 5);
    verify_provisioned_tree_ownership(&worker_directory, &installed, projected, worker.trees)?;
    Ok(())
}

fn verify_named_upstream_reuse(
    client: &NativeCacheClient,
    locator: &sccache::dist::native::PackageLocator,
    upstream: &OriginalUpstream,
    command: impl Fn() -> Command,
) -> Result<()> {
    let runtime = sccache::http_client::io_runtime()?;
    let cold = command().output()?;
    ensure!(
        cold.status.success(),
        "{}",
        String::from_utf8_lossy(&cold.stderr)
    );
    let report: serde_json::Value = serde_json::from_slice(&cold.stdout)?;
    assert_eq!(report["reused_original_package"], false);
    let receipt = runtime
        .block_on(client.lookup_package(locator.identity))?
        .context("original package missing")?;
    assert_eq!(Some(receipt.source.size), locator.expected_size);
    let warm = runtime.block_on(client.acquire_package(locator))?;
    assert!(warm.reused);
    assert_eq!(warm.package, receipt);
    assert_eq!(upstream.count(), 2);
    let warm = command().output()?;
    ensure!(
        warm.status.success(),
        "{}",
        String::from_utf8_lossy(&warm.stderr)
    );
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&warm.stdout)?["reused_original_package"],
        true
    );
    assert_eq!(upstream.count(), 2);
    Ok(())
}

#[test]
#[ignore = "requires Linux native scheduler and worker processes"]
fn named_system_upstream_provisions_original_without_client_upload() -> Result<()> {
    use sccache::build_runtime::{PackageCompression, PackageIdentity};
    use sccache::dist::native::PackageLocator;
    use sha2::{Digest, Sha256};

    let temp = tempfile::tempdir()?;
    let root = temp.path();
    let bytes = zstd::stream::encode_all(
        rust_installer_fixture("compiler", "bin/tool", b"system compiler payload")?.as_slice(),
        1,
    )?;
    let identity = PackageIdentity {
        sha256: Sha256::digest(&bytes).into(),
        compression: PackageCompression::Zstd,
    };
    let size = u64::try_from(bytes.len())?;
    let path = "core/gcc-16.2.1+r23-x86_64_v3.pkg.tar.zst";
    let upstream = OriginalUpstream::start(BTreeMap::from([(format!("/repo/{path}"), bytes)]))?;
    let fleet = Fleet::start(
        root,
        BTreeMap::from([(
            "distro".into(),
            server::PackageUpstream {
                origin: upstream.origin.join("repo/")?,
                timeout_secs: 10,
            },
        )]),
    )?;
    let client = NativeCacheClient::new(
        &fleet.cache_url,
        sccache::dist::cluster::PeerTransport::new(std::sync::Arc::clone(&fleet.peer)),
        Duration::from_secs(30),
        1024 * 1024,
    )?;
    let locator = PackageLocator {
        identity,
        expected_size: Some(size),
        upstream: "distro".into(),
        path: path.into(),
    };
    verify_invalid_package_locators(&client, &locator, size)?;
    let runtime = sccache::http_client::io_runtime()?;
    let config = provisioning_config(root, &fleet)?;
    let command = || {
        let mut command = peer_command();
        command
            .args(["native-provision-package", "--client-config"])
            .arg(&config)
            .args([
                "--sha256",
                &identity.checksum_hex(),
                "--compression",
                "zstd",
                "--upstream",
                "distro",
                "--path",
                path,
            ]);
        command
    };
    verify_named_upstream_reuse(&client, &locator, &upstream, command)?;
    // A suggested location on a cache hit has not been fetched and verified.
    // It must not be added to the origin catalog.
    let unverified = PackageLocator {
        path: "unverified/alternate.tar.zst".into(),
        ..locator.clone()
    };
    assert!(
        runtime
            .block_on(client.acquire_package(&unverified))?
            .reused
    );
    assert_eq!(upstream.count(), 2);

    let directory = fleet.worker_directory.clone();
    fleet.finish()?;
    let store = NativeStore::open(&directory)?;
    let package = store
        .lookup_package(identity, package_limits(true).policy()?)?
        .context("verified original disappeared after restart")?;
    assert_eq!(
        store.package_origins(&package)?,
        std::collections::BTreeSet::from([locator.origin()])
    );
    Ok(())
}

#[test]
#[ignore = "requires pacman with a cached, installed GCC release, plus isolated scheduler and worker"]
fn pacman_discovery_seeds_real_gcc_and_compiles_with_exact_results() -> Result<()> {
    if !Path::new("/usr/bin/pacman").is_file() || !Path::new("/usr/bin/gcc").is_file() {
        eprintln!("SKIP: native pacman GCC integration requires pacman and GCC");
        return Ok(());
    }
    let identity = installed_gcc_identity()?;
    let temp = tempfile::tempdir()?;
    let root = temp.path();
    let fleet = Fleet::start_with_transfer(
        root,
        BTreeMap::new(),
        sccache::build_runtime::PackageTransferCost::default(),
    )?;
    let worker_store = fleet.worker_directory.clone();
    let config = provisioning_config(root, &fleet)?;
    verify_system_sync(&config)?;
    let client = NativeCacheClient::new(
        &fleet.cache_url,
        sccache::dist::cluster::PeerTransport::new(std::sync::Arc::clone(&fleet.peer)),
        Duration::from_secs(60),
        1024 * 1024,
    )?;
    let receipt = sccache::http_client::io_runtime()?
        .block_on(client.lookup_package(identity))?
        .context("original GCC missing from scheduler")?;
    assert_eq!(receipt.source.identity, identity);

    let mut service = LocalService::start(root, &fleet)?;
    let directory = root.join("source");
    fs::create_dir(&directory)?;
    fs::write(
        directory.join("probe.c"),
        b"int native_pacman_probe(int value) { return value * 7 + 2; }\n",
    )?;
    let reference = Command::new("/usr/bin/gcc")
        .args(["-c", "probe.c", "-O2", "-o", "reference.o"])
        .current_dir(&directory)
        .output()?;
    ensure!(reference.status.success(), "local GCC compilation failed");
    let result = service
        .command(executable::sccache())
        .arg("/usr/bin/gcc")
        .args(["-c", "probe.c", "-O2", "-o", "native.o"])
        .current_dir(&directory)
        .output()?;
    ensure!(
        result.status.success(),
        "native GCC compilation failed: {}",
        String::from_utf8_lossy(&result.stderr)
    );
    assert_eq!(
        fs::read(directory.join("native.o"))?,
        fs::read(directory.join("reference.o"))?
    );
    assert_eq!(service.stats()?.dist_compiles.values().sum::<usize>(), 1);
    service.stop()?;
    let (scheduler, worker) = fleet.finish()?;
    assert_eq!(scheduler.entries, 1);
    assert_eq!(worker.actions, 1);
    let store = NativeStore::open(&worker_store)?;
    let policy = sccache::build_runtime::PackagePolicy::normalized_archive(
        100_000,
        4 << 30,
        5 << 30,
        64 << 20,
    )?;
    assert!(
        store.lookup_package(identity, policy)?.is_some(),
        "provisioning worker must retain its verified package"
    );
    Ok(())
}

fn provision_compressed_fixture(
    store: &NativeStore,
    root: &Path,
    component: &str,
    data: &[u8],
    compression: sccache::build_runtime::PackageCompression,
) -> Result<sccache::build_runtime::PackageReceipt> {
    use sccache::build_runtime::{PackageCompression, PackageIdentity, PackageSource};
    use sha2::{Digest, Sha256};
    let bytes = match compression {
        PackageCompression::Xz => {
            let original = root.join(format!("{component}.tar"));
            fs::write(
                &original,
                rust_installer_fixture(component, "lib/payload", data)?,
            )?;
            let compressed = Command::new("xz").arg("-c").arg(&original).output()?;
            ensure!(compressed.status.success(), "fixture compression failed");
            compressed.stdout
        }
        PackageCompression::Zstd => {
            let mut tar = tar::Builder::new(Vec::new());
            for (path, bytes) in [
                (".PKGINFO", b"pkgname = include\n".as_slice()),
                ("usr/include/payload", data),
            ] {
                let mut header = tar::Header::new_gnu();
                header.set_mode(0o644);
                header.set_size(u64::try_from(bytes.len())?);
                header.set_cksum();
                tar.append_data(&mut header, path, bytes)?;
            }
            zstd::stream::encode_all(tar.into_inner()?.as_slice(), 1)?
        }
        _ => anyhow::bail!("unexpected fixture compression"),
    };
    let package = PackageSource {
        identity: PackageIdentity {
            sha256: Sha256::digest(&bytes).into(),
            compression,
        },
        size: u64::try_from(bytes.len())?,
    };
    let receipt = store
        .import_package(
            package.identity,
            sccache::build_runtime::ArchiveLength::Exact(package.size),
            package_limits(true).policy()?,
            bytes.as_slice(),
            sccache::build_runtime::PackageDecoder::InProcess,
        )?
        .receipt();
    assert_eq!(receipt.source, package);
    assert!(package.size < u64::try_from(data.len())? / 100);
    Ok(receipt)
}

fn verify_learned_placement_trace(log: &Path, expected_archive_bytes: u64) -> Result<()> {
    let contents = fs::read_to_string(log)?;
    let mut assignments = BTreeMap::new();
    let mut completed = Vec::new();
    let mut delivered = BTreeMap::new();
    for line in contents
        .lines()
        .filter(|line| line.contains("native_placement_replay"))
    {
        let Some(start) = line.find('{') else {
            continue;
        };
        let value: serde_json::Value = serde_json::from_str(&line[start..])?;
        let job = value["job"].as_u64().context("missing trace job ID")?;
        match value["kind"].as_str() {
            Some("assigned") => {
                assert!(assignments.insert(job, value).is_none());
            }
            Some("completed") => completed.push(value),
            Some("delivered") => {
                assert!(delivered.insert(job, value).is_none());
            }
            _ => (),
        }
    }
    // Both the cold failure and its explicit refresh now publish terminal results.
    assert_eq!(completed.len(), 11);
    let cold = completed.first().context("missing cold completion")?;
    assert!(cold["warm_staging_nanoseconds"].is_null());
    let id = cold["job"].as_u64().context("missing cold job")?;
    let worker = cold["worker"].as_str().context("missing worker address")?;
    let forecast = &assignments.get(&id).context("missing cold allocation")?["candidates"][worker];
    assert_eq!(forecast["archive_bytes"], expected_archive_bytes);
    assert!(
        forecast["input_wire_bytes"]
            .as_u64()
            .context("missing wire forecast")?
            < forecast["missing_input_union_bytes"]
                .as_u64()
                .context("missing logical forecast")?
    );
    let class = completed.get(1).context("no repeated file-output action")?["class"].clone();
    assert_eq!(
        completed
            .iter()
            .filter(|value| value["class"] == class)
            .count(),
        5
    );
    verify_trace_predictions(&assignments, &completed, cold, &class)?;
    verify_trace_delivery(&completed, &delivered)?;
    // Expose actual canary records in --nocapture logs for the report tool.
    for value in assignments
        .values()
        .chain(completed.iter())
        .chain(delivered.values())
    {
        println!("{value}");
    }
    Ok(())
}

fn assembler_package_fixtures(
    root: &Path,
    peer_root: &Path,
    assembly: &[u8],
    include: &[u8],
) -> Result<[sccache::build_runtime::PackageReceipt; 2]> {
    let peer_store_path = peer_root.join("worker-store");
    let peer_store = NativeStore::open_managed(
        sccache::CACHE_EPOCH,
        &peer_store_path,
        &peer_store_path,
        space(),
    )?;
    let packages = [
        provision_compressed_fixture(
            &peer_store,
            root,
            "assembly",
            assembly,
            sccache::build_runtime::PackageCompression::Xz,
        )?,
        provision_compressed_fixture(
            &peer_store,
            root,
            "include",
            include,
            sccache::build_runtime::PackageCompression::Zstd,
        )?,
    ];
    drop(peer_store);
    Ok(packages)
}

// The full assembler contract also covers reconstruction, transport recipes,
// refresh, selective delivery and failure. Final-link qualification needs
// only an actual worker execution and verified replay through each binary.
#[test]
#[ignore = "final executable smoke; requires Linux Bubblewrap, GNU assembler and ldd"]
fn native_final_binary_smoke() -> Result<()> {
    unified_peer_cli_has_matching_identity_and_commands()?;
    let temp = tempfile::tempdir()?;
    let root = temp.path();
    let fleet = Fleet::start(root, BTreeMap::new())?;
    let client = NativeCacheClient::new(
        &fleet.cache_url,
        sccache::dist::cluster::PeerTransport::new(std::sync::Arc::clone(&fleet.peer)),
        Duration::from_secs(10),
        1024 * 1024,
    )?;
    let (source, input, include) = native_test_assembler_inputs(root)?;
    let reference = root.join("reference.o");
    let (root_tree, source_tree) = prepare_assembler_trees(&source, &input, include, &reference)?;
    let spec = assembler_fixture_spec(&root_tree, &source_tree)?;
    let inputs = [root_tree, source_tree];
    let delivered = root.join("delivered.o");
    let destinations = BTreeMap::from([("object".into(), delivered.clone())]);
    let policy = exact_reuse_fixture_policy();
    let expected = fs::read(reference)?;
    let first = client.run_action(&spec, &inputs, &destinations, &policy)?;
    assert_eq!(first.source, NativeBuildSource::Worker(fleet.worker_id));
    assert!(first.output.status.success());
    assert_eq!(fs::read(&delivered)?, expected);
    let manifest = first.manifest.context("missing successful worker result")?;
    fs::remove_file(&delivered)?;
    let hit = client.run_action(&spec, &inputs, &destinations, &policy)?;
    assert_eq!(hit.source, NativeBuildSource::Hit);
    assert!(hit.output.status.success());
    assert_eq!(hit.manifest.as_ref(), Some(&manifest));
    assert_eq!(fs::read(&delivered)?, expected);
    drop(client);
    fleet.finish()?;
    Ok(())
}

#[test]
#[ignore = "requires Linux Bubblewrap, GNU assembler and ldd"]
fn native_worker_https_executes_real_assembler_and_reuses_result() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let root = temp.path();
    let fleet = Fleet::start(root, BTreeMap::new())?;
    let cache_url = fleet.cache_url.clone();
    let client = NativeCacheClient::new(
        &cache_url,
        sccache::dist::cluster::PeerTransport::new(std::sync::Arc::clone(&fleet.peer)),
        Duration::from_secs(10),
        1024 * 1024,
    )?;
    let source_dir = root.join("source");
    fs::create_dir(&source_dir)?;
    let input = source_dir.join("input.s");
    // Two independent missing source blobs have smaller original archives.
    // Both are required by the same tree and can be reconstructed concurrently.
    let mut assembly = b".text\n.globl entry\nentry:\n.include \"input.inc\"\n".to_vec();
    let mut include = b".byte 1, 2, 3, 4\n".to_vec();
    for _ in 0..32768 {
        assembly.extend_from_slice(b"# repeated original assembly content\n");
        include.extend_from_slice(b"# repeated original include content\n");
    }
    fs::write(&input, &assembly)?;
    let include_path = source_dir.join("input.inc");
    fs::write(&include_path, &include)?;
    let peer_root = root.join("package-peer");
    fs::create_dir(&peer_root)?;
    let packages = assembler_package_fixtures(root, &peer_root, &assembly, &include)?;
    let package_peer = fleet.start_peer(&peer_root)?;
    let reference = root.join("reference.o");
    let (root_tree, source_tree) =
        prepare_assembler_trees(&source_dir, &input, include_path, &reference)?;
    let spec = assembler_fixture_spec(&root_tree, &source_tree)?;
    verify_assembler_maintenance(
        &fleet,
        &client,
        root,
        &spec,
        &root_tree,
        &source_tree,
        &reference,
    )?;

    let inputs = [root_tree, source_tree];
    let policy = NativeBuildPolicy {
        mode: ActionMode::Reuse,
        timeout: Duration::from_secs(30),
        renewal_interval: Duration::from_secs(1),
        max_result_bytes: 16 * 1024 * 1024,
        delivery_umask: None,
        relocate_split_dwarf: false,
        gcov_delivery: None,
        planned_dep_info: None,
    };
    let delivered = root.join("delivered.o");
    let destinations = BTreeMap::from([("object".into(), delivered.clone())]);
    let execution = AssemblerExecution {
        client: &client,
        inputs: &inputs,
        spec: &spec,
        fleet: &fleet,
        root,
        reference: &reference,
        delivered,
        destinations,
        policy,
    };
    let second = execution.verify_initial_hits()?;
    execution.verify_selective_output()?;
    execution.verify_refresh(&second)?;
    execution.verify_directory_output()?;
    execution.verify_unavailable(&second)?;
    execution.verify_failure()?;
    let worker_directory = fleet.worker_directory.clone();
    let scheduler_log = fleet.scheduler.log.clone();
    drop(package_peer);
    let (scheduler_stats, worker_stats) = fleet.finish()?;
    verify_learned_placement_trace(
        &scheduler_log,
        packages.iter().map(|package| package.source.size).sum(),
    )?;
    verify_reconstructed_packages(&worker_directory, &packages)?;
    // The selected-output compilation is a distinct action with a
    // complete result containing both the object and generated listing.
    assert_eq!(worker_stats.actions, 6);
    // The failed compiler action is retained, unlike unavailable placement.
    assert_eq!(scheduler_stats.entries, 6);
    assert!(worker_stats.trees >= 4);
    Ok(())
}

#[test]
#[ignore = "requires Linux Bubblewrap, GCC, GNU assembler and isolated scheduler/worker processes"]
#[expect(
    clippy::too_many_lines,
    reason = "one live fleet exercises restart, lease revocation and durable result reuse together"
)]
fn scheduler_only_restart_replays_active_managed_build_and_retains_committed_results() -> Result<()>
{
    let temp = tempfile::tempdir()?;
    let root = temp.path();
    let mut fleet = Fleet::start(root, BTreeMap::new())?;
    let mut service = LocalService::start(root, &fleet)?;
    let scheduler_state = root.join("scheduler-state");
    let before = wait_for(|| {
        Ok(fs::read_to_string(&scheduler_state)
            .ok()
            .filter(|state| state.starts_with("ready ")))
    })
    .with_context(|| {
        format!(
            "initial scheduler marker: {:?}",
            fs::read_to_string(&scheduler_state)
        )
    })?;
    eprintln!("Initial scheduler generation {before}");
    let worker_pid = fleet.worker.as_ref().context("missing worker")?.child.id();
    let client = NativeCacheClient::new(
        &fleet.cache_url,
        sccache::dist::cluster::PeerTransport::new(std::sync::Arc::clone(&fleet.peer)),
        Duration::from_secs(10),
        1024 * 1024,
    )?;

    let (source, input, include) = native_test_assembler_inputs(root)?;
    let reference = root.join("reference.o");
    let (toolchain, source_tree) = prepare_assembler_trees(&source, &input, include, &reference)?;
    let spec = assembler_fixture_spec(&toolchain, &source_tree)?;
    let inputs = [toolchain, source_tree];
    let destinations = BTreeMap::from([("object".into(), root.join("delivered.o"))]);
    let policy = exact_reuse_fixture_policy();
    let first = client.run_action(&spec, &inputs, &destinations, &policy)?;
    assert_eq!(first.source, NativeBuildSource::Worker(fleet.worker_id));
    let retention = client.open_retention()?;
    let NativeAdmission::Hit { ticket, manifest } =
        client.admit(None, &spec, ActionMode::Reuse, &BTreeMap::new())?
    else {
        anyhow::bail!("missing committed receipt");
    };
    client.retain_result(retention, ticket, manifest.id()?)?;
    client.close(ticket)?;
    let Artifact::File { blob, .. } = &manifest.outputs["object"] else {
        anyhow::bail!("missing object");
    };
    assert_eq!(
        client
            .download_retained(retention, *blob)?
            .metadata()?
            .len(),
        blob.size
    );

    let mut active = start_scheduler_recovery_attempt(root, &service, &scheduler_state)?;
    wait_for(|| {
        active.check()?;
        Ok(root.join("build-running").exists().then_some(()))
    })
    .with_context(|| {
        format!(
            "initial managed build: {}",
            fs::read_to_string(&active.log).unwrap_or_default()
        )
    })?;
    eprintln!("Initial managed build running");
    let (old_reservation, _) = assign_sleeping_action(&client, &inputs[1])?;
    wait_for(|| Ok((fleet.status()?.in_progress > 0).then_some(())))?;

    eprintln!("Killing scheduler while action and retention are live");
    // The managed zero-core origin is also a registered cluster member.
    fleet.restart_scheduler(root, 2)?;
    eprintln!("Surviving worker registered");
    assert_eq!(
        fleet
            .worker
            .as_ref()
            .context("missing surviving worker")?
            .child
            .id(),
        worker_pid
    );
    let after = wait_for(|| {
        Ok(fs::read_to_string(&scheduler_state)
            .ok()
            .filter(|state| state.starts_with("ready ") && *state != before))
    })
    .with_context(|| {
        format!(
            "scheduler generation did not change: {:?}",
            fs::read_to_string(&scheduler_state)
        )
    })?;
    eprintln!("Replacement scheduler generation {after}");
    assert_ne!(before, after);
    assert!(client.renew_retention(retention).is_err());
    assert!(client.status(old_reservation).is_err());
    wait_for(|| {
        let status = fleet.status()?;
        Ok((status.in_progress == 0 && status.available_jobs == status.max_jobs).then_some(()))
    })
    .with_context(|| format!("worker capacity not recovered: {:?}", fleet.status()))?;
    let attempt_exit = active.child.wait()?;
    ensure!(
        attempt_exit.success(),
        "managed attempt did not resume: {}",
        fs::read_to_string(&active.log)?
    );
    assert_eq!(
        fs::read_to_string(root.join("build-attempts"))?
            .lines()
            .count(),
        2
    );
    assert!(root.join("build-resumed").exists());
    fs::remove_file(&destinations["object"])?;
    let hit = client.run_action(&spec, &inputs, &destinations, &policy)?;
    assert_eq!(hit.source, NativeBuildSource::Hit);
    assert_eq!(hit.manifest.as_ref(), Some(&manifest));
    assert_eq!(fs::read(&destinations["object"])?, fs::read(reference)?);
    let stats = service.stats()?;
    assert_eq!(stats.cache_hits.all(), 1);
    service.stop()?;
    fleet.finish()?;
    Ok(())
}

#[test]
#[ignore = "requires Linux Bubblewrap, GNU assembler and isolated scheduler/worker processes"]
fn worker_only_restart_revokes_old_job_and_preserves_committed_result() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let root = temp.path();
    let mut fleet = Fleet::start(root, BTreeMap::new())?;
    let scheduler_pid = fleet.scheduler.child.id();
    let client = NativeCacheClient::new(
        &fleet.cache_url,
        sccache::dist::cluster::PeerTransport::new(std::sync::Arc::clone(&fleet.peer)),
        Duration::from_secs(10),
        1024 * 1024,
    )?;
    let (source, input, include) = native_test_assembler_inputs(root)?;
    let reference = root.join("reference.o");
    let (toolchain, source_tree) = prepare_assembler_trees(&source, &input, include, &reference)?;
    let spec = assembler_fixture_spec(&toolchain, &source_tree)?;
    let inputs = [toolchain, source_tree];
    let destinations = BTreeMap::from([("object".into(), root.join("delivered.o"))]);
    let policy = exact_reuse_fixture_policy();
    let first = client.run_action(&spec, &inputs, &destinations, &policy)?;
    assert_eq!(first.source, NativeBuildSource::Worker(fleet.worker_id));

    let (ticket, allocation) = assign_sleeping_action(&client, &inputs[1])?;
    wait_for(|| Ok((fleet.status()?.in_progress > 0).then_some(())))?;
    fleet.restart_worker(root)?;
    wait_for(|| {
        fleet
            .worker
            .as_mut()
            .context("missing replacement worker")?
            .check()?;
        Ok(client
            .status(ticket)
            .err()
            .filter(sccache::dist::native::lease_revoked))
    })?;
    assert_eq!(fleet.scheduler.child.id(), scheduler_pid);
    assert_eq!(
        client.run_worker(&allocation, Duration::from_secs(10), 1024 * 1024)?,
        NativeRunResult::JobNotFound
    );
    fs::remove_file(&destinations["object"])?;
    let hit = client.run_action(&spec, &inputs, &destinations, &policy)?;
    assert_eq!(hit.source, NativeBuildSource::Hit);
    assert_eq!(hit.manifest, first.manifest);
    assert_eq!(fs::read(&destinations["object"])?, fs::read(reference)?);
    verify_worker_restart_replays_managed_attempt(root, &mut fleet)?;
    fleet.finish()?;
    Ok(())
}

fn verify_worker_restart_replays_managed_attempt(root: &Path, fleet: &mut Fleet) -> Result<()> {
    let mut service = LocalService::start(root, fleet)?;
    let scheduler_state = root.join("scheduler-state");
    let before = wait_for(|| {
        Ok(fs::read_to_string(&scheduler_state)
            .ok()
            .filter(|state| state.starts_with("ready ")))
    })?;
    let scheduler_pid = fleet.scheduler.child.id();
    let attempt_root = root.join("managed-worker-restart");
    fs::create_dir(&attempt_root)?;
    let (_, mut manifest) = declared_command_manifest(&attempt_root)?;
    manifest["arguments"] = serde_json::json!([
        "-c",
        "set -eu; /usr/bin/sleep 5; printf complete > /out/generated; /usr/bin/touch -d @12345 /out/generated /out"
    ]);
    manifest["stdin"] = serde_json::Value::Null;
    let declaration = attempt_root.join("action.json");
    fs::write(&declaration, serde_json::to_vec(&manifest)?)?;
    let state = attempt_root.join("update-state");
    fs::write(&state, "ready unchanged\n")?;
    let script = attempt_root.join("attempt.sh");
    fs::write(
        &script,
        "set -eu\nprintf 'attempt\\n' >> build-attempts\nexec \"$1\" --native-action \"$2\"\n",
    )?;
    let supervisor =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("contrib/codeandsolder/sccache-resume");
    let log = attempt_root.join("attempt.log");
    let output = File::create(&log)?;
    let mut attempt = Process {
        child: service
            .command(supervisor)
            .arg("interrupt")
            .arg(&state)
            .arg("--scheduler-state")
            .arg(&scheduler_state)
            .args(["--", "/bin/sh"])
            .arg(&script)
            .arg(executable::sccache())
            .arg(&declaration)
            .current_dir(&attempt_root)
            .stdout(output.try_clone()?)
            .stderr(output)
            .spawn()?,
        log,
    };
    wait_for(|| {
        attempt.check()?;
        Ok((fleet.status()?.in_progress > 0).then_some(()))
    })?;
    fleet.restart_worker(root)?;
    wait_for(|| {
        Ok(fs::read_to_string(&scheduler_state)
            .ok()
            .filter(|state| state.starts_with("ready ") && *state != before))
    })?;
    let status = attempt.child.wait()?;
    ensure!(
        status.success(),
        "managed attempt did not resume: {}",
        fs::read_to_string(&attempt.log)?
    );
    assert_eq!(fleet.scheduler.child.id(), scheduler_pid);
    assert_eq!(
        fs::read_to_string(attempt_root.join("build-attempts"))?,
        "attempt\nattempt\n"
    );
    assert_eq!(fs::read(attempt_root.join("first/generated"))?, b"complete");
    service.stop()?;
    Ok(())
}

fn start_scheduler_recovery_attempt(
    root: &Path,
    service: &LocalService,
    scheduler_state: &Path,
) -> Result<Process> {
    let state = root.join("update-state");
    fs::write(&state, "ready unchanged\n")?;
    fs::write(
        root.join("probe.c"),
        "int restart_probe(void) { return 1046; }",
    )?;
    let script = root.join("build-attempt");
    fs::write(
        &script,
        r#"
set -eu
printf 'attempt\n' >> build-attempts
rm -f probe.o
"$1" /usr/bin/gcc -c probe.c -o probe.o
if [ ! -e completed.sha ]; then
    sha256sum probe.o > completed.sha
    touch build-running
    sleep 60
fi
sha256sum -c completed.sha
touch build-resumed
"#,
    )?;
    let log = root.join("build-attempt.log");
    let output = File::create(&log)?;
    let supervisor =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("contrib/codeandsolder/sccache-resume");
    let child = service
        .command(supervisor)
        .arg("interrupt")
        .arg(state)
        .arg("--scheduler-state")
        .arg(scheduler_state)
        .args(["--", "/bin/sh"])
        .arg(script)
        .arg(executable::sccache())
        .current_dir(root)
        .stdout(output.try_clone()?)
        .stderr(output)
        .spawn()?;
    Ok(Process { child, log })
}

fn assign_sleeping_action(
    client: &NativeCacheClient,
    source: &sccache::build_runtime::PreparedTree,
) -> Result<(
    sccache::build_runtime::wire::Ticket,
    sccache::build_runtime::wire::WorkerAllocation,
)> {
    let mut discovery = ToolchainPackageBuilder::new();
    for executable in ["/usr/bin/sh", "/usr/bin/sleep", "/usr/bin/as"] {
        discovery.add_executable_and_deps(executable.into(), &[], Path::new("/"))?;
    }
    let toolchain = discovery.into_native_mapping()?.prepare()?;
    let mut spec = assembler_fixture_spec(&toolchain, source)?;
    spec.command.executable = BuildPath::new(b"/usr/bin/sh".to_vec())?;
    spec.command.arguments = vec![
        b"-c".to_vec(),
        b"/usr/bin/sleep 60; exec /usr/bin/as -o object.o /src/input.s".to_vec(),
    ];
    let pin = client.push_tree(
        toolchain.manifest(),
        |id| toolchain.open_blob(id),
        Duration::from_secs(1),
    )?;
    let source_pin = client.push_tree(
        source.manifest(),
        |id| source.open_blob(id),
        Duration::from_secs(1),
    )?;
    let NativeAdmission::Compile { ticket } =
        client.admit(None, &spec, ActionMode::Reuse, &BTreeMap::new())?
    else {
        anyhow::bail!("expected new long-running action");
    };
    client.close_tree(pin)?;
    client.close_tree(source_pin)?;
    let ScheduleReply::Assigned(allocation) = client.schedule(ticket, spec)? else {
        anyhow::bail!("could not assign active action");
    };
    Ok((ticket, allocation))
}

#[test]
#[ignore = "requires Linux Bubblewrap, GNU assembler and isolated scheduler/worker processes"]
fn native_worker_only_inputs_survive_scheduler_eviction_and_restart() -> Result<()> {
    run_worker_only_inputs(false)
}

#[test]
#[ignore = "requires Linux Bubblewrap, GNU assembler and isolated scheduler/worker processes"]
fn native_peer_only_input_is_delivered_without_scheduler_or_origin_upload() -> Result<()> {
    run_worker_only_inputs(true)
}

fn run_worker_only_inputs(peer_source: bool) -> Result<()> {
    use sccache::build_runtime::BlobRef;

    let temp = tempfile::tempdir()?;
    let root = temp.path();
    let source_dir = root.join("source");
    fs::create_dir(&source_dir)?;
    let assembly = b".text\n.globl entry\nentry:\n.include \"input.inc\"\n";
    let include = b".byte 1, 2, 3, 4\n";
    let input = source_dir.join("input.s");
    let include_path = source_dir.join("input.inc");
    fs::write(&input, assembly)?;
    fs::write(&include_path, include)?;

    let reference = root.join("reference.o");
    let (root_tree, source_tree) =
        prepare_assembler_trees(&source_dir, &input, include_path, &reference)?;
    let present = BlobRef {
        id: ContentId::of(include),
        size: u64::try_from(include.len())?,
    };
    let missing = BlobRef {
        id: ContentId::of(assembly),
        size: u64::try_from(assembly.len())?,
    };
    let worker_only = seed_worker_only_inputs(
        root,
        &root_tree,
        &source_tree,
        (present, include),
        (missing, assembly),
        peer_source,
        &input,
    )?;
    let peer_root = root.join("peer");
    let mut spec = assembler_fixture_spec(&root_tree, &source_tree)?;
    let inputs = [root_tree, source_tree];
    let policy = NativeBuildPolicy {
        mode: ActionMode::Reuse,
        timeout: Duration::from_secs(60),
        renewal_interval: Duration::from_secs(1),
        max_result_bytes: 16 * 1024 * 1024,
        delivery_umask: None,
        relocate_split_dwarf: false,
        gcov_delivery: None,
        planned_dep_info: None,
    };
    let delivered = root.join("delivered.o");
    let destinations = BTreeMap::from([("object".into(), delivered.clone())]);

    let mut action_keys = Vec::new();
    let object = BlobRef {
        id: ContentId::of(&fs::read(&reference)?),
        size: fs::metadata(&reference)?.len(),
    };
    let verification = WorkerOnlyVerification {
        root,
        worker_only: &worker_only,
        missing,
        object,
        peer_source,
        input: &input,
        source_tree: inputs[1].id(),
    };
    for pass in 0..3 {
        if pass == 1 {
            spec.command.arguments.insert(0, b"--64".to_vec());
        }
        if pass > 0 {
            fs::remove_file(&delivered)?;
        }
        let action = spec.action_request()?.action_fingerprint()?.key()?;
        if pass < 2 {
            action_keys.push(action);
        }
        let fleet = Fleet::start(root, BTreeMap::new())?;
        let peer = if pass == 0 && peer_source {
            Some(fleet.start_peer(&peer_root)?)
        } else {
            None
        };
        let client = NativeCacheClient::new(
            &fleet.cache_url,
            sccache::dist::cluster::PeerTransport::new(std::sync::Arc::clone(&fleet.peer)),
            Duration::from_secs(10),
            1024 * 1024,
        )?;
        let result = client.run_action(&spec, &inputs, &destinations, &policy)?;
        assert_eq!(
            result.source,
            if pass == 2 {
                NativeBuildSource::Hit
            } else {
                NativeBuildSource::Worker(fleet.worker_id)
            },
        );
        assert!(result.output.status.success());
        assert_eq!(fs::read(&delivered)?, fs::read(&reference)?);
        drop(peer);
        fleet.finish()?;
        verify_worker_only_restart(&verification, pass, action, &action_keys)?;
    }
    Ok(())
}

/// A test-owned in-process service, not a separately launched managed
/// sccache daemon. It listens exclusively on a temporary Unix socket.
fn trace_config(
    root: &Path,
    endpoint: &str,
    instance: &str,
) -> sccache::latency_trace::TraceConfig {
    sccache::latency_trace::TraceConfig {
        endpoint: endpoint.into(),
        instance: instance.into(),
        spool_directory: root.join(format!("trace-spool-{instance}")),
        max_spool_bytes: 8 * 1024 * 1024,
    }
}

struct TraceCollector {
    endpoint: String,
    receiver: std::sync::mpsc::Receiver<Vec<opentelemetry_proto::tonic::trace::v1::Span>>,
    stop: Option<tokio::sync::oneshot::Sender<()>>,
    thread: Option<thread::JoinHandle<()>>,
}

impl TraceCollector {
    fn start() -> Result<Self> {
        use axum::{Router, body::Bytes, routing::post};
        use opentelemetry_proto::tonic::collector::trace::v1::ExportTraceServiceRequest;
        use prost::Message as _;
        let listener = TcpListener::bind("127.0.0.1:0")?;
        listener.set_nonblocking(true)?;
        let endpoint = format!("http://{}/v1/traces", listener.local_addr()?);
        let (sender, receiver) = std::sync::mpsc::channel();
        let (stop, shutdown) = tokio::sync::oneshot::channel();
        let router = Router::new().route(
            "/v1/traces",
            post(move |body: Bytes| {
                let sender = sender.clone();
                async move {
                    let Ok(request) = ExportTraceServiceRequest::decode(body) else {
                        return http::StatusCode::BAD_REQUEST;
                    };
                    let mut spans = Vec::new();
                    for resource in request.resource_spans {
                        let revision = resource.resource.as_ref().and_then(|resource| {
                            resource.attributes.iter().find(|attr| attr.key == "service.version")
                        }).and_then(|attr| attr.value.as_ref()).and_then(|value| {
                            match &value.value {
                                Some(opentelemetry_proto::tonic::common::v1::any_value::Value::StringValue(value)) => Some(value.as_str()),
                                _ => None,
                            }
                        });
                        if revision != Some(sccache::BUILD_REVISION) {
                            return http::StatusCode::BAD_REQUEST;
                        }
                        spans.extend(resource.scope_spans.into_iter().flat_map(|scope| scope.spans));
                    }
                    // A complete compilation submission is exported together.
                    // Do not expose its root while its child spans are still
                    // in the same HTTP request.
                    if sender.send(spans).is_err() {
                        return http::StatusCode::SERVICE_UNAVAILABLE;
                    }
                    http::StatusCode::OK
                }
            }),
        );
        let worker = thread::spawn(move || {
            tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .expect("trace runtime")
                .block_on(async {
                    let listener =
                        tokio::net::TcpListener::from_std(listener).expect("trace listener");
                    axum::serve(listener, router)
                        .with_graceful_shutdown(async {
                            let _ = shutdown.await;
                        })
                        .await
                        .expect("trace HTTP server");
                });
        });
        Ok(Self {
            endpoint,
            receiver,
            stop: Some(stop),
            thread: Some(worker),
        })
    }

    fn collect(
        &self,
        ready: impl Fn(&[opentelemetry_proto::tonic::trace::v1::Span]) -> bool,
    ) -> Result<Vec<opentelemetry_proto::tonic::trace::v1::Span>> {
        let start = Instant::now();
        let mut spans = Vec::new();
        while !ready(&spans) {
            spans.extend(
                self.receiver
                    .recv_timeout(Duration::from_secs(20).saturating_sub(start.elapsed()))
                    .with_context(|| {
                        format!(
                            "trace collection timed out: {:?}",
                            spans.iter().filter(|span| span.name == "compile" || span.name == "native_stage")
                                .map(|span| (
                                    &span.name,
                                    trace_attribute(span, "sccache.action_key"),
                                    trace_attribute(span, "sccache.outcome"),
                                    trace_attribute(span, "sccache.output"),
                                )).collect::<Vec<_>>()
                        )
                    })?,
            );
        }
        Ok(spans)
    }
}

impl Drop for TraceCollector {
    fn drop(&mut self) {
        if let Some(stop) = self.stop.take() {
            let _ = stop.send(());
        }
        if let Some(worker) = self.thread.take() {
            let _ = worker.join();
        }
    }
}

struct LocalService {
    socket: PathBuf,
    caller_config: PathBuf,
    cached_config: PathBuf,
    process: Option<Process>,
    _storage: seed::FixtureStorage,
}

impl LocalService {
    fn start(root: &Path, fleet: &Fleet) -> Result<Self> {
        Self::start_configured(
            root,
            fleet,
            None,
            CompilerAliases::default(),
            None,
            ConnectionLimits::default(),
        )
    }

    fn start_configured(
        root: &Path,
        fleet: &Fleet,
        traces: Option<sccache::latency_trace::TraceConfig>,
        compiler_aliases: CompilerAliases,
        provenance: Option<PathBuf>,
        connection_limits: ConnectionLimits,
    ) -> Result<Self> {
        Self::start_with_origin(
            root,
            fleet,
            traces,
            compiler_aliases,
            provenance,
            connection_limits,
            |_| {},
        )
    }

    fn start_with_origin(
        root: &Path,
        fleet: &Fleet,
        traces: Option<sccache::latency_trace::TraceConfig>,
        compiler_aliases: CompilerAliases,
        provenance: Option<PathBuf>,
        connection_limits: ConnectionLimits,
        configure_origin: impl FnOnce(&mut sccache::config::node::NodeConfig),
    ) -> Result<Self> {
        let _ = env_logger::builder()
            .is_test(true)
            .filter_level(log::LevelFilter::Warn)
            .filter_module("sccache::compiler::native", log::LevelFilter::Debug)
            .filter_module("sccache::compiler::c", log::LevelFilter::Debug)
            .try_init();
        let socket = root.join("client.sock");
        let caller_config = root.join("caller.toml");
        let cached_config = root.join("caller-cached.toml");
        let profile = traces.is_some();
        let mut config = FileConfig {
            traces,
            compiler_aliases,
            connection_limits,
            ..Default::default()
        };
        let mut caller = String::from("client_side_mode = true\n[dist]\n");
        if fleet.storage.is_some() {
            use std::fmt::Write as _;
            let catalog = seed::copy_catalog(root)?;
            writeln!(
                caller,
                "native_installation_catalogs = [{}]",
                serde_json::to_string(&catalog)?,
            )?;
            config.dist.native_installation_catalogs.push(catalog);
        }
        if let Some(directory) = &provenance {
            use std::fmt::Write as _;
            writeln!(
                caller,
                "native_provenance_directory = {}",
                serde_json::to_string(directory)?,
            )?;
        }
        fs::write(&caller_config, caller)?;
        config.dist.native_provenance_directory = provenance;
        config.dist.scheduler_url = Some(HTTPUrl::from_url(fleet.scheduler_url.clone()));
        config.dist.native = Some(NativeClientConfig {
            endpoint: HTTPUrl::from_url(fleet.cache_url.clone()),
            platform_contract: PLATFORM.into(),
            request_timeout_secs: 60,
            build_timeout_secs: fleet.execution_timeout_secs * 3 / 2,
            renewal_interval_secs: 1,
            scheduler_recovery_state: Some(root.join("scheduler-state")),
            max_metadata_bytes: 64 * 1024 * 1024,
            max_result_bytes: 64 * 1024 * 1024,
        });

        let listener = TcpListener::bind("127.0.0.1:0")?;
        let mut cluster = fleet.cluster.clone();
        cluster.directory = cluster.directory.with_file_name("origin-identity");
        let mut storage = seed::fixture_storage()?;
        let mut node = seed::zero_core_node(
            config,
            socket.clone(),
            cluster,
            WORKER_TOKEN,
            listener.local_addr()?,
            &mut storage,
            space(),
        )?;
        configure_origin(&mut node);
        let process = Process::start(
            root,
            "node",
            &node,
            std::slice::from_ref(&listener),
            profile,
        )?;
        drop(listener);
        let mut service = Self {
            socket,
            caller_config,
            cached_config,
            process: Some(process),
            _storage: storage,
        };
        wait_for(|| {
            service
                .process
                .as_mut()
                .context("origin process")?
                .check()?;
            Ok(
                (std::os::unix::net::UnixStream::connect(&service.socket).is_ok()
                    && fleet.status().is_ok_and(|status| status.num_servers >= 2))
                .then_some(()),
            )
        })?;
        Ok(service)
    }

    fn command(&self, executable: impl AsRef<std::ffi::OsStr>) -> Command {
        let mut command = Command::new(executable);
        command
            .env_clear()
            .env("PATH", "/usr/bin:/bin")
            .env("SCCACHE_SERVER_UDS", &self.socket)
            .env("SCCACHE_CONF", &self.caller_config)
            .env("SCCACHE_CACHED_CONF", &self.cached_config)
            .env("SCCACHE_NO_AUTO_START_SERVER", "1")
            .env(
                "SCCACHE_LOG",
                "sccache=debug,native_command_arguments=trace",
            );
        // Keep the explicitly isolated test environment, but let an
        // instrumented client (including one launched through bwrap) write
        // coverage into this test's profile bundle.
        if let Some(profile) = std::env::var_os("LLVM_PROFILE_FILE") {
            command.env("LLVM_PROFILE_FILE", profile);
        }
        command
    }

    fn stats(&self) -> Result<sccache::server::ServerStats> {
        let output = self
            .command(executable::sccache())
            .args(["--show-stats", "--stats-format=json"])
            .output()?;
        ensure!(
            output.status.success(),
            "test stats request failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        let info: sccache::server::ServerInfo = serde_json::from_slice(&output.stdout)?;
        eprintln!("Native integration stats: {:?}", info.stats);
        Ok(info.stats)
    }

    fn join(&mut self) -> Result<()> {
        if let Some(mut process) = self.process.take() {
            let status = wait_for(|| Ok(process.child.try_wait()?))?;
            ensure!(status.success(), "origin node exited {status}");
        }
        Ok(())
    }

    fn stop(&mut self) -> Result<()> {
        if self.process.is_some() {
            let output = self
                .command(executable::sccache())
                .arg("--stop-server")
                .output()?;
            ensure!(
                output.status.success(),
                "test stop failed: {}",
                String::from_utf8_lossy(&output.stderr)
            );
            self.join()?;
        }
        Ok(())
    }
}

impl Drop for LocalService {
    fn drop(&mut self) {
        let _ = self.stop();
    }
}

#[test]
fn service_directories_are_read_from_validated_configuration() -> Result<()> {
    use sccache::config::node::{NodeConfig, Submission};

    let temporary = tempfile::tempdir()?;
    let root = temporary.path();
    let cluster_directory = root.join("scheduler identity");
    let (_, mut worker_cluster, _) = fixture_cluster_identity(root, &cluster_directory)?;
    worker_cluster.directory = root.join("worker identity");
    let scheduler_address = "127.0.0.1:10600".parse()?;
    let cache_address = "127.0.0.1:10602".parse()?;
    let scheduler = fixture_scheduler_config(
        root,
        None,
        cluster_directory.clone(),
        scheduler_address,
        fixture_native_cache_config(cache_address, &root.join("scheduler-index")),
    );
    let worker = native_worker_config(
        root,
        worker_cluster.clone(),
        "127.0.0.1:10501".parse()?,
        format!("https://{scheduler_address}/").parse()?,
        format!("https://{cache_address}/").parse()?,
        PLATFORM,
        sccache::build_runtime::PackageTransferCost::default(),
    );
    let mut client = FileConfig::default();
    client.dist.native = Some(NativeClientConfig {
        endpoint: worker.native_worker.cache_url.clone(),
        platform_contract: PLATFORM.into(),
        request_timeout_secs: 30,
        build_timeout_secs: 30,
        renewal_interval_secs: 1,
        scheduler_recovery_state: None,
        max_metadata_bytes: 1024 * 1024,
        max_result_bytes: 1024 * 1024,
    });
    let worker_toml = toml::to_string(&worker)?;
    let node = NodeConfig::compose(
        Submission {
            socket: root.join("client.sock"),
            config: client,
        },
        worker,
        None,
    )?;
    for (role, filename, config, expected) in [
        (
            "scheduler",
            "scheduler.toml",
            toml::to_string(&scheduler)?,
            &cluster_directory,
        ),
        (
            "worker",
            "worker.toml",
            worker_toml,
            &worker_cluster.directory,
        ),
        (
            "node",
            "node.json",
            serde_json::to_string(&node)?,
            &worker_cluster.directory,
        ),
    ] {
        let path = root.join(filename);
        fs::write(&path, config)?;
        let output = peer_command()
            .args(["enrollment-directory", "--role", role, "--config"])
            .arg(&path)
            .output()?;
        ensure!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert_eq!(
            String::from_utf8(output.stdout)?.trim_end(),
            expected.to_str().context("fixture path")?
        );
    }
    let output = peer_command()
        .args(["scheduler-catalog-directory", "--config"])
        .arg(root.join("scheduler.toml"))
        .output()?;
    ensure!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(
        String::from_utf8(output.stdout)?.trim_end(),
        scheduler
            .native_cache
            .index_directory
            .to_str()
            .context("fixture path")?
    );
    Ok(())
}

#[test]
fn unified_peer_cli_has_matching_identity_and_commands() -> Result<()> {
    let client = Command::new(executable::sccache())
        .arg("--version")
        .output()?;
    let peer = peer_command().arg("--version").output()?;
    assert!(client.status.success());
    assert!(peer.status.success());
    assert_eq!(client.stdout, peer.stdout);
    assert!(
        String::from_utf8(client.stdout)?
            .trim()
            .ends_with(sccache::BUILD_VERSION)
    );

    let capabilities = Command::new(executable::sccache())
        .arg("--capabilities")
        .output()?;
    assert!(capabilities.status.success());
    assert!(
        String::from_utf8(capabilities.stdout)?
            .lines()
            .any(|line| line == "peer")
    );

    let help = peer_command().arg("--help").output()?;
    assert!(help.status.success());
    let help = String::from_utf8(help.stdout)?;
    for command in ["server", "scheduler", "cluster-status", "native-sync-rust"] {
        assert!(help.contains(command), "missing peer command: {command}");
    }
    assert!(
        !peer_command()
            .arg("--invalid-peer-option")
            .output()?
            .status
            .success()
    );
    Ok(())
}

#[test]
#[ignore = "requires Linux Bubblewrap, GCC and ldd"]
fn request_traces_follow_real_worker_and_cache_hit() -> Result<()> {
    let temp = tempfile::Builder::new()
        .prefix("native-trace-")
        .tempdir_in("/tmp")?;
    let root = temp.path();
    let collector = TraceCollector::start()?;
    let fleet = Fleet::start_with_trace(
        root,
        BTreeMap::new(),
        sccache::build_runtime::PackageTransferCost::default(),
        Some(&collector.endpoint),
        120,
    )?;
    let mut service = LocalService::start_configured(
        root,
        &fleet,
        Some(trace_config(root, &collector.endpoint, "client")),
        CompilerAliases::default(),
        None,
        ConnectionLimits::default(),
    )?;
    fs::write(root.join("probe.c"), "int trace_probe(void) { return 42; }")?;
    for _ in 0..2 {
        let output = service
            .command(executable::sccache())
            .args(["/usr/bin/gcc", "-O2", "-c", "probe.c", "-o", "probe.o"])
            .current_dir(root)
            .output()?;
        ensure!(
            output.status.success(),
            "compile failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        fs::remove_file(root.join("probe.o"))?;
    }
    let spans = collector.collect(complete_trace_pair)?;
    let worker_name = fixture_worker_name(root)?;
    verify_trace_pair(&spans, &worker_name, fleet.worker_id)?;
    assert_eq!(
        service.stats()?.dist_compiles,
        std::collections::HashMap::from([(worker_name, 1)])
    );
    for (source, marker) in [
        (
            "#error trace_preprocessing_failed",
            "trace_preprocessing_failed",
        ),
        (
            "int broken(void) { return trace_missing_identifier; }",
            "trace_missing_identifier",
        ),
    ] {
        fs::write(root.join("bad.c"), source)?;
        let output = service
            .command(executable::sccache())
            .args(["/usr/bin/gcc", "-c", "bad.c", "-o", "bad.o"])
            .current_dir(root)
            .output()?;
        assert!(!output.status.success());
        assert!(String::from_utf8_lossy(&output.stderr).contains(marker));
        let code = output
            .status
            .code()
            .context("missing GCC exit status")?
            .to_string();
        let matches_failure = |span: &opentelemetry_proto::tonic::trace::v1::Span| {
            use opentelemetry_proto::tonic::common::v1::any_value::Value;
            let has = |key: &str, check: &dyn Fn(&str) -> bool| {
                span.attributes.iter().any(|attr| {
                    attr.key == key
                        && matches!(attr.value.as_ref().and_then(|v| v.value.as_ref()),
                            Some(Value::StringValue(value)) if check(value))
                })
            };
            span.name == "compile"
                && span.parent_span_id.is_empty()
                && has("sccache.outcome", &|value| value == "failed")
                && has("sccache.exit_code", &|value| value == code)
                && has("sccache.diagnostic", &|value| value.contains(marker))
        };
        collector.collect(|spans| spans.iter().any(matches_failure))?;
    }
    trace_rust_single_execution_pair(root, &service, &collector)?;
    service.stop()?;
    fleet.finish()?;
    Ok(())
}

/// The complete client trace is emitted with its key evidence after the
/// preparation intervals. Assert the actual compiler launch count rather than
/// trusting a memo hit counter or an unchanged result key.
fn is_c_preprocessing_launch(span: &opentelemetry_proto::tonic::trace::v1::Span) -> bool {
    matches!(
        span.name.as_str(),
        "c_preprocessor" | "c_preprocessor_tokenless" | "c_preprocessor_projected"
    )
}

fn shared_source_proof_roots<'a>(
    spans: &'a [opentelemetry_proto::tonic::trace::v1::Span],
    keys: &[&str],
) -> Vec<(&'a opentelemetry_proto::tonic::trace::v1::Span, String)> {
    spans
        .iter()
        .filter(|root| root.name == "compile" && root.parent_span_id.is_empty())
        .filter_map(|root| {
            let key = spans
                .iter()
                .filter(|span| {
                    span.trace_id == root.trace_id
                        && span.name == "native_stage"
                        && trace_attribute(span, "sccache.stage").as_deref() == Some("compile")
                })
                .find_map(|span| {
                    trace_attribute(span, "sccache.action_key")
                        .filter(|key| keys.contains(&key.as_str()))
                })?;
            // Complete client evidence is appended after the preparation
            // intervals and stage reports; do not assert on a partial batch.
            spans
                .iter()
                .any(|span| {
                    span.trace_id == root.trace_id
                        && trace_attribute(span, "sccache.key.kind").as_deref()
                            == Some("c-input-details-v4")
                })
                .then_some((root, key))
        })
        .collect()
}

fn shared_source_proof_traces(
    spans: &[opentelemetry_proto::tonic::trace::v1::Span],
    keys: &[&str],
) {
    assert_eq!(keys.len(), 2);
    let mut roots = shared_source_proof_roots(spans, keys);
    roots.sort_by_key(|(root, _)| root.start_time_unix_nano);
    assert_eq!(roots.len(), 4);
    for (index, (root, key)) in roots.into_iter().enumerate() {
        assert_eq!(key, keys[index / 2]);
        assert!(trace_attribute(root, "sccache.omitted_intervals").is_none());
        let launch_names = spans
            .iter()
            .filter(|span| span.trace_id == root.trace_id && is_c_preprocessing_launch(span))
            .map(|span| span.name.as_str())
            .collect::<Vec<_>>();
        assert!(
            !launch_names.contains(&"c_preprocessor_projected"),
            "source projection must not launch another frontend"
        );
        let launches = launch_names.len();
        let outcome = trace_attribute(root, "sccache.outcome");
        eprintln!(
            "Shared credential proof trace {index}: {key} {outcome:?}, launches {launch_names:?}"
        );
        if index % 2 == 0 {
            assert!(matches!(outcome.as_deref(), Some("worker" | "hit")));
            assert!(
                launches > 0,
                "first compile in credential scope skipped qualification"
            );
        } else {
            assert_eq!(outcome.as_deref(), Some("hit"));
            assert_eq!(
                launches, 0,
                "scope-local proof did not survive executor {index}: {launch_names:?}"
            );
        }
    }
}

fn c_preparation_trace(collector: &TraceCollector) -> Result<(String, usize, u64)> {
    let spans = collector.collect(|spans| {
        spans.iter().any(|root| {
            root.name == "compile"
                && root.parent_span_id.is_empty()
                && spans.iter().any(|span| {
                    span.trace_id == root.trace_id
                        && trace_attribute(span, "sccache.key.kind").as_deref()
                            == Some("c-input-details-v4")
                })
        })
    })?;
    let root = spans
        .iter()
        .find(|root| {
            root.name == "compile"
                && root.parent_span_id.is_empty()
                && spans.iter().any(|span| {
                    span.trace_id == root.trace_id
                        && trace_attribute(span, "sccache.key.kind").as_deref()
                            == Some("c-input-details-v4")
                })
        })
        .context("missing client compilation trace")?;
    assert!(
        trace_attribute(root, "sccache.omitted_intervals").is_none(),
        "truncated compilation trace"
    );
    let launches = spans
        .iter()
        .filter(|span| span.trace_id == root.trace_id && is_c_preprocessing_launch(span))
        .count();
    let preparation = spans
        .iter()
        .filter(|span| span.trace_id == root.trace_id && span.name == "hash_inputs")
        .map(|span| {
            span.end_time_unix_nano
                .saturating_sub(span.start_time_unix_nano)
        })
        .sum();
    let mut intervals = BTreeMap::<&str, u64>::new();
    for span in spans.iter().filter(|span| {
        span.trace_id == root.trace_id
            && trace_attribute(span, "sccache.span_kind").as_deref() == Some("interval")
    }) {
        *intervals.entry(span.name.as_str()).or_default() += span
            .end_time_unix_nano
            .saturating_sub(span.start_time_unix_nano);
    }
    eprintln!("C preparation intervals (ns): {intervals:?}");
    Ok((
        trace_attribute(root, "sccache.outcome").context("missing compile outcome")?,
        launches,
        preparation,
    ))
}

// /proc stat reports process and waited-child user/system CPU in clock ticks.
// Split after comm, which may contain spaces and parentheses.
fn process_cpu_ticks(pid: u32, children_only: bool) -> Result<u64> {
    let stat = fs::read_to_string(format!("/proc/{pid}/stat"))?;
    let (_, fields) = stat.rsplit_once(')').context("invalid process stat")?;
    let values = fields
        .split_whitespace()
        .skip(if children_only { 13 } else { 11 })
        .take(if children_only { 2 } else { 4 })
        .map(str::parse::<u64>)
        .collect::<std::result::Result<Vec<_>, _>>()?;
    assert_eq!(
        values.len(),
        if children_only { 2 } else { 4 },
        "incomplete process stat"
    );
    Ok(values.into_iter().sum())
}

#[test]
#[ignore = "requires Linux Bubblewrap, GCC, Clang and native distributed test fleet"]
fn native_c_preprocessing_memo_avoids_redundant_frontends() -> Result<()> {
    let temp = tempfile::Builder::new()
        .prefix("native-c-source-proof-")
        .tempdir_in("/tmp")?;
    let root = temp.path();
    let collector = TraceCollector::start()?;
    let fleet = Fleet::start_with_trace(
        root,
        BTreeMap::new(),
        sccache::build_runtime::PackageTransferCost::default(),
        Some(&collector.endpoint),
        1200,
    )?;
    let mut service = LocalService::start_configured(
        root,
        &fleet,
        Some(trace_config(root, &collector.endpoint, "client")),
        CompilerAliases::default(),
        None,
        ConnectionLimits::default(),
    )?;
    let direct = root.join("direct.toml");
    fs::write(&direct, "client_side_mode = false\n")?;
    // The projected namespace must not use the sandbox's private /tmp as
    // the source root. Keep output directory mutations separate from header
    // search directories, which are legitimate witness dependencies.
    let sources = tempfile::Builder::new()
        .prefix(".native-c-proof-sources-")
        .tempdir_in(std::env::current_dir()?)?;
    let fixtures = c_source_proof_fixtures(sources.path())?;
    std::thread::sleep(Duration::from_secs(4));
    for fixture in fixtures {
        fixture.verify(&service, &direct, &collector)?;
    }
    service.stop()?;
    fleet.finish()?;
    Ok(())
}

struct CSourceProofFixture {
    name: &'static str,
    cwd: PathBuf,
    source: String,
    caller_owned: bool,
}

type CSourceProofRun = (
    Vec<(String, String)>,
    (String, usize, u64),
    Vec<u8>,
    Vec<u8>,
    Vec<String>,
    (Duration, u64, u64),
);

fn c_source_proof_fixtures(sources: &Path) -> Result<Vec<CSourceProofFixture>> {
    let mut fixtures = Vec::new();
    for (name, extension, caller_owned) in [
        ("gcc", "c", false),
        ("g++", "cc", false),
        ("clang", "c", false),
        ("clang++", "cc", false),
        ("gcc", "c", true),
    ] {
        let cwd = sources.join(if caller_owned { "gcc-caller" } else { name });
        for directory in ["first", "second", "out"] {
            fs::create_dir_all(cwd.join(directory))?;
        }
        let source = format!("probe.{extension}");
        let ordinary = b"#include <value.h>\n#warning source-proof-diagnostic\nint value(void) { return VALUE; }\n";
        let mut contents = ordinary.to_vec();
        if caller_owned {
            contents.extend_from_slice(b"#ifdef PROOF_OPTION\nint proof_option(void) { return PROOF_OPTION; }\n#endif\n#ifdef PROOF_CLOCK\nconst char proof_clock[] = __DATE__ \" \" __TIME__;\n#endif\n");
            fs::create_dir(cwd.join("environment"))?;
            fs::write(
                cwd.join("environment/proof-env.h"),
                b"int proof_env(void) { return 73; }\n",
            )?;
        }
        fs::write(cwd.join(&source), contents)?;
        fs::write(
            cwd.join("second/value.h"),
            if caller_owned {
                b"#define VALUE 37\n"
            } else {
                b"#define VALUE 17\n"
            },
        )?;
        fs::write(cwd.join("out/probe.d"), b"stale depfile")?;
        fixtures.push(CSourceProofFixture {
            name,
            cwd,
            source,
            caller_owned,
        });
    }
    Ok(fixtures)
}

impl CSourceProofFixture {
    fn command(
        &self,
        service: &LocalService,
        direct: &Path,
        extra: &[&str],
        epoch: &str,
        cpath: Option<&Path>,
    ) -> Command {
        let mut command = service.command(executable::sccache());
        command
            .arg(Path::new("/usr/bin").join(self.name))
            .args([
                "-O2",
                "-g",
                "-MD",
                "-MF",
                "out/probe.d",
                "-Ifirst",
                "-Isecond",
                "-c",
                &self.source,
                "-o",
                "out/probe.o",
            ])
            .env(
                "SCCACHE_CONF",
                if self.caller_owned {
                    &service.caller_config
                } else {
                    direct
                },
            )
            .args(extra)
            .env("SOURCE_DATE_EPOCH", epoch)
            .env("SCCACHE_LOG", "sccache::native_action=info")
            .current_dir(&self.cwd);
        if let Some(path) = cpath {
            command.env("CPATH", path);
        }
        command
    }

    fn run(
        &self,
        service: &LocalService,
        direct: &Path,
        collector: &TraceCollector,
        extra: &[&str],
        epoch: &str,
        cpath: Option<&Path>,
    ) -> Result<CSourceProofRun> {
        let pid = service
            .process
            .as_ref()
            .context("missing local daemon")?
            .child
            .id();
        let cpu_before = process_cpu_ticks(pid, false)?;
        let caller_before = process_cpu_ticks(std::process::id(), true)?;
        let started = Instant::now();
        let output = self
            .command(service, direct, extra, epoch, cpath)
            .output()?;
        let elapsed = started.elapsed();
        let cpu_ticks = process_cpu_ticks(pid, false)?.saturating_sub(cpu_before);
        let caller_ticks =
            process_cpu_ticks(std::process::id(), true)?.saturating_sub(caller_before);
        let reports = action_reports(&output)?;
        let trace = c_preparation_trace(collector)?;
        let outcome = if reports.iter().any(|(_, origin)| origin == "worker") {
            "worker"
        } else {
            "hit"
        };
        assert_eq!(trace.0, outcome);
        eprintln!(
            "{} (caller_owned={}): action reports {reports:?}",
            self.name, self.caller_owned
        );
        let diagnostics = String::from_utf8_lossy(&output.stderr)
            .lines()
            .filter(|line| !line.contains("native_action "))
            .map(str::to_owned)
            .collect::<Vec<_>>();
        Ok((
            reports,
            trace,
            fs::read(self.cwd.join("out/probe.o"))?,
            fs::read(self.cwd.join("out/probe.d"))?,
            diagnostics,
            (elapsed, cpu_ticks, caller_ticks),
        ))
    }

    fn verify(
        &self,
        service: &LocalService,
        direct: &Path,
        collector: &TraceCollector,
    ) -> Result<()> {
        let Self {
            name,
            cwd,
            source,
            caller_owned,
        } = self;
        let caller_owned = *caller_owned;
        let run_with = |extra: &[&str], epoch: &str, cpath: Option<&Path>| {
            // Native CPU selection is an ordinary input to warm reuse.
            let mut flags = Vec::new();
            if cfg!(target_arch = "x86_64") && !caller_owned && matches!(*name, "gcc" | "clang") {
                flags.push("-march=native");
            }
            flags.extend_from_slice(extra);
            self.run(service, direct, collector, &flags, epoch, cpath)
        };
        let run = || run_with(&[], "1700000000", None);
        let (cold, cold_trace, object, dependencies, diagnostics, _) = run()?;
        assert_eq!(cold.last().context("missing cold action")?.1, "worker");
        assert_eq!(
            cold_trace.1, 1,
            "{name}: cold ordinary C action must preprocess exactly once"
        );
        // Force actual dependency replay rather than accept an old depfile.
        fs::write(cwd.join("out/probe.d"), b"not the compiler's dependencies")?;
        let (
            warm,
            warm_trace,
            replayed_object,
            replayed_dependencies,
            replayed_diagnostics,
            warm_cost,
        ) = run()?;
        assert_c_source_proof_hits(&cold, &warm);
        assert_eq!(
            warm_trace.1, 0,
            "{name}: warm compiler executed preprocessing"
        );
        assert_eq!(replayed_object, object);
        assert_eq!(replayed_dependencies, dependencies);
        assert_eq!(replayed_diagnostics, diagnostics);
        eprintln!(
            "{name} (caller_owned={caller_owned}): cold preprocessing launches {}, preparation {} ns; warm launches {}, preparation {} ns",
            cold_trace.1, cold_trace.2, warm_trace.1, warm_trace.2
        );
        if caller_owned {
            verify_caller_owned_proof_variants(
                self, service, direct, collector, &cold, &object, &run_with,
            )?;
        }
        // Invalidate only the physical proof, without changing compilation
        // semantics. Compare two actual result hits, rather than a worker
        // execution against a hit.
        let source_path = cwd.join(source);
        fs::write(&source_path, fs::read(&source_path)?)?;
        let (
            rechecked,
            rechecked_trace,
            rechecked_object,
            rechecked_dependencies,
            rechecked_diagnostics,
            rechecked_cost,
        ) = run()?;
        assert_c_source_proof_hits(&cold, &rechecked);
        assert!(
            rechecked_trace.1 > 0,
            "{name}: rewritten input did not invalidate proof"
        );
        assert_eq!(rechecked_object, object);
        assert_eq!(rechecked_dependencies, dependencies);
        assert_eq!(rechecked_diagnostics, diagnostics);
        eprintln!(
            "{name} (caller_owned={caller_owned}): hit with proof: {} ns preparation, {:?} wall, {} daemon+child CPU ticks, {} caller+child CPU ticks; hit after proof invalidation: {} ns preparation, {:?} wall, {} daemon+child CPU ticks, {} caller+child CPU ticks",
            warm_trace.2,
            warm_cost.0,
            warm_cost.1,
            warm_cost.2,
            rechecked_trace.2,
            rechecked_cost.0,
            rechecked_cost.1,
            rechecked_cost.2,
        );
        // An earlier missing header was part of the proof even though it
        // was not a content input. Inserting it must invalidate the result.
        fs::write(
            cwd.join("first/value.h"),
            if caller_owned {
                b"#define VALUE 191\n".as_slice()
            } else {
                b"#define VALUE 91\n".as_slice()
            },
        )?;
        let (shadowed, trace, shadowed_object, shadowed_dependencies, _, _) = run()?;
        let shadowed_final = shadowed.last().context("missing shadowed action")?;
        assert_eq!(shadowed_final.1, "worker");
        assert_ne!(
            shadowed_final.0,
            cold.last().context("missing cold action")?.0
        );
        assert!(trace.1 > 0, "{name}: missing header lookup not invalidated");
        assert_ne!(shadowed_object, object);
        assert_ne!(shadowed_dependencies, dependencies);
        Ok(())
    }
}

fn verify_caller_owned_proof_variants(
    fixture: &CSourceProofFixture,
    service: &LocalService,
    direct: &Path,
    collector: &TraceCollector,
    cold: &[(String, String)],
    object: &[u8],
    run_with: &impl Fn(&[&str], &str, Option<&Path>) -> Result<CSourceProofRun>,
) -> Result<()> {
    let cwd = &fixture.cwd;
    let command = |extra: &[&str], epoch: &str, cpath: Option<&Path>| {
        fixture.command(service, direct, extra, epoch, cpath)
    };
    // Different options and observed search environments establish independent
    // proofs, each reusable on the next hit. Clock changes reuse the same proof.
    for (extra, epoch, cpath) in [
        (&["-Wp,-DPROOF_OPTION=53"][..], "1700000000", None),
        (
            &["-include", "proof-env.h"][..],
            "1700000000",
            Some(cwd.join("environment")),
        ),
        (&["-DPROOF_CLOCK"][..], "1700000000", None),
    ] {
        let (changed, trace, changed_object, changed_dep, changed_diagnostics, _) =
            run_with(extra, epoch, cpath.as_deref())?;
        assert_ne!(
            changed.last().context("missing changed action")?.0,
            cold.last().context("missing cold action")?.0,
        );
        assert!(trace.1 > 0, "changed compiler query skipped preprocessing");
        assert_ne!(changed_object, object);
        fs::write(cwd.join("out/probe.d"), b"not the compiler's dependencies")?;
        let (repeat, trace, repeat_object, repeat_dep, repeat_diagnostics, _) =
            run_with(extra, epoch, cpath.as_deref())?;
        assert_c_source_proof_hits(&changed, &repeat);
        assert_eq!(trace.1, 0, "unchanged variant was not reused");
        assert_eq!(repeat_object, changed_object);
        assert_eq!(repeat_dep, changed_dep);
        assert_eq!(repeat_diagnostics, changed_diagnostics);
        if extra == ["-DPROOF_CLOCK"] {
            let (repeat, trace, bytes, _, _, _) = run_with(extra, "1800000000", None)?;
            assert_c_source_proof_hits(&changed, &repeat);
            assert_eq!(trace.1, 0, "clock-only change launched a frontend");
            assert_eq!(bytes, changed_object);
        }
    }
    // Normal compiler errors are retained and invalidated by changed inputs.
    let mut failure = None;
    for attempt in 0..2 {
        let output = command(&["-include", "missing-proof.h"], "1700000000", None).output()?;
        assert!(!output.status.success());
        assert!(String::from_utf8_lossy(&output.stderr).contains("missing-proof.h"));
        let traces = collector.collect(|spans| {
            spans.iter().any(|root| {
                root.name == "compile"
                    && root.parent_span_id.is_empty()
                    && trace_attribute(root, "sccache.outcome").as_deref() == Some("failed")
            })
        })?;
        let root = traces
            .iter()
            .find(|root| {
                root.name == "compile"
                    && root.parent_span_id.is_empty()
                    && trace_attribute(root, "sccache.outcome").as_deref() == Some("failed")
            })
            .context("missing failed compilation trace")?;
        assert_eq!(
            traces
                .iter()
                .any(|span| span.trace_id == root.trace_id && is_c_preprocessing_launch(span)),
            attempt == 0,
            "failed preprocessing launch count"
        );
        if let Some(previous) = failure.replace((output.status, output.stderr.clone())) {
            assert_eq!(previous, (output.status, output.stderr));
        }
    }
    fs::write(cwd.join("missing-proof.h"), b"\n")?;
    let recovered = command(&["-include", "missing-proof.h"], "1700000000", None).output()?;
    ensure!(
        recovered.status.success(),
        "newly available header was not found: {}",
        String::from_utf8_lossy(&recovered.stderr)
    );
    let reports = action_reports(&recovered)?;
    let trace = c_preparation_trace(collector)?;
    assert_eq!(trace.0, "worker");
    assert!(
        trace.1 > 0,
        "new header did not invalidate the failed observation"
    );
    assert!(reports.iter().any(|(_, origin)| origin == "worker"));
    Ok(())
}

// A successful projected action can require an exact-coordinate replay
// for diagnostics. Both stages are now reported, including the first
// completed action. Require every repeated stage to hit the same key.
fn assert_c_source_proof_hits(previous: &[(String, String)], replay: &[(String, String)]) {
    assert_eq!(replay.len(), previous.len(), "{previous:?} vs {replay:?}");
    for ((key, _), (replayed_key, origin)) in previous.iter().zip(replay) {
        assert_eq!(replayed_key, key);
        assert_eq!(origin, "hit", "{replay:?}");
    }
}

// A linked crate with an opaque proc macro and literal path used to enter
// both the discovery-environment loop and the whole-action replan loop.
// Count actual scheduler allocations as well as client trace intervals.
fn trace_rust_single_execution_pair(
    root: &Path,
    service: &LocalService,
    collector: &TraceCollector,
) -> Result<()> {
    let rustc = compiler()?;
    let source = root.join("trace-rust-source");
    let cargo_home = root.join("trace-cargo-home");
    let target = root.join("trace-rust-target");
    for directory in [&source, &cargo_home, &target] {
        fs::create_dir_all(directory)?;
    }
    fs::write(target.join("CACHEDIR.TAG"), b"")?;
    fs::write(source.join("Cargo.toml"), "[workspace]")?;
    let data = cargo_home.join("literal.txt");
    fs::write(&data, b"single execution")?;
    fs::write(
        source.join("identity.rs"),
        "extern crate proc_macro; #[proc_macro] pub fn identity(x: proc_macro::TokenStream) -> proc_macro::TokenStream { x }",
    )?;
    let command = |arguments: &[&str]| {
        let mut command = service.command(executable::sccache());
        command
            .arg(&rustc)
            .args(arguments)
            .current_dir(&source)
            .env("SCCACHE_LOG", "sccache::native_action=info")
            .env("SCCACHE_EXPERIMENTAL_CANONICAL_RUST", "1")
            .env("SCCACHE_CANONICAL_BUILD_ROOT", &source)
            .env("CARGO_HOME", &cargo_home)
            .env("CARGO_TARGET_DIR", &target);
        command
    };
    let out_dir = target.to_str().context("output directory")?;
    let mac = command(&[
        "--edition=2024",
        "--crate-name=trace_identity",
        "--crate-type=proc-macro",
        "--emit=link",
        "--out-dir",
        out_dir,
        "identity.rs",
    ])
    .output()?;
    ensure!(
        mac.status.success(),
        "trace proc macro compilation failed: {}",
        String::from_utf8_lossy(&mac.stderr)
    );
    fs::write(
        source.join("main.rs"),
        format!(
            "fn main() {{ println!(\"{{}}\", trace_identity::identity!(include_str!({:?}))); }}",
            data.to_str().context("literal source path")?
        ),
    )?;
    let extern_arg = format!("trace_identity={}/libtrace_identity.so", target.display());
    for (name, stable) in [("trace_linked", false), ("trace_stable_linked", true)] {
        trace_rust_linked_result_pair(root, &target, &extern_arg, name, stable, command)?;
        verify_rust_single_execution_traces(collector, name)?;
    }
    Ok(())
}

fn trace_rust_linked_result_pair(
    root: &Path,
    target: &Path,
    extern_arg: &str,
    crate_name: &str,
    stable: bool,
    command: impl Fn(&[&str]) -> Command,
) -> Result<()> {
    let artifact = target.join(crate_name);
    let out_dir = target.to_str().context("output directory")?;
    let mut previous = None;
    for outcome in ["worker", "hit"] {
        let before = native_worker_assignments(root)?;
        let mut invocation = command(&[
            "--edition=2024",
            "--crate-name",
            crate_name,
            "--crate-type=bin",
            "--emit=link,dep-info",
            "--out-dir",
            out_dir,
            "--extern",
            extern_arg,
            "main.rs",
        ]);
        if stable {
            invocation.env("RUSTC_BOOTSTRAP", "-1");
        }
        let result = invocation.output()?;
        ensure!(
            result.status.success(),
            "linked Rust request failed: {}",
            String::from_utf8_lossy(&result.stderr)
        );
        let reports = action_reports(&result)?;
        assert_eq!(reports.len(), 1, "{reports:?}");
        assert_eq!(reports[0].1, outcome);
        let after = native_worker_assignments(root)?;
        assert_eq!(
            after.difference(&before).count(),
            usize::from(outcome == "worker"),
            "{outcome}: redundant worker allocation"
        );
        let binary = Command::new(&artifact).output()?;
        assert!(binary.status.success());
        assert_eq!(binary.stdout, b"single execution\n");
        let bytes = fs::read(&artifact)?;
        if let Some((key, prior)) = &previous {
            assert_eq!(key, &reports[0].0);
            assert_eq!(prior, &bytes);
        }
        previous = Some((reports[0].0.clone(), bytes));
        fs::remove_file(&artifact)?;
    }
    Ok(())
}

fn verify_rust_single_execution_traces(collector: &TraceCollector, crate_name: &str) -> Result<()> {
    let linked = |span: &opentelemetry_proto::tonic::trace::v1::Span, outcome: &str| {
        span.name == "compile"
            && span.parent_span_id.is_empty()
            && trace_attribute(span, "sccache.output").as_deref() == Some(crate_name)
            && trace_attribute(span, "sccache.outcome").as_deref() == Some(outcome)
    };
    let spans = collector.collect(|spans| {
        ["worker", "hit"]
            .into_iter()
            .all(|outcome| spans.iter().any(|span| linked(span, outcome)))
    })?;
    for outcome in ["worker", "hit"] {
        let root = spans
            .iter()
            .find(|span| linked(span, outcome))
            .context("missing linked Rust trace")?;
        let count = |name| {
            spans
                .iter()
                .filter(|span| span.trace_id == root.trace_id && span.name == name)
                .map(|span| &span.span_id)
                .collect::<BTreeSet<_>>()
                .len()
        };
        assert_eq!(count("rust_discovery_compiler"), 1, "{outcome}: discovery");
        assert_eq!(
            count("rust_output_discovery"),
            0,
            "{outcome}: redundant output query"
        );
        assert_eq!(count("native_stage"), 1, "{outcome}: compiler stage");
    }
    Ok(())
}

fn complete_trace_pair(spans: &[opentelemetry_proto::tonic::trace::v1::Span]) -> bool {
    spans
        .iter()
        .filter(|span| span.name == "compile" && span.parent_span_id.is_empty())
        .count()
        >= 2
        && spans.iter().any(|span| span.name == "worker_job")
        && spans.iter().any(|span| span.name == "allocate_worker")
        && spans
            .iter()
            .filter(|span| {
                trace_attribute(span, "sccache.key.kind").as_deref() == Some("c-input-details-v4")
            })
            .count()
            >= 2
        && spans
            .iter()
            .filter(|span| span.name == "compile" && span.parent_span_id.is_empty())
            .all(|root| realized_argument_span(spans, root).is_some())
}

fn trace_attribute(
    span: &opentelemetry_proto::tonic::trace::v1::Span,
    key: &str,
) -> Option<String> {
    use opentelemetry_proto::tonic::common::v1::any_value::Value;
    span.attributes
        .iter()
        .find(|attr| attr.key == key)
        .and_then(|attr| attr.value.as_ref())
        .and_then(|value| match &value.value {
            Some(Value::StringValue(value)) => Some(value.clone()),
            _ => None,
        })
}

fn realized_argument_span<'a>(
    spans: &'a [opentelemetry_proto::tonic::trace::v1::Span],
    root: &opentelemetry_proto::tonic::trace::v1::Span,
) -> Option<&'a opentelemetry_proto::tonic::trace::v1::Span> {
    let stage = spans
        .iter()
        .find(|span| span.name == "native_stage" && span.trace_id == root.trace_id)?;
    let key = trace_attribute(stage, "sccache.action_key")?;
    spans
        .iter()
        .filter(|span| {
            span.trace_id == root.trace_id
                && trace_attribute(span, "sccache.key.kind").as_deref()
                    == Some("native-command-arguments-v1")
                && trace_attribute(span, "sccache.key.digest").as_deref() == Some(key.as_str())
        })
        .max_by_key(|span| span.end_time_unix_nano)
}

fn realized_argument_fields(
    spans: &[opentelemetry_proto::tonic::trace::v1::Span],
    root: &opentelemetry_proto::tonic::trace::v1::Span,
) -> Result<BTreeMap<String, String>> {
    let span =
        realized_argument_span(spans, root).context("missing realized argv for completed stage")?;
    let fields = serde_json::from_str::<Vec<(String, String)>>(
        &trace_attribute(span, "sccache.key.components")
            .context("missing native argv components")?,
    )?
    .into_iter()
    .collect::<BTreeMap<_, _>>();
    assert!(fields.contains_key("command/arguments"));
    assert!(fields.contains_key("option/-O"));
    assert!(fields.contains_key("argument/00000000"));
    assert!(fields.keys().any(|key| key.starts_with("token/")));
    Ok(fields)
}

fn verify_trace_pair(
    spans: &[opentelemetry_proto::tonic::trace::v1::Span],
    worker_name: &str,
    worker_id: sccache_peer_identity::PeerId,
) -> Result<()> {
    let root_for = |outcome: &str| {
        spans.iter().find(|span| {
            span.name == "compile"
                && span.parent_span_id.is_empty()
                && trace_attribute(span, "sccache.outcome").as_deref() == Some(outcome)
        })
    };
    let miss = root_for("worker").context("missing worker trace root")?;
    let hit = root_for("hit").context("missing hit trace root")?;
    assert_ne!(miss.trace_id, hit.trace_id);
    for success in [miss, hit] {
        assert!(trace_attribute(success, "sccache.diagnostic").is_none());
        assert!(trace_attribute(success, "sccache.abort_reason").is_none());
    }
    assert_eq!(
        trace_attribute(miss, "sccache.worker").as_deref(),
        Some(worker_name)
    );
    assert_eq!(
        trace_attribute(miss, "sccache.worker_id"),
        Some(worker_id.to_string())
    );
    assert!(trace_attribute(miss, "sccache.compiler.version").is_some());
    let stage = spans
        .iter()
        .find(|span| span.name == "native_stage" && span.trace_id == miss.trace_id)
        .context("missing native stage")?;
    assert_eq!(
        trace_attribute(stage, "sccache.worker").as_deref(),
        Some(worker_name)
    );
    assert_eq!(
        trace_attribute(stage, "sccache.worker_id"),
        Some(worker_id.to_string())
    );
    let action =
        trace_attribute(miss, "sccache.action_key").context("missing native action identity")?;
    assert_eq!(
        trace_attribute(hit, "sccache.action_key").as_deref(),
        Some(action.as_str())
    );
    let evidence = |root: &opentelemetry_proto::tonic::trace::v1::Span| -> Result<_> {
        let span = spans
            .iter()
            .find(|span| {
                span.trace_id == root.trace_id
                    && trace_attribute(span, "sccache.key.kind").as_deref()
                        == Some("c-input-details-v4")
            })
            .context("missing C option evidence")?;
        let frontend = spans
            .iter()
            .find(|span| {
                span.trace_id == root.trace_id
                    && trace_attribute(span, "sccache.key.kind").as_deref()
                        == Some("c-frontend-canonical-hex-v1")
            })
            .context("missing frontend evidence")?;
        assert_eq!(
            trace_attribute(span, "sccache.key.digest"),
            trace_attribute(frontend, "sccache.key.digest")
        );
        let fields = serde_json::from_str::<Vec<(String, String)>>(
            &trace_attribute(span, "sccache.key.components")
                .context("missing C option components")?,
        )?
        .into_iter()
        .collect::<BTreeMap<_, _>>();
        assert!(fields.contains_key("option/-O"));
        Ok(fields)
    };
    assert_eq!(evidence(miss)?, evidence(hit)?);
    assert_eq!(
        realized_argument_fields(spans, miss)?,
        realized_argument_fields(spans, hit)?
    );

    for name in [
        "allocate_worker",
        "worker_job",
        "prepare_sandbox",
        "compiler_process",
        "capture_outputs",
    ] {
        assert!(
            spans
                .iter()
                .any(|span| span.name == name && span.trace_id == miss.trace_id),
            "missing {name} in miss trace"
        );
        assert!(
            !spans
                .iter()
                .any(|span| span.name == name && span.trace_id == hit.trace_id),
            "unexpected {name} in hit trace"
        );
    }
    for span in spans {
        assert!(span.end_time_unix_nano >= span.start_time_unix_nano);
    }
    Ok(())
}

fn report_compiler_phases(output: &std::process::Output) {
    for line in String::from_utf8_lossy(&output.stdout).lines() {
        if line.starts_with("compiler phase ") || line.starts_with("compiler replay ") {
            eprintln!("{line}");
        }
    }
}

const COMPILER_SCRIPT: &str = include_str!("fixtures/native-compiler-replay.sh");

/// Exercise the real catalog command and configured namespace caller using
/// package-content metadata for the installed compiler executable. The
/// upstream installer projection has independent archive tests.
fn compiler_catalog_fixture(root: &Path, rustc: &Path) -> Result<PathBuf> {
    let sysroot = rustc
        .parent()
        .and_then(Path::parent)
        .ok_or_else(|| anyhow::anyhow!("missing compiler sysroot"))?;
    let directories = sccache::build_runtime::TreeMetadata {
        mode: 0o755,
        modified: sccache::build_runtime::TreeTimestamp {
            seconds: 0,
            nanoseconds: 0,
        },
    };
    let mut mapping = MappedTree::new(directories);
    mapping.add_file(
        TreePath::new(b"bin/rustc".to_vec())?,
        rustc.canonicalize()?,
        MappedMetadata::Normalize(directories.modified),
    )?;
    let prepared = mapping.prepare()?;
    let manifest = InstallationManifest {
        source: sccache::build_runtime::PackageSource {
            identity: sccache::build_runtime::PackageIdentity {
                sha256: [0; 32],
                compression: sccache::build_runtime::PackageCompression::Tar,
            },
            size: 0,
        },
        package: prepared.id(),
        components: BTreeMap::from([("test-compiler".into(), prepared.manifest().clone())]),
    };
    let path = root.join("fixture-package.manifest");
    manifest.write(File::create(&path)?)?;
    let catalog = root.join("fixture-installation.catalog");
    let output = peer_command()
        .args(["native-attest-installation", "--root"])
        .arg(sysroot)
        .arg("--manifest")
        .arg(path)
        .arg("--output")
        .arg(&catalog)
        .output()?;
    ensure!(
        output.status.success(),
        "catalog verification failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let report: serde_json::Value = serde_json::from_slice(&output.stdout)?;
    assert_eq!(report["verified_files"], 1);
    assert_eq!(report["differing_files"], 0);
    Ok(catalog)
}

fn namespace_compilers(
    service: &LocalService,
    private: &Path,
    visible: &Path,
    rustc: &Path,
    catalog: bool,
) -> Result<std::process::Output> {
    let fixture = visible.parent().context("missing fixture root")?;
    let mut command = namespace::isolate(
        service.command("/usr/bin/bwrap"),
        rustc,
        fixture,
        Some(executable::sccache()),
    )?;
    Ok(command
        .args(["--unshare-net", "--bind"])
        .arg(private)
        .arg(visible)
        .arg("--chdir")
        .arg(visible)
        .args(["--", "/bin/sh", "-c", COMPILER_SCRIPT, "namespace-test"])
        .arg(executable::sccache())
        .arg("/usr/bin/gcc")
        .arg(rustc)
        .arg(if catalog { "catalog" } else { "relocated" })
        .output()?)
}

fn write_compiler_sources(root: &Path) -> Result<()> {
    fs::create_dir(root)?;
    fs::write(
        root.join("probe.c"),
        b"int namespace_probe(void) { return 42; }\n",
    )?;
    fs::write(
        root.join("probe.rs"),
        b"pub fn namespace_probe() -> u32 { 42 }\n",
    )?;
    fs::write(
        root.join("linked.rs"),
        br#"unsafe extern "C" { fn native_value() -> u32; }
fn main() { println!("{}", unsafe { native_value() }); }"#,
    )?;
    fs::write(
        root.join("identity.rs"),
        br#"extern crate proc_macro;
#[proc_macro] pub fn identity(x:proc_macro::TokenStream)->proc_macro::TokenStream{x}
#[proc_macro] pub fn compile_cwd(_:proc_macro::TokenStream)->proc_macro::TokenStream {
    format!("{:?}",std::env::current_dir().unwrap().to_str().unwrap()).parse().unwrap()
}"#,
    )?;
    fs::write(
        root.join("consumer.rs"),
        b"fn main(){assert_eq!(intermediate::answer(),49); println!(\"{}\", intermediate::compiler_cwd());}",
    )?;
    fs::write(
        root.join("intermediate.rs"),
        b"pub fn answer()->i32 {identity::identity!(7 * 7)} pub fn compiler_cwd()->&'static str {identity::compile_cwd!()}",
    )?;
    fs::write(
        root.join("testcase.rs"),
        b"#[test] fn answer(){assert_eq!(7 * 7,49);}",
    )?;
    Ok(())
}

/// Count actual scheduler allocations, independently of the client's
/// stage reports. The isolated fixture has no unrelated compile traffic.
fn native_worker_assignments(root: &Path) -> Result<BTreeSet<u64>> {
    let contents = fs::read_to_string(root.join("scheduler.log"))?;
    contents
        .lines()
        .filter(|line| line.contains("native_placement_replay"))
        .filter_map(|line| line.find('{').map(|start| &line[start..]))
        .try_fold(BTreeSet::new(), |mut jobs, json| {
            let event: serde_json::Value = serde_json::from_str(json)?;
            if event["kind"] == "assigned" {
                jobs.insert(
                    event["job"]
                        .as_u64()
                        .context("missing worker assignment ID")?,
                );
            }
            Ok(jobs)
        })
}

#[derive(Debug)]
struct ActionReport {
    key: String,
    source: String,
    stage: String,
    successful: bool,
}

fn parsed_action_reports(output: &std::process::Output) -> Result<Vec<ActionReport>> {
    let log = String::from_utf8_lossy(&output.stderr);
    parse_action_log(&log)
}

fn parse_action_log(log: &str) -> Result<Vec<ActionReport>> {
    let reports = log
        .lines()
        .filter_map(|line| line.split_once("native_action "))
        .map(|(_, report)| {
            let mut fields = report.split_whitespace();
            let key = fields.next().context("missing key")?.to_owned();
            let source = fields.next().context("missing source")?.to_owned();
            ensure!(
                matches!(source.as_str(), "hit" | "worker"),
                "invalid source: {report}"
            );
            let mode = fields.next().context("missing mode")?;
            ensure!(
                matches!(mode, "reuse" | "refresh"),
                "invalid mode: {report}"
            );
            let stage = fields.next().context("missing stage")?.to_owned();
            let status = fields.next().context("missing status")?;
            ensure!(
                matches!(status, "success" | "failed" | "failure"),
                "invalid status: {report}"
            );
            Ok(ActionReport {
                key,
                source,
                stage,
                successful: status == "success",
            })
        })
        .collect::<Result<Vec<_>>>()?;
    ensure!(!reports.is_empty(), "missing native action report: {log}");
    Ok(reports)
}

type ActionReports = Vec<(String, String)>;

fn action_reports(output: &std::process::Output) -> Result<ActionReports> {
    Ok(parsed_action_reports(output)?
        .into_iter()
        .map(|report| (report.key, report.source))
        .collect())
}

/// A single logical compiler stage may require an exact-coordinate replay.
/// Report the delivered action identity but classify the entire invocation as
/// worker-executed if any attempt ran. A terminal hit cannot hide a prior miss.
/// Split codegen/link invocations must use the ordered multi-stage API instead.
fn action_report(output: &std::process::Output) -> Result<(String, String)> {
    ensure!(
        output.status.success(),
        "compiler failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let reports = parsed_action_reports(output)?;
    let terminal = reports.last().context("missing terminal action report")?;
    ensure!(terminal.successful, "terminal action failed: {reports:?}");
    ensure!(
        reports.iter().all(|report| report.stage == terminal.stage),
        "multiple logical compiler stages: {reports:?}"
    );
    let source = if reports.iter().any(|report| report.source == "worker") {
        "worker"
    } else {
        "hit"
    };
    Ok((terminal.key.clone(), source.into()))
}

fn run_environment_audit(
    service: &LocalService,
    directory: &Path,
    rustc: &Path,
    config: &Path,
) -> Result<()> {
    fs::write(
        directory.join("audit.rs"),
        b"pub const OBSERVED: Option<&str> = option_env!(\"SOURCE_DATE_EPOCH\");\n",
    )?;
    let compile = |unused: &str, observed: Option<&str>| -> Result<((String, String), Vec<u8>)> {
        let mut command = service.command(executable::sccache());
        command
            .arg(rustc)
            .args([
                "--crate-name",
                "audit",
                "--crate-type",
                "rlib",
                "--edition=2024",
                "--emit=link,dep-info",
                "--out-dir",
                "build",
                "audit.rs",
            ])
            .current_dir(directory)
            .env("SCCACHE_CONF", config)
            .env("HOSTNAME", unused)
            .env("UNRELATED_BUILD_VALUE", unused)
            .env("GITHUB_RUN_ID", unused)
            .env("RUSTC_BOOTSTRAP", unused)
            .env("SCCACHE_LOG", "sccache::native_action=info");
        if let Some(value) = observed {
            command.env("SOURCE_DATE_EPOCH", value);
        } else {
            command.env_remove("SOURCE_DATE_EPOCH");
        }
        let output = command.output()?;
        let report = action_report(&output)?;
        Ok((report, fs::read(directory.join("build/libaudit.rlib"))?))
    };
    let ((key, source), first) = compile("first", Some("0"))?;
    assert_eq!(source, "worker");
    let ((same, source), second) = compile("second", Some("0"))?;
    assert_eq!(source, "hit");
    assert_eq!(key, same);
    assert_eq!(first, second);
    let ((changed, source), third) = compile("first", Some("86400"))?;
    assert_eq!(source, "worker");
    assert_ne!(key, changed);
    assert_ne!(first, third);
    let ((absent, source), missing) = compile("first", None)?;
    assert_eq!(source, "worker");
    let ((empty, source), present) = compile("first", Some(""))?;
    assert_eq!(source, "worker");
    assert_ne!(absent, empty);
    assert_ne!(missing, present);
    let ((same, source), bytes) = compile("second", None)?;
    assert_eq!((same, source), (absent, "hit".into()));
    assert_eq!(missing, bytes);
    fs::write(directory.join("audit.rs"), b"pub const VALUE: u32 = 19;\n")?;
    let ((key, _), first) = compile("first", Some("1700000000"))?;
    let ((same, origin), second) = compile("second", Some("1800000000"))?;
    assert_eq!((same, origin), (key, "hit".into()));
    assert_eq!(first, second);
    Ok(())
}

fn compile_rust_argument_audit(
    service: &LocalService,
    directory: &Path,
    rustc: &Path,
    config: &Path,
    (name, kind): (&str, &str),
    flags: &[&str],
) -> Result<std::process::Output> {
    Ok(service
        .command(executable::sccache())
        .arg(rustc)
        .args([
            "--crate-name",
            name,
            "--crate-type",
            kind,
            "--edition=2024",
            "--out-dir",
            "build",
        ])
        .arg(format!("{name}.rs"))
        .args(flags)
        .current_dir(directory)
        .env("SCCACHE_CONF", config)
        .env("SCCACHE_LOG", "sccache::native_action=info")
        .output()?)
}

fn run_rust_argument_audit(
    service: &LocalService,
    directory: &Path,
    rustc: &Path,
    config: &Path,
) -> Result<()> {
    fs::write(
        directory.join("arg_audit.rs"),
        b"#[cfg(feature=\"a\")] pub fn answer(x: u32) -> u32 { x + 1 }\n",
    )?;
    let compile = |flags: &[&str]| -> Result<((String, String), Vec<u8>)> {
        let output = compile_rust_argument_audit(
            service,
            directory,
            rustc,
            config,
            ("arg_audit", "rlib"),
            flags,
        )?;
        Ok((
            action_report(&output)?,
            fs::read(directory.join("build/libarg_audit.rlib"))?,
        ))
    };
    let ((key, source), first) = compile(&[
        "--emit=link,metadata",
        "-Copt-level=2",
        "-Cdebuginfo=1",
        "-Cembed-bitcode=no",
        "--cfg=feature=\"a\"",
        "--check-cfg=cfg(feature,values(\"a\",\"b\"))",
    ])?;
    assert_eq!(source, "worker");
    let ((same, source), second) = compile(&[
        "--emit=metadata",
        "--emit=link",
        "-O",
        "-Cembed_bitcode=false",
        "--codegen",
        "debuginfo=limited",
        "-Copt-level=1",
        "-Copt-level=2",
        "--cfg=r#feature=r#\"a\"#",
        "--check-cfg=cfg(feature,values(\"b\"))",
        "--check-cfg=cfg(feature,values(\"a\"))",
    ])?;
    assert_eq!((same, source), (key.clone(), "hit".into()));
    assert_eq!(first, second);
    let ((changed, source), third) = compile(&[
        "--emit=link,metadata",
        "-Copt-level=2",
        "-O",
        "-Cdebuginfo=1",
        "-Cembed-bitcode=no",
        "--cfg=feature=\"a\"",
        "--check-cfg=cfg(feature,values(\"a\",\"b\"))",
    ])?;
    assert_eq!(source, "worker");
    assert_ne!(key, changed);
    assert_ne!(first, third);
    // Expectation sets affect diagnostics even when active cfgs and machine code
    // do not change; a different lint policy must remain a distinct result.
    let ((changed_policy, source), _) = compile(&[
        "--emit=link,metadata",
        "-Copt-level=2",
        "-Cdebuginfo=1",
        "-Cembed-bitcode=no",
        "--cfg=feature=\"a\"",
        "--check-cfg=cfg(feature,values(\"a\"))",
    ])?;
    assert_eq!(source, "worker");
    assert_ne!(key, changed_policy);
    Ok(())
}

fn run_rust_link_argument_audit(
    service: &LocalService,
    directory: &Path,
    rustc: &Path,
    config: &Path,
) -> Result<()> {
    fs::write(
        directory.join("link_arg_audit.rs"),
        b"fn main() { if cfg!(feature = \"a\") { println!(\"a\"); } }\n",
    )?;
    let compile = |flags: &[&str]| -> Result<(ActionReports, Vec<u8>)> {
        let output = compile_rust_argument_audit(
            service,
            directory,
            rustc,
            config,
            ("link_arg_audit", "bin"),
            flags,
        )?;
        ensure!(
            output.status.success(),
            "linked compiler failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        Ok((
            action_reports(&output)?,
            fs::read(directory.join("build/link_arg_audit"))?,
        ))
    };
    let ((first, bytes), (second, reused)) = (
        compile(&[
            "-Copt-level=2",
            "--cfg=feature=\"a\"",
            "--cfg=other",
            "--check-cfg=cfg(feature,values(\"a\",\"b\"))",
        ])?,
        compile(&[
            "--cfg=other",
            "--check-cfg=cfg(feature,values(\"b\"))",
            "-Copt-level=1",
            "--cfg=feature=\"a\"",
            "--check-cfg=cfg(feature,values(\"a\"))",
            "-Copt-level=2",
        ])?,
    );
    assert_eq!(first.len(), 1, "expected one compiler action: {first:?}");
    assert!(first.iter().all(|(_, source)| source == "worker"));
    assert_eq!(
        second,
        first
            .into_iter()
            .map(|(key, _)| (key, "hit".into()))
            .collect::<Vec<_>>(),
        "the linked result must reuse the canonical key"
    );
    assert_eq!(bytes, reused);
    let (changed, changed_bytes) = compile(&[
        "-Copt-level=2",
        "--cfg=feature=\"b\"",
        "--cfg=other",
        "--check-cfg=cfg(feature,values(\"a\",\"b\"))",
    ])?;
    assert!(changed.iter().any(|(_, source)| source == "worker"));
    assert_ne!(bytes, changed_bytes);
    Ok(())
}

#[test]
#[ignore = "requires Linux Bubblewrap and Rust toolchain"]
fn native_rust_argument_contract() -> Result<()> {
    let temp = tempfile::Builder::new()
        .prefix("native-args-")
        .tempdir_in("/tmp")?;
    let root = temp.path().canonicalize()?;
    let fleet = Fleet::start_warm(&root, 120)?;
    let mut service = LocalService::start(&root, &fleet)?;
    let directory = root.join("direct");
    fs::create_dir_all(directory.join("build"))?;
    let config = root.join("direct.toml");
    fs::write(&config, "client_side_mode = false\n")?;
    let rustc = compiler()?;
    run_rust_argument_audit(&service, &directory, &rustc, &config)?;
    run_rust_link_argument_audit(&service, &directory, &rustc, &config)?;
    service.stop()?;
    fleet.finish()?;
    Ok(())
}

/// Rustc keys explicit JSON targets by resolved stem and contents, and
/// searches named custom targets in order without reporting them in dep-info.
fn run_rust_target_audit(
    service: &LocalService,
    root: &Path,
    rustc: &Path,
    config: &Path,
) -> Result<()> {
    let directory = root.join("target-audit");
    fs::create_dir_all(directory.join("one"))?;
    fs::create_dir_all(directory.join("two"))?;
    fs::create_dir_all(directory.join("build"))?;
    fs::write(
        directory.join("probe.rs"),
        b"#![feature(no_core)]\n#![no_core]\n",
    )?;
    let specification = Command::new(rustc)
        .args(["-Zunstable-options", "--print", "target-spec-json"])
        .output()?;
    ensure!(
        specification.status.success(),
        "cannot obtain host target spec"
    );
    for path in [
        "one/alpha.json",
        "two/alpha.json",
        "two/beta.json",
        "one/alpha.spec",
    ] {
        fs::write(directory.join(path), &specification.stdout)?;
    }
    std::os::unix::fs::symlink("alpha.spec", directory.join("one/alias.json"))?;
    let compile = |target: &str, search: &str| -> Result<((String, String), Vec<u8>)> {
        let output = service
            .command(executable::sccache())
            .arg(rustc)
            .args([
                "--crate-name",
                "target_audit",
                "--crate-type",
                "rlib",
                "--edition=2024",
                "--emit=metadata",
                "--out-dir",
                "build",
                "-Zunstable-options",
                "--target",
                target,
                "probe.rs",
            ])
            .current_dir(&directory)
            .env("SCCACHE_CONF", config)
            .env("RUST_TARGET_PATH", search)
            .env("SCCACHE_LOG", "sccache::native_action=info")
            .output()?;
        Ok((
            action_report(&output)?,
            fs::read(directory.join("build/libtarget_audit.rmeta"))?,
        ))
    };
    let ((explicit, source), first) = compile("one/alias.json", "one:two")?;
    assert_eq!(source, "worker");
    let ((same, source), second) = compile("two/alpha.json", "two:one")?;
    assert_eq!((same, source), (explicit.clone(), "hit".into()));
    assert_eq!(first, second);
    let ((alias, source), alias_bytes) = compile("one/alpha.json", "two:one")?;
    assert_eq!((alias, source), (explicit.clone(), "hit".into()));
    assert_eq!(first, alias_bytes);
    let ((beta, source), _) = compile("two/beta.json", "one:two")?;
    assert_eq!(source, "worker");
    assert_ne!(explicit, beta);
    let ((named, source), first_named) = compile("alpha", "one:two")?;
    assert_eq!(source, "worker");
    assert_ne!(explicit, named);
    let ((same, source), second_named) = compile("alpha", "two:one")?;
    assert_eq!((same, source), (named.clone(), "hit".into()));
    assert_eq!(first_named, second_named);
    let mut changed: serde_json::Value = serde_json::from_slice(&specification.stdout)?;
    changed["max-atomic-width"] = serde_json::json!(32);
    fs::write(
        directory.join("two/alpha.json"),
        serde_json::to_vec(&changed)?,
    )?;
    let ((same, source), _) = compile("alpha", "one:two")?;
    assert_eq!((same, source), (named.clone(), "hit".into()));
    let ((different, source), _) = compile("alpha", "two:one")?;
    assert_eq!(source, "worker");
    assert_ne!(different, named);
    Ok(())
}

/// Clock-only changes reuse the actual first compilation, including
/// indirect macro expansions, file timestamps and explicit epoch settings.
fn run_c_epoch_audit(service: &LocalService, root: &Path, config: &Path) -> Result<()> {
    for compiler in ["gcc", "clang"] {
        let executable_path = Path::new("/usr/bin").join(compiler);
        if !executable_path.is_file() {
            continue;
        }
        let directory = root.join(format!("epoch-{compiler}"));
        fs::create_dir(&directory)?;
        fs::write(
            directory.join("clock.h"),
            b"#define CLOCK __TIME__\nconst char *stamp = __TIMESTAMP__;\n",
        )?;
        let source = directory.join("date.c");
        fs::write(
            &source,
            b"#include \"clock.h\"\nconst char *date = __DATE__, *time = CLOCK;\n",
        )?;
        let compile =
            |epoch: Option<&str>, extra: &[&str]| -> Result<((String, String), Vec<u8>)> {
                let mut command = service.command(executable::sccache());
                command
                    .arg(&executable_path)
                    .args(["-c", "date.c", "-o", "date.o"])
                    .args(extra)
                    .current_dir(&directory)
                    .env("SCCACHE_CONF", config)
                    .env("SCCACHE_LOG", "sccache::native_action=info");
                if let Some(epoch) = epoch {
                    command.env("SOURCE_DATE_EPOCH", epoch);
                } else {
                    command.env_remove("SOURCE_DATE_EPOCH");
                }
                let output = command.output()?;
                Ok((action_report(&output)?, fs::read(directory.join("date.o"))?))
            };
        let ((key, origin), first) = compile(Some("1700000000"), &[])?;
        assert_eq!(origin, "worker");
        assert!(first.windows(11).any(|bytes| bytes == b"Nov 14 2023"));
        assert!(first.windows(8).any(|bytes| bytes == b"22:13:20"));
        for epoch in [Some("1800000000"), None, Some("0")] {
            fs::File::open(&source)?.set_times(
                fs::FileTimes::new()
                    .set_modified(std::time::UNIX_EPOCH + Duration::from_secs(12345)),
            )?;
            let ((same, origin), bytes) = compile(epoch, &[])?;
            assert_eq!((same, origin), (key.clone(), "hit".into()));
            assert_eq!(first, bytes);
        }
        fs::write(&source, b"#include \"clock.h\"\nconst char *date = __DATE__, *time = CLOCK;\nint changed = 1;\n")?;
        let ((different, origin), fresh) = compile(Some("1800000000"), &[])?;
        assert_eq!(origin, "worker");
        assert_ne!(key, different);
        assert!(fresh.windows(11).any(|bytes| bytes == b"Jan 15 2027"));
        assert!(fresh.windows(8).any(|bytes| bytes == b"08:00:00"));
        for (options, expected) in [
            (&[r#"-D__DATE__="explicit-date""#][..], "explicit-date"),
            (
                &[r#"-Wp,-D__DATE__="forwarded-date""#][..],
                "forwarded-date",
            ),
            (
                &["-Xpreprocessor", r#"-D__DATE__="preprocessor-date""#][..],
                "preprocessor-date",
            ),
        ] {
            let mut flags = vec!["-Werror", "-Wno-builtin-macro-redefined"];
            flags.extend(options);
            let ((explicit, origin), custom) = compile(Some("1800000000"), &flags)?;
            assert_eq!(origin, "worker");
            assert_ne!(explicit, different);
            assert!(
                custom
                    .windows(expected.len())
                    .any(|bytes| bytes == expected.as_bytes())
            );
            let ((same, origin), repeat) = compile(Some("1700000000"), &flags)?;
            assert_eq!((same, origin), (explicit, "hit".into()));
            assert_eq!(custom, repeat);
        }
    }
    Ok(())
}

fn run_c_driver_environment_audit(
    service: &LocalService,
    root: &Path,
    config: &Path,
) -> Result<()> {
    let directory = root.join("driver-environment");
    fs::create_dir(&directory)?;
    fs::write(
        directory.join("driver.c"),
        b"int driver_probe(int x) { return x * 3 + 1; }\n",
    )?;
    let compile = |driver: &str,
                   target: Option<&str>,
                   deployment: &str,
                   sdk: &str,
                   override_options: &str|
     -> Result<((String, String), Vec<u8>)> {
        let mut command = service.command(executable::sccache());
        command
            .args([driver, "-c", "driver.c", "-o", "driver.o"])
            .current_dir(&directory)
            .env("SCCACHE_CONF", config)
            .env("SCCACHE_LOG", "sccache::native_action=info")
            .env("MACOSX_DEPLOYMENT_TARGET", deployment)
            .env("SDKROOT", sdk)
            .env("CCC_OVERRIDE_OPTIONS", override_options)
            .env("UNRELATED_BUILD_VALUE", deployment)
            .env("GITHUB_RUN_ID", deployment);
        if let Some(target) = target {
            command.arg(target);
        }
        let output = command.output()?;
        Ok((
            action_report(&output)?,
            fs::read(directory.join("driver.o"))?,
        ))
    };
    let ((gcc_key, source), first) = compile("/usr/bin/gcc", None, "10.14", "/unused-a", "^-O0")?;
    assert_eq!(source, "worker");
    let ((same, source), second) = compile("/usr/bin/gcc", None, "12.0", "/unused-b", "^-O2")?;
    assert_eq!((same, source), (gcc_key, "hit".into()));
    assert_eq!(first, second);
    let clang = "/usr/bin/clang";
    let ((clang_key, source), first) = compile(clang, None, "10.14", "/unused-a", "")?;
    assert_eq!(source, "worker");
    let ((same, source), second) = compile(clang, None, "12.0", "/unused-b", "")?;
    assert_eq!((same, source), (clang_key, "hit".into()));
    assert_eq!(first, second);
    // These same environment variables are real inputs for a Darwin target.
    let target = Some("--target=x86_64-apple-darwin");
    let ((old, source), first) = compile(clang, target, "10.14", "/unused-a", "")?;
    assert_eq!(source, "worker");
    let ((new, source), second) = compile(clang, target, "12.0", "/unused-a", "")?;
    assert_eq!(source, "worker");
    assert_ne!(old, new);
    assert_ne!(first, second);
    fs::write(
        directory.join("compound.c"),
        b"int main(void) { return 0; }\n",
    )?;
    let compound = |value: &str| -> Result<((String, String), Vec<u8>)> {
        let output = service
            .command(executable::sccache())
            .args(["/usr/bin/gcc", "compound.c", "-o", "compound"])
            .current_dir(&directory)
            .env("SCCACHE_CONF", config)
            .env("SCCACHE_LOG", "sccache::native_action=info")
            .env("UNRELATED_BUILD_VALUE", value)
            .env("GITHUB_RUN_ID", value)
            .output()?;
        Ok((
            action_report(&output)?,
            fs::read(directory.join("compound"))?,
        ))
    };
    let ((key, _), first) = compound("first")?;
    let ((same, origin), second) = compound("second")?;
    assert_eq!((same, origin), (key, "hit".into()));
    assert_eq!(first, second);
    Ok(())
}

/// Exercise actual driver results through the existing fleet: unrelated build
/// environments, relocated output destinations, and a mutable source dependency.
#[test]
#[ignore = "requires Linux Bubblewrap, GCC and ldd"]
fn native_driver_probe_replay() -> Result<()> {
    let temporary = tempfile::Builder::new()
        .prefix("native-driver-probe-")
        .tempdir_in("/tmp")?;
    let root = temporary.path().canonicalize()?;
    let fleet = Fleet::start_warm(&root, 120)?;
    let mut service = LocalService::start(&root, &fleet)?;
    let config = root.join("direct.toml");
    fs::write(&config, "client_side_mode = false\n")?;
    let directory = root.join("driver-probe-replay");
    let other = root.join("other-driver-probe");
    fs::create_dir(&directory)?;
    fs::create_dir(&other)?;
    let query = |cwd: &Path, job: &str, arguments: &[&str]| -> Result<std::process::Output> {
        Ok(service
            .command(executable::sccache())
            .arg("/usr/bin/gcc")
            .args(arguments)
            .current_dir(cwd)
            .env("SCCACHE_CONF", &config)
            .env("SCCACHE_LOG", "sccache::native_action=info")
            .env("GITHUB_RUN_ID", job)
            .env(
                "SOURCE_DATE_EPOCH",
                if matches!(job, "second" | "second.o") {
                    "1700000000"
                } else {
                    "0"
                },
            )
            .output()?)
    };
    let first = query(&directory, "first", &["-dumpmachine"])?;
    let second = query(&other, "second", &["-dumpmachine"])?;
    let (key, _) = action_report(&first).context("initial driver probe")?;
    assert_eq!(action_report(&second)?, (key, "hit".into()));
    assert_eq!(first.stdout, second.stdout);
    assert_ne!(first.stdout, b"");

    assert_terminal_driver_queries(&directory, &query)?;

    let compile = |cwd: &Path, output: &str| {
        query(
            cwd,
            output,
            &["-Werror", "-c", "-x", "c", "/dev/null", "-o", output],
        )
    };
    let first = compile(&directory, "first.o")?;
    let second = compile(&other, "second.o")?;
    let (key, _) = action_report(&first).context("initial empty-source capability probe")?;
    assert_eq!(action_report(&second)?, (key, "hit".into()));
    assert_eq!(
        fs::read(directory.join("first.o"))?,
        fs::read(other.join("second.o"))?
    );

    fs::write(
        directory.join("feature.c"),
        b"#include \"feature.h\"\n_Static_assert(VALUE == 1, \"unavailable\");\nconst char *stamp = __DATE__;\n",
    )?;
    fs::write(directory.join("feature.h"), b"#define VALUE 1\n")?;
    let preprocess = |job| query(&directory, job, &["-E", "-P", "feature.c"]);
    let first = preprocess("first")?;
    let second = preprocess("second")?;
    assert_eq!(
        action_report(&second)?,
        (action_report(&first)?.0, "hit".into())
    );
    assert_eq!(first.stdout, second.stdout);
    let check = || {
        query(
            &directory,
            "syntax",
            &["-std=gnu11", "-fwrapv", "-fsyntax-only", "feature.c"],
        )
    };
    let first = check()?;
    let (key, _) = action_report(&first).context("initial source syntax probe")?;
    assert_eq!(action_report(&check()?)?, (key, "hit".into()));
    fs::write(directory.join("feature.h"), b"#define VALUE 2\n")?;
    let first = check()?;
    let second = check()?;
    assert_failed_driver_probe_replay(&first, &second)?;
    assert_negative_compound_probe_replay(&directory, &query)?;
    service.stop()?;
    fleet.finish()?;
    Ok(())
}

fn assert_terminal_driver_queries(
    directory: &Path,
    query: &impl Fn(&Path, &str, &[&str]) -> Result<std::process::Output>,
) -> Result<()> {
    // Meson appends an information option to an ordinary compile command.
    // Neither spelling may read the nonexistent source or create the output.
    let search = query(directory, "search", &["-print-search-dirs"])?;
    assert!(search.status.success());
    let alias = query(
        directory,
        "search-alias",
        &["-c", "absent.c", "-o", "ignored.o", "--print-search-dirs"],
    )?;
    assert!(
        alias.status.success(),
        "{}",
        String::from_utf8_lossy(&alias.stderr)
    );
    assert_eq!(search.stdout, alias.stdout);
    assert!(!directory.join("ignored.o").exists());
    let specs = query(directory, "specs", &["-dumpspecs"])?;
    assert!(
        specs.status.success(),
        "{}",
        String::from_utf8_lossy(&specs.stderr)
    );
    assert!(specs.stdout.starts_with(b"*"));

    Ok(())
}

fn assert_negative_compound_probe_replay(
    directory: &Path,
    query: &impl Fn(&Path, &str, &[&str]) -> Result<std::process::Output>,
) -> Result<()> {
    // A failed discovery probe must not replace the real compiler exit.
    fs::write(
        directory.join("negative.c"),
        b"#error deliberately unavailable\n",
    )?;
    let negative = || query(directory, "negative", &["negative.c", "-o", "negative"]);
    let first = negative()?;
    assert_eq!(
        first.status.code(),
        Some(1),
        "{}",
        String::from_utf8_lossy(&first.stderr)
    );
    assert!(String::from_utf8_lossy(&first.stderr).contains("deliberately unavailable"));
    assert!(!directory.join("negative").exists());
    assert_failed_driver_probe_replay(&first, &negative()?)?;
    fs::write(directory.join("main.c"), b"int main(void) { return 0; }\n")?;
    let absent_library = || {
        query(
            directory,
            "missing-library",
            &[
                "main.c",
                "-lsccache_intentionally_missing",
                "-o",
                "missing-library",
            ],
        )
    };
    let first = absent_library()?;
    assert_eq!(
        first.status.code(),
        Some(1),
        "{}",
        String::from_utf8_lossy(&first.stderr)
    );
    assert!(String::from_utf8_lossy(&first.stderr).contains("sccache_intentionally_missing"));
    assert!(!directory.join("missing-library").exists());
    assert_failed_driver_probe_replay(&first, &absent_library()?)?;
    Ok(())
}

fn assert_failed_driver_probe_replay(
    first: &std::process::Output,
    second: &std::process::Output,
) -> Result<()> {
    assert!(!first.status.success());
    assert_eq!(first.status.code(), second.status.code());
    let first_reports = parsed_action_reports(first)?;
    let second_reports = parsed_action_reports(second)?;
    let terminal = first_reports
        .last()
        .context("missing failed probe result")?;
    assert!(!terminal.successful);
    assert!(
        second_reports
            .iter()
            .all(|report| report.source == "hit" && !report.successful)
    );
    assert_eq!(
        second_reports
            .last()
            .context("missing replayed failure")?
            .key,
        terminal.key
    );
    Ok(())
}

#[test]
#[ignore = "requires Linux Bubblewrap, GCC and ldd"]
fn native_compiler_semantic_reuse_across_ephemeral_inputs() -> Result<()> {
    let temp = tempfile::Builder::new()
        .prefix("native-semantic-")
        .tempdir_in("/tmp")?;
    let root = temp.path().canonicalize()?;
    let fleet = Fleet::start_warm(&root, 120)?;
    let mut service = LocalService::start(&root, &fleet)?;
    let config = root.join("direct.toml");
    fs::write(&config, "client_side_mode = false\n")?;
    for (name, input) in [
        ("probe.c", "int semantic_probe(void) { return VALUE; }\n"),
        (
            "probe.S",
            ".data\n.globl semantic_probe\nsemantic_probe: .byte VALUE\n",
        ),
    ] {
        let first = root.join("first");
        let second = root.join("second");
        for (dir, seconds) in [(&first, 1), (&second, 2)] {
            fs::create_dir_all(dir)?;
            let path = dir.join(name);
            fs::write(&path, input)?;
            fs::File::options().write(true).open(path)?.set_times(
                std::fs::FileTimes::new()
                    .set_modified(std::time::UNIX_EPOCH + Duration::from_secs(seconds)),
            )?;
        }
        let compile = |dir: &Path, job: &str, value: &str| -> Result<((String, String), Vec<u8>)> {
            let output = service
                .command(executable::sccache())
                .args(["/usr/bin/gcc", "-c", name, "-o", "probe.o", value])
                .current_dir(dir)
                .env("SCCACHE_CONF", &config)
                .env("SCCACHE_LOG", "sccache::native_action=info")
                .env("GITHUB_RUN_ID", job)
                .output()?;
            Ok((action_report(&output)?, fs::read(dir.join("probe.o"))?))
        };
        let ((key, source), artifact) = compile(&first, "1", "-DVALUE=42")?;
        assert_eq!(source, "worker");
        let ((same, source), bytes) = compile(&second, "2", "-DVALUE=42")?;
        assert_eq!(source, "hit", "{name}");
        assert_eq!(key, same);
        assert_eq!(artifact, bytes);
        let ((changed, source), bytes) = compile(&second, "3", "-DVALUE=17")?;
        assert_eq!(source, "worker");
        assert_ne!(key, changed);
        assert_ne!(artifact, bytes);
    }
    run_c_epoch_audit(&service, &root, &config)?;
    run_c_driver_environment_audit(&service, &root, &config)?;
    service.stop()?;
    fleet.finish()?;
    Ok(())
}

fn embedded_native_probe_member(bytes: &[u8]) -> Result<Vec<u8>> {
    use object::{Object, ObjectSection};
    use std::io::Read;
    let mut rlib = ar::Archive::new(bytes);
    while let Some(entry) = rlib.next_entry() {
        let mut entry = entry?;
        if entry.header().identifier() != b"libprobe.a" {
            continue;
        }
        let mut wrapper = Vec::new();
        entry.read_to_end(&mut wrapper)?;
        let object = object::File::parse(wrapper.as_slice())?;
        let section = object
            .section_by_name(".bundled_lib")
            .context("missing packed archive section")?;
        let bytes = section.data()?;
        let archive = object::read::archive::ArchiveFile::parse(bytes)?;
        assert!(!archive.is_thin());
        let index = archive.symbols()?.context("missing symbol index")?;
        for symbol in index {
            let symbol = symbol?;
            if symbol.name() == b"native_value" {
                return Ok(archive.member(symbol.offset())?.data(bytes)?.to_vec());
            }
        }
    }
    anyhow::bail!("missing packed native object")
}

fn run_packed_archive_audit(
    service: &LocalService,
    source: &Path,
    rustc: &Path,
    config: &Path,
) -> Result<()> {
    fs::write(
        source.join("packed.rs"),
        br#"
        macro_rules! native { () => {
            #[link(name="probe", kind="static", modifiers="+whole-archive")]
            unsafe extern "C" { fn native_value() -> i32; }
        } }
        native!();
        pub fn rust_value() -> i32 { unsafe { native_value() } }
    "#,
    )?;
    let archive_path = source.join("one/libprobe.a");
    let member = source.join("one/probe.o");
    fs::copy(source.join("probe.o"), &member)?;
    let make_archive = |mode: &str| -> Result<()> {
        if archive_path.exists() {
            fs::remove_file(&archive_path)?;
        }
        ensure!(
            Command::new("/usr/bin/ar")
                .args([mode, "libprobe.a", "probe.o"])
                .current_dir(source.join("one"))
                .status()?
                .success(),
            "archive creation failed"
        );
        Ok(())
    };
    let compile = || -> Result<((String, String), Vec<u8>)> {
        let output = service
            .command(executable::sccache())
            .arg(rustc)
            .args([
                "--crate-name",
                "packed",
                "--crate-type",
                "rlib",
                "--edition=2024",
                "--emit=link",
                "--out-dir",
                "build",
                "-Lnative=one",
                "packed.rs",
            ])
            .current_dir(source)
            .env("SCCACHE_CONF", config)
            .env("SCCACHE_LOG", "sccache::native_action=info")
            .output()?;
        Ok((
            action_report(&output)?,
            fs::read(source.join("build/libpacked.rlib"))?,
        ))
    };
    make_archive("crs")?;
    let ((key, kind), first) = compile()?;
    assert_eq!(kind, "worker");
    assert_eq!(embedded_native_probe_member(&first)?, fs::read(&member)?);
    let mut archive_bytes = fs::read(&archive_path)?;
    archive_bytes[24..36].copy_from_slice(b"123456      ");
    fs::write(&archive_path, archive_bytes)?;
    let ((same, kind), second) = compile()?;
    assert_eq!((same, kind), (key.clone(), "hit".into()));
    assert_eq!(first, second);
    make_archive("crsT")?;
    let thin = fs::read(&archive_path)?;
    let ((same, kind), third) = compile()?;
    assert_eq!((same, kind), (key.clone(), "hit".into()));
    assert_eq!(first, third);
    fs::copy(source.join("one/member.o"), &member)?;
    assert_eq!(fs::read(&archive_path)?, thin);
    let ((changed, kind), fourth) = compile()?;
    assert_eq!(kind, "worker");
    assert_ne!(changed, key);
    assert_eq!(embedded_native_probe_member(&fourth)?, fs::read(member)?);
    assert_ne!(first, fourth);
    Ok(())
}

fn run_rust_delivery_audit(
    service: &LocalService,
    source: &Path,
    rustc: &Path,
    config: &Path,
) -> Result<()> {
    fs::write(
        source.join("delivery.rs"),
        br#"pub const DATA: &[u8] = include_bytes!("ending\\");"#,
    )?;
    fs::write(source.join("ending\\"), b"initial")?;
    let compile = |out: &str, extra: &[&str]| -> Result<(std::process::Output, Vec<u8>)> {
        let output = service
            .command(executable::sccache())
            .arg(rustc)
            .args([
                "--crate-name",
                "delivery_audit",
                "--crate-type",
                "rlib",
                "--edition=2024",
                "--error-format=json",
                "--out-dir",
                out,
                "delivery.rs",
            ])
            .args(extra)
            .current_dir(source)
            .env("SCCACHE_CONF", config)
            .env("SCCACHE_LOG", "sccache::native_action=info")
            .output()?;
        action_report(&output)?;
        Ok((
            output,
            fs::read(source.join(out).join("libdelivery_audit.rlib"))?,
        ))
    };
    let artifacts = |output: &std::process::Output| -> Vec<serde_json::Value> {
        String::from_utf8_lossy(&output.stderr)
            .lines()
            .filter_map(|line| serde_json::from_str::<serde_json::Value>(line).ok())
            .filter(|message| message["$message_type"] == "artifact")
            .collect()
    };
    let (first, original) = compile("delivery-first", &["--emit=metadata,link"])?;
    let (key, kind) = action_report(&first)?;
    assert_eq!(kind, "worker");
    assert_eq!(artifacts(&first), [] as [serde_json::Value; 0]);
    let (second, restored) = compile(
        "delivery-second",
        &[
            "--emit=metadata,link,dep-info",
            "--json=artifacts",
            "-Zdep-info-omit-d-target",
        ],
    )?;
    assert_eq!(action_report(&second)?, (key.clone(), "hit".into()));
    assert_eq!(original, restored);
    assert_eq!(
        fs::read(source.join("delivery-first/libdelivery_audit.rmeta"))?,
        fs::read(source.join("delivery-second/libdelivery_audit.rmeta"))?
    );
    assert_eq!(
        artifacts(&second),
        [
            serde_json::json!({"$message_type":"artifact","artifact":"delivery-second/delivery_audit.d","emit":"dep-info"}),
            serde_json::json!({"$message_type":"artifact","artifact":"delivery-second/libdelivery_audit.rmeta","emit":"metadata"}),
            serde_json::json!({"$message_type":"artifact","artifact":"delivery-second/libdelivery_audit.rlib","emit":"link"}),
        ]
    );
    let dep_info = fs::read_to_string(source.join("delivery-second/delivery_audit.d"))?;
    assert!(!dep_info.contains("delivery-second/delivery_audit.d: "));
    assert!(dep_info.contains("ending\\:\n"));
    let (third, restored) = compile("delivery-third", &["--emit=metadata,link,dep-info"])?;
    assert_eq!(action_report(&third)?, (key.clone(), "hit".into()));
    assert_eq!(original, restored);
    assert_eq!(artifacts(&third), [] as [serde_json::Value; 0]);
    assert!(
        fs::read_to_string(source.join("delivery-third/delivery_audit.d"))?
            .starts_with("delivery-third/delivery_audit.d: ")
    );
    fs::write(source.join("ending\\"), b"changed")?;
    let (changed, bytes) = compile("delivery-fourth", &["--emit=metadata,link"])?;
    let (changed_key, kind) = action_report(&changed)?;
    assert_ne!(changed_key, key);
    assert_eq!(kind, "worker");
    assert_ne!(bytes, original);
    Ok(())
}

fn run_rust_cwd_remap_audit(
    service: &LocalService,
    source: &Path,
    rustc: &Path,
    config: &Path,
) -> Result<()> {
    let one = source.join("remap-one");
    let two = source.join("remap-two");
    for directory in [&one, &two] {
        fs::create_dir_all(directory.join("out"))?;
        fs::write(directory.join("cwd.rs"), b"pub fn value() -> u32 { 42 }")?;
    }
    let user_mapping = format!("--remap-path-prefix={}=/explicit", one.display());
    let compile = |directory: &Path, explicit: bool| -> Result<((String, String), Vec<u8>)> {
        let mut command = service.command(executable::sccache());
        command
            .arg(rustc)
            .args([
                "--crate-name",
                "cwd_audit",
                "--crate-type",
                "rlib",
                "--edition=2024",
                "--emit=link",
                "--out-dir",
                "out",
                "cwd.rs",
            ])
            .arg(&user_mapping);
        if explicit {
            command.arg("-Zremap-cwd-prefix=/explicit");
        }
        let output = command
            .current_dir(directory)
            .env("SCCACHE_CONF", config)
            .env("SCCACHE_LOG", "sccache::native_action=info")
            .output()?;
        Ok((
            action_report(&output)?,
            fs::read(directory.join("out/libcwd_audit.rlib"))?,
        ))
    };
    let ((first, kind), a) = compile(&one, false)?;
    assert_eq!(kind, "worker");
    let ((second, kind), b) = compile(&two, false)?;
    assert_eq!(kind, "worker");
    assert_ne!(first, second);
    assert_ne!(a, b);
    let ((same, kind), restored) = compile(&one, false)?;
    assert_eq!((same, kind), (first, "hit".into()));
    assert_eq!(restored, a);
    let ((fixed, kind), c) = compile(&one, true)?;
    assert_eq!(kind, "worker");
    let ((same, kind), d) = compile(&two, true)?;
    assert_eq!((same, kind), (fixed, "hit".into()));
    assert_eq!(c, d);
    Ok(())
}

#[test]
#[ignore = "requires Linux Bubblewrap, GCC, Rust toolchain and ldd"]
fn native_rust_bundled_archive_identity_follows_search_precedence() -> Result<()> {
    let temp = tempfile::Builder::new()
        .prefix("native-rust-archives-")
        .tempdir_in("/tmp")?;
    let root = temp.path().canonicalize()?;
    let fleet = Fleet::start_warm(&root, 120)?;
    let mut service = LocalService::start(&root, &fleet)?;
    let config = root.join("direct.toml");
    fs::write(&config, "client_side_mode = false\n")?;
    let rustc = compiler()?;
    let source = root.join("compile");
    for directory in ["one", "two", "build"] {
        fs::create_dir_all(source.join(directory))?;
    }
    fs::write(
        source.join("probe.c"),
        b"int native_value(void) { return 42; }",
    )?;
    fs::write(
        source.join("probe.rs"),
        b"pub fn rust_value() -> u32 { 42 }",
    )?;
    let object = service
        .command(executable::sccache())
        .args(["/usr/bin/gcc", "-c", "probe.c", "-o", "probe.o"])
        .current_dir(&source)
        .env("SCCACHE_CONF", &config)
        .output()?;
    ensure!(
        object.status.success(),
        "C fixture compilation failed: {}",
        String::from_utf8_lossy(&object.stderr)
    );
    let bytes = fs::read(source.join("probe.o"))?;
    let archive = |dir: &str, name: &str| -> Result<()> {
        let mut builder = ar::Builder::new(File::create(source.join(dir).join("libprobe.a"))?);
        builder.append(
            &ar::Header::new(name.as_bytes().to_vec(), u64::try_from(bytes.len())?),
            bytes.as_slice(),
        )?;
        Ok(())
    };
    archive("one", "first.o")?;
    archive("two", "second.o")?;
    let compile = |order: [&str; 2], emit: &str| -> Result<((String, String), Vec<u8>)> {
        let output = service
            .command(executable::sccache())
            .arg(&rustc)
            .args([
                "--crate-name",
                "probe",
                "--crate-type",
                "rlib",
                "--emit",
                emit,
                "--out-dir",
                "build",
                "-lstatic=probe",
                "probe.rs",
            ])
            .args(order.map(|dir| format!("-Lnative={dir}")))
            .current_dir(&source)
            .env("SCCACHE_CONF", &config)
            .env("SCCACHE_LOG", "sccache::native_action=info")
            .output()?;
        let report = action_report(&output)?;
        let name = if emit == "metadata" {
            "libprobe.rmeta"
        } else {
            "libprobe.rlib"
        };
        Ok((report, fs::read(source.join("build").join(name))?))
    };
    let ((first_key, source_kind), first) = compile(["one", "two"], "link")?;
    assert_eq!(source_kind, "worker");
    assert!(archive_has_member(&first, b"first.o")?);
    archive("two", "shadowed.o")?;
    let ((same, source_kind), bytes) = compile(["one", "two"], "link")?;
    assert_eq!((same, source_kind), (first_key.clone(), "hit".into()));
    assert_eq!(first, bytes);
    let ((second_key, source_kind), second) = compile(["two", "one"], "link")?;
    assert_eq!(source_kind, "worker");
    assert_ne!(first_key, second_key);
    assert!(archive_has_member(&second, b"shadowed.o")?);
    assert!(!archive_has_member(&second, b"first.o")?);
    let ((metadata_key, _), metadata) = compile(["one", "two"], "metadata")?;
    archive("one", "modified.o")?;
    archive("two", "also_modified.o")?;
    let ((same, source_kind), bytes) = compile(["two", "one"], "metadata")?;
    assert_eq!((same, source_kind), (metadata_key, "hit".into()));
    assert_eq!(metadata, bytes);
    verify_thin_archive_reuse(&service, &source, &config, &compile)?;
    run_packed_archive_audit(&service, &source, &rustc, &config)?;
    run_rust_delivery_audit(&service, &source, &rustc, &config)?;
    run_rust_cwd_remap_audit(&service, &source, &rustc, &config)?;
    service.stop()?;
    fleet.finish()?;
    Ok(())
}

#[test]
#[ignore = "requires Linux Bubblewrap, GCC and ldd"]
fn same_host_worker_owns_independent_store_and_commits_results() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let root = temp.path();
    let fleet = Fleet::start_with_trace(
        root,
        BTreeMap::new(),
        sccache::build_runtime::PackageTransferCost::default(),
        None,
        120,
    )?;
    let provenance = root.join("provenance");
    let mut service = LocalService::start_configured(
        root,
        &fleet,
        None,
        CompilerAliases::default(),
        Some(provenance.clone()),
        ConnectionLimits::default(),
    )?;
    let direct = root.join("direct.toml");
    fs::write(&direct, "client_side_mode = false\n")?;
    let source = root.join("compile");
    fs::create_dir(&source)?;
    fs::write(
        source.join("probe.c"),
        b"int colocated_probe(void) { return 42; }",
    )?;
    let compile = |config: &Path| -> Result<Vec<u8>> {
        let output = service
            .command(executable::sccache())
            .args(["/usr/bin/gcc", "-c", "probe.c", "-o", "probe.o"])
            .current_dir(&source)
            .env("SCCACHE_CONF", config)
            .output()?;
        ensure!(
            output.status.success(),
            "colocated compilation failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        Ok(fs::read(source.join("probe.o"))?)
    };
    let first = compile(&direct)?;
    fs::remove_file(source.join("probe.o"))?;
    assert_eq!(compile(&service.caller_config)?, first);
    let (key, result) = verify_compiler_provenance(provenance, &first)?;
    let stats = service.stats()?;
    assert_eq!(stats.cache_hits.all(), 1);
    assert_eq!(stats.cache_misses.all(), 1);
    assert_eq!(stats.dist_compiles.values().sum::<usize>(), 1);
    assert_eq!(stats.dist_errors, 0);
    service.stop()?;
    let scheduler_directory = fleet.scheduler_directory.clone();
    let worker_directory = fleet.worker_directory.clone();
    fleet.finish()?;
    // Observed actions also persist a discovery receipt. Verify the actual
    // compiler result in both independent stores, rather than counting records.
    let scheduler = open_scheduler_catalog(&scheduler_directory)?;
    let receipt = scheduler
        .lookup(key)?
        .context("missing scheduler result receipt")?;
    assert_eq!(receipt.result(), result);
    let worker = NativeStore::open(&worker_directory)?;
    let lease = worker
        .lookup(key)?
        .context("missing worker-owned compiler result")?;
    assert_eq!(lease.manifest().id()?, result);
    Ok(())
}

fn verify_compiler_provenance(
    directory: PathBuf,
    output: &[u8],
) -> Result<(
    sccache::build_runtime::ActionKey,
    sccache::build_runtime::ResultId,
)> {
    use sccache::build_runtime::{
        BlobRef, ContentId,
        provenance::{Origin, ProvenanceJournal},
    };
    let graph = ProvenanceJournal::open(directory, 64 * 1024 * 1024)?.graph()?;
    let closure = graph.closure(
        BlobRef {
            id: ContentId::of(output),
            size: u64::try_from(output.len())?,
        },
        |_, _| false,
    )?;
    assert_eq!(closure.actions.len(), 2);
    let mut hit = false;
    let mut executed = false;
    let mut verified = None;
    for id in closure.actions {
        let action = graph.action(id).context("missing compiler provenance")?;
        let identity = (action.action(), action.result());
        if let Some(previous) = verified {
            assert_eq!(
                previous, identity,
                "replay changed verified compiler result identity"
            );
        }
        verified = Some(identity);
        match action.origin() {
            Origin::CacheHit => hit = true,
            Origin::Executed => executed = true,
        }
        let mut inputs = 0;
        graph.visit_inputs(id, |input| {
            inputs += usize::from(input.blob.is_some());
            Ok(())
        })?;
        assert!(inputs > 0);
        assert!(!action.outputs().is_empty());
    }
    assert!(hit && executed);
    verified.context("missing verified compiler result identity")
}

#[test]
#[ignore = "requires Linux Bubblewrap, GCC, Rust toolchain and ldd"]
fn native_compiler_cli_direct_and_networkless_namespace() -> Result<()> {
    // /dev/shm is useful for store-only tests, but /dev is reserved in
    // the execution contract and cannot contain real compiler outputs.
    let temp = tempfile::Builder::new()
        .prefix("native-cli-")
        .tempdir_in("/tmp")?;
    let root = temp.path().canonicalize()?;
    let fleet = Fleet::start_warm(&root, 120)?;
    let mut service = LocalService::start(&root, &fleet)?;
    verify_scheduler_cli_status(&service)?;
    let rustc = compiler()?;
    let direct = root.join("direct");
    write_compiler_sources(&direct)?;
    let direct_config = root.join("direct.toml");
    fs::write(&direct_config, "client_side_mode = false\n")?;
    let start = Instant::now();
    let output = service
        .command("/bin/sh")
        .args(["-c", COMPILER_SCRIPT, "direct-test"])
        .arg(executable::sccache())
        .arg("/usr/bin/gcc")
        .arg(&rustc)
        .arg("cold")
        .current_dir(&direct)
        .env("SCCACHE_CONF", &direct_config)
        .output()?;
    eprintln!("direct compiler elapsed {:.2?}", start.elapsed());
    report_compiler_phases(&output);
    ensure!(
        output.status.success(),
        "direct native compiler path failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let direct_reports = action_reports(&output)?;
    let counters = service.stats()?;
    assert!(counters.dist_compiles.values().sum::<usize>() > 0);
    assert!(counters.forced_recaches > 0);
    assert!(counters.cache_hits.all() > 0);
    assert!(counters.cache_misses.all() > 0);
    let direct_recaches = counters.forced_recaches;
    assert_eq!(counters.dist_errors, 0);

    let visible = root.join("visible");
    let private = root.join("private");
    fs::create_dir(&visible)?;
    fs::write(visible.join("probe.c"), b"#error wrong daemon source\n")?;
    fs::write(
        visible.join("probe.rs"),
        b"compile_error!(\"wrong daemon source\");\n",
    )?;
    write_compiler_sources(&private)?;
    let start = Instant::now();
    let output = namespace_compilers(&service, &private, &visible, &rustc, false)?;
    eprintln!("namespace compiler elapsed {:.2?}", start.elapsed());
    report_compiler_phases(&output);
    if !output.status.success() {
        report_namespace_replay_failure(&root, &format!("{direct_reports:?}"))?;
    }
    ensure!(
        output.status.success(),
        "native namespace compiler path failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let counters = service.stats()?;
    // A proc macro can observe its actual working directory rather than the
    // remapped source-map directory. Its output must reflect the caller.
    assert_ne!(
        fs::read(direct.join("build/libintermediate.rlib"))?,
        fs::read(private.join("build/libintermediate.rlib"))?
    );
    assert!(counters.forced_recaches > direct_recaches);
    assert_eq!(counters.dist_errors, 0);
    assert!(private.join("build/probe.o").is_file());
    assert!(private.join("build/libprobe.rlib").is_file());
    assert!(!visible.join("build").exists());
    assert!(!root.join("unexpected-archive-cache").exists());

    let start = Instant::now();
    if let Err(error) = verify_catalog_namespace(&service, &root, &rustc, &private, &visible) {
        report_preceding_consumer(&output.stderr);
        return Err(error);
    }
    eprintln!(
        "catalog-backed namespace replay elapsed {:.2?}",
        start.elapsed()
    );
    let start = Instant::now();
    run_environment_audit(&service, &direct, &rustc, &direct_config)?;
    eprintln!("environment audit elapsed {:.2?}", start.elapsed());
    let start = Instant::now();
    run_rust_argument_audit(&service, &direct, &rustc, &direct_config)?;
    eprintln!("Rust argument audit elapsed {:.2?}", start.elapsed());
    let start = Instant::now();
    run_rust_target_audit(&service, &direct, &rustc, &direct_config)?;
    eprintln!("Rust target audit elapsed {:.2?}", start.elapsed());
    assert_eq!(service.stats()?.dist_errors, 0);
    service.stop()?;
    let (scheduler, worker) = fleet.finish()?;
    assert_eq!(scheduler.entries, worker.actions);
    Ok(())
}

fn report_preceding_consumer(stderr: &[u8]) {
    // Keep evidence for the same caller and immutable checkout, rather
    // than comparing against the unrelated ordinary daemon invocation.
    let previous = String::from_utf8_lossy(stderr);
    for line in previous
        .lines()
        .filter(|line| line.contains("TRACE native_source_entries"))
    {
        eprintln!("preceding inventory: {line}");
    }
    for pair in previous.lines().collect::<Vec<_>>().windows(2) {
        if pair[1].contains("TRACE native_command_arguments") && pair[1].contains("\"consumer\"") {
            eprintln!("preceding consumer: {}", pair[0]);
        }
    }
}

fn report_namespace_replay_failure(root: &Path, direct_reports: &str) -> Result<()> {
    eprintln!("Direct compiler action identities: {direct_reports}");
    let log = fs::read_to_string(root.join("node.log"))?;
    for line in log
        .lines()
        .filter(|line| {
            line.contains("Verified native action")
                || line.contains("TRACE native_command_arguments")
                || line.contains("runtime closure keyed negative witnesses")
        })
        .take(24)
    {
        eprintln!("direct probe: {line}");
    }
    Ok(())
}

fn cargo_fixture_service(
    root: &Path,
    fleet: &Fleet,
    provenance: Option<PathBuf>,
    connection_limits: ConnectionLimits,
    traces: Option<sccache::latency_trace::TraceConfig>,
) -> Result<LocalService> {
    use std::os::unix::fs::PermissionsExt;
    let launchers = root.join("linker-launchers");
    fs::create_dir(&launchers)?;
    let launcher = launchers.join("cc");
    let script = b"#!/bin/sh\nexec /usr/bin/cc \"$@\"\n";
    fs::write(&launcher, script)?;
    fs::set_permissions(&launcher, fs::Permissions::from_mode(0o755))?;
    let aliases = CompilerAliases(std::collections::HashMap::from([(
        launcher,
        CompilerAlias {
            compiler: "/usr/bin/cc".into(),
            blake3: blake3::hash(script).to_hex().to_string(),
        },
    )]));
    LocalService::start_configured(root, fleet, traces, aliases, provenance, connection_limits)
}

fn configure_cargo_fixture_command(command: &mut Command, root: &Path) -> Result<()> {
    for key in ["PATH", "HOME", "CARGO_HOME"] {
        if let Some(value) = std::env::var_os(key) {
            command.env(key, value);
        }
    }
    // Exercise the configured transparent launcher in the caller's
    // real PATH. It must not be copied or invoked as a worker linker.
    let path = std::env::join_paths(std::iter::once(root.join("linker-launchers")).chain(
        std::env::split_paths(&std::env::var_os("PATH").unwrap_or_default()),
    ))?;
    command.env("PATH", path);
    Ok(())
}

fn write_generated_cargo_dependency(workspace: &Path) -> Result<()> {
    // Real git dependencies use qualified doc includes (zlib-rs) and nested
    // inline #[path] overrides for generated wire modules (opentelemetry-proto).
    fs::write(workspace.join("dep/README.md"), "leased dep\n")?;
    fs::write(
        workspace.join("dep/src/lib.rs"),
        r#"#![doc = core::include_str!("../README.md")]
mod proto;
pub use proto::tonic::collector::trace::v1::answer;
"#,
    )?;
    fs::write(
        workspace.join("dep/src/proto.rs"),
        r#"#[path = "proto/tonic"]
/// Generated wire modules.
pub mod tonic {
    #[path = ""] pub mod collector {
        #[path = ""] pub mod trace {
            #[path = "trace.v1.rs"] pub mod v1;
        }
    }
}
"#,
    )?;
    fs::create_dir_all(workspace.join("dep/src/proto/tonic"))?;
    fs::write(
        workspace.join("dep/src/proto/tonic/trace.v1.rs"),
        "pub fn answer() -> u32 { 42 }\n",
    )?;
    Ok(())
}

/// Exercise the native frontend, an intermediate Rust
/// library, the broker, a scheduler cache hit and final executable delivery.
#[expect(
    clippy::too_many_lines,
    reason = "exercise one complete leased publication and reuse lifecycle"
)]
fn cargo_leased_intermediates_recreate_target(
    service: &LocalService,
    root: &Path,
    data_root: &Path,
    profile: Option<(&Path, &TraceCollector)>,
) -> Result<()> {
    let before = service.stats()?;
    let workspace = data_root.join("simple-workspace");
    fs::create_dir_all(workspace.join("src"))?;
    fs::create_dir_all(workspace.join("dep/src"))?;
    fs::write(
        workspace.join("Cargo.toml"),
        "[package]\nname = \"leased-app\"\nversion = \"0.1.0\"\nedition = \"2024\"\n[dependencies]\nleased-dep = { path = \"dep\" }\n",
    )?;
    fs::write(
        workspace.join("dep/Cargo.toml"),
        "[package]\nname = \"leased-dep\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
    )?;
    write_generated_cargo_dependency(&workspace)?;
    fs::write(
        workspace.join("src/main.rs"),
        "fn main() { println!(\"{}\", leased_dep::answer()); }\n",
    )?;
    let binary = workspace.join("target/debug/leased-app");
    let direct_config = root.join("direct.toml");
    let mut previous_traffic = cargo_traffic::Traffic::read(root)?;
    let mut previous_stats = before.clone();
    let mut log_offsets = [0; 3];
    if profile.is_some() {
        for (role, offset) in ["node", "server", "scheduler"]
            .into_iter()
            .zip(&mut log_offsets)
        {
            *offset = usize::try_from(fs::metadata(root.join(format!("{role}.log")))?.len())?;
        }
    }
    for round in 0..2 {
        let started = Instant::now();
        let mut command = service.command(executable::sccache());
        command
            .current_dir(&workspace)
            .args([
                "--native-rust",
                "--",
                "build",
                "--offline",
                "-j",
                "2",
                "--rustc",
            ])
            .arg(seed::read_seed()?.rustc)
            .env("SCCACHE_CONF", &direct_config)
            .env("SCCACHE_EXPERIMENTAL_CANONICAL_RUST", "1")
            .env("RUSTC_WRAPPER", executable::sccache())
            .env("CARGO_TARGET_DIR", workspace.join("target"))
            .env("TMPDIR", root);
        configure_cargo_fixture_command(&mut command, root)?;
        let output = command.output()?;
        ensure!(
            output.status.success(),
            "Native leased build {round} failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        // The workspace may be on a non-executable data mount. Run the
        // actual delivered artifact from the executable control filesystem.
        let runnable = root.join("leased-app-check");
        fs::copy(&binary, &runnable)?;
        let result = Command::new(&runnable).output()?;
        fs::remove_file(runnable)?;
        assert!(result.status.success());
        assert_eq!(result.stdout, b"42\n");
        let stats = service.stats()?;
        let traffic = cargo_traffic::Traffic::read(root)?;
        let phase = if round == 0 { "cold" } else { "warm" };
        eprintln!(
            "{} {phase}: {:?}, {} cache hits, {} cache misses",
            data_root.display(),
            started.elapsed(),
            stats.cache_hits.all() - previous_stats.cache_hits.all(),
            stats.cache_misses.all() - previous_stats.cache_misses.all()
        );
        traffic.report(phase, &previous_traffic);
        if let Some((provenance, collector)) = profile {
            if round == 0 {
                cargo_traffic::verify_retained_dependency(
                    provenance.to_owned(),
                    &binary,
                    &traffic,
                )?;
            }
            report_cargo_chain_profile(
                root,
                collector,
                phase,
                usize::try_from(stats.requests_executed - previous_stats.requests_executed)?,
                &mut log_offsets,
            )?;
        }
        previous_stats = stats;
        previous_traffic = traffic;
        // Force the frontend to consult the action cache again with a fresh
        // intermediate tree, keeping the workspace and compiler inputs.
        fs::remove_dir_all(workspace.join("target"))?;
    }
    let stats = service.stats()?;
    assert_eq!(stats.dist_errors, before.dist_errors);
    let executed =
        |stats: &sccache::server::ServerStats| stats.dist_compiles.values().sum::<usize>();
    assert!(executed(&stats) >= executed(&before) + 2);
    assert!(stats.cache_hits.all() >= before.cache_hits.all() + 2);
    verify_expired_cargo_leases(root)?;
    Ok(())
}

fn report_cargo_chain_profile(
    root: &Path,
    collector: &TraceCollector,
    phase: &str,
    requests: usize,
    log_offsets: &mut [usize; 3],
) -> Result<()> {
    let spans = collector.collect(|spans| {
        spans
            .iter()
            .filter(|span| {
                span.name == "compile"
                    && span.parent_span_id.is_empty()
                    && spans.iter().any(|stage| {
                        stage.trace_id == span.trace_id && stage.name == "native_stage"
                    })
            })
            .count()
            >= requests
    })?;
    for request in spans
        .iter()
        .filter(|span| span.name == "compile" && span.parent_span_id.is_empty())
    {
        if let Some(lookup) = spans
            .iter()
            .filter(|span| span.trace_id == request.trace_id && span.name == "cache_lookup")
            .map(|span| span.start_time_unix_nano)
            .min()
        {
            eprintln!(
                "Cargo {phase} pre-lookup {:?}: {:.3} ms",
                trace_attribute(request, "sccache.output"),
                Duration::from_nanos(lookup.saturating_sub(request.start_time_unix_nano))
                    .as_secs_f64()
                    * 1000.0
            );
        }
    }
    for (role, offset) in ["node", "server", "scheduler"].into_iter().zip(log_offsets) {
        let log = fs::read_to_string(root.join(format!("{role}.log")))?;
        let mut source = 0_u64;
        let mut cas = 0_u64;
        let mut queries = 0_usize;
        let mut hits = 0_usize;
        for line in log.get(*offset..).context("profile log changed")?.lines() {
            if let Some((_, rest)) = line.split_once("native_digest_read] ") {
                let (kind, rest) = rest.split_once(" bytes=").context("digest trace format")?;
                let bytes: u64 = rest
                    .split_whitespace()
                    .next()
                    .context("missing digest bytes")?
                    .parse()?;
                match kind {
                    "source" => source += bytes,
                    "cas" => cas += bytes,
                    _ => {}
                }
            } else if line.contains("compiler query execution") {
                queries += 1;
            } else if line.contains("immutable compiler query memo hit")
                || line.contains("verified compiler probe memo hit")
            {
                hits += 1;
            }
        }
        *offset = log.len();
        eprintln!(
            "Cargo {phase} {role}: source hash bytes={source}, CAS verification bytes={cas}, compiler query executions={queries}, memo hits={hits}"
        );
    }
    Ok(())
}

/// Run the actual producer/consumer graph without the unrelated mixed-graph tests.
#[test]
#[ignore = "requires Linux FUSE and an isolated distributed test fleet"]
fn native_fresh_producer_chain_reuses_verified_outputs() -> Result<()> {
    for parent in [Path::new("/tmp"), Path::new("/dev/shm")] {
        if !parent.is_dir() {
            continue;
        }
        let temp = tempfile::Builder::new()
            .prefix("native-fresh-chain-")
            .tempdir_in(parent)?;
        let data_root = temp.path().canonicalize()?;
        // Control sockets, FUSE mountpoints and executable launchers are independent
        // of the filesystem under test, including noexec tmpfs mounts.
        let control = tempfile::Builder::new()
            .prefix("native-fresh-control-")
            .tempdir_in("/tmp")?;
        let root = control.path().canonicalize()?;
        let collector = TraceCollector::start()?;
        let fleet = Fleet::start_isolated(
            &root,
            BTreeMap::new(),
            sccache::build_runtime::PackageTransferCost::default(),
            Some(&collector.endpoint),
            120,
            Some(seed::fixture_storage()?),
        )?;
        let provenance = root.join("provenance");
        let mut service = cargo_fixture_service(
            &root,
            &fleet,
            Some(provenance.clone()),
            ConnectionLimits::default(),
            Some(trace_config(&root, &collector.endpoint, "client")),
        )?;
        fs::write(root.join("direct.toml"), "client_side_mode = false\n")?;
        let start = Instant::now();
        cargo_leased_intermediates_recreate_target(
            &service,
            &root,
            &data_root,
            Some((&provenance, &collector)),
        )?;
        eprintln!(
            "{}: cold and warm producer/consumer builds took {:?}",
            parent.display(),
            start.elapsed()
        );
        service.stop()?;
        fleet.finish()?;
    }
    Ok(())
}

fn prepare_overlapping_native_leases(root: &Path) -> Result<()> {
    for role in ["left", "right"] {
        let workspace = root.join(role);
        fs::create_dir_all(workspace.join("src"))?;
        fs::create_dir_all(workspace.join("dep/src"))?;
        fs::write(
            workspace.join("Cargo.toml"),
            "[package]\nname='lease-consumer'\nversion='0.1.0'\nedition='2024'\n[dependencies]\nlease-dep={path='dep'}\n[build-dependencies]\nlease-dep={path='dep'}\n",
        )?;
        fs::write(
            workspace.join("dep/Cargo.toml"),
            "[package]\nname='lease-dep'\nversion='0.1.0'\nedition='2024'\n",
        )?;
        fs::write(
            workspace.join("dep/src/lib.rs"),
            "pub fn answer() -> u32 { 42 }",
        )?;
        fs::write(
            workspace.join("src/main.rs"),
            "fn main() { assert_eq!(lease_dep::answer(), 42); }",
        )?;
        fs::write(
            workspace.join("build.rs"),
            r#"use std::{env, fs, path::{Path, PathBuf}, time::{Duration, Instant}};
fn retained(root: &Path) -> Option<PathBuf> {
    for entry in fs::read_dir(root).unwrap() {
        let entry = entry.unwrap();
        if entry.file_type().unwrap().is_dir() {
            if let Some(path) = retained(&entry.path()) { return Some(path); }
        } else if entry.file_name().to_string_lossy().starts_with("liblease_dep-")
            && entry.path().extension().is_some_and(|ext| ext == "rlib") {
            return Some(entry.path());
        }
    }
    None
}
fn main() {
    assert_eq!(lease_dep::answer(), 42);
    let path = retained(Path::new(&env::var_os("CARGO_TARGET_DIR").unwrap())).unwrap();
    let role = env::current_dir().unwrap();
    let root = role.parent().unwrap();
    let role = role.file_name().unwrap().to_str().unwrap();
    fs::write(root.join(format!("{role}.ready.tmp")), path.as_os_str().as_encoded_bytes()).unwrap();
    fs::rename(root.join(format!("{role}.ready.tmp")), root.join(format!("{role}.ready"))).unwrap();
    let start = Instant::now();
    while !root.join(format!("{role}.release")).exists() {
        assert!(start.elapsed() < Duration::from_secs(180));
        std::thread::sleep(Duration::from_millis(50));
    }
}
"#,
        )?;
    }
    Ok(())
}

/// Retained results must survive both an idle owner connection and the
/// completion of an independent concurrent native build.
#[test]
#[ignore = "requires Linux FUSE and an isolated distributed test fleet"]
fn native_intermediate_leases_survive_idle_and_overlapping_builds() -> Result<()> {
    use sccache::build_runtime::{PinnedInput, intermediate_fs::intermediate_reference};
    use std::num::NonZeroU64;

    let temp = tempfile::Builder::new()
        .prefix("native-lease-")
        .tempdir_in("/tmp")?;
    let root = temp.path().canonicalize()?;
    let fleet = Fleet::start_warm(&root, 120)?;
    let idle = NonZeroU64::MIN.saturating_add(4);
    let mut service = cargo_fixture_service(
        &root,
        &fleet,
        None,
        ConnectionLimits {
            idle_request_timeout_secs: idle,
            ..Default::default()
        },
        None,
    )?;
    let config = root.join("direct.toml");
    fs::write(&config, "client_side_mode = false\n")?;
    prepare_overlapping_native_leases(&root)?;

    let spawn = |role: &str| -> Result<Process> {
        let log = root.join(format!("{role}.log"));
        let output = File::create(&log)?;
        let mut command = service.command(executable::sccache());
        command
            .current_dir(root.join(role))
            .args(["--native-rust", "--", "build", "--offline", "--rustc"])
            .arg(seed::read_seed()?.rustc)
            .env("SCCACHE_CONF", &config)
            .env("SCCACHE_EXPERIMENTAL_CANONICAL_RUST", "1")
            .env("RUSTC_WRAPPER", executable::sccache())
            .env("TMPDIR", &root)
            .stdout(output.try_clone()?)
            .stderr(output);
        configure_cargo_fixture_command(&mut command, &root)?;
        Ok(Process {
            child: command.spawn()?,
            log,
        })
    };
    let mut left = spawn("left")?;
    let mut right = spawn("right")?;
    let result = (|| -> Result<()> {
        let start = Instant::now();
        let paths = loop {
            left.check()?;
            right.check()?;
            if let (Ok(left), Ok(right)) = (
                fs::read_to_string(root.join("left.ready")),
                fs::read_to_string(root.join("right.ready")),
            ) {
                break (PathBuf::from(left.trim()), PathBuf::from(right.trim()));
            }
            ensure!(
                start.elapsed() < Duration::from_secs(120),
                "metadata producers timed out"
            );
            thread::sleep(Duration::from_millis(50));
        };
        let left_ref = intermediate_reference(&PinnedInput::open(&paths.0, false)?)?
            .context("left producer did not publish a retained result")?;
        let right_ref = intermediate_reference(&PinnedInput::open(&paths.1, false)?)?
            .context("right producer did not publish a retained result")?;
        assert_ne!(left_ref.session, right_ref.session);
        fs::write(root.join("right.release"), b"")?;
        let status = right.child.wait()?;
        ensure!(
            status.success(),
            "right build failed: {}",
            fs::read_to_string(&right.log)?
        );

        // No requests on the left owner, and no reads of its metadata
        // before this point. Fetch from the actual retained content.
        thread::sleep(Duration::from_secs(idle.get() + 1));
        left.check()?;
        let metadata = fs::read(&paths.0)?;
        assert_eq!(ContentId::of(&metadata), left_ref.blob.id);
        assert_eq!(metadata.len() as u64, left_ref.blob.size);
        Ok(())
    })();
    // Always release the children before waiting, including on assertion errors.
    fs::write(root.join("right.release"), b"")?;
    fs::write(root.join("left.release"), b"")?;
    let left_status = left.child.wait()?;
    let right_status = right.child.wait()?;
    result?;
    ensure!(
        left_status.success(),
        "left consumer failed: {}",
        fs::read_to_string(&left.log)?
    );
    ensure!(
        right_status.success(),
        "right consumer failed: {}",
        fs::read_to_string(&right.log)?
    );
    verify_expired_cargo_leases(&root)?;
    assert_eq!(service.stats()?.dist_errors, 0);
    service.stop()?;
    fleet.finish()?;
    Ok(())
}

fn registry_source_fixture(root: &Path) -> Result<Vec<u8>> {
    let path = root.join("source.tar");
    let mut archive = tar::Builder::new(File::create_new(&path)?);
    for (name, bytes) in [
        ("Cargo.toml", b"[package]\nname = \"leased-source\"\nversion = \"1.0.0\"\nedition = \"2024\"\n[package.metadata.sccache-runtime]\npackages = [\"pkg-config\"]\n[lints.cargo]\nnon_kebab_case_features = \"deny\"\nunknown_lints = \"deny\"\nunused_dependencies = \"deny\"\n[lints.rust]\nunsafe_code = \"deny\"\n".as_slice()),
        ("src/lib.rs", b"mod nested; pub fn answer() -> u32 { nested::answer() }\n".as_slice()),
        ("src/nested.rs", b"pub fn answer() -> u32 { include!(concat!(env!(\"CARGO_MANIFEST_DIR\"), \"/answer.txt\")) }\n".as_slice()),
        ("build.rs", include_bytes!("fixtures/registry-leaf-probe-build.rs").as_slice()),
        ("build/probe.rs", b"pub const OBSERVED: &str = env!(\"LEAF_VALUE\");\n".as_slice()),
        ("answer.txt", b"42\n".as_slice()),
    ] {
        let mut header = tar::Header::new_gnu();
        header.set_mode(0o644);
        header.set_size(u64::try_from(bytes.len())?);
        header.set_cksum();
        archive.append_data(&mut header, format!("leased-source-1.0.0/{name}"), bytes)?;
    }
    drop(archive.into_inner()?);
    let compressed = Command::new("gzip").args(["-n", "-c"]).arg(path).output()?;
    ensure!(compressed.status.success(), "fixture gzip failed");
    Ok(compressed.stdout)
}

fn frontend_fixture_git(root: &Path, args: &[&str]) -> Result<String> {
    let output = Command::new("git")
        .current_dir(root)
        .args([
            "-c",
            "user.name=Fixture",
            "-c",
            "user.email=fixture@example.invalid",
        ])
        .args(args)
        .output()?;
    ensure!(
        output.status.success(),
        "Git fixture: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    Ok(String::from_utf8(output.stdout)?.trim().to_owned())
}

fn frontend_git_source(root: &Path) -> Result<(PathBuf, String, String)> {
    let upstreams = root.join("git-upstreams");
    let child = upstreams.join("child");
    fs::create_dir_all(child.join("src"))?;
    fs::write(
        child.join("Cargo.toml"),
        "[package]\nname='leased-git-child'\nversion='1.0.0'\nedition='2024'\n",
    )?;
    fs::write(child.join("src/lib.rs"), "pub fn offset() -> u32 { 1 }\n")?;
    fs::write(child.join(".sccache-runtime-packages"), "make\n")?;
    frontend_fixture_git(&child, &["init", "--quiet", "--object-format=sha1"])?;
    frontend_fixture_git(&child, &["add", "."])?;
    frontend_fixture_git(&child, &["commit", "--quiet", "-m", "child"])?;
    let child_commit = frontend_fixture_git(&child, &["rev-parse", "HEAD"])?;
    let repo = upstreams.join("parent");
    fs::create_dir_all(repo.join("src"))?;
    fs::write(
        repo.join("Cargo.toml"),
        "[package]\nname='leased-git'\nversion='1.0.0'\nedition='2024'\n[dependencies]\nleased-git-child={path='vendor/child'}\n[lints.cargo]\nunknown_lints='deny'\n[lints.rust]\nunsafe_code='deny'\n",
    )?;
    fs::write(
        repo.join("src/lib.rs"),
        "pub fn offset() -> u32 { leased_git_child::offset() }\n",
    )?;
    frontend_fixture_git(&repo, &["init", "--quiet", "--object-format=sha1"])?;
    fs::write(
        repo.join(".gitmodules"),
        "[submodule \"child\"]\npath = vendor/child\nurl = ../child\n",
    )?;
    fs::create_dir_all(repo.join("vendor/child"))?;
    frontend_fixture_git(
        &repo,
        &[
            "update-index",
            "--add",
            "--cacheinfo",
            &format!("160000,{child_commit},vendor/child"),
        ],
    )?;
    frontend_fixture_git(&repo, &["add", "."])?;
    frontend_fixture_git(&repo, &["commit", "--quiet", "-m", "pinned"])?;
    let commit = frontend_fixture_git(&repo, &["rev-parse", "HEAD"])?;
    let url = url::Url::from_file_path(&repo)
        .map_err(|()| anyhow::anyhow!("invalid Git fixture URL"))?
        .to_string();
    Ok((upstreams, url, commit))
}

fn write_registry_frontend_workspace(
    workspace: &Path,
    checksum: &str,
    git_url: &str,
    commit: &str,
) -> Result<()> {
    fs::create_dir_all(workspace.join("src"))?;
    fs::write(
        workspace.join("Cargo.toml"),
        format!(
            r#"[package]
name = "leased-frontend"
version = "0.1.0"
edition = "2024"
[dependencies]
leased-source = "=1.0.0"
leased-git = {{ git = "{git_url}", rev = "{commit}" }}
"#
        ),
    )?;
    fs::write(
        workspace.join("src/main.rs"),
        b"fn main() { println!(\"{}\", leased_source::answer() + leased_git::offset()); }\n",
    )?;
    fs::write(
        workspace.join("Cargo.lock"),
        format!(
            r#"version = 4

[[package]]
name = "leased-frontend"
version = "0.1.0"
dependencies = ["leased-source", "leased-git"]

[[package]]
name = "leased-source"
version = "1.0.0"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "{checksum}"

[[package]]
name = "leased-git"
version = "1.0.0"
source = "git+{git_url}?rev={commit}#{commit}"
dependencies = ["leased-git-child"]

[[package]]
name = "leased-git-child"
version = "1.0.0"
source = "git+{git_url}?rev={commit}#{commit}"
"#
        ),
    )?;
    Ok(())
}

/// Keep both upstream Cargo global locks exclusive for the entire regression.
struct LockedCargoHome {
    path: PathBuf,
    download: File,
    mutate: File,
}

impl LockedCargoHome {
    fn create(root: &Path) -> Result<Self> {
        let path = root.join("cargo-home");
        fs::create_dir(&path)?;
        let download = File::create_new(path.join(".package-cache"))?;
        let mutate = File::create_new(path.join(".package-cache-mutate"))?;
        download.lock()?;
        mutate.lock()?;
        Ok(Self {
            path,
            download,
            mutate,
        })
    }

    fn verify(self) -> Result<()> {
        assert_eq!(fs::read_dir(&self.path)?.count(), 2);
        // Both independently opened file descriptions must still exclude
        // another Cargo process; explicitly close only after all invocations.
        drop((self.download, self.mutate));
        Ok(())
    }
}

#[derive(Clone, Copy)]
enum FixtureFrontend<'a> {
    Build,
    Preflight(&'a Path),
    Snapshot(&'a Path),
}

fn native_fixture_command(
    service: &LocalService,
    workspace: &Path,
    root: &Path,
    frontend: FixtureFrontend<'_>,
) -> Result<Command> {
    let mut command = service.command("/usr/bin/timeout");
    configure_cargo_fixture_command(&mut command, root)?;
    command
        .arg("240")
        .arg(executable::sccache())
        .current_dir(workspace)
        .env("SCCACHE_CONF", root.join("direct.toml"))
        .env("RUSTC_WRAPPER", executable::sccache())
        .env("TMPDIR", root);
    match frontend {
        FixtureFrontend::Build => {
            command.arg("--native-rust");
        }
        FixtureFrontend::Preflight(snapshot) => {
            command
                .args(["--native-runtime-packages", "--snapshot"])
                .arg(snapshot);
        }
        FixtureFrontend::Snapshot(snapshot) => {
            command.args(["--native-rust", "--snapshot"]).arg(snapshot);
        }
    }
    command
        .args(["--", "--rustc"])
        .arg(seed::read_seed()?.rustc);
    Ok(command)
}

/// Local dependency planning must not require a daemon or a mounted CAS.
/// A real executable action from the same graph still requires a lease.
#[test]
fn native_local_preflight_needs_no_retention_session() -> Result<()> {
    let temp = tempfile::Builder::new()
        .prefix("native-local-preflight-")
        .tempdir_in("/tmp")?;
    let root = temp.path().canonicalize()?;
    let workspace = root.join("workspace");
    let dependency = workspace.join("dependency");
    for package in [&workspace, &dependency] {
        fs::create_dir_all(package.join("src"))?;
        fs::write(package.join("src/lib.rs"), "pub fn value() -> u32 { 42 }\n")?;
    }
    fs::write(
        workspace.join("Cargo.toml"),
        "[package]\nname='local-preflight'\nversion='1.0.0'\nedition='2024'\n[dependencies]\nlocal-dependency={path='dependency'}\n",
    )?;
    fs::write(
        dependency.join("Cargo.toml"),
        "[package]\nname='local-dependency'\nversion='1.0.0'\nedition='2024'\n",
    )?;
    let cargo_home = root.join("cargo-home");
    fs::create_dir(&cargo_home)?;
    let socket = root.join("absent-daemon.sock");
    let rustc = compiler()?;
    let command = || {
        let mut command = Command::new(executable::sccache());
        command
            .env_clear()
            .env("HOME", &root)
            .env("CARGO_HOME", &cargo_home)
            .env("TMPDIR", &root)
            .env("SCCACHE_SERVER_UDS", &socket)
            .env("SCCACHE_NO_AUTO_START_SERVER", "1")
            .current_dir(&workspace);
        command
    };
    let snapshot = root.join("resolution");
    let preflight = command()
        .args(["--native-runtime-packages", "--snapshot"])
        .arg(&snapshot)
        .args(["--", "build", "--offline", "--rustc"])
        .arg(&rustc)
        .output()?;
    ensure!(
        preflight.status.success(),
        "local preflight failed: {}",
        String::from_utf8_lossy(&preflight.stderr)
    );
    assert_eq!(preflight.stdout, [] as [u8; 0]);
    assert!(snapshot.join("resolution").is_file());
    assert!(workspace.join("Cargo.lock").is_file());
    assert!(!socket.exists());
    let metadata = command()
        .args([
            "--native-rust",
            "--",
            "metadata",
            "--locked",
            "--offline",
            "--rustc",
        ])
        .arg(&rustc)
        .output()?;
    ensure!(
        metadata.status.success(),
        "local metadata failed: {}",
        String::from_utf8_lossy(&metadata.stderr)
    );
    let metadata: serde_json::Value = serde_json::from_slice(&metadata.stdout)?;
    assert_eq!(
        metadata["packages"]
            .as_array()
            .context("missing packages")?
            .len(),
        2
    );
    assert!(metadata["resolve"]["units"].is_array());
    assert!(!socket.exists());
    let build = command()
        .args(["--native-rust", "--snapshot"])
        .arg(&snapshot)
        .args(["--", "build", "--locked", "--offline", "--rustc"])
        .arg(&rustc)
        .output()?;
    assert!(!build.status.success());
    assert!(
        String::from_utf8_lossy(&build.stderr).contains("connect to managed intermediate daemon"),
        "unexpected build failure: {}",
        String::from_utf8_lossy(&build.stderr)
    );
    assert!(!socket.exists());
    Ok(())
}

fn verify_consumed_package_lint_arguments(log: &str) -> Result<()> {
    for name in ["leased_source", "leased_git"] {
        let marker = format!("\"--crate-name\", \"{name}\"");
        let arguments = log
            .lines()
            .filter(|line| {
                line.contains("TRACE native_command_arguments") && line.contains(&marker)
            })
            .collect::<Vec<_>>();
        let first = arguments
            .first()
            .context("missing realized dependency compiler arguments")?;
        for line in &arguments {
            ensure!(
                !line.contains("cargo::"),
                "Cargo-only lint reached compiler: {line}"
            );
            ensure!(
                line.contains("\"-D\", \"unsafe_code\""),
                "ordinary Rust lint was removed: {line}"
            );
        }
        eprintln!(
            "consumed immutable package {name} realized argv ({} invocations): {first}",
            arguments.len()
        );
    }
    Ok(())
}

#[test]
#[ignore = "requires Linux FUSE, gzip and the existing isolated native worker fixture"]
#[expect(
    clippy::too_many_lines,
    reason = "exercise cold and concurrent warm registry builds under the same retained lease and trace collector"
)]
fn native_frontend_builds_with_both_cargo_package_locks_exclusively_held() -> Result<()> {
    use sha2::{Digest, Sha256};
    let temp = tempfile::Builder::new()
        .prefix("native-registry-")
        .tempdir_in("/tmp")?;
    let root = temp.path().canonicalize()?;
    let package = registry_source_fixture(&root)?;
    let checksum = sccache::build_runtime::PackageIdentity {
        sha256: Sha256::digest(&package).into(),
        compression: sccache::build_runtime::PackageCompression::Gzip,
    }
    .checksum_hex();
    let upstream = OriginalUpstream::start(BTreeMap::from([(
        "/crates/leased-source/leased-source-1.0.0.crate".into(),
        package,
    )]))?;
    let fleet = Fleet::start_isolated(
        &root,
        BTreeMap::from([(
            "crates".into(),
            server::PackageUpstream {
                origin: upstream.origin.clone(),
                timeout_secs: 30,
            },
        )]),
        sccache::build_runtime::PackageTransferCost::default(),
        None,
        120,
        Some(seed::fixture_storage()?),
    )?;
    let collector = TraceCollector::start()?;
    let mut service = cargo_fixture_service(
        &root,
        &fleet,
        None,
        ConnectionLimits::default(),
        Some(trace_config(&root, &collector.endpoint, "planned-client")),
    )?;
    let workspace = root.join("workspace");
    let (git_upstreams, git_url, commit) = frontend_git_source(&root)?;
    write_registry_frontend_workspace(&workspace, &checksum, &git_url, &commit)?;
    let cargo_home = LockedCargoHome::create(&root)?;
    fs::write(root.join("direct.toml"), "client_side_mode = false\n")?;
    let command = |frontend| -> Result<Command> {
        let mut command = native_fixture_command(&service, &workspace, &root, frontend)?;
        command.env("CARGO_HOME", &cargo_home.path);
        Ok(command)
    };
    let snapshot = root.join("native-resolution");
    let preflight = command(FixtureFrontend::Preflight(&snapshot))?
        .args(["build", "--locked"])
        .output()?;
    ensure!(
        preflight.status.success(),
        "native preflight failed: {}",
        String::from_utf8_lossy(&preflight.stderr)
    );
    assert_eq!(preflight.stdout, b"make\npkg-config\n");
    assert!(snapshot.join("resolution").is_file());
    assert_eq!(fs::read_dir(snapshot.join("git-objects"))?.count(), 2);
    fs::remove_dir_all(git_upstreams)?;
    assert_eq!(upstream.count(), 1);
    let build = |target: &str| -> Result<()> {
        let target = root.join(target);
        let output = command(FixtureFrontend::Snapshot(&snapshot))?
            .env("SCCACHE_LOG", "sccache::rust_build=debug")
            .args(["build", "--locked", "--offline", "--target-dir"])
            .arg(&target)
            .output()?;
        ensure!(
            output.status.success(),
            "native build failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        ensure!(
            String::from_utf8_lossy(&output.stderr).contains("Reused native resolution snapshot"),
            "native build did not reuse preflight resolution: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        let result = Command::new(target.join("debug/leased-frontend")).output()?;
        ensure!(result.status.success(), "native frontend binary failed");
        assert_eq!(result.stdout, b"43\n");
        Ok(())
    };
    build("cold")?;
    let cold = service.stats()?;
    thread::scope(|scope| -> Result<()> {
        let left = scope.spawn(|| build("warm-left"));
        let right = scope.spawn(|| build("warm-right"));
        left.join()
            .map_err(|_| anyhow::anyhow!("left native build panicked"))??;
        right
            .join()
            .map_err(|_| anyhow::anyhow!("right native build panicked"))?
    })?;
    let warm = service.stats()?;
    assert_eq!(upstream.count(), 1);
    assert_eq!(warm.dist_errors, 0);
    assert!(warm.cache_hits.all() > cold.cache_hits.all());
    cargo_home.verify()?;
    service.stop()?;
    // The node flushes complete request traces on shutdown. The immutable
    // package must have one cold execution and two warm cache-hit requests,
    // none of which spawned the origin dependency compiler.
    let registry_roots = |spans: &[opentelemetry_proto::tonic::trace::v1::Span], name: &str| {
        spans
            .iter()
            .filter(|span| {
                span.name == "compile"
                    && span.parent_span_id.is_empty()
                    && trace_attribute(span, "sccache.output").as_deref() == Some(name)
            })
            .map(|span| span.trace_id.clone())
            .collect::<std::collections::BTreeSet<_>>()
    };
    let node_log = fs::read_to_string(root.join("node.log"))?;
    verify_consumed_package_lint_arguments(&node_log)?;
    for line in node_log
        .lines()
        .filter(|line| line.contains("registry leaf:"))
        .take(32)
    {
        eprintln!("{line}");
    }
    let cases = [("leased_source", 1_usize), ("nested_leaf", 2)];
    let mut spans = collector.collect(|spans| {
        cases
            .iter()
            .all(|(name, distinct)| registry_roots(spans, name).len() == 3 * distinct)
    })?;
    spans.extend(collector.receiver.try_iter().flatten());
    for (name, distinct) in cases {
        let roots = registry_roots(&spans, name);
        assert_eq!(roots.len(), 3 * distinct, "{name}");
        let mut by_key = BTreeMap::<String, BTreeMap<String, usize>>::new();
        for span in &spans {
            if roots.contains(&span.trace_id) {
                assert_ne!(
                    span.name, "rust_discovery_compiler",
                    "{name}: registry action spawned local discovery"
                );
                assert_ne!(
                    span.name, "rust_dependency_discovery",
                    "{name}: registry action entered generic discovery"
                );
                if span.name == "compile" && span.parent_span_id.is_empty() {
                    assert!(trace_attribute(span, "sccache.omitted_intervals").is_none());
                    let key = trace_attribute(span, "sccache.action_key")
                        .context("missing registry action key")?;
                    let outcome = trace_attribute(span, "sccache.outcome")
                        .context("missing registry outcome")?;
                    *by_key.entry(key).or_default().entry(outcome).or_default() += 1;
                }
            }
        }
        assert_eq!(by_key.len(), distinct, "{name}: {by_key:?}");
        for (key, outcomes) in &by_key {
            assert_eq!(
                outcomes,
                &BTreeMap::from([("worker".to_owned(), 1), ("hit".to_owned(), 2)]),
                "{name}: {key} {by_key:?}"
            );
        }
    }
    fleet.finish()?;
    Ok(())
}

/// Execute the actual frontend against the same isolated native worker used by
/// the other distributed regressions. Do not select whatever sccache happens
/// to be installed in the runner's PATH.
fn run_native_plan_fixture(
    service: &LocalService,
    workspace: &Path,
    root: &Path,
    arguments: &[&str],
) -> Result<std::process::Output> {
    let output = native_fixture_command(service, workspace, root, FixtureFrontend::Build)?
        .args(arguments)
        .output()?;
    ensure!(
        output.status.success(),
        "native fixture {arguments:?} failed: {}\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    Ok(output)
}

fn verify_native_links_override(service: &LocalService, root: &Path) -> Result<()> {
    let workspace = root.join("links-override");
    fs::create_dir(&workspace)?;
    let fixture = Path::new(".").join("tests/fixtures/native-links-override");
    ensure!(
        Command::new("cp")
            .arg("-a")
            .arg(fixture.join("."))
            .arg(&workspace)
            .status()?
            .success(),
        "copy configured script fixture"
    );
    let rustc = Command::new("rustc").arg("-vV").output()?;
    ensure!(rustc.status.success(), "locate fixture host target");
    let version = std::str::from_utf8(&rustc.stdout)?;
    let host = version
        .lines()
        .find_map(|line| line.strip_prefix("host: "))
        .context("missing fixture host triple")?;
    fs::create_dir(workspace.join(".cargo"))?;
    fs::write(
        workspace.join(".cargo/config.toml"),
        format!(
            r#"
[target.{host}.fixture]
rustc-env = {{ OVERRIDE = "configured" }}
token = "configured"
rustc-link-search = ["/unused/first", "native=relative", "/unused/second"]
rustc-link-lib = ["static=fixture"]
rustc-flags = "-L /unused/flags"
rustc-cfg = ['custom="value"']
"#
        ),
    )?;
    // A valid empty archive exists only relative to the workspace root,
    // not to the native dependency's package directory.
    fs::create_dir(workspace.join("relative"))?;
    fs::write(workspace.join("relative/libfixture.a"), b"!<arch>\n")?;
    run_native_plan_fixture(service, &workspace, root, &["build", "--offline"])?;
    let output = Command::new(workspace.join("target/debug/override-app")).output()?;
    ensure!(
        output.status.success(),
        "configured script fixture binary failed"
    );
    let stdout = std::str::from_utf8(&output.stdout)?;
    ensure!(
        stdout
            .strip_prefix("configured ")
            .is_some_and(|path| !path.trim().is_empty()),
        "configured script did not supply environment and OUT_DIR: {stdout}"
    );
    Ok(())
}

fn verify_native_source_fix(service: &LocalService, root: &Path) -> Result<()> {
    let workspace = root.join("source-fix");
    fs::create_dir_all(workspace.join("src"))?;
    fs::create_dir_all(workspace.join("dep/src"))?;
    fs::write(
        workspace.join("Cargo.toml"),
        "[package]\nname='native-fix'\nversion='0.1.0'\nedition='2024'\n[dependencies]\nfix-dep={path='dep'}\n",
    )?;
    fs::write(
        workspace.join("dep/Cargo.toml"),
        "[package]\nname='fix-dep'\nversion='0.1.0'\nedition='2024'\n",
    )?;
    let dependency = workspace.join("dep/src/lib.rs");
    let source = workspace.join("src/lib.rs");
    let dependency_source = "pub fn answer() -> u32 { let mut value = 42; value }";
    fs::write(&dependency, dependency_source)?;
    fs::write(
        &source,
        "pub fn answer() -> u32 { let mut value = fix_dep::answer(); value }",
    )?;
    run_native_plan_fixture(service, &workspace, root, &["fix", "--offline", "--lib"])?;
    assert_eq!(fs::read_to_string(&dependency)?, dependency_source);
    assert_eq!(
        fs::read_to_string(&source)?,
        "pub fn answer() -> u32 { let value = fix_dep::answer(); value }"
    );
    Ok(())
}

fn run_native_plan_executable_tests(
    run: impl Fn(&[&str]) -> Result<std::process::Output>,
    workspace: &Path,
) -> Result<()> {
    let arguments = [
        "test",
        "--locked",
        "--offline",
        "--test",
        "executable",
        "--no-doc",
    ];
    run(&arguments)?;
    // An executing test must not reference the old public binary.
    // Remove it so an incorrect cached literal cannot accidentally pass.
    fs::remove_file(workspace.join("target/debug/native-plan-fixture"))?;
    run(&[arguments.as_slice(), &["--target-dir", "alternate-target"]].concat())?;
    assert!(!workspace.join("alternate-target").exists());
    Ok(())
}

#[test]
#[ignore = "requires real FUSE, pinned rustdoc and an isolated distributed test fleet"]
fn planned_docs_render_the_selected_same_name_target() -> Result<()> {
    let temp = tempfile::Builder::new()
        .prefix("planned-same-name-docs-")
        .tempdir_in("/tmp")?;
    let root = temp.path().canonicalize()?;
    let fleet = Fleet::start_warm(&root, 120)?;
    let mut service =
        cargo_fixture_service(&root, &fleet, None, ConnectionLimits::default(), None)?;
    fs::write(root.join("direct.toml"), "client_side_mode = false\n")?;
    let workspace = root.join("workspace");
    let source = workspace.join("src");
    fs::create_dir_all(source.join("bin"))?;
    fs::write(
        workspace.join("Cargo.toml"),
        "[workspace]\nresolver='3'\n[package]\nname='same-name'\nversion='0.1.0'\nedition='2024'\n",
    )?;
    fs::write(
        workspace.join("Cargo.lock"),
        "version = 4\n\n[[package]]\nname = \"same-name\"\nversion = \"0.1.0\"\n",
    )?;
    fs::write(
        source.join("lib.rs"),
        "//! LibraryMarkerUnique\npub fn answer() -> u8 { 42 }\n",
    )?;
    fs::write(
        source.join("main.rs"),
        "//! BinaryMarkerUnique\nfn main() { assert_eq!(same_name::answer(), 42); }\n",
    )?;
    fs::write(
        source.join("bin/extra-tool.rs"),
        "//! ExtraMarkerUnique\nfn main() {}\n",
    )?;
    for (directory, selector, wanted, unwanted) in [
        (
            "default",
            &[][..],
            "LibraryMarkerUnique",
            "BinaryMarkerUnique",
        ),
        (
            "explicit",
            &["--bin", "same-name"][..],
            "BinaryMarkerUnique",
            "LibraryMarkerUnique",
        ),
    ] {
        let target = root.join(directory);
        let output = native_fixture_command(&service, &workspace, &root, FixtureFrontend::Build)?
            .env("RUSTDOCFLAGS", "-D warnings")
            .args(["doc", "--locked", "--workspace", "--no-deps", "--offline"])
            .args(selector)
            .arg("--target-dir")
            .arg(&target)
            .output()?;
        ensure!(
            output.status.success(),
            "native docs {directory}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        let html = fs::read_to_string(target.join("doc/same_name/index.html"))?;
        assert!(html.contains(wanted), "{directory}: missing {wanted}");
        assert!(!html.contains(unwanted), "{directory}: found {unwanted}");
        let other = target.join("doc/extra_tool/index.html");
        if selector.is_empty() {
            assert!(fs::read_to_string(other)?.contains("ExtraMarkerUnique"));
        } else {
            assert!(!other.try_exists()?);
        }
    }
    assert_eq!(service.stats()?.dist_errors, 0);
    service.stop()?;
    fleet.finish()?;
    Ok(())
}

#[test]
#[ignore = "requires real FUSE, pinned Clippy, and an isolated distributed test fleet"]
fn planned_clippy_executes_with_external_policy() -> Result<()> {
    let temp = tempfile::Builder::new()
        .prefix("planned-clippy-policy-")
        .tempdir_in("/tmp")?;
    let root = temp.path().canonicalize()?;
    let fleet = Fleet::start_warm(&root, 120)?;
    let mut service =
        cargo_fixture_service(&root, &fleet, None, ConnectionLimits::default(), None)?;
    fs::write(root.join("direct.toml"), "client_side_mode = false\n")?;
    let project = root.join("workspace");
    let home = root.join("home");
    let policy = root.join("external-provider");
    fs::create_dir_all(project.join("src"))?;
    fs::create_dir(&home)?;
    fs::create_dir(&policy)?;
    fs::write(
        project.join("Cargo.toml"),
        "[package]\nname='policy-test'\nversion='0.1.0'\nedition='2024'\n",
    )?;
    fs::write(
        project.join("Cargo.lock"),
        "version = 4\n\n[[package]]\nname = \"policy-test\"\nversion = \"0.1.0\"\n",
    )?;
    fs::write(
        project.join("src/lib.rs"),
        "pub fn value() -> u8 { let sample_for_lint = 42; sample_for_lint }\n",
    )?;
    // Keep an actual traversal component: do not normalize an observed input in the test.
    let entry = root.join("provider-entry");
    fs::create_dir(&entry)?;
    let traversed = entry.join("..").join("external-provider");
    assert_eq!(traversed.canonicalize()?, policy);
    for (name, spelling, success) in [
        ("unused_name", &policy, true),
        ("unused_name", &traversed, true),
        ("sample_for_lint", &traversed, false),
        ("unused_name", &traversed, true),
    ] {
        fs::write(
            policy.join("clippy.toml"),
            format!("disallowed-names = [\"{name}\"]\n"),
        )?;
        let output = native_fixture_command(&service, &project, &root, FixtureFrontend::Build)?
            .env("CLIPPY_CONF_DIR", spelling)
            .env("CARGO_HOME", &home)
            .env_remove("CARGO_BUILD_BUILD_DIR")
            .env("CARGO_TARGET_DIR", project.join("target"))
            .args([
                "clippy",
                "--locked",
                "--offline",
                "--lib",
                "--",
                "-Dclippy::disallowed_names",
            ])
            .output()?;
        let diagnostic = String::from_utf8_lossy(&output.stderr);
        assert_eq!(output.status.success(), success, "{diagnostic}");
        if !success {
            assert!(
                diagnostic.contains("disallowed") && diagnostic.contains("sample_for_lint"),
                "{diagnostic}"
            );
            assert!(!diagnostic.contains("failed to read"), "{diagnostic}");
        }
    }
    let stats = service.stats()?;
    assert!(stats.dist_compiles.values().sum::<usize>() > 0);
    assert_eq!(stats.dist_errors, 0);
    service.stop()?;
    fleet.finish()?;
    Ok(())
}

#[test]
#[ignore = "requires real FUSE and an isolated distributed test fleet"]
fn native_planned_literal_macro_includes_track_content() -> Result<()> {
    let temp = tempfile::Builder::new()
        .prefix("native-macro-includes-")
        .tempdir_in("/tmp")?;
    let root = temp.path().canonicalize()?;
    let fleet = Fleet::start_warm(&root, 120)?;
    let mut service =
        cargo_fixture_service(&root, &fleet, None, ConnectionLimits::default(), None)?;
    fs::write(root.join("direct.toml"), "client_side_mode = false\n")?;
    let workspace = root.join("workspace");
    let fixtures = workspace.join("src/fixtures/disconnected");
    fs::create_dir_all(&fixtures)?;
    let repeated_fixtures = workspace.join("validation/fixtures");
    fs::create_dir_all(&repeated_fixtures)?;
    fs::write(
        workspace.join("Cargo.toml"),
        "[package]\nname='literal-capture'\nversion='0.1.0'\nedition='2024'\n[features]\ndefault=['relief']\nrelief=[]\n",
    )?;
    fs::write(
        workspace.join("Cargo.lock"),
        "version = 4\n\n[[package]]\nname = \"literal-capture\"\nversion = \"0.1.0\"\n",
    )?;
    fs::write(
        workspace.join("src/main.rs"),
        r#"
        fn main() {
            macro_rules! capture {
                ($phase:literal, $name:literal) => { (
                    include_bytes!(concat!("fixtures/", $phase, "/", $name, ".bin")),
                    include_str!(concat!("fixtures/", $phase, "/", $name, ".seq")),
                ) };
            }
            macro_rules! phase {
                ($name:literal, $present:literal, $pending:literal) => {
                    (capture!($name, "throughput"), $present, $pending)
                };
            }
            #[cfg(feature = "relief")]
            macro_rules! fixtures {
                ($($name:ident => $fixture:literal),+ $(,)?) => {
                    $( fn $name() -> &'static [u8] {
                        include_bytes!(concat!("../validation/fixtures/", $fixture))
                    } )+
                };
            }
            #[cfg(feature = "relief")]
            fixtures! {
                first_fixture => "first.step",
                second_fixture => "second.step",
            }
            let ((packet, sequence), present, pending) = phase!("disconnected", false, 1);
            println!("{}:{sequence}:{present}:{pending}:{}:{}", std::str::from_utf8(packet).unwrap(), std::str::from_utf8(first_fixture()).unwrap(), std::str::from_utf8(second_fixture()).unwrap());
        }
        "#,
    )?;
    let packet = fixtures.join("throughput.bin");
    let sequence = fixtures.join("throughput.seq");
    let sibling = fixtures.join("unrelated.bin");
    fs::write(&packet, b"before")?;
    fs::write(&sequence, b"7")?;
    fs::write(&sibling, b"unused")?;
    let first_fixture = repeated_fixtures.join("first.step");
    let second_fixture = repeated_fixtures.join("second.step");
    fs::write(&first_fixture, b"one")?;
    fs::write(&second_fixture, b"two")?;
    let run = |expected: &[u8]| -> Result<sccache::server::ServerStats> {
        run_native_plan_fixture(
            &service,
            &workspace,
            &root,
            &["build", "--locked", "--offline"],
        )?;
        let result = Command::new(workspace.join("target/debug/literal-capture")).output()?;
        assert!(result.status.success());
        assert_eq!(result.stdout, expected);
        // A fresh intermediate tree must consult the action cache.
        fs::remove_dir_all(workspace.join("target"))?;
        service.stats()
    };
    let executed =
        |stats: &sccache::server::ServerStats| stats.dist_compiles.values().sum::<usize>();
    let before = service.stats()?;
    let cold = run(b"before:7:false:1:one:two\n")?;
    assert!(executed(&cold) > executed(&before));

    fs::write(&sibling, b"ignore")?;
    let warm = run(b"before:7:false:1:one:two\n")?;
    assert_eq!(executed(&warm), executed(&cold));
    assert!(warm.cache_hits.all() > cold.cache_hits.all());

    fs::write(&packet, b"change")?;
    let changed_packet = run(b"change:7:false:1:one:two\n")?;
    assert!(executed(&changed_packet) > executed(&warm));

    fs::write(&sequence, b"8")?;
    let changed_sequence = run(b"change:8:false:1:one:two\n")?;
    assert!(executed(&changed_sequence) > executed(&changed_packet));
    fs::write(&first_fixture, b"new")?;
    let changed_repeated_fixture = run(b"change:8:false:1:new:two\n")?;
    assert!(executed(&changed_repeated_fixture) > executed(&changed_sequence));
    assert_eq!(changed_repeated_fixture.dist_errors, before.dist_errors);
    service.stop()?;
    fleet.finish()?;
    Ok(())
}

#[test]
#[ignore = "requires real FUSE and an isolated distributed test fleet"]
fn native_frontend_build_scripts_proc_macros_and_content_invalidation() -> Result<()> {
    let temp = tempfile::Builder::new()
        .prefix("native-plan-")
        .tempdir_in("/tmp")?;
    let root = temp.path().canonicalize()?;
    let fleet = Fleet::start_warm(&root, 120)?;
    let mut service =
        cargo_fixture_service(&root, &fleet, None, ConnectionLimits::default(), None)?;
    fs::write(root.join("direct.toml"), "client_side_mode = false\n")?;
    let fixture = Path::new(".").join("tests/fixtures/native-plan");
    let workspace = root.join("workspace");
    fs::create_dir(&workspace)?;
    let copied = Command::new("cp")
        .arg("-a")
        .arg(fixture.join("."))
        .arg(&workspace)
        .status()?;
    ensure!(copied.success(), "copy native planner fixture");
    let run = |arguments: &[&str]| run_native_plan_fixture(&service, &workspace, &root, arguments);
    let verify = |expected: &[u8]| -> Result<()> {
        let output = Command::new(workspace.join("target/debug/native-plan-fixture")).output()?;
        ensure!(output.status.success(), "native fixture executable failed");
        assert_eq!(output.stdout, expected);
        Ok(())
    };
    run(&["build", "--locked", "--offline"])?;
    verify(b"native-plan-ok\n")?;
    run(&["check", "--locked", "--offline", "--all-targets"])?;
    run_native_plan_executable_tests(run, &workspace)?;
    let source = workspace.join("src/main.rs");
    let modified = fs::metadata(&source)?.modified()?;
    let previous = fs::read_to_string(&source)?;
    let changed = previous.replace("native-plan-ok", "native-plan-OK");
    assert_eq!(previous.len(), changed.len());
    fs::write(&source, changed)?;
    File::open(&source)?.set_times(fs::FileTimes::new().set_modified(modified))?;
    run(&["build", "--locked", "--offline"])?;
    verify(b"native-plan-OK\n")?;
    fs::remove_file(workspace.join("Cargo.lock"))?;
    run(&["build", "--offline"])?;
    assert!(workspace.join("Cargo.lock").is_file());
    verify(b"native-plan-OK\n")?;
    verify_native_links_override(&service, &root)?;
    verify_native_source_fix(&service, &root)?;
    assert_eq!(service.stats()?.dist_errors, 0);
    service.stop()?;
    fleet.finish()?;
    Ok(())
}

/// A dependency-free Cargo graph exercises actual generated inputs and native
/// libraries, rather than assuming every intermediate is a plain Rust rlib.
fn write_mixed_cargo_graph(workspace: &Path) -> Result<()> {
    for directory in ["src", "dep/src", "dep/resources/nested", "mac/src"] {
        fs::create_dir_all(workspace.join(directory))?;
    }
    for (path, contents) in [
        (
            "Cargo.toml",
            r#"[package]
name = "leased-mixed-app"
version = "0.1.0"
edition = "2024"
[dependencies]
leased-mixed-dep = { path = "dep" }
"#,
        ),
        (
            "dep/Cargo.toml",
            r#"[package]
name = "leased-mixed-dep"
version = "0.1.0"
edition = "2024"
[dependencies]
leased-mixed-mac = { path = "../mac" }
"#,
        ),
        (
            "mac/Cargo.toml",
            r#"[package]
name = "leased-mixed-mac"
version = "0.1.0"
edition = "2024"
[lib]
proc-macro = true
"#,
        ),
        (
            "mac/src/lib.rs",
            r"extern crate proc_macro;
#[proc_macro]
pub fn identity(input: proc_macro::TokenStream) -> proc_macro::TokenStream { input }
",
        ),
        (
            "dep/native.c",
            "unsigned native_value(void) { return 7; }\n",
        ),
        ("dep/resources/nested/value.txt", "42"),
        (
            "dep/build.rs",
            r#"use std::{env, fs, path::PathBuf, process::Command};
fn main() {
    let manifest = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let resource = manifest.join("resources/nested/value.txt");
    assert_eq!(fs::read_to_string(&resource).unwrap(), "42");
    println!("cargo:rerun-if-changed={}", resource.display());
    println!("cargo:rerun-if-changed=native.c");
    let out = PathBuf::from(env::var_os("OUT_DIR").unwrap());
    assert!(Command::new(env::var_os("RUSTC_WRAPPER").unwrap())
        .args(["/usr/bin/gcc", "-O2", "-c", "native.c", "-o"])
        .arg(out.join("native.o")).status().unwrap().success());
    assert!(Command::new("/usr/bin/ar").arg("crs")
        .arg(out.join("libnative.a")).arg(out.join("native.o"))
        .status().unwrap().success());
    fs::write(out.join("generated.rs"), "const FACTOR: u32 = 6;").unwrap();
    println!("cargo:rustc-link-search=native={}", out.display());
    println!("cargo:rustc-link-lib=static=native");
}
"#,
        ),
        (
            "dep/src/lib.rs",
            r#"include!(concat!(env!("OUT_DIR"), "/generated.rs"));
unsafe extern "C" { fn native_value() -> u32; }
pub fn answer() -> u32 {
    leased_mixed_mac::identity!(FACTOR * unsafe { native_value() })
}
"#,
        ),
        (
            "src/main.rs",
            r#"fn main() { println!("{}", leased_mixed_dep::answer()); }
#[test]
fn actual_native_link() { assert_eq!(leased_mixed_dep::answer(), 42); }
"#,
        ),
    ] {
        fs::write(workspace.join(path), contents)?;
    }
    Ok(())
}

fn run_mixed_cargo(
    service: &LocalService,
    workspace: &Path,
    root: &Path,
    target: &Path,
    subcommands: &[&str],
) -> Result<()> {
    for &subcommand in subcommands {
        let output = native_fixture_command(service, workspace, root, FixtureFrontend::Build)?
            .args([subcommand, "--offline"])
            .arg("--target-dir")
            .arg(target)
            .output()?;
        ensure!(
            output.status.success(),
            "mixed native {subcommand} failed for {}: {}\n{}",
            target.display(),
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        if subcommand == "test" {
            ensure!(
                String::from_utf8_lossy(&output.stdout).contains("1 passed"),
                "native-linked unit test was not executed"
            );
        }
    }
    let result = Command::new(target.join("debug/leased-mixed-app")).output()?;
    assert!(result.status.success());
    assert_eq!(result.stdout, b"42\n");
    Ok(())
}

fn run_parallel_warm_cargo(service: &LocalService, workspace: &Path, root: &Path) -> Result<()> {
    let warm_left = root.join("warm-left");
    let warm_right = root.join("warm-right");
    // Both independent targets still build the same complete graph concurrently.
    // Exercise both test frontends across those sessions rather than running
    // both frontends on both targets and rebuilding the same test graph twice.
    thread::scope(|scope| -> Result<()> {
        let left = scope
            .spawn(|| run_mixed_cargo(service, workspace, root, &warm_left, &["build", "test"]));
        let right = scope
            .spawn(|| run_mixed_cargo(service, workspace, root, &warm_right, &["build", "test"]));
        let left = left
            .join()
            .map_err(|_| anyhow::anyhow!("left Cargo session panicked"))?;
        let right = right
            .join()
            .map_err(|_| anyhow::anyhow!("right Cargo session panicked"))?;
        left?;
        right
    })
}

fn run_cold_mixed_cargo(
    service: &LocalService,
    workspace: &Path,
    root: &Path,
    cold_target: &Path,
    provenance: &Path,
) -> Result<cargo_traffic::Traffic> {
    run_mixed_cargo(service, workspace, root, cold_target, &["build"])?;
    let cold_build_traffic = cargo_traffic::Traffic::read(root)?;
    cold_build_traffic.report("cold build", &cargo_traffic::Traffic::default());
    cargo_traffic::verify_retained_dependency(
        provenance.to_path_buf(),
        &cold_target.join("debug/leased-mixed-app"),
        &cold_build_traffic,
    )?;
    run_mixed_cargo(service, workspace, root, cold_target, &["test"])?;
    let cold_traffic = cargo_traffic::Traffic::read(root)?;
    cold_traffic.report("cold test", &cold_build_traffic);
    Ok(cold_traffic)
}

#[test]
#[ignore = "requires Linux FUSE, GCC, ar and an isolated distributed test fleet"]
fn native_leased_intermediates_support_parallel_mixed_graphs() -> Result<()> {
    let temp = tempfile::Builder::new()
        .prefix("native-mixed-cargo-")
        .tempdir_in("/tmp")?;
    let root = temp.path().canonicalize()?;
    let fleet = Fleet::start_warm(&root, 120)?;
    let provenance = root.join("provenance");
    let mut service = cargo_fixture_service(
        &root,
        &fleet,
        Some(provenance.clone()),
        ConnectionLimits::default(),
        None,
    )?;
    let workspace = root.join("workspace");
    write_mixed_cargo_graph(&workspace)?;
    fs::write(root.join("direct.toml"), "client_side_mode = false\n")?;
    let cold_target = root.join("cold");
    let cold_traffic =
        run_cold_mixed_cargo(&service, &workspace, &root, &cold_target, &provenance)?;
    let cold = service.stats()?;
    let cold_evidence = cargo_traffic::ExecutionEvidence::read(&provenance)?;
    assert_eq!(cold.dist_errors, 0);
    assert!(cold.dist_compiles.values().sum::<usize>() >= 3);
    run_parallel_warm_cargo(&service, &workspace, &root)?;
    let warm = service.stats()?;
    let warm_traffic = cargo_traffic::Traffic::read(&root)?;
    warm_traffic.report("two concurrent warm", &cold_traffic);
    assert_eq!(warm.dist_errors, 0);
    assert!(warm.cache_hits.all() >= cold.cache_hits.all() + 4);
    let warm_evidence = cargo_traffic::ExecutionEvidence::read(&provenance)?;
    let executions =
        |stats: &sccache::server::ServerStats| stats.dist_compiles.values().sum::<usize>();
    warm_evidence.verify_reuse(
        &cold_evidence,
        executions(&warm) - executions(&cold),
        &root.join("node.log"),
    )?;
    verify_expired_cargo_leases(&root)?;
    verify_native_compile_only_export(&service, &workspace, &root)?;
    assert_eq!(service.stats()?.dist_errors, 0);
    let start = Instant::now();
    cargo_leased_intermediates_recreate_target(&service, &root, &root, None)?;
    eprintln!(
        "pure Rust target recreation elapsed {:.2?}",
        start.elapsed()
    );
    service.stop()?;
    fleet.finish()?;
    Ok(())
}

struct DirectCompilerFixture<'a> {
    service: &'a LocalService,
    root: &'a Path,
    cwd: &'a Path,
    rustc: PathBuf,
    direct: PathBuf,
}

impl DirectCompilerFixture<'_> {
    /// Keep the exact key evidence from failed cross-invocation contracts.
    fn verify_action(&self, output: &std::process::Output, expected: (&str, &str)) -> Result<()> {
        let actual = action_report(output)?;
        if (actual.0.as_str(), actual.1.as_str()) != expected {
            if let Some(process) = &self.service.process {
                for line in fs::read_to_string(&process.log)?.lines().filter(|line| {
                    line.contains("native action")
                        || line.contains("Native action")
                        || line.contains("Canonical source")
                        || line.contains("Source filename projection mismatch")
                        || line.contains("projected preprocessing")
                }) {
                    eprintln!("{line}");
                }
            }
            anyhow::bail!("expected action {expected:?}, got {actual:?}");
        }
        Ok(())
    }

    fn run(
        &self,
        compiler: &Path,
        args: &[&str],
        input: Option<&[u8]>,
    ) -> Result<std::process::Output> {
        self.run_configured(compiler, args, input, |_| {})
    }

    fn run_configured(
        &self,
        compiler: &Path,
        args: &[&str],
        input: Option<&[u8]>,
        configure: impl FnOnce(&mut Command),
    ) -> Result<std::process::Output> {
        let output = self.run_raw(compiler, args, input, configure)?;
        if !output.status.success() {
            if let Some(process) = &self.service.process {
                let status = fs::read_to_string(format!("/proc/{}/status", process.child.id()));
                eprintln!("origin node process: {status:?}");
                let stat = fs::read_to_string(format!("/proc/{}/stat", process.child.id()));
                eprintln!("origin node stat (last field is wait status): {stat:?}");
                let memory = fs::read_to_string("/sys/fs/cgroup/memory.events");
                eprintln!("cgroup memory events: {memory:?}");
                eprintln!("origin node log: {}", fs::read_to_string(&process.log)?);
            }
            anyhow::bail!(
                "{args:?} failed: {}",
                String::from_utf8_lossy(&output.stderr)
            );
        }
        Ok(output)
    }

    fn run_raw(
        &self,
        compiler: &Path,
        args: &[&str],
        input: Option<&[u8]>,
        configure: impl FnOnce(&mut Command),
    ) -> Result<std::process::Output> {
        use std::io::Write as _;
        let mut command = self.service.command(executable::sccache());
        command
            .arg(compiler)
            .args(args)
            .current_dir(self.cwd)
            .env("SCCACHE_CONF", &self.direct);
        configure_cargo_fixture_command(&mut command, self.root)?;
        command.env("SCCACHE_LOG", "sccache::native_action=info");
        configure(&mut command);
        command
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .stdin(if input.is_some() {
                Stdio::piped()
            } else {
                Stdio::null()
            });
        let mut child = command.spawn()?;
        if let Some(input) = input {
            child
                .stdin
                .take()
                .context("missing stdin")?
                .write_all(input)?;
        }
        Ok(child.wait_with_output()?)
    }
}

fn direct_compiler_fixture(
    toolchain: Option<&str>,
    test: impl FnOnce(&DirectCompilerFixture<'_>) -> Result<()>,
) -> Result<()> {
    direct_compiler_fixture_with_inputs(toolchain, FixtureInputs::SeededInstallation, test)
}

#[derive(Clone, Copy)]
enum FixtureInputs {
    SeededInstallation,
    DiscoveredOnDemand,
}

fn direct_compiler_fixture_with_inputs(
    toolchain: Option<&str>,
    inputs: FixtureInputs,
    test: impl FnOnce(&DirectCompilerFixture<'_>) -> Result<()>,
) -> Result<()> {
    let mut compiler = toolchain.map_or_else(
        || Command::new("rustc"),
        |toolchain| {
            let mut command = Command::new("rustup");
            command.args(["run", toolchain, "rustc"]);
            command
        },
    );
    let rustc = compiler.args(["--print", "sysroot"]).output()?;
    ensure!(
        rustc.status.success(),
        "discover compiler sysroot: {}",
        String::from_utf8_lossy(&rustc.stderr)
    );
    let rustc = PathBuf::from(String::from_utf8(rustc.stdout)?.trim()).join("bin/rustc");
    let temp = tempfile::Builder::new()
        .prefix("native-driver-outputs-")
        .tempdir_in("/tmp")?;
    let root = temp.path().canonicalize()?;
    // Both modes start with cold action/result indices. Only contracts
    // exercising broad compiler installations need the large shared seed.
    let fleet = match inputs {
        FixtureInputs::SeededInstallation => Fleet::start_warm(&root, 1200)?,
        FixtureInputs::DiscoveredOnDemand => Fleet::start_with_trace(
            &root,
            BTreeMap::new(),
            sccache::build_runtime::PackageTransferCost::default(),
            None,
            1200,
        )?,
    };
    let mut service =
        cargo_fixture_service(&root, &fleet, None, ConnectionLimits::default(), None)?;
    // /tmp is always writable in the worker sandbox and would mask missing
    // private scratch declarations. The project directory is writable in
    // both the managed read-only build image and ordinary CI environments.
    let sources = tempfile::Builder::new()
        .prefix(".native-driver-sources-")
        .tempdir_in(std::env::current_dir()?)?;
    let cwd = sources.path().canonicalize()?;
    let direct = root.join("direct-config.toml");
    fs::write(&direct, "client_side_mode = false\n")?;
    test(&DirectCompilerFixture {
        service: &service,
        root: &root,
        cwd: &cwd,
        rustc,
        direct,
    })?;
    service.stop()?;
    fleet.finish()?;
    Ok(())
}

// Keep the expensive fleet and compiler installations alive between compatible
// contracts, but give each stage an independent checkout and output directory.
// These stages do not assert absolute cache counters or require a cold worker.
type DirectCompilerStage = (&'static str, fn(&DirectCompilerFixture<'_>) -> Result<()>);

fn direct_compiler_stages(stages: &[DirectCompilerStage]) -> Result<()> {
    direct_compiler_stages_with_inputs(FixtureInputs::SeededInstallation, stages)
}

fn direct_compiler_stages_with_inputs(
    inputs: FixtureInputs,
    stages: &[DirectCompilerStage],
) -> Result<()> {
    let setup = Instant::now();
    direct_compiler_fixture_with_inputs(None, inputs, |fixture| {
        eprintln!("shared compiler fleet setup: {:.2?}", setup.elapsed());
        for (name, stage) in stages {
            let start = Instant::now();
            let sources = tempfile::Builder::new()
                .prefix(".native-driver-sources-")
                .tempdir_in(std::env::current_dir()?)?;
            let cwd = sources.path().canonicalize()?;
            let stage_fixture = DirectCompilerFixture {
                cwd: &cwd,
                service: fixture.service,
                root: fixture.root,
                rustc: fixture.rustc.clone(),
                direct: fixture.direct.clone(),
            };
            eprintln!("starting compiler contract: {name}");
            let result =
                stage(&stage_fixture).with_context(|| format!("compiler contract: {name}"));
            eprintln!("compiler contract {name}: {:.2?}", start.elapsed());
            result?;
        }
        Ok(())
    })
}

#[test]
#[ignore = "requires Linux Bubblewrap, GCC, Clang and native distributed test fleet"]
fn native_assembler_dependency_contracts() -> Result<()> {
    direct_compiler_stages(&[
        (
            "compound assembler dependencies",
            native_compound_assembler_dependencies,
        ),
        (
            "conditional literal inputs",
            native_assembler_conditional_literal_inputs,
        ),
        (
            "inline assembler dependencies",
            native_inline_assembler_literal_file_dependencies,
        ),
        (
            "effective assembler target selection",
            native_effective_assembler_targets,
        ),
    ])
}

#[test]
#[ignore = "requires Linux Bubblewrap, managed nightly and native distributed test fleet"]
fn native_runtime_opaque_directory_membership() -> Result<()> {
    direct_compiler_fixture(None, |fixture| {
        let cwd = fixture.cwd;
        fs::create_dir(cwd.join("membership"))?;
        fs::write(cwd.join("membership/first"), b"original contents")?;
        fs::write(
            cwd.join("count_names.rs"),
            br#"
extern crate proc_macro;
#[proc_macro]
pub fn count_names(_: proc_macro::TokenStream) -> proc_macro::TokenStream {
    let members = std::fs::read_dir("membership").unwrap().count();
    let consumed = std::fs::read_to_string("membership/consumed").ok()
        .and_then(|v| v.parse::<usize>().ok()).unwrap_or_default();
    format!("{}usize", members + consumed).parse().unwrap()
}
"#,
        )?;
        fixture.run(
            &fixture.rustc,
            &[
                "--crate-name",
                "count_names",
                "--crate-type=proc-macro",
                "--edition=2024",
                "--emit=link",
                "count_names.rs",
            ],
            None,
        )?;
        fs::write(
            cwd.join("consumer.rs"),
            b"fn main() { println!(\"{}\", count_names::count_names!()); }",
        )?;
        let args = [
            "--crate-name",
            "consumer",
            "--edition=2024",
            "--emit=link",
            "--extern",
            "count_names=libcount_names.so",
            "-o",
            "consumer",
            "consumer.rs",
        ];
        let compile = |count: &[u8]| -> Result<Vec<(String, String)>> {
            let result = fixture.run(&fixture.rustc, &args, None)?;
            let executable = cwd.join("consumer");
            let output = Command::new(&executable).output()?;
            assert!(output.status.success());
            assert_eq!(output.stdout, count);
            fs::remove_file(executable)?;
            action_reports(&result)
        };
        let first = compile(b"1\n")?;
        let key = |reports: &[(String, String)]| {
            reports
                .iter()
                .map(|(key, _)| key.clone())
                .collect::<Vec<_>>()
        };
        let hit = compile(b"1\n")?;
        assert_eq!(key(&first), key(&hit));
        assert!(hit.iter().all(|(_, origin)| origin == "hit"));
        fs::write(cwd.join("membership/first"), b"unconsumed contents changed")?;
        let unchanged = compile(b"1\n")?;
        assert_eq!(key(&first), key(&unchanged));
        assert!(unchanged.iter().all(|(_, origin)| origin == "hit"));
        fs::write(cwd.join("membership/second"), b"new visible name")?;
        let changed = compile(b"2\n")?;
        assert_ne!(key(&first), key(&changed));
        assert!(changed.iter().any(|(_, origin)| origin == "worker"));
        let hit = compile(b"2\n")?;
        assert_eq!(key(&changed), key(&hit));
        assert!(hit.iter().all(|(_, origin)| origin == "hit"));
        // Reading an enumerated file independently must promote it to a
        // real content-bearing input rather than a name-only inode.
        fs::write(cwd.join("membership/consumed"), b"4")?;
        let read = compile(b"7\n")?;
        fs::write(cwd.join("membership/consumed"), b"8")?;
        let modified = compile(b"11\n")?;
        assert_ne!(key(&read), key(&modified));
        assert!(compile(b"11\n")?.iter().all(|(_, origin)| origin == "hit"));
        Ok(())
    })
}

#[test]
#[ignore = "requires Linux Bubblewrap, managed nightly and native distributed test fleet"]
fn native_runtime_rust_global_assembly_dependency() -> Result<()> {
    direct_compiler_fixture(None, |fixture| {
        let cwd = fixture.cwd;
        fs::write(cwd.join("probe.rs"), br#"
macro_rules! embed {
    ($name:literal) => {
        core::arch::global_asm!(concat!(".pushsection .rodata\n.global payload\npayload:\n.incbin \"", $name, "\"\n.popsection"));
    };
}
embed!("payload.bin");
pub fn value() -> u32 { 42 }
"#)?;
        let payload = cwd.join("payload.bin");
        fs::write(&payload, b"rust-global-asm-original")?;
        let args = [
            "--crate-name",
            "probe",
            "--crate-type=rlib",
            "--edition=2024",
            "--emit=link",
            "probe.rs",
        ];
        let compile = |expected: &[u8], refresh: bool| -> Result<(String, String)> {
            let worker_offset = fs::metadata(fixture.root.join("server.log"))?.len();
            let output = fixture.run_configured(&fixture.rustc, &args, None, |command| {
                if refresh {
                    command.env("SCCACHE_RECACHE", "1");
                }
            })?;
            let artifact = cwd.join("libprobe.rlib");
            assert!(
                fs::read(&artifact)?
                    .windows(expected.len())
                    .any(|part| part == expected)
            );
            fs::remove_file(artifact)?;
            let report = action_report(&output)?;
            assert_compiler_executions(
                &fixture.root.join("server.log"),
                worker_offset,
                usize::from(report.1 == "worker"),
            )?;
            Ok(report)
        };
        let (key, origin) = compile(b"rust-global-asm-original", false)?;
        assert_eq!(origin, "worker");
        assert_eq!(
            compile(b"rust-global-asm-original", false)?,
            (key.clone(), "hit".into())
        );
        assert_eq!(
            compile(b"rust-global-asm-original", true)?,
            (key.clone(), "worker".into())
        );
        fs::write(&payload, b"rust-global-asm-modified")?;
        let (changed, origin) = compile(b"rust-global-asm-modified", false)?;
        assert_ne!(key, changed);
        assert_eq!(origin, "worker");
        assert_eq!(
            compile(b"rust-global-asm-modified", false)?,
            (changed, "hit".into())
        );
        Ok(())
    })
}

#[test]
#[ignore = "requires Linux Bubblewrap, GCC, Clang and native distributed test fleet"]
fn native_runtime_generated_assembler_directives() -> Result<()> {
    direct_compiler_fixture(None, |fixture| {
        let cwd = fixture.cwd;
        // The actual directive does not occur in either source file.
        // The assembler's parameter substitution creates it at codegen time.
        fs::write(
            cwd.join("macro.s"),
            br#"
.section .rodata
.macro embed operation
.\operation "payload.bin"
.endm
embed incbin
"#,
        )?;
        fs::write(cwd.join("macro.c"), br#"
__asm__(".section .rodata\n.macro embed operation\n.\\operation \"payload.bin\"\n.endm\nembed incbin\n.text");
int value;
"#)?;
        for compiler in [Path::new("/usr/bin/gcc"), Path::new("/usr/bin/clang")] {
            for source in ["macro.s", "macro.c"] {
                let payload = cwd.join("payload.bin");
                fs::write(&payload, b"generated-original")?;
                let args = ["-c", source, "-o", "macro.o"];
                let compile = |expected: &[u8], refresh: bool| -> Result<(String, String)> {
                    let output = fixture.run_configured(compiler, &args, None, |command| {
                        if refresh {
                            command.env("SCCACHE_RECACHE", "1");
                        }
                    })?;
                    let object = cwd.join("macro.o");
                    assert!(
                        fs::read(&object)?
                            .windows(expected.len())
                            .any(|part| part == expected)
                    );
                    fs::remove_file(object)?;
                    action_report(&output)
                };
                let (key, origin) = compile(b"generated-original", false)?;
                assert_eq!(origin, "worker");
                assert_eq!(
                    compile(b"generated-original", false)?,
                    (key.clone(), "hit".into())
                );
                assert_eq!(
                    compile(b"generated-original", true)?,
                    (key.clone(), "worker".into())
                );
                fs::write(&payload, b"generated-modified")?;
                let (changed, origin) = compile(b"generated-modified", false)?;
                assert_ne!(key, changed);
                assert_eq!(origin, "worker");
                assert_eq!(
                    compile(b"generated-modified", false)?,
                    (changed, "hit".into())
                );
            }
        }
        Ok(())
    })
}

fn log_since(path: &Path, offset: u64) -> Result<String> {
    use std::io::{Read as _, Seek as _};
    let mut log = File::open(path)?;
    log.seek(std::io::SeekFrom::Start(offset))?;
    let mut text = String::new();
    log.read_to_string(&mut text)?;
    Ok(text)
}

// Each completed execution reports its actual process timing. A result
// cache hit must not launch a compiler; a changed declaration launches one.
fn assert_compiler_executions(path: &Path, offset: u64, expected: usize) -> Result<()> {
    let text = log_since(path, offset)?;
    assert_eq!(
        text.matches("native execution phases:").count(),
        expected,
        "{text}"
    );
    assert!(!text.contains("dependency request 0: preflight"), "{text}");
    assert!(!text.contains(": runtime\n"), "{text}");
    Ok(())
}

fn declared_assembler_input_contract(fixture: &DirectCompilerFixture<'_>) -> Result<()> {
    let cwd = fixture.cwd;
    let compiler = Path::new("/usr/bin/gcc");
    fs::create_dir(cwd.join("first"))?;
    fs::create_dir(cwd.join("second"))?;
    let source = r#"
void payload(void) {
    asm volatile (".pushsection .rodata\n.incbin \"blob%c0.bin\"\n.popsection" : : "i"(7));
}
"#;
    fs::write(cwd.join("input.c"), source)?;
    let args = ["-c", "input.c", "-o", "input.o", "-Wa,-I,first,-I,second"];
    let object = cwd.join("input.o");
    let later = cwd.join("second/blob7.bin");
    let earlier = cwd.join("first/blob7.bin");
    let worker_log = fixture.root.join("server.log");
    let run = |payload: &[u8],
               refresh: bool,
               expected_attempts: Option<usize>|
     -> Result<(String, String)> {
        let before = fs::metadata(&worker_log)?.len();
        let report = action_report(&fixture.run_configured(compiler, &args, None, |command| {
            if refresh {
                command.env("SCCACHE_RECACHE", "1");
            }
        })?)?;
        assert_compiler_executions(
            &worker_log,
            before,
            expected_attempts.unwrap_or_else(|| usize::from(report.1 == "worker")),
        )?;
        let bytes = fs::read(&object)?;
        assert!(bytes.windows(payload.len()).any(|part| part == payload));
        fs::remove_file(&object)?;
        Ok(report)
    };
    fs::write(&later, b"later-original-payload")?;
    let (initial, origin) = run(b"later-original-payload", false, None)?;
    assert_eq!(origin, "worker");
    assert_eq!(
        run(b"later-original-payload", false, Some(0))?,
        (initial.clone(), "hit".into())
    );
    fs::write(&later, b"later-changed-payload")?;
    let (modified, origin) = run(b"later-changed-payload", false, Some(1))?;
    assert_ne!(initial, modified);
    assert_eq!(origin, "worker");
    assert_eq!(
        run(b"later-changed-payload", false, Some(0))?,
        (modified.clone(), "hit".into())
    );

    // Refresh executes the declared action once.
    assert_eq!(
        run(b"later-changed-payload", true, None)?,
        (modified.clone(), "worker".into())
    );

    verify_concurrent_declared_compile(fixture, &args, &later, &modified)?;

    // Introducing an earlier search candidate must invalidate the receipt
    // even though the previously selected file's contents have not changed.
    fs::write(&earlier, b"earlier-shadowing-payload")?;
    let (shadowed, origin) = run(b"earlier-shadowing-payload", false, None)?;
    assert_ne!(modified, shadowed);
    assert_eq!(origin, "worker");
    assert_eq!(
        run(b"earlier-shadowing-payload", false, Some(0))?,
        (shadowed, "hit".into())
    );

    fs::remove_file(earlier)?;
    fs::remove_file(later)?;
    let missing = fixture.run_raw(compiler, &args, None, |_| {})?;
    assert_eq!(
        missing.status.code(),
        Some(1),
        "{}",
        String::from_utf8_lossy(&missing.stderr)
    );
    assert!(!object.exists());
    Ok(())
}

fn verify_concurrent_declared_compile(
    fixture: &DirectCompilerFixture<'_>,
    args: &[&str],
    later: &Path,
    modified: &str,
) -> Result<()> {
    // Concurrent origins must share one producer for a newly changed closure.
    fs::write(later, b"later-concurrent-payload")?;
    let worker_log = fixture.root.join("server.log");
    let before = fs::metadata(&worker_log)?.len();
    let compiler = Path::new("/usr/bin/gcc");
    let object = fixture.cwd.join("input.o");
    let (left, right) = thread::scope(|scope| -> Result<_> {
        let left = scope.spawn(|| fixture.run(compiler, args, None));
        let right = scope.spawn(|| {
            fixture.run_configured(compiler, args, None, |command| {
                command.env("SCCACHE_CONF", &fixture.service.caller_config);
            })
        });
        Ok((
            action_report(
                &left
                    .join()
                    .map_err(|_| anyhow::anyhow!("left compiler panicked"))??,
            )?,
            action_report(
                &right
                    .join()
                    .map_err(|_| anyhow::anyhow!("right compiler panicked"))??,
            )?,
        ))
    })?;
    assert_eq!(left.0, right.0);
    assert_ne!(left.0, modified);
    assert!(matches!(
        (left.1.as_str(), right.1.as_str()),
        ("hit", "worker") | ("worker", "hit")
    ));
    let bytes = fs::read(&object)?;
    assert!(
        bytes
            .windows(b"later-concurrent-payload".len())
            .any(|part| part == b"later-concurrent-payload")
    );
    fs::remove_file(&object)?;
    assert_compiler_executions(&worker_log, before, 1)?;

    Ok(())
}

#[test]
#[ignore = "requires Linux Bubblewrap, GCC and native distributed test fleet"]
fn native_runtime_speculation_does_not_bind_unused_bytes() -> Result<()> {
    direct_compiler_fixture(None, |fixture| {
        let cwd = fixture.cwd;
        // The provisional empty selector causes the assembler to read the
        // fallback. The real selector chooses the primary in the final run.
        fs::create_dir(cwd.join("payloads"))?;
        fs::write(
            cwd.join("input.c"),
            r#"
void payload(void) {
    asm volatile (".pushsection .rodata\n"
                  ".set use_primary,0\n"
                  ".include \"selector%c0.s\"\n"
                  ".if use_primary\n"
                  ".incbin \"payloads/primary.bin\"\n"
                  ".else\n"
                  ".incbin \"fallback.bin\"\n"
                  ".endif\n.popsection" : : "i"(7));
}
"#,
        )?;
        fs::write(cwd.join("selector7.s"), b".set use_primary,1\n")?;
        fs::write(cwd.join("payloads/primary.bin"), b"actual-selected-unique")?;
        let fallback = cwd.join("fallback.bin");
        fs::write(&fallback, b"speculative-unused-original")?;
        let args = ["-c", "input.c", "-o", "input.o"];
        let object = cwd.join("input.o");
        let run = |force: bool| -> Result<(String, String)> {
            let output = fixture.run_raw(Path::new("/usr/bin/gcc"), &args, None, |command| {
                if force {
                    command.env("SCCACHE_RECACHE", "1");
                }
            })?;
            let report = action_report(&output)?;
            let bytes = fs::read(&object)?;
            assert!(
                bytes
                    .windows(b"actual-selected-unique".len())
                    .any(|part| part == b"actual-selected-unique")
            );
            fs::remove_file(&object)?;
            Ok(report)
        };
        let (key, origin) = run(false)?;
        assert_eq!(origin, "worker");
        fs::write(&fallback, b"speculative-unused-modified")?;
        assert_eq!(run(false)?, (key.clone(), "hit".into()));
        assert_eq!(run(true)?, (key.clone(), "worker".into()));
        fs::remove_file(&fallback)?;
        assert_eq!(run(false)?, (key.clone(), "hit".into()));
        assert_eq!(run(true)?, (key.clone(), "worker".into()));

        // .incbin consumes the selected file bytes, not its parent inode.
        // Repointing through a symlink to the very same file is still a hit.
        fs::rename(cwd.join("payloads"), cwd.join("relocated"))?;
        std::os::unix::fs::symlink("relocated", cwd.join("payloads"))?;
        assert_eq!(run(false)?, (key.clone(), "hit".into()));
        let target = cwd.join("relocated/primary.bin");
        fs::write(&target, b"actual-selected-unique changed behind symlink")?;
        let (changed, origin) = run(false)?;
        assert_ne!(changed, key);
        assert_eq!(origin, "worker");
        assert_eq!(run(false)?, (changed, "hit".into()));
        Ok(())
    })
}

#[test]
#[ignore = "requires Linux Bubblewrap, Clang and native distributed test fleet"]
fn native_runtime_ir_dependency_publication_and_replay() -> Result<()> {
    direct_compiler_fixture(None, |fixture| {
        let cwd = fixture.cwd;
        let clang = which::which("clang")?;
        // LLVM module assembly has no C/C++ source token stream. The
        // integrated assembler resolves this file only during codegen.
        fs::write(
            cwd.join("module.ll"),
            br#"
module asm ".pushsection .rodata"
module asm ".incbin \22payload.bin\22"
module asm ".popsection"
define i32 @value() { ret i32 42 }
"#,
        )?;
        let payload = cwd.join("payload.bin");
        let object = cwd.join("module.o");
        let args = ["-c", "-x", "ir", "module.ll", "-o", "module.o"];
        let compile = |bytes: &[u8]| -> Result<(String, String)> {
            let result = action_report(&fixture.run(&clang, &args, None)?)?;
            let actual = fs::read(&object)?;
            assert!(actual.windows(bytes.len()).any(|part| part == bytes));
            fs::remove_file(&object)?;
            Ok(result)
        };
        fs::write(&payload, b"ir-selected-original")?;
        let (key, origin) = compile(b"ir-selected-original")?;
        assert_eq!(origin, "worker");
        assert_eq!(
            compile(b"ir-selected-original")?,
            (key.clone(), "hit".into())
        );
        fs::write(&payload, b"ir-selected-modified")?;
        let (changed, origin) = compile(b"ir-selected-modified")?;
        assert_ne!(key, changed);
        assert_eq!(origin, "worker");
        assert_eq!(compile(b"ir-selected-modified")?, (changed, "hit".into()));
        Ok(())
    })
}

#[test]
#[ignore = "requires Linux Bubblewrap, GCC LTO and native distributed test fleet"]
fn native_runtime_lto_dependency_publication_and_replay() -> Result<()> {
    direct_compiler_fixture(None, |fixture| {
        let cwd = fixture.cwd;
        let gcc = Path::new("/usr/bin/gcc");
        // The nonliteral assembler operand is not consumed during initial
        // compilation to a slim LTO object. It exists only after LTRANS.
        fs::write(
            cwd.join("input.c"),
            r#"
int main(void) {
    asm volatile (".pushsection .rodata\n"
                  ".incbin \"payload%c0.bin\"\n"
                  ".popsection" : : "i"(7));
    return 0;
}
"#,
        )?;
        let payload = cwd.join("payload7.bin");
        assert!(!payload.exists());
        fixture.run(
            gcc,
            &[
                "-O2",
                "-flto",
                "-fno-fat-lto-objects",
                "-c",
                "input.c",
                "-o",
                "input.o",
            ],
            None,
        )?;
        let args = ["-O2", "-flto", "-fuse-ld=bfd", "input.o", "-o", "linked"];
        let executable = cwd.join("linked");
        let run = |expected: &[u8], refresh: bool| -> Result<_> {
            let output = fixture.run_configured(gcc, &args, None, |command| {
                if refresh {
                    command.env("SCCACHE_RECACHE", "1");
                }
            })?;
            let report = action_report(&output)?;
            let bytes = fs::read(&executable)?;
            assert!(bytes.windows(expected.len()).any(|part| part == expected));
            assert!(Command::new(&executable).status()?.success());
            fs::remove_file(&executable)?;
            Ok(report)
        };
        fs::write(&payload, b"ltrans-selected-original-unique")?;
        let (key, origin) = run(b"ltrans-selected-original-unique", false)?;
        assert_eq!(origin, "worker");
        assert_eq!(
            run(b"ltrans-selected-original-unique", false)?,
            (key.clone(), "hit".into())
        );
        fs::write(&payload, b"ltrans-selected-modified-unique")?;
        let (changed, origin) = run(b"ltrans-selected-modified-unique", false)?;
        assert_ne!(key, changed);
        assert_eq!(origin, "worker");
        assert_eq!(
            run(b"ltrans-selected-modified-unique", false)?,
            (changed.clone(), "hit".into())
        );
        assert_eq!(
            run(b"ltrans-selected-modified-unique", true)?,
            (changed.clone(), "worker".into())
        );
        fs::remove_file(&payload)?;
        assert!(!fixture.run_raw(gcc, &args, None, |_| {})?.status.success());
        fs::write(&payload, b"ltrans-selected-modified-unique")?;
        assert_eq!(
            run(b"ltrans-selected-modified-unique", false)?,
            (changed, "hit".into())
        );
        Ok(())
    })
}

#[test]
#[ignore = "requires Linux Bubblewrap, GCC, stable Kbuild Rust toolchain and native distributed test fleet"]
fn native_runtime_source_archive_selection_with_stable_rust() -> Result<()> {
    direct_compiler_fixture(
        Some(include_str!("fixtures/kbuild-rust-toolchain").trim()),
        |fixture| {
            let cwd = fixture.cwd;
            fs::create_dir(cwd.join("first"))?;
            fs::write(
                cwd.join("native.c"),
                b"int native_value(void) { return 42; }",
            )?;
            fixture.run(
                Path::new("/usr/bin/gcc"),
                &["-c", "native.c", "-o", "native.o"],
                None,
            )?;
            let bytes = fs::read(cwd.join("native.o"))?;
            let archive = |path: &Path, member: &str| -> Result<()> {
                let mut builder = ar::Builder::new(File::create(path)?);
                builder.append(
                    &ar::Header::new(member.as_bytes().to_vec(), u64::try_from(bytes.len())?),
                    bytes.as_slice(),
                )?;
                Ok(())
            };
            fs::write(
                cwd.join("probe.rs"),
                br#"
macro_rules! native {
    ($name:literal) => {
        #[link(name = $name, kind = "static")]
        unsafe extern "C" { fn native_value() -> i32; }
    };
}
native!("probe");
pub fn value() -> i32 { unsafe { native_value() } }
"#,
            )?;
            let args = [
                "--crate-name",
                "probe",
                "--crate-type=rlib",
                "--edition=2024",
                "--emit=link=probe.rlib",
                "-Lnative=first",
                "-Lnative=.",
                "probe.rs",
            ];
            let compile = |member: &[u8], refresh: bool| -> Result<(String, String)> {
                let output = fixture.run_configured(&fixture.rustc, &args, None, |command| {
                    command.env_remove("RUSTC_BOOTSTRAP");
                    if refresh {
                        command.env("SCCACHE_RECACHE", "1");
                    }
                })?;
                let result = action_report(&output)?;
                let path = cwd.join("probe.rlib");
                assert!(archive_has_member(&fs::read(&path)?, member)?);
                fs::remove_file(path)?;
                Ok(result)
            };
            let later = cwd.join("libprobe.a");
            let earlier = cwd.join("first/libprobe.a");
            archive(&later, "original.o")?;
            let (key, origin) = compile(b"original.o", false)?;
            assert_eq!(origin, "worker");
            assert_eq!(compile(b"original.o", false)?, (key.clone(), "hit".into()));
            archive(&later, "modified.o")?;
            let (modified, origin) = compile(b"modified.o", false)?;
            assert_ne!(key, modified);
            assert_eq!(origin, "worker");
            archive(&earlier, "shadow.o")?;
            let (shadowed, origin) = compile(b"shadow.o", false)?;
            assert_ne!(modified, shadowed);
            assert_eq!(origin, "worker");
            assert_eq!(
                compile(b"shadow.o", false)?,
                (shadowed.clone(), "hit".into())
            );
            // The unselected archive is still enumerated by rustc. Its
            // bytes are not a dependency, and a fresh execution must not
            // acquire a new key from randomized temporary output names.
            archive(&later, "unused-mutated.o")?;
            assert_eq!(
                compile(b"shadow.o", false)?,
                (shadowed.clone(), "hit".into())
            );
            assert_eq!(compile(b"shadow.o", true)?, (shadowed, "worker".into()));
            Ok(())
        },
    )
}

#[test]
#[ignore = "requires Linux Bubblewrap, GCC and native distributed test fleet"]
fn native_driver_wrapper_contracts() -> Result<()> {
    direct_compiler_stages_with_inputs(
        FixtureInputs::DiscoveredOnDemand,
        &[
            (
                "wrapper executable chain",
                native_driver_observes_wrapper_executable_chain,
            ),
            (
                "transparent script selection and object reuse",
                native_transparent_script_driver,
            ),
            (
                "nonterminal script retains exact driver execution",
                native_nonterminal_script_driver,
            ),
            (
                "declared assembler inputs and cache invalidation",
                declared_assembler_input_contract,
            ),
        ],
    )
}

#[test]
#[ignore = "requires Linux Bubblewrap, GCC, Clang, managed nightly and native distributed test fleet"]
fn native_staged_source_provenance() -> Result<()> {
    direct_compiler_stages(&[
        (
            "Clang macro and timestamp provenance",
            native_clang_source_provenance_contract,
        ),
        (
            "GCC relative source replay",
            native_gcc_relative_source_replay_identity,
        ),
        (
            "Generated C/C++ prefix maps with unused registry roots",
            native_generated_prefix_map_identity,
        ),
        (
            "GCC and Clang implicit macro value equivalence",
            native_implicit_macro_value_equivalence,
        ),
        (
            "GCC fallthrough diagnostics",
            native_gcc_fallthrough_source_contract,
        ),
        (
            "Build-system tool selectors",
            native_c_driver_ignores_build_tool_selectors,
        ),
        (
            "Clang effective source targets",
            native_clang_effective_source_targets,
        ),
    ])
}

#[test]
#[ignore = "requires Linux Bubblewrap, GCC, Clang and native distributed test fleet"]
fn native_c_projection_preserves_absolute_source_lookup() -> Result<()> {
    direct_compiler_stages(&[("absolute source lookup", native_c_absolute_lookup_contract)])
}

fn native_c_absolute_lookup_contract(fixture: &DirectCompilerFixture<'_>) -> Result<()> {
    use object::{Object as _, ObjectSymbol as _};
    let root = fixture.cwd.join("absolute-lookup");
    fs::create_dir(&root)?;
    let header = root.join("literal.h");
    let header_name = header.to_str().context("header path")?;
    for body in [
        format!("#include \"{header_name}\"\n#define EXPECTED VALUE"),
        "#define EXPECTED 9831".to_owned(),
    ] {
        fs::write(
            root.join("probe.c"),
            format!(
                "#if __has_include(\"{header_name}\")\n{body}\nint literal_present(void) {{ return EXPECTED; }}\n#else\nint literal_absent(void) {{ return 0; }}\n#endif\n"
            ),
        )?;
        for compiler in ["/usr/bin/gcc", "/usr/bin/clang"] {
            let run = || {
                fixture.run_configured(
                    Path::new(compiler),
                    &["-O2", "-g", "-c", "probe.c", "-o", "probe.o"],
                    None,
                    |command| {
                        command.current_dir(&root);
                    },
                )
            };
            for present in [true, false, true] {
                if present {
                    fs::write(&header, "#define VALUE 9831\n")?;
                } else {
                    fs::remove_file(&header)?;
                }
                let expected = if present {
                    "literal_present"
                } else {
                    "literal_absent"
                };
                let unexpected = if present {
                    "literal_absent"
                } else {
                    "literal_present"
                };
                let first = run()?;
                let (key, _) = action_report(&first)?;
                let bytes = fs::read(root.join("probe.o"))?;
                let file = object::File::parse(bytes.as_slice())?;
                assert!(
                    file.symbols()
                        .any(|s| s.name().is_ok_and(|n| n == expected))
                );
                assert!(
                    !file
                        .symbols()
                        .any(|s| s.name().is_ok_and(|n| n == unexpected))
                );
                fs::remove_file(root.join("probe.o"))?;
                fixture.verify_action(&run()?, (&key, "hit"))?;
                assert_eq!(fs::read(root.join("probe.o"))?, bytes);
            }
        }
    }
    Ok(())
}

#[test]
#[ignore = "requires Linux Bubblewrap, GCC, Clang, managed nightly and native distributed test fleet"]
fn native_staged_c_driver_outputs() -> Result<()> {
    direct_compiler_stages(&[
        (
            "Clang compound linker arguments",
            native_clang_compound_linker_arguments_contract,
        ),
        (
            "GCC dependency output",
            native_gcc_dependency_output_contract,
        ),
    ])
}

#[test]
#[ignore = "requires Linux Bubblewrap, GCC, Clang, managed nightly and native distributed test fleet"]
fn native_staged_c_stream_queries() -> Result<()> {
    direct_compiler_stages(&[
        ("C stream artifacts", native_c_stream_contract),
        ("preprocessing query parity", preprocessing_query_contract),
    ])
}

#[test]
#[ignore = "requires Linux Bubblewrap, GCC, Clang, managed nightly and native distributed test fleet"]
fn native_staged_clippy_driver() -> Result<()> {
    direct_compiler_stages(&[
        (
            "Clippy policy identity",
            native_clippy_policy_identity_contract,
        ),
        (
            "Clippy driver observations",
            native_clippy_driver_observation_contract,
        ),
        ("Clippy linked artifacts", verify_clippy_linked_artifacts),
    ])
}

#[test]
#[ignore = "requires Linux Bubblewrap, GCC, Clang, managed nightly and native distributed test fleet"]
fn native_staged_clippy_workspace() -> Result<()> {
    direct_compiler_stages(&[
        (
            "Clippy policy discovery",
            native_clippy_policy_discovery_contract,
        ),
        (
            "Clippy workspace lease relocation without Cargo",
            native_clippy_workspace_lease_relocation_contract,
        ),
    ])
}

#[test]
#[ignore = "requires Linux Bubblewrap, GCC, Clang, managed nightly and native distributed test fleet"]
fn native_staged_extern_and_duplicate_identity() -> Result<()> {
    direct_compiler_stages(&[
        (
            "unused Rust extern and relocation",
            native_rust_unused_extern_replay,
        ),
        (
            "duplicate compiler action identity",
            native_duplicate_identity_contract,
        ),
    ])
}

#[test]
#[ignore = "requires Linux Bubblewrap, GCC, Clang, managed nightly and native distributed test fleet"]
fn native_staged_linker_runtime() -> Result<()> {
    direct_compiler_stages(&[
        (
            "driver link and Rust stream delivery",
            driver_and_stream_contract,
        ),
        (
            "linker plugin transitive runtime closure",
            native_linker_plugin_transitive_runtime_closure,
        ),
        (
            "GCC LTO subprocess closure",
            native_gcc_lto_subprocess_closure,
        ),
        (
            "Rust SDK driver search environment",
            native_rust_sdk_driver_search_environment,
        ),
    ])
}

#[test]
#[ignore = "requires Linux Bubblewrap, GCC C++20 modules and native distributed test fleet"]
fn native_staged_gcc_module_coordinates() -> Result<()> {
    direct_compiler_stages_with_inputs(
        FixtureInputs::DiscoveredOnDemand,
        &[("GCC named module chains", native_gcc_module_coordinates)],
    )
}

fn native_gcc_module_coordinates(fixture: &DirectCompilerFixture<'_>) -> Result<()> {
    let help = Command::new("/usr/bin/g++").arg("--help=c++").output()?;
    let structured = memchr::memmem::find(&help.stdout, b"-fdeps-format=").is_some();
    for custom_mapper in [false, true] {
        let root = fixture
            .cwd
            .join(if custom_mapper { "mapped" } else { "builtin" });
        let roots = [root.join("first"), root.join("other/deep/second")];
        let chain = GccModuleChain {
            custom_mapper,
            structured,
        };
        chain.setup(&roots)?;
        let keys = chain.verify_reuse(fixture, &roots)?;
        chain.verify_dependencies(&roots[1])?;
        chain.verify_mutation(fixture, &roots, &keys)?;
    }
    native_gcc_module_literal_coordinates(fixture)?;
    native_gcc_module_failed_codegen(fixture)
}

#[test]
#[ignore = "requires Linux Bubblewrap, GCC C++20 modules and native distributed test fleet"]
fn native_staged_gcc_header_unit_coordinates() -> Result<()> {
    direct_compiler_stages_with_inputs(
        FixtureInputs::DiscoveredOnDemand,
        &[("GCC header unit imports", native_gcc_module_header_units)],
    )
}

fn native_gcc_module_header_units(fixture: &DirectCompilerFixture<'_>) -> Result<()> {
    let compiler = Path::new("/usr/bin/g++");
    let roots = [
        fixture.cwd.join("header-units/first"),
        fixture.cwd.join("header-units/other/deep/second"),
    ];
    let header = "gcm.cache/,/value.h.gcm";
    let header_args = [
        "-std=c++20",
        "-fmodule-header",
        "-x",
        "c++-header",
        "-c",
        "value.h",
        "-o",
        "unwritten.o",
        "-MD",
        "-MF",
        "value.d",
    ];
    let module_args = [
        "-std=c++20",
        "-fmodules-ts",
        "-c",
        "module.cpp",
        "-o",
        "module.o",
    ];
    let run = |root: &Path, args: &[&str], refresh| {
        fixture.run_configured(compiler, args, None, |command| {
            command.current_dir(root);
            if refresh {
                command.env("SCCACHE_RECACHE", "1");
            }
        })
    };
    for root in &roots {
        fs::create_dir_all(root)?;
        fs::write(
            root.join("value.h"),
            "inline constexpr int header_value(){return 42;}\n",
        )?;
        fs::write(
            root.join("module.cpp"),
            "export module header_user;\nimport \"value.h\";\nexport int result(){return header_value();}\n",
        )?;
        fs::write(
            root.join("main.cpp"),
            "import header_user;\nint main(){return result();}\n",
        )?;
    }
    let mut keys = Vec::new();
    for (args, outputs) in [
        (header_args.as_slice(), &[header, "value.d"][..]),
        (
            module_args.as_slice(),
            &["gcm.cache/header_user.gcm", "module.o"][..],
        ),
    ] {
        let (key, origin) = action_report(&run(&roots[0], args, false)?)?;
        assert_eq!(origin, "worker");
        for refresh in [false, true] {
            fixture.verify_action(
                &run(&roots[1], args, refresh)?,
                (&key, if refresh { "worker" } else { "hit" }),
            )?;
            for output in outputs {
                assert_eq!(
                    fs::read(roots[0].join(output))?,
                    fs::read(roots[1].join(output))?,
                    "{output}",
                );
            }
        }
        keys.push(key);
    }
    assert!(roots.iter().all(|root| !root.join("unwritten.o").exists()));
    assert!(fs::read_to_string(roots[1].join("value.d"))?.contains(header));
    verify_gcc_header_unit_program(fixture, &roots[1], 42)?;
    fs::write(
        roots[1].join("value.h"),
        "inline constexpr int header_value(){return 43;}\n",
    )?;
    for (args, key) in [
        (header_args.as_slice(), &keys[0]),
        (module_args.as_slice(), &keys[1]),
    ] {
        assert_ne!(&action_report(&run(&roots[1], args, false)?)?.0, key);
    }
    verify_gcc_header_unit_program(fixture, &roots[1], 43)
}

fn verify_gcc_header_unit_program(
    fixture: &DirectCompilerFixture<'_>,
    root: &Path,
    expected: i32,
) -> Result<()> {
    let compiler = Path::new("/usr/bin/g++");
    for args in [
        &[
            "-std=c++20",
            "-fmodules-ts",
            "-c",
            "main.cpp",
            "-o",
            "main.o",
        ][..],
        &["module.o", "main.o", "-o", "program"][..],
    ] {
        fixture.run_configured(compiler, args, None, |command| {
            command.current_dir(root);
        })?;
    }
    assert_eq!(
        Command::new(root.join("program")).status()?.code(),
        Some(expected)
    );
    Ok(())
}

#[test]
#[ignore = "requires Linux Bubblewrap, GCC C++20 modules and native distributed test fleet"]
fn native_gcc_compound_module_actions() -> Result<()> {
    direct_compiler_stages_with_inputs(
        FixtureInputs::DiscoveredOnDemand,
        &[
            (
                "GCC compound generated module closure",
                verify_gcc_compound_module_actions,
            ),
            (
                "GCC compound prior module state",
                verify_gcc_compound_module_replacement,
            ),
        ],
    )
}

fn gcc_module_command(
    fixture: &DirectCompilerFixture<'_>,
    root: &Path,
    arguments: &[&str],
    refresh: bool,
) -> Result<std::process::Output> {
    let args = ["-std=c++20", "-fmodules-ts", "-O2"]
        .into_iter()
        .chain(arguments.iter().copied())
        .collect::<Vec<_>>();
    fixture.run_configured(Path::new("/usr/bin/g++"), &args, None, |command| {
        command.current_dir(root);
        if refresh {
            command.env("SCCACHE_RECACHE", "1");
        }
    })
}

fn verify_gcc_compound_module_actions(fixture: &DirectCompilerFixture<'_>) -> Result<()> {
    let root = fixture.cwd.join("compound-forward");
    fs::create_dir_all(&root)?;
    let base = root.join("base.cpp");
    fs::write(
        &base,
        "export module base;\nexport constexpr int basevalue(){return 42;}\n",
    )?;
    fs::write(
        root.join("facade.cpp"),
        "export module facade;\nimport base;\nexport constexpr int value(){return basevalue();}\n",
    )?;
    fs::write(
        root.join("main.cpp"),
        "import facade;\nint main(){return value();}\n",
    )?;
    gcc_module_command(fixture, &root, &["-c", "base.cpp"], false)?;
    let args = ["-c", "-MD", "facade.cpp", "main.cpp"];
    let result = gcc_module_command(fixture, &root, &args, false)?;
    let (key, source) = action_report(&result)?;
    assert_eq!(source, "worker");
    let outputs = [
        "gcm.cache/facade.gcm",
        "facade.o",
        "main.o",
        "facade.d",
        "main.d",
    ];
    let artifacts = outputs
        .iter()
        .map(|name| fs::read(root.join(name)))
        .collect::<std::io::Result<Vec<_>>>()?;
    for refresh in [false, true] {
        fixture.verify_action(
            &gcc_module_command(fixture, &root, &args, refresh)?,
            (&key, if refresh { "worker" } else { "hit" }),
        )?;
        for (name, bytes) in outputs.iter().zip(&artifacts) {
            assert_eq!(fs::read(root.join(name))?, *bytes, "{name}");
        }
    }
    let link = ["base.o", "facade.o", "main.o", "-o", "program"];
    gcc_module_command(fixture, &root, &link, false)?;
    assert_eq!(
        Command::new(root.join("program")).status()?.code(),
        Some(42)
    );
    fs::write(
        &base,
        "export module base;\nexport constexpr int basevalue(){return 43;}\n",
    )?;
    gcc_module_command(fixture, &root, &["-c", "base.cpp"], false)?;
    assert_ne!(
        action_report(&gcc_module_command(fixture, &root, &args, false)?)?.0,
        key
    );
    gcc_module_command(fixture, &root, &link, false)?;
    assert_eq!(
        Command::new(root.join("program")).status()?.code(),
        Some(43)
    );
    // A driver-owned object/CMI chain can also end in its own linker stage.
    gcc_module_command(
        fixture,
        &root,
        &["base.cpp", "facade.cpp", "main.cpp", "-o", "whole"],
        false,
    )?;
    assert_eq!(Command::new(root.join("whole")).status()?.code(), Some(43));
    Ok(())
}

fn verify_gcc_compound_module_replacement(fixture: &DirectCompilerFixture<'_>) -> Result<()> {
    let root = fixture.cwd.join("compound-replacement");
    fs::create_dir_all(&root)?;
    let module = root.join("previous.cpp");
    fs::write(
        &module,
        "export module previous;\nexport constexpr int value(){return 11;}\n",
    )?;
    gcc_module_command(fixture, &root, &["-c", "previous.cpp"], false)?;
    fs::write(
        &module,
        "export module previous;\nexport constexpr int value(){return 22;}\n",
    )?;
    fs::write(
        root.join("main.cpp"),
        "import previous;\nstatic_assert(value()==11);\nint main(){return value();}\n",
    )?;
    let args = [
        "-std=c++20",
        "-fmodules-ts",
        "-O2",
        "-c",
        "main.cpp",
        "previous.cpp",
    ];
    let first = fixture.run_configured(Path::new("/usr/bin/g++"), &args, None, |command| {
        command.current_dir(&root);
    })?;
    assert_eq!(action_report(&first)?.1, "worker");
    gcc_module_command(
        fixture,
        &root,
        &["previous.o", "main.o", "-o", "program"],
        false,
    )?;
    assert_eq!(
        Command::new(root.join("program")).status()?.code(),
        Some(11)
    );
    let failure = fixture.run_raw(Path::new("/usr/bin/g++"), &args, None, |command| {
        command.current_dir(&root);
    })?;
    assert!(!failure.status.success());
    assert!(String::from_utf8_lossy(&failure.stderr).contains("static assertion"));
    Ok(())
}

struct GccModuleChain {
    custom_mapper: bool,
    structured: bool,
}

impl GccModuleChain {
    fn setup(&self, roots: &[PathBuf; 2]) -> Result<()> {
        for root in roots {
            fs::create_dir_all(root.join("src"))?;
            fs::create_dir_all(root.join("build"))?;
            fs::write(root.join("src/value.h"), "#define VALUE 42\n")?;
            fs::write(
                root.join("src/base.cpp"),
                "module;\n#include \"value.h\"\nexport module base;\nexport constexpr int basevalue(){return VALUE;}\n",
            )?;
            fs::write(
                root.join("src/part.cpp"),
                "export module math:part;\nimport base;\nexport constexpr int value(){return basevalue();}\nexport constexpr const char *name(){return __FILE__;}\nexport constexpr const char *builtin_name(){return __builtin_FILE();}\n",
            )?;
            fs::write(
                root.join("src/math.cpp"),
                "export module math;\nexport import :part;\nexport constexpr int result(){return value();}\n",
            )?;
            fs::write(
                root.join("src/main.cpp"),
                "import math;\nextern \"C\" int puts(const char *);\nint main(){puts(name());puts(builtin_name());return result();}\n",
            )?;
            if self.custom_mapper {
                fs::write(
                    root.join("mapper"),
                    "$root ../cache dir\nbase base.gcm\nmath:part nested/deep/part file.gcm\nmath main.gcm\nunused missing.gcm\n",
                )?;
            }
        }
        Ok(())
    }

    fn cmi(&self, root: &Path, unit: &str) -> PathBuf {
        root.join(match (self.custom_mapper, unit) {
            (true, "base") => "cache dir/base.gcm",
            (true, "part") => "cache dir/nested/deep/part file.gcm",
            (true, _) => "cache dir/main.gcm",
            (false, "base") => "build/gcm.cache/base.gcm",
            (false, "part") => "build/gcm.cache/math-part.gcm",
            (false, _) => "build/gcm.cache/math.gcm",
        })
    }

    fn compile(
        &self,
        fixture: &DirectCompilerFixture<'_>,
        root: &Path,
        unit: &str,
        refresh: bool,
    ) -> Result<std::process::Output> {
        let input = format!("../src/{unit}.cpp");
        let object = format!("{unit}.o");
        let dependency = format!("{unit}.d");
        let json = format!("-fdeps-file={unit}.json");
        let target = format!("-fdeps-target={unit}.o");
        let mut args = vec![
            "-std=c++20",
            "-fmodules-ts",
            "-O2",
            "-g",
            "-c",
            &input,
            "-o",
            &object,
            "-MD",
            "-MF",
            &dependency,
        ];
        if self.custom_mapper && unit != "main" {
            args.push("-fmodule-mapper=../mapper");
        }
        if self.structured && unit == "math" {
            args.extend(["-fdeps-format=p1689r5", &json, &target]);
        }
        fixture.run_raw(Path::new("/usr/bin/g++"), &args, None, |command| {
            command.current_dir(root.join("build"));
            if self.custom_mapper && unit == "main" {
                command.env("CXX_MODULE_MAPPER", "../mapper");
            }
            if refresh {
                command.env("SCCACHE_RECACHE", "1");
            }
        })
    }

    fn artifacts(&self, root: &Path, unit: &str) -> Vec<PathBuf> {
        let mut files = vec![
            root.join("build").join(format!("{unit}.o")),
            root.join("build").join(format!("{unit}.d")),
        ];
        if unit != "main" {
            files.push(self.cmi(root, unit));
        }
        if self.structured && unit == "math" {
            files.push(root.join("build/math.json"));
        }
        files
    }

    fn verify_reuse(
        &self,
        fixture: &DirectCompilerFixture<'_>,
        roots: &[PathBuf; 2],
    ) -> Result<BTreeMap<&'static str, String>> {
        let mut keys = BTreeMap::new();
        for unit in ["base", "part", "math", "main"] {
            let (key, origin) = action_report(&self.compile(fixture, &roots[0], unit, false)?)?;
            assert_eq!(origin, "worker");
            let bytes = self
                .artifacts(&roots[0], unit)
                .iter()
                .map(fs::read)
                .collect::<std::io::Result<Vec<_>>>()?;
            for refresh in [false, true] {
                fixture.verify_action(
                    &self.compile(fixture, &roots[1], unit, refresh)?,
                    (&key, if refresh { "worker" } else { "hit" }),
                )?;
                for (file, expected) in self.artifacts(&roots[1], unit).iter().zip(&bytes) {
                    assert_eq!(&fs::read(file)?, expected, "{}", file.display());
                }
            }
            keys.insert(unit, key);
        }
        Ok(keys)
    }

    fn verify_dependencies(&self, root: &Path) -> Result<()> {
        let deps = fs::read_to_string(root.join("build/part.d"))?;
        assert!(
            deps.contains("../src/part.cpp") && deps.contains("base.gcm"),
            "{deps}"
        );
        assert!(fs::read_to_string(root.join("build/base.d"))?.contains("../src/value.h"));
        if self.custom_mapper {
            assert!(
                deps.contains("../cache\\ dir/nested/deep/part\\ file.gcm"),
                "{deps}"
            );
        } else {
            assert!(deps.contains("gcm.cache/math-part.gcm"), "{deps}");
        }
        if self.structured {
            let json: serde_json::Value =
                serde_json::from_slice(&fs::read(root.join("build/math.json"))?)?;
            assert_eq!(json["rules"][0]["provides"][0]["logical-name"], "math");
        }

        Ok(())
    }

    fn link(fixture: &DirectCompilerFixture<'_>, root: &Path, expected: i32) -> Result<()> {
        let cwd = root.join("build");
        fixture.run_configured(
            Path::new("/usr/bin/g++"),
            &["base.o", "part.o", "math.o", "main.o", "-o", "program"],
            None,
            |command| {
                command.current_dir(&cwd);
            },
        )?;
        let result = Command::new(cwd.join("program")).output()?;
        assert_eq!(result.status.code(), Some(expected));
        assert_eq!(result.stdout, b"../src/part.cpp\n../src/part.cpp\n");
        Ok(())
    }

    fn verify_mutation(
        &self,
        fixture: &DirectCompilerFixture<'_>,
        roots: &[PathBuf; 2],
        keys: &BTreeMap<&str, String>,
    ) -> Result<()> {
        Self::link(fixture, &roots[1], 42)?;
        fs::remove_dir_all(&roots[0])?;
        fs::write(roots[1].join("src/value.h"), "#define VALUE 43\n")?;
        for unit in ["base", "part", "math", "main"] {
            assert_ne!(
                action_report(&self.compile(fixture, &roots[1], unit, false)?)?.0,
                keys[unit]
            );
        }
        Self::link(fixture, &roots[1], 43)?;
        fs::remove_file(roots[1].join("src/base.cpp"))?;
        fs::remove_file(roots[1].join("src/part.cpp"))?;
        fs::remove_file(roots[1].join("src/math.cpp"))?;
        let (key, origin) = action_report(&self.compile(fixture, &roots[1], "main", false)?)?;
        assert_eq!(origin, "hit");
        assert_ne!(key, keys["main"]);

        // The partition is embedded in the facade, but the distinct base
        // module remains an external transitive import. Its absence must
        // invalidate a previously successful consumer action.
        fs::remove_file(self.cmi(&roots[1], "base"))?;
        let result = self.compile(fixture, &roots[1], "main", false)?;
        assert!(!result.status.success());
        assert!(String::from_utf8_lossy(&result.stderr).contains("base"));
        Ok(())
    }
}

/// This source passes GCC's syntax-only AST reader but fails code generation.
fn native_gcc_module_failed_codegen(fixture: &DirectCompilerFixture<'_>) -> Result<()> {
    let root = fixture.cwd.join("failed-codegen");
    fs::create_dir_all(&root)?;
    fs::write(
        root.join("broken.cpp"),
        "export module broken;\nexport int test(int value) { asm volatile (\"\" : : \"i\"(value)); return value; }\n",
    )?;
    let result = fixture.run_raw(
        Path::new("/usr/bin/g++"),
        &["-std=c++20", "-fmodules-ts", "-c", "-O0", "broken.cpp"],
        None,
        |command| {
            command.current_dir(&root);
        },
    )?;
    assert!(!result.status.success());
    assert!(String::from_utf8_lossy(&result.stderr).contains("constraint"));
    assert!(!root.join("gcm.cache").exists());
    Ok(())
}

fn native_gcc_module_literal_coordinates(fixture: &DirectCompilerFixture<'_>) -> Result<()> {
    let compiler = Path::new("/usr/bin/g++");
    let roots = [
        fixture.cwd.join("literal/first"),
        fixture.cwd.join("literal/second"),
    ];
    let mut keys = Vec::new();
    for root in roots {
        fs::create_dir_all(&root)?;
        let source = root.join("literal.cpp");
        fs::write(
            &source,
            "export module literal;\nexport constexpr const char *filename(){return __builtin_FILE();}\n",
        )?;
        let source_name = source.to_str().context("non-UTF8 fixture source")?;
        let args = [
            "-std=c++20",
            "-fmodules-ts",
            "-fmodule-only",
            "-c",
            source_name,
            "-o",
            "unwritten.o",
        ];
        let (key, origin) =
            action_report(&fixture.run_configured(compiler, &args, None, |command| {
                command.current_dir(&root);
            })?)?;
        assert_eq!(origin, "worker");
        assert!(!root.join("unwritten.o").exists());
        assert!(root.join("gcm.cache/literal.gcm").is_file());
        keys.push(key);
        fs::write(
            &source,
            "export module literal;\nexport int broken = missing;\n",
        )?;
        let result = fixture.run_raw(compiler, &args, None, |command| {
            command.current_dir(&root);
        })?;
        assert!(!result.status.success());
        assert!(String::from_utf8_lossy(&result.stderr).contains("missing"));
    }
    assert_ne!(keys[0], keys[1]);
    Ok(())
}

#[test]
#[ignore = "requires Linux Bubblewrap, GCC and nonrandomized worker address layout"]
fn native_staged_gcc_pch_coordinates() -> Result<()> {
    direct_compiler_stages_with_inputs(
        FixtureInputs::DiscoveredOnDemand,
        &[("GCC PCH source coordinates", native_gcc_pch_coordinates)],
    )
}

fn native_gcc_pch_coordinates(fixture: &DirectCompilerFixture<'_>) -> Result<()> {
    for explicit_map in [false, true] {
        let root = fixture
            .cwd
            .join(if explicit_map { "mapped" } else { "unmapped" });
        let roots = [root.join("first"), root.join("other/deep/second")];
        write_gcc_pch_fixture(&roots)?;
        verify_relative_gcc_pch(fixture, &roots, explicit_map)?;
    }
    let roots = [
        fixture.cwd.join("absolute/first"),
        fixture.cwd.join("absolute/other/deep/second"),
    ];
    write_gcc_pch_fixture(&roots)?;
    verify_absolute_gcc_pch(fixture, &roots)
}

fn write_gcc_pch_fixture(roots: &[PathBuf; 2]) -> Result<()> {
    for root in roots {
        for directory in ["include", "src", "build"] {
            fs::create_dir_all(root.join(directory))?;
        }
        fs::write(root.join("src/value.h"), "#define VALUE 42\n")?;
        fs::write(
            root.join("include/pch.h"),
            "#include \"../src/value.h\"\nstatic inline int value(void){return VALUE;}\nstatic inline const char *name(void){return __FILE__;}\nstatic inline const char *builtin_name(void){return __builtin_FILE();}\n",
        )?;
        fs::write(
            root.join("build/main.c"),
            "#include \"../include/pch.h\"\nextern int puts(const char *); int main(void){puts(name());puts(builtin_name());return value();}\n",
        )?;
    }
    Ok(())
}

fn verify_relative_gcc_pch(
    fixture: &DirectCompilerFixture<'_>,
    roots: &[PathBuf; 2],
    explicit_map: bool,
) -> Result<()> {
    let compiler = Path::new("/usr/bin/gcc");
    let produce = |root: &Path, refresh: bool| -> Result<_> {
        let map = format!("-ffile-prefix-map={}=/project", root.display());
        let mut args = vec![
            "-nostdinc",
            "-O2",
            "-g",
            "-x",
            "c-header",
            "-c",
            "../include/pch.h",
            "-o",
            "../include/pch.h.gch",
            "-MD",
            "-MF",
            "pch.d",
        ];
        if explicit_map {
            args.push(&map);
        }
        fixture.run_configured(compiler, &args, None, |command| {
            command.current_dir(root.join("build"));
            if refresh {
                command.env("SCCACHE_RECACHE", "1");
            }
        })
    };
    let (key, origin) = action_report(&produce(&roots[0], false)?)?;
    assert_eq!(origin, "worker");
    let bytes = fs::read(roots[0].join("include/pch.h.gch"))?;
    for refresh in [false, true] {
        fixture.verify_action(
            &produce(&roots[1], refresh)?,
            (&key, if refresh { "worker" } else { "hit" }),
        )?;
        assert_eq!(fs::read(roots[1].join("include/pch.h.gch"))?, bytes);
        let deps = fs::read_to_string(roots[1].join("build/pch.d"))?;
        assert!(deps.contains("../include/pch.h"), "{deps}");
        assert!(deps.contains("../src/value.h"), "{deps}");
    }
    fs::remove_dir_all(&roots[0])?;
    verify_gcc_pch_consumer(fixture, &roots[1], explicit_map, 42)?;
    fs::write(roots[1].join("src/value.h"), "#define VALUE 43\n")?;
    assert_ne!(action_report(&produce(&roots[1], false)?)?.0, key);
    verify_gcc_pch_consumer(fixture, &roots[1], explicit_map, 43)?;

    Ok(())
}

fn verify_absolute_gcc_pch(
    fixture: &DirectCompilerFixture<'_>,
    roots: &[PathBuf; 2],
) -> Result<()> {
    let compiler = Path::new("/usr/bin/gcc");
    // A later consumer evaluates builtin_name() using the stored line
    // table and its own file-prefix map. The producer's physical source
    // name is therefore program-visible, not just diagnostic text.
    let mut keys = Vec::new();
    for root in roots {
        let source = root.join("include/pch.h");
        let source = source.to_str().context("non-UTF8 fixture source")?;
        let mapping = format!("-ffile-prefix-map={}=/project", root.display());
        let produce = |refresh| {
            fixture.run_configured(
                compiler,
                &[
                    "-nostdinc",
                    "-O2",
                    "-g",
                    &mapping,
                    "-x",
                    "c-header",
                    "-c",
                    source,
                    "-o",
                    "../include/pch.h.gch",
                ],
                None,
                |command| {
                    command.current_dir(root.join("build"));
                    if refresh {
                        command.env("SCCACHE_RECACHE", "1");
                    }
                },
            )
        };
        let (key, origin) = action_report(&produce(false)?)?;
        assert_eq!(origin, "worker");
        let artifact = root.join("include/pch.h.gch");
        let first = fs::read(&artifact)?;
        fixture.verify_action(&produce(true)?, (&key, "worker"))?;
        assert_eq!(fs::read(&artifact)?, first);
        keys.push(key);
    }
    assert_ne!(keys[0], keys[1]);
    Ok(())
}

fn verify_gcc_pch_consumer(
    fixture: &DirectCompilerFixture<'_>,
    root: &Path,
    explicit_map: bool,
    expected: i32,
) -> Result<()> {
    let compiler = Path::new("/usr/bin/gcc");
    let cwd = root.join("build");
    let map = format!("-ffile-prefix-map={}=/project", root.display());
    let mut args = vec![
        "-nostdinc",
        "-O2",
        "-g",
        "-fpch-preprocess",
        "-H",
        "-c",
        "main.c",
        "-o",
        "main.o",
    ];
    if explicit_map {
        args.push(&map);
    }
    let output = fixture.run_configured(compiler, &args, None, |command| {
        command.current_dir(&cwd);
    })?;
    ensure!(
        String::from_utf8_lossy(&output.stderr)
            .lines()
            .any(|line| line.starts_with('!') && line.ends_with("pch.h.gch")),
        "actual GCC reader did not load PCH: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    fixture.run_configured(compiler, &["main.o", "-o", "program"], None, |command| {
        command.current_dir(&cwd);
    })?;
    let result = Command::new(cwd.join("program")).output()?;
    assert_eq!(result.status.code(), Some(expected));
    assert_eq!(result.stdout, b"../include/pch.h\n../include/pch.h\n");
    Ok(())
}

#[test]
#[ignore = "requires Linux Bubblewrap, GCC, Clang and native distributed test fleet"]
fn native_staged_serialized_driver_outputs() -> Result<()> {
    direct_compiler_stages_with_inputs(
        FixtureInputs::DiscoveredOnDemand,
        &[
            ("wrapped Clang PCH reader", native_wrapped_clang_pch_reader),
            ("wrapped GCC PCH output", native_wrapped_gcc_pch_output),
            (
                "wrapped Clang module companion",
                native_wrapped_clang_module_output,
            ),
        ],
    )
}

#[test]
#[ignore = "requires Linux Bubblewrap, GCC, Clang and native distributed test fleet"]
fn native_staged_projected_diagnostics() -> Result<()> {
    direct_compiler_stages_with_inputs(
        FixtureInputs::DiscoveredOnDemand,
        &[
            (
                "projected source diagnostics",
                native_projected_source_diagnostics,
            ),
            (
                "projected linker diagnostics",
                native_projected_linker_diagnostics,
            ),
            (
                "literal default module diagnostics",
                native_literal_module_diagnostics,
            ),
        ],
    )
}

fn native_projected_source_diagnostics(fixture: &DirectCompilerFixture<'_>) -> Result<()> {
    let source = fixture.cwd.join("diagnostic.c");
    fs::write(
        &source,
        "__attribute__((deprecated)) static int old(void){return 42;} int main(void){return old();}\n",
    )?;
    let name = source.to_str().context("non-UTF8 fixture source")?;
    for compiler in [Path::new("/usr/bin/gcc"), Path::new("/usr/bin/clang")] {
        for linked in [false, true] {
            let mut args = vec!["-g", "-O2", "-flto", "-Wdeprecated-declarations", name];
            if linked {
                if compiler.ends_with("clang") {
                    args.push("-fuse-ld=lld");
                }
                args.extend(["-o", "program"]);
            } else {
                args.extend(["-c", "-o", "diagnostic.o"]);
            }
            // Warnings must survive delivery without another distributed
            // compilation or a separate exact-coordinate cache entry.
            let first = fixture.run(compiler, &args, None)?;
            assert_eq!(action_reports(&first)?.len(), 1);
            let (key, origin) = action_report(&first)?;
            assert_eq!(origin, "worker");
            let second = fixture.run(compiler, &args, None)?;
            assert_eq!(action_reports(&second)?, [(key, "hit".into())]);
            for output in [&first, &second] {
                let stderr = String::from_utf8_lossy(&output.stderr);
                assert!(stderr.contains("deprecated"), "{stderr}");
            }
            if linked {
                assert_eq!(
                    Command::new(fixture.cwd.join("program")).status()?.code(),
                    Some(42)
                );
            }
        }
    }
    Ok(())
}

fn native_projected_linker_diagnostics(fixture: &DirectCompilerFixture<'_>) -> Result<()> {
    let compiler = Path::new("/usr/bin/gcc");
    let cwd = fixture.cwd;
    fs::write(
        cwd.join("first.c"),
        "int common; int main(void){return common;}\n",
    )?;
    fs::write(cwd.join("second.c"), "int common;\n")?;
    for name in ["first", "second"] {
        fixture.run(
            compiler,
            &[
                "-fcommon",
                "-c",
                &format!("{name}.c"),
                "-o",
                &format!("{name}.o"),
            ],
            None,
        )?;
    }
    let first = cwd.join("first.o");
    let second = cwd.join("second.o");
    let first = first.to_str().context("non-UTF8 fixture object")?;
    let second = second.to_str().context("non-UTF8 fixture object")?;
    let args = ["-Wl,--warn-common", first, second, "-o", "program"];
    let cold = fixture.run(compiler, &args, None)?;
    assert_eq!(action_reports(&cold)?.len(), 1);
    let (key, origin) = action_report(&cold)?;
    assert_eq!(origin, "worker");
    let warm = fixture.run(compiler, &args, None)?;
    assert_eq!(action_reports(&warm)?, [(key, "hit".into())]);
    for output in [&cold, &warm] {
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(stderr.contains("common"), "{stderr}");
    }
    assert_eq!(Command::new(cwd.join("program")).status()?.code(), Some(0));
    Ok(())
}

fn native_literal_module_diagnostics(fixture: &DirectCompilerFixture<'_>) -> Result<()> {
    let compiler = Path::new("/usr/bin/clang++");
    let root = fixture.cwd;
    let producer = root.join("producer");
    let consumer = root.join("consumer/deep");
    fs::create_dir_all(&producer)?;
    fs::create_dir_all(&consumer)?;
    let source = producer.join("math.cppm");
    fs::write(
        &source,
        "export module math; export [[deprecated(\"old\")]] inline int old(){return 42;}\n",
    )?;
    fs::write(
        consumer.join("main.cpp"),
        "import math; int main(){return old();}\n",
    )?;
    fixture.run_configured(
        compiler,
        &[
            "-std=c++20",
            "-g",
            "-O2",
            "-c",
            "math.cppm",
            "-fmodule-output=math.pcm",
            "-o",
            "math.o",
        ],
        None,
        |command| {
            command.current_dir(&producer);
        },
    )?;
    fs::copy(producer.join("math.pcm"), consumer.join("math.pcm"))?;
    let args = [
        "-std=c++20",
        "-fmodule-file=math=math.pcm",
        "-Wdeprecated-declarations",
        "-c",
        "main.cpp",
        "-o",
        "main.o",
    ];
    let actual = fixture.run_configured(compiler, &args, None, |command| {
        command.current_dir(&consumer);
    })?;
    let stderr = String::from_utf8_lossy(&actual.stderr);
    assert!(stderr.contains("deprecated"), "{stderr}");
    assert_eq!(action_reports(&actual)?.len(), 1);
    // A real frontend diagnostic may read the original module source.
    // Compare the managed reader with the unmodified compiler's own
    // metadata-only action, rather than assuming every Clang ABI rejects.
    fs::remove_file(&source)?;
    let expected = Command::new(compiler)
        .current_dir(&consumer)
        .args([
            "-std=c++20",
            "-fmodule-file=math=math.pcm",
            "-Wdeprecated-declarations",
            "-fsyntax-only",
            "main.cpp",
        ])
        .output()?;
    let actual = fixture.run_raw(compiler, &args, None, |command| {
        command.current_dir(&consumer);
    })?;
    assert_eq!(
        actual.status.success(),
        expected.status.success(),
        "{}",
        String::from_utf8_lossy(&actual.stderr)
    );
    Ok(())
}

#[test]
#[ignore = "requires Linux Bubblewrap, GCC, Clang and native distributed test fleet"]
fn native_staged_compound_lto_coordinates() -> Result<()> {
    direct_compiler_stages(&[
        ("GCC compound LTO coordinates", native_gcc_lto_compound_link),
        (
            "Clang compound LTO coordinates",
            native_clang_lto_compound_link,
        ),
    ])
}

#[test]
#[ignore = "requires Linux Bubblewrap, GCC, Clang and native distributed test fleet"]
fn native_staged_cmake_scratch_links() -> Result<()> {
    direct_compiler_stages(&[
        ("GCC CMake scratch links", native_gcc_cmake_scratch_links),
        (
            "Clang CMake scratch links",
            native_clang_cmake_scratch_links,
        ),
    ])
}

#[test]
#[ignore = "requires Linux Bubblewrap, Clang and native distributed test fleet"]
fn native_staged_relocatable_module_coordinates() -> Result<()> {
    direct_compiler_stages(&[(
        "Clang cwd-relative module",
        native_relocatable_module_coordinates,
    )])
}

#[test]
#[ignore = "requires Linux Bubblewrap, Clang 23 and native distributed test fleet"]
fn native_staged_relocatable_pch_coordinates() -> Result<()> {
    direct_compiler_stages(&[
        (
            "Clang relocatable PCH sysroot",
            native_relocatable_pch_coordinates,
        ),
        ("legacy Clang PCH writer", native_legacy_pch_coordinates),
    ])
}

#[test]
#[ignore = "requires Linux Bubblewrap, GCC, Clang, managed nightly and native distributed test fleet"]
fn native_staged_driver_phases() -> Result<()> {
    direct_compiler_stages(&[
        ("exact driver phases", native_exact_driver_phase_contract),
        (
            "auxiliary artifacts and timing replay",
            native_driver_auxiliary_artifacts_and_timing_replay,
        ),
    ])
}

#[test]
#[ignore = "requires Linux Bubblewrap, GCC, Clang, managed nightly and native distributed test fleet"]
fn native_staged_metadata_and_leases() -> Result<()> {
    direct_compiler_stages(&[
        (
            "compiler metadata normalization",
            native_compiler_metadata_normalization_contract,
        ),
        (
            "null source and assembly output",
            native_null_source_and_assembly_output_contract,
        ),
        (
            "opaque Rust lease relocation",
            native_rust_opaque_lease_relocation_contract,
        ),
        (
            "external literal Rust dependency across independent leases",
            native_rust_external_literal_dependency_contract,
        ),
        (
            "literal generated Rust input roots",
            native_rust_literal_generated_root_contract,
        ),
        (
            "Rust outputs within generated and source roots",
            native_rust_output_namespace_contract,
        ),
        (
            "Rust explicit output and absent search coordinates",
            native_rust_exact_output_layout_contract,
        ),
        (
            "Rust named target and archive path constraints",
            native_rust_consumer_path_constraints,
        ),
    ])
}

#[test]
#[ignore = "requires Linux Bubblewrap, GCC, Clang, managed nightly and native distributed test fleet"]
fn native_staged_rust_output_types() -> Result<()> {
    direct_compiler_stages(&[
        ("implicit Rust crate type", implicit_crate_type_contract),
        (
            "UEFI COFF link and replay",
            native_rust_uefi_coff_link_and_replay,
        ),
    ])
}

#[test]
#[ignore = "requires Linux Bubblewrap, GCC, Clang, managed nightly and native distributed test fleet"]
fn native_staged_rust_instrumentation() -> Result<()> {
    direct_compiler_stages(&[
        ("compiler profile routing", verify_compiler_profile_routing),
        (
            "coverage source identity",
            native_rust_coverage_source_identity_contract,
        ),
    ])
}

fn build_extern_fixture(fixture: &DirectCompilerFixture<'_>, name: &str, value: u32) -> Result<()> {
    let cwd = fixture.cwd;
    let source = format!("{name}.rs");
    fs::write(
        cwd.join(&source),
        format!("pub fn value() -> u32 {{ {value} }}"),
    )?;
    fixture.run(
        &fixture.rustc,
        &[
            "--crate-name",
            name,
            "--crate-type=rlib",
            "--edition=2024",
            "--emit=metadata,link",
            "-Zembed-metadata=no",
            "--out-dir",
            "deps",
            &source,
        ],
        None,
    )?;
    Ok(())
}

/// A changed unused explicit dependency must not invalidate the linked Rust result.
/// The final link consumes the exact selected archive, even after relocation.
fn native_rust_unused_extern_replay(fixture: &DirectCompilerFixture<'_>) -> Result<()> {
    let cwd = fixture.cwd;
    fs::create_dir(cwd.join("deps"))?;
    build_extern_fixture(fixture, "used", 42)?;
    build_extern_fixture(fixture, "unused", 3)?;
    fs::write(
        cwd.join("consumer.rs"),
        b"fn main() { println!(\"{}\", used::value()); }",
    )?;
    let args = [
        "--crate-name",
        "consumer",
        "--crate-type=bin",
        "--edition=2024",
        "--emit=link,dep-info",
        "--out-dir",
        "out",
        "-Zbinary-dep-depinfo",
        "-Wunused-crate-dependencies",
        "--extern",
        "used=deps/libused.rmeta",
        "--extern",
        "used=deps/libused.rlib",
        "--extern",
        "unused=deps/libunused.rmeta",
        "--extern",
        "unused=deps/libunused.rlib",
        "-Ldependency=deps",
        "consumer.rs",
    ];
    let compile = || fixture.run(&fixture.rustc, &args, None);
    let binary = cwd.join("out/consumer");
    let first = compile()?;
    let initial = fs::read(&binary)?;
    let unused = fs::read(cwd.join("deps/libunused.rmeta"))?;
    build_extern_fixture(fixture, "unused", 4)?;
    assert_ne!(unused, fs::read(cwd.join("deps/libunused.rmeta"))?);
    fs::remove_file(&binary)?;
    let second = compile()?;
    let a = action_reports(&first)?;
    let b = action_reports(&second)?;
    assert_eq!(a.len(), 1, "cold linked action: {a:?}");
    assert_eq!(b.len(), 1, "warm linked action: {b:?}");
    assert_eq!(
        a[0].0, b[0].0,
        "unused extern invalidated the linked result"
    );
    assert_eq!(b[0].1, "hit");
    assert_eq!(initial, fs::read(&binary)?);
    assert!(String::from_utf8_lossy(&second.stderr).contains("extern crate `unused` is unused"));
    build_extern_fixture(fixture, "used", 43)?;
    let changed = action_reports(&compile()?)?;
    assert_ne!(changed[0].0, b[0].0);
    let output = Command::new(&binary).output()?;
    assert!(output.status.success());
    assert_eq!(output.stdout, b"43\n");
    verify_extern_relocation(fixture, &args, &changed[0].0)?;
    verify_relative_link_output(fixture)?;
    verify_module_source_coordinates(fixture)
}

fn verify_extern_relocation(
    fixture: &DirectCompilerFixture<'_>,
    args: &[&str],
    previous_key: &str,
) -> Result<()> {
    let cwd = fixture.cwd;
    fs::create_dir(cwd.join("renamed"))?;
    for extension in ["rlib", "rmeta"] {
        fs::rename(
            cwd.join(format!("deps/libused.{extension}")),
            cwd.join(format!("renamed/libused-new.{extension}")),
        )?;
    }
    let relocated = args
        .iter()
        .map(|arg| match *arg {
            "used=deps/libused.rlib" => "used=renamed/libused-new.rlib",
            "used=deps/libused.rmeta" => "used=renamed/libused-new.rmeta",
            other => other,
        })
        .collect::<Vec<_>>();
    let compile = || fixture.run(&fixture.rustc, &relocated, None);
    // The relocated binding must select the same archive, not its former path.
    let moved = action_reports(&compile()?)?;
    assert_ne!(previous_key, moved[0].0);
    let binary = cwd.join("out/consumer");
    let result = Command::new(&binary).output()?;
    assert!(result.status.success());
    assert_eq!(result.stdout, b"43\n");
    // Replacing the obsolete path with different code must not affect replay.
    build_extern_fixture(fixture, "used", 44)?;
    fs::remove_file(&binary)?;
    let replay = action_reports(&compile()?)?;
    assert_eq!(moved[0].0, replay[0].0);
    assert_eq!(replay[0].1, "hit");
    let result = Command::new(&binary).output()?;
    assert!(result.status.success());
    assert_eq!(result.stdout, b"43\n");
    Ok(())
}

fn verify_relative_link_output(fixture: &DirectCompilerFixture<'_>) -> Result<()> {
    let cwd = fixture.cwd;
    let subdir = cwd.join("subcwd");
    fs::create_dir(&subdir)?;
    let source = cwd.join("consumer.rs");
    let metadata = format!("used={}/renamed/libused-new.rmeta", cwd.display());
    let archive = format!("used={}/renamed/libused-new.rlib", cwd.display());
    let search = format!("-Ldependency={}/renamed", cwd.display());
    let compile = |directory: &Path, output: &str| {
        fixture.run_configured(
            &fixture.rustc,
            &[
                "--crate-name",
                "cwd_consumer",
                "--crate-type=bin",
                "--edition=2024",
                "--emit=link,dep-info",
                "--out-dir",
                output,
                "--extern",
                &metadata,
                "--extern",
                &archive,
                &search,
                source.to_str().context("source path")?,
            ],
            None,
            |command| {
                command.current_dir(directory);
            },
        )
    };
    let first = action_reports(&compile(cwd, "out")?)?;
    let binary = cwd.join("out/cwd_consumer");
    fs::remove_file(&binary)?;
    let moved = action_reports(&compile(&subdir, "../out")?)?;
    assert_ne!(first[0].0, moved[0].0);
    let result = Command::new(&binary).output()?;
    assert!(result.status.success());
    assert_eq!(result.stdout, b"43\n");
    Ok(())
}

/// A renamed module changes file!() and source metadata, while moving an
/// otherwise identical relative-source build to another root does not.
fn verify_module_source_coordinates(fixture: &DirectCompilerFixture<'_>) -> Result<()> {
    let roots = [
        fixture.cwd.join("source-first"),
        fixture.cwd.join("source-second"),
    ];
    for root in &roots {
        fs::create_dir_all(root.join("out"))?;
        fs::write(
            root.join("lib.rs"),
            b"mod child; pub fn location() -> &'static str { child::location() }",
        )?;
        fs::write(
            root.join("child.rs"),
            b"pub fn location() -> &'static str { file!() }",
        )?;
    }
    let compile = |root: &Path| {
        fixture.run_configured(
            &fixture.rustc,
            &[
                "--crate-name",
                "source_coordinates",
                "--crate-type=rlib",
                "--edition=2024",
                "--emit=metadata,link,dep-info",
                "-Cdebuginfo=2",
                "--out-dir",
                "out",
                "lib.rs",
            ],
            None,
            |command| {
                command.current_dir(root);
            },
        )
    };
    let first = action_report(&compile(&roots[0])?)?;
    let second = action_report(&compile(&roots[1])?)?;
    assert_eq!(
        first.0, second.0,
        "physical checkout prefix invalidated remapped source identity"
    );
    assert_eq!(second.1, "hit");
    let archive = "out/libsource_coordinates.rlib";
    let metadata = "out/libsource_coordinates.rmeta";
    for file in [archive, metadata] {
        assert_eq!(
            fs::read(roots[0].join(file))?,
            fs::read(roots[1].join(file))?
        );
    }
    let root = &roots[1];
    fs::create_dir(root.join("child"))?;
    fs::rename(root.join("child.rs"), root.join("child/mod.rs"))?;
    let changed = action_report(&compile(root)?)?;
    assert_ne!(
        first.0, changed.0,
        "module relocation replayed stale source metadata"
    );
    fs::write(
        root.join("consumer.rs"),
        b"fn main() { println!(\"{}\", source_coordinates::location()); }",
    )?;
    fixture.run_configured(
        &fixture.rustc,
        &[
            "--crate-name",
            "source_consumer",
            "--crate-type=bin",
            "--edition=2024",
            "--emit=link",
            "--out-dir",
            "out",
            "--extern",
            "source_coordinates=out/libsource_coordinates.rlib",
            "consumer.rs",
        ],
        None,
        |command| {
            command.current_dir(root);
        },
    )?;
    let result = Command::new(root.join("out/source_consumer")).output()?;
    assert!(result.status.success());
    assert_eq!(result.stdout, b"child/mod.rs\n");
    Ok(())
}

/// Host linker plugins load a separate transitive DSO closure. Target
/// -L and sysroot paths do not determine their runtime library selection.
fn native_linker_plugin_transitive_runtime_closure(
    fixture: &DirectCompilerFixture<'_>,
) -> Result<()> {
    let gcc = Path::new("/usr/bin/gcc");
    let cwd = fixture.cwd;
    fs::create_dir(cwd.join("leaf"))?;
    fs::write(cwd.join("leaf.c"), b"int leaf(void){return 42;}\n")?;
    fs::write(
        cwd.join("helper.c"),
        b"extern int leaf(void); int helper(void){return leaf();}\n",
    )?;
    fs::write(cwd.join("plugin.c"), b"#include <stdio.h>\nextern int helper(void); int onload(void *unused){(void)unused; return helper()==42 && puts(\"\")>=0 ? 0 : 1;}\n")?;
    let leaf = [
        "-shared",
        "-fPIC",
        "leaf.c",
        "-Wl,-soname,libprobe-leaf.so",
        "-o",
        "leaf/libprobe-leaf.so",
    ];
    fixture.run(gcc, &leaf, None)?;
    fixture.run(
        gcc,
        &[
            "-shared",
            "-fPIC",
            "helper.c",
            "-Lleaf",
            "-lprobe-leaf",
            "-Wl,-rpath,$ORIGIN/leaf",
            "-Wl,-soname,libprobe-helper.so",
            "-o",
            "libprobe-helper.so",
        ],
        None,
    )?;
    fixture.run(
        gcc,
        &[
            "-shared",
            "-fPIC",
            "plugin.c",
            "-L.",
            "-lprobe-helper",
            "-Wl,-rpath,$ORIGIN",
            "-Wl,-rpath-link,leaf",
            "-o",
            "plugin.so",
        ],
        None,
    )?;
    // The plugin depends on libc, but the already-loaded linker libc
    // must win over the same SONAME in the plugin's own RUNPATH.
    fs::write(cwd.join("libc.so.6"), b"not an ELF library")?;
    fs::write(cwd.join("main.c"), b"int main(void){return 0;}\n")?;
    let plugin_arg = format!("-Wl,--plugin,{}", cwd.join("plugin.so").display());
    let args = [
        "-fno-use-linker-plugin",
        "-fuse-ld=bfd",
        &plugin_arg,
        "main.c",
        "-o",
        "program",
    ];
    let (key, origin) = action_report(&fixture.run(gcc, &args, None)?)?;
    assert_eq!(origin, "worker");
    let executable = fs::read(cwd.join("program"))?;
    fs::remove_file(cwd.join("program"))?;
    assert_eq!(
        action_report(&fixture.run(gcc, &args, None)?)?,
        (key.clone(), "hit".into())
    );
    assert_eq!(fs::read(cwd.join("program"))?, executable);
    fs::write(
        cwd.join("leaf.c"),
        b"int leaf(void){return 42;} int changed=1;\n",
    )?;
    fixture.run(gcc, &leaf, None)?;
    fs::remove_file(cwd.join("program"))?;
    let (changed, origin) = action_report(&fixture.run(gcc, &args, None)?)?;
    assert_ne!(key, changed);
    assert_eq!(origin, "worker");
    Ok(())
}

fn build_bfd_config_child(fixture: &DirectCompilerFixture<'_>, directory: &str) -> Result<()> {
    let gcc = Path::new("/usr/bin/gcc");
    let output = format!("sysroot/{directory}/libprobechild.so");
    fixture.run(
        gcc,
        &[
            "-nostdlib",
            "-shared",
            "-fPIC",
            "child.c",
            "-Wl,-soname,libprobechild.so",
            "-o",
            &output,
        ],
        None,
    )?;
    Ok(())
}

fn prepare_bfd_config_fixture(fixture: &DirectCompilerFixture<'_>) -> Result<()> {
    let cwd = fixture.cwd;
    let gcc = Path::new("/usr/bin/gcc");
    for directory in [
        "sysroot/etc/conf.d",
        "sysroot/usr/etc",
        "sysroot/selected",
        "sysroot/alternate",
    ] {
        fs::create_dir_all(cwd.join(directory))?;
    }
    fs::write(cwd.join("child.c"), b"int probe_child(void){return 1;}\n")?;
    build_bfd_config_child(fixture, "selected")?;
    fs::write(cwd.join("child.c"), b"int probe_child(void){return 2;}\n")?;
    build_bfd_config_child(fixture, "alternate")?;
    fs::write(
        cwd.join("parent.c"),
        b"extern int probe_child(void); int parent(void){return probe_child();}\n",
    )?;
    fixture.run(
        gcc,
        &[
            "-nostdlib",
            "-shared",
            "-fPIC",
            "parent.c",
            "-Lsysroot/selected",
            "-lprobechild",
            "-Wl,-soname,libprobeparent.so",
            "-o",
            "libprobeparent.so",
        ],
        None,
    )?;
    fs::write(
        cwd.join("main.c"),
        b"extern int parent(void); int _start(void){return parent();}\n",
    )?;
    fixture.run(gcc, &["-c", "main.c", "-o", "main.o"], None)?;
    fs::write(
        cwd.join("sysroot/etc/ld.so.conf"),
        b"include conf.d/*.conf\n",
    )?;
    Ok(())
}

/// BFD consults its configured sysroot ld.so.conf search, including
/// recursive includes. These inputs are absent from linker argv and may
/// change independently of the DSO that the previous invocation selected.
#[test]
#[ignore = "requires Linux Bubblewrap, GCC, GNU ld and native distributed test fleet"]
fn native_runtime_bfd_sysroot_configuration() -> Result<()> {
    direct_compiler_fixture(None, |fixture| {
        let cwd = fixture.cwd;
        let gcc = Path::new("/usr/bin/gcc");
        prepare_bfd_config_fixture(fixture)?;
        let included = cwd.join("sysroot/etc/conf.d/10-selected.conf");
        fs::write(&included, b"/selected\n")?;
        let selected_config = cwd.join("selected-config.saved");
        let alternate_config = cwd.join("alternate-config.saved");
        fs::write(&alternate_config, b"/alternate\n")?;
        let switch = |save: &Path, restore: &Path| -> Result<()> {
            fs::rename(&included, save)?;
            fs::rename(restore, &included)?;
            Ok(())
        };
        let higher = cwd.join("sysroot/usr/etc/ld.so.conf");
        let sysroot = format!("--sysroot={}", cwd.join("sysroot").display());
        let args = [
            "-nostdlib",
            "-fno-use-linker-plugin",
            "-fuse-ld=bfd",
            &sysroot,
            "-Wl,--no-allow-shlib-undefined",
            "-Wl,--no-as-needed",
            "-Wl,-e,_start",
            "main.o",
            "./libprobeparent.so",
            "-o",
            "program",
        ];
        let compile_with = |config: &Path| -> Result<((String, String), Vec<u8>)> {
            let report = action_report(&fixture.run_configured(gcc, &args, None, |command| {
                command.env("SCCACHE_CONF", config);
            })?)?;
            let program = cwd.join("program");
            let bytes = fs::read(&program)?;
            fs::remove_file(program)?;
            Ok((report, bytes))
        };
        let compile = || compile_with(&fixture.direct);
        let ((initial, origin), initial_bytes) = compile()?;
        assert_eq!(origin, "worker");
        assert_eq!(
            compile()?,
            ((initial.clone(), "hit".into()), initial_bytes.clone())
        );

        // The included file, not just the previously selected DSO, is an
        // input. Changing its search path must invalidate the cached result.
        switch(&selected_config, &alternate_config)?;
        let ((alternate, origin), alternate_bytes) = compile()?;
        assert_ne!(initial, alternate);
        assert_eq!(origin, "worker");
        assert_eq!(
            compile()?,
            ((alternate.clone(), "hit".into()), alternate_bytes.clone())
        );

        // Reverting either search configuration must immediately reuse
        // its previously verified result, without another worker attempt.
        for config in [&fixture.direct, &fixture.service.caller_config] {
            switch(&alternate_config, &selected_config)?;
            assert_eq!(
                compile_with(config)?,
                ((initial.clone(), "hit".into()), initial_bytes.clone())
            );
            switch(&selected_config, &alternate_config)?;
            assert_eq!(
                compile_with(config)?,
                ((alternate.clone(), "hit".into()), alternate_bytes.clone())
            );
        }

        // A newly enumerated configuration file is observable even when
        // its contents do not add another search directory.
        fs::write(cwd.join("sysroot/etc/conf.d/20-extra.conf"), b"# extra\n")?;
        let ((enumerated, origin), enumerated_bytes) = compile()?;
        assert_ne!(alternate, enumerated);
        assert_eq!(origin, "worker");
        assert_eq!(
            compile()?,
            ((enumerated.clone(), "hit".into()), enumerated_bytes.clone())
        );

        // GNU ld configured with prefix /usr tries this before /etc. The
        // higher-priority lookup was absent in every preceding attempt.
        fs::write(&higher, b"/selected\n")?;
        let ((shadowed, origin), shadowed_bytes) = compile()?;
        assert_ne!(enumerated, shadowed);
        assert_eq!(origin, "worker");
        assert_eq!(compile()?, ((shadowed, "hit".into()), shadowed_bytes));

        // Prove that the higher-priority configuration actually selects
        // its DSO: a different library with the same SONAME is insufficient.
        fs::write(cwd.join("child.c"), b"int unrelated(void){return 0;}\n")?;
        build_bfd_config_child(fixture, "selected")?;
        let failure = fixture.run_raw(gcc, &args, None, |_| {})?;
        assert!(!failure.status.success());
        assert!(String::from_utf8_lossy(&failure.stderr).contains("probe_child"));
        assert!(!cwd.join("program").exists());
        fs::remove_file(higher)?;
        // The failed attempt must not replace the verified older receipts.
        assert_eq!(
            compile()?,
            ((enumerated.clone(), "hit".into()), enumerated_bytes.clone())
        );
        let extra = cwd.join("sysroot/etc/conf.d/20-extra.conf");
        let saved_extra = cwd.join("extra-config.saved");
        fs::rename(&extra, &saved_extra)?;
        assert_eq!(compile()?, ((alternate, "hit".into()), alternate_bytes));
        fs::rename(saved_extra, extra)?;
        assert_eq!(compile()?, ((enumerated, "hit".into()), enumerated_bytes));
        Ok(())
    })
}

/// A plugin can perform arbitrary runtime loads that do not appear in
/// `DT_NEEDED`, the linker argv, or a compiler dependency query.
#[test]
#[ignore = "requires Linux Bubblewrap, GCC and native distributed test fleet"]
fn native_runtime_deferred_plugin_selection() -> Result<()> {
    direct_compiler_fixture(None, |fixture| {
        let cwd = fixture.cwd;
        let gcc = Path::new("/usr/bin/gcc");
        fs::create_dir(cwd.join("first"))?;
        fs::create_dir(cwd.join("second"))?;
        fs::write(cwd.join("main.c"), b"int main(void) { return 0; }")?;
        fs::write(
            cwd.join("plugin.c"),
            br#"
#include <dlfcn.h>
#include <stdio.h>
int onload(void *unused) {
    (void)unused;
    void *handle = dlopen("libdeferred-probe.so", RTLD_NOW | RTLD_LOCAL);
    if (!handle) return 1;
    const char *(*message)(void) = dlsym(handle, "message");
    if (!message) return 1;
    puts(message());
    dlclose(handle);
    return 0;
}
"#,
        )?;
        fixture.run(
            gcc,
            &[
                "-shared",
                "-fPIC",
                "plugin.c",
                "-Wl,-rpath,$ORIGIN/first:$ORIGIN/second",
                "-o",
                "plugin.so",
            ],
            None,
        )?;
        let build_library = |directory: &str, marker: &str| -> Result<()> {
            fs::write(
                cwd.join("deferred.c"),
                format!("const char *message(void) {{ return \"{marker}\"; }}"),
            )?;
            let output = format!("{directory}/libdeferred-probe.so");
            fixture.run(
                gcc,
                &["-shared", "-fPIC", "deferred.c", "-o", &output],
                None,
            )?;
            Ok(())
        };
        let plugin = format!("-Wl,--plugin,{}", cwd.join("plugin.so").display());
        let args = [
            "-fno-use-linker-plugin",
            "-fuse-ld=bfd",
            &plugin,
            "main.c",
            "-o",
            "program",
        ];
        let compile = |marker: &str| -> Result<(String, String)> {
            let result = fixture.run(gcc, &args, None)?;
            assert!(
                String::from_utf8_lossy(&result.stdout).contains(marker),
                "runtime plugin output: {:?}",
                result.stdout
            );
            let report = action_report(&result)?;
            fs::remove_file(cwd.join("program"))?;
            Ok(report)
        };
        build_library("second", "deferred-original")?;
        let (key, origin) = compile("deferred-original")?;
        assert_eq!(origin, "worker");
        assert_eq!(compile("deferred-original")?, (key.clone(), "hit".into()));
        build_library("second", "deferred-changed")?;
        let (changed, origin) = compile("deferred-changed")?;
        assert_ne!(key, changed);
        assert_eq!(origin, "worker");
        build_library("first", "deferred-shadow")?;
        let (shadowed, origin) = compile("deferred-shadow")?;
        assert_ne!(changed, shadowed);
        assert_eq!(origin, "worker");
        assert_eq!(
            compile("deferred-shadow")?,
            (shadowed.clone(), "hit".into())
        );
        // The second directory's bytes are no longer in the selected closure.
        build_library("second", "shadowed-library-irrelevant")?;
        assert_eq!(compile("deferred-shadow")?, (shadowed, "hit".into()));
        Ok(())
    })
}

/// An LTO link must deliver executable bytes that can be replayed unchanged.
fn lto_link_and_replay(
    fixture: &DirectCompilerFixture<'_>,
    compiler: &Path,
    args: &[&str],
    executable: &str,
) -> Result<()> {
    let cwd = fixture.cwd;
    let path = cwd.join(executable);
    let (key, origin) = action_report(&fixture.run(compiler, args, None)?)?;
    assert_eq!(origin, "worker");
    assert!(Command::new(&path).status()?.success());
    let bytes = fs::read(&path)?;
    fs::remove_file(&path)?;
    assert_eq!(
        action_report(&fixture.run(compiler, args, None)?)?,
        (key, "hit".into())
    );
    assert_eq!(fs::read(&path)?, bytes);
    assert!(Command::new(&path).status()?.success());
    Ok(())
}

fn native_clang_lto_compound_link(fixture: &DirectCompilerFixture<'_>) -> Result<()> {
    verify_compound_lto_projection(fixture, "clang", &["-flto", "-fuse-ld=lld"])
}

fn native_gcc_lto_compound_link(fixture: &DirectCompilerFixture<'_>) -> Result<()> {
    verify_compound_lto_projection(fixture, "gcc", &["-flto=1"])
}

/// A compound source/link action must share both its execution key and its
/// independently generated executable, not merely one cached output.
fn verify_compound_lto_projection(
    fixture: &DirectCompilerFixture<'_>,
    compiler: &str,
    flags: &[&str],
) -> Result<()> {
    let compiler = PathBuf::from("/usr/bin").join(compiler);
    let roots = [
        fixture.cwd.join("first"),
        fixture.cwd.join("other/deep/second"),
    ];
    for root in &roots {
        for directory in ["src", "include", "build"] {
            fs::create_dir_all(root.join(directory))?;
        }
        fs::write(
            root.join("src/main.c"),
            concat!(
                "#include <value.h>\n",
                "extern int dep(void);\n",
                "int main(void) { return dep() + VALUE; }\n",
            ),
        )?;
        fs::write(root.join("include/value.h"), "#define VALUE 13\n")?;
    }
    fs::write(roots[0].join("src/dep.c"), "int dep(void) { return 29; }\n")?;
    fixture.run_configured(
        &compiler,
        &["-g", "-O2", "-flto", "-c", "../src/dep.c", "-o", "dep.o"],
        None,
        |command| {
            command.current_dir(roots[0].join("build"));
        },
    )?;
    fs::copy(roots[0].join("build/dep.o"), roots[1].join("build/dep.o"))?;
    let link = |root: &Path, absolute: bool, refresh: bool| {
        let path = |relative: &str, from_root: &str| {
            if absolute {
                root.join(from_root).display().to_string()
            } else {
                relative.to_owned()
            }
        };
        let mut args = vec!["-g".to_owned(), "-O2".into()];
        args.extend(flags.iter().map(|flag| (*flag).to_owned()));
        args.extend([
            format!("-I{}", path("../include", "include")),
            path("../src/main.c", "src/main.c"),
            path("dep.o", "build/dep.o"),
            "-o".into(),
            path("program", "build/program"),
        ]);
        let args = args.iter().map(String::as_str).collect::<Vec<_>>();
        fixture.run_configured(&compiler, &args, None, |command| {
            command.current_dir(root.join("build"));
            if refresh {
                command.env("SCCACHE_RECACHE", "1");
            }
        })
    };
    for absolute in [false, true] {
        let (key, origin) = action_report(&link(&roots[0], absolute, false)?)?;
        assert_eq!(origin, "worker");
        let baseline = fs::read(roots[0].join("build/program"))?;
        let program = roots[1].join("build/program");
        for refresh in [false, true] {
            assert_eq!(
                action_report(&link(&roots[1], absolute, refresh)?)?,
                (key.clone(), if refresh { "worker" } else { "hit" }.into())
            );
            assert_eq!(fs::read(&program)?, baseline);
            assert_eq!(Command::new(&program).status()?.code(), Some(42));
        }
    }
    fs::write(roots[1].join("include/value.h"), "#define VALUE 14\n")?;
    let (_, origin) = action_report(&link(&roots[1], true, false)?)?;
    assert_eq!(origin, "worker");
    let program = roots[1].join("build/program");
    assert_eq!(Command::new(&program).status()?.code(), Some(43));
    verify_compound_filename_contract(fixture, &compiler, flags, &roots)?;
    Ok(())
}

/// Absolute source spelling and explicit macro mappings are runtime
/// semantics, not ordinary debug metadata. Qualify both policies.
fn verify_compound_filename_contract(
    fixture: &DirectCompilerFixture<'_>,
    compiler: &Path,
    flags: &[&str],
    roots: &[PathBuf; 2],
) -> Result<()> {
    for root in roots {
        fs::write(
            root.join("src/names.c"),
            concat!(
                "#include <stdio.h>\n",
                "int main(void) { puts(__FILE__); puts(__builtin_FILE()); return 0; }\n",
            ),
        )?;
    }
    let link = |root: &Path, mapped: bool, refresh: bool| -> Result<_> {
        let mut args = vec!["-g".to_owned(), "-O2".into()];
        args.extend(flags.iter().map(|flag| (*flag).to_owned()));
        if mapped {
            args.push(format!("-ffile-prefix-map={}=/canonical", root.display()));
        }
        args.extend([
            root.join("src/names.c").display().to_string(),
            "-o".into(),
            "names".into(),
        ]);
        let args = args.iter().map(String::as_str).collect::<Vec<_>>();
        let output = fixture.run_configured(compiler, &args, None, |command| {
            command.current_dir(root.join("build"));
            if refresh {
                command.env("SCCACHE_RECACHE", "1");
            }
        })?;
        let program = root.join("build/names");
        let result = Command::new(&program).output()?;
        assert!(result.status.success());
        let name = if mapped {
            "/canonical/src/names.c".to_owned()
        } else {
            root.join("src/names.c").display().to_string()
        };
        assert_eq!(result.stdout, format!("{name}\n{name}\n").as_bytes());
        Ok((action_report(&output)?, fs::read(program)?))
    };
    let ((first, origin), _) = link(&roots[0], false, false)?;
    assert_eq!(origin, "worker");
    let ((second, origin), _) = link(&roots[1], false, false)?;
    assert_eq!(origin, "worker");
    assert_ne!(first, second);

    let ((key, origin), bytes) = link(&roots[0], true, false)?;
    assert_eq!(origin, "worker");
    for refresh in [false, true] {
        let (report, actual) = link(&roots[1], true, refresh)?;
        assert_eq!(
            report,
            (key.clone(), if refresh { "worker" } else { "hit" }.into())
        );
        assert_eq!(actual, bytes);
    }
    Ok(())
}

fn native_gcc_cmake_scratch_links(fixture: &DirectCompilerFixture<'_>) -> Result<()> {
    verify_cmake_scratch_links(fixture, "gcc", &["-flto=1"])?;
    verify_generated_cmake_probe(fixture)
}

fn native_clang_cmake_scratch_links(fixture: &DirectCompilerFixture<'_>) -> Result<()> {
    verify_cmake_scratch_links(fixture, "clang", &["-flto", "-fuse-ld=lld"])
}

/// Exercise `CMake`'s actual two-stage build, rather than inventing the scratch
/// target name: even two independent configure runs choose different `cmTC` IDs.
fn verify_generated_cmake_probe(fixture: &DirectCompilerFixture<'_>) -> Result<()> {
    let source = fixture.cwd.join("cmake-source");
    fs::create_dir(&source)?;
    fs::write(
        source.join("CMakeLists.txt"),
        r#"cmake_minimum_required(VERSION 3.25)
project(ObjectProbe C)
try_compile(PROBE_OK SOURCE_FROM_CONTENT probe.c "int main(void) { return ${PROBE_VALUE}; }"
  COPY_FILE "${CMAKE_BINARY_DIR}/probe" OUTPUT_VARIABLE PROBE_LOG)
if(NOT PROBE_OK)
  message(FATAL_ERROR "${PROBE_LOG}")
endif()
file(WRITE "${CMAKE_BINARY_DIR}/probe.log" "${PROBE_LOG}")
"#,
    )?;
    let mut baseline = None;
    for (name, value) in [
        ("cold", 42),
        ("fresh", 42),
        ("refresh", 42),
        ("changed", 43),
    ] {
        let build = fixture.cwd.join(name);
        let mut command = fixture.service.command("cmake");
        configure_cargo_fixture_command(&mut command, fixture.root)?;
        command
            .env("SCCACHE_CONF", &fixture.direct)
            .env("SCCACHE_LOG", "sccache::native_action=info")
            .args(["--debug-trycompile", "-G", "Unix Makefiles", "-S"])
            .arg(&source)
            .arg("-B")
            .arg(&build)
            .arg(format!(
                "-DCMAKE_C_COMPILER={};/usr/bin/gcc",
                executable::sccache().display()
            ))
            .arg("-DCMAKE_C_FLAGS=-g -O0")
            .arg(format!("-DPROBE_VALUE={value}"));
        if name == "refresh" {
            command.env("SCCACHE_RECACHE", "1");
        }
        let output = command.output()?;
        ensure!(
            output.status.success(),
            "cmake configure failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        let log = fs::read_to_string(build.join("probe.log"))?;
        let reports = parse_action_log(&log)?;
        ensure!(
            reports.len() == 2 && reports[1].stage == "Link",
            "unexpected probe actions: {log}"
        );
        let expected = if name == "fresh" { "hit" } else { "worker" };
        ensure!(
            reports
                .iter()
                .all(|report| report.successful && report.source == expected),
            "expected {expected}: {log}"
        );
        eprintln!("CMake {name}: {reports:?}");
        let exe = build.join("probe");
        assert_eq!(Command::new(&exe).status()?.code(), Some(value));
        let result = (
            reports
                .into_iter()
                .map(|report| report.key)
                .collect::<Vec<_>>(),
            fs::read(exe)?,
        );
        if let Some((keys, bytes)) = &baseline {
            if name == "changed" {
                assert!(result.0.iter().zip(keys).all(|(new, old)| new != old));
                assert_ne!(&result.1, bytes);
            } else {
                assert_eq!((&result.0, &result.1), (keys, bytes));
            }
        } else {
            baseline = Some(result);
        }
    }
    Ok(())
}

fn verify_cmake_scratch_links(
    fixture: &DirectCompilerFixture<'_>,
    compiler: &str,
    lto: &[&str],
) -> Result<()> {
    let compiler = PathBuf::from("/usr/bin").join(compiler);
    let roots = ["First1", "Second", "Third3"].map(|suffix| {
        fixture
            .cwd
            .join(format!("CMakeFiles/CMakeScratch/TryCompile-{suffix}"))
    });
    let names = ["cmTC_a2b45", "cmTC_ef9c2", "cmTC_903ad"];
    for root in &roots {
        fs::create_dir_all(root.join("nested"))?;
        fs::write(
            root.join("CMakeLists.txt"),
            "cmake_minimum_required(VERSION 3.20)\nproject(probe C)\n",
        )?;
        fs::write(
            root.join("main.c"),
            "#include <string.h>\nextern int value(void); int main(void) { return value() + (strcmp(__FILE__, __builtin_FILE()) != 0); }\n",
        )?;
        fs::write(root.join("value.c"), "int value(void) { return 42; }\n")?;
    }
    for flags in [&[][..], lto] {
        let mut baseline = None;
        for (index, (root, name)) in roots.iter().zip(names).enumerate() {
            let cwd = root.join("nested");
            let mut args = vec!["-g", "-O2"];
            args.extend_from_slice(flags);
            let mapping = format!("-ffile-prefix-map={}=/probe", root.display());
            let source = root.join("main.c");
            let source = source.to_str().context("non-UTF8 fixture source")?;
            args.extend([mapping.as_str(), source, "../value.c", "-o", name]);
            let (key, origin) =
                action_report(&fixture.run_configured(&compiler, &args, None, |command| {
                    command.current_dir(&cwd);
                    if index == 2 {
                        command.env("SCCACHE_RECACHE", "1");
                    }
                })?)?;
            let executable = cwd.join(name);
            assert_eq!(Command::new(&executable).status()?.code(), Some(42));
            let bytes = fs::read(executable)?;
            if let Some((expected_key, expected_bytes)) = &baseline {
                assert_eq!(&key, expected_key);
                assert_eq!(&bytes, expected_bytes);
                assert_eq!(origin, if index == 1 { "hit" } else { "worker" });
            } else {
                assert_eq!(origin, "worker");
                baseline = Some((key, bytes));
            }
        }
    }
    Ok(())
}

/// The explicit compiler module-home contract permits a consumer in an
/// equivalent cwd to resolve module source filenames without an absolute
/// producer root. Validate both the PCM and its companion native object.
fn native_relocatable_module_coordinates(fixture: &DirectCompilerFixture<'_>) -> Result<()> {
    let compiler = Path::new("/usr/bin/clang++");
    let roots = [
        fixture.cwd.join("first"),
        fixture.cwd.join("other/deep/second"),
    ];
    for root in &roots {
        fs::create_dir_all(root)?;
        fs::write(root.join("value.h"), "#define VALUE 42\n")?;
        fs::write(
            root.join("math.cppm"),
            "module;\n#include \"value.h\"\nexport module math;\nexport inline int answer() { return VALUE; }\nexport inline const char *name() { return __FILE__; }\n",
        )?;
        fs::write(
            root.join("outer.cppm"),
            "export module outer;\nimport math;\nexport inline int outer_answer() { return answer(); }\nexport inline const char *outer_name() { return name(); }\n",
        )?;
        fs::write(
            root.join("main.cpp"),
            "#include <cstring>\nimport outer;\nint main() { return outer_answer() + (std::strcmp(outer_name(), \"math.cppm\") != 0); }\n",
        )?;
    }
    let produce = |root: &Path, refresh: bool| {
        produce_relocatable_module(fixture, root, refresh, "math", &[])
    };
    let (key, artifacts) = verify_module_pair(&roots, "math", produce)?;
    let produce_outer = |root: &Path, refresh: bool| {
        produce_relocatable_module(
            fixture,
            root,
            refresh,
            "outer",
            &[
                "-Werror",
                "-fmodule-file=math=math.pcm",
                "-fmodule-file=unused=missing.pcm",
            ],
        )
    };
    let (outer_key, outer_artifacts) = verify_module_pair(&roots, "outer", produce_outer)?;
    let consume = |expected| -> Result<()> {
        let cwd = &roots[1];
        fixture.run_configured(
            compiler,
            &[
                "-std=c++20",
                "-g",
                "-O2",
                "-fmodule-file=math=math.pcm",
                "-fmodule-file=outer=outer.pcm",
                "-c",
                "main.cpp",
                "-o",
                "main.o",
            ],
            None,
            |command| {
                command.current_dir(cwd);
            },
        )?;
        fixture.run_configured(
            compiler,
            &["main.o", "math.o", "outer.o", "-o", "program"],
            None,
            |command| {
                command.current_dir(cwd);
            },
        )?;
        assert_eq!(
            Command::new(cwd.join("program")).status()?.code(),
            Some(expected)
        );
        Ok(())
    };
    fs::remove_dir_all(&roots[0])?;
    let interface = roots[1].join("math.cppm");
    let saved = fs::read(&interface)?;
    fs::remove_file(&interface)?;
    consume(42)?;
    fs::write(interface, saved)?;
    fs::write(roots[1].join("value.h"), "#define VALUE 43\n")?;
    assert_ne!(action_report(&produce(&roots[1], false)?)?.0, key);
    assert_ne!(fs::read(roots[1].join("math.pcm"))?, artifacts[0]);
    assert_ne!(
        action_report(&produce_outer(&roots[1], false)?)?.0,
        outer_key
    );
    assert_ne!(fs::read(roots[1].join("outer.pcm"))?, outer_artifacts[0]);
    consume(43)
}

fn produce_relocatable_module(
    fixture: &DirectCompilerFixture<'_>,
    root: &Path,
    refresh: bool,
    name: &str,
    extra: &[&str],
) -> Result<std::process::Output> {
    let source = format!("{name}.cppm");
    let module = format!("-fmodule-output={name}.pcm");
    let object = format!("{name}.o");
    let mut args = vec!["-std=c++20", "-g", "-O2"];
    args.extend_from_slice(extra);
    args.extend([
        "-c",
        &source,
        &module,
        "-Xclang",
        "-fmodule-file-home-is-cwd",
        "-o",
        &object,
    ]);
    fixture.run_configured(Path::new("/usr/bin/clang++"), &args, None, |command| {
        command.current_dir(root);
        if refresh {
            command.env("SCCACHE_RECACHE", "1");
        }
    })
}

/// Both artifacts must be interchangeable, not merely the resulting object.
fn verify_module_pair(
    roots: &[PathBuf; 2],
    name: &str,
    produce: impl Fn(&Path, bool) -> Result<std::process::Output>,
) -> Result<(String, [Vec<u8>; 2])> {
    let (key, origin) = action_report(&produce(&roots[0], false)?)?;
    assert_eq!(origin, "worker");
    let paths = [format!("{name}.pcm"), format!("{name}.o")];
    let artifacts = [
        fs::read(roots[0].join(&paths[0]))?,
        fs::read(roots[0].join(&paths[1]))?,
    ];
    for refresh in [false, true] {
        assert_eq!(
            action_report(&produce(&roots[1], refresh)?)?,
            (key.clone(), if refresh { "worker" } else { "hit" }.into())
        );
        for (path, expected) in paths.iter().zip(&artifacts) {
            assert_eq!(fs::read(roots[1].join(path))?, *expected);
        }
    }
    Ok((key, artifacts))
}

// Keep the wrapper process alive through code generation. Its query
// invocation describes the selected compiler, but the worker must execute
// the actual wrapper rather than bypassing it as a terminal exec alias.
fn serialized_output_driver(cwd: &Path, compiler: &str) -> Result<PathBuf> {
    use std::os::unix::fs::PermissionsExt;
    let driver = cwd.join(format!("wrapped-{compiler}"));
    fs::write(
        &driver,
        format!(
            r#"#!/bin/sh
for arg in "$@"; do
    case "$arg" in
      -\#\#\#|-E|-M|-MM|-fsyntax-only) exec /usr/bin/{compiler} "$@" ;;
    esac
done
/usr/bin/{compiler} "$@" || exit $?
:
"#
        ),
    )?;
    fs::set_permissions(&driver, fs::Permissions::from_mode(0o755))?;
    Ok(driver)
}

fn native_wrapped_gcc_pch_output(fixture: &DirectCompilerFixture<'_>) -> Result<()> {
    let compiler = Path::new("/usr/bin/gcc");
    let cwd = fixture.cwd;
    let driver = serialized_output_driver(cwd, "gcc")?;
    fs::write(
        cwd.join("pch.h"),
        "#include \"value.h\"\nstatic inline int value(void) { return VALUE; }\n",
    )?;
    fs::write(cwd.join("value.h"), "#define VALUE 42\n")?;
    fs::write(
        cwd.join("main.c"),
        "#include \"pch.h\"\nint main(void) { return value(); }\n",
    )?;
    let produce = || {
        fixture.run(
            &driver,
            &["-O2", "-x", "c-header", "-c", "pch.h", "-o", "pch.h.gch"],
            None,
        )
    };
    let (key, origin) = action_report(&produce()?)?;
    assert_eq!(origin, "worker");
    let artifact = cwd.join("pch.h.gch");
    let bytes = fs::read(&artifact)?;
    fs::remove_file(&artifact)?;
    assert_eq!(action_report(&produce()?)?, (key.clone(), "hit".into()));
    assert_eq!(fs::read(&artifact)?, bytes);
    let consume = |expected| -> Result<()> {
        let output = fixture.run(
            compiler,
            &[
                "-O2",
                "-fpch-preprocess",
                "-H",
                "-c",
                "main.c",
                "-o",
                "main.o",
            ],
            None,
        )?;
        assert!(
            String::from_utf8_lossy(&output.stderr)
                .lines()
                .any(|line| line.starts_with('!') && line.ends_with("pch.h.gch")),
            "GCC did not actually load the delivered PCH: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        fixture.run(compiler, &["main.o", "-o", "program"], None)?;
        assert_eq!(
            Command::new(cwd.join("program")).status()?.code(),
            Some(expected)
        );
        Ok(())
    };
    consume(42)?;
    fs::write(cwd.join("value.h"), "#define VALUE 43\n")?;
    assert_ne!(action_report(&produce()?)?.0, key);
    consume(43)
}

fn native_wrapped_clang_pch_reader(fixture: &DirectCompilerFixture<'_>) -> Result<()> {
    let compiler = Path::new("/usr/bin/clang");
    let cwd = fixture.cwd;
    let driver = serialized_output_driver(cwd, "clang")?;
    fs::write(
        cwd.join("pch.h"),
        "#if __INCLUDE_LEVEL__ != 0\n#error PCH must not be re-included\n#endif\n#include \"value.h\"\nstatic inline int value(void) { return VALUE; }\n",
    )?;
    fs::write(cwd.join("value.h"), "#define VALUE 42\n")?;
    let header_time = fs::metadata(cwd.join("value.h"))?.modified()?;
    fs::write(
        cwd.join("main.c"),
        "extern int other(void); int main(void) { return other(); }\n",
    )?;
    fs::write(cwd.join("other.c"), "int other(void) { return value(); }\n")?;
    let produce = || {
        fixture.run(
            compiler,
            &["-O2", "-x", "c-header", "-c", "pch.h", "-o", "pch.h.pch"],
            None,
        )
    };
    let common = [
        "-O2",
        "-Werror",
        "-include-pch",
        "pch.h.pch",
        "-fpch-validate-input-files-content",
        "-Xclang",
        "-fmodules-validate-system-headers",
    ];
    let mut compile = common.to_vec();
    compile.extend(["-c", "other.c", "-o", "other.o", "-MD", "-MF", "other.d"]);
    let mut link = common.to_vec();
    link.extend(["main.c", "other.c", "-o", "program"]);
    let execute = |expected| -> Result<()> {
        assert_eq!(
            Command::new(cwd.join("program")).status()?.code(),
            Some(expected)
        );
        Ok(())
    };
    produce()?;
    let mut implicit = compile.clone();
    let include = implicit
        .iter()
        .position(|arg| *arg == "-include-pch")
        .context("missing fixture include")?;
    implicit[include] = "-include";
    implicit[include + 1] = "pch.h";
    let key = verify_pch_reader_object(fixture, &driver, &compile)?;
    let implicit_key = verify_pch_reader_object(fixture, compiler, &implicit)?;
    let nested_key = verify_nested_pch_producer(fixture, compiler)?;
    consume_nested_pch(fixture, compiler, 42)?;
    let (link_key, _) = action_report(&fixture.run(&driver, &link, None)?)?;
    execute(42)?;
    fs::write(cwd.join("value.h"), "#define VALUE 43\n")?;
    File::open(cwd.join("value.h"))?.set_times(fs::FileTimes::new().set_modified(header_time))?;
    for (consumer, args) in [(driver.as_path(), &compile), (compiler, &implicit)] {
        let stale = fixture.run_raw(consumer, args, None, |_| {})?;
        assert!(
            !stale.status.success(),
            "stale PCH accepted by actual reader"
        );
    }
    assert!(
        !fixture
            .run_raw(compiler, NESTED_PCH_ARGS, None, |_| {})?
            .status
            .success(),
        "stale parent PCH accepted by nested producer"
    );
    produce()?;
    assert_ne!(
        action_report(&fixture.run(compiler, NESTED_PCH_ARGS, None)?)?.0,
        nested_key
    );
    consume_nested_pch(fixture, compiler, 43)?;
    assert_ne!(
        action_report(&fixture.run(&driver, &compile, None)?)?.0,
        key
    );
    assert_ne!(
        action_report(&fixture.run(compiler, &implicit, None)?)?.0,
        implicit_key
    );
    assert_ne!(
        action_report(&fixture.run(&driver, &link, None)?)?.0,
        link_key
    );
    execute(43)
}

const NESTED_PCH_ARGS: &[&str] = &[
    "-O2",
    "-Werror",
    "-include-pch",
    "pch.h.pch",
    "-x",
    "c-header",
    "-c",
    "nested.h",
    "-o",
    "nested.pch",
    "-MD",
    "-MF",
    "nested.d",
];

fn verify_nested_pch_producer(
    fixture: &DirectCompilerFixture<'_>,
    compiler: &Path,
) -> Result<String> {
    let cwd = fixture.cwd;
    fs::write(
        cwd.join("nested.h"),
        "static inline int nested_value(void) { return value(); }\n",
    )?;
    fs::write(
        cwd.join("nested.c"),
        "int main(void) { return nested_value(); }\n",
    )?;
    let (nested_key, origin) = action_report(&fixture.run(compiler, NESTED_PCH_ARGS, None)?)?;
    assert_eq!(origin, "worker");
    let nested_bytes = fs::read(cwd.join("nested.pch"))?;
    let nested_deps = fs::read_to_string(cwd.join("nested.d"))?;
    for dependency in ["pch.h", "value.h", "nested.h"] {
        assert!(
            nested_deps.contains(dependency),
            "missing {dependency}: {nested_deps}"
        );
    }
    fs::remove_file(cwd.join("nested.pch"))?;
    fs::remove_file(cwd.join("nested.d"))?;
    assert_eq!(
        action_report(&fixture.run(compiler, NESTED_PCH_ARGS, None)?)?,
        (nested_key.clone(), "hit".into())
    );
    assert_eq!(fs::read(cwd.join("nested.pch"))?, nested_bytes);
    assert_eq!(fs::read_to_string(cwd.join("nested.d"))?, nested_deps);
    Ok(nested_key)
}

fn consume_nested_pch(
    fixture: &DirectCompilerFixture<'_>,
    compiler: &Path,
    expected: i32,
) -> Result<()> {
    let cwd = fixture.cwd;
    fixture.run(
        compiler,
        &[
            "-O2",
            "-Werror",
            "-include-pch",
            "nested.pch",
            "-c",
            "nested.c",
            "-o",
            "nested.o",
        ],
        None,
    )?;
    fixture.run(compiler, &["nested.o", "-o", "nested-program"], None)?;
    assert_eq!(
        Command::new(cwd.join("nested-program")).status()?.code(),
        Some(expected)
    );
    Ok(())
}

fn verify_pch_reader_object(
    fixture: &DirectCompilerFixture<'_>,
    compiler: &Path,
    arguments: &[&str],
) -> Result<String> {
    let cwd = fixture.cwd;
    let (key, origin) = action_report(&fixture.run(compiler, arguments, None)?)?;
    assert_eq!(origin, "worker");
    let object = fs::read(cwd.join("other.o"))?;
    let deps = fs::read_to_string(cwd.join("other.d"))?;
    for dependency in ["pch.h", "value.h", "other.c"] {
        assert!(deps.contains(dependency), "missing {dependency}: {deps}");
    }
    fs::remove_file(cwd.join("other.o"))?;
    fs::remove_file(cwd.join("other.d"))?;
    assert_eq!(
        action_report(&fixture.run(compiler, arguments, None)?)?,
        (key.clone(), "hit".into())
    );
    assert_eq!(fs::read(cwd.join("other.o"))?, object);
    assert_eq!(fs::read_to_string(cwd.join("other.d"))?, deps);
    Ok(key)
}

fn native_wrapped_clang_module_output(fixture: &DirectCompilerFixture<'_>) -> Result<()> {
    let compiler = Path::new("/usr/bin/clang++");
    let cwd = fixture.cwd;
    let driver = serialized_output_driver(cwd, "clang++")?;
    fs::write(cwd.join("value.h"), "#define VALUE 42\n")?;
    fs::write(
        cwd.join("math.cppm"),
        "module;\n#include \"value.h\"\nexport module math;\nexport int answer() { return VALUE; }\n",
    )?;
    fs::write(
        cwd.join("main.cpp"),
        "import math;\nint main() { return answer(); }\n",
    )?;
    let produce = || {
        fixture.run(
            &driver,
            &[
                "-std=c++20",
                "-O2",
                "-Werror",
                "-c",
                "math.cppm",
                "-fmodule-output=math.pcm",
                "-o",
                "math.o",
            ],
            None,
        )
    };
    let (key, origin) = action_report(&produce()?)?;
    assert_eq!(origin, "worker");
    let artifacts = [cwd.join("math.pcm"), cwd.join("math.o")];
    let bytes = artifacts.each_ref().map(fs::read);
    let [pcm, object] = bytes;
    let bytes = [pcm?, object?];
    for path in &artifacts {
        fs::remove_file(path)?;
    }
    assert_eq!(action_report(&produce()?)?, (key.clone(), "hit".into()));
    for (path, expected) in artifacts.iter().zip(&bytes) {
        assert_eq!(&fs::read(path)?, expected);
    }
    let consume = |expected| -> Result<Vec<(String, String)>> {
        let mut reports = Vec::new();
        for consumer in [compiler, driver.as_path()] {
            reports.push(action_report(&fixture.run(
                consumer,
                &[
                    "-std=c++20",
                    "-O2",
                    "-Werror",
                    "-fmodule-file=math=math.pcm",
                    "-fmodule-file=unused=unused.pcm",
                    "-c",
                    "main.cpp",
                    "-o",
                    "main.o",
                ],
                None,
            )?)?);
        }
        fixture.run(compiler, &["main.o", "math.o", "-o", "program"], None)?;
        assert_eq!(
            Command::new(cwd.join("program")).status()?.code(),
            Some(expected)
        );
        Ok(reports)
    };
    consume(42)?;
    fs::write(cwd.join("value.h"), "#define VALUE 43\n")?;
    assert_ne!(action_report(&produce()?)?.0, key);
    consume(43)?;
    fs::remove_file(cwd.join("math.cppm"))?;
    fs::remove_file(cwd.join("value.h"))?;
    let reports = consume(43)?;
    // The unused named mapping is legal even when its destination does
    // not exist. Its bytes cannot affect either actual AST reader.
    fs::write(cwd.join("unused.pcm"), b"not a selected module")?;
    for ((key, _), actual) in reports.into_iter().zip(consume(43)?) {
        assert_eq!(actual, (key, "hit".into()));
    }
    Ok(())
}

#[derive(Clone, Copy)]
enum PchSourceSpelling {
    Relative,
    MappedAbsolute,
    Absolute,
}

impl PchSourceSpelling {
    fn source(self, root: &Path) -> PathBuf {
        match self {
            Self::Relative => PathBuf::from("../include/pch.h"),
            Self::MappedAbsolute | Self::Absolute => root.join("include/pch.h"),
        }
    }

    fn filename(self, root: &Path) -> PathBuf {
        match self {
            Self::MappedAbsolute => PathBuf::from("/probe/include/pch.h"),
            _ => self.source(root),
        }
    }

    fn arguments(self, root: &Path, producer: bool) -> Vec<String> {
        let mut args = vec!["-O2".into(), "-g".into()];
        let root_arg = root.display().to_string();
        if matches!(self, Self::MappedAbsolute) {
            args.extend([
                "-Xclang".into(),
                "-isysroot".into(),
                "-Xclang".into(),
                root_arg.clone(),
            ]);
            args.push(format!("-ffile-prefix-map={root_arg}=/probe"));
        } else {
            args.extend(["-isysroot".into(), root_arg]);
        }
        args.extend(["-isystem".into(), "../include".into()]);
        if producer {
            args.extend([
                "-relocatable-pch".into(),
                "-x".into(),
                "c-header".into(),
                "-c".into(),
                self.source(root).display().to_string(),
                "-o".into(),
                "pch.pch".into(),
                "-MD".into(),
                "-MF".into(),
                "producer.d".into(),
            ]);
        } else {
            args.extend([
                "-include-pch".into(),
                "pch.pch".into(),
                "-c".into(),
                "main.c".into(),
                "-o".into(),
                "main.o".into(),
                "-MD".into(),
                "-MF".into(),
                "consumer.d".into(),
            ]);
        }
        args
    }
}

fn write_pch_coordinate_header(root: &Path, value: u32) -> Result<()> {
    let path = root.join("include/value.h");
    fs::write(&path, format!("#define VALUE {value}\n"))?;
    fs::File::options().write(true).open(path)?.set_times(
        std::fs::FileTimes::new()
            .set_modified(std::time::SystemTime::UNIX_EPOCH + Duration::from_secs(12_345_678)),
    )?;
    Ok(())
}

fn pch_coordinate_roots(directory: &Path) -> Result<[PathBuf; 2]> {
    let roots = [directory.join("first"), directory.join("other/deep/second")];
    for root in &roots {
        fs::create_dir_all(root.join("include"))?;
        fs::create_dir_all(root.join("build"))?;
        write_pch_coordinate_header(root, 42)?;
        fs::write(
            root.join("include/pch.h"),
            "#if __INCLUDE_LEVEL__ != 0\n#error PCH root must not be re-included\n#endif\n#include <value.h>\nstatic inline int value(void) { return VALUE; }\nstatic inline const char *name(void) { return __FILE__; }\nstatic inline const char *builtin_name(void) { return __builtin_FILE(); }\n",
        )?;
        fs::write(
            root.join("build/main.c"),
            "extern int puts(const char *); int main(void) { puts(name()); puts(builtin_name()); return value(); }\n",
        )?;
    }
    Ok(roots)
}

struct PchCoordinates<'a, 'f> {
    fixture: &'a DirectCompilerFixture<'f>,
    compiler: &'a Path,
    spelling: PchSourceSpelling,
}

impl PchCoordinates<'_, '_> {
    fn run(&self, root: &Path, producer: bool, refresh: bool) -> Result<std::process::Output> {
        let args = self.spelling.arguments(root, producer);
        let args = args.iter().map(String::as_str).collect::<Vec<_>>();
        let output = self
            .fixture
            .run_configured(self.compiler, &args, None, |command| {
                command.current_dir(root.join("build"));
                if refresh {
                    command.env("SCCACHE_RECACHE", "1");
                }
            })?;
        let depfile = fs::read_to_string(root.join("build").join(if producer {
            "producer.d"
        } else {
            "consumer.d"
        }))?;
        for input in ["pch.h", "value.h"] {
            assert!(
                depfile.contains(input),
                "missing PCH dependency {input}: {depfile}"
            );
        }
        assert!(
            !depfile.contains("/__sccache/native/ast"),
            "virtual path in caller dependency file: {depfile}"
        );
        Ok(output)
    }

    fn consume(&self, root: &Path, expected: i32) -> Result<Vec<u8>> {
        self.run(root, false, false)?;
        let cwd = root.join("build");
        self.fixture.run_configured(
            self.compiler,
            &["main.o", "-o", "program"],
            None,
            |command| {
                command.current_dir(&cwd);
            },
        )?;
        let result = Command::new(cwd.join("program")).output()?;
        assert_eq!(result.status.code(), Some(expected));
        let name = self.spelling.filename(root);
        assert!(
            result
                .stdout
                .starts_with(format!("{}\n", name.display()).as_bytes()),
            "unexpected PCH filename value: {}",
            String::from_utf8_lossy(&result.stdout)
        );
        Ok(result.stdout)
    }

    fn reject_stale(&self, root: &Path) -> Result<()> {
        let args = self.spelling.arguments(root, false);
        let args = args.iter().map(String::as_str).collect::<Vec<_>>();
        let output = self
            .fixture
            .run_raw(self.compiler, &args, None, |command| {
                command.current_dir(root.join("build"));
            })?;
        assert!(
            !output.status.success(),
            "stale PCH accepted after same-size same-mtime header change"
        );
        Ok(())
    }
}

fn verify_pch_coordinates(
    fixture: &DirectCompilerFixture<'_>,
    compiler: &Path,
    name: &str,
    spelling: PchSourceSpelling,
    portable: bool,
) -> Result<()> {
    let roots = pch_coordinate_roots(&fixture.cwd.join(name))?;
    let case = PchCoordinates {
        fixture,
        compiler,
        spelling,
    };
    let (key, origin) = action_report(&case.run(&roots[0], true, false)?)?;
    assert_eq!(origin, "worker");
    let bytes = fs::read(roots[0].join("build/pch.pch"))?;
    let (second, origin) = action_report(&case.run(&roots[1], true, false)?)?;
    let second_path = roots[1].join("build/pch.pch");
    if portable {
        assert_eq!(second, key);
        assert_eq!(origin, "hit");
        assert_eq!(fs::read(&second_path)?, bytes);
    } else {
        assert_ne!(second, key);
        assert_eq!(origin, "worker");
        assert_ne!(fs::read(&second_path)?, bytes);
    }
    case.consume(&roots[0], 42)?;
    fs::remove_dir_all(&roots[0])?;
    let reused_names = case.consume(&roots[1], 42)?;
    let own_bytes = fs::read(&second_path)?;
    assert_eq!(
        action_report(&case.run(&roots[1], true, true)?)?,
        (second.clone(), "worker".into())
    );
    assert_eq!(fs::read(&second_path)?, own_bytes);
    assert_eq!(case.consume(&roots[1], 42)?, reused_names);
    write_pch_coordinate_header(&roots[1], 43)?;
    case.reject_stale(&roots[1])?;
    assert_ne!(action_report(&case.run(&roots[1], true, false)?)?.0, second);
    assert_ne!(fs::read(&second_path)?, own_bytes);
    assert_eq!(case.consume(&roots[1], 43)?, reused_names);
    Ok(())
}

fn native_relocatable_pch_coordinates(fixture: &DirectCompilerFixture<'_>) -> Result<()> {
    let compiler = Path::new("/usr/bin/clang-23");
    verify_pch_coordinates(
        fixture,
        compiler,
        "relative",
        PchSourceSpelling::Relative,
        true,
    )?;
    verify_pch_coordinates(
        fixture,
        compiler,
        "mapped",
        PchSourceSpelling::MappedAbsolute,
        true,
    )?;
    verify_pch_coordinates(
        fixture,
        compiler,
        "absolute",
        PchSourceSpelling::Absolute,
        false,
    )
}

fn native_legacy_pch_coordinates(fixture: &DirectCompilerFixture<'_>) -> Result<()> {
    let compiler = Path::new("/usr/bin/clang");
    let version = Command::new(compiler).arg("--version").output()?;
    ensure!(
        version.status.success(),
        "cannot discover legacy Clang version"
    );
    let version = String::from_utf8(version.stdout)?;
    let major = version
        .split_once("clang version ")
        .context("unknown Clang version")?
        .1
        .split('.')
        .next()
        .context("missing Clang major")?
        .parse::<u32>()?;
    if major < 23 {
        verify_pch_coordinates(
            fixture,
            compiler,
            "legacy",
            PchSourceSpelling::Relative,
            false,
        )?;
    }
    Ok(())
}

/// GCC's linker plugin must discover its late compiler subprocesses even
/// when only the archive contents (not the link flags) request LTO.
fn native_gcc_lto_subprocess_closure(fixture: &DirectCompilerFixture<'_>) -> Result<()> {
    let gcc = Path::new("/usr/bin/gcc");
    let cwd = fixture.cwd;
    fs::write(
        cwd.join("main.c"),
        b"extern int answer(void); int main(void) { return answer() == 42 ? 0 : 1; }\n",
    )?;
    fs::write(cwd.join("value.c"), b"int answer(void) { return 42; }\n")?;
    for (source, object) in [("main.c", "main.o"), ("value.c", "value.o")] {
        fixture.run(
            gcc,
            &[
                "-O2",
                "-flto",
                "-fno-fat-lto-objects",
                "-c",
                source,
                "-o",
                object,
            ],
            None,
        )?;
    }
    lto_link_and_replay(
        fixture,
        gcc,
        &[
            "-fuse-ld=bfd",
            "-flto=auto",
            "main.o",
            "value.o",
            "-o",
            "object-link",
        ],
        "object-link",
    )?;
    // Only the archive member contains IR; the main object must not mask
    // missing archive-member discovery.
    fixture.run(gcc, &["-O2", "-c", "main.c", "-o", "native-main.o"], None)?;
    for (mode, archive, executable) in [
        ("rcs", "libvalue.a", "archive-link"),
        ("rcsT", "libthin.a", "thin-link"),
    ] {
        ensure!(
            Command::new("gcc-ar")
                .args([mode, archive, "value.o"])
                .current_dir(cwd)
                .status()?
                .success(),
            "create GCC LTO archive"
        );
        lto_link_and_replay(
            fixture,
            gcc,
            &["-fuse-ld=bfd", "native-main.o", archive, "-o", executable],
            executable,
        )?;
    }
    // A selected assembler is an execution dependency even though it
    // appears only after the linker begins LTRANS, not in the link dry run.
    fs::create_dir(cwd.join("helpers"))?;
    std::os::unix::fs::symlink("/usr/bin/as", cwd.join("helpers/as"))?;
    let args = [
        "-Bhelpers/",
        "-fuse-ld=bfd",
        "-flto=2",
        "-flto-partition=1to1",
        "main.o",
        "value.o",
        "-o",
        "selected-assembler",
    ];
    lto_link_and_replay(fixture, gcc, &args, "selected-assembler")?;
    fs::remove_file(cwd.join("selected-assembler"))?;
    fs::remove_file(cwd.join("helpers/as"))?;
    std::os::unix::fs::symlink("/usr/bin/false", cwd.join("helpers/as"))?;
    let rejected = fixture.run_raw(gcc, &args, None, |_| {})?;
    assert!(
        !rejected.status.success(),
        "replaced LTRANS assembler was ignored"
    );
    assert!(!cwd.join("selected-assembler").exists());

    // Source-to-executable jobs generate the IR inside the action.
    lto_link_and_replay(
        fixture,
        gcc,
        &[
            "-fuse-ld=bfd",
            "-O2",
            "-flto",
            "main.c",
            "value.c",
            "-o",
            "compound",
        ],
        "compound",
    )?;
    Ok(())
}

#[test]
#[ignore = "requires Linux Bubblewrap, GCC and native distributed test fleet"]
fn native_runtime_lto_generated_assembly_dependency() -> Result<()> {
    direct_compiler_fixture(None, |fixture| {
        let cwd = fixture.cwd;
        let gcc = Path::new("/usr/bin/gcc");
        // The source is compiled into IR before the payload exists.
        // Only LTRANS generates assembly and actually selects the file.
        fs::write(
            cwd.join("main.c"),
            r#"
int main(void) {
    asm volatile (".pushsection .rodata\n.incbin \"lto-payload%c0.bin\"\n.popsection" : : "i"(7));
    return 0;
}
"#,
        )?;
        fixture.run(
            gcc,
            &[
                "-O2",
                "-flto",
                "-fno-fat-lto-objects",
                "-c",
                "main.c",
                "-o",
                "main.o",
            ],
            None,
        )?;
        let payload = cwd.join("lto-payload7.bin");
        let executable = cwd.join("linked");
        let args = ["-fuse-ld=bfd", "-flto", "main.o", "-o", "linked"];
        let run = |bytes: &[u8]| -> Result<(String, String)> {
            let report = action_report(&fixture.run(gcc, &args, None)?)?;
            let actual = fs::read(&executable)?;
            assert!(actual.windows(bytes.len()).any(|part| part == bytes));
            assert!(Command::new(&executable).status()?.success());
            fs::remove_file(&executable)?;
            Ok(report)
        };
        fs::write(&payload, b"late-lto-selected-original")?;
        let (key, origin) = run(b"late-lto-selected-original")?;
        assert_eq!(origin, "worker");
        assert_eq!(
            run(b"late-lto-selected-original")?,
            (key.clone(), "hit".into())
        );
        fs::write(&payload, b"late-lto-selected-changed")?;
        let (changed, origin) = run(b"late-lto-selected-changed")?;
        assert_ne!(key, changed);
        assert_eq!(origin, "worker");
        assert_eq!(run(b"late-lto-selected-changed")?, (changed, "hit".into()));
        fs::remove_file(payload)?;
        let failure = fixture.run_raw(gcc, &args, None, |_| {})?;
        assert!(!failure.status.success());
        assert!(!executable.exists());
        Ok(())
    })
}

/// The remote-only compiler contract must cover real build-script probes
/// and driver link actions; silently treating them as local queries is invalid.
/// Kbuild supplies explicit, independent output destinations and deliberately
/// disables the installed target sysroot while building its own core.
#[test]
#[ignore = "requires Linux Bubblewrap, GCC and native distributed test fleet"]
fn native_rust_kbuild_explicit_output_contract() -> Result<()> {
    direct_compiler_fixture(
        Some(include_str!("fixtures/kbuild-rust-toolchain").trim()),
        kbuild_contract,
    )
}

#[test]
#[ignore = "requires Linux Bubblewrap, Clang and native distributed test fleet"]
fn native_rust_kbuild_host_link_contract() -> Result<()> {
    direct_compiler_fixture(
        Some(include_str!("fixtures/kbuild-rust-toolchain").trim()),
        |fixture| {
            let cwd = fixture.cwd;
            fs::create_dir(cwd.join("scripts"))?;
            fs::write(
                cwd.join("scripts/generate_rust_target.rs"),
                include_str!("fixtures/kbuild-host-link.rs"),
            )?;
            let clang = which::which("clang")?;
            let linker = format!("-Clinker={}", clang.display());
            let arguments = [
                "--crate-name",
                "generate_rust_target",
                "--edition=2021",
                "-O",
                &linker,
                "--out-dir",
                "scripts/",
                "--emit=dep-info=scripts/.generate_rust_target.d",
                "--emit=link=scripts/generate_rust_target",
                "scripts/generate_rust_target.rs",
            ];
            for bootstrap in [None, Some("generate_rust_target")] {
                let run = || {
                    fixture.run_configured(&fixture.rustc, &arguments, None, |command| {
                        command.env_remove("RUSTC_BOOTSTRAP");
                        if let Some(value) = bootstrap {
                            command.env("RUSTC_BOOTSTRAP", value);
                        }
                    })
                };
                let binary = cwd.join("scripts/generate_rust_target");
                let dep = cwd.join("scripts/.generate_rust_target.d");
                let before = fixture.service.stats()?;
                run()?;
                let cold = fixture.service.stats()?;
                let compiled = cold.dist_compiles.values().sum::<usize>()
                    - before.dist_compiles.values().sum::<usize>();
                assert_eq!(
                    compiled, 1,
                    "host link must codegen and link in one distributed action"
                );
                let first = fs::read(&binary)?;
                let first_dep = fs::read(&dep)?;
                assert!(
                    String::from_utf8_lossy(&first_dep).contains("scripts/generate_rust_target.rs")
                );
                for _ in 0..2 {
                    let output = Command::new(&binary).output()?;
                    assert!(output.status.success());
                    assert_eq!(
                        String::from_utf8(output.stdout)?.trim(),
                        format!("bootstrap={bootstrap:?}")
                    );
                    fs::remove_file(&binary)?;
                    fs::remove_file(&dep)?;
                    run()?;
                    assert_eq!(fs::read(&binary)?, first);
                    assert_eq!(fs::read(&dep)?, first_dep);
                    let warm = fixture.service.stats()?;
                    assert!(warm.cache_hits.all() > cold.cache_hits.all());
                    assert_eq!(warm.dist_compiles, cold.dist_compiles);
                    assert_eq!(warm.dist_errors, 0);
                }
                fs::remove_file(binary)?;
                fs::remove_file(dep)?;
            }
            Ok(())
        },
    )
}

fn verify_kbuild_output_replay(
    fixture: &DirectCompilerFixture<'_>,
    arguments: &[&str],
    outputs: &[&str],
    bootstrap: &str,
) -> Result<()> {
    let cwd = fixture.cwd;
    let run = || {
        fixture.run_configured(&fixture.rustc, arguments, None, |command| {
            command.env("RUSTC_BOOTSTRAP", bootstrap);
        })
    };
    let before = fixture.service.stats()?;
    run()?;
    let cold = fixture.service.stats()?;
    assert!(
        cold.dist_compiles.values().sum::<usize>() > before.dist_compiles.values().sum::<usize>(),
        "{arguments:?}: {cold:?}"
    );
    let first = outputs
        .iter()
        .map(|name| fs::read(cwd.join(name)))
        .collect::<std::io::Result<Vec<_>>>()?;
    for name in outputs {
        fs::remove_file(cwd.join(name))?;
    }
    run()?;
    let warm = fixture.service.stats()?;
    assert!(
        warm.cache_hits.all() > cold.cache_hits.all(),
        "{arguments:?}: {warm:?}"
    );
    assert_eq!(warm.dist_compiles, cold.dist_compiles, "{arguments:?}");
    assert_eq!(warm.dist_errors, 0);
    for (name, expected) in outputs.iter().zip(first) {
        assert_eq!(fs::read(cwd.join(name))?, expected, "{name}");
    }
    Ok(())
}

fn write_kbuild_macros(cwd: &Path) -> Result<()> {
    fs::write(
        cwd.join("macros.rs"),
        r#"#[cfg(not(CONFIG_RUST = "y"))] compile_error!("missing final response-file configuration");
        extern crate proc_macro;
        #[proc_macro] pub fn identity(x: proc_macro::TokenStream) -> proc_macro::TokenStream { x }
        #[proc_macro] pub fn module_file(_: proc_macro::TokenStream) -> proc_macro::TokenStream {
            proc_macro::TokenTree::Literal(proc_macro::Literal::string(
                &std::env::var("RUST_MODFILE").expect("Kbuild module file")
            )).into()
        }"#,
    )
    .map_err(Into::into)
}

fn kbuild_contract(fixture: &DirectCompilerFixture<'_>) -> Result<()> {
    use std::fmt::Write as _;

    let cwd = fixture.cwd;
    fs::create_dir(cwd.join("rust"))?;
    // A real Kbuild config has tens of thousands of arguments. Keep
    // the selected flag at the end so dropping/truncating the file cannot
    // accidentally satisfy the compiler contract.
    let mut config = String::new();
    for index in 0..19_093 {
        writeln!(&mut config, "--cfg=CONFIG_UNUSED_{index}")?;
    }
    config.push_str("--cfg=CONFIG_RUST\n--cfg=CONFIG_RUST=\"y\"\n");
    fs::write(cwd.join("rustc_cfg"), config)?;
    fs::write(
        cwd.join("core.rs"),
        "#![feature(no_core)] #![no_core] #[macro_export] macro_rules! marker { () => {} }",
    )?;
    write_kbuild_macros(cwd)?;
    let core = [
        "--crate-name",
        "core",
        "--crate-type=rlib",
        "--sysroot=/dev/null",
        "--target=aarch64-unknown-none-softfloat",
        "-Zbinary_dep_depinfo=y",
        "--emit=dep-info=rust/.core.o.d",
        "--emit=obj=rust/core.o",
        "--emit=metadata=rust/libcore.rmeta",
        "core.rs",
    ];
    let linker = format!(
        "-Clinker={}",
        fixture.root.join("linker-launchers/cc").display()
    );
    let macros = [
        "--crate-name",
        "macros",
        "--crate-type=proc-macro",
        "--extern",
        "proc_macro",
        "-Clinker-flavor=gcc",
        &linker,
        "-Zbinary_dep_depinfo=y",
        "--emit=dep-info=rust/.libmacros.so.d",
        "--emit=link=rust/libmacros.so",
        "@rustc_cfg",
        "macros.rs",
    ];
    fs::write(
        cwd.join("consumer.rs"),
        "#![feature(no_core)] #![no_core] extern crate core; extern crate macros; macros::identity! { core::marker!(); }",
    )?;
    let search = format!("-L{}", cwd.join("rust").display());
    let consumer = [
        "--crate-name",
        "consumer",
        "--crate-type=rlib",
        "--sysroot=/dev/null",
        "--target=aarch64-unknown-none-softfloat",
        &search,
        "--extern",
        "core",
        "--extern",
        "macros",
        "-Zbinary_dep_depinfo=y",
        "--emit=dep-info=rust/.consumer.o.d",
        "--emit=obj=rust/consumer.o",
        "--emit=metadata=rust/libconsumer.rmeta",
        "consumer.rs",
    ];
    for (arguments, outputs, bootstrap) in [
        (
            &core[..],
            &["rust/.core.o.d", "rust/core.o", "rust/libcore.rmeta"][..],
            "1",
        ),
        (
            &macros[..],
            &["rust/.libmacros.so.d", "rust/libmacros.so"][..],
            "macros",
        ),
        (
            &consumer[..],
            &[
                "rust/.consumer.o.d",
                "rust/consumer.o",
                "rust/libconsumer.rmeta",
            ][..],
            "1",
        ),
    ] {
        verify_kbuild_output_replay(fixture, arguments, outputs, bootstrap)?;
    }
    verify_kbuild_module_environment(fixture)?;
    verify_kbuild_custom_target(fixture)?;
    verify_kbuild_sibling_link_roots(fixture)?;
    let dep_info = fs::read_to_string(cwd.join("rust/.consumer.o.d"))?;
    assert!(dep_info.contains("libcore.rmeta"), "{dep_info}");
    assert!(dep_info.contains("libmacros.so"), "{dep_info}");
    Ok(())
}

fn verify_kbuild_module_environment(fixture: &DirectCompilerFixture<'_>) -> Result<()> {
    let cwd = fixture.cwd;
    fs::write(
        cwd.join("module_consumer.rs"),
        "pub fn module_file() -> &'static str { macros::module_file!() }",
    )?;
    let args = [
        "--crate-name=module_consumer",
        "--edition=2024",
        "--crate-type=rlib",
        "--extern=macros=rust/libmacros.so",
        "--emit=obj=rust/module_consumer.o",
        "--emit=dep-info=rust/.module_consumer.o.d",
        "-Zbinary_dep_depinfo=y",
        "module_consumer.rs",
    ];
    let run = |value: &str, unrelated: &str| {
        fixture.run_configured(&fixture.rustc, &args, None, |command| {
            command
                .env("RUSTC_BOOTSTRAP", "1")
                .env("RUST_MODFILE", value)
                .env("UNRELATED_KBUILD_TEST_VALUE", unrelated);
        })
    };
    let output = cwd.join("rust/module_consumer.o");
    let (first_key, origin) = action_report(&run("drivers/net/first", "1")?)?;
    assert_eq!(origin, "worker");
    let first = fs::read(&output)?;
    assert!(
        first
            .windows(b"drivers/net/first".len())
            .any(|part| part == b"drivers/net/first")
    );
    fs::remove_file(&output)?;
    assert_eq!(
        action_report(&run("drivers/net/first", "2")?)?,
        (first_key.clone(), "hit".into())
    );
    assert_eq!(fs::read(&output)?, first);
    fs::remove_file(&output)?;
    let (second_key, origin) = action_report(&run("drivers/net/second", "2")?)?;
    assert_eq!(origin, "worker");
    assert_ne!(first_key, second_key);
    let second = fs::read(&output)?;
    assert!(
        second
            .windows(b"drivers/net/second".len())
            .any(|part| part == b"drivers/net/second")
    );
    assert_ne!(first, second);
    fs::remove_file(&output)?;
    let missing = fixture.run_raw(&fixture.rustc, &args, None, |command| {
        command
            .env("RUSTC_BOOTSTRAP", "1")
            .env_remove("RUST_MODFILE");
    })?;
    assert!(!missing.status.success());
    assert!(!output.exists());
    Ok(())
}

fn verify_kbuild_custom_target(fixture: &DirectCompilerFixture<'_>) -> Result<()> {
    let cwd = fixture.cwd;
    // A named target spec can be installed in an alternate sysroot. Its
    // selection must use the invocation's root rather than rustup's.
    let custom_target = cwd.join("custom-root/lib/rustlib/custom-arm");
    fs::create_dir_all(custom_target.join("lib"))?;
    let spec = Command::new(&fixture.rustc)
        .env("RUSTC_BOOTSTRAP", "custom")
        .args([
            "--crate-name",
            "custom",
            "-Zunstable-options",
            "--print",
            "target-spec-json",
            "--target",
            "aarch64-unknown-none-softfloat",
        ])
        .output()?;
    ensure!(
        spec.status.success(),
        "discover fixture target specification"
    );
    fs::write(custom_target.join("target.json"), spec.stdout)?;
    let custom = [
        "--crate-name",
        "custom",
        "--crate-type=rlib",
        "--sysroot=custom-root",
        "--target=custom-arm",
        "-Zunstable-options",
        "--emit=dep-info=rust/custom.d",
        "--emit=obj=rust/custom.o",
        "--emit=metadata=rust/libcustom.rmeta",
        "core.rs",
    ];
    verify_kbuild_output_replay(
        fixture,
        &custom,
        &["rust/custom.d", "rust/custom.o", "rust/libcustom.rmeta"],
        "custom",
    )
}

fn verify_kbuild_sibling_link_roots(fixture: &DirectCompilerFixture<'_>) -> Result<()> {
    let layout = fixture.cwd.join("split-layout");
    let cwd = layout.join("src");
    for directory in [&cwd, &layout.join("codegen"), &layout.join("artifacts")] {
        fs::create_dir_all(directory)?;
    }
    fs::copy(fixture.cwd.join("macros.rs"), cwd.join("macros.rs"))?;
    fs::copy(fixture.cwd.join("rustc_cfg"), cwd.join("rustc_cfg"))?;
    let linker = format!(
        "-Clinker={}",
        fixture.root.join("linker-launchers/cc").display()
    );
    let nested = DirectCompilerFixture {
        cwd: &cwd,
        service: fixture.service,
        root: fixture.root,
        rustc: fixture.rustc.clone(),
        direct: fixture.direct.clone(),
    };
    verify_kbuild_output_replay(
        &nested,
        &[
            "--crate-name",
            "macros",
            "--crate-type=proc-macro",
            "--extern",
            "proc_macro",
            &linker,
            "--out-dir=../codegen",
            "--emit=dep-info=../artifacts/macros.d",
            "--emit=link=../artifacts/libmacros.so",
            "@rustc_cfg",
            "macros.rs",
        ],
        &["../artifacts/macros.d", "../artifacts/libmacros.so"],
        "macros",
    )
}

/// The actual linker selects these outputs, not rustc's file-names query.
/// Restore every linker companion from a single cached action after deletion,
/// regardless of the compiler bootstrap permission.
fn native_rust_linker_companion_contract(fixture: &DirectCompilerFixture<'_>) -> Result<()> {
    fs::write(
        fixture.cwd.join("aux.c"),
        b"int aux_value(void) { return 42; }",
    )?;
    fixture.run(
        Path::new("/usr/bin/clang"),
        &["-c", "aux.c", "-o", "aux.o"],
        None,
    )?;
    ensure!(
        Command::new("ar")
            .current_dir(fixture.cwd)
            .args(["rcU", "libaux_fixture.a", "aux.o"])
            .status()?
            .success(),
        "create noncanonical fixture archive"
    );
    let archive_bytes =
        fs::read(fixture.cwd.join("libaux_fixture.a")).context("read fixture archive")?;
    for (mode, bootstrap) in [("bootstrap-enabled", "1"), ("bootstrap-disabled", "-1")] {
        verify_elf_companion_mode(fixture, &archive_bytes, mode, bootstrap)?;
    }
    Ok(())
}

fn prepare_elf_companion_fixture(
    fixture: &DirectCompilerFixture<'_>,
    archive_bytes: &[u8],
    mode: &str,
) -> Result<PathBuf> {
    let cwd = fixture.cwd.join(mode);
    fs::create_dir_all(cwd.join("outputs"))?;
    fs::create_dir_all(cwd.join("companions"))?;
    std::os::unix::fs::symlink("companions", cwd.join("companion-alias"))?;
    fs::write(cwd.join("companions/unrelated"), b"keep this file")?;
    fs::write(cwd.join("libaux_fixture.a"), archive_bytes)?;
    fs::write(
        cwd.join("main.rs"),
        br#"unsafe extern "C" { fn aux_value() -> i32; }
fn main() { println!("linker companion {}", unsafe { aux_value() }); }"#,
    )?;
    Ok(cwd)
}

fn verify_elf_companion_mode(
    fixture: &DirectCompilerFixture<'_>,
    archive_bytes: &[u8],
    mode: &str,
    bootstrap: &str,
) -> Result<()> {
    let cwd = prepare_elf_companion_fixture(fixture, archive_bytes, mode)?;
    let args = [
        "--edition=2024",
        "--crate-name=aux_test",
        "--emit=link",
        "-Copt-level=2",
        "-Lnative=.",
        "-lstatic=aux_fixture",
        "-Clinker=/usr/bin/clang",
        "-Clink-arg=-fuse-ld=lld",
        "-Clink-arg=-Wl,-Map=companion-alias/program.map",
        "-Clink-arg=-Wl,--reproduce=companions/program.tar",
        "-Clink-arg=-Wl,--why-extract=outputs/extract.txt",
        "-o",
        "outputs/program",
        "main.rs",
    ];
    let run = || {
        fixture.run_configured(&fixture.rustc, &args, None, |command| {
            command.current_dir(&cwd).env("RUSTC_BOOTSTRAP", bootstrap);
        })
    };
    let jobs_before = native_worker_assignments(fixture.root)?;
    let cold_start = Instant::now();
    let before = fixture
        .service
        .stats()?
        .dist_compiles
        .values()
        .sum::<usize>();
    let result = run().with_context(|| format!("{mode}: compile/link"))?;
    let reports = action_reports(&result)?;
    let expected = 1;
    assert_eq!(reports.len(), expected, "{mode}: {reports:?}");
    let after = fixture
        .service
        .stats()?
        .dist_compiles
        .values()
        .sum::<usize>();
    assert_eq!(after - before, expected, "{mode}: worker actions");
    let cold_jobs = native_worker_assignments(fixture.root)?;
    assert_eq!(
        cold_jobs.difference(&jobs_before).count(),
        expected,
        "{mode}: scheduler jobs"
    );
    let cold_elapsed = cold_start.elapsed();
    let (key, origin) = reports.last().context("missing link report")?;
    assert_eq!(origin, "worker", "{mode}");
    let names = [
        "outputs/program",
        "companions/program.map",
        "companions/program.tar",
        "outputs/extract.txt",
    ];
    eprintln!("{mode}: initial action reports {reports:?}");
    let originals = names
        .iter()
        .map(|name| {
            fs::read(cwd.join(name)).with_context(|| {
                format!("{mode}: missing {name} after successful link; reports {reports:?}")
            })
        })
        .collect::<Result<Vec<_>>>()?;
    verify_elf_companion_outputs(&cwd, &originals, archive_bytes, mode)?;
    for name in names {
        fs::remove_file(cwd.join(name)).with_context(|| format!("{mode}: remove {name}"))?;
    }
    let before = fixture.service.stats()?;
    let warm_start = Instant::now();
    let result = run().with_context(|| format!("{mode}: replay"))?;
    let replay = action_reports(&result)?;
    assert_eq!(replay.len(), expected, "{mode}: {replay:?}");
    let (restored, origin) = replay.last().context("missing replay report")?;
    assert_eq!((restored, origin.as_str()), (key, "hit"), "{mode}");
    assert!(replay.iter().all(|(_, origin)| origin == "hit"), "{mode}");
    verify_elf_companion_replay(&cwd, &names, &originals, mode)?;
    let after = fixture.service.stats()?;
    assert_eq!(after.dist_errors, 0);
    assert_eq!(after.dist_compiles, before.dist_compiles);
    assert_eq!(
        native_worker_assignments(fixture.root)?,
        cold_jobs,
        "{mode}: replay allocated a worker"
    );
    eprintln!(
        "{mode} live-link qualification: cold={cold_elapsed:.2?}, warm={:.2?}, cold jobs={expected}",
        warm_start.elapsed()
    );
    assert_eq!(
        fs::read(cwd.join("companions/unrelated"))?,
        b"keep this file"
    );
    assert_eq!(fs::read_dir(cwd.join("companions"))?.count(), 3);
    Ok(())
}

fn verify_elf_companion_replay(
    cwd: &Path,
    names: &[&str],
    originals: &[Vec<u8>],
    mode: &str,
) -> Result<()> {
    assert_eq!(names.len(), originals.len());
    for (name, expected) in names.iter().zip(originals) {
        assert_eq!(
            fs::read(cwd.join(name))
                .with_context(|| format!("{mode}: missing {name} on replay"))?,
            *expected,
            "{mode}: {name}"
        );
    }
    Ok(())
}

fn verify_elf_companion_outputs(
    cwd: &std::path::Path,
    originals: &[Vec<u8>],
    archive_bytes: &[u8],
    mode: &str,
) -> Result<()> {
    assert!(originals[0].starts_with(b"\x7fELF"));
    assert!(
        originals[1]
            .windows(b"main".len())
            .any(|bytes| bytes == b"main")
    );
    verify_reproduced_native_archive(&originals[2], archive_bytes, mode)?;
    assert!(originals[3].starts_with(b"reference"));
    let executed = Command::new(cwd.join("outputs/program"))
        .output()
        .with_context(|| format!("{mode}: execute published program"))?;
    assert!(executed.status.success());
    assert_eq!(executed.stdout, b"linker companion 42\n");
    Ok(())
}

fn verify_reproduced_native_archive(
    reproducer_bytes: &[u8],
    archive_bytes: &[u8],
    mode: &str,
) -> Result<()> {
    let mut reproducer = tar::Archive::new(reproducer_bytes);
    let mut reproduced_archive = None;
    for entry in reproducer.entries()? {
        let mut entry = entry?;
        if entry
            .path()?
            .file_name()
            .is_some_and(|name| name == "libaux_fixture.a")
        {
            let mut bytes = Vec::new();
            std::io::Read::read_to_end(&mut entry, &mut bytes)?;
            assert!(reproduced_archive.replace(bytes).is_none());
        }
    }
    assert_eq!(
        reproduced_archive.as_deref(),
        Some(archive_bytes),
        "{mode}: reproducer must preserve original archive serialization"
    );
    Ok(())
}

#[test]
#[ignore = "requires Linux Bubblewrap, GCC, Clang, LLD, managed nightly and native distributed test fleet"]
fn native_rust_linker_companions() -> Result<()> {
    direct_compiler_stages(&[
        (
            "Rust ELF linker-selected companion delivery and replay",
            native_rust_linker_companion_contract,
        ),
        ("Rust actual linker failure", native_rust_live_link_failure),
        (
            "Rust COFF linker-selected companion delivery and replay",
            native_rust_uefi_coff_link_and_replay,
        ),
    ])
}

/// A genuine failing linker must return its diagnostics, not publish a
/// partial executable or turn a retry into a distinct planning job.
fn native_rust_live_link_failure(fixture: &DirectCompilerFixture<'_>) -> Result<()> {
    fs::write(fixture.cwd.join("failure.rs"), b"unsafe extern \"C\" { fn missing_live_link_symbol(); } fn main() { unsafe { missing_live_link_symbol() } }")?;
    for (mode, bootstrap) in [("bootstrap-enabled", "1"), ("bootstrap-disabled", "-1")] {
        let output = fixture.cwd.join(mode);
        fs::create_dir(&output)?;
        let binary = output.join("program");
        let args = [
            "--crate-name=link_failure",
            "--edition=2024",
            "--emit=link",
            "-Clinker=/usr/bin/clang",
            "-Clink-arg=-fuse-ld=lld",
            "-o",
            "program",
            "../failure.rs",
        ];
        let run = || {
            fixture.run_raw(&fixture.rustc, &args, None, |command| {
                command
                    .current_dir(&output)
                    .env("RUSTC_BOOTSTRAP", bootstrap);
            })
        };
        let before = native_worker_assignments(fixture.root)?;
        let failed = run()?;
        assert_eq!(
            failed.status.code(),
            Some(1),
            "{mode}: {}",
            String::from_utf8_lossy(&failed.stderr)
        );
        let diagnostic = String::from_utf8_lossy(&failed.stderr);
        assert!(
            diagnostic.contains("undefined symbol")
                && diagnostic.contains("missing_live_link_symbol"),
            "{mode}: {diagnostic}"
        );
        assert!(
            !binary.exists(),
            "{mode}: failed linker published an output"
        );
        let after = native_worker_assignments(fixture.root)?;
        assert_eq!(
            after.difference(&before).count(),
            1,
            "{mode}: failed link scheduler jobs"
        );
        let failed = run()?;
        assert_eq!(failed.status.code(), Some(1));
        assert!(String::from_utf8_lossy(&failed.stderr).contains("missing_live_link_symbol"));
        assert!(!binary.exists());
        assert_eq!(
            native_worker_assignments(fixture.root)?
                .difference(&after)
                .count(),
            0,
            "{mode}: unchanged terminal failure should be replayed without worker execution"
        );
    }
    Ok(())
}

/// Rust's UEFI target uses the COFF flavor of rust-lld even on a Linux host.
fn native_rust_uefi_coff_link_and_replay(fixture: &DirectCompilerFixture<'_>) -> Result<()> {
    let cwd = fixture.cwd;
    fs::create_dir(cwd.join("uefi-out"))?;
    fs::create_dir(cwd.join("uefi-companions"))?;
    fs::write(
        cwd.join("probe.rs"),
        br#"
#![no_std]
#![no_main]
#[panic_handler]
fn panic(_: &core::panic::PanicInfo<'_>) -> ! { loop {} }
#[unsafe(no_mangle)]
pub extern "efiapi" fn efi_main(_: usize, _: usize) -> usize { 42 }
"#,
    )?;
    let args = [
        "--crate-name",
        "probe",
        "--crate-type=bin",
        "--edition=2024",
        "--target=x86_64-unknown-uefi",
        "--emit=dep-info,link",
        "-Copt-level=3",
        "-Cstrip=debuginfo",
        "-Clink-arg=/Brepro",
        "-Clink-arg=/debug:full",
        "-Clink-arg=/pdb:uefi-companions/probe.pdb",
        "-Clink-arg=/map:uefi-companions/probe.map",
        "--out-dir",
        "uefi-out",
        "probe.rs",
    ];
    fixture.run(&fixture.rustc, &args, None)?;
    let firmware = cwd.join("uefi-out/probe.efi");
    let dependency = cwd.join("uefi-out/probe.d");
    let first = fs::read(&firmware)?;
    let first_dep = fs::read(&dependency)?;
    let pdb = cwd.join("uefi-companions/probe.pdb");
    let map = cwd.join("uefi-companions/probe.map");
    let first_pdb = fs::read(&pdb)?;
    let first_map = fs::read(&map)?;
    assert!(first_pdb.starts_with(b"Microsoft C/C++ MSF 7.00"));
    assert_ne!(first_map, [] as [u8; 0]);
    assert!(first.starts_with(b"MZ"));
    fs::remove_file(&firmware)?;
    fs::remove_file(&dependency)?;
    fs::remove_file(&pdb)?;
    fs::remove_file(&map)?;
    let before = fixture.service.stats()?;
    fixture.run(&fixture.rustc, &args, None)?;
    assert_eq!(fs::read(&firmware)?, first);
    assert_eq!(fs::read(&dependency)?, first_dep);
    assert_eq!(fs::read(&pdb)?, first_pdb);
    assert_eq!(fs::read(&map)?, first_map);
    let after = fixture.service.stats()?;
    assert_eq!(after.dist_errors, 0);
    assert!(after.cache_hits.all() > before.cache_hits.all());
    assert_eq!(after.dist_compiles, before.dist_compiles);
    Ok(())
}

fn relocated_null_probe_contract(
    fixture: &DirectCompilerFixture<'_>,
    compiler: &Path,
) -> Result<()> {
    let cwd = fixture.cwd;
    fs::create_dir_all(cwd.join("first/.tmp_123"))?;
    fs::create_dir_all(cwd.join("second/deeper/.tmp_456"))?;
    let first_dir = cwd.join("first");
    let second_dir = cwd.join("second/deeper");
    let mut previous_key = None;
    for flag in ["-fstack-protector-strong", "-Wimplicit-fallthrough"] {
        let probe = |directory: &Path, output: &str| {
            fixture.run_configured(
                compiler,
                &["-Werror", flag, "-c", "-x", "c", "/dev/null", "-o", output],
                None,
                |cmd| {
                    cmd.current_dir(directory);
                },
            )
        };
        let before = fixture.service.stats()?;
        let first = probe(&first_dir, ".tmp_123/tmp")?;
        let (key, origin) = action_report(&first)?;
        if let Some(previous) = &previous_key {
            assert_eq!(&key, previous);
            assert_eq!(origin, "hit");
            let after = fixture.service.stats()?;
            assert_eq!(after.dist_compiles, before.dist_compiles);
            assert_eq!(after.cache_hits.all(), before.cache_hits.all() + 1);
        } else {
            assert_eq!(origin, "worker");
        }
        let bytes = fs::read(first_dir.join(".tmp_123/tmp"))?;
        assert!(bytes.starts_with(b"\x7fELF"));
        let relocated = probe(&second_dir, ".tmp_456/tmp")?;
        assert_eq!(action_report(&relocated)?, (key.clone(), "hit".into()));
        assert_eq!(fs::read(second_dir.join(".tmp_456/tmp"))?, bytes);
        previous_key = Some(key);
    }
    // Unsupported options are checked independently by the capability
    // probe below, even when a reusable empty object already exists.
    Ok(())
}

/// Linux Kconfig needs the actual compiler's capability result, including
/// the original source spelling and a discard destination.
fn native_null_source_and_assembly_output_contract(
    fixture: &DirectCompilerFixture<'_>,
) -> Result<()> {
    let cwd = fixture.cwd;
    fs::write(cwd.join("empty.c"), b"")?;
    fs::write(
        cwd.join("forced.h"),
        b"const char probe_filename[] = __BASE_FILE__;\n",
    )?;
    fs::write(
        cwd.join("assembly.c"),
        b"#include \"forced.h\"\nint probe(int x) { return x + 1; }\n",
    )?;
    for compiler in [Path::new("/usr/bin/gcc"), Path::new("/usr/bin/clang")] {
        let compile = |source, destination, flag| {
            fixture.run(
                compiler,
                &["-Werror", flag, "-c", "-x", "c", source, "-o", destination],
                None,
            )
        };
        relocated_null_probe_contract(fixture, compiler)?;
        for flag in ["-fstack-protector-strong", "-Wimplicit-fallthrough"] {
            action_report(&compile("/dev/null", "/dev/null", flag)?)?;
            action_report(&compile("empty.c", "control.o", flag)?)?;
        }
        for output in ["probe-invalid.o", "/dev/null"] {
            let rejected = fixture.run_raw(
                compiler,
                &[
                    "-Werror",
                    "-fnot-a-real-sccache-compiler-option",
                    "-c",
                    "-x",
                    "c",
                    "/dev/null",
                    "-o",
                    output,
                ],
                None,
                |_| {},
            )?;
            assert_eq!(
                rejected.status.code(),
                Some(1),
                "{}",
                String::from_utf8_lossy(&rejected.stderr)
            );
        }
        assert!(!cwd.join("probe-invalid.o").exists());
        let named = |input| {
            fixture.run(
                compiler,
                &[
                    "-Werror",
                    "-include",
                    "forced.h",
                    "-c",
                    "-x",
                    "c",
                    input,
                    "-o",
                    "filename.o",
                ],
                None,
            )
        };
        let null_key = action_report(&named("/dev/null")?)?.0;
        let null_bytes = fs::read(cwd.join("filename.o"))?;
        verify_base_filename(compiler, cwd, "/dev/null", &null_bytes)?;
        let regular_key = action_report(&named("empty.c")?)?.0;
        assert_ne!(null_key, regular_key);
        let regular_bytes = fs::read(cwd.join("filename.o"))?;
        verify_base_filename(compiler, cwd, "empty.c", &regular_bytes)?;
        assert_ne!(regular_bytes, null_bytes);

        assembly_output_contract(fixture, compiler)?;
    }
    Ok(())
}

/// The same resolved assembler invocation shares across explicit target
/// defaults, while a changed assembler mode or preprocessor macro does not.
fn native_effective_assembler_targets(fixture: &DirectCompilerFixture<'_>) -> Result<()> {
    if !cfg!(target_arch = "x86_64") {
        return Ok(());
    }
    fs::write(fixture.cwd.join("target.s"), ".text\n.byte 0x11\n")?;
    fs::write(
        fixture.cwd.join("target.S"),
        ".text\n#ifdef __AVX2__\n.byte 0x22\n#else\n.byte 0x11\n#endif\n",
    )?;
    for compiler in ["/usr/bin/gcc", "/usr/bin/clang"] {
        let compiler = Path::new(compiler);
        for source in ["target.s", "target.S"] {
            let run = |flags: &[&str], refresh| {
                let mut args = vec!["-c", source, "-o", "target.o"];
                args.extend_from_slice(flags);
                fixture.run_configured(compiler, &args, None, |command| {
                    if refresh {
                        command.env("SCCACHE_RECACHE", "1");
                    }
                })
            };
            let first = action_report(&run(&[], false)?)?;
            assert_eq!(first.1, "worker");
            let original = fs::read(fixture.cwd.join("target.o"))?;
            // An explicit width is equivalent on this host. The baseline ISA
            // itself may be x86-64-v3, not x86-64: do not change the
            // preprocessor's target macros in the equivalence case.
            let explicit: &[&str] = if source == "target.s" && compiler.ends_with("gcc") {
                &["-march=x86-64", "-m64"]
            } else {
                &["-m64"]
            };
            assert_eq!(
                action_report(&run(explicit, false)?)?,
                (first.0.clone(), "hit".into())
            );
            assert_eq!(fs::read(fixture.cwd.join("target.o"))?, original);
            assert_eq!(
                action_report(&run(explicit, true)?)?,
                (first.0.clone(), "worker".into())
            );
            assert_eq!(fs::read(fixture.cwd.join("target.o"))?, original);
            let changed = action_report(&run(&["-m32"], false)?)?;
            assert_ne!(changed.0, first.0);
            assert_eq!(changed.1, "worker");
            assert_ne!(fs::read(fixture.cwd.join("target.o"))?, original);
            if compiler.ends_with("gcc") {
                let other = fs::read(fixture.cwd.join("target.o"))?;
                assert_eq!(
                    action_report(&run(&["-m32", "-mtune=generic"], false)?)?,
                    (changed.0, "hit".into())
                );
                assert_eq!(fs::read(fixture.cwd.join("target.o"))?, other);
            }
            if source == "target.S" {
                let disabled = action_report(&run(&["-mno-avx2"], false)?)?;
                let without_avx2 = fs::read(fixture.cwd.join("target.o"))?;
                let enabled = action_report(&run(&["-mavx2"], false)?)?;
                assert_ne!(enabled.0, disabled.0);
                assert_ne!(fs::read(fixture.cwd.join("target.o"))?, without_avx2);
            }
        }
    }
    Ok(())
}

/// Compound driver discovery must include literal assembler inputs with
/// the actual assembler's include order, including preprocessed assembly.
fn native_compound_assembler_dependencies(fixture: &DirectCompilerFixture<'_>) -> Result<()> {
    let cwd = fixture.cwd;
    for dir in ["first", "second"] {
        fs::create_dir(cwd.join(dir))?;
        fs::write(
            cwd.join(dir).join("nested.s"),
            b".incbin \"payload\\040blob.bin\"\n",
        )?;
        fs::write(
            cwd.join(dir).join("payload blob.bin"),
            if dir == "first" { b"first!" } else { b"second" },
        )?;
    }
    fs::write(
        cwd.join("literal.s"),
        b".section .rodata\n.include \"nested.s\"\n",
    )?;
    fs::write(
        cwd.join("expanded.S"),
        b"#define NAME \"nested.s\"\n.section .rodata\n.include NAME\n",
    )?;
    for compiler in [Path::new("/usr/bin/gcc"), Path::new("/usr/bin/clang")] {
        for source in ["literal.s", "expanded.S"] {
            fs::write(cwd.join("second/payload blob.bin"), b"second")?;
            let args = [
                "-c",
                "-v",
                "-Isecond",
                "-Wa,-I,first",
                source,
                "-o",
                "payload.o",
            ];
            let first = fixture.run(compiler, &args, None)?;
            let (key, _) = action_report(&first)?;
            let bytes = fs::read(cwd.join("payload.o"))?;
            assert!(bytes.windows(6).any(|window| window == b"second"));
            fs::remove_file(cwd.join("payload.o"))?;
            let hit = fixture.run(compiler, &args, None)?;
            assert_eq!(action_report(&hit)?, (key.clone(), "hit".into()));
            assert_eq!(fs::read(cwd.join("payload.o"))?, bytes);
            fs::write(cwd.join("second/payload blob.bin"), b"edited")?;
            let changed = fixture.run(compiler, &args, None)?;
            assert_ne!(action_report(&changed)?.0, key);
            assert!(
                fs::read(cwd.join("payload.o"))?
                    .windows(6)
                    .any(|window| window == b"edited")
            );
            fs::remove_file(cwd.join("payload.o"))?;
        }
    }
    Ok(())
}

/// Inactive branches and unused macros may name nonexistent files. Only
/// the actual assembler decides whether the file is needed.
fn native_assembler_conditional_literal_inputs(fixture: &DirectCompilerFixture<'_>) -> Result<()> {
    for compiler in [Path::new("/usr/bin/gcc"), Path::new("/usr/bin/clang")] {
        if compiler.is_file() {
            verify_conditional_assembly(fixture, compiler)?;
        }
    }
    Ok(())
}

fn verify_conditional_assembly(fixture: &DirectCompilerFixture<'_>, compiler: &Path) -> Result<()> {
    let cwd = fixture.cwd;
    let payload = cwd.join("conditional-payload");
    let source = cwd.join("conditional.S");
    fs::write(&source, b".section .rodata\n.if ENABLE_PAYLOAD\n.incbin \"conditional-payload\"\n.endif\n.byte 42\n")?;
    let inactive = [
        "-c",
        "-v",
        "-DENABLE_PAYLOAD=0",
        "conditional.S",
        "-o",
        "conditional.o",
    ];
    let active = [
        "-c",
        "-v",
        "-DENABLE_PAYLOAD=1",
        "conditional.S",
        "-o",
        "conditional.o",
    ];
    let absent = action_report(&fixture.run(compiler, &inactive, None)?)?.0;
    fs::remove_file(cwd.join("conditional.o"))?;
    assert_eq!(
        action_report(&fixture.run(compiler, &inactive, None)?)?,
        (absent.clone(), "hit".into())
    );
    fs::remove_file(cwd.join("conditional.o"))?;
    // Active missing files must produce the compiler's error, not a
    // planner/infrastructure abort (which historically returned 254).
    let missing = fixture.run_raw(compiler, &active, None, |_| {})?;
    assert_eq!(
        missing.status.code(),
        Some(1),
        "{}",
        String::from_utf8_lossy(&missing.stderr)
    );
    fs::write(&payload, b"conditional-file-payload")?;
    assert_eq!(
        action_report(&fixture.run(compiler, &inactive, None)?)?,
        (absent, "hit".into()),
        "a file in an unexecuted assembler branch is not an input"
    );
    fs::remove_file(cwd.join("conditional.o"))?;
    fixture.run(compiler, &active, None)?;
    assert!(
        fs::read(cwd.join("conditional.o"))?
            .windows(b"conditional-file-payload".len())
            .any(|window| window == b"conditional-file-payload")
    );
    fs::remove_file(cwd.join("conditional.o"))?;
    fs::remove_file(payload)?;
    Ok(())
}

fn native_inline_assembler_literal_file_dependencies(
    fixture: &DirectCompilerFixture<'_>,
) -> Result<()> {
    let cwd = fixture.cwd;
    fs::write(
        cwd.join("literal.c"),
        br#"
#define PART "." "incbin " "\"payload.bin\""
#define ASSEMBLE(template) asm(template)
#define UNUSED ASSEMBLE(".incbin \"missing.bin\"")
ASSEMBLE(".section .rodata\n" PART "\n.text");
int value;
"#,
    )?;
    fs::write(
        cwd.join("literal.cc"),
        br#"
#define ASSEMBLE(template) asm(template)
#define UNUSED ASSEMBLE(".incbin \"missing.bin\"")
ASSEMBLE(R"raw(.section .rodata
.incbin "payload.bin"
.text)raw");
int value;
"#,
    )?;
    for compiler in [Path::new("/usr/bin/gcc"), Path::new("/usr/bin/clang")] {
        if !compiler.is_file() {
            continue;
        }
        for source in ["literal.c", "literal.cc"] {
            for verbose in [false, true] {
                let mut args = vec!["-c", source, "-o", "literal.o"];
                if verbose {
                    args.extend(["-v", "-g3"]);
                }
                verify_inline_payload(fixture, compiler, &args)?;
            }
        }
    }
    Ok(())
}

fn verify_inline_payload(
    fixture: &DirectCompilerFixture<'_>,
    compiler: &Path,
    args: &[&str],
) -> Result<()> {
    let cwd = fixture.cwd;
    fs::write(cwd.join("payload.bin"), b"first-inline-payload")?;
    let (key, _) = action_report(&fixture.run(compiler, args, None)?)?;
    let original = fs::read(cwd.join("literal.o"))?;
    assert!(
        original
            .windows(b"first-inline-payload".len())
            .any(|bytes| bytes == b"first-inline-payload")
    );
    fs::remove_file(cwd.join("literal.o"))?;
    assert_eq!(
        action_report(&fixture.run(compiler, args, None)?)?,
        (key.clone(), "hit".into())
    );
    assert_eq!(fs::read(cwd.join("literal.o"))?, original);
    fs::write(cwd.join("payload.bin"), b"second-inline-payload")?;
    assert_ne!(action_report(&fixture.run(compiler, args, None)?)?.0, key);
    assert!(
        fs::read(cwd.join("literal.o"))?
            .windows(b"second-inline-payload".len())
            .any(|bytes| bytes == b"second-inline-payload")
    );
    fs::remove_file(cwd.join("literal.o"))?;
    Ok(())
}

fn compile_lease_rust(
    fixture: &DirectCompilerFixture<'_>,
    directory: &Path,
    arguments: &[&str],
) -> Result<std::process::Output> {
    let mut invocation = arguments.to_vec();
    invocation.extend([
        "--edition=2024",
        "--out-dir",
        directory.to_str().context("output directory")?,
    ]);
    fixture.run_configured(&fixture.rustc, &invocation, None, |cmd| {
        cmd.env("SCCACHE_EXPERIMENTAL_CANONICAL_RUST", "1")
            .env("CARGO_TARGET_DIR", directory);
    })
}

fn build_opaque_lease_dependencies(
    fixture: &DirectCompilerFixture<'_>,
    directory: &Path,
) -> Result<()> {
    for (name, source) in [
        ("Cargo.toml", "[workspace]"),
        ("leaf.rs", "pub fn answer() -> u32 { 42 }"),
        ("middle.rs", "pub fn answer() -> u32 { leaf::answer() }"),
        (
            "identity.rs",
            "extern crate proc_macro; #[proc_macro] pub fn identity(x: proc_macro::TokenStream) -> proc_macro::TokenStream { x } #[proc_macro] pub fn declared_value(_: proc_macro::TokenStream) -> proc_macro::TokenStream { std::env::var(\"SCCACHE_MACRO_INPUT\").unwrap().parse().unwrap() }",
        ),
        (
            "consumer.rs",
            "pub fn answer() -> u32 { identity::identity!(middle::answer()) }",
        ),
    ] {
        fs::write(fixture.cwd.join(name), source)?;
    }
    compile_lease_rust(
        fixture,
        directory,
        &[
            "--crate-name",
            "leaf",
            "--crate-type=rlib",
            "--emit=metadata,link",
            "leaf.rs",
        ],
    )?;
    let leaf = format!("leaf={}", directory.join("libleaf.rmeta").display());
    compile_lease_rust(
        fixture,
        directory,
        &[
            "--crate-name",
            "middle",
            "--crate-type=rlib",
            "--emit=metadata",
            "--extern",
            &leaf,
            "middle.rs",
        ],
    )?;
    compile_lease_rust(
        fixture,
        directory,
        &[
            "--crate-name",
            "identity",
            "--crate-type=proc-macro",
            "--emit=link",
            "identity.rs",
        ],
    )?;
    Ok(())
}

fn compile_opaque_lease_consumer(
    fixture: &DirectCompilerFixture<'_>,
    directory: &Path,
    value: &str,
) -> Result<((String, String), Vec<u8>)> {
    let middle = format!("middle={}", directory.join("libmiddle.rmeta").display());
    let identity = format!("identity={}", directory.join("libidentity.so").display());
    let search = format!("dependency={}", directory.display());
    let result = fixture.run_configured(
        &fixture.rustc,
        &[
            "--crate-name",
            "consumer",
            "--crate-type=rlib",
            "--emit=metadata,dep-info",
            "--edition=2024",
            "--out-dir",
            directory.to_str().context("output directory")?,
            "--extern",
            &middle,
            "--extern",
            &identity,
            "-L",
            &search,
            "consumer.rs",
        ],
        None,
        |command| {
            command
                .env("SCCACHE_EXPERIMENTAL_CANONICAL_RUST", "1")
                .env("CARGO_TARGET_DIR", directory)
                .env("CARGO_MANIFEST_PATH", fixture.cwd.join("Cargo.toml"))
                .env("SCCACHE_MACRO_INPUT", value)
                .env("UNRELATED_ORCHESTRATION", directory);
        },
    )?;
    let dep_info = fs::read_to_string(directory.join("consumer.d"))?;
    assert!(dep_info.contains(&format!("# env-dep:SCCACHE_MACRO_INPUT={value}")));
    Ok((
        action_report(&result)?,
        fs::read(directory.join("libconsumer.rmeta"))?,
    ))
}

/// Absolute external data and its physical symlink are ordinary immutable
/// inputs, not a reason to pin the rest of the crate to its caller's lease.
fn native_rust_external_literal_dependency_contract(
    fixture: &DirectCompilerFixture<'_>,
) -> Result<()> {
    use std::os::unix::fs::symlink;
    let external = fixture.root.join("external-data");
    fs::create_dir(&external)?;
    let cargo_home = fixture.root.join("shared-cargo-home");
    fs::create_dir(&cargo_home)?;
    let data = cargo_home.join("data.txt");
    let alias = external.join("alias.txt");
    fs::write(&data, b"external-first")?;
    // The literal alias crosses a relocated Cargo root. Its topology must
    // survive without making the independent source and target roots physical.
    symlink("../shared-cargo-home/data.txt", &alias)?;
    let source = format!(
        "pub fn value() -> &'static str {{ include_str!({:?}) }}",
        alias.to_str().context("external path")?
    );
    let compile = |name: &str, refresh: bool| -> Result<_> {
        let workspace = fixture.cwd.join(name);
        let lease = fixture.root.join(format!("external-lease-{name}"));
        let output = lease.join("debug/deps");
        fs::create_dir_all(&workspace)?;
        fs::create_dir_all(&output)?;
        fs::write(lease.join("CACHEDIR.TAG"), b"")?;
        fs::write(workspace.join("lib.rs"), &source)?;
        let result = fixture.run_configured(
            &fixture.rustc,
            &[
                "--edition=2024",
                "--crate-name=external_data",
                "--crate-type=rlib",
                "--emit=metadata,dep-info",
                "--out-dir",
                output.to_str().context("output path")?,
                "lib.rs",
            ],
            None,
            |command| {
                command
                    .current_dir(&workspace)
                    .env("SCCACHE_EXPERIMENTAL_CANONICAL_RUST", "1")
                    .env("SCCACHE_CANONICAL_BUILD_ROOT", &workspace)
                    .env("CARGO_TARGET_DIR", &lease)
                    .env("CARGO_HOME", &cargo_home)
                    .env_remove("CARGO_BUILD_BUILD_DIR");
                if refresh {
                    command.env("SCCACHE_RECACHE", "1");
                }
            },
        )?;
        Ok((
            action_report(&result)?,
            fs::read(output.join("libexternal_data.rmeta"))?,
            fs::read_to_string(output.join("external_data.d"))?,
        ))
    };
    let ((key, origin), bytes, deps) = compile("first", false)?;
    assert_eq!(origin, "worker");
    assert!(deps.contains(alias.to_str().context("external alias")?));
    for (name, refresh) in [("second", false), ("third", true)] {
        let (report, restored, deps) = compile(name, refresh)?;
        assert_eq!(
            report,
            (key.clone(), if refresh { "worker" } else { "hit" }.into())
        );
        assert_eq!(bytes, restored);
        assert!(deps.contains(alias.to_str().context("external alias")?));
    }
    fs::write(&data, b"external-changed")?;
    let ((changed, origin), changed_bytes, _) = compile("fourth", false)?;
    assert_ne!(changed, key);
    assert_eq!(origin, "worker");
    assert_ne!(bytes, changed_bytes);
    Ok(())
}

/// A format-level path reference must not turn an otherwise identical
/// compiler invocation into a checkout- or lease-specific result.
fn native_rust_consumer_path_constraints(fixture: &DirectCompilerFixture<'_>) -> Result<()> {
    let shared = fixture.root.join("shared-consumer-paths");
    let inputs = RustConsumerConstraintFixture {
        fixture,
        cargo_home: shared.join("cargo"),
        search: shared.join("search"),
    };
    fs::create_dir_all(&inputs.cargo_home)?;
    fs::create_dir_all(&inputs.search)?;
    inputs.verify_named_target()?;
    inputs.verify_explicit_target_alias()?;
    inputs.verify_thin_archive()?;
    inputs.verify_observed_environment()?;
    inputs.verify_layout_identity()?;
    inputs.verify_diagnostic_path_noise()?;
    inputs.verify_runtime_literal_replan()
}

struct RustConsumerConstraintFixture<'a, 'b> {
    fixture: &'a DirectCompilerFixture<'b>,
    cargo_home: PathBuf,
    search: PathBuf,
}

impl RustConsumerConstraintFixture<'_, '_> {
    fn verify_diagnostic_path_noise(&self) -> Result<()> {
        let compile = |name, path: &str| {
            self.compile(
                "diagnostic",
                name,
                b"pub fn value() -> u32 { 42 }
",
                &[
                    "--emit=metadata",
                    "-Z",
                    &format!("ignore-directory-in-diagnostics-source-blocks={path}"),
                ],
                "libconstraint_probe.rmeta",
                |_| {},
            )
        };
        let ((key, origin), bytes) = compile("first", "/first")?;
        assert_eq!(origin, "worker");
        let ((next, origin), restored) = compile("second", "/second")?;
        assert_eq!((next, origin), (key, "hit".into()));
        assert_eq!(bytes, restored);
        Ok(())
    }

    fn compile(
        &self,
        case: &str,
        lease_name: &str,
        source: &[u8],
        extra: &[&str],
        artifact: &str,
        configure: impl FnOnce(&mut Command),
    ) -> Result<((String, String), Vec<u8>)> {
        let workspace = self.fixture.cwd.join(format!("{case}-{lease_name}"));
        let lease = self.fixture.cwd.join(format!("{case}-lease-{lease_name}"));
        let output = lease.join("debug/deps");
        fs::create_dir_all(&workspace)?;
        fs::create_dir_all(&output)?;
        fs::write(lease.join("CACHEDIR.TAG"), b"")?;
        fs::write(workspace.join("probe.rs"), source)?;
        let artifact = output.join(artifact);
        if artifact.exists() {
            fs::remove_file(&artifact)?;
        }
        let mut args = vec![
            "--edition=2024",
            "--crate-name=constraint_probe",
            "--crate-type=rlib",
            "--out-dir",
            output.to_str().context("output path")?,
            "probe.rs",
        ];
        args.extend_from_slice(extra);
        let result = self
            .fixture
            .run_configured(&self.fixture.rustc, &args, None, |command| {
                command
                    .current_dir(&workspace)
                    .env("SCCACHE_EXPERIMENTAL_CANONICAL_RUST", "1")
                    .env("SCCACHE_CANONICAL_BUILD_ROOT", &workspace)
                    .env("CARGO_TARGET_DIR", &lease)
                    .env("CARGO_HOME", &self.cargo_home)
                    .env("RUST_TARGET_PATH", &self.search)
                    .env_remove("CARGO_BUILD_BUILD_DIR");
                configure(command);
            })?;
        Ok((action_report(&result)?, fs::read(artifact)?))
    }

    fn verify_named_target(&self) -> Result<()> {
        let spec = self.cargo_home.join("spec.json");
        let specification = Command::new(&self.fixture.rustc)
            .args(["-Zunstable-options", "--print", "target-spec-json"])
            .output()?;
        ensure!(
            specification.status.success(),
            "obtain host target specification"
        );
        fs::write(&spec, &specification.stdout)?;
        std::os::unix::fs::symlink(
            "../cargo/spec.json",
            self.search.join("constraint_alias.json"),
        )?;
        let target = |name| {
            self.compile(
                "target",
                name,
                b"#![feature(no_core)]\n#![no_core]\n",
                &[
                    "--emit=metadata",
                    "-Zunstable-options",
                    "--target",
                    "constraint_alias",
                ],
                "libconstraint_probe.rmeta",
                |_| {},
            )
        };
        let ((first, origin), bytes) = target("first")?;
        assert_eq!(origin, "worker");
        let ((second, origin), restored) = target("second")?;
        assert_eq!((second, origin), (first.clone(), "hit".into()));
        assert_eq!(bytes, restored);
        let mut changed: serde_json::Value = serde_json::from_slice(&specification.stdout)?;
        changed["max-atomic-width"] = serde_json::json!(32);
        fs::write(&spec, serde_json::to_vec(&changed)?)?;
        let ((different, origin), _) = target("third")?;
        assert_ne!(different, first);
        assert_eq!(origin, "worker");
        Ok(())
    }

    fn verify_explicit_target_alias(&self) -> Result<()> {
        // An explicit JSON operand can resolve to a file without the
        // .json extension. The compiler must still recognize the operand
        // as a specification while using the resolved target's identity.
        let alias = self.search.join("explicit.json");
        let target = self.cargo_home.join("explicit.spec");
        fs::copy(self.cargo_home.join("spec.json"), &target)?;
        std::os::unix::fs::symlink("../cargo/explicit.spec", &alias)?;
        let run = |lease| {
            self.compile(
                "explicit-target",
                lease,
                b"#![feature(no_core)]\n#![no_core]\n",
                &[
                    "--emit=metadata",
                    "-Zunstable-options",
                    "--target",
                    alias.to_str().context("target path")?,
                ],
                "libconstraint_probe.rmeta",
                |_| {},
            )
        };
        let ((first, origin), bytes) = run("first")?;
        assert_eq!(origin, "worker");
        let ((second, origin), restored) = run("second")?;
        assert_eq!((second, origin), (first.clone(), "hit".into()));
        assert_eq!(bytes, restored);
        let mut changed: serde_json::Value = serde_json::from_slice(&fs::read(&target)?)?;
        changed["max-atomic-width"] = serde_json::json!(64);
        fs::write(&target, serde_json::to_vec(&changed)?)?;
        let ((different, origin), _) = run("third")?;
        assert_ne!(different, first);
        assert_eq!(origin, "worker");
        Ok(())
    }

    fn verify_thin_archive(&self) -> Result<()> {
        let native_source = self.cargo_home.join("native.c");
        let member = self.cargo_home.join("member.o");
        let archive = self.search.join("libconstraint.a");
        let build_member = |value: u32| -> Result<()> {
            fs::write(
                &native_source,
                format!("int native_value(void) {{ return {value}; }}"),
            )?;
            self.fixture.run(
                Path::new("/usr/bin/gcc"),
                &[
                    "-c",
                    native_source.to_str().context("native source path")?,
                    "-o",
                    member.to_str().context("member path")?,
                ],
                None,
            )?;
            Ok(())
        };
        build_member(42)?;
        ensure!(
            Command::new("/usr/bin/ar")
                .arg("crsT")
                .arg(&archive)
                .arg(&member)
                .status()?
                .success(),
            "create absolute-member thin archive"
        );
        let search_flag = format!("-Lnative={}", self.search.display());
        let bundled = |name| {
            self.compile(
                "archive",
                name,
                b"pub fn rust_value() -> u32 { 42 }",
                &["--emit=link", "-lstatic=constraint", &search_flag],
                "libconstraint_probe.rlib",
                |_| {},
            )
        };
        let archive_bytes = fs::read(&archive)?;
        let ((first, origin), bytes) = bundled("first")?;
        assert_eq!(origin, "worker");
        let ((second, origin), restored) = bundled("second")?;
        assert_eq!((second, origin), (first.clone(), "hit".into()));
        assert_eq!(bytes, restored);
        build_member(17)?;
        assert_eq!(fs::read(&archive)?, archive_bytes);
        let ((different, origin), changed) = bundled("third")?;
        assert_ne!(different, first);
        assert_eq!(origin, "worker");
        assert_ne!(bytes, changed);
        Ok(())
    }

    fn verify_observed_environment(&self) -> Result<()> {
        let run = |lease, value: &str| {
            self.compile(
                "environment",
                lease,
                b"pub const VALUE: &str = env!(\"CONSTRAINT_VALUE\"); pub const HOME: &str = env!(\"HOME\");",
                &["--emit=metadata"],
                "libconstraint_probe.rmeta",
                |command| {
                    command.env("CONSTRAINT_VALUE", value).env("HOME", &self.search);
                },
            )
        };
        let value = format!(
            "mode=literal;file={}/not-created",
            self.cargo_home.display()
        );
        let ((first, origin), bytes) = run("first", &value)?;
        assert_eq!(origin, "worker");
        let ((second, origin), restored) = run("second", &value)?;
        assert_eq!((second, origin), (first.clone(), "hit".into()));
        assert_eq!(bytes, restored);
        let ((different, origin), changed) = run("third", &format!("{value}-changed"))?;
        assert_ne!(different, first);
        assert_eq!(origin, "worker");
        assert_ne!(bytes, changed);
        Ok(())
    }
    /// The caller can reference a literal absolute path into a root otherwise
    /// eligible for relocation. The final action must preserve that root
    /// without pinning independent source and target directories.
    fn verify_runtime_literal_replan(&self) -> Result<()> {
        let data = self.cargo_home.join("literal-runtime.txt");
        fs::write(&data, b"runtime-first")?;
        for (case, emit, artifact) in [
            (
                "runtime-metadata",
                "--emit=metadata",
                "libconstraint_probe.rmeta",
            ),
            ("runtime-codegen", "--emit=link", "libconstraint_probe.rlib"),
        ] {
            let source = format!(
                "pub const DATA: &str = include_str!({:?}); pub const CASE: &str = {case:?};",
                data.to_str().context("literal runtime path")?
            );
            let run =
                |lease| self.compile(case, lease, source.as_bytes(), &[emit], artifact, |_| {});
            let ((first, origin), bytes) = run("first")?;
            assert_eq!(origin, "worker", "{case}");
            let ((second, origin), restored) = run("second")?;
            assert_eq!((second, origin), (first.clone(), "hit".into()), "{case}");
            assert_eq!(bytes, restored, "{case}");
            fs::write(&data, b"runtime-changed")?;
            let ((different, origin), changed) = run("third")?;
            assert_ne!(different, first, "{case}");
            assert_eq!(origin, "worker", "{case}");
            assert_ne!(bytes, changed, "{case}");
            fs::write(&data, b"runtime-first")?;
        }
        Ok(())
    }

    /// A remap of the complete physical namespace prevents independent root
    /// relocation. Enabling the planner does not change the actual result.
    fn verify_layout_identity(&self) -> Result<()> {
        let run = |canonical, value| {
            let source = format!("pub const VALUE: u32 = {value};");
            self.compile(
                "layout",
                "same",
                source.as_bytes(),
                &["--emit=metadata", "--remap-path-prefix=/=/literal"],
                "libconstraint_probe.rmeta",
                |command| {
                    if !canonical {
                        command.env_remove("SCCACHE_EXPERIMENTAL_CANONICAL_RUST");
                    }
                },
            )
        };
        let ((first, origin), bytes) = run(true, 42)?;
        assert_eq!(origin, "worker");
        let ((second, origin), restored) = run(false, 42)?;
        assert_eq!((second, origin), (first.clone(), "hit".into()));
        assert_eq!(bytes, restored);
        let ((different, origin), changed) = run(true, 17)?;
        assert_ne!(different, first);
        assert_eq!(origin, "worker");
        assert_ne!(bytes, changed);
        Ok(())
    }
}

/// Explicit emit destinations identify worker artifacts, not physical lease
/// names. An unused absent search directory must not disable relocation.
fn native_rust_exact_output_layout_contract(fixture: &DirectCompilerFixture<'_>) -> Result<()> {
    for case in ["emit", "output-file", "missing-search"] {
        let compile = |name: &str, value: u32| -> Result<_> {
            let workspace = fixture.cwd.join(format!("exact-{case}-{name}"));
            let lease = fixture.root.join(format!("exact-{case}-lease-{name}"));
            let output = lease.join("debug/deps");
            fs::create_dir_all(&workspace)?;
            fs::create_dir_all(&output)?;
            fs::write(lease.join("CACHEDIR.TAG"), b"")?;
            let source = workspace.join("probe.rs");
            fs::write(
                &source,
                format!("pub const VALUE: u32 = {value}; pub const CASE: &str = {case:?};"),
            )?;
            fs::File::open(&source)?
                .set_times(std::fs::FileTimes::new().set_modified(std::time::UNIX_EPOCH))?;
            let artifact = output.join("libexact_probe.rmeta");
            let emit = format!("--emit=metadata={}", artifact.display());
            let missing = fixture.root.join("unused-search-parent").join("missing");
            fs::create_dir_all(missing.parent().context("missing search parent")?)?;
            let search = format!("-Ldependency={}", missing.display());
            let mut args = vec![
                "--crate-name=exact_probe",
                "--crate-type=rlib",
                "--edition=2024",
                "--out-dir",
                output.to_str().context("output path")?,
                "probe.rs",
            ];
            match case {
                "emit" => args.push(&emit),
                "output-file" => args.extend([
                    "--emit=metadata",
                    "-o",
                    artifact.to_str().context("artifact path")?,
                ]),
                _ => args.extend(["--emit=metadata", &search]),
            }
            let result = fixture.run_configured(&fixture.rustc, &args, None, |command| {
                command
                    .current_dir(&workspace)
                    .env("SCCACHE_EXPERIMENTAL_CANONICAL_RUST", "1")
                    .env("SCCACHE_CANONICAL_BUILD_ROOT", &workspace)
                    .env("CARGO_TARGET_DIR", &lease)
                    .env_remove("CARGO_BUILD_BUILD_DIR");
            })?;
            Ok((action_report(&result)?, fs::read(&artifact)?))
        };
        let ((first, origin), bytes) = compile("first", 42)?;
        assert_eq!(origin, "worker", "{case}");
        let ((second, origin), restored) = compile("second", 42)?;
        assert_eq!((second, origin), (first.clone(), "hit".into()), "{case}");
        assert_eq!(bytes, restored, "{case}");
        let ((different, origin), changed) = compile("third", 17)?;
        assert_ne!(different, first, "{case}");
        assert_eq!(origin, "worker", "{case}");
        assert_ne!(bytes, changed, "{case}");
    }
    Ok(())
}

/// A compiler invoked by a build script may write below `OUT_DIR`, below
/// its source root, or at a separate caller directory. Output delivery is
/// independent of the namespace of the read-only compiler inputs.
fn native_rust_output_namespace_contract(fixture: &DirectCompilerFixture<'_>) -> Result<()> {
    for case in ["generated", "source", "literal"] {
        let compile = |name: &str, value: u32| -> Result<_> {
            let workspace = fixture.cwd.join(format!("{case}-workspace-{name}"));
            let lease = fixture.cwd.join(format!("{case}-lease-{name}"));
            let generated = lease.join("debug/build/probe-owner/out");
            let output = match case {
                "generated" => generated.join("nested/probe"),
                "source" => workspace.join("nested/probe"),
                _ => fixture.cwd.join("literal-output"),
            };
            for directory in [&workspace, &generated, &output] {
                fs::create_dir_all(directory)?;
            }
            fs::write(lease.join("CACHEDIR.TAG"), b"")?;
            fs::write(
                workspace.join("probe.rs"),
                format!("pub const VALUE: u32 = {value}; pub const CASE: &str = {case:?};"),
            )?;
            let artifact = output.join("liboutput_namespace_probe.rmeta");
            let dep_info = output.join("output_namespace_probe.d");
            for path in [&artifact, &dep_info] {
                if path.exists() {
                    fs::remove_file(path)?;
                }
            }
            let result = fixture.run_configured(
                &fixture.rustc,
                &[
                    "--edition=2024",
                    "--crate-name=output_namespace_probe",
                    "--crate-type=lib",
                    "--emit=metadata,dep-info",
                    "--out-dir",
                    output.to_str().context("output path")?,
                    "probe.rs",
                ],
                None,
                |command| {
                    command
                        .current_dir(&workspace)
                        .env("SCCACHE_EXPERIMENTAL_CANONICAL_RUST", "1")
                        .env("SCCACHE_CANONICAL_BUILD_ROOT", &workspace)
                        .env("CARGO_TARGET_DIR", &lease)
                        .env("OUT_DIR", &generated)
                        .env_remove("CARGO_BUILD_BUILD_DIR");
                },
            )?;
            let deps = fs::read_to_string(dep_info)?;
            assert!(deps.contains(output.to_str().context("dep-info output path")?));
            assert!(deps.contains("probe.rs"));
            Ok((action_report(&result)?, fs::read(artifact)?))
        };
        let ((first, origin), bytes) = compile("first", 1)?;
        assert_eq!(origin, "worker", "{case}");
        let ((second, origin), restored) = compile("second", 1)?;
        assert_eq!(origin, "hit", "{case}");
        assert_eq!(first, second, "{case}");
        assert_eq!(bytes, restored, "{case}");
        let ((changed, origin), changed_bytes) = compile("third", 2)?;
        assert_eq!(origin, "worker", "{case}");
        assert_ne!(first, changed, "{case}");
        assert_ne!(bytes, changed_bytes, "{case}");
    }
    Ok(())
}

/// A literal generated input must not make unrelated checkout and build
/// lease names part of the link-plan or final executable identity.
fn native_rust_literal_generated_root_contract(fixture: &DirectCompilerFixture<'_>) -> Result<()> {
    use std::os::unix::fs::symlink;
    let target = fixture.root.join("literal-target");
    let actual = target.join("debug/build/owner/real");
    let generated = actual.with_file_name("out");
    fs::create_dir_all(&actual)?;
    symlink("real", &generated)?;
    fs::write(actual.join("value.txt"), b"first")?;
    let source = b"fn main() { print!(\"{}:{}\", env!(\"OUT_DIR\"), include_str!(concat!(env!(\"OUT_DIR\"), \"/value.txt\"))); }";
    let compile = |name: &str| -> Result<_> {
        let workspace = fixture.cwd.join(name);
        let lease = fixture.root.join(format!("lease-{name}"));
        let output = lease.join("debug/deps");
        fs::create_dir_all(&workspace)?;
        fs::create_dir_all(&output)?;
        fs::write(lease.join("CACHEDIR.TAG"), b"")?;
        let manifest = workspace.join("Cargo.toml");
        fs::write(
            &manifest,
            b"[package]\nname='literal_input'\nversion='0.1.0'\n",
        )?;
        let main = workspace.join("main.rs");
        fs::write(&main, source)?;
        // Exact link inputs preserve source metadata. Use the same caller
        // metadata for these otherwise identical independent checkouts.
        let times = std::fs::FileTimes::new().set_modified(std::time::UNIX_EPOCH);
        for path in [&manifest, &main] {
            fs::File::open(path)?.set_times(times)?;
        }
        let result = fixture.run_configured(
            &fixture.rustc,
            &[
                "--edition=2024",
                "--crate-name=literal_input",
                "--crate-type=bin",
                "--emit=link,dep-info",
                "--out-dir",
                output.to_str().context("output path")?,
                "main.rs",
            ],
            None,
            |command| {
                command
                    .current_dir(&workspace)
                    .env("SCCACHE_EXPERIMENTAL_CANONICAL_RUST", "1")
                    .env("SCCACHE_CANONICAL_BUILD_ROOT", &workspace)
                    .env("CARGO_TARGET_DIR", &target)
                    .env("CARGO_BUILD_BUILD_DIR", &lease)
                    .env("CARGO_MANIFEST_DIR", &workspace)
                    .env("CARGO_MANIFEST_PATH", &manifest)
                    .env("OUT_DIR", &generated);
            },
        )?;
        let executable = output.join("literal_input");
        let executed = Command::new(&executable).output()?;
        ensure!(
            executed.status.success(),
            "generated-input executable failed"
        );
        Ok((
            action_reports(&result)?,
            fs::read(executable)?,
            executed.stdout,
        ))
    };
    let (first, original, stdout) = compile("first")?;
    assert_eq!(stdout, format!("{}:first", generated.display()).as_bytes());
    assert!(first.iter().any(|(_, source)| source == "worker"));
    let (second, restored, stdout) = compile("second")?;
    assert_eq!(stdout, format!("{}:first", generated.display()).as_bytes());
    assert_eq!(original, restored);
    assert!(
        second.iter().all(|(_, source)| source == "hit"),
        "{second:?}"
    );
    assert_eq!(
        first
            .iter()
            .map(|(key, _)| key)
            .collect::<std::collections::BTreeSet<_>>(),
        second
            .iter()
            .map(|(key, _)| key)
            .collect::<std::collections::BTreeSet<_>>(),
    );
    fs::write(actual.join("value.txt"), b"changed")?;
    let (changed, bytes, stdout) = compile("third")?;
    assert_eq!(
        stdout,
        format!("{}:changed", generated.display()).as_bytes()
    );
    assert_ne!(original, bytes);
    assert!(changed.iter().any(|(_, source)| source == "worker"));
    Ok(())
}

/// A procedural macro observes the compiler's runtime libraries during
/// discovery. Those fixed paths must not defeat relocation of transitive
/// Rust metadata under independently leased Cargo build roots.
fn native_rust_opaque_lease_relocation_contract(fixture: &DirectCompilerFixture<'_>) -> Result<()> {
    let first = fixture.root.join("lease-a");
    let second = fixture.root.join("lease-b");
    for directory in [&first, &second] {
        fs::create_dir(directory)?;
        fs::write(directory.join("CACHEDIR.TAG"), b"")?;
    }
    build_opaque_lease_dependencies(fixture, &first)?;
    fs::write(
        fixture.cwd.join("Cargo.toml"),
        "[package]\nname = 'consumer'\nversion = '0.1.0'\n[package.metadata.sccache]\nenvironment = ['SCCACHE_MACRO_INPUT']\n[workspace]\n",
    )?;
    fs::write(
        fixture.cwd.join("consumer.rs"),
        "pub fn answer() -> u32 { identity::identity!(middle::answer()) } pub const DECLARED: u32 = identity::declared_value!();",
    )?;
    // Equivalent leases need the same observable directory membership.
    // The macro shares rustc's process: an arbitrary extension can consume
    // names returned by getdents even when it opens none of their files.
    for name in [
        "libleaf.rmeta",
        "libleaf.rlib",
        "libmiddle.rmeta",
        "libidentity.so",
    ] {
        fs::copy(first.join(name), second.join(name))?;
    }
    fs::write(first.join("unrelated"), b"original")?;
    fs::write(second.join("unrelated"), b"modified")?;
    let ((first_key, source), first_bytes) = compile_opaque_lease_consumer(fixture, &first, "42")?;
    assert_eq!(source, "worker");
    let ((second_key, source), second_bytes) =
        compile_opaque_lease_consumer(fixture, &second, "42")?;
    assert_eq!(source, "hit");
    assert_eq!(first_key, second_key);
    assert_eq!(first_bytes, second_bytes);

    let ((changed_value_key, source), changed_value_bytes) =
        compile_opaque_lease_consumer(fixture, &second, "43")?;
    assert_eq!(source, "worker");
    assert_ne!(first_key, changed_value_key);
    assert_ne!(first_bytes, changed_value_bytes);

    // This directory is actually enumerated by a process that includes
    // arbitrary extension code. A disappeared name invalidates the old
    // receipt even if this particular extension returns the same tokens.
    fs::remove_file(second.join("libleaf.rlib"))?;
    let ((changed_key, origin), unchanged_bytes) =
        compile_opaque_lease_consumer(fixture, &second, "42")?;
    assert_eq!(origin, "worker");
    assert_ne!(first_key, changed_key);
    assert_eq!(first_bytes, unchanged_bytes);
    let ((replayed_key, origin), replayed_bytes) =
        compile_opaque_lease_consumer(fixture, &second, "42")?;
    assert_eq!((replayed_key, origin), (changed_key, "hit".into()));
    assert_eq!(first_bytes, replayed_bytes);
    Ok(())
}

// GCC and Clang intentionally differ for __BASE_FILE__ in a forced
// include (Clang can report <built-in>). Compare the actual preprocessor
// semantics; do not assume GCC's string is universal.
fn verify_base_filename(compiler: &Path, cwd: &Path, source: &str, object: &[u8]) -> Result<()> {
    let output = Command::new(compiler)
        .current_dir(cwd)
        .args([
            "-Werror", "-E", "-P", "-include", "forced.h", "-x", "c", source,
        ])
        .output()?;
    ensure!(
        output.status.success(),
        "reference preprocessing failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let text = std::str::from_utf8(&output.stdout)?;
    let value = text
        .split_once("probe_filename[] = \"")
        .context("missing reference base file")?
        .1
        .split_once('\"')
        .context("missing end of reference base file")?
        .0;
    let expected = [value.as_bytes(), b"\0"].concat();
    assert!(
        object
            .windows(expected.len())
            .any(|window| window == expected),
        "{compiler:?}: missing {value:?}"
    );
    Ok(())
}

fn assembly_output_contract(fixture: &DirectCompilerFixture<'_>, compiler: &Path) -> Result<()> {
    let cwd = fixture.cwd;
    let settings: &[&[&str]] = if compiler == Path::new("/usr/bin/clang") {
        &[&[], &["-fintegrated-as"], &["-fno-integrated-as"]]
    } else {
        &[&[]]
    };
    for flags in settings {
        let mut args = vec!["-Werror", "-S", "assembly.c", "-o", "probe.s"];
        args.extend_from_slice(flags);
        let first = fixture.run(compiler, &args, None)?;
        let (key, _) = action_report(&first)?;
        let assembly = fs::read(cwd.join("probe.s"))?;
        assert!(String::from_utf8_lossy(&assembly).contains("probe:"));
        fs::remove_file(cwd.join("probe.s"))?;
        let hit = fixture.run(compiler, &args, None)?;
        assert_eq!(action_report(&hit)?, (key, "hit".into()));
        assert_eq!(fs::read(cwd.join("probe.s"))?, assembly);
        args[4] = "/dev/null";
        action_report(&fixture.run(compiler, &args, None)?)?;
    }
    Ok(())
}

/// Driver actions that cannot be represented as a single regular object
/// must retain their original phase, outputs and diagnostics.
fn native_exact_driver_phase_contract(fixture: &DirectCompilerFixture<'_>) -> Result<()> {
    let cwd = fixture.cwd;
    fs::write(cwd.join("a.c"), b"int a(void) {return 1;}\n")?;
    fs::write(cwd.join("b.c"), b"int b(void) {return 2;}\n")?;
    fs::write(cwd.join("pre.i"), b"int pre(void) {return 3;}\n")?;
    for compiler in [Path::new("/usr/bin/gcc"), Path::new("/usr/bin/clang")] {
        let syntax = fixture.run(compiler, &["-Werror", "-fsyntax-only", "a.c"], None)?;
        action_report(&syntax)?;
        assert!(!cwd.join("a.o").exists());
        let args = ["-Werror", "-c", "a.c", "b.c"];
        let first = fixture.run(compiler, &args, None)?;
        let (key, _) = action_report(&first)?;
        let a = fs::read(cwd.join("a.o"))?;
        let b = fs::read(cwd.join("b.o"))?;
        fs::remove_file(cwd.join("a.o"))?;
        fs::remove_file(cwd.join("b.o"))?;
        let hit = fixture.run(compiler, &args, None)?;
        assert_eq!(action_report(&hit)?, (key, "hit".into()));
        assert_eq!(fs::read(cwd.join("a.o"))?, a);
        assert_eq!(fs::read(cwd.join("b.o"))?, b);
        fs::remove_file(cwd.join("a.o"))?;
        fs::remove_file(cwd.join("b.o"))?;
        for (args, output) in [
            (&["-c", "-x", "none", "a.c", "-o", "none.o"][..], "none.o"),
            (&["-c", "-x", "cpp-output", "pre.i", "-o", "pre.o"], "pre.o"),
        ] {
            action_report(&fixture.run(compiler, args, None)?)?;
            assert!(cwd.join(output).is_file());
        }
        let stream = fixture.run_raw(compiler, &["-c", "a.c", "-o", "-"], None, |_| {})?;
        if compiler == Path::new("/usr/bin/gcc") {
            assert_eq!(stream.status.code(), Some(1));
        } else {
            assert!(stream.status.success());
            assert!(stream.stdout.starts_with(b"\x7fELF"));
            let (key, _) = action_report(&stream)?;
            let hit = fixture.run(compiler, &["-c", "a.c", "-o", "-"], None)?;
            assert_eq!(action_report(&hit)?, (key, "hit".into()));
            assert_eq!(hit.stdout, stream.stdout);
        }
        assert!(!cwd.join("-").exists());
        let failure = fixture.run_raw(
            compiler,
            &[
                "-S",
                "-Werror",
                "-fnot-real-sccache-option",
                "a.c",
                "-o",
                "bad.s",
            ],
            None,
            |_| {},
        )?;
        assert_eq!(failure.status.code(), Some(1));
        assert!(!cwd.join("bad.s").exists());
        exact_driver_saved_temporaries(fixture, compiler)?;
        exact_driver_positional_language(fixture, compiler)?;
    }
    Ok(())
}

fn exact_driver_saved_temporaries(
    fixture: &DirectCompilerFixture<'_>,
    compiler: &Path,
) -> Result<()> {
    let cwd = fixture.cwd;
    fs::write(cwd.join("keep.c"), b"int keep(void) {return 1;}\n")?;
    let args = ["-Werror", "-c", "-save-temps", "keep.c", "-o", "keep.o"];
    let first = fixture.run(compiler, &args, None)?;
    let (key, _) = action_report(&first)?;
    let mut names = vec!["keep.i", "keep.s", "keep.o"];
    if compiler == Path::new("/usr/bin/clang") {
        names.push("keep.bc");
    }
    let bytes = names
        .iter()
        .map(|name| fs::read(cwd.join(name)))
        .collect::<std::io::Result<Vec<_>>>()?;
    for name in &names {
        fs::remove_file(cwd.join(name))?;
    }
    let hit = fixture.run(compiler, &args, None)?;
    assert_eq!(action_report(&hit)?, (key, "hit".into()));
    for (name, expected) in names.into_iter().zip(bytes) {
        assert_eq!(fs::read(cwd.join(name))?, expected);
        fs::remove_file(cwd.join(name))?;
    }
    Ok(())
}

fn exact_driver_positional_language(
    fixture: &DirectCompilerFixture<'_>,
    compiler: &Path,
) -> Result<()> {
    use object::{Object as _, ObjectSymbol as _};
    let cwd = fixture.cwd;
    fs::write(
        cwd.join("position.c"),
        b"int positional(int x) {return x;}\n",
    )?;
    let output = fixture.run(
        compiler,
        &["-c", "position.c", "-x", "c++", "-o", "position.o"],
        None,
    )?;
    action_report(&output)?;
    let bytes = fs::read(cwd.join("position.o"))?;
    let file = object::File::parse(bytes.as_slice())?;
    assert!(
        file.symbols()
            .any(|symbol| symbol.name().is_ok_and(|name| name == "positional"))
    );
    Ok(())
}

/// A compiler wrapper can exec a different driver image without opening it.
/// Preserve the wrapper's invoked alias and the selected executable chain.
fn native_driver_observes_wrapper_executable_chain(
    fixture: &DirectCompilerFixture<'_>,
) -> Result<()> {
    let cwd = fixture.cwd;
    let gcc = Path::new("/usr/bin/gcc");
    fs::write(
        cwd.join("wrapper.c"),
        br#"
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
int main(int argc, char **argv) {
    (void)argc;
    size_t n = strlen(argv[0]);
    char *real = malloc(n + sizeof(".real"));
    if (!real) return 125;
    memcpy(real, argv[0], n);
    memcpy(real + n, ".real", sizeof(".real"));
    argv[0] = real;
    execv(real, argv);
    return 127;
}
"#,
    )?;
    fixture.run(gcc, &["wrapper.c", "-o", "wrapper"], None)?;
    let driver = cwd.join("sdk-gcc");
    std::os::unix::fs::symlink("wrapper", &driver)?;
    std::os::unix::fs::symlink(gcc, cwd.join("sdk-gcc.real"))?;
    fs::write(cwd.join("wrapped.c"), b"int main(void) {return 0;}\n")?;
    for (arguments, output) in [
        (&["-c", "wrapped.c", "-o", "wrapped.o"][..], "wrapped.o"),
        (&["wrapped.o", "-o", "wrapped"][..], "wrapped"),
    ] {
        let first = fixture.run(&driver, arguments, None)?;
        let (key, _) = action_report(&first)?;
        let bytes = fs::read(cwd.join(output))?;
        fs::remove_file(cwd.join(output))?;
        let hit = fixture.run(&driver, arguments, None)?;
        assert_eq!(action_report(&hit)?, (key, "hit".into()));
        assert_eq!(fs::read(cwd.join(output))?, bytes);
    }
    assert!(Command::new(cwd.join("wrapped")).status()?.success());
    Ok(())
}

/// A transparent launcher may select arguments from arbitrary environment
/// and output coordinates. Only the selected compiler's object semantics
/// determine whether distinct destinations can share a result.
fn native_transparent_script_driver(fixture: &DirectCompilerFixture<'_>) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    let cwd = fixture.cwd;
    let driver = cwd.join("script-gcc");
    fs::write(
        &driver,
        br#"#!/bin/sh
# This wrapper owns only compilation, not a linker target query.
branch=0
for arg in "$@"; do
    case "$arg" in
      -dumpmachine) exit 71 ;;
      special.o) branch=1 ;;
      -l*|-L*|-shared|-static) exec /usr/bin/gcc "$@" ;;
    esac
done
printf 'wrapper diagnostic: %s\n' "$*" >&2
exec /usr/bin/gcc "-DWRAPPER_SELECTED=$WRAPPER_VALUE" "-DASSEMBLER_SELECTED=$AS" "-DOUTPUT_SELECTED=$branch" -I"$STAGING_DIR/include" -L"$STAGING_DIR/lib" "$@"
"#,
    )?;
    fs::set_permissions(&driver, fs::Permissions::from_mode(0o755))?;
    fs::write(
        cwd.join("script.c"),
        b"#include <value.h>\nint value = WRAPPER_SELECTED + ASSEMBLER_SELECTED + OUTPUT_SELECTED + INCLUDED;\n",
    )?;
    fs::create_dir_all(cwd.join("staging/include"))?;
    fs::create_dir(cwd.join("staging/lib"))?;
    fs::write(
        cwd.join("staging/include/value.h"),
        b"#define INCLUDED 11\n",
    )?;
    let compile = |value: &str, assembler: &str, output: &str| {
        fixture.run_configured(
            &driver,
            &["-c", "script.c", "-o", output],
            None,
            |command| {
                command
                    .env("WRAPPER_VALUE", value)
                    .env("AS", assembler)
                    .env("STAGING_DIR", cwd.join("staging"));
            },
        )
    };
    let (first, _) = action_report(&compile("17", "3", "script.o")?)?;
    let bytes = fs::read(cwd.join("script.o"))?;
    fs::remove_file(cwd.join("script.o"))?;
    for output in ["script.o", "renamed.o", "another.o"] {
        let result = compile("17", "3", output)?;
        assert_eq!(action_report(&result)?, (first.clone(), "hit".into()));
        let stderr = String::from_utf8_lossy(&result.stderr);
        assert!(
            stderr.contains(&format!("wrapper diagnostic: -c script.c -o {output}")),
            "{stderr}"
        );
        assert_eq!(fs::read(cwd.join(output))?, bytes);
    }
    let (branch, _) = action_report(&compile("17", "3", "special.o")?)?;
    assert_ne!(branch, first);
    assert_ne!(fs::read(cwd.join("special.o"))?, bytes);
    let (changed, _) = action_report(&compile("29", "3", "script.o")?)?;
    assert_ne!(changed, first);
    assert_ne!(fs::read(cwd.join("script.o"))?, bytes);
    let previous = fs::read(cwd.join("script.o"))?;
    let (other, origin) = action_report(&compile("29", "5", "script.o")?)?;
    assert_ne!(other, changed);
    assert_eq!(origin, "worker");
    assert_ne!(fs::read(cwd.join("script.o"))?, previous);

    // Kconfig's null-source capability probes must share across changing
    // output names even with launcher-injected search flags.
    let null_probe = |output: &str| {
        fixture.run_configured(
            &driver,
            &[
                "-Werror",
                "-fstack-protector-strong",
                "-c",
                "-x",
                "c",
                "/dev/null",
                "-o",
                output,
            ],
            None,
            |command| {
                command
                    .env("WRAPPER_VALUE", "17")
                    .env("AS", "3")
                    .env("STAGING_DIR", cwd.join("staging"));
            },
        )
    };
    let (key, _) = action_report(&null_probe("probe-first")?)?;
    let null_bytes = fs::read(cwd.join("probe-first"))?;
    for output in ["probe-second", "probe-third", "probe-fourth", "probe-fifth"] {
        assert_eq!(
            action_report(&null_probe(output)?)?,
            (key.clone(), "hit".into())
        );
        assert_eq!(fs::read(cwd.join(output))?, null_bytes);
    }
    Ok(())
}

/// A launcher that retains post-exec work must not be reduced to the child
/// compiler. The exact action keeps output coordinates in its identity.
fn native_nonterminal_script_driver(fixture: &DirectCompilerFixture<'_>) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    let cwd = fixture.cwd;
    let driver = cwd.join("nonterminal-gcc");
    fs::write(
        &driver,
        br#"#!/bin/sh
# Queries must describe the actual compiler, but object production includes
# a launcher-owned output effect that cannot be represented by GCC alone.
compile=no
output=
for arg in "$@"; do
    case "$arg" in
      -\#\#\#|-E|-M|-MM|-fsyntax-only) exec /usr/bin/gcc "$@" ;;
      -c) compile=yes ;;
    esac
    if [ "$previous" = "-o" ]; then output=$arg; fi
    previous=$arg
done
if [ "$compile" != yes ] || [ -z "$output" ]; then
    exec /usr/bin/gcc "$@"
fi
/usr/bin/gcc "$@" || exit $?
printf 'wrapper-postprocessing' >> "$output"
"#,
    )?;
    fs::set_permissions(&driver, fs::Permissions::from_mode(0o755))?;
    fs::write(cwd.join("opaque.c"), b"int opaque(void) { return 73; }\n")?;
    let compile = |output| fixture.run(&driver, &["-c", "opaque.c", "-o", output], None);
    let (first, _) = action_report(&compile("opaque-first.o")?)?;
    let bytes = fs::read(cwd.join("opaque-first.o"))?;
    assert!(bytes.ends_with(b"wrapper-postprocessing"));
    let (second, _) = action_report(&compile("opaque-second.o")?)?;
    assert_ne!(first, second);
    assert_eq!(fs::read(cwd.join("opaque-second.o"))?, bytes);
    fs::remove_file(cwd.join("opaque-first.o"))?;
    assert_eq!(
        action_report(&compile("opaque-first.o")?)?,
        (first, "hit".into())
    );
    assert_eq!(fs::read(cwd.join("opaque-first.o"))?, bytes);
    Ok(())
}

/// The packaged-release lane must exercise the Wave7 argument-selection
/// contract against an independently provisioned `AArch64` musl toolchain.
#[test]
#[ignore = "requires pinned OpenWrt cross-toolchain fixture and native distributed test fleet"]
fn native_wave7_cross_compiler_contract() -> Result<()> {
    direct_compiler_fixture_with_inputs(
        None,
        FixtureInputs::DiscoveredOnDemand,
        native_external_script_driver,
    )
}

fn native_external_script_driver(fixture: &DirectCompilerFixture<'_>) -> Result<()> {
    let driver = PathBuf::from(
        std::env::var_os("TEST_CROSS_GCC_WRAPPER")
            .context("missing required OpenWrt wrapper fixture")?,
    );
    let staging = std::env::var_os("TEST_CROSS_GCC_STAGING")
        .context("missing required OpenWrt staging fixture")?;
    ensure!(driver.is_file(), "OpenWrt wrapper fixture does not exist");
    ensure!(
        Path::new(&staging).is_dir(),
        "OpenWrt staging fixture does not exist"
    );
    let probe = |output| {
        fixture.run_configured(
            &driver,
            &[
                "-Werror",
                "-fstack-protector-strong",
                "-c",
                "-x",
                "c",
                "/dev/null",
                "-o",
                output,
            ],
            None,
            |command| {
                command.env("STAGING_DIR", &staging);
                command.env(
                    "SCCACHE_LOG",
                    "info,sccache::compiler::native=debug,sccache::compiler::c=debug",
                );
            },
        )
    };
    let first = probe("external-first")?;
    let (key, origin) = action_report(&first)?;
    assert_eq!(origin, "worker");
    let bytes = fs::read(fixture.cwd.join("external-first"))?;
    // ELF64, little endian, relocatable AArch64 object, not the host GCC.
    assert_eq!(bytes.get(..6), Some(b"\x7fELF\x02\x01".as_slice()));
    assert_eq!(bytes.get(16..20), Some([1, 0, 183, 0].as_slice()));
    for output in [
        "external-second",
        "external-third",
        "external-fourth",
        "external-fifth",
    ] {
        let next = probe(output)?;
        assert_eq!(
            action_report(&next)?,
            (key.clone(), "hit".into()),
            "first: {}\nnext: {}",
            String::from_utf8_lossy(&first.stderr),
            String::from_utf8_lossy(&next.stderr)
        );
        assert_eq!(fs::read(fixture.cwd.join(output))?, bytes);
    }
    eprintln!(
        "external wrapper produced one action key: {key}, {} bytes",
        bytes.len()
    );
    Ok(())
}

/// Native actions must deliver the complete driver output contract, including
/// artifacts not named until the compiler actually executes.
fn native_driver_auxiliary_artifacts_and_timing_replay(
    fixture: &DirectCompilerFixture<'_>,
) -> Result<()> {
    let cwd = fixture.cwd;
    fs::write(cwd.join("aux.c"), b"int value(int x) { return x * 2; }\n")?;
    fs::write(cwd.join("unrelated"), b"untouched")?;
    let gcc = Path::new("/usr/bin/gcc");
    let clang = Path::new("/usr/bin/clang");
    if gcc.is_file() {
        verify_gcc_auxiliary_artifacts(fixture, gcc)?;
        verify_gcc_appending_reports(fixture, gcc)?;
    }
    if clang.is_file() {
        verify_clang_auxiliary_artifacts(fixture, clang)?;
        verify_time_trace_replay(fixture, clang)?;
    }
    assert_eq!(fs::read(cwd.join("unrelated"))?, b"untouched");
    assert_eq!(
        fs::read(cwd.join("aux.c"))?,
        b"int value(int x) { return x * 2; }\n"
    );
    Ok(())
}

fn verify_gcc_auxiliary_artifacts(fixture: &DirectCompilerFixture<'_>, gcc: &Path) -> Result<()> {
    let cwd = fixture.cwd;
    fs::create_dir(cwd.join("gcc-dumps"))?;
    let args = [
        "-c",
        "-fstack-usage",
        "-fsave-optimization-record",
        "-fdump-tree-optimized",
        "-aux-info",
        "gcc-dumps/aux.txt",
        "--coverage",
        "aux.c",
        "-o",
        "gcc-dumps/aux.o",
    ];
    let result = fixture.run(gcc, &args, None)?;
    let (key, source) = action_report(&result)?;
    assert_eq!(source, "worker");
    let directory = cwd.join("gcc-dumps");
    let files = fs::read_dir(&directory)?
        .map(|entry| -> Result<_> {
            let entry = entry?;
            Ok((entry.file_name(), fs::read(entry.path())?))
        })
        .collect::<Result<std::collections::BTreeMap<_, _>>>()?;
    for name in [
        "aux.o",
        "aux.su",
        "aux.gcno",
        "aux.txt",
        "aux.c.opt-record.json.gz",
    ] {
        assert!(
            files.contains_key(std::ffi::OsStr::new(name)),
            "missing {name}: {:?}",
            files.keys()
        );
    }
    assert!(
        files
            .keys()
            .any(|name| name.to_string_lossy().ends_with(".optimized"))
    );
    for name in files.keys() {
        fs::remove_file(directory.join(name))?;
    }
    fs::write(directory.join("unrelated"), b"preserve")?;
    assert_eq!(
        action_report(&fixture.run(gcc, &args, None)?)?,
        (key, "hit".into())
    );
    for (name, bytes) in files {
        assert_eq!(fs::read(directory.join(name))?, bytes);
    }
    assert_eq!(fs::read(directory.join("unrelated"))?, b"preserve");
    Ok(())
}

fn verify_gcc_appending_reports(fixture: &DirectCompilerFixture<'_>, gcc: &Path) -> Result<()> {
    let cwd = fixture.cwd;
    let report = cwd.join("remarks.txt");
    let dump = cwd.join("combined.txt");
    let graph = cwd.join("combined.txt.dot");
    let prior = b"previous compilation\n";
    for path in [&report, &dump, &graph] {
        fs::write(path, prior)?;
    }
    let args = [
        "-c",
        "-O3",
        "-fopt-info-all=remarks.txt",
        "-fdump-tree-all-graph=combined.txt",
        "aux.c",
        "-o",
        "report.o",
    ];
    let (key, source) = action_report(&fixture.run(gcc, &args, None)?)?;
    assert_eq!(source, "worker");
    let remark_delta = fs::read(&report)?
        .strip_prefix(prior)
        .context("compiler replaced existing remarks")?
        .to_vec();
    let dump_delta = fs::read(&dump)?
        .strip_prefix(prior)
        .context("compiler replaced existing dump")?
        .to_vec();
    assert_ne!(remark_delta, b"");
    assert_ne!(dump_delta, b"");
    let graph_bytes = fs::read(&graph)?;
    assert!(!graph_bytes.starts_with(prior));
    fs::remove_file(cwd.join("report.o"))?;
    assert_eq!(
        action_report(&fixture.run(gcc, &args, None)?)?,
        (key, "hit".into())
    );
    assert_eq!(
        fs::read(&report)?,
        [prior.as_slice(), &remark_delta, &remark_delta].concat()
    );
    assert_eq!(
        fs::read(&dump)?,
        [prior.as_slice(), &dump_delta, &dump_delta].concat()
    );
    assert_eq!(fs::read(&graph)?, graph_bytes);
    Ok(())
}

fn verify_clang_auxiliary_artifacts(
    fixture: &DirectCompilerFixture<'_>,
    clang: &Path,
) -> Result<()> {
    let cwd = fixture.cwd;
    let args = [
        "-c",
        "-fstack-usage",
        "-fsave-optimization-record",
        "-MJ",
        "discarded.json",
        "-MJ",
        "fragment.json",
        "--coverage",
        "aux.c",
        "-o",
        "clang.o",
    ];
    let (key, source) = action_report(&fixture.run(clang, &args, None)?)?;
    assert_eq!(source, "worker");
    let names = [
        "clang.o",
        "clang.su",
        "clang.gcno",
        "clang.opt.yaml",
        "fragment.json",
    ];
    let original = names
        .iter()
        .map(|name| fs::read(cwd.join(name)))
        .collect::<std::io::Result<Vec<_>>>()?;
    assert!(!cwd.join("discarded.json").exists());
    for name in names {
        fs::remove_file(cwd.join(name))?;
    }
    assert_eq!(
        action_report(&fixture.run(clang, &args, None)?)?,
        (key, "hit".into())
    );
    for (name, bytes) in names.into_iter().zip(original) {
        assert_eq!(fs::read(cwd.join(name))?, bytes);
    }
    fs::write(cwd.join("empty.c"), b"")?;
    fixture.run(
        clang,
        &["-c", "-fstack-usage", "empty.c", "-o", "empty.o"],
        None,
    )?;
    assert!(!cwd.join("empty.su").exists());
    Ok(())
}

fn verify_time_trace_replay(fixture: &DirectCompilerFixture<'_>, clang: &Path) -> Result<()> {
    let cwd = fixture.cwd;
    fs::create_dir(cwd.join("traces"))?;
    let args = ["-c", "-ftime-trace=traces", "aux.c", "-o", "timed.o"];
    let (key, source) = action_report(&fixture.run(clang, &args, None)?)?;
    assert_eq!(source, "worker");
    let trace = cwd.join("traces/timed.json");
    let first = fs::read(&trace)?;
    assert!(serde_json::from_slice::<serde_json::Value>(&first)?["traceEvents"].is_array());
    let object = fs::read(cwd.join("timed.o"))?;
    fs::remove_file(&trace)?;
    fs::remove_file(cwd.join("timed.o"))?;
    fixture.verify_action(&fixture.run(clang, &args, None)?, (&key, "hit"))?;
    assert_eq!(fs::read(&trace)?, first);
    assert_eq!(fs::read(cwd.join("timed.o"))?, object);
    let refreshed = fixture.run_configured(clang, &args, None, |command| {
        command.env("SCCACHE_RECACHE", "1");
    })?;
    fixture.verify_action(&refreshed, (&key, "worker"))?;
    assert!(
        serde_json::from_slice::<serde_json::Value>(&fs::read(&trace)?)?["traceEvents"].is_array()
    );
    Ok(())
}

/// GCC's timestamp builtin and procedural-macro metadata reads must see
/// the same immutable-input metadata during discovery and remote execution.
fn native_compiler_metadata_normalization_contract(
    fixture: &DirectCompilerFixture<'_>,
) -> Result<()> {
    let cwd = fixture.cwd;
    let source = cwd.join("stamp.c");
    let header = cwd.join("stamp.h");
    fs::write(
        &source,
        b"#include \"stamp.h\"\nconst char *stamp=__TIMESTAMP__;\n",
    )?;
    fs::write(&header, b"const char *header_stamp=__TIMESTAMP__;\n")?;
    for path in [&source, &header] {
        set_fixture_metadata(path, 1_234_567_890, 0o600)?;
    }
    let cc = Path::new("/usr/bin/gcc");
    let args = ["-MMD", "-MF", "stamp.d", "-c", "stamp.c", "-o", "stamp.o"];
    let first = fixture.run(cc, &args, None)?;
    let key = action_report(&first)?.0;
    let bytes = fs::read(cwd.join("stamp.o"))?;
    let depfile = fs::read(cwd.join("stamp.d"))?;
    let stamp = Command::new("/usr/bin/date")
        .env("LC_ALL", "C")
        .env("TZ", "UTC")
        .args([
            "-d",
            &format!(
                "@{}",
                sccache::build_runtime::TreeTimestamp::COMPILER.seconds
            ),
            "+%a %b %e %T %Y",
        ])
        .output()?;
    assert!(stamp.status.success());
    let stamp = String::from_utf8(stamp.stdout)?;
    assert!(
        bytes
            .windows(stamp.trim().len())
            .any(|window| window == stamp.trim().as_bytes())
    );
    for path in [&source, &header] {
        set_fixture_metadata(path, 456, 0o644)?;
    }
    fs::remove_file(cwd.join("stamp.o"))?;
    fs::remove_file(cwd.join("stamp.d"))?;
    let hit = fixture.run(cc, &args, None)?;
    fixture.verify_action(&hit, (&key, "hit"))?;
    assert_eq!(fs::read(cwd.join("stamp.o"))?, bytes);
    assert_eq!(fs::read(cwd.join("stamp.d"))?, depfile);

    verify_rust_metadata_normalization(fixture)?;
    Ok(())
}

/// Clang uses macro spelling information to suppress diagnostics in
/// expanded macros. A flattened token stream cannot reproduce it.
fn native_clang_source_provenance_contract(fixture: &DirectCompilerFixture<'_>) -> Result<()> {
    use std::{
        os::unix::fs::PermissionsExt as _,
        time::{Duration, UNIX_EPOCH},
    };
    let cc = Path::new("/usr/bin/clang");
    let cwd = fixture.cwd;
    // imacros contributes definitions but must not emit its declarations;
    // source replay must retain both effects.
    fs::write(
        cwd.join("macros.h"),
        b"#define DISABLED 0\nint ignored_declaration;\n",
    )?;
    fs::write(cwd.join("forced.h"), b"#define FORCED 42\n")?;
    let source = cwd.join("source.c");
    let macro_source = b"#include <stdlib.h>\n#define USE(x) { if (x) { abort(); } }\nvoid probe(void) { USE(DISABLED); }\nint values(void) { return COMMAND + FORCED; }\n";
    fs::write(&source, macro_source)?;
    let args = [
        "-Wunreachable-code",
        "-DCOMMAND=7",
        "-imacros",
        "macros.h",
        "-include",
        "forced.h",
        "-Wp,-MMD,source.d",
        "-c",
        "source.c",
        "-o",
        "source.o",
    ];
    let first = fixture.run(cc, &args, None)?;
    assert!(!String::from_utf8_lossy(&first.stderr).contains("warning:"));
    let (key, origin) = action_report(&first)?;
    assert_eq!(origin, "worker");
    let object = fs::read(cwd.join("source.o"))?;
    let deps = fs::read_to_string(cwd.join("source.d"))?;
    assert!(deps.contains("source.c") && deps.contains("macros.h") && deps.contains("forced.h"));
    fs::remove_file(cwd.join("source.o"))?;
    fs::remove_file(cwd.join("source.d"))?;
    fs::File::open(&source)?
        .set_times(fs::FileTimes::new().set_modified(UNIX_EPOCH + Duration::from_secs(123)))?;
    fs::set_permissions(&source, fs::Permissions::from_mode(0o600))?;
    let hit = fixture.run(cc, &args, None)?;
    assert_eq!(action_report(&hit)?, (key.clone(), "hit".into()));
    assert_eq!(fs::read(cwd.join("source.o"))?, object);
    assert_eq!(fs::read_to_string(cwd.join("source.d"))?, deps);

    // Equal expanded code need not have equal diagnostic semantics.
    fs::write(&source, b"#include <stdlib.h>\n#define USE(x) { if (x) { abort(); } }\nvoid probe(void) { { if (0) { abort(); } } }\nint values(void) { return COMMAND + FORCED; }\n")?;
    let spelled = fixture.run(cc, &args, None)?;
    assert_ne!(action_report(&spelled)?.0, key);
    assert!(
        String::from_utf8_lossy(&spelled.stderr).contains("warning:"),
        "{}",
        String::from_utf8_lossy(&spelled.stderr)
    );

    // Clang's epoch controls all three time builtins. Physical source
    // timestamps and equivalent epoch spellings must share the result.
    fs::write(
        &source,
        b"const char *stamp = __TIMESTAMP__, *date = __DATE__, *time = __TIME__;\n",
    )?;
    let time_args = ["-c", "source.c", "-o", "time.o"];
    let clock = fixture.run_configured(cc, &time_args, None, |command| {
        command.env_remove("SOURCE_DATE_EPOCH");
    })?;
    let (clock_key, _) = action_report(&clock)?;
    let bytes = fs::read(cwd.join("time.o"))?;
    fs::File::open(&source)?.set_times(
        fs::FileTimes::new().set_modified(UNIX_EPOCH + Duration::from_secs(1_234_567_890)),
    )?;
    let epoch = fixture.run_configured(cc, &time_args, None, |command| {
        command.env("SOURCE_DATE_EPOCH", "000");
    })?;
    assert_eq!(action_report(&epoch)?, (clock_key, "hit".into()));
    assert_eq!(fs::read(cwd.join("time.o"))?, bytes);
    Ok(())
}

/// Relative source paths outside cwd must reuse the same semantic result
/// across independent checkouts, even when their absolute depths differ.
fn native_gcc_relative_source_replay_identity(fixture: &DirectCompilerFixture<'_>) -> Result<()> {
    let cc = Path::new("/usr/bin/gcc");
    // The parent repository is unrelated to these independent compilation
    // roots. Reproduce this even when the test executable runs outside Git.
    fs::create_dir(fixture.cwd.join(".git"))?;
    let roots = [fixture.cwd.join("first"), fixture.cwd.join("second/deep")];
    for root in &roots {
        for directory in ["pkg/build", "pkg/src", "include"] {
            fs::create_dir_all(root.join(directory))?;
        }
        fs::write(root.join("include/value.h"), "#define VALUE 194781\n")?;
        fs::write(
            root.join("pkg/src/probe.c"),
            "#include \"../../include/value.h\"\nint probe(void) { return VALUE; }\n",
        )?;
    }
    let args = [
        "-O2",
        "-g",
        "-MMD",
        "-MF",
        "probe.d",
        "-c",
        "../src/probe.c",
        "-o",
        "probe.o",
    ];
    let run = |root: &Path, refresh: bool| {
        fixture.run_configured(cc, &args, None, |command| {
            command.current_dir(root.join("pkg/build"));
            if refresh {
                command.env("SCCACHE_RECACHE", "1");
            }
        })
    };
    let (key, origin) = action_report(&run(&roots[0], false)?)?;
    assert_eq!(origin, "worker");
    let object = fs::read(roots[0].join("pkg/build/probe.o"))?;
    let (other, origin) = action_report(&run(&roots[1], false)?)?;
    assert_eq!((other, origin), (key.clone(), "hit".into()));
    assert_eq!(fs::read(roots[1].join("pkg/build/probe.o"))?, object);
    let deps = fs::read_to_string(roots[1].join("pkg/build/probe.d"))?;
    assert!(deps.contains("../src/probe.c"));
    assert!(!deps.contains(roots[0].to_str().context("fixture path")?));

    // Independently execute the second checkout as well, so cache reuse
    // is not merely concealing a different output.
    let (refreshed, origin) = action_report(&run(&roots[1], true)?)?;
    assert_eq!((refreshed, origin), (key.clone(), "worker".into()));
    assert_eq!(fs::read(roots[1].join("pkg/build/probe.o"))?, object);

    fs::write(roots[1].join("include/value.h"), "#define VALUE 194782\n")?;
    let (changed, origin) = action_report(&run(&roots[1], false)?)?;
    assert_ne!(changed, key);
    assert_eq!(origin, "worker");
    assert_ne!(fs::read(roots[1].join("pkg/build/probe.o"))?, object);
    Ok(())
}

/// Source projection already realizes the generated Cargo filename policy.
/// Additional unused source roots must not fragment the actual worker argv.
fn native_generated_prefix_map_identity(fixture: &DirectCompilerFixture<'_>) -> Result<()> {
    let target = fixture.cwd.join("target");
    let out = target.join("debug/build/probe-0123456789abcdef/out");
    let registry = fixture.cwd.join("unused-registry");
    fs::create_dir_all(&out)?;
    fs::create_dir_all(&registry)?;
    let source = out.join("probe.cc");
    fs::write(
        &source,
        "const char *file() { return __FILE__; }\nconst char *builtin() { return __builtin_FILE(); }\n",
    )?;
    for compiler in ["/usr/bin/g++", "/usr/bin/clang++"] {
        let cc = Path::new(compiler);
        let object = out.join("probe.o");
        let args = [
            "-g",
            "-O2",
            "-c",
            source.to_str().context("source")?,
            "-o",
            object.to_str().context("object")?,
        ];
        let run = |extra_root: bool, refresh: bool| {
            fixture.run_configured(cc, &args, None, |command| {
                command
                    .current_dir(&out)
                    .env("OUT_DIR", &out)
                    .env("SCCACHE_CANONICAL_TARGET_ROOT", &target)
                    .env("SCCACHE_EXPERIMENTAL_CANONICAL_RUST", "1")
                    .env_remove("CARGO_HOME")
                    .env_remove("CARGO_MANIFEST_DIR")
                    .env_remove("EPHEMERAL_CARGO_REGISTRY_SRC");
                if extra_root {
                    command.env("EPHEMERAL_CARGO_REGISTRY_SRC", &registry);
                }
                if refresh {
                    command.env("SCCACHE_RECACHE", "1");
                }
            })
        };
        let (key, origin) = action_report(&run(false, false)?)?;
        assert_eq!(origin, "worker");
        let bytes = fs::read(&object)?;
        fs::remove_file(&object)?;
        fixture.verify_action(&run(true, false)?, (&key, "hit"))?;
        assert_eq!(fs::read(&object)?, bytes);
        fs::remove_file(&object)?;
        fixture.verify_action(&run(true, true)?, (&key, "worker"))?;
        assert_eq!(fs::read(&object)?, bytes);
    }
    Ok(())
}

/// Build-system selectors do not alter the actual compiler-selected tools.
/// Qualify both cache reuse and an independently executed result.
fn native_c_driver_ignores_build_tool_selectors(fixture: &DirectCompilerFixture<'_>) -> Result<()> {
    fs::write(
        fixture.cwd.join("tool-env.c"),
        "int main(void) { return 0; }\n",
    )?;
    for compiler in ["/usr/bin/gcc", "/usr/bin/clang"] {
        let cc = Path::new(compiler);
        for (flags, output) in [(&["-c"][..], "tool-env.o"), (&[][..], "tool-env")] {
            let run = |poisoned: bool, refresh: bool| {
                let mut args = vec!["tool-env.c", "-o", output];
                args.extend_from_slice(flags);
                fixture.run_configured(cc, &args, None, |command| {
                    for name in ["AS", "LD", "AR", "NM", "RANLIB"] {
                        if poisoned {
                            command.env(name, format!("/nonexistent/{name}"));
                        } else {
                            command.env_remove(name);
                        }
                    }
                    if refresh {
                        command.env("SCCACHE_RECACHE", "1");
                    }
                })
            };
            let first = action_report(&run(false, false)?)?;
            assert_eq!(first.1, "worker");
            let bytes = fs::read(fixture.cwd.join(output))?;
            assert_eq!(
                action_report(&run(true, false)?)?,
                (first.0.clone(), "hit".into())
            );
            assert_eq!(fs::read(fixture.cwd.join(output))?, bytes);
            assert_eq!(
                action_report(&run(true, true)?)?,
                (first.0, "worker".into())
            );
            assert_eq!(fs::read(fixture.cwd.join(output))?, bytes);
        }
    }
    Ok(())
}

/// Target defaults are compiler configuration, not host assumptions. Use
/// an explicit triple and compare a redundant width with a meaningful ISA
/// feature, including the actual preprocessed value and recorded command.
fn native_clang_effective_source_targets(fixture: &DirectCompilerFixture<'_>) -> Result<()> {
    let cc = Path::new("/usr/bin/clang");
    fs::write(
        fixture.cwd.join("effective-target.c"),
        "#ifdef __AVX2__\n#define ISA 100\n#else\n#define ISA 0\n#endif\nint target_selection(void) { return sizeof(void*) + ISA; }\n",
    )?;
    for recording in [false, true] {
        let run = |target: &[&str], refresh| {
            let mut args = vec![
                "--target=x86_64-unknown-linux-gnu",
                "-march=x86-64",
                "-c",
                "effective-target.c",
                "-o",
                "effective-target.o",
            ];
            if recording {
                args.extend(["-g", "-frecord-command-line", "-grecord-command-line"]);
            }
            args.extend_from_slice(target);
            fixture.run_configured(cc, &args, None, |command| {
                if refresh {
                    command.env("SCCACHE_RECACHE", "1");
                }
            })
        };
        let first = action_report(&run(&["-mno-avx2"], false)?)?;
        assert_eq!(first.1, "worker");
        let original = fs::read(fixture.cwd.join("effective-target.o"))?;
        let equivalent = ["-m64", "-mno-avx2"];
        assert_eq!(
            action_report(&run(&equivalent, false)?)?,
            (first.0.clone(), "hit".into())
        );
        assert_eq!(fs::read(fixture.cwd.join("effective-target.o"))?, original);
        assert_eq!(
            action_report(&run(&equivalent, true)?)?,
            (first.0.clone(), "worker".into())
        );
        assert_eq!(fs::read(fixture.cwd.join("effective-target.o"))?, original);
        let changed = action_report(&run(&["-mavx2"], false)?)?;
        assert_ne!(changed.0, first.0);
        assert_eq!(changed.1, "worker");
        assert_ne!(fs::read(fixture.cwd.join("effective-target.o"))?, original);
    }
    Ok(())
}

fn native_implicit_macro_value_equivalence(fixture: &DirectCompilerFixture<'_>) -> Result<()> {
    for compiler in ["/usr/bin/gcc", "/usr/bin/clang"] {
        let cc = Path::new(compiler);
        for flags in [
            &[][..],
            &["-frecord-gcc-switches"],
            &["-v", "-frecord-gcc-switches"],
        ] {
            check_implicit_macro_value_equivalence(fixture, cc, flags)?;
        }
        // A genuine multi-stage driver invocation follows a different native
        // planner. Its equivalent macro spelling must also share a result.
        let run = |definition: &str| {
            fixture.run(
                cc,
                &[
                    "-v", definition, "-DFN(x)", "-Dcafé", "-S", "macro.c", "-o", "macro.s",
                ],
                None,
            )
        };
        let (key, origin) = action_report(&run("-DFEATURE")?)?;
        assert_eq!(origin, "worker");
        assert_eq!(action_report(&run("-DFEATURE=1")?)?, (key, "hit".into()));
    }
    Ok(())
}

fn check_implicit_macro_value_equivalence(
    fixture: &DirectCompilerFixture<'_>,
    cc: &Path,
    flags: &[&str],
) -> Result<()> {
    use object::{Object as _, ObjectSection as _};
    fs::write(
        fixture.cwd.join("macro.c"),
        "#ifndef FEATURE\n#error missing FEATURE\n#endif\nint probe(void) { return FEATURE + FN(0) + café; }\n",
    )?;
    let run = |definition: &str, aliases: bool, output: &str, refresh: bool| {
        let mut args = vec![
            "-O2", "-g3", "-Wall", "-Werror", definition, "-c", "macro.c", "-o", output,
        ];
        if aliases {
            args.extend(["-D", "FN(x)=1", "-D", "café=1", "-U", "UNUSED"]);
        } else {
            args.extend(["-DFN(x)", "-Dcafé", "-UUNUSED"]);
        }
        args.extend_from_slice(flags);
        fixture.run_configured(cc, &args, None, |command| {
            if refresh {
                command.env("SCCACHE_RECACHE", "1");
            }
        })
    };
    let first = run("-DFEATURE", false, "macro.o", false)?;
    let (key, origin) = action_report(&first)?;
    assert_eq!(origin, "worker");
    if flags.contains(&"-v") {
        assert!(String::from_utf8_lossy(&first.stderr).contains("FEATURE=1"));
    }
    let object = fs::read(fixture.cwd.join("macro.o"))?;
    if flags.contains(&"-frecord-gcc-switches") && cc.ends_with("clang") {
        let file = object::File::parse(object.as_slice())?;
        let section = file
            .section_by_name(".GCC.command.line")
            .context("missing recorded command line")?;
        let command = std::str::from_utf8(section.data()?)?;
        assert!(
            command.contains("FEATURE=1") && command.contains("/out/object.o"),
            "{command}"
        );
    }
    assert_eq!(
        action_report(&run("-DFEATURE=1", true, "different.o", false)?)?,
        (key.clone(), "hit".into())
    );
    assert_eq!(fs::read(fixture.cwd.join("different.o"))?, object);
    assert_eq!(
        action_report(&run("-DFEATURE", false, "macro.o", true)?)?,
        (key.clone(), "worker".into())
    );
    assert_eq!(fs::read(fixture.cwd.join("macro.o"))?, object);
    assert_eq!(
        action_report(&run("-DFEATURE=1", true, "different.o", true)?)?,
        (key.clone(), "worker".into())
    );
    assert_eq!(fs::read(fixture.cwd.join("different.o"))?, object);
    let (changed, origin) = action_report(&run("-DFEATURE=2", false, "macro.o", false)?)?;
    assert_ne!(changed, key);
    assert_eq!(origin, "worker");
    assert_ne!(fs::read(fixture.cwd.join("macro.o"))?, object);
    if !flags.is_empty() {
        return Ok(());
    }
    let failure = fixture.run_raw(
        cc,
        &[
            "-Werror",
            "-DFEATURE=0",
            "-DFEATURE=1",
            "-DFN(x)",
            "-Dcafé",
            "-c",
            "macro.c",
            "-o",
            "macro.o",
        ],
        None,
        |_| {},
    )?;
    assert!(!failure.status.success());
    assert!(String::from_utf8_lossy(&failure.stderr).contains("redefined"));
    Ok(())
}

/// GCC must see the real source, including diagnostic-significant comments.
fn native_gcc_fallthrough_source_contract(fixture: &DirectCompilerFixture<'_>) -> Result<()> {
    let cc = Path::new("/usr/bin/gcc");
    let cwd = fixture.cwd;
    let source = cwd.join("comment.c");
    let annotated = "int f(int x, int *out) {\n    switch (x) {\n    case 1:\n        *out = x;\n        /* FALLTHROUGH */\n    case 2:\n        return *out;\n    default:\n        return 0;\n    }\n}\n";
    fs::write(&source, annotated)?;
    let args = [
        "-Wall",
        "-Wextra",
        "-Werror",
        "-Wimplicit-fallthrough=3",
        "-O2",
        "-c",
        "comment.c",
        "-o",
        "comment.o",
    ];
    let first = fixture.run(cc, &args, None)?;
    let (key, origin) = action_report(&first)?;
    assert_eq!(origin, "worker");
    let object = fs::read(cwd.join("comment.o"))?;
    fs::remove_file(cwd.join("comment.o"))?;
    let hit = fixture.run(cc, &args, None)?;
    assert_eq!(action_report(&hit)?, (key, "hit".into()));
    assert_eq!(fs::read(cwd.join("comment.o"))?, object);

    fs::write(
        &source,
        annotated.replace("/* FALLTHROUGH */", "/* ordinary comment */"),
    )?;
    fs::remove_file(cwd.join("comment.o"))?;
    let rejected = fixture.run_raw(cc, &args, None, |_| {})?;
    let diagnostics = String::from_utf8_lossy(&rejected.stderr);
    assert!(!rejected.status.success(), "{diagnostics}");
    assert!(
        diagnostics.contains("implicit-fallthrough"),
        "{diagnostics}"
    );
    assert!(diagnostics.contains("comment.c:4:"), "{diagnostics}");
    assert!(diagnostics.contains("*out = x;"), "{diagnostics}");
    assert!(!diagnostics.contains("<command-line>"), "{diagnostics}");
    assert!(!cwd.join("comment.o").exists());
    Ok(())
}

fn native_clang_compound_linker_arguments_contract(
    fixture: &DirectCompilerFixture<'_>,
) -> Result<()> {
    let cc = Path::new("/usr/bin/clang");
    let cwd = fixture.cwd;
    fs::write(cwd.join("header.h"), b"#define VALUE 42\n")?;
    fs::write(
        cwd.join("main.c"),
        b"#include \"header.h\"\nint helper(void); int main(void) { return helper() != VALUE; }\n",
    )?;
    fs::write(cwd.join("helper.c"), b"int helper(void) { return 42; }\n")?;
    fixture.run(cc, &["-c", "helper.c", "-o", "helper.o"], None)?;
    let args = [
        "-Werror",
        "-Wl,--fatal-warnings",
        "-Xlinker",
        "--gc-sections",
        "-L",
        ".",
        "-lm",
        "main.c",
        "helper.o",
        "-o",
        "program",
    ];
    let first = fixture.run(cc, &args, None)?;
    let (key, origin) = action_report(&first)?;
    assert_eq!(origin, "worker");
    let executable = fs::read(cwd.join("program"))?;
    assert!(Command::new(cwd.join("program")).status()?.success());
    fs::remove_file(cwd.join("program"))?;
    let hit = fixture.run(cc, &args, None)?;
    assert_eq!(action_report(&hit)?, (key, "hit".into()));
    assert_eq!(fs::read(cwd.join("program"))?, executable);
    Ok(())
}

/// Kbuild host utilities compile and link a C source with GCC's
/// forwarded dependency switches; assembler probes intentionally emit
/// no object. Both contracts must run remotely, not via a local fallback.
fn native_gcc_dependency_output_contract(fixture: &DirectCompilerFixture<'_>) -> Result<()> {
    let cwd = fixture.cwd;
    let cc = Path::new("/usr/bin/gcc");
    fs::write(cwd.join("issue553.h"), b"#define VALUE 42\n")?;
    fs::write(cwd.join("header.c"),
            b"#include <stdio.h>\n#include \"issue553.h\"\nint main(void) { return puts(\"test\") < 0 || VALUE != 42; }\n")?;
    for &(args, output, depfile) in GCC_DEPENDENCY_CASES {
        let first = fixture.run(cc, args, None)?;
        let (key, _) = action_report(&first)?;
        let bytes = fs::read(cwd.join(output))?;
        assert_ne!(bytes, [] as [u8; 0]);
        let dependencies = if let Some(depfile) = depfile {
            let deps = fs::read_to_string(cwd.join(depfile))?;
            assert!(
                deps.contains("header.c") && deps.contains("issue553.h"),
                "{deps}"
            );
            assert!(!deps.contains("stdio.h"), "{deps}");
            fs::remove_file(cwd.join(depfile))?;
            Some(deps)
        } else {
            None
        };
        fs::remove_file(cwd.join(output))?;
        let hit = fixture.run(cc, args, None)?;
        assert_eq!(action_report(&hit)?, (key, "hit".into()));
        assert_eq!(fs::read(cwd.join(output))?, bytes);
        if let Some((depfile, expected)) = depfile.zip(dependencies) {
            assert_eq!(fs::read_to_string(cwd.join(depfile))?, expected);
        }
        if !Path::new(output)
            .extension()
            .is_some_and(|ext| ext.eq_ignore_ascii_case("o"))
        {
            assert!(Command::new(cwd.join(output)).status()?.success());
        }
    }
    assert!(!cwd.join("implicit.d").exists());

    verify_gcc_stdin_driver(fixture, cc)?;
    Ok(())
}

/// A stream must be an immutable worker input, and canonical object delivery
/// must not change its result identity.
fn native_c_stream_contract(fixture: &DirectCompilerFixture<'_>) -> Result<()> {
    let cwd = fixture.cwd;
    fs::write(cwd.join("stream.h"), b"#define VALUE 73\n")?;
    let source = b"#include \"stream.h\"\nint streamed(void) { return VALUE; }\n";
    for compiler in [Path::new("/usr/bin/gcc"), Path::new("/usr/bin/clang")] {
        if compiler != Path::new("/usr/bin/gcc") && !compiler.is_file() {
            continue;
        }
        let run = |destination: &str, bytes: &[u8]| {
            fixture.run(
                compiler,
                &["-x", "c", "-I", ".", "-", "-c", "-o", destination],
                Some(bytes),
            )
        };
        let first = run("stream.o", source)?;
        let (key, origin) = action_report(&first)?;
        assert_eq!(origin, "worker");
        let expected = fs::read(cwd.join("stream.o"))?;
        assert_ne!(expected, [] as [u8; 0]);
        let stream = run("/dev/stdout", source)?;
        assert_eq!(action_report(&stream)?, (key.clone(), "hit".into()));
        assert_eq!(stream.stdout, expected);
        let discard = run("/dev/null", source)?;
        assert_eq!(action_report(&discard)?, (key.clone(), "hit".into()));
        assert_eq!(discard.stdout, [] as [u8; 0]);
        let changed = run("stream.o", b"int streamed(void) { return 74; }")?;
        let (changed_key, origin) = action_report(&changed)?;
        assert_eq!(origin, "worker");
        assert_ne!(changed_key, key);
        assert_ne!(fs::read(cwd.join("stream.o"))?, expected);
        fs::write(cwd.join("stream.h"), b"#define VALUE 75\n")?;
        let changed_header = run("stream.o", source)?;
        let (header_key, origin) = action_report(&changed_header)?;
        assert_eq!(origin, "worker");
        assert_ne!(header_key, key);
        assert_ne!(fs::read(cwd.join("stream.o"))?, expected);
        fs::write(cwd.join("stream.h"), b"#define VALUE 73\n")?;
    }
    Ok(())
}

fn preprocessing_query_contract(fixture: &DirectCompilerFixture<'_>) -> Result<()> {
    use std::io::Write as _;
    let cwd = fixture.cwd;
    fs::write(cwd.join("query-header.h"), b"#define VALUE 23\n")?;
    let depfile = cwd.join("query.d");
    let before = fixture.service.stats()?;
    for compiler in [Path::new("/usr/bin/gcc"), Path::new("/usr/bin/clang")] {
        for args in [
            &["-V"][..],
            &["-qversion"],
            &["-version"],
            &["--version"],
            &["-v"],
            &["-qversion", "-m32"],
            &["-m64", "-version"],
        ] {
            let expected = Command::new(compiler)
                .env("LC_ALL", "C")
                .args(args)
                .current_dir(cwd)
                .output()?;
            let actual = fixture.run_raw(compiler, args, None, |command| {
                // Compare the actual compiler streams, not opt-in sccache telemetry.
                command.env("LC_ALL", "C").env_remove("SCCACHE_LOG");
            })?;
            assert_eq!(actual.status, expected.status, "{compiler:?} {args:?}");
            assert_eq!(actual.stdout, expected.stdout, "{compiler:?} {args:?}");
            assert_eq!(actual.stderr, expected.stderr, "{compiler:?} {args:?}");
        }
        for args in [
            &["-Wpacked", "-Wpedantic", "-E", "-x", "c", "-"][..],
            &["-Wp,-MMD,query.d", "-E", "-x", "c", "-"],
            &["-Wp,-MD,query.d", "-E", "-x", "c", "-"],
            &["-Wp,-MT,query.o", "-E", "-x", "c", "-"],
            &["-Wp,-MMD,missing/query.d", "-E", "-x", "c", "-"],
            &["-Wp,-MMD,query.d", "-M", "-x", "c", "-"],
            &["-Wp,-MD,query.d", "-MM", "-x", "c", "-"],
            &["-MD", "-MF", "query.d", "-E", "-x", "c", "-"],
            &["-Wp,-MT,query.o", "-Wp,-MMD,query.d", "-E", "-x", "c", "-"],
            &[
                "-Wp,-MMD,query.d",
                "-Xpreprocessor",
                "-MT",
                "-Xpreprocessor",
                "query.o",
                "-E",
                "-x",
                "c",
                "-",
            ],
        ] {
            for source in [
                &b"#include \"query-header.h\"\n#warning query diagnostic\nVALUE\n"[..],
                &b"#include \"query-header.h\"\n#error query diagnostic\nVALUE\n"[..],
            ] {
                let mut reference = Command::new(compiler)
                    .env("LC_ALL", "C")
                    .args(args)
                    .current_dir(cwd)
                    .stdin(Stdio::piped())
                    .stdout(Stdio::piped())
                    .stderr(Stdio::piped())
                    .spawn()?;
                reference
                    .stdin
                    .take()
                    .context("missing stdin")?
                    .write_all(source)?;
                let expected = reference.wait_with_output()?;
                let expected_depfile = if depfile.try_exists()? {
                    let bytes = fs::read(&depfile)?;
                    fs::remove_file(&depfile)?;
                    Some(bytes)
                } else {
                    None
                };
                if expected.status.success() && args.iter().any(|arg| arg.contains("query.d")) {
                    assert!(expected_depfile.is_some(), "{compiler:?} {args:?}");
                }
                let actual = fixture.run_raw(compiler, args, Some(source), |command| {
                    // Compare the actual compiler streams, not opt-in sccache telemetry.
                    command.env("LC_ALL", "C").env_remove("SCCACHE_LOG");
                })?;
                assert_eq!(actual.status, expected.status, "{compiler:?} {args:?}");
                assert_eq!(actual.stdout, expected.stdout, "{compiler:?} {args:?}");
                assert_eq!(actual.stderr, expected.stderr, "{compiler:?} {args:?}");
                let actual_depfile = if depfile.try_exists()? {
                    let bytes = fs::read(&depfile)?;
                    fs::remove_file(&depfile)?;
                    Some(bytes)
                } else {
                    None
                };
                assert_eq!(actual_depfile, expected_depfile, "{compiler:?} {args:?}");
            }
        }
    }
    let after = fixture.service.stats()?;
    assert_eq!(after.dist_errors, before.dist_errors);
    assert_eq!(after.cache_errors.all(), before.cache_errors.all());
    assert_eq!(after.dist_compiles, before.dist_compiles);
    assert_eq!(after.cache_hits.all(), before.cache_hits.all());
    Ok(())
}

/// GCC's SDK specs select libraries through the caller environment, not
/// through explicit Rust -L arguments. The selected archive must remain a
/// link input regardless of bootstrap permission.
fn native_rust_sdk_driver_search_environment(fixture: &DirectCompilerFixture<'_>) -> Result<()> {
    let cwd = fixture.cwd;
    let gcc = Path::new("/usr/bin/gcc");
    fs::create_dir(cwd.join("first"))?;
    let defaults = Command::new("ld").arg("--verbose").output()?;
    ensure!(defaults.status.success(), "query BFD output format");
    let other_format = if String::from_utf8_lossy(&defaults.stdout).contains("elf64-x86-64") {
        "elf64-littleaarch64"
    } else {
        "elf64-x86-64"
    };
    fs::write(
        cwd.join("first/libstageprobe.so"),
        format!("OUTPUT_FORMAT({other_format})\nGROUP ( nonexistent-child.so )\n"),
    )?;
    fs::write(cwd.join("sdk.specs"),
        b"%rename link original_link\n*link:\n%(original_link) -Lfirst -L%:getenv(STAGING_DIR /usr/lib)\n")?;
    fs::write(cwd.join("main.rs"),
        b"unsafe extern \"C\" { fn sdk_value() -> i32; }\nfn main() { println!(\"{}\", unsafe { sdk_value() }); }\n")?;
    for (stage, value) in [("sdk-a", 23), ("sdk-b", 71)] {
        let lib = cwd.join(stage).join("usr/lib");
        fs::create_dir_all(&lib)?;
        fs::write(
            cwd.join("value.c"),
            format!("int sdk_value(void) {{ return {value}; }}\n"),
        )?;
        fixture.run(gcc, &["-c", "value.c", "-o", "value.o"], None)?;
        let archive = Command::new("ar")
            .current_dir(cwd)
            .arg("crs")
            .arg(lib.join("libstageprobe.a"))
            .arg("value.o")
            .output()?;
        ensure!(archive.status.success(), "create SDK archive");
    }
    for bootstrap in ["-1", "1"] {
        let args = [
            "--crate-name",
            "sdk_probe",
            "--edition=2021",
            "--emit=link",
            "-Clinker=/usr/bin/gcc",
            "-Clink-arg=-fuse-ld=bfd",
            "-Clink-arg=-specs=sdk.specs",
            "-Clink-arg=-lstageprobe",
            "main.rs",
            "-o",
            "sdk-probe",
        ];
        let binary = cwd.join("sdk-probe");
        for (stage, expected) in [("sdk-a", "23"), ("sdk-b", "71")] {
            let run = || {
                fixture.run_configured(&fixture.rustc, &args, None, |command| {
                    command
                        .env("RUSTC_BOOTSTRAP", bootstrap)
                        .env("STAGING_DIR", cwd.join(stage));
                })
            };
            run()?;
            let first = fs::read(&binary)?;
            let output = Command::new(&binary).output()?;
            ensure!(output.status.success(), "run SDK-linked Rust executable");
            assert_eq!(String::from_utf8(output.stdout)?.trim(), expected);
            let cold = fixture.service.stats()?;
            fs::remove_file(&binary)?;
            run()?;
            assert_eq!(fs::read(&binary)?, first);
            let warm = fixture.service.stats()?;
            assert!(warm.cache_hits.all() > cold.cache_hits.all());
            assert_eq!(warm.dist_compiles, cold.dist_compiles);
            assert_eq!(warm.dist_errors, 0);
            fs::remove_file(&binary)?;
        }
    }
    Ok(())
}

fn driver_and_stream_contract(fixture: &DirectCompilerFixture<'_>) -> Result<()> {
    let cwd = fixture.cwd;
    let service = fixture.service;
    let run =
        |compiler: &Path, args: &[&str], input: Option<&[u8]>| fixture.run(compiler, args, input);
    fs::write(
        cwd.join("main.c"),
        b"int value(void); int main(void) { return value() != 42; }\n",
    )?;
    fs::write(cwd.join("value.c"), b"int value(void) { return 42; }\n")?;
    let cc = Path::new("/usr/bin/gcc");
    let preprocess = run(cc, &["-I", ".", "-E", "main.c"], None)?;
    assert!(String::from_utf8(preprocess.stdout)?.contains("int main"));
    let verbose = run(cc, &["-v", "-c", "main.c", "-o", "verbose.o"], None)?;
    assert!(String::from_utf8(verbose.stderr)?.contains("COLLECT_GCC_OPTIONS"));
    let verbose_link = run(cc, &["-v", "main.c", "value.c", "-o", "verbose-link"], None)?;
    assert!(String::from_utf8(verbose_link.stderr)?.contains("LIBRARY_PATH"));
    assert!(Command::new(cwd.join("verbose-link")).status()?.success());
    verify_linker_information(fixture, cc)?;
    verify_linker_report_relocation(fixture, cc)?;
    verify_guarded_assembly(fixture, cc)?;
    verify_compound_driver(fixture, cc)?;
    verify_rust_stream_delivery(fixture)?;
    let stats = service.stats()?;
    assert_eq!(stats.dist_errors, 0);
    assert!(stats.cache_hits.all() >= 2, "{stats:?}");
    assert!(
        stats.dist_compiles.values().sum::<usize>() >= 10,
        "{stats:?}"
    );
    Ok(())
}

/// Diagnostic traces and maps describe the normalized link. Equivalent
/// invocations must reuse and deliver the complete cached report.
fn verify_linker_report_relocation(fixture: &DirectCompilerFixture<'_>, cc: &Path) -> Result<()> {
    fixture.run(cc, &["-c", "main.c", "-o", "report-main.o"], None)?;
    fixture.run(cc, &["-c", "value.c", "-o", "report-value.o"], None)?;
    let roots = [
        fixture.cwd.join("report-first"),
        fixture.cwd.join("report-second"),
    ];
    for root in &roots {
        fs::create_dir(root)?;
        for file in ["report-main.o", "report-value.o"] {
            fs::copy(fixture.cwd.join(file), root.join(file))?;
        }
    }
    for forwarded in [false, true] {
        verify_linker_path_spelling(fixture, cc, &roots, forwarded)?;
    }
    verify_linker_literal_runtime_path(fixture, cc, &roots)?;
    Ok(())
}

fn verify_linker_path_spelling(
    fixture: &DirectCompilerFixture<'_>,
    cc: &Path,
    roots: &[PathBuf; 2],
    forwarded: bool,
) -> Result<()> {
    // Use a real local archive selected through -L/-l, not just an unused
    // path argument. Forwarded map destinations exercise both token forms.
    for root in roots {
        assert!(
            Command::new("/usr/bin/ar")
                .current_dir(root)
                .args(["rcs", "libreport.a", "report-value.o"])
                .status()?
                .success()
        );
    }
    let link = |root: &Path, absolute: bool| {
        let path = |name: &str| {
            if absolute {
                root.join(name).display().to_string()
            } else {
                name.to_owned()
            }
        };
        let map = path("report.map");
        let mut args = if forwarded {
            vec![
                "-Xlinker".to_owned(),
                "-t".into(),
                "-Xlinker".into(),
                "-Map".into(),
                "-Xlinker".into(),
                map,
            ]
        } else {
            vec![format!("-Wl,-t,-Map,{map}")]
        };
        args.extend([
            path("report-main.o"),
            format!("-L{}", path(".")),
            "-lreport".into(),
            "-o".into(),
            path("program"),
        ]);
        let args = args.iter().map(String::as_str).collect::<Vec<_>>();
        fixture.run_configured(cc, &args, None, |command| {
            command.current_dir(root);
        })
    };
    let mut reference = None;
    for (root, absolute) in [(&roots[0], true), (&roots[1], true), (&roots[1], false)] {
        let first = link(root, absolute)?;
        let (key, origin) = action_report(&first)?;
        assert_eq!(action_reports(&first)?.len(), 1);
        let trace = String::from_utf8_lossy(&first.stdout);
        let report = fs::read(root.join("report.map"))?;
        let map = String::from_utf8_lossy(&report);
        assert!(trace.contains("report-main.o"), "{trace}");
        assert!(
            map.contains("report-main.o") && map.contains("libreport.a"),
            "{map}"
        );
        let program = fs::read(root.join("program"))?;
        if let Some((expected_key, expected_trace, expected_report, expected_program)) = &reference
        {
            assert_eq!(&key, expected_key);
            assert_eq!(origin, "hit");
            assert_eq!(&first.stdout, expected_trace);
            assert_eq!(&report, expected_report);
            assert_eq!(&program, expected_program);
        } else {
            assert_eq!(origin, "worker");
            reference = Some((
                key.clone(),
                first.stdout.clone(),
                report.clone(),
                program.clone(),
            ));
        }
        fs::remove_file(root.join("report.map"))?;
        fs::remove_file(root.join("program"))?;
        let result = link(root, absolute)?;
        assert_eq!(action_reports(&result)?, [(key, "hit".into())]);
        assert_eq!(result.stdout, first.stdout);
        assert_eq!(fs::read(root.join("report.map"))?, report);
        assert_eq!(fs::read(root.join("program"))?, program);
        assert!(Command::new(root.join("program")).status()?.success());
    }
    Ok(())
}

#[test]
#[ignore = "requires Linux Bubblewrap, GCC, Clang and native distributed test fleet"]
fn native_elf_output_destination_reuses_result() -> Result<()> {
    direct_compiler_fixture(None, |fixture| {
        let cc = Path::new("/usr/bin/gcc");
        let cwd = fixture.cwd;
        fs::write(cwd.join("main.c"), b"int main(void) { return 0; }\n")?;
        fixture.run(cc, &["-c", "main.c", "-o", "main.o"], None)?;
        let first = fixture.run(cc, &["main.o", "-o", "first-program"], None)?;
        let (key, origin) = action_report(&first)?;
        assert_eq!(origin, "worker");
        let artifact = fs::read(cwd.join("first-program"))?;
        let before = fixture.service.stats()?;
        let second = fixture.run(cc, &["main.o", "-osecond-program"], None)?;
        assert_eq!(action_report(&second)?, (key, "hit".into()));
        assert_eq!(fs::read(cwd.join("second-program"))?, artifact);
        assert!(Command::new(cwd.join("second-program")).status()?.success());
        let after = fixture.service.stats()?;
        assert_eq!(before.dist_compiles, after.dist_compiles);
        assert_eq!(after.cache_hits.all(), before.cache_hits.all() + 1);
        // A real linker input change must still execute the worker.
        fs::write(cwd.join("main.c"), b"int main(void) { return 7; }\n")?;
        fixture.run(cc, &["-c", "main.c", "-o", "main.o"], None)?;
        let changed = fixture.run(cc, &["main.o", "-o", "second-program"], None)?;
        assert_eq!(action_report(&changed)?.1, "worker");
        assert_eq!(
            Command::new(cwd.join("second-program")).status()?.code(),
            Some(7)
        );
        Ok(())
    })
}

#[test]
#[ignore = "requires Linux Bubblewrap, Clang and native distributed test fleet"]
fn native_clang_ir_stage_reuses_result() -> Result<()> {
    direct_compiler_fixture(None, |fixture| {
        let cc = Path::new("/usr/bin/clang");
        let cwd = fixture.cwd;
        fs::write(cwd.join("config.h"), b"void unused(void);\n")?;
        fs::write(
            cwd.join("main.c"),
            b"#include \"config.h\"\nint main(void) { return 7; }\n",
        )?;
        let emit = [
            "-O2",
            "-emit-llvm",
            "-Xclang",
            "-disable-llvm-passes",
            "-c",
            "main.c",
            "-o",
            "main.bc",
        ];
        let front = fixture.run(cc, &emit, None)?;
        assert_eq!(action_report(&front)?.1, "worker");
        let ir = fs::read(cwd.join("main.bc"))?;
        assert_eq!(&ir[..4], b"BC\xc0\xde");
        let back = ["-O2", "-x", "ir", "-c", "main.bc", "-o", "main.o"];
        let first = fixture.run(cc, &back, None)?;
        let (key, origin) = action_report(&first)?;
        assert_eq!(origin, "worker");
        let object = fs::read(cwd.join("main.o"))?;
        fs::remove_file(cwd.join("main.o"))?;
        let before = fixture.service.stats()?;
        let second = fixture.run(cc, &back, None)?;
        assert_eq!(action_report(&second)?, (key.clone(), "hit".into()));
        assert_eq!(fs::read(cwd.join("main.o"))?, object);
        let after = fixture.service.stats()?;
        assert_eq!(before.dist_compiles, after.dist_compiles);
        assert_eq!(after.cache_hits.all(), before.cache_hits.all() + 1);
        fixture.run(cc, &["main.o", "-o", "program"], None)?;
        assert_eq!(Command::new(cwd.join("program")).status()?.code(), Some(7));
        // Different source closures can still emit the same backend input.
        // This is the kernel config case: an unused function changes from an
        // external declaration to a static inline stub.
        fs::write(
            cwd.join("config.h"),
            b"static inline void unused(void) {}\n",
        )?;
        let modified_front = fixture.run(cc, &emit, None)?;
        assert_eq!(action_report(&modified_front)?.1, "worker");
        assert_eq!(fs::read(cwd.join("main.bc"))?, ir);
        let before = fixture.service.stats()?;
        let reused_backend = fixture.run(cc, &back, None)?;
        assert_eq!(action_report(&reused_backend)?, (key.clone(), "hit".into()));
        let after = fixture.service.stats()?;
        assert_eq!(before.dist_compiles, after.dist_compiles);
        assert_eq!(after.cache_hits.all(), before.cache_hits.all() + 1);
        assert_eq!(fs::read(cwd.join("main.o"))?, object);
        // Implicit IR input selection must be accepted as well.
        fixture.run(cc, &["-O2", "-c", "main.bc", "-o", "implicit.o"], None)?;
        assert_eq!(fs::read(cwd.join("implicit.o"))?, object);
        fs::write(cwd.join("main.c"), b"int main(void) { return 9; }\n")?;
        fixture.run(cc, &emit, None)?;
        let changed = fixture.run(cc, &back, None)?;
        let (changed_key, origin) = action_report(&changed)?;
        assert_eq!(origin, "worker");
        assert_ne!(changed_key, key);
        fixture.run(cc, &["main.o", "-o", "program"], None)?;
        assert_eq!(Command::new(cwd.join("program")).status()?.code(), Some(9));
        Ok(())
    })
}

fn gcc_default_cpu_option(cc: &Path, name: &str) -> Result<String> {
    let output = Command::new(cc).args(["-Q", "--help=target"]).output()?;
    assert!(output.status.success());
    let table = String::from_utf8(output.stdout)?;
    let value = table
        .lines()
        .find_map(|line| {
            let line = line.trim();
            line.strip_prefix(name)
                .map(str::trim)
                .filter(|value| !value.is_empty())
        })
        .context("GCC did not report its default CPU selector")?;
    Ok(format!("{name}{value}"))
}

fn verify_gcc_effective_cpu_defaults(
    fixture: &DirectCompilerFixture<'_>,
    cc: &Path,
    source: &str,
) -> Result<()> {
    let default_arch = gcc_default_cpu_option(cc, "-march=")?;
    let default_tune = gcc_default_cpu_option(cc, "-mtune=")?;
    let different_arch = if default_arch == "-march=x86-64" {
        "-march=x86-64-v3"
    } else {
        "-march=x86-64"
    };
    fs::write(fixture.cwd.join(source), b"#if defined(__AVX2__)\n#define ISA 3\n#elif defined(__SSE4_2__)\n#define ISA 2\n#else\n#define ISA 1\n#endif\nint cpu_contract(void) { return ISA + sizeof(void *); }\n")?;
    let run = |options: &[&str], refresh| {
        let mut args = vec!["-c", source, "-O2", "-fPIC", "-o", "cpu.o"];
        args.extend_from_slice(options);
        fixture.run_configured(cc, &args, None, |command| {
            if refresh {
                command.env("SCCACHE_RECACHE", "1");
            }
        })
    };
    let (key, origin) = action_report(&run(&[], false)?)?;
    assert_eq!(origin, "worker");
    let bytes = fs::read(fixture.cwd.join("cpu.o"))?;
    let before = fixture.service.stats()?;
    for options in [
        &[default_arch.as_str()][..],
        &[default_arch.as_str(), default_tune.as_str()][..],
    ] {
        assert_eq!(
            action_report(&run(options, false)?)?,
            (key.clone(), "hit".into())
        );
        assert_eq!(fs::read(fixture.cwd.join("cpu.o"))?, bytes);
    }
    let after = fixture.service.stats()?;
    assert_eq!(after.dist_compiles, before.dist_compiles);
    assert_eq!(after.cache_hits.all(), before.cache_hits.all() + 2);
    assert_eq!(
        action_report(&run(&[&default_arch], true)?)?,
        (key.clone(), "worker".into())
    );
    assert_eq!(fs::read(fixture.cwd.join("cpu.o"))?, bytes);
    let (different_key, origin) = action_report(&run(&[different_arch], false)?)?;
    assert_eq!(origin, "worker");
    assert_ne!(different_key, key);
    assert_ne!(fs::read(fixture.cwd.join("cpu.o"))?, bytes);
    Ok(())
}

#[test]
#[ignore = "requires Linux Bubblewrap, GCC and native distributed test fleet"]
fn native_gcc_effective_cpu_defaults_reuse_result() -> Result<()> {
    if !cfg!(target_arch = "x86_64") {
        return Ok(());
    }
    direct_compiler_fixture(None, |fixture| {
        verify_gcc_effective_cpu_defaults(fixture, Path::new("/usr/bin/gcc"), "cpu.c")?;
        verify_gcc_effective_cpu_defaults(fixture, Path::new("/usr/bin/g++"), "cpu.cc")
    })
}

#[test]
#[ignore = "requires Linux Bubblewrap, GCC, Clang and native distributed test fleet"]
fn native_empty_translation_unit_reuses_result() -> Result<()> {
    direct_compiler_fixture(None, |fixture| {
        let cc = Path::new("/usr/bin/clang");
        let cwd = fixture.cwd;
        let first = fixture.run(
            cc,
            &[
                "-Werror",
                "-Wall",
                "-Wno-unused-command-line-argument",
                "-fno-strict-overflow",
                "-fstack-protector-strong",
                "-fno-builtin-wcslen",
                "-fmacro-prefix-map=/first=/logical",
                "-c",
                "-x",
                "c",
                "/dev/null",
                "-o",
                "first.o",
            ],
            None,
        )?;
        let (key, origin) = action_report(&first)?;
        assert_eq!(origin, "worker");
        let artifact = fs::read(cwd.join("first.o"))?;
        let before = fixture.service.stats()?;
        let second = fixture.run(
            cc,
            &[
                "-Werror",
                "-Wextra",
                "-Wno-unused-command-line-argument",
                "-fno-stack-protector",
                "-fstrict-overflow",
                "-fmacro-prefix-map=/second=/logical",
                "-c",
                "-x",
                "c",
                "/dev/null",
                "-o",
                "second.o",
            ],
            None,
        )?;
        assert_eq!(action_report(&second)?, (key, "hit".into()));
        assert_eq!(artifact, fs::read(cwd.join("second.o"))?);
        let after = fixture.service.stats()?;
        assert_eq!(before.dist_compiles, after.dist_compiles);
        assert_eq!(after.cache_hits.all(), before.cache_hits.all() + 1);
        for (warning, output) in [
            ("-Werror=empty-translation-unit", "rejected-empty.o"),
            ("-Wunknown-cache-probe-test", "rejected-flag.o"),
        ] {
            let result = fixture.run_raw(
                cc,
                &[
                    "-Werror",
                    warning,
                    "-c",
                    "-x",
                    "c",
                    "/dev/null",
                    "-o",
                    output,
                ],
                None,
                |_| {},
            )?;
            assert!(!result.status.success());
            assert!(!cwd.join(output).exists());
        }
        let after_rejection = fixture.service.stats()?;
        assert_eq!(after_rejection.cache_hits.all(), after.cache_hits.all());
        verify_tokenless_source_boundary(fixture, cc)
    })
}

#[test]
#[ignore = "requires Linux Bubblewrap, GCC, Clang and native distributed test fleet"]
fn native_gcc_empty_translation_unit_reuses_result() -> Result<()> {
    direct_compiler_fixture(None, |fixture| {
        let cc = Path::new("/usr/bin/gcc");
        verify_gcc_tokenless_probe(fixture, cc, &[])?;
        verify_tokenless_source_boundary(fixture, cc)
    })
}

fn verify_gcc_tokenless_probe(
    fixture: &DirectCompilerFixture<'_>,
    cc: &Path,
    target_flags: &[&str],
) -> Result<()> {
    let cwd = fixture.cwd;
    let compile = |flags: &[&str], output: &str| {
        let arguments = target_flags
            .iter()
            .copied()
            .chain(["-Werror", "-c", "-x", "c", "/dev/null", "-o", output])
            .chain(flags.iter().copied())
            .collect::<Vec<_>>();
        fixture.run(cc, &arguments, None)
    };
    let first = compile(
        &[
            "-Wall",
            "-fstack-protector-strong",
            "-fno-strict-overflow",
            "-fno-builtin-wcslen",
            "-fmacro-prefix-map=/first=/logical",
            "-fpatchable-function-entry=4,2",
            "-fconserve-stack",
            "-Wframe-larger-than=2048",
        ],
        "first.o",
    )?;
    let (key, origin) = action_report(&first)?;
    assert_eq!(origin, "worker");
    let before = fixture.service.stats()?;
    let second = compile(
        &[
            "-Wextra",
            "-fno-stack-protector",
            "-fstrict-overflow",
            "-fmacro-prefix-map=/second=/logical",
            "-Wvla-larger-than=1",
        ],
        "second.o",
    )?;
    assert_eq!(action_report(&second)?, (key, "hit".into()));
    assert_eq!(
        fs::read(cwd.join("first.o"))?,
        fs::read(cwd.join("second.o"))?
    );
    let after = fixture.service.stats()?;
    assert_eq!(before.dist_compiles, after.dist_compiles);
    assert_eq!(after.cache_hits.all(), before.cache_hits.all() + 1);
    for flag in [
        "-Wpedantic",
        "-Wbad-warning-audit",
        "-fpatchable-function-entry=1,2",
    ] {
        let args = target_flags
            .iter()
            .copied()
            .chain([
                "-Werror",
                flag,
                "-c",
                "-x",
                "c",
                "/dev/null",
                "-o",
                "rejected.o",
            ])
            .collect::<Vec<_>>();
        let output = fixture.run_raw(cc, &args, None, |_| {})?;
        assert!(!output.status.success(), "{flag} unexpectedly succeeded");
        assert!(!cwd.join("rejected.o").exists());
    }
    assert_eq!(
        fixture.service.stats()?.cache_hits.all(),
        after.cache_hits.all()
    );
    Ok(())
}

fn verify_tokenless_source_boundary(fixture: &DirectCompilerFixture<'_>, cc: &Path) -> Result<()> {
    let cwd = fixture.cwd;
    // The same proof applies to regular tokenless source, not only
    // /dev/null. A forced include that emits code must remain distinct.
    fs::write(cwd.join("empty.c"), b"/* no tokens */\n")?;
    let mut empty_key = None;
    for (flag, name) in [
        ("-fstack-protector-strong", "empty-first.o"),
        ("-fno-stack-protector", "empty-second.o"),
    ] {
        let result = fixture.run(cc, &["-Werror", flag, "-c", "empty.c", "-o", name], None)?;
        let (action, origin) = action_report(&result)?;
        if let Some(first) = &empty_key {
            assert_eq!(&action, first);
            assert_eq!(origin, "hit");
        } else {
            assert_eq!(origin, "worker");
            empty_key = Some(action);
        }
    }
    assert_eq!(
        fs::read(cwd.join("empty-first.o"))?,
        fs::read(cwd.join("empty-second.o"))?,
    );
    fs::write(
        cwd.join("forced.h"),
        b"int probe(int i) { volatile char buffer[64]; buffer[0] = i; return buffer[0]; }\n",
    )?;
    for (flag, name) in [
        ("-fstack-protector-strong", "code-first.o"),
        ("-fno-stack-protector", "code-second.o"),
    ] {
        let result = fixture.run(
            cc,
            &[
                "-Werror",
                flag,
                "-include",
                "forced.h",
                "-c",
                "-x",
                "c",
                "/dev/null",
                "-o",
                name,
            ],
            None,
        )?;
        assert_eq!(action_report(&result)?.1, "worker");
    }
    assert_ne!(
        fs::read(cwd.join("code-first.o"))?,
        fs::read(cwd.join("code-second.o"))?,
    );
    Ok(())
}

#[test]
#[ignore = "requires Linux Bubblewrap, GCC, Clang and native distributed test fleet"]
fn native_elf_unused_search_directories_reuse_result() -> Result<()> {
    direct_compiler_fixture(None, |fixture| {
        let cc = Path::new("/usr/bin/gcc");
        let cwd = fixture.cwd;
        fs::write(cwd.join("main.c"), b"int main(void) { return 13; }\n")?;
        fixture.run(cc, &["-c", "main.c", "-o", "main.o"], None)?;
        let roots = [cwd.join("first-checkout"), cwd.join("second-checkout")];
        for root in &roots {
            fs::create_dir_all(root.join("unused-tools"))?;
            fs::copy(cwd.join("main.o"), root.join("main.o"))?;
        }
        let path = std::env::var_os("PATH").unwrap_or_default();
        let link = |root: &Path, output: &str| {
            let search = std::env::join_paths(
                std::iter::once(root.join("unused-tools")).chain(std::env::split_paths(&path)),
            )?;
            fixture.run_configured(cc, &["main.o", "-o", output], None, |command| {
                command.current_dir(root).env("PATH", search);
            })
        };
        let first = link(&roots[0], "first-program")?;
        let (key, origin) = action_report(&first)?;
        assert_eq!(origin, "worker");
        let before = fixture.service.stats()?;
        let second = link(&roots[1], "second-program")?;
        assert_eq!(action_report(&second)?, (key, "hit".into()));
        let binary = roots[1].join("second-program");
        assert_eq!(
            fs::read(roots[0].join("first-program"))?,
            fs::read(&binary)?
        );
        assert_eq!(Command::new(binary).status()?.code(), Some(13));
        let after = fixture.service.stats()?;
        assert_eq!(before.dist_compiles, after.dist_compiles);
        assert_eq!(after.cache_hits.all(), before.cache_hits.all() + 1);
        Ok(())
    })
}

fn verify_linker_literal_runtime_path(
    fixture: &DirectCompilerFixture<'_>,
    cc: &Path,
    roots: &[PathBuf; 2],
) -> Result<()> {
    let mut keys = Vec::new();
    for root in roots {
        let rpath = format!("-Wl,-rpath,{}", root.display());
        let input = root.join("report-main.o");
        let input = input.to_str().context("UTF-8 input")?;
        let value = root.join("report-value.o");
        let value = value.to_str().context("UTF-8 input")?;
        let result = fixture.run_configured(
            cc,
            &[&rpath, input, value, "-o", "runtime-program"],
            None,
            |command| {
                command.current_dir(root);
            },
        )?;
        let (key, origin) = action_report(&result)?;
        assert_eq!(origin, "worker");
        keys.push(key);
        let program = fs::read(root.join("runtime-program"))?;
        assert!(
            program
                .windows(root.as_os_str().as_encoded_bytes().len())
                .any(|bytes| bytes == root.as_os_str().as_encoded_bytes())
        );
        assert!(
            Command::new(root.join("runtime-program"))
                .status()?
                .success()
        );
    }
    assert_ne!(keys[0], keys[1]);
    Ok(())
}

// Meson probes the linker using the actual compiler driver, including
// forwarded options, not by executing the linker directly. These are native
// actions whose successful result may contain streams but no linked file.
fn verify_linker_information(fixture: &DirectCompilerFixture<'_>, cc: &Path) -> Result<()> {
    let cwd = fixture.cwd;
    fs::create_dir(cwd.join("query-libs"))?;
    let args = ["-Wl,--version", "-Lquery-libs"];
    let first = fixture.run(cc, &args, None)?;
    let (key, origin) = action_report(&first)?;
    assert_eq!(origin, "worker");
    assert_ne!(first.stdout, [] as [u8; 0]);
    assert!(!cwd.join("a.out").exists());
    let hit = fixture.run(cc, &args, None)?;
    assert_eq!(action_report(&hit)?, (key, "hit".into()));
    assert_eq!(first.stdout, hit.stdout);
    assert!(!cwd.join("a.out").exists());

    // Absence of an optional artifact must not replace a caller-owned file.
    fs::write(cwd.join("existing-query"), b"keep original bytes")?;
    let args = ["-Xlinker", "--version", "-o", "existing-query"];
    let result = fixture.run(cc, &args, None)?;
    action_report(&result)?;
    assert_eq!(
        fs::read(cwd.join("existing-query"))?,
        b"keep original bytes"
    );
    let help = fixture.run(cc, &["-Wl,--help", "-o", "help-output"], None)?;
    action_report(&help)?;
    assert_ne!(help.stdout, [] as [u8; 0]);
    assert!(!cwd.join("help-output").exists());

    // A non-terminating linker version flag must still capture a real link.
    let link = fixture.run(
        cc,
        &["-Wl,-v", "main.c", "value.c", "-o", "linker-verbose"],
        None,
    )?;
    action_report(&link)?;
    assert!(Command::new(cwd.join("linker-verbose")).status()?.success());
    Ok(())
}

fn implicit_crate_type_contract(fixture: &DirectCompilerFixture<'_>) -> Result<()> {
    let cwd = fixture.cwd;
    let rustc = fixture.rustc.as_path();
    let run = |args: &[&str], input: Option<&[u8]>| fixture.run(rustc, args, input);
    fs::create_dir(cwd.join("rust-bin"))?;
    fs::write(
        cwd.join("standalone.rs"),
        b"fn main() { assert_eq!(6 * 7, 42); }\n",
    )?;
    run(&["standalone.rs", "-o", "standalone"], None)?;
    assert!(Command::new(cwd.join("standalone")).status()?.success());
    run(&["standalone.rs", "-o", "standalone"], None)?;
    assert!(Command::new(cwd.join("standalone")).status()?.success());
    run(
        &["--crate-name", "stdin_bin", "-o", "stdin-bin", "-"],
        Some(b"fn main() {}"),
    )?;
    assert!(Command::new(cwd.join("stdin-bin")).status()?.success());
    fs::write(
        cwd.join("source_types.rs"),
        b"#![crate_type = \"rlib\"]\n#![crate_type = \"cdylib\"]\npub fn value() -> u32 { 42 }\n",
    )?;
    run(
        &[
            "--crate-name",
            "source_types",
            "--emit=link",
            "--out-dir",
            "rust-bin",
            "source_types.rs",
        ],
        None,
    )?;
    assert!(cwd.join("rust-bin/libsource_types.rlib").is_file());
    assert!(cwd.join("rust-bin/libsource_types.so").is_file());
    fs::write(
        cwd.join("only_rlib.rs"),
        b"#![crate_type = \"rlib\"]\npub fn value() -> u32 { 42 }\n",
    )?;
    run(&["only_rlib.rs", "--out-dir", "rust-bin"], None)?;
    assert!(cwd.join("rust-bin/libonly_rlib.rlib").is_file());
    fs::write(cwd.join("injected.rs"), b"pub fn value() -> u32 { 42 }\n")?;
    run(
        &[
            "-Zcrate-attr=crate_type=\"cdylib\"",
            "injected.rs",
            "--out-dir",
            "rust-bin",
        ],
        None,
    )?;
    assert!(cwd.join("rust-bin/libinjected.so").is_file());
    // An explicit type overrides a source-level declaration.
    run(
        &[
            "--crate-type=rlib",
            "source_types.rs",
            "-o",
            "override.rlib",
        ],
        None,
    )?;
    assert!(cwd.join("override.rlib").is_file());
    fs::write(
        cwd.join("static.rs"),
        b"#![crate_type = \"staticlib\"]\npub fn value() -> u32 { 42 }\n",
    )?;
    run(&["static.rs", "--out-dir", "rust-bin"], None)?;
    assert!(cwd.join("rust-bin/libstatic.a").is_file());
    run(
        &[
            "-Clinker=/usr/bin/gcc",
            "standalone.rs",
            "-o",
            "explicit-linker",
        ],
        None,
    )?;
    assert!(
        Command::new(cwd.join("explicit-linker"))
            .status()?
            .success()
    );
    let stats = fixture.service.stats()?;
    assert_eq!(stats.dist_errors, 0);
    assert!(stats.cache_hits.all() > 0);
    assert!(stats.dist_compiles.values().sum::<usize>() > 0);
    Ok(())
}

/// Loading a covered proc macro in the client-side discovery process and
/// worker rustc must not create default profiles in the checkout or fail
/// on the worker's immutable source tree. Runtime coverage is independent.
fn verify_compiler_profile_routing(fixture: &DirectCompilerFixture<'_>) -> Result<()> {
    let cwd = fixture.cwd;
    let compiler = &fixture.rustc;
    fs::create_dir(cwd.join("profiles-a"))?;
    fs::create_dir(cwd.join("profiles-b"))?;
    fs::write(
        cwd.join("profile_macro.rs"),
        br#"
extern crate proc_macro;
#[proc_macro]
pub fn marker(_: proc_macro::TokenStream) -> proc_macro::TokenStream {
    "42".parse().unwrap()
}
"#,
    )?;
    let first = cwd.join("profiles-a/%p-%m.profraw");
    let second = cwd.join("profiles-b/%p-%m.profraw");
    fixture.run_configured(
        compiler,
        &[
            "--crate-name",
            "profile_macro",
            "--crate-type=proc-macro",
            "--edition=2024",
            "-Cinstrument-coverage",
            "profile_macro.rs",
            "-o",
            "libprofile_macro.so",
        ],
        None,
        |command| {
            command.env("LLVM_PROFILE_FILE", &first);
        },
    )?;
    fs::write(
        cwd.join("profile_consumer.rs"),
        b"fn main() { assert_eq!(profile_macro::marker!(), 42); }\n",
    )?;
    let args = [
        "--crate-name",
        "profile_consumer",
        "--crate-type=bin",
        "--edition=2024",
        "--extern",
        "profile_macro=libprofile_macro.so",
        "-Cinstrument-coverage",
        "profile_consumer.rs",
        "-o",
        "profile_consumer",
    ];
    let result = fixture.run_configured(compiler, &args, None, |command| {
        command.env("LLVM_PROFILE_FILE", &first);
    })?;
    assert!(!String::from_utf8_lossy(&result.stderr).contains("LLVM Profile Error"));
    // Coverage instrumentation does not require separate codegen and link actions.
    let first_reports = action_reports(&result)?;
    assert_eq!(first_reports.len(), 1);
    fs::remove_file(cwd.join("profile_consumer"))?;
    let result = fixture.run_configured(compiler, &args, None, |command| {
        command.env("LLVM_PROFILE_FILE", &second);
    })?;
    assert!(!String::from_utf8_lossy(&result.stderr).contains("LLVM Profile Error"));
    let second_reports = action_reports(&result)?;
    assert_eq!(
        first_reports.iter().map(|(key, _)| key).collect::<Vec<_>>(),
        second_reports
            .iter()
            .map(|(key, _)| key)
            .collect::<Vec<_>>()
    );
    assert!(second_reports.iter().all(|(_, origin)| origin == "hit"));
    let raw = cwd.join("profiles-b/runtime.profraw");
    ensure!(
        Command::new(cwd.join("profile_consumer"))
            .env("LLVM_PROFILE_FILE", &raw)
            .current_dir(cwd)
            .status()?
            .success(),
        "instrumented runtime failed"
    );
    assert!(raw.metadata()?.len() > 0);
    for entry in fs::read_dir(cwd)? {
        let entry = entry?;
        assert_ne!(
            entry.path().extension(),
            Some(std::ffi::OsStr::new("profraw"))
        );
    }
    Ok(())
}

fn verify_coverage_source_paths(
    tools: &Path,
    binary: &Path,
    workspace: &Path,
    cargo_home: &Path,
) -> Result<()> {
    let output_dir = binary.parent().context("missing output directory")?;
    let raw = output_dir.join("coverage.profraw");
    let profile = output_dir.join("coverage.profdata");
    ensure!(
        Command::new(binary)
            .env("LLVM_PROFILE_FILE", &raw)
            .status()?
            .success(),
        "coverage test binary failed"
    );
    ensure!(
        Command::new(tools.join("llvm-profdata"))
            .args(["merge", "-sparse"])
            .arg(&raw)
            .arg("-o")
            .arg(&profile)
            .status()?
            .success(),
        "merge coverage profile"
    );
    let export = Command::new(tools.join("llvm-cov"))
        .arg("export")
        .arg(binary)
        .arg("-instr-profile")
        .arg(&profile)
        .output()?;
    ensure!(
        export.status.success(),
        "{}",
        String::from_utf8_lossy(&export.stderr)
    );
    let coverage: serde_json::Value = serde_json::from_slice(&export.stdout)?;
    let functions = coverage["data"][0]["functions"]
        .as_array()
        .context("missing coverage functions")?;
    for (marker, path) in [
        (
            "coverage_workspace_marker",
            "/build/nested/member/src/lib.rs",
        ),
        (
            "coverage_dependency_marker",
            "/cargo/registry/src/index/coverage-dependency-0.1.0/src/lib.rs",
        ),
    ] {
        let function = functions
            .iter()
            .find(|f| f["name"].as_str().is_some_and(|name| name.contains(marker)))
            .with_context(|| format!("missing function {marker}"))?;
        assert_eq!(function["filenames"], serde_json::json!([path]));
        assert!(function["count"].as_u64().is_some_and(|count| count > 0));
    }
    let report = Command::new(tools.join("llvm-cov"))
        .arg("show")
        .arg(binary)
        .arg("-instr-profile")
        .arg(&profile)
        .arg(format!("-path-equivalence=/build,{}", workspace.display()))
        .arg(format!("-path-equivalence=/cargo,{}", cargo_home.display()))
        .output()?;
    ensure!(
        report.status.success(),
        "{}",
        String::from_utf8_lossy(&report.stderr)
    );
    let report = String::from_utf8(report.stdout)?;
    assert!(
        report.contains("pub fn coverage_dependency_marker()"),
        "{report}"
    );
    assert!(
        report.contains("fn coverage_workspace_marker()"),
        "{report}"
    );
    Ok(())
}

fn native_rust_coverage_source_identity_contract(
    fixture: &DirectCompilerFixture<'_>,
) -> Result<()> {
    let toolchain = fixture
        .rustc
        .parent()
        .and_then(Path::parent)
        .context("missing sysroot")?;
    let tools = toolchain.join("lib/rustlib/x86_64-unknown-linux-gnu/bin");
    let mut previous_key = None;
    for checkout in ["first", "relocated"] {
        let root = fixture.root.join(checkout);
        let workspace = root.join("workspace");
        let member = workspace.join("nested/member");
        let cargo_home = root.join("cargo");
        let dependency = cargo_home.join("registry/src/index/coverage-dependency-0.1.0");
        let target = root.join("target");
        prepare_coverage_workspace(&workspace, &member, &dependency, &target)?;
        let configure = |cmd: &mut Command, cwd: &Path| {
            cmd.current_dir(cwd)
                .env("SCCACHE_EXPERIMENTAL_CANONICAL_RUST", "1")
                .env("CARGO_HOME", &cargo_home)
                .env("CARGO_TARGET_DIR", &target);
        };
        let output_dir = target.to_str().context("invalid target directory")?;
        let before = fixture.service.stats()?;
        let lib = fixture.run_configured(
            &fixture.rustc,
            &[
                "--crate-name",
                "coverage_dependency",
                "--crate-type=rlib",
                "--edition=2024",
                "--emit=link,dep-info",
                "-Cinstrument-coverage",
                "--out-dir",
                output_dir,
                "src/lib.rs",
            ],
            None,
            |cmd| configure(cmd, &dependency),
        )?;
        let (key, source) = action_report(&lib)?;
        if let Some(previous) = &previous_key {
            assert_eq!(&key, previous);
            assert_eq!(source, "hit");
        } else {
            assert_eq!(source, "worker");
        }
        previous_key = Some(key);
        let extern_arg = format!(
            "coverage_dependency={}",
            target.join("libcoverage_dependency.rlib").display()
        );
        fixture.run_configured(
            &fixture.rustc,
            &[
                "--crate-name",
                "coverage_workspace",
                "--crate-type=lib",
                "--test",
                "--edition=2024",
                "--emit=link,dep-info",
                "-Cinstrument-coverage",
                "--out-dir",
                output_dir,
                "--extern",
                &extern_arg,
                "src/lib.rs",
            ],
            None,
            |cmd| configure(cmd, &member),
        )?;
        let after = fixture.service.stats()?;
        if checkout == "relocated" {
            assert!(
                after.cache_hits.all() >= before.cache_hits.all() + 2,
                "{after:?}"
            );
            assert_eq!(after.dist_compiles, before.dist_compiles);
        }
        assert_eq!(after.dist_errors, 0);
        verify_coverage_source_paths(
            &tools,
            &target.join("coverage_workspace"),
            &workspace,
            &cargo_home,
        )?;
    }
    Ok(())
}

fn native_duplicate_identity_contract(fixture: &DirectCompilerFixture<'_>) -> Result<()> {
    let cwd = fixture.cwd;
    let cc = Path::new("/usr/bin/gcc");
    let service = fixture.service;
    fs::write(cwd.join("main.c"), b"int main(void) { return 0; }\n")?;
    let before = service.stats()?;
    for run in ["123", "456"] {
        fixture.run_configured(cc, &["main.c", "-o", "main"], None, |cmd| {
            cmd.env("GITHUB_RUN_ID", run).env("INVOCATION_ID", run);
        })?;
        assert!(Command::new(cwd.join("main")).status()?.success());
    }
    let after = service.stats()?;
    assert_eq!(after.cache_hits.all() - before.cache_hits.all(), 1);
    assert_eq!(
        after.dist_compiles.values().sum::<usize>() - before.dist_compiles.values().sum::<usize>(),
        1
    );
    let before = after;
    let mut previous = None;
    for (dir, flag) in [
        ("asm-a", "-fasynchronous-unwind-tables"),
        ("asm-b", "-fno-asynchronous-unwind-tables"),
    ] {
        let path = cwd.join(dir);
        fs::create_dir(&path)?;
        fs::write(
            path.join("guarded.S"),
            b".pushsection .note.GNU-stack, \"\", %progbits\n.popsection\n",
        )?;
        let mapping = format!("-ffile-prefix-map={}=/source", path.display());
        fixture.run_configured(
            cc,
            &[
                "-g",
                "-Wa,-g",
                "-Wa,--noexecstack",
                flag,
                &mapping,
                "-c",
                "guarded.S",
                "-o",
                "output.o",
            ],
            None,
            |cmd| {
                cmd.current_dir(&path);
            },
        )?;
        let bytes = fs::read(path.join("output.o"))?;
        if let Some(previous) = previous.as_ref() {
            assert_eq!(previous, &bytes);
        }
        previous = Some(bytes);
    }
    let after = service.stats()?;
    assert_eq!(after.cache_hits.all() - before.cache_hits.all(), 1);
    assert_eq!(
        after.dist_compiles.values().sum::<usize>() - before.dist_compiles.values().sum::<usize>(),
        1
    );
    assert_eq!(after.dist_errors, 0);
    Ok(())
}

fn native_clippy_policy_identity_contract(fixture: &DirectCompilerFixture<'_>) -> Result<()> {
    let cwd = fixture.cwd;
    let crate_dir = cwd.join("crate");
    let target = crate_dir.join("target");
    fs::create_dir_all(&target)?;
    fs::write(
        crate_dir.join("probe.rs"),
        b"pub fn probe() -> u32 { let foo = 42; foo + 1 }\n",
    )?;
    let policy_a = cwd.join("policy-a");
    let policy_b = cwd.join("policy-b");
    for policy in [&policy_a, &policy_b] {
        fs::create_dir(policy)?;
        fs::write(
            policy.join("clippy.toml"),
            b"disallowed-names = [\"unrelated\"]\n",
        )?;
    }
    let clippy = fixture.rustc.with_file_name("clippy-driver");
    let output_dir = target.to_str().context("test output path")?;
    let run = |policy: &Path| {
        fixture.run_configured(
            &clippy,
            &[
                "--crate-name",
                "probe",
                "--crate-type=rlib",
                "--edition=2024",
                "--emit=metadata,dep-info",
                "--out-dir",
                output_dir,
                "-Wclippy::disallowed_names",
                "probe.rs",
            ],
            None,
            |cmd| {
                cmd.current_dir(&crate_dir)
                    .env("SCCACHE_EXPERIMENTAL_CANONICAL_RUST", "1")
                    .env("SCCACHE_CANONICAL_BUILD_ROOT", &crate_dir)
                    .env("CARGO_TARGET_DIR", &target)
                    .env("CLIPPY_CONF_DIR", policy)
                    .env_remove("SCCACHE_LOG");
            },
        )
    };
    let before = fixture.service.stats()?;
    let first = run(&policy_a)?;
    let second = run(&policy_a)?;
    assert_eq!(first.stderr, second.stderr);
    let same = fixture.service.stats()?;
    assert_eq!(same.cache_hits.all() - before.cache_hits.all(), 1);
    assert_eq!(
        same.dist_compiles.values().sum::<usize>() - before.dist_compiles.values().sum::<usize>(),
        1
    );
    let relocated = run(&policy_b)?;
    assert_eq!(first.stderr, relocated.stderr);
    let relocated_stats = fixture.service.stats()?;
    assert_eq!(relocated_stats.cache_hits.all() - same.cache_hits.all(), 1);
    assert_eq!(relocated_stats.dist_compiles, same.dist_compiles);
    let dep_info = fs::read_to_string(target.join("probe.d"))?;
    assert!(dep_info.contains(&format!("# env-dep:CLIPPY_CONF_DIR={}", policy_b.display())));
    fs::write(
        policy_b.join("clippy.toml"),
        b"disallowed-names = [\"foo\"]\n",
    )?;
    let changed = run(&policy_b)?;
    assert!(String::from_utf8_lossy(&changed.stderr).contains("disallowed_names"));
    let after = fixture.service.stats()?;
    assert_eq!(
        after.dist_compiles.values().sum::<usize>()
            - relocated_stats.dist_compiles.values().sum::<usize>(),
        1
    );
    assert_eq!(after.cache_hits.all(), relocated_stats.cache_hits.all());
    assert_eq!(after.dist_errors, 0);
    Ok(())
}

fn clippy_env_probe(
    fixture: &DirectCompilerFixture<'_>,
    flags: &str,
    primary: bool,
    policy: &Path,
) -> Result<((String, String), Vec<u8>, String)> {
    let output = fixture.run_configured(
        &fixture.rustc.with_file_name("clippy-driver"),
        &[
            "--crate-name",
            "probe",
            "--crate-type=rlib",
            "--edition=2024",
            "--emit=metadata,dep-info",
            "--out-dir",
            "target",
            "probe.rs",
        ],
        None,
        |command| {
            command
                .env("SCCACHE_EXPERIMENTAL_CANONICAL_RUST", "1")
                .env("SCCACHE_CANONICAL_BUILD_ROOT", fixture.cwd)
                .env("CARGO_TARGET_DIR", fixture.cwd.join("target"))
                .env("CLIPPY_CONF_DIR", policy)
                .env("CLIPPY_ARGS", flags)
                .env_remove("CARGO_PRIMARY_PACKAGE");
            if primary {
                command.env("CARGO_PRIMARY_PACKAGE", "1");
            }
        },
    )?;
    Ok((
        action_report(&output)?,
        fs::read(fixture.cwd.join("target/libprobe.rmeta"))?,
        fs::read_to_string(fixture.cwd.join("target/probe.d"))?,
    ))
}

fn verify_disabled_clippy_observations(
    fixture: &DirectCompilerFixture<'_>,
    policy: &Path,
) -> Result<()> {
    let first_flags = "--no-deps__CLIPPY_HACKERY__-Aclippy::unwrap_used";
    let second_flags = "--no-deps__CLIPPY_HACKERY__-Dclippy::unwrap_used";
    fs::write(
        fixture.cwd.join("probe.rs"),
        "pub const VALUE: bool = cfg!(clippy);",
    )?;
    let ((first, source), metadata, _) = clippy_env_probe(fixture, first_flags, false, policy)?;
    assert_eq!(source, "worker");
    let ((second, source), repeated, dep_info) =
        clippy_env_probe(fixture, second_flags, false, policy)?;
    assert_eq!(source, "hit");
    assert_eq!(first, second);
    assert_eq!(metadata, repeated);
    assert!(dep_info.contains(&format!("# env-dep:CLIPPY_ARGS={second_flags}")));
    let ((primary, source), enabled, _) = clippy_env_probe(fixture, second_flags, true, policy)?;
    assert_eq!(source, "worker");
    assert_ne!(primary, first);
    assert_ne!(metadata, enabled);
    let ((repeated, source), _, _) = clippy_env_probe(fixture, second_flags, true, policy)?;
    assert_eq!(source, "hit");
    assert_eq!(primary, repeated);
    // The enabled driver's effective flag list is identical even without
    // the primary-package switch or the redundant empty flag component.
    let ((equivalent, source), same, _) = clippy_env_probe(
        fixture,
        "-Dclippy::unwrap_used__CLIPPY_HACKERY__",
        false,
        policy,
    )?;
    assert_eq!(source, "hit");
    assert_eq!(primary, equivalent);
    assert_eq!(enabled, same);

    fs::write(
        fixture.cwd.join("probe.rs"),
        "pub const FLAGS: &str = env!(\"CLIPPY_ARGS\");",
    )?;
    let ((first, source), metadata, _) = clippy_env_probe(fixture, first_flags, false, policy)?;
    assert_eq!(source, "worker");
    let ((second, source), changed, _) = clippy_env_probe(fixture, second_flags, false, policy)?;
    assert_eq!(source, "worker");
    assert_ne!(first, second);
    assert_ne!(metadata, changed);
    Ok(())
}

fn verify_explicit_clippy_policy_observation(
    fixture: &DirectCompilerFixture<'_>,
    first: &Path,
    second: &Path,
) -> Result<()> {
    fs::write(
        fixture.cwd.join("probe.rs"),
        "pub const POLICY: &str = env!(\"CLIPPY_CONF_DIR\");",
    )?;
    let ((first_key, source), metadata, _) = clippy_env_probe(fixture, "", true, first)?;
    assert_eq!(source, "worker");
    let ((second_key, source), changed, _) = clippy_env_probe(fixture, "", true, second)?;
    assert_eq!(source, "worker");
    assert_ne!(first_key, second_key);
    assert_ne!(metadata, changed);
    Ok(())
}

fn verify_clippy_response_input(fixture: &DirectCompilerFixture<'_>, policy: &Path) -> Result<()> {
    fs::write(
        fixture.cwd.join("probe.rs"),
        "pub const VALUE: bool = cfg!(feature = \"probe\");",
    )?;
    let response = fixture.cwd.join("flags.rsp");
    let flags = "@flags.rsp__CLIPPY_HACKERY__";
    fs::write(&response, "--cfg\nfeature=\"probe\"\n")?;
    let ((first, source), metadata, dep_info) = clippy_env_probe(fixture, flags, true, policy)?;
    assert_eq!(source, "worker");
    assert!(dep_info.contains("flags.rsp"));
    fs::write(&response, "--cfg\nfeature=\"different\"\n")?;
    let ((changed, source), changed_metadata, _) = clippy_env_probe(fixture, flags, true, policy)?;
    assert_eq!(source, "worker");
    assert_ne!(changed, first);
    assert_ne!(changed_metadata, metadata);
    Ok(())
}

fn verify_clippy_linked_artifacts(fixture: &DirectCompilerFixture<'_>) -> Result<()> {
    let cwd = fixture.cwd;
    let driver = fixture.rustc.with_file_name("clippy-driver");
    fs::create_dir(cwd.join("target"))?;
    fs::write(
        cwd.join("derive.rs"),
        b"extern crate proc_macro; #[proc_macro] pub fn answer(_: proc_macro::TokenStream) -> proc_macro::TokenStream { if cfg!(clippy) { \"42\" } else { \"0\" }.parse().unwrap() }",
    )?;
    fs::write(
        cwd.join("build.rs"),
        b"fn main() { assert_eq!(derive::answer!(), 42); }",
    )?;
    let macro_args = [
        "rustc",
        "--crate-name",
        "derive",
        "--edition=2024",
        "--crate-type=proc-macro",
        "--emit=dep-info,link",
        "--out-dir",
        "target",
        "derive.rs",
    ];
    let bin_args = [
        "rustc",
        "--crate-name",
        "build_script_build",
        "--edition=2024",
        "--crate-type=bin",
        "--emit=dep-info,link",
        "--out-dir",
        "target",
        "--extern",
        "derive=target/libderive.so",
        "build.rs",
    ];
    let run = |args: &[&str]| {
        fixture.run_configured(&driver, args, None, |command| {
            command
                .env_remove("CLIPPY_ARGS")
                .env_remove("CARGO_PRIMARY_PACKAGE");
        })
    };
    let compile = |args: &[&str], name: &str| -> Result<()> {
        let first = run(args)?;
        let reports = action_reports(&first)?;
        // Native Clippy now runs code generation and linking in one worker
        // action. The warm replay below must restore its complete artifact.
        assert_eq!(reports.len(), 1, "{reports:?}");
        assert_eq!(reports[0].1, "worker");
        let path = cwd.join("target").join(name);
        let bytes = fs::read(&path)?;
        assert_ne!(bytes, [] as [u8; 0]);
        fs::remove_file(&path)?;
        let second = run(args)?;
        let replay = action_reports(&second)?;
        assert!(
            replay.iter().all(|(_, origin)| origin == "hit"),
            "{replay:?}"
        );
        assert_eq!(
            reports.iter().map(|(key, _)| key).collect::<Vec<_>>(),
            replay.iter().map(|(key, _)| key).collect::<Vec<_>>()
        );
        assert_eq!(fs::read(path)?, bytes);
        Ok(())
    };
    compile(&macro_args, "libderive.so")?;
    compile(&bin_args, "build_script_build")?;
    assert!(
        Command::new(cwd.join("target/build_script_build"))
            .status()?
            .success()
    );
    let denied = fixture.run_raw(&driver, &macro_args, None, |command| {
        command.env("CLIPPY_ARGS", "-Dclippy::unwrap_used");
    })?;
    assert!(!denied.status.success());
    assert!(String::from_utf8_lossy(&denied.stderr).contains("clippy::unwrap-used"));
    assert_eq!(fixture.service.stats()?.dist_errors, 0);
    Ok(())
}

fn native_clippy_driver_observation_contract(fixture: &DirectCompilerFixture<'_>) -> Result<()> {
    let first = fixture.root.join("policy-a");
    let second = fixture.root.join("policy-b");
    for policy in [&first, &second] {
        fs::create_dir(policy)?;
        fs::write(policy.join("clippy.toml"), "disallowed-names = []")?;
    }
    fs::create_dir(fixture.cwd.join("target"))?;
    verify_disabled_clippy_observations(fixture, &first)?;
    verify_explicit_clippy_policy_observation(fixture, &first, &second)?;
    verify_clippy_response_input(fixture, &first)
}

fn native_clippy_policy_discovery_contract(fixture: &DirectCompilerFixture<'_>) -> Result<()> {
    let root = fixture.cwd;
    let crate_dir = root.join("crate");
    let child = crate_dir.join("child");
    let target = crate_dir.join("target");
    let external = root.join("external");
    let external_child = external.join("child");
    for dir in [&child, &target, &external_child] {
        fs::create_dir_all(dir)?;
    }
    fs::write(
        child.join("probe.rs"),
        b"pub fn probe() -> u32 { let foo = 42; foo + 1 }\n",
    )?;
    let clippy = fixture.rustc.with_file_name("clippy-driver");
    let output_dir = target.to_str().context("test output path")?;
    let run = |policy: Option<&Path>, manifest: Option<&Path>, msrv: &str| {
        fixture.run_configured(
            &clippy,
            &[
                fixture.rustc.to_str().context("compiler path")?,
                "--crate-name",
                "probe",
                "--crate-type=rlib",
                "--edition=2024",
                "--emit=metadata,dep-info",
                "--out-dir",
                output_dir,
                "-Wclippy::disallowed_names",
                "probe.rs",
            ],
            None,
            |cmd| {
                cmd.current_dir(&child)
                    .env("SCCACHE_EXPERIMENTAL_CANONICAL_RUST", "1")
                    .env("SCCACHE_CANONICAL_BUILD_ROOT", &crate_dir)
                    .env("CARGO_TARGET_DIR", &target)
                    .env("CARGO_PKG_RUST_VERSION", msrv)
                    .env_remove("CLIPPY_CONF_DIR")
                    .env_remove("CARGO_MANIFEST_DIR")
                    .env_remove("SCCACHE_LOG");
                if let Some(policy) = policy {
                    cmd.env("CLIPPY_CONF_DIR", policy);
                }
                if let Some(manifest) = manifest {
                    cmd.env("CARGO_MANIFEST_DIR", manifest);
                }
            },
        )
    };
    let warns = |output: &std::process::Output, lint: &str| {
        String::from_utf8_lossy(&output.stderr).contains(lint)
    };
    fs::write(
        external.join(".clippy.toml"),
        b"disallowed-names = [\"foo\"]\n",
    )?;
    assert!(warns(
        &run(Some(&external_child), None, "1.86")?,
        "disallowed_names"
    ));
    fs::write(
        external.join(".clippy.toml"),
        b"disallowed-names = [\"unrelated\"]\n",
    )?;
    assert!(!warns(
        &run(Some(&external_child), None, "1.86")?,
        "disallowed_names"
    ));
    fs::write(
        crate_dir.join("clippy.toml"),
        b"disallowed-names = [\"foo\"]\n",
    )?;
    assert!(warns(&run(None, Some(&child), "1.86")?, "disallowed_names"));
    assert!(warns(&run(None, None, "1.86")?, "disallowed_names"));
    fs::write(
        crate_dir.join("clippy.toml"),
        b"disallowed-names = [\"unrelated\"]\n",
    )?;
    let old = run(None, None, "1.86.0")?;
    assert!(!warns(&old, "disallowed_names"));
    fs::write(crate_dir.join("clippy.toml"), b"msrv = \"1.86.0\"\n")?;
    let same = run(None, None, "1.86.0")?;
    assert!(!warns(&same, "the MSRV in"));
    let new = run(None, None, "1.87.0")?;
    assert!(
        warns(&new, "the MSRV in"),
        "{}",
        String::from_utf8_lossy(&new.stderr)
    );
    assert_eq!(fixture.service.stats()?.dist_errors, 0);
    Ok(())
}

/// Direct stock Clippy remains useful for compiler-policy tests; workspace
/// metadata lints are exercised by the stock Clippy native frontend workload.
fn compile_clippy_workspace_lease(
    fixture: &DirectCompilerFixture<'_>,
    workspace: &Path,
    lease: &Path,
) -> Result<((String, String), Vec<u8>, String)> {
    let middle = format!("middle={}", lease.join("libmiddle.rmeta").display());
    let identity = format!("identity={}", lease.join("libidentity.so").display());
    let search = format!("dependency={}", lease.display());
    let output = fixture.run_configured(
        &fixture.rustc.with_file_name("clippy-driver"),
        &[
            "--crate-name",
            "consumer",
            "--crate-type=rlib",
            "--edition=2024",
            "--emit=metadata,dep-info",
            "--out-dir",
            lease.to_str().context("output directory")?,
            "--extern",
            &middle,
            "--extern",
            &identity,
            "-L",
            &search,
            "-Wclippy::disallowed_names",
            "src/lib.rs",
        ],
        None,
        |command| {
            command
                .current_dir(workspace)
                .env("SCCACHE_EXPERIMENTAL_CANONICAL_RUST", "1")
                .env("SCCACHE_CANONICAL_BUILD_ROOT", workspace)
                .env("CARGO_TARGET_DIR", lease)
                .env("CARGO_MANIFEST_DIR", workspace)
                .env("CARGO_MANIFEST_PATH", workspace.join("Cargo.toml"))
                .env("CARGO", fixture.root.join("nonexistent-cargo"))
                .env("CARGO_PRIMARY_PACKAGE", "1")
                .env_remove("CLIPPY_ARGS")
                .env(
                    "CLIPPY_CONF_DIR",
                    fixture.cwd.join("policy/scripts/../config"),
                );
        },
    )?;
    // The proc macro is allowed to enumerate this lease. Compare the policy
    // and external-source edits with identical membership, not with the
    // consumer's own stale dep-info and metadata from the preceding call.
    let metadata_path = lease.join("libconsumer.rmeta");
    let metadata = fs::read(&metadata_path)?;
    fs::remove_file(metadata_path)?;
    fs::remove_file(lease.join("consumer.d"))?;
    Ok((
        action_report(&output)?,
        metadata,
        String::from_utf8_lossy(&output.stderr).into_owned(),
    ))
}

fn prepare_clippy_workspace(workspace: &Path, external: &Path) -> Result<()> {
    for directory in [workspace, external] {
        fs::create_dir_all(directory.join("src"))?;
    }
    fs::write(
        external.join("Cargo.toml"),
        "[package]\nname = \"external\"\nversion = \"0.1.0\"\nedition = \"2024\"\n[workspace]\n",
    )?;
    fs::write(external.join("src/lib.rs"), "pub fn value() -> u32 { 42 }")?;
    fs::write(
        workspace.join("Cargo.toml"),
        format!(
            "[package]\nname = \"consumer\"\nversion = \"0.1.0\"\nedition = \"2024\"\n[workspace]\n[dependencies]\nexternal = {{ path = {:?} }}\n",
            external.to_str().context("external package path")?
        ),
    )?;
    fs::write(
        workspace.join("src/lib.rs"),
        "pub fn answer() -> u32 { let foo = identity::identity!(middle::answer()); foo }",
    )?;
    Ok(())
}

fn native_clippy_workspace_lease_relocation_contract(
    fixture: &DirectCompilerFixture<'_>,
) -> Result<()> {
    let first = fixture.root.join("lease-a");
    let second = fixture.root.join("lease-b");
    let workspace = fixture.cwd.join("workspace");
    let external = fixture.cwd.join("external");
    for lease in [&first, &second] {
        fs::create_dir(lease)?;
        fs::write(lease.join("CACHEDIR.TAG"), b"")?;
    }
    // A shared strict policy is commonly supplied with parent traversal
    // in CLIPPY_CONF_DIR. Keep its exact observed spelling without
    // turning the independent dependency/output lease into key material.
    let policy = fixture.cwd.join("policy");
    fs::create_dir_all(policy.join("scripts"))?;
    fs::create_dir_all(policy.join("config"))?;
    fs::write(
        policy.join("config/clippy.toml"),
        "disallowed-names = [\"foo\"]",
    )?;
    build_opaque_lease_dependencies(fixture, &first)?;
    // A proc macro can enumerate this lease: keep the complete directory
    // membership equivalent, including the archive not selected by --extern.
    for name in [
        "libleaf.rmeta",
        "libleaf.rlib",
        "libmiddle.rmeta",
        "libidentity.so",
    ] {
        fs::copy(first.join(name), second.join(name))?;
    }
    prepare_clippy_workspace(&workspace, &external)?;
    let ((first_key, source), metadata, diagnostic) =
        compile_clippy_workspace_lease(fixture, &workspace, &first)?;
    assert_eq!(source, "worker");
    assert!(
        !diagnostic.contains("could not read cargo metadata"),
        "{diagnostic}"
    );
    assert!(diagnostic.contains("disallowed_names"), "{diagnostic}");
    let ((second_key, source), repeated, diagnostic) =
        compile_clippy_workspace_lease(fixture, &workspace, &second)?;
    assert_eq!(source, "hit");
    assert_eq!(first_key, second_key);
    assert_eq!(metadata, repeated);
    assert!(
        !diagnostic.contains("could not read cargo metadata"),
        "{diagnostic}"
    );
    fs::write(external.join("src/lib.rs"), "pub fn value() -> u32 { 43 }")?;
    let ((third_key, source), repeated, _) =
        compile_clippy_workspace_lease(fixture, &workspace, &second)?;
    assert_eq!(source, "hit");
    assert_eq!(first_key, third_key);
    assert_eq!(metadata, repeated);
    fs::write(external.join("src/main.rs"), "fn main() {}")?;
    let ((unrelated_key, source), repeated, diagnostic) =
        compile_clippy_workspace_lease(fixture, &workspace, &second)?;
    assert_eq!(source, "hit");
    assert_eq!(first_key, unrelated_key);
    assert_eq!(metadata, repeated);
    assert!(diagnostic.contains("disallowed_names"), "{diagnostic}");
    fs::write(policy.join("config/clippy.toml"), "disallowed-names = []")?;
    let ((changed_key, source), _, diagnostic) =
        compile_clippy_workspace_lease(fixture, &workspace, &second)?;
    assert_eq!(source, "worker");
    assert_ne!(first_key, changed_key);
    assert!(!diagnostic.contains("disallowed_names"), "{diagnostic}");
    Ok(())
}

fn fixture_native_cache_config(
    cache_address: SocketAddr,
    scheduler_directory: &Path,
) -> scheduler::NativeCacheConfig {
    scheduler::NativeCacheConfig {
        public_addr: cache_address,
        bind_address: Some(cache_address),
        advertised_routes: None,
        index_directory: scheduler_directory.to_path_buf(),
        idle_timeout_secs: 120,
        max_sessions: 64,
        max_result_bytes: 64 * 1024 * 1024,
        max_result_blobs: 128,
        max_tree_bytes: 4 * 1024 * 1024 * 1024,
        max_tree_blobs: 32_768,
        http_threads: 8,
        max_metadata_bytes: 64 * 1024 * 1024,
        replica_receivers: std::collections::BTreeSet::new(),
        result_catalog_bytes: 64 * 1024 * 1024,
    }
}

fn fixture_cluster_identity(
    root: &Path,
    cluster_directory: &Path,
) -> Result<(
    sccache_peer_identity::PeerConfig,
    sccache_peer_identity::PeerConfig,
    sccache_peer_identity::PeerId,
)> {
    fs::create_dir_all(cluster_directory)?;
    drop(sccache_cluster_identity::scheduler_registry(
        cluster_directory,
    )?);
    let ca = sccache_cluster_identity::ClusterCa::open(&cluster_directory.join("ca-key.pem"))?;
    let scheduler_id =
        sccache_cluster_identity::Identity::open(&cluster_directory.join("key.pem"))?.id()?;
    let ca_certificate = cluster_directory.join("ca.pem");
    sccache_cluster_identity::publish_trust_anchor(ca.certificate(), &ca_certificate)?;
    let cluster = sccache_peer_identity::PeerConfig {
        directory: root.join("client-identity"),
        ca_certificate,
        scheduler_id,
    };
    let worker_cluster = sccache_peer_identity::PeerConfig {
        directory: root.join("worker-identity"),
        ..cluster.clone()
    };
    let worker_id = sccache_cluster_identity::open_identity(&worker_cluster)?.id()?;
    Ok((cluster, worker_cluster, worker_id))
}

fn prepare_rustup_fixture(
    root: &Path,
    sysroot: &Path,
) -> Result<(BTreeMap<String, Vec<u8>>, usize)> {
    use sccache::build_runtime::{PackageCompression, PackageIdentity};
    use sha2::{Digest, Sha256};
    let rustlib = sysroot.join("lib/rustlib");
    fs::create_dir_all(&rustlib)?;
    let mut archives = std::collections::BTreeMap::new();
    let mut components = String::new();
    let mut installed = String::from("config_version = \"1\"\n");
    let mut channel = String::from("manifest-version = \"2\"\ndate = \"2026-11-22\"\n");
    let mut archive_bytes = 0;
    for (component, file, contents) in [
        ("rustc", "bin/rustc", &b"original compiler bytes"[..]),
        ("rust-std", "lib/libexample", &b"original runtime bytes"[..]),
    ] {
        use std::fmt::Write as _;
        let archive = root.join(format!("{component}.tar"));
        fs::write(&archive, rust_installer_fixture(component, file, contents)?)?;
        let compressed = Command::new("xz").arg("-c").arg(&archive).output()?;
        ensure!(compressed.status.success(), "fixture xz compression failed");
        let identity = PackageIdentity {
            sha256: Sha256::digest(&compressed.stdout).into(),
            compression: PackageCompression::Xz,
        };
        archive_bytes += compressed.stdout.len();
        let path = format!("/dist/2026-11-22/{component}-nightly-host.tar.xz");
        writeln!(components, "{component}-host")?;
        writeln!(
            installed,
            "[[components]]\npkg = \"{component}\"\ntarget = \"host\""
        )?;
        writeln!(
            channel,
            "[pkg.{component}]\nversion = \"1.102.0-nightly (abc 2026-11-21)\"\n[pkg.{component}.target.host]\navailable = true\nxz_url = \"https://other-mirror.example{path}\"\nxz_hash = \"{}\"",
            identity.checksum_hex()
        )?;
        archives.insert(path, compressed.stdout);
        let destination = sysroot.join(file);
        fs::create_dir_all(destination.parent().context("fixture parent")?)?;
        fs::write(destination, contents)?;
        fs::write(
            rustlib.join(format!("manifest-{component}-host")),
            format!("file:{file}\n"),
        )?;
    }
    fs::write(rustlib.join("components"), components)?;
    fs::write(rustlib.join("multirust-config.toml"), installed)?;
    fs::write(rustlib.join("multirust-channel-manifest.toml"), channel)?;
    Ok((archives, archive_bytes))
}

fn verify_provisioned_package_lookup(
    client: &NativeCacheClient,
    worker: &NativeCacheClient,
    installed: &InstallationManifest,
) -> Result<()> {
    let runtime = sccache::http_client::io_runtime()?;
    let resolved = runtime
        .block_on(client.lookup_rust_package(installed.source.identity))?
        .ok_or_else(|| anyhow::anyhow!("verified package lost"))?;
    assert_eq!(resolved.components, installed.components);
    assert_eq!(resolved.package, installed.package);
    let raw = runtime
        .block_on(client.lookup_package(installed.source.identity))?
        .context("original package absent")?;
    assert_eq!(raw.source, installed.source);
    assert_eq!(raw.tree, installed.package);
    assert!(
        runtime
            .block_on(worker.lookup_package(installed.source.identity))
            .is_err()
    );

    Ok(())
}

fn verify_package_payload_reuse(
    client: &NativeCacheClient,
    installed: &InstallationManifest,
) -> Result<sccache::build_runtime::TreeId> {
    // Explicit offers route to a worker; scheduler package ownership is not worker residency.
    let mut tree = installed.components["compiler"].clone();
    let path = TreePath::new(b"bin/rustc".to_vec())?;
    let entry = tree
        .entries
        .remove(&path)
        .ok_or_else(|| anyhow::anyhow!("installed compiler missing"))?;
    tree.entries
        .insert(TreePath::new(b"bin/renamed".to_vec())?, entry);
    let offer = client.offer_tree(&tree)?;
    for &blob in &offer.missing {
        client.upload(&offer, blob, &b"original compiler bytes"[..])?;
    }
    assert_eq!(client.commit_tree(offer.ticket)?, tree.id()?);
    client.close_tree(offer.ticket)?;
    tree.id()
}

fn verify_provisioned_tree_ownership(
    directory: &Path,
    installed: &InstallationManifest,
    projected: sccache::build_runtime::TreeId,
    tree_count: u64,
) -> Result<()> {
    // Worker-owned storage includes the original normalized archive tree,
    // every independently published component, and the explicit projection.
    let mut ids = std::collections::BTreeSet::from([installed.package, projected]);
    for component in installed.components.values() {
        ids.insert(component.id()?);
    }
    assert_eq!(tree_count, u64::try_from(ids.len())?);
    let store = NativeStore::open(directory)?;
    for id in ids {
        assert!(store.lookup_tree(id)?.is_some(), "worker lost tree {id:?}");
    }
    Ok(())
}

fn verify_invalid_rust_package(
    client: &NativeCacheClient,
    source: sccache::build_runtime::PackageSource,
    archive: &Path,
) -> Result<()> {
    use sccache::build_runtime::PackageSource;
    let runtime = sccache::http_client::io_runtime()?;
    assert!(
        runtime
            .block_on(client.lookup_rust_package(source.identity))?
            .is_none()
    );
    let wrong_size = PackageSource {
        size: source.size - 1,
        ..source
    };
    let error = runtime
        .block_on(client.import_rust_package(wrong_size, File::open(archive)?))
        .expect_err("declared archive size must match file");
    assert!(
        error
            .to_string()
            .contains("native file upload size mismatch")
    );
    let mut wrong = source;
    wrong.identity.sha256[0] ^= 1;
    assert!(
        runtime
            .block_on(client.import_rust_package(wrong, File::open(archive)?))
            .is_err()
    );
    assert!(
        runtime
            .block_on(client.lookup_rust_package(wrong.identity))?
            .is_none()
    );
    Ok(())
}

fn verify_invalid_package_locators(
    client: &NativeCacheClient,
    locator: &sccache::dist::native::PackageLocator,
    size: u64,
) -> Result<()> {
    use sccache::dist::native::PackageLocator;
    let runtime = sccache::http_client::io_runtime()?;
    assert!(
        runtime
            .block_on(client.acquire_package(&PackageLocator {
                upstream: "unknown".into(),
                ..locator.clone()
            }))
            .is_err()
    );
    assert!(
        runtime
            .block_on(client.acquire_package(&PackageLocator {
                expected_size: Some(size - 1),
                ..locator.clone()
            }))
            .is_err()
    );
    assert!(
        runtime
            .block_on(client.lookup_package(locator.identity))?
            .is_none()
    );
    Ok(())
}

fn installed_gcc_identity() -> Result<sccache::build_runtime::PackageIdentity> {
    use sccache::build_runtime::{PackageCompression, PackageIdentity};
    let installed = Command::new("/usr/bin/pacman")
        .args(["-Q", "gcc"])
        .output()?;
    ensure!(
        installed.status.success(),
        "test host must provide installed GCC"
    );
    let metadata = Command::new("/usr/bin/pacman")
        .args(["-Sp", "--print-format", "%n|%v|%a|%h|%r|%l", "gcc"])
        .output()?;
    ensure!(
        metadata.status.success(),
        "test requires synchronized GCC release metadata"
    );
    let release = String::from_utf8(metadata.stdout)?;
    let (_, fields) = release
        .split_once('|')
        .context("pacman GCC record missing")?;
    let values: Vec<_> = fields.trim().split('|').collect();
    ensure!(values.len() == 5, "unexpected GCC release record");
    let installed_version = String::from_utf8(installed.stdout)?
        .trim()
        .split_once(' ')
        .context("installed GCC version missing")?
        .1
        .to_owned();
    ensure!(
        values[0] == installed_version,
        "installed GCC differs from sync repository"
    );
    PackageIdentity::from_sha256_hex(values[2], PackageCompression::Zstd)
}

fn verify_system_sync(config: &Path) -> Result<()> {
    let discover = || {
        peer_command()
            .args(["native-sync-system", "--client-config"])
            .arg(config)
            .args([
                "--path",
                "/usr/bin/gcc",
                "--cache-dir",
                "/var/cache/pacman/pkg",
            ])
            .output()
    };
    let first = discover()?;
    ensure!(
        first.status.success(),
        "system sync failed: {}",
        String::from_utf8_lossy(&first.stderr)
    );
    let report: serde_json::Value = serde_json::from_slice(&first.stdout)?;
    assert_eq!(report["provisioned"][0]["name"], "gcc");
    assert_eq!(report["provisioned"][0]["reused"], false);
    assert_eq!(report["provisioned"][0]["transfer"], "local-original");
    let second = discover()?;
    ensure!(
        second.status.success(),
        "warm system sync failed: {}",
        String::from_utf8_lossy(&second.stderr)
    );
    let warm: serde_json::Value = serde_json::from_slice(&second.stdout)?;
    assert_eq!(warm["provisioned"][0]["reused"], true);
    assert_eq!(warm["provisioned"][0]["transfer"], "existing");
    Ok(())
}

fn verify_thin_archive_reuse(
    service: &LocalService,
    source: &Path,
    config: &Path,
    compile: &impl Fn([&str; 2], &str) -> Result<((String, String), Vec<u8>)>,
) -> Result<()> {
    // A GNU thin archive has no embedded object bytes. Recompiling the
    // external object must invalidate the bundled rlib even when the archive
    // itself (including all its headers and symbol index) is unchanged.
    let thin = source.join("one/libprobe.a");
    fs::remove_file(&thin)?;
    fs::copy(source.join("probe.o"), source.join("one/member.o"))?;
    let status = Command::new("/usr/bin/ar")
        .args(["crsT", "libprobe.a", "member.o"])
        .current_dir(source.join("one"))
        .status()?;
    ensure!(status.success(), "thin archive creation failed");
    let archive_bytes = fs::read(&thin)?;
    let ((thin_key, source_kind), first) = compile(["one", "two"], "link")?;
    assert_eq!(source_kind, "worker");
    assert!(archive_has_member(&first, b"member.o")?);
    fs::write(
        source.join("probe.c"),
        b"int native_value(void) { return 17; }",
    )?;
    let object = service
        .command(executable::sccache())
        .args(["/usr/bin/gcc", "-c", "probe.c", "-o", "one/member.o"])
        .current_dir(source)
        .env("SCCACHE_CONF", config)
        .output()?;
    ensure!(
        object.status.success(),
        "thin member compilation failed: {}",
        String::from_utf8_lossy(&object.stderr)
    );
    assert_eq!(fs::read(&thin)?, archive_bytes);
    let ((changed, source_kind), second) = compile(["one", "two"], "link")?;
    assert_eq!(source_kind, "worker");
    assert_ne!(changed, thin_key);
    assert_ne!(first, second);
    let ((same, source_kind), third) = compile(["one", "two"], "link")?;
    assert_eq!((same, source_kind), (changed, "hit".into()));
    assert_eq!(second, third);
    Ok(())
}

fn archive_has_member(bytes: &[u8], name: &[u8]) -> Result<bool> {
    let mut archive = ar::Archive::new(bytes);
    while let Some(entry) = archive.next_entry() {
        if entry?.header().identifier() == name {
            return Ok(true);
        }
    }
    Ok(false)
}

fn verify_catalog_namespace(
    service: &LocalService,
    root: &Path,
    rustc: &Path,
    private: &Path,
    visible: &Path,
) -> Result<()> {
    let before = service.stats()?;
    // Changing only whether the caller can reuse a verified digest must
    // preserve the exact action key, including in a fresh networkless CLI.
    let catalog = compiler_catalog_fixture(root, rustc)?;
    fs::write(
        &service.caller_config,
        format!(
            "client_side_mode = true\n[dist]\nnative_installation_catalogs = [{}]\n",
            serde_json::to_string(&catalog)?
        ),
    )?;
    let output = namespace_compilers(service, private, visible, rustc, true)?;
    let log = String::from_utf8_lossy(&output.stderr);
    ensure!(
        output.status.success(),
        "catalog-backed namespace compilation failed: {log}"
    );
    assert!(
        log.contains("verified installation memo: 1 files"),
        "catalog not used: {log}"
    );
    assert_eq!(
        fs::read(private.join("build/libprobe.rlib"))?,
        fs::read(private.join("rust-reference.rlib"))?
    );
    let counters = service.stats()?;
    assert!(counters.cache_hits.all() > before.cache_hits.all());
    assert_eq!(counters.cache_misses.all(), before.cache_misses.all());
    assert_eq!(counters.dist_compiles, before.dist_compiles);
    Ok(())
}

fn verify_native_compile_only_export(
    service: &LocalService,
    workspace: &Path,
    root: &Path,
) -> Result<()> {
    let target = root.join("compile-only");
    let run = || -> Result<()> {
        let output = native_fixture_command(service, workspace, root, FixtureFrontend::Build)?
            .args(["test", "--no-run", "--offline", "--target-dir"])
            .arg(&target)
            .output()?;
        ensure!(
            output.status.success(),
            "native compile-only export failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        Ok(())
    };
    run()?;
    let before = service.stats()?;
    let binaries =
        fs::read_dir(target.join("debug/tests"))?.collect::<std::io::Result<Vec<_>>>()?;
    ensure!(!binaries.is_empty(), "no published test executable");
    for binary in &binaries {
        let result = Command::new(binary.path())
            .current_dir(workspace)
            .output()?;
        ensure!(
            result.status.success(),
            "retained harness failed: {}",
            String::from_utf8_lossy(&result.stderr)
        );
    }
    fs::remove_dir_all(&target)?;
    run()?;
    let after = service.stats()?;
    assert_eq!(after.dist_compiles, before.dist_compiles);
    assert!(after.cache_hits.all() > before.cache_hits.all());
    Ok(())
}

fn set_fixture_metadata(path: &Path, time: u64, mode: u32) -> Result<()> {
    use std::{os::unix::fs::PermissionsExt as _, time::UNIX_EPOCH};
    fs::File::open(path)?
        .set_times(fs::FileTimes::new().set_modified(UNIX_EPOCH + Duration::from_secs(time)))?;
    fs::set_permissions(path, fs::Permissions::from_mode(mode))?;
    Ok(())
}

fn verify_rust_metadata_normalization(fixture: &DirectCompilerFixture<'_>) -> Result<()> {
    let cwd = fixture.cwd;
    // A proc macro branches on both metadata and existence. The file
    // is not a rustc dep-info source; the runtime observer must capture it.
    fs::write(
        cwd.join("meta_macro.rs"),
        br#"
extern crate proc_macro;
#[proc_macro]
pub fn value(_: proc_macro::TokenStream) -> proc_macro::TokenStream {
    use std::{os::unix::fs::PermissionsExt, time::UNIX_EPOCH};
    let meta = std::fs::metadata("sidecar").unwrap();
    let seconds = meta.modified().unwrap().duration_since(UNIX_EPOCH).unwrap().as_secs();
    format!("({seconds}u64, {}u32)", meta.permissions().mode() & 0o777).parse().unwrap()
}
"#,
    )?;
    fixture.run(
        &fixture.rustc,
        &[
            "--crate-name",
            "meta_macro",
            "--crate-type",
            "proc-macro",
            "--edition=2024",
            "meta_macro.rs",
            "-o",
            "libmeta_macro.so",
        ],
        None,
    )?;
    let sidecar = cwd.join("sidecar");
    fs::write(&sidecar, b"stable contents")?;
    set_fixture_metadata(&sidecar, 1_234_567_890, 0o600)?;
    fs::write(
        cwd.join("consumer.rs"),
        format!(
            "pub const VALUE: (u64, u32) = meta_macro::value!(); const _: () = assert!(VALUE.0 == {} && VALUE.1 == 0o644);\n",
            sccache::build_runtime::TreeTimestamp::COMPILER.seconds
        ),
    )?;
    let args = [
        "--crate-name",
        "consumer",
        "--crate-type",
        "rlib",
        "--edition=2024",
        "--extern",
        "meta_macro=libmeta_macro.so",
        "--emit=metadata",
        "consumer.rs",
        "-o",
        "consumer.rmeta",
    ];
    let first = fixture.run(&fixture.rustc, &args, None)?;
    let key = action_report(&first)?.0;
    let bytes = fs::read(cwd.join("consumer.rmeta"))?;
    set_fixture_metadata(&sidecar, 456, 0o644)?;
    fs::remove_file(cwd.join("consumer.rmeta"))?;
    let hit = fixture.run(&fixture.rustc, &args, None)?;
    assert_eq!(action_report(&hit)?, (key, "hit".into()));
    assert_eq!(fs::read(cwd.join("consumer.rmeta"))?, bytes);
    Ok(())
}

fn prepare_coverage_workspace(
    workspace: &Path,
    member: &Path,
    dependency: &Path,
    target: &Path,
) -> Result<()> {
    for source in [member, dependency] {
        fs::create_dir_all(source.join("src"))?;
    }
    fs::create_dir_all(target)?;
    fs::write(
        workspace.join("Cargo.toml"),
        "[workspace]\nmembers=['nested/member']\nresolver='3'\n",
    )?;
    fs::write(
        member.join("Cargo.toml"),
        "[package]\nname='coverage_workspace'\nversion='0.1.0'\nedition='2024'\n",
    )?;
    fs::write(
        dependency.join("Cargo.toml"),
        "[package]\nname='coverage_dependency'\nversion='0.1.0'\nedition='2024'\n",
    )?;
    fs::write(
        dependency.join("src/lib.rs"),
        "pub fn coverage_dependency_marker() -> u32 { 42 }\n",
    )?;
    fs::write(
        member.join("src/lib.rs"),
        "fn coverage_workspace_marker() -> u32 { coverage_dependency::coverage_dependency_marker() }\n#[test] fn probe() { assert_eq!(coverage_workspace_marker(), 42); }\n",
    )?;
    Ok(())
}

fn compiler() -> Result<PathBuf> {
    let sysroot = Command::new("rustc")
        .args(["--print", "sysroot"])
        .output()?;
    ensure!(sysroot.status.success(), "could not discover test sysroot");
    let rustc = PathBuf::from(String::from_utf8(sysroot.stdout)?.trim()).join("bin/rustc");
    Ok(rustc)
}

fn verify_trace_delivery(
    completed: &[serde_json::Value],
    delivered: &BTreeMap<u64, serde_json::Value>,
) -> Result<()> {
    assert!(
        !delivered.is_empty(),
        "automatic remote restoration must report delivery"
    );
    for (&job, receipt) in delivered {
        let publication = completed
            .iter()
            .find(|value| value["job"].as_u64() == Some(job))
            .context("delivery without commit")?;
        assert_eq!(receipt["worker"], publication["worker"]);
        let bytes = receipt["direct_bytes"]
            .as_u64()
            .context("missing direct bytes")?;
        let selected = receipt["selected_bytes"]
            .as_u64()
            .context("missing selected bytes")?;
        assert!(bytes <= selected);
        assert!(
            selected
                <= publication["result_bytes"]
                    .as_u64()
                    .context("missing result bytes")?
        );
        assert!(
            receipt["actual_client_completion_seconds"]
                .as_f64()
                .is_some_and(|seconds| seconds > 0.0)
        );
    }
    Ok(())
}

fn verify_trace_predictions(
    assignments: &BTreeMap<u64, serde_json::Value>,
    completed: &[serde_json::Value],
    cold: &serde_json::Value,
    class: &serde_json::Value,
) -> Result<()> {
    let mut estimate = None;
    let mut peak_result = 0_u64;
    let mut staging_observed = None;
    let mut previous_timing = cold["worker_timing"].clone();
    for value in completed.iter().skip(1) {
        let previous = std::mem::replace(&mut previous_timing, value["worker_timing"].clone());
        let previous_stage = staging_observed;
        if let Some(stage) = value["warm_staging_nanoseconds"].as_u64() {
            staging_observed = Some(previous_stage.map_or(stage, |old: u64| {
                if stage >= old {
                    old + (stage - old).div_ceil(4)
                } else {
                    old - (old - stage).div_ceil(4)
                }
            }));
        }
        if &value["class"] != class {
            continue;
        }
        let observed = value["execution_nanoseconds"]
            .as_u64()
            .context("missing real execution time")?;
        let job = value["job"].as_u64().context("missing completion job ID")?;
        let assignment = assignments.get(&job).context("missing allocation trace")?;
        assert_eq!(assignment["worker"], value["worker"]);
        assert_eq!(assignment["class"], value["class"]);
        let forecast_phase =
            verify_warm_placement_sample(value, assignment, &previous, previous_stage)?;
        if estimate.is_some() {
            assert!(
                forecast_phase["publication_nanoseconds"]
                    .as_u64()
                    .is_some_and(|ns| ns > 0)
            );
        }
        assert!(
            value["actual_publication_seconds"]
                .as_f64()
                .is_some_and(|seconds| seconds > 0.0)
        );
        assert!(observed > 0);
        let predicted = value["predicted_cost"]["execution_nanoseconds"]
            .as_u64()
            .context("missing action forecast")?;
        let previous: Option<(u64, usize)> = estimate;
        if let Some((learned, count)) = previous {
            assert_eq!(
                assignment["estimated_result_bytes"],
                peak_result + peak_result.div_ceil(4) + 65_536,
                "result retention forecast must reflect full output, even with zero negotiated upload"
            );
            if count >= 4 {
                assert_eq!(
                    predicted, learned,
                    "the learned command cost should replace the host prior"
                );
            }
            let smoothed = if observed >= learned {
                learned + (observed - learned).div_ceil(4)
            } else {
                learned - (learned - observed).div_ceil(4)
            };
            estimate = Some((smoothed, count + 1));
        } else {
            estimate = Some((observed, 1));
        }
        peak_result = peak_result.max(
            value["result_bytes"]
                .as_u64()
                .context("missing verified result size")?,
        );
    }
    Ok(())
}

fn verify_warm_placement_sample<'a>(
    value: &serde_json::Value,
    assignment: &'a serde_json::Value,
    previous: &serde_json::Value,
    previous_stage: Option<u64>,
) -> Result<&'a serde_json::Value> {
    let worker = value["worker"].as_str().context("missing worker address")?;
    assert_eq!(
        assignment["candidates"][worker]["missing_input_union_bytes"], 0,
        "warm closure must be recognized before the next heartbeat"
    );
    assert_eq!(assignment["candidates"][worker]["input_wire_bytes"], 0);
    assert_eq!(assignment["candidates"][worker]["archive_bytes"], 0);
    let stage = value["warm_staging_nanoseconds"]
        .as_u64()
        .context("warm staging sample missing")?;
    assert!(stage > 0);
    let forecast_phase = &assignment["candidates"][worker]["cost"]["phase"];
    // The exact current worker-wide prior comes from the preceding
    // authenticated commit, not the periodic heartbeat.
    assert_eq!(
        assignment["host_prior"]["execution_nanoseconds"],
        previous["execution_nanoseconds"]
    );
    assert_eq!(
        assignment["host_prior"]["phase"]["publication_nanoseconds"],
        previous["publication_nanoseconds"]
    );
    assert_eq!(
        assignment["host_prior"]["result_bytes"],
        previous["expected_result_bytes"]
    );
    let revision = value["worker_timing"]["revision"]
        .as_u64()
        .context("missing timing revision")?;
    assert!(
        revision
            > previous["revision"]
                .as_u64()
                .context("missing previous timing revision")?
    );
    if let Some(previous) = previous_stage {
        assert_eq!(forecast_phase["staging_nanoseconds"], previous);
    }
    assert!(
        value["publication_setup_nanoseconds"]
            .as_u64()
            .is_some_and(|ns| ns > 0)
    );
    Ok(forecast_phase)
}

fn assembler_fixture_spec(
    root_tree: &sccache::build_runtime::PreparedTree,
    source_tree: &sccache::build_runtime::PreparedTree,
) -> Result<ExecutionSpec> {
    Ok(ExecutionSpec {
        unkeyed_environment: std::collections::BTreeSet::new(),
        incremental_auxiliary: None,
        rust_argument_offset: None,
        incremental_toolchain: None,
        early_outputs: std::collections::BTreeSet::new(),
        compiler_result: None,
        working_inputs: std::collections::BTreeSet::default(),
        scratch: std::collections::BTreeSet::default(),
        platform: ContentId::of(PLATFORM.as_bytes()),
        root: ExecutionRoot::resolve(
            TreeRecipe {
                hardlinks: std::collections::BTreeSet::new(),
                directories: root_tree.manifest().root,
                layers: vec![
                    TreeLayer {
                        tree: root_tree.id(),
                        source: None,
                        destination: None,
                    },
                    TreeLayer {
                        tree: source_tree.id(),
                        source: None,
                        destination: Some(TreePath::new(b"src".to_vec())?),
                    },
                ],
            },
            &BTreeMap::from([
                (root_tree.id(), root_tree.manifest()),
                (source_tree.id(), source_tree.manifest()),
            ]),
        )?,
        mounts: BTreeMap::new(),
        command: CommandSpec {
            address_space: sccache::build_runtime::AddressSpaceLayout::Inherited,
            argv0: None,
            umask: 0o022,
            stdin: None,
            executable: BuildPath::new(b"/usr/bin/as".to_vec())?,
            arguments: [b"-o".as_slice(), b"object.o", b"/src/input.s"]
                .map(<[u8]>::to_vec)
                .to_vec(),
            cwd: BuildPath::new(b"/src".to_vec())?,
            environment: BTreeMap::new(),
        },
        outputs: BTreeMap::from([(
            "object".into(),
            OutputSpec {
                path: BuildPath::new(b"/src/object.o".to_vec())?,
                required: true,
                kind: sccache_build::OutputKind::File,
            },
        )]),
    })
}

fn verify_assembler_maintenance(
    fleet: &Fleet,
    client: &NativeCacheClient,
    root: &Path,
    spec: &ExecutionSpec,
    root_tree: &sccache::build_runtime::PreparedTree,
    source_tree: &sccache::build_runtime::PreparedTree,
    reference: &Path,
) -> Result<()> {
    use std::io::Read as _;
    let config = provisioning_config(root, fleet)?;
    let status = || -> Result<sccache::dist::SchedulerMaintenanceStatus> {
        let output = seed::service_command(executable::sccache())
            .args(["--peer", "cluster-status", "--client-config"])
            .arg(&config)
            .arg("--maintenance")
            .output()?;
        ensure!(
            output.status.success(),
            "maintenance status: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        Ok(serde_json::from_slice(&output.stdout)?)
    };
    let first = client.open_retention()?;
    let second = client.open_retention()?;
    let marker = root.join("maintenance-drain");
    fs::write(&marker, b"test")?;
    let pending = status()?;
    assert!(pending.requested && !pending.frozen && !pending.ready);
    assert_eq!(pending.build_retention_groups, 2);
    assert!(fleet.status()?.available_jobs > 0);

    let manifest = verify_cold_assembler_execution(
        client,
        spec,
        root_tree,
        source_tree,
        fleet.worker_address,
        reference,
        first,
    )?;
    client.close_retention(second)?;
    let Artifact::File { blob, .. } = &manifest.outputs["object"] else {
        anyhow::bail!("expected file output");
    };
    let mut retained = Vec::new();
    client
        .download_retained(first, *blob)?
        .read_to_end(&mut retained)?;
    assert_eq!(retained, fs::read(reference)?);
    assert!(!status()?.ready);
    verify_assembler_recipe_identity(client, spec, source_tree, &manifest)?;
    client.close_retention(first)?;
    wait_for(|| Ok(status()?.ready.then_some(())))?;
    assert_eq!(fleet.status()?.available_jobs, 0);
    assert!(client.open_retention().is_err());
    fs::remove_file(marker)?;
    assert!(!status()?.frozen);
    assert!(fleet.status()?.available_jobs > 0);
    Ok(())
}

fn verify_cold_assembler_execution(
    client: &NativeCacheClient,
    spec: &ExecutionSpec,
    root_tree: &sccache::build_runtime::PreparedTree,
    source_tree: &sccache::build_runtime::PreparedTree,
    worker_address: SocketAddr,
    reference: &Path,
    retention: sccache::build_runtime::wire::Ticket,
) -> Result<sccache::build_runtime::ResultManifest> {
    assert_eq!(
        client.admit(
            None,
            spec,
            ActionMode::Reuse,
            &std::collections::BTreeMap::new()
        )?,
        NativeAdmission::MissingInputs {
            trees: [root_tree.id(), source_tree.id()].into_iter().collect()
        },
    );
    let root_pin = client.push_tree(
        root_tree.manifest(),
        |id| root_tree.open_blob(id),
        Duration::from_secs(1),
    )?;
    let source_pin = client.push_tree(
        source_tree.manifest(),
        |_| -> Result<File> { anyhow::bail!("preseeded original must not upload its payload") },
        Duration::from_secs(1),
    )?;
    let NativeAdmission::Compile { ticket } = client.admit(
        None,
        spec,
        ActionMode::Reuse,
        &std::collections::BTreeMap::new(),
    )?
    else {
        anyhow::bail!("expected native miss");
    };
    client.close_tree(root_pin)?;
    client.close_tree(source_pin)?;
    let ScheduleReply::Assigned(allocation) = client.schedule(ticket, spec.clone())? else {
        anyhow::bail!("worker not allocated");
    };
    assert_eq!(allocation.routes.primary, worker_address);
    assert_eq!(
        client.schedule(ticket, spec.clone())?,
        ScheduleReply::Assigned(allocation.clone())
    );
    assert_eq!(
        client.run_worker(&allocation, Duration::from_secs(30), 1024 * 1024)?,
        NativeRunResult::Stored
    );
    let NativeStatus::Ready(manifest) = client.status(ticket)? else {
        anyhow::bail!("result not published");
    };
    let mut bytes = Vec::new();
    let Artifact::File { blob, .. } = &manifest.outputs["object"] else {
        anyhow::bail!("expected file output");
    };
    client.download_result(ticket, *blob, &mut bytes)?;
    assert_eq!(bytes, fs::read(reference)?);
    client.retain_result(retention, ticket, manifest.id()?)?;
    client.close(ticket)?;
    Ok(manifest)
}

fn verify_assembler_recipe_identity(
    client: &NativeCacheClient,
    spec: &ExecutionSpec,
    source_tree: &sccache::build_runtime::PreparedTree,
    manifest: &sccache::build_runtime::ResultManifest,
) -> Result<()> {
    let warm_pin = client.push_tree(
        source_tree.manifest(),
        |_| -> Result<File> { anyhow::bail!("warm tree must not reopen input content") },
        Duration::from_secs(1),
    )?;
    client.close_tree(warm_pin)?;
    let NativeAdmission::Hit {
        ticket: hit,
        manifest: cached,
    } = client.admit(
        None,
        spec,
        ActionMode::Reuse,
        &std::collections::BTreeMap::new(),
    )?
    else {
        anyhow::bail!("expected cache hit");
    };
    assert_eq!(&cached, manifest);
    client.close(hit)?;

    // A different transport recipe with exactly the same resolved tree must
    // hit the existing result without uploading the flattened tree.
    let mut flattened = spec.clone();
    flattened.root.recipe = TreeRecipe::union(spec.root.recipe.directories, [spec.root.id]);
    let NativeAdmission::Hit {
        ticket: flattened_hit,
        manifest: cached,
    } = client.admit(
        None,
        &flattened,
        ActionMode::Reuse,
        &std::collections::BTreeMap::new(),
    )?
    else {
        anyhow::bail!("equivalent flattened root missed the cache");
    };
    assert_eq!(&cached, manifest);
    client.close(flattened_hit)?;
    let mut reordered = spec.clone();
    reordered.root.recipe.layers.reverse();
    let NativeAdmission::Hit {
        ticket: reordered_hit,
        manifest: cached,
    } = client.admit(
        None,
        &reordered,
        ActionMode::Reuse,
        &std::collections::BTreeMap::new(),
    )?
    else {
        anyhow::bail!("equivalent reordered root missed the cache");
    };
    assert_eq!(&cached, manifest);
    client.close(reordered_hit)?;

    // A forged root cannot obtain a publication permit even when all
    // transport trees are already available to the scheduler.
    let mut forged = spec.clone();
    forged.root.id = sccache::build_runtime::TreeId([0xA5; 32]);
    assert!(
        client
            .admit(
                None,
                &forged,
                ActionMode::Reuse,
                &std::collections::BTreeMap::new()
            )
            .is_err()
    );
    Ok(())
}

struct AssemblerExecution<'a> {
    client: &'a NativeCacheClient,
    inputs: &'a [sccache::build_runtime::PreparedTree],
    spec: &'a ExecutionSpec,
    fleet: &'a Fleet,
    root: &'a Path,
    reference: &'a Path,
    delivered: PathBuf,
    destinations: BTreeMap<String, PathBuf>,
    policy: NativeBuildPolicy,
}

impl AssemblerExecution<'_> {
    fn verify_initial_hits(&self) -> Result<ExecutionSpec> {
        let (client, inputs, destinations, policy, delivered, reference, spec, fleet) = (
            self.client,
            self.inputs,
            &self.destinations,
            &self.policy,
            &self.delivered,
            self.reference,
            self.spec,
            self.fleet,
        );
        let hit = client.run_action(spec, inputs, destinations, policy)?;
        assert_eq!(hit.source, NativeBuildSource::Hit);
        assert!(hit.output.status.success());
        assert_eq!(fs::read(delivered)?, fs::read(reference)?);

        let mut second = spec.clone();
        second.command.arguments.insert(0, b"--64".to_vec());
        fs::remove_file(delivered)?;
        let miss = client.run_action(&second, inputs, destinations, policy)?;
        assert_eq!(miss.source, NativeBuildSource::Worker(fleet.worker_id));
        assert!(miss.output.status.success());
        assert_eq!(fs::read(delivered)?, fs::read(reference)?);
        let hit = client.run_action(&second, inputs, destinations, policy)?;
        assert_eq!(hit.source, NativeBuildSource::Hit);

        Ok(second)
    }

    fn verify_selective_output(&self) -> Result<()> {
        let (client, inputs, destinations, policy, root, spec, fleet) = (
            self.client,
            self.inputs,
            &self.destinations,
            &self.policy,
            self.root,
            self.spec,
            self.fleet,
        );
        // Output selection is a delivery policy, not an execution/cache identity.
        // The assembler produces a separate listing file in addition to its
        // object. An immutable input cannot be declared as a writable file
        // output, so exercise selection using two actual generated outputs.
        let mut selective = spec.clone();
        selective
            .command
            .arguments
            .insert(0, b"-al=listing.txt".to_vec());
        selective.outputs.insert(
            "intermediate".into(),
            OutputSpec {
                path: BuildPath::new(b"/src/listing.txt".to_vec())?,
                required: true,
                kind: sccache_build::OutputKind::File,
            },
        );
        let intermediate = root.join("delivered-listing.txt");
        let first = client
            .run_action(&selective, inputs, destinations, policy)
            .context("selective assembler listing compilation")?;
        assert_eq!(first.source, NativeBuildSource::Worker(fleet.worker_id));
        assert!(first.output.status.success());
        assert!(!intermediate.exists());
        let mut all = destinations.clone();
        all.insert("intermediate".into(), intermediate.clone());
        let second_result = client.run_action(&selective, inputs, &all, policy)?;
        assert_eq!(second_result.source, NativeBuildSource::Hit);
        assert!(second_result.output.status.success());
        assert!(fs::read_to_string(&intermediate)?.contains("repeated original assembly content"));

        Ok(())
    }

    fn verify_refresh(&self, second: &ExecutionSpec) -> Result<()> {
        let (client, inputs, destinations, policy, delivered, reference, fleet) = (
            self.client,
            self.inputs,
            &self.destinations,
            &self.policy,
            &self.delivered,
            self.reference,
            self.fleet,
        );
        // Repeated real executions of the same command family exercise the
        // scheduler's learned service time rather than its worker-wide prior.
        let remote_refresh = NativeBuildPolicy {
            mode: ActionMode::Refresh,
            ..policy.clone()
        };
        for _ in 0..4 {
            let result = client.run_action(second, inputs, destinations, &remote_refresh)?;
            assert_eq!(result.source, NativeBuildSource::Worker(fleet.worker_id));
            assert!(result.output.status.success());
            assert_eq!(fs::read(delivered)?, fs::read(reference)?);
        }

        Ok(())
    }

    fn verify_directory_output(&self) -> Result<()> {
        let (client, inputs, policy, root, reference, spec, fleet) = (
            self.client,
            self.inputs,
            &self.policy,
            self.root,
            self.reference,
            self.spec,
            self.fleet,
        );
        // The same worker can declare a complete directory result, including
        // live input files at the original logical output root. The scheduler
        // retains leaf content; both miss and hit materialize a private tree.
        let mut directory = spec.clone();
        directory.outputs = BTreeMap::from([(
            "codegen".into(),
            OutputSpec {
                path: BuildPath::new(b"/src".to_vec())?,
                required: true,
                kind: sccache_build::OutputKind::Tree,
            },
        )]);
        let generated = root.join("generated-codegen");
        let tree_destinations = BTreeMap::from([("codegen".into(), generated.clone())]);
        let result = client.run_action(&directory, inputs, &tree_destinations, policy)?;
        assert_eq!(result.source, NativeBuildSource::Worker(fleet.worker_id));
        assert!(result.output.status.success());
        assert_eq!(fs::read(generated.join("object.o"))?, fs::read(reference)?);
        let source_bytes = fs::read(generated.join("input.s"))?;
        assert!(
            client
                .run_action(&directory, inputs, &tree_destinations, policy)
                .is_err()
        );
        fs::remove_dir_all(&generated)?;
        let result = client.run_action(&directory, inputs, &tree_destinations, policy)?;
        assert_eq!(result.source, NativeBuildSource::Hit);
        assert_eq!(fs::read(generated.join("object.o"))?, fs::read(reference)?);
        assert_eq!(fs::read(generated.join("input.s"))?, source_bytes);

        directory.outputs.get_mut("codegen").context("output")?.kind =
            sccache_build::OutputKind::GeneratedTree;
        fs::remove_dir_all(&generated)?;
        let result = client.run_action(&directory, inputs, &tree_destinations, policy)?;
        assert_eq!(result.source, NativeBuildSource::Worker(fleet.worker_id));
        assert_eq!(fs::read(generated.join("object.o"))?, fs::read(reference)?);
        assert!(!generated.join("input.s").exists());
        fs::remove_dir_all(&generated)?;
        let result = client.run_action(&directory, inputs, &tree_destinations, policy)?;
        assert_eq!(result.source, NativeBuildSource::Hit);
        assert_eq!(fs::read(generated.join("object.o"))?, fs::read(reference)?);
        assert_eq!(fs::read_dir(&generated)?.count(), 1);

        Ok(())
    }

    fn verify_unavailable(&self, second: &ExecutionSpec) -> Result<()> {
        let (client, inputs, destinations, policy, delivered, fleet) = (
            self.client,
            self.inputs,
            &self.destinations,
            &self.policy,
            &self.delivered,
            self.fleet,
        );
        // An incompatible worker platform must not cause client execution or publication.
        let mut unavailable = second.clone();
        unavailable.platform = ContentId::of(b"no compatible remote worker");
        fs::remove_file(delivered)?;
        let error = client
            .run_action(&unavailable, inputs, destinations, policy)
            .err()
            .context("missing worker unexpectedly executed")?;
        assert!(format!("{error:#}").contains("native worker unavailable"));
        assert!(!delivered.exists());
        assert_eq!(fleet.status()?.in_progress, 0);

        Ok(())
    }

    fn verify_failure(&self) -> Result<()> {
        let (client, inputs, destinations, policy, spec, fleet) = (
            self.client,
            self.inputs,
            &self.destinations,
            &self.policy,
            self.spec,
            self.fleet,
        );
        // A failed closed compiler action is an ordinary cacheable
        // terminal outcome, with no producer artifacts.
        let mut invalid = spec.clone();
        invalid
            .command
            .arguments
            .push(b"--invalid-native-test-flag".to_vec());
        let cold = client.run_action(&invalid, inputs, destinations, policy)?;
        assert_eq!(cold.source, NativeBuildSource::Worker(fleet.worker_id));
        assert!(!cold.output.status.success());
        assert_ne!(cold.output.stderr, [] as [u8; 0]);
        assert!(cold.manifest.is_none());
        assert!(!self.delivered.exists());
        let warm = client.run_action(&invalid, inputs, destinations, policy)?;
        assert_eq!(warm.source, NativeBuildSource::Hit);
        assert_eq!(warm.output.status, cold.output.status);
        assert_eq!(warm.output.stdout, cold.output.stdout);
        assert_eq!(warm.output.stderr, cold.output.stderr);
        assert!(warm.manifest.is_none());
        assert!(!self.delivered.exists());
        let mut refresh = policy.clone();
        refresh.mode = ActionMode::Refresh;
        let fresh = client.run_action(&invalid, inputs, destinations, &refresh)?;
        assert_eq!(fresh.source, NativeBuildSource::Worker(fleet.worker_id));
        assert_eq!(fresh.output.status, cold.output.status);
        let warm = client.run_action(&invalid, inputs, destinations, policy)?;
        assert_eq!(warm.source, NativeBuildSource::Hit);
        assert_eq!(warm.output.stderr, fresh.output.stderr);
        // Changing the command to a valid invocation must reuse its
        // independently cached successful result.
        let valid = client.run_action(spec, inputs, destinations, policy)?;
        assert_eq!(valid.source, NativeBuildSource::Hit);
        assert!(valid.output.status.success());
        assert_eq!(fs::read(&self.delivered)?, fs::read(self.reference)?);
        Ok(())
    }
}

fn verify_gcc_stdin_driver(fixture: &DirectCompilerFixture<'_>, cc: &Path) -> Result<()> {
    let cwd = fixture.cwd;
    // The compound driver planner must consume and hash the same stdin
    // bytes as the worker, including project and system header closure.
    let source =
        b"#include <stdio.h>\n#include \"issue553.h\"\nint main(void) { return VALUE != 42; }\n";
    let args = ["-x", "c", "-I", ".", "-", "-o", "stdin-program"];
    let first = fixture.run(cc, &args, Some(source))?;
    let (key, origin) = action_report(&first)?;
    assert_eq!(origin, "worker");
    let bytes = fs::read(cwd.join("stdin-program"))?;
    fs::remove_file(cwd.join("stdin-program"))?;
    let hit = fixture.run(cc, &args, Some(source))?;
    assert_eq!(action_report(&hit)?, (key, "hit".into()));
    assert_eq!(fs::read(cwd.join("stdin-program"))?, bytes);
    let changed = fixture.run(cc, &args, Some(b"int main(void) { return 7; }"))?;
    assert_eq!(action_report(&changed)?.1, "worker");
    assert_eq!(
        Command::new(cwd.join("stdin-program")).status()?.code(),
        Some(7)
    );

    fs::write(cwd.join("probe.S"), b".byte 1\n")?;
    for (input, output, stdin) in [
        ("/dev/null", "/dev/null", None),
        ("probe.S", "version.o", None),
        ("-", "version-stdin.o", Some(&b".byte 2\n"[..])),
    ] {
        let version = fixture.run(
            cc,
            &[
                "-Wa,--version",
                "-c",
                "-x",
                "assembler-with-cpp",
                input,
                "-o",
                output,
            ],
            stdin,
        )?;
        action_report(&version)?;
        assert!(String::from_utf8_lossy(&version.stdout).contains("GNU assembler"));
        if output != "/dev/null" {
            assert!(!cwd.join(output).exists());
        }
    }
    // A genuine stdin assembly compile still has a required object.
    let object = fixture.run(
        cc,
        &["-x", "assembler-with-cpp", "-c", "-", "-o", "stdin-asm.o"],
        Some(b".byte 42\n"),
    )?;
    action_report(&object)?;
    assert_ne!(fs::read(cwd.join("stdin-asm.o"))?, [] as [u8; 0]);
    Ok(())
}

fn verify_guarded_assembly(fixture: &DirectCompilerFixture<'_>, cc: &Path) -> Result<()> {
    let cwd = fixture.cwd;
    let service = fixture.service;
    // Distinct guarded sources that preprocess to no assembler tokens must
    // use one action. Include debug and non-executable-stack flags from
    // ordinary assembly builds; retain the caller's dependency file.
    let before_empty = service.stats()?;
    for (name, body) in [
        (
            "guarded-a",
            ".pushsection .note.GNU-stack, \"\", %progbits\n.popsection\n#if 0\n.byte 1\n#endif\n",
        ),
        (
            "guarded-b",
            "#if 0\n.byte 2\n#endif\n.pushsection .note.GNU-stack, \"\", %progbits\n.popsection\n",
        ),
    ] {
        let source = format!("{name}.S");
        let object = format!("{name}.o");
        let dep = format!("{name}.d");
        fs::write(cwd.join(&source), body)?;
        fixture.run(
            cc,
            &[
                "-g",
                "-Wa,-g",
                "-Wa,--noexecstack",
                "-MD",
                "-MF",
                &dep,
                "-c",
                &source,
                "-o",
                &object,
            ],
            None,
        )?;
        assert!(fs::read_to_string(cwd.join(dep))?.contains(&source));
    }
    assert_eq!(
        fs::read(cwd.join("guarded-a.o"))?,
        fs::read(cwd.join("guarded-b.o"))?
    );
    let after_empty = service.stats()?;
    assert_eq!(
        after_empty.cache_hits.all() - before_empty.cache_hits.all(),
        1
    );
    assert_eq!(
        after_empty.dist_compiles.values().sum::<usize>()
            - before_empty.dist_compiles.values().sum::<usize>(),
        1
    );
    fs::write(cwd.join("guarded-b.S"), ".byte 2\n")?;
    fixture.run(
        cc,
        &[
            "-g",
            "-Wa,-g",
            "-Wa,--noexecstack",
            "-MD",
            "-MF",
            "guarded-b.d",
            "-c",
            "guarded-b.S",
            "-o",
            "guarded-b.o",
        ],
        None,
    )?;
    assert_ne!(
        fs::read(cwd.join("guarded-a.o"))?,
        fs::read(cwd.join("guarded-b.o"))?
    );

    Ok(())
}

fn verify_compound_driver(fixture: &DirectCompilerFixture<'_>, cc: &Path) -> Result<()> {
    let cwd = fixture.cwd;
    // CMake and configure invoke the driver with sources and linking in
    // the same action. Intermediate objects are produced by that action.
    fs::write(cwd.join("value header.h"), b"#define VALUE 42\n")?;
    fs::write(
        cwd.join("value.c"),
        b"#include \"value header.h\"\nint value(void) { return VALUE; }\n",
    )?;
    fixture.run(cc, &["main.c", "value.c", "-o", "compound"], None)?;
    assert!(Command::new(cwd.join("compound")).status()?.success());
    let original = fs::read(cwd.join("compound"))?;
    fs::remove_file(cwd.join("compound"))?;
    fixture.run(cc, &["main.c", "value.c", "-o", "compound"], None)?;
    assert_eq!(fs::read(cwd.join("compound"))?, original);
    fs::write(cwd.join("value header.h"), b"#define VALUE 43\n")?;
    fixture.run(cc, &["main.c", "value.c", "-o", "compound"], None)?;
    assert_eq!(Command::new(cwd.join("compound")).status()?.code(), Some(1));
    fs::write(cwd.join("value header.h"), b"#define VALUE 42\n")?;
    fs::write(
        cwd.join("probe.cc"),
        b"#include <string>\nint main() { return std::string(\"test\").size() != 4; }\n",
    )?;
    fixture.run(
        Path::new("/usr/bin/g++"),
        &["probe.cc", "-o", "compound-cxx"],
        None,
    )?;
    assert!(Command::new(cwd.join("compound-cxx")).status()?.success());
    if Path::new("/usr/bin/clang").is_file() {
        fixture.run(
            Path::new("/usr/bin/clang"),
            &["main.c", "value.c", "-o", "compound-clang"],
            None,
        )?;
        assert!(Command::new(cwd.join("compound-clang")).status()?.success());
    }

    fixture.run(cc, &["-c", "main.c", "-o", "main.o"], None)?;
    fixture.run(cc, &["-fPIC", "-c", "value.c", "-o", "value.o"], None)?;
    fixture.run(cc, &["-shared", "value.o", "-o", "libvalue.so"], None)?;
    let link = [
        "main.o",
        "-L.",
        "-lvalue",
        "-Wl,-rpath,$ORIGIN",
        "-Wl,-Map=app.map",
        "-o",
        "app",
    ];
    fixture.run(cc, &link, None)?;
    assert!(Command::new(cwd.join("app")).status()?.success());
    assert!(cwd.join("app.map").is_file());
    let first = fs::read(cwd.join("app"))?;
    fs::remove_file(cwd.join("app"))?;
    fs::remove_file(cwd.join("app.map"))?;
    fixture.run(cc, &link, None)?;
    assert_eq!(fs::read(cwd.join("app"))?, first);
    assert!(cwd.join("app.map").is_file());

    Ok(())
}

fn verify_rust_stream_delivery(fixture: &DirectCompilerFixture<'_>) -> Result<()> {
    let cwd = fixture.cwd;
    let rustc = fixture.rustc.as_path();
    fs::create_dir(cwd.join("xtask"))?;
    fs::create_dir(cwd.join("rust-bin"))?;
    fs::write(cwd.join("xtask/main.rs"), b"fn main() {}\n")?;
    fixture.run(
        rustc,
        &[
            "--crate-name",
            "xtask",
            "--crate-type=bin",
            "--emit=link,dep-info",
            "--out-dir",
            "rust-bin",
            "xtask/main.rs",
        ],
        None,
    )?;
    assert!(Command::new(cwd.join("rust-bin/xtask")).status()?.success());
    let source = b"pub fn value() -> u32 { 42 }\n";
    fs::write(cwd.join("input.rs"), source)?;
    fixture.run(
        rustc,
        &[
            "--crate-type=rlib",
            "--emit=metadata",
            "-o",
            "custom.rmeta",
            "input.rs",
        ],
        None,
    )?;
    assert_ne!(fs::read(cwd.join("custom.rmeta"))?, [] as [u8; 0]);
    let rustix = [
        "--crate-type=rlib",
        "--emit=metadata",
        "-o",
        "rustix_test_can_compile",
        "-",
    ];
    fixture.run(rustc, &rustix, Some(source))?;
    assert_ne!(
        fs::read(cwd.join("rustix_test_can_compile"))?,
        [] as [u8; 0]
    );
    let stdout_args = ["--crate-type=rlib", "--emit=metadata", "-o", "-", "-"];
    let stream = fixture.run(rustc, &stdout_args, Some(source))?.stdout;
    assert_ne!(stream, [] as [u8; 0]);
    let stream_out = cwd.join("stream-out");
    fs::create_dir(&stream_out)?;
    let explicit_stream = fixture.run(
        rustc,
        &[
            "--crate-type=rlib",
            "--emit=metadata=-",
            "--out-dir",
            "stream-out",
            "-",
        ],
        Some(source),
    )?;
    assert_ne!(explicit_stream.stdout, [] as [u8; 0]);
    assert_eq!(fs::read_dir(stream_out)?.count(), 0);

    assert_eq!(
        fixture.run(rustc, &stdout_args, Some(source))?.stdout,
        stream
    );
    assert_ne!(
        fixture
            .run(
                rustc,
                &stdout_args,
                Some(b"pub fn different() -> u64 { 7 }\n")
            )?
            .stdout,
        stream
    );
    fixture.run(
        rustc,
        &[
            "--crate-name",
            "autocfg_probe",
            "--crate-type=lib",
            "--out-dir",
            ".",
            "--emit=llvm-ir",
            "-",
        ],
        Some(source),
    )?;
    assert!(fs::read_to_string(cwd.join("autocfg_probe.ll"))?.contains("value"));
    verify_rust_explicit_emit_paths(fixture)?;
    Ok(())
}

fn prepare_assembler_trees(
    source_dir: &Path,
    input: &Path,
    include_path: PathBuf,
    reference: &Path,
) -> Result<(
    sccache::build_runtime::PreparedTree,
    sccache::build_runtime::PreparedTree,
)> {
    ensure!(
        Command::new("/usr/bin/as")
            .current_dir(source_dir)
            .arg("-o")
            .arg(reference)
            .arg(input)
            .status()?
            .success(),
        "local assembler failed"
    );
    let mut discovery = ToolchainPackageBuilder::new();
    discovery.add_executable_and_deps("/usr/bin/as".into(), &[], Path::new("/"))?;
    let root_tree = discovery.into_native_mapping()?.prepare()?;
    let mut mapping = MappedTree::new(root_tree.manifest().root);
    mapping.add_file(
        TreePath::new(b"input.s".to_vec())?,
        input.to_path_buf(),
        MappedMetadata::Preserve,
    )?;
    mapping.add_file(
        TreePath::new(b"input.inc".to_vec())?,
        include_path,
        MappedMetadata::Preserve,
    )?;
    let source_tree = mapping.prepare()?;
    Ok((root_tree, source_tree))
}

fn verify_reconstructed_packages(
    worker_directory: &Path,
    packages: &[sccache::build_runtime::PackageReceipt],
) -> Result<()> {
    let store = NativeStore::open(worker_directory)?;
    let policy = sccache::build_runtime::PackagePolicy::normalized_archive(
        100_000,
        1 << 32,
        5 << 30,
        1 << 26,
    )?;
    for receipt in packages {
        let reconstructed = store
            .lookup_package(receipt.source.identity, policy)?
            .context("worker did not reconstruct original archive")?;
        assert_eq!(reconstructed.tree().id(), receipt.tree);
        assert_eq!(reconstructed.source(), receipt.source);
        let missing = reconstructed
            .tree()
            .manifest()
            .blobs()?
            .into_iter()
            .map(|(id, size)| sccache::build_runtime::BlobRef { id, size })
            .collect::<Vec<_>>();
        assert!(
            store
                .plan_package_downloads(
                    &missing,
                    8,
                    u64::MAX,
                    sccache::build_runtime::PackageTransferCost::default()
                )?
                .is_empty(),
            "worker retained redundant archive"
        );
    }
    Ok(())
}

fn seed_worker_only_inputs(
    root: &Path,
    root_tree: &sccache::build_runtime::PreparedTree,
    source_tree: &sccache::build_runtime::PreparedTree,
    present_data: (sccache::build_runtime::BlobRef, &[u8]),
    missing_data: (sccache::build_runtime::BlobRef, &[u8]),
    peer_source: bool,
    input: &Path,
) -> Result<BTreeMap<ContentId, u64>> {
    let (present, include) = present_data;
    let (missing, assembly) = missing_data;
    let mut worker_only = root_tree.manifest().blobs()?;
    worker_only.insert(present.id, present.size);
    {
        let directory = root.join("worker-store");
        let store =
            NativeStore::open_managed(sccache::CACHE_EPOCH, &directory, &directory, space())?;
        root_tree.import(&store)?;
        let retention = NativeStore::blob_retention_manifest(present)?;
        store.publish_tree(&retention, vec![store.stage_expected(present, include)?])?;
        assert!(store.lookup_tree(source_tree.id())?.is_none());
    }
    let peer_root = root.join("peer");
    if peer_source {
        fs::create_dir(&peer_root)?;
        let directory = peer_root.join("worker-store");
        let store =
            NativeStore::open_managed(sccache::CACHE_EPOCH, &directory, &directory, space())?;
        let retention = NativeStore::blob_retention_manifest(missing)?;
        store.publish_tree(&retention, vec![store.stage_expected(missing, assembly)?])?;
        // The only accessible copy is on the non-compiling peer. Any attempt
        // to request this input from the original provider must fail.
        fs::remove_file(input)?;
    }
    Ok(worker_only)
}

fn open_scheduler_catalog(directory: &Path) -> Result<sccache::build_runtime::ResultCatalog> {
    sccache::build_runtime::ResultCatalog::open(directory, sccache::CACHE_EPOCH, 64 * 1024 * 1024)
}

fn verify_worker_only_restart(
    verification: &WorkerOnlyVerification<'_>,
    pass: usize,
    action: sccache::build_runtime::ActionKey,
    action_keys: &[sccache::build_runtime::ActionKey],
) -> Result<()> {
    use sccache::build_runtime::BlobRef;
    let (root, worker_only, missing, object, peer_source, input, source_tree) = (
        verification.root,
        verification.worker_only,
        verification.missing,
        verification.object,
        verification.peer_source,
        verification.input,
        verification.source_tree,
    );
    let scheduler = open_scheduler_catalog(&root.join("scheduler-index"))?;
    let worker = NativeStore::open(&root.join("worker-store"))?;
    for (&id, &size) in worker_only {
        assert!(worker.open_available_blob(BlobRef { id, size })?.is_some());
    }
    assert!(worker.open_available_blob(missing)?.is_some());
    assert!(worker.lookup_tree(source_tree)?.is_some());
    assert!(worker.open_available_blob(object)?.is_some());
    for &key in action_keys {
        assert!(scheduler.lookup(key)?.is_some());
    }
    if pass == 1 && !peer_source {
        fs::remove_file(input)?;
    }
    if pass == 2 {
        assert!(scheduler.lookup(action)?.is_some());
        assert_eq!(worker.stats()?.actions, 2);
    }
    Ok(())
}

struct WorkerOnlyVerification<'a> {
    root: &'a Path,
    worker_only: &'a BTreeMap<ContentId, u64>,
    missing: sccache::build_runtime::BlobRef,
    object: sccache::build_runtime::BlobRef,
    peer_source: bool,
    input: &'a Path,
    source_tree: sccache::build_runtime::TreeId,
}

fn start_fixture_scheduler(
    root: &Path,
    config: &scheduler::Config,
    cluster: &sccache_peer_identity::PeerConfig,
    scheduler_url: &url::Url,
    listeners: [TcpListener; 2],
) -> Result<(
    Process,
    std::sync::Arc<sccache_cluster_identity::PeerCredentials>,
    sccache_cluster_identity::ClusterHttpClient,
)> {
    let address = listeners[0].local_addr()?;
    let mut process = Process::start(
        root,
        "scheduler",
        config,
        &listeners,
        config.traces.is_some(),
    )?;
    drop(listeners);
    let peer = wait_for(|| {
        process.check()?;
        Ok(sccache::dist::cluster::open_peer(
            cluster.clone(),
            scheduler_url,
            sccache_cluster_identity::Role::Node,
            || Ok(CLIENT_TOKEN.to_owned()),
        )
        .ok())
    })?;
    let transport = sccache_cluster_identity::ClusterHttpClient::new(
        peer.current()?.as_ref(),
        cluster.scheduler_id,
        sccache_cluster_identity::Role::Scheduler,
        address,
    )?;
    Ok((process, peer, transport))
}

fn start_fixture_worker(
    root: &Path,
    worker_config: &server::Config,
    worker_listener: TcpListener,
    scheduler_process: &mut Process,
    transport: &sccache_cluster_identity::ClusterHttpClient,
) -> Result<Process> {
    let status = || fetch_status(transport);
    let mut worker_process = Process::start(
        root,
        "server",
        worker_config,
        std::slice::from_ref(&worker_listener),
        worker_config.traces.is_some(),
    )?;
    drop(worker_listener);
    wait_for(|| {
        scheduler_process.check()?;
        worker_process.check()?;
        Ok(status()
            .ok()
            .filter(|status| status.num_servers == 1 && status.available_jobs > 0))
    })?;
    Ok(worker_process)
}

fn fixture_scheduler_config(
    root: &Path,
    trace_endpoint: Option<&str>,
    cluster_directory: PathBuf,
    scheduler_address: SocketAddr,
    native_cache: scheduler::NativeCacheConfig,
) -> scheduler::Config {
    scheduler::Config {
        timeouts: None,
        cas_codec: None,
        traces: trace_endpoint.map(|endpoint| trace_config(root, endpoint, "scheduler")),
        cluster_directory,
        public_addr: scheduler_address,
        node_token_auth: Some(scheduler::NodeTokenAuth::Token {
            token: CLIENT_TOKEN.into(),
        }),
        node_identity_auth: scheduler::NodeIdentityAuth::Token {
            token: WORKER_TOKEN.into(),
        },
        maintenance_drain_file: Some(root.join("maintenance-drain")),
        dashboard: None,
        native_cache,
    }
}

fn prepare_fixture_stores(
    storage: &mut seed::FixtureStorage,
    worker_directory: &Path,
    scratch: PathBuf,
) -> Result<()> {
    storage.track_store(worker_directory.to_path_buf(), Some(scratch));
    seed::initialize(worker_directory, space())?;
    Ok(())
}

fn configure_fixture_worker(
    mut worker_config: server::Config,
    execution_timeout_secs: u64,
    trace_endpoint: Option<&str>,
    root: &Path,
) -> Result<server::Config> {
    worker_config
        .native_worker
        .execution
        .as_mut()
        .context("native execution config missing")?
        .execution_timeout_secs = execution_timeout_secs;
    worker_config.traces = trace_endpoint.map(|endpoint| trace_config(root, endpoint, "worker"));
    Ok(worker_config)
}

fn verify_scheduler_cli_status(service: &LocalService) -> Result<()> {
    let status = service
        .command(executable::sccache())
        .arg("--dist-status")
        .output()?;
    ensure!(status.status.success(), "native status command failed");
    let status: sccache::server::DistInfo = serde_json::from_slice(&status.stdout)?;
    let sccache::server::DistInfo::SchedulerStatus(_, status) = status else {
        anyhow::bail!("native scheduler status did not authenticate: {status:?}");
    };
    assert_eq!(status.num_servers, 2);
    Ok(())
}

fn verify_expired_cargo_leases(root: &Path) -> Result<()> {
    for entry in fs::read_dir(root)? {
        let entry = entry?;
        if entry
            .file_name()
            .to_string_lossy()
            .starts_with("sccache-cargo-")
        {
            assert_eq!(
                fs::read_dir(entry.path())?.count(),
                0,
                "expired lease remained"
            );
        }
    }
    Ok(())
}

const GCC_DEPENDENCY_CASES: &[(&[&str], &str, Option<&str>)] = &[
    (
        &["-O2", "-Wall", "-c", "header.c", "-o", "header.o"],
        "header.o",
        None,
    ),
    (
        &["-O2", "-Wall", "header.c", "-o", "header"],
        "header",
        None,
    ),
    (
        &[
            "-O2",
            "-Wall",
            "-Wp,-MMD,header.d",
            "header.c",
            "-o",
            "header-dep",
        ],
        "header-dep",
        Some("header.d"),
    ),
    (
        &[
            "-O2",
            "-Wall",
            "-Wp,-MMD,header-obj.d",
            "-c",
            "header.c",
            "-o",
            "header-dep.o",
        ],
        "header-dep.o",
        Some("header-obj.d"),
    ),
    (
        &[
            "-O2",
            "-Wall",
            "-MMD",
            "-MF",
            "driver.d",
            "header.c",
            "-o",
            "header-driver",
        ],
        "header-driver",
        Some("driver.d"),
    ),
    (
        &[
            "-O2",
            "-Wall",
            "-Xpreprocessor",
            "-MMD",
            "-Wp,implicit.d,-MF,actual.d,-MP",
            "header.c",
            "-o",
            "header-mixed",
        ],
        "header-mixed",
        Some("actual.d"),
    ),
];

fn verify_rust_explicit_emit_paths(fixture: &DirectCompilerFixture<'_>) -> Result<()> {
    let cwd = fixture.cwd;
    let rustc = fixture.rustc.as_path();
    fixture.run(
        rustc,
        &[
            "--crate-type=rlib",
            "--emit=metadata,dep-info",
            "-o",
            "multi",
            "input.rs",
        ],
        None,
    )?;
    assert!(cwd.join("libmulti.rmeta").is_file());
    assert!(cwd.join("multi.d").is_file());
    fixture.run(
        rustc,
        &[
            "--crate-type=rlib",
            "--emit=metadata=explicit.meta,llvm-ir=explicit.ll",
            "input.rs",
        ],
        None,
    )?;
    assert!(cwd.join("explicit.meta").is_file());
    assert!(cwd.join("explicit.ll").is_file());
    Ok(())
}

fn native_test_assembler_inputs(root: &Path) -> Result<(PathBuf, PathBuf, PathBuf)> {
    let source = root.join("source");
    fs::create_dir(&source)?;
    let input = source.join("input.s");
    let include = source.join("input.inc");
    fs::write(
        &input,
        b".text\n.globl entry\nentry:\n.include \"input.inc\"\n",
    )?;
    fs::write(&include, b".byte 1, 2, 3, 4\n")?;
    Ok((source, input, include))
}

// These actions have independent execution identities and destinations, and
// do not require a separate installation or receipt catalog for each case.
#[test]
#[ignore = "requires Linux Bubblewrap, GNU assembler, shell, coreutils and ldd"]
fn native_action_result_contracts() -> Result<()> {
    type Stage = (
        &'static str,
        fn(&Path, &Fleet, &NativeCacheClient) -> Result<()>,
    );
    let temp = tempfile::tempdir()?;
    let root = temp.path();
    let start = Instant::now();
    let collector = TraceCollector::start()?;
    let fleet = Fleet::start_with_trace(
        root,
        BTreeMap::new(),
        sccache::build_runtime::PackageTransferCost::default(),
        Some(&collector.endpoint),
        120,
    )?;
    let client = NativeCacheClient::new(
        &fleet.cache_url,
        sccache::dist::cluster::PeerTransport::new(std::sync::Arc::clone(&fleet.peer)),
        Duration::from_secs(10),
        1024 * 1024,
    )?;
    eprintln!("native action fleet setup: {:.2?}", start.elapsed());
    let stage_root = tempfile::tempdir_in(root)?;
    let start = Instant::now();
    native_declared_command_cli(
        stage_root.path(),
        &fleet,
        &collector,
        &fixture_worker_name(root)?,
    )?;
    eprintln!(
        "native action declared command CLI: {:.2?}",
        start.elapsed()
    );
    let stages: [Stage; 3] = [
        (
            "test baseline and scope",
            native_test_execution_refreshes_and_reuses_verified_results,
        ),
        (
            "exact script tree",
            native_exact_script_replays_verified_tree_and_diagnostics,
        ),
        (
            "replaced append result",
            native_test_reuse_rejects_replaced_result_before_append_delivery,
        ),
    ];
    for (name, stage) in stages {
        let stage_root = tempfile::tempdir_in(root)?;
        let start = Instant::now();
        stage(stage_root.path(), &fleet, &client).context(name)?;
        eprintln!("native action {name}: {:.2?}", start.elapsed());
    }
    drop(client);
    fleet.finish()?;
    Ok(())
}

fn declared_command_toolchain(root: &Path) -> Result<BTreeMap<String, serde_json::Value>> {
    // Capture only the actual interpreter, tool and their dynamic dependencies.
    // Each first-level directory is a separate immutable mount.
    let toolchain = root.join("toolchain");
    let mut files = std::collections::BTreeSet::new();
    for executable in [
        "/usr/bin/sh",
        "/usr/bin/touch",
        "/usr/bin/stat",
        "/usr/bin/sleep",
    ] {
        files.insert(PathBuf::from(executable));
        let ldd = Command::new("ldd").arg(executable).output()?;
        ensure!(ldd.status.success(), "fixture toolchain discovery failed");
        for token in std::str::from_utf8(&ldd.stdout)?.split_whitespace() {
            if token.starts_with('/') {
                files.insert(PathBuf::from(token));
            }
        }
    }
    let mut mounts = BTreeMap::new();
    for file in files {
        let relative = file.strip_prefix("/")?;
        let top = relative
            .components()
            .next()
            .context("missing toolchain root")?
            .as_os_str();
        let destination = toolchain.join(relative);
        fs::create_dir_all(destination.parent().context("missing tool parent")?)?;
        fs::copy(&file, destination)?;
        mounts.insert(
            format!("/{}", top.to_string_lossy()),
            serde_json::json!({"source":toolchain.join(top)}),
        );
    }
    Ok(mounts)
}

fn declared_command_manifest(root: &Path) -> Result<(PathBuf, serde_json::Value)> {
    let mut mounts = declared_command_toolchain(root)?;
    let source = root.join("source");
    fs::create_dir(&source)?;
    fs::write(source.join("input"), b"fixture\n")?;
    fs::write(root.join("stdin"), b"declared stdin\n")?;
    mounts.insert("/src".into(), serde_json::json!({"source":source}));
    let manifest = serde_json::json!({
        "reproducible": true,
        "executable": "/usr/bin/sh",
        "arguments": ["-c", "set -eu; if test -e optional; then echo failed >&2; exit 7; fi; IFS= read -r data < input; IFS= read -r supplied; printf '%s:%s:%s' \"$PREFIX\" \"$data\" \"$supplied\" > /out/generated; /usr/bin/stat -c %Y input > /out/timestamp; if test -x input; then printf executable > /out/mode; else printf ordinary > /out/mode; fi; /usr/bin/touch -d @12345 /out/generated /out/timestamp /out/mode /out; printf 'stdout\\n'; printf 'stderr\\n' >&2"],
        "cwd": "/src",
        "environment": {"LC_ALL":"C", "PREFIX":"generated"},
        "umask": 23,
        "mounts": mounts,
        "directories": ["/out"],
        "scratch": [],
        "stdin": "stdin",
        "outputs": {"tree": {"path":"/out", "destination":"first", "kind":"Tree", "required":true}},
        "receipt": "first.json"
    });
    Ok((source, manifest))
}

fn native_declared_command_cli(
    root: &Path,
    fleet: &Fleet,
    collector: &TraceCollector,
    worker_name: &str,
) -> Result<()> {
    let (source, mut manifest) = declared_command_manifest(root)?;
    let mut service = LocalService::start_configured(
        root,
        fleet,
        Some(trace_config(
            root,
            &collector.endpoint,
            "declared-command-client",
        )),
        CompilerAliases::default(),
        None,
        ConnectionLimits::default(),
    )?;
    let path = root.join("action.json");
    let run = |declaration: &serde_json::Value| -> Result<std::process::Output> {
        fs::write(&path, serde_json::to_vec(declaration)?)?;
        Ok(service
            .command(executable::sccache())
            .env("SCCACHE_LOG", "error")
            .arg("--native-action")
            .arg(&path)
            .output()?)
    };
    verify_failed_command_preparation(root, collector, &manifest, run)?;
    let cold = run(&manifest)?;
    ensure!(
        cold.status.success(),
        "command failed: {}",
        String::from_utf8_lossy(&cold.stderr)
    );
    assert_eq!(cold.stdout, b"stdout\n");
    assert_eq!(cold.stderr, b"stderr\n");
    let first: serde_json::Value = serde_json::from_slice(&fs::read(root.join("first.json"))?)?;
    assert_eq!(first["cache_hit"], false);
    assert_eq!(
        fs::read(root.join("first/generated"))?,
        b"generated:fixture:declared stdin"
    );
    let relocated = root.join("relocated");
    fs::create_dir(&relocated)?;
    fs::copy(source.join("input"), relocated.join("input"))?;
    // Independent checkouts need not have the same source or directory mtime.
    let times = std::fs::FileTimes::new().set_modified(std::time::UNIX_EPOCH);
    fs::File::open(relocated.join("input"))?.set_times(times)?;
    fs::File::open(&relocated)?.set_times(times)?;
    manifest["mounts"]["/src"]["source"] = serde_json::to_value(&relocated)?;
    manifest["outputs"]["tree"]["destination"] = "second".into();
    manifest["receipt"] = "second.json".into();
    let hit = run(&manifest)?;
    ensure!(
        hit.status.success(),
        "replay failed: {}",
        String::from_utf8_lossy(&hit.stderr)
    );
    assert_eq!(hit.stdout, cold.stdout);
    assert_eq!(hit.stderr, cold.stderr);
    let second: serde_json::Value = serde_json::from_slice(&fs::read(root.join("second.json"))?)?;
    assert_eq!(second["cache_hit"], true);
    assert_eq!(second["action"], first["action"]);
    assert_eq!(second["result"], first["result"]);
    assert_eq!(
        capture_exact_directory(&root.join("first"))?.id(),
        capture_exact_directory(&root.join("second"))?.id()
    );
    verify_declared_command_traces(
        collector,
        first["action"].as_str().context("missing action receipt")?,
        worker_name,
        fleet.worker_id,
    )?;
    verify_declared_command_input_changes(root, &relocated, &mut manifest, &first, &cold, run)?;
    verify_failed_command_trace(collector)?;
    verify_interrupted_declared_command(root, fleet, &service, &path, &mut manifest, run)?;
    service.stop()?;
    Ok(())
}

fn verify_failed_command_preparation(
    root: &Path,
    collector: &TraceCollector,
    manifest: &serde_json::Value,
    run: impl Fn(&serde_json::Value) -> Result<std::process::Output>,
) -> Result<()> {
    let mut invalid = manifest.clone();
    invalid["mounts"]["/src"]["source"] = "missing-command-input".into();
    let failed = run(&invalid)?;
    assert!(!failed.status.success());
    assert!(!root.join("first").exists());
    assert!(!root.join("first.json").exists());
    let failed_root = |span: &opentelemetry_proto::tonic::trace::v1::Span| {
        span.name == "compile"
            && span.parent_span_id.is_empty()
            && trace_attribute(span, "sccache.compiler").as_deref() == Some("sh")
            && trace_attribute(span, "sccache.outcome").as_deref() == Some("failed")
            && trace_attribute(span, "sccache.abort_reason").is_some()
    };
    let spans = collector.collect(|spans| {
        spans.iter().any(|root| {
            failed_root(root)
                && spans.iter().any(|span| {
                    span.name == "mapped_input_capture" && span.trace_id == root.trace_id
                })
        })
    })?;
    let failed = spans
        .iter()
        .find(|span| failed_root(span))
        .context("missing failed preparation trace")?;
    assert!(
        !spans
            .iter()
            .any(|span| span.name == "worker_job" && span.trace_id == failed.trace_id)
    );
    Ok(())
}

fn failed_command_trace_ready(spans: &[opentelemetry_proto::tonic::trace::v1::Span]) -> bool {
    spans.iter().any(|span| {
        span.name == "compile"
            && span.parent_span_id.is_empty()
            && trace_attribute(span, "sccache.compiler").as_deref() == Some("sh")
            && trace_attribute(span, "sccache.outcome").as_deref() == Some("failed")
            && trace_attribute(span, "sccache.exit_code").as_deref() == Some("7")
            && trace_attribute(span, "sccache.diagnostic").as_deref() == Some("failed\n")
            && trace_attribute(span, "sccache.abort_reason").is_none()
    })
}

fn verify_failed_command_trace(collector: &TraceCollector) -> Result<()> {
    collector.collect(failed_command_trace_ready)?;
    Ok(())
}

fn declared_command_trace_ready(
    spans: &[opentelemetry_proto::tonic::trace::v1::Span],
    action: &str,
) -> bool {
    ["worker", "hit"].iter().all(|outcome| {
        spans.iter().any(|span| {
            span.name == "native_stage"
                && trace_attribute(span, "sccache.action_key").as_deref() == Some(action)
                && trace_attribute(span, "sccache.stage").as_deref() == Some("command")
                && trace_attribute(span, "sccache.outcome").as_deref() == Some(*outcome)
                && spans.iter().any(|root| {
                    root.name == "compile"
                        && root.parent_span_id.is_empty()
                        && root.trace_id == span.trace_id
                })
                && spans.iter().any(|capture| {
                    capture.name == "mapped_input_capture" && capture.trace_id == span.trace_id
                })
                && (*outcome == "hit"
                    || spans
                        .iter()
                        .any(|job| job.name == "worker_job" && job.trace_id == span.trace_id))
        })
    })
}

fn verify_declared_command_traces(
    collector: &TraceCollector,
    action: &str,
    worker_name: &str,
    worker_id: sccache_peer_identity::PeerId,
) -> Result<()> {
    let spans = collector.collect(|spans| declared_command_trace_ready(spans, action))?;
    assert_declared_command_traces(&spans, action, worker_name, worker_id)
}

fn assert_declared_command_traces(
    spans: &[opentelemetry_proto::tonic::trace::v1::Span],
    action: &str,
    worker_name: &str,
    worker_id: sccache_peer_identity::PeerId,
) -> Result<()> {
    let stage_for = |outcome| {
        spans.iter().find(|span| {
            span.name == "native_stage"
                && trace_attribute(span, "sccache.action_key").as_deref() == Some(action)
                && trace_attribute(span, "sccache.outcome").as_deref() == Some(outcome)
        })
    };
    let worker = stage_for("worker").context("missing declared command worker span")?;
    let hit = stage_for("hit").context("missing declared command cache hit span")?;
    assert_ne!(worker.trace_id, hit.trace_id);
    assert_eq!(
        trace_attribute(worker, "sccache.worker").as_deref(),
        Some(worker_name)
    );
    assert_eq!(
        trace_attribute(worker, "sccache.worker_id"),
        Some(worker_id.to_string())
    );
    for (stage, outcome) in [(worker, "worker"), (hit, "hit")] {
        let root = spans
            .iter()
            .find(|span| {
                span.name == "compile"
                    && span.trace_id == stage.trace_id
                    && span.parent_span_id.is_empty()
            })
            .context("missing command request root")?;
        assert_eq!(
            trace_attribute(root, "sccache.action_key").as_deref(),
            Some(action)
        );
        assert_eq!(
            trace_attribute(root, "sccache.outcome").as_deref(),
            Some(outcome)
        );
        assert_eq!(
            spans
                .iter()
                .any(|span| span.name == "worker_job" && span.trace_id == root.trace_id),
            outcome == "worker"
        );
    }
    Ok(())
}

fn verify_interrupted_declared_command(
    root: &Path,
    fleet: &Fleet,
    service: &LocalService,
    path: &Path,
    manifest: &mut serde_json::Value,
    run: impl Fn(&serde_json::Value) -> Result<std::process::Output>,
) -> Result<()> {
    manifest["arguments"] = serde_json::json!([
        "-c",
        "set -eu; printf partial > /out/generated; /usr/bin/sleep 5; printf complete > /out/generated; /usr/bin/touch -d @12345 /out/generated /out"
    ]);
    manifest["stdin"] = serde_json::Value::Null;
    manifest["outputs"]["tree"]["destination"] = "interrupted".into();
    manifest["receipt"] = "interrupted.json".into();
    wait_for(|| Ok((fleet.status()?.in_progress == 0).then_some(())))?;
    fs::write(path, serde_json::to_vec(manifest)?)?;
    let mut child = service
        .command(executable::sccache())
        .env("SCCACHE_LOG", "error")
        .arg("--native-action")
        .arg(path)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()?;
    // Observe actual scheduler admission before disconnecting the CLI.
    let admitted = wait_for(|| Ok((fleet.status()?.in_progress > 0).then_some(())));
    let killed = child.kill();
    let status = child.wait();
    admitted?;
    killed?;
    assert!(!status?.success());
    wait_for(|| Ok((fleet.status()?.in_progress == 0).then_some(())))?;
    assert!(!root.join("interrupted").exists());
    assert!(!root.join("interrupted.json").exists());
    // Exactly the same action must execute, then become reusable only after
    // its complete output has been verified and published.
    let retry = run(manifest)?;
    ensure!(
        retry.status.success(),
        "{}",
        String::from_utf8_lossy(&retry.stderr)
    );
    let receipt: serde_json::Value =
        serde_json::from_slice(&fs::read(root.join("interrupted.json"))?)?;
    assert_eq!(receipt["cache_hit"], false);
    assert_eq!(fs::read(root.join("interrupted/generated"))?, b"complete");
    manifest["outputs"]["tree"]["destination"] = "recovered".into();
    manifest["receipt"] = "recovered.json".into();
    let hit = run(manifest)?;
    ensure!(
        hit.status.success(),
        "{}",
        String::from_utf8_lossy(&hit.stderr)
    );
    let recovered: serde_json::Value =
        serde_json::from_slice(&fs::read(root.join("recovered.json"))?)?;
    assert_eq!(recovered["cache_hit"], true);
    assert_eq!(recovered["result"], receipt["result"]);
    assert_eq!(fs::read(root.join("recovered/generated"))?, b"complete");
    Ok(())
}

fn verify_declared_command_input_changes(
    root: &Path,
    relocated: &Path,
    manifest: &mut serde_json::Value,
    first: &serde_json::Value,
    cold: &std::process::Output,
    run: impl Fn(&serde_json::Value) -> Result<std::process::Output>,
) -> Result<()> {
    use std::os::unix::fs::PermissionsExt as _;
    let times = std::fs::FileTimes::new().set_modified(std::time::UNIX_EPOCH);
    let execute = |manifest: &mut serde_json::Value,
                   name: &str,
                   expected: &[u8],
                   mode: &[u8],
                   timestamp: i64|
     -> Result<()> {
        manifest["outputs"]["tree"]["destination"] = name.into();
        manifest["receipt"] = format!("{name}.json").into();
        let output = run(manifest)?;
        ensure!(
            output.status.success(),
            "{name}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert_eq!(output.stdout, cold.stdout);
        assert_eq!(output.stderr, cold.stderr);
        let receipt: serde_json::Value =
            serde_json::from_slice(&fs::read(root.join(format!("{name}.json")))?)?;
        assert_eq!(receipt["cache_hit"], false);
        assert_ne!(receipt["action"], first["action"]);
        assert_eq!(fs::read(root.join(name).join("generated"))?, expected);
        assert_eq!(fs::read(root.join(name).join("mode"))?, mode);
        assert_eq!(
            fs::read_to_string(root.join(name).join("timestamp"))?,
            format!("{timestamp}\n")
        );
        Ok(())
    };
    // Change one semantic input at a time; each real execution must observe
    // it and retain the normalized timestamp even on a separate cold worker.
    let stable = sccache::build_runtime::TreeTimestamp::COMPILER.seconds;
    manifest["environment"]["PREFIX"] = "changed".into();
    execute(
        manifest,
        "environment",
        b"changed:fixture:declared stdin",
        b"ordinary",
        stable,
    )?;
    fs::set_permissions(relocated.join("input"), fs::Permissions::from_mode(0o755))?;
    execute(
        manifest,
        "permissions",
        b"changed:fixture:declared stdin",
        b"executable",
        stable,
    )?;
    fs::write(relocated.join("input"), b"new data\n")?;
    execute(
        manifest,
        "data",
        b"changed:new data:declared stdin",
        b"executable",
        stable,
    )?;
    fs::write(root.join("stdin"), b"new stdin\n")?;
    execute(
        manifest,
        "stdin-change",
        b"changed:new data:new stdin",
        b"executable",
        stable,
    )?;
    fs::File::open(relocated.join("input"))?.set_times(times)?;
    manifest["mounts"]["/src"]["timestamps"] = "preserve".into();
    execute(
        manifest,
        "exact-time",
        b"changed:new data:new stdin",
        b"executable",
        0,
    )?;
    verify_declared_toolchain_changes(root, manifest, execute)?;
    fs::write(relocated.join("optional"), b"present")?;
    manifest["outputs"]["tree"]["destination"] = "failed".into();
    manifest["receipt"] = "failed.json".into();
    let failure = run(manifest)?;
    assert_eq!(failure.status.code(), Some(7));
    assert_eq!(failure.stderr, b"failed\n");
    assert!(!root.join("failed").exists());
    assert!(!root.join("failed.json").exists());
    Ok(())
}

fn verify_declared_toolchain_changes(
    root: &Path,
    manifest: &mut serde_json::Value,
    execute: impl Fn(&mut serde_json::Value, &str, &[u8], &[u8], i64) -> Result<()>,
) -> Result<()> {
    // Replace a tool at the same logical path, without changing its invocation.
    let bin = root.join("toolchain/usr/bin");
    let stat = bin.join("stat");
    fs::write(&stat, b"#!/usr/bin/sh\nprintf '42\\n'\n")?;
    execute(
        manifest,
        "tool-change",
        b"changed:new data:new stdin",
        b"executable",
        42,
    )?;
    fs::copy("/usr/bin/stat", &stat)?;

    // Replace the declared interpreter itself. Its new implementation changes
    // the environment delivered to the same script, not just the input digest.
    let shell = bin.join("sh");
    let real_shell = bin.join("sh-real");
    fs::copy(&shell, &real_shell)?;
    fs::write(
        &shell,
        b"#!/usr/bin/sh-real\nexport PREFIX=interpreter\nexec /usr/bin/sh-real \"$@\"\n",
    )?;
    execute(
        manifest,
        "interpreter-change",
        b"interpreter:new data:new stdin",
        b"executable",
        0,
    )?;
    fs::rename(&real_shell, &shell)?;
    Ok(())
}

fn native_test_execution_refreshes_and_reuses_verified_results(
    root: &Path,
    fleet: &Fleet,
    client: &NativeCacheClient,
) -> Result<()> {
    use sccache::{
        build_runtime::{
            ActionFingerprint,
            test_runtime::{
                TestAttempt, TestCase, TestDecision, TestId, TestInventory, TestReuse,
                TestRunReason,
            },
        },
        dist::native::NativeTestAction,
    };

    let (source, input, include) = native_test_assembler_inputs(root)?;
    let reference = root.join("reference.o");
    let (root_tree, source_tree) = prepare_assembler_trees(&source, &input, include, &reference)?;
    let spec = assembler_fixture_spec(&root_tree, &source_tree)?;
    let source = source_tree.id();
    let inputs = [root_tree, source_tree];
    let destinations = BTreeMap::from([("object".into(), root.join("result.o"))]);
    let policy = exact_reuse_fixture_policy();
    let id = TestId {
        binary: "fixture".into(),
        name: "assembly".into(),
    };
    let scope = ActionFingerprint {
        schema: "native-test-policy-v1".into(),
        components: BTreeMap::from([("ci/provider".into(), ContentId::of(b"original"))]),
    };
    let case = TestCase::new(id.clone(), &spec, TestReuse::Exact)?;
    let attempt = |name: &[u8]| TestAttempt {
        run: ContentId::of(name),
        source,
    };
    let first = TestInventory::new(&scope, attempt(b"first"), [case.clone()])?;
    let execute = |inventory, baseline, force_full| {
        client.run_test(
            NativeTestAction {
                inventory,
                test: &id,
                baseline,
                force_full,
                spec: &spec,
                inputs: &inputs,
                destinations: &destinations,
            },
            &policy,
        )
    };
    let result = execute(&first, None, false)?;
    assert_eq!(
        result.decision,
        TestDecision::Run(TestRunReason::MissingBaseline)
    );
    assert_eq!(
        result.execution.source,
        NativeBuildSource::Worker(fleet.worker_id)
    );
    assert_eq!(fs::read(&destinations["object"])?, fs::read(&reference)?);
    let baseline =
        first.merge([first.shard([result.receipt.context("missing success receipt")?])?])?;
    let second = TestInventory::new(&scope, attempt(b"second"), [case.clone()])?;
    fs::remove_file(&destinations["object"])?;
    let result = execute(&second, Some(&baseline), false)?;
    assert!(matches!(result.decision, TestDecision::Reuse(_)));
    assert_eq!(result.execution.source, NativeBuildSource::Hit);
    assert_eq!(fs::read(&destinations["object"])?, fs::read(&reference)?);
    second.merge([second.shard([result.receipt.context("missing verified hit receipt")?])?])?;
    let mut changed_scope = scope;
    changed_scope
        .components
        .insert("ci/provider".into(), ContentId::of(b"changed"));
    let third = TestInventory::new(&changed_scope, attempt(b"third"), [case])?;
    let result = execute(&third, Some(&baseline), false)?;
    assert_eq!(
        result.decision,
        TestDecision::Run(TestRunReason::ScopeChanged)
    );
    assert_eq!(
        result.execution.source,
        NativeBuildSource::Worker(fleet.worker_id)
    );
    assert!(result.receipt.is_some());
    Ok(())
}

// Explicitly reproducible script fixture. This qualifies the existing
// generic action contract, not arbitrary build.rs purity or automatic
// relocation of host paths.
const EXACT_SCRIPT: &str = r#"
set -eu
IFS= read -r value < input
if test -e optional; then exit 7; fi
printf '%s%s' "$PREFIX" "$value" > out/generated.rs
/usr/bin/ln out/generated.rs out/alias.rs
/usr/bin/ln -s generated.rs out/link.rs
/usr/bin/ln -P out/link.rs out/symlink-alias.rs
/usr/bin/touch -d @12345 out/generated.rs
/usr/bin/touch -h -d @12345 out/link.rs
/usr/bin/touch -d @12345 out
printf 'cargo::rustc-env=GENERATED=%s/generated.rs\n' "$OUT_DIR"
printf 'script diagnostic\n' >&2
"#;

fn exact_script_spec(
    root: &sccache::build_runtime::PreparedTree,
    source: &sccache::build_runtime::PreparedTree,
) -> Result<ExecutionSpec> {
    let mut spec = assembler_fixture_spec(root, source)?;
    spec.command = CommandSpec {
        address_space: sccache::build_runtime::AddressSpaceLayout::Inherited,
        argv0: None,
        umask: 0o027,
        stdin: None,
        executable: BuildPath::new(b"/usr/bin/sh".to_vec())?,
        arguments: vec![b"-c".to_vec(), EXACT_SCRIPT.as_bytes().to_vec()],
        cwd: BuildPath::new(b"/src".to_vec())?,
        environment: BTreeMap::from([
            (b"PREFIX".to_vec(), b"generated ".to_vec()),
            (b"OUT_DIR".to_vec(), b"/src/out".to_vec()),
            (b"LC_ALL".to_vec(), b"C".to_vec()),
        ]),
    };
    spec.outputs = BTreeMap::from([(
        "generated".into(),
        OutputSpec {
            path: BuildPath::new(b"/src/out".to_vec())?,
            required: true,
            kind: sccache_build::OutputKind::Tree,
        },
    )]);
    Ok(spec)
}

fn capture_exact_directory(path: &Path) -> Result<sccache::build_runtime::PreparedTree> {
    sccache::build_runtime::PreparedTree::capture_directory(
        &File::open(path)?,
        &mut || Ok(()),
        |_, _| Ok(None),
    )
}

fn exact_script_oracle(
    root: &Path,
) -> Result<(sccache::build_runtime::PreparedTree, std::process::Output)> {
    use std::os::unix::process::CommandExt as _;
    fs::create_dir_all(root.join("out"))?;
    set_fixture_metadata(&root.join("out"), 12345, 0o755)?;
    fs::write(root.join("input"), b"fixture\n")?;
    let mut command = Command::new("/usr/bin/sh");
    command
        .args(["-c", EXACT_SCRIPT])
        .current_dir(root)
        .env_clear()
        .envs([
            ("PREFIX", "generated "),
            ("OUT_DIR", "/src/out"),
            ("LC_ALL", "C"),
        ]);
    // SAFETY: set the independent reference process's mask before exec.
    unsafe {
        command.pre_exec(|| {
            libc::umask(0o027);
            Ok(())
        });
    }
    let output = command.output()?;
    ensure!(
        output.status.success(),
        "local script fixture failed: {output:?}"
    );
    Ok((capture_exact_directory(&root.join("out"))?, output))
}

fn native_exact_script_replays_verified_tree_and_diagnostics(
    root: &Path,
    fleet: &Fleet,
    client: &NativeCacheClient,
) -> Result<()> {
    let mut discovery = ToolchainPackageBuilder::new();
    for executable in ["/usr/bin/sh", "/usr/bin/ln", "/usr/bin/touch"] {
        discovery.add_executable_and_deps(executable.into(), &[], Path::new("/"))?;
    }
    let toolchain = discovery.into_native_mapping()?.prepare()?;
    let source = root.join("script-source");
    fs::create_dir_all(source.join("out"))?;
    set_fixture_metadata(&source.join("out"), 12345, 0o755)?;
    fs::write(source.join("input"), b"fixture\n")?;
    let input = capture_exact_directory(&source)?;
    let spec = exact_script_spec(&toolchain, &input)?;
    let (reference, expected) = exact_script_oracle(&root.join("oracle"))?;
    let destination = root.join("script-generated");
    let destinations = BTreeMap::from([("generated".into(), destination.clone())]);
    let policy = exact_reuse_fixture_policy();
    let inputs = [toolchain, input];
    let cold = client.run_action(&spec, &inputs, &destinations, &policy)?;
    assert_eq!(cold.source, NativeBuildSource::Worker(fleet.worker_id));
    let manifest = cold.manifest.context("missing script result")?;
    let Artifact::Tree(generated) = &manifest.outputs["generated"] else {
        anyhow::bail!("missing exact generated tree");
    };
    assert_eq!(generated, reference.manifest());
    assert_eq!(cold.output.stdout, expected.stdout);
    assert_eq!(cold.output.stderr, expected.stderr);
    assert_eq!(capture_exact_directory(&destination)?.id(), reference.id());
    fs::remove_dir_all(&destination)?;
    let replay = client.run_action(&spec, &inputs, &destinations, &policy)?;
    assert_eq!(replay.source, NativeBuildSource::Hit);
    assert_eq!(replay.manifest.as_ref(), Some(&manifest));
    assert_eq!(replay.output.stdout, expected.stdout);
    assert_eq!(replay.output.stderr, expected.stderr);
    assert_eq!(capture_exact_directory(&destination)?.id(), reference.id());

    // A changed environment is a different action; it must not replay old
    // generated files, even though all filesystem inputs are identical.
    fs::remove_dir_all(&destination)?;
    let mut changed = spec;
    changed
        .command
        .environment
        .insert(b"PREFIX".to_vec(), b"changed ".to_vec());
    let result = client.run_action(&changed, &inputs, &destinations, &policy)?;
    assert_eq!(result.source, NativeBuildSource::Worker(fleet.worker_id));
    assert_eq!(
        fs::read(destination.join("generated.rs"))?,
        b"changed fixture"
    );
    // A newly present negative dependency is part of the exact source tree.
    fs::remove_dir_all(&destination)?;
    fs::write(source.join("optional"), b"present")?;
    let next = capture_exact_directory(&source)?;
    let failed = exact_script_spec(&inputs[0], &next)?;
    let failure = client.run_action(&failed, &[inputs[0].clone(), next], &destinations, &policy)?;
    assert_eq!(failure.output.status.code(), Some(7));
    assert!(failure.manifest.is_none());
    assert!(!destination.exists());
    Ok(())
}

fn nonhermetic_append_fixture() -> Result<(ExecutionSpec, [sccache::build_runtime::PreparedTree; 2])>
{
    let mut discovery = ToolchainPackageBuilder::new();
    discovery.add_executable_and_deps("/usr/bin/sh".into(), &[], Path::new("/"))?;
    discovery.add_executable_and_deps("/usr/bin/head".into(), &[], Path::new("/"))?;
    let root_tree = discovery.into_native_mapping()?.prepare()?;
    let mut source = MappedTree::new(root_tree.manifest().root);
    source.add_directory(TreePath::new(b"src".to_vec())?)?;
    let source_tree = source.prepare()?;
    let mut spec = assembler_fixture_spec(&root_tree, &source_tree)?;
    // Deliberately nonhermetic output makes two successful executions of the
    // exact same admitted action produce different result identities.
    spec.command.executable = BuildPath::new(b"/usr/bin/sh".to_vec())?;
    spec.command.arguments = [
        b"-c".as_slice(),
        b"exec /usr/bin/head -c 32 /dev/urandom > /src/object.o",
    ]
    .map(<[u8]>::to_vec)
    .to_vec();
    spec.outputs
        .get_mut("object")
        .context("missing output")?
        .kind = sccache_build::OutputKind::AppendFile;
    Ok((spec, [root_tree, source_tree]))
}

const fn exact_reuse_fixture_policy() -> NativeBuildPolicy {
    NativeBuildPolicy {
        mode: ActionMode::Reuse,
        timeout: Duration::from_secs(30),
        renewal_interval: Duration::from_secs(1),
        max_result_bytes: 16 * 1024 * 1024,
        delivery_umask: None,
        relocate_split_dwarf: false,
        gcov_delivery: None,
        planned_dep_info: None,
    }
}

fn native_test_reuse_rejects_replaced_result_before_append_delivery(
    root: &Path,
    fleet: &Fleet,
    client: &NativeCacheClient,
) -> Result<()> {
    use sccache::{
        build_runtime::{
            ActionFingerprint,
            test_runtime::{
                TestAttempt, TestCase, TestDecision, TestId, TestInventory, TestReuse,
                TestRunReason,
            },
        },
        dist::native::NativeTestAction,
    };

    let (spec, [root_tree, source_tree]) = nonhermetic_append_fixture()?;
    let id = TestId {
        binary: "fixture".into(),
        name: "distinct-receipts".into(),
    };
    let scope = ActionFingerprint {
        schema: "native-test-policy-v1".into(),
        components: BTreeMap::from([("ci/provider".into(), ContentId::of(b"exact"))]),
    };
    let case = TestCase::new(id.clone(), &spec, TestReuse::Exact)?;
    let source = source_tree.id();
    let inputs = [root_tree, source_tree];
    let destination = root.join("append-result");
    let destinations = BTreeMap::from([("object".into(), destination.clone())]);
    let policy = exact_reuse_fixture_policy();
    let inventory = |run: &[u8]| {
        TestInventory::new(
            &scope,
            TestAttempt {
                run: ContentId::of(run),
                source,
            },
            [case.clone()],
        )
    };
    let execute = |inventory, baseline, force_full| {
        client.run_test(
            NativeTestAction {
                inventory,
                test: &id,
                baseline,
                force_full,
                spec: &spec,
                inputs: &inputs,
                destinations: &destinations,
            },
            &policy,
        )
    };
    let first = inventory(b"first")?;
    let initial = execute(&first, None, false)?;
    assert_eq!(
        initial.execution.source,
        NativeBuildSource::Worker(fleet.worker_id)
    );
    let receipt = initial.receipt.context("missing initial receipt")?;
    let expected = receipt.manifest().id()?;
    let original = fs::read(&destination)?;
    assert_eq!(original.len(), 32);
    let baseline = first.merge([first.shard([receipt])?])?;

    let second = inventory(b"refresh")?;
    let refresh = execute(&second, Some(&baseline), true)?;
    assert_eq!(
        refresh.decision,
        TestDecision::Run(TestRunReason::FullRequested)
    );
    let refreshed = refresh
        .receipt
        .context("missing refresh receipt")?
        .manifest()
        .id()?;
    assert_ne!(refreshed, expected);
    let before = fs::read(&destination)?;
    assert_eq!(before.len(), 64);
    assert_eq!(&before[..32], original);
    assert_ne!(&before[32..], original);

    let third = inventory(b"fallback")?;
    let result = execute(&third, Some(&baseline), false)?;
    assert_eq!(
        result.decision,
        TestDecision::Run(TestRunReason::ResultUnavailable)
    );
    assert_eq!(
        result.execution.source,
        NativeBuildSource::Worker(fleet.worker_id)
    );
    let receipt = result.receipt.context("missing fallback receipt")?;
    assert_ne!(receipt.manifest().id()?, refreshed);
    let after = fs::read(&destination)?;
    // In particular, the incompatible cached append must never be delivered,
    // even if the caller subsequently runs the test again.
    assert_eq!(after.len(), 96);
    assert_eq!(&after[..64], before);
    third.merge([third.shard([receipt])?])?;
    Ok(())
}

#[test]
#[ignore = "requires managed nightly Clippy and native distributed test fleet"]
fn native_clippy_workspace_metadata_diagnostics() -> Result<()> {
    direct_compiler_fixture(None, |fixture| {
        let first = fixture.cwd.join("original-checkout");
        let second = fixture.cwd.join("relocated").join("checkout");
        let member = first.join("member");
        let sibling = first.join("nested/sibling");
        fs::create_dir_all(first.join("target"))?;
        fs::write(
            first.join("Cargo.toml"),
            "[workspace]\nmembers=['member','nested/*']\nresolver='3'\n",
        )?;
        for (root, name) in [(&member, "member"), (&sibling, "sibling")] {
            fs::create_dir_all(root.join("src"))?;
            fs::write(
                root.join("Cargo.toml"),
                format!("[package]\nname='{name}'\nversion='0.1.0'\nedition='2024'\n"),
            )?;
            fs::write(root.join("src/lib.rs"), "pub fn value() -> u32 { 1729 }")?;
        }
        let compile = |workspace: &Path| -> Result<_> {
            let member = workspace.join("member");
            let out = workspace.join("target");
            let output = fixture.run_configured(
                &fixture.rustc.with_file_name("clippy-driver"),
                &[
                    fixture.rustc.to_str().context("rustc path")?,
                    "--crate-name",
                    "member",
                    "--crate-type=rlib",
                    "--edition=2024",
                    "--emit=metadata,dep-info",
                    "--out-dir",
                    out.to_str().context("output path")?,
                    "-Wclippy::cargo_common_metadata",
                    "src/lib.rs",
                ],
                None,
                |command| {
                    command
                        .current_dir(&member)
                        .env("SCCACHE_EXPERIMENTAL_CANONICAL_RUST", "1")
                        .env("SCCACHE_CANONICAL_BUILD_ROOT", workspace)
                        .env("CARGO_TARGET_DIR", &out)
                        .env("CARGO_MANIFEST_DIR", &member)
                        .env("CARGO_MANIFEST_PATH", member.join("Cargo.toml"))
                        .env("CARGO", fixture.rustc.with_file_name("cargo"))
                        .env_remove("CLIPPY_ARGS");
                },
            )?;
            Ok((
                action_report(&output)?,
                String::from_utf8_lossy(&output.stderr).into_owned(),
            ))
        };
        let ((cold, source), diagnostics) = compile(&first)?;
        let missing = "package `sibling` is missing `package.description` metadata";
        assert_eq!(source, "worker");
        assert!(diagnostics.contains(missing), "{diagnostics}");
        fs::create_dir_all(second.parent().context("parent checkout")?)?;
        fs::rename(&first, &second)?;
        let sibling = second.join("nested/sibling");
        fs::write(sibling.join("src/lib.rs"), "pub fn value() -> u32 { 1730 }")?;
        let ((warm, source), diagnostics) = compile(&second)?;
        assert_eq!((warm, source.as_str()), (cold.clone(), "hit"));
        assert!(diagnostics.contains(missing), "{diagnostics}");
        let manifest = sibling.join("Cargo.toml");
        fs::write(
            &manifest,
            format!(
                "{}description='workspace member'\n",
                fs::read_to_string(&manifest)?
            ),
        )?;
        let ((changed, source), diagnostics) = compile(&second)?;
        assert_eq!(source, "worker");
        assert_ne!(cold, changed);
        assert!(!diagnostics.contains(missing), "{diagnostics}");
        assert!(
            diagnostics.contains("package `member` is missing `package.description` metadata"),
            "{diagnostics}"
        );
        Ok(())
    })
}
