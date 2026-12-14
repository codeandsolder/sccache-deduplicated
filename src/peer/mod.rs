use anyhow::{Context, Result, bail};
use base64::Engine;
use sccache::build_runtime::{NetworkSnapshot, Peer};
use sccache::config::{
    INSECURE_DIST_CLIENT_TOKEN, scheduler as scheduler_config, server as server_config,
};
use sccache::dist::{
    self, AllocJobResult, AssignJobResult, HeartbeatServerResult, JobAlloc, JobAuthorizer, JobId,
    JobState, NativeAssignment, SchedulerIncoming, SchedulerOutgoing, SchedulerStatusResult,
    ServerId, ServerNonce, UpdateJobStateResult,
};
use sccache::util::BASE64_URL_SAFE_ENGINE;
use sccache::util::{daemonize, validate_worker_name};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap, HashSet, VecDeque, btree_map};
use std::env;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

mod admission;
mod cmdline;
#[cfg(feature = "scheduler-dashboard")]
mod dashboard;
mod placement;
mod queue_observation;
use placement::{Exploration, NativeTransferPlan, choose_worker, native_estimate};
#[cfg(target_os = "linux")]
mod native;
#[cfg(target_os = "linux")]
mod native_dispatch;
#[cfg(target_os = "linux")]
mod node;
#[cfg(target_os = "linux")]
use sccache::rust_toolchain as rustup;
#[cfg(target_os = "linux")]
mod system_packages;
mod token_check;
#[cfg(target_os = "linux")]
mod toolchain_installation;
#[cfg(target_os = "linux")]
use native::NativeWorker;
#[cfg(target_os = "linux")]
use native_dispatch::NativeDispatcher;

use cmdline::{AuthSubcommand, Command, PeerConfigRole};

pub const INSECURE_DIST_SERVER_TOKEN: &str = "dangerously_insecure_server";
#[cfg(target_os = "linux")]
const DIST_WORKER_NAME_ENV: &str = "SCCACHE_DIST_WORKER_NAME";

#[cfg(target_os = "linux")]
fn dist_worker_name() -> Result<String> {
    if let Some(name) = env::var_os(DIST_WORKER_NAME_ENV) {
        let name = name
            .into_string()
            .map_err(|_| anyhow::anyhow!("{DIST_WORKER_NAME_ENV} is not valid UTF-8"))?;
        validate_worker_name(&name)?;
        return Ok(name);
    }

    let name = hostname::get()
        .context("could not read distributed worker hostname")?
        .into_string()
        .map_err(|_| anyhow::anyhow!("distributed worker hostname is not valid UTF-8"))?;
    validate_worker_name(&name)?;
    Ok(name)
}

#[cfg(not(any(
    all(target_os = "linux", target_arch = "x86_64"),
    all(target_os = "linux", target_arch = "aarch64"),
    target_os = "freebsd"
)))]
pub unsafe fn main(_args: impl IntoIterator<Item = std::ffi::OsString>) -> ! {
    compile_error!("Peer control plane requires Linux/x86_64, Linux/aarch64 or FreeBSD.");
}

// Peer control plane on Linux/x86_64, Linux/aarch64 and FreeBSD; workers require Linux.
#[cfg(any(
    all(target_os = "linux", target_arch = "x86_64"),
    all(target_os = "linux", target_arch = "aarch64"),
    target_os = "freebsd"
))]
/// Run a peer command at executable startup.
///
/// # Safety
/// Inherited listener descriptors must be unowned, and the process must be
/// single-threaded with no runtime or owned nonstandard descriptors.
pub unsafe fn main(args: impl IntoIterator<Item = std::ffi::OsString>) -> ! {
    let options = cmdline::parse_options(args).unwrap_or_else(|error| error.exit());
    init_logging(options.get_one::<String>("log-filter").map(String::as_str));

    let command =
        sccache::frontend::parse_or_exit("sccache peer", cmdline::parse_command(&options));
    // SAFETY: only synchronous startup parsing has occurred.
    sccache::frontend::exit_command("sccache peer", unsafe { run(command) })
}

#[cfg(target_os = "linux")]
fn create_server_token(server_id: ServerId, auth_token: &str) -> String {
    format!("{server_id} {auth_token}")
}
fn check_server_token(server_token: &str, auth_token: &str) -> Option<ServerId> {
    let mut split = server_token.splitn(2, ' ');
    let server_id = split.next().and_then(|id| id.parse().ok())?;
    match split.next() {
        Some(t) if t == auth_token => Some(server_id),
        Some(_) | None => None,
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ServerJwt {
    exp: u64,
    server_id: ServerId,
}
fn create_jwt_server_token(
    server_id: ServerId,
    header: &jwt::Header,
    key: &[u8],
) -> Result<String> {
    jsonwebtoken_btls::install()?;
    anyhow::ensure!(key.len() == 256 / 8, "Size of secret key incorrect");
    let key = jwt::EncodingKey::from_secret(key)?;
    jwt::encode(header, &ServerJwt { exp: 0, server_id }, &key).map_err(Into::into)
}
#[cfg(target_os = "linux")]
fn dangerous_insecure_extract_jwt_server_token(server_token: &str) -> Result<ServerId> {
    jwt::dangerous::insecure_decode::<ServerJwt>(server_token)
        .map(|res| res.claims.server_id)
        .map_err(Into::into)
}
fn check_jwt_server_token(
    server_token: &str,
    key: &jwt::DecodingKey,
    validation: &jwt::Validation,
) -> Option<ServerId> {
    jsonwebtoken_btls::install().ok()?;
    jwt::decode::<ServerJwt>(server_token, key, validation)
        .map(|res| res.claims.server_id)
        .ok()
}

fn package_client(client_config: &Path) -> Result<sccache::dist::native::NativeCacheClient> {
    use sccache::{
        config::{DistAuth, FileConfig, try_read_config_file},
        dist::native::NativeCacheClient,
    };
    let config: FileConfig =
        try_read_config_file(client_config)?.context("client configuration unavailable")?;
    sccache::config::configure_timeouts(config.timeouts.as_ref())?;
    let native = config
        .dist
        .native
        .context("missing native client configuration")?;
    let DistAuth::Token { token } = config.dist.auth else {
        bail!("original-package provisioning requires token authentication");
    };
    let peer = dist::cluster::open_peer(
        config
            .dist
            .cluster
            .context("cluster trust configuration required")?,
        &config
            .dist
            .scheduler_url
            .context("scheduler endpoint required")?
            .to_url(),
        sccache_cluster_identity::Role::Node,
        move || Ok(token.clone()),
    )?;
    NativeCacheClient::new(
        &native.endpoint.to_url(),
        dist::cluster::PeerTransport::new(peer),
        Duration::from_secs(native.request_timeout_secs),
        native.max_metadata_bytes,
    )
}

fn provision_rust_package(
    client_config: &Path,
    archive: Option<&Path>,
    source: sccache::build_runtime::PackageSource,
    manifest_output: Option<&Path>,
) -> Result<()> {
    let client = package_client(client_config)?;
    let runtime = sccache::http_client::io_runtime()?;
    let (manifest, reused) = if let Some(manifest) =
        runtime.block_on(client.lookup_rust_package(source.identity))?
    {
        manifest.source.verify(source.identity, Some(source.size))?;
        (manifest, true)
    } else {
        let archive = archive.context("upstream package unavailable; supply --archive")?;
        (
            runtime.block_on(client.import_rust_package(source, std::fs::File::open(archive)?))?,
            false,
        )
    };
    write_package_manifest(manifest_output, &manifest)?;
    println!(
        "{}",
        serde_json::to_string_pretty(&package_report(source, &manifest, reused)?)?
    );
    Ok(())
}

fn write_package_manifest(
    output: Option<&Path>,
    manifest: &sccache::build_runtime::InstallationManifest,
) -> Result<()> {
    if let Some(path) = output {
        sccache_atomic_file::replace(path, sccache_atomic_file::Durability::File, |file| {
            manifest.write(file.as_file_mut())
        })?;
    }
    Ok(())
}

fn package_report(
    source: sccache::build_runtime::PackageSource,
    manifest: &sccache::build_runtime::InstallationManifest,
    reused: bool,
) -> Result<serde_json::Value> {
    let components = manifest
        .components
        .iter()
        .map(|(name, tree)| Ok((name, tree.id()?)))
        .collect::<Result<BTreeMap<_, _>>>()?;
    Ok(serde_json::json!({
        "source": source,
        "package": manifest.package,
        "components": components,
        "reused_original_package": reused,
    }))
}

#[cfg(feature = "scheduler-dashboard")]
fn verify_dashboard(assets: Option<&Path>, source: Option<&Path>, manifest: bool) -> Result<i32> {
    let assets = sccache_dashboard::server::verify_assets(assets, source)?;
    if manifest {
        println!(
            "{}",
            serde_json::json!({"generation": sccache_dashboard::GENERATION, "assets": assets.checksums()})
        );
    } else {
        println!("{}", sccache_dashboard::GENERATION);
    }
    Ok(0)
}

#[cfg(target_os = "linux")]
fn sync_system_packages(
    client_config: &Path,
    paths: &[PathBuf],
    cache_dir: &Path,
    jobs: std::num::NonZeroUsize,
) -> Result<i32> {
    let client = package_client(client_config)?;
    let report = system_packages::sync_packages(&client, paths, cache_dir, jobs)?;
    println!("{}", serde_json::to_string_pretty(&report)?);
    Ok(0)
}

unsafe fn run(command: Command) -> Result<i32> {
    match command {
        #[cfg(feature = "scheduler-dashboard")]
        Command::VerifyDashboard {
            assets,
            source,
            manifest,
        } => verify_dashboard(assets.as_deref(), source.as_deref(), manifest),
        #[cfg(target_os = "linux")]
        provisioning @ (Command::NativeSyncSystem { .. }
        | Command::NativeComposeInstallation { .. }
        | Command::NativeResolveRust { .. }
        | Command::NativeSyncRust { .. }
        | Command::NativeAttestInstallation { .. }) => run_provisioning(provisioning),
        Command::NativeDecodePackage {
            compression,
            max_tar_bytes,
            memory_bytes,
        } => {
            sccache::build_runtime::decode_package_process(compression, max_tar_bytes, memory_bytes)
                .map(|()| 0)
        }
        Command::NativeProvisionPackage {
            client_config,
            archive,
            identity,
            expected_size,
            locator,
        } => provision_package(&client_config, archive, identity, expected_size, locator),
        Command::NativeProvisionRust {
            client_config,
            archive,
            source,
            manifest_output,
        } => provision_rust_package(
            &client_config,
            archive.as_deref(),
            source,
            manifest_output.as_deref(),
        )
        .map(|()| 0),
        Command::NativeImportRust {
            store,
            archive,
            source,
            max_entries,
            max_expanded_bytes,
            max_tar_bytes,
            decoder_timeout_secs,
            manifest_output,
        } => import_rust_package(
            &store,
            archive,
            source,
            (max_entries, max_expanded_bytes, max_tar_bytes),
            Duration::from_secs(decoder_timeout_secs),
            manifest_output.as_deref(),
        ),
        management @ (Command::NativeAudit { .. }
        | Command::ClusterInit { .. }
        | Command::ClusterId { .. }
        | Command::PrintDirectory(_)
        | Command::ClusterMigrateRegistry { .. }
        | Command::ClusterRevoke { .. }
        | Command::ClusterStatus { .. }
        | Command::MigrateConfig { .. }
        | Command::Auth(_)) => run_management(management),
        // SAFETY: this is executable startup; activation owns the preserved
        // inherited descriptors, and no runtime exists yet.
        Command::Scheduler(config, fds) => unsafe {
            start_scheduler(*config, inherited_listeners(&fds)?)
        },
        // SAFETY: the startup contract transfers exclusive listener ownership.
        Command::Server(config, fds) => unsafe {
            start_activated_worker(*config, inherited_listeners(&fds)?)
        },
        #[cfg(all(target_os = "linux", feature = "dist-client"))]
        // SAFETY: fresh executable startup transfers the inherited descriptors.
        Command::Node(command) => unsafe { node::run(command) },
    }
}

#[cfg(target_os = "linux")]
fn run_provisioning(command: Command) -> Result<i32> {
    match command {
        #[cfg(target_os = "linux")]
        Command::NativeSyncSystem {
            client_config,
            paths,
            cache_dir,
            jobs,
        } => sync_system_packages(&client_config, &paths, &cache_dir, jobs),
        #[cfg(target_os = "linux")]
        Command::NativeComposeInstallation {
            store,
            specification,
            output,
        } => toolchain_installation::compose(&store, &specification, &output).map(|()| 0),
        #[cfg(target_os = "linux")]
        Command::NativeResolveRust {
            manifest,
            host,
            targets,
            components,
            client_config,
            recipe_output,
            jobs,
        } => rustup::resolve_release(
            &manifest,
            &host,
            &targets,
            &components,
            &package_client(&client_config)?,
            &recipe_output,
            jobs,
        )
        .map(|()| 0),
        #[cfg(target_os = "linux")]
        Command::NativeSyncRust {
            root,
            client_config,
            output,
            recipe_output,
            full,
            jobs,
        } => rustup::sync(
            &root,
            &package_client(&client_config)?,
            &output,
            &recipe_output,
            full,
            jobs,
        )
        .map(|()| 0),
        #[cfg(target_os = "linux")]
        Command::NativeAttestInstallation {
            root,
            manifests,
            recipe,
            local_paths,
            output,
        } => attest_installation(&root, &manifests, recipe, &local_paths, &output),
        _ => bail!("Not an installation provisioning command"),
    }
}

fn run_management(command: Command) -> Result<i32> {
    match command {
        Command::NativeAudit {
            index,
            schema,
            without,
            action_key,
            reclaim_roots,
        } => audit_index(
            &index,
            schema.as_deref(),
            &without,
            action_key.as_deref(),
            reclaim_roots,
        ),
        Command::ClusterInit { directory } => cluster_init(&directory),
        Command::ClusterId { directory } => cluster_id(&directory),
        Command::PrintDirectory(directory) => print_service_directory(&directory),
        Command::ClusterMigrateRegistry { directory } => migrate_registry(&directory),
        Command::ClusterRevoke { directory, peer } => cluster_revoke(&directory, peer),
        Command::ClusterStatus {
            client_config,
            maintenance,
        } => cluster_status(&client_config, maintenance),
        Command::MigrateConfig { config, role } => migrate_config(&config, role),
        Command::Auth(auth) => run_auth(auth),
        _ => anyhow::bail!("not a management command"),
    }
}

fn print_service_directory(directory: &Path) -> Result<i32> {
    anyhow::ensure!(
        directory.is_absolute(),
        "service directory must be absolute"
    );
    let directory = directory.to_str().context("non-UTF-8 service directory")?;
    anyhow::ensure!(
        !directory.contains(['\n', '\r']),
        "invalid service directory"
    );
    println!("{directory}");
    Ok(0)
}

fn migrate_registry(directory: &Path) -> Result<i32> {
    anyhow::ensure!(
        directory.is_absolute(),
        "cluster directory must be absolute"
    );
    let migrated = sccache_cluster_identity::Registry::migrate(&directory.join("registry.bin"))?;
    println!("migrated={migrated}");
    Ok(0)
}

fn migrate_config(config: &Path, role: PeerConfigRole) -> Result<i32> {
    let migration = match role {
        PeerConfigRole::Scheduler => scheduler_config::migrate(config)?,
        PeerConfigRole::Worker => server_config::migrate(config)?,
    };
    if let Some(migrated) = migration {
        std::io::Write::write_all(&mut std::io::stdout().lock(), migrated.as_bytes())?;
    }
    Ok(0)
}

unsafe fn inherited_listeners(fds: &[i32]) -> Result<dist::http::activation::ListenerActivation> {
    // SAFETY: CLI socket activation transfers inherited, unowned descriptors at startup.
    unsafe { dist::http::activation::ListenerActivation::from_inherited_fds(fds) }
}

/// # Safety
/// Called at executable startup with no other owned nonstandard descriptors.
unsafe fn start_activated_worker(
    config: server_config::Config,
    activation: dist::http::activation::ListenerActivation,
) -> Result<i32> {
    #[cfg(target_os = "linux")]
    {
        // SAFETY: this entry point has the single-threaded startup contract.
        unsafe { sccache::util::prepare_foreground_service(&activation.raw_fds()) }?;
        node::start_worker(config, activation)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (config, activation);
        bail!("native worker requires Linux")
    }
}

fn cluster_id(directory: &Path) -> Result<i32> {
    anyhow::ensure!(directory.is_absolute(), "member directory must be absolute");
    std::fs::create_dir_all(directory)?;
    println!(
        "{}",
        sccache_cluster_identity::Identity::open(&directory.join("key.pem"))?.id()?
    );
    Ok(0)
}

fn cluster_revoke(directory: &Path, peer: ServerId) -> Result<i32> {
    anyhow::ensure!(
        directory.is_absolute(),
        "cluster directory must be absolute"
    );
    let registry = sccache_cluster_identity::Registry::open(&directory.join("registry.bin"))?;
    registry.revoke(peer)?;
    Ok(0)
}

fn run_auth(auth: AuthSubcommand) -> Result<i32> {
    match auth {
        AuthSubcommand::Base64 { num_bytes } => {
            let mut bytes = vec![0; num_bytes];
            rand::fill(&mut bytes);
            // As long as it can be copied, it doesn't matter if this is base64 or hex etc
            println!("{}", BASE64_URL_SAFE_ENGINE.encode(bytes));
        }
        AuthSubcommand::JwtHS256ServerToken {
            secret_key,
            server_id,
        } => {
            let header = jwt::Header::new(jwt::Algorithm::HS256);
            let secret_key = BASE64_URL_SAFE_ENGINE.decode(secret_key)?;
            let token = create_jwt_server_token(server_id, &header, &secret_key)
                .context("Failed to create server token")?;
            println!("{token}");
        }
    }
    Ok(0)
}

fn provision_package(
    client_config: &Path,
    archive: Option<PathBuf>,
    identity: sccache::build_runtime::PackageIdentity,
    expected_size: Option<u64>,
    locator: Option<dist::native::PackageLocator>,
) -> Result<i32> {
    use sccache::build_runtime::PackageSource;
    let client = package_client(client_config)?;
    let runtime = sccache::http_client::io_runtime()?;
    let (receipt, reused) =
        if let Some(receipt) = runtime.block_on(client.lookup_package(identity))? {
            (receipt, true)
        } else if let Some(locator) = locator {
            let acquired = runtime.block_on(client.acquire_package(&locator))?;
            (acquired.package, acquired.reused)
        } else {
            let archive = std::fs::File::open(archive.context(
                "upstream package unavailable; supply --archive or --upstream and --path",
            )?)?;
            let size = archive.metadata()?.len();
            let source = PackageSource { identity, size };
            source.verify(identity, expected_size)?;
            (
                runtime.block_on(client.import_package(source, archive))?,
                false,
            )
        };
    receipt.source.verify(identity, expected_size)?;
    println!(
        "{}",
        serde_json::to_string_pretty(&serde_json::json!({
            "source": receipt.source, "package": receipt.tree, "reused_original_package": reused,
        }))?
    );
    Ok(0)
}

fn import_rust_package(
    store: &Path,
    archive: Option<PathBuf>,
    source: sccache::build_runtime::PackageSource,
    (max_entries, max_expanded_bytes, max_tar_bytes): (usize, u64, u64),
    decoder_timeout: Duration,
    manifest_output: Option<&Path>,
) -> Result<i32> {
    use sccache::build_runtime::{ArchiveLength, NativeStore, PackagePolicy};
    let mut policy = PackagePolicy::normalized_archive(
        max_entries,
        max_expanded_bytes,
        max_tar_bytes,
        64 * 1024 * 1024,
    )?;
    policy.retain_original = true;
    let store = NativeStore::open(store)?;
    let (package, reused) = if let Some(existing) = store.lookup_package(source.identity, policy)? {
        existing
            .source()
            .verify(source.identity, Some(source.size))?;
        (existing, true)
    } else {
        let archive = archive.context("upstream package unavailable; supply --archive")?;
        (
            store.import_package(
                source.identity,
                ArchiveLength::Exact(source.size),
                policy,
                std::fs::File::open(archive)?,
                sccache::build_runtime::PackageDecoder::Isolated {
                    executable: &std::env::current_exe()?,
                    memory_bytes: 512 * 1024 * 1024,
                    timeout: decoder_timeout,
                },
            )?,
            false,
        )
    };
    let before = store.stats()?;
    let manifest = store.publish_rust_installer(&package, policy.directory)?;
    write_package_manifest(manifest_output, &manifest)?;
    let after = store.stats()?;
    anyhow::ensure!(
        before.logical_bytes == after.logical_bytes && before.blobs == after.blobs,
        "installer projection unexpectedly created content"
    );
    let mut report = package_report(source, &manifest, reused)?;
    report["logical_bytes"] = after.logical_bytes.into();
    report["blobs"] = after.blobs.into();
    println!("{}", serde_json::to_string_pretty(&report)?);
    Ok(0)
}

#[cfg(target_os = "linux")]
fn attest_installation(
    root: &Path,
    manifests: &[PathBuf],
    recipe: Option<PathBuf>,
    local_paths: &[PathBuf],
    output: &Path,
) -> Result<i32> {
    use sccache::build_runtime::{InstallationCatalog, InstallationManifest, InstallationRecipe};
    if !local_paths.is_empty() {
        let (catalog, report) = local_installation(root, local_paths, Some(output))?;
        sccache_atomic_file::replace(output, sccache_atomic_file::Durability::File, |file| {
            catalog.write(file.as_file_mut())
        })?;
        println!("{}", serde_json::to_string_pretty(&report)?);
        return Ok(0);
    }
    let manifests = if let Some(recipe) = recipe {
        InstallationRecipe::read(std::fs::File::open(recipe)?)?.selected_manifests()?
    } else {
        manifests
            .iter()
            .map(|path| InstallationManifest::read(std::fs::File::open(path)?))
            .collect::<Result<Vec<_>>>()?
    };
    let (catalog, report) = InstallationCatalog::attest(root, &manifests, Some(output))?;
    sccache_atomic_file::replace(output, sccache_atomic_file::Durability::File, |file| {
        catalog.write(file.as_file_mut())
    })?;
    println!("{}", serde_json::to_string_pretty(&report)?);
    Ok(0)
}

/// Capture actual, administrator-selected installation bytes. This path
/// deliberately makes no claim of upstream package provenance.
#[cfg(target_os = "linux")]
fn local_installation(
    root: &Path,
    paths: &[PathBuf],
    previous: Option<&Path>,
) -> Result<(
    sccache::build_runtime::InstallationCatalog,
    sccache::build_runtime::InstallationReport,
)> {
    use sccache::build_runtime::InstallationCatalog;
    use std::{collections::BTreeSet, path::Component};
    let root = root.canonicalize()?;
    anyhow::ensure!(root.is_dir(), "installation root is not a directory");
    let mut files = BTreeSet::new();
    for path in paths {
        anyhow::ensure!(
            !path.as_os_str().is_empty()
                && path
                    .components()
                    .all(|part| matches!(part, Component::Normal(_) | Component::CurDir)),
            "local installation selection must be relative to its root"
        );
        let selected = root.join(path).canonicalize()?;
        anyhow::ensure!(
            selected.starts_with(&root),
            "local selection escapes installation root"
        );
        for entry in walkdir::WalkDir::new(selected).follow_links(false) {
            let entry = entry?;
            if !entry.file_type().is_file() {
                continue;
            }
            let physical = entry.path().canonicalize()?;
            anyhow::ensure!(
                physical.starts_with(&root),
                "local file escapes installation root"
            );
            files.insert(physical);
        }
    }
    anyhow::ensure!(
        !files.is_empty(),
        "local installation selection contains no regular files"
    );
    let (catalog, report) = InstallationCatalog::attest_local(files, previous)?;
    anyhow::ensure!(report.verified_files > 0, "no mature local files to attest");
    Ok((catalog, report))
}

#[cfg(all(test, target_os = "linux"))]
#[test]
fn local_attestation_selects_regular_files_without_following_external_links() -> Result<()> {
    use sccache::build_runtime::SourceDigestCache;
    use std::{fs, os::unix::fs::symlink};
    let temp = tempfile::tempdir()?;
    let root = temp.path().join("install");
    fs::create_dir_all(root.join("bin"))?;
    let tool = root.join("bin/tool");
    fs::write(&tool, b"compiler")?;
    let external = temp.path().join("external");
    fs::write(&external, b"outside")?;
    symlink(&external, root.join("bin/external"))?;
    std::thread::sleep(Duration::from_secs(3));
    let (catalog, report) = local_installation(
        &root,
        &[PathBuf::from("bin"), PathBuf::from("bin/tool")],
        None,
    )?;
    assert_eq!(report.verified_files, 1);
    assert_eq!(report.verified_bytes, 8);
    assert!(local_installation(&root, &[PathBuf::from("bin/external")], None).is_err());
    assert!(local_installation(&root, &[PathBuf::from("../external")], None).is_err());
    let path = temp.path().join("installation.catalog");
    catalog.write(fs::File::create(&path)?)?;
    let cache = SourceDigestCache::default().with_catalogs(vec![path]);
    assert_eq!(
        cache.file_digest(&tool)?.id,
        sccache::build_runtime::ContentId::of(b"compiler")
    );
    assert_eq!(cache.catalog_hits(), (1, 8));
    cache.file_digest(&external)?;
    assert_eq!(cache.catalog_hits(), (1, 8));
    Ok(())
}

fn audit_index(
    index: &Path,
    schema: Option<&str>,
    without: &[String],
    action_key: Option<&str>,
    reclaim_roots: Option<u64>,
) -> Result<i32> {
    let audit = sccache::build_runtime::NativeIndexAudit::open(index)?;
    if let Some(limit) = reclaim_roots {
        println!(
            "{}",
            serde_json::to_string_pretty(&audit.preview_reclamation(usize::try_from(limit)?)?)?
        );
    } else if let Some(key) = action_key {
        let digest = blake3::Hash::from_hex(key)?;
        let result = audit.action_result(sccache::build_runtime::ActionKey(*digest.as_bytes()))?;
        println!(
            "{}",
            serde_json::json!({
                "action_key": key,
                "result": result.map(|id| blake3::Hash::from_bytes(id.0).to_hex().to_string()),
            })
        );
    } else if let Some(schema) = schema {
        let comparison = audit.compare(schema, without)?;
        println!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({
                "schema": schema,
                "without": without,
                "comparison": comparison,
            }))?
        );
    } else {
        println!("{}", serde_json::to_string_pretty(&audit.inventory()?)?);
    }
    Ok(0)
}

fn cluster_status(client_config: &Path, maintenance: bool) -> Result<i32> {
    use sccache::config::{FileConfig, try_read_config_file};
    let config: FileConfig =
        try_read_config_file(client_config)?.context("client configuration unavailable")?;
    sccache::config::configure_timeouts(config.timeouts.as_ref())?;
    cluster_status_with_config(config.dist, maintenance)
}

fn cluster_status_with_config(
    config: sccache::config::DistConfig,
    maintenance: bool,
) -> Result<i32> {
    use sccache::config::DistAuth;
    use sccache_cluster_identity::Role;
    let DistAuth::Token { token } = config.auth else {
        bail!("cluster status requires token authentication")
    };
    let peer = dist::cluster::open_peer(
        config.cluster.context("cluster trust required")?,
        &config
            .scheduler_url
            .context("scheduler endpoint required")?
            .to_url(),
        Role::Node,
        move || Ok(token.clone()),
    )?;
    cluster_status_with_peer(&peer, maintenance)
}

fn cluster_status_with_peer(
    peer: &Arc<sccache_cluster_identity::PeerCredentials>,
    maintenance: bool,
) -> Result<i32> {
    use sccache_cluster_identity::Role;
    let routes = dist::cluster::ClusterRoutes::for_peer(std::sync::Arc::clone(peer));
    let transport = routes.endpoint(
        peer.scheduler_id(),
        Role::Scheduler,
        sccache::dist::cluster::Route::unbound(peer.scheduler_address()),
    )?;
    let path = if maintenance {
        dist::http::paths::SCHEDULER_MAINTENANCE_STATUS
    } else {
        dist::http::paths::SCHEDULER_STATUS
    };
    let body = sccache::http_client::io_runtime()?.block_on(async {
        let response = transport
            .request(http::Method::GET, path)?
            .header("Accept", "application/json")
            .timeout(sccache_timing::timeouts().cluster_status())
            .send()
            .await?
            .error_for_status()?;
        sccache::http_client::read_bounded_bytes_async(response, dist::http::CONTROL_RESPONSE_LIMIT)
            .await
    })?;
    if maintenance {
        let status: dist::SchedulerMaintenanceStatus =
            serde_json::from_slice(&body).context("decode scheduler maintenance status")?;
        println!("{}", serde_json::to_string(&status)?);
    } else {
        let status: dist::SchedulerStatusResult =
            serde_json::from_slice(&body).context("decode scheduler status")?;
        println!("{}", serde_json::to_string(&status)?);
    }
    Ok(0)
}

fn cluster_init(directory: &Path) -> Result<i32> {
    anyhow::ensure!(
        directory.is_absolute(),
        "cluster directory must be absolute"
    );
    std::fs::create_dir_all(directory)?;
    let _registry = sccache_cluster_identity::scheduler_registry(directory)?;
    let ca = sccache_cluster_identity::ClusterCa::open(&directory.join("ca-key.pem"))?;
    let identity = sccache_cluster_identity::Identity::open(&directory.join("key.pem"))?;
    sccache_cluster_identity::publish_trust_anchor(ca.certificate(), &directory.join("ca.pem"))?;
    println!("{}", identity.id()?);
    Ok(0)
}

unsafe fn start_scheduler(
    config: scheduler_config::Config,
    activation: dist::http::activation::ListenerActivation,
) -> Result<i32> {
    // SAFETY: the caller guarantees single-threaded startup and all owned
    // listener descriptors are preserved. In particular JWT/JWKS clients
    // initialize an async runtime, so authentication must be set up later.
    unsafe { daemonize(&activation.raw_fds()) }?;
    let scheduler_config::Config {
        timeouts,
        cluster_directory,
        dashboard,
        public_addr,
        node_token_auth,
        node_identity_auth,
        maintenance_drain_file,
        native_cache,
        cas_codec,
        traces,
    } = config;

    sccache::config::configure_timeouts(timeouts.as_ref())?;
    let check_client_auth = node_token_auth
        .map(|auth| -> Result<Box<dyn dist::http::ClientAuthCheck>> {
            Ok(match auth {
                scheduler_config::NodeTokenAuth::Insecure => Box::new(token_check::EqCheck::new(
                    INSECURE_DIST_CLIENT_TOKEN.to_owned(),
                )),
                scheduler_config::NodeTokenAuth::Token { token } => {
                    Box::new(token_check::EqCheck::new(token))
                }
                scheduler_config::NodeTokenAuth::JwtValidate {
                    audience,
                    issuer,
                    jwks_url,
                } => Box::new(
                    token_check::ValidJWTCheck::new(audience, issuer, &jwks_url)
                        .context("Failed to create a checker for valid JWTs")?,
                ),
                scheduler_config::NodeTokenAuth::ProxyToken { url, cache_secs } => {
                    Box::new(token_check::ProxyTokenCheck::new(&url, cache_secs)?)
                }
            })
        })
        .transpose()?;

    let check_server_auth: dist::http::ServerAuthCheck = match node_identity_auth {
        scheduler_config::NodeIdentityAuth::Insecure => {
            warn!("Scheduler starting with DANGEROUSLY_INSECURE server authentication");
            let token = INSECURE_DIST_SERVER_TOKEN;
            Box::new(move |server_token| check_server_token(server_token, token))
        }
        scheduler_config::NodeIdentityAuth::Token { token } => {
            Box::new(move |server_token| check_server_token(server_token, &token))
        }
        scheduler_config::NodeIdentityAuth::JwtHS256 { secret_key } => {
            let secret_key = BASE64_URL_SAFE_ENGINE
                .decode(secret_key)
                .context("Secret key base64 invalid")?;
            if secret_key.len() != 256 / 8 {
                bail!("Size of secret key incorrect")
            }
            let key = jwt::DecodingKey::from_secret(&secret_key)
                .context("Invalid JWT verification key")?;
            let validation = {
                let mut validation = jwt::Validation::new(jwt::Algorithm::HS256);
                validation.leeway = 0;
                validation.validate_exp = false;
                validation.validate_nbf = false;
                validation
            };
            Box::new(move |server_token| check_jwt_server_token(server_token, &key, &validation))
        }
    };

    if let Some(path) = cas_codec.as_deref() {
        sccache::config::configure_cas_codec(Some(path), sccache::http_client::io_runtime()?)?;
    }
    sccache::latency_trace::configure(traces.as_ref())?;
    let scheduler = Scheduler::with_drain(maintenance_drain_file);
    placement::start_checkpoint(
        &scheduler.cost_book,
        cluster_directory.join("action-costs.bin"),
        native_cache.public_addr,
    )?;
    let http_scheduler = dist::http::Scheduler::new(
        cluster_directory,
        public_addr,
        scheduler,
        check_client_auth,
        check_server_auth,
        native_cache,
        dashboard,
    );
    // A running server never exits successfully (Result<Infallible>).
    match http_scheduler.start(activation)? {}
}

#[cfg(target_os = "linux")]
fn worker_bootstrap_token(
    server_id: ServerId,
    scheduler_auth: &server_config::SchedulerAuth,
) -> Result<String> {
    Ok(match scheduler_auth {
        server_config::SchedulerAuth::Insecure => {
            warn!("Server starting with DANGEROUSLY_INSECURE scheduler authentication");
            create_server_token(server_id, INSECURE_DIST_SERVER_TOKEN)
        }
        server_config::SchedulerAuth::Token { token } => create_server_token(server_id, token),
        server_config::SchedulerAuth::JwtToken { token } => {
            let token_server_id: ServerId = dangerous_insecure_extract_jwt_server_token(token)
                .context("Could not decode scheduler auth jwt")?;
            if token_server_id != server_id {
                bail!(
                    "JWT server id ({token_server_id:?}) did not match configured server id ({server_id:?})"
                )
            }
            token.clone()
        }
    })
}

#[cfg(target_os = "linux")]
fn open_worker_peer(
    cluster: sccache_cluster_identity::PeerConfig,
    scheduler_url: &sccache::config::HTTPUrl,
    scheduler_auth: server_config::SchedulerAuth,
) -> Result<Arc<sccache_cluster_identity::PeerCredentials>> {
    let server_id = sccache_cluster_identity::open_identity(&cluster)?.id()?;
    dist::cluster::open_peer(
        cluster,
        &scheduler_url.to_url(),
        sccache_cluster_identity::Role::Node,
        move || worker_bootstrap_token(server_id, &scheduler_auth),
    )
}

#[cfg(target_os = "linux")]
fn worker_server(config: server_config::Config) -> Result<dist::http::Server<NativeDispatcher>> {
    let server_config::Config {
        timeouts: _,
        cluster,
        public_addr,
        bind_address,
        advertised_routes,
        scheduler_url,
        scheduler_auth,
        native_worker,
        cas_codec: _,
        traces: _,
    } = config;

    let peer = open_worker_peer(cluster, &scheduler_url, scheduler_auth)?;
    let cores = native_worker.execution_cores();
    let transport = dist::cluster::PeerTransport::new(peer);
    let worker = NativeWorker::new(native_worker, transport.clone())?;
    let queue = Arc::new(dist::execution_queue::ExecutionQueue::new(cores));
    let server = NativeDispatcher::new(worker, queue)?;
    let worker_name = dist_worker_name()?;
    dist::http::Server::new(
        public_addr,
        bind_address,
        advertised_routes.as_deref(),
        transport,
        Some(worker_name),
        server,
    )
    .context("Failed to create sccache HTTP server instance")
}

fn peer_log_builder(filter: Option<&str>) -> env_logger::Builder {
    let mut builder = env_logger::Builder::new();
    if let Some(filter) = filter {
        // Explicit filters replace defaults, including the peer module rule.
        builder.parse_filters(filter);
    } else {
        // Job/PID mappings are useful in the journal by default. Keep
        // third-party dependencies quiet without suppressing peer lifecycle.
        builder.filter_level(log::LevelFilter::Warn);
        builder.filter_module(module_path!(), log::LevelFilter::Info);
    }
    builder
}

fn init_logging(explicit_filter: Option<&str>) {
    let inherited_filter = env::var(sccache::LOGGING_ENV).ok();
    let builder = peer_log_builder(explicit_filter.or(inherited_filter.as_deref()));
    if let Err(error) = sccache::frontend::initialize_logging(builder) {
        eprintln!("sccache peer: failed to initialize logging: {error}");
        std::process::exit(2);
    }
}

#[test]
fn peer_logging_respects_explicit_filter_without_default_override() {
    use log::Log as _;
    let enabled = |logger: &env_logger::Logger, target, level| {
        logger.enabled(&log::Metadata::builder().target(target).level(level).build())
    };
    let default = peer_log_builder(None).build();
    assert!(enabled(&default, module_path!(), log::Level::Info));
    assert!(!enabled(&default, "unrelated", log::Level::Info));
    let trace = peer_log_builder(Some("trace")).build();
    assert!(enabled(&trace, module_path!(), log::Level::Trace));
    let targeted = peer_log_builder(Some("warn,native_cas_replay=trace")).build();
    assert!(enabled(&targeted, "native_cas_replay", log::Level::Trace));
    assert!(!enabled(&targeted, module_path!(), log::Level::Info));
}

// Temporary fleet relief for slow input staging and toolchain uploads.
// Track progress explicitly instead of holding unclaimed reservations in #333.

#[derive(Copy, Clone)]
struct JobDetail {
    #[cfg(feature = "scheduler-dashboard")]
    trace: Option<sccache::latency_trace::TraceContext>,
    server_id: ServerId,
    ticket: sccache::build_runtime::wire::Ticket,
    state: JobState,
    // Time spent in the current phase, not the total time since allocation.
    state_since: Instant,
    // First heartbeat that did not report this Started job as executing.
    missing_since: Option<Instant>,
    // Last evidence from this assigned worker, independent of placement telemetry.
    last_activity: Instant,
    inputs_staged_at: Option<Instant>,
    publication_began_at: Option<Instant>,
    assigned_at: Instant,
    prediction: Option<placement::PlacementEstimate>,
    observed_result: bool,
}

fn log_lost_job(job_id: JobId, server_id: ServerId, reason: &str, detail: Option<&JobDetail>) {
    let previous_state = detail.map(|detail| detail.state);
    warn!(
        "dist_job_lost job_id={job_id} worker={server_id} reason={reason} previous_state={previous_state:?}"
    );
}

impl JobDetail {
    fn is_stale_unclaimed(self, now: Instant) -> bool {
        let age = now.duration_since(self.state_since);
        match self.state {
            JobState::Pending => age > sccache_timing::timeouts().scheduler_unclaimed_pending(),
            JobState::Ready => age >= sccache_timing::timeouts().scheduler_unclaimed_ready(),
            // Started jobs are owned by execution, not the unclaimed-job timeout.
            JobState::Started | JobState::Complete => false,
        }
    }

    const fn observe_activity(&mut self, now: Instant) {
        self.last_activity = now;
        self.missing_since = None;
    }

    fn recently_active(&self, now: Instant) -> bool {
        now.saturating_duration_since(self.last_activity)
            <= sccache_timing::timeouts().cluster_peer_expiry()
    }

    const fn transition_to(&mut self, state: JobState, now: Instant) {
        self.state = state;
        self.state_since = now;
        self.observe_activity(now);
    }
}

// Keep only terminal acknowledgments, not a second copy of active job state.
// Lookup is independent of unrelated completion history. Expire by time,
// never by an arbitrary count which can truncate the replay contract.
#[derive(Default)]
struct CompletedJobAcks {
    recent: HashMap<JobId, (ServerId, Instant)>,
    expiry: VecDeque<(JobId, Instant)>,
}

impl CompletedJobAcks {
    fn prune(&mut self, now: Instant) {
        while self.expiry.front().is_some_and(|&(_, when)| {
            now.saturating_duration_since(when)
                > sccache_timing::timeouts().scheduler_completion_replay()
        }) {
            if let Some((id, _)) = self.expiry.pop_front() {
                self.recent.remove(&id);
            }
        }
    }

    fn record(&mut self, job_id: JobId, server_id: ServerId, now: Instant) {
        self.prune(now);
        if let std::collections::hash_map::Entry::Vacant(entry) = self.recent.entry(job_id) {
            entry.insert((server_id, now));
            self.expiry.push_back((job_id, now));
        }
    }

    fn reconcile_native_queue(
        &mut self,
        owner: ServerId,
        queue: &mut dist::NativeQueueSnapshot,
        now: Instant,
    ) {
        use sccache::build_runtime::wire::NativeJobPhase;
        self.prune(now);
        for (id, progress) in queue.jobs.iter_mut() {
            if let Some(&(server, completed)) = self.recent.get(id)
                && server == owner
                && placement::Milestone::reached(NativeJobPhase::Terminal, completed)
                    .apply_progress(progress, now)
            {
                queue.compiler_active = queue.compiler_active.saturating_sub(1);
            }
        }
    }

    fn contains(&mut self, job_id: JobId, server_id: ServerId, now: Instant) -> bool {
        self.prune(now);
        self.recent
            .get(&job_id)
            .is_some_and(|&(owner, _)| owner == server_id)
    }
}

// To avoid deadlicking, make sure to do all locking at once (i.e. no further locking in a downward scope),
// in alphabetical order
pub struct Scheduler {
    // Job IDs are only meaningful inside a scheduler epoch. Build servers may
    // survive a scheduler restart and retain pending job IDs, so a restarted
    // scheduler must not begin again at JobId(0).
    job_id_base: u64,
    job_count: AtomicUsize,
    #[cfg(feature = "scheduler-dashboard")]
    dashboard_waker: std::sync::OnceLock<std::sync::mpsc::SyncSender<()>>,
    #[cfg(feature = "scheduler-dashboard")]
    dashboard_clients:
        Mutex<BTreeMap<ServerId, (Instant, sccache::build_runtime::wire::ClientDeliveryRates)>>,
    maintenance_drain_file: Option<PathBuf>,
    maintenance_frozen: std::sync::atomic::AtomicBool,
    queue_changed: tokio::sync::Notify,
    compute_registered: std::sync::atomic::AtomicBool,
    worker_mesh: std::sync::OnceLock<Arc<sccache_cluster_identity::mesh::Mesh>>,
    admission: Mutex<admission::Queue>,
    quote_slots: tokio::sync::Semaphore,

    // Currently running jobs, can never be Complete
    jobs: Mutex<BTreeMap<JobId, JobDetail>>,
    servers: Mutex<ServerRegistry>,
    completed_acks: Mutex<CompletedJobAcks>,
    exploration: Mutex<Exploration>,
    cost_book: std::sync::Arc<Mutex<Arc<placement::CostBook>>>,
}

#[cfg(feature = "scheduler-dashboard")]
struct DashboardChange<'a>(&'a Scheduler);

#[cfg(feature = "scheduler-dashboard")]
impl Drop for DashboardChange<'_> {
    fn drop(&mut self) {
        self.0.dashboard_changed();
    }
}

// Forecasts retain a generation of the registry without copying any queues.
// A mutation copies only the registry pointers and the affected worker if a
// concurrent reader still owns the old generation.
#[derive(Default)]
struct ServerRegistry(
    Arc<HashMap<ServerId, Arc<ServerDetails>>>,
    HashSet<ServerId>,
);

impl Clone for ServerRegistry {
    fn clone(&self) -> Self {
        // Forecast readers never own the admission mutation journal.
        Self(Arc::clone(&self.0), HashSet::new())
    }
}

impl ServerRegistry {
    fn get(&self, id: &ServerId) -> Option<&ServerDetails> {
        self.0.get(id).map(Arc::as_ref)
    }

    fn get_mut(&mut self, id: &ServerId) -> Option<&mut ServerDetails> {
        if !self.0.contains_key(id) {
            return None;
        }
        self.1.insert(*id);
        let worker = Arc::make_mut(Arc::make_mut(&mut self.0).get_mut(id)?);
        worker.confirmed_inputs = Arc::default();
        worker.forecast_graph = Arc::default();
        Some(worker)
    }

    fn insert(&mut self, id: ServerId, details: ServerDetails) {
        self.1.insert(id);
        Arc::make_mut(&mut self.0).insert(id, Arc::new(details));
    }

    fn remove(&mut self, id: &ServerId) {
        self.1.insert(*id);
        Arc::make_mut(&mut self.0).remove(id);
    }

    fn same_worker(&self, previous: &Self, id: &ServerId) -> bool {
        self.0
            .get(id)
            .zip(previous.0.get(id))
            .is_some_and(|(current, old)| Arc::ptr_eq(current, old))
    }

    fn take_dirty(&mut self) -> HashSet<ServerId> {
        std::mem::take(&mut self.1)
    }

    fn topology_changed(&mut self) {
        self.1.extend(self.0.keys().copied());
    }

    fn len(&self) -> usize {
        self.0.len()
    }

    fn contains_key(&self, id: &ServerId) -> bool {
        self.0.contains_key(id)
    }

    fn iter(&self) -> impl Iterator<Item = (&ServerId, &ServerDetails)> {
        self.0.iter().map(|(id, worker)| (id, worker.as_ref()))
    }

    fn values(&self) -> impl Iterator<Item = &ServerDetails> {
        self.0.values().map(Arc::as_ref)
    }
}

impl std::ops::Index<&ServerId> for ServerRegistry {
    type Output = ServerDetails;

    fn index(&self, id: &ServerId) -> &Self::Output {
        &self.0[id]
    }
}

#[derive(Clone)]
struct ServerDetails {
    // Native input closures are reserved with the assignment, even before transfer.
    jobs_assigned: dist::JobMap<placement::AssignedNative>,
    // Reservations for assignment RPCs still in flight. Once assigned,
    // the state and unclaimed timeout are owned exclusively by JobDetail.
    jobs_assigning: dist::JobMap<Instant>,
    reservation_version: u64,
    last_seen: Instant,
    // Wire ages are relative to the heartbeat. Locally observed transitions
    // have their own origin; advancing one job never rewrites another job.
    queue_clock: Instant,
    phase_origins: dist::JobMap<Instant>,
    confirmed_inputs: Arc<std::sync::OnceLock<Arc<placement::pipeline::ConfirmedInputs>>>,
    forecast_graph: Arc<Mutex<Option<Arc<placement::pipeline::WorkerGraph>>>>,
    queue_observation: queue_observation::Observation,
    visibility: Option<(ServerId, Arc<sccache_cluster_identity::mesh::Mesh>)>,
    last_error: Option<Instant>,
    cpu_capacity: f64,
    server_nonce: ServerNonce,
    worker_name: Option<String>,
    capabilities: dist::WorkerCapabilities,
    recent_residency: placement::RecentResidency,
    job_authorizer: Arc<dyn JobAuthorizer>,
}

struct BlobSourceCandidate {
    local: bool,
    id: ServerId,
    nonce: ServerNonce,
    seen: Instant,
    locality: u8,
    rate: u64,
    score: f64,
}

type SourceWorker<'a> = (
    ServerId,
    &'a ServerDetails,
    bool,
    bool,
    u64,
    Vec<&'a dist::NativeInputBlobs>,
);
type SignedSources = Vec<Vec<(dist::NativeBlobSource, ServerNonce)>>;

struct SourceBatch<'a> {
    blobs: &'a [(sccache::build_runtime::BlobRef, Option<ServerId>)],
    workers: &'a [SourceWorker<'a>],
    current: &'a ServerRegistry,
    recipient: sccache::build_runtime::wire::BlobRecipient,
    recovery: Option<&'a placement::PeerRecoveryPlan>,
    now: Instant,
    allow_unknown: bool,
    limit: usize,
}

impl SourceBatch<'_> {
    fn rank_candidates(
        &self,
        blob: sccache::build_runtime::BlobRef,
        producer: Option<ServerId>,
        matching: &mut HashMap<usize, bool>,
        options: &mut Vec<BlobSourceCandidate>,
    ) {
        for (id, worker, local, healthy, rate, trees) in self.workers {
            let Some(live) = self.current.get(id) else {
                continue;
            };
            if live.server_nonce != worker.server_nonce || !live.source_available(*id, producer) {
                continue;
            }
            let locality = if producer == Some(*id) {
                4_u8
            } else if !healthy {
                continue;
            } else if worker
                .recent_residency
                .retained(blob.id, blob.size, self.now)
                || trees.iter().any(|&tree| {
                    *matching
                        .entry(std::ptr::from_ref(tree) as usize)
                        .or_insert_with(|| tree.get(&blob.id) == Some(&blob.size))
                })
            {
                3
            } else if worker
                .recent_residency
                .contains(blob.id, blob.size, self.now)
            {
                2
            } else {
                u8::from(
                    worker
                        .capabilities
                        .native_placement
                        .residency
                        .as_ref()
                        .is_some_and(|residency| residency.may_contain(blob.id)),
                )
            };
            if locality == 0 && !self.allow_unknown {
                continue;
            }
            options.push(BlobSourceCandidate {
                local: *local,
                id: *id,
                nonce: live.server_nonce.clone(),
                seen: worker.last_seen,
                locality,
                rate: *rate,
                score: self
                    .recovery
                    .as_ref()
                    .map_or(0.0, |plan| plan.score(*id, blob.size)),
            });
        }
    }

    fn sign(&self) -> Result<SignedSources> {
        let mut matching = HashMap::<usize, bool>::new();
        let mut options = Vec::new();
        let mut signed = Vec::with_capacity(self.blobs.len());
        for &(blob, producer) in self.blobs {
            matching.clear();
            options.clear();
            self.rank_candidates(blob, producer, &mut matching, &mut options);
            let rank = |a: &BlobSourceCandidate, b: &BlobSourceCandidate| {
                b.local
                    .cmp(&a.local)
                    .then_with(|| b.locality.cmp(&a.locality))
                    .then_with(|| a.score.total_cmp(&b.score))
                    .then_with(|| b.rate.cmp(&a.rate))
                    .then_with(|| b.seen.cmp(&a.seen))
                    .then_with(|| a.id.cmp(&b.id))
            };
            if options.len() > self.limit {
                options.select_nth_unstable_by(self.limit, rank);
                options.truncate(self.limit);
            }
            options.sort_unstable_by(rank);
            let sources = options
                .iter()
                .take(self.limit)
                .map(|candidate| {
                    let owner = self
                        .current
                        .get(&candidate.id)
                        .context("source missing from immutable snapshot")?;
                    let token = owner
                        .job_authorizer
                        .generate_blob_token(blob, self.recipient)?;
                    Ok((
                        dist::NativeBlobSource {
                            server: candidate.id,
                            token,
                        },
                        candidate.nonce.clone(),
                    ))
                })
                .collect::<Result<Vec<_>>>()?;
            signed.push(sources);
        }
        Ok(signed)
    }
}

impl ServerDetails {
    fn reserve(&mut self, job_id: JobId, assigned: placement::AssignedNative) {
        self.reservation_version = self.reservation_version.wrapping_add(1);
        self.queue_observation.reserve(
            self.capabilities
                .native_placement
                .queue
                .jobs
                .contains_key(&job_id),
        );
        assert!(self.jobs_assigned.insert(job_id, assigned).is_none());
        assert!(self.jobs_assigning.insert(job_id, Instant::now()).is_none());
    }

    fn remove_assignment(&mut self, id: JobId) -> Option<placement::AssignedNative> {
        let removed = self.jobs_assigned.remove(&id);
        if removed.is_some() {
            self.queue_observation.remove_assignment(
                self.capabilities
                    .native_placement
                    .queue
                    .jobs
                    .contains_key(&id),
            );
        }
        removed
    }

    fn apply_reported_progress(
        &mut self,
        id: JobId,
        progress: Option<dist::NativeJobProgress>,
        completed: Option<Instant>,
        now: Instant,
    ) {
        let raw = progress.map(|progress| progress.phase);
        let queue = &mut self.capabilities.native_placement.queue;
        let previous = queue.jobs.get(&id).map(|progress| progress.phase);
        if let Some(progress) = progress {
            queue.jobs.insert(id, progress);
            self.phase_origins.insert(id, now);
        } else {
            queue.jobs.remove(&id);
            self.phase_origins.remove(&id);
        }
        let assigned = self.jobs_assigned.get_mut(&id);
        let owned = assigned.is_some();
        if let Some(assigned) = assigned {
            if let Some(milestone) = assigned.milestone
                && milestone.apply(queue, id, now)
            {
                self.phase_origins.insert(id, now);
            }
            if let Some(progress) = queue.jobs.get(&id) {
                assigned.release_staging_catalog(progress.phase);
            }
        }
        if raw.is_some()
            && let Some(completed) = completed
            && placement::Milestone::reached(
                sccache::build_runtime::wire::NativeJobPhase::Terminal,
                completed,
            )
            .apply(queue, id, now)
        {
            self.phase_origins.insert(id, now);
        }
        let effective = queue.jobs.get(&id).map(|progress| progress.phase);
        self.queue_observation
            .replace(id, previous, effective, raw, owned);
    }

    fn phase_age(&self, id: JobId, progress: &dist::NativeJobProgress, now: Instant) -> u64 {
        let origin = self
            .phase_origins
            .get(&id)
            .copied()
            .unwrap_or(self.queue_clock);
        progress.phase_nanoseconds.saturating_add(
            u64::try_from(now.saturating_duration_since(origin).as_nanos()).unwrap_or(u64::MAX),
        )
    }

    fn apply_milestones(&mut self, now: Instant) {
        self.phase_origins.clear();
        let queue = &mut self.capabilities.native_placement.queue;
        for (&id, job) in self.jobs_assigned.iter_mut() {
            if let Some(milestone) = job.milestone {
                milestone.apply(queue, id, now);
            }
            if let Some(progress) = queue.jobs.get(&id) {
                job.release_staging_catalog(progress.phase);
            }
        }
    }

    fn native_milestone(
        &mut self,
        id: JobId,
        phase: sccache::build_runtime::wire::NativeJobPhase,
        now: Instant,
    ) {
        if let Some(assigned) = self.jobs_assigned.get_mut(&id) {
            placement::Milestone::advance(&mut assigned.milestone, phase, now);
            assigned.release_staging_catalog(phase);
            let queue = &mut self.capabilities.native_placement.queue;
            let previous = queue.jobs.get(&id).map(|progress| progress.phase);
            if let Some(milestone) = assigned.milestone
                && milestone.apply(queue, id, now)
            {
                self.phase_origins.insert(id, now);
                let effective = queue.jobs.get(&id).map(|progress| progress.phase);
                let raw = self.queue_observation.raw_phase(id);
                self.queue_observation
                    .replace(id, previous, effective, raw, true);
                self.queue_observation.refresh_compiler_active(queue);
            }
        }
    }

    #[cfg(any(test, feature = "scheduler-dashboard"))]
    fn compiler_demand(&self) -> usize {
        self.capabilities
            .native_placement
            .queue
            .compiler_demand(self.jobs_assigned.keys().copied())
    }

    const fn reservation_capacity(&self) -> usize {
        self.capabilities.native_placement.queue.capacity as usize
    }

    fn source_available(&self, id: ServerId, producer: Option<ServerId>) -> bool {
        producer == Some(id)
            || (self.last_seen.elapsed()
                < sccache_timing::timeouts().scheduler_placement_freshness()
                && self.last_error.is_none())
    }

    fn replica_available(&self, total: u64) -> bool {
        self.last_seen.elapsed() < sccache_timing::timeouts().cluster_assignment_freshness()
            && self.last_error.is_none()
            && self
                .capabilities
                .native_placement
                .replication
                .max_replica_bytes
                .is_some_and(|max| max.get() >= total)
    }

    fn native_headroom(&self) -> usize {
        if self.last_seen.elapsed() > sccache_timing::timeouts().cluster_assignment_freshness()
            || self.visibility.as_ref().is_some_and(|(id, mesh)| {
                !mesh.peer_visible(*id, sccache_cluster_identity::Role::Node)
            })
        {
            return 0;
        }
        // A failed assignment requires a fresh heartbeat and one successful
        // new dispatch before the worker gets its entire queue back.
        if self
            .last_error
            .is_some_and(|failed| self.last_seen <= failed || !self.jobs_assigning.is_empty())
        {
            return 0;
        }
        let available = self
            .queue_observation
            .headroom(&self.capabilities.native_placement.queue);
        if self.last_error.is_some() {
            available.min(1)
        } else {
            available
        }
    }
}

impl Scheduler {
    #[cfg(feature = "scheduler-dashboard")]
    fn dashboard_changed(&self) {
        if let Some(sender) = self.dashboard_waker.get() {
            let _ = sender.try_send(());
        }
    }

    #[must_use = "the scheduler owns its worker and job state"]
    pub fn new() -> Self {
        Self::with_drain(None)
    }

    fn with_drain(maintenance_drain_file: Option<PathBuf>) -> Self {
        let mut bytes = [0u8; size_of::<u64>()];
        rand::fill(&mut bytes);
        Self::with_job_id_base_and_drain(u64::from_le_bytes(bytes), maintenance_drain_file)
    }

    #[cfg(test)]
    fn with_job_id_base(job_id_base: u64) -> Self {
        Self::with_job_id_base_and_drain(job_id_base, None)
    }

    fn with_job_id_base_and_drain(
        job_id_base: u64,
        maintenance_drain_file: Option<PathBuf>,
    ) -> Self {
        let width = std::thread::available_parallelism().map_or(2, |width| width.get().max(2));
        Self {
            job_id_base,
            job_count: AtomicUsize::new(0),
            #[cfg(feature = "scheduler-dashboard")]
            dashboard_waker: std::sync::OnceLock::new(),
            #[cfg(feature = "scheduler-dashboard")]
            dashboard_clients: Mutex::default(),
            maintenance_drain_file,
            maintenance_frozen: std::sync::atomic::AtomicBool::new(false),
            queue_changed: tokio::sync::Notify::new(),
            compute_registered: std::sync::atomic::AtomicBool::new(false),
            worker_mesh: std::sync::OnceLock::new(),
            admission: Mutex::new(admission::Queue::new(width)),
            quote_slots: tokio::sync::Semaphore::new((width / 4).max(1)),
            jobs: Mutex::new(BTreeMap::new()),
            servers: Mutex::new(ServerRegistry::default()),
            completed_acks: Mutex::new(CompletedJobAcks::default()),
            exploration: Mutex::new(Exploration::default()),
            cost_book: std::sync::Arc::new(Mutex::new(Arc::new(placement::CostBook::default()))),
        }
    }

    fn reconcile_worker_report(
        &self,
        details: &mut ServerDetails,
        jobs: &mut BTreeMap<JobId, JobDetail>,
        server: ServerId,
        active: &[JobId],
        now: Instant,
    ) -> Result<HeartbeatServerResult> {
        details.apply_milestones(now);
        self.completed_acks
            .lock()
            .map_err(|_| anyhow::anyhow!("completion acknowledgment mutex poisoned"))?
            .reconcile_native_queue(
                server,
                &mut details.capabilities.native_placement.queue,
                now,
            );
        details.queue_observation.recount(
            &mut details.capabilities.native_placement.queue,
            details.jobs_assigned.keys().copied(),
        );
        details.recent_residency.reap(now);
        reconcile_stale_assignments(details, jobs, server, active, now);
        let mut assigned_job_ids: Vec<_> = details.jobs_assigned.keys().copied().collect();
        assigned_job_ids.sort_unstable();
        Ok(HeartbeatServerResult {
            is_new: false,
            assigned_job_ids,
            lost_jobs: Vec::new(),
        })
    }

    fn is_draining(&self) -> bool {
        self.maintenance_frozen.load(Ordering::Acquire)
    }

    fn next_job_id(&self) -> JobId {
        let job_count = self.job_count.fetch_add(1, Ordering::Relaxed) as u64;
        JobId(self.job_id_base.wrapping_add(job_count))
    }

    /// Read the live compute registration and its next possible expiry.
    /// This is independent of currently free compiler slots.
    fn incarnation_observation(&self) -> Result<(dist::SchedulerIncarnation, Option<Instant>)> {
        let now = Instant::now();
        let expiry = sccache_timing::timeouts().cluster_peer_expiry();
        let servers = self
            .servers
            .lock()
            .map_err(|_| anyhow::anyhow!("servers mutex poisoned"))?;
        let deadline = servers
            .values()
            .filter(|server| {
                server.reservation_capacity() != 0
                    && server.visibility.as_ref().is_none_or(|(id, mesh)| {
                        mesh.peer_visible(*id, sccache_cluster_identity::Role::Node)
                    })
            })
            .filter_map(|server| server.last_seen.checked_add(expiry))
            .filter(|&deadline| deadline > now)
            .max();
        let changed = self
            .compute_registered
            .swap(deadline.is_some(), Ordering::AcqRel)
            != deadline.is_some();
        drop(servers);
        if changed {
            self.queue_changed.notify_waiters();
        }
        Ok((
            dist::SchedulerIncarnation {
                epoch: self.job_id_base,
                compute_registered: deadline.is_some(),
            },
            deadline,
        ))
    }

    fn publish_incarnation(&self) {
        if let Err(error) = self.incarnation_observation() {
            warn!("Could not refresh compute registration: {error:#}");
        }
    }

    fn prune_servers(
        servers: &mut MutexGuard<ServerRegistry>,
        jobs: &mut MutexGuard<BTreeMap<JobId, JobDetail>>,
    ) {
        let now = Instant::now();

        let mut dead_servers = Vec::new();
        let stale: Vec<_> = servers
            .iter()
            .filter(|(_, details)| {
                now.saturating_duration_since(details.last_seen)
                    > sccache_timing::timeouts().cluster_peer_expiry()
            })
            .map(|(&id, _)| id)
            .collect();
        for server_id in stale {
            let Some(details) = servers.get_mut(&server_id) else {
                continue;
            };
            // A missing telemetry heartbeat cannot revoke a job that is
            // independently proving liveness via authenticated renewals.
            // Keep only those jobs, and admit no new work on stale capacity.
            let lost = details
                .jobs_assigned
                .keys()
                .copied()
                .filter(|id| {
                    !jobs
                        .get(id)
                        .is_some_and(|job| job.server_id == server_id && job.recently_active(now))
                })
                .collect::<Vec<_>>();
            for job_id in lost {
                log_lost_job(job_id, server_id, "heartbeat_timeout", jobs.get(&job_id));
                jobs.remove(&job_id);
                details.remove_assignment(job_id);
                details.jobs_assigning.remove(&job_id);
            }
            if details.jobs_assigned.is_empty() {
                dead_servers.push(server_id);
            }
        }

        for server_id in dead_servers {
            warn!("Server {server_id} appears to be dead, pruning it in the scheduler");
            servers.remove(&server_id);
        }
    }
}

impl Default for Scheduler {
    fn default() -> Self {
        Self::new()
    }
}

struct Reservation {
    #[cfg(feature = "scheduler-dashboard")]
    trace: Option<sccache::latency_trace::TraceContext>,
    job_id: JobId,
    server_id: ServerId,
    ticket: sccache::build_runtime::wire::Ticket,
    auth: String,
    prediction: Option<placement::PlacementEstimate>,
    estimated_result_bytes: Option<u64>,
}

// An assignment owns capacity from reservation until publication. Dropping an
// unfinished RPC (including a cancelled spawn_blocking result) releases it.
struct AssignmentGuard {
    scheduler: Arc<Scheduler>,
    server_id: ServerId,
    job_id: JobId,
}

impl Drop for AssignmentGuard {
    fn drop(&mut self) {
        if let Ok(mut servers) = self.scheduler.servers.lock()
            && servers
                .get(&self.server_id)
                .is_some_and(|entry| entry.jobs_assigning.contains_key(&self.job_id))
            && let Some(entry) = servers.get_mut(&self.server_id)
            && entry.jobs_assigning.remove(&self.job_id).is_some()
        {
            entry.remove_assignment(self.job_id);
            entry.last_error = Some(Instant::now());
        }
        self.scheduler.capacity_changed();
        #[cfg(feature = "scheduler-dashboard")]
        self.scheduler.dashboard_changed();
    }
}

struct NoCapacity {
    servers: usize,
    saturated_native: bool,
}

/// Native admission distinguishes incompatible platforms from a compatible
/// fleet with no free queue headroom. Called while holding the servers lock.
fn native_capacity_failure(
    servers: &ServerRegistry,
    platform: sccache::build_runtime::ContentId,
    address_space: sccache::build_runtime::AddressSpaceLayout,
) -> Option<NoCapacity> {
    let mut compatible = false;
    for details in servers.values() {
        if details
            .capabilities
            .supports_command(platform, address_space)
        {
            compatible = true;
            if details.native_headroom() != 0 {
                return None;
            }
        }
    }
    Some(NoCapacity {
        servers: servers.len(),
        saturated_native: compatible,
    })
}

struct ForecastCosts {
    learned: BTreeMap<ServerId, placement::ActionCost>,
    delivery_fractions: BTreeMap<ServerId, placement::DeliveryMix>,
    estimated_result_bytes: Option<u64>,
}

struct CandidateSet {
    saturated_native: bool,
    healthy: Vec<(ServerId, f64)>,
    retry: Vec<(ServerId, f64)>,
    predictions: BTreeMap<ServerId, placement::PlacementEstimate>,
}

struct PreparedPlacement {
    independent: bool,
    snapshot: ServerRegistry,
    server_id: ServerId,
    nonce: ServerNonce,
    last_error: Option<Instant>,
    authorizer: Arc<dyn JobAuthorizer>,
    host_prior: placement::ActionCost,
    class: placement::ActionClass,
    candidates: CandidateSet,
    estimated_result_bytes: Option<u64>,
    exploration: Exploration,
}

fn trace_native_assignment(
    job_id: JobId,
    server_id: ServerId,
    class: Option<placement::ActionClass>,
    candidates: &CandidateSet,
    estimated_result_bytes: Option<u64>,
    host_prior: placement::ActionCost,
) {
    if let Some(class) = class {
        trace!(target: "native_placement_replay", "{}", serde_json::json!({
            "kind": "assigned", "job": job_id.0, "worker": server_id, "class": class,
            "candidates": candidates.predictions,
            "estimated_result_bytes": estimated_result_bytes,
            "host_prior": host_prior,
            "healthy": candidates.healthy.iter().map(|(id, _)| *id).collect::<Vec<_>>(),
        }));
    }
}

impl CandidateSet {
    fn recompute_worker(
        &self,
        constraint: sccache::build_runtime::wire::RecomputeConstraint,
        now: Instant,
    ) -> Option<ServerId> {
        self.healthy
            .iter()
            .find(|(peer, score)| {
                *peer == constraint.worker
                    && Duration::try_from_secs_f64(*score)
                        .is_ok_and(|cost| cost < constraint.deadline.saturating_duration_since(now))
            })
            .map(|(peer, _)| *peer)
    }

    const fn no_capacity(&self, servers: usize) -> NoCapacity {
        NoCapacity {
            servers,
            saturated_native: self.saturated_native,
        }
    }
}

fn collect_candidates(
    servers: &ServerRegistry,
    native: &NativeAssignment,
    transfer_plan: &NativeTransferPlan<'_>,
    learned: &BTreeMap<ServerId, placement::ActionCost>,
    previous: Option<&PreparedPlacement>,
) -> CandidateSet {
    let platform = native.spec.platform;
    let mut healthy = Vec::new();
    let mut retry = Vec::new();
    let mut predictions = BTreeMap::new();
    let mut saturated_native = false;
    for (&server_id, details) in servers.iter() {
        if !details
            .capabilities
            .supports_command(platform, native.spec.command.address_space)
        {
            continue;
        }
        if details.native_headroom() == 0 {
            saturated_native = true;
            continue;
        }
        let Some(forecast) =
            placement::WorkerForecast::new(details, learned.get(&server_id).copied())
        else {
            continue;
        };
        let cached = previous
            .filter(|previous| {
                previous.independent
                    && transfer_plan.independent_candidates()
                    && servers.same_worker(&previous.snapshot, &server_id)
            })
            .and_then(|previous| previous.candidates.predictions.get(&server_id))
            .filter(|prediction| prediction.cost == forecast.cost);
        let estimate = cached.copied().unwrap_or_else(|| {
            native_estimate(
                forecast,
                &native.input_closure,
                Peer::Node(server_id),
                transfer_plan,
            )
        });
        predictions.insert(server_id, estimate);
        let weight = estimate.seconds;
        if details.last_error.is_some() {
            retry.push((server_id, weight));
        } else {
            healthy.push((server_id, weight));
        }
    }

    CandidateSet {
        saturated_native,
        healthy,
        retry,
        predictions,
    }
}

impl Scheduler {
    fn forecast_costs(
        &self,
        servers: &ServerRegistry,
        assignment: &NativeAssignment,
        class: placement::ActionClass,
        now: Instant,
    ) -> ForecastCosts {
        let platform = assignment.spec.platform;
        let book = self
            .cost_book
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone();
        let learned: BTreeMap<_, _> = servers
            .iter()
            .filter(|(_, details)| {
                details
                    .capabilities
                    .supports_command(platform, assignment.spec.command.address_space)
                    && details.native_headroom() != 0
            })
            .map(|(&peer, details)| {
                (
                    peer,
                    book.predict(
                        placement::WorkerScope { peer, platform },
                        class,
                        &details.capabilities.native_placement,
                        now,
                    ),
                )
            })
            .collect();
        let delivery_fractions = learned
            .keys()
            .map(|&producer| {
                let local = assignment
                    .receiver
                    .as_ref()
                    .is_some_and(|(requester, rates)| {
                        *requester == producer && rates.local_cas.is_some()
                    });
                let fraction = assignment.recompute.map_or_else(
                    || {
                        let prior = placement::DeliveryMix::for_candidate(1_000_000, local);
                        assignment
                            .receiver
                            .as_ref()
                            .zip(assignment.delivery_profile)
                            .map_or(prior, |((requester, _), profile)| {
                                book.delivery_mix(*requester, producer, profile, prior, now)
                            })
                    },
                    |constraint| {
                        placement::DeliveryMix::for_candidate(constraint.remote_fraction, local)
                    },
                );
                (producer, fraction)
            })
            .collect();
        let estimated_result_bytes = book.result_reservation(platform, class, now);
        ForecastCosts {
            learned,
            delivery_fractions,
            estimated_result_bytes,
        }
    }

    fn select_candidate(
        native_inputs: &dist::NativeInputClosure,
        transfer_plan: &NativeTransferPlan<'_>,
        servers: &ServerRegistry,
        candidates: &CandidateSet,
        history: &mut Exploration,
        now: Instant,
    ) -> Option<ServerId> {
        [&candidates.healthy, &candidates.retry]
            .into_iter()
            .find_map(|group| {
                choose_worker(
                    group,
                    servers,
                    native_inputs,
                    &candidates.predictions,
                    transfer_plan,
                    history,
                    now,
                )
            })
    }

    fn forecast_job(
        &self,
        assignment: &NativeAssignment,
        network: &NetworkSnapshot,
        packages: &sccache::build_runtime::PackageCatalog,
        assigned_at: Instant,
        previous: Option<&PreparedPlacement>,
    ) -> Result<std::result::Result<PreparedPlacement, NoCapacity>> {
        let platform = assignment.spec.platform;
        let inputs = &assignment.input_closure;
        let class = placement::ActionClass::from_spec(&assignment.spec)?;
        let snapshot = {
            let servers = self
                .servers
                .lock()
                .map_err(|_| anyhow::anyhow!("servers mutex poisoned"))?;
            if let Some(mut failure) =
                native_capacity_failure(&servers, platform, assignment.spec.command.address_space)
            {
                if assignment.recompute.is_some() {
                    failure.saturated_native = false;
                }
                return Ok(Err(failure));
            }
            servers.clone()
        };

        // Forecast against an immutable registry generation; reservation
        // commits revalidate the selected worker independently.
        let costs = self.forecast_costs(&snapshot, assignment, class, assigned_at);
        let transfer_plan = NativeTransferPlan::new(
            network,
            &snapshot,
            Some(packages),
            Some(inputs),
            assignment.receiver.as_ref(),
        )
        .with_delivery_fractions(costs.delivery_fractions);
        let now = Instant::now();
        let candidates = collect_candidates(
            &snapshot,
            assignment,
            &transfer_plan,
            &costs.learned,
            previous,
        );
        let estimated_result_bytes = costs.estimated_result_bytes;
        let mut exploration = self
            .exploration
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .snapshot();
        let selected = assignment.recompute.map_or_else(
            || {
                Self::select_candidate(
                    inputs,
                    &transfer_plan,
                    &snapshot,
                    &candidates,
                    &mut exploration,
                    now,
                )
            },
            |constraint| candidates.recompute_worker(constraint, Instant::now()),
        );
        let Some(server_id) = selected else {
            return Ok(Err(if assignment.recompute.is_some() {
                NoCapacity {
                    servers: snapshot.len(),
                    saturated_native: false,
                }
            } else {
                candidates.no_capacity(snapshot.len())
            }));
        };
        let previous = &snapshot[&server_id];
        Ok(Ok(PreparedPlacement {
            server_id,
            nonce: previous.server_nonce.clone(),
            last_error: previous.last_error,
            authorizer: Arc::clone(&previous.job_authorizer),
            host_prior: placement::ActionCost::baseline(&previous.capabilities.native_placement),
            class,
            candidates,
            estimated_result_bytes,
            exploration,
            independent: transfer_plan.independent_candidates(),
            snapshot,
        }))
    }

    fn reserve_job(
        &self,
        assignment: &NativeAssignment,
        network: &NetworkSnapshot,
        packages: &Arc<sccache::build_runtime::PackageCatalog>,
        assigned_at: Instant,
    ) -> Result<std::result::Result<Reservation, NoCapacity>> {
        // A losing optimistic commit keeps its unchanged candidate forecasts.
        // Bounded repricing releases the admission ticket under sustained contention.
        let mut previous = None;
        for _ in 0..3 {
            let prepared = match self.forecast_job(
                assignment,
                network,
                packages,
                assigned_at,
                previous.as_ref(),
            )? {
                Ok(prepared) => prepared,
                Err(reason) => return Ok(Err(reason)),
            };
            if let Some(reservation) = self.commit_placement(assignment, packages, &prepared)? {
                return Ok(Ok(reservation));
            }
            previous = Some(prepared);
        }
        let servers = self
            .servers
            .lock()
            .map_err(|_| anyhow::anyhow!("servers mutex poisoned"))?;
        Ok(Err(NoCapacity {
            servers: servers.len(),
            saturated_native: !self.is_draining() && assignment.recompute.is_none(),
        }))
    }

    fn commit_placement(
        &self,
        assignment: &NativeAssignment,
        packages: &Arc<sccache::build_runtime::PackageCatalog>,
        prepared: &PreparedPlacement,
    ) -> Result<Option<Reservation>> {
        let PreparedPlacement {
            server_id,
            nonce,
            last_error,
            authorizer,
            host_prior,
            class,
            candidates,
            estimated_result_bytes,
            exploration,
            snapshot,
            independent: _,
        } = prepared;
        let (server_id, class, estimated_result_bytes) =
            (*server_id, *class, *estimated_result_bytes);
        let platform = assignment.spec.platform;
        #[cfg(feature = "scheduler-dashboard")]
        let description = Some(dashboard::describe_native(assignment));
        let job_id = self.next_job_id();
        let auth = authorizer
            .generate_token(job_id)
            .context("Could not create an auth token for this job")?;
        let prediction = candidates.predictions.get(&server_id).copied();

        let mut servers = self
            .servers
            .lock()
            .map_err(|_| anyhow::anyhow!("servers mutex poisoned"))?;
        let now = Instant::now();
        if self.is_draining()
            || assignment.recompute.is_some_and(|constraint| {
                prediction.is_none_or(|estimate| {
                    !Duration::try_from_secs_f64(estimate.seconds)
                        .is_ok_and(|cost| cost < constraint.deadline.saturating_duration_since(now))
                })
            })
        {
            return Ok(None);
        }
        // A forecast is advisory. Never let a superseded incarnation,
        // new failure or newly full queue consume an actual reservation.
        let previous = &snapshot[&server_id];
        if !servers.get(&server_id).is_some_and(|details| {
            &details.server_nonce == nonce
                && &details.last_error == last_error
                && details.reservation_version == previous.reservation_version
                && details
                    .capabilities
                    .supports_command(platform, assignment.spec.command.address_space)
                && details.native_headroom() > 0
        }) {
            return Ok(None);
        }
        let mut history = self
            .exploration
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if !history.proposal_available(exploration, now) {
            return Ok(None);
        }
        let server_details = servers
            .get_mut(&server_id)
            .context("worker disappeared during placement commit")?;
        let assigned = placement::AssignedNative {
            #[cfg(feature = "scheduler-dashboard")]
            dashboard: description,
            packages: (!packages.is_empty()).then(|| Arc::clone(packages)),
            inputs: assignment.input_closure.clone(),
            class: Some(class),
            cost: prediction.map(|estimate| estimate.cost),
            milestone: None,
            local_write_rate: placement::local_write_rate(
                assignment.receiver.as_ref(),
                sccache::build_runtime::Peer::Node(server_id),
            ),
        };
        server_details.reserve(job_id, assigned);
        history.commit(exploration.clone());
        drop(history);
        drop(servers);
        trace_native_assignment(
            job_id,
            server_id,
            Some(class),
            candidates,
            estimated_result_bytes,
            *host_prior,
        );
        info!("Job {job_id} created and will be assigned to server {server_id:?}");
        Ok(Some(Reservation {
            #[cfg(feature = "scheduler-dashboard")]
            trace: assignment.trace,
            job_id,
            server_id,
            ticket: assignment.ticket,
            auth,
            prediction,
            estimated_result_bytes,
        }))
    }
}

impl Scheduler {
    async fn allocate_job(
        self: Arc<Self>,
        requester: &dyn SchedulerOutgoing,
        mut assignment: NativeAssignment,
        network: NetworkSnapshot,
        packages: &Arc<sccache::build_runtime::PackageCatalog>,
    ) -> Result<AllocJobResult> {
        let network = Arc::new(network);
        assignment.scheduler_incarnation = self.job_id_base;
        let (assignment, reservation, guard, assigned_at) = loop {
            let (permit, outcome) = self.admit(&assignment).await?;
            match outcome {
                admission::Outcome::Ready => {}
                admission::Outcome::Draining => {
                    return Ok(AllocJobResult::Fail {
                        msg: "scheduler is draining for maintenance".to_owned(),
                    });
                }
                admission::Outcome::Unavailable(count) => {
                    return Ok(AllocJobResult::Fail {
                        msg: if assignment.recompute.is_some() {
                            "recomputation placement unavailable".to_owned()
                        } else {
                            format!(
                                "No available capacity on compatible workers across {count} servers"
                            )
                        },
                    });
                }
            }
            let scheduler = Arc::clone(&self);
            let network = Arc::clone(&network);
            let packages = Arc::clone(packages);
            let prepared = tokio::task::spawn_blocking(move || -> Result<_> {
                let _admission = permit;
                let assigned_at = Instant::now();
                match scheduler.reserve_job(&assignment, &network, &packages, assigned_at)? {
                    Ok(reservation) => {
                        let guard = AssignmentGuard {
                            scheduler: Arc::clone(&scheduler),
                            server_id: reservation.server_id,
                            job_id: reservation.job_id,
                        };
                        #[cfg(feature = "scheduler-dashboard")]
                        scheduler.dashboard_changed();
                        assignment.estimated_result_bytes = reservation.estimated_result_bytes;
                        Ok(Ok((assignment, reservation, guard, assigned_at)))
                    }
                    Err(reason) => Ok(Err((assignment, reason))),
                }
            })
            .await??;
            match prepared {
                Ok(reservation) => break reservation,
                Err((
                    pending,
                    NoCapacity {
                        saturated_native: true,
                        ..
                    },
                )) => {
                    // Another forecast may have committed the selected
                    // worker first. Rejoin capacity-driven admission.
                    assignment = pending;
                }
                Err((_, NoCapacity { servers: count, .. })) => {
                    return Ok(AllocJobResult::Fail {
                        msg: format!(
                            "No available capacity on compatible workers across {count} servers"
                        ),
                    });
                }
            }
        };
        let result = requester
            .do_assign_job(
                reservation.server_id,
                reservation.job_id,
                assignment,
                reservation.auth.clone(),
            )
            .await;
        tokio::task::spawn_blocking(move || {
            // Both reservation completion and cancellation acquire scheduler
            // state locks; neither belongs on the transport executor.
            let _guard = guard;
            self.complete_reservation(
                reservation,
                &result.context("assign job failed")?,
                assigned_at,
            )
        })
        .await?
    }

    fn complete_reservation(
        &self,
        reservation: Reservation,
        result: &AssignJobResult,
        assigned_at: Instant,
    ) -> Result<AllocJobResult> {
        let Reservation {
            #[cfg(feature = "scheduler-dashboard")]
            trace,
            job_id,
            server_id,
            ticket,
            auth,
            prediction,
            ..
        } = reservation;
        let AssignJobResult { state } = *result;
        {
            // LOCKS
            let mut jobs = self
                .jobs
                .lock()
                .map_err(|_| anyhow::anyhow!("jobs mutex poisoned"))?;
            let mut servers = self
                .servers
                .lock()
                .map_err(|_| anyhow::anyhow!("servers mutex poisoned"))?;

            let Some(details) = servers.get_mut(&server_id) else {
                let msg = format!("Job {job_id} assignment completed after server disappeared");
                warn!("{msg}");
                return Err(
                    anyhow::Error::new(sccache::build_runtime::NativeServiceBusy).context(msg),
                );
            };
            if !details.jobs_assigned.contains_key(&job_id)
                || !details.jobs_assigning.contains_key(&job_id)
            {
                let msg = format!(
                    "Job {job_id} assignment reservation was cleaned up before allocation completed"
                );
                warn!("{msg}");
                return Err(
                    anyhow::Error::new(sccache::build_runtime::NativeServiceBusy).context(msg),
                );
            }

            // Publish the job and retire its reservation under both locks.
            // A heartbeat can never see an assigned job with neither owner.
            assert!(
                jobs.insert(
                    job_id,
                    JobDetail {
                        #[cfg(feature = "scheduler-dashboard")]
                        trace,
                        server_id,
                        ticket,
                        state,
                        state_since: Instant::now(),
                        missing_since: None,
                        last_activity: Instant::now(),
                        inputs_staged_at: None,
                        publication_began_at: None,
                        assigned_at,
                        prediction,
                        observed_result: false,
                    }
                )
                .is_none()
            );
            if let Some(started) = details.jobs_assigning.remove(&job_id)
                && details.last_error.is_some_and(|failed| started > failed)
            {
                details.last_error = None;
            }
            drop(servers);
            drop(jobs);
            info!("Job {job_id} successfully assigned and saved with state {state:?}");
        }
        let job_alloc = JobAlloc {
            auth,
            job_id,
            server_id,
        };
        Ok(AllocJobResult::Success { job_alloc })
    }
}

#[derive(Clone, Copy)]
struct CommitObservation<'a> {
    manifest: &'a sccache::build_runtime::ResultManifest,
    retained_after_begin: Duration,
    observation: Option<sccache::build_runtime::wire::ActionObservation>,
}

impl Scheduler {
    fn observe_commit(
        &self,
        server: &mut ServerDetails,
        detail: &mut JobDetail,
        job: JobId,
        commit: CommitObservation<'_>,
        now: Instant,
    ) {
        use sccache::build_runtime::wire::NativeJobPhase;
        let CommitObservation {
            manifest,
            retained_after_begin,
            observation,
        } = commit;
        let server_id = detail.server_id;
        if let Some(anchor) = detail.publication_began_at
            && let Err(error) =
                server
                    .recent_residency
                    .record(manifest, anchor, retained_after_begin, now)
        {
            warn!("Native output locality update failed: {error:#}");
        }
        if !detail.observed_result && detail.publication_began_at.is_some() {
            detail.observed_result = true;
            server.native_milestone(job, NativeJobPhase::Terminal, now);
            let Some(assigned) = server.jobs_assigned.get(&job) else {
                return;
            };
            server.recent_residency.record_inputs(&assigned.inputs, now);
            let Ok(blobs) = manifest.blobs() else {
                return;
            };
            let result_bytes = blobs.values().copied().fold(0_u64, u64::saturating_add);
            if let (Some(class), Some(observed)) =
                (assigned.class, observation.filter(|sample| sample.valid()))
            {
                if let Some(timing) = observed.worker_timing {
                    server.capabilities.native_placement.timing.adopt(timing);
                }
                if let Some(platform) = server.capabilities.native_platform {
                    let mut book = self
                        .cost_book
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    let scope = placement::WorkerScope {
                        peer: server_id,
                        platform,
                    };
                    let costs = Arc::make_mut(&mut book);
                    costs.observe(scope, class, observed, result_bytes, now);
                    if let Some(negotiated) = detail.publication_began_at {
                        costs.observe_commit(scope, now.saturating_duration_since(negotiated), now);
                    }
                    drop(book);
                }
                trace!(target: "native_placement_replay", "{}", serde_json::json!({
                    "kind": "completed", "job": job.0, "worker": server_id,
                    "class": class, "predicted_publication_seconds": detail.prediction.map(|prediction| prediction.publication_at),
                    "predicted_client_completion_seconds": detail.prediction.map(|prediction| prediction.completion_seconds),
                    "actual_inputs_ready_seconds": detail.inputs_staged_at.map(|staged| staged.saturating_duration_since(detail.assigned_at).as_secs_f64()),
                    "actual_result_negotiation_seconds": detail.publication_began_at.map(|began| began.saturating_duration_since(detail.assigned_at).as_secs_f64()),
                    "actual_staging_start_seconds": (detail.state == JobState::Started).then(|| detail.state_since.saturating_duration_since(detail.assigned_at).as_secs_f64()),
                    "actual_publication_seconds": now.saturating_duration_since(detail.assigned_at).as_secs_f64(),
                    "result_bytes": result_bytes,
                    "execution_nanoseconds": observed.execution_nanoseconds,
                    "worker_timing": observed.worker_timing,
                    "warm_staging_nanoseconds": observed.warm_staging_nanoseconds,
                    "publication_setup_nanoseconds": observed.publication_setup_nanoseconds,
                    "predicted_cost": assigned.cost,
                }));
            }
        }
    }
}

fn stale_assignment(
    details: &ServerDetails,
    jobs: &mut BTreeMap<JobId, JobDetail>,
    server_id: ServerId,
    id: JobId,
    active: bool,
    now: Instant,
) -> bool {
    match jobs.get_mut(&id) {
        Some(detail) if detail.server_id == server_id => {
            if active {
                if detail.state != JobState::Started {
                    detail.state_since = now;
                }
                detail.observe_activity(now);
                false
            } else if detail.state == JobState::Started {
                let since = detail.missing_since.get_or_insert(now);
                now.duration_since(*since) >= sccache_timing::timeouts().cluster_peer_expiry()
            } else {
                detail.is_stale_unclaimed(now)
            }
        }
        Some(_) => false,
        None => details.jobs_assigning.get(&id).is_some_and(|&since| {
            now.duration_since(since) > sccache_timing::timeouts().scheduler_unclaimed_pending()
        }),
    }
}

fn discard_stale_assignment(
    details: &mut ServerDetails,
    jobs: &mut BTreeMap<JobId, JobDetail>,
    server_id: ServerId,
    id: JobId,
) {
    log_lost_job(id, server_id, "stale_assignment", jobs.get(&id));
    if details.remove_assignment(id).is_none() {
        warn!("Stale job for server {server_id} not assigned: {id}");
    }
    details.jobs_assigning.remove(&id);
    jobs.remove(&id);
}

fn reconcile_stale_assignments(
    details: &mut ServerDetails,
    jobs: &mut BTreeMap<JobId, JobDetail>,
    server_id: ServerId,
    active_job_ids: &[JobId],
    now: Instant,
) {
    // The full periodic reconciliation catches jobs that never appeared in a
    // mutation report, including lost assignment requests.
    let active: HashSet<JobId> = active_job_ids.iter().copied().collect();
    let stale_jobs: Vec<_> = details
        .jobs_assigned
        .keys()
        .copied()
        .filter(|&id| stale_assignment(details, jobs, server_id, id, active.contains(&id), now))
        .collect();
    for id in stale_jobs {
        discard_stale_assignment(details, jobs, server_id, id);
    }
}

fn validate_heartbeat(
    server_id: ServerId,
    cpu_capacity: f64,
    capabilities: &dist::WorkerCapabilities,
) -> Result<()> {
    if !cpu_capacity.is_finite() || cpu_capacity < 0.0 {
        bail!("invalid worker CPU capacity {cpu_capacity}");
    }
    let placement = &capabilities.native_placement;
    anyhow::ensure!(
        capabilities.native_platform.is_some() == (placement.queue.capacity != 0)
            && (capabilities.native_platform.is_some()
                || (cpu_capacity == 0.0 && !capabilities.nonrandomized_address_space)),
        "native queue and CPU capacity must match advertised execution capability"
    );
    anyhow::ensure!(
        placement.timing.valid()
            && placement.cache_path_rates.valid()
            && placement.interfaces.valid()
            && sccache::build_runtime::wire::peer_transfer_rates_valid(
                &placement.peer_download_rates
            )
            && placement
                .peer_download_rates
                .iter()
                .all(|rate| rate.peer != server_id)
            && placement.queue.valid()
            && placement.replication.valid()
            && placement
                .package_limits
                .is_none_or(sccache::build_runtime::PackageDeliveryLimits::valid),
        "invalid native result or queue telemetry"
    );
    anyhow::ensure!(
        placement
            .residency
            .as_ref()
            .is_none_or(sccache::build_runtime::BlobResidency::valid),
        "invalid native placement telemetry"
    );
    Ok(())
}

impl Scheduler {
    #[cfg(test)]
    fn native_blob_sources(
        &self,
        blob: sccache::build_runtime::BlobRef,
        requester: Option<ServerId>,
        recipient: sccache::build_runtime::wire::BlobRecipient,
        producer: Option<ServerId>,
        recovery_network: Option<&NetworkSnapshot>,
    ) -> Result<Vec<dist::NativeBlobSource>> {
        self.native_blob_source_batch(&[(blob, producer)], requester, recipient, recovery_network)?
            .pop()
            .context("missing source plan")
    }
}

impl Scheduler {
    fn revalidate_blob_sources(
        &self,
        blobs: &[(sccache::build_runtime::BlobRef, Option<ServerId>)],
        signed: SignedSources,
    ) -> Result<Vec<Vec<dist::NativeBlobSource>>> {
        let servers = self
            .servers
            .lock()
            .map_err(|_| anyhow::anyhow!("servers mutex poisoned"))?
            .clone();
        let plans = signed
            .into_iter()
            .zip(blobs)
            .map(|(sources, (_, producer))| {
                sources
                    .into_iter()
                    .filter_map(|(source, nonce)| {
                        let current = servers.get(&source.server)?;
                        (current.server_nonce == nonce
                            && current.source_available(source.server, *producer))
                        .then_some(source)
                    })
                    .collect()
            })
            .collect();
        drop(servers);
        Ok(plans)
    }
}

#[async_trait::async_trait]
#[async_trait::async_trait]
impl SchedulerIncoming for Scheduler {
    fn placement_package_inputs(
        &self,
        assignment: &NativeAssignment,
    ) -> Result<Arc<dist::NativeInputBlobs>> {
        let snapshot = self
            .servers
            .lock()
            .map_err(|_| anyhow::anyhow!("servers mutex poisoned"))?
            .clone();
        let eligible = snapshot.values().filter(|details| {
            details.capabilities.supports_command(
                assignment.spec.platform,
                assignment.spec.command.address_space,
            ) && details.native_headroom() != 0
                && details
                    .capabilities
                    .native_placement
                    .package_limits
                    .is_some()
        });
        Ok(placement::package_placement_inputs(
            eligible,
            &assignment.input_closure,
            assignment.input_totals.blobs,
        ))
    }

    async fn handle_alloc_native_job(
        self: Arc<Self>,
        requester: &dyn SchedulerOutgoing,
        assignment: NativeAssignment,
        network: NetworkSnapshot,
        packages: std::sync::Arc<sccache::build_runtime::PackageCatalog>,
    ) -> Result<AllocJobResult> {
        #[cfg(feature = "scheduler-dashboard")]
        if let Some((id, rates)) = &assignment.receiver {
            let mut clients = self
                .dashboard_clients
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let now = Instant::now();
            clients.retain(|_, (seen, _)| {
                now.saturating_duration_since(*seen)
                    <= sccache_timing::timeouts().cluster_peer_expiry()
            });
            clients.insert(*id, (now, rates.clone()));
            drop(clients);
            self.dashboard_changed();
        }

        assignment.spec.validate()?;
        self.allocate_job(requester, assignment, network, &packages)
            .await
    }

    fn quote_native_job(
        &self,
        assignment: &NativeAssignment,
        network: &NetworkSnapshot,
        packages: &sccache::build_runtime::PackageCatalog,
        witness: sccache::build_runtime::wire::RecomputeWitness,
        remote_fraction: u64,
    ) -> Result<Option<sccache::build_runtime::wire::RecomputeQuote>> {
        use sccache::build_runtime::wire::RecomputeQuote;
        if self.is_draining() {
            return Ok(None);
        }
        // An optional comparison never queues behind actual allocations.
        let Ok(_slot) = self.quote_slots.try_acquire() else {
            return Ok(None);
        };
        assignment.spec.validate()?;
        anyhow::ensure!(
            remote_fraction <= 1_000_000,
            "invalid selected result fraction"
        );
        let class = placement::ActionClass::from_spec(&assignment.spec)?;
        let snapshot = self
            .servers
            .lock()
            .map_err(|_| anyhow::anyhow!("servers mutex poisoned"))?
            .clone();
        let now = Instant::now();
        let costs = self.forecast_costs(&snapshot, assignment, class, now);
        let plan = NativeTransferPlan::new(
            network,
            &snapshot,
            Some(packages),
            Some(&assignment.input_closure),
            assignment.receiver.as_ref(),
        )
        .with_remote_fraction(remote_fraction);
        let candidates = collect_candidates(&snapshot, assignment, &plan, &costs.learned, None);
        let best = candidates
            .healthy
            .iter()
            .filter(|(peer, score)| {
                *peer != witness.producer() && score.is_finite() && *score >= 0.0
            })
            .min_by(|(a, x), (b, y)| x.total_cmp(y).then_with(|| a.cmp(b)));
        let Some((worker, _)) = best else {
            return Ok(None);
        };
        let estimate = candidates
            .predictions
            .get(worker)
            .context("missing quote prediction")?;
        let current = self
            .servers
            .lock()
            .map_err(|_| anyhow::anyhow!("servers mutex poisoned"))?;
        if self.is_draining()
            || !current.get(worker).is_some_and(|details| {
                details.server_nonce == snapshot[worker].server_nonce
                    && details.last_error.is_none()
                    && details.capabilities.supports_command(
                        assignment.spec.platform,
                        assignment.spec.command.address_space,
                    )
                    && details.native_headroom() > 0
            })
        {
            return Ok(None);
        }
        drop(current);
        Ok(Some(RecomputeQuote {
            witness,
            worker: *worker,
            completion: Duration::try_from_secs_f64(estimate.completion_seconds)?,
            cost: Duration::try_from_secs_f64(estimate.seconds)?,
        }))
    }

    fn observe_native_lifecycle(
        &self,
        server_id: ServerId,
        job: JobId,
        event: dist::NativeLifecycleEvent<'_>,
    ) {
        use sccache::build_runtime::wire::NativeJobPhase;
        #[cfg(feature = "scheduler-dashboard")]
        let _dashboard_change =
            (!matches!(&event, dist::NativeLifecycleEvent::Renewed)).then(|| DashboardChange(self));
        let now = Instant::now();
        // Delivery receipts outlive the worker's job record. The session
        // authenticated the original requester and validated the exact closure.
        if let dist::NativeLifecycleEvent::Delivered(receipt) = event {
            Arc::make_mut(
                &mut self
                    .cost_book
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner),
            )
            .observe_delivery(receipt, now);
            return;
        }
        // Same lock order as assignment and heartbeat processing. The
        // scheduler-epoch job ID ties the receipt to the current worker
        // incarnation even if the address is reused after a restart.
        let (Ok(mut jobs), Ok(mut servers)) = (self.jobs.lock(), self.servers.lock()) else {
            warn!("Native output locality update skipped: scheduler state poisoned");
            return;
        };
        let Some(detail) = jobs.get_mut(&job) else {
            return;
        };
        if detail.server_id != server_id
            || !servers
                .get(&server_id)
                .is_some_and(|server| server.jobs_assigned.contains_key(&job))
        {
            return;
        }
        detail.observe_activity(now);
        if matches!(event, dist::NativeLifecycleEvent::Renewed) {
            return;
        }
        let Some(server) = servers.get_mut(&server_id) else {
            return;
        };
        match event {
            dist::NativeLifecycleEvent::Delivered(_) | dist::NativeLifecycleEvent::Renewed => (),
            dist::NativeLifecycleEvent::InputsStaged => {
                detail.inputs_staged_at.get_or_insert(now);
                server.native_milestone(job, NativeJobPhase::Ready, now);
            }
            dist::NativeLifecycleEvent::Negotiated => {
                server.native_milestone(job, NativeJobPhase::Publishing, now);
                if detail.publication_began_at.is_none() {
                    detail.publication_began_at = Some(now);
                    if let Some(assigned) = server.jobs_assigned.get(&job) {
                        server.recent_residency.record_inputs(&assigned.inputs, now);
                    }
                }
            }
            dist::NativeLifecycleEvent::Committed {
                manifest,
                retained_after_begin,
                observation,
            } => {
                self.observe_commit(
                    server,
                    detail,
                    job,
                    CommitObservation {
                        manifest,
                        retained_after_begin,
                        observation,
                    },
                    now,
                );
            }
        }
        drop(servers);
        drop(jobs);
        self.capacity_changed();
    }

    fn replica_target(
        &self,
        producer: ServerId,
        blobs: &BTreeMap<sccache::build_runtime::ContentId, u64>,
        trusted: &std::collections::BTreeSet<ServerId>,
    ) -> Result<Option<ServerId>> {
        let total = blobs
            .values()
            .try_fold(0_u64, |sum, &size| sum.checked_add(size))
            .context("replica closure length overflow")?;
        let (producer_nonce, candidates) = {
            let servers = self
                .servers
                .lock()
                .map_err(|_| anyhow::anyhow!("servers mutex poisoned"))?;
            let Some(source) = servers
                .get(&producer)
                .filter(|details| details.capabilities.native_placement.replication.ephemeral)
            else {
                return Ok(None);
            };
            let candidates = trusted
                .iter()
                .filter_map(|&id| {
                    let details = servers.get(&id)?;
                    if id == producer || !details.replica_available(total) {
                        return None;
                    }
                    let placement = &details.capabilities.native_placement;
                    let rate = placement
                        .peer_download_rates
                        .iter()
                        .find(|rate| rate.peer == producer)
                        .map_or(16_u64 << 20, |rate| rate.logical_bytes_per_second);
                    Some((
                        id,
                        details.server_nonce.clone(),
                        placement.residency.clone(),
                        rate,
                    ))
                })
                .collect::<Vec<_>>();
            let nonce = source.server_nonce.clone();
            drop(servers);
            (nonce, candidates)
        };
        // The receiver checks the exact closure and physical admission.
        let mut ranked = candidates
            .into_iter()
            .map(|(id, nonce, inventory, rate)| {
                let missing = blobs
                    .iter()
                    .filter(|(id, _)| {
                        inventory
                            .as_ref()
                            .is_none_or(|inventory| !inventory.may_contain(**id))
                    })
                    .map(|(_, size)| u128::from(*size))
                    .sum::<u128>();
                let cost = missing
                    .saturating_mul(1_000_000_000)
                    .div_ceil(u128::from(rate));
                (cost, id, nonce)
            })
            .collect::<Vec<_>>();
        ranked.sort_unstable_by_key(|(cost, id, _)| (*cost, *id));
        let servers = self
            .servers
            .lock()
            .map_err(|_| anyhow::anyhow!("servers mutex poisoned"))?;
        if !servers.get(&producer).is_some_and(|source| {
            source.server_nonce == producer_nonce
                && source.capabilities.native_placement.replication.ephemeral
        }) {
            return Ok(None);
        }
        let selected = ranked.into_iter().find_map(|(_, id, nonce)| {
            let current = servers.get(&id)?;
            (current.server_nonce == nonce && current.replica_available(total)).then_some(id)
        });
        drop(servers);
        Ok(selected)
    }

    fn native_blob_source_batch(
        &self,
        blobs: &[(sccache::build_runtime::BlobRef, Option<ServerId>)],
        requester: Option<ServerId>,
        recipient: sccache::build_runtime::wire::BlobRecipient,
        recovery_network: Option<&NetworkSnapshot>,
    ) -> Result<Vec<Vec<dist::NativeBlobSource>>> {
        use sccache::build_runtime::wire::BlobRecipient;
        if blobs.is_empty() {
            return Ok(Vec::new());
        }
        let snapshot = self
            .servers
            .lock()
            .map_err(|_| anyhow::anyhow!("servers mutex poisoned"))?
            .clone();
        let receiver_rates = requester
            .and_then(|id| snapshot.get(&id))
            .map_or_default(|worker| {
                worker
                    .capabilities
                    .native_placement
                    .peer_download_rates
                    .as_slice()
            });
        let recovery = recovery_network.map(|network| {
            let rates = placement::PeerRecoveryPlan::rates(network, &snapshot);
            placement::PeerRecoveryPlan::new(network, rates)
        });
        let now = Instant::now();
        let allow_unknown = recipient == BlobRecipient::Scheduler && requester.is_none();
        let limit = if recipient == BlobRecipient::Scheduler {
            usize::MAX
        } else {
            sccache::build_runtime::wire::MAX_BLOB_SOURCES
        };
        // A worker contributes each pinned immutable tree at most once.
        // Match a digest against each shared tree only once per requested blob,
        // even when that tree is pinned by multiple workers.
        let producers: HashSet<_> = blobs.iter().filter_map(|(_, producer)| *producer).collect();
        let workers = snapshot
            .iter()
            .filter_map(|(&id, worker)| {
                let local = matches!(recipient, BlobRecipient::Node(receiver) if receiver == id);
                if Some(id) == requester && !local {
                    return None;
                }
                let healthy = worker.source_available(id, None);
                if !healthy && !producers.contains(&id) {
                    return None;
                }
                let placement = &worker.capabilities.native_placement;
                let rate = receiver_rates
                    .binary_search_by_key(&id, |rate| rate.peer)
                    .ok()
                    .map_or(0, |index| receiver_rates[index].logical_bytes_per_second);
                let trees = if healthy
                    && (producers.len() != 1
                        || blobs.iter().any(|(_, producer)| *producer != Some(id)))
                {
                    dist::NativeInputClosure::distinct_trees(
                        worker.jobs_assigned.iter().filter_map(|(job, assignment)| {
                            placement
                                .queue
                                .jobs
                                .get(job)
                                .is_some_and(|progress| progress.phase.inputs_ready())
                                .then_some(&assignment.inputs)
                        }),
                    )
                    .collect::<Vec<_>>()
                } else {
                    Vec::new()
                };
                Some((id, worker, local, healthy, rate, trees))
            })
            .collect::<Vec<_>>();
        let current = self
            .servers
            .lock()
            .map_err(|_| anyhow::anyhow!("servers mutex poisoned"))?
            .clone();
        let signed = SourceBatch {
            blobs,
            workers: &workers,
            current: &current,
            recipient,
            recovery: recovery.as_ref(),
            now,
            allow_unknown,
            limit,
        }
        .sign()?;
        drop(workers);
        drop(snapshot);
        drop(current);
        self.revalidate_blob_sources(blobs, signed)
    }

    fn handle_heartbeat_server(
        &self,
        server_id: ServerId,
        server_nonce: ServerNonce,
        cpu_capacity: f64,
        active_job_ids: &[JobId],
        job_authorizer: Box<dyn JobAuthorizer>,
        mut capabilities: dist::WorkerCapabilities,
    ) -> Result<HeartbeatServerResult> {
        #[cfg(feature = "scheduler-dashboard")]
        let _dashboard_change = DashboardChange(self);
        validate_heartbeat(server_id, cpu_capacity, &capabilities)?;
        anyhow::ensure!(
            capabilities.native_platform.is_some() || active_job_ids.is_empty(),
            "storage-only peer cannot advertise active jobs"
        );
        // LOCKS
        let mut jobs = self
            .jobs
            .lock()
            .map_err(|_| anyhow::anyhow!("jobs mutex poisoned"))?;
        let mut servers = self
            .servers
            .lock()
            .map_err(|_| anyhow::anyhow!("servers mutex poisoned"))?;

        Self::prune_servers(&mut servers, &mut jobs);

        let mut lost_jobs = Vec::new();
        match servers.get_mut(&server_id) {
            Some(ref mut details) if details.server_nonce == server_nonce => {
                let now = Instant::now();
                details.last_seen = now;
                details.queue_clock = now;
                details.cpu_capacity = cpu_capacity;
                if details.capabilities.native_platform == capabilities.native_platform {
                    capabilities
                        .native_placement
                        .timing
                        .adopt(details.capabilities.native_placement.timing);
                }
                details.queue_observation = queue_observation::Observation::from_report(
                    &capabilities.native_placement.queue,
                );
                details.capabilities = capabilities;
                let result = self.reconcile_worker_report(
                    details,
                    &mut jobs,
                    server_id,
                    active_job_ids,
                    now,
                )?;
                drop(servers);
                drop(jobs);
                self.capacity_changed();
                self.publish_incarnation();
                return Ok(result);
            }
            Some(ref mut details) if details.server_nonce != server_nonce => {
                for job_id in details.jobs_assigned.keys() {
                    log_lost_job(*job_id, server_id, "worker_restarted", jobs.get(job_id));
                    if let Some(job) = jobs.remove(job_id) {
                        lost_jobs.push(sccache::build_runtime::wire::ReceiptClaim {
                            job: job_id.0,
                            ticket: job.ticket,
                        });
                    }
                }
            }
            _ => (),
        }
        info!("Registered new server {server_id:?}");
        let now = Instant::now();
        servers.insert(
            server_id,
            ServerDetails {
                last_seen: now,
                queue_clock: now,
                phase_origins: dist::JobMap::new(),
                confirmed_inputs: Arc::default(),
                forecast_graph: Arc::default(),
                queue_observation: queue_observation::Observation::from_report(
                    &capabilities.native_placement.queue,
                ),
                visibility: self
                    .worker_mesh
                    .get()
                    .map(|mesh| (server_id, Arc::clone(mesh))),
                last_error: None,
                jobs_assigned: dist::JobMap::new(),
                jobs_assigning: dist::JobMap::new(),
                reservation_version: 0,
                cpu_capacity,
                server_nonce,
                worker_name: None,
                capabilities,
                recent_residency: placement::RecentResidency::default(),
                job_authorizer: job_authorizer.into(),
            },
        );
        drop(servers);
        drop(jobs);
        self.capacity_changed();
        self.publish_incarnation();
        Ok(HeartbeatServerResult {
            is_new: true,
            assigned_job_ids: Vec::new(),
            lost_jobs,
        })
    }

    fn handle_worker_queue_delta(
        &self,
        server_id: ServerId,
        nonce: &ServerNonce,
        delta: dist::NativeQueueDelta,
    ) -> Result<Option<Vec<JobId>>> {
        #[cfg(feature = "scheduler-dashboard")]
        let _dashboard_change = DashboardChange(self);
        let mut jobs = self
            .jobs
            .lock()
            .map_err(|_| anyhow::anyhow!("jobs mutex poisoned"))?;
        let mut servers = self
            .servers
            .lock()
            .map_err(|_| anyhow::anyhow!("servers mutex poisoned"))?;
        let Some(details) = servers
            .get_mut(&server_id)
            .filter(|details| &details.server_nonce == nonce)
        else {
            return Ok(None);
        };
        anyhow::ensure!(
            details.capabilities.native_platform.is_some() == (delta.header.capacity != 0)
                && details.queue_observation.valid_delta(&delta),
            "invalid worker queue delta"
        );
        let now = Instant::now();
        details.last_seen = now;
        let mut acks = self
            .completed_acks
            .lock()
            .map_err(|_| anyhow::anyhow!("completion acknowledgment mutex poisoned"))?;
        acks.prune(now);
        let mut forgotten = Vec::new();
        details.queue_observation.replace_header(&delta.header);
        for (id, progress) in delta
            .changed
            .into_iter()
            .map(|(id, progress)| (id, Some(progress)))
            .chain(delta.removed.into_iter().map(|id| (id, None)))
        {
            let raw = progress.map(|progress| progress.phase);
            details.apply_reported_progress(
                id,
                progress,
                acks.recent
                    .get(&id)
                    .filter(|(owner, _)| *owner == server_id)
                    .map(|(_, at)| *at),
                now,
            );
            if details.jobs_assigned.contains_key(&id)
                && stale_assignment(
                    details,
                    &mut jobs,
                    server_id,
                    id,
                    raw.is_some_and(sccache::build_runtime::wire::NativeJobPhase::active),
                    now,
                )
            {
                discard_stale_assignment(details, &mut jobs, server_id, id);
            }
            if !details.jobs_assigned.contains_key(&id) && raw.is_some() {
                forgotten.push(id);
            }
        }
        drop(acks);
        let queue = &mut details.capabilities.native_placement.queue;
        let mut header = delta.header;
        header.jobs = std::mem::take(&mut queue.jobs);
        details
            .queue_observation
            .refresh_compiler_active(&mut header);
        *queue = header;
        drop(servers);
        drop(jobs);
        self.capacity_changed();
        if !self.compute_registered.load(Ordering::Acquire) {
            self.publish_incarnation();
        }
        Ok(Some(forgotten))
    }

    fn install_worker_visibility(
        &self,
        mesh: Arc<sccache_cluster_identity::mesh::Mesh>,
    ) -> Result<()> {
        self.worker_mesh
            .set(mesh)
            .map_err(|_| anyhow::anyhow!("scheduler mesh already installed"))
    }

    fn handle_topology_changed(&self) {
        self.servers
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .topology_changed();
        self.capacity_changed();
        self.publish_incarnation();
        #[cfg(feature = "scheduler-dashboard")]
        self.dashboard_changed();
    }

    fn handle_update_worker_name(
        &self,
        server_id: ServerId,
        server_nonce: ServerNonce,
        worker_name: String,
    ) -> Result<()> {
        #[cfg(feature = "scheduler-dashboard")]
        let _dashboard_change = DashboardChange(self);
        validate_worker_name(&worker_name)?;
        // Match heartbeat lock ordering so a stale named worker cannot reserve
        // a display name after it has stopped heartbeating.
        let mut jobs = self
            .jobs
            .lock()
            .map_err(|_| anyhow::anyhow!("jobs mutex poisoned"))?;
        let mut servers = self
            .servers
            .lock()
            .map_err(|_| anyhow::anyhow!("servers mutex poisoned"))?;
        Self::prune_servers(&mut servers, &mut jobs);
        drop(jobs);
        let details = servers
            .get(&server_id)
            .ok_or_else(|| anyhow::anyhow!("worker name update from unknown server {server_id}"))?;
        if details.server_nonce != server_nonce {
            bail!("worker name update from stale server epoch {server_id}")
        }
        if let Some(existing) = details.worker_name.as_ref() {
            if existing == &worker_name {
                return Ok(());
            }
            bail!(
                "distributed worker {server_id} changed name from {existing:?} to {worker_name:?} without restarting"
            )
        }
        if servers.iter().any(|(&id, details)| {
            id != server_id && details.worker_name.as_ref() == Some(&worker_name)
        }) {
            bail!(
                "distributed worker name {worker_name:?} is already registered by another active server"
            )
        }
        servers
            .get_mut(&server_id)
            .ok_or_else(|| anyhow::anyhow!("server disappeared while scheduler lock held"))?
            .worker_name = Some(worker_name.clone());
        drop(servers);
        info!("Server {server_id:?} registered worker name {worker_name:?}");
        Ok(())
    }

    fn handle_get_worker_name(&self, server_id: ServerId) -> Result<Option<String>> {
        Ok(self
            .servers
            .lock()
            .map_err(|_| anyhow::anyhow!("servers mutex poisoned"))?
            .get(&server_id)
            .and_then(|details| details.worker_name.clone()))
    }

    fn handle_update_job_state(
        &self,
        job_id: JobId,
        server_id: ServerId,
        job_state: JobState,
    ) -> Result<UpdateJobStateResult> {
        #[cfg(feature = "scheduler-dashboard")]
        let _dashboard_change = DashboardChange(self);
        // LOCKS
        let mut jobs = self
            .jobs
            .lock()
            .map_err(|_| anyhow::anyhow!("jobs mutex poisoned"))?;
        let mut servers = self
            .servers
            .lock()
            .map_err(|_| anyhow::anyhow!("servers mutex poisoned"))?;

        if let btree_map::Entry::Occupied(mut entry) = jobs.entry(job_id) {
            let job_detail = entry.get();
            if job_detail.server_id != server_id {
                bail!("Job id {job_id} is not registered on server {server_id:?}")
            }

            let details = servers.get(&server_id).ok_or_else(|| {
                anyhow::anyhow!("Job state updated, but server is not known to scheduler")
            })?;
            if !details.jobs_assigned.contains_key(&job_id) {
                bail!("job {job_id} was not assigned to server {server_id:?}");
            }

            let now = Instant::now();

            match (job_detail.state, job_state) {
                (current, requested) if current == requested => {
                    entry.get_mut().observe_activity(now);
                }
                (JobState::Pending, JobState::Ready) | (JobState::Ready, JobState::Started) => {
                    entry.get_mut().transition_to(job_state, now);
                }
                (_, JobState::Complete) => {
                    let details = servers
                        .get_mut(&server_id)
                        .context("worker disappeared during completion")?;
                    let mut acks = self
                        .completed_acks
                        .lock()
                        .map_err(|_| anyhow::anyhow!("completion acknowledgment mutex poisoned"))?;
                    // The worker has drained the assignment. Remember its verified
                    // inputs even if compilation itself failed.
                    if let Some(assigned) = details.jobs_assigned.get(&job_id)
                        && assigned.milestone.is_some()
                    {
                        details
                            .recent_residency
                            .record_inputs(&assigned.inputs, now);
                    }
                    details.native_milestone(
                        job_id,
                        sccache::build_runtime::wire::NativeJobPhase::Terminal,
                        now,
                    );
                    details.remove_assignment(job_id);
                    entry.remove_entry();
                    acks.record(job_id, server_id, now);
                }
                (from, to) => bail!("Invalid job state transition from {from} to {to}"),
            }
            info!("Job {job_id} updated state to {job_state:?}");
        } else if job_state == JobState::Complete
            && self
                .completed_acks
                .lock()
                .map_err(|_| anyhow::anyhow!("completion acknowledgment mutex poisoned"))?
                .contains(job_id, server_id, Instant::now())
        {
            // The scheduler applied a prior completion, but its reply was lost.
            info!("Job {job_id} completion acknowledged again");
        } else {
            bail!("Unknown job {job_id} for server {server_id:?}")
        }
        drop(servers);
        drop(jobs);
        self.capacity_changed();
        Ok(UpdateJobStateResult::Success)
    }

    fn maintenance_drain_file(&self) -> Option<&Path> {
        self.maintenance_drain_file.as_deref()
    }

    fn set_maintenance_frozen(&self, frozen: bool) {
        if self.maintenance_frozen.swap(frozen, Ordering::AcqRel) != frozen {
            self.capacity_changed();
            #[cfg(feature = "scheduler-dashboard")]
            self.dashboard_changed();
        }
    }

    #[cfg(feature = "scheduler-dashboard")]
    fn install_dashboard_waker(&self, sender: std::sync::mpsc::SyncSender<()>) -> Result<()> {
        self.dashboard_waker
            .set(sender)
            .map_err(|_| anyhow::anyhow!("dashboard waker already installed"))
    }

    #[cfg(feature = "scheduler-dashboard")]
    fn handle_dashboard_snapshot(&self) -> Result<sccache_dashboard::Snapshot> {
        dashboard::snapshot(self)
    }

    fn incarnation_state(&self) -> Result<dist::SchedulerIncarnation> {
        self.incarnation_observation().map(|(state, _)| state)
    }

    async fn watch_incarnation(
        &self,
        known: dist::SchedulerIncarnation,
    ) -> Result<dist::SchedulerIncarnation> {
        loop {
            let changed = self.queue_changed.notified();
            tokio::pin!(changed);
            let _ = changed.as_mut().enable();
            let (current, deadline) = self.incarnation_observation()?;
            if current != known {
                return Ok(current);
            }
            if let Some(deadline) = deadline {
                tokio::select! {
                    () = &mut changed => {},
                    () = tokio::time::sleep_until(tokio::time::Instant::from_std(deadline)) => {},
                }
            } else {
                changed.await;
            }
        }
    }

    fn incarnation(&self) -> u64 {
        self.job_id_base
    }

    #[expect(
        clippy::cast_possible_truncation,
        reason = "Status reports whole CPU slots, rounded upward from validated capacity"
    )]
    #[expect(
        clippy::cast_sign_loss,
        reason = "Heartbeat admission rejects negative CPU capacity"
    )]
    fn handle_status(&self) -> Result<SchedulerStatusResult> {
        #[cfg(feature = "scheduler-dashboard")]
        let _dashboard_change = DashboardChange(self);
        // LOCKS
        let mut jobs = self
            .jobs
            .lock()
            .map_err(|_| anyhow::anyhow!("jobs mutex poisoned"))?;
        let mut servers = self
            .servers
            .lock()
            .map_err(|_| anyhow::anyhow!("servers mutex poisoned"))?;

        Self::prune_servers(&mut servers, &mut jobs);

        Ok(SchedulerStatusResult {
            nonrandomized_address_space_platforms: servers
                .values()
                .filter(|details| details.capabilities.nonrandomized_address_space)
                .filter_map(|details| details.capabilities.native_platform)
                .collect(),
            num_servers: servers.len(),
            num_cpus: servers
                .values()
                .map(|v| v.cpu_capacity.ceil() as usize)
                .sum(),
            // Reservations are already consuming capacity while the assignment
            // RPC runs. Count them too, especially for maintenance drain checks.
            in_progress: servers.values().map(|v| v.jobs_assigned.len()).sum(),
            max_jobs: servers
                .values()
                .map(ServerDetails::reservation_capacity)
                .fold(0, usize::saturating_add),
            available_jobs: if self.is_draining() {
                0
            } else {
                servers
                    .values()
                    .map(ServerDetails::native_headroom)
                    .fold(0, usize::saturating_add)
            },
        })
    }
}

#[cfg(test)]
mod scheduler_tests {
    use super::*;

    fn test_platform() -> sccache::build_runtime::ContentId {
        sccache::build_runtime::ContentId::of(b"scheduler-lifecycle-test")
    }

    pub(super) fn fixture_compute_placement() -> dist::NativePlacement {
        dist::NativePlacement {
            queue: dist::NativeQueueSnapshot {
                capacity: 16,
                compiler_slots: 4,
                staging_slots: 16,
                publication_slots: 16,
                receipt_credits: 65536,
                ..Default::default()
            },
            ..Default::default()
        }
    }

    fn test_capabilities() -> dist::WorkerCapabilities {
        dist::WorkerCapabilities {
            native_platform: Some(test_platform()),
            nonrandomized_address_space: false,
            native_placement: fixture_compute_placement(),
        }
    }

    async fn test_allocate(
        scheduler: Arc<Scheduler>,
        requester: &dyn SchedulerOutgoing,
        _marker: char,
    ) -> Result<AllocJobResult> {
        scheduler
            .handle_alloc_native_job(
                requester,
                native_test_assignment(test_platform(), BTreeMap::new())?,
                NetworkSnapshot::default(),
                std::sync::Arc::default(),
            )
            .await
    }

    #[tokio::test]
    async fn admission_grants_independent_capacity_and_removes_cancelled_waiters() -> Result<()> {
        let scheduler = Arc::new(Scheduler::new());
        let first = test_platform();
        let second = sccache::build_runtime::ContentId::of(b"independent platform");
        for (index, platform) in [(1, first), (2, second)] {
            let mut capabilities = test_capabilities();
            capabilities.native_platform = Some(platform);
            capabilities.native_placement.queue.capacity = 1;
            capabilities.native_placement.queue.compiler_slots = 1;
            capabilities.native_placement.queue.staging_slots = 1;
            capabilities.native_placement.queue.publication_slots = 1;
            scheduler.handle_heartbeat_server(
                ServerId::from_digest([index; 32]),
                ServerNonce::new(),
                1.0,
                &[],
                Box::new(TestJobAuthorizer),
                capabilities,
            )?;
        }
        let a = native_test_assignment(first, BTreeMap::new())?;
        let b = native_test_assignment(second, BTreeMap::new())?;
        let (first_grant, outcome) = scheduler.admit(&a).await?;
        assert!(matches!(outcome, admission::Outcome::Ready));
        // A separate platform can forecast even while the first is busy.
        let (second_grant, outcome) =
            tokio::time::timeout(Duration::from_secs(1), scheduler.admit(&b)).await??;
        assert!(matches!(outcome, admission::Outcome::Ready));
        {
            let cancelled = scheduler.admit(&a);
            tokio::pin!(cancelled);
            assert!(futures::poll!(cancelled.as_mut()).is_pending());
        }
        let pending = scheduler.admit(&a);
        tokio::pin!(pending);
        assert!(futures::poll!(pending.as_mut()).is_pending());
        // Unrelated capacity changes must not awaken a saturated request.
        drop(second_grant);
        assert!(futures::poll!(pending.as_mut()).is_pending());
        drop(first_grant);
        let (_next, outcome) = tokio::time::timeout(Duration::from_secs(1), pending).await??;
        assert!(matches!(outcome, admission::Outcome::Ready));
        Ok(())
    }

    #[test]
    fn competing_forecasts_reprice_instead_of_overbooking_the_same_worker() -> Result<()> {
        let scheduler = Scheduler::new();
        for index in [1, 2] {
            scheduler.handle_heartbeat_server(
                ServerId::from_digest([index; 32]),
                ServerNonce::new(),
                1.0,
                &[],
                Box::new(TestJobAuthorizer),
                fixture_queue_capabilities(test_platform()),
            )?;
        }
        let assignment = native_test_assignment(test_platform(), BTreeMap::new())?;
        let network = NetworkSnapshot::default();
        let packages = Arc::default();
        let forecast = |previous| {
            scheduler
                .forecast_job(&assignment, &network, &packages, Instant::now(), previous)?
                .map_err(|_| anyhow::anyhow!("no placement capacity"))
        };
        let first = forecast(None)?;
        let competing = forecast(None)?;
        assert_eq!(first.server_id, competing.server_id);
        let committed = scheduler
            .commit_placement(&assignment, &packages, &first)?
            .context("first reservation")?;
        assert!(
            scheduler
                .commit_placement(&assignment, &packages, &competing)?
                .is_none()
        );
        let fresh = forecast(Some(&competing))?;
        assert_ne!(fresh.server_id, committed.server_id);
        assert!(
            scheduler
                .commit_placement(&assignment, &packages, &fresh)?
                .is_some()
        );
        Ok(())
    }

    #[tokio::test]
    async fn recompute_dispatch_reprices_exact_target_without_queueing() -> Result<()> {
        use sccache::build_runtime::{ContentId, wire::RecomputeConstraint};
        let scheduler = Arc::new(Scheduler::new());
        let target = ServerId::from_digest([8; 32]);
        let other = ServerId::from_digest([7; 32]);
        for worker in [target, other] {
            scheduler.handle_heartbeat_server(
                worker,
                ServerNonce::new(),
                4.0,
                &[],
                Box::new(TestJobAuthorizer),
                test_capabilities(),
            )?;
        }
        let assignment = |deadline| -> Result<NativeAssignment> {
            let mut action = native_test_assignment(test_platform(), BTreeMap::new())?;
            action.recompute = Some(RecomputeConstraint {
                worker: target,
                requester: ServerId::from_digest([9; 32]),
                profile: ContentId::of(b"all selected"),
                deadline,
                remote_fraction: 1_000_000,
            });
            Ok(action)
        };
        let network = NetworkSnapshot::default();
        let allocate = |action| {
            Arc::clone(&scheduler).handle_alloc_native_job(
                &AcceptAssign,
                action,
                network.clone(),
                Arc::default(),
            )
        };
        // Expired quotes do not enter the normal wait-for-capacity queue.
        assert!(matches!(
            allocate(assignment(Instant::now())?).await?,
            AllocJobResult::Fail { .. }
        ));
        assert_no_assigned_jobs(&scheduler, &target);
        assert_no_assigned_jobs(&scheduler, &other);
        let deadline = Instant::now() + Duration::from_secs(120);
        let AllocJobResult::Success { job_alloc, .. } = allocate(assignment(deadline)?).await?
        else {
            bail!("priced alternate worker was not allocated");
        };
        assert_eq!(job_alloc.server_id, target);
        let jobs = scheduler.jobs.lock().unwrap();
        assert_eq!(jobs.len(), 1);
        assert_eq!(jobs[&job_alloc.job_id].server_id, target);
        drop(jobs);
        let servers = scheduler.servers.lock().unwrap();
        assert_eq!(servers[&target].jobs_assigned.len(), 1);
        assert!(
            servers[&target]
                .jobs_assigned
                .contains_key(&job_alloc.job_id)
        );
        assert!(servers[&other].jobs_assigned.is_empty());
        assert!(servers[&other].jobs_assigning.is_empty());
        drop(servers);
        Ok(())
    }

    #[test]
    fn scheduler_instances_namespace_job_ids() {
        let scheduler0 = Scheduler::with_job_id_base(0x1000);
        let scheduler1 = Scheduler::with_job_id_base(0x2000);

        assert_eq!(scheduler0.next_job_id(), JobId(0x1000));
        assert_eq!(scheduler0.next_job_id(), JobId(0x1001));
        assert_eq!(scheduler1.next_job_id(), JobId(0x2000));
    }

    pub struct TestJobAuthorizer;

    impl JobAuthorizer for TestJobAuthorizer {
        fn generate_token(&self, _job_id: JobId) -> Result<String> {
            Ok(String::new())
        }

        fn verify_token(&self, _job_id: JobId, _token: &str) -> Result<()> {
            Ok(())
        }

        fn generate_blob_token(
            &self,
            _blob: sccache::build_runtime::BlobRef,
            _recipient: sccache::build_runtime::wire::BlobRecipient,
        ) -> Result<String> {
            Ok(String::new())
        }

        fn verify_blob_token(
            &self,
            _blob: sccache::build_runtime::BlobRef,
            _recipient: sccache::build_runtime::wire::BlobRecipient,
            _token: &str,
        ) -> Result<()> {
            Ok(())
        }
    }

    fn register_test_server(scheduler: &Scheduler, server_id: ServerId, nonce: ServerNonce) {
        scheduler
            .handle_heartbeat_server(
                server_id,
                nonce,
                1.0,
                &[],
                Box::new(TestJobAuthorizer),
                test_capabilities(),
            )
            .unwrap();
    }

    #[test]
    fn placement_ages_worker_observations_and_scheduler_milestones_once() {
        use sccache::build_runtime::wire::NativeJobPhase;
        let scheduler = Scheduler::new();
        let peer = ServerId::from_digest([9; 32]);
        register_test_server(&scheduler, peer, ServerNonce::new());
        let mut details = scheduler.servers.lock().unwrap()[&peer].clone();
        let origin = details.queue_clock;
        let running = JobId(1);
        let ready = JobId(2);
        details.capabilities.native_placement.queue.jobs.insert(
            running,
            dist::NativeJobProgress {
                phase: NativeJobPhase::Executing,
                phase_nanoseconds: 2_000_000_000,
                remaining_input_bytes: 0,
                remaining_input_blobs: 0,
            },
        );
        details.capabilities.native_placement.queue.compiler_active = 1;
        details.jobs_assigned.insert(
            ready,
            placement::AssignedNative {
                #[cfg(feature = "scheduler-dashboard")]
                dashboard: None,
                packages: None,
                inputs: dist::NativeInputClosure::default(),
                class: None,
                cost: None,
                milestone: None,
                local_write_rate: None,
            },
        );
        let at = |seconds| origin + Duration::from_secs(seconds);
        // A forecast three seconds after the last report sees five seconds
        // of execution, without modifying the live observation or liveness.
        let observed = &details.capabilities.native_placement.queue.jobs[&running];
        assert_eq!(details.phase_age(running, observed, at(3)), 5_000_000_000);
        assert_eq!(
            details.capabilities.native_placement.queue.jobs[&running].phase_nanoseconds,
            2_000_000_000,
        );
        // A later authenticated event advances another job. Its phase age
        // begins at the event, not at the older worker report.
        details.native_milestone(ready, NativeJobPhase::Ready, at(4));
        let jobs = &details.capabilities.native_placement.queue.jobs;
        assert_eq!(
            details.phase_age(running, &jobs[&running], at(6)),
            8_000_000_000
        );
        assert_eq!(jobs[&ready].phase, NativeJobPhase::Ready);
        assert_eq!(
            details.phase_age(ready, &jobs[&ready], at(6)),
            2_000_000_000
        );
        assert_eq!(details.last_seen, origin);
        assert_eq!(
            details.phase_age(running, &jobs[&running], at(6)),
            8_000_000_000
        );
    }

    #[tokio::test]
    async fn incarnation_watch_waits_for_compute_registration_and_expiry() -> Result<()> {
        use std::{
            future::{Future, poll_fn},
            task::Poll,
        };
        let scheduler = Scheduler::with_job_id_base(41);
        let empty = scheduler.incarnation_state()?;
        assert_eq!(
            empty,
            dist::SchedulerIncarnation {
                epoch: 41,
                compute_registered: false
            }
        );
        let mut pending = Box::pin(scheduler.watch_incarnation(empty));
        poll_fn(|cx| {
            assert!(pending.as_mut().poll(cx).is_pending());
            Poll::Ready(())
        })
        .await;
        let origin = ServerId::from_digest([3; 32]);
        scheduler.handle_heartbeat_server(
            origin,
            ServerNonce::new(),
            0.0,
            &[],
            Box::new(TestJobAuthorizer),
            dist::WorkerCapabilities {
                native_platform: None,
                nonrandomized_address_space: false,
                native_placement: dist::NativePlacement::default(),
            },
        )?;
        poll_fn(|cx| {
            assert!(pending.as_mut().poll(cx).is_pending());
            Poll::Ready(())
        })
        .await;
        let compute = ServerId::from_digest([4; 32]);
        register_test_server(&scheduler, compute, ServerNonce::new());
        let ready = tokio::time::timeout(Duration::from_secs(2), pending).await??;
        assert_eq!(
            ready,
            dist::SchedulerIncarnation {
                epoch: 41,
                compute_registered: true
            }
        );
        let mut pending = Box::pin(scheduler.watch_incarnation(ready));
        poll_fn(|cx| {
            assert!(pending.as_mut().poll(cx).is_pending());
            Poll::Ready(())
        })
        .await;
        {
            let mut servers = scheduler.servers.lock().unwrap();
            servers.get_mut(&compute).unwrap().last_seen = Instant::now()
                .checked_sub(
                    sccache_timing::timeouts().cluster_peer_expiry() + Duration::from_secs(1),
                )
                .context("fixture monotonic clock")?;
        }
        scheduler.handle_topology_changed();
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(2), pending).await??,
            empty
        );
        Ok(())
    }

    fn assert_no_assigned_jobs(scheduler: &Scheduler, server_id: &ServerId) {
        assert!(scheduler.jobs.lock().unwrap().is_empty());
        let servers = scheduler.servers.lock().unwrap();
        let details = servers.get(server_id).unwrap();
        assert!(details.jobs_assigned.is_empty());
        assert!(details.jobs_assigning.is_empty());
        drop(servers);
    }

    struct AcceptAssign;

    #[async_trait::async_trait]
    impl SchedulerOutgoing for AcceptAssign {
        async fn do_assign_job(
            &self,
            _server_id: ServerId,
            _job_id: JobId,
            _assignment: NativeAssignment,
            _auth: String,
        ) -> Result<AssignJobResult> {
            Ok(AssignJobResult {
                state: JobState::Pending,
            })
        }
    }

    #[test]
    fn native_eta_uses_transfer_speed_residency_and_queued_input_union() {
        use sccache::build_runtime::{BlobResidency, ContentId};
        let a = ContentId::of(b"a");
        let b = ContentId::of(b"b");
        let mut fast = fixture_compute_placement();
        fast.timing.transfer.download_bytes_per_second = 100_000_000;
        fast.timing.transfer.raw_request_nanoseconds = 0;
        let mut slow = fast.clone();
        slow.timing.transfer.download_bytes_per_second = 1_000_000;
        let inputs = BTreeMap::from([(a, 100_000_000), (b, 1_000_000)]);
        let empty = dist::JobMap::new();
        let network = NetworkSnapshot::default();
        let plan = NativeTransferPlan::new(&network, &ServerRegistry::default(), None, None, None);
        let peer = Peer::Node(ServerId::from_digest([1; 32]));
        let eta = |capacity, assigned: &dist::JobMap<_>, placement: &dist::NativePlacement| {
            native_estimate(
                placement::WorkerForecast {
                    observed: None,
                    capacity,
                    assigned,
                    placement,
                    recent: &placement::RecentResidency::default(),
                    cost: placement::ActionCost::baseline(placement),
                },
                &inputs.clone().into(),
                peer,
                &plan,
            )
            .seconds
        };
        assert!(eta(4.0, &empty, &fast) < eta(4.0, &empty, &slow));
        let mut filter = BlobResidency::for_count(2).unwrap();
        filter.insert(a);
        slow.residency = Some(filter);
        assert!(eta(4.0, &empty, &slow) < eta(4.0, &empty, &fast));
        let queued = dist::JobMap::from([
            (
                JobId(1),
                placement::AssignedNative {
                    #[cfg(feature = "scheduler-dashboard")]
                    dashboard: None,
                    packages: None,
                    inputs: inputs.clone().into(),
                    class: None,
                    cost: None,
                    milestone: None,
                    local_write_rate: None,
                },
            ),
            (
                JobId(2),
                placement::AssignedNative {
                    #[cfg(feature = "scheduler-dashboard")]
                    dashboard: None,
                    packages: None,
                    inputs: inputs.clone().into(),
                    class: None,
                    cost: None,
                    milestone: None,
                    local_write_rate: None,
                },
            ),
        ]);
        assert_eq!(eta(4.0, &queued, &fast), eta(4.0, &empty, &fast));
        assert!(eta(1.0, &queued, &fast) > eta(4.0, &empty, &fast));
    }

    #[test]
    fn storage_only_peer_serves_content_without_compute_admission() -> Result<()> {
        use sccache::build_runtime::{BlobRef, BlobResidency, ContentId};
        let scheduler = Scheduler::new();
        let peer = ServerId::from_digest([7; 32]);
        let recipient = ServerId::from_digest([8; 32]);
        let blob = BlobRef {
            id: ContentId::of(b"cached"),
            size: 6,
        };
        let mut residency = BlobResidency::for_count(1).context("residency allocation")?;
        residency.insert(blob.id);
        let capabilities = dist::WorkerCapabilities {
            native_platform: None,
            nonrandomized_address_space: false,
            native_placement: dist::NativePlacement {
                residency: Some(residency),
                queue: dist::NativeQueueSnapshot::storage_only(),
                ..Default::default()
            },
        };
        assert!(validate_heartbeat(peer, 1.0, &capabilities).is_err());
        let mut forged = capabilities.clone();
        forged.native_platform = Some(test_platform());
        assert!(validate_heartbeat(peer, 0.0, &forged).is_err());
        scheduler.handle_heartbeat_server(
            peer,
            ServerNonce::new(),
            0.0,
            &[],
            Box::new(TestJobAuthorizer),
            capabilities,
        )?;
        #[cfg(feature = "scheduler-dashboard")]
        {
            let snapshot = scheduler.handle_dashboard_snapshot()?;
            assert_eq!(snapshot.workers.len(), 1);
            let worker = &snapshot.workers[0];
            assert_eq!(worker.native.compiler_slots, 0);
            assert_eq!(worker.max_jobs, 0);
            assert_eq!(worker.available, 0);
            assert!(worker.native.residency_reported);
        }
        let status = scheduler.handle_status()?;
        assert_eq!(
            (
                status.num_servers,
                status.num_cpus,
                status.max_jobs,
                status.available_jobs
            ),
            (1, 0, 0, 0)
        );
        {
            let servers = scheduler.servers.lock().unwrap();
            let failure = native_capacity_failure(
                &servers,
                test_platform(),
                sccache::build_runtime::AddressSpaceLayout::Inherited,
            )
            .context("storage peer cannot supply execution capacity")?;
            assert!(!failure.saturated_native);
            let details = servers.get(&peer).context("storage peer missing")?;
            assert!(placement::WorkerForecast::new(details, None).is_none());
            drop(servers);
        }
        let sources = scheduler.native_blob_sources(
            blob,
            None,
            sccache::build_runtime::wire::BlobRecipient::Node(recipient),
            None,
            None,
        )?;
        assert_eq!(sources.len(), 1);
        assert_eq!(
            sources.first().context("missing storage source")?.server,
            peer
        );
        assert_no_assigned_jobs(&scheduler, &peer);
        Ok(())
    }

    #[test]
    fn replica_placement_requires_ephemeral_producer_and_trusted_receiver() -> Result<()> {
        use sccache::build_runtime::{ContentId, wire::ReplicaPolicy};
        use std::{collections::BTreeSet, num::NonZeroU64};

        let scheduler = Scheduler::new();
        let producer = ServerId::from_digest([1; 32]);
        let trusted = ServerId::from_digest([2; 32]);
        let untrusted = ServerId::from_digest([3; 32]);
        let disabled = ServerId::from_digest([4; 32]);
        for (worker, policy) in [
            (
                producer,
                ReplicaPolicy {
                    ephemeral: true,
                    max_replica_bytes: None,
                },
            ),
            (
                trusted,
                ReplicaPolicy {
                    ephemeral: false,
                    max_replica_bytes: NonZeroU64::new(100),
                },
            ),
            (
                untrusted,
                ReplicaPolicy {
                    ephemeral: false,
                    max_replica_bytes: NonZeroU64::new(1000),
                },
            ),
            (disabled, ReplicaPolicy::default()),
        ] {
            let placement = dist::NativePlacement {
                replication: policy,
                queue: if worker == producer {
                    fixture_compute_placement().queue
                } else {
                    dist::NativeQueueSnapshot::storage_only()
                },
                ..Default::default()
            };
            scheduler.handle_heartbeat_server(
                worker,
                ServerNonce::new(),
                if worker == producer { 1.0 } else { 0.0 },
                &[],
                Box::new(TestJobAuthorizer),
                dist::WorkerCapabilities {
                    native_platform: (worker == producer).then(test_platform),
                    nonrandomized_address_space: false,
                    native_placement: placement,
                },
            )?;
        }
        let allow = BTreeSet::from([trusted, disabled]);
        let id = ContentId::of(b"result");
        let small = BTreeMap::from([(id, 100)]);
        assert_eq!(
            scheduler.replica_target(producer, &small, &allow)?,
            Some(trusted)
        );
        assert_eq!(
            scheduler.replica_target(producer, &small, &BTreeSet::from([disabled]))?,
            None
        );
        assert_eq!(
            scheduler.replica_target(producer, &BTreeMap::from([(id, 101)]), &allow)?,
            None
        );
        assert_eq!(
            scheduler.replica_target(trusted, &small, &BTreeSet::from([untrusted]))?,
            None
        );
        assert!(scheduler.jobs.lock().unwrap().is_empty());
        Ok(())
    }

    #[test]
    fn peer_blob_sources_exclude_requester_and_do_not_reserve_jobs() -> Result<()> {
        use sccache::build_runtime::{BlobRef, BlobResidency, ContentId};
        let scheduler = Scheduler::new();
        let requester: ServerId = ServerId::from_digest([1; 32]);
        let peer: ServerId = ServerId::from_digest([2; 32]);
        let empty: ServerId = ServerId::from_digest([3; 32]);
        let blob = BlobRef {
            id: ContentId::of(b"shared"),
            size: 6,
        };
        for (server, resident) in [(requester, true), (peer, true), (empty, false)] {
            let mut filter = BlobResidency::for_count(1).context("residency allocation")?;
            if resident {
                filter.insert(blob.id);
            }
            let placement = dist::NativePlacement {
                residency: Some(filter),
                ..fixture_compute_placement()
            };
            scheduler.handle_heartbeat_server(
                server,
                ServerNonce::new(),
                1.0,
                &[],
                Box::new(TestJobAuthorizer),
                dist::WorkerCapabilities {
                    native_platform: Some(ContentId::of(server.to_string().as_bytes())),
                    nonrandomized_address_space: false,
                    native_placement: placement,
                },
            )?;
        }
        let sources = scheduler.native_blob_sources(
            blob,
            Some(requester),
            sccache::build_runtime::wire::BlobRecipient::Scheduler,
            None,
            None,
        )?;
        assert_eq!(sources.len(), 1);
        assert_eq!(sources[0].server, peer);
        verify_local_retained_source(&scheduler, blob, requester)?;
        let recovery = scheduler.native_blob_sources(
            blob,
            None,
            sccache::build_runtime::wire::BlobRecipient::Scheduler,
            None,
            None,
        )?;
        assert_eq!(recovery.len(), 3);
        assert_eq!(recovery[2].server, empty);
        let mut network = NetworkSnapshot::default();
        for (id, rate, remaining) in [(requester, 100 << 20, 100 << 20), (peer, 10 << 20, 0)] {
            network.receive.peers.insert(
                Peer::Node(id),
                sccache::build_runtime::PeerCapacity {
                    observed_bytes_per_second: rate,
                    isolated_bytes_per_second: rate,
                    wire_per_mille: 1000,
                    active_remaining_bytes: remaining,
                    body_bytes: 0,
                },
            );
        }
        let ranked = scheduler.native_blob_sources(
            blob,
            None,
            sccache::build_runtime::wire::BlobRecipient::Scheduler,
            None,
            Some(&network),
        )?;
        assert_eq!(ranked[0].server, peer);
        assert_eq!(ranked[2].server, empty);
        verify_heterogeneous_sources(&scheduler, blob, peer, empty)?;
        let direct = scheduler.native_blob_sources(
            blob,
            None,
            sccache::build_runtime::wire::BlobRecipient::Node(ServerId::from_digest([4; 32])),
            Some(empty),
            None,
        )?;
        assert_eq!(direct[0].server, empty);
        assert_eq!(direct.len(), 3);
        let direct = scheduler.native_blob_sources(
            blob,
            None,
            sccache::build_runtime::wire::BlobRecipient::Node(ServerId::from_digest([4; 32])),
            None,
            None,
        )?;
        assert_eq!(direct.len(), 2);
        for server in [requester, peer, empty] {
            assert_no_assigned_jobs(&scheduler, &server);
        }
        Ok(())
    }

    fn verify_heterogeneous_sources(
        scheduler: &Scheduler,
        blob: sccache::build_runtime::BlobRef,
        peer: ServerId,
        empty: ServerId,
    ) -> Result<()> {
        use sccache::build_runtime::ContentId;
        let second = sccache::build_runtime::BlobRef {
            id: ContentId::of(b"distinct result"),
            size: 37,
        };
        let batch = scheduler.native_blob_source_batch(
            &[
                (blob, Some(empty)),
                (second, Some(peer)),
                (blob, Some(empty)),
            ],
            None,
            sccache::build_runtime::wire::BlobRecipient::Node(ServerId::from_digest([4; 32])),
            None,
        )?;
        assert_eq!(batch.len(), 3);
        assert_eq!(batch[0][0].server, empty);
        assert_eq!(batch[1][0].server, peer);
        assert_eq!(batch[2][0].server, empty);
        Ok(())
    }

    fn verify_local_retained_source(
        scheduler: &Scheduler,
        blob: sccache::build_runtime::BlobRef,
        requester: ServerId,
    ) -> Result<()> {
        let local = scheduler.native_blob_sources(
            blob,
            Some(requester),
            sccache::build_runtime::wire::BlobRecipient::Node(requester),
            Some(ServerId::from_digest([2; 32])),
            None,
        )?;
        assert_eq!(
            local
                .first()
                .context("missing local retained source")?
                .server,
            requester
        );
        Ok(())
    }

    fn native_test_assignment(
        platform: sccache::build_runtime::ContentId,
        input_blobs: dist::NativeInputBlobs,
    ) -> Result<NativeAssignment> {
        use sccache::build_runtime::{
            BuildPath, CommandSpec, ExecutionRoot, ExecutionSpec, TreeId, TreeMetadata, TreeRecipe,
            TreeTimestamp, wire::Ticket,
        };
        Ok(NativeAssignment {
            scheduler_incarnation: 0,
            trace: None,
            ticket: Ticket([42; 32]),
            input_totals: dist::NativeInputTotals::from_blobs(&input_blobs),
            input_closure: input_blobs.into(),
            estimated_result_bytes: None,
            receiver: None,
            delivery_profile: None,
            recompute: None,
            spec: ExecutionSpec {
                unkeyed_environment: std::collections::BTreeSet::new(),
                late_link: None,
                runtime_dependencies: sccache_build::wire::RuntimeDependencies::Static,
                incremental_auxiliary: None,
                rust_argument_offset: None,
                incremental_toolchain: None,
                early_outputs: std::collections::BTreeSet::new(),
                compiler_result: None,
                working_inputs: std::collections::BTreeSet::new(),
                working_producer: None,
                scratch: std::collections::BTreeSet::new(),
                platform,
                root: ExecutionRoot {
                    id: TreeId([0; 32]),
                    recipe: TreeRecipe::union(
                        TreeMetadata {
                            mode: 0o755,
                            modified: TreeTimestamp {
                                seconds: 1,
                                nanoseconds: 0,
                            },
                        },
                        [TreeId([0; 32])],
                    ),
                },
                mounts: BTreeMap::new(),
                command: CommandSpec {
                    address_space: sccache::build_runtime::AddressSpaceLayout::Inherited,
                    argv0: None,
                    umask: 0o022,
                    stdin: None,
                    executable: BuildPath::new(b"/bin/tool".to_vec())?,
                    arguments: Vec::new(),
                    cwd: BuildPath::new(b"/".to_vec())?,
                    environment: BTreeMap::new(),
                },
                outputs: BTreeMap::new(),
            },
        })
    }

    #[test]
    fn package_placement_queries_only_missing_content_on_eligible_receivers() -> Result<()> {
        use sccache::build_runtime::{BlobResidency, ContentId, PackageDeliveryLimits};
        let scheduler = Scheduler::new();
        let hot = ContentId::of(b"resident environment");
        let cold = ContentId::of(b"missing source");
        let assignment =
            native_test_assignment(test_platform(), BTreeMap::from([(hot, 100), (cold, 1)]))?;
        let limits = PackageDeliveryLimits {
            max_archive_bytes: 1 << 20,
            max_expanded_bytes: 1 << 24,
            max_entries: 1000,
            parallelism: 4,
        };
        let register = |id, nonce, capabilities| {
            scheduler.handle_heartbeat_server(
                ServerId::from_digest([id; 32]),
                nonce,
                4.0,
                &[],
                Box::new(TestJobAuthorizer),
                capabilities,
            )
        };
        let mut warm = test_capabilities();
        warm.native_placement.package_limits = Some(limits);
        let mut filter = BlobResidency::for_count(128).context("residency filter")?;
        filter.insert(hot);
        assert!(!filter.may_contain(cold));
        warm.native_placement.residency = Some(filter.clone());
        let nonce = ServerNonce::new();
        register(1, nonce.clone(), warm.clone())?;
        // A cold worker without package support cannot benefit from the query.
        register(2, ServerNonce::new(), test_capabilities())?;
        let mut incompatible = test_capabilities();
        incompatible.native_platform = Some(ContentId::of(b"other platform"));
        incompatible.native_placement.package_limits = Some(limits);
        register(3, ServerNonce::new(), incompatible)?;
        assert_eq!(
            scheduler.placement_package_inputs(&assignment)?.as_ref(),
            &BTreeMap::from([(cold, 1)])
        );
        filter.insert(cold);
        warm.native_placement.residency = Some(filter);
        register(1, nonce, warm)?;
        assert!(scheduler.placement_package_inputs(&assignment)?.is_empty());
        let mut missing = test_capabilities();
        missing.native_placement.package_limits = Some(limits);
        register(4, ServerNonce::new(), missing)?;
        assert_eq!(
            scheduler.placement_package_inputs(&assignment)?.as_ref(),
            &BTreeMap::from([(hot, 100), (cold, 1)])
        );
        Ok(())
    }

    fn fixture_blob_sources(
        scheduler: &Scheduler,
        blob: sccache::build_runtime::BlobRef,
        requester: ServerId,
    ) -> Result<Vec<dist::NativeBlobSource>> {
        scheduler.native_blob_sources(
            blob,
            Some(requester),
            sccache::build_runtime::wire::BlobRecipient::Scheduler,
            None,
            None,
        )
    }

    #[cfg(feature = "scheduler-dashboard")]
    fn assert_example_crate_dashboard(scheduler: &Scheduler) -> Result<()> {
        let snapshot = scheduler.handle_dashboard_snapshot()?;
        let job = &snapshot.jobs[0];
        let description = job
            .description
            .as_ref()
            .context("missing job description")?;
        assert_eq!(description.executable, "tool");
        assert_eq!(description.subject.as_deref(), Some("example_crate"));
        assert_eq!(
            description.target.as_deref(),
            Some("x86_64-unknown-linux-gnu")
        );
        assert_eq!(description.input_bytes, 10);
        assert_eq!(description.input_blobs, 1);
        Ok(())
    }

    #[tokio::test]
    async fn native_staged_closure_survives_stale_heartbeat_and_failed_compilation() -> Result<()> {
        use sccache::build_runtime::{BlobRef, ContentId, wire::NativeJobPhase};
        let scheduler = Arc::new(Scheduler::new());
        let worker: ServerId = ServerId::from_digest([1; 32]);
        let peer: ServerId = ServerId::from_digest([2; 32]);
        let platform = ContentId::of(b"native-staging-test");
        let nonce = ServerNonce::new();
        let capabilities = dist::WorkerCapabilities {
            native_platform: Some(platform),
            nonrandomized_address_space: false,
            native_placement: fixture_compute_placement(),
        };
        let heartbeat = |active: &[JobId]| {
            scheduler.handle_heartbeat_server(
                worker,
                nonce.clone(),
                4.0,
                active,
                Box::new(TestJobAuthorizer),
                capabilities.clone(),
            )
        };
        heartbeat(&[])?;
        let blob = BlobRef {
            id: ContentId::of(b"input"),
            size: 512 << 20,
        };
        let AllocJobResult::Success { job_alloc, .. } = Arc::clone(&scheduler)
            .handle_alloc_native_job(
                &AcceptAssign,
                native_test_assignment(platform, BTreeMap::from([(blob.id, blob.size)]))?,
                NetworkSnapshot::default(),
                std::sync::Arc::default(),
            )
            .await?
        else {
            bail!("worker unavailable");
        };
        let id = job_alloc.job_id;
        assert!(fixture_blob_sources(&scheduler, blob, peer)?.is_empty());
        scheduler.observe_native_lifecycle(peer, id, dist::NativeLifecycleEvent::InputsStaged);
        assert!(fixture_blob_sources(&scheduler, blob, peer)?.is_empty());
        scheduler.observe_native_lifecycle(worker, id, dist::NativeLifecycleEvent::InputsStaged);
        heartbeat(&[id])?;
        assert_eq!(fixture_blob_sources(&scheduler, blob, peer)?.len(), 1);
        {
            let servers = scheduler.servers.lock().unwrap();
            let queue = &servers[&worker].capabilities.native_placement.queue;
            assert_eq!(queue.jobs[&id].phase, NativeJobPhase::Ready);
            assert_eq!(queue.jobs[&id].remaining_input_bytes, 0);
            assert_eq!(servers[&worker].compiler_demand(), 1);
        }
        scheduler.handle_update_job_state(id, worker, JobState::Complete)?;
        assert_eq!(fixture_blob_sources(&scheduler, blob, peer)?.len(), 1);
        assert_eq!(
            scheduler.servers.lock().unwrap()[&worker].compiler_demand(),
            0
        );
        verify_stale_completion(&scheduler, worker, nonce, capabilities, id)
    }

    fn verify_stale_completion(
        scheduler: &Scheduler,
        worker: ServerId,
        nonce: ServerNonce,
        mut stale: dist::WorkerCapabilities,
        id: JobId,
    ) -> Result<()> {
        use sccache::build_runtime::wire::NativeJobPhase;
        // A heartbeat captured before completion can arrive after the
        // scheduler has removed the assignment. Its obsolete CPU charge
        // must not resurrect a completed job.
        let queue = &mut stale.native_placement.queue;
        queue.compiler_active = 1;
        queue.jobs.insert(
            id,
            dist::NativeJobProgress {
                phase: NativeJobPhase::Executing,
                phase_nanoseconds: 0,
                remaining_input_bytes: 0,
                remaining_input_blobs: 0,
            },
        );
        scheduler.handle_heartbeat_server(
            worker,
            nonce,
            4.0,
            &[id],
            Box::new(TestJobAuthorizer),
            stale,
        )?;
        let servers = scheduler.servers.lock().unwrap();
        let details = &servers[&worker];
        let queue = &details.capabilities.native_placement.queue;
        assert_eq!(queue.jobs[&id].phase, NativeJobPhase::Terminal);
        assert_eq!(queue.compiler_active, 0);
        assert_eq!(details.compiler_demand(), 0);
        assert_eq!(
            queue.available_reservations(std::iter::empty()),
            queue.capacity as usize
        );
        drop(servers);
        Ok(())
    }

    #[tokio::test]
    async fn native_completed_timing_supersedes_heartbeat_until_worker_restart() -> Result<()> {
        use sccache::build_runtime::{
            ContentId, ResultManifest,
            wire::{ActionObservation, WorkerTiming},
        };
        let scheduler = Arc::new(Scheduler::new());
        let worker: ServerId = ServerId::from_digest([1; 32]);
        let platform = ContentId::of(b"timing-platform");
        let nonce = ServerNonce::new();
        let capabilities = dist::WorkerCapabilities {
            native_platform: Some(platform),
            nonrandomized_address_space: false,
            native_placement: fixture_compute_placement(),
        };
        let heartbeat = |nonce, caps, active: &[JobId]| {
            scheduler.handle_heartbeat_server(
                worker,
                nonce,
                4.0,
                active,
                Box::new(TestJobAuthorizer),
                caps,
            )
        };
        heartbeat(nonce.clone(), capabilities.clone(), &[])?;
        let AllocJobResult::Success { job_alloc, .. } = Arc::clone(&scheduler)
            .handle_alloc_native_job(
                &AcceptAssign,
                native_test_assignment(platform, BTreeMap::new())?,
                NetworkSnapshot::default(),
                std::sync::Arc::default(),
            )
            .await?
        else {
            bail!("worker unavailable");
        };
        let id = job_alloc.job_id;
        let timing = WorkerTiming {
            revision: 7,
            execution_nanoseconds: 50_000_000,
            ..Default::default()
        };
        let manifest = ResultManifest {
            exit_code: 0,
            outputs: BTreeMap::new(),
            stdout: None,
            stderr: None,
        };
        let observation = ActionObservation {
            worker_timing: Some(timing),
            warm_staging_nanoseconds: None,
            publication_setup_nanoseconds: None,
            execution_nanoseconds: 50_000_000,
        };
        scheduler.observe_native_lifecycle(worker, id, dist::NativeLifecycleEvent::Negotiated);
        scheduler.observe_native_lifecycle(
            worker,
            id,
            dist::NativeLifecycleEvent::Committed {
                manifest: &manifest,
                retained_after_begin: Duration::ZERO,
                observation: Some(observation),
            },
        );
        let current = || {
            scheduler.servers.lock().unwrap()[&worker]
                .capabilities
                .native_placement
                .timing
        };
        assert_eq!(current(), timing);
        heartbeat(nonce.clone(), capabilities.clone(), &[id])?;
        assert_eq!(current(), timing);
        let mut newer = capabilities.clone();
        let fresh = WorkerTiming {
            revision: 8,
            execution_nanoseconds: 60_000_000,
            ..timing
        };
        newer.native_placement.timing = fresh;
        heartbeat(nonce, newer, &[id])?;
        assert_eq!(current(), fresh);
        heartbeat(ServerNonce::new(), capabilities, &[])?;
        assert_eq!(current(), WorkerTiming::default());
        Ok(())
    }

    #[tokio::test]
    async fn native_producer_receipt_places_consumer_before_next_heartbeat() -> Result<()> {
        use sccache::build_runtime::{Artifact, BlobRef, ContentId, ResultManifest};
        let scheduler = Arc::new(Scheduler::new());
        let producer: ServerId = ServerId::from_digest([1; 32]);
        let other: ServerId = ServerId::from_digest([2; 32]);
        let platform = ContentId::of(b"test");
        let register = |id, execution_nanoseconds| {
            scheduler.handle_heartbeat_server(
                id,
                ServerNonce::new(),
                4.0,
                &[],
                Box::new(TestJobAuthorizer),
                dist::WorkerCapabilities {
                    native_platform: Some(platform),
                    nonrandomized_address_space: false,
                    native_placement: dist::NativePlacement {
                        timing: sccache::build_runtime::wire::WorkerTiming {
                            execution_nanoseconds,
                            ..Default::default()
                        },
                        ..fixture_compute_placement()
                    },
                },
            )
        };
        register(producer, 2_000_000_000)?;
        let network = NetworkSnapshot::default();
        let AllocJobResult::Success { job_alloc, .. } = Arc::clone(&scheduler)
            .handle_alloc_native_job(
                &AcceptAssign,
                native_test_assignment(platform, BTreeMap::new())?,
                network.clone(),
                std::sync::Arc::default(),
            )
            .await?
        else {
            bail!("producer not allocated")
        };
        assert_eq!(job_alloc.server_id, producer);
        let job = job_alloc.job_id;
        let blob = BlobRef {
            id: ContentId::of(b"result"),
            size: 512 << 20,
        };
        let manifest = ResultManifest {
            exit_code: 0,
            outputs: BTreeMap::from([("obj".into(), Artifact::File { blob, mode: None })]),
            stdout: None,
            stderr: None,
        };
        let committed = || dist::NativeLifecycleEvent::Committed {
            manifest: &manifest,
            retained_after_begin: Duration::from_secs(300),
            observation: None,
        };
        register(other, 1_000_000_000)?;
        scheduler.observe_native_lifecycle(producer, job, committed());
        assert!(fixture_blob_sources(&scheduler, blob, other)?.is_empty());
        scheduler.observe_native_lifecycle(producer, job, dist::NativeLifecycleEvent::Negotiated);
        scheduler.observe_native_lifecycle(other, job, committed());
        assert!(fixture_blob_sources(&scheduler, blob, other)?.is_empty());
        scheduler.observe_native_lifecycle(producer, job, committed());
        let sources = fixture_blob_sources(&scheduler, blob, other)?;
        assert_eq!(sources.len(), 1);
        assert_eq!(sources[0].server, producer);
        scheduler.handle_update_job_state(job, producer, JobState::Complete)?;
        let AllocJobResult::Success { job_alloc, .. } = Arc::clone(&scheduler)
            .handle_alloc_native_job(
                &AcceptAssign,
                native_test_assignment(platform, BTreeMap::from([(blob.id, blob.size)]))?,
                network.clone(),
                std::sync::Arc::default(),
            )
            .await?
        else {
            bail!("consumer not allocated")
        };
        // Producer is slower but avoids fetching a 512 MiB dependency.
        assert_eq!(job_alloc.server_id, producer);
        // Worker incarnation changes invalidate the hints and prior job IDs.
        register(producer, 2_000_000_000)?;
        scheduler.observe_native_lifecycle(producer, job, dist::NativeLifecycleEvent::Negotiated);
        scheduler.observe_native_lifecycle(producer, job, committed());
        assert!(fixture_blob_sources(&scheduler, blob, other)?.is_empty());
        let AllocJobResult::Success { job_alloc, .. } = Arc::clone(&scheduler)
            .handle_alloc_native_job(
                &AcceptAssign,
                native_test_assignment(platform, BTreeMap::from([(blob.id, blob.size)]))?,
                network.clone(),
                std::sync::Arc::default(),
            )
            .await?
        else {
            bail!("consumer not allocated after restart")
        };
        assert_eq!(job_alloc.server_id, other);
        Ok(())
    }

    #[tokio::test]
    async fn nonrandomized_action_selects_a_capable_worker() -> Result<()> {
        use sccache::build_runtime::AddressSpaceLayout;
        let scheduler = Arc::new(Scheduler::new());
        let ordinary = ServerId::from_digest([1; 32]);
        let fixed = ServerId::from_digest([2; 32]);
        let platform = test_platform();
        for (worker, support, capacity) in [(ordinary, false, 16.0), (fixed, true, 1.0)] {
            let mut capabilities = test_capabilities();
            capabilities.nonrandomized_address_space = support;
            scheduler.handle_heartbeat_server(
                worker,
                ServerNonce::new(),
                capacity,
                &[],
                Box::new(TestJobAuthorizer),
                capabilities,
            )?;
        }
        let mut assignment = native_test_assignment(platform, BTreeMap::new())?;
        assignment.spec.command.address_space = AddressSpaceLayout::NonRandomized;
        let AllocJobResult::Success { job_alloc, .. } = scheduler
            .handle_alloc_native_job(
                &AcceptAssign,
                assignment,
                NetworkSnapshot::default(),
                Arc::default(),
            )
            .await?
        else {
            bail!("nonrandomized action was not allocated");
        };
        assert_eq!(job_alloc.server_id, fixed);
        Ok(())
    }

    #[tokio::test]
    #[expect(
        clippy::too_many_lines,
        reason = "single ordered distributed lifecycle scenario"
    )]
    async fn native_jobs_queue_at_zero_cpu_and_wait_for_real_reservation_capacity() -> Result<()> {
        use sccache::build_runtime::ContentId;
        let scheduler = Arc::new(Scheduler::new());
        let a: ServerId = ServerId::from_digest([1; 32]);
        let b: ServerId = ServerId::from_digest([2; 32]);
        let nonce_a = ServerNonce::new();
        let nonce_b = ServerNonce::new();
        let platform = ContentId::of(b"native-test");
        let queue_capabilities = fixture_queue_capabilities(platform);
        scheduler.handle_heartbeat_server(
            a,
            nonce_a.clone(),
            0.0,
            &[],
            Box::new(TestJobAuthorizer),
            queue_capabilities.clone(),
        )?;
        scheduler.handle_heartbeat_server(
            b,
            nonce_b,
            1.0,
            &[],
            Box::new(TestJobAuthorizer),
            dist::WorkerCapabilities {
                native_platform: Some(ContentId::of(b"other")),
                nonrandomized_address_space: false,
                native_placement: fixture_compute_placement(),
            },
        )?;
        let mut assignment =
            native_test_assignment(platform, BTreeMap::from([(ContentId([1; 32]), 10)]))?;
        assignment.spec.command.arguments = vec![
            b"--crate-name".to_vec(),
            b"example_crate".to_vec(),
            b"--target=x86_64-unknown-linux-gnu".to_vec(),
        ];
        let job_alloc = fixture_allocate_native(&scheduler, assignment.clone())
            .await
            .context("compatible worker unavailable")?;
        assert_eq!(job_alloc.server_id, a);
        assert_eq!(
            scheduler.servers.lock().unwrap()[&a].jobs_assigned[&job_alloc.job_id]
                .inputs
                .iter()
                .map(|(&id, &size)| (id, size))
                .collect::<BTreeMap<_, _>>(),
            BTreeMap::from([(ContentId([1; 32]), 10)])
        );
        #[cfg(feature = "scheduler-dashboard")]
        assert_example_crate_dashboard(&scheduler)?;
        let second = fixture_allocate_native(&scheduler, assignment.clone())
            .await
            .context("second reservation unavailable at zero CPU")?;
        assert_eq!(second.server_id, a);
        {
            let servers = scheduler.servers.lock().unwrap();
            let worker = &servers[&a];
            assert_eq!(worker.reservation_capacity(), 2);
            assert_eq!(worker.native_headroom(), 0);
            drop(servers);
        }
        let network = NetworkSnapshot::default();
        let waiting = Arc::clone(&scheduler).handle_alloc_native_job(
            &AcceptAssign,
            assignment.clone(),
            network.clone(),
            std::sync::Arc::default(),
        );
        tokio::pin!(waiting);
        assert!(
            tokio::time::timeout(Duration::from_millis(50), waiting.as_mut())
                .await
                .is_err()
        );
        assert_incompatible_fixture_platform(&scheduler).await?;
        scheduler.handle_update_job_state(job_alloc.job_id, a, JobState::Complete)?;
        // A queue-only revision can release dispatch capacity without sampling
        // CPU, storage or network telemetry again.
        let mut queue = queue_capabilities.native_placement.queue;
        queue.jobs.insert(
            second.job_id,
            dist::NativeJobProgress {
                phase: sccache::build_runtime::wire::NativeJobPhase::Executing,
                phase_nanoseconds: 0,
                remaining_input_bytes: 0,
                remaining_input_blobs: 0,
            },
        );
        let delta = dist::NativeQueueDelta {
            header: queue.header(),
            changed: queue
                .jobs
                .iter()
                .map(|(&id, &progress)| (id, progress))
                .collect(),
            removed: std::collections::BTreeSet::new(),
        };
        assert!(
            scheduler
                .handle_worker_queue_delta(a, &ServerNonce::new(), delta.clone())?
                .is_none()
        );
        assert!(
            scheduler
                .handle_worker_queue_delta(a, &nonce_a, delta)?
                .is_some()
        );
        let AllocJobResult::Success { job_alloc, .. } =
            tokio::time::timeout(Duration::from_secs(5), waiting).await??
        else {
            bail!("queued work did not become available after completion");
        };
        assert_eq!(job_alloc.server_id, a);
        Ok(())
    }

    #[tokio::test]
    #[expect(
        clippy::too_many_lines,
        reason = "single ordered distributed lifecycle scenario"
    )]
    async fn sparse_queue_reports_preserve_untouched_ages_and_completion_capacity() -> Result<()> {
        use sccache::build_runtime::wire::NativeJobPhase as Phase;
        let scheduler = Arc::new(Scheduler::new());
        let peer = ServerId::from_digest([3; 32]);
        let nonce = ServerNonce::new();
        let caps = test_capabilities();
        scheduler.handle_heartbeat_server(
            peer,
            nonce.clone(),
            4.0,
            &[],
            Box::new(TestJobAuthorizer),
            caps.clone(),
        )?;
        let assignment = native_test_assignment(test_platform(), BTreeMap::new())?;
        let first = fixture_allocate_native(&scheduler, assignment.clone())
            .await?
            .job_id;
        let second = fixture_allocate_native(&scheduler, assignment)
            .await?
            .job_id;
        let mut header = caps.native_placement.queue.header();
        header.compiler_active = 2;
        let executing = dist::NativeJobProgress {
            phase: Phase::Executing,
            phase_nanoseconds: 2_000_000_000,
            remaining_input_bytes: 0,
            remaining_input_blobs: 0,
        };
        let report = |changed, removed, header| dist::NativeQueueDelta {
            changed,
            removed,
            header,
        };
        let accepted = scheduler
            .handle_worker_queue_delta(
                peer,
                &nonce,
                report(
                    BTreeMap::from([(first, executing), (second, executing)]),
                    std::collections::BTreeSet::new(),
                    header.clone(),
                ),
            )?
            .context("missing delta acknowledgment")?;
        assert_eq!(accepted, [] as [JobId; 0]);
        let before = {
            let servers = scheduler.servers.lock().unwrap();
            let worker = &servers[&peer];
            assert_eq!(worker.native_headroom(), 14);
            let observed = &worker.capabilities.native_placement.queue.jobs[&second];
            let age = worker.phase_age(second, observed, Instant::now());
            drop(servers);
            age
        };
        scheduler.handle_update_job_state(first, peer, JobState::Complete)?;
        let invalid = report(
            BTreeMap::from([(
                second,
                dist::NativeJobProgress {
                    remaining_input_bytes: 1,
                    ..executing
                },
            )]),
            std::collections::BTreeSet::new(),
            header.clone(),
        );
        assert!(
            scheduler
                .handle_worker_queue_delta(peer, &nonce, invalid)
                .is_err()
        );
        let forgotten = scheduler
            .handle_worker_queue_delta(
                peer,
                &nonce,
                report(
                    BTreeMap::from([(first, executing)]),
                    std::collections::BTreeSet::new(),
                    header.clone(),
                ),
            )?
            .context("missing delta acknowledgment")?;
        assert_eq!(forgotten, vec![first]);
        {
            let servers = scheduler.servers.lock().unwrap();
            let worker = &servers[&peer];
            let queue = &worker.capabilities.native_placement.queue;
            assert_eq!(queue.jobs[&first].phase, Phase::Terminal);
            assert_eq!(queue.compiler_active, 1);
            assert_eq!(worker.native_headroom(), 15);
            assert!(worker.phase_age(second, &queue.jobs[&second], Instant::now()) >= before);
            assert_eq!(queue.jobs[&second].phase, Phase::Executing);
            drop(servers);
        }
        header.compiler_active = 1;
        scheduler.handle_worker_queue_delta(
            peer,
            &nonce,
            report(
                BTreeMap::new(),
                std::collections::BTreeSet::from([first]),
                header,
            ),
        )?;
        let servers = scheduler.servers.lock().unwrap();
        let worker = &servers[&peer];
        assert!(
            !worker
                .capabilities
                .native_placement
                .queue
                .jobs
                .contains_key(&first)
        );
        assert_eq!(worker.native_headroom(), 15);
        drop(servers);
        Ok(())
    }

    #[tokio::test]
    async fn stale_heartbeat_pauses_placement_without_losing_running_job() -> Result<()> {
        let scheduler = Arc::new(Scheduler::new());
        let peer = ServerId::from_digest([3; 32]);
        let nonce = ServerNonce::new();
        let caps = fixture_queue_capabilities(test_platform());
        scheduler.handle_heartbeat_server(
            peer,
            nonce.clone(),
            1.0,
            &[],
            Box::new(TestJobAuthorizer),
            caps.clone(),
        )?;
        let assignment = native_test_assignment(test_platform(), BTreeMap::new())?;
        let running = fixture_allocate_native(&scheduler, assignment.clone()).await?;
        scheduler.handle_update_job_state(running.job_id, peer, JobState::Ready)?;
        scheduler.handle_update_job_state(running.job_id, peer, JobState::Started)?;
        assert_eq!(scheduler.handle_status()?.available_jobs, 1);

        // Model a missed heartbeat without waiting in wall-clock time.
        let stale_timestamp = Instant::now()
            .checked_sub(
                sccache_timing::timeouts().cluster_assignment_freshness() + Duration::from_secs(1),
            )
            .context("heartbeat timestamp underflow")?;
        scheduler
            .servers
            .lock()
            .unwrap()
            .get_mut(&peer)
            .context("missing worker")?
            .last_seen = stale_timestamp;
        let status = scheduler.handle_status()?;
        assert_eq!(
            (
                status.num_servers,
                status.in_progress,
                status.available_jobs
            ),
            (1, 1, 0)
        );
        let waiting = fixture_allocate_native(&scheduler, assignment);
        tokio::pin!(waiting);
        assert!(
            tokio::time::timeout(Duration::from_millis(50), waiting.as_mut())
                .await
                .is_err()
        );
        scheduler.handle_heartbeat_server(
            peer,
            nonce,
            1.0,
            &[running.job_id],
            Box::new(TestJobAuthorizer),
            caps,
        )?;
        let next = tokio::time::timeout(Duration::from_secs(5), waiting).await??;
        assert_eq!(next.server_id, peer);
        assert_eq!(scheduler.handle_status()?.in_progress, 2);
        Ok(())
    }

    fn fixture_queue_capabilities(
        platform: sccache::build_runtime::ContentId,
    ) -> dist::WorkerCapabilities {
        dist::WorkerCapabilities {
            native_platform: Some(platform),
            nonrandomized_address_space: false,
            native_placement: dist::NativePlacement {
                queue: dist::NativeQueueSnapshot {
                    capacity: 2,
                    compiler_slots: 1,
                    staging_slots: 2,
                    publication_slots: 2,
                    receipt_credits: 65536,
                    ..Default::default()
                },
                ..Default::default()
            },
        }
    }

    async fn fixture_allocate_native(
        scheduler: &Arc<Scheduler>,
        assignment: NativeAssignment,
    ) -> Result<dist::JobAlloc> {
        let AllocJobResult::Success { job_alloc, .. } = Arc::clone(scheduler)
            .handle_alloc_native_job(
                &AcceptAssign,
                assignment,
                NetworkSnapshot::default(),
                Arc::default(),
            )
            .await?
        else {
            bail!("native fixture allocation failed");
        };
        Ok(job_alloc)
    }

    async fn assert_incompatible_fixture_platform(scheduler: &Arc<Scheduler>) -> Result<()> {
        use sccache::build_runtime::ContentId;
        // Incompatible platforms are not temporary queue pressure.
        let missing =
            native_test_assignment(ContentId::of(b"no compatible platform"), BTreeMap::new())?;
        assert!(matches!(
            Arc::clone(scheduler)
                .handle_alloc_native_job(
                    &AcceptAssign,
                    missing,
                    NetworkSnapshot::default(),
                    std::sync::Arc::default()
                )
                .await?,
            AllocJobResult::Fail { .. }
        ));
        Ok(())
    }

    #[cfg(feature = "scheduler-dashboard")]
    #[test]
    fn scheduler_status_does_not_wait_for_busy_scheduling_locks() -> Result<()> {
        fn assert_busy(scheduler: &Scheduler, release: impl FnOnce()) -> Result<()> {
            let (done, received) = std::sync::mpsc::channel();
            let result = std::thread::scope(|scope| {
                scope.spawn(|| {
                    let _ = done.send(scheduler.handle_dashboard_snapshot());
                });
                let result = received.recv_timeout(Duration::from_secs(5));
                release();
                result
            })?;
            assert!(
                matches!(result, Err(error) if error.is::<sccache_dashboard::server::SnapshotBusy>())
            );
            Ok(())
        }
        let scheduler = Scheduler::new();
        let servers = scheduler.servers.lock().unwrap();
        assert_busy(&scheduler, || drop(servers))?;
        let jobs = scheduler.jobs.lock().unwrap();
        assert_busy(&scheduler, || drop(jobs))?;
        let clients = scheduler.dashboard_clients.lock().unwrap();
        assert_busy(&scheduler, || drop(clients))?;
        assert!(scheduler.handle_dashboard_snapshot().is_ok());
        Ok(())
    }

    #[tokio::test]
    async fn scheduler_status_tracks_per_worker_admission_and_capacity_changes() -> Result<()> {
        let scheduler = Arc::new(Scheduler::new());
        let ids = [
            ServerId::from_digest([1; 32]),
            ServerId::from_digest([2; 32]),
        ];
        let nonce = ServerNonce::new();
        let capabilities = |capacity| dist::WorkerCapabilities {
            native_platform: Some(test_platform()),
            nonrandomized_address_space: false,
            native_placement: dist::NativePlacement {
                queue: dist::NativeQueueSnapshot {
                    capacity,
                    compiler_slots: 1,
                    staging_slots: 1,
                    publication_slots: 1,
                    receipt_credits: 65536,
                    ..Default::default()
                },
                ..Default::default()
            },
        };
        for (id, capacity) in ids.into_iter().zip([2, 3]) {
            scheduler.handle_heartbeat_server(
                id,
                nonce.clone(),
                0.0,
                &[],
                Box::new(TestJobAuthorizer),
                capabilities(capacity),
            )?;
        }
        let status = scheduler.handle_status()?;
        assert_eq!(
            (status.num_cpus, status.max_jobs, status.available_jobs),
            (0, 5, 5)
        );
        for _ in 0..5 {
            assert!(matches!(
                test_allocate(Arc::clone(&scheduler), &AcceptAssign, 'c').await?,
                AllocJobResult::Success { .. }
            ));
        }
        let status = scheduler.handle_status()?;
        assert_eq!(
            (status.in_progress, status.max_jobs, status.available_jobs),
            (5, 5, 0)
        );
        assert!(
            tokio::time::timeout(
                Duration::from_millis(50),
                test_allocate(Arc::clone(&scheduler), &AcceptAssign, 'c')
            )
            .await
            .is_err()
        );
        let assigned = {
            let servers = scheduler.servers.lock().unwrap();
            servers[&ids[1]]
                .jobs_assigned
                .keys()
                .copied()
                .collect::<Vec<_>>()
        };
        scheduler.handle_heartbeat_server(
            ids[1],
            nonce,
            0.0,
            &assigned,
            Box::new(TestJobAuthorizer),
            capabilities(4),
        )?;
        let status = scheduler.handle_status()?;
        assert_eq!(
            (status.in_progress, status.max_jobs, status.available_jobs),
            (5, 6, 1)
        );
        #[cfg(feature = "scheduler-dashboard")]
        {
            let snapshot = scheduler.handle_dashboard_snapshot()?;
            assert_eq!(snapshot.totals.available, status.available_jobs);
            assert_eq!(snapshot.totals.max_jobs, status.max_jobs);
        }
        Ok(())
    }

    struct StatusDuringAssign<'a>(&'a Scheduler);

    #[async_trait::async_trait]
    impl SchedulerOutgoing for StatusDuringAssign<'_> {
        async fn do_assign_job(
            &self,
            _server_id: ServerId,
            job_id: JobId,
            _assignment: NativeAssignment,
            _auth: String,
        ) -> Result<AssignJobResult> {
            let _ = job_id;
            // Status must include reservations even before a JobDetail exists.
            let status = self.0.handle_status()?;
            assert_eq!(status.in_progress, 1);
            assert_eq!(status.available_jobs, status.max_jobs - 1);
            #[cfg(feature = "scheduler-dashboard")]
            {
                let snapshot = self.0.handle_dashboard_snapshot()?;
                assert_eq!(snapshot.totals.assigned, 1);
                assert_eq!(snapshot.totals.assigning, 1);
                assert_eq!(snapshot.jobs.len(), 1);
                assert_eq!(snapshot.jobs[0].id, job_id.to_string());
                assert_eq!(snapshot.jobs[0].state, "Assigning");
            }
            Ok(AssignJobResult {
                state: JobState::Pending,
            })
        }
    }

    struct SnapshotDuringAssign<'a> {
        scheduler: &'a Scheduler,
        nonce: ServerNonce,
    }

    #[async_trait::async_trait]
    impl SchedulerOutgoing for SnapshotDuringAssign<'_> {
        async fn do_assign_job(
            &self,
            server_id: ServerId,
            job_id: JobId,
            _assignment: NativeAssignment,
            _auth: String,
        ) -> Result<AssignJobResult> {
            let snapshot = self.scheduler.handle_heartbeat_server(
                server_id,
                self.nonce.clone(),
                1.0,
                &[],
                Box::new(TestJobAuthorizer),
                test_capabilities(),
            )?;
            assert_eq!(snapshot.assigned_job_ids, vec![job_id]);
            Ok(AssignJobResult {
                state: JobState::Pending,
            })
        }
    }

    #[tokio::test]
    async fn heartbeat_reports_inflight_and_accepted_assignments() -> Result<()> {
        let scheduler = Arc::new(Scheduler::new());
        let server_id: ServerId = ServerId::from_digest([1; 32]);
        let nonce = ServerNonce::new();
        register_test_server(&scheduler, server_id, nonce.clone());
        let AllocJobResult::Success { job_alloc, .. } = test_allocate(
            Arc::clone(&scheduler),
            &SnapshotDuringAssign {
                scheduler: &scheduler,
                nonce: nonce.clone(),
            },
            'c',
        )
        .await?
        else {
            panic!("expected job allocation");
        };
        let snapshot = scheduler.handle_heartbeat_server(
            server_id,
            nonce.clone(),
            1.0,
            &[],
            Box::new(TestJobAuthorizer),
            test_capabilities(),
        )?;
        assert_eq!(snapshot.assigned_job_ids, vec![job_alloc.job_id]);
        for state in [JobState::Ready, JobState::Started, JobState::Complete] {
            scheduler.handle_update_job_state(job_alloc.job_id, server_id, state)?;
        }
        let snapshot = scheduler.handle_heartbeat_server(
            server_id,
            nonce,
            1.0,
            &[],
            Box::new(TestJobAuthorizer),
            test_capabilities(),
        )?;
        assert_eq!(snapshot.assigned_job_ids, [] as [sccache::dist::JobId; 0]);
        Ok(())
    }

    #[tokio::test]
    async fn status_counts_assignment_rpc_reservations() {
        let scheduler = Arc::new(Scheduler::new());
        let server_id: ServerId = ServerId::from_digest([1; 32]);
        register_test_server(&scheduler, server_id, ServerNonce::new());
        let AllocJobResult::Success { job_alloc, .. } =
            test_allocate(Arc::clone(&scheduler), &StatusDuringAssign(&scheduler), 'c')
                .await
                .unwrap()
        else {
            panic!("worker should accept job");
        };
        assert_eq!(scheduler.handle_status().unwrap().in_progress, 1);
        for state in [JobState::Ready, JobState::Started, JobState::Complete] {
            scheduler
                .handle_update_job_state(job_alloc.job_id, server_id, state)
                .unwrap();
        }
        assert_eq!(scheduler.handle_status().unwrap().in_progress, 0);
    }

    struct StalledAssign(tokio::sync::Notify);

    #[async_trait::async_trait]
    impl SchedulerOutgoing for StalledAssign {
        async fn do_assign_job(
            &self,
            _server_id: ServerId,
            _job_id: JobId,
            _assignment: NativeAssignment,
            _auth: String,
        ) -> Result<AssignJobResult> {
            self.0.notify_one();
            std::future::pending().await
        }
    }

    struct RecoveringAssign<'a>(&'a Scheduler);

    #[async_trait::async_trait]
    impl SchedulerOutgoing for RecoveringAssign<'_> {
        async fn do_assign_job(
            &self,
            _server_id: ServerId,
            _job_id: JobId,
            _assignment: NativeAssignment,
            _auth: String,
        ) -> Result<AssignJobResult> {
            let status = self.0.handle_status()?;
            assert_eq!(status.in_progress, 1);
            // No second assignment can enter while recovery is unconfirmed.
            assert_eq!(status.available_jobs, 0);
            Ok(AssignJobResult {
                state: JobState::Ready,
            })
        }
    }

    #[tokio::test]
    async fn cancelled_assignment_releases_capacity_and_requires_recovery_probe() -> Result<()> {
        let scheduler = Arc::new(Scheduler::new());
        let worker = ServerId::from_digest([1; 32]);
        let nonce = ServerNonce::new();
        register_test_server(&scheduler, worker, nonce.clone());
        let requester = Arc::new(StalledAssign(tokio::sync::Notify::new()));
        let task = tokio::spawn({
            let scheduler = Arc::clone(&scheduler);
            let requester = Arc::clone(&requester);
            async move { test_allocate(scheduler, requester.as_ref(), 'c').await }
        });
        tokio::time::timeout(Duration::from_secs(5), requester.0.notified()).await?;
        task.abort();
        assert!(matches!(task.await, Err(error) if error.is_cancelled()));
        assert_no_assigned_jobs(&scheduler, &worker);
        let status = scheduler.handle_status()?;
        assert_eq!(status.in_progress, 0);
        assert_eq!(status.available_jobs, 0);

        // A subsequent heartbeat opens precisely one probe slot, not the
        // worker's complete advertised reservation queue.
        register_test_server(&scheduler, worker, nonce.clone());
        assert_eq!(scheduler.handle_status()?.available_jobs, 1);
        let AllocJobResult::Success { job_alloc } =
            test_allocate(Arc::clone(&scheduler), &RecoveringAssign(&scheduler), 'p').await?
        else {
            bail!("recovery probe was not accepted");
        };
        let status = scheduler.handle_status()?;
        assert_eq!(status.available_jobs, status.max_jobs - 1);
        scheduler.handle_update_job_state(job_alloc.job_id, worker, JobState::Started)?;
        scheduler.handle_update_job_state(job_alloc.job_id, worker, JobState::Complete)?;
        let status = scheduler.handle_status()?;
        assert_eq!(status.in_progress, 0);
        // Completed results are retained separately from execution credits,
        // even before another heartbeat confirms the worker's snapshot.
        assert_eq!(status.available_jobs, status.max_jobs);
        register_test_server(&scheduler, worker, nonce);
        let status = scheduler.handle_status()?;
        assert_eq!(status.available_jobs, status.max_jobs);
        Ok(())
    }

    struct OlderAck<'a>(&'a Scheduler);
    #[async_trait::async_trait]
    impl SchedulerOutgoing for OlderAck<'_> {
        async fn do_assign_job(
            &self,
            server_id: ServerId,
            job_id: JobId,
            _assignment: NativeAssignment,
            _auth: String,
        ) -> Result<AssignJobResult> {
            // Model another concurrently outstanding assignment failing
            // after this one was sent, before its ACK arrives.
            let mut servers = self.0.servers.lock().unwrap();
            let details = servers.get_mut(&server_id).unwrap();
            details.last_error = Some(details.jobs_assigning[&job_id] + Duration::from_nanos(1));
            drop(servers);
            Ok(AssignJobResult {
                state: JobState::Ready,
            })
        }
    }

    #[tokio::test]
    async fn old_assignment_ack_does_not_clear_newer_failure() -> Result<()> {
        let scheduler = Arc::new(Scheduler::new());
        let worker = ServerId::from_digest([1; 32]);
        register_test_server(&scheduler, worker, ServerNonce::new());
        let AllocJobResult::Success { .. } =
            test_allocate(Arc::clone(&scheduler), &OlderAck(&scheduler), 'a').await?
        else {
            bail!("already outstanding assignment should be accepted");
        };
        assert_eq!(scheduler.handle_status()?.available_jobs, 0);
        Ok(())
    }

    #[tokio::test]
    async fn frozen_maintenance_refuses_allocations_until_released() {
        let scheduler = Arc::new(Scheduler::new());
        let server_id = ServerId::from_digest([1; 32]);
        register_test_server(&scheduler, server_id, ServerNonce::new());

        scheduler.set_maintenance_frozen(true);
        assert_eq!(scheduler.handle_status().unwrap().available_jobs, 0);
        let allocation = test_allocate(Arc::clone(&scheduler), &AcceptAssign, 'c')
            .await
            .unwrap();
        assert!(matches!(allocation, AllocJobResult::Fail { .. }));
        assert_no_assigned_jobs(&scheduler, &server_id);

        scheduler.set_maintenance_frozen(false);
        let allocation = test_allocate(Arc::clone(&scheduler), &AcceptAssign, 'c')
            .await
            .unwrap();
        assert!(matches!(allocation, AllocJobResult::Success { .. }));
    }

    struct ReapDuringAssign<'a> {
        scheduler: &'a Scheduler,
        server_id: ServerId,
        server_nonce: ServerNonce,
    }

    #[async_trait::async_trait]
    impl SchedulerOutgoing for ReapDuringAssign<'_> {
        async fn do_assign_job(
            &self,
            server_id: ServerId,
            job_id: JobId,
            _assignment: NativeAssignment,
            _auth: String,
        ) -> Result<AssignJobResult> {
            assert_eq!(server_id, self.server_id);

            {
                let mut servers = self.scheduler.servers.lock().unwrap();
                let details = servers.get_mut(&server_id).unwrap();
                *details.jobs_assigning.get_mut(&job_id).unwrap() = Instant::now()
                    .checked_sub(
                        sccache_timing::timeouts().scheduler_unclaimed_pending()
                            + Duration::from_secs(1),
                    )
                    .unwrap();
                drop(servers);
            }

            let heartbeat = self.scheduler.handle_heartbeat_server(
                server_id,
                self.server_nonce.clone(),
                1.0,
                &[],
                Box::new(TestJobAuthorizer),
                test_capabilities(),
            )?;
            assert!(!heartbeat.is_new);

            Ok(AssignJobResult {
                state: JobState::Pending,
            })
        }
    }

    #[tokio::test]
    async fn ready_transition_starts_its_own_unclaimed_timeout() {
        let scheduler = Arc::new(Scheduler::new());
        let server_id: ServerId = ServerId::from_digest([1; 32]);
        let nonce = ServerNonce::new();
        register_test_server(&scheduler, server_id, nonce.clone());

        let AllocJobResult::Success { job_alloc, .. } =
            test_allocate(Arc::clone(&scheduler), &AcceptAssign, 'c')
                .await
                .unwrap()
        else {
            panic!("worker should accept job");
        };
        let job_id = job_alloc.job_id;
        {
            let mut jobs = scheduler.jobs.lock().unwrap();
            jobs.get_mut(&job_id).unwrap().state_since = Instant::now()
                .checked_sub(
                    sccache_timing::timeouts().scheduler_unclaimed_pending()
                        + Duration::from_secs(1),
                )
                .unwrap();
        }

        scheduler
            .handle_update_job_state(job_id, server_id, JobState::Ready)
            .unwrap();
        scheduler
            .handle_heartbeat_server(
                server_id,
                nonce.clone(),
                1.0,
                &[],
                Box::new(TestJobAuthorizer),
                test_capabilities(),
            )
            .unwrap();
        assert_eq!(
            scheduler.jobs.lock().unwrap().get(&job_id).unwrap().state,
            JobState::Ready
        );
        {
            let mut jobs = scheduler.jobs.lock().unwrap();
            jobs.get_mut(&job_id).unwrap().state_since = Instant::now()
                .checked_sub(
                    sccache_timing::timeouts().scheduler_unclaimed_ready() + Duration::from_secs(1),
                )
                .unwrap();
        }
        scheduler
            .handle_heartbeat_server(
                server_id,
                nonce,
                1.0,
                &[],
                Box::new(TestJobAuthorizer),
                test_capabilities(),
            )
            .unwrap();
        assert_no_assigned_jobs(&scheduler, &server_id);
    }

    #[tokio::test]
    async fn progressing_pending_upload_renews_lease_but_inactive_upload_expires() -> Result<()> {
        let scheduler = Arc::new(Scheduler::new());
        let server_id: ServerId = ServerId::from_digest([1; 32]);
        let nonce = ServerNonce::new();
        register_test_server(&scheduler, server_id, nonce.clone());
        let AllocJobResult::Success { job_alloc, .. } =
            test_allocate(Arc::clone(&scheduler), &AcceptAssign, 'c').await?
        else {
            bail!("worker should accept job");
        };
        let job_id = job_alloc.job_id;
        let backdate = |scheduler: &Scheduler| {
            scheduler
                .jobs
                .lock()
                .unwrap()
                .get_mut(&job_id)
                .unwrap()
                .state_since = Instant::now()
                .checked_sub(
                    sccache_timing::timeouts().scheduler_unclaimed_pending()
                        + Duration::from_secs(1),
                )
                .unwrap();
        };
        backdate(&scheduler);
        scheduler.handle_heartbeat_server(
            server_id,
            nonce.clone(),
            1.0,
            &[job_id],
            Box::new(TestJobAuthorizer),
            test_capabilities(),
        )?;
        assert!(
            !scheduler
                .jobs
                .lock()
                .unwrap()
                .get(&job_id)
                .unwrap()
                .is_stale_unclaimed(Instant::now())
        );
        // A later snapshot without progress cannot renew that lease.
        backdate(&scheduler);
        scheduler.handle_heartbeat_server(
            server_id,
            nonce,
            1.0,
            &[],
            Box::new(TestJobAuthorizer),
            test_capabilities(),
        )?;
        assert_no_assigned_jobs(&scheduler, &server_id);
        Ok(())
    }

    #[tokio::test]
    async fn pending_jobs_expire_but_started_jobs_remain_owned_by_execution() {
        let scheduler = Arc::new(Scheduler::new());
        let server_id: ServerId = ServerId::from_digest([1; 32]);
        let nonce = ServerNonce::new();
        register_test_server(&scheduler, server_id, nonce.clone());

        let AllocJobResult::Success { job_alloc, .. } =
            test_allocate(Arc::clone(&scheduler), &AcceptAssign, 'c')
                .await
                .unwrap()
        else {
            panic!("worker should accept job");
        };
        {
            let mut jobs = scheduler.jobs.lock().unwrap();
            jobs.get_mut(&job_alloc.job_id).unwrap().state_since = Instant::now()
                .checked_sub(
                    sccache_timing::timeouts().scheduler_unclaimed_pending()
                        + Duration::from_secs(1),
                )
                .unwrap();
        }
        scheduler
            .handle_heartbeat_server(
                server_id,
                nonce.clone(),
                1.0,
                &[],
                Box::new(TestJobAuthorizer),
                test_capabilities(),
            )
            .unwrap();
        assert_no_assigned_jobs(&scheduler, &server_id);

        let AllocJobResult::Success { job_alloc, .. } =
            test_allocate(Arc::clone(&scheduler), &AcceptAssign, 'c')
                .await
                .unwrap()
        else {
            panic!("worker should accept another job");
        };
        for state in [JobState::Ready, JobState::Started] {
            scheduler
                .handle_update_job_state(job_alloc.job_id, server_id, state)
                .unwrap();
        }
        {
            let mut jobs = scheduler.jobs.lock().unwrap();
            jobs.get_mut(&job_alloc.job_id).unwrap().state_since = Instant::now()
                .checked_sub(
                    sccache_timing::timeouts().scheduler_unclaimed_pending()
                        + Duration::from_secs(1),
                )
                .unwrap();
        }
        scheduler
            .handle_heartbeat_server(
                server_id,
                nonce,
                1.0,
                &[],
                Box::new(TestJobAuthorizer),
                test_capabilities(),
            )
            .unwrap();
        assert_eq!(
            scheduler
                .jobs
                .lock()
                .unwrap()
                .get(&job_alloc.job_id)
                .unwrap()
                .state,
            JobState::Started
        );
        scheduler
            .handle_update_job_state(job_alloc.job_id, server_id, JobState::Complete)
            .unwrap();
        assert_no_assigned_jobs(&scheduler, &server_id);
    }

    struct RejectToken;

    impl JobAuthorizer for RejectToken {
        fn generate_token(&self, _job_id: JobId) -> Result<String> {
            bail!("synthetic authorization failure")
        }

        fn verify_token(&self, _job_id: JobId, _token: &str) -> Result<()> {
            Ok(())
        }

        fn generate_blob_token(
            &self,
            _blob: sccache::build_runtime::BlobRef,
            _recipient: sccache::build_runtime::wire::BlobRecipient,
        ) -> Result<String> {
            bail!("synthetic authorization failure")
        }

        fn verify_blob_token(
            &self,
            _blob: sccache::build_runtime::BlobRef,
            _recipient: sccache::build_runtime::wire::BlobRecipient,
            _token: &str,
        ) -> Result<()> {
            Ok(())
        }
    }

    struct PausedAuthorizer {
        entered: Mutex<Option<tokio::sync::oneshot::Sender<()>>>,
        resume: Mutex<std::sync::mpsc::Receiver<()>>,
    }

    impl PausedAuthorizer {
        fn fixture() -> (
            Self,
            tokio::sync::oneshot::Receiver<()>,
            std::sync::mpsc::Sender<()>,
        ) {
            let (entered, observed) = tokio::sync::oneshot::channel();
            let (resume, wait) = std::sync::mpsc::channel();
            (
                Self {
                    entered: Mutex::new(Some(entered)),
                    resume: Mutex::new(wait),
                },
                observed,
                resume,
            )
        }

        fn sign(&self) -> Result<String> {
            self.entered
                .lock()
                .unwrap()
                .take()
                .context("unexpected repeated token generation")?
                .send(())
                .map_err(|()| anyhow::anyhow!("test signer observer closed"))?;
            self.resume
                .lock()
                .unwrap()
                .recv_timeout(Duration::from_secs(10))?;
            Ok("old-incarnation".to_owned())
        }
    }

    impl JobAuthorizer for PausedAuthorizer {
        fn generate_token(&self, _job_id: JobId) -> Result<String> {
            self.sign()
        }

        fn verify_token(&self, _job_id: JobId, _token: &str) -> Result<()> {
            Ok(())
        }

        fn generate_blob_token(
            &self,
            _blob: sccache::build_runtime::BlobRef,
            _recipient: sccache::build_runtime::wire::BlobRecipient,
        ) -> Result<String> {
            self.sign()
        }

        fn verify_blob_token(
            &self,
            _blob: sccache::build_runtime::BlobRef,
            _recipient: sccache::build_runtime::wire::BlobRecipient,
            _token: &str,
        ) -> Result<()> {
            Ok(())
        }
    }

    #[tokio::test]
    async fn worker_restart_during_placement_reprices_without_stale_reservation() -> Result<()> {
        let scheduler = Arc::new(Scheduler::new());
        let worker = ServerId::from_digest([1; 32]);
        let (authorizer, entered, resume) = PausedAuthorizer::fixture();
        scheduler.handle_heartbeat_server(
            worker,
            ServerNonce::new(),
            1.0,
            &[],
            Box::new(authorizer),
            test_capabilities(),
        )?;
        let allocation = tokio::spawn(test_allocate(Arc::clone(&scheduler), &AcceptAssign, 'a'));
        tokio::time::timeout(Duration::from_secs(5), entered).await??;
        let heartbeat = tokio::task::spawn_blocking({
            let scheduler = Arc::clone(&scheduler);
            move || {
                register_test_server(&scheduler, worker, ServerNonce::new());
                assert_eq!(scheduler.handle_status()?.in_progress, 0);
                Ok::<_, anyhow::Error>(())
            }
        });
        let result = tokio::time::timeout(Duration::from_secs(5), heartbeat).await;
        resume.send(())?;
        result???;
        let AllocJobResult::Success { job_alloc } =
            tokio::time::timeout(Duration::from_secs(5), allocation).await???
        else {
            bail!("allocation did not retry the replacement worker");
        };
        assert_eq!(job_alloc.server_id, worker);
        assert!(
            job_alloc.auth.is_empty(),
            "old incarnation signed the new reservation"
        );
        assert_eq!(scheduler.handle_status()?.in_progress, 1);
        Ok(())
    }

    #[tokio::test]
    async fn worker_restart_during_source_signing_does_not_return_old_capability() -> Result<()> {
        use sccache::build_runtime::{BlobRef, ContentId, wire::BlobRecipient};
        let scheduler = Arc::new(Scheduler::new());
        let worker = ServerId::from_digest([1; 32]);
        let (authorizer, entered, resume) = PausedAuthorizer::fixture();
        scheduler.handle_heartbeat_server(
            worker,
            ServerNonce::new(),
            1.0,
            &[],
            Box::new(authorizer),
            test_capabilities(),
        )?;
        let lookup = tokio::task::spawn_blocking({
            let scheduler = Arc::clone(&scheduler);
            move || {
                scheduler.native_blob_sources(
                    BlobRef {
                        id: ContentId::of(b"result"),
                        size: 6,
                    },
                    None,
                    BlobRecipient::Scheduler,
                    Some(worker),
                    None,
                )
            }
        });
        tokio::time::timeout(Duration::from_secs(5), entered).await??;
        let heartbeat = tokio::task::spawn_blocking({
            let scheduler = Arc::clone(&scheduler);
            move || register_test_server(&scheduler, worker, ServerNonce::new())
        });
        let result = tokio::time::timeout(Duration::from_secs(5), heartbeat).await;
        resume.send(())?;
        result??;
        assert!(
            tokio::time::timeout(Duration::from_secs(5), lookup)
                .await???
                .is_empty()
        );
        assert_eq!(scheduler.handle_status()?.in_progress, 0);
        Ok(())
    }

    #[tokio::test]
    async fn failed_token_generation_never_reserves_capacity() {
        let scheduler = Arc::new(Scheduler::new());
        let server_id: ServerId = ServerId::from_digest([1; 32]);
        scheduler
            .handle_heartbeat_server(
                server_id,
                ServerNonce::new(),
                1.0,
                &[],
                Box::new(RejectToken),
                test_capabilities(),
            )
            .unwrap();
        assert!(
            test_allocate(Arc::clone(&scheduler), &AcceptAssign, 'c')
                .await
                .is_err()
        );
        assert_no_assigned_jobs(&scheduler, &server_id);
    }

    #[tokio::test]
    async fn completion_without_assignment_does_not_discard_job() {
        let scheduler = Arc::new(Scheduler::new());
        let server_id: ServerId = ServerId::from_digest([1; 32]);
        register_test_server(&scheduler, server_id, ServerNonce::new());
        let AllocJobResult::Success { job_alloc, .. } =
            test_allocate(Arc::clone(&scheduler), &AcceptAssign, 'c')
                .await
                .unwrap()
        else {
            panic!("worker should accept job");
        };
        for state in [JobState::Ready, JobState::Started] {
            scheduler
                .handle_update_job_state(job_alloc.job_id, server_id, state)
                .unwrap();
        }
        let reservation = {
            let mut servers = scheduler.servers.lock().unwrap();
            servers
                .get_mut(&server_id)
                .unwrap()
                .jobs_assigned
                .remove(&job_alloc.job_id)
                .unwrap()
        };
        assert!(
            scheduler
                .handle_update_job_state(job_alloc.job_id, server_id, JobState::Complete)
                .is_err()
        );
        assert_eq!(
            scheduler
                .jobs
                .lock()
                .unwrap()
                .get(&job_alloc.job_id)
                .unwrap()
                .state,
            JobState::Started
        );
        {
            let mut servers = scheduler.servers.lock().unwrap();
            servers
                .get_mut(&server_id)
                .unwrap()
                .jobs_assigned
                .insert(job_alloc.job_id, reservation);
        }
        scheduler
            .handle_update_job_state(job_alloc.job_id, server_id, JobState::Complete)
            .unwrap();
        assert_no_assigned_jobs(&scheduler, &server_id);
    }

    #[tokio::test]
    async fn started_jobs_reconcile_against_worker_running_inventory() {
        let scheduler = Arc::new(Scheduler::new());
        let server_id: ServerId = ServerId::from_digest([1; 32]);
        let nonce = ServerNonce::new();
        register_test_server(&scheduler, server_id, nonce.clone());
        let AllocJobResult::Success { job_alloc, .. } =
            test_allocate(Arc::clone(&scheduler), &AcceptAssign, 'd')
                .await
                .unwrap()
        else {
            panic!("expected scheduler job allocation");
        };
        let job_id = job_alloc.job_id;
        for state in [JobState::Ready, JobState::Started] {
            scheduler
                .handle_update_job_state(job_id, server_id, state)
                .unwrap();
        }
        {
            let mut jobs = scheduler.jobs.lock().unwrap();
            jobs.get_mut(&job_id).unwrap().state_since = Instant::now()
                .checked_sub(
                    sccache_timing::timeouts().scheduler_unclaimed_pending()
                        + Duration::from_secs(1),
                )
                .unwrap();
        }
        // Running compilation can exceed every unclaimed-job timeout.
        scheduler
            .handle_heartbeat_server(
                server_id,
                nonce.clone(),
                1.0,
                &[job_id],
                Box::new(TestJobAuthorizer),
                test_capabilities(),
            )
            .unwrap();
        assert!(scheduler.jobs.lock().unwrap().contains_key(&job_id));

        // A single omitted heartbeat snapshot must not terminate a job.
        scheduler
            .handle_heartbeat_server(
                server_id,
                nonce.clone(),
                1.0,
                &[],
                Box::new(TestJobAuthorizer),
                test_capabilities(),
            )
            .unwrap();
        assert!(scheduler.jobs.lock().unwrap().contains_key(&job_id));
        {
            let mut jobs = scheduler.jobs.lock().unwrap();
            jobs.get_mut(&job_id).unwrap().missing_since = Some(
                Instant::now()
                    .checked_sub(
                        sccache_timing::timeouts().cluster_peer_expiry() + Duration::from_secs(1),
                    )
                    .unwrap(),
            );
        }
        scheduler
            .handle_heartbeat_server(
                server_id,
                nonce,
                1.0,
                &[],
                Box::new(TestJobAuthorizer),
                test_capabilities(),
            )
            .unwrap();
        assert_no_assigned_jobs(&scheduler, &server_id);
        // Reconciliation is not a successful completion. A late terminal
        // message must not be disguised as a replayed acknowledgment.
        assert!(
            scheduler
                .handle_update_job_state(job_id, server_id, JobState::Complete)
                .is_err()
        );
    }

    #[tokio::test]
    async fn renewed_job_survives_stale_heartbeat_without_admitting_more_work() -> Result<()> {
        let scheduler = Arc::new(Scheduler::new());
        let owner = ServerId::from_digest([1; 32]);
        let other = ServerId::from_digest([2; 32]);
        let nonce = ServerNonce::new();
        register_test_server(&scheduler, owner, nonce.clone());
        let mut ids = Vec::new();
        for _ in 0..2 {
            let AllocJobResult::Success { job_alloc, .. } =
                test_allocate(Arc::clone(&scheduler), &AcceptAssign, 'l').await?
            else {
                bail!("expected native job");
            };
            let id = job_alloc.job_id;
            scheduler.handle_update_job_state(id, owner, JobState::Ready)?;
            scheduler.handle_update_job_state(id, owner, JobState::Started)?;
            ids.push(id);
        }
        let expired = Instant::now()
            .checked_sub(sccache_timing::timeouts().cluster_peer_expiry() + Duration::from_secs(1))
            .unwrap();
        {
            let mut jobs = scheduler.jobs.lock().unwrap();
            for id in &ids {
                jobs.get_mut(id).unwrap().last_activity = expired;
            }
        }
        scheduler
            .servers
            .lock()
            .unwrap()
            .get_mut(&owner)
            .unwrap()
            .last_seen = expired;
        let before = scheduler.servers.lock().unwrap().clone();
        scheduler.observe_native_lifecycle(owner, ids[0], dist::NativeLifecycleEvent::Renewed);
        assert!(
            scheduler
                .servers
                .lock()
                .unwrap()
                .same_worker(&before, &owner)
        );
        scheduler.observe_native_lifecycle(other, ids[1], dist::NativeLifecycleEvent::Renewed);
        let status = scheduler.handle_status()?;
        assert_eq!(status.in_progress, 1);
        assert_eq!(status.available_jobs, 0);
        {
            let jobs = scheduler.jobs.lock().unwrap();
            assert!(jobs.contains_key(&ids[0]));
            assert!(!jobs.contains_key(&ids[1]));
            drop(jobs);
        }
        // A real heartbeat resumes admission without replacing the worker.
        let heartbeat = scheduler.handle_heartbeat_server(
            owner,
            nonce,
            1.0,
            &[ids[0]],
            Box::new(TestJobAuthorizer),
            test_capabilities(),
        )?;
        assert!(!heartbeat.is_new);
        assert_eq!(heartbeat.assigned_job_ids, vec![ids[0]]);
        assert!(scheduler.handle_status()?.available_jobs > 0);
        // No renewal, no heartbeat, no preserved reservation.
        scheduler
            .jobs
            .lock()
            .unwrap()
            .get_mut(&ids[0])
            .unwrap()
            .last_activity = expired;
        scheduler
            .servers
            .lock()
            .unwrap()
            .get_mut(&owner)
            .unwrap()
            .last_seen = expired;
        assert_eq!(scheduler.handle_status()?.num_servers, 0);
        Ok(())
    }

    #[tokio::test]
    async fn only_the_completing_worker_can_retry_a_known_completion() -> Result<()> {
        let scheduler = Arc::new(Scheduler::new());
        let owner: ServerId = ServerId::from_digest([1; 32]);
        let other: ServerId = ServerId::from_digest([2; 32]);
        register_test_server(&scheduler, owner, ServerNonce::new());
        // Native workers must acknowledge terminal failure even before
        // staging completes; otherwise an input failure leaks an assignment.
        for terminal_before_start in [true, false] {
            let AllocJobResult::Success { job_alloc, .. } =
                test_allocate(Arc::clone(&scheduler), &AcceptAssign, 'f').await?
            else {
                panic!("expected job");
            };
            let id = job_alloc.job_id;
            assert!(
                scheduler
                    .handle_update_job_state(id, other, JobState::Complete)
                    .is_err()
            );
            assert!(
                scheduler
                    .handle_update_job_state(JobId(id.0.wrapping_add(1)), owner, JobState::Complete)
                    .is_err()
            );
            if !terminal_before_start {
                for state in [JobState::Ready, JobState::Started] {
                    scheduler.handle_update_job_state(id, owner, state)?;
                }
            }
            scheduler.handle_update_job_state(id, owner, JobState::Complete)?;
            assert!(matches!(
                scheduler.handle_update_job_state(id, owner, JobState::Complete)?,
                UpdateJobStateResult::Success
            ));
            assert!(
                scheduler
                    .handle_update_job_state(id, other, JobState::Complete)
                    .is_err()
            );
        }
        assert_no_assigned_jobs(&scheduler, &owner);
        Ok(())
    }

    #[test]
    fn completion_acknowledgments_retain_full_replay_window_under_burst() {
        let now = Instant::now();
        let owner = ServerId::from_digest([1; 32]);
        let other = ServerId::from_digest([2; 32]);
        let mut acks = CompletedJobAcks::default();
        for id in 0..32_768 {
            acks.record(JobId(id), owner, now);
        }
        assert!(acks.contains(JobId(0), owner, now));
        assert!(acks.contains(JobId(32_767), owner, now));
        assert!(!acks.contains(JobId(0), other, now));

        let expired =
            now + sccache_timing::timeouts().scheduler_completion_replay() + Duration::from_secs(1);
        assert!(!acks.contains(JobId(0), owner, expired));
        assert!(!acks.contains(JobId(32_767), owner, expired));
    }

    #[tokio::test]
    async fn returned_running_job_resets_missing_heartbeat_grace() {
        let scheduler = Arc::new(Scheduler::new());
        let server_id: ServerId = ServerId::from_digest([1; 32]);
        let nonce = ServerNonce::new();
        register_test_server(&scheduler, server_id, nonce.clone());
        let AllocJobResult::Success { job_alloc, .. } =
            test_allocate(Arc::clone(&scheduler), &AcceptAssign, 'd')
                .await
                .unwrap()
        else {
            panic!("expected scheduler job allocation");
        };
        let job_id = job_alloc.job_id;
        for state in [JobState::Ready, JobState::Started] {
            scheduler
                .handle_update_job_state(job_id, server_id, state)
                .unwrap();
        }
        scheduler
            .handle_heartbeat_server(
                server_id,
                nonce.clone(),
                1.0,
                &[],
                Box::new(TestJobAuthorizer),
                test_capabilities(),
            )
            .unwrap();
        assert!(
            scheduler
                .jobs
                .lock()
                .unwrap()
                .get(&job_id)
                .unwrap()
                .missing_since
                .is_some()
        );
        scheduler
            .handle_heartbeat_server(
                server_id,
                nonce.clone(),
                1.0,
                &[job_id],
                Box::new(TestJobAuthorizer),
                test_capabilities(),
            )
            .unwrap();
        assert!(
            scheduler
                .jobs
                .lock()
                .unwrap()
                .get(&job_id)
                .unwrap()
                .missing_since
                .is_none()
        );
        scheduler
            .handle_heartbeat_server(
                server_id,
                nonce,
                1.0,
                &[],
                Box::new(TestJobAuthorizer),
                test_capabilities(),
            )
            .unwrap();
        assert!(scheduler.jobs.lock().unwrap().contains_key(&job_id));
        scheduler
            .handle_update_job_state(job_id, server_id, JobState::Complete)
            .unwrap();
        assert_no_assigned_jobs(&scheduler, &server_id);
    }

    #[tokio::test]
    async fn state_acknowledgments_are_idempotent() {
        let scheduler = Arc::new(Scheduler::new());
        let server_id: ServerId = ServerId::from_digest([1; 32]);
        register_test_server(&scheduler, server_id, ServerNonce::new());
        let AllocJobResult::Success { job_alloc, .. } =
            test_allocate(Arc::clone(&scheduler), &AcceptAssign, 'd')
                .await
                .unwrap()
        else {
            panic!("expected scheduler job allocation");
        };
        for state in [
            JobState::Ready,
            JobState::Ready,
            JobState::Started,
            JobState::Started,
            JobState::Complete,
            JobState::Complete,
        ] {
            assert!(matches!(
                scheduler
                    .handle_update_job_state(job_alloc.job_id, server_id, state)
                    .unwrap(),
                UpdateJobStateResult::Success
            ));
        }
        assert_no_assigned_jobs(&scheduler, &server_id);
    }

    #[test]
    fn worker_name_side_channel_is_optional_and_epoch_bound() {
        let scheduler = Scheduler::new();
        let server_id: ServerId = ServerId::from_digest([1; 32]);
        let nonce = ServerNonce::new();
        scheduler
            .handle_heartbeat_server(
                server_id,
                nonce.clone(),
                8.0,
                &[],
                Box::new(TestJobAuthorizer),
                test_capabilities(),
            )
            .unwrap();
        assert_eq!(scheduler.handle_get_worker_name(server_id).unwrap(), None);

        scheduler
            .handle_update_worker_name(server_id, nonce.clone(), "worker-a".to_owned())
            .unwrap();
        assert_eq!(
            scheduler
                .handle_get_worker_name(server_id)
                .unwrap()
                .as_deref(),
            Some("worker-a")
        );
        scheduler
            .handle_update_worker_name(server_id, nonce, "worker-a".to_owned())
            .unwrap();

        let replacement_nonce = ServerNonce::new();
        let heartbeat = scheduler
            .handle_heartbeat_server(
                server_id,
                replacement_nonce,
                8.0,
                &[],
                Box::new(TestJobAuthorizer),
                test_capabilities(),
            )
            .unwrap();
        assert!(heartbeat.is_new);
        assert_eq!(scheduler.handle_get_worker_name(server_id).unwrap(), None);
    }

    #[test]
    fn duplicate_active_worker_names_are_rejected() {
        let scheduler = Scheduler::new();
        let first: ServerId = ServerId::from_digest([1; 32]);
        let second: ServerId = ServerId::from_digest([2; 32]);
        let first_nonce = ServerNonce::new();
        let second_nonce = ServerNonce::new();
        for (server_id, nonce) in [(first, first_nonce.clone()), (second, second_nonce.clone())] {
            scheduler
                .handle_heartbeat_server(
                    server_id,
                    nonce,
                    8.0,
                    &[],
                    Box::new(TestJobAuthorizer),
                    test_capabilities(),
                )
                .unwrap();
        }
        scheduler
            .handle_update_worker_name(first, first_nonce, "worker-a".to_owned())
            .unwrap();
        let error = scheduler
            .handle_update_worker_name(second, second_nonce, "worker-a".to_owned())
            .unwrap_err();
        assert!(error.to_string().contains("already registered"));
    }

    #[test]
    fn worker_name_is_stable_within_server_epoch() {
        let scheduler = Scheduler::new();
        let server_id: ServerId = ServerId::from_digest([1; 32]);
        let nonce = ServerNonce::new();
        scheduler
            .handle_heartbeat_server(
                server_id,
                nonce.clone(),
                8.0,
                &[],
                Box::new(TestJobAuthorizer),
                test_capabilities(),
            )
            .unwrap();
        scheduler
            .handle_update_worker_name(server_id, nonce.clone(), "worker-a".to_owned())
            .unwrap();
        let error = scheduler
            .handle_update_worker_name(server_id, nonce, "worker-b".to_owned())
            .unwrap_err();
        assert!(error.to_string().contains("changed name"));
    }

    #[tokio::test]
    async fn cleaned_assignment_releases_capacity_and_allows_fresh_allocation() -> Result<()> {
        let scheduler = Arc::new(Scheduler::new());
        let server_id: ServerId = ServerId::from_digest([1; 32]);
        let server_nonce = ServerNonce::new();

        register_test_server(&scheduler, server_id, server_nonce.clone());

        let requester = ReapDuringAssign {
            scheduler: &scheduler,
            server_id,
            server_nonce,
        };
        let result = test_allocate(Arc::clone(&scheduler), &requester, 'c').await;
        assert!(matches!(
            result,
            Err(error) if error.is::<sccache::build_runtime::NativeServiceBusy>()
        ));
        assert_no_assigned_jobs(&scheduler, &server_id);
        let allocation = test_allocate(Arc::clone(&scheduler), &AcceptAssign, 'c').await?;
        assert!(matches!(allocation, AllocJobResult::Success { .. }));
        assert_eq!(scheduler.handle_status()?.in_progress, 1);
        Ok(())
    }
}
