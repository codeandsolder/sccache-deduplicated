//! Qualify actual release selection and offline acquisition independently of
//! the compiler execution fixtures. The mock distribution is deliberately tiny:
//! generating a lockfile needs the selected compiler descriptor, not codegen.
use super::{
    Fleet, LocalService, OriginalUpstream, executable, package_limits, rust_installer_fixture,
};
use anyhow::{Context, Result, ensure};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    fs,
    io::Write as _,
    os::unix::{fs::PermissionsExt as _, process::CommandExt},
    path::Path,
    process::Command,
};

const PRIVATE_MARKER: &str = "/run/sccache-shared/managed-rust-test";
const CHANNEL: &str = "nightly-2026-12-10";

fn distribution() -> Result<BTreeMap<String, Vec<u8>>> {
    use std::fmt::Write as _;
    let host = format!("{}-unknown-linux-gnu", std::env::consts::ARCH);
    let mut manifest = String::from("manifest-version = \"2\"\ndate = \"2026-12-10\"\n");
    let mut files = BTreeMap::new();
    for (name, path, bytes) in [
        ("rustc", "bin/rustc", b"fixture: never executed".as_slice()),
        (
            "rust-std",
            "lib/rustlib/fixture/lib/libstd.rlib",
            b"fixture std".as_slice(),
        ),
    ] {
        let tar = rust_installer_fixture(&format!("{name}-{host}"), path, bytes)?;
        let mut gzip = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
        gzip.write_all(&tar)?;
        let archive = gzip.finish()?;
        let hash = sccache::build_runtime::PackageIdentity {
            sha256: Sha256::digest(&archive).into(),
            compression: sccache::build_runtime::PackageCompression::Gzip,
        }
        .checksum_hex();
        let path = format!("/dist/2026-12-10/{name}-{host}.tar.gz");
        writeln!(
            manifest,
            "[pkg.{name}]\nversion = \"1.102.0-nightly (fixture 2026-12-10)\"\n[pkg.{name}.target.\"{host}\"]\navailable = true\nurl = \"https://static.rust-lang.org{path}\"\nhash = \"{hash}\""
        )?;
        files.insert(path, archive);
    }
    files.insert(
        "/dist/2026-12-10/channel-rust-nightly.toml".into(),
        manifest.into_bytes(),
    );
    Ok(files)
}

/// The production installation mount is root-owned. Run only this small
/// fixture inside a private mount namespace so the host's /run and other
/// test processes are never modified. The test binary and application are
/// reused directly unless they live on a private FUSE mount.
fn isolated_root_fixture(case: &str) -> Result<()> {
    let directory = tempfile::Builder::new()
        .prefix("managed-rust-test-")
        .tempdir_in("/tmp")?;
    let expose = |source: &Path, name: &str| -> Result<_> {
        let destination = directory.path().join(name);
        if rustix::fs::statfs(source)?.f_type == libc::FUSE_SUPER_MAGIC {
            fs::copy(source, &destination)?;
        } else {
            std::os::unix::fs::symlink(source, &destination)?;
        }
        Ok(destination)
    };
    let test = expose(&std::env::current_exe()?, "test")?;
    let subject = expose(executable::sccache(), "sccache")?;
    let status = Command::new("sudo")
        .args([
            "-n",
            "unshare",
            "--mount",
            "--propagation",
            "private",
            "sh",
            "-ec",
        ])
        .arg(include_str!("private-managed-release.sh"))
        .arg("fixture")
        .arg(subject)
        .arg(test)
        .arg(case)
        .status()?;
    ensure!(
        status.success(),
        "isolated managed release fixture failed: {status}"
    );
    Ok(())
}

fn verify_unprivileged_mount_access() -> Result<()> {
    // Real clients are not the root daemon. An existing 0750 mount parent
    // must allow lookup by exact generation, without disclosing the listing.
    let allowed = |access| {
        Command::new("/usr/bin/test")
            .args([access, "/run/sccache-shared/toolchains"])
            .gid(65534)
            .uid(65534)
            .status()
    };
    assert!(allowed("-x")?.success());
    assert!(!allowed("-r")?.success());
    assert!(!allowed("-w")?.success());
    Ok(())
}

#[cfg(all(
    target_env = "gnu",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
fn verify_shared_planner(
    service: &LocalService,
    workspace: &Path,
    uid: u32,
    gid: u32,
) -> Result<()> {
    assert_ne!(uid, 0);
    let output = service
        .command(std::env::current_exe()?)
        .current_dir(workspace)
        .uid(uid)
        .gid(gid)
        .env("SCCACHE_CI_NONROOT_PLANNER", "1")
        .args([
            "--ignored",
            "--exact",
            "managed_rust::shared_planner_nonroot_child",
            "--nocapture",
        ])
        .output()
        .context("start unprivileged shared planner subprocess")?;
    ensure!(
        output.status.success(),
        "real non-root leased planner: {} {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    ensure!(
        String::from_utf8_lossy(&output.stdout).contains("leased-planner-ready"),
        "non-root planner witness did not execute"
    );
    Ok(())
}

#[cfg(not(all(
    target_env = "gnu",
    any(target_arch = "x86_64", target_arch = "aarch64")
)))]
fn verify_shared_planner(_: &LocalService, _: &Path, _: u32, _: u32) -> Result<()> {
    Ok(())
}

#[cfg(all(
    target_env = "gnu",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
#[test]
#[ignore = "subprocess of the privileged isolated managed release fixture"]
fn shared_planner_nonroot_child() -> Result<()> {
    if std::env::var_os("SCCACHE_CI_NONROOT_PLANNER").is_none() {
        return Ok(());
    }
    assert!(!rustix::process::geteuid().is_root());
    sccache::qualify_leased_planner(CHANNEL.into())?;
    println!("leased-planner-ready");
    Ok(())
}

fn generate_lockfile(
    service: &LocalService,
    workspace: &Path,
    offline: bool,
) -> Result<std::process::Output> {
    let mut command = service.command(executable::sccache());
    command.current_dir(workspace).args([
        "--native-rust",
        "--",
        "generate-lockfile",
        "--toolchain",
        CHANNEL,
    ]);
    if offline {
        command.arg("--offline");
    }
    Ok(command.output()?)
}

#[test]
#[ignore = "requires Linux FUSE, sudo and an isolated mount namespace"]
fn native_managed_release_acquisition_and_offline_reuse() -> Result<()> {
    if !rustix::process::geteuid().is_root() || !Path::new(PRIVATE_MARKER).is_file() {
        return isolated_root_fixture(
            "managed_rust::native_managed_release_acquisition_and_offline_reuse",
        );
    }
    let temporary = tempfile::Builder::new()
        .prefix("native-managed-release-")
        .tempdir_in("/run")?;
    let root = temporary.path();
    fs::set_permissions(root, fs::Permissions::from_mode(0o755))?;
    let uid: u32 = std::env::var("SUDO_UID")?.parse()?;
    let gid: u32 = std::env::var("SUDO_GID")?.parse()?;
    let upstream = OriginalUpstream::start(distribution()?)?;
    let repositories = BTreeMap::from([(
        "rust".into(),
        super::server::PackageUpstream {
            origin: upstream.origin.clone(),
            timeout_secs: 30,
        },
    )]);
    let fleet = Fleet::start(root, repositories)?;
    let mut service = LocalService::start_with_origin(
        root,
        &fleet,
        None,
        super::CompilerAliases::default(),
        None,
        super::ConnectionLimits::default(),
        |node| {
            node.submission.config.shared_daemon = Some(sccache::config::SharedDaemonConfig {
                socket_gid: gid,
                allowed_uids: [0, uid].into_iter().collect(),
                max_executors: None,
                max_preparations: None,
            });
            let origin = &mut node.worker.native_worker;
            origin.package_import = Some(package_limits(true));
            // The submission node has no Rust upstream. Only the enrolled
            // remote worker can access official distribution metadata.
            assert!(origin.package_upstreams.is_empty());
        },
    )?;
    let workspace = root.join("workspace");
    fs::create_dir_all(workspace.join("src"))?;
    fs::write(
        workspace.join("Cargo.toml"),
        "[package]\nname='release-witness'\nversion='0.1.0'\nedition='2024'\n",
    )?;
    fs::write(workspace.join("src/lib.rs"), "pub fn witness() {}\n")?;
    let cold = generate_lockfile(&service, &workspace, true)
        .context("invoke cold shared lockfile fixture")?;
    assert!(!cold.status.success());
    assert!(
        String::from_utf8_lossy(&cold.stderr)
            .contains("Rust release manifest not cached for offline use")
    );
    assert_eq!(upstream.count(), 0);
    let online = generate_lockfile(&service, &workspace, false)
        .context("invoke managed release acquisition")?;
    ensure!(
        online.status.success(),
        "managed release acquisition: {}",
        String::from_utf8_lossy(&online.stderr)
    );
    assert_eq!(
        upstream.count(),
        3,
        "one release manifest and two component archives"
    );
    verify_unprivileged_mount_access()?;
    verify_shared_planner(&service, &workspace, uid, gid)?;
    let lock = workspace.join("Cargo.lock");
    let expected = fs::read(&lock)?;
    fs::remove_file(&lock)?;
    // The upstream is no longer available and the original client lease
    // was closed when generate-lockfile exited. Reuse must come from CAS.
    drop(upstream);
    let offline = generate_lockfile(&service, &workspace, true)?;
    ensure!(
        offline.status.success(),
        "offline managed release: {}",
        String::from_utf8_lossy(&offline.stderr)
    );
    assert_eq!(fs::read(lock)?, expected);
    assert_eq!(service.stats()?.compile_requests, 0);
    service.stop()?;
    fleet.finish()?;
    Ok(())
}
#[test]
#[ignore = "one-time official pinned Rust release + private hosted Linux FUSE/root namespace"]
fn pinned_cargo_inspection_saturation_benchmark() -> Result<()> {
    const CASE: &str = "managed_rust::pinned_cargo_inspection_saturation_benchmark";
    if !rustix::process::geteuid().is_root() || !Path::new(PRIVATE_MARKER).is_file() {
        return isolated_root_fixture(CASE);
    }
    let temp = tempfile::Builder::new()
        .prefix("native-inspection-")
        .tempdir_in("/run")?;
    let root = temp.path();
    fs::set_permissions(root, fs::Permissions::from_mode(0o755))?;
    let uid: u32 = std::env::var("SUDO_UID")?.parse()?;
    let gid: u32 = std::env::var("SUDO_GID")?.parse()?;
    ensure!(uid != 0, "the inspector must be an unprivileged peer");
    let fleet = Fleet::start(
        root,
        BTreeMap::from([(
            "rust".into(),
            super::server::PackageUpstream {
                origin: "https://static.rust-lang.org/".parse()?,
                timeout_secs: 90,
            },
        )]),
    )?;
    let mut service = LocalService::start_with_origin(
        root,
        &fleet,
        None,
        super::CompilerAliases::default(),
        None,
        super::ConnectionLimits::default(),
        |node| {
            node.submission.config.shared_daemon = Some(sccache::config::SharedDaemonConfig {
                socket_gid: gid,
                allowed_uids: [0, uid].into_iter().collect(),
                max_executors: Some(std::num::NonZeroUsize::MIN),
                max_preparations: Some(std::num::NonZeroUsize::MIN),
            });
            node.worker.native_worker.package_import = Some(package_limits(true));
        },
    )?;
    let project = root.join("project");
    fs::create_dir(&project)?;
    std::os::unix::fs::chown(&project, Some(uid), Some(gid))?;
    for (name, body) in [
        (
            "observer",
            include_bytes!("cargo-facts-observer.sh").as_slice(),
        ),
        ("check", include_bytes!("check-cargo-facts.sh").as_slice()),
    ] {
        let path = project.join(name);
        fs::write(&path, body)?;
        fs::set_permissions(&path, fs::Permissions::from_mode(0o755))?;
    }
    let output = service
        .command("/bin/bash")
        .current_dir(root)
        .env("HOME", &project)
        .args(["-c", include_str!("observe-cargo-facts.sh"), "observe"])
        .arg(&project)
        .arg(uid.to_string())
        .arg(gid.to_string())
        .arg(executable::sccache())
        .output()?;
    ensure!(
        output.status.success(),
        "saturated Cargo facts: {}\n{}\n{}\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
        fs::read_to_string(root.join("node.log"))
            .unwrap_or_default()
            .lines()
            .rev()
            .take(8)
            .collect::<Vec<_>>()
            .join("\n"),
        fs::read_to_string(root.join("server.log"))
            .unwrap_or_default()
            .lines()
            .filter(|line| line.contains("rejected:") || line.contains("failed:"))
            .rev()
            .take(4)
            .collect::<Vec<_>>()
            .join("\n")
    );
    eprintln!("{}", String::from_utf8_lossy(&output.stdout));
    service.stop()?;
    fleet.finish()?;
    Ok(())
}
