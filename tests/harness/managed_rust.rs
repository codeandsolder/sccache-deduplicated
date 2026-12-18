//! Qualify actual release selection and offline acquisition independently of
//! the compiler execution fixtures. The mock distribution is deliberately tiny:
//! generating a lockfile needs the selected compiler descriptor, not codegen.
use super::{
    Fleet, LocalService, OriginalUpstream, executable, package_limits, rust_installer_fixture,
};
use anyhow::{Result, ensure};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap, fs, io::Write as _, os::unix::process::CommandExt, path::Path,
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
fn isolated_root_fixture() -> Result<()> {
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
        .args(["-n", "unshare", "--mount", "--propagation", "private", "sh", "-ec"])
        .arg("mount -t tmpfs -o mode=0755 tmpfs /run; mkdir /run/sccache-shared; umask 0027; mkdir /run/sccache-shared/toolchains; touch /run/sccache-shared/managed-rust-test; export NEXTEST_BIN_EXE_sccache=\"$1\"; exec \"$2\" --exact managed_rust::native_managed_release_acquisition_and_offline_reuse --ignored --nocapture")
        .arg("fixture")
        .arg(subject)
        .arg(test)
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
        return isolated_root_fixture();
    }
    let temporary = tempfile::Builder::new()
        .prefix("native-managed-release-")
        .tempdir_in("/tmp")?;
    let root = temporary.path();
    let upstream = OriginalUpstream::start(distribution()?)?;
    let repositories = BTreeMap::from([(
        "rust".into(),
        super::server::PackageUpstream {
            origin: upstream.origin.clone(),
            timeout_secs: 30,
        },
    )]);
    let fleet = Fleet::start(root, repositories.clone())?;
    let mut service = LocalService::start_with_origin(
        root,
        &fleet,
        None,
        super::CompilerAliases::default(),
        None,
        super::ConnectionLimits::default(),
        |origin| {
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
    let cold = generate_lockfile(&service, &workspace, true)?;
    assert!(!cold.status.success());
    assert!(
        String::from_utf8_lossy(&cold.stderr)
            .contains("Rust release manifest not cached for offline use")
    );
    assert_eq!(upstream.count(), 0);
    let online = generate_lockfile(&service, &workspace, false)?;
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
