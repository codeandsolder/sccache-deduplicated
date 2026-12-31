//! Nextest orchestrates discovery and execution; it never chooses a compiler
//! or a stock Cargo build. A target-owned inventory keeps only run-time data.
use super::{LockedOutputRoot, Mode, RustBuildArgs, managed_toolchain};
use crate::rust_toolchain::ReleaseRequest;
use anyhow::{Context, Result, bail, ensure};
use clap::Parser as _;
use sha2::{Digest as _, Sha256};
use std::{
    env,
    ffi::{OsStr, OsString},
    fs,
    io::{self, BufRead as _, Write as _},
    os::unix::{
        fs::{DirBuilderExt as _, MetadataExt as _, PermissionsExt as _},
        process::ExitStatusExt as _,
    },
    path::{Path, PathBuf},
    process::Command,
};

const STORE: &str = "sccache-nextest";
const OWNER: &[u8] = b"sccache managed Nextest inventory v1\n";
const CHILD: &str = "SCCACHE_NEXTEST_INVENTORY";
const DRIVER: &str = "SCCACHE_NEXTEST_FRONTEND";
const INSTALLATION: &str = "SCCACHE_NEXTEST_INSTALLATION";

#[derive(serde::Deserialize)]
#[serde(rename_all = "kebab-case")]
struct InventoryRoot {
    rust_build_meta: InventoryBuild,
}

#[derive(serde::Deserialize)]
#[serde(rename_all = "kebab-case")]
struct InventoryBuild {
    target_directory: PathBuf,
}

// Exact unmodified cargo-nextest ELFs from the published ci-tools providers.
// 86399778 pins upstream 0.9.154 (archive 4168dffa…); 4bb53712 and
// 47dc2e36 pin upstream 0.9.155 (archive 57a03a92…).
const PROVIDER_ELFS: &[(u64, &str)] = &[
    (
        37_198_624,
        "d1c67f6626b63822641e12cfd97a9b201ee2ae977c07c578f22ba3fb3585adbd",
    ),
    (
        37_417_192,
        "c1b4fecaec9228283b03a6cfe5f5bb181fef93656519e965c363ebdcb61cc56b",
    ),
];

fn stage_runner(input: &Path, dir: &Path, allowed: &[(u64, &str)]) -> Result<PathBuf> {
    let source = sccache_bounded_io::open_regular(input)?;
    let expected_size = source.metadata()?.len();
    ensure!(
        allowed.iter().any(|(size, _)| *size == expected_size),
        "unexpected provider cargo-nextest length"
    );
    let mut source = io::BufReader::with_capacity(64 * 1024, source);
    let path = dir.join("cargo-nextest");
    let mut output = fs::File::create_new(&path)?;
    // Read each source byte once. Even a changing link/file cannot select a
    // different executable after verification; Nextest reexecs this private
    // copy for its own subprocesses. No global mutable digest memo.
    let mut sha = Sha256::new();
    let mut total = 0u64;
    loop {
        let bytes = source.fill_buf()?;
        if bytes.is_empty() {
            break;
        }
        let count = bytes.len();
        total += u64::try_from(count)?;
        ensure!(total <= expected_size, "provider cargo-nextest grew");
        sha.update(bytes);
        output.write_all(bytes)?;
        source.consume(count);
    }
    let digest = crate::build_runtime::sha256_hex(&sha.finalize().into());
    ensure!(
        total == expected_size
            && allowed
                .iter()
                .any(|(size, hash)| *size == total && *hash == digest),
        "provider cargo-nextest does not match the pinned official ELF"
    );
    output.set_permissions(fs::Permissions::from_mode(0o500))?;
    Ok(path)
}

fn runner(dir: &Path) -> Result<Command> {
    let path = which::which("cargo-nextest")
        .context("managed Nextest requires the provider's pinned cargo-nextest on PATH")?;
    Ok(Command::new(stage_runner(&path, dir, PROVIDER_ELFS)?))
}

fn status(command: &mut Command) -> Result<i32> {
    let status = command
        .status()
        .context("run the installed cargo-nextest")?;
    Ok(status
        .code()
        .unwrap_or_else(|| 128 + status.signal().unwrap_or(1)))
}

fn choice<'a>(args: &'a [OsString], name: &str) -> Option<&'a OsStr> {
    args.iter()
        .enumerate()
        .take_while(|(_, a)| a.as_os_str() != "--")
        .find_map(|(i, a)| {
            if a == name {
                return args.get(i + 1).map(OsString::as_os_str);
            }
            a.to_str()?
                .strip_prefix(name)?
                .strip_prefix('=')
                .map(OsStr::new)
        })
}

pub(super) fn validate_build(args: &RustBuildArgs) -> Result<()> {
    ensure!(
        args.mode == Mode::Test && args.no_run && args.destination_artifacts.is_none(),
        "the managed JSON inventory requires test --no-run"
    );
    let owned = env::var_os(CHILD)
        .context("json-render-diagnostics is currently supported through cargo nextest")?;
    ensure!(
        env::var_os("CARGO_TARGET_DIR").as_ref() == Some(&owned)
            && args.target_dir.is_none()
            && fs::read(Path::new(&owned).join("owner"))? == OWNER,
        "missing the owned Nextest build destination"
    );
    Ok(())
}

fn write_shim(root: &Path, name: &str, body: &str) -> Result<PathBuf> {
    let path = root.join(name);
    fs::write(
        &path,
        format!("#!/bin/sh\nexec \"$SCCACHE_NEXTEST_FRONTEND\" {body} \"$@\"\n"),
    )?;
    fs::set_permissions(&path, fs::Permissions::from_mode(0o700))?;
    Ok(path)
}

#[derive(serde::Serialize, serde::Deserialize)]
struct RunnerToolchain {
    request: ReleaseRequest,
    root: PathBuf,
}

fn request(args: &[OsString], channel: Option<&str>) -> Result<ReleaseRequest> {
    let mut build = RustBuildArgs::try_parse_from(["sccache", "metadata"])?;
    build.toolchain = channel.map(str::to_owned);
    build.manifest_path = choice(args, "--manifest-path").map(PathBuf::from);
    build.target = choice(args, "--target").map(OsStr::to_owned);
    let cwd = env::current_dir()?;
    let environment = super::frontend_environment(env::vars_os().collect());
    let import = super::import_root(&build, &cwd, &environment);
    let settings = sccache_rust_build::Settings::load(&cwd, import.as_deref())?;
    let mut request = managed_toolchain::request(&build, &cwd, &settings)?;
    request.components.insert("cargo".into());
    Ok(request)
}

struct Store {
    path: PathBuf,
    _lock: fs::File,
    // Root first, private store second. Keep both until list/run is finished,
    // so clean cannot remove an active inventory from a marked target.
    _target: LockedOutputRoot,
}

impl Store {
    fn open(target: &Path) -> Result<Self> {
        fs::create_dir_all(target)?;
        let target = LockedOutputRoot::open(target.canonicalize()?)?;
        // Fresh isolated roots should support subsequent persistent Cargo
        // commands (e.g. doc). Nonempty caller-owned roots remain unmarked.
        target.mark_if_empty()?;
        let root = target.path.join(STORE);
        match fs::DirBuilder::new().mode(0o700).create(&root) {
            Ok(()) => fs::write(root.join("owner"), OWNER)?,
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
            Err(error) => return Err(error.into()),
        }
        let stat = fs::symlink_metadata(&root)?;
        ensure!(
            stat.is_dir()
                && stat.mode().trailing_zeros() >= 6
                && stat.uid() == rustix::process::geteuid().as_raw()
                && fs::read(root.join("owner"))? == OWNER,
            "refusing to claim an unowned Nextest output directory"
        );
        let lock = fs::File::open(&root)?;
        lock.lock()?;
        Ok(Self {
            path: root,
            _lock: lock,
            _target: target,
        })
    }

    fn current(&self) -> Result<Option<PathBuf>> {
        let name = match fs::read_to_string(self.path.join("current")) {
            Ok(name) => name,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(e.into()),
        };
        ensure!(
            name.starts_with("suite-")
                && name.bytes().all(|c| c == b'-' || c.is_ascii_alphanumeric()),
            "invalid Nextest inventory registration"
        );
        let path = self.path.join(name);
        ensure!(
            fs::symlink_metadata(&path)?.is_dir() && fs::read(path.join("owner"))? == OWNER,
            "invalid Nextest inventory owner"
        );
        Ok(Some(path))
    }

    fn reap_abandoned(&self, current: Option<&Path>) -> Result<()> {
        for entry in fs::read_dir(&self.path)? {
            let entry = entry?;
            let path = entry.path();
            if Some(path.as_path()) != current
                && entry.file_type()?.is_dir()
                && entry
                    .file_name()
                    .to_str()
                    .is_some_and(|s| s.starts_with("suite-"))
                && fs::read(path.join("owner")).is_ok_and(|bytes| bytes == OWNER)
            {
                fs::remove_dir_all(path)?;
            }
        }
        Ok(())
    }

    fn activate(&self, next: tempfile::TempDir) -> Result<()> {
        let mut marker = tempfile::NamedTempFile::new_in(&self.path)?;
        marker.write_all(
            next.path()
                .file_name()
                .context("missing inventory name")?
                .as_encoded_bytes(),
        )?;
        marker.persist(self.path.join("current"))?;
        let current = next.keep();
        self.reap_abandoned(Some(&current))
    }
}

pub(super) fn requested(args: &[OsString]) -> bool {
    let channel = usize::from(
        args.first()
            .and_then(|v| v.to_str())
            .is_some_and(|s| s.starts_with('+')),
    );
    args.get(channel).is_some_and(|arg| arg == "nextest")
}

fn list(
    nextest: &mut Command,
    args: &[OsString],
    store: &Store,
    channel: Option<&str>,
    offline: bool,
) -> Result<i32> {
    ensure!(
        choice(args, "--list-type") == Some(OsStr::new("binaries-only"))
            && choice(args, "--message-format") == Some(OsStr::new("json"))
            && choice(args, "--binaries-metadata").is_none(),
        "managed discovery expects --list-type binaries-only --message-format json"
    );
    let generation = tempfile::Builder::new()
        .prefix("suite-")
        .tempdir_in(&store.path)?;
    let dir = generation.path();
    fs::write(dir.join("owner"), OWNER)?;
    fs::write(dir.join(super::OUTPUT_MARKER), super::OUTPUT_TAG)?;
    let request = request(args, channel)?;
    let held = managed_toolchain::acquire(request.clone(), offline)?;
    let selection = RunnerToolchain {
        request,
        root: held.root().to_path_buf(),
    };
    fs::write(dir.join("toolchain.json"), serde_json::to_vec(&selection)?)?;
    nextest
        .env(INSTALLATION, held.root())
        .env(CHILD, dir)
        .env("CARGO_TARGET_DIR", dir)
        .env("CARGO_BUILD_BUILD_DIR", dir);
    let result = status(nextest)?;
    if result == 0 {
        store.activate(generation)?;
    }
    Ok(result)
}

pub(super) fn run(input: &[OsString]) -> Result<i32> {
    ensure!(
        Path::new(crate::runtime_requirements::profile::SESSION).is_file(),
        "Nextest requires a managed runtime"
    );
    let channel = input
        .first()
        .and_then(|v| v.to_str())
        .and_then(|s| s.strip_prefix('+'));
    let args = if channel.is_some() {
        &input[1..]
    } else {
        input
    };
    ensure!(
        args.first().is_some_and(|v| v == "nextest"),
        "missing nextest subcommand"
    );
    let command = args
        .get(1)
        .and_then(|v| v.to_str())
        .context("missing nextest list or run")?;
    ensure!(
        choice(args, "--target-dir").is_none(),
        "select the managed Nextest destination with CARGO_TARGET_DIR"
    );
    let target =
        env::var_os("CARGO_TARGET_DIR").context("Nextest requires an isolated CARGO_TARGET_DIR")?;
    let store = Store::open(Path::new(&target))?;
    let previous = store.current()?;
    store.reap_abandoned(previous.as_deref())?;
    let config = crate::config::Config::load()?;
    crate::config::configure_timeouts(config.timeouts.as_ref())?;
    let offline = args
        .iter()
        .take_while(|a| a.as_os_str() != "--")
        .any(|a| a == "--offline" || a == "--frozen");
    let tools = tempfile::tempdir()?;
    let mut nextest = runner(tools.path())?;
    nextest
        .args(args)
        .env(DRIVER, env::current_exe()?)
        .env(
            "CARGO",
            write_shim(
                tools.path(),
                "cargo",
                r#"--native-rust -- --managed-installation "$SCCACHE_NEXTEST_INSTALLATION""#,
            )?,
        )
        .env(
            "RUSTC",
            write_shim(
                tools.path(),
                "rustc",
                r#""$SCCACHE_NEXTEST_INSTALLATION/bin/rustc""#,
            )?,
        );
    match command {
        "list" => list(&mut nextest, args, &store, channel, offline),
        "run" => {
            let meta = choice(args, "--binaries-metadata")
                .context("managed run requires --binaries-metadata")?;
            let current = previous.context("no retained Nextest build for this target")?;
            let bytes = sccache_bounded_io::read_file(
                sccache_bounded_io::open_regular(Path::new(meta))?,
                64 * 1024 * 1024,
            )?;
            let root: InventoryRoot = serde_json::from_slice(&bytes)?;
            ensure!(
                root.rust_build_meta.target_directory == current,
                "inventory does not match the retained build; use separate target directories for independent inventories"
            );
            let bytes = sccache_bounded_io::read_file(
                sccache_bounded_io::open_regular(&current.join("toolchain.json"))?,
                64 * 1024,
            )?;
            let selection: RunnerToolchain = serde_json::from_slice(&bytes)?;
            selection.request.manifest_path()?;
            let held = managed_toolchain::acquire(selection.request, offline)?;
            ensure!(
                held.root() == selection.root,
                "toolchain changed since list; re-create the inventory"
            );
            nextest
                .env(INSTALLATION, held.root())
                .env_remove(CHILD)
                .env("CARGO_TARGET_DIR", &current)
                .env("CARGO_BUILD_BUILD_DIR", &current);
            status(&mut nextest)
        }
        _ => bail!("managed Nextest supports binaries-only list and prebuilt run"),
    }
}

#[cfg(test)]
mod tests {
    use super::super::{OUTPUT_MARKER, OUTPUT_TAG, OutputDirectory, Workspace};
    use super::*;

    fn fixture_workspace(root: &Path) -> Result<Workspace> {
        fs::create_dir(root.join("src"))?;
        fs::write(
            root.join("Cargo.toml"),
            "[package]\nname='fixture'\nversion='0.1.0'\n",
        )?;
        fs::write(root.join("src/lib.rs"), "")?;
        Workspace::discover(&root.join("Cargo.toml"))
    }

    #[test]
    fn fresh_inventory_parent_supports_persistent_output_and_serializes_clean() -> Result<()> {
        let workspace_dir = tempfile::tempdir()?;
        let workspace = fixture_workspace(workspace_dir.path())?;
        let target = tempfile::tempdir()?;
        let store = Store::open(target.path())?;
        assert_eq!(fs::read(target.path().join(OUTPUT_MARKER))?, OUTPUT_TAG);

        // A persistent build or clean must take this same parent inode lock.
        // An independent target remains available during the inventory.
        let waiter = fs::File::open(target.path())?;
        assert!(matches!(
            waiter.try_lock(),
            Err(fs::TryLockError::WouldBlock)
        ));
        let independent = tempfile::tempdir()?;
        let independent_output = OutputDirectory::open(independent.path(), &workspace, true)?
            .context("independent output root missing")?;
        drop(independent_output);

        let generation = tempfile::Builder::new()
            .prefix("suite-")
            .tempdir_in(&store.path)?;
        fs::write(generation.path().join("owner"), OWNER)?;
        let inventory = generation.path().to_owned();
        store.activate(generation)?;
        drop(store);
        // A following cargo doc claims the already marked target.
        waiter.try_lock()?;
        waiter.unlock()?;
        let output = OutputDirectory::open(target.path(), &workspace, true)?
            .context("persistent output root missing")?;
        assert!(inventory.is_dir());
        drop(output);
        let reopened = Store::open(target.path())?;
        assert_eq!(reopened.current()?.as_ref(), Some(&inventory));
        Ok(())
    }

    #[test]
    fn legacy_inventory_parent_is_not_retroactively_claimed() -> Result<()> {
        let workspace_dir = tempfile::tempdir()?;
        let workspace = fixture_workspace(workspace_dir.path())?;
        let target = tempfile::tempdir()?;
        let legacy = target.path().join(STORE);
        fs::DirBuilder::new().mode(0o700).create(&legacy)?;
        fs::write(legacy.join("owner"), OWNER)?;
        let foreign = legacy.join("suite-user-created");
        fs::create_dir(&foreign)?;

        let store = Store::open(target.path())?;
        drop(store);
        assert!(!target.path().join(OUTPUT_MARKER).exists());
        assert!(OutputDirectory::open(target.path(), &workspace, true).is_err());
        assert_eq!(fs::read(legacy.join("owner"))?, OWNER);
        assert!(foreign.is_dir());
        Ok(())
    }

    #[test]
    fn runner_is_pinned_before_execution_and_independent_of_provider_path() -> Result<()> {
        let root = tempfile::tempdir()?;
        let source = root.path().join("provider");
        fs::write(&source, b"abc")?;
        let wrong = tempfile::tempdir_in(&root)?;
        let good = tempfile::tempdir_in(&root)?;
        let digest = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
        let other_digest = "3608bca1e44ea6c4d268eb6db02260269892c0b42b86bbf1e77a6fa16c3c9282";
        // An unknown digest is rejected even when its length is recognized;
        // the right digest for a different length is not sufficient either.
        assert!(stage_runner(&source, wrong.path(), &[(3, other_digest), (4, digest)]).is_err());
        assert_eq!(
            fs::metadata(wrong.path().join("cargo-nextest"))?.mode() & 0o111,
            0
        );
        // Distinct accepted identities of equal length must both work.
        let path = stage_runner(&source, good.path(), &[(3, other_digest), (3, digest)])?;
        fs::write(&source, b"xyz")?;
        assert_eq!(fs::read(path)?, b"abc");
        let second = tempfile::tempdir_in(&root)?;
        let second_path = stage_runner(&source, second.path(), &[(3, digest), (3, other_digest)])?;
        assert_eq!(fs::read(second_path)?, b"xyz");
        Ok(())
    }

    #[cfg(target_arch = "x86_64")]
    #[test]
    #[ignore = "requires an official pinned Linux Nextest ELF"]
    fn exact_provider_elf_pairs_reject_tampering() -> Result<()> {
        let mut inputs = match (
            env::var_os("SCCACHE_TEST_NEXTEST_154"),
            env::var_os("SCCACHE_TEST_NEXTEST_155"),
        ) {
            (Some(old), Some(new)) => {
                vec![(Some(0), PathBuf::from(old)), (Some(1), PathBuf::from(new))]
            }
            (None, None) => Vec::new(),
            _ => bail!("supply both official Nextest ELF paths"),
        };
        // A hosted pin-only update must exercise the actual executable its
        // workflow installed, even when no historical fixture is available.
        if env::var_os("SCCACHE_TEST_NEXTEST_HOSTED").as_deref() == Some(OsStr::new("1")) {
            inputs.push((
                None,
                which::which("cargo-nextest").context("missing hosted CI cargo-nextest")?,
            ));
        }
        ensure!(!inputs.is_empty(), "no official Nextest ELF supplied");
        for (expected, input) in inputs {
            let root = tempfile::tempdir()?;
            let good = tempfile::tempdir_in(&root)?;
            let staged = stage_runner(&input, good.path(), PROVIDER_ELFS)?;
            let bytes = fs::read(&staged)?;
            let size = u64::try_from(bytes.len())?;
            let digest = crate::build_runtime::sha256_hex(&Sha256::digest(&bytes).into());
            let index = PROVIDER_ELFS
                .iter()
                .position(|(length, hash)| *length == size && *hash == digest)
                .context("staged Nextest identity is not pinned")?;
            if let Some(expected) = expected {
                assert_eq!(index, expected);
            }
            let version = ["0.9.154", "0.9.155"]
                .get(index)
                .context("missing fixture version")?;
            let output = Command::new(staged)
                .args(["nextest", "--version"])
                .output()?;
            assert!(output.status.success());
            let stdout = std::str::from_utf8(&output.stdout)?;
            assert!(stdout.starts_with(&format!("cargo-nextest {version} ")));

            let wrong_digest = PROVIDER_ELFS
                .iter()
                .find_map(|(_, hash)| (*hash != digest).then_some(*hash))
                .context("missing independent provider digest")?;
            let wrong = tempfile::tempdir_in(&root)?;
            assert!(stage_runner(&input, wrong.path(), &[(size, wrong_digest)]).is_err());
            assert_eq!(
                fs::metadata(wrong.path().join("cargo-nextest"))?.mode() & 0o111,
                0
            );

            let damaged = root.path().join("modified-elf");
            fs::copy(&input, &damaged)?;
            fs::set_permissions(&damaged, fs::Permissions::from_mode(0o600))?;
            fs::OpenOptions::new()
                .write(true)
                .open(&damaged)?
                .write_all(&[0])?;
            assert_eq!(fs::metadata(&damaged)?.len(), size);
            let bad = tempfile::tempdir_in(&root)?;
            assert!(stage_runner(&damaged, bad.path(), PROVIDER_ELFS).is_err());
            assert_eq!(
                fs::metadata(bad.path().join("cargo-nextest"))?.mode() & 0o111,
                0
            );
        }
        Ok(())
    }

    #[test]
    fn inventory_replacement_preserves_foreign_files_and_last_good_build() -> Result<()> {
        let target = tempfile::tempdir()?;
        let foreign = target.path().join(".nextest-binaries.ordinary");
        fs::write(&foreign, b"caller metadata")?;
        let store = Store::open(target.path())?;
        assert!(!target.path().join(OUTPUT_MARKER).exists());
        let generation = || -> Result<tempfile::TempDir> {
            let dir = tempfile::Builder::new()
                .prefix("suite-")
                .tempdir_in(&store.path)?;
            fs::write(dir.path().join("owner"), OWNER)?;
            Ok(dir)
        };
        let first = generation()?;
        let first_path = first.path().to_owned();
        store.activate(first)?;
        let failed = generation()?;
        drop(failed);
        assert_eq!(store.current()?.as_ref(), Some(&first_path));
        let foreign_sub = store.path.join("suite-user-created");
        fs::create_dir(&foreign_sub)?;
        let abandoned = generation()?.keep();
        let second = generation()?;
        let second_path = second.path().to_owned();
        store.activate(second)?;
        assert_eq!(store.current()?.as_ref(), Some(&second_path));
        assert!(!first_path.exists() && !abandoned.exists());
        assert!(foreign_sub.is_dir());
        drop(store);
        let workspace_dir = tempfile::tempdir()?;
        let workspace = fixture_workspace(workspace_dir.path())?;
        assert!(OutputDirectory::open(target.path(), &workspace, true).is_err());
        assert!(!target.path().join(OUTPUT_MARKER).exists());
        assert_eq!(fs::read(foreign)?, b"caller metadata");
        Ok(())
    }
}
