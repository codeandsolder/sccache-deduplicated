//! Nextest orchestrates discovery and execution; it never chooses a compiler
//! or a stock Cargo build. A target-owned inventory keeps only run-time data.
use super::{Mode, RustBuildArgs};
use anyhow::{Context, Result, bail, ensure};
use std::{
    env,
    ffi::{OsStr, OsString},
    fs,
    io::{self, Write as _},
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
const CHANNEL: &str = "SCCACHE_NEXTEST_CHANNEL";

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

fn runner() -> Result<Command> {
    let path = which::which("cargo-nextest")
        .context("managed Nextest requires the provider's pinned cargo-nextest on PATH")?;
    let version = Command::new(&path)
        .args(["nextest", "--version"])
        .output()?;
    ensure!(
        version.status.success()
            && std::str::from_utf8(&version.stdout)?
                .lines()
                .any(|line| line == "commit-hash: 9849ad24192005e6bea8180681ceb80686fcd5ee"),
        "managed discovery requires cargo-nextest 0.9.154 from the canonical provider"
    );
    Ok(Command::new(path))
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

fn write_shim(root: &Path, name: &str, operand: &str) -> Result<PathBuf> {
    let path = root.join(name);
    let include_channel = if operand == "rustc" {
        "if [ -n \"$SCCACHE_NEXTEST_CHANNEL\" ]; then exec \"$SCCACHE_NEXTEST_FRONTEND\" \"+$SCCACHE_NEXTEST_CHANNEL\" rustc \"$@\"; fi"
    } else {
        "if [ -n \"$SCCACHE_NEXTEST_CHANNEL\" ]; then exec \"$SCCACHE_NEXTEST_FRONTEND\" --native-rust -- \"+$SCCACHE_NEXTEST_CHANNEL\" \"$@\"; fi"
    };
    fs::write(
        &path,
        format!(
            "#!/bin/sh\n{include_channel}\nexec \"$SCCACHE_NEXTEST_FRONTEND\" {operand} \"$@\"\n"
        ),
    )?;
    fs::set_permissions(&path, fs::Permissions::from_mode(0o700))?;
    Ok(path)
}

struct Store {
    path: PathBuf,
    _lock: fs::File,
}

impl Store {
    fn open(target: &Path) -> Result<Self> {
        fs::create_dir_all(target)?;
        let root = target.canonicalize()?.join(STORE);
        match fs::DirBuilder::new().mode(0o700).create(&root) {
            Ok(()) => fs::write(root.join("owner"), OWNER)?,
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
            Err(error) => return Err(error.into()),
        }
        let stat = fs::symlink_metadata(&root)?;
        ensure!(
            stat.is_dir()
                && stat.mode() & 0o077 == 0
                && stat.uid() == rustix::process::geteuid().as_raw()
                && fs::read(root.join("owner"))? == OWNER,
            "refusing to claim an unowned Nextest output directory"
        );
        let lock = fs::File::open(&root)?;
        lock.lock()?;
        Ok(Self {
            path: root,
            _lock: lock,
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
    let tools = tempfile::tempdir()?;
    let mut nextest = runner()?;
    nextest
        .args(args)
        .env(DRIVER, env::current_exe()?)
        .env(CHANNEL, channel.unwrap_or_default())
        .env(
            "CARGO",
            write_shim(tools.path(), "cargo", "--native-rust --")?,
        )
        .env("RUSTC", write_shim(tools.path(), "rustc", "rustc")?);
    match command {
        "list" => {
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
            nextest
                .env(CHILD, dir)
                .env("CARGO_TARGET_DIR", dir)
                .env("CARGO_BUILD_BUILD_DIR", dir);
            let result = status(&mut nextest)?;
            if result == 0 {
                store.activate(generation)?;
            }
            Ok(result)
        }
        "run" => {
            let meta = choice(args, "--binaries-metadata")
                .context("managed run requires --binaries-metadata")?;
            let current = previous.context("no retained Nextest build for this target")?;
            let bytes = sccache_bounded_io::read_file(fs::File::open(meta)?, 64 * 1024 * 1024)?;
            let root: InventoryRoot = serde_json::from_slice(&bytes)?;
            ensure!(
                root.rust_build_meta.target_directory == current,
                "inventory does not match the retained build; use separate target directories for independent inventories"
            );
            nextest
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
    use super::*;
    #[test]
    fn inventory_replacement_preserves_foreign_files_and_last_good_build() -> Result<()> {
        let target = tempfile::tempdir()?;
        let foreign = target.path().join(".nextest-binaries.ordinary");
        fs::write(&foreign, b"caller metadata")?;
        let store = Store::open(target.path())?;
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
        assert_eq!(fs::read(foreign)?, b"caller metadata");
        Ok(())
    }
}
