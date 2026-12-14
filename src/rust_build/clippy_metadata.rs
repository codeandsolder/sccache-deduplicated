//! Prepare stock Cargo's workspace metadata inputs once, before dispatching
//! Clippy. Ordinary Rust builds never take this path.
#[cfg(all(
    target_env = "gnu",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
use crate::build_runtime::BuildPath;
use crate::build_runtime::CargoMetadataInputs;
use anyhow::Result;
#[cfg(all(
    target_env = "gnu",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
use anyhow::{Context, ensure};
use sccache_rust_build::{Settings, Toolchain, Workspace};
#[cfg(all(
    target_env = "gnu",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
use std::{
    collections::{BTreeMap, BTreeSet},
    ffi::{OsStr, OsString},
    path::{Path, PathBuf},
    process::{Command, Output},
};

#[cfg(all(
    target_env = "gnu",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
fn cargo_home(environment: &BTreeMap<OsString, OsString>, cwd: &Path) -> Result<PathBuf> {
    let path = environment
        .get(OsStr::new("CARGO_HOME"))
        .map(PathBuf::from)
        .or_else(|| {
            environment
                .get(OsStr::new("HOME"))
                .map(|home| PathBuf::from(home).join(".cargo"))
        })
        .context("Cargo metadata requires a Cargo home")?;
    let path = cwd.join(path);
    std::fs::create_dir_all(&path)?;
    Ok(path.canonicalize()?)
}

#[cfg(all(
    target_env = "gnu",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
fn command(
    cargo: &Path,
    cwd: &Path,
    environment: &BTreeMap<OsString, OsString>,
    offline: bool,
) -> Command {
    let mut command = Command::new(cargo);
    command
        .current_dir(cwd)
        .env_clear()
        .envs(environment)
        .args(["metadata", "--locked", "--format-version", "1"]);
    if offline {
        command.arg("--offline");
    }
    command
}

#[cfg(all(
    target_env = "gnu",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
fn success(output: &Output) -> Result<()> {
    ensure!(
        output.status.success(),
        "Cargo metadata failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    Ok(())
}

#[cfg(all(
    target_env = "gnu",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
fn observe(
    command: Command,
    private: &Path,
) -> Result<(Output, crate::build_runtime::discovery::DiscoveryPaths)> {
    let control = crate::build_runtime::QueryControl {
        deadline: std::time::Instant::now() + sccache_timing::timeouts().native_staging(),
        output_limit: 64 * 1024 * 1024,
        cancelled: &|| false,
    };
    crate::build_runtime::discovery::query(
        command,
        private,
        &BTreeSet::new(),
        None,
        crate::build_runtime::DiscoveryMode::Observe,
        &control,
    )
}

#[cfg(all(
    target_env = "gnu",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
#[derive(serde::Deserialize)]
struct Metadata {
    workspace_root: PathBuf,
    packages: Vec<Package>,
}

#[cfg(all(
    target_env = "gnu",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
#[derive(serde::Deserialize)]
struct Package {
    manifest_path: PathBuf,
    targets: Vec<Target>,
    readme: Option<PathBuf>,
    license_file: Option<PathBuf>,
}

#[cfg(all(
    target_env = "gnu",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
#[derive(serde::Deserialize)]
struct Target {
    src_path: PathBuf,
}

#[cfg(all(
    target_env = "gnu",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
fn path(path: &Path) -> Result<BuildPath> {
    BuildPath::new(
        crate::build_runtime::lexical_path(path)
            .as_os_str()
            .as_encoded_bytes()
            .to_vec(),
    )
}

#[cfg(all(
    target_env = "gnu",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
fn collect(
    output: &Output,
    observed: crate::build_runtime::discovery::DiscoveryPaths,
    cargo_home: &Path,
    sysroot: &Path,
    private: &Path,
) -> Result<CargoMetadataInputs> {
    let metadata: Metadata = serde_json::from_slice(&output.stdout)?;
    let admitted = |p: &Path| {
        if p.starts_with(cargo_home) {
            return true;
        }
        !p.starts_with(sysroot)
            && !p.starts_with(private)
            && ![
                "/proc", "/sys", "/dev", "/usr", "/lib", "/lib64", "/bin", "/sbin", "/etc", "/run",
            ]
            .iter()
            .any(|root| p.starts_with(root))
    };
    let mut files = BTreeSet::from([
        path(&metadata.workspace_root.join("Cargo.toml"))?,
        path(&metadata.workspace_root.join("Cargo.lock"))?,
    ]);
    for package in metadata.packages {
        let root = package
            .manifest_path
            .parent()
            .context("package without manifest parent")?;
        for file in package
            .targets
            .into_iter()
            .map(|target| target.src_path)
            .chain(
                package
                    .readme
                    .into_iter()
                    .chain(package.license_file)
                    .map(|p| root.join(p)),
            )
            .chain(std::iter::once(package.manifest_path.clone()))
        {
            if file.is_file() {
                files.insert(path(&file)?);
            }
        }
    }
    for file in observed
        .files
        .into_iter()
        .chain(observed.executed_files)
        .chain(observed.interpreter_files)
    {
        if admitted(&file) && file.is_file() {
            files.insert(path(&file)?);
        }
    }
    let directories = observed
        .directories
        .into_iter()
        .filter(|directory| {
            directory != Path::new("/") && admitted(directory) && directory.is_dir()
        })
        .filter(|directory| {
            !cargo_home.starts_with(directory) && !metadata.workspace_root.starts_with(directory)
        })
        .map(|directory| path(&directory))
        .collect::<Result<_>>()?;
    Ok(CargoMetadataInputs {
        cargo_home: path(cargo_home)?,
        files,
        directories,
    })
}

pub(super) fn prepare(
    workspace: &Workspace,
    settings: &Settings,
    toolchain: &Toolchain,
    offline: bool,
) -> Result<CargoMetadataInputs> {
    #[cfg(all(
        target_env = "gnu",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    {
        let (_, cargo) = toolchain.clippy()?;
        let sysroot = cargo
            .parent()
            .and_then(Path::parent)
            .context("Cargo without installation")?;
        let mut environment = settings.environment.clone();
        let home = cargo_home(&environment, &workspace.root)?;
        environment.insert("CARGO_HOME".into(), home.as_os_str().to_owned());
        environment.insert("RUSTC".into(), toolchain.rustc.as_os_str().to_owned());
        let private = tempfile::Builder::new()
            .prefix("clippy-metadata-")
            .tempdir()?;
        // A warm cache requires a single ordinary Cargo metadata query.
        // On a cold cache, let Cargo populate it, then observe the read-only
        // resolution that the offline worker will actually perform.
        let (mut output, mut observed) = observe(
            command(&cargo, &workspace.root, &environment, true),
            private.path(),
        )?;
        if !output.status.success() && !offline {
            success(&command(&cargo, &workspace.root, &environment, false).output()?)?;
            (output, observed) = observe(
                command(&cargo, &workspace.root, &environment, true),
                private.path(),
            )?;
        }
        success(&output)?;
        collect(&output, observed, &home, sysroot, private.path())
    }
    #[cfg(not(all(
        target_env = "gnu",
        any(target_arch = "x86_64", target_arch = "aarch64")
    )))]
    {
        let _ = (workspace, settings, toolchain, offline);
        anyhow::bail!("stock Clippy metadata capture requires a supported Linux host")
    }
}
