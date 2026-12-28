//! Select the project's Rust release without consulting Rustup. A leased
//! generation spans preflight and the managed runtime's entire execution.
use super::{Mode, RustBuildArgs, import_root, project_directory};
use crate::{
    client::{ServerConnection, connect_to_server},
    protocol::{TransferReply, TransferRequest},
    rust_toolchain::ReleaseRequest,
};
use anyhow::{Context, Result, ensure};
use sccache_rust_build::Settings;
use std::{
    collections::BTreeSet,
    ffi::{OsStr, OsString},
    fs,
    path::{Path, PathBuf},
};

#[derive(Default, serde::Deserialize)]
struct Pin {
    channel: Option<String>,
    path: Option<PathBuf>,
    #[serde(default)]
    components: BTreeSet<String>,
    #[serde(default)]
    targets: BTreeSet<String>,
}

#[derive(serde::Deserialize)]
struct PinFile {
    toolchain: Pin,
}

fn project_pin(project: &Path) -> Result<Pin> {
    for directory in project.ancestors() {
        for name in ["rust-toolchain.toml", "rust-toolchain"] {
            let path = directory.join(name);
            let file = match fs::File::open(&path) {
                Ok(file) => file,
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
                Err(error) => return Err(error.into()),
            };
            let bytes = sccache_bounded_io::read_file(file, 64 * 1024)?;
            let document = std::str::from_utf8(&bytes)?.trim();
            let pin = if name == "rust-toolchain" && !document.starts_with('[') {
                Pin {
                    channel: Some(document.to_owned()),
                    ..Pin::default()
                }
            } else {
                toml::from_str::<PinFile>(document)
                    .with_context(|| format!("invalid {}", path.display()))?
                    .toolchain
            };
            ensure!(
                pin.path.is_none(),
                "local Rust toolchain paths are not release selectors; use a declared managed installation"
            );
            ensure!(
                pin.channel.is_some(),
                "Rust toolchain file has no release channel"
            );
            return Ok(pin);
        }
    }
    Ok(Pin::default())
}

fn host() -> String {
    format!("{}-unknown-linux-gnu", std::env::consts::ARCH)
}

pub(super) fn request(
    args: &RustBuildArgs,
    cwd: &Path,
    settings: &Settings,
) -> Result<ReleaseRequest> {
    request_with_env(
        args,
        cwd,
        settings,
        std::env::var_os("RUSTUP_TOOLCHAIN").as_deref(),
    )
}

fn request_with_env(
    args: &RustBuildArgs,
    cwd: &Path,
    settings: &Settings,
    rustup_toolchain: Option<&OsStr>,
) -> Result<ReleaseRequest> {
    let Pin {
        channel,
        mut components,
        mut targets,
        ..
    } = project_pin(&project_directory(args, cwd)?)?;
    let inspection_channel = if args.inspects_with_cargo() && args.toolchain.is_none() {
        rustup_toolchain
            .map(|name| {
                name.to_str()
                    .context("inspection release must be UTF-8")
                    .map(str::to_owned)
            })
            .transpose()?
    } else {
        None
    };
    let channel = args
        .toolchain
        .clone()
        .or(inspection_channel)
        .or(channel)
        .unwrap_or_else(|| "stable".into());
    let host = host();
    let target = args
        .target
        .as_deref()
        .or_else(|| settings.target().map(OsStr::new));
    if args.mode != Mode::Tree
        && let Some(target) = target
        && Path::new(target).extension() != Some(OsStr::new("json"))
    {
        targets.insert(
            target
                .to_str()
                .context("Rust target must be UTF-8")?
                .to_owned(),
        );
    }
    targets.remove(&host);
    // Stock Clippy uses Cargo for the workspace metadata lints. Resolve
    // both official components from this exact release; ordinary builds
    // have no implicit Cargo requirement.
    if args.mode == Mode::Clippy {
        components.extend(["clippy".into(), "cargo".into()]);
    }
    if args.inspects_with_cargo() {
        components.insert("cargo".into());
    }
    if args.mode == Mode::Fmt {
        components.insert("rustfmt".into());
    }
    let request = ReleaseRequest {
        channel,
        host,
        targets,
        components,
    };
    request.manifest_path()?;
    Ok(request)
}

pub(super) struct Installation {
    root: PathBuf,
    _lease: Option<ServerConnection>,
}

impl Installation {
    pub(super) fn root(&self) -> &Path {
        &self.root
    }
}

pub(super) fn configure_queries(settings: &mut Settings, installation: &Path) -> Result<()> {
    #[cfg(all(
        target_env = "gnu",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    {
        use crate::compiler::probe_memo::{PlannerQueries, ProbeMemo};
        let transport =
            crate::server::shared::digests::MemoTransport::connect(&crate::commands::get_addr())
                .context("managed compiler query handshake")?
                .context("managed compiler query broker unavailable")?;
        let queries = PlannerQueries::new(ProbeMemo::shared(transport), installation)?;
        settings.set_compiler_queries(std::sync::Arc::new(queries));
    }
    #[cfg(not(all(
        target_env = "gnu",
        any(target_arch = "x86_64", target_arch = "aarch64")
    )))]
    let _ = (settings, installation);
    Ok(())
}

/// Witness the exact production lease and planner handshake in hosted CI.
/// No compiler or fixture code is executed and the managed lease stays live.
/// # Errors
/// The configured daemon rejects acquisition, handshake, or root admission.
#[cfg(all(
    feature = "dist-tests",
    target_env = "gnu",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
pub fn qualify_leased_planner(channel: String) -> Result<()> {
    let lease = acquire(
        ReleaseRequest {
            channel,
            host: host(),
            components: BTreeSet::new(),
            targets: BTreeSet::new(),
        },
        true,
    )?;
    let mut settings = Settings::load(&std::env::current_dir()?, None)?;
    configure_queries(&mut settings, lease.root())
}

pub(super) fn acquire(request: ReleaseRequest, offline: bool) -> Result<Installation> {
    let mut connection = connect_to_server(&crate::commands::get_addr())
        .context("connect to managed Rust toolchain daemon")?;
    let TransferReply::RustToolchainRoot(root) =
        connection.transfer(TransferRequest::RustToolchain { request, offline })?
    else {
        anyhow::bail!("unexpected managed Rust toolchain reply");
    };
    ensure!(
        root.is_absolute()
            && root
                .join(crate::build_runtime::COMPILER_METADATA_PATH)
                .is_file(),
        "managed Rust toolchain mount is not visible in this namespace: {}",
        root.display()
    );
    Ok(Installation {
        root,
        _lease: Some(connection),
    })
}

pub(super) fn select(
    args: &RustBuildArgs,
    cwd: &Path,
    settings: &Settings,
    offline: bool,
) -> Result<Option<Installation>> {
    if matches!(args.mode, Mode::Clean | Mode::LocateProject)
        || (args.mode == Mode::Metadata && args.no_deps)
    {
        return Ok(None);
    }
    let pinned = args
        .managed_installation
        .as_deref()
        .or(args.toolchain_root.as_deref())
        .or_else(|| {
            if args.rustc.is_none()
                && args.toolchain.is_none()
                && !(args.inspects_with_cargo() && std::env::var_os("RUSTUP_TOOLCHAIN").is_some())
            {
                settings.toolchain_root()
            } else {
                None
            }
        });
    if let Some(root) = pinned {
        let root = cwd.join(root).canonicalize()?;
        ensure!(
            root.join(crate::build_runtime::COMPILER_METADATA_PATH)
                .is_file(),
            "selected Rust installation has no managed compiler metadata: {}",
            root.display()
        );
        return Ok(Some(Installation { root, _lease: None }));
    }
    if args.rustc.is_some() {
        // Explicit compiler fixtures are isolated from the default managed
        // selection. Never discover an implicit Rustup installation.
        return Ok(None);
    }
    acquire(
        request(args, cwd, settings)?,
        offline || args.offline || args.frozen,
    )
    .map(Some)
}

/// Select the release for an explicit compiler invocation without asking
/// Rustup or executing a compiler to discover its installation.
pub(super) fn run_tool(channel: Option<&str>, tool: &str, arguments: &[OsString]) -> Result<i32> {
    use std::os::unix::process::ExitStatusExt as _;
    let config = crate::config::Config::load()?;
    crate::config::configure_timeouts(config.timeouts.as_ref())?;
    let cwd = std::env::current_dir()?;
    let Pin {
        channel: pinned,
        mut components,
        mut targets,
        ..
    } = project_pin(&cwd)?;
    let host = host();
    let mut args = arguments.iter();
    while let Some(arg) = args.next() {
        if arg == "--" {
            break;
        }
        let target = if arg == "--target" {
            Some(args.next().context("missing Rust target")?.as_os_str())
        } else {
            arg.to_str()
                .and_then(|s| s.strip_prefix("--target="))
                .map(OsStr::new)
        };
        if let Some(target) = target
            && Path::new(target).extension() != Some(OsStr::new("json"))
        {
            targets.insert(
                target
                    .to_str()
                    .context("Rust target must be UTF-8")?
                    .to_owned(),
            );
        }
    }
    targets.remove(&host);
    if tool == "clippy-driver" {
        components.extend(["clippy".into(), "cargo".into()]);
    }
    let request = ReleaseRequest {
        channel: channel
            .map(str::to_owned)
            .or(pinned)
            .unwrap_or_else(|| "stable".into()),
        host,
        targets,
        components,
    };
    request.manifest_path()?;
    let installation = acquire(request, false)?;
    let status = std::process::Command::new(std::env::current_exe()?)
        .arg(installation.root().join("bin").join(tool))
        .args(arguments)
        .status()?;
    Ok(status
        .code()
        .unwrap_or_else(|| 128 + status.signal().unwrap_or(1)))
}

/// Keep the daemon connection open until the complete runtime attempt exits.
/// The child receives the same immutable root for both planning and execution.
pub(super) fn run_runtime(arguments: &[OsString]) -> Result<i32> {
    use std::os::unix::process::ExitStatusExt as _;
    let script = arguments.first().context("missing runtime launcher")?;
    let attempt = arguments.get(1).context("missing runtime attempt")?;
    ensure!(
        arguments.get(2).is_some_and(|arg| arg == "--"),
        "expected runtime argument separator"
    );
    let runtime_args = &arguments[3..];
    let separator = runtime_args
        .iter()
        .position(|arg| arg == "--")
        .context("missing native runtime command")?;
    ensure!(
        runtime_args
            .get(separator + 1)
            .is_some_and(|arg| matches!(arg.to_str(), Some("cargo" | "native-rust"))),
        "managed Rust runtime requires native-rust"
    );
    let native_args = std::iter::once(OsString::from("sccache"))
        .chain(runtime_args[separator + 2..].iter().cloned())
        .collect();
    let args = RustBuildArgs::parse_native(native_args)?;
    ensure!(
        args.rustc.is_none(),
        "managed runtime does not accept an unmanaged --rustc"
    );
    let config = crate::config::Config::load()?;
    crate::config::configure_timeouts(config.timeouts.as_ref())?;
    let cwd = std::env::current_dir()?;
    let environment = std::env::vars_os().collect();
    let import = import_root(&args, &cwd, &environment);
    let settings = Settings::load(&cwd, import.as_deref())?;
    let offline = runtime_args[..separator]
        .iter()
        .any(|arg| arg == "--offline");
    let installation = select(&args, &cwd, &settings, offline)?;
    let root = installation.as_ref().map_or_else(
        || OsStr::new(""),
        |installation| installation.root().as_os_str(),
    );
    let status = std::process::Command::new(script)
        .arg("--attempt")
        .arg(attempt)
        .arg("--managed-rust-root")
        .arg(root)
        .args(runtime_args)
        .status()?;
    drop(installation);
    Ok(status
        .code()
        .unwrap_or_else(|| 128 + status.signal().unwrap_or(1)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::Parser as _;

    #[test]
    fn public_inspection_release_precedence_is_bounded_to_official_selectors() -> Result<()> {
        let temp = tempfile::tempdir()?;
        fs::write(
            temp.path().join("rust-toolchain.toml"),
            "[toolchain]\nchannel='nightly-2026-12-17'\n",
        )?;
        let select =
            |mode: &str, override_args: &[&str], environment: Option<&str>| -> Result<String> {
                let args = RustBuildArgs::try_parse_from(
                    ["cargo", mode]
                        .into_iter()
                        .chain(override_args.iter().copied()),
                )?;
                request_with_env(
                    &args,
                    temp.path(),
                    &Settings::default(),
                    environment.map(OsStr::new),
                )?
                .manifest_path()
            };
        let project = "dist/2026-12-17/channel-rust-nightly.toml";
        let scanner = "dist/2026-12-03/channel-rust-nightly.toml";
        assert_eq!(select("metadata", &[], None)?, project);
        assert_eq!(
            select("metadata", &[], Some("nightly-2026-12-03"))?,
            scanner
        );
        assert_eq!(
            select(
                "metadata",
                &["--toolchain", "nightly-2026-12-17"],
                Some("nightly-2026-12-03")
            )?,
            project
        );
        assert!(select("metadata", &[], Some("/tmp/cargo")).is_err());
        assert_eq!(select("tree", &[], Some("nightly-2026-12-03"))?, scanner);
        assert_eq!(select("build", &[], Some("nightly-2026-12-03"))?, project);
        Ok(())
    }

    #[test]
    fn project_release_and_build_target_select_exact_components() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let root = directory.path();
        let project = root.join("nested");
        fs::create_dir(&project)?;
        fs::write(project.join("Cargo.toml"), "")?;
        fs::write(
            root.join("rust-toolchain.toml"),
            r#"
[toolchain]
channel = "nightly-2026-12-10"
components = ["rustfmt"]
targets = ["wasm32-unknown-unknown"]
"#,
        )?;
        let args = RustBuildArgs::try_parse_from([
            "sccache",
            "build",
            "--manifest-path",
            "nested/Cargo.toml",
            "--target",
            "aarch64-unknown-linux-gnu",
        ])?;
        let selected = request(&args, root, &Settings::default())?;
        assert_eq!(
            selected.manifest_path()?,
            "dist/2026-12-10/channel-rust-nightly.toml"
        );
        assert!(selected.targets.contains("wasm32-unknown-unknown"));
        if selected.host != "aarch64-unknown-linux-gnu" {
            assert!(selected.targets.contains("aarch64-unknown-linux-gnu"));
        }
        assert_eq!(selected.components, BTreeSet::from(["rustfmt".into()]));
        let lint = RustBuildArgs::try_parse_from([
            "sccache",
            "clippy",
            "--manifest-path",
            "nested/Cargo.toml",
        ])?;
        let lint = request(&lint, root, &Settings::default())?;
        assert!(lint.components.contains("clippy"));
        assert!(lint.components.contains("cargo"));
        let args = RustBuildArgs::try_parse_from([
            "sccache",
            "build",
            "--toolchain",
            "1.91.0",
            "--manifest-path",
            "nested/Cargo.toml",
        ])?;
        assert_eq!(
            request(&args, root, &Settings::default())?.manifest_path()?,
            "dist/channel-rust-1.91.0.toml"
        );
        Ok(())
    }
}
