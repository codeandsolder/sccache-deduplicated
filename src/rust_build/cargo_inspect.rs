//! Package-manager inspection tools only. Ordinary compiler planning and
//! execution never invoke Cargo; callers own the managed installation lease.
use super::{Mode, RustBuildArgs, frontend_environment, managed_toolchain};
use anyhow::{Context, Result};
use sccache_rust_build::{Settings, settings};
use std::{os::unix::process::ExitStatusExt as _, path::Path, process::Command};

pub(super) fn installation(
    args: &RustBuildArgs,
    cwd: &Path,
    import: Option<&Path>,
) -> Result<managed_toolchain::Installation> {
    let settings = Settings::load(cwd, import)?;
    managed_toolchain::select(args, cwd, &settings, args.offline)?
        .context("Cargo inspection requires a managed Rust installation")
}

pub(super) fn command(installation: &Path) -> Result<Command> {
    let root = installation.canonicalize()?;
    let mut command = Command::new(settings::installation_tool(&root, "cargo")?);
    command
        .env_clear()
        .envs(frontend_environment(std::env::vars_os().collect()))
        .env("RUSTC", settings::installation_tool(&root, "rustc")?);
    Ok(command)
}

/// A public resolved graph outlives the native build namespace. Let the
/// selected release resolve directly into its caller-visible source cache;
/// do not first acquire a second graph or export temporary FUSE paths.
fn inspection_command(
    args: &RustBuildArgs,
    installation: &Path,
    import: Option<&Path>,
) -> Result<Command> {
    let mut cmd = command(installation)?;
    // A caller may pre-create an empty output directory for its next native
    // build. Cargo's .rustc_info.json would occupy it before that build can
    // mark it. Only disable Cargo's on-disk compiler-info cache for these
    // read-only subprocesses; do not redirect the reported target or relax
    // native output ownership.
    cmd.env("CARGO_CACHE_RUSTC_INFO", "0");
    match args.mode {
        Mode::Metadata => {
            cmd.args(["metadata", "--format-version", "1"]);
            for platform in args.filter_platform.iter().chain(args.target.iter()) {
                cmd.arg("--filter-platform").arg(platform);
            }
        }
        Mode::Tree => {
            cmd.arg("tree");
            args.tree.append(&mut cmd, args);
        }
        _ => anyhow::bail!("only read-only Cargo inspection modes may run here"),
    }
    if let Some(color) = args.color {
        cmd.arg("--color").arg(color.as_str());
    }
    if let Some(home) = import {
        cmd.env("CARGO_HOME", home);
    }
    if let Some(target) = &args.target_dir {
        cmd.env("CARGO_TARGET_DIR", target);
    }
    if let Some(path) = &args.manifest_path {
        cmd.arg("--manifest-path").arg(path);
    }
    if !args.features.is_empty() {
        cmd.arg("--features").arg(args.features.join(","));
    }
    for (enabled, arg) in [
        (args.all_features, "--all-features"),
        (args.no_default_features, "--no-default-features"),
        // Inspecting a tree must never create or rewrite the caller's lockfile.
        (args.locked || args.mode == Mode::Tree, "--locked"),
        (args.offline, "--offline"),
    ] {
        if enabled {
            cmd.arg(arg);
        }
    }
    for _ in 0..args.verbose {
        cmd.arg("-v");
    }
    Ok(cmd)
}

pub(super) fn inspect(
    args: &RustBuildArgs,
    installation: &Path,
    import: Option<&Path>,
) -> Result<i32> {
    let status = inspection_command(args, installation, import)?
        .env(
            crate::compiler::CARGO_INSPECTION_ROOT,
            installation.canonicalize()?,
        )
        .status()
        .context("run pinned Cargo inspection")?;
    Ok(status
        .code()
        .unwrap_or_else(|| 128 + status.signal().unwrap_or(1)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use anyhow::ensure;
    use serde_json::Value;
    use std::{ffi::OsString, fs, path::PathBuf};

    fn package(root: &Path, name: &str, extra: &str) -> Result<()> {
        fs::create_dir_all(root.join("src"))?;
        fs::write(
            root.join("Cargo.toml"),
            format!("[package]\nname='{name}'\nversion='0.1.0'\nedition='2024'\n{extra}\n"),
        )?;
        fs::write(root.join("src/lib.rs"), "pub const VALUE: u8 = 7;\n")?;
        Ok(())
    }

    fn output(command: &mut Command) -> Result<Vec<u8>> {
        let out = command.output()?;
        ensure!(
            out.status.success(),
            "inspection command failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        Ok(out.stdout)
    }

    fn fixture_installation() -> Result<PathBuf> {
        let located = String::from_utf8(output(Command::new("rustup").args(["which", "cargo"]))?)?;
        Ok(Path::new(located.trim())
            .parent()
            .and_then(Path::parent)
            .context("fixture Cargo root")?
            .to_owned())
    }

    #[test]
    fn read_only_cargo_queries_leave_caller_output_unclaimed() -> Result<()> {
        use super::super::{OUTPUT_MARKER, OutputDirectory, Workspace};
        let temp = tempfile::tempdir()?;
        let root = temp.path();
        let project = root.join("workspace");
        let home = root.join("home");
        fs::create_dir(&home)?;
        package(&project, "client", "")?;
        let workspace = Workspace::discover(&project.join("Cargo.toml"))?;
        let installation = fixture_installation()?;
        let query = |mode: &str, target: &Path| -> Result<Vec<u8>> {
            let args = RustBuildArgs::parse_native(
                ["cargo", mode, "--offline"].map(OsString::from).into(),
            )?;
            output(
                inspection_command(&args, &installation, Some(&home))?
                    .current_dir(&project)
                    .env("CARGO_TARGET_DIR", target)
                    .env("CARGO_BUILD_BUILD_DIR", target),
            )
        };
        let empty = root.join("empty");
        fs::create_dir(&empty)?;
        let metadata: Value = serde_json::from_slice(&query("metadata", &empty)?)?;
        assert_eq!(metadata["target_directory"].as_str(), empty.to_str());
        assert_eq!(metadata["build_directory"].as_str(), empty.to_str());
        query("tree", &empty)?;
        assert_eq!(fs::read_dir(&empty)?.count(), 0);
        let output = OutputDirectory::open(&empty, &workspace, true)?;
        assert!(output.is_some() && empty.join(OUTPUT_MARKER).is_file());

        let foreign = root.join("foreign");
        fs::create_dir(&foreign)?;
        let cache = foreign.join(".rustc_info.json");
        let sentinel = foreign.join("caller-data");
        fs::write(&cache, b"caller cache sentinel")?;
        fs::write(&sentinel, b"not ours")?;
        query("metadata", &foreign)?;
        query("tree", &foreign)?;
        assert!(OutputDirectory::open(&foreign, &workspace, true).is_err());
        assert!(!foreign.join(OUTPUT_MARKER).exists());
        assert_eq!(fs::read(&cache)?, b"caller cache sentinel");
        assert_eq!(fs::read(&sentinel)?, b"not ours");
        Ok(())
    }

    #[test]
    fn public_tree_matches_cargo_license_edges_and_preserves_lockfile() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let root = temp.path();
        let project = root.join("app");
        let home = root.join("home");
        fs::create_dir(&home)?;
        package(&root.join("leaf"), "leaf", "license='MIT'")?;
        package(
            &root.join("hub"),
            "hub",
            "license='MIT'\n[dependencies]\nleaf={path='../leaf'}",
        )?;
        package(
            &root.join("relay"),
            "relay",
            "license='MIT'\n[dependencies]\nhub={path='../hub'}",
        )?;
        for name in ["dev-only", "build-only", "optional"] {
            package(&root.join(name), name, "license='BSD-3-Clause'")?;
        }
        package(
            &root.join("pm"),
            "pm",
            "license='MIT'\n[lib]\nproc-macro=true",
        )?;
        package(
            &project,
            "app",
            "license='MIT OR Apache-2.0'\n[workspace]\n[features]\nextra=['dep:optional']\n[dependencies]\nhub={path='../hub'}\nrelay={path='../relay'}\npm={path='../pm'}\noptional={path='../optional',optional=true}\n[dev-dependencies]\ndev-only={path='../dev-only'}\n[build-dependencies]\nbuild-only={path='../build-only'}",
        )?;

        let installation = fixture_installation()?;
        let official = || -> Result<Command> {
            let mut cmd = command(&installation)?;
            cmd.current_dir(&project).env("CARGO_HOME", &home);
            Ok(cmd)
        };
        output(official()?.args(["generate-lockfile", "--offline"]))?;
        let lockfile = project.join("Cargo.lock");
        let initial = fs::read(&lockfile)?;
        let switches = [
            "tree",
            "--locked",
            "--offline",
            "--workspace",
            "--edges",
            "normal,no-proc-macro",
            "--prefix",
            "depth",
            "--format",
            "{p}\t{l}",
            "--color",
            "never",
            "--features",
            "extra",
        ];
        let args = RustBuildArgs::parse_native(
            std::iter::once("cargo")
                .chain(switches)
                .map(OsString::from)
                .collect(),
        )?;
        let mut candidate = inspection_command(&args, &installation, Some(&home))?;
        let actual = output(candidate.current_dir(&project))?;
        assert_eq!(actual, output(official()?.args(switches))?);
        let text = std::str::from_utf8(&actual)?;
        assert!(text.starts_with("0app v") && text.contains("\tMIT OR Apache-2.0"));
        assert!(text.contains("optional v") && text.contains("\tMIT (*)"));
        for excluded in ["dev-only v", "build-only v", "pm v"] {
            assert!(!text.contains(excluded));
        }
        assert_eq!(fs::read(&lockfile)?, initial);

        // Even when the caller omits --locked, inspection may not repair
        // a stale lockfile on their behalf. No build scripts or target tree.
        let unlocked =
            RustBuildArgs::parse_native(["cargo", "tree", "--offline"].map(OsString::from).into())?;
        fs::write(&lockfile, "version = 4\n")?;
        let failure = inspection_command(&unlocked, &installation, Some(&home))?
            .current_dir(&project)
            .output()?;
        assert!(!failure.status.success());
        assert_eq!(fs::read_to_string(&lockfile)?, "version = 4\n");
        assert!(!project.join("target").exists());
        assert!(
            RustBuildArgs::parse_native(
                ["cargo", "build", "--edges", "normal"]
                    .map(OsString::from)
                    .into()
            )
            .is_err()
        );
        Ok(())
    }

    fn git_package(dep: &Path) -> Result<()> {
        package(dep, "upstream", "[features]\nextra=[]")?;
        for arguments in [
            vec!["init", "-q"],
            vec!["add", "."],
            vec![
                "-c",
                "user.name=test",
                "-c",
                "user.email=test@example.invalid",
                "-c",
                "commit.gpgsign=false",
                "commit",
                "-qm",
                "fixture",
            ],
        ] {
            output(Command::new("git").current_dir(dep).args(arguments))?;
        }
        Ok(())
    }

    #[test]
    fn public_metadata_returns_live_git_paths_and_cargo_edges() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let root = temp.path();
        let dep = root.join("upstream");
        let project = root.join("project");
        let cache = root.join("caller-home");
        fs::create_dir(&cache)?;
        git_package(&dep)?;
        let url = url::Url::from_directory_path(&dep)
            .map_err(|()| anyhow::anyhow!("invalid fixture git path"))?;
        package(
            &project,
            "client",
            &format!(
                "[features]\nextras=['upstream/extra']\n[target.'cfg(unix)'.build-dependencies]\nupstream={{git='{url}'}}"
            ),
        )?;
        let installation = fixture_installation()?;
        let platform = "x86_64-unknown-linux-gnu";
        let args = |words: &[&str]| {
            RustBuildArgs::parse_native(words.iter().map(OsString::from).collect())
        };
        let unlocked = args(&["cargo", "metadata", "--all-features"])?;
        output(inspection_command(&unlocked, &installation, Some(&cache))?.current_dir(&project))?;
        let lock = fs::read(project.join("Cargo.lock"))?;
        let selected = args(&[
            "cargo",
            "metadata",
            "--all-features",
            "--locked",
            "--offline",
            "--filter-platform",
            platform,
        ])?;
        let result = output(
            inspection_command(&selected, &installation, Some(&cache))?.current_dir(&project),
        )?;
        let oracle = output(
            command(&installation)?
                .current_dir(&project)
                .env("CARGO_HOME", &cache)
                .args([
                    "metadata",
                    "--format-version",
                    "1",
                    "--locked",
                    "--offline",
                    "--all-features",
                    "--filter-platform",
                    platform,
                ]),
        )?;
        let result: Value = serde_json::from_slice(&result)?;
        assert_eq!(result, serde_json::from_slice::<Value>(&oracle)?);
        assert_eq!(fs::read(project.join("Cargo.lock"))?, lock);
        let external = result["packages"]
            .as_array()
            .context("packages")?
            .iter()
            .find(|p| p["name"] == "upstream")
            .context("external package")?;
        let manifest = Path::new(
            external["manifest_path"]
                .as_str()
                .context("external manifest path")?,
        );
        assert!(manifest.starts_with(cache.join("git/checkouts")));
        assert!(manifest.is_file());
        let target = Path::new(
            external["targets"][0]["src_path"]
                .as_str()
                .context("external target path")?,
        );
        assert_eq!(fs::read(target)?, fs::read(dep.join("src/lib.rs"))?);
        let nodes = result["resolve"]["nodes"].as_array().context("nodes")?;
        let root = nodes
            .iter()
            .find(|n| n["id"] == result["resolve"]["root"])
            .context("root node")?;
        let edge = &root["deps"][0];
        assert_eq!(edge["pkg"], external["id"]);
        assert_eq!(edge["dep_kinds"][0]["kind"], "build");
        assert_eq!(edge["dep_kinds"][0]["target"], "cfg(unix)");
        let node = nodes
            .iter()
            .find(|n| n["id"] == external["id"])
            .context("external node")?;
        assert_eq!(node["features"], serde_json::json!(["extra"]));
        Ok(())
    }
}
