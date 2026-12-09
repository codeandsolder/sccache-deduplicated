//! Resolve the executable selected by Cargo run before asking Cargo for a build graph.
//! Unlike `cargo run --unit-graph`, `cargo build --unit-graph` does not attempt
//! to launch a binary after emitting the graph.
use super::{Discovery, json, queries};
use anyhow::{Context, Result, ensure};
use clap::Parser;
use serde::Deserialize;
use std::{collections::BTreeSet, ffi::OsString, path::PathBuf};

// Parse the pinned upstream run command's option grammar, not the application
// arguments. Preserve the original compilation selectors in the build request.
#[derive(Parser)]
#[command(
    no_binary_name = true,
    disable_help_flag = true,
    disable_version_flag = true,
    trailing_var_arg = true
)]
struct RunArgs {
    #[arg(short, long, num_args = 0..=1, default_missing_value = "")]
    package: Option<String>,
    #[arg(long, num_args = 0..=1, default_missing_value = "")]
    bin: Vec<String>,
    #[arg(long, num_args = 0..=1, default_missing_value = "")]
    example: Vec<String>,
    #[arg(long, num_args = 0..=1, default_missing_value = "")]
    target: Vec<String>,
    #[command(flatten)]
    feature: FeatureArgs,
    #[arg(short = 'm', long)]
    manifest_path: Option<PathBuf>,
    #[arg(short = 'C')]
    directory: Vec<OsString>,
    #[arg(short = 'Z')]
    unstable: Vec<OsString>,
    #[arg(long)]
    config: Vec<OsString>,
    #[command(flatten)]
    lock: LockArgs,
    #[command(flatten)]
    informational: InformationalArgs,
    #[arg(long)]
    unit_graph: bool,
    #[command(flatten)]
    output: OutputArgs,
    #[command(flatten)]
    build: BuildArgs,
    arguments: Vec<OsString>,
}

#[derive(clap::Args)]
struct FeatureArgs {
    #[arg(short = 'F', long)]
    features: Vec<OsString>,
    #[arg(long)]
    all_features: bool,
    #[arg(long)]
    no_default_features: bool,
}

#[derive(clap::Args)]
struct LockArgs {
    #[arg(long)]
    locked: bool,
    #[arg(long)]
    offline: bool,
    #[arg(long)]
    frozen: bool,
}

#[derive(clap::Args)]
struct InformationalArgs {
    #[arg(short = 'h', long)]
    help: bool,
    #[arg(short = 'V', long)]
    version: bool,
    #[arg(long)]
    list: bool,
}

#[derive(clap::Args)]
struct OutputArgs {
    #[arg(short = 'v', long = "verbose", action = clap::ArgAction::Count)]
    _verbose: u8,
    #[arg(short = 'q', long = "quiet")]
    _quiet: bool,
    #[arg(long = "color")]
    _color: Option<OsString>,
    #[arg(long = "message-format")]
    _message_format: Vec<OsString>,
    #[arg(long = "timings")]
    _timings: bool,
}

#[derive(clap::Args)]
struct BuildArgs {
    #[arg(short = 'j', long = "jobs", allow_hyphen_values = true)]
    _jobs: Option<OsString>,
    #[arg(long = "keep-going")]
    _keep_going: bool,
    #[arg(short = 'r', long = "release")]
    _release: bool,
    #[arg(long = "profile")]
    _profile: Option<OsString>,
    #[arg(long = "target-dir")]
    _target_dir: Option<PathBuf>,
    #[arg(long = "ignore-rust-version")]
    _ignore_rust_version: bool,
}

#[derive(Deserialize)]
struct Workspace {
    packages: Vec<WorkspacePackage>,
    workspace_default_members: Vec<String>,
}

#[derive(Deserialize)]
struct WorkspacePackage {
    id: String,
    name: String,
    default_run: Option<String>,
    targets: Vec<Target>,
}

#[derive(Deserialize)]
struct Target {
    name: String,
    kind: Vec<String>,
    crate_types: Vec<String>,
}

fn name_part(spec: &str) -> &str {
    spec.rsplit_once('@')
        .or_else(|| {
            spec.rsplit_once(':')
                .filter(|(name, _)| !name.ends_with(':'))
        })
        .map_or(spec, |(name, _)| name)
}

/// Workspace package names are unique. Extract only the name component of
/// Cargo's package ID specification; the original specification (including
/// its version and source) is still passed to Cargo to validate and resolve.
fn package_name(spec: &str) -> Result<String> {
    ensure!(
        !spec.contains(['*', '?', '[', ']']),
        "cargo run does not support glob package selection"
    );
    if !spec.contains("://") {
        return Ok(name_part(spec).to_owned());
    }
    let url = url::Url::parse(spec.strip_prefix("path+").unwrap_or(spec))?;
    if let Some(fragment) = url.fragment() {
        let name = name_part(fragment);
        if name != fragment || fragment.chars().next().is_some_and(char::is_alphabetic) {
            return Ok(name.to_owned());
        }
    }
    Ok(url
        .path_segments()
        .and_then(|mut segments| segments.next_back())
        .context("package URL has no name component")?
        .to_owned())
}

impl Workspace {
    fn select<'a>(&'a self, args: &RunArgs) -> Result<(&'static str, &'a str)> {
        let package = args.package.as_deref().map(package_name).transpose()?;
        let packages = self
            .packages
            .iter()
            .filter(|p| {
                package.as_ref().map_or_else(
                    || self.workspace_default_members.contains(&p.id),
                    |name| p.name == *name,
                )
            })
            .collect::<Vec<_>>();
        ensure!(
            !packages.is_empty(),
            "cargo run selected no workspace packages"
        );
        let defaults = packages
            .iter()
            .filter_map(|p| p.default_run.as_deref())
            .collect::<Vec<_>>();
        let default = if args.bin.is_empty() && args.example.is_empty() && defaults.len() == 1 {
            defaults.first().copied()
        } else {
            None
        };
        let explicit = !args.bin.is_empty() || !args.example.is_empty();
        let mut selected = Vec::new();
        for p in packages {
            for target in &p.targets {
                let kind = if target.kind.iter().any(|k| k == "bin") {
                    "--bin"
                } else if target.kind.iter().any(|k| k == "example") {
                    "--example"
                } else {
                    continue;
                };
                let matches = if explicit {
                    if kind == "--bin" {
                        args.bin.contains(&target.name)
                    } else {
                        args.example.contains(&target.name)
                    }
                } else {
                    kind == "--bin" && default.is_none_or(|name| target.name == name)
                };
                if matches {
                    selected.push((kind, target));
                }
            }
        }
        ensure!(
            selected.len() == 1,
            "cargo run requires exactly one executable target; select --bin or --example (found {})",
            selected.len()
        );
        let (kind, target) = selected[0];
        ensure!(
            target.crate_types.iter().any(|t| t == "bin"),
            "cargo run cannot execute a library example"
        );
        Ok((kind, &target.name))
    }
}

impl RunArgs {
    fn queries(&self, toolchain: Option<&OsString>) -> (Vec<OsString>, Vec<OsString>) {
        let mut prefix = Vec::new();
        prefix.extend(toolchain.cloned());
        for directory in &self.directory {
            prefix.extend(["-C".into(), directory.clone()]);
        }
        let mut manifest = Vec::new();
        if let Some(path) = &self.manifest_path {
            manifest.extend(["--manifest-path".into(), path.as_os_str().to_owned()]);
        }
        let mut common = Vec::new();
        for config in &self.config {
            common.extend(["--config".into(), config.clone()]);
        }
        for flag in &self.unstable {
            common.extend(["-Z".into(), flag.clone()]);
        }
        for (enabled, flag) in [
            (self.lock.locked, "--locked"),
            (self.lock.offline, "--offline"),
            (self.lock.frozen, "--frozen"),
        ] {
            if enabled {
                common.push(flag.into());
            }
        }
        queries(prefix, &common, manifest)
    }

    fn features(&self) -> Vec<OsString> {
        let mut features = Vec::new();
        for value in &self.feature.features {
            features.extend(["--features".into(), value.clone()]);
        }
        for (enabled, flag) in [
            (self.feature.all_features, "--all-features"),
            (self.feature.no_default_features, "--no-default-features"),
        ] {
            if enabled {
                features.push(flag.into());
            }
        }
        features
    }

    fn informational(&self) -> bool {
        self.informational.help
            || self.informational.version
            || self.informational.list
            || self.unit_graph
            || self.package.as_deref() == Some("")
            || self
                .bin
                .iter()
                .chain(&self.example)
                .chain(&self.target)
                .any(String::is_empty)
    }
}

/// Locate a command after Cargo's global options (including their operands).
pub(super) fn command_index(args: &[OsString]) -> Option<usize> {
    let mut index = usize::from(
        args.first()
            .and_then(|a| a.to_str())
            .is_some_and(|a| a.starts_with('+')),
    );
    while let Some(value) = args.get(index)?.to_str() {
        if value == "--" {
            return None;
        }
        if !value.starts_with('-') {
            return Some(index);
        }
        if matches!(value, "--config" | "--color") {
            index += 1;
        } else if let Some(shorts) = value.strip_prefix('-').filter(|s| !s.starts_with('-')) {
            // In a short-option cluster, -C/-Z consume the remainder or the
            // next argv element; a value must not be mistaken for a command.
            if let Some((offset, flag)) =
                shorts.char_indices().find(|(_, c)| matches!(c, 'C' | 'Z'))
                && offset + flag.len_utf8() == shorts.len()
            {
                index += 1;
            }
        }
        index += 1;
    }
    None
}

fn parse(args: &[OsString], command: usize) -> Result<RunArgs> {
    let toolchain = args
        .first()
        .filter(|a| a.to_str().is_some_and(|v| v.starts_with('+')));
    RunArgs::try_parse_from(
        args.iter()
            .enumerate()
            .filter(|(i, _)| *i != command && !(*i == 0 && toolchain.is_some()))
            .map(|(_, a)| a.clone()),
    )
    .context("parse cargo run target selectors")
}

pub(super) fn project_directory(args: &[OsString], command: usize) -> Result<PathBuf> {
    let parsed = parse(args, command)?;
    super::resolve_project_directory(&parsed.directory, parsed.manifest_path.as_deref())
}

pub(super) fn plan(args: &[OsString], command: usize) -> Result<Option<Discovery>> {
    let toolchain = args
        .first()
        .filter(|a| a.to_str().is_some_and(|v| v.starts_with('+')));
    let parsed = parse(args, command)?;
    if parsed.informational() {
        return Ok(None);
    }
    ensure!(
        parsed.target.iter().collect::<BTreeSet<_>>().len() <= 1,
        "cargo run accepts a single target platform"
    );
    ensure!(
        !parsed
            .bin
            .iter()
            .chain(&parsed.example)
            .any(|s| s.contains(['*', '?', '[', ']'])),
        "cargo run does not support glob target selection"
    );
    let (metadata, config) = parsed.queries(toolchain);
    let mut workspace_request = metadata.clone();
    workspace_request.push("--no-deps".into());
    let workspace: Workspace = json(workspace_request)?;
    let (kind, name) = workspace.select(&parsed)?;
    let end = args.len() - parsed.arguments.len();
    ensure!(command < end, "invalid cargo run argument boundary");
    let mut graph = args[..end].to_vec();
    if graph.last().is_some_and(|a| a == "--") {
        graph.pop();
    }
    graph[command] = "build".into();
    if parsed.bin.is_empty() && parsed.example.is_empty() {
        graph.extend([kind.into(), name.into()]);
    }
    graph.extend(["-Zunstable-options".into(), "--unit-graph".into()]);
    Ok(Some(Discovery {
        graph,
        metadata,
        config,
        features: parsed.features(),
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cargo_launcher::runtime_profile::{
        Graph, collect, configuration, host_platform, inventory,
    };
    use std::{fs, path::Path};

    fn write(root: &Path, path: &str, body: &str) -> Result<()> {
        let path = root.join(path);
        fs::create_dir_all(path.parent().context("missing fixture parent")?)?;
        fs::write(path, body)?;
        Ok(())
    }

    fn fixture(root: &Path) -> Result<()> {
        write(
            root,
            "Cargo.toml",
            r#"
[workspace]
members = ["app", "single", "ambiguous"]
default-members = ["app"]
exclude = ["optional", "dev"]
resolver = "3"
"#,
        )?;
        write(
            root,
            "app/Cargo.toml",
            r#"
[package]
name = "app"
version = "0.1.0"
edition = "2024"
default-run = "second"
[features]
extra = ["dep:optional"]
[dependencies]
optional = { path = "../optional", optional = true }
[dev-dependencies]
dev = { path = "../dev" }
[[bin]]
name = "second"
path = "src/bin/second.rs"
required-features = ["extra"]
[[example]]
name = "library"
path = "examples/library.rs"
crate-type = ["lib"]
"#,
        )?;
        for path in [
            "app/src/main.rs",
            "app/src/bin/second.rs",
            "app/examples/demo.rs",
            "single/src/main.rs",
            "ambiguous/src/main.rs",
            "ambiguous/src/bin/other.rs",
        ] {
            write(
                root,
                path,
                "fn main() { panic!(\"graph discovery must not execute a binary\"); }",
            )?;
        }
        write(root, "app/examples/library.rs", "")?;
        for name in ["single", "ambiguous", "optional", "dev"] {
            write(
                root,
                &format!("{name}/Cargo.toml"),
                &format!("[package]\nname = \"{name}\"\nversion = \"0.1.0\"\nedition = \"2024\"\n"),
            )?;
        }
        for name in ["optional", "dev"] {
            write(root, &format!("{name}/src/lib.rs"), "")?;
            write(
                root,
                &format!("{name}/.sccache-runtime-packages"),
                &format!("lib{name}-dev\n"),
            )?;
        }
        // A selected build script is in the graph but must never execute.
        write(
            root,
            "app/build.rs",
            "fn main() { panic!(\"graph discovery must not build\"); }",
        )?;
        Ok(())
    }

    fn repository_toolchain() -> Result<OsString> {
        let pin: toml::Value = toml::from_str(include_str!("../../../rust-toolchain.toml"))?;
        let channel = pin
            .get("toolchain")
            .and_then(|toolchain| toolchain.get("channel"))
            .and_then(toml::Value::as_str)
            .context("missing repository toolchain channel")?;
        Ok(format!("+{channel}").into())
    }

    fn request(root: &Path, command: &str, extra: &[&str]) -> Result<Vec<OsString>> {
        let mut args = vec![repository_toolchain()?];
        args.extend(
            ["--color", "never", command, "--offline", "--manifest-path"].map(OsString::from),
        );
        args.push(root.join("Cargo.toml").into_os_string());
        args.extend(extra.iter().map(OsString::from));
        Ok(args)
    }

    fn compare(
        root: &Path,
        command: &str,
        actual: &[&str],
        expected: &[&str],
        packages: &[&str],
    ) -> Result<()> {
        let args = request(root, command, actual)?;
        let index = command_index(&args).context("run command index")?;
        let discovery = plan(&args, index)?.context("run discovery plan")?;
        let mut expected = request(root, "build", expected)?;
        expected.extend(["-Zunstable-options".into(), "--unit-graph".into()]);
        let want: serde_json::Value = json(expected)?;
        let got: serde_json::Value = json(discovery.graph.clone())?;
        assert_eq!(got, want);
        let graph: Graph = serde_json::from_value(got)?;
        assert_eq!(graph.roots.len(), 1);
        let metadata = inventory(
            &graph,
            discovery.metadata,
            &discovery.features,
            &host_platform(&args)?,
        )?;
        assert_eq!(
            collect(&graph, &metadata, configuration(discovery.config)?.as_ref())?,
            packages.iter().map(|p| (*p).to_owned()).collect()
        );
        Ok(())
    }

    #[test]
    fn real_cargo_run_selects_exact_build_graph_and_native_packages() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let root = directory.path();
        fixture(root)?;
        compare(
            root,
            "run",
            &[
                "--features",
                "extra",
                "--config",
                "sccache-runtime.packages=['qemu-user']",
                "--",
                "--help",
                "--config",
                "sccache-runtime.packages=['not-a-package']",
                "--manifest-path",
                "not-a-manifest",
            ],
            &[
                "--features",
                "extra",
                "--bin",
                "second",
                "--config",
                "sccache-runtime.packages=['qemu-user']",
            ],
            &["liboptional-dev", "qemu-user"],
        )?;
        compare(
            root,
            "r",
            &[
                "--bin=app",
                "argument",
                "--help",
                "--manifest-path",
                "not-a-manifest",
            ],
            &["--bin=app"],
            &[],
        )?;
        compare(
            root,
            "run",
            &["-papp@0.1", "--example", "demo"],
            &["-papp@0.1", "--example", "demo"],
            &["libdev-dev"],
        )?;
        compare(
            root,
            "run",
            &["-psingle"],
            &["-psingle", "--bin", "single"],
            &[],
        )?;
        let spec = format!("path+file://{}#single@0.1.0", root.join("single").display());
        compare(
            root,
            "run",
            &[
                "-p",
                &spec,
                "--target",
                "x86_64-unknown-linux-gnu",
                "--config",
                "build.jobs=1",
            ],
            &[
                "-p",
                &spec,
                "--target",
                "x86_64-unknown-linux-gnu",
                "--config",
                "build.jobs=1",
                "--bin",
                "single",
            ],
            &[],
        )?;
        Ok(())
    }

    #[test]
    fn real_cargo_run_rejects_ambiguous_library_and_disabled_targets() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let root = directory.path();
        fixture(root)?;
        for extra in [
            &["-p", "ambiguous"][..],
            &["--example", "library"],
            &["--bin", "app", "--example", "demo"],
            &["--bin", "*"],
            &[
                "--target",
                "x86_64-unknown-linux-gnu",
                "--target",
                "aarch64-unknown-linux-gnu",
            ],
        ] {
            let args = request(root, "run", extra)?;
            assert!(
                plan(&args, command_index(&args).context("run command")?).is_err(),
                "{extra:?}"
            );
        }
        let args = request(root, "run", &[])?;
        let plan = plan(&args, command_index(&args).context("run command")?)?
            .context("default-run plan")?;
        assert!(
            json::<Graph>(plan.graph).is_err(),
            "required features must not be silently skipped"
        );
        Ok(())
    }

    #[test]
    fn project_directory_ignores_application_selectors_and_accepts_short_manifest() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let root = directory.path();
        fixture(root)?;
        let args = request(
            root,
            "run",
            &[
                "--features",
                "extra",
                "input",
                "--manifest-path",
                "missing",
                "-C",
                "missing",
            ],
        )?;
        assert_eq!(
            project_directory(&args, command_index(&args).context("run command")?)?,
            root.canonicalize()?
        );
        let args = vec![
            repository_toolchain()?,
            "-Zunstable-options".into(),
            "-C".into(),
            root.as_os_str().to_owned(),
            "r".into(),
            "-mapp/Cargo.toml".into(),
            "--".into(),
            "--manifest-path".into(),
            "missing".into(),
        ];
        assert_eq!(
            project_directory(&args, command_index(&args).context("run alias")?)?,
            root.join("app").canonicalize()?
        );
        let args = ["-vZ", "unstable-options", "run", "--help"].map(OsString::from);
        assert_eq!(command_index(&args), Some(2));
        Ok(())
    }

    #[test]
    fn informational_run_does_not_query_workspace() -> Result<()> {
        for args in [
            &["run", "--help"][..],
            &["r", "--bin"],
            &["run", "--package"],
            &["run", "--example"],
            &["run", "--unit-graph"],
        ] {
            let args = args.iter().map(OsString::from).collect::<Vec<_>>();
            assert!(plan(&args, 0)?.is_none());
        }
        Ok(())
    }
}
