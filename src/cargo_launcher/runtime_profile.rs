//! Stock Cargo unit-graph adapter for runtime package discovery.
mod run;
#[cfg(test)]
mod test_support;

use super::{cargo_command, command_index, fix::FixInvocation};
#[cfg(test)]
use crate::runtime_requirements::DECLARATION;
use crate::runtime_requirements::{
    Requirements, RuntimeConfiguration, active_packages, repository_root,
};
use anyhow::{Context, Result, ensure};
use serde::Deserialize;
use std::{
    collections::{BTreeMap, BTreeSet},
    ffi::{OsStr, OsString},
    fs,
    io::{self, Write},
    os::unix::ffi::OsStrExt,
    path::{Path, PathBuf},
};

#[derive(Deserialize)]
struct Graph {
    version: u32,
    units: Vec<Unit>,
    roots: Vec<usize>,
}

#[derive(Deserialize)]
struct Unit {
    pkg_id: String,
    features: Vec<String>,
    platform: Option<String>,
}

#[derive(Deserialize)]
struct Metadata {
    packages: Vec<Package>,
}

#[derive(Deserialize)]
struct Package {
    id: String,
    name: String,
    version: String,
    source: Option<String>,
    manifest_path: PathBuf,
    metadata: serde_json::Value,
}

fn json<T: serde::de::DeserializeOwned>(args: Vec<OsString>) -> Result<T> {
    let output = cargo_command(args, None)?.output()?;
    ensure!(
        output.status.success(),
        "Cargo runtime dependency discovery failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    serde_json::from_slice(&output.stdout).context("decode Cargo dependency discovery output")
}

/// Preserve Cargo's actual build selectors for the unit graph. For metadata
/// only retain options which affect the workspace, sources and lock policy;
/// its broader package inventory is joined against the exact unit IDs.
struct Discovery {
    graph: Vec<OsString>,
    metadata: Vec<OsString>,
    config: Vec<OsString>,
    features: Vec<OsString>,
}

// Ask the selected Cargo itself to merge configuration files and CLI
// overrides. Both queries use the same invocation directory and options.
fn queries(
    prefix: Vec<OsString>,
    common: &[OsString],
    manifest: Vec<OsString>,
) -> (Vec<OsString>, Vec<OsString>) {
    let mut metadata = prefix.clone();
    metadata.extend(["metadata".into(), "--format-version=1".into()]);
    metadata.extend(manifest);
    metadata.extend_from_slice(common);
    let mut config = prefix;
    config.extend([
        "config".into(),
        "get".into(),
        "--format=json-value".into(),
        "-Zunstable-options".into(),
    ]);
    config.extend_from_slice(common);
    (metadata, config)
}

#[derive(Deserialize)]
struct CargoConfiguration {
    #[serde(rename = "sccache-runtime")]
    runtime: Option<RuntimeConfiguration>,
}

fn configuration(args: Vec<OsString>) -> Result<Option<RuntimeConfiguration>> {
    Ok(json::<CargoConfiguration>(args)?.runtime)
}

pub(super) struct DirectoryQueries {
    pub(super) metadata: Vec<OsString>,
    pub(super) config: Vec<OsString>,
    pub(super) target_dir: Option<OsString>,
    pub(super) end: usize,
    pub(super) cli_config: bool,
}

struct Selection {
    queries: DirectoryQueries,
    features: Vec<OsString>,
}

// Skip output-only selectors without mistaking their operands for Cargo
// configuration switches. Capture --target-dir for metadata's directory query.
fn output_selector(args: &[OsString], index: usize) -> Option<(Option<OsString>, usize)> {
    let value = args.get(index)?.to_str()?;
    let selected = match value {
        "--target-dir" => (Some(args.get(index + 1)?.clone()), 2),
        "--color" | "--jobs" | "-j" | "--profile" | "--message-format" | "--artifact-dir"
        | "--out-dir" | "--exclude" => {
            args.get(index + 1)?;
            (None, 2)
        }
        _ => value
            .strip_prefix("--target-dir=")
            .map_or((None, 0), |path| (Some(path.into()), 1)),
    };
    Some(selected)
}

fn select(args: &[OsString]) -> Option<Selection> {
    let mut prefix = Vec::new();
    let mut common = Vec::new();
    let mut manifest = Vec::new();
    let mut features = Vec::new();
    let mut target_dir = None;
    let mut cli_config = false;
    let mut index = 0;
    while let Some(arg) = args.get(index) {
        let value = arg.to_str()?;
        if value == "--" {
            break;
        }
        if matches!(
            value,
            "--help" | "-h" | "--version" | "-V" | "--list" | "--unit-graph" | "--explain"
        ) {
            return None;
        }
        if index == 0 && value.starts_with('+') {
            prefix.push(arg.clone());
            index += 1;
            continue;
        }
        if matches!(value, "--features" | "-F") {
            features.extend([arg.clone(), args.get(index + 1)?.clone()]);
            index += 2;
            continue;
        }
        if value.starts_with("--features=")
            || value.starts_with("-F")
            || matches!(value, "--all-features" | "--no-default-features")
        {
            features.push(arg.clone());
            index += 1;
            continue;
        }
        let (selected, consumed) = output_selector(args, index)?;
        if consumed != 0 {
            if let Some(selected) = selected {
                target_dir = Some(selected);
            }
            index += consumed;
            continue;
        }
        if matches!(value, "-C" | "--manifest-path" | "-m" | "--config" | "-Z") {
            let operand = args.get(index + 1)?;
            if value == "-C" {
                prefix.extend([arg.clone(), operand.clone()]);
            } else if matches!(value, "--manifest-path" | "-m") {
                manifest.extend([arg.clone(), operand.clone()]);
            } else {
                cli_config |= value == "--config";
                common.extend([arg.clone(), operand.clone()]);
            }
            index += 2;
            continue;
        }
        if value.starts_with("-C") {
            prefix.push(arg.clone());
            index += 1;
            continue;
        }
        if value.starts_with("--manifest-path=") || value.starts_with("-m") {
            manifest.push(arg.clone());
            index += 1;
            continue;
        }
        if value.starts_with("-Z")
            || value.starts_with("--config=")
            || matches!(value, "--locked" | "--offline" | "--frozen")
        {
            cli_config |= value.starts_with("--config=");
            common.push(arg.clone());
            index += 1;
            continue;
        }
        index += 1;
    }
    let (metadata, config) = queries(prefix, &common, manifest);
    Some(Selection {
        queries: DirectoryQueries {
            metadata,
            config,
            target_dir,
            end: index,
            cli_config,
        },
        features,
    })
}

pub(super) fn directory_queries(args: &[OsString]) -> Result<Option<DirectoryQueries>> {
    let Some(command) = command_index(args) else {
        return Ok(None);
    };
    match args[command].to_str() {
        Some("run" | "r") => run::directory_queries(args, command),
        Some(
            "build" | "b" | "check" | "c" | "test" | "t" | "bench" | "clippy" | "doc" | "rustdoc"
            | "rustc" | "fix" | "clean" | "metadata" | "nextest",
        ) => Ok(select(args).map(|selection| selection.queries)),
        // Arbitrary external commands own their argument grammar. They
        // still inherit an explicitly selected workspace template.
        _ => Ok(None),
    }
}

fn discovery_args(args: &[OsString]) -> Option<Discovery> {
    let command = args.get(command_index(args)?)?.to_str()?;
    if !matches!(
        command,
        "build"
            | "b"
            | "check"
            | "c"
            | "test"
            | "t"
            | "bench"
            | "clippy"
            | "doc"
            | "rustdoc"
            | "rustc"
    ) {
        return None;
    }
    let mut graph: Vec<_> = args
        .iter()
        .take_while(|arg| *arg != "--")
        .cloned()
        .collect();
    graph.extend(["-Zunstable-options".into(), "--unit-graph".into()]);
    let Selection { queries, features } = select(args)?;
    Some(Discovery {
        graph,
        metadata: queries.metadata,
        config: queries.config,
        features,
    })
}

fn collect(
    graph: &Graph,
    metadata: &Metadata,
    config: Option<&RuntimeConfiguration>,
) -> Result<BTreeSet<String>> {
    ensure!(graph.version == 1, "unsupported Cargo unit graph version");
    let packages: BTreeMap<_, _> = metadata.packages.iter().map(|p| (&p.id, p)).collect();
    let mut requirements = Requirements::default();
    requirements.add_configuration(config)?;
    let active = active_packages(graph.units.iter().map(|unit| {
        (
            &unit.pkg_id,
            unit.features.iter().any(|feature| feature == "dlopen"),
        )
    }));
    let force_dlopen = std::env::var_os("RUST_FONTCONFIG_DLOPEN").is_some();
    for (id, dlopen) in active {
        let package = packages
            .get(id)
            .with_context(|| format!("missing Cargo metadata for {id}"))?;
        let directory = package
            .manifest_path
            .parent()
            .context("missing package directory")?;
        let source = package.source.as_deref();
        // Registry packages must not inherit an unrelated repository around CARGO_HOME.
        let repository = if source.is_none_or(|source| source.starts_with("git+")) {
            repository_root(directory)?
        } else {
            None
        };
        requirements.add_paths(directory, repository.as_deref());
        if let Some(value) = package.metadata.get("sccache-runtime") {
            let entries = value
                .get("packages")
                .and_then(serde_json::Value::as_array)
                .context("package.metadata.sccache-runtime.packages must be an array")?;
            requirements.add_metadata(entries.iter().map(serde_json::Value::as_str))?;
        }
        requirements.add_fontconfig(
            &package.name,
            source,
            semver::Version::parse(&package.version)?.major,
            force_dlopen || dlopen,
        );
    }
    requirements.finish()
}

fn host_platform(args: &[OsString]) -> Result<String> {
    let mut query = Vec::new();
    if let Some(first) = args
        .first()
        .filter(|arg| arg.to_str().is_some_and(|s| s.starts_with('+')))
    {
        query.push(first.clone());
    }
    query.push("-vV".into());
    let output = cargo_command(query, None)?.output()?;
    ensure!(
        output.status.success(),
        "query selected Cargo host platform"
    );
    let version = String::from_utf8(output.stdout)?;
    version
        .lines()
        .find_map(|line| line.strip_prefix("host: "))
        .map(str::to_owned)
        .context("Cargo did not report its host platform")
}

fn inventory(
    graph: &Graph,
    mut metadata: Vec<OsString>,
    features: &[OsString],
    host: &str,
) -> Result<Metadata> {
    let platforms: BTreeSet<_> = graph
        .units
        .iter()
        .map(|unit| unit.platform.as_deref().unwrap_or(host))
        .collect();
    for platform in platforms {
        metadata.extend(["--filter-platform".into(), platform.into()]);
    }
    let complete = |inventory: &Metadata| {
        let ids: BTreeSet<_> = inventory
            .packages
            .iter()
            .map(|package| &package.id)
            .collect();
        graph.units.iter().all(|unit| ids.contains(&unit.pkg_id))
    };
    let mut selected = metadata.clone();
    selected.extend_from_slice(features);
    // Cargo metadata has no -p selector. Usually the invocation's feature
    // switches resolve every active unit directly. Only broaden the feature
    // inventory when a different workspace member's graph requires it.
    if let Ok(inventory) = json::<Metadata>(selected)
        && complete(&inventory)
    {
        return Ok(inventory);
    }
    metadata.push("--all-features".into());
    let inventory = json(metadata)?;
    ensure!(
        complete(&inventory),
        "Cargo metadata does not contain all active compilation units"
    );
    Ok(inventory)
}

fn resolve_project_directory(directories: &[OsString], manifest: Option<&Path>) -> Result<PathBuf> {
    let mut directory = std::env::current_dir()?;
    for next in directories {
        directory = fs::canonicalize(directory.join(next))?;
        ensure!(directory.is_dir(), "Cargo -C does not name a directory");
    }
    if let Some(manifest) = manifest {
        let manifest = fs::canonicalize(directory.join(manifest))?;
        ensure!(manifest.is_file(), "Cargo manifest does not name a file");
        directory = manifest
            .parent()
            .context("Cargo manifest has no parent directory")?
            .to_path_buf();
    }
    Ok(directory)
}

/// The managed runtime and graph discovery must agree on directory selection.
/// Run arguments after the first positional operand are application arguments,
/// even without an explicit `--` delimiter.
pub(super) fn project_directory(args: &[OsString]) -> Result<i32> {
    let directory = if let Some(index) = command_index(args)
        && matches!(args[index].to_str(), Some("run" | "r"))
    {
        run::project_directory(args, index)?
    } else {
        let mut directories = Vec::new();
        let mut manifest = None;
        let mut remaining = args.iter();
        while let Some(arg) = remaining.next() {
            let bytes = arg.as_bytes();
            match bytes {
                b"--" => break,
                b"-C" => directories.push(
                    remaining
                        .next()
                        .context("missing Cargo -C directory")?
                        .clone(),
                ),
                b"--manifest-path" | b"-m" => {
                    manifest = Some(Path::new(
                        remaining.next().context("missing Cargo manifest path")?,
                    ));
                }
                _ => {
                    if let Some(path) = bytes.strip_prefix(b"-C") {
                        directories.push(OsStr::from_bytes(path).to_owned());
                    } else if let Some(path) = bytes
                        .strip_prefix(b"--manifest-path=")
                        .or_else(|| bytes.strip_prefix(b"-m"))
                    {
                        manifest = Some(Path::new(OsStr::from_bytes(path)));
                    }
                }
            }
        }
        resolve_project_directory(&directories, manifest)?
    };
    let mut output = io::stdout().lock();
    output.write_all(directory.as_os_str().as_bytes())?;
    output.write_all(b"\n")?;
    Ok(0)
}

fn plan(args: &[OsString], run_index: Option<usize>) -> Result<Option<Discovery>> {
    if let Some(index) = run_index {
        run::plan(args, index)
    } else if let Some(fix) = FixInvocation::parse(args)? {
        Ok(discovery_args(&fix.graph_args()))
    } else {
        Ok(discovery_args(args))
    }
}

pub(super) fn run(args: &[OsString]) -> Result<i32> {
    let run_index =
        command_index(args).filter(|&index| matches!(args[index].to_str(), Some("run" | "r")));
    if let Some(discovery) = plan(args, run_index)? {
        let graph: Graph = json(discovery.graph)?;
        if run_index.is_some() {
            ensure!(
                graph.roots.len() == 1,
                "cargo run requires a single executable build root"
            );
        }
        let host = host_platform(args)?;
        let metadata = inventory(&graph, discovery.metadata, &discovery.features, &host)?;
        let declarations = collect(&graph, &metadata, configuration(discovery.config)?.as_ref())?;
        let mut output = io::stdout().lock();
        for declaration in declarations {
            writeln!(output, "{declaration}")?;
        }
    }
    Ok(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::process::Command;

    #[test]
    fn exact_graph_excludes_inactive_dependencies() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let root = directory.path();
        for name in ["active", "inactive"] {
            fs::create_dir(root.join(name))?;
            fs::write(
                root.join(name).join(DECLARATION),
                format!("lib{name}-dev\n"),
            )?;
        }
        let package = |name: &str| Package {
            id: name.to_owned(),
            name: name.to_owned(),
            version: "1.0.0".to_owned(),
            source: Some("registry+fixture".to_owned()),
            manifest_path: root.join(name).join("Cargo.toml"),
            metadata: serde_json::json!({"sccache-runtime":{"packages":["pkg-config"]}}),
        };
        let declarations = collect(
            &Graph {
                version: 1,
                roots: vec![0],
                units: vec![Unit {
                    pkg_id: "active".to_owned(),
                    features: Vec::new(),
                    platform: None,
                }],
            },
            &Metadata {
                packages: vec![package("active"), package("inactive")],
            },
            None,
        )?;
        assert_eq!(
            declarations,
            BTreeSet::from(["libactive-dev".to_owned(), "pkg-config".to_owned()])
        );
        Ok(())
    }

    #[test]
    fn actual_cargo_graph_inherits_transitive_repository_declaration() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let root = directory.path();
        for (name, dependencies) in [
            (
                "app",
                "[dependencies]\nbridge = { path = \"../bridge\" }\nunused = { path = \"../unused\", optional = true }",
            ),
            (
                "bridge",
                "[dependencies]\nleaf = { path = \"../native/leaf\" }",
            ),
            ("native/leaf", ""),
            ("unused", ""),
        ] {
            let path = root.join(name);
            fs::create_dir_all(path.join("src"))?;
            fs::write(path.join("src/lib.rs"), "")?;
            let name = path
                .file_name()
                .context("missing fixture name")?
                .to_string_lossy();
            fs::write(
                path.join("Cargo.toml"),
                format!(
                    "[package]\nname = \"{name}\"\nversion = \"0.1.0\"\nedition = \"2024\"\n{dependencies}\n"
                ),
            )?;
        }
        let status = Command::new("git")
            .args(["init", "-q"])
            .current_dir(root.join("native"))
            .status()?;
        ensure!(status.success(), "initialize dependency repository");
        fs::write(root.join("native").join(DECLARATION), "libfontconfig-dev\n")?;
        fs::write(root.join("unused").join(DECLARATION), "libunused-dev\n")?;
        fs::create_dir(root.join("app/.cargo"))?;
        fs::write(
            root.join("app/.cargo/config.toml"),
            "[sccache-runtime]\npackages = ['qemu-user']\n",
        )?;
        let args = vec![
            "-Zunstable-options".into(),
            "-C".into(),
            root.join("app").into_os_string(),
            "--config".into(),
            "sccache-runtime.packages=['ripgrep','ripgrep']".into(),
            "check".into(),
            "--offline".into(),
            "--manifest-path".into(),
            root.join("app/Cargo.toml").into_os_string(),
        ];
        let discovery = discovery_args(&args).context("expected check plan")?;
        let graph: Graph = json(discovery.graph)?;
        let metadata = inventory(
            &graph,
            discovery.metadata,
            &discovery.features,
            &host_platform(&args)?,
        )?;
        assert_eq!(
            collect(&graph, &metadata, configuration(discovery.config)?.as_ref())?,
            ["libfontconfig-dev", "qemu-user", "ripgrep"]
                .map(str::to_owned)
                .into_iter()
                .collect::<BTreeSet<_>>()
        );
        Ok(())
    }

    #[test]
    fn fix_discovery_preserves_dependencies_without_editing_sources() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let root = directory.path();
        test_support::fixture(root)?;
        let manifest = root.join("app/Cargo.toml");
        let body = fs::read_to_string(&manifest)?.replace("2024", "2021");
        fs::write(&manifest, &body)?;
        let source = root.join("app/src/main.rs");
        let original = "fn main() { let mut value = 1; }";
        fs::write(&source, original)?;
        for (command, options, expected) in [
            ("fix", vec!["--bin=app", "--allow-dirty"], vec![]),
            (
                "fix",
                vec!["--edition", "--allow-dirty"],
                vec!["libdev-dev"],
            ),
            ("fix", vec!["--edition", "--bin=app"], vec![]),
            (
                "fix",
                vec!["--all-targets", "-Zavoid-dev-deps"],
                vec!["libdev-dev"],
            ),
            (
                "clippy",
                vec![
                    "--fix",
                    "--workspace",
                    "--all-targets",
                    "--all-features",
                    "--allow-dirty",
                    "--no-deps",
                    "--",
                    "-Wclippy::let_and_return",
                ],
                vec!["libdev-dev", "liboptional-dev"],
            ),
        ] {
            let args = test_support::request(root, command, &options)?;
            let discovery = plan(&args, None)?.context("expected fix discovery plan")?;
            let graph: Graph = json(discovery.graph)?;
            let metadata = inventory(
                &graph,
                discovery.metadata,
                &discovery.features,
                &host_platform(&args)?,
            )?;
            assert_eq!(
                collect(&graph, &metadata, configuration(discovery.config)?.as_ref())?,
                expected
                    .into_iter()
                    .map(str::to_owned)
                    .collect::<BTreeSet<_>>(),
                "{command} {options:?}",
            );
            assert_eq!(fs::read_to_string(&manifest)?, body);
            assert_eq!(fs::read_to_string(&source)?, original);
        }
        Ok(())
    }

    #[test]
    fn graph_preserves_build_selection_and_excludes_application_arguments() -> Result<()> {
        let args = [
            "+nightly",
            "test",
            "--locked",
            "-p",
            "foo",
            "--features",
            "a",
            "--target",
            "x",
            "--",
            "--help",
        ]
        .map(OsString::from);
        let discovery = discovery_args(&args).context("expected discovery arguments")?;
        assert_eq!(
            discovery.graph,
            [
                "+nightly",
                "test",
                "--locked",
                "-p",
                "foo",
                "--features",
                "a",
                "--target",
                "x",
                "-Zunstable-options",
                "--unit-graph"
            ]
            .map(OsString::from)
        );
        assert_eq!(
            discovery.metadata,
            ["+nightly", "metadata", "--format-version=1", "--locked"].map(OsString::from)
        );
        assert_eq!(discovery.features, ["--features", "a"].map(OsString::from));
        assert!(discovery_args(&["metadata".into()]).is_none());
        Ok(())
    }
}
