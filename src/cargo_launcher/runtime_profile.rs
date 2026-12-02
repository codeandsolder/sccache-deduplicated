//! Native package declarations inherited from Cargo's selected compilation units.
mod run;

use super::cargo_command;
use anyhow::{Context, Result, ensure};
use serde::Deserialize;
use std::{
    collections::{BTreeMap, BTreeSet},
    ffi::{OsStr, OsString},
    fs,
    io::{self, Write},
    os::unix::ffi::OsStrExt,
    path::{Path, PathBuf},
    process::Command,
};

const DECLARATION: &str = ".sccache-runtime-packages";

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
    let output = cargo_command(args)?.output()?;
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
    features: Vec<OsString>,
}

fn discovery_args(args: &[OsString]) -> Option<Discovery> {
    let mut prefix = Vec::new();
    let mut metadata = Vec::new();
    let mut features = Vec::new();
    let mut command = None;
    let mut index = 0;
    while let Some(arg) = args.get(index) {
        let value = arg.to_str()?;
        if value == "--" {
            break;
        }
        if matches!(
            value,
            "--help" | "-h" | "--version" | "-V" | "--list" | "--unit-graph"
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
        if matches!(value, "-C" | "--manifest-path" | "--config" | "-Z") {
            let operand = args.get(index + 1)?;
            if value == "-C" {
                prefix.extend([arg.clone(), operand.clone()]);
            } else {
                metadata.extend([arg.clone(), operand.clone()]);
            }
            index += 2;
            continue;
        }
        if value.starts_with("-C") {
            prefix.push(arg.clone());
            index += 1;
            continue;
        }
        if value.starts_with("-Z")
            || value.starts_with("--manifest-path=")
            || value.starts_with("--config=")
            || matches!(value, "--locked" | "--offline" | "--frozen")
        {
            metadata.push(arg.clone());
            index += 1;
            continue;
        }
        if command.is_none() && !value.starts_with('-') {
            command = Some(value);
        }
        index += 1;
    }
    let command = command?;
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
    prefix.extend(["metadata".into(), "--format-version=1".into()]);
    prefix.extend(metadata);
    Some(Discovery {
        graph,
        metadata: prefix,
        features,
    })
}

fn read_declaration(path: &Path, declarations: &mut BTreeSet<String>) -> Result<()> {
    match fs::read_to_string(path) {
        Ok(content) => {
            declarations.extend(content.lines().map(str::to_owned));
            Ok(())
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound && !path.is_symlink() => Ok(()),
        Err(error) => {
            Err(error).with_context(|| format!("read runtime declaration {}", path.display()))
        }
    }
}

fn repository_root(directory: &Path) -> Result<Option<PathBuf>> {
    let output = Command::new("git")
        .args(["rev-parse", "--show-toplevel"])
        .current_dir(directory)
        .output()?;
    if !output.status.success() {
        return Ok(None);
    }
    let path = String::from_utf8(output.stdout)?;
    Ok(Some(PathBuf::from(path.trim_end_matches('\n'))))
}

fn collect(graph: &Graph, metadata: &Metadata) -> Result<BTreeSet<String>> {
    ensure!(graph.version == 1, "unsupported Cargo unit graph version");
    let packages: BTreeMap<_, _> = metadata.packages.iter().map(|p| (&p.id, p)).collect();
    let mut declarations = BTreeSet::new();
    let mut paths = BTreeSet::new();
    let active: BTreeSet<_> = graph.units.iter().map(|unit| &unit.pkg_id).collect();
    for id in active {
        let package = packages
            .get(id)
            .with_context(|| format!("missing Cargo metadata for {id}"))?;
        let directory = package
            .manifest_path
            .parent()
            .context("missing package directory")?;
        // Registry packages can declare their own requirements, but must
        // never inherit an unrelated Git repository surrounding CARGO_HOME.
        paths.insert(directory.join(DECLARATION));
        if (package.source.is_none()
            || package
                .source
                .as_deref()
                .is_some_and(|s| s.starts_with("git+")))
            && let Some(root) = repository_root(directory)?
        {
            paths.insert(root.join(DECLARATION));
        }
        if let Some(value) = package.metadata.get("sccache-runtime") {
            let required = value
                .get("packages")
                .and_then(serde_json::Value::as_array)
                .context("package.metadata.sccache-runtime.packages must be an array")?;
            for entry in required {
                let entry = entry
                    .as_str()
                    .context("runtime package declaration must be a string")?;
                ensure!(
                    !entry.contains(['\n', '\r']),
                    "runtime package declaration must be one line"
                );
                declarations.insert(entry.to_owned());
            }
        }
        // Reviewed mapping for the published fontconfig sys crate. Its
        // Linux build script queries pkg-config rather than vendoring it.
        if package.name == "yeslogic-fontconfig-sys"
            && package.source.as_deref()
                == Some("registry+https://github.com/rust-lang/crates.io-index")
            && semver::Version::parse(&package.version)?.major == 6
        {
            let dynamically_loaded = std::env::var_os("RUST_FONTCONFIG_DLOPEN").is_some()
                || graph
                    .units
                    .iter()
                    .filter(|unit| &unit.pkg_id == id)
                    .all(|unit| unit.features.iter().any(|feature| feature == "dlopen"));
            if dynamically_loaded {
                declarations.insert("libfontconfig1".to_owned());
            } else {
                declarations.insert("libfontconfig-dev".to_owned());
            }
        }
    }
    for path in paths {
        read_declaration(&path, &mut declarations)?;
    }
    Ok(declarations)
}

#[cfg(feature = "dist-client")]
pub fn native_declarations(
    graph: &sccache_rust_build::Graph,
    planner: &sccache_rust_build::Planner<'_>,
) -> Result<BTreeSet<String>> {
    let inventory = Metadata {
        packages: graph
            .packages
            .iter()
            .enumerate()
            .map(|(index, manifest)| {
                Ok(Package {
                    id: index.to_string(),
                    name: manifest.package.name.clone(),
                    version: manifest.package.version.to_string(),
                    source: graph.sources[index].clone(),
                    manifest_path: manifest.root.join("Cargo.toml"),
                    metadata: serde_json::to_value(&manifest.metadata)?,
                })
            })
            .collect::<Result<_>>()?,
    };
    let active = Graph {
        version: 1,
        // The native planner has already reduced the graph to its active
        // closure. Package collection does not inspect executable roots.
        roots: Vec::new(),
        units: planner
            .active_units()
            .map(|index| {
                let unit = &graph.units[index];
                Unit {
                    pkg_id: unit.package.to_string(),
                    features: unit.features.iter().cloned().collect(),
                    platform: None,
                }
            })
            .collect(),
    };
    collect(&active, &inventory)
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
    let output = cargo_command(query)?.output()?;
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
    let directory = if let Some(index) = run::command_index(args)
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

pub(super) fn run(args: &[OsString]) -> Result<i32> {
    let run_index =
        run::command_index(args).filter(|&index| matches!(args[index].to_str(), Some("run" | "r")));
    let discovery = if let Some(index) = run_index {
        run::plan(args, index)?
    } else {
        discovery_args(args)
    };
    if let Some(discovery) = discovery {
        let graph: Graph = json(discovery.graph)?;
        if run_index.is_some() {
            ensure!(
                graph.roots.len() == 1,
                "cargo run requires a single executable build root"
            );
        }
        let host = host_platform(args)?;
        let metadata = inventory(&graph, discovery.metadata, &discovery.features, &host)?;
        let declarations = collect(&graph, &metadata)?;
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
        let args = vec![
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
            collect(&graph, &metadata)?,
            BTreeSet::from(["libfontconfig-dev".to_owned()])
        );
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
