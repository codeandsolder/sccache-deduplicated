//! Native package declarations inherited from Cargo's selected compilation units.
use super::cargo_command;
use anyhow::{Context, Result, ensure};
use serde::Deserialize;
use std::{
    collections::{BTreeMap, BTreeSet},
    ffi::OsString,
    fs,
    io::{self, Write},
    path::{Path, PathBuf},
    process::Command,
};

const DECLARATION: &str = ".sccache-runtime-packages";

#[derive(Deserialize)]
struct Graph {
    version: u32,
    units: Vec<Unit>,
}

#[derive(Deserialize)]
struct Unit {
    pkg_id: String,
    features: Vec<String>,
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
fn discovery_args(args: &[OsString]) -> Option<(Vec<OsString>, Vec<OsString>)> {
    let mut prefix = Vec::new();
    let mut metadata = Vec::new();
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
            | "run"
            | "r"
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
    prefix.extend([
        "metadata".into(),
        "--format-version=1".into(),
        "--all-features".into(),
    ]);
    prefix.extend(metadata);
    Some((graph, prefix))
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

fn collect(graph: Graph, metadata: Metadata) -> Result<BTreeSet<String>> {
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

pub(super) fn run(args: &[OsString]) -> Result<i32> {
    if let Some((graph, metadata)) = discovery_args(args) {
        let declarations = collect(json(graph)?, json(metadata)?)?;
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
            Graph {
                version: 1,
                units: vec![Unit {
                    pkg_id: "active".to_owned(),
                    features: Vec::new(),
                }],
            },
            Metadata {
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
            let name = path.file_name().unwrap().to_string_lossy();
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
        let (graph, metadata) = discovery_args(&args).context("expected check plan")?;
        assert_eq!(
            collect(json(graph)?, json(metadata)?)?,
            BTreeSet::from(["libfontconfig-dev".to_owned()])
        );
        Ok(())
    }

    #[test]
    fn graph_preserves_build_selection_and_excludes_application_arguments() {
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
        let (graph, metadata) = discovery_args(&args).unwrap();
        assert_eq!(
            graph,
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
            metadata,
            [
                "+nightly",
                "metadata",
                "--format-version=1",
                "--all-features",
                "--locked"
            ]
            .map(OsString::from)
        );
        assert!(discovery_args(&["metadata".into()]).is_none());
    }
}
