//! Workspace metadata is a consumer-facing graph, not a byte-for-byte copy of
//! another frontend's incidental JSON layout.
use anyhow::{Context, Result};
use sccache_rust_build::{
    PackageMetadata, Registries, WorkspaceMetadata, WorkspaceSnapshot, workspace_metadata,
};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    path::{Path, PathBuf},
};

fn package(root: &Path, name: &str, body: &str) -> Result<()> {
    fs::create_dir_all(root.join("src"))?;
    fs::write(root.join("src/lib.rs"), "")?;
    fs::write(
        root.join("Cargo.toml"),
        format!(
            "[package]\nname={name:?}\nversion.workspace=true\nedition.workspace=true\n{body}\n"
        ),
    )?;
    Ok(())
}

fn fixture(root: &Path) -> Result<()> {
    fs::write(
        root.join("Cargo.toml"),
        r"
[package]
name='root'
version='1.0.0'
edition='2024'
[workspace]
members=['members/z','members/a']
default-members=['members/a']
resolver='3'
[workspace.package]
version='1.0.0'
edition='2024'
readme='README.txt'
license-file='LICENSE'
authors=['A: B','C']
keywords=['two','one']
categories=['development-tools']
publish=false
[workspace.dependencies]
leaf={path='leaf'}
",
    )?;
    fs::create_dir(root.join("src"))?;
    fs::write(root.join("src/lib.rs"), "")?;
    fs::write(root.join("README.txt"), "readme")?;
    fs::write(root.join("LICENSE"), "license")?;
    package(
        &root.join("members/z"),
        "z",
        r"
readme.workspace=true
license-file.workspace=true
authors.workspace=true
keywords.workspace=true
categories.workspace=true
publish.workspace=true
[dependencies]
leaf.workspace=true
root={path='../..'}
branch-dep={git='https://example.invalid/repo',branch='feature/branch'}
optional-dep={package='a',path='../a',optional=true}
hidden={package='a',path='../a',optional=true}
[features]
use-it=['optional-dep']
activate=['dep:hidden']
[lib]
crate-type=['cdylib','rlib']
",
    )?;
    package(&root.join("members/a"), "a", "")?;
    package(&root.join("leaf"), "leaf", "")?;
    fs::write(
        root.join("leaf/Cargo.toml"),
        "[package]\nname=\"leaf\"\nedition=\"2024\"\n",
    )?;
    fs::write(root.join("members/a/README.md"), "automatic")?;
    fs::create_dir_all(root.join("members/z/examples"))?;
    fs::write(root.join("members/z/examples/sample.rs"), "fn main() {}")?;
    fs::write(root.join("members/z/build.rs"), "fn main() {}")?;
    Ok(())
}

fn check_package_identity(metadata: &WorkspaceMetadata, root: &Path, default: &str) {
    assert_eq!(metadata.workspace_root, root);
    assert_eq!(metadata.target_directory, root.join("target"));
    assert_eq!(metadata.build_directory, root.join("target"));
    assert!(
        metadata.resolve.is_none(),
        "metadata must not resolve or fetch dependencies"
    );
    let packages = metadata
        .packages
        .iter()
        .map(|package| (package.name.as_str(), package))
        .collect::<BTreeMap<_, _>>();
    assert_eq!(metadata.packages.len(), packages.len());
    assert_eq!(
        packages.keys().copied().collect::<Vec<_>>(),
        ["a", "leaf", "root", "z"]
    );
    let mut ids = BTreeSet::new();
    for (name, relative, version) in [
        ("root", "", "1.0.0"),
        ("a", "members/a", "1.0.0"),
        ("z", "members/z", "1.0.0"),
        ("leaf", "leaf", "0.0.0"),
    ] {
        let package = packages[name];
        assert_eq!(package.version.to_string(), version);
        assert_eq!(package.edition, "2024");
        assert_eq!(
            package.manifest_path.as_deref(),
            Some(root.join(relative).join("Cargo.toml").as_path())
        );
        assert_eq!(package.source_path, Path::new("Cargo.toml"));
        assert!(package.source.is_none());
        assert!(
            ids.insert(package.id.as_str()),
            "duplicate package identity"
        );
    }
    assert_eq!(metadata.workspace_members.len(), ids.len());
    assert_eq!(
        metadata
            .workspace_members
            .iter()
            .map(String::as_str)
            .collect::<BTreeSet<_>>(),
        ids
    );
    assert_eq!(
        metadata.workspace_default_members,
        [packages[default].id.clone()]
    );
    assert_eq!(
        packages["a"].readme.as_deref(),
        Some(Path::new("README.md"))
    );
    assert!(packages["leaf"].publish.as_ref().is_some_and(Vec::is_empty));
}

fn check_inherited_package(z: &PackageMetadata, root: &Path) {
    assert_eq!(z.readme.as_deref(), Some(Path::new("../../README.txt")));
    assert_eq!(z.license_file.as_deref(), Some(Path::new("../../LICENSE")));
    assert_eq!(z.authors, ["A: B", "C"]);
    assert_eq!(
        z.keywords
            .iter()
            .map(String::as_str)
            .collect::<BTreeSet<_>>(),
        BTreeSet::from(["two", "one"])
    );
    assert_eq!(z.categories, ["development-tools"]);
    assert!(z.publish.as_ref().is_some_and(Vec::is_empty));
    assert_eq!(
        z.features,
        BTreeMap::from([
            ("use-it".to_owned(), vec!["optional-dep".to_owned()]),
            ("activate".to_owned(), vec!["dep:hidden".to_owned()]),
            (
                "optional-dep".to_owned(),
                vec!["dep:optional-dep".to_owned()]
            ),
        ])
    );
    let deps = z
        .dependencies
        .iter()
        .map(|dep| (dep.rename.as_deref().unwrap_or(&dep.name), dep))
        .collect::<BTreeMap<_, _>>();
    assert_eq!(z.dependencies.len(), deps.len());
    assert_eq!(
        deps.keys().copied().collect::<Vec<_>>(),
        ["branch-dep", "hidden", "leaf", "optional-dep", "root"]
    );
    for (alias, name, relative, optional) in [
        ("leaf", "leaf", "leaf", false),
        ("root", "root", "", false),
        ("optional-dep", "a", "members/a", true),
        ("hidden", "a", "members/a", true),
    ] {
        let dep = deps[alias];
        assert_eq!(dep.name, name);
        assert_eq!(dep.path.as_deref(), Some(root.join(relative).as_path()));
        assert_eq!(dep.optional, optional);
        assert!(dep.source.is_none());
        assert!(dep.uses_default_features);
    }
    let git = deps["branch-dep"];
    assert_eq!(
        git.source.as_deref(),
        Some("git+https://example.invalid/repo?branch=feature/branch")
    );
    assert_eq!(
        git.git_reference
            .as_ref()
            .map(|(key, value)| (key.as_str(), value.as_str())),
        Some(("branch", "feature/branch"))
    );
    assert!(git.path.is_none() && !git.optional);
}

fn check_targets(z: &PackageMetadata, root: &Path) {
    let targets = z
        .targets
        .iter()
        .map(|target| (target.source_path.as_path(), target))
        .collect::<BTreeMap<_, _>>();
    assert_eq!(z.targets.len(), targets.len());
    assert_eq!(
        targets.keys().copied().collect::<BTreeSet<_>>(),
        BTreeSet::from([
            Path::new("src/lib.rs"),
            Path::new("examples/sample.rs"),
            Path::new("build.rs")
        ])
    );
    let library = targets[Path::new("src/lib.rs")];
    let kinds = BTreeSet::from(["rlib", "cdylib"]);
    assert_eq!(
        library
            .kind
            .iter()
            .map(String::as_str)
            .collect::<BTreeSet<_>>(),
        kinds
    );
    assert_eq!(
        library
            .crate_types
            .iter()
            .map(String::as_str)
            .collect::<BTreeSet<_>>(),
        kinds
    );
    assert!(library.test && library.doctest && library.doc);
    let example = targets[Path::new("examples/sample.rs")];
    assert_eq!(example.kind, ["example"]);
    assert_eq!(example.name, "sample");
    assert_eq!(example.crate_types, ["bin"]);
    let build = targets[Path::new("build.rs")];
    assert_eq!(build.kind, ["custom-build"]);
    assert_eq!(build.crate_types, ["bin"]);
    for target in targets.values() {
        assert_eq!(
            target.src_path.as_deref(),
            Some(root.join("members/z").join(&target.source_path).as_path())
        );
        assert_eq!(target.edition, "2024");
    }
}

#[test]
fn native_metadata_preserves_workspace_graph_and_declared_package_behavior() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let root = temp.path().canonicalize()?;
    let home = root.join("home");
    fs::create_dir(&home)?;
    fixture(&root)?;
    for (cwd, default) in [
        (root.clone(), "a"),
        (root.join("members/a"), "a"),
        (root.join("members/z"), "z"),
    ] {
        let snapshot = WorkspaceSnapshot::discover(None, &cwd, Some(&home), BTreeMap::new())?;
        let metadata = workspace_metadata(
            &snapshot.workspace,
            &root.join("target"),
            &Registries::default(),
            None,
        )?;
        check_package_identity(&metadata, &root, default);
        let z = metadata
            .packages
            .iter()
            .find(|p| p.name == "z")
            .context("missing package z")?;
        check_inherited_package(z, &root);
        check_targets(z, &root);
        assert!(snapshot.inputs.validate()?);
        // Metadata discovery depends on the presence of inherited documents.
        let files = snapshot.inputs.presence_files().collect::<BTreeSet<_>>();
        assert!(files.iter().any(|path| path.ends_with("README.txt")));
    }
    let snapshot = WorkspaceSnapshot::discover(None, &root, Some(&home), BTreeMap::new())?;
    fs::remove_file(root.join("README.txt"))?;
    assert!(!snapshot.inputs.validate()?);
    Ok(())
}

#[test]
fn native_metadata_projects_typed_locations_without_rewriting_user_values() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let root = temp.path().canonicalize()?;
    let home = root.join("home");
    fs::create_dir(&home)?;
    fixture(&root)?;
    let snapshot = WorkspaceSnapshot::discover(None, &root, Some(&home), BTreeMap::new())?;
    let mut metadata = workspace_metadata(
        &snapshot.workspace,
        &root.join("target"),
        &Registries::default(),
        None,
    )?;
    metadata.metadata = serde_json::json!({"literal":root});
    let destination = root.join("never-created-projection");
    let relocated_source = destination.join("generated/source.rs");
    let project = |path: &Path| -> Result<PathBuf> {
        if path == root.join("members/z/src/lib.rs") {
            return Ok(relocated_source.clone());
        }
        Ok(destination.join(path.strip_prefix(&root)?))
    };
    let projected = metadata.clone().project(project)?;
    assert!(!destination.exists());
    assert_eq!(projected.workspace_root, destination);
    assert_eq!(projected.metadata, metadata.metadata);
    let z = projected
        .packages
        .iter()
        .find(|p| p.name == "z")
        .context("missing package z")?;
    assert_eq!(z.readme.as_deref(), Some(Path::new("../../README.txt")));
    let library = z
        .targets
        .iter()
        .find(|target| target.src_path.as_ref() == Some(&relocated_source))
        .context("missing relocated target")?;
    assert_eq!(library.source_path, relocated_source);
    assert!(projected.workspace_members.contains(&z.id));
    assert_ne!(projected.workspace_members, metadata.workspace_members);
    let encoded = serde_json::to_vec(&projected)?;
    let decoded: sccache_rust_build::WorkspaceMetadata = serde_json::from_slice(&encoded)?;
    assert_eq!(projected, decoded);
    assert!(metadata.project(|_| Ok(PathBuf::from("relative"))).is_err());
    Ok(())
}
