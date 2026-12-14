//! Stable package and unit graph inspection. External sources are leased, so
//! exported paths describe source-relative locations, never expired scratch.
mod clippy;
pub use clippy::ClippyProjection;
mod clippy_input;
mod model;
pub use clippy_input::{
    CLIPPY_METADATA_ARGUMENT, CLIPPY_METADATA_CAPABILITY, CLIPPY_METADATA_VERSION, ClippyPackage,
    NativeClippyInput,
};
pub use model::{
    DependencyMetadata, EdgeMetadata, PackageMetadata, ResolvedMetadata, TargetMetadata,
    UnitMetadata, WorkspaceMetadata,
};

use crate::{DependencyKind, Graph, Manifest, Registries, Sources, TargetKind, Workspace};
use anyhow::{Context, Result, ensure};
pub(crate) use model::package_id;
use std::{
    collections::BTreeMap,
    path::{Path, PathBuf},
};

struct PackagePaths<'a> {
    root: &'a Path,
    external: bool,
}

impl PackagePaths<'_> {
    fn relative(&self, path: &Path) -> Result<(Option<PathBuf>, PathBuf)> {
        if !self.external {
            return Ok((
                Some(path.to_owned()),
                path.strip_prefix(self.root).unwrap_or(path).to_owned(),
            ));
        }
        // Resolve existing ancestors, including symlinks, even if an
        // auxiliary target was intentionally omitted from the archive.
        let mut ancestor = path;
        let mut suffix = Vec::new();
        let mut canonical = loop {
            match ancestor.canonicalize() {
                Ok(path) => break path,
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                    suffix.push(
                        ancestor
                            .file_name()
                            .context("missing source path component")?,
                    );
                    ancestor = ancestor.parent().context("missing source path parent")?;
                }
                Err(error) => return Err(error.into()),
            }
        };
        for component in suffix.into_iter().rev() {
            canonical.push(component);
        }
        let relative = canonical
            .strip_prefix(self.root)
            .context("external package path escapes its source root")?;
        Ok((None, relative.to_owned()))
    }

    fn document(&self, package_root: &Path, path: Option<&String>) -> Result<Option<PathBuf>> {
        path.map(|path| {
            let path = PathBuf::from(path);
            if self.external && path.is_absolute() {
                let (_, relative) = self.relative(&path)?;
                let (_, package) = self.relative(package_root)?;
                Ok(crate::workspace_io::relative_path(
                    &self.root.join(package),
                    &self.root.join(relative),
                ))
            } else {
                Ok(path)
            }
        })
        .transpose()
    }
}

pub(crate) fn target_kind(target: &crate::Target) -> Vec<String> {
    match target.kind {
        TargetKind::Library => target.crate_types.clone(),
        TargetKind::Binary => vec!["bin".into()],
        TargetKind::Example => vec!["example".into()],
        TargetKind::Test => vec!["test".into()],
        TargetKind::Bench => vec!["bench".into()],
        TargetKind::BuildScript => vec!["custom-build".into()],
    }
}

fn target_metadata(manifest: &Manifest, paths: &PackagePaths<'_>) -> Result<Vec<TargetMetadata>> {
    manifest
        .targets
        .iter()
        .map(|target| {
            let kind = target_kind(target);
            let (src_path, source_path) = paths.relative(&target.source)?;
            Ok(TargetMetadata {
                name: target.name.clone(),
                kind,
                crate_types: target.crate_types.clone(),
                src_path,
                source_path,
                edition: target
                    .edition
                    .as_deref()
                    .unwrap_or(&manifest.package.edition)
                    .to_owned(),
                required_features: target.required_features.clone(),
                test: target.tests.enabled,
                doctest: target.tests.doctest,
                doc: target.doc,
                harness: target.tests.harness,
            })
        })
        .collect()
}

fn dependency_metadata(
    manifest: &Manifest,
    paths: &PackagePaths<'_>,
    registries: &Registries,
) -> Result<Vec<DependencyMetadata>> {
    manifest
        .dependencies
        .iter()
        .map(|dep| {
            let (path, source_path) = if let Some(path) = &dep.path {
                let (path, relative) = paths.relative(path)?;
                (path, Some(relative))
            } else {
                (None, None)
            };
            let source = if dep.git.is_some() {
                Some(crate::source::git_metadata_source(dep)?)
            } else if dep.path.is_none() {
                Some(registries.get(dep.registry.as_deref())?.source.clone())
            } else {
                None
            };
            Ok(DependencyMetadata {
                name: dep.name.clone(),
                source,
                git_reference: dep.git_reference.clone(),
                req: dep.requirement.clone(),
                kind: (dep.kind != DependencyKind::Normal).then_some(dep.kind),
                rename: (dep.alias != dep.name).then(|| dep.alias.clone()),
                optional: dep.optional,
                uses_default_features: dep.default_features,
                features: dep.features.clone(),
                target: dep
                    .platform
                    .as_ref()
                    .map(|selector| selector.as_str().to_owned()),
                registry: dep.registry.clone(),
                path,
                source_path,
            })
        })
        .collect()
}

fn package(
    manifest: &Manifest,
    source: Option<&str>,
    source_root: &Path,
    checksum: Option<&str>,
    registries: &Registries,
) -> Result<PackageMetadata> {
    let pkg = &manifest.package;
    let paths = PackagePaths {
        root: source_root,
        external: source.is_some(),
    };
    let (manifest_path, source_path) = paths.relative(&manifest.root.join("Cargo.toml"))?;
    Ok(PackageMetadata {
        name: pkg.name.clone(),
        version: pkg.version.clone(),
        id: package_id(&pkg.name, &pkg.version, source, &manifest.root)?,
        source: source.map(str::to_owned),
        checksum: checksum.map(str::to_owned),
        license: pkg.metadata.get("license").cloned(),
        license_file: paths.document(&manifest.root, pkg.metadata.get("license-file"))?,
        description: pkg.metadata.get("description").cloned(),
        dependencies: dependency_metadata(manifest, &paths, registries)?,
        targets: target_metadata(manifest, &paths)?,
        features: manifest.effective_features(),
        manifest_path,
        source_path,
        edition: pkg.edition.clone(),
        default_run: pkg.default_run.clone(),
        links: pkg.links.clone(),
        repository: pkg.metadata.get("repository").cloned(),
        homepage: pkg.metadata.get("homepage").cloned(),
        documentation: pkg.metadata.get("documentation").cloned(),
        authors: pkg.publication.authors.clone(),
        keywords: pkg.publication.keywords.clone(),
        categories: pkg.publication.categories.clone(),
        publish: pkg.publication.registries.clone(),
        rust_version: pkg.metadata.get("rust-version").cloned(),
        readme: paths.document(&manifest.root, pkg.metadata.get("readme"))?,
        metadata: serde_json::to_value(&manifest.metadata)?,
    })
}

fn resolved_metadata(
    graph: &Graph,
    sources: &Sources<'_>,
    registries: &Registries,
    packages: &mut BTreeMap<String, PackageMetadata>,
) -> Result<ResolvedMetadata> {
    let mut ids = Vec::new();
    for (index, manifest) in graph.packages.iter().enumerate() {
        let source = graph.sources[index].as_deref();
        let root = if source.is_some() {
            graph.source_roots[index].path()
        } else {
            &manifest.root
        };
        let locked = sources.locked_parent(manifest, source)?;
        let checksum = locked.and_then(|p| p.checksum.as_deref());
        let package = package(manifest, source, root, checksum, registries)?;
        ids.push(package.id.clone());
        packages.insert(package.id.clone(), package);
    }
    let units = graph
        .units
        .iter()
        .enumerate()
        .map(|(index, unit)| UnitMetadata {
            id: index,
            package: ids[unit.package].clone(),
            domain: unit.domain,
            root: unit.root,
            features: unit.features.clone(),
            dependencies: unit
                .edges
                .iter()
                .map(|edge| EdgeMetadata {
                    alias: edge.alias.clone(),
                    unit: edge.unit,
                    kind: edge.kind,
                })
                .collect(),
        })
        .collect();
    Ok(ResolvedMetadata {
        roots: graph.roots.clone(),
        units,
    })
}

/// The graph is the actual selected host/target resolution, not a fictional
/// flattened package graph that loses domain-specific feature sets.
///
/// # Errors
/// Invalid package manifests, source identities or nonrepresentable paths.
pub fn workspace_metadata(
    workspace: &Workspace,
    target: &Path,
    registries: &Registries,
    resolved: Option<(&Graph, &Sources<'_>)>,
) -> Result<WorkspaceMetadata> {
    ensure!(
        target.is_absolute(),
        "metadata target directory must be absolute"
    );
    let mut packages = BTreeMap::new();
    let mut members = BTreeMap::new();
    let mut workspace_members = Vec::new();
    for path in &workspace.members {
        let manifest = workspace.member_manifest(path)?;
        let package = package(manifest, None, &manifest.root, None, registries)?;
        workspace_members.push(package.id.clone());
        members.insert(path, package.id.clone());
        packages.insert(package.id.clone(), package);
    }
    let workspace_default_members = workspace
        .defaults
        .iter()
        .map(|path| {
            members
                .get(path)
                .cloned()
                .context("workspace default member missing")
        })
        .collect::<Result<Vec<_>>>()?;
    let resolve = resolved
        .map(|(graph, sources)| resolved_metadata(graph, sources, registries, &mut packages))
        .transpose()?;
    let mut ordered = workspace_members
        .iter()
        .map(|id| packages.remove(id).context("workspace package missing"))
        .collect::<Result<Vec<_>>>()?;
    ordered.extend(packages.into_values());
    Ok(WorkspaceMetadata {
        packages: ordered,
        workspace_members,
        workspace_default_members,
        resolve,
        target_directory: target.to_owned(),
        build_directory: target.to_owned(),
        workspace_root: workspace.root.clone(),
        version: 1,
        metadata: serde_json::to_value(
            workspace
                .document
                .get("workspace")
                .and_then(toml::Value::as_table)
                .and_then(|table| table.get("metadata")),
        )?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{BuildDomain, LockedPackage, Lockfile, Unit};
    use std::{collections::BTreeSet, fs};
    #[test]
    fn metadata_does_not_export_expired_external_source_paths() -> Result<()> {
        let root = tempfile::tempdir()?;
        let local = root.path().join("local");
        let external = root.path().join("scratch/private/dep");
        for (path, name) in [(&local, "local"), (&external, "dep")] {
            fs::create_dir_all(path.join("src"))?;
            fs::write(path.join("src/lib.rs"), "")?;
            fs::write(
                path.join("Cargo.toml"),
                format!(
                    "[package]\nname={name:?}\nversion=\"1.0.0\"\nedition=\"2024\"\n[package.metadata]\ncustom=1\n"
                ),
            )?;
        }
        let workspace = Workspace::discover(&local.join("Cargo.toml"))?;
        let registries = Registries::default();
        let source = crate::registry::CRATES_IO.to_owned();
        let lock = Lockfile {
            version: Some(4),
            packages: vec![LockedPackage {
                name: "dep".into(),
                version: "1.0.0".parse()?,
                source: Some(source.clone()),
                checksum: Some("ab".repeat(32)),
                dependencies: vec![],
            }],
        };
        let sources = Sources::new(&workspace, lock, None, root.path().join("scratch"));
        let graph = Graph {
            packages: vec![
                workspace.package(&local)?,
                Manifest::load(&external, None)?.into(),
            ],
            sources: vec![None, Some(source)],
            source_roots: vec![local.clone(), external.clone()]
                .into_iter()
                .map(sccache_build::CompilerSource::Filesystem)
                .collect(),
            units: vec![
                Unit {
                    package: 0,
                    domain: BuildDomain::Target,
                    features: BTreeSet::new(),
                    edges: vec![crate::Edge {
                        alias: "renamed".into(),
                        unit: 1,
                        kind: DependencyKind::Normal,
                    }],
                    root: true,
                },
                Unit {
                    package: 1,
                    domain: BuildDomain::Host,
                    features: BTreeSet::from(["feature".into()]),
                    edges: vec![],
                    root: false,
                },
            ],
            roots: vec![0],
        };
        let output = serde_json::to_value(workspace_metadata(
            &workspace,
            &local.join("target"),
            &registries,
            Some((&graph, &sources)),
        )?)?;
        assert!(!output.to_string().contains("scratch/private"));
        let package = output["packages"]
            .as_array()
            .context("missing package list")?
            .iter()
            .find(|p| p["name"] == "dep")
            .context("missing dependency package")?;
        assert!(package["manifest_path"].is_null());
        assert_eq!(package["targets"][0]["source_path"], "src/lib.rs");
        assert_eq!(package["metadata"]["custom"], 1);
        assert_eq!(
            output["resolve"]["units"][0]["dependencies"][0]["alias"],
            "renamed"
        );
        assert_eq!(output["resolve"]["units"][1]["domain"], "host");
        Ok(())
    }
}
