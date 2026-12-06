//! Serializable native graph metadata. Path relocation is a typed operation;
//! arbitrary package metadata, descriptions and Git URLs are not paths.

use crate::{
    BuildDomain, DependencyKind,
    workspace_io::{lexical_path, relative_path},
};
use anyhow::{Context, Result, ensure};
use semver::{Version, VersionReq};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet},
    path::{Path, PathBuf},
};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkspaceMetadata {
    pub packages: Vec<PackageMetadata>,
    pub workspace_members: Vec<String>,
    pub workspace_default_members: Vec<String>,
    pub resolve: Option<ResolvedMetadata>,
    pub target_directory: PathBuf,
    pub build_directory: PathBuf,
    pub workspace_root: PathBuf,
    pub version: u32,
    pub metadata: serde_json::Value,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PackageMetadata {
    pub name: String,
    pub version: Version,
    pub id: String,
    pub source: Option<String>,
    pub checksum: Option<String>,
    pub license: Option<String>,
    pub license_file: Option<PathBuf>,
    pub description: Option<String>,
    pub dependencies: Vec<DependencyMetadata>,
    pub targets: Vec<TargetMetadata>,
    pub features: BTreeMap<String, Vec<String>>,
    pub manifest_path: Option<PathBuf>,
    pub source_path: PathBuf,
    pub edition: String,
    pub default_run: Option<String>,
    pub links: Option<String>,
    pub repository: Option<String>,
    pub homepage: Option<String>,
    pub documentation: Option<String>,
    pub authors: Vec<String>,
    pub keywords: Vec<String>,
    pub categories: Vec<String>,
    pub publish: Option<Vec<String>>,
    pub rust_version: Option<String>,
    pub readme: Option<PathBuf>,
    pub metadata: serde_json::Value,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DependencyMetadata {
    pub name: String,
    pub source: Option<String>,
    pub git_reference: Option<(String, String)>,
    pub req: VersionReq,
    pub kind: Option<DependencyKind>,
    pub rename: Option<String>,
    pub optional: bool,
    pub uses_default_features: bool,
    pub features: BTreeSet<String>,
    pub target: Option<String>,
    pub registry: Option<String>,
    pub path: Option<PathBuf>,
    pub source_path: Option<PathBuf>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "Independent target capabilities are serialized as metadata fields"
)]
pub struct TargetMetadata {
    pub name: String,
    pub kind: Vec<String>,
    pub crate_types: Vec<String>,
    pub src_path: Option<PathBuf>,
    pub source_path: PathBuf,
    pub edition: String,
    #[serde(rename = "required-features")]
    pub required_features: BTreeSet<String>,
    pub test: bool,
    pub doctest: bool,
    pub doc: bool,
    pub harness: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResolvedMetadata {
    pub roots: Vec<usize>,
    pub units: Vec<UnitMetadata>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnitMetadata {
    pub id: usize,
    pub package: String,
    pub domain: BuildDomain,
    pub root: bool,
    pub features: BTreeSet<String>,
    pub dependencies: Vec<EdgeMetadata>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EdgeMetadata {
    pub alias: String,
    pub unit: usize,
    pub kind: DependencyKind,
}

pub(super) fn package_id(
    name: &str,
    version: &Version,
    source: Option<&str>,
    root: &Path,
) -> Result<String> {
    let source = if let Some(source) = source {
        source.to_owned()
    } else {
        let url = url::Url::from_file_path(root)
            .map_err(|()| anyhow::anyhow!("invalid local package root"))?;
        format!("path+{url}")
    };
    Ok(format!("{source}#{name}@{version}"))
}

/// The supplied function defines the worker's namespace. Reject a relative
/// mapped result: metadata must not depend on the receiver's current cwd.
fn map_path(path: &mut PathBuf, map: &impl Fn(&Path) -> Result<PathBuf>) -> Result<()> {
    ensure!(path.is_absolute(), "expected absolute metadata path");
    let projected = map(path)?;
    ensure!(
        projected.is_absolute(),
        "metadata projection returned a relative path"
    );
    *path = projected;
    Ok(())
}

fn map_location(
    physical: &mut PathBuf,
    source_path: &mut PathBuf,
    projected_root: &Path,
    map: &impl Fn(&Path) -> Result<PathBuf>,
) -> Result<()> {
    map_path(physical, map)?;
    physical
        .strip_prefix(projected_root)
        .unwrap_or(physical)
        .clone_into(source_path);
    Ok(())
}

impl PackageMetadata {
    fn project(&mut self, map: &impl Fn(&Path) -> Result<PathBuf>) -> Result<()> {
        // Local documentation paths are relative to their package, not the
        // current workspace or the metadata provider's working directory.
        let Some(manifest) = &mut self.manifest_path else {
            // Registry/Git package locations are source-relative, never paths
            // to a scratch checkout. They have no local namespace mapping.
            return Ok(());
        };
        let root = manifest
            .parent()
            .context("missing package root")?
            .to_path_buf();
        map_path(manifest, map)?;
        let projected_root = manifest
            .parent()
            .context("missing projected package root")?;
        self.source_path = manifest.strip_prefix(projected_root)?.to_owned();
        for path in [&mut self.readme, &mut self.license_file]
            .into_iter()
            .flatten()
        {
            let absolute = path.is_absolute();
            let mut projected = lexical_path(&root, path);
            map_path(&mut projected, map)?;
            *path = if absolute {
                projected
            } else {
                relative_path(projected_root, &projected)
            };
        }
        self.id = package_id(
            &self.name,
            &self.version,
            self.source.as_deref(),
            projected_root,
        )?;
        for target in &mut self.targets {
            let physical = target
                .src_path
                .as_mut()
                .context("missing local target path")?;
            map_location(physical, &mut target.source_path, projected_root, map)?;
        }
        for dependency in &mut self.dependencies {
            if let Some(physical) = &mut dependency.path {
                let source = dependency
                    .source_path
                    .as_mut()
                    .context("missing local dependency source path")?;
                map_location(physical, source, projected_root, map)?;
            }
        }
        Ok(())
    }
}

impl WorkspaceMetadata {
    /// Realize the authoritative native model in another filesystem
    /// namespace. This needs no filesystem queries or child processes.
    ///
    /// The caller must supply the actual input-placement mapping, not infer
    /// it from a path prefix that could miss aliases or external sources.
    ///
    /// # Errors
    /// Invalid path mapping, colliding package identities or missing graph
    /// references.
    pub fn project(mut self, map: impl Fn(&Path) -> Result<PathBuf>) -> Result<Self> {
        map_path(&mut self.workspace_root, &map)?;
        map_path(&mut self.target_directory, &map)?;
        map_path(&mut self.build_directory, &map)?;
        let mut ids = BTreeMap::new();
        let mut projected_ids = BTreeSet::new();
        for package in &mut self.packages {
            let old = package.id.clone();
            package.project(&map)?;
            ensure!(
                ids.insert(old, package.id.clone()).is_none(),
                "duplicate original package identity"
            );
            ensure!(
                projected_ids.insert(package.id.clone()),
                "colliding projected package identity"
            );
        }
        let update = |id: &mut String| -> Result<()> {
            *id = ids
                .get(id)
                .context("unknown metadata package identity")?
                .clone();
            Ok(())
        };
        for id in self
            .workspace_members
            .iter_mut()
            .chain(&mut self.workspace_default_members)
        {
            update(id)?;
        }
        if let Some(resolve) = &mut self.resolve {
            for unit in &mut resolve.units {
                update(&mut unit.package)?;
            }
        }
        Ok(self)
    }
}

impl ResolvedMetadata {
    /// Follow the actual selected normal edges from one compilation unit.
    /// Host and target units are distinct while traversing; only package
    /// identities are deduplicated in the result. Build/dev edges never
    /// create a normal dependency path.
    ///
    /// # Errors
    /// A unit or dependency refers outside this resolution.
    pub fn normal_dependencies(&self, root: usize) -> Result<BTreeSet<String>> {
        let mut pending = vec![root];
        let mut visited = BTreeSet::from([root]);
        let mut packages = BTreeSet::new();
        while let Some(index) = pending.pop() {
            let unit = self
                .units
                .get(index)
                .filter(|unit| unit.id == index)
                .context("invalid metadata unit")?;
            for edge in &unit.dependencies {
                if edge.kind == DependencyKind::Normal && visited.insert(edge.unit) {
                    let dependency = self
                        .units
                        .get(edge.unit)
                        .filter(|unit| unit.id == edge.unit)
                        .context("invalid metadata dependency unit")?;
                    packages.insert(dependency.package.clone());
                    pending.push(edge.unit);
                }
            }
        }
        Ok(packages)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn unit(
        id: usize,
        package: &str,
        domain: BuildDomain,
        edges: &[(usize, DependencyKind)],
    ) -> UnitMetadata {
        UnitMetadata {
            id,
            package: package.into(),
            domain,
            root: id == 0,
            features: BTreeSet::new(),
            dependencies: edges
                .iter()
                .map(|(unit, kind)| EdgeMetadata {
                    alias: format!("edge{unit}"),
                    unit: *unit,
                    kind: *kind,
                })
                .collect(),
        }
    }

    #[test]
    fn reachability_does_not_cross_inactive_host_target_edges() -> Result<()> {
        use BuildDomain::{Host, Target};
        use DependencyKind::{Build, Dev, Normal};
        let graph = ResolvedMetadata {
            roots: vec![0],
            units: vec![
                unit(0, "root", Target, &[(1, Normal), (2, Build), (5, Dev)]),
                unit(1, "shared", Target, &[(3, Normal)]),
                unit(2, "shared", Host, &[(4, Normal)]),
                unit(3, "lib@1", Target, &[]),
                unit(4, "lib@2", Host, &[]),
                unit(5, "test-only", Target, &[]),
            ],
        };
        assert_eq!(
            graph.normal_dependencies(0)?,
            BTreeSet::from(["shared".into(), "lib@1".into()])
        );
        assert_eq!(
            graph.normal_dependencies(2)?,
            BTreeSet::from(["lib@2".into()])
        );
        assert!(graph.normal_dependencies(6).is_err());
        Ok(())
    }
}
