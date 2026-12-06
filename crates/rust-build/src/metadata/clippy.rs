//! Project only the lint facts from the graph and its workspace snapshot.
//! Public metadata serialization is a separate consumer, not an intermediate
//! representation of the compiler action.
use super::clippy_input::{CLIPPY_METADATA_VERSION, ClippyPackage, NativeClippyInput};
use crate::{DependencyKind, Graph, Manifest, Workspace};
use anyhow::{Context, Result};
use semver::VersionReq;
use std::collections::{BTreeMap, BTreeSet};

impl From<&Manifest> for ClippyPackage {
    fn from(manifest: &Manifest) -> Self {
        let package = &manifest.package;
        Self {
            name: package.name.clone(),
            publish: package.publication.registries.clone(),
            description: package.metadata.get("description").cloned(),
            license: package.metadata.get("license").cloned(),
            has_license_file: package
                .metadata
                .get("license-file")
                .is_some_and(|path| !path.is_empty()),
            repository: package.metadata.get("repository").cloned(),
            keywords: package.publication.keywords.clone(),
            categories: package.publication.categories.clone(),
            features: manifest.effective_features().into_keys().collect(),
        }
    }
}

/// Shared workspace lint facts are built once. Each selected unit contributes
/// its own declarations and normal dependency closure using graph-owned IDs.
/// No path resolution, lockfile lookup, or full metadata inventory is needed.
pub(crate) struct ClippyProjection<'a> {
    graph: &'a Graph,
    input: NativeClippyInput,
}

impl<'a> ClippyProjection<'a> {
    pub(crate) fn new(workspace: &Workspace, graph: &'a Graph) -> Result<Self> {
        let workspace_packages = workspace
            .members
            .iter()
            .map(|root| Ok(ClippyPackage::from(workspace.member_manifest(root)?)))
            .collect::<Result<Vec<_>>>()?;
        Ok(Self {
            graph,
            input: NativeClippyInput {
                version: CLIPPY_METADATA_VERSION,
                workspace_packages,
                wildcard_dependencies: Vec::new(),
                duplicate_versions: BTreeMap::new(),
            },
        })
    }

    fn package(&self, unit: usize) -> Result<&'a Manifest> {
        let unit = self
            .graph
            .units
            .get(unit)
            .context("unknown Clippy compilation unit")?;
        self.graph
            .packages
            .get(unit.package)
            .context("unknown Clippy package identity")
    }

    fn normal_dependency_packages(&self, root: usize) -> Result<BTreeSet<usize>> {
        let mut pending = vec![root];
        let mut visited = BTreeSet::from([root]);
        let mut packages = BTreeSet::new();
        while let Some(index) = pending.pop() {
            let unit = self.graph.units.get(index).context("invalid Clippy unit")?;
            for edge in &unit.edges {
                if edge.kind == DependencyKind::Normal && visited.insert(edge.unit) {
                    let dependency = self
                        .graph
                        .units
                        .get(edge.unit)
                        .context("invalid Clippy dependency unit")?;
                    packages.insert(dependency.package);
                    pending.push(edge.unit);
                }
            }
        }
        Ok(packages)
    }

    /// The returned view borrows the shared facts rather than cloning them
    /// per root. Serialize before projecting another unit.
    pub(crate) fn input(&mut self, unit: usize) -> Result<&NativeClippyInput> {
        let selected = self.package(unit)?;
        let mut versions = BTreeMap::<&str, Vec<&semver::Version>>::new();
        for id in self.normal_dependency_packages(unit)? {
            let package = &self
                .graph
                .packages
                .get(id)
                .context("unknown Clippy package identity")?
                .package;
            versions
                .entry(&package.name)
                .or_default()
                .push(&package.version);
        }
        self.input.wildcard_dependencies.clear();
        self.input.wildcard_dependencies.extend(
            selected
                .dependencies
                .iter()
                .filter(|dependency| {
                    dependency.requirement == VersionReq::STAR
                        && dependency.path.is_none()
                        && dependency.git.is_none()
                })
                .map(|dependency| dependency.name.clone()),
        );
        self.input.duplicate_versions = versions
            .into_iter()
            .filter(|(_, versions)| versions.len() > 1)
            .map(|(name, mut versions)| {
                versions.sort_unstable();
                (
                    name.to_owned(),
                    versions.into_iter().map(ToString::to_string).collect(),
                )
            })
            .collect();
        Ok(&self.input)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{BuildDomain, Edge, Unit};
    use std::{fs, path::Path};

    fn package(root: &Path, name: &str, body: &str) -> Result<()> {
        fs::create_dir_all(root.join("src"))?;
        fs::write(root.join("src/lib.rs"), "")?;
        fs::write(
            root.join("Cargo.toml"),
            format!("[package]\nname={name:?}\nversion='1.0.0'\nedition='2024'\n{body}"),
        )?;
        Ok(())
    }

    fn unit(package: usize, domain: BuildDomain, edges: &[(usize, DependencyKind)]) -> Unit {
        Unit {
            package,
            domain,
            root: package < 2,
            features: BTreeSet::new(),
            edges: edges
                .iter()
                .map(|(unit, kind)| Edge {
                    alias: format!("edge{unit}"),
                    unit: *unit,
                    kind: *kind,
                })
                .collect(),
        }
    }

    #[test]
    fn direct_projection_preserves_snapshot_and_selected_normal_edges() -> Result<()> {
        use BuildDomain::{Host, Target};
        use DependencyKind::{Build, Dev, Normal};
        let root = tempfile::tempdir()?;
        fs::write(
            root.path().join("Cargo.toml"),
            "[workspace]\nmembers=['first','selected']\nresolver='3'\n[workspace.package]\npublish=false\nkeywords=['one','two']\n",
        )?;
        package(
            &root.path().join("first"),
            "first",
            "publish.workspace=true\nkeywords.workspace=true\n",
        )?;
        package(
            &root.path().join("selected"),
            "selected",
            "[dependencies]\nwild={package='registry-name',version='*',optional=true}\ngit-dep={git='https://example.invalid/repo',version='*',optional=true}\n[features]\nno-feature=[]\nhide-git=['dep:git-dep']\n",
        )?;
        let workspace = Workspace::discover(&root.path().join("Cargo.toml"))?;
        let first = workspace.package(&root.path().join("first"))?;
        let selected = workspace.package(&root.path().join("selected"))?;
        let dependency = |version: &str| -> Result<Manifest> {
            let mut manifest = first.clone();
            manifest.root = root.path().join(format!("dep-{version}"));
            manifest.package.name = "dep".into();
            manifest.package.version = version.parse()?;
            Ok(manifest)
        };
        let graph = Graph {
            packages: vec![
                first.clone(),
                selected,
                dependency("1.0.0")?,
                dependency("2.0.0")?,
                dependency("3.0.0")?,
                dependency("4.0.0")?,
            ],
            sources: vec![None; 6],
            source_roots: vec![root.path().to_owned(); 6],
            roots: vec![0, 1],
            units: vec![
                unit(0, Target, &[]),
                unit(
                    1,
                    Target,
                    &[(2, Normal), (3, Normal), (4, Build), (5, Dev), (6, Normal)],
                ),
                unit(2, Target, &[]),
                unit(3, Target, &[]),
                unit(4, Host, &[]),
                unit(5, Target, &[]),
                unit(2, Host, &[]),
            ],
        };
        // Changes to the disk after discovery must not produce a new view of
        // the already-resolved graph or require external source paths.
        fs::remove_dir_all(root.path().join("first"))?;
        let mut projection = ClippyProjection::new(&workspace, &graph)?;
        let input = projection.input(1)?.clone();
        assert_eq!(input.wildcard_dependencies, ["registry-name"]);
        assert_eq!(
            input.duplicate_versions,
            BTreeMap::from([("dep".into(), vec!["1.0.0".into(), "2.0.0".into()])])
        );
        assert_eq!(input.workspace_packages[0].publish, Some(Vec::new()));
        assert_eq!(input.workspace_packages[0].keywords, ["one", "two"]);
        assert_eq!(
            input.workspace_packages[1].features,
            ["hide-git", "no-feature", "wild"]
        );
        assert!(
            !serde_json::to_string(&input)?
                .contains(root.path().to_str().context("UTF-8 test path")?)
        );
        let first = projection.input(0)?;
        assert_eq!(first.wildcard_dependencies, [] as [String; 0]);
        assert_eq!(first.duplicate_versions, BTreeMap::new());
        assert_eq!(first.workspace_packages, input.workspace_packages);
        assert_eq!(projection.input(1)?, &input);
        assert!(projection.input(99).is_err());
        Ok(())
    }
}
