//! Project only the lint facts from the graph and its workspace snapshot.
//! Public metadata serialization is a separate consumer, not an intermediate
//! representation of the compiler action.
use super::clippy_input::{CLIPPY_METADATA_VERSION, ClippyPackage, NativeClippyInput};
use crate::{DependencyKind, Graph, Manifest, Workspace};
use anyhow::{Context, Result};
use semver::VersionReq;
use std::collections::BTreeMap;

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

/// Index only duplicate package names, sorting and formatting versions once.
struct DuplicateVersions<'a> {
    members: Vec<(&'a str, String)>,
    membership: Vec<Option<usize>>,
    visited: Vec<bool>,
    reachable: Vec<bool>,
    pending: Vec<usize>,
    selected: Vec<usize>,
}

impl<'a> DuplicateVersions<'a> {
    fn new(graph: &'a Graph) -> Self {
        let mut packages = (0..graph.packages.len()).collect::<Vec<_>>();
        packages.sort_unstable_by(|&a, &b| {
            let a = &graph.packages[a].package;
            let b = &graph.packages[b].package;
            a.name.cmp(&b.name).then_with(|| a.version.cmp(&b.version))
        });
        let mut members = Vec::new();
        let mut membership = vec![None; packages.len()];
        for group in packages
            .chunk_by(|&a, &b| graph.packages[a].package.name == graph.packages[b].package.name)
        {
            if group.len() < 2 {
                continue;
            }
            for &index in group {
                let package = &graph.packages[index].package;
                membership[index] = Some(members.len());
                members.push((package.name.as_str(), package.version.to_string()));
            }
        }
        Self {
            members,
            membership,
            visited: vec![false; graph.units.len()],
            reachable: vec![false; graph.packages.len()],
            pending: Vec::new(),
            selected: Vec::new(),
        }
    }

    fn project(&mut self, graph: &Graph, root: usize) -> Result<BTreeMap<String, Vec<String>>> {
        // A globally unique package name cannot contribute to this lint.
        if self.members.is_empty() {
            return Ok(BTreeMap::new());
        }
        self.visited.fill(false);
        self.reachable.fill(false);
        self.pending.clear();
        self.selected.clear();
        *self.visited.get_mut(root).context("invalid Clippy unit")? = true;
        self.pending.push(root);
        while let Some(index) = self.pending.pop() {
            let unit = graph.units.get(index).context("invalid Clippy unit")?;
            for edge in &unit.edges {
                if edge.kind != DependencyKind::Normal {
                    continue;
                }
                let seen = self
                    .visited
                    .get_mut(edge.unit)
                    .context("invalid Clippy dependency unit")?;
                if std::mem::replace(seen, true) {
                    continue;
                }
                let package = graph.units[edge.unit].package;
                if let Some(ordinal) = *self
                    .membership
                    .get(package)
                    .context("unknown Clippy package identity")?
                    && !std::mem::replace(&mut self.reachable[package], true)
                {
                    self.selected.push(ordinal);
                }
                self.pending.push(edge.unit);
            }
        }
        // The global ordinal preserves package-name and semantic-version order.
        // Only reached duplicate candidates need to be sorted or grouped.
        self.selected.sort_unstable();
        Ok(self
            .selected
            .chunk_by(|&a, &b| self.members[a].0 == self.members[b].0)
            .filter(|group| group.len() > 1)
            .map(|group| {
                (
                    self.members[group[0]].0.to_owned(),
                    group
                        .iter()
                        .map(|&index| self.members[index].1.clone())
                        .collect(),
                )
            })
            .collect())
    }
}

/// Shared workspace lint facts are built once. Each selected unit contributes
/// its own declarations and normal dependency closure using graph-owned IDs.
/// No path resolution, lockfile lookup, or full metadata inventory is needed.
pub struct ClippyProjection<'a> {
    graph: &'a Graph,
    input: NativeClippyInput,
    versions: DuplicateVersions<'a>,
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
            versions: DuplicateVersions::new(graph),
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
            .map(std::sync::Arc::as_ref)
            .context("unknown Clippy package identity")
    }

    /// The returned view borrows the shared facts rather than cloning them
    /// per root. Serialize before projecting another unit.
    pub(crate) fn input(&mut self, unit: usize) -> Result<&NativeClippyInput> {
        let selected = self.package(unit)?;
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
        self.input.duplicate_versions = self.versions.project(self.graph, unit)?;
        Ok(&self.input)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{BuildDomain, Edge, Unit};
    use std::{collections::BTreeSet, fs, path::Path};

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
    fn duplicate_index_preserves_identity_and_semantic_version_order() -> Result<()> {
        use BuildDomain::{Host, Target};
        use DependencyKind::Normal;
        let root = tempfile::tempdir()?;
        package(root.path(), "root", "")?;
        let workspace = Workspace::discover(&root.path().join("Cargo.toml"))?;
        let root_package = workspace.package(root.path())?;
        let dependency = |version: &str| -> Result<std::sync::Arc<Manifest>> {
            let mut manifest = root_package.as_ref().clone();
            manifest.package.name = "dep".into();
            manifest.package.version = version.parse()?;
            Ok(manifest.into())
        };
        let mut graph = Graph {
            packages: vec![
                std::sync::Arc::clone(&root_package),
                dependency("10.0.0")?,
                dependency("2.0.0")?,
                dependency("2.0.0")?,
            ],
            sources: vec![None; 4],
            source_roots: vec![
                sccache_build::CompilerSource::Filesystem(root.path().to_owned());
                4
            ],
            roots: vec![0],
            units: vec![
                unit(0, Target, &[(1, Normal), (2, Normal), (4, Normal)]),
                unit(1, Target, &[(3, Normal)]),
                unit(2, Target, &[]),
                unit(3, Target, &[]),
                unit(2, Host, &[]),
            ],
        };
        let mut projection = ClippyProjection::new(&workspace, &graph)?;
        assert_eq!(
            projection.input(0)?.duplicate_versions,
            BTreeMap::from([(
                "dep".into(),
                vec!["2.0.0".into(), "2.0.0".into(), "10.0.0".into()]
            )])
        );
        assert!(projection.input(2)?.duplicate_versions.is_empty());
        drop(projection);
        for (index, package) in graph.packages.iter_mut().enumerate() {
            std::sync::Arc::make_mut(package).package.name = format!("unique-{index}");
        }
        let mut projection = ClippyProjection::new(&workspace, &graph)?;
        assert!(projection.input(0)?.duplicate_versions.is_empty());
        Ok(())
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
        let dependency = |version: &str| -> Result<std::sync::Arc<Manifest>> {
            let mut manifest = first.as_ref().clone();
            manifest.root = root.path().join(format!("dep-{version}"));
            manifest.package.name = "dep".into();
            manifest.package.version = version.parse()?;
            Ok(manifest.into())
        };
        let graph = Graph {
            packages: vec![
                std::sync::Arc::clone(&first),
                selected,
                dependency("1.0.0")?,
                dependency("2.0.0")?,
                dependency("3.0.0")?,
                dependency("4.0.0")?,
            ],
            sources: vec![None; 6],
            source_roots: vec![
                sccache_build::CompilerSource::Filesystem(root.path().to_owned());
                6
            ],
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
