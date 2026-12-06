//! Project an already resolved native graph for one Clippy invocation.
use super::{
    PackageMetadata, WorkspaceMetadata,
    clippy_input::{CLIPPY_METADATA_VERSION, ClippyPackage, NativeClippyInput},
};
use anyhow::{Context, Result, ensure};
use semver::VersionReq;
use std::collections::BTreeMap;

impl From<&PackageMetadata> for ClippyPackage {
    fn from(package: &PackageMetadata) -> Self {
        Self {
            name: package.name.clone(),
            publish: package.publish.clone(),
            description: package.description.clone(),
            license: package.license.clone(),
            has_license_file: package
                .license_file
                .as_ref()
                .is_some_and(|path| !path.as_os_str().is_empty()),
            repository: package.repository.clone(),
            keywords: package.keywords.clone(),
            categories: package.categories.clone(),
            features: package.features.keys().cloned().collect(),
        }
    }
}

impl WorkspaceMetadata {
    /// Construct the complete lint metadata for one selected compilation unit.
    /// Common metadata and feature-name lints observe workspace members;
    /// wildcard declarations belong to the actual compiled package (not the
    /// first package returned by a workspace query). Duplicate versions are
    /// grouped only after traversing the selected unit's normal dependencies.
    ///
    /// # Errors
    /// Missing resolution, package identity, or invalid unit graph.
    pub fn clippy_input(&self, unit: usize) -> Result<NativeClippyInput> {
        let resolved = self
            .resolve
            .as_ref()
            .context("Clippy requires a resolved workspace")?;
        let selected = resolved
            .units
            .get(unit)
            .filter(|selected| selected.id == unit)
            .context("unknown Clippy compilation unit")?;
        let packages = self
            .packages
            .iter()
            .map(|package| (package.id.as_str(), package))
            .collect::<BTreeMap<_, _>>();
        ensure!(
            packages.len() == self.packages.len(),
            "duplicate metadata package identity"
        );
        let package = |id: &str| {
            packages
                .get(id)
                .copied()
                .context("unknown Clippy package identity")
        };
        let workspace_packages = self
            .workspace_members
            .iter()
            .map(|id| Ok(ClippyPackage::from(package(id)?)))
            .collect::<Result<Vec<_>>>()?;
        let wildcard_dependencies = package(&selected.package)?
            .dependencies
            .iter()
            .filter(|dependency| {
                dependency.req == VersionReq::STAR
                    && dependency.source.as_ref().is_some_and(|source| {
                        source.starts_with("registry+") || source.starts_with("sparse+")
                    })
            })
            .map(|dependency| dependency.name.clone())
            .collect();
        let mut versions = BTreeMap::<String, Vec<semver::Version>>::new();
        for id in resolved.normal_dependencies(unit)? {
            let package = package(&id)?;
            versions
                .entry(package.name.clone())
                .or_default()
                .push(package.version.clone());
        }
        let duplicate_versions = versions
            .into_iter()
            .filter(|(_, versions)| versions.len() > 1)
            .map(|(name, mut versions)| {
                versions.sort_unstable();
                (
                    name,
                    versions
                        .into_iter()
                        .map(|version| version.to_string())
                        .collect(),
                )
            })
            .collect();
        Ok(NativeClippyInput {
            version: CLIPPY_METADATA_VERSION,
            workspace_packages,
            wildcard_dependencies,
            duplicate_versions,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        BuildDomain, DependencyKind, DependencyMetadata, EdgeMetadata, ResolvedMetadata,
        UnitMetadata,
    };
    use std::{collections::BTreeSet, path::PathBuf};

    fn package(id: &str, name: &str, version: &str) -> Result<PackageMetadata> {
        Ok(PackageMetadata {
            name: name.into(),
            version: version.parse()?,
            id: id.into(),
            source: None,
            checksum: None,
            license: None,
            license_file: None,
            description: None,
            dependencies: vec![],
            targets: vec![],
            features: BTreeMap::new(),
            manifest_path: None,
            source_path: PathBuf::from("/private/checkout"),
            edition: "2024".into(),
            default_run: None,
            links: None,
            repository: None,
            homepage: None,
            documentation: None,
            authors: vec![],
            keywords: vec![],
            categories: vec![],
            publish: None,
            rust_version: None,
            readme: None,
            metadata: serde_json::Value::Null,
        })
    }

    fn unit(id: usize, package: &str, edges: &[(usize, DependencyKind)]) -> UnitMetadata {
        UnitMetadata {
            id,
            package: package.into(),
            domain: BuildDomain::Target,
            root: id < 2,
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
    fn selected_unit_lint_view_is_path_free_and_excludes_build_and_dev_edges() -> Result<()> {
        use DependencyKind::{Build, Dev, Normal};
        let first = package("first", "first", "1.0.0")?;
        let mut selected = package("selected", "selected", "1.0.0")?;
        selected.features.insert("no-feature".into(), vec![]);
        selected.dependencies.push(DependencyMetadata {
            name: "wild".into(),
            source: Some("registry+https://example.invalid".into()),
            git_reference: None,
            req: VersionReq::STAR,
            kind: None,
            rename: Some("renamed".into()),
            optional: false,
            uses_default_features: true,
            features: BTreeSet::new(),
            target: None,
            registry: None,
            path: None,
            source_path: None,
        });
        let metadata = WorkspaceMetadata {
            packages: vec![
                first,
                selected,
                package("dep1", "dep", "1.0.0")?,
                package("dep2", "dep", "2.0.0")?,
                package("dep3", "dep", "3.0.0")?,
                package("dep4", "dep", "4.0.0")?,
            ],
            workspace_members: vec!["first".into(), "selected".into()],
            workspace_default_members: vec!["selected".into()],
            resolve: Some(ResolvedMetadata {
                roots: vec![0, 1],
                units: vec![
                    unit(0, "first", &[]),
                    unit(
                        1,
                        "selected",
                        &[(2, Normal), (3, Normal), (4, Build), (5, Dev), (6, Normal)],
                    ),
                    unit(2, "dep1", &[]),
                    unit(3, "dep2", &[]),
                    unit(4, "dep3", &[]),
                    unit(5, "dep4", &[]),
                    unit(6, "dep1", &[]),
                ],
            }),
            target_directory: "/private/target".into(),
            build_directory: "/private/build".into(),
            workspace_root: "/private/workspace".into(),
            version: 1,
            metadata: serde_json::Value::Null,
        };
        let input = metadata.clippy_input(1)?;
        assert_eq!(input.wildcard_dependencies, ["wild"]);
        assert_eq!(
            input.duplicate_versions,
            BTreeMap::from([("dep".into(), vec!["1.0.0".into(), "2.0.0".into()])])
        );
        assert_eq!(input.workspace_packages[1].features, ["no-feature"]);
        assert!(!serde_json::to_string(&input)?.contains("/private/"));
        let first = metadata.clippy_input(0)?;
        assert_eq!(first.wildcard_dependencies, [] as [String; 0]);
        assert_eq!(first.duplicate_versions, BTreeMap::new());
        assert_eq!(first.workspace_packages, input.workspace_packages);
        assert!(metadata.clippy_input(99).is_err());
        Ok(())
    }
}
