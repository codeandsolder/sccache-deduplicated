//! Cargo events consumed by Nextest's binary-list builder. The authoritative
//! runner derives IDs and applies its own package, platform and test filters.
use super::{Action, Planner, path};
use crate::{LinkDirective, Manifest, Target, TargetKind};
use anyhow::{Context, Result};
use cargo_util_schemas::{
    core::{PackageIdSpec, SourceKind},
    lockfile::TomlLockfileSourceId,
};
use sccache_build::ArtifactPublication;
use serde_json::{Value, json};
use std::path::Path;
use url::Url;

fn package_id(manifest: &Manifest, source: Option<&str>) -> Result<String> {
    let (url, kind) = if let Some(source) = source {
        let source = TomlLockfileSourceId::new(source.to_owned())?;
        let mut url = source.url().clone();
        if matches!(source.kind(), SourceKind::Git(_)) {
            url.set_query(None);
            url.set_fragment(None);
        }
        (url, source.kind().clone())
    } else {
        (
            Url::from_file_path(&manifest.root)
                .map_err(|()| anyhow::anyhow!("invalid workspace path"))?,
            SourceKind::Path,
        )
    };
    Ok(PackageIdSpec::new(manifest.package.name.clone())
        .with_version(manifest.package.version.clone().into())
        .with_url(url)
        .with_kind(kind)
        .to_string())
}

impl Planner<'_> {
    fn nextest_package(&self, unit: usize) -> Result<String> {
        package_id(
            self.unit_manifest(unit),
            self.graph.sources[self.graph.units[unit].package].as_deref(),
        )
    }

    fn nextest_artifact(
        &self,
        unit: usize,
        target: &Target,
        test: bool,
        files: &[std::path::PathBuf],
        executable: Option<&Path>,
    ) -> Result<Value> {
        let manifest = self.unit_manifest(unit);
        let profile = self.profile(unit, false)?;
        let opt = &profile.options;
        let debug = opt.get("debug").context("missing debug profile")?;
        let debuginfo = match debug.as_str() {
            "none" | "false" | "0" => json!(0),
            "limited" | "1" => json!(1),
            "full" | "true" | "2" => json!(2),
            level => json!(level),
        };
        Ok(json!({
            "reason":"compiler-artifact",
            "package_id":self.nextest_package(unit)?,
            "manifest_path":manifest.root.join("Cargo.toml"),
            "target":{
                "name":target.name, "kind":crate::metadata::target_kind(target),
                "crate_types":target.crate_types, "src_path":target.source,
                "edition":target.edition.as_deref().unwrap_or(&manifest.package.edition),
                "doc":target.doc, "doctest":target.tests.doctest, "test":target.tests.enabled,
                "required-features":target.required_features,
            },
            "profile":{ "opt_level":opt.get("opt-level").context("missing optimization level")?,
                "debuginfo":debuginfo, "debug_assertions":opt.get("debug-assertions").is_some_and(|s| s=="true"),
                "overflow_checks":opt.get("overflow-checks").is_some_and(|s| s=="true"), "test":test },
            "features":self.graph.units[unit].features, "filenames":files, "executable":executable,
            "fresh":false,
        }))
    }

    fn nextest_script(&self, unit: usize) -> Result<Value> {
        let script = self
            .script_result(unit)?
            .context("missing executed build script result")?;
        let mut libs = Vec::new();
        let mut search = Vec::new();
        for link in &script.links {
            match link {
                LinkDirective::Library(value) => libs.push(value),
                LinkDirective::Search(value) => search.push(value),
                LinkDirective::Argument(_, _) => {}
            }
        }
        Ok(
            json!({"reason":"build-script-executed","package_id":self.nextest_package(unit)?,
                "out_dir":self.script_out(unit).context("missing generated tree")?,
                "linked_libs":libs, "linked_paths":search, "cfgs":script.cfg,
                "env":script.env.iter().collect::<Vec<_>>(),
            }),
        )
    }

    /// Build the event subset read by the pinned Nextest binary-list consumer.
    /// No test names, inventory IDs, outcomes or package graphs are synthesized.
    ///
    /// # Errors
    /// An actual selected publication or its package or profile identity is missing.
    pub fn nextest_inventory(&self) -> Result<(Vec<ArtifactPublication>, Vec<Value>)> {
        let mut libraries = Vec::new();
        let mut messages = Vec::new();
        for node in &self.nodes {
            if let Action::Publish { compiler } = node.action {
                let Action::Compile {
                    unit, target, test, ..
                } = self.nodes[compiler].action
                else {
                    anyhow::bail!("publication without compiler");
                };
                let spec = self.target(unit, target);
                if (test || spec.kind == TargetKind::Binary) && !node.outputs.is_empty() {
                    messages.push(self.nextest_artifact(
                        unit,
                        spec,
                        test,
                        &node.outputs,
                        node.outputs.first().map(std::path::PathBuf::as_path),
                    )?);
                }
            } else if let Action::Compile {
                unit,
                target,
                test: false,
                script: false,
                metadata: false,
            } = node.action
            {
                let spec = self.target(unit, target);
                if !spec
                    .crate_types
                    .iter()
                    .any(|ty| matches!(ty.as_str(), "dylib" | "cdylib"))
                {
                    continue;
                }
                let mut filenames = Vec::new();
                for src in &node.outputs {
                    if src
                        .extension()
                        .is_some_and(|ext| ext == "so" || ext == "dylib" || ext == "dll")
                    {
                        let dest = self
                            .final_root
                            .join("deps")
                            .join(src.file_name().context("missing dylib filename")?);
                        libraries.push(ArtifactPublication {
                            source: path(src)?,
                            destination: path(&dest)?,
                        });
                        filenames.push(dest);
                    }
                }
                if !filenames.is_empty() {
                    messages.push(self.nextest_artifact(unit, spec, false, &filenames, None)?);
                }
            }
        }
        for &unit in self.script_states.keys() {
            messages.push(self.nextest_script(unit)?);
        }
        messages.push(json!({"reason":"build-finished","success":true}));
        Ok((libraries, messages))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{CompilerIdentity, PlanFlag, PlanOptions, Settings, Workspace};
    use std::{collections::BTreeSet, fs};
    #[test]
    fn nextest_reports_actual_harness_and_ordinary_child_with_canonical_ids() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let root = temp.path().join("unit-probe");
        for dir in ["src", "tests"] {
            fs::create_dir_all(root.join(dir))?;
        }
        let manifest = root.join("Cargo.toml");
        fs::write(
            &manifest,
            "[package]\nname='unit-probe'\nversion='1.0.0'\nedition='2024'",
        )?;
        for file in ["src/main.rs", "tests/inventory.rs"] {
            fs::write(root.join(file), "fn main() {}")?;
        }
        let settings = Settings::default();
        let workspace = Workspace::discover(&manifest)?;
        let toolchain = CompilerIdentity::test_toolchain(&root)?.platforms(None, &settings)?;
        let graph = super::super::test_support::fixture_graph(&root, &workspace, &toolchain)?;
        let options = PlanOptions {
            mode: crate::BuildMode::Test,
            flags: BTreeSet::from([PlanFlag::NoRun, PlanFlag::NextestInventory]),
            ..PlanOptions::default()
        };
        let final_root = root.join("target/debug");
        let (planner, _) = Planner::select(
            &graph,
            &workspace,
            &settings,
            &toolchain,
            &options,
            temp.path().join("transient"),
            final_root.clone(),
        )?
        .lower()?;
        let (libs, messages) = planner.nextest_inventory()?;
        assert!(libs.is_empty());
        // Cargo's path package ID omits the redundant package name when
        // the final path component already matches it.
        let official_id = format!(
            "path+{}#1.0.0",
            Url::from_file_path(&root).expect("absolute fixture root")
        );
        let artifacts = messages
            .iter()
            .filter(|v| v["reason"] == "compiler-artifact")
            .collect::<Vec<_>>();
        assert_eq!(artifacts.len(), 3);
        assert!(artifacts.iter().all(|v| v["package_id"] == official_id));
        assert_eq!(
            artifacts
                .iter()
                .filter(|v| v["profile"]["test"] == true)
                .count(),
            2
        );
        for artifact in artifacts {
            let path = Path::new(
                artifact["executable"]
                    .as_str()
                    .context("missing executable")?,
            );
            assert!(
                planner
                    .retained_executables()?
                    .iter()
                    .any(|e| e.path == path)
            );
            assert_eq!(
                path.parent(),
                Some(if artifact["profile"]["test"] == true {
                    final_root.join("deps")
                } else {
                    final_root.clone()
                })
                .as_deref()
            );
        }
        Ok(())
    }
}
