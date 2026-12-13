//! Provision explicitly selected original package payloads and compiler
//! roles. The selected release metadata, not executing a compiler, supplies
//! the descriptor consumed by native compilation.
use anyhow::{Context, Result, ensure};
use sccache::build_runtime::{
    CompilerDriver, InstallationRecipe, InstalledComponent, NativeStore, PackageIdentity,
    PackagePolicy, TreePath,
};
use serde::Deserialize;
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::File,
    path::Path,
};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Specification {
    release: String,
    packages: BTreeMap<String, Package>,
    compilers: BTreeMap<String, CompilerDriver>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Package {
    sha256: String,
    compression: String,
    source: Option<String>,
    #[serde(default)]
    exclude: BTreeSet<String>,
}

impl Specification {
    fn recipe(self, store: &NativeStore) -> Result<InstallationRecipe> {
        // Lookup uses only the canonical normalization policy and original
        // package identity, not import limits or installation paths.
        let policy = PackagePolicy::normalized_archive(1, 1, 1, 1)?;
        let mut recipe = InstallationRecipe {
            release: self.release,
            packages: BTreeMap::new(),
            components: BTreeMap::new(),
            compilers: self
                .compilers
                .into_iter()
                .map(|(path, driver)| Ok((TreePath::new(path.into_bytes())?, driver)))
                .collect::<Result<_>>()?,
        };
        for (name, selected) in self.packages {
            let identity =
                PackageIdentity::from_sha256_hex(&selected.sha256, selected.compression.parse()?)?;
            let package = store.lookup_package(identity, policy)?.with_context(|| {
                format!("original package {name} is not resident in the local CAS")
            })?;
            let source = selected
                .source
                .map(|source| TreePath::new(source.into_bytes()))
                .transpose()?;
            let excluded = selected
                .exclude
                .into_iter()
                .map(|path| TreePath::new(path.into_bytes()))
                .collect::<Result<_>>()?;
            let manifest =
                store.publish_toolchain_component(&package, source.as_ref(), &excluded)?;
            ensure!(
                recipe.packages.insert(identity, manifest).is_none(),
                "package selected more than once"
            );
            recipe.components.insert(
                name,
                InstalledComponent {
                    package: identity,
                    component: "toolchain".into(),
                },
            );
        }
        recipe.tree_recipe()?;
        Ok(recipe)
    }
}

pub(super) fn compose(store: &Path, specification: &Path, output: &Path) -> Result<()> {
    let store = NativeStore::open(store)?;
    let bytes = sccache_bounded_io::read_file(File::open(specification)?, 64 * 1024 * 1024)?;
    let specification: Specification = serde_json::from_slice(&bytes)?;
    let recipe = specification.recipe(&store)?;
    let environment = store.publish_installation(&recipe)?;
    sccache_atomic_file::replace(output, sccache_atomic_file::Durability::File, |file| {
        recipe.write(file.as_file_mut())
    })?;
    println!(
        "{}",
        sccache::build_runtime::ContentId(environment.id().0).to_hex()
    );
    Ok(())
}
