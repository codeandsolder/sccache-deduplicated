//! Reuse the exact selected Rust installation tree across crate actions.
//! The mutable host toolchain is not made immutable by a read-only bind.
//! Selection witnesses and mature file versions are checked in the current
//! caller namespace; all other loader and explicit dependencies stay fresh.
use super::*;
use crate::{
    build_runtime::{InstalledTreeRecord, MappedTree, PreparedTree},
    compiler::{native::NativePreparation, probe_memo::ProbeMemo},
    server::{
        activity::{IntervalKind, TraceInterval},
        shared::probe_store::{MAX_ENTRY_BYTES, Update},
    },
};
use serde::Deserialize;

#[derive(Serialize, Deserialize)]
struct Record {
    witness: pkg::InventoryWitness,
    tree: InstalledTreeRecord,
    files: pkg::InstalledFiles,
    other_targets: BTreeSet<String>,
}

struct Layer {
    tree: PreparedTree,
    files: pkg::InstalledFiles,
    other_targets: BTreeSet<String>,
}

impl RustToolchainPackager {
    fn installed_key(
        &self,
        scope: RustToolchainScope,
        alias: Option<&Path>,
        target_layer: Option<&str>,
    ) -> Result<[u8; 32]> {
        let resolved = self.sysroot.canonicalize()?;
        Ok(sccache_binary_codec::encoding().digest(
            b"sccache-selected-rust-installation-v3\0",
            &(
                self.sysroot.as_os_str().as_encoded_bytes(),
                resolved.as_os_str().as_encoded_bytes(),
                self.canonical,
                alias.map(|path| path.as_os_str().as_encoded_bytes()),
                &self.host,
                self.virtual_source_locations && scope == RustToolchainScope::Compiler,
                target_layer,
            ),
        )?)
    }

    pub(super) fn installed_libraries(
        &self,
        scope: RustToolchainScope,
        alias: Option<&Path>,
        native: &NativePreparation,
    ) -> Result<(Vec<PreparedTree>, pkg::InstalledFiles)> {
        self.memo_libraries(scope, alias, &native.installed_tree_memo(), |mapping| {
            native.prepare_toolchain_mapping(mapping)
        })
    }

    fn memo_libraries(
        &self,
        scope: RustToolchainScope,
        alias: Option<&Path>,
        memo: &ProbeMemo,
        mut prepare: impl FnMut(MappedTree) -> Result<PreparedTree>,
    ) -> Result<(Vec<PreparedTree>, pkg::InstalledFiles)> {
        let _memo = TraceInterval::new(IntervalKind::InstalledToolchainMemo);
        // All actions share the host libraries and target-independent
        // extensions. Only an independently identified cross std component
        // needs its own inventory. Unknown target-like directories are common.
        let common = self.memo_layer(scope, alias, memo, None, &mut prepare)?;
        let mut files = common.files;
        let mut trees = vec![common.tree];
        if common.other_targets.contains(&self.target) {
            let target = self.memo_layer(scope, alias, memo, Some(&self.target), &mut prepare)?;
            trees[0].validate_installation_overlap(&target.tree)?;
            files.merge(target.files)?;
            trees.push(target.tree);
        }
        Ok((trees, files))
    }

    fn memo_layer(
        &self,
        scope: RustToolchainScope,
        alias: Option<&Path>,
        memo: &ProbeMemo,
        target_layer: Option<&str>,
        prepare: &mut impl FnMut(MappedTree) -> Result<PreparedTree>,
    ) -> Result<Layer> {
        let key = self.installed_key(scope, alias, target_layer)?;
        memo.installed_tree(key, |previous| {
            crate::compiler::preparation::checkpoint()?;
            if let Some(previous) = previous {
                let _validation = TraceInterval::new(IntervalKind::InstalledToolchainValidation);
                if let Ok(record) = crate::ipc::decode::<Record>(previous)
                    && record.witness.current()
                    && let Ok(Some(tree)) = record.tree.restore()
                    && record.witness.current()
                {
                    return Ok((
                        Layer {
                            tree,
                            files: record.files,
                            other_targets: record.other_targets,
                        },
                        Update::Keep,
                    ));
                }
            }
            let mut witness = pkg::InventoryWitness::default();
            let (mapping, files, other_targets) = {
                let _inventory = TraceInterval::new(IntervalKind::InstalledToolchainInventory);
                let mut builder = self.base_builder(alias);
                let other_targets = if let Some(target) = target_layer {
                    let path = self.sysroot.join(LIBS_DIR).join("rustlib").join(target);
                    witness.observe(&path);
                    builder.add_dir_contents_observed(&path, |path, kind| {
                        witness.walk_entry(path, kind);
                    })?;
                    BTreeSet::new()
                } else {
                    self.add_libraries(scope, &self.host, &mut builder, |path, kind| {
                        if let Some(kind) = kind {
                            witness.walk_entry(path, kind);
                        } else {
                            witness.observe(path);
                        }
                    })?
                };
                builder.witness_inventory(&mut witness);
                let files = builder.installed_files();
                (builder.into_native_mapping()?, files, other_targets)
            };
            let tree = {
                let _digest = TraceInterval::new(IntervalKind::ToolchainDigestCapture);
                prepare(mapping)?
            };
            let update = if witness.current() {
                InstalledTreeRecord::from_prepared(&tree)
                    .and_then(|record| {
                        let bytes = crate::ipc::encode(&Record {
                            witness,
                            tree: record,
                            files: files.clone(),
                            other_targets: other_targets.clone(),
                        })
                        .ok()?;
                        (bytes.len() <= MAX_ENTRY_BYTES).then_some(Update::Publish(bytes))
                    })
                    .unwrap_or(Update::Discard)
            } else {
                Update::Discard
            };
            Ok((
                Layer {
                    tree,
                    files,
                    other_targets,
                },
                update,
            ))
        })
    }
}

#[cfg(test)]
mod tests;
