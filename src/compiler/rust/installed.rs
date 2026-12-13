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
        shared::{
            probe_artifact::{self, ArtifactUpdate, Offer},
            probe_store::{MAX_ENTRY_BYTES, Update},
        },
    },
};
use serde::Deserialize;

// The inline encoding always starts with the IPC frame tag. A separate
// marker selects the scoped CAS observation protocol for larger inventories.
const CAS_RECORD: &[u8] = b"installed-tree-cas-v1";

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

impl Record {
    fn restore(self) -> Option<Layer> {
        if !self.witness.current() {
            return None;
        }
        let tree = self.tree.restore().ok()??;
        self.witness.current().then_some(Layer {
            tree,
            files: self.files,
            other_targets: self.other_targets,
        })
    }

    fn inline(&self) -> Option<Vec<u8>> {
        // Check the bound before allocating the encoded record.
        let codec = sccache_binary_codec::encoding().with_limit(MAX_ENTRY_BYTES as u64);
        codec.encoded_size(self).ok()?;
        let bytes = crate::ipc::encode(self).ok()?;
        (bytes.len() <= MAX_ENTRY_BYTES).then_some(bytes)
    }

    fn publish_artifact(&self, available: bool) -> (Update, ArtifactUpdate) {
        if available && let Ok(file) = probe_artifact::encode(self) {
            (
                Update::Publish(CAS_RECORD.to_vec()),
                ArtifactUpdate::Publish(file),
            )
        } else {
            (Update::Discard, ArtifactUpdate::Discard)
        }
    }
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
            b"sccache-selected-rust-installation-v4\0",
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
            if previous == Some(CAS_RECORD) {
                return memo.artifact(key, |offer| {
                    let available = matches!(&offer, Offer::Retained(_));
                    if let Offer::Retained(Some(candidate)) = offer {
                        let _validation =
                            TraceInterval::new(IntervalKind::InstalledToolchainValidation);
                        if let Ok(record) = candidate
                            .decode::<Record>(&mut crate::compiler::preparation::checkpoint)
                            && let Some(layer) = record.restore()
                        {
                            return Ok(((layer, Update::Keep), ArtifactUpdate::Keep));
                        }
                    }
                    // Ordinary CAS eviction or a changed installation
                    // invalidates the observation, not the compiler request.
                    let (layer, record) =
                        self.capture_layer(scope, alias, target_layer, prepare)?;
                    let (inline, artifact) = match record {
                        Some(record) => record.inline().map_or_else(
                            || record.publish_artifact(available),
                            |bytes| (Update::Publish(bytes), ArtifactUpdate::Discard),
                        ),
                        None => (Update::Discard, ArtifactUpdate::Discard),
                    };
                    Ok(((layer, inline), artifact))
                });
            }
            if let Some(previous) = previous {
                let _validation = TraceInterval::new(IntervalKind::InstalledToolchainValidation);
                if let Ok(record) = crate::ipc::decode::<Record>(previous)
                    && let Some(layer) = record.restore()
                {
                    return Ok((layer, Update::Keep));
                }
            }
            let (layer, record) = self.capture_layer(scope, alias, target_layer, prepare)?;
            let Some(record) = record else {
                return Ok((layer, Update::Discard));
            };
            let update = if let Some(bytes) = record.inline() {
                Update::Publish(bytes)
            } else {
                memo.artifact(key, |offer| {
                    Ok(record.publish_artifact(matches!(offer, Offer::Retained(_))))
                })?
            };
            Ok((layer, update))
        })
    }

    fn capture_layer(
        &self,
        scope: RustToolchainScope,
        alias: Option<&Path>,
        target_layer: Option<&str>,
        prepare: &mut impl FnMut(MappedTree) -> Result<PreparedTree>,
    ) -> Result<(Layer, Option<Record>)> {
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
        let record = if witness.current() {
            InstalledTreeRecord::from_prepared(&tree).map(|record| Record {
                witness,
                tree: record,
                files: files.clone(),
                other_targets: other_targets.clone(),
            })
        } else {
            None
        };
        Ok((
            Layer {
                tree,
                files,
                other_targets,
            },
            record,
        ))
    }
}

#[cfg(test)]
mod tests;
