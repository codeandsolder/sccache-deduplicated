//! Reuse the exact selected Rust installation tree across crate actions.
//! The mutable host toolchain is not made immutable by a read-only bind.
//! Selection witnesses and mature file versions are checked in the current
//! caller namespace; all other loader and explicit dependencies stay fresh.
use super::*;
use crate::{
    build_runtime::{InstalledTreeRecord, PreparedTree},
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
}

impl RustToolchainPackager {
    fn installed_key(&self, scope: RustToolchainScope) -> Result<[u8; 32]> {
        let resolved = self.sysroot.canonicalize()?;
        Ok(sccache_binary_codec::encoding().digest(
            b"sccache-selected-rust-installation-v1\0",
            &(
                self.sysroot.as_os_str().as_encoded_bytes(),
                resolved.as_os_str().as_encoded_bytes(),
                self.canonical,
                &self.host,
                &self.target,
                self.virtual_source_locations && scope == RustToolchainScope::Compiler,
            ),
        )?)
    }

    pub(super) fn installed_libraries(
        &self,
        scope: RustToolchainScope,
        native: &NativePreparation,
    ) -> Result<(PreparedTree, pkg::InstalledFiles)> {
        self.memo_libraries(scope, &native.installed_tree_memo(), |mapping| {
            native.prepare_toolchain_mapping(mapping)
        })
    }

    fn memo_libraries(
        &self,
        scope: RustToolchainScope,
        memo: &ProbeMemo,
        prepare: impl FnOnce(crate::build_runtime::MappedTree) -> Result<PreparedTree>,
    ) -> Result<(PreparedTree, pkg::InstalledFiles)> {
        let _memo = TraceInterval::new(IntervalKind::InstalledToolchainMemo);
        let key = self.installed_key(scope)?;
        memo.installed_tree(key, |previous| {
            crate::compiler::preparation::checkpoint()?;
            if let Some(previous) = previous {
                let _validation = TraceInterval::new(IntervalKind::InstalledToolchainValidation);
                if let Ok(record) = crate::ipc::decode::<Record>(previous)
                    && record.witness.current()
                    && let Ok(Some(tree)) = record.tree.restore()
                    && record.witness.current()
                {
                    trace!("verified installed Rust tree memo hit");
                    return Ok(((tree, record.files), Update::Keep));
                }
            }
            let mut witness = pkg::InventoryWitness::default();
            let (mapping, files) = {
                let _inventory = TraceInterval::new(IntervalKind::InstalledToolchainInventory);
                let mut builder = self.base_builder();
                self.add_libraries(scope, &mut builder, |path, kind| {
                    if let Some(kind) = kind {
                        witness.walk_entry(path, kind);
                    } else {
                        witness.observe(path);
                    }
                })?;
                builder.witness_inventory(&mut witness);
                let files = builder.installed_files();
                (builder.into_native_mapping()?, files)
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
                        })
                        .ok()?;
                        (bytes.len() <= MAX_ENTRY_BYTES).then_some(Update::Publish(bytes))
                    })
                    .unwrap_or(Update::Discard)
            } else {
                Update::Discard
            };
            Ok(((tree, files), update))
        })
    }
}

#[cfg(test)]
mod tests;
