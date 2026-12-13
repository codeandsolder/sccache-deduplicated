//! Transactional cross-key duplicate detection, indexed over live actions
//! and the existing bounded evicted-result receipts. No payload scans or pins.
use anyhow::{Context, Result};

use redb::{
    MultimapTableDefinition, ReadableDatabase, ReadableMultimapTable, ReadableTable,
    TableDefinition, WriteTransaction,
};

use super::{ACTIONS, ActionRecord, NativeStore, RESULTS, encoding, history};
use crate::{
    ActionKey, Artifact, ResultManifest,
    analytics::{DuplicateMisses, DuplicateOutputClass, DuplicateTally},
    identity::typed_digest,
};

const ACTION_DIGESTS: TableDefinition<'static, &[u8; 32], &[u8; 64]> =
    TableDefinition::new("duplicate_action_digests_v1");
const OUTPUT_ACTIONS: MultimapTableDefinition<'static, &[u8; 32], &[u8; 32]> =
    MultimapTableDefinition::new("duplicate_output_actions_v1");
const RESULT_ACTIONS: MultimapTableDefinition<'static, &[u8; 32], &[u8; 32]> =
    MultimapTableDefinition::new("duplicate_result_actions_v1");
const STATE: TableDefinition<'static, u8, u64> = TableDefinition::new("duplicate_misses_v1");
const INITIALIZED: u8 = 0;
// Preserve the existing lifetime tally and begin classification at the
// next new-key publication. Historical evictions cannot be reconstructed.
const TOTAL: u8 = 1;
const PAYLOAD: u8 = 4;
const ZERO_BYTE: u8 = 7;
const NO_ARTIFACTS: u8 = 10;
const TALLY_STARTS: [u8; 4] = [TOTAL, PAYLOAD, ZERO_BYTE, NO_ARTIFACTS];

#[derive(Clone, Copy)]
pub(super) struct OutputIdentity {
    pub(super) digest: [u8; 32],
    class: DuplicateOutputClass,
}

impl OutputIdentity {
    pub(super) fn new(manifest: &ResultManifest) -> Result<Self> {
        let class = if manifest.outputs.is_empty() {
            DuplicateOutputClass::NoArtifacts
        } else if manifest
            .outputs
            .values()
            .flat_map(Artifact::file_blobs)
            .any(|blob| blob.size != 0)
        {
            DuplicateOutputClass::Payload
        } else {
            DuplicateOutputClass::ZeroByte
        };
        Ok(Self {
            digest: typed_digest(b"sccache-output-artifacts-v1\0", &manifest.outputs)?,
            class,
        })
    }

    const fn tally(self) -> u8 {
        match self.class {
            DuplicateOutputClass::Payload => PAYLOAD,
            DuplicateOutputClass::ZeroByte => ZERO_BYTE,
            DuplicateOutputClass::NoArtifacts => NO_ARTIFACTS,
        }
    }
}

pub(super) fn initialize(
    write: &WriteTransaction,
    kind: history::HistoryKind,
    live_actions: bool,
) -> Result<()> {
    write.open_table(ACTION_DIGESTS)?;
    write.open_multimap_table(OUTPUT_ACTIONS)?;
    write.open_multimap_table(RESULT_ACTIONS)?;
    {
        let mut state = write.open_table(STATE)?;
        for start in TALLY_STARTS {
            for key in start..start + 3 {
                if state.get(key)?.is_none() {
                    state.insert(key, 0)?;
                }
            }
        }
        if state.get(INITIALIZED)?.is_some() {
            return Ok(());
        }
    }
    if live_actions {
        let actions = write.open_table(ACTIONS)?;
        let results = write.open_table(RESULTS)?;
        for item in actions.iter()? {
            let (key, value) = item?;
            let record: ActionRecord = encoding().decode(value.value())?;
            let manifest: ResultManifest = encoding().decode(
                results
                    .get(&record.result.0)?
                    .context("missing indexed result")?
                    .value(),
            )?;
            record_existing(write, ActionKey(*key.value()), &manifest)?;
        }
        drop(results);
        drop(actions);
    }
    history::seed_duplicate_index(write, kind)?;
    write.open_table(STATE)?.insert(INITIALIZED, 1)?;
    Ok(())
}

pub(super) fn reset(write: &WriteTransaction, kind: history::HistoryKind) -> Result<()> {
    write.delete_table(ACTION_DIGESTS)?;
    write.delete_multimap_table(OUTPUT_ACTIONS)?;
    write.delete_multimap_table(RESULT_ACTIONS)?;
    write.delete_table(STATE)?;
    initialize(write, kind, false)
}

pub(super) fn forget(write: &WriteTransaction, action: ActionKey) -> Result<()> {
    let digests = {
        let mut actions = write.open_table(ACTION_DIGESTS)?;
        let value = actions.remove(&action.0)?.map(|value| *value.value());
        drop(actions);
        value
    };
    let Some(digests) = digests else {
        return Ok(());
    };
    let (outputs, result) = digests.split_at(32);
    let outputs: &[u8; 32] = outputs.try_into()?;
    let result: &[u8; 32] = result.try_into()?;
    write
        .open_multimap_table(OUTPUT_ACTIONS)?
        .remove(outputs, &action.0)?;
    write
        .open_multimap_table(RESULT_ACTIONS)?
        .remove(result, &action.0)?;
    Ok(())
}

fn record(
    write: &WriteTransaction,
    action: ActionKey,
    outputs: &[u8; 32],
    result: &[u8; 32],
) -> Result<()> {
    let mut digests = [0; 64];
    digests[..32].copy_from_slice(outputs);
    digests[32..].copy_from_slice(result);
    if write
        .open_table(ACTION_DIGESTS)?
        .get(&action.0)?
        .is_some_and(|value| value.value() == &digests)
    {
        return Ok(());
    }
    forget(write, action)?;
    write
        .open_table(ACTION_DIGESTS)?
        .insert(&action.0, &digests)?;
    write
        .open_multimap_table(OUTPUT_ACTIONS)?
        .insert(outputs, &action.0)?;
    write
        .open_multimap_table(RESULT_ACTIONS)?
        .insert(result, &action.0)?;
    Ok(())
}

pub(super) fn record_existing(
    write: &WriteTransaction,
    action: ActionKey,
    manifest: &ResultManifest,
) -> Result<()> {
    record(
        write,
        action,
        &OutputIdentity::new(manifest)?.digest,
        &manifest.id()?.0,
    )
}

fn increment(state: &mut redb::Table<'_, u8, u64>, key: u8) -> Result<()> {
    let old = state
        .get(key)?
        .context("missing duplicate miss counter")?
        .value();
    state.insert(key, old.saturating_add(1))?;
    Ok(())
}

fn record_tally(
    state: &mut redb::Table<'_, u8, u64>,
    start: u8,
    same_outputs: bool,
    same_result: bool,
) -> Result<()> {
    increment(state, start)?;
    if same_outputs {
        increment(state, start + 1)?;
    }
    if same_result {
        increment(state, start + 2)?;
    }
    Ok(())
}

pub(super) struct DuplicateKeys {
    pub(super) class: DuplicateOutputClass,
    pub(super) output: Option<ActionKey>,
    pub(super) result: Option<ActionKey>,
}

pub(super) fn observe(
    write: &WriteTransaction,
    action: ActionKey,
    outputs: OutputIdentity,
    result: &[u8; 32],
    new_reuse_action: bool,
) -> Result<Option<DuplicateKeys>> {
    let new_key = write.open_table(ACTION_DIGESTS)?.get(&action.0)?.is_none();
    let mut matched = None;
    if new_reuse_action && new_key {
        let output = write
            .open_multimap_table(OUTPUT_ACTIONS)?
            .get(&outputs.digest)?
            .next()
            .transpose()?
            .map(|value| ActionKey(*value.value()));
        let exact = write
            .open_multimap_table(RESULT_ACTIONS)?
            .get(result)?
            .next()
            .transpose()?
            .map(|value| ActionKey(*value.value()));
        let same_outputs = output.is_some();
        let same_result = exact.is_some();
        let mut state = write.open_table(STATE)?;
        let has_artifacts = !matches!(outputs.class, DuplicateOutputClass::NoArtifacts);
        record_tally(
            &mut state,
            TOTAL,
            same_outputs && has_artifacts,
            same_result && has_artifacts,
        )?;
        // An empty output map always matches every other empty output map.
        // Count only exact diagnostic results for actions without artifacts.
        record_tally(
            &mut state,
            outputs.tally(),
            same_outputs && has_artifacts,
            same_result,
        )?;
        let output = if has_artifacts {
            exact.or(output)
        } else {
            None
        };
        if output.is_some() || exact.is_some() {
            matched = Some(DuplicateKeys {
                class: outputs.class,
                output,
                result: exact,
            });
        }
    }
    record(write, action, &outputs.digest, result)?;
    Ok(matched)
}

pub(super) fn counts(db: &redb::Database) -> Result<DuplicateMisses> {
    let read = db.begin_read()?;
    let state = read.open_table(STATE)?;
    let value = |key| -> Result<u64> {
        Ok(state
            .get(key)?
            .context("missing duplicate miss counter")?
            .value())
    };
    let tally = |start| -> Result<DuplicateTally> {
        Ok(DuplicateTally {
            new_keys: value(start)?,
            identical_outputs: value(start + 1)?,
            identical_results: value(start + 2)?,
        })
    };
    Ok(DuplicateMisses {
        total: tally(TOTAL)?,
        payload: tally(PAYLOAD)?,
        zero_byte: tally(ZERO_BYTE)?,
        no_artifacts: tally(NO_ARTIFACTS)?,
    })
}

impl NativeStore {
    /// Counts detected distinct-key duplicates from durable successful
    /// publications, including matches against retained eviction receipts.
    /// # Errors
    /// Returns an error if the transactional counter state cannot be read.
    pub fn duplicate_misses(&self) -> Result<DuplicateMisses> {
        counts(&self.inner.db)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        ActionFingerprint, ActionMode, BlobRef, ContentId, PeerId, TreeEntry, TreeManifest,
        TreeMetadata, TreePath,
    };
    use std::collections::BTreeMap;

    fn action(label: &str) -> ActionFingerprint {
        ActionFingerprint {
            schema: "duplicate-classification-test".into(),
            components: BTreeMap::from([("input".into(), ContentId::of(label.as_bytes()))]),
        }
    }

    fn blob(data: &[u8]) -> BlobRef {
        BlobRef {
            id: ContentId::of(data),
            size: data.len() as u64,
        }
    }

    fn payload_manifest() -> Result<ResultManifest> {
        Ok(ResultManifest {
            exit_code: 0,
            outputs: BTreeMap::from([(
                "object".into(),
                Artifact::GeneratedTree(TreeManifest {
                    root: TreeMetadata::COMPILER_DIRECTORY,
                    entries: BTreeMap::from([(
                        TreePath::new(b"code.o".to_vec())?,
                        TreeEntry::File {
                            blob: blob(b"code"),
                            metadata: TreeMetadata::COMPILER_DIRECTORY,
                        },
                    )]),
                }),
            )]),
            stdout: None,
            stderr: None,
        })
    }

    fn remove_classification_state(directory: &std::path::Path) -> Result<()> {
        let db = redb::Database::open(directory.join("result-catalog.redb"))?;
        let tx = db.begin_write()?;
        {
            let mut state = tx.open_table(STATE)?;
            for key in PAYLOAD..NO_ARTIFACTS + 3 {
                state.remove(key)?;
            }
        }
        tx.commit()?;
        Ok(())
    }

    fn empty_metadata_manifest() -> ResultManifest {
        ResultManifest {
            exit_code: 0,
            outputs: BTreeMap::from([(
                "metadata".into(),
                Artifact::File {
                    blob: blob(b""),
                    mode: None,
                },
            )]),
            stdout: None,
            stderr: None,
        }
    }

    #[test]
    fn classifies_artifacts_and_diagnostics_across_existing_catalogs() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let peer = PeerId::from_digest([1; 32]);
        let catalog = history::ResultCatalog::open(dir.path(), 17, 1 << 20)?;
        let payload = payload_manifest()?;
        let empty = empty_metadata_manifest();
        let diagnostics = ResultManifest {
            exit_code: 0,
            outputs: BTreeMap::new(),
            stdout: None,
            stderr: Some(blob(b"warning")),
        };
        catalog.publish(
            &action("prior"),
            crate::VerifiedOwnerManifest::new(payload.clone())?.as_ref(),
            peer,
            None,
            ActionMode::Reuse,
        )?;
        // Emulate a pre-classification database without losing its known
        // result mappings or lifetime publication count.
        drop(catalog);
        remove_classification_state(dir.path())?;
        let catalog = history::ResultCatalog::open(dir.path(), 17, 1 << 20)?;
        assert_eq!(catalog.duplicate_misses()?.total.new_keys, 1);
        assert_eq!(
            catalog.duplicate_misses()?.payload,
            DuplicateTally::default()
        );
        for (label, manifest) in [
            ("payload", &payload),
            ("zero-a", &empty),
            ("zero-b", &empty),
            ("diagnostics-a", &diagnostics),
            ("diagnostics-b", &diagnostics),
        ] {
            catalog.publish(
                &action(label),
                crate::VerifiedOwnerManifest::new(manifest.clone())?.as_ref(),
                peer,
                None,
                ActionMode::Reuse,
            )?;
        }
        let mut warning = empty.clone();
        warning.stderr = Some(blob(b"different diagnostics"));
        catalog.publish(
            &action("zero-warning"),
            crate::VerifiedOwnerManifest::new(warning)?.as_ref(),
            peer,
            None,
            ActionMode::Reuse,
        )?;
        catalog.publish(
            &action("refresh"),
            crate::VerifiedOwnerManifest::new(empty.clone())?.as_ref(),
            peer,
            None,
            ActionMode::Refresh,
        )?;
        catalog.publish(
            &action("zero-a"),
            crate::VerifiedOwnerManifest::new(empty)?.as_ref(),
            peer,
            None,
            ActionMode::Reuse,
        )?;
        let expected = DuplicateMisses {
            total: DuplicateTally {
                new_keys: 7,
                identical_outputs: 3,
                identical_results: 2,
            },
            payload: DuplicateTally {
                new_keys: 1,
                identical_outputs: 1,
                identical_results: 1,
            },
            zero_byte: DuplicateTally {
                new_keys: 3,
                identical_outputs: 2,
                identical_results: 1,
            },
            no_artifacts: DuplicateTally {
                new_keys: 2,
                identical_outputs: 0,
                identical_results: 1,
            },
        };
        assert_eq!(catalog.duplicate_misses()?, expected);
        drop(catalog);
        let catalog = history::ResultCatalog::open(dir.path(), 17, 1 << 20)?;
        assert_eq!(catalog.duplicate_misses()?, expected);
        Ok(())
    }
}
