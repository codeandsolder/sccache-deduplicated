//! Bounded, durable action-result metadata. No content pins or payloads.
use std::{
    fs::{self, File},
    io,
    path::{Path, PathBuf},
};

use anyhow::{Context, Result, ensure};
use bincode::Options;
use redb::{
    Database, ReadableDatabase, ReadableTable, ReadableTableMetadata, TableDefinition,
    WriteTransaction,
};
use serde::{Deserialize, Serialize};

use super::{ACTIONS, ActionRecord, NativeStore, RESULTS, duplicate_results, encoding};
use crate::{
    ActionFingerprint, ActionKey, ActionMode, PeerId, ResultId, ResultManifest,
    analytics::DuplicateMisses,
};

const MANIFESTS: TableDefinition<'static, &[u8; 32], &[u8]> =
    TableDefinition::new("evicted_result_manifests_v1");
const AGE: TableDefinition<'static, u64, &[u8; 32]> = TableDefinition::new("evicted_result_age_v1");
const STATE: TableDefinition<'static, u8, u64> = TableDefinition::new("evicted_result_state_v1");
const BYTES: u8 = 0;
const NEXT: u8 = 1;
const LIMIT: u8 = 2;

#[derive(Serialize, Deserialize)]
struct Receipt {
    sequence: u64,
    manifest: ResultManifest,
    producer: Option<PeerId>,
}

pub(super) fn initialize(write: &WriteTransaction) -> Result<()> {
    write.open_table(MANIFESTS)?;
    write.open_table(AGE)?;
    let mut state = write.open_table(STATE)?;
    for key in [BYTES, NEXT, LIMIT] {
        if state.get(key)?.is_none() {
            state.insert(key, 0)?;
        }
    }
    Ok(())
}

pub(super) fn configured_limit(db: &redb::Database) -> Result<u64> {
    let read = db.begin_read()?;
    let state = read.open_table(STATE)?;
    Ok(state
        .get(LIMIT)?
        .context("missing result history limit")?
        .value())
}

// Include fixed-size index keys, reverse index entry and value length in
// the budget, not just the variable manifest payload.
fn charge(bytes: usize) -> Result<u64> {
    u64::try_from(bytes)?
        .checked_add(80)
        .context("result history size overflow")
}

pub(super) fn forget(write: &WriteTransaction, action: ActionKey) -> Result<()> {
    let mut manifests = write.open_table(MANIFESTS)?;
    let Some(value) = manifests.remove(&action.0)? else {
        return Ok(());
    };
    let receipt: Receipt = encoding().deserialize(value.value())?;
    let removed = charge(value.value().len())?;
    ensure!(
        write.open_table(AGE)?.remove(receipt.sequence)?.is_some(),
        "missing result history age index"
    );
    let mut state = write.open_table(STATE)?;
    let bytes = state
        .get(BYTES)?
        .context("missing result history size")?
        .value();
    state.insert(
        BYTES,
        bytes
            .checked_sub(removed)
            .context("result history size underflow")?,
    )?;
    Ok(())
}

fn trim(write: &WriteTransaction, limit: u64) -> Result<()> {
    loop {
        let bytes = write
            .open_table(STATE)?
            .get(BYTES)?
            .context("missing result history size")?
            .value();
        if bytes <= limit {
            return Ok(());
        }
        let action = {
            let age = write.open_table(AGE)?;
            let (_, key) = age.first()?.context("missing result history age entry")?;
            ActionKey(*key.value())
        };
        forget(write, action)?;
        duplicate_results::forget(write, action)?;
    }
}

pub(super) fn remember(
    write: &WriteTransaction,
    action: ActionKey,
    manifest: ResultManifest,
    producer: Option<PeerId>,
    limit: u64,
) -> Result<bool> {
    if limit == 0 {
        return Ok(false);
    }
    forget(write, action)?;
    let mut state = write.open_table(STATE)?;
    let sequence = state
        .get(NEXT)?
        .context("missing result history sequence")?
        .value();
    let bytes = encoding().serialize(&Receipt {
        sequence,
        manifest,
        producer,
    })?;
    let added = charge(bytes.len())?;
    if added > limit {
        drop(state);
        duplicate_results::forget(write, action)?;
        return Ok(false);
    }
    let old = state
        .get(BYTES)?
        .context("missing result history size")?
        .value();
    state.insert(
        NEXT,
        sequence
            .checked_add(1)
            .context("result history sequence overflow")?,
    )?;
    state.insert(
        BYTES,
        old.checked_add(added)
            .context("result history size overflow")?,
    )?;
    drop(state);
    write
        .open_table(MANIFESTS)?
        .insert(&action.0, bytes.as_slice())?;
    write.open_table(AGE)?.insert(sequence, &action.0)?;
    trim(write, limit)?;
    Ok(true)
}

fn lookup_receipt(
    manifests: &impl ReadableTable<&'static [u8; 32], &'static [u8]>,
    action: ActionKey,
) -> Result<Option<Receipt>> {
    manifests
        .get(&action.0)?
        .map(|value| {
            let receipt: Receipt = encoding().deserialize(value.value())?;
            receipt.manifest.blobs()?;
            Ok(receipt)
        })
        .transpose()
}

pub(super) fn seed_duplicate_index(write: &WriteTransaction) -> Result<()> {
    let receipts = write.open_table(MANIFESTS)?;
    for item in receipts.iter()? {
        let (key, value) = item?;
        let receipt: Receipt = encoding().deserialize(value.value())?;
        duplicate_results::record_existing(write, ActionKey(*key.value()), &receipt.manifest)?;
    }
    Ok(())
}

impl NativeStore {
    /// Enable bounded result receipts at the scheduler. Receipts never pin
    /// bytes, and are pruned transactionally on eviction and limit changes.
    #[cfg(test)]
    pub(crate) fn enable_result_history(&self, limit: u64) -> Result<()> {
        let _mutation = self.inner.lock_mutations()?;
        let write = self.inner.db.begin_write()?;
        trim(&write, limit)?;
        write.open_table(STATE)?.insert(LIMIT, limit)?;
        write.commit()?;
        self.inner
            .result_history_limit
            .store(limit, std::sync::atomic::Ordering::Release);
        Ok(())
    }

    /// Read the scheduler-authoritative manifest even when its payloads
    /// have been evicted or lost. Never infer a result from a peer's action key.
    ///
    /// # Errors
    /// Returns an error for inconsistent metadata.
    pub fn result_receipt(&self, action: ActionKey) -> Result<Option<ResultManifest>> {
        let read = self.inner.db.begin_read()?;
        let actions = read.open_table(ACTIONS)?;
        if let Some(record) = actions.get(&action.0)? {
            let record: ActionRecord = encoding().deserialize(record.value())?;
            ensure!(
                record.fingerprint.key()? == action,
                "invalid indexed action fingerprint"
            );
            let results = read.open_table(RESULTS)?;
            let manifest: ResultManifest = encoding().deserialize(
                results
                    .get(&record.result.0)?
                    .context("missing indexed result")?
                    .value(),
            )?;
            ensure!(
                manifest.id()? == record.result,
                "invalid indexed result manifest"
            );
            return Ok(Some(manifest));
        }
        Ok(lookup_receipt(&read.open_table(MANIFESTS)?, action)?.map(|receipt| receipt.manifest))
    }
}

/// A durable scheduler receipt. The producer is a location hint, not proof
/// that the result still exists or that the worker is reachable.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ResultReceipt {
    /// Monotonic catalog insertion generation, independent of result identity.
    pub generation: u64,
    pub result: ResultId,
    pub manifest: ResultManifest,
    pub producer: PeerId,
}

impl TryFrom<Receipt> for ResultReceipt {
    type Error = anyhow::Error;
    fn try_from(receipt: Receipt) -> Result<Self> {
        Ok(Self {
            generation: receipt.sequence,
            result: receipt.manifest.id()?,
            manifest: receipt.manifest,
            producer: receipt.producer.context("missing result producer")?,
        })
    }
}

/// Scheduler metadata allocation is separate from worker CAS residency.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ResultCatalogStats {
    pub entries: u64,
    pub metadata_bytes: u64,
    pub allocated_bytes: u64,
    pub metadata_limit: u64,
}

/// The scheduler's authoritative mapping from action keys to exact result
/// manifests.
///
/// This database has no CAS directory, blob table, or payload
/// access. Workers exclusively own content and its eviction pins.
pub struct ResultCatalog {
    db: Database,
    path: PathBuf,
    limit: u64,
}

impl ResultCatalog {
    /// Open a metadata-only catalog with the same epoch semantics as worker
    /// stores. The caller chooses an owner-controlled state directory.
    ///
    /// # Errors
    /// Invalid bounds, inaccessible directory, or database failure.
    pub fn open(directory: &Path, epoch: u64, limit: u64) -> Result<Self> {
        const RESULT_CATALOG_PAGE_CACHE_BYTES: usize = 32 * 1024 * 1024;
        ensure!(epoch > 0 && limit > 0, "invalid result catalog bounds");
        let directory = NativeStore::owned_directory(directory)?;
        let path = directory.join("result-catalog.redb");
        match fs::symlink_metadata(&path) {
            Ok(metadata) => ensure!(metadata.is_file(), "result catalog is not a regular file"),
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(error.into()),
        }
        let db = Database::builder()
            .set_cache_size(RESULT_CATALOG_PAGE_CACHE_BYTES)
            .create(&path)?;
        File::open(&directory)?.sync_all()?;
        NativeStore::initialize_epoch(&db, epoch)?;
        let write = db.begin_write()?;
        initialize(&write)?;
        duplicate_results::initialize(&write, false)?;
        trim(&write, limit)?;
        write.open_table(STATE)?.insert(LIMIT, limit)?;
        write.commit()?;
        Ok(Self { db, path, limit })
    }

    /// Look up a receipt without claiming a cache hit. The scheduler must
    /// obtain an exact owner lease before admitting it as a hit.
    ///
    /// # Errors
    /// Invalid index metadata or database failure.
    pub fn lookup(&self, action: ActionKey) -> Result<Option<ResultReceipt>> {
        let read = self.db.begin_read()?;
        lookup_receipt(&read.open_table(MANIFESTS)?, action)?
            .map(ResultReceipt::try_from)
            .transpose()
    }

    /// Publish metadata after acquiring the worker's exact result lease.
    /// An existing different receipt can only be replaced if the caller
    /// observed that result before obtaining its exclusive compile permit.
    /// The caller can replay the same result after a lost response. Other
    /// receipt eviction can remove the expected previous record but cannot
    /// authorize overwriting a different current result.
    ///
    /// # Errors
    /// Invalid manifest, stale conflicting receipt, metadata capacity or
    /// durable transaction failure.
    pub(crate) fn publish(
        &self,
        fingerprint: &ActionFingerprint,
        manifest: ResultManifest,
        producer: PeerId,
        expected: Option<ResultId>,
        mode: ActionMode,
    ) -> Result<ResultId> {
        let action = fingerprint.key()?;
        manifest.blobs()?;
        let result = manifest.id()?;
        let outputs = duplicate_results::output_identity(&manifest)?;
        let has_outputs = !manifest.outputs.is_empty();
        let write = self.db.begin_write()?;
        if let Some(previous) = lookup_receipt(&write.open_table(MANIFESTS)?, action)? {
            let previous = ResultReceipt::try_from(previous)?;
            ensure!(
                previous.result == result || Some(previous.result) == expected,
                "result receipt changed before publication"
            );
            if previous.result == result {
                ensure!(
                    previous.manifest == manifest,
                    "conflicting exact result manifest"
                );
                if previous.producer == producer {
                    return Ok(result);
                }
            }
        }
        // Counter/index and mapping are in the same transaction. Oversize
        // metadata or a failed commit cannot erase a previous receipt.
        duplicate_results::observe(
            &write,
            action,
            &outputs,
            &result.0,
            mode == ActionMode::Reuse,
            has_outputs,
        )?;
        ensure!(
            remember(&write, action, manifest, Some(producer), self.limit)?,
            "result receipt exceeds metadata catalog capacity"
        );
        write.commit()?;
        Ok(result)
    }

    pub(crate) fn update_producer(
        &self,
        action: ActionKey,
        expected: ResultId,
        producer: PeerId,
    ) -> Result<()> {
        let write = self.db.begin_write()?;
        {
            let mut manifests = write.open_table(MANIFESTS)?;
            let Some(mut receipt) = lookup_receipt(&manifests, action)? else {
                return Ok(());
            };
            if receipt.manifest.id()? != expected || receipt.producer == Some(producer) {
                return Ok(());
            }
            ensure!(receipt.producer.is_some(), "missing result producer");
            let previous = encoding().serialized_size(&receipt)?;
            receipt.producer = Some(producer);
            let bytes = encoding().serialize(&receipt)?;
            ensure!(
                u64::try_from(bytes.len())? == previous,
                "producer update changed receipt charge"
            );
            manifests.insert(&action.0, bytes.as_slice())?;
        }
        write.commit()?;
        Ok(())
    }

    /// Durable cross-action duplicate telemetry, including receipts from
    /// different workers.
    /// # Errors
    /// Counter metadata cannot be read.
    pub fn duplicate_misses(&self) -> Result<DuplicateMisses> {
        duplicate_results::counts(&self.db)
    }

    /// Observe metadata index allocation separately from its metadata budget.
    /// # Errors
    /// The database or filesystem metadata cannot be read.
    pub fn stats(&self) -> Result<ResultCatalogStats> {
        let read = self.db.begin_read()?;
        let state = read.open_table(STATE)?;
        Ok(ResultCatalogStats {
            entries: read.open_table(MANIFESTS)?.len()?,
            metadata_bytes: state
                .get(BYTES)?
                .context("missing result catalog size")?
                .value(),
            allocated_bytes: super::allocation::bytes(&fs::metadata(&self.path)?)?,
            metadata_limit: self.limit,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Artifact, BlobRef, ContentId};
    use redb::TableHandle as _;
    use std::collections::BTreeMap;

    fn action(name: &str) -> ActionFingerprint {
        ActionFingerprint {
            schema: name.into(),
            components: BTreeMap::new(),
        }
    }

    fn result(data: &[u8]) -> ResultManifest {
        ResultManifest {
            outputs: BTreeMap::from([(
                "obj".into(),
                Artifact::File {
                    blob: BlobRef {
                        id: ContentId::of(data),
                        size: data.len() as u64,
                    },
                    mode: None,
                },
            )]),
            stdout: None,
            stderr: None,
        }
    }

    fn peer(value: u8) -> PeerId {
        PeerId::from_digest([value; 32])
    }

    #[test]
    fn metadata_only_catalog_keeps_exact_receipts_and_cross_worker_duplicates() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let first = action("first");
        let second = action("second");
        let old = result(b"old");
        let new = result(b"new");
        let old_id = old.id()?;
        {
            let catalog = ResultCatalog::open(dir.path(), 11, 4096)?;
            catalog.publish(&first, old.clone(), peer(1), None, ActionMode::Reuse)?;
            catalog.publish(&second, old.clone(), peer(2), None, ActionMode::Reuse)?;
            catalog.publish(&first, old.clone(), peer(1), None, ActionMode::Reuse)?;
            assert_eq!(
                catalog.duplicate_misses()?,
                DuplicateMisses {
                    new_keys: 2,
                    identical_outputs: 1,
                    identical_results: 1,
                }
            );
            assert!(
                catalog
                    .publish(&first, new.clone(), peer(3), None, ActionMode::Refresh)
                    .is_err()
            );
            assert_eq!(
                catalog
                    .lookup(first.key()?)?
                    .context("missing receipt")?
                    .result,
                old_id
            );
            catalog.publish(
                &first,
                new.clone(),
                peer(3),
                Some(old_id),
                ActionMode::Refresh,
            )?;
            assert!(
                catalog
                    .publish(
                        &first,
                        old.clone(),
                        peer(1),
                        Some(old_id),
                        ActionMode::Reuse
                    )
                    .is_err()
            );
            assert_eq!(catalog.stats()?.entries, 2);
            assert!(catalog.stats()?.allocated_bytes > 0);
            let tables = catalog
                .db
                .begin_read()?
                .list_tables()?
                .map(|t| t.name().to_owned())
                .collect::<Vec<_>>();
            assert!(!tables.iter().any(|name| name.starts_with("blobs_")
                || name.starts_with("actions_")
                || name.starts_with("trees_")));
            assert_eq!(fs::read_dir(dir.path())?.count(), 1);
        }
        let catalog = ResultCatalog::open(dir.path(), 11, 4096)?;
        let updated = catalog
            .lookup(first.key()?)?
            .context("missing refreshed receipt")?;
        assert_eq!(updated.manifest, new);
        assert_eq!(updated.producer, peer(3));
        assert_eq!(
            catalog
                .lookup(second.key()?)?
                .context("missing original receipt")?
                .manifest,
            old
        );
        assert_eq!(catalog.duplicate_misses()?.identical_results, 1);
        drop(catalog);
        let catalog = ResultCatalog::open(dir.path(), 12, 4096)?;
        assert_eq!(catalog.stats()?.entries, 0);
        assert_eq!(catalog.duplicate_misses()?, DuplicateMisses::default());
        Ok(())
    }

    #[test]
    fn receipt_budget_trims_metadata_and_oversize_write_is_transactional() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let first = action("first");
        let second = action("second");
        let manifest = result(b"object");
        let limit = {
            let catalog = ResultCatalog::open(dir.path(), 11, 4096)?;
            catalog.publish(&first, manifest.clone(), peer(1), None, ActionMode::Reuse)?;
            catalog.stats()?.metadata_bytes
        };
        let catalog = ResultCatalog::open(dir.path(), 11, limit)?;
        catalog.publish(&second, manifest.clone(), peer(2), None, ActionMode::Reuse)?;
        assert!(catalog.lookup(first.key()?)?.is_none());
        assert_eq!(catalog.stats()?.entries, 1);
        let previous = catalog.lookup(second.key()?)?;
        let counts = catalog.duplicate_misses()?;
        let mut too_big = manifest.clone();
        let output = too_big.outputs["obj"].clone();
        for index in 0..100 {
            too_big
                .outputs
                .insert(format!("output-{index}"), output.clone());
        }
        assert!(
            catalog
                .publish(
                    &second,
                    too_big,
                    peer(3),
                    Some(manifest.id()?),
                    ActionMode::Refresh
                )
                .is_err()
        );
        assert_eq!(catalog.lookup(second.key()?)?, previous);
        assert_eq!(catalog.duplicate_misses()?, counts);
        assert_eq!(catalog.stats()?.metadata_bytes, limit);
        Ok(())
    }
}
