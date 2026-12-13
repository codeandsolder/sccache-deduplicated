//! Bounded, durable action-result metadata. No content pins or payloads.
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::{self, File},
    io,
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
};

use anyhow::{Context, Result, ensure};

use redb::{
    Database, ReadableDatabase, ReadableTable, ReadableTableMetadata, TableDefinition,
    WriteTransaction,
};
use serde::{Deserialize, Serialize};

use super::{ACTIONS, ActionRecord, NativeStore, RESULTS, duplicate_results, encoding};
use crate::{
    ActionFingerprint, ActionKey, ActionMode, PeerId, ResultCatalogStats, ResultId, ResultManifest,
    VerifiedOwnerManifest,
    analytics::{DuplicateMisses, DuplicatePublication, DuplicateReceipt},
};

mod discovery;
mod incremental;
pub use incremental::Retirement;

const MANIFESTS: TableDefinition<'static, &[u8; 32], &[u8]> =
    TableDefinition::new("evicted_result_manifests_v1");
const AGE: TableDefinition<'static, u64, &[u8; 32]> = TableDefinition::new("evicted_result_age_v1");
const STATE: TableDefinition<'static, u8, u64> = TableDefinition::new("evicted_result_state_v1");
const BYTES: u8 = 0;
const NEXT: u8 = 1;
const LIMIT: u8 = 2;

// Only proven hits affect eviction. Keep the working-set evidence bounded and
// avoid a durable write transaction on the hit path.
const RECENT_HITS_CAPACITY: usize = 16_384;
const EVICTION_CANDIDATES: usize = 256;

#[derive(Clone, Copy)]
struct HitRecency {
    generation: u64,
    order: u64,
}

#[derive(Default)]
pub(super) struct RecentHits {
    actions: BTreeMap<ActionKey, HitRecency>,
    order: BTreeMap<u64, ActionKey>,
    next: u64,
}

impl RecentHits {
    fn record(&mut self, action: ActionKey, generation: u64) {
        if self
            .actions
            .get(&action)
            .is_some_and(|hit| hit.generation > generation)
        {
            return;
        }
        if self.next == u64::MAX {
            *self = Self::default();
        }
        let order = self.next;
        self.next += 1;
        if let Some(old) = self
            .actions
            .insert(action, HitRecency { generation, order })
        {
            self.order.remove(&old.order);
        }
        self.order.insert(order, action);
        if self.order.len() > RECENT_HITS_CAPACITY
            && let Some((_, oldest)) = self.order.pop_first()
        {
            self.actions.remove(&oldest);
        }
    }

    fn last_use(&self, action: ActionKey, generation: u64) -> Option<u64> {
        self.actions
            .get(&action)
            .filter(|hit| hit.generation == generation)
            .map(|hit| hit.order)
    }
}

#[derive(Serialize, Deserialize)]
struct Receipt<M = ResultManifest> {
    sequence: u64,
    manifest: M,
    producer: Option<PeerId>,
}

pub(super) fn initialize(write: &WriteTransaction) -> Result<()> {
    write.open_table(MANIFESTS)?;
    write.open_table(AGE)?;
    discovery::initialize(write)?;
    let mut state = write.open_table(STATE)?;
    for key in [BYTES, NEXT, LIMIT] {
        if state.get(key)?.is_none() {
            state.insert(key, 0)?;
        }
    }
    Ok(())
}

pub(super) fn reset(write: &WriteTransaction) -> Result<()> {
    write.open_table(MANIFESTS)?.retain(|_, _| false)?;
    write.open_table(AGE)?.retain(|_, _| false)?;
    discovery::reset(write)?;
    let mut state = write.open_table(STATE)?;
    state.insert(BYTES, 0)?;
    state.insert(NEXT, 0)?;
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
    let receipt: Receipt = encoding().decode(value.value())?;
    let removed = charge(value.value().len())?;
    discovery::forget(write, action, receipt.sequence)?;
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

fn eviction_candidate(
    write: &WriteTransaction,
    recent: Option<&Mutex<RecentHits>>,
    protected: Option<ActionKey>,
) -> Result<ActionKey> {
    let age = write.open_table(AGE)?;
    let Some(recent) = recent else {
        let (_, key) = age.first()?.context("missing result history age entry")?;
        return Ok(ActionKey(*key.value()));
    };
    let recent = recent
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let mut victim: Option<(u64, ActionKey)> = None;
    for entry in age.iter()?.take(EVICTION_CANDIDATES) {
        let (generation, key) = entry?;
        let action = ActionKey(*key.value());
        if protected == Some(action) {
            continue;
        }
        let Some(last_use) = recent.last_use(action, generation.value()) else {
            drop(recent);
            return Ok(action);
        };
        if victim.is_none_or(|(oldest, _)| last_use < oldest) {
            victim = Some((last_use, action));
        }
    }
    drop(recent);
    victim
        .map(|(_, action)| action)
        .context("missing unprotected result history age entry")
}

fn trim(
    write: &WriteTransaction,
    limit: u64,
    recent: Option<&Mutex<RecentHits>>,
    protected: Option<ActionKey>,
) -> Result<()> {
    loop {
        let bytes = write
            .open_table(STATE)?
            .get(BYTES)?
            .context("missing result history size")?
            .value()
            .checked_add(discovery::write_charge(write)?)
            .context("result history charge overflow")?;
        if bytes <= limit {
            return Ok(());
        }
        let action = eviction_candidate(write, recent, protected)?;
        forget(write, action)?;
        duplicate_results::forget(write, action)?;
    }
}

// A single-alias eviction need not decode a result manifest when
// receipt retention is disabled. Whole-result eviction reuses its already
// decoded manifest across every alias.
pub(super) fn remember_evicted<M: std::borrow::Borrow<ResultManifest>>(
    write: &WriteTransaction,
    action: ActionKey,
    limit: u64,
    manifest: impl FnOnce() -> Result<M>,
) -> Result<()> {
    if limit == 0 {
        duplicate_results::forget(write, action)?;
    } else {
        remember(write, action, manifest()?.borrow(), None, limit, None, None)?;
    }
    Ok(())
}

pub(super) fn remember(
    write: &WriteTransaction,
    action: ActionKey,
    manifest: &ResultManifest,
    producer: Option<PeerId>,
    limit: u64,
    recent: Option<&Mutex<RecentHits>>,
    group: Option<ActionKey>,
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
    let bytes = encoding().encode(&Receipt {
        sequence,
        manifest,
        producer,
    })?;
    let added = charge(bytes.len())?;
    let total_added = added
        .checked_add(group.map_or(0, |_| discovery::INDEX_CHARGE))
        .context("result history charge overflow")?;
    if total_added > limit {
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
    if let Some(group) = group {
        discovery::insert(write, group, action, sequence)?;
    }
    trim(write, limit, recent, Some(action))?;
    Ok(true)
}

fn lookup_receipt(
    manifests: &impl ReadableTable<&'static [u8; 32], &'static [u8]>,
    action: ActionKey,
) -> Result<Option<Receipt>> {
    manifests
        .get(&action.0)?
        .map(|value| Ok(encoding().decode(value.value())?))
        .transpose()
}

pub(super) fn seed_duplicate_index(write: &WriteTransaction) -> Result<()> {
    let receipts = write.open_table(MANIFESTS)?;
    for item in receipts.iter()? {
        let (key, value) = item?;
        let receipt: Receipt = encoding().decode(value.value())?;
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
        trim(&write, limit, None, None)?;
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
            let record: ActionRecord = encoding().decode(record.value())?;
            ensure!(
                record.fingerprint.key()? == action,
                "invalid indexed action fingerprint"
            );
            let results = read.open_table(RESULTS)?;
            let manifest: ResultManifest = encoding().decode(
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
        lookup_receipt(&read.open_table(MANIFESTS)?, action)?
            .map(|receipt| {
                receipt.manifest.blobs()?;
                Ok(receipt.manifest)
            })
            .transpose()
    }
}

/// A durable scheduler receipt. The producer is a location hint, not proof
/// that the result still exists or that the worker is reachable.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ResultReceipt {
    /// Monotonic catalog insertion generation, independent of result identity.
    pub generation: u64,
    pub manifest: Arc<VerifiedOwnerManifest<ResultManifest>>,
    pub producer: PeerId,
}

impl ResultReceipt {
    #[must_use = "the result identity binds the verified receipt manifest"]
    pub fn result(&self) -> ResultId {
        self.manifest.id()
    }
}

impl TryFrom<Receipt> for ResultReceipt {
    type Error = anyhow::Error;
    fn try_from(receipt: Receipt) -> Result<Self> {
        Ok(Self {
            generation: receipt.sequence,
            manifest: VerifiedOwnerManifest::new(receipt.manifest)?,
            producer: receipt.producer.context("missing result producer")?,
        })
    }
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
    recent_hits: Mutex<RecentHits>,
}

enum Publication {
    Exact {
        expected: Option<ResultId>,
        mode: ActionMode,
    },
    Discovery(ActionKey),
}

impl ResultCatalog {
    /// Open a metadata-only catalog with the same epoch semantics as worker
    /// stores. The caller chooses an owner-controlled state directory.
    ///
    /// # Errors
    /// Invalid bounds, inaccessible directory, or database failure.
    pub fn open(directory: &Path, epoch: u64, limit: u64) -> Result<Self> {
        Self::open_inner(directory, epoch, crate::RESULT_EPOCH, limit)
    }

    fn open_inner(directory: &Path, epoch: u64, result_epoch: u64, limit: u64) -> Result<Self> {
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
        NativeStore::initialize_epoch(&db, Some(epoch))?;
        let write = db.begin_write()?;
        initialize(&write)?;
        duplicate_results::initialize(&write, false)?;
        incremental::initialize(&write)?;
        NativeStore::initialize_result_epoch(&write, result_epoch, |_| Ok(()))?;
        {
            let manifests = write.open_table(MANIFESTS)?;
            discovery::reconcile(&write, |action, generation| {
                Ok(lookup_receipt(&manifests, action)?
                    .is_some_and(|receipt| receipt.sequence == generation))
            })?;
        }
        trim(&write, limit, None, None)?;
        write.open_table(STATE)?.insert(LIMIT, limit)?;
        write.commit()?;
        Ok(Self {
            db,
            path,
            limit,
            recent_hits: Mutex::default(),
        })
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

    /// Select the newest eligible receipt and its metadata in one read
    /// transaction. The original provisional alias is an ordinary retained
    /// receipt too; it competes for the same budget.
    pub(crate) fn next_discovery(
        &self,
        group: ActionKey,
        rejected: &BTreeSet<u64>,
        before: Option<u64>,
    ) -> Result<Option<(ActionKey, ResultReceipt)>> {
        let read = self.db.begin_read()?;
        let candidate = discovery::next(&read, group, rejected, before)?;
        let manifests = read.open_table(MANIFESTS)?;
        if let Some(receipt) = lookup_receipt(&manifests, group)?
            && before.is_none_or(|generation| receipt.sequence < generation)
            && !rejected.contains(&receipt.sequence)
            && candidate.is_none_or(|(_, generation)| receipt.sequence > generation)
        {
            return Ok(Some((group, ResultReceipt::try_from(receipt)?)));
        }
        let Some((action, generation)) = candidate else {
            return Ok(None);
        };
        let receipt =
            lookup_receipt(&manifests, action)?.context("missing indexed discovery receipt")?;
        ensure!(
            receipt.sequence == generation,
            "discovery index generation mismatch"
        );
        Ok(Some((action, ResultReceipt::try_from(receipt)?)))
    }

    /// The provisional action's single-flight permit is held by the caller.
    /// Receipt metadata is charged and trimmed by the ordinary result
    /// history transaction, and never pins worker payloads.
    pub(crate) fn publish_discovery(
        &self,
        group: ActionKey,
        manifest: &VerifiedOwnerManifest<ResultManifest>,
        producer: PeerId,
    ) -> Result<ResultId> {
        crate::wire::DependencyDiscovery::reference(manifest.manifest())?;
        let action = crate::wire::DependencyDiscovery::fingerprint(group, manifest.id()).key()?;
        self.publish_receipt(action, manifest, producer, &Publication::Discovery(group))
            .map(|(id, _)| id)
    }

    /// Mark a verified live owner hit, not a metadata-only lookup.
    pub(crate) fn record_hit(&self, action: ActionKey, generation: u64) {
        self.recent_hits
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .record(action, generation);
    }

    /// Exclusive upper bound on receipt generations already present.
    pub(crate) fn generation_watermark(&self) -> Result<u64> {
        let read = self.db.begin_read()?;
        let state = read.open_table(STATE)?;
        Ok(state
            .get(NEXT)?
            .context("missing catalog sequence")?
            .value())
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
        manifest: &VerifiedOwnerManifest<ResultManifest>,
        producer: PeerId,
        expected: Option<ResultId>,
        mode: ActionMode,
    ) -> Result<(ResultId, Option<DuplicatePublication>)> {
        self.publish_receipt(
            fingerprint.key()?,
            manifest,
            producer,
            &Publication::Exact { expected, mode },
        )
    }

    fn publish_receipt(
        &self,
        action: ActionKey,
        manifest: &VerifiedOwnerManifest<ResultManifest>,
        producer: PeerId,
        publication: &Publication,
    ) -> Result<(ResultId, Option<DuplicatePublication>)> {
        let result = manifest.id();
        let manifest = manifest.manifest();
        let write = self.db.begin_write()?;
        let (expected, group, mode) = match *publication {
            Publication::Exact { expected, mode } => (expected, None, mode),
            Publication::Discovery(group) => (None, Some(group), ActionMode::Refresh),
        };
        if let Some(previous) = lookup_receipt(&write.open_table(MANIFESTS)?, action)? {
            let previous = ResultReceipt::try_from(previous)?;
            ensure!(
                previous.result() == result || Some(previous.result()) == expected,
                "result receipt changed before publication"
            );
            if previous.result() == result {
                ensure!(
                    previous.manifest.manifest() == manifest,
                    "conflicting exact result manifest"
                );
                if group.is_none() && previous.producer == producer {
                    return Ok((result, None));
                }
            }
        }
        let duplicate = if let Some(group) = group {
            // Each successful re-observation advances the catalog generation:
            // a previously missing resolved result can now be resident.
            // Replace an identical receipt stored under the original
            // provisional alias rather than charging the same receipt twice.
            if lookup_receipt(&write.open_table(MANIFESTS)?, group)?
                .map(|receipt| receipt.manifest.id())
                .transpose()?
                == Some(result)
            {
                forget(&write, group)?;
                duplicate_results::forget(&write, group)?;
            }
            None
        } else {
            // Counter/index and mapping are in the same transaction. Oversize
            // metadata or a failed commit cannot erase a previous receipt.
            let outputs = duplicate_results::OutputIdentity::new(manifest)?;
            duplicate_results::observe(
                &write,
                action,
                outputs,
                &result.0,
                mode == ActionMode::Reuse,
            )?
            .map(|keys| -> Result<_> {
                let manifests = write.open_table(MANIFESTS)?;
                let receipt = |action: ActionKey| -> Result<DuplicateReceipt> {
                    let prior =
                        lookup_receipt(&manifests, action)?.context("missing duplicate receipt")?;
                    Ok(DuplicateReceipt {
                        action,
                        generation: prior.sequence,
                        producer: prior.producer.context("missing duplicate producer")?,
                    })
                };
                let output_match = keys.output.map(receipt).transpose()?;
                let result_match = if keys.result == keys.output {
                    output_match
                } else {
                    keys.result.map(receipt).transpose()?
                };
                Ok(DuplicatePublication {
                    action,
                    result,
                    producer,
                    class: keys.class,
                    output_match,
                    result_match,
                })
            })
            .transpose()?
        };
        ensure!(
            remember(
                &write,
                action,
                manifest,
                Some(producer),
                self.limit,
                Some(&self.recent_hits),
                group,
            )?,
            "result receipt exceeds metadata catalog capacity"
        );
        write.commit()?;
        Ok((result, duplicate))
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
            receipt.manifest.blobs()?;
            if receipt.manifest.id()? != expected || receipt.producer == Some(producer) {
                return Ok(());
            }
            ensure!(receipt.producer.is_some(), "missing result producer");
            let previous = encoding().encoded_size(&receipt)?;
            receipt.producer = Some(producer);
            let bytes = encoding().encode(&receipt)?;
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
                .value()
                .checked_add(discovery::read_charge(&read)?)
                .context("result catalog charge overflow")?,
            allocated_bytes: super::allocation::bytes(&fs::metadata(&self.path)?)?,
            metadata_limit: self.limit,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Artifact, BlobRef, ContentId};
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

    fn publish(
        catalog: &ResultCatalog,
        fingerprint: &ActionFingerprint,
        manifest: ResultManifest,
        producer: PeerId,
        expected: Option<ResultId>,
        mode: ActionMode,
    ) -> Result<ResultId> {
        catalog
            .publish(
                fingerprint,
                VerifiedOwnerManifest::new(manifest)?.as_ref(),
                producer,
                expected,
                mode,
            )
            .map(|(id, _)| id)
    }

    #[test]
    fn duplicate_publications_distinguish_exact_results_and_admission_timing() -> Result<()> {
        use crate::analytics::DuplicateOutputClass;
        let dir = tempfile::tempdir()?;
        let catalog = ResultCatalog::open(dir.path(), 17, 1 << 20)?;
        let first = action("first");
        let exact = VerifiedOwnerManifest::new(result(b"object"))?;
        let (_, duplicate) = catalog.publish(&first, &exact, peer(1), None, ActionMode::Reuse)?;
        assert!(duplicate.is_none());
        let admission = catalog.generation_watermark()?;
        let second = action("second");
        let (_, duplicate) = catalog.publish(&second, &exact, peer(2), None, ActionMode::Reuse)?;
        let duplicate = duplicate.context("missing exact duplicate evidence")?;
        assert_eq!(duplicate.action, second.key()?);
        assert_eq!(duplicate.class, DuplicateOutputClass::Payload);
        let matched = duplicate.result_match.context("missing exact match")?;
        assert_eq!(matched.action, first.key()?);
        assert_eq!(matched.producer, peer(1));
        assert!(matched.generation < admission);
        assert_eq!(duplicate.output_match, Some(matched));

        let mut warning = result(b"object");
        warning.stderr = Some(BlobRef {
            id: ContentId::of(b"warning"),
            size: 7,
        });
        let warning = VerifiedOwnerManifest::new(warning)?;
        let (_, duplicate) = catalog.publish(
            &action("different diagnostics"),
            &warning,
            peer(3),
            None,
            ActionMode::Reuse,
        )?;
        let duplicate = duplicate.context("missing artifact-only evidence")?;
        assert!(duplicate.output_match.is_some());
        assert!(duplicate.result_match.is_none());

        // A result first published during compilation is distinguishable
        // from the result that could already have been found at admission.
        let novel = VerifiedOwnerManifest::new(result(b"novel"))?;
        let during = action("during");
        catalog.publish(&during, &novel, peer(1), None, ActionMode::Reuse)?;
        let (_, duplicate) =
            catalog.publish(&action("later"), &novel, peer(2), None, ActionMode::Reuse)?;
        let matched = duplicate
            .context("missing concurrent evidence")?
            .result_match
            .context("missing concurrent result")?;
        assert_eq!(matched.action, during.key()?);
        assert!(matched.generation >= admission);
        for (fingerprint, mode) in [
            (&second, ActionMode::Reuse),
            (&action("refresh"), ActionMode::Refresh),
        ] {
            let (_, duplicate) = catalog.publish(fingerprint, &exact, peer(2), None, mode)?;
            assert!(duplicate.is_none());
        }
        Ok(())
    }

    #[test]
    fn metadata_only_catalog_keeps_exact_receipts_and_cross_worker_duplicates() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let first = action("first");
        let second = action("second");
        let old = VerifiedOwnerManifest::new(result(b"old"))?;
        let new = VerifiedOwnerManifest::new(result(b"new"))?;
        let old_id = old.id();
        {
            let catalog = ResultCatalog::open(dir.path(), 11, 4096)?;
            catalog.publish(&first, &old, peer(1), None, ActionMode::Reuse)?;
            catalog.publish(&second, &old, peer(2), None, ActionMode::Reuse)?;
            catalog.publish(&first, &old, peer(1), None, ActionMode::Reuse)?;
            assert_eq!(
                catalog.duplicate_misses()?.total,
                crate::analytics::DuplicateTally {
                    new_keys: 2,
                    identical_outputs: 1,
                    identical_results: 1,
                }
            );
            assert!(
                catalog
                    .publish(&first, &new, peer(3), None, ActionMode::Refresh)
                    .is_err()
            );
            assert_eq!(
                catalog
                    .lookup(first.key()?)?
                    .context("missing receipt")?
                    .result(),
                old_id
            );
            catalog.publish(&first, &new, peer(3), Some(old_id), ActionMode::Refresh)?;
            assert!(
                catalog
                    .publish(&first, &old, peer(1), Some(old_id), ActionMode::Reuse)
                    .is_err()
            );
            assert_eq!(catalog.stats()?.entries, 2);
            assert!(catalog.stats()?.allocated_bytes > 0);
            assert!(catalog.stats()?.metadata_bytes <= catalog.stats()?.metadata_limit);
        }
        let catalog = ResultCatalog::open(dir.path(), 11, 4096)?;
        let updated = catalog
            .lookup(first.key()?)?
            .context("missing refreshed receipt")?;
        assert_eq!(updated.manifest.manifest(), new.manifest());
        assert_eq!(updated.producer, peer(3));
        assert_eq!(
            catalog
                .lookup(second.key()?)?
                .context("missing original receipt")?
                .manifest
                .manifest(),
            old.manifest()
        );
        assert_eq!(catalog.duplicate_misses()?.total.identical_results, 1);
        drop(catalog);
        let catalog = ResultCatalog::open(dir.path(), 12, 4096)?;
        assert_eq!(catalog.stats()?.entries, 0);
        assert_eq!(catalog.duplicate_misses()?, DuplicateMisses::default());
        Ok(())
    }

    #[test]
    fn result_epoch_retires_scheduler_receipts_without_resetting_cas_epoch() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let open = |epoch| ResultCatalog::open_inner(dir.path(), 18, epoch, 4096);
        let first = action("old first");
        let second = action("old second");
        let manifest = VerifiedOwnerManifest::new(result(b"identical bytes"))?;
        let catalog = open(1)?;
        catalog.publish(&first, &manifest, peer(1), None, ActionMode::Reuse)?;
        catalog.publish(&second, &manifest, peer(2), None, ActionMode::Reuse)?;
        assert_eq!(catalog.duplicate_misses()?.total.identical_results, 1);
        drop(catalog);
        let catalog = open(1)?;
        assert!(catalog.lookup(first.key()?)?.is_some());
        drop(catalog);
        let catalog = open(2)?;
        assert!(catalog.lookup(first.key()?)?.is_none());
        assert!(catalog.lookup(second.key()?)?.is_none());
        assert_eq!(catalog.stats()?.entries, 0);
        assert_eq!(
            catalog.duplicate_misses()?,
            crate::analytics::DuplicateMisses::default()
        );
        catalog.publish(&first, &manifest, peer(1), None, ActionMode::Reuse)?;
        drop(catalog);
        let catalog = open(2)?;
        assert_eq!(
            catalog
                .lookup(first.key()?)?
                .context("fresh receipt missing")?
                .result(),
            manifest.id()
        );
        assert_eq!(catalog.duplicate_misses()?.total.new_keys, 1);
        let write = catalog.db.begin_write()?;
        write
            .open_table(super::super::STORE_EPOCH)?
            .remove(super::super::RESULT_EPOCH_KEY)?;
        write.commit()?;
        drop(catalog);
        let catalog = open(2)?;
        assert!(catalog.lookup(first.key()?)?.is_none());
        assert_eq!(catalog.stats()?.entries, 0);
        Ok(())
    }

    fn two_receipt_catalog(
        path: &Path,
        actions: [&ActionFingerprint; 2],
        manifest: &ResultManifest,
    ) -> Result<ResultCatalog> {
        let catalog = ResultCatalog::open(path, 11, 4096)?;
        for fingerprint in actions {
            publish(
                &catalog,
                fingerprint,
                manifest.clone(),
                peer(1),
                None,
                ActionMode::Reuse,
            )?;
        }
        let limit = catalog.stats()?.metadata_bytes;
        drop(catalog);
        ResultCatalog::open(path, 11, limit)
    }

    #[test]
    fn discovery_receipts_share_catalog_budget_and_retire_their_indexes() -> Result<()> {
        use crate::{owner_test_support::discovery as fixture, wire::DependencyDiscovery};
        let dir = tempfile::tempdir()?;
        let group = action("provisional").key()?;
        let other_group = action("other").key()?;
        let first = VerifiedOwnerManifest::new(fixture(b"first")?.manifest()?)?;
        let second = VerifiedOwnerManifest::new(fixture(b"second")?.manifest()?)?;
        let key = |group, manifest: &VerifiedOwnerManifest<ResultManifest>| {
            DependencyDiscovery::fingerprint(group, manifest.id()).key()
        };
        let first_key = key(group, &first)?;
        let second_key = key(group, &second)?;
        let candidates =
            |catalog: &ResultCatalog, group, rejected: &BTreeSet<u64>| -> Result<Vec<ActionKey>> {
                let mut keys = Vec::new();
                let mut before = None;
                while let Some((key, receipt)) = catalog.next_discovery(group, rejected, before)? {
                    keys.push(key);
                    before = Some(receipt.generation);
                }
                Ok(keys)
            };
        let empty = BTreeSet::new();
        let catalog = ResultCatalog::open(dir.path(), 11, 4096)?;
        catalog.publish_discovery(group, &first, peer(1))?;
        let first_charge = catalog.stats()?.metadata_bytes;
        assert!(first_charge > discovery::INDEX_CHARGE);
        catalog.publish_discovery(group, &second, peer(1))?;
        let second_generation = catalog
            .lookup(second_key)?
            .context("missing receipt")?
            .generation;
        assert_eq!(
            candidates(&catalog, group, &empty)?,
            vec![second_key, first_key]
        );
        assert_eq!(
            candidates(&catalog, group, &BTreeSet::from([second_generation]))?,
            vec![first_key]
        );
        assert_eq!(
            candidates(&catalog, other_group, &empty)?,
            Vec::<ActionKey>::new()
        );
        let charge = catalog.stats()?.metadata_bytes;
        assert_eq!(charge, 2 * first_charge);
        catalog.publish_discovery(group, &second, peer(2))?;
        assert_eq!(catalog.stats()?.metadata_bytes, charge);
        assert_eq!(catalog.stats()?.entries, 2);
        assert_eq!(
            candidates(&catalog, group, &BTreeSet::from([second_generation]))?,
            vec![second_key, first_key]
        );
        drop(catalog);

        // Reopening with a smaller budget must remove the stale secondary
        // index in the same transaction as the result receipt.
        let catalog = ResultCatalog::open(dir.path(), 11, first_charge)?;
        assert_eq!(catalog.stats()?.metadata_bytes, first_charge);
        assert_eq!(candidates(&catalog, group, &empty)?, vec![second_key]);
        assert!(catalog.lookup(first_key)?.is_none());
        let other_key = key(other_group, &first)?;
        catalog.publish_discovery(other_group, &first, peer(1))?;
        assert_eq!(
            candidates(&catalog, group, &empty)?,
            Vec::<ActionKey>::new()
        );
        assert_eq!(candidates(&catalog, other_group, &empty)?, vec![other_key]);
        assert!(catalog.lookup(second_key)?.is_none());
        assert_eq!(catalog.stats()?.metadata_bytes, first_charge);
        drop(catalog);

        // Result epoch retirement must clear the group indexes too.
        let catalog =
            ResultCatalog::open_inner(dir.path(), 11, crate::RESULT_EPOCH + 1, first_charge)?;
        assert_eq!(
            candidates(&catalog, other_group, &empty)?,
            Vec::<ActionKey>::new()
        );
        assert_eq!(catalog.stats()?.metadata_bytes, 0);
        catalog.publish_discovery(group, &first, peer(1))?;
        assert_eq!(candidates(&catalog, group, &empty)?, vec![first_key]);
        Ok(())
    }

    #[test]
    fn reopening_reconciles_discovery_indexes_after_authoritative_receipt_retirement() -> Result<()>
    {
        use crate::{owner_test_support::discovery as fixture, wire::DependencyDiscovery};
        let dir = tempfile::tempdir()?;
        let group = action("provisional").key()?;
        let first = VerifiedOwnerManifest::new(fixture(b"first")?.manifest()?)?;
        let second = VerifiedOwnerManifest::new(fixture(b"second")?.manifest()?)?;
        let retired = DependencyDiscovery::fingerprint(group, first.id()).key()?;
        let resident = DependencyDiscovery::fingerprint(group, second.id()).key()?;
        let catalog = ResultCatalog::open(dir.path(), 11, 4096)?;
        catalog.publish_discovery(group, &first, peer(1))?;
        let one_charge = catalog.stats()?.metadata_bytes;
        catalog.publish_discovery(group, &second, peer(1))?;
        assert_eq!(catalog.stats()?.metadata_bytes, 2 * one_charge);

        // Model retirement by the immediately preceding scheduler version,
        // which owns the same receipt and age tables but not the derived
        // discovery index. Its authoritative byte accounting must remain
        // consistent without knowing about the new secondary index.
        let write = catalog.db.begin_write()?;
        let base_charge = {
            let mut manifests = write.open_table(MANIFESTS)?;
            let previous = manifests.remove(&retired.0)?.context("missing receipt")?;
            let receipt: Receipt = encoding().decode(previous.value())?;
            assert!(write.open_table(AGE)?.remove(receipt.sequence)?.is_some());
            charge(previous.value().len())?
        };
        {
            let mut state = write.open_table(STATE)?;
            let base = state.get(BYTES)?.context("missing receipt budget")?.value();
            assert_eq!(base, 2 * base_charge);
            state.insert(BYTES, base - base_charge)?;
        }
        write.commit()?;
        drop(catalog);

        let catalog = ResultCatalog::open(dir.path(), 11, one_charge)?;
        assert_eq!(catalog.stats()?.metadata_bytes, one_charge);
        assert!(catalog.lookup(retired)?.is_none());
        let (key, receipt) = catalog
            .next_discovery(group, &BTreeSet::new(), None)?
            .context("missing resident discovery")?;
        assert_eq!(key, resident);
        assert_eq!(receipt.result(), second.id());
        assert!(
            catalog
                .next_discovery(group, &BTreeSet::new(), Some(receipt.generation))?
                .is_none()
        );
        Ok(())
    }

    #[test]
    fn catalog_retains_proven_recent_hits_under_pressure() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let manifest = result(b"object");
        let (first, second, third) = (action("first"), action("second"), action("third"));
        let catalog = two_receipt_catalog(dir.path(), [&first, &second], &manifest)?;
        let first_key = first.key()?;
        let second_key = second.key()?;
        let first_receipt = catalog
            .lookup(first_key)?
            .context("missing first receipt")?;
        let second_receipt = catalog
            .lookup(second_key)?
            .context("missing second receipt")?;
        // Both existing receipts are hot; the less recently hit one is
        // evicted, never the just-published result.
        catalog.record_hit(second_key, second_receipt.generation);
        catalog.record_hit(first_key, first_receipt.generation);
        publish(&catalog, &third, manifest, peer(1), None, ActionMode::Reuse)?;
        assert_eq!(catalog.lookup(first_key)?, Some(first_receipt));
        assert!(catalog.lookup(second_key)?.is_none());
        assert!(catalog.lookup(third.key()?)?.is_some());
        assert_eq!(catalog.stats()?.entries, 2);
        assert_eq!(
            catalog.stats()?.metadata_bytes,
            catalog.stats()?.metadata_limit
        );
        Ok(())
    }

    #[test]
    fn metadata_lookups_and_mismatched_generations_do_not_protect_receipts() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let manifest = result(b"object");
        let (first, second, third) = (action("first"), action("second"), action("third"));
        let catalog = two_receipt_catalog(dir.path(), [&first, &second], &manifest)?;
        let first_key = first.key()?;
        let second_key = second.key()?;
        let first_receipt = catalog
            .lookup(first_key)?
            .context("missing first receipt")?;
        catalog.record_hit(first_key, first_receipt.generation.saturating_add(100));
        assert!(catalog.lookup(first_key)?.is_some());
        publish(&catalog, &third, manifest, peer(1), None, ActionMode::Reuse)?;
        assert!(catalog.lookup(first_key)?.is_none());
        assert!(catalog.lookup(second_key)?.is_some());
        assert!(catalog.lookup(third.key()?)?.is_some());
        Ok(())
    }

    #[test]
    fn recent_hit_index_is_bounded_and_rejects_late_generations() -> Result<()> {
        let mut recent = RecentHits::default();
        let first = ActionKey([0; 32]);
        recent.record(first, 1);
        for n in 1..=RECENT_HITS_CAPACITY {
            let mut key = [0; 32];
            key[..8].copy_from_slice(&u64::try_from(n)?.to_le_bytes());
            recent.record(ActionKey(key), 2);
        }
        assert_eq!(recent.actions.len(), RECENT_HITS_CAPACITY);
        assert_eq!(recent.order.len(), RECENT_HITS_CAPACITY);
        assert!(recent.last_use(first, 1).is_none());
        recent.record(first, 3);
        let hit = recent.last_use(first, 3).context("missing recent hit")?;
        recent.record(first, 2);
        assert_eq!(recent.last_use(first, 3), Some(hit));
        assert!(recent.last_use(first, 2).is_none());
        recent.record(first, 3);
        assert!(recent.last_use(first, 3).is_some_and(|new| new > hit));
        assert_eq!(recent.actions.len(), RECENT_HITS_CAPACITY);
        assert_eq!(recent.order.len(), RECENT_HITS_CAPACITY);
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
            publish(
                &catalog,
                &first,
                manifest.clone(),
                peer(1),
                None,
                ActionMode::Reuse,
            )?;
            catalog.stats()?.metadata_bytes
        };
        let catalog = ResultCatalog::open(dir.path(), 11, limit)?;
        publish(
            &catalog,
            &second,
            manifest.clone(),
            peer(2),
            None,
            ActionMode::Reuse,
        )?;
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
            publish(
                &catalog,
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
