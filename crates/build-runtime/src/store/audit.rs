//! Differential evidence for cache-key simplification, without changing keys.

use std::{
    collections::{BTreeMap, BTreeSet},
    path::Path,
};

use anyhow::{Context, Result, ensure};

use redb::{ReadOnlyDatabase, ReadableDatabase, ReadableTable};
use serde::{Deserialize, Serialize};

use super::{
    ACTIONS, ActionRecord, NativeStore, RESULTS, ReclamationPlan, STORE_CODEC_EPOCH, STORE_EPOCH,
    duplicate_results::OutputIdentity,
    encoding, read_usage_records,
    space::{DemandKind, UsageRoot},
};
use crate::{ActionKey, ResultId};

/// Observed evidence for jointly ignoring selected named action components.
///
/// Counts are over unordered pairs of distinct actions in the same schema
/// whose other component digests all agree. Compiler actions compare
/// produced artifacts and metadata, not diagnostic bytes. Explicit command
/// actions compare complete results because their streams can be outputs.
#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ComponentAudit {
    pub examined_actions: u64,
    pub matched_groups: u64,
    pub matched_actions: u64,
    pub equivalent_pairs: u128,
    pub conflicting_pairs: u128,
    pub equivalent_example: Option<[ActionKey; 2]>,
    pub conflicting_example: Option<[ActionKey; 2]>,
}

#[derive(Default)]
struct Group {
    total: u64,
    outcomes: BTreeMap<[u8; 32], Outcome>,
}

struct Outcome {
    count: u64,
    example: ActionKey,
}

impl Group {
    fn insert(
        &mut self,
        key: ActionKey,
        result: [u8; 32],
        report: &mut ComponentAudit,
    ) -> Result<()> {
        // A streaming count of all newly created pairs, without generating
        // pair lists or comparing every combination of equivalent keys.
        let outcome = self.outcomes.entry(result).or_insert(Outcome {
            count: 0,
            example: key,
        });
        let equal = outcome.count;
        report.equivalent_pairs += u128::from(equal);
        report.conflicting_pairs += u128::from(self.total - equal);
        if equal != 0 && report.equivalent_example.is_none() {
            report.equivalent_example = Some([outcome.example, key]);
        }
        outcome.count = equal
            .checked_add(1)
            .context("result cohort count overflow")?;
        if report.conflicting_example.is_none() && self.total != equal {
            let (&_, other) = self
                .outcomes
                .iter()
                .find(|(id, _)| **id != result)
                .context("different outcome cohort missing")?;
            report.conflicting_example = Some([other.example, key]);
        }
        self.total = self
            .total
            .checked_add(1)
            .context("action cohort count overflow")?;
        Ok(())
    }
}

/// Per-schema inventory of action components, including absent-vs-present
/// coverage. No original environment values or contents are exposed.
#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SchemaInventory {
    pub actions: u64,
    pub components: BTreeMap<String, u64>,
}

/// A read-only evaluation of the production reclaim planner. In-memory
/// pins, uncheckpointed observations and later index updates are absent.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ReclamationPreview {
    pub evaluated_at_unix_ms: u64,
    pub root_limit: usize,
    pub live_allocated_bytes: u64,
    pub pending_allocated_bytes: u64,
    pub persisted_root_observations: usize,
    /// None means the snapshot predates this observation table, not zero use.
    pub persisted_input_observations: Option<usize>,
    pub persisted_delivery_observations: Option<usize>,
    /// This plan assumes no live pins; allocations are predictions, not
    /// filesystem free-space guarantees or authorization to evict.
    pub plan_without_live_pins: ReclamationPlan,
}

/// Inspect an existing index without creating a store, running recovery or
/// changing any cache entries.
///
/// The index must be closed by its writer or supplied as a consistent
/// offline snapshot supported by redb.
pub struct NativeIndexAudit {
    db: ReadOnlyDatabase,
}

impl NativeIndexAudit {
    /// Open an existing, read-only native index.
    /// # Errors
    /// Returns an error if the index cannot be opened safely.
    pub fn open(index: &Path) -> Result<Self> {
        let db = ReadOnlyDatabase::open(index)?;
        {
            let read = db.begin_read()?;
            let state = read
                .open_table(STORE_EPOCH)
                .context("unversioned native index")?;
            ensure!(
                state.get(1)?.map(|value| value.value()) == Some(STORE_CODEC_EPOCH),
                "unsupported native index metadata format"
            );
        }
        Ok(Self { db })
    }

    /// Predict one bounded pressure pass using persisted observations and
    /// the actual production ranking, without taking any eviction claims.
    /// # Errors
    /// Invalid root limit, unsupported or inconsistent index, or I/O error.
    pub fn preview_reclamation(&self, root_limit: usize) -> Result<ReclamationPreview> {
        ensure!(root_limit != 0, "select a positive reclaim root limit");
        let read = self.db.begin_read()?;
        let totals = super::allocation::totals(&read)?;
        let mut kinds = Vec::new();
        for kind in DemandKind::ALL {
            match read.open_table(kind.table()) {
                Ok(_) => kinds.push(kind),
                Err(redb::TableError::TableDoesNotExist(_)) => {}
                Err(error) => return Err(error.into()),
            }
        }
        let usage = read_usage_records(&read, &kinds)?;
        let observed = super::space::now_ms();
        let count = |kind| {
            kinds.contains(&kind).then(|| {
                usage
                    .keys()
                    .filter(|root| matches!(root, UsageRoot::Blob(_, k) if *k == kind))
                    .count()
            })
        };
        let input = count(DemandKind::Input);
        let delivery = count(DemandKind::Delivery);
        let roots = usage.len() - input.unwrap_or(0) - delivery.unwrap_or(0);
        let plan = super::space::preview_reclamation(&read, &usage, root_limit, observed)?;
        Ok(ReclamationPreview {
            evaluated_at_unix_ms: observed,
            root_limit,
            live_allocated_bytes: totals.live,
            pending_allocated_bytes: totals.pending,
            persisted_root_observations: roots,
            persisted_input_observations: input,
            persisted_delivery_observations: delivery,
            plan_without_live_pins: plan,
        })
    }

    /// Enumerate schemas and component coverage in one consistent read.
    /// # Errors
    /// Returns an error for inconsistent metadata or I/O failure.
    pub fn inventory(&self) -> Result<BTreeMap<String, SchemaInventory>> {
        inventory(&self.db)
    }

    /// Return the verified result identity for an exact live action.
    ///
    /// # Errors
    /// Returns an error for inconsistent or unreadable action metadata.
    pub fn action_result(&self, key: ActionKey) -> Result<Option<ResultId>> {
        let read = self.db.begin_read()?;
        let actions = read.open_table(ACTIONS)?;
        let Some(record) = actions.get(&key.0)? else {
            return Ok(None);
        };
        let record: ActionRecord = encoding().decode(record.value())?;
        ensure!(
            record.fingerprint.key()? == key,
            "invalid indexed action fingerprint"
        );
        let results = read.open_table(RESULTS)?;
        let manifest: crate::ResultManifest = encoding().decode(
            results
                .get(&record.result.0)?
                .context("missing indexed result")?
                .value(),
        )?;
        ensure!(
            manifest.id()? == record.result,
            "invalid indexed result manifest"
        );
        Ok(Some(record.result))
    }

    /// Compare action outcomes after projecting out exactly these components.
    /// # Errors
    /// Returns an error for invalid arguments, metadata or serialization.
    pub fn compare(&self, schema: &str, ignored: &[String]) -> Result<ComponentAudit> {
        compare(&self.db, schema, ignored)
    }
}

impl NativeStore {
    /// Audit the exact effect of dropping a set of components from one schema.
    ///
    /// The read transaction sees a consistent snapshot. Absent and present
    /// components are compared correctly; each action is folded into one
    /// reduced-fingerprint cohort. Memory is linear in examined actions.
    ///
    /// # Errors
    /// Returns an error for invalid arguments, metadata or serialization.
    pub fn audit_components(&self, schema: &str, ignored: &[String]) -> Result<ComponentAudit> {
        compare(&self.inner.db, schema, ignored)
    }
}

fn inventory(db: &impl ReadableDatabase) -> Result<BTreeMap<String, SchemaInventory>> {
    let read = db.begin_read()?;
    let actions = read.open_table(ACTIONS)?;
    let mut schemas = BTreeMap::<String, SchemaInventory>::new();
    for row in actions.iter()? {
        let (key, value) = row?;
        let record: ActionRecord = encoding().decode(value.value())?;
        ensure!(
            record.fingerprint.key()?.0 == *key.value(),
            "invalid indexed action fingerprint"
        );
        let entry = schemas.entry(record.fingerprint.schema).or_default();
        entry.actions = entry
            .actions
            .checked_add(1)
            .context("action count overflow")?;
        for component in record.fingerprint.components.into_keys() {
            let count = entry.components.entry(component).or_default();
            *count = count.checked_add(1).context("component count overflow")?;
        }
    }
    Ok(schemas)
}

fn compare(db: &impl ReadableDatabase, schema: &str, ignored: &[String]) -> Result<ComponentAudit> {
    ensure!(
        !schema.is_empty() && !ignored.is_empty(),
        "select a schema and components to ignore"
    );
    let selection: BTreeSet<_> = ignored.iter().collect();
    ensure!(
        selection.len() == ignored.len() && selection.iter().all(|name| !name.is_empty()),
        "empty or duplicate component name"
    );
    let read = db.begin_read()?;
    let actions = read.open_table(ACTIONS)?;
    let results = read.open_table(RESULTS)?;
    let mut groups = BTreeMap::<ActionKey, Group>::new();
    let mut report = ComponentAudit::default();
    for row in actions.iter()? {
        let (key, value) = row?;
        let key = ActionKey(*key.value());
        let ActionRecord {
            mut fingerprint,
            result,
        } = encoding().decode(value.value())?;
        ensure!(
            fingerprint.key()? == key,
            "invalid indexed action fingerprint"
        );
        if fingerprint.schema != schema {
            continue;
        }
        report.examined_actions = report
            .examined_actions
            .checked_add(1)
            .context("action count overflow")?;
        fingerprint
            .components
            .retain(|name, _| !selection.contains(name));
        let reduced = fingerprint.key()?;
        let outcome = if schema == crate::COMPILER_SCHEMA {
            let manifest: crate::ResultManifest = encoding().decode(
                results
                    .get(&result.0)?
                    .context("missing indexed result")?
                    .value(),
            )?;
            OutputIdentity::new(&manifest)?.digest
        } else {
            result.0
        };
        groups
            .entry(reduced)
            .or_default()
            .insert(key, outcome, &mut report)?;
    }
    for group in groups.values().filter(|group| group.total > 1) {
        report.matched_groups = report
            .matched_groups
            .checked_add(1)
            .context("group count overflow")?;
        report.matched_actions = report
            .matched_actions
            .checked_add(group.total)
            .context("matched action count overflow")?;
    }
    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{ActionFingerprint, Artifact, BlobRef, ContentId, ResultManifest};

    fn result(blob: BlobRef) -> ResultManifest {
        ResultManifest {
            exit_code: 0,
            outputs: BTreeMap::from([("output".into(), Artifact::File { blob, mode: None })]),
            stdout: None,
            stderr: None,
        }
    }

    #[test]
    fn offline_audit_refuses_unmarked_and_incompatible_indexes_without_resetting_them() -> Result<()>
    {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("index.redb");
        let store = NativeStore::open(dir.path())?;
        let fingerprint = ActionFingerprint {
            schema: "codec audit".into(),
            components: BTreeMap::new(),
        };
        let blob = store.stage(&b"retained result"[..])?;
        let manifest = result(blob.reference());
        let published = store.publish(
            &fingerprint,
            &manifest,
            vec![blob],
            crate::ActionMode::Reuse,
        )?;
        let key = published.action;
        let expected = manifest.id()?;
        drop(store);
        assert_eq!(
            NativeIndexAudit::open(&path)?.action_result(key)?,
            Some(expected)
        );

        for generation in [None, Some(STORE_CODEC_EPOCH + 1)] {
            {
                let db = redb::Database::open(&path)?;
                let write = db.begin_write()?;
                {
                    let mut state = write.open_table(STORE_EPOCH)?;
                    if let Some(generation) = generation {
                        state.insert(1, generation)?;
                    } else {
                        state.remove(1)?;
                    }
                }
                write.commit()?;
            }
            assert!(NativeIndexAudit::open(&path).is_err());
            // The read-only audit must not perform normal startup recovery or
            // discard the original actions, even when its schema is unknown.
            let db = ReadOnlyDatabase::open(&path)?;
            let read = db.begin_read()?;
            assert_eq!(
                read.open_table(STORE_EPOCH)?
                    .get(1)?
                    .map(|value| value.value()),
                generation
            );
            assert!(read.open_table(ACTIONS)?.get(&key.0)?.is_some());
        }
        let store = NativeStore::open(dir.path())?;
        assert!(store.lookup(key)?.is_none());
        Ok(())
    }

    #[test]
    fn compiler_audit_ignores_diagnostic_spelling() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let store = NativeStore::open(dir.path())?;
        let object = store.stage(&b"object"[..])?;
        let mut manifest = result(object.reference());
        let first = store.stage(&b"/first/source.c: warning"[..])?;
        manifest.stderr = Some(first.reference());
        let fingerprint = |schema: &str, path: &[u8]| ActionFingerprint {
            schema: schema.into(),
            components: BTreeMap::from([("cwd".into(), ContentId::of(path))]),
        };
        store.publish(
            &fingerprint(crate::COMPILER_SCHEMA, b"first"),
            &manifest,
            vec![object, first],
            crate::ActionMode::Reuse,
        )?;
        store.publish(
            &fingerprint(crate::EXECUTION_SCHEMA, b"first"),
            &manifest,
            vec![],
            crate::ActionMode::Reuse,
        )?;
        let second = store.stage(&b"/second/source.c: warning"[..])?;
        manifest.stderr = Some(second.reference());
        store.publish(
            &fingerprint(crate::COMPILER_SCHEMA, b"second"),
            &manifest,
            vec![second],
            crate::ActionMode::Reuse,
        )?;
        store.publish(
            &fingerprint(crate::EXECUTION_SCHEMA, b"second"),
            &manifest,
            vec![],
            crate::ActionMode::Reuse,
        )?;
        let compiler = store.audit_components(crate::COMPILER_SCHEMA, &["cwd".into()])?;
        assert_eq!(
            (compiler.equivalent_pairs, compiler.conflicting_pairs),
            (1, 0)
        );
        let command = store.audit_components(crate::EXECUTION_SCHEMA, &["cwd".into()])?;
        assert_eq!(
            (command.equivalent_pairs, command.conflicting_pairs),
            (0, 1)
        );
        Ok(())
    }

    #[test]
    fn audit_counts_equal_and_different_results_without_aliasing_keys() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let store = NativeStore::open(dir.path())?;
        let first = store.stage(&b"one"[..])?;
        let first_result = result(first.reference());
        let second = store.stage(&b"two"[..])?;
        let second_result = result(second.reference());
        let absent = ActionFingerprint {
            schema: "rust".into(),
            components: BTreeMap::from([("source".into(), ContentId::of(b"x"))]),
        };
        let with = |value: &[u8]| {
            let mut fp = absent.clone();
            fp.components
                .insert("environment/FOO".into(), ContentId::of(value));
            fp
        };
        store.publish(
            &absent,
            &first_result,
            vec![first],
            crate::ActionMode::Reuse,
        )?;
        store.publish(&with(b"a"), &first_result, vec![], crate::ActionMode::Reuse)?;
        store.publish(&with(b"b"), &first_result, vec![], crate::ActionMode::Reuse)?;
        store.publish(
            &with(b"c"),
            &second_result,
            vec![second],
            crate::ActionMode::Reuse,
        )?;
        let mut other_schema = with(b"d");
        other_schema.schema = "c".into();
        store.publish(
            &other_schema,
            &second_result,
            vec![],
            crate::ActionMode::Reuse,
        )?;
        let mut other_source = with(b"a");
        other_source
            .components
            .insert("source".into(), ContentId::of(b"y"));
        store.publish(
            &other_source,
            &second_result,
            vec![],
            crate::ActionMode::Reuse,
        )?;

        let report = store.audit_components("rust", &["environment/FOO".into()])?;
        assert_eq!(report.examined_actions, 5);
        assert_eq!(report.matched_groups, 1);
        assert_eq!(report.matched_actions, 4);
        assert_eq!(report.equivalent_pairs, 3);
        assert_eq!(report.conflicting_pairs, 3);
        assert!(report.equivalent_example.is_some());
        assert!(report.conflicting_example.is_some());
        assert_eq!(
            store
                .audit_components("rust", &["unrelated".into()])?
                .matched_actions,
            0
        );
        let joint = store.audit_components("rust", &["environment/FOO".into(), "source".into()])?;
        assert_eq!(joint.equivalent_pairs, 3 + 1);
        assert_eq!(joint.conflicting_pairs, 6);
        assert_eq!(store.stats()?.actions, 6);
        drop(store);
        let index = NativeIndexAudit::open(&dir.path().join("index.redb"))?;
        assert_eq!(index.compare("rust", &["environment/FOO".into()])?, report);
        let schemas = index.inventory()?;
        assert_eq!(schemas["rust"].actions, 5);
        assert_eq!(schemas["rust"].components["environment/FOO"], 4);
        assert_eq!(schemas["c"].actions, 1);
        Ok(())
    }
}
