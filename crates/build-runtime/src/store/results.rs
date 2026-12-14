//! Prepare and attach result roots independently of the durable transaction
//! boundary, so synchronous and queued publications share conflict semantics.
use std::{borrow::Cow, collections::BTreeMap};

use anyhow::{Context, Result, ensure};

use redb::{ReadTransaction, ReadableTable, WriteTransaction};

use super::{
    ACTIONS, ActionRecord, BLOB_LAYOUTS, NativeStore, Publication, Published, RESULT_ACTIONS,
    RESULTS, ResultLease, ResultSnapshot, StagedBlob, duplicate_results, encoding, history,
    space::UsageRoot,
};
use crate::{ActionFingerprint, ActionKey, ActionMode, ContentId, ResultId, ResultManifest};

pub(super) struct PreparedResult<'a> {
    fingerprint: Cow<'a, ActionFingerprint>,
    manifest: Cow<'a, ResultManifest>,
    action: ActionKey,
    result: ResultId,
    output_identity: duplicate_results::OutputIdentity,
    blobs: BTreeMap<ContentId, u64>,
    staged: BTreeMap<ContentId, StagedBlob>,
    mode: ActionMode,
}

pub(super) struct ResultPlan {
    previous: Option<ActionRecord>,
    pub(super) unchanged: bool,
    replaced_blobs: Option<BTreeMap<ContentId, u64>>,
}

impl<'a> PreparedResult<'a> {
    pub(super) fn new(
        store: &NativeStore,
        fingerprint: Cow<'a, ActionFingerprint>,
        manifest: Cow<'a, ResultManifest>,
        staged: Vec<StagedBlob>,
        mode: ActionMode,
    ) -> Result<Self> {
        let action = fingerprint.key()?;
        let result = manifest.id()?;
        let output_identity = duplicate_results::OutputIdentity::new(&manifest)?;
        let blobs = manifest.blobs()?;
        let staged = store.prepare_staging(&blobs, staged)?;
        Ok(Self {
            fingerprint,
            manifest,
            action,
            result,
            output_identity,
            blobs,
            staged,
            mode,
        })
    }

    pub(super) fn preflight(
        &self,
        store: &NativeStore,
        read: &ReadTransaction,
        publication: &mut Publication,
    ) -> Result<ResultPlan> {
        let actions = read.open_table(ACTIONS)?;
        let results = read.open_table(RESULTS)?;
        let previous = actions
            .get(&self.action.0)?
            .map(|value| encoding().decode::<ActionRecord>(value.value()))
            .transpose()?;
        let mut replaced_blobs = None;
        if let Some(stored) = &previous {
            ensure!(
                stored.fingerprint == *self.fingerprint,
                "conflicting native action fingerprint"
            );
            if stored.result != self.result && self.mode == ActionMode::Reuse {
                let old = results
                    .get(&stored.result.0)?
                    .context("missing indexed result")?;
                let old: ResultManifest = encoding().decode(old.value())?;
                let blobs = old.blobs()?;
                ensure!(
                    !publication.all_present(
                        &store.inner,
                        &read.open_table(BLOB_LAYOUTS)?,
                        &blobs
                    )?,
                    "conflicting result for action {:?}",
                    self.action
                );
                replaced_blobs = Some(blobs);
            }
        }
        let existing_result = if let Some(stored) = results.get(&self.result.0)? {
            let stored: ResultManifest = encoding().decode(stored.value())?;
            ensure!(
                stored == *self.manifest,
                "conflicting native result manifest"
            );
            true
        } else {
            false
        };
        let complete = store.preflight_blobs(
            read,
            &self.blobs,
            &self.staged,
            existing_result,
            publication,
        )?;
        let unchanged = complete
            && existing_result
            && previous
                .as_ref()
                .is_some_and(|old| old.result == self.result);
        Ok(ResultPlan {
            previous,
            unchanged,
            replaced_blobs,
        })
    }

    pub(super) const fn published(&self, plan: &ResultPlan) -> Published {
        Published {
            action: self.action,
            result: self.result,
            new_action: plan.previous.is_none(),
        }
    }

    /// Recheck a conditional replacement against the transaction's current
    /// contents: an earlier publication may have repaired the old result.
    pub(super) fn revalidate_replacement(
        &self,
        store: &NativeStore,
        write: &WriteTransaction,
        plan: &ResultPlan,
        publication: &mut Publication,
    ) -> Result<()> {
        if let Some(blobs) = &plan.replaced_blobs {
            ensure!(
                !publication.all_present(&store.inner, &write.open_table(BLOB_LAYOUTS)?, blobs)?,
                "conflicting result for action {:?}",
                self.action
            );
        }
        Ok(())
    }

    pub(super) fn attach(
        &mut self,
        store: &NativeStore,
        write: &WriteTransaction,
        publication: &mut Publication,
        plan: &ResultPlan,
    ) -> Result<()> {
        let mut actions = write.open_table(ACTIONS)?;
        let mut results = write.open_table(RESULTS)?;
        let mut result_actions = write.open_multimap_table(RESULT_ACTIONS)?;
        // Another action in this transaction may have created or retired an
        // alias of the same immutable result. Inspect the write view, not the
        // preflight read snapshot, for root existence.
        let existing_result = results.get(&self.result.0)?.is_some();
        let same = plan
            .previous
            .as_ref()
            .is_some_and(|old| old.result == self.result);
        ensure!(
            !same || existing_result,
            "existing action result disappeared"
        );
        store.attach_blobs(
            write,
            &self.result.0,
            &self.blobs,
            std::mem::take(&mut self.staged),
            existing_result,
            publication,
        )?;
        if !same {
            if !existing_result {
                results.insert(
                    &self.result.0,
                    encoding().encode(self.manifest.as_ref())?.as_slice(),
                )?;
            }
            let record = ActionRecord {
                fingerprint: self.fingerprint.as_ref().clone(),
                result: self.result,
            };
            actions.insert(&self.action.0, encoding().encode(&record)?.as_slice())?;
            result_actions.insert(&self.result.0, &self.action.0)?;
            publication
                .reclamation
                .root(super::space::EvictionTarget::Result(self.result));
            if let Some(previous) = &plan.previous {
                let (_, retired) = NativeStore::release_result_reference(
                    write,
                    &mut results,
                    &mut result_actions,
                    self.action,
                    previous.result,
                    &mut publication.reclamation,
                )?;
                publication.retired_results.extend(retired);
            }
        }
        drop(result_actions);
        drop(results);
        drop(actions);
        duplicate_results::observe(
            write,
            self.action,
            self.output_identity,
            &self.result.0,
            self.mode == ActionMode::Reuse && plan.previous.is_none(),
        )?;
        history::forget(write, self.action)
    }

    pub(super) fn lease(self, store: &NativeStore) -> Result<ResultLease> {
        let mut prepared = Some(ResultSnapshot {
            manifest: self.manifest.into_owned(),
            blobs: self.blobs,
        });
        let mut pins = store.inner.lock_pins()?;
        let lease = pins
            .pin_result(&store.inner, self.action, self.result, &mut prepared)?
            .context("missing prepared result snapshot")?;
        pins.touch(UsageRoot::Result(self.result));
        drop(pins);
        *lease
            .content
            .confirmed
            .lock()
            .map_err(|_| anyhow::anyhow!("result closure lock poisoned"))? = true;
        Ok(lease)
    }
}
