//! Scheduler-side early artifact ownership. Keep partial artifacts separate
//! from successful result publication and transfer their verified tree leases
//! to the requesting build before issuing a readiness notification.
use super::{Kind, NativeSessions, PendingAction, Phase, SessionLimits};
use crate::{
    NativeStore, PeerId, RemoteTree, ResultManifest, VerifiedOwnerManifest,
    wire::{EarlyArtifactReceipt, Publisher, Ticket},
};
use anyhow::{Context, Result, ensure};
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::Arc,
};
use tokio::sync::watch;

type Published = (EarlyArtifactReceipt, Arc<RemoteTree>);

#[derive(Default)]
pub(super) struct EarlyPublications {
    receipts: BTreeMap<String, Published>,
    changes: Option<watch::Sender<()>>,
}

impl EarlyPublications {
    pub(super) fn changed(&self) {
        if let Some(changes) = &self.changes {
            changes.send_replace(());
        }
    }

    fn subscribe(&mut self) -> watch::Receiver<()> {
        self.changes
            .get_or_insert_with(|| watch::channel(()).0)
            .subscribe()
    }

    pub(super) fn validate_result(&self, result: &ResultManifest) -> Result<()> {
        if !result.success() {
            return Ok(());
        }
        for (name, (receipt, _)) in &self.receipts {
            ensure!(
                result.outputs.get(name) == Some(&receipt.artifact()),
                "final output differs from early artifact {name}"
            );
        }
        Ok(())
    }
}

fn accept(
    action: &PendingAction,
    receipt: &EarlyArtifactReceipt,
    limits: SessionLimits,
) -> Result<bool> {
    ensure!(
        action.request.early_outputs.contains(&receipt.name) && receipt.mode <= 0o777,
        "early artifact is not a declared required file"
    );
    ensure!(
        !action.request.runtime_dependencies.observes()
            || action
                .dependency
                .as_ref()
                .is_some_and(|dependency| dependency.early_approved(receipt)),
        "early artifact has no origin-approved runtime proof"
    );
    if let Some((previous, lease)) = action.early.receipts.get(&receipt.name) {
        ensure!(
            previous == receipt && lease.valid(),
            "conflicting or expired early artifact"
        );
        return Ok(false);
    }
    if action.result.is_some() {
        return Ok(false);
    }
    let bytes = action
        .early
        .receipts
        .values()
        .map(|(receipt, _)| receipt.blob.size)
        .try_fold(receipt.blob.size, u64::checked_add)
        .context("early output size overflow")?;
    ensure!(
        bytes <= limits.max_result_bytes,
        "early output exceeds result size limit"
    );
    let mut blobs = BTreeMap::from([(receipt.blob.id, receipt.blob.size)]);
    for (previous, _) in action.early.receipts.values() {
        ensure!(
            blobs
                .insert(previous.blob.id, previous.blob.size)
                .is_none_or(|size| size == previous.blob.size),
            "conflicting early blob size"
        );
    }
    limits.check_blobs(Kind::Action, &blobs)?;
    Ok(true)
}

impl NativeSessions {
    /// Accept an early output only from the action's assigned publisher, after
    /// acquiring its exact independently resident immutable content.
    ///
    /// # Errors
    /// Invalid publication authority, declaration, output or worker lease.
    pub async fn publish_early_artifact(
        &self,
        ticket: Ticket,
        publisher: Publisher,
        receipt: EarlyArtifactReceipt,
    ) -> Result<bool> {
        let Publisher::Worker { peer, .. } = publisher else {
            anyhow::bail!("early artifact requires an assigned worker");
        };
        let session = self.get(ticket)?;
        {
            let mut state = Self::lock(&session)?;
            self.authorize(&mut state, publisher)?;
            let Phase::Pending(action) = &state.phase else {
                return Ok(false);
            };
            if !accept(action, &receipt, self.limits)? {
                return Ok(action.early.receipts.contains_key(&receipt.name));
            }
            drop(state);
        }
        let manifest =
            VerifiedOwnerManifest::new(NativeStore::blob_retention_manifest(receipt.blob)?)?;
        self.limits.check_blobs(Kind::Tree, manifest.blobs())?;
        let lease = Arc::new(
            self.results
                .owners()
                .acquire_on(peer, manifest)
                .await?
                .context("early artifact not resident on its producer")?,
        );
        ensure!(lease.valid(), "early artifact owner lease expired");
        let mut state = Self::lock(&session)?;
        self.authorize(&mut state, publisher)?;
        let Phase::Pending(action) = &mut state.phase else {
            return Ok(false);
        };
        if !accept(action, &receipt, self.limits)? {
            return Ok(action.early.receipts.contains_key(&receipt.name));
        }
        action
            .early
            .receipts
            .insert(receipt.name.clone(), (receipt, lease));
        action.early.changed();
        drop(state);
        Ok(true)
    }

    /// Wait for one of the requested outputs and retain it under the build's
    /// owner group. No polling, pathname trust, or action-cache publication.
    /// A closed or normally completing action returns None; callers use final
    /// delivery in that case. The returned receipt authorizes only exact bytes.
    ///
    /// # Errors
    /// Unauthorized action/build, invalid output names or failed retention.
    pub async fn retain_next_early_artifact(
        &self,
        group: Ticket,
        action: Ticket,
        owner: PeerId,
        requested: BTreeSet<String>,
    ) -> Result<Option<EarlyArtifactReceipt>> {
        ensure!(!requested.is_empty(), "empty early artifact selection");
        self.renew_retention(group, owner)?;
        let session = self.get(action)?;
        let (receipt, lease) = loop {
            let mut changes = {
                let mut state = Self::lock(&session)?;
                self.authorize_origin(&mut state, owner)?;
                let Phase::Pending(pending) = &mut state.phase else {
                    return Ok(None);
                };
                ensure!(
                    requested
                        .iter()
                        .all(|name| pending.request.early_outputs.contains(name)),
                    "unknown early artifact selection"
                );
                if let Some(found) = requested
                    .iter()
                    .find_map(|name| pending.early.receipts.get(name))
                {
                    break found.clone();
                }
                if pending.result.is_some() {
                    return Ok(None);
                }
                let subscription = pending.early.subscribe();
                drop(state);
                subscription
            };
            // The reaper transitions expired actions to Failed and drops the
            // sender, just like explicit failure or close. A snapshot of the
            // lease deadline would prematurely stop observing renewed actions.
            // HTTP cancellation and the caller deadline bound the request.
            if changes.changed().await.is_err() {
                return Ok(None);
            }
        };
        self.retain_early_tree(group, &lease, owner).await?;
        Ok(Some(receipt))
    }
}
