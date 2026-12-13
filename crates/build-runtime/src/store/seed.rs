//! Provision an isolated store from trusted, already verified local inputs.
//!
//! Only the leased tree and its immutable physical blobs are shared. Action
//! mappings, result history, package provenance, and usage are not inherited.

use std::{collections::BTreeMap, fs, os::unix::fs::MetadataExt};

use anyhow::{Context, Result, ensure};

use super::{
    ACCOUNTING, BLOB_LAYOUTS, BLOBS, LIVE_BYTES, NativeStore, Publication, TreeLease, allocation,
};
use crate::{BlobRef, ContentId, TreeId};

impl NativeStore {
    fn ensure_empty_seed_destination(&self) -> Result<()> {
        let stats = self.stats()?;
        ensure!(
            stats.actions == 0
                && stats.results == 0
                && stats.trees == 0
                && stats.blobs == 0
                && stats.pending_gc_blobs == 0,
            "input seed requires an empty destination"
        );
        Ok(())
    }

    /// Initialize an empty store from a verified local input tree.
    ///
    /// Same-filesystem, same-encoding immutable content uses hardlinks;
    /// otherwise use ordinary verified ingestion into the local encoding.
    /// Each store owns its own index and may evict its links independently.
    /// Neither action keys nor result history are ever copied.
    ///
    /// # Errors
    /// Returns an error for a nonempty destination, invalid source content,
    /// insufficient capacity or a failed filesystem/index operation.
    pub fn seed_input_tree(&self, seed: &TreeLease) -> Result<TreeId> {
        ensure!(!seed.belongs_to(self), "cannot seed a store from itself");
        self.ensure_empty_seed_destination()?;
        let blobs = seed.blobs();
        let same_filesystem =
            fs::metadata(self.root())?.dev() == fs::metadata(&seed.inner.root)?.dev();
        if same_filesystem && seed.inner.has_unsettled(blobs.keys().copied())? {
            self.inner.allocation_policy.wait_for_completion()?;
        }
        let mut linked = BTreeMap::new();
        let mut staged = Vec::new();
        for (&id, &size) in blobs {
            let (file, encoding) = seed.open_physical(id)?;
            if same_filesystem && encoding == Self::physical_encoding() {
                let allocated = allocation::bytes(&file.metadata()?)?;
                linked.insert(id, (size, encoding, allocated));
            } else {
                staged.push(self.stage_expected_physical(BlobRef { id, size }, encoding, file)?);
            }
        }
        let (linked_bytes, linked_allocated) = linked.values().try_fold(
            (0_u64, 0_u64),
            |(logical, physical), (size, _, allocated)| -> Result<_> {
                Ok((
                    logical.checked_add(*size).context("seed size overflow")?,
                    physical
                        .checked_add(*allocated)
                        .context("seed allocation overflow")?,
                ))
            },
        )?;
        // Hardlinks consume no new payload blocks, but each independent store
        // must account for its own resident content and enforce its budget.
        let reservation = self.reserve_transfer(0)?;
        reservation.reconcile(self, 0, linked_allocated)?;
        reservation.admit(self, 0, true)?;
        let _mutation = self.inner.lock_mutations()?;
        self.ensure_empty_seed_destination()?;
        let id = seed.manifest().id()?;
        ensure!(id == seed.id(), "inconsistent seed identity");
        let mut publication = Publication::default();
        publication.reservations.push(reservation);
        let write = self.inner.db.begin_write()?;
        {
            let mut live = write.open_table(BLOBS)?;
            let mut layouts = write.open_table(BLOB_LAYOUTS)?;
            let mut allocations = allocation::Ledger::open(&write)?;
            let mut regret = super::regret::Journal::open(&write)?;
            let mut birth = write.open_table(super::BLOB_BIRTH)?;
            let temporary = tempfile::tempdir_in(self.root().join("staging"))?;
            let link = temporary.path().join("blob");
            for (&blob, (size, encoding, allocated)) in &linked {
                let measured =
                    link_verified_blob(self, seed, blob, *encoding, &link, &mut publication)?;
                ensure!(
                    measured == *allocated,
                    "seed allocation changed during linking"
                );
                live.insert(&blob.0, *size)?;
                birth.insert(&blob.0, self.inner.demand_generation)?;
                regret.admit(blob, *size, super::space::now_ms())?;
                layouts.insert(&blob.0, *encoding as u8)?;
                allocations.transition(
                    blob,
                    None,
                    Some(allocation::Class::Live),
                    Some(*allocated),
                )?;
            }
            regret.finish()?;
            write
                .open_table(ACCOUNTING)?
                .insert(LIVE_BYTES, linked_bytes)?;
        }
        // Use the ordinary tree publication path for reverse references,
        // staged cross-format blobs, validation and durable accounting.
        let staged = self.prepare_staging(blobs, staged)?;
        self.attach_tree(&write, id, seed.manifest(), blobs, staged, &mut publication)?;
        publication.commit(&self.inner, write)?;
        Ok(id)
    }
}

fn link_verified_blob(
    store: &NativeStore,
    seed: &TreeLease,
    id: ContentId,
    expected_encoding: crate::BlobEncoding,
    link: &std::path::Path,
    publication: &mut Publication,
) -> Result<u64> {
    let source = seed.inner.physical_blob_path(id, expected_encoding);
    let destination = store.inner.physical_blob_path(id, expected_encoding);
    let directory = destination
        .parent()
        .context("missing seed blob directory")?;
    let (file, encoding) = seed.open_physical(id)?;
    ensure!(
        encoding == expected_encoding,
        "seed blob encoding changed during linking"
    );
    let metadata = file.metadata()?;
    ensure!(
        metadata.is_file()
            && metadata.mode() & 0o222 == 0
            && metadata.uid() == rustix::process::geteuid().as_raw(),
        "seed blob is not owner-controlled immutable content"
    );
    store.inner.prepare_blob_directory(directory, publication)?;
    // As with ordinary publication, an unindexed file from an interrupted
    // transaction must be replaceable by verified content.
    fs::hard_link(&source, link)?;
    // The pinned source's verified inode must be the one that was linked,
    // even if another publication atomically replaced its pathname.
    let actual = fs::symlink_metadata(link)?;
    ensure!(
        actual.is_file() && actual.dev() == metadata.dev() && actual.ino() == metadata.ino(),
        "seed blob changed during linking"
    );
    store.inner.remove_alternate_blob(id, expected_encoding)?;
    fs::rename(link, &destination)?;
    publication.uncommitted.0.push(destination);
    publication.changed.push(id);
    publication.allocations.push((id, None));
    allocation::bytes(&actual)
}
