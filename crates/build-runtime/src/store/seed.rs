//! Provision an isolated store from an indexed local tree.
//!
//! Only the pinned tree declaration and its immutable physical blobs are shared. Action
//! mappings, result history, package provenance, and usage are not inherited.

use std::{collections::BTreeMap, fs, os::unix::fs::MetadataExt, sync::Arc};

use anyhow::{Context, Result, ensure};
use redb::ReadableDatabase;

use super::{
    ACCOUNTING, BLOB_LAYOUTS, BLOBS, BlobLayout, Inner, LIVE_BYTES, NativeStore, Publication,
    StagedBlob, allocation,
};
use crate::{BlobRef, ContentId, TreeId};

struct SeedLink {
    size: u64,
    layout: BlobLayout,
    allocated: u64,
    metadata: fs::Metadata,
}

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

    /// Initialize an empty store from a pinned, indexed local input tree.
    ///
    /// Same-filesystem, same-encoding immutable content uses hardlinks;
    /// otherwise use ordinary verified ingestion into the local encoding.
    /// Each store owns its own index and may evict its links independently.
    /// The destination trusts admitted local hardlinks and verifies copied ingress;
    /// neither action keys nor result history are ever copied.
    ///
    /// # Errors
    /// Returns an error for a nonempty destination, invalid source content,
    /// insufficient capacity or a failed filesystem/index operation.
    pub fn seed_input_tree(&self, source: &Self, id: TreeId) -> Result<TreeId> {
        ensure!(
            !Arc::ptr_eq(&source.inner, &self.inner),
            "cannot seed a store from itself"
        );
        self.ensure_empty_seed_destination()?;
        // Pin the verified declaration through publication. Each source
        // file is checked for its indexed physical shape before linking or
        // copying, without prewalking the whole tree a second time.
        let record = source
            .pin_seed_tree(id)?
            .context("missing indexed seed tree")?;
        let blobs = &record.blobs;
        let same_filesystem =
            fs::metadata(self.root())?.dev() == fs::metadata(source.root())?.dev();
        if same_filesystem && source.inner.has_unsettled(blobs.keys().copied())? {
            self.inner.allocation_policy.wait_for_completion()?;
        }
        let (linked, staged) = self.prepare_seed_blobs(source, blobs, same_filesystem)?;
        let (linked_bytes, linked_allocated) =
            linked
                .values()
                .try_fold((0_u64, 0_u64), |(logical, physical), link| -> Result<_> {
                    Ok((
                        logical
                            .checked_add(link.size)
                            .context("seed size overflow")?,
                        physical
                            .checked_add(link.allocated)
                            .context("seed allocation overflow")?,
                    ))
                })?;
        // Hardlinks consume no new payload blocks, but each independent store
        // must account for its own resident content and enforce its budget.
        let reservation = self.reserve_transfer(0)?;
        reservation.reconcile(self, 0, linked_allocated)?;
        reservation.admit(self, 0, true)?;
        let _mutation = self.inner.lock_mutations()?;
        self.ensure_empty_seed_destination()?;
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
            for (&blob, input) in &linked {
                link_seed_blob(self, source, blob, input, &link, &mut publication)?;
                live.insert(&blob.0, input.size)?;
                publication.reclamation.membership(blob, true);
                publication
                    .reclamation
                    .installed(blob, input.metadata.len());
                birth.insert(&blob.0, self.inner.demand_generation)?;
                regret.admit(blob, input.size, super::space::now_ms())?;
                layouts.insert(&blob.0, input.layout.record())?;
                allocations.transition(
                    blob,
                    None,
                    Some(allocation::Class::Live),
                    Some(input.allocated),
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
        self.attach_tree(
            &write,
            (id, &record.manifest),
            blobs,
            staged,
            false,
            &mut publication,
        )?;
        publication.commit(&self.inner, write)?;
        Ok(id)
    }

    fn prepare_seed_blobs(
        &self,
        source: &Self,
        blobs: &BTreeMap<ContentId, u64>,
        same_filesystem: bool,
    ) -> Result<(BTreeMap<ContentId, SeedLink>, Vec<StagedBlob>)> {
        let read = source.inner.db.begin_read()?;
        let layouts = read.open_table(BLOB_LAYOUTS)?;
        let mut linked = BTreeMap::new();
        let mut staged = Vec::new();
        for (&id, &size) in blobs {
            let layout = Inner::indexed_layout(&layouts, id)?;
            let encoding = layout.encoding;
            let file = source
                .inner
                .open_blob_inode(id, encoding)?
                .context("missing seed blob")?;
            let metadata = file.metadata()?;
            ensure!(
                layout.matches(&metadata, size),
                "seed blob is not owner-controlled immutable content"
            );
            if same_filesystem && encoding == self.physical_encoding() {
                linked.insert(
                    id,
                    SeedLink {
                        size,
                        layout,
                        allocated: allocation::bytes(&metadata)?,
                        metadata,
                    },
                );
            } else {
                // Ingestion verifies decoded content while retaining the
                // local physical representation, so no preceding hash is needed.
                staged.push(self.stage_expected_physical(BlobRef { id, size }, encoding, file)?);
            }
        }
        Ok((linked, staged))
    }
}

fn link_seed_blob(
    store: &NativeStore,
    source: &NativeStore,
    id: ContentId,
    input: &SeedLink,
    link: &std::path::Path,
    publication: &mut Publication,
) -> Result<()> {
    let source = source.inner.physical_blob_path(id, input.layout.encoding);
    let destination = store.inner.physical_blob_path(id, input.layout.encoding);
    let directory = destination
        .parent()
        .context("missing seed blob directory")?;
    store.inner.prepare_blob_directory(directory, publication)?;
    fs::hard_link(&source, link)?;
    // Trust the already admitted immutable source. Linking changes ctime
    // and link count, not the physical shape. Reject a replaced pathname.
    let actual = fs::symlink_metadata(link)?;
    ensure!(
        input.layout.matches(&actual, input.size)
            && actual.dev() == input.metadata.dev()
            && actual.ino() == input.metadata.ino(),
        "seed blob changed during linking"
    );
    ensure!(
        allocation::bytes(&actual)? == input.allocated,
        "seed allocation changed during linking"
    );
    store
        .inner
        .remove_alternate_blob(id, input.layout.encoding)?;
    fs::rename(link, &destination)?;
    publication.uncommitted.0.push(destination);
    publication.changed.push(id);
    publication.allocations.push((id, None));
    Ok(())
}
