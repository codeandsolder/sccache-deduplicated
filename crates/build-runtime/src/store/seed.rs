//! Provision an isolated store from an indexed local tree.
//!
//! Only the pinned tree declaration and its immutable physical blobs are shared. Action
//! mappings, result history, package provenance, and usage are not inherited.

use std::{collections::BTreeMap, fs, os::unix::fs::MetadataExt, sync::Arc};

use anyhow::{Context, Result, ensure};
use redb::ReadableDatabase;

use super::{
    ACCOUNTING, BLOB_LAYOUTS, BLOBS, Inner, LIVE_BYTES, NativeStore, Publication, StagedBlob,
    allocation,
};
use crate::{BlobEncoding, BlobRef, ContentId, TreeId};

struct SeedLink {
    size: u64,
    encoding: BlobEncoding,
    allocated: u64,
    metadata: Option<fs::Metadata>,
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
    /// Native ingestion verifies payloads; Garage uses conditional server-side
    /// copies of the pinned, verified immutable objects. Neither action keys nor
    /// result history are copied.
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
        // A public TreeLease would verify all source payloads before we
        // verify them again in the destination. Pin the verified declaration
        // instead; it authorizes no reads and lives through publication.
        let record = source
            .pin_seed_tree(id)?
            .context("missing indexed seed tree")?;
        let blobs = &record.blobs;
        let same_filesystem =
            fs::metadata(self.root())?.dev() == fs::metadata(source.root())?.dev();
        if same_filesystem && source.inner.has_unsettled(blobs.keys().copied())? {
            self.inner.allocation_policy.wait_for_completion()?;
        }
        let same_filesystem = same_filesystem
            && self.storage_encoding() == BlobEncoding::ZstdChunks
            && source.storage_encoding() == BlobEncoding::ZstdChunks;
        #[cfg(target_os = "linux")]
        let garage_seed = self
            .inner
            .garage
            .as_ref()
            .zip(source.inner.garage.as_ref())
            .filter(|(target, source)| target.can_copy_from(source));
        #[cfg(target_os = "linux")]
        let copy_garage = garage_seed.is_some();
        #[cfg(not(target_os = "linux"))]
        let copy_garage = false;
        let (linked, staged) = if copy_garage {
            let linked = blobs
                .iter()
                .map(|(&id, &size)| {
                    Ok((
                        id,
                        SeedLink {
                            size,
                            encoding: BlobEncoding::Raw,
                            allocated: self.staging_forecast(size, BlobEncoding::Raw)?,
                            metadata: None,
                        },
                    ))
                })
                .collect::<Result<BTreeMap<_, _>>>()?;
            (linked, Vec::new())
        } else {
            self.prepare_seed_blobs(source, blobs, same_filesystem)?
        };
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
        #[cfg(target_os = "linux")]
        if let Some((target, source)) = garage_seed {
            target.seed_from(source, blobs)?;
        }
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
                if input.metadata.is_some() {
                    link_seed_blob(self, source, blob, input, &link, &mut publication)?;
                } else {
                    publication.changed.push(blob);
                    publication.allocations.push((blob, None));
                }
                live.insert(&blob.0, input.size)?;
                birth.insert(&blob.0, self.inner.demand_generation)?;
                regret.admit(blob, input.size, super::space::now_ms())?;
                layouts.insert(&blob.0, input.encoding as u8)?;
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
            id,
            &record.manifest,
            blobs,
            staged,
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
            let encoding = Inner::indexed_encoding(&layouts, id)?;
            let file = if source.storage_encoding() == BlobEncoding::Raw {
                let (reader, actual_encoding) =
                    source.inner.open_reference(BlobRef { id, size })?;
                ensure!(actual_encoding == encoding, "seed encoding changed");
                reader.into_file()
            } else {
                source
                    .inner
                    .open_blob_inode(id, encoding)?
                    .context("missing seed blob")?
            };
            let metadata = file.metadata()?;
            ensure!(
                metadata.is_file()
                    && metadata.mode() & 0o222 == 0
                    && metadata.uid() == rustix::process::geteuid().as_raw(),
                "seed blob is not owner-controlled immutable content"
            );
            if same_filesystem && encoding == Self::physical_encoding() {
                linked.insert(
                    id,
                    SeedLink {
                        size,
                        encoding,
                        allocated: allocation::bytes(&metadata)?,
                        metadata: Some(metadata),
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
    let source = source.inner.physical_blob_path(id, input.encoding);
    let destination = store.inner.physical_blob_path(id, input.encoding);
    let directory = destination
        .parent()
        .context("missing seed blob directory")?;
    store.inner.prepare_blob_directory(directory, publication)?;
    fs::hard_link(&source, link)?;
    // Reject a replaced path. The destination's ordinary attachment path
    // verifies the actual linked inode after the link changed its ctime.
    // No source metadata alone authorizes publication.
    let actual = fs::symlink_metadata(link)?;
    let expected = input
        .metadata
        .as_ref()
        .context("missing local seed inode")?;
    ensure!(
        actual.is_file() && actual.dev() == expected.dev() && actual.ino() == expected.ino(),
        "seed blob changed during linking"
    );
    ensure!(
        allocation::bytes(&actual)? == input.allocated,
        "seed allocation changed during linking"
    );
    store.inner.remove_alternate_blob(id, input.encoding)?;
    fs::rename(link, &destination)?;
    publication.uncommitted.0.push(destination);
    publication.changed.push(id);
    publication.allocations.push((id, None));
    Ok(())
}
