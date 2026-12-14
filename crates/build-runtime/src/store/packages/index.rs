//! Atomic package provenance, archive ownership and delivery coverage.
use std::collections::{BTreeMap, BTreeSet};

use anyhow::{Context, Result, ensure};

use redb::{ReadableTable, WriteTransaction};

use super::{PackagePublication, PackageRecord};
use crate::store::{
    BLOB_PACKAGES, NativeStore, PACKAGE_ORIGINS, PACKAGES, Publication, TREE_PACKAGES, encoding,
};
use crate::{
    BlobRef, ContentId, PackageOrigin, TreeEntry, TreeId, TreeManifest,
    package::MAX_ORIGINS_PER_PACKAGE,
};

pub(super) fn load_origins(
    table: &impl ReadableTable<&'static [u8; 32], &'static [u8]>,
    key: ContentId,
) -> Result<BTreeSet<PackageOrigin>> {
    let locations: BTreeSet<PackageOrigin> = table
        .get(&key.0)?
        .map(|entry| encoding().decode(entry.value()))
        .transpose()?
        .unwrap_or_default();
    for origin in &locations {
        origin.validate()?;
    }
    Ok(locations)
}

// A package covers its files if at least one approved delivery source exists.
// Adding an archive to an origin-only package (or vice versa) never adds a
// second logical reference. Eviction removes the same relation exactly once.
fn update_coverage(
    write: &WriteTransaction,
    key: ContentId,
    contents: &BTreeMap<ContentId, u64>,
    before: bool,
    after: bool,
) -> Result<()> {
    if before == after {
        return Ok(());
    }
    let mut reverse = write.open_multimap_table(BLOB_PACKAGES)?;
    for id in contents.keys() {
        if after {
            ensure!(
                !reverse.insert(&id.0, &key.0)?,
                "unexpected existing package content reference"
            );
        } else {
            ensure!(
                reverse.remove(&id.0, &key.0)?,
                "missing original package content reference"
            );
        }
    }
    Ok(())
}

impl NativeStore {
    pub(in crate::store) fn attach_package(
        &self,
        write: &WriteTransaction,
        package: PackagePublication,
        id: TreeId,
        manifest: &TreeManifest,
        contents: &BTreeMap<ContentId, u64>,
        publication: &mut Publication,
    ) -> Result<()> {
        let PackagePublication {
            key,
            source,
            original,
            retain_original,
            origin,
        } = package;
        let mut packages = write.open_table(PACKAGES)?;
        let previous = packages
            .get(&key.0)?
            .map(|entry| encoding().decode::<PackageRecord>(entry.value()))
            .transpose()?;
        let mut origins = write.open_table(PACKAGE_ORIGINS)?;
        let mut locations = load_origins(&origins, key)?;
        let previously_deliverable = previous
            .as_ref()
            .is_some_and(|record| record.has_delivery(&locations));
        let expanded_bytes = manifest.entries.values().try_fold(0_u64, |total, entry| {
            let bytes = match entry {
                TreeEntry::File { blob, .. } => blob.size,
                _ => 0,
            };
            total
                .checked_add(bytes)
                .context("original package expanded size overflow")
        })?;
        let mut record = PackageRecord {
            source,
            tree: id,
            archive: None,
            expanded_bytes,
            entry_count: u64::try_from(manifest.entries.len())?,
        };
        let old_archive = if let Some(previous) = previous {
            ensure!(
                previous.source == source
                    && previous.tree == id
                    && previous.expanded_bytes == record.expanded_bytes
                    && previous.entry_count == record.entry_count,
                "conflicting upstream package tree"
            );
            previous.archive
        } else {
            None
        };
        // A non-retaining reimport must preserve an earlier retention
        // decision, including repairing its unavailable archive from the
        // newly verified original already owned by this transaction.
        let reference = original.reference();
        ensure!(
            old_archive.is_none_or(|archive| archive == reference),
            "conflicting upstream package archive"
        );
        if retain_original || old_archive.is_some() {
            record.archive = Some(reference);
            let BlobRef { id, size } = reference;
            let blobs = BTreeMap::from([(id, size)]);
            let staged = self.prepare_staging(&blobs, vec![original])?;
            self.attach_blobs(
                write,
                &key.0,
                &blobs,
                staged,
                old_archive.is_some(),
                publication,
            )?;
        }
        if let Some(origin) = origin {
            origin.validate()?;
            if locations.insert(origin) {
                if locations.len() > MAX_ORIGINS_PER_PACKAGE {
                    drop(locations.pop_last());
                }
                origins.insert(&key.0, encoding().encode(&locations)?.as_slice())?;
            }
        }
        update_coverage(
            write,
            key,
            contents,
            previously_deliverable,
            record.has_delivery(&locations),
        )?;
        packages.insert(&key.0, encoding().encode(&record)?.as_slice())?;
        publication
            .reclamation
            .root(super::super::space::EvictionTarget::Tree(id));
        write
            .open_multimap_table(TREE_PACKAGES)?
            .insert(&id.0, &key.0)?;
        Ok(())
    }

    pub(in crate::store) fn evict_tree_packages(
        write: &WriteTransaction,
        id: TreeId,
        contents: &BTreeMap<ContentId, u64>,
        changes: &mut super::super::space::ReclamationChanges,
    ) -> Result<u64> {
        let mut packages = write.open_table(PACKAGES)?;
        let mut reverse = write.open_multimap_table(TREE_PACKAGES)?;
        let mut origins = write.open_table(PACKAGE_ORIGINS)?;
        let mut archive_bytes = 0_u64;
        for key in reverse.remove_all(&id.0)? {
            let key = ContentId(*key?.value());
            let previous = packages
                .remove(&key.0)?
                .context("missing reverse package reference")?;
            let record: PackageRecord = encoding().decode(previous.value())?;
            ensure!(record.tree == id, "inconsistent package index");
            let locations = load_origins(&origins, key)?;
            origins.remove(&key.0)?;
            update_coverage(write, key, contents, record.has_delivery(&locations), false)?;
            if let Some(blob) = record.archive {
                archive_bytes = archive_bytes
                    .checked_add(Self::detach_blobs(
                        write,
                        &key.0,
                        BTreeMap::from([(blob.id, blob.size)]),
                        changes,
                    )?)
                    .context("archive eviction size overflow")?;
            }
        }
        Ok(archive_bytes)
    }
}
