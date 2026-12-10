//! Plan compressed transfers from the existing reverse content index.
use std::collections::{BTreeMap, BTreeSet};

use anyhow::{Context, Result, ensure};
use bincode::Options;
use redb::{ReadableDatabase, ReadableMultimapTable, ReadableTable};

use super::{PackageArchiveLease, PackageRecord};
use crate::store::{BLOB_LAYOUTS, BLOB_PACKAGES, PACKAGE_ORIGINS, PACKAGES, encoding};
use crate::{
    BlobRef, ContentId, NativeStore, PackageCatalog, PackageRoute, PackageRouteEstimates,
    PackageTransferCost,
    package::{Candidate, MAX_CATALOG_CANDIDATES, MAX_CATALOG_COVERAGE},
};

impl NativeStore {
    /// Snapshot bounded original coverage for placement without pinning archives.
    /// # Errors
    /// Returns an error for inconsistent package index metadata.
    pub fn package_catalog(&self, missing: &[BlobRef]) -> Result<PackageCatalog> {
        self.discover_packages(missing, u64::MAX, true)
    }

    fn discover_packages(
        &self,
        missing: &[BlobRef],
        max_archive_bytes: u64,
        bounded: bool,
    ) -> Result<PackageCatalog> {
        let mut candidates = BTreeMap::<ContentId, Candidate>::new();
        {
            let read = self.inner.db.begin_read()?;
            let reverse = read.open_multimap_table(BLOB_PACKAGES)?;
            let packages = read.open_table(PACKAGES)?;
            let origins = read.open_table(PACKAGE_ORIGINS)?;
            let layouts = read.open_table(BLOB_LAYOUTS)?;
            let mut excluded = BTreeSet::new();
            let mut visits = 0_usize;
            for blob in missing {
                for key in reverse.get(&blob.id.0)? {
                    visits = visits.saturating_add(1);
                    if bounded && visits > MAX_CATALOG_COVERAGE {
                        return Ok(PackageCatalog::default());
                    }
                    let key = ContentId(*key?.value());
                    if let Some(candidate) = candidates.get_mut(&key) {
                        candidate.covers.insert(blob.id);
                        continue;
                    }
                    if excluded.contains(&key) {
                        continue;
                    }
                    // Bound expensive archive validation as well as the
                    // number of advertised candidates, including misses.
                    if bounded && candidates.len() + excluded.len() >= MAX_CATALOG_CANDIDATES {
                        return Ok(PackageCatalog::default());
                    }
                    let record = packages.get(&key.0)?.context("missing indexed package")?;
                    let record: PackageRecord = encoding().deserialize(record.value())?;
                    let locations = super::index::load_origins(&origins, key)?;
                    ensure!(
                        record.has_delivery(&locations),
                        "missing indexed package delivery source"
                    );
                    if record.source.size <= max_archive_bytes {
                        let archive = match record.archive {
                            Some(blob)
                                if self.inner.blob_present(&layouts, blob.id, blob.size)? =>
                            {
                                Some(blob)
                            }
                            _ => None,
                        };
                        if archive.is_none() && locations.is_empty() {
                            excluded.insert(key);
                            continue;
                        }
                        candidates.insert(
                            key,
                            Candidate {
                                package: record.metadata(),
                                archive,
                                origins: locations,
                                covers: BTreeSet::from([blob.id]),
                            },
                        );
                    } else {
                        excluded.insert(key);
                    }
                }
            }
        }
        Ok(PackageCatalog {
            candidates,
            ..Default::default()
        })
    }

    /// Select retained original archives that reduce the remaining raw
    /// transfer. Coverage is counted only once, even across overlapping
    /// packages; each selected original remains pinned until delivery ends.
    ///
    /// # Errors
    /// Returns an error for inconsistent index metadata or unavailable content.
    pub fn plan_package_downloads(
        &self,
        missing: &[BlobRef],
        maximum: usize,
        max_archive_bytes: u64,
        cost: PackageTransferCost,
    ) -> Result<Vec<PackageArchiveLease>> {
        cost.validate()?;
        let mut remaining: BTreeMap<_, _> =
            missing.iter().map(|blob| (blob.id, blob.size)).collect();
        ensure!(
            remaining.len() == missing.len(),
            "duplicate requested package content"
        );
        let mut catalog = self.discover_packages(missing, max_archive_bytes, false)?;
        let mut selected = Vec::new();
        while selected.len() < maximum {
            let Some((key, PackageRoute::Retained(blob))) = catalog.best(
                &remaining,
                &BTreeSet::new(),
                cost,
                PackageRouteEstimates::retained_only(cost.retained_route()),
                |_| true,
            ) else {
                break;
            };
            let candidate = catalog
                .candidates
                .remove(&key)
                .context("selected package disappeared")?;
            // Candidate enumeration uses a read snapshot, not the store's
            // global mutation lock. Revalidate and pin each chosen package
            // atomically with eviction before exposing its archive.
            let Some((record, tree)) = self.lookup_indexed_package(
                key,
                |record| Ok(record.metadata() == candidate.package && record.archive == Some(blob)),
                |id, _, pins| Ok(Some(self.pin_indexed_tree(id, pins)?)),
            )?
            else {
                continue;
            };
            if self.inner.open_reference_if_present(blob)?.is_none() {
                continue;
            }
            self.record_indexed_usage(crate::store::space::UsageRoot::Tree(record.tree))?;
            for id in candidate.covers {
                remaining.remove(&id);
            }
            selected.push(PackageArchiveLease {
                archive: record
                    .archive()
                    .context("missing retained package archive")?,
                tree,
            });
        }
        Ok(selected)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::PackageOrigin;
    use crate::{
        ArchiveLength, PackageCompression, PackageDecoder, PackageIdentity, PackagePolicy,
    };
    use sha2::{Digest, Sha256};
    use std::io::{Read, Write};

    fn slow_link() -> PackageTransferCost {
        PackageTransferCost {
            download_bytes_per_second: 1 << 20,
            archive_download_bytes_per_second: 1 << 20,
            startup_nanoseconds: 0,
            ..PackageTransferCost::default()
        }
    }

    fn fixture() -> Result<(Vec<u8>, BlobRef)> {
        let contents = b"original payload".repeat(8192);
        let blob = BlobRef {
            id: ContentId::of(&contents),
            size: u64::try_from(contents.len())?,
        };
        let mut tar = tar::Builder::new(Vec::new());
        let mut header = tar::Header::new_gnu();
        header.set_mode(0o644);
        header.set_size(blob.size);
        header.set_cksum();
        tar.append_data(&mut header, "release/payload", &contents[..])?;
        Ok((tar.into_inner()?, blob))
    }

    fn gzip(bytes: &[u8], compression: flate2::Compression) -> Result<Vec<u8>> {
        let mut writer = flate2::write::GzEncoder::new(Vec::new(), compression);
        writer.write_all(bytes)?;
        Ok(writer.finish()?)
    }

    fn source(bytes: &[u8], compression: PackageCompression) -> Result<crate::PackageSource> {
        Ok(crate::PackageSource {
            identity: PackageIdentity {
                sha256: Sha256::digest(bytes).into(),
                compression,
            },
            size: u64::try_from(bytes.len())?,
        })
    }

    fn verify_retained_upgrade(
        store: &NativeStore,
        source: crate::PackageSource,
        policy: PackagePolicy,
        original: &[u8],
        blob: BlobRef,
        tree: crate::TreeId,
    ) -> Result<()> {
        // A second source for an already covered package must preserve its
        // origin and one coverage relation through repeated publication.
        let retained_policy = PackagePolicy {
            retain_original: true,
            ..policy
        };
        for _ in 0..2 {
            let retained = store.import_package(
                source.identity,
                ArchiveLength::Exact(source.size),
                retained_policy,
                original,
                PackageDecoder::InProcess,
            )?;
            assert_eq!(retained.tree().id(), tree);
            assert_eq!(store.package_origins(&retained)?.len(), 1);
        }
        let delivery = store.plan_package_downloads(&[blob], 8, u64::MAX, slow_link())?;
        assert_eq!(delivery.len(), 1);
        let mut delivered = Vec::new();
        delivery[0].open_file()?.read_to_end(&mut delivered)?;
        assert_eq!(delivered, original);
        drop(delivery);
        Ok(())
    }

    fn verify_origin_survives_missing_archive(
        store: &NativeStore,
        blob: crate::BlobRef,
        package: &crate::VerifiedPackage,
    ) -> Result<()> {
        let archive = store.plan_package_downloads(&[blob], 8, u64::MAX, slow_link())?;
        assert_eq!(archive.len(), 1);
        let reference = archive[0].archive().blob;
        drop(archive);
        std::fs::remove_file(
            store
                .inner
                .physical_blob_path(reference.id, crate::BlobEncoding::Raw),
        )?;
        let catalog = store.package_catalog(&[blob])?;
        let candidate = catalog
            .candidates
            .values()
            .next()
            .context("missing surviving upstream route")?;
        assert!(candidate.archive.is_none());
        assert_eq!(candidate.origins, store.package_origins(package)?);
        assert!(
            store
                .plan_package_downloads(&[blob], 8, u64::MAX, slow_link())?
                .is_empty()
        );
        Ok(())
    }

    #[test]
    fn verified_origin_only_package_is_discoverable_after_reopen_and_removed_by_eviction()
    -> Result<()> {
        use crate::{PackageDeliveryLimits, PackageRouteCost, RetainedRouteEstimates};
        let directory = tempfile::tempdir()?;
        let (tar, blob) = fixture()?;
        let original = gzip(&tar, flate2::Compression::best())?;
        let source = source(&original, PackageCompression::Gzip)?;
        let policy = PackagePolicy::normalized_archive(100, 1 << 20, 1 << 20, 1 << 20)?;
        let location = PackageOrigin {
            upstream: "rust".into(),
            path: "dist/2026-11-26/package.tar.gz".into(),
        };
        let tree = {
            let store = NativeStore::open(directory.path())?;
            // The verification and origin index publication follow the same
            // transaction used by the streaming upstream acquisition path.
            let mut staging = super::super::ArchiveStager::new(
                &store,
                source.identity,
                ArchiveLength::Exact(source.size),
            )?;
            staging.read_from(&original[..])?;
            let (verified, bytes) = staging.finish()?;
            let package = store.decode_verified_package(
                verified,
                bytes,
                policy,
                PackageDecoder::InProcess,
                super::super::PackageProvenance {
                    origin: Some(location.clone()),
                    expected_tree: None,
                },
            )?;
            let other_directory = tempfile::tempdir()?;
            let wrong = NativeStore::open(other_directory.path())?;
            assert!(wrong.package_origins(&package).is_err());
            assert_eq!(
                store.package_origins(&package)?,
                BTreeSet::from([location.clone()])
            );
            package.tree().id()
        };

        let store = NativeStore::open(directory.path())?;
        let package = store
            .lookup_package(source.identity, policy)?
            .context("missing reopened package")?;
        assert_eq!(
            store.package_origins(&package)?,
            BTreeSet::from([location.clone()])
        );
        // A retained-only consumer cannot download an archive that was never kept.
        assert!(
            store
                .plan_package_downloads(&[blob], 8, u64::MAX, slow_link())?
                .is_empty()
        );
        let catalog = store.package_catalog(&[blob])?;
        let cost = slow_link();
        let limits = PackageDeliveryLimits {
            max_archive_bytes: 1 << 20,
            max_expanded_bytes: 1 << 20,
            max_entries: 100,
            parallelism: 1,
        };
        let mut missing = BTreeMap::from([(blob.id, blob.size)]);
        let origin_cost = PackageRouteCost {
            bytes_per_second: 32 << 20,
            request_nanoseconds: 0,
        }
        .completion_nanoseconds(source.size)
        .context("invalid test cost")?;
        let routes = BTreeMap::from([(source, BTreeMap::from([(location.clone(), origin_cost)]))]);
        let offers = catalog.select(
            &mut missing,
            limits,
            cost,
            PackageRouteEstimates {
                retained: RetainedRouteEstimates::Exact(&BTreeMap::new()),
                origins: &routes,
            },
        );
        assert!(missing.is_empty());
        assert_eq!(offers.len(), 1);
        assert_eq!(offers[0].package.tree, tree);
        assert_eq!(offers[0].package.source, source);
        assert_eq!(offers[0].route, PackageRoute::Origin(location));
        verify_retained_upgrade(&store, source, policy, &original, blob, tree)?;
        verify_origin_survives_missing_archive(&store, blob, &package)?;
        assert_eq!(store.evict_tree(tree)?, crate::Eviction::Pinned);
        drop(package);
        assert!(matches!(
            store.evict_tree(tree)?,
            crate::Eviction::Removed { .. }
        ));
        assert!(store.package_catalog(&[blob])?.is_empty());
        assert!(store.lookup_package(source.identity, policy)?.is_none());
        Ok(())
    }

    #[test]
    fn origin_offer_with_wrong_normalized_tree_is_not_published() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let store = NativeStore::open(directory.path())?;
        let (tar, blob) = fixture()?;
        let source = source(&tar, PackageCompression::Tar)?;
        let policy = PackagePolicy::normalized_archive(100, 1 << 20, 1 << 20, 1 << 20)?;
        let mut staging = super::super::ArchiveStager::new(
            &store,
            source.identity,
            ArchiveLength::Exact(source.size),
        )?;
        staging.read_from(&tar[..])?;
        let (verified, bytes) = staging.finish()?;
        let result = store.decode_verified_package(
            verified,
            bytes,
            policy,
            PackageDecoder::InProcess,
            super::super::PackageProvenance {
                origin: Some(PackageOrigin {
                    upstream: "rust".into(),
                    path: "dist/package.tar".into(),
                }),
                expected_tree: Some(crate::TreeId([0; 32])),
            },
        );
        assert!(result.is_err());
        assert!(store.lookup_package(source.identity, policy)?.is_none());
        assert!(store.package_catalog(&[blob])?.is_empty());
        assert_eq!(store.stats()?.trees, 0);
        Ok(())
    }

    #[test]
    fn package_readers_pin_the_same_index_snapshot_without_waiting_for_publication() -> Result<()> {
        use std::{sync::mpsc, thread, time::Duration};
        let directory = tempfile::tempdir()?;
        let store = NativeStore::open(directory.path())?;
        let (tar, blob) = fixture()?;
        let bytes = gzip(&tar, flate2::Compression::best())?;
        let source = source(&bytes, PackageCompression::Gzip)?;
        let policy = PackagePolicy {
            retain_original: true,
            ..PackagePolicy::normalized_archive(100, 1 << 20, 1 << 20, 1 << 20)?
        };
        let package = store.import_package(
            source.identity,
            ArchiveLength::Exact(source.size),
            policy,
            &bytes[..],
            PackageDecoder::InProcess,
        )?;
        let id = package.tree().id();
        drop(package);
        let mutation = store.inner.lock_mutations()?;
        let (package, offers) = thread::scope(|scope| -> Result<_> {
            let (send, receive) = mpsc::channel();
            let store = &store;
            let reader = scope.spawn(move || {
                let found = (|| -> Result<_> {
                    let package = store
                        .lookup_package(source.identity, policy)?
                        .context("missing warm package")?;
                    let offers = store.plan_package_downloads(&[blob], 8, u64::MAX, slow_link())?;
                    Ok((package, offers))
                })();
                send.send(found)
                    .map_err(|_| anyhow::anyhow!("package reader receiver disconnected"))
            });
            let observed = receive.recv_timeout(Duration::from_secs(2));
            drop(mutation);
            reader
                .join()
                .map_err(|_| anyhow::anyhow!("package reader panicked"))??;
            observed?
        })?;
        assert_eq!(package.source(), source);
        assert_eq!(offers.len(), 1);
        assert_eq!(offers[0].archive().source, source);
        assert_eq!(store.evict_tree(id)?, crate::Eviction::Pinned);
        drop(package);
        assert_eq!(store.evict_tree(id)?, crate::Eviction::Pinned);
        drop(offers);
        assert!(matches!(
            store.evict_tree(id)?,
            crate::Eviction::Removed { .. }
        ));
        assert!(store.lookup_package(source.identity, policy)?.is_none());
        Ok(())
    }

    #[test]
    fn original_archive_digest_reused_from_encoded_output_keeps_source_bytes() -> Result<()> {
        use crate::{TreeEntry, TreeManifest, TreeMetadata, TreePath};
        let directory = tempfile::tempdir()?;
        let store = NativeStore::open(directory.path())?;
        let (tar, expanded) = fixture()?;
        let original = gzip(&tar, flate2::Compression::fast())?;
        let policy = PackagePolicy {
            retain_original: true,
            ..PackagePolicy::normalized_archive(100, 1 << 20, 1 << 20, 1 << 20)?
        };
        // Force the preexisting encoded representation to test an original
        // package whose content ID was already occupied by that CAS layout.
        let staged = store.stage_compressed_inner(
            original.as_slice(),
            None,
            crate::StageBudget::new(&store),
        )?;
        let reference = staged.reference();
        let tree = TreeManifest {
            root: policy.directory,
            entries: std::collections::BTreeMap::from([
                (
                    TreePath::new(b"generated".to_vec())?,
                    TreeEntry::Directory(policy.directory),
                ),
                (
                    TreePath::new(b"generated/input.crate".to_vec())?,
                    TreeEntry::File {
                        blob: reference,
                        metadata: TreeMetadata {
                            mode: 0o644,
                            modified: policy.modified,
                        },
                    },
                ),
            ]),
        };
        let id = store.publish_tree(&tree, vec![staged])?;
        let lease = store.lookup_tree(id)?.context("missing staged tree")?;
        assert!(
            crate::BlobReader::open(
                lease.open_file(reference.id)?,
                crate::BlobEncoding::ZstdChunks
            )?
            .is_encoded()
        );
        let source = source(&original, PackageCompression::Gzip)?;
        let package = store.import_package(
            source.identity,
            ArchiveLength::Exact(source.size),
            policy,
            original.as_slice(),
            PackageDecoder::InProcess,
        )?;
        assert_eq!(package.source(), source);
        let offers = store.plan_package_downloads(&[expanded], 8, u64::MAX, slow_link())?;
        assert_eq!(offers.len(), 1);
        assert_eq!(offers[0].archive().blob, reference);
        let mut restored = Vec::new();
        offers[0].open_file()?.read_to_end(&mut restored)?;
        assert_eq!(restored, original);
        let before = store.stats()?;

        // The archive and ordinary tree share one logical CAS blob.
        // Re-import after the encoded file is lost; archive verification
        // now supplies the original raw representation.
        let encoded_path = store
            .inner
            .physical_blob_path(reference.id, crate::BlobEncoding::ZstdChunks);
        let raw_path = store
            .inner
            .physical_blob_path(reference.id, crate::BlobEncoding::Raw);
        std::fs::remove_file(&encoded_path)?;
        store.import_package(
            source.identity,
            ArchiveLength::Exact(source.size),
            policy,
            original.as_slice(),
            PackageDecoder::InProcess,
        )?;
        assert!(raw_path.is_file());
        assert!(!encoded_path.exists());
        restored.clear();
        lease.open_blob(reference.id)?.read_to_end(&mut restored)?;
        assert_eq!(restored, original);
        restored.clear();
        offers[0].open_file()?.read_to_end(&mut restored)?;
        assert_eq!(restored, original);

        // Repair in the other direction while the archive lease is live.
        std::fs::remove_file(&raw_path)?;
        let staged = store.stage_expected(reference, original.as_slice())?;
        store.publish_tree(&tree, vec![staged])?;
        assert!(encoded_path.is_file());
        assert!(!raw_path.exists());
        restored.clear();
        offers[0].open_file()?.read_to_end(&mut restored)?;
        assert_eq!(restored, original);
        let after = store.stats()?;
        assert_eq!(after.blobs, before.blobs);
        assert_eq!(after.logical_bytes, before.logical_bytes);
        assert_eq!(after.trees, before.trees);
        Ok(())
    }

    #[test]
    fn original_transport_prefers_smallest_cover_and_is_reference_accounted() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let store = NativeStore::open(directory.path())?;
        let (tar, blob) = fixture()?;
        let fast = gzip(&tar, flate2::Compression::fast())?;
        let small = gzip(&tar, flate2::Compression::best())?;
        assert!(small.len() < fast.len());
        let mut policy = PackagePolicy::normalized_archive(100, 1 << 20, 1 << 20, 1 << 20)?;
        policy.retain_original = true;
        let mut tree = None;
        for (bytes, codec) in [
            (&fast, PackageCompression::Gzip),
            (&small, PackageCompression::Gzip),
            (&tar, PackageCompression::Tar),
        ] {
            let source = source(bytes, codec)?;
            let package = store.import_package(
                source.identity,
                ArchiveLength::Exact(source.size),
                policy,
                &bytes[..],
                PackageDecoder::InProcess,
            )?;
            let id = package.tree().id();
            if let Some(previous) = tree {
                assert_eq!(previous, id);
            }
            tree = Some(id);
        }
        let id = tree.context("missing package")?;
        assert_eq!(store.stats()?.trees, 1);
        assert_eq!(store.stats()?.blobs, 4);
        let logical = blob.size + u64::try_from(fast.len() + small.len() + tar.len())?;
        assert_eq!(store.stats()?.logical_bytes, logical);
        assert!(
            store
                .plan_package_downloads(&[blob], 8, 1, slow_link())?
                .is_empty()
        );
        assert!(
            store
                .plan_package_downloads(&[blob, blob], 8, u64::MAX, slow_link())
                .is_err()
        );

        let selected = store.plan_package_downloads(&[blob], 8, u64::MAX, slow_link())?;
        assert_eq!(selected.len(), 1);
        assert_eq!(
            selected[0].archive().source,
            source(&small, PackageCompression::Gzip)?
        );
        let mut original = Vec::new();
        selected[0].open_file()?.read_to_end(&mut original)?;
        assert_eq!(original, small);
        assert_eq!(store.evict_tree(id)?, crate::Eviction::Pinned);

        drop(store);
        // The archive delivery pin also holds the store owner alive.
        drop(selected);
        let store = NativeStore::open(directory.path())?;
        let selected = store.plan_package_downloads(&[blob], 8, u64::MAX, slow_link())?;
        assert_eq!(selected.len(), 1);
        drop(selected);
        assert_eq!(
            store.evict_tree(id)?,
            crate::Eviction::Removed {
                unreferenced_logical_bytes: logical
            }
        );
        assert!(
            store
                .plan_package_downloads(&[blob], 8, u64::MAX, slow_link())?
                .is_empty()
        );
        assert_eq!(store.stats()?.pending_gc_blobs, 4);
        store.collect_garbage(8)?;
        assert_eq!(store.stats()?.pending_gc_blobs, 0);
        Ok(())
    }

    fn assert_original_delivery(
        store: &NativeStore,
        blob: crate::BlobRef,
        source: crate::PackageSource,
        original: &[u8],
    ) -> Result<super::PackageArchiveLease> {
        let mut offers = store.plan_package_downloads(&[blob], 8, u64::MAX, slow_link())?;
        assert_eq!(offers.len(), 1);
        let offer = offers.pop().context("missing archive offer")?;
        assert_eq!(offer.archive().source, source);
        let mut delivered = Vec::new();
        offer.open_file()?.read_to_end(&mut delivered)?;
        assert_eq!(delivered, original);
        Ok(offer)
    }

    fn repair_missing_retained_archive(
        store: &NativeStore,
        blob: crate::BlobRef,
        source: crate::PackageSource,
        bytes: &[u8],
        limits: crate::PackageImportLimits,
        path: &std::path::Path,
        id: crate::TreeId,
    ) -> Result<()> {
        let policy = limits.policy()?;
        let nonretaining = PackagePolicy {
            retain_original: false,
            ..policy
        };
        // A missing archive alone must not make expanded content unavailable.
        std::fs::remove_file(path)?;
        assert!(
            store
                .lookup_package(source.identity, nonretaining)?
                .is_some()
        );
        assert!(store.lookup_package(source.identity, policy)?.is_none());
        let length = ArchiveLength::Exact(source.size);
        let preparation = store.prepare_package(source.identity, length, limits, || Ok(()))?;
        assert!(matches!(preparation, crate::PackagePreparation::Import(_)));
        drop(preparation);
        assert_eq!(
            store
                .import_package(
                    source.identity,
                    length,
                    policy,
                    bytes,
                    PackageDecoder::InProcess
                )?
                .tree()
                .id(),
            id
        );
        drop(assert_original_delivery(store, blob, source, bytes)?);
        Ok(())
    }

    #[test]
    fn damaged_package_content_can_be_repaired_without_losing_original_delivery() -> Result<()> {
        use crate::{PackageImportLimits, PackagePreparation};
        use std::{fs, os::unix::fs::PermissionsExt};

        let directory = tempfile::tempdir()?;
        let store = NativeStore::open(directory.path())?;
        let (tar, blob) = fixture()?;
        let small = gzip(&tar, flate2::Compression::best())?;
        let fast = gzip(&tar, flate2::Compression::fast())?;
        assert!(small.len() < fast.len());
        let limits = PackageImportLimits {
            retain_original: true,
            max_concurrent_imports: 1,
            max_archive_bytes: 1 << 20,
            max_entries: 100,
            max_expanded_bytes: 1 << 20,
            max_tar_bytes: 1 << 20,
            max_metadata_bytes: 1 << 20,
            decoder_memory_bytes: 1 << 20,
            decoder_timeout_secs: 5,
        };
        let policy = limits.policy()?;
        let small_source = source(&small, PackageCompression::Gzip)?;
        let fast_source = source(&fast, PackageCompression::Gzip)?;
        let import = |source: crate::PackageSource, bytes: &[u8], policy| {
            store.import_package(
                source.identity,
                ArchiveLength::Exact(source.size),
                policy,
                bytes,
                PackageDecoder::InProcess,
            )
        };
        let id = import(small_source, &small, policy)?.tree().id();
        assert_eq!(import(fast_source, &fast, policy)?.tree().id(), id);
        let logical = blob.size + small_source.size + fast_source.size;
        assert_eq!(store.stats()?.logical_bytes, logical);

        fs::remove_file(store.inner.encoded_blob_path(blob.id))?;
        assert!(
            store
                .lookup_package(small_source.identity, policy)?
                .is_none()
        );
        let offer = assert_original_delivery(&store, blob, small_source, &small)?;
        assert_eq!(store.evict_tree(id)?, crate::Eviction::Pinned);

        let path = store
            .inner
            .physical_blob_path(offer.archive().blob.id, crate::BlobEncoding::Raw);
        fs::remove_file(&path)?;
        fs::write(&path, vec![0; small.len()])?;
        fs::set_permissions(&path, fs::Permissions::from_mode(0o400))?;
        assert!(offer.open_file().is_err());
        drop(offer);
        let catalog = store.package_catalog(&[blob])?;
        assert_eq!(catalog.candidates.len(), 1);
        drop(assert_original_delivery(&store, blob, fast_source, &fast)?);

        let length = ArchiveLength::Exact(small_source.size);
        let preparation =
            store.prepare_package(small_source.identity, length, limits, || Ok(()))?;
        assert!(matches!(preparation, PackagePreparation::Import(_)));
        drop(preparation);

        let nonretaining = PackagePolicy {
            retain_original: false,
            ..policy
        };
        // Re-importing without requesting retention still repairs an already
        // retained original, as well as the damaged expanded tree.
        assert_eq!(import(small_source, &small, nonretaining)?.tree().id(), id);
        assert!(
            store
                .lookup_package(small_source.identity, policy)?
                .is_some()
        );
        assert!(
            store
                .lookup_package(fast_source.identity, policy)?
                .is_some()
        );
        assert_eq!(store.stats()?.logical_bytes, logical);
        assert_eq!(store.stats()?.blobs, 3);

        repair_missing_retained_archive(&store, blob, small_source, &small, limits, &path, id)?;
        assert_eq!(
            store.evict_tree(id)?,
            crate::Eviction::Removed {
                unreferenced_logical_bytes: logical,
            }
        );
        store.collect_garbage(8)?;
        assert_eq!(store.stats()?.blobs, 0);
        assert_eq!(store.stats()?.pending_gc_blobs, 0);
        Ok(())
    }

    #[test]
    fn retained_archive_can_be_added_without_changing_package_tree() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let store = NativeStore::open(directory.path())?;
        let (tar, blob) = fixture()?;
        let bytes = gzip(&tar, flate2::Compression::best())?;
        let source = source(&bytes, PackageCompression::Gzip)?;
        let mut policy = PackagePolicy::normalized_archive(100, 1 << 20, 1 << 20, 1 << 20)?;
        let first = store.import_package(
            source.identity,
            ArchiveLength::Exact(source.size),
            policy,
            &bytes[..],
            PackageDecoder::InProcess,
        )?;
        assert!(
            store
                .plan_package_downloads(&[blob], 8, u64::MAX, slow_link())?
                .is_empty()
        );
        policy.retain_original = true;
        assert!(store.lookup_package(source.identity, policy)?.is_none());
        let second = store.import_package(
            source.identity,
            ArchiveLength::Exact(source.size),
            policy,
            &bytes[..],
            PackageDecoder::InProcess,
        )?;
        assert_eq!(first.tree().id(), second.tree().id());
        assert_eq!(store.stats()?.blobs, 2);
        let offer = store.plan_package_downloads(&[blob], 8, u64::MAX, slow_link())?;
        assert_eq!(offer.len(), 1);
        policy.retain_original = false;
        let third = store.import_package(
            source.identity,
            ArchiveLength::Exact(source.size),
            policy,
            &bytes[..],
            PackageDecoder::InProcess,
        )?;
        assert_eq!(second.tree().id(), third.tree().id());
        assert_eq!(store.stats()?.blobs, 2);
        assert_eq!(
            store
                .plan_package_downloads(&[blob], 8, u64::MAX, slow_link())?
                .len(),
            1
        );
        Ok(())
    }
}
