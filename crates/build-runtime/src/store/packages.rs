//! Verify original package bytes, stream archive members into the native
//! store, optionally retaining the original for compressed delivery.

use std::{
    collections::{BTreeMap, BTreeSet},
    fs::File,
    io::{self, Read, Seek},
    os::unix::fs::{FileExt, PermissionsExt},
    sync::{Arc, MutexGuard},
};

use anyhow::{Context, Result, anyhow, bail, ensure};

use redb::{ReadableDatabase, ReadableTable};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use super::{
    Inner, NativeStore, PACKAGE_ORIGINS, PACKAGES, Pins, StageBudget, StagedBlob, TREES, TreeLease,
    TreePin, encoding,
};
use crate::{
    ArchiveLength, BlobRef, ContentId, NativeServiceBusy, PackageArchive, PackageIdentity,
    PackageOrigin, PackageReceipt, PackageSource, TreeEntry, TreeId, TreeManifest, TreeMetadata,
    TreePath, TreeTimestamp, identity::typed_digest,
};

/// Explicit normalization and expansion limits for an original package.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PackagePolicy {
    /// Keep the verified original compressed representation for transport.
    pub retain_original: bool,
    pub directory: TreeMetadata,
    pub modified: TreeTimestamp,
    pub max_entries: usize,
    pub max_expanded_bytes: u64,
    /// Maximum decoded tar bytes, including metadata, padding and non-file entries.
    pub max_tar_bytes: u64,
    /// Total path and link metadata budget, including implicit directories.
    pub max_metadata_bytes: u64,
}

/// Scheduler-owned limits for live original-package provisioning. All limits
/// are chosen by the store owner, never by an uploading compiler client.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PackageImportLimits {
    pub retain_original: bool,
    /// Maximum distinct original archives being acquired or decoded concurrently.
    pub max_concurrent_imports: usize,
    pub max_archive_bytes: u64,
    pub max_entries: usize,
    pub max_expanded_bytes: u64,
    pub max_tar_bytes: u64,
    pub max_metadata_bytes: u64,
    pub decoder_memory_bytes: u64,
    pub decoder_timeout_secs: u64,
}

impl PackageImportLimits {
    /// Validate limits before enabling the provisioning endpoint.
    /// # Errors
    /// Returns an error for unusable resource limits.
    pub fn validate(self) -> Result<()> {
        ensure!(
            self.max_concurrent_imports > 0
                && self.max_archive_bytes > 0
                && self.max_archive_bytes < u64::MAX
                && self.max_entries > 0
                && self.max_expanded_bytes > 0
                && self.max_tar_bytes > 0
                && self.max_metadata_bytes > 0
                && self.decoder_memory_bytes > 0
                && self.decoder_timeout_secs > 0,
            "invalid native package import limits"
        );
        Ok(())
    }

    /// Validate the service limits and return canonical archive policy.
    /// # Errors
    /// Returns an error for invalid limits or timestamp normalization failure.
    pub fn policy(self) -> Result<PackagePolicy> {
        self.validate()?;
        let mut policy = PackagePolicy::normalized_archive(
            self.max_entries,
            self.max_expanded_bytes,
            self.max_tar_bytes,
            self.max_metadata_bytes,
        )?;
        policy.retain_original = self.retain_original;
        Ok(policy)
    }
}

impl PackagePolicy {
    /// Shared canonical timestamp and directory modes for archive transport imports.
    /// # Errors
    /// Returns an error if the canonical timestamp cannot be represented.
    pub fn normalized_archive(
        max_entries: usize,
        max_expanded_bytes: u64,
        max_tar_bytes: u64,
        max_metadata_bytes: u64,
    ) -> Result<Self> {
        let modified = TreeTimestamp {
            seconds: i64::try_from(tar::DETERMINISTIC_TIMESTAMP)?,
            nanoseconds: 0,
        };
        Ok(Self {
            retain_original: false,
            directory: TreeMetadata {
                mode: 0o755,
                modified,
            },
            modified,
            max_entries,
            max_expanded_bytes,
            max_tar_bytes,
            max_metadata_bytes,
        })
    }
}

/// The transport archive has its own blob reference, rooted at the
/// domain-separated package key. Evicting the package tree releases it
/// together with the provenance record, not with an arbitrary action.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(super) struct PackageRecord {
    pub source: PackageSource,
    pub tree: TreeId,
    pub archive: Option<BlobRef>,
    pub expanded_bytes: u64,
    pub entry_count: u64,
}

impl PackageRecord {
    pub(super) const fn has_delivery(&self, origins: &BTreeSet<PackageOrigin>) -> bool {
        self.archive.is_some() || !origins.is_empty()
    }

    pub const fn metadata(&self) -> crate::PackageTransportMetadata {
        crate::PackageTransportMetadata {
            source: self.source,
            tree: self.tree,
            expanded_bytes: self.expanded_bytes,
            entry_count: self.entry_count,
        }
    }

    pub fn archive(&self) -> Option<PackageArchive> {
        Some(PackageArchive {
            source: self.source,
            tree: self.tree,
            blob: self.archive?,
            expanded_bytes: self.expanded_bytes,
            entry_count: self.entry_count,
        })
    }
}

/// A compressed package delivery bound to a pin on its verified source tree.
pub struct PackageArchiveLease {
    archive: PackageArchive,
    tree: TreePin,
}

impl PackageArchiveLease {
    #[must_use = "the archive identifies the verified compressed original"]
    pub const fn archive(&self) -> PackageArchive {
        self.archive
    }

    /// Open the retained original while its package root is pinned.
    /// # Errors
    /// Returns an error for an unavailable archive or filesystem failure.
    pub fn open_file(&self) -> Result<std::fs::File> {
        let (mut decoded, _) = self.tree.open_reference(self.archive.blob)?;
        if !decoded.is_encoded() {
            return Ok(decoded.into_file());
        }
        // CAS identity is the original byte hash, independent of physical encoding.
        // A generated blob may have been stored under the same digest earlier.
        let mut original = tempfile::tempfile()?;
        io::copy(&mut decoded, &mut original)?;
        original.rewind()?;
        Ok(original)
    }
}

/// A pinned tree whose provenance was established by verification of an
/// original archive or by its durable package index, not by a supplied tree ID.
pub struct VerifiedPackage {
    key: ContentId,
    source: PackageSource,
    tree: TreeLease,
}

impl VerifiedPackage {
    #[must_use = "the source identifies the verified upstream archive"]
    pub const fn source(&self) -> PackageSource {
        self.source
    }

    #[must_use = "the receipt identifies the verified original and its content tree"]
    pub const fn receipt(&self) -> PackageReceipt {
        PackageReceipt {
            source: self.source,
            tree: self.tree.id(),
        }
    }

    /// Export the exact source metadata while the original package remains
    /// pinned. The recipient must obtain its own lease before this guard drops.
    #[must_use = "the receipt and manifest describe the verified package"]
    pub fn retained_package(&self) -> crate::RetainedPackage {
        crate::RetainedPackage {
            receipt: self.receipt(),
            manifest: self.tree.manifest().clone(),
        }
    }

    #[must_use = "the tree remains pinned for this package lease"]
    pub const fn tree(&self) -> &TreeLease {
        &self.tree
    }
}

fn package_key(identity: PackageIdentity, policy: PackagePolicy) -> Result<ContentId> {
    // Admission limits are not part of the resulting normalized tree identity.
    Ok(ContentId(typed_digest(
        b"sccache-upstream-package-v2\0",
        &(identity, policy.directory, policy.modified),
    )?))
}

/// Exclusive reservation for one original package import.
pub struct PackageSlot {
    owner: Arc<Inner>,
    identity: PackageIdentity,
}

impl Drop for PackageSlot {
    fn drop(&mut self) {
        match self.owner.package_imports.lock() {
            Ok(mut active) => {
                active.remove(&self.identity);
                drop(active);
                self.owner.package_changes.send_modify(|()| {});
            }
            Err(error) => log::error!("could not release native package reservation: {error:#}"),
        }
    }
}

impl NativeStore {
    /// Reserve one original archive identity for import. Distinct packages
    /// may proceed concurrently within the owner-configured limit.
    /// # Errors
    /// Returns a busy error if the identity or capacity is reserved.
    pub fn package_slot(&self, identity: PackageIdentity, maximum: usize) -> Result<PackageSlot> {
        let mut active = self
            .inner
            .package_imports
            .lock()
            .map_err(|_| anyhow!("native package reservation lock poisoned"))?;
        if active.len() >= maximum || !active.insert(identity) {
            return Err(NativeServiceBusy.into());
        }
        drop(active);
        Ok(PackageSlot {
            owner: Arc::clone(&self.inner),
            identity,
        })
    }

    /// Claim a cold package before opening the input stream, or return its
    /// existing verified tree. The owned claim survives asynchronous I/O.
    ///
    /// # Errors
    /// Returns an error for a busy identity, invalid limits or storage failure.
    pub fn prepare_package<T>(
        &self,
        identity: PackageIdentity,
        length: ArchiveLength,
        limits: PackageImportLimits,
        admit_cold: impl FnOnce() -> Result<T>,
    ) -> Result<PackagePreparation<T>> {
        let policy = limits.policy()?;
        let mut package = self.lookup_package(identity, policy)?;
        let slot = if package.is_none() {
            let slot = self.package_slot(identity, limits.max_concurrent_imports)?;
            package = self.lookup_package(identity, policy)?;
            Some(slot)
        } else {
            None
        };
        if let Some(package) = package {
            package.source().verify(
                identity,
                match length {
                    ArchiveLength::Exact(size) => Some(size),
                    ArchiveLength::AtMost(_) => None,
                },
            )?;
            return Ok(PackagePreparation::Cached(Box::new(package)));
        }
        ensure!(
            length.maximum() <= limits.max_archive_bytes,
            "original package exceeds archive size limit"
        );
        let admitted = admit_cold()?;
        Ok(PackagePreparation::Import(Box::new(PackageImport {
            archive: ArchiveStager::new(self, identity, length)?,
            limits,
            policy,
            provenance: PackageProvenance::default(),
            _slot: slot.context("missing package reservation")?,
            _admitted: admitted,
        })))
    }

    /// Wait for local package admission without repeatedly looking up an
    /// already-active identity. Recheck the verified index after each slot
    /// release, since the preceding owner may have completed the import.
    /// Remote callers still use immediate admission and explicit busy replies.
    ///
    /// # Errors
    /// Returns an error for cancellation, timeout, invalid limits or storage failure.
    pub async fn await_package<Cancel>(
        &self,
        identity: PackageIdentity,
        length: ArchiveLength,
        limits: PackageImportLimits,
        deadline: std::time::Instant,
        cancelled: Cancel,
    ) -> Result<PackagePreparation<()>>
    where
        Cancel: std::future::Future<Output = Result<()>> + Send,
    {
        let mut changed = self.inner.package_changes.subscribe();
        let acquire = async {
            loop {
                let store = self.clone();
                let prepared = tokio::task::spawn_blocking(move || {
                    store.prepare_package(identity, length, limits, || Ok(()))
                })
                .await?;
                match prepared {
                    Err(error) if error.is::<NativeServiceBusy>() => changed.changed().await?,
                    result => return result,
                }
            }
        };
        tokio::select! {
            result = tokio::time::timeout_at(deadline.into(), acquire) => {
                result.context("native package reservation deadline exceeded")?
            }
            result = cancelled => {
                result?;
                bail!("native package reservation cancelled");
            }
        }
    }

    /// Resolve a previously imported exact package without transferring or
    /// decompressing it again. Expansion limits apply to new imports only.
    /// A retaining policy also requires a usable original archive.
    ///
    /// # Errors
    /// Returns an error for index or storage failure.
    pub fn lookup_package(
        &self,
        identity: PackageIdentity,
        policy: PackagePolicy,
    ) -> Result<Option<VerifiedPackage>> {
        let key = package_key(identity, policy)?;
        let found = self.lookup_indexed_package(
            key,
            |record| {
                ensure!(
                    record.source.identity == identity,
                    "inconsistent package identity"
                );
                Ok(true)
            },
            |id, encoded, pins| self.lease_indexed_tree_record(id, encoded, pins),
        )?;
        let Some((record, tree)) = found else {
            return Ok(None);
        };
        if policy.retain_original {
            let Some(archive) = record.archive else {
                return Ok(None);
            };
            if self.inner.open_reference_if_present(archive)?.is_none() {
                return Ok(None);
            }
        }
        Ok(Some(VerifiedPackage {
            key,
            source: record.source,
            tree,
        }))
    }

    // Owner groups already verified and retain their covered content.
    // Still require exact indexed provenance and a typed tree pin: sharing
    // file blobs alone does not establish possession of an upstream package.
    pub(crate) fn pin_owner_package(
        &self,
        receipt: PackageReceipt,
        policy: PackagePolicy,
        required: &BTreeMap<ContentId, u64>,
    ) -> Result<Option<TreePin>> {
        let key = package_key(receipt.source.identity, policy)?;
        let found = self.lookup_indexed_package(
            key,
            |record| {
                ensure!(
                    record.source.identity == receipt.source.identity,
                    "inconsistent package identity"
                );
                Ok(record.source == receipt.source && record.tree == receipt.tree)
            },
            |id, encoded, pins| self.pin_owner_tree_record(id, encoded, pins, required),
        )?;
        Ok(found.map(|(_, pin)| pin))
    }

    fn lookup_indexed_package<T>(
        &self,
        key: ContentId,
        accept: impl FnOnce(&PackageRecord) -> Result<bool>,
        lease: impl FnOnce(TreeId, &[u8], MutexGuard<'_, Pins>) -> Result<Option<T>>,
    ) -> Result<Option<(PackageRecord, T)>> {
        // Eviction removes the package mapping and its tree under the pin
        // mutex. Pin that same snapshot's tree before releasing the mutex;
        // manifest decoding and physical validation need no mutation lock.
        let pins = self.inner.lock_pins()?;
        let read = self.inner.db.begin_read()?;
        let table = read.open_table(PACKAGES)?;
        let Some(record) = table.get(&key.0)? else {
            return Ok(None);
        };
        let record: PackageRecord = encoding().decode(record.value())?;
        if !accept(&record)? {
            return Ok(None);
        }
        let id = record.tree;
        if pins.evicting.contains(&super::space::Root::Tree(id)) {
            return Ok(None);
        }
        let trees = read.open_table(TREES)?;
        let encoded = trees.get(&id.0)?.context("indexed package tree missing")?;
        Ok(lease(id, encoded.value(), pins)?.map(|lease| (record, lease)))
    }

    /// Resolve durable locations for a pinned, verified package.
    /// # Errors
    /// Returns an error for a foreign lease or invalid index metadata.
    pub fn package_origins(&self, package: &VerifiedPackage) -> Result<BTreeSet<PackageOrigin>> {
        ensure!(
            package.tree.belongs_to(self),
            "foreign verified package lease"
        );
        let read = self.inner.db.begin_read()?;
        let origins = read.open_table(PACKAGE_ORIGINS)?;
        index::load_origins(&origins, package.key)
    }

    /// Import a trusted, already selected OCI filesystem stream without
    /// retaining a duplicate archive. The producer's successful completion
    /// is part of the publication transaction.
    ///
    /// # Errors
    /// Invalid archive, failed producer, or CAS publication failure.
    pub fn import_runtime_environment(
        &self,
        input: impl Read,
        compilers: &crate::CompilerDescriptors,
        complete: impl FnOnce() -> Result<()>,
    ) -> Result<TreeLease> {
        let policy = PackagePolicy::normalized_archive(
            4_000_000,
            128 * 1024 * 1024 * 1024,
            160 * 1024 * 1024 * 1024,
            1024 * 1024 * 1024,
        )?;
        let mut imported = ImportedTree::new(policy);
        decoder::decode(
            input,
            crate::PackageCompression::Tar,
            policy.max_tar_bytes,
            |entry, data| imported.add(self, entry, data),
        )?;
        complete()?;
        imported.manifest.normalize_generated_metadata();
        let mut bytes = Vec::new();
        crate::write_compiler_descriptors(&mut bytes, compilers)?;
        let staged = self.stage(bytes.as_slice())?;
        let blob = staged.reference();
        ensure!(
            imported
                .manifest
                .entries
                .insert(
                    TreePath::new(crate::COMPILER_METADATA_PATH.as_bytes().to_vec())?,
                    TreeEntry::File {
                        blob,
                        metadata: TreeMetadata::compiler_file(0o644)
                    },
                )
                .is_none(),
            "runtime image already contains reserved compiler metadata"
        );
        imported.staged.insert(blob.id, staged);
        let (manifest, staged) = imported.finish()?;
        self.publish_tree_pinned(&manifest, staged.into_values().collect())
    }

    /// Verify the compressed package against its upstream SHA-256 and length,
    /// then import its files directly into content-addressed storage.
    ///
    /// # Errors
    /// Returns an error for invalid checksums, unsupported or malformed
    /// archives, exceeded expansion limits, or storage failure.
    pub fn import_package(
        &self,
        identity: PackageIdentity,
        length: ArchiveLength,
        policy: PackagePolicy,
        input: impl Read,
        decoder: PackageDecoder<'_>,
    ) -> Result<VerifiedPackage> {
        ensure!(
            policy.max_entries > 0 && policy.max_tar_bytes > 0 && policy.max_metadata_bytes > 0,
            "invalid package limits"
        );
        let mut archive = ArchiveStager::new(self, identity, length)?;
        archive.read_from(input)?;
        let (source, archive) = archive.finish()?;
        self.decode_verified_package(
            source,
            archive,
            policy,
            decoder,
            PackageProvenance::default(),
        )
    }

    fn decode_verified_package(
        &self,
        source: PackageSource,
        archive: StagedBlob,
        policy: PackagePolicy,
        decoder: PackageDecoder<'_>,
        provenance: PackageProvenance,
    ) -> Result<VerifiedPackage> {
        let reader = archive.open_file()?;
        let mut imported = ImportedTree::new(policy);
        decoder.decode(
            reader,
            source.identity.compression,
            policy,
            |entry, data| imported.add(self, entry, data),
        )?;
        let (manifest, staged) = imported.finish()?;
        if let Some(expected) = provenance.expected_tree {
            ensure!(
                manifest.id()? == expected,
                "reconstructed original package tree mismatch"
            );
        }
        let key = package_key(source.identity, policy)?;
        let tree = self.publish_tree_indexed_pinned(
            &manifest,
            staged.into_values().collect(),
            Some(PackagePublication {
                key,
                source,
                original: archive,
                retain_original: policy.retain_original,
                origin: provenance.origin,
            }),
        )?;
        Ok(VerifiedPackage { key, source, tree })
    }
}

mod index;

#[derive(Default)]
struct PackageProvenance {
    origin: Option<PackageOrigin>,
    expected_tree: Option<TreeId>,
}

pub(super) struct PackagePublication {
    pub key: ContentId,
    pub source: PackageSource,
    pub original: StagedBlob,
    pub retain_original: bool,
    pub origin: Option<PackageOrigin>,
}

/// Admission to an original archive acquisition.
pub enum PackagePreparation<T> {
    Cached(Box<VerifiedPackage>),
    Import(Box<PackageImport<T>>),
}

/// An exclusive cold import with one private staging file. Both synchronous
/// and asynchronous ingestion share the digest, length and publication rules.
pub struct PackageImport<T> {
    archive: ArchiveStager,
    limits: PackageImportLimits,
    policy: PackagePolicy,
    provenance: PackageProvenance,
    _slot: PackageSlot,
    _admitted: T,
}

impl<T: Send + 'static> PackageImport<T> {
    /// Associate the approved repository location with this acquisition.
    /// The location is persisted only if verification and publication succeed.
    /// # Errors
    /// Returns an error for an invalid repository location.
    pub fn set_origin(
        &mut self,
        origin: PackageOrigin,
        identity: PackageIdentity,
        length: ArchiveLength,
    ) -> Result<()> {
        origin.validate()?;
        ensure!(
            self.archive.identity == identity && self.archive.length == length,
            "upstream acquisition differs from reserved package"
        );
        self.provenance.origin = Some(origin);
        Ok(())
    }

    /// Require the normalized tree advertised by the selected package offer.
    /// A mismatch fails before any tree or provenance is published.
    pub const fn expect_tree(&mut self, tree: TreeId) {
        self.provenance.expected_tree = Some(tree);
    }

    /// Finish the already verified archive with the isolated decoder.
    ///
    /// # Errors
    /// Returns an error for invalid content, decoder failure or storage failure.
    pub fn finish(self, executable: &std::path::Path) -> Result<VerifiedPackage> {
        let store = self.archive.store.clone();
        let (source, archive) = self.archive.finish()?;
        store.decode_verified_package(
            source,
            archive,
            self.policy,
            PackageDecoder::Isolated {
                executable,
                memory_bytes: self.limits.decoder_memory_bytes,
                timeout: std::time::Duration::from_secs(self.limits.decoder_timeout_secs),
            },
            self.provenance,
        )
    }

    /// Hash a bounded batch and submit it to the completion driver. Both the
    /// package claim and any additional admission guard remain owned by it.
    ///
    /// # Errors
    /// Returns an error for oversized content or disk failure.
    #[cfg(feature = "async-io")]
    pub async fn append(mut self: Box<Self>, buffer: Vec<u8>) -> Result<(Box<Self>, Vec<u8>)> {
        let offset = self.archive.record(&buffer)?;
        crate::disk::run(move || async move {
            let buffer =
                crate::disk::write_all(Arc::clone(&self.archive.file), offset, buffer).await?;
            Ok((self, buffer))
        })
        .await
    }

    /// Verify and synchronize the complete archive before decoding.
    ///
    /// # Errors
    /// Returns an error for incorrect content or disk failure.
    #[cfg(feature = "async-io")]
    pub async fn seal(mut self: Box<Self>) -> Result<Box<Self>> {
        crate::disk::run(move || async move {
            self.archive.verify()?;
            crate::disk::seal_file(Arc::clone(&self.archive.file), true).await?;
            self.archive.synced = true;
            Ok(self)
        })
        .await
    }
}

struct ArchiveStager {
    store: NativeStore,
    file: Arc<File>,
    path: tempfile::TempPath,
    budget: StageBudget,
    identity: PackageIdentity,
    length: ArchiveLength,
    sha: Sha256,
    digest: crate::blob_digest::BlobDigest,
    synced: bool,
}

impl ArchiveStager {
    fn new(store: &NativeStore, identity: PackageIdentity, length: ArchiveLength) -> Result<Self> {
        let mut budget = StageBudget::new(store);
        // Reserve the permitted original archive's physical extents.
        budget.grow_for_blob(length.maximum(), crate::BlobEncoding::Raw)?;
        let (file, path) =
            tempfile::NamedTempFile::new_in(store.inner.root.join("staging"))?.into_parts();
        Ok(Self {
            store: store.clone(),
            file: Arc::new(file),
            path,
            budget,
            identity,
            length,
            sha: Sha256::new(),
            digest: crate::blob_digest::BlobDigest::new(Some(length.maximum())),
            synced: false,
        })
    }

    fn record(&mut self, bytes: &[u8]) -> Result<u64> {
        let offset = self.digest.size();
        self.digest
            .update(bytes)
            .context("incorrect original package length or archive size limit exceeded")?;
        self.sha.update(bytes);
        Ok(offset)
    }

    fn read_from(&mut self, input: impl Read) -> Result<()> {
        // Read at most one byte beyond the declared bound to detect excess.
        let remaining = self.length.maximum() - self.digest.size();
        crate::blob_digest::read_blocks(
            input.take(remaining.saturating_add(1)),
            |bytes| {
                let offset = self.record(bytes)?;
                self.file.write_all_at(bytes, offset)?;
                Ok(())
            },
            anyhow::Error::from,
        )
    }

    fn verify(&self) -> Result<()> {
        ensure!(
            self.length.accepts(self.digest.size()),
            "incorrect original package length or archive size limit exceeded"
        );
        let digest: [u8; 32] = self.sha.clone().finalize().into();
        ensure!(
            digest == self.identity.sha256,
            "incorrect original package SHA-256"
        );
        Ok(())
    }

    fn finish(self) -> Result<(PackageSource, StagedBlob)> {
        self.verify()?;
        if !self.synced {
            self.file
                .set_permissions(std::fs::Permissions::from_mode(0o400))?;
            self.file.sync_all()?;
        }
        let reference = self.digest.finish();
        let staged = self.budget.admit_verified_file(
            &self.file,
            self.path,
            reference,
            crate::BlobEncoding::Raw,
        )?;
        Ok((
            PackageSource {
                identity: self.identity,
                size: reference.size,
            },
            staged,
        ))
    }
}

struct ImportedTree {
    manifest: TreeManifest,
    staged: BTreeMap<ContentId, StagedBlob>,
    explicit: BTreeSet<TreePath>,
    count: usize,
    bytes: u64,
    metadata_bytes: u64,
    policy: PackagePolicy,
}

impl ImportedTree {
    const fn new(policy: PackagePolicy) -> Self {
        Self {
            manifest: TreeManifest {
                root: policy.directory,
                entries: BTreeMap::new(),
            },
            staged: BTreeMap::new(),
            explicit: BTreeSet::new(),
            count: 0,
            bytes: 0,
            metadata_bytes: 0,
            policy,
        }
    }

    fn add(&mut self, store: &NativeStore, entry: ArchiveEntry, data: &mut dyn Read) -> Result<()> {
        self.count = self
            .count
            .checked_add(1)
            .context("package entry count overflow")?;
        ensure!(
            self.count <= self.policy.max_entries,
            "package entry limit exceeded"
        );
        let path = normalize_path(&entry.path, matches!(entry.kind, EntryKind::Directory))?;
        let Some(path) = path else {
            return Ok(());
        };
        self.account_metadata(&path, 128)?;
        ensure!(
            self.explicit.insert(path.clone()),
            "duplicate archive member"
        );
        self.add_parents(&path)?;
        let metadata = TreeMetadata {
            mode: entry.mode & 0o7777,
            modified: self.policy.modified,
        };
        let value = match entry.kind {
            EntryKind::Directory => TreeEntry::Directory(metadata),
            EntryKind::File(size) => {
                self.bytes = self
                    .bytes
                    .checked_add(size)
                    .context("expanded package size overflow")?;
                ensure!(
                    self.bytes <= self.policy.max_expanded_bytes,
                    "expanded package size limit exceeded"
                );
                let staged =
                    StageBudget::new(store).stage_compressed(data.take(size), Some(size))?;
                let blob = staged.reference();
                ensure!(blob.size == size, "archive member size mismatch");
                self.staged.entry(blob.id).or_insert(staged);
                TreeEntry::File { blob, metadata }
            }
            EntryKind::Symlink(target) => {
                self.account_link(&target)?;
                TreeEntry::Symlink {
                    target,
                    modified: self.policy.modified,
                }
            }
            EntryKind::Hardlink(target) => {
                self.account_link(&target)?;
                let target = normalize_path(&target, false)?
                    .context("hardlink target cannot be the root")?;
                TreeEntry::Hardlink(target)
            }
        };
        if let Some(previous) = self.manifest.entries.insert(path, value.clone()) {
            // Parent directories may have been synthesized before the actual
            // explicit directory record occurred in the archive.
            ensure!(
                matches!(previous, TreeEntry::Directory(_))
                    && matches!(value, TreeEntry::Directory(_)),
                "archive member conflicts with an ancestor"
            );
        }
        ensure!(
            self.manifest.entries.len() <= self.policy.max_entries,
            "package tree entry limit exceeded"
        );
        Ok(())
    }

    fn account_link(&mut self, target: &[u8]) -> Result<()> {
        ensure!(
            target.len() <= MAX_MEMBER_PATH,
            "archive link path too long"
        );
        self.add_metadata_bytes(u64::try_from(target.len())?)
    }

    fn account_metadata(&mut self, path: &TreePath, overhead: u64) -> Result<()> {
        self.add_metadata_bytes(
            u64::try_from(path.as_bytes().len())?
                .checked_add(overhead)
                .context("package metadata size overflow")?,
        )
    }

    fn add_metadata_bytes(&mut self, count: u64) -> Result<()> {
        self.metadata_bytes = self
            .metadata_bytes
            .checked_add(count)
            .context("package metadata size overflow")?;
        ensure!(
            self.metadata_bytes <= self.policy.max_metadata_bytes,
            "package path metadata budget exceeded"
        );
        Ok(())
    }

    fn add_parents(&mut self, path: &TreePath) -> Result<()> {
        let bytes = path.as_bytes();
        for (index, &byte) in bytes.iter().enumerate() {
            if byte == b'/' {
                let parent = TreePath::new(bytes[..index].to_vec())?;
                if !self.manifest.entries.contains_key(&parent) {
                    ensure!(
                        self.manifest.entries.len() < self.policy.max_entries,
                        "package tree entry limit exceeded"
                    );
                    self.account_metadata(&parent, 128)?;
                }
                let entry = self
                    .manifest
                    .entries
                    .entry(parent)
                    .or_insert(TreeEntry::Directory(self.policy.directory));
                ensure!(
                    matches!(entry, TreeEntry::Directory(_)),
                    "archive member traverses a non-directory"
                );
            }
        }
        Ok(())
    }

    fn resolve_hardlinks(&mut self) -> Result<()> {
        // Tar permits forward links and, in practice, chains. Resolve each
        // to an actual file entry and reject cycles or directory targets.
        let paths = self
            .manifest
            .entries
            .iter()
            .filter_map(|(path, entry)| {
                matches!(entry, TreeEntry::Hardlink(_)).then_some(path.clone())
            })
            .collect::<Vec<_>>();
        for path in paths {
            let mut current = path;
            let mut visited = BTreeSet::new();
            loop {
                ensure!(visited.insert(current.clone()), "cyclic archive hardlink");
                match self
                    .manifest
                    .entries
                    .get(&current)
                    .context("missing archive hardlink target")?
                {
                    TreeEntry::File { .. } | TreeEntry::Symlink { .. } => break,
                    TreeEntry::Hardlink(target) => current = target.clone(),
                    TreeEntry::Directory(_) => {
                        bail!("archive hardlink target is not a regular file or symlink")
                    }
                }
            }
            for link in visited {
                if link != current {
                    self.account_link(current.as_bytes())?;
                    self.manifest
                        .entries
                        .insert(link, TreeEntry::Hardlink(current.clone()));
                }
            }
        }
        Ok(())
    }
    fn finish(mut self) -> Result<(TreeManifest, BTreeMap<ContentId, StagedBlob>)> {
        self.resolve_hardlinks()?;
        self.manifest.validate()?;
        Ok((self.manifest, self.staged))
    }
}

fn normalize_path(mut bytes: &[u8], directory: bool) -> Result<Option<TreePath>> {
    ensure!(
        bytes.len() <= MAX_MEMBER_PATH,
        "archive member path too long"
    );
    while let Some(rest) = bytes.strip_prefix(b"./") {
        bytes = rest;
    }
    if directory {
        while let Some(rest) = bytes.strip_suffix(b"/") {
            // A slash by itself is absolute, not an archive root entry.
            ensure!(!rest.is_empty(), "absolute archive directory");
            bytes = rest;
        }
        if bytes == b"." || bytes.is_empty() {
            return Ok(None);
        }
    }
    Ok(Some(TreePath::new(bytes.to_vec())?))
}

mod decoder;
use decoder::{ArchiveEntry, EntryKind, MAX_MEMBER_PATH};
pub use decoder::{PackageDecoder, decode_package_process};
mod rust_installer;
mod transport;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{PackageCompression, TreeLayer, TreeRecipe};

    fn policy() -> PackagePolicy {
        let modified = TreeTimestamp {
            seconds: 1234,
            nanoseconds: 0,
        };
        PackagePolicy {
            retain_original: false,
            directory: TreeMetadata {
                mode: 0o755,
                modified,
            },
            modified,
            max_entries: 100,
            max_expanded_bytes: 10000,
            max_tar_bytes: 100_000,
            max_metadata_bytes: 100_000,
        }
    }

    fn source(bytes: &[u8], compression: PackageCompression) -> PackageSource {
        PackageSource {
            identity: PackageIdentity {
                sha256: Sha256::digest(bytes).into(),
                compression,
            },
            size: bytes.len() as u64,
        }
    }

    fn example_tar() -> Result<Vec<u8>> {
        let mut builder = tar::Builder::new(Vec::new());
        for name in ["component/bin/compiler", "component/lib/helper"] {
            let mut header = tar::Header::new_gnu();
            header.set_mode(0o755);
            header.set_size(4);
            header.set_cksum();
            builder.append_data(&mut header, name, &b"same"[..])?;
        }
        let mut header = tar::Header::new_gnu();
        header.set_entry_type(tar::EntryType::Link);
        header.set_size(0);
        header.set_mode(0o755);
        header.set_cksum();
        builder.append_link(&mut header, "component/bin/alias", "component/bin/compiler")?;
        Ok(builder.into_inner()?)
    }

    #[test]
    #[ignore = "controlled warm package and space admission benchmark"]
    fn benchmark_package_lookup_contention() -> Result<()> {
        use std::{sync::Barrier, time::Instant};
        let directory = tempfile::tempdir()?;
        let store = NativeStore::open_managed(
            1,
            directory.path(),
            directory.path(),
            crate::SpacePolicy {
                min_available_bytes: 4096,
                target_available_bytes: 8192,
                max_resident_bytes: Some(1 << 30),
                target_resident_bytes: Some(1 << 29),
                max_evictions_per_pass: 16,
                gc_batch: 256,
            },
        )?;
        let mut archive = tar::Builder::new(Vec::new());
        for index in 0..512_u32 {
            let bytes = index.to_le_bytes().repeat(256);
            let mut header = tar::Header::new_gnu();
            header.set_mode(0o644);
            header.set_size(bytes.len() as u64);
            header.set_cksum();
            archive.append_data(
                &mut header,
                format!("component/file-{index:04}"),
                &bytes[..],
            )?;
        }
        let bytes = archive.into_inner()?;
        let source = source(&bytes, PackageCompression::Tar);
        let policy = PackagePolicy {
            max_entries: 1024,
            max_expanded_bytes: 1 << 20,
            max_tar_bytes: 2 << 20,
            max_metadata_bytes: 1 << 20,
            ..policy()
        };
        drop(store.import_package(
            source.identity,
            ArchiveLength::Exact(source.size),
            policy,
            &bytes[..],
            PackageDecoder::InProcess,
        )?);
        store.checkpoint_usage()?;
        ensure!(
            store
                .maintain_space()?
                .context("missing managed space report")?
                .minimum_satisfied,
            "space pressure in fixture"
        );
        for width in [1, 8] {
            let barrier = Barrier::new(width);
            let elapsed = std::thread::scope(|scope| -> Result<_> {
                let jobs = (0..width)
                    .map(|_| {
                        scope.spawn(|| -> Result<_> {
                            barrier.wait();
                            let started = Instant::now();
                            for _ in 0..16 {
                                let lease = store
                                    .lookup_package(source.identity, policy)?
                                    .context("missing warm package")?;
                                ensure!(lease.source() == source, "package identity changed");
                                // A concurrent maintenance owner may legitimately
                                // cause this nonblocking call to return no report.
                                if let Some(report) = store.maintain_space()? {
                                    ensure!(report.minimum_satisfied, "space pressure in fixture");
                                }
                                std::hint::black_box(lease);
                            }
                            Ok(started.elapsed())
                        })
                    })
                    .collect::<Vec<_>>();
                jobs.into_iter()
                    .map(|job| {
                        job.join()
                            .map_err(|_| anyhow!("package benchmark panicked"))?
                    })
                    .collect::<Result<Vec<_>>>()
            })?;
            ensure!(
                store
                    .maintain_space()?
                    .context("missing post-contention space report")?
                    .minimum_satisfied,
                "space pressure after benchmark"
            );
            let elapsed = elapsed.iter().max().context("missing benchmark sample")?;
            println!(
                "PACKAGE_ADMISSION threads={width} iterations=16 files=512 wall_ms={:.3}",
                elapsed.as_secs_f64() * 1000.0
            );
        }
        Ok(())
    }

    #[tokio::test]
    async fn package_waiters_reuse_completed_import_and_release_cancelled_claims() -> Result<()> {
        use std::{
            future::pending,
            time::{Duration, Instant},
        };
        let bytes = example_tar()?;
        let source = source(&bytes, PackageCompression::Tar);
        let directory = tempfile::tempdir()?;
        let store = NativeStore::open(directory.path())?;
        let limits = PackageImportLimits {
            retain_original: false,
            max_concurrent_imports: 1,
            max_archive_bytes: 100_000,
            max_entries: 100,
            max_expanded_bytes: 10_000,
            max_tar_bytes: 100_000,
            max_metadata_bytes: 100_000,
            decoder_memory_bytes: 1 << 20,
            decoder_timeout_secs: 5,
        };
        let held = store.package_slot(source.identity, 1)?;
        let deadline = Instant::now() + Duration::from_secs(5);
        let waiting = store.await_package(
            source.identity,
            ArchiveLength::Exact(source.size),
            limits,
            deadline,
            pending(),
        );
        tokio::pin!(waiting);
        assert!(
            tokio::time::timeout(Duration::from_millis(30), &mut waiting)
                .await
                .is_err()
        );
        let verified = store.import_package(
            source.identity,
            ArchiveLength::Exact(source.size),
            limits.policy()?,
            &bytes[..],
            PackageDecoder::InProcess,
        )?;
        drop(held);
        let PackagePreparation::Cached(reused) = waiting.await? else {
            bail!("waiter did not reuse the completed import");
        };
        assert_eq!(verified.receipt(), reused.receipt());
        let other = PackageIdentity {
            sha256: [77; 32],
            ..source.identity
        };
        let held = store.package_slot(other, 1)?;
        let cancelled = async {
            tokio::time::sleep(Duration::from_millis(30)).await;
            bail!("test cancellation")
        };
        let error = store
            .await_package(
                other,
                ArchiveLength::Exact(source.size),
                limits,
                deadline,
                cancelled,
            )
            .await
            .err()
            .context("cancelled import was admitted")?;
        assert!(error.to_string().contains("test cancellation"));
        drop(held);
        let PackagePreparation::Import(acquired) = store
            .await_package(
                other,
                ArchiveLength::Exact(source.size),
                limits,
                deadline,
                pending(),
            )
            .await?
        else {
            bail!("cold package not admitted after cancellation");
        };
        drop(acquired);
        assert!(store.package_slot(other, 1).is_ok());
        Ok(())
    }

    #[cfg(feature = "async-io")]
    #[tokio::test]
    async fn archive_batches_produce_the_same_verified_tree_and_original() -> Result<()> {
        let bytes = example_tar()?;
        let source = source(&bytes, PackageCompression::Tar);
        let directory = tempfile::tempdir()?;
        let store = NativeStore::open(directory.path())?;
        let policy = PackagePolicy {
            retain_original: true,
            ..policy()
        };
        let mut archive =
            ArchiveStager::new(&store, source.identity, ArchiveLength::Exact(source.size))?;
        for chunk in bytes.chunks(137) {
            let buffer = chunk.to_vec();
            let offset = archive.record(&buffer)?;
            archive = crate::disk::run(move || async move {
                crate::disk::write_all(Arc::clone(&archive.file), offset, buffer).await?;
                Ok(archive)
            })
            .await?;
        }
        let (actual, staged) = archive.finish()?;
        assert_eq!(actual, source);
        assert_eq!(
            staged.reference(),
            BlobRef {
                id: ContentId::of(&bytes),
                size: source.size
            }
        );
        let package = store.decode_verified_package(
            source,
            staged,
            policy,
            PackageDecoder::InProcess,
            PackageProvenance::default(),
        )?;
        let other_directory = tempfile::tempdir()?;
        let other = NativeStore::open(other_directory.path())?;
        let expected = other.import_package(
            source.identity,
            ArchiveLength::AtMost(source.size),
            policy,
            &bytes[..],
            PackageDecoder::InProcess,
        )?;
        assert_eq!(package.receipt(), expected.receipt());
        assert_eq!(store.stats()?.logical_bytes, other.stats()?.logical_bytes);
        Ok(())
    }

    #[test]
    fn retained_registry_metadata_tracks_exact_package_and_live_tree() -> Result<()> {
        let mut archive = tar::Builder::new(Vec::new());
        let contents = b"[package]\nname = \"sample\"\nversion = \"1.0.0\"\n";
        let mut header = tar::Header::new_gnu();
        header.set_mode(0o644);
        header.set_size(contents.len() as u64);
        header.set_cksum();
        archive.append_data(&mut header, "sample-1.0.0/Cargo.toml", &contents[..])?;
        let bytes = archive.into_inner()?;
        let directory = tempfile::tempdir()?;
        let store = NativeStore::open(directory.path())?;
        let source = source(&bytes, PackageCompression::Tar);
        let first = store.import_package(
            source.identity,
            ArchiveLength::Exact(source.size),
            policy(),
            &bytes[..],
            PackageDecoder::InProcess,
        )?;
        let retained = first.retained_package();
        retained.verify_registry(source.identity, "sample-1.0.0")?;
        let second = store
            .lookup_package(source.identity, policy())?
            .context("missing package")?;
        assert_eq!(second.retained_package(), retained);
        assert_eq!(store.stats()?.blobs, 1);
        drop(first);
        assert_eq!(
            store.evict_tree(retained.receipt.tree)?,
            super::super::Eviction::Pinned
        );
        drop(second);
        assert_ne!(
            store.evict_tree(retained.receipt.tree)?,
            super::super::Eviction::Pinned
        );
        assert!(store.lookup_package(source.identity, policy())?.is_none());
        Ok(())
    }

    #[test]
    fn archive_hardlinks_to_symlinks_preserve_inode_topology() -> Result<()> {
        let mut archive = tar::Builder::new(Vec::new());
        for (kind, path, target) in [
            (tar::EntryType::Symlink, "component/link", "missing"),
            (tar::EntryType::Link, "component/alias", "component/link"),
            (tar::EntryType::Link, "component/second", "component/alias"),
        ] {
            let mut header = tar::Header::new_gnu();
            header.set_entry_type(kind);
            header.set_mode(0o777);
            header.set_size(0);
            archive.append_link(&mut header, path, target)?;
        }
        let bytes = archive.into_inner()?;
        let directory = tempfile::tempdir()?;
        let store = NativeStore::open(directory.path())?;
        let src = source(&bytes, PackageCompression::Tar);
        let package = store.import_package(
            src.identity,
            ArchiveLength::Exact(src.size),
            policy(),
            &bytes[..],
            PackageDecoder::InProcess,
        )?;
        let manifest = package.tree().manifest();
        let target = TreePath::new(b"component/link".to_vec())?;
        assert!(
            matches!(manifest.entries.get(&target), Some(TreeEntry::Symlink { target, .. }) if target == b"missing")
        );
        for alias in [
            b"component/alias".as_slice(),
            b"component/second".as_slice(),
        ] {
            assert_eq!(
                manifest.entries.get(&TreePath::new(alias.to_vec())?),
                Some(&TreeEntry::Hardlink(target.clone()))
            );
        }
        assert_eq!(store.stats()?.blobs, 0);
        Ok(())
    }

    #[test]
    fn original_package_import_and_recipe_share_files_without_repacking() -> Result<()> {
        use std::io::Write;
        let tar = example_tar()?;
        let mut gzip = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
        gzip.write_all(&tar)?;
        let gzip = gzip.finish()?;
        let directory = tempfile::tempdir()?;
        let store = NativeStore::open(directory.path())?;
        let src = source(&gzip, PackageCompression::Gzip);
        let package = store.import_package(
            src.identity,
            ArchiveLength::Exact(src.size),
            policy(),
            &gzip[..],
            PackageDecoder::InProcess,
        )?;
        let id = package.tree().id();
        assert_eq!(store.evict_tree(id)?, super::super::Eviction::Pinned);
        assert_eq!(store.stats()?.blobs, 1);
        assert_eq!(store.stats()?.logical_bytes, 4);
        let existing = store
            .lookup_package(source(&gzip, PackageCompression::Gzip).identity, policy())?
            .context("missing original package mapping")?;
        assert_eq!(existing.tree().id(), id);
        assert_eq!(existing.source(), package.source());
        drop(existing);
        let recipe = TreeRecipe {
            hardlinks: std::collections::BTreeSet::new(),
            directories: policy().directory,
            layers: vec![TreeLayer {
                kind: crate::TreeLayerKind::Immutable,
                tree: id,
                source: Some(TreePath::new(b"component".to_vec())?),
                destination: Some(TreePath::new(b"toolchain".to_vec())?),
            }],
        };
        let composed = store.publish_recipe(&recipe)?;
        assert_ne!(id, composed);
        assert_eq!(store.stats()?.blobs, 1);
        assert_eq!(store.stats()?.trees, 2);
        drop(package);
        store.evict_tree(id)?;
        assert!(
            store
                .lookup_package(source(&gzip, PackageCompression::Gzip).identity, policy())?
                .is_none()
        );
        assert_eq!(store.stats()?.pending_gc_blobs, 0);
        assert!(store.lookup_tree(composed)?.is_some());
        Ok(())
    }

    #[test]
    fn decoded_tar_limit_includes_padding_and_accepts_exact_boundary() -> Result<()> {
        use std::io::Write;

        let mut bytes = example_tar()?;
        bytes.resize(bytes.len() + 16_384, 0);
        let mut gzip = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
        gzip.write_all(&bytes)?;
        let gzip = gzip.finish()?;
        let directory = tempfile::tempdir()?;
        let store = NativeStore::open(directory.path())?;
        let src = source(&gzip, PackageCompression::Gzip);
        let mut limits = PackagePolicy {
            max_tar_bytes: u64::try_from(bytes.len())? - 1,
            ..policy()
        };
        assert!(
            store
                .import_package(
                    src.identity,
                    ArchiveLength::Exact(src.size),
                    limits,
                    &gzip[..],
                    PackageDecoder::InProcess
                )
                .is_err()
        );
        assert_eq!(store.stats()?.trees, 0);
        assert_eq!(store.stats()?.blobs, 0);
        limits.max_tar_bytes += 1;
        let package = store.import_package(
            src.identity,
            ArchiveLength::Exact(src.size),
            limits,
            &gzip[..],
            PackageDecoder::InProcess,
        )?;
        assert_eq!(package.source(), src);
        assert_eq!(store.stats()?.blobs, 1);
        Ok(())
    }

    #[test]
    fn zstd_concatenated_frames_are_bounded_and_verified_before_publication() -> Result<()> {
        let tar = example_tar()?;
        let (prefix, suffix) = tar.split_at(tar.len() / 2);
        let mut compressed = zstd::stream::encode_all(prefix, 1)?;
        let second = zstd::stream::encode_all(suffix, 1)?;
        compressed.extend_from_slice(&second);
        let directory = tempfile::tempdir()?;
        let store = NativeStore::open(directory.path())?;
        let src = source(&compressed, PackageCompression::Zstd);
        let mut limits = PackagePolicy {
            max_tar_bytes: u64::try_from(tar.len())? - 1,
            ..policy()
        };
        assert!(
            store
                .import_package(
                    src.identity,
                    ArchiveLength::Exact(src.size),
                    limits,
                    &compressed[..],
                    PackageDecoder::InProcess
                )
                .is_err()
        );
        limits.max_tar_bytes += 1;
        let mut truncated = compressed.clone();
        truncated.pop();
        for invalid in [
            truncated,
            [compressed.clone(), b"unexpected suffix".to_vec()].concat(),
        ] {
            let wrong = source(&invalid, PackageCompression::Zstd);
            assert!(
                store
                    .import_package(
                        wrong.identity,
                        ArchiveLength::Exact(wrong.size),
                        limits,
                        &invalid[..],
                        PackageDecoder::InProcess
                    )
                    .is_err()
            );
            assert!(store.lookup_package(wrong.identity, limits)?.is_none());
        }
        assert_eq!(store.stats()?.blobs, 0);
        let package = store.import_package(
            src.identity,
            ArchiveLength::Exact(src.size),
            limits,
            &compressed[..],
            PackageDecoder::InProcess,
        )?;
        let raw = source(&tar, PackageCompression::Tar);
        let raw_package = store.import_package(
            raw.identity,
            ArchiveLength::Exact(raw.size),
            limits,
            &tar[..],
            PackageDecoder::InProcess,
        )?;
        assert_eq!(package.tree().id(), raw_package.tree().id());
        assert_eq!(store.stats()?.blobs, 1);
        assert_eq!(store.stats()?.trees, 1);
        Ok(())
    }

    #[test]
    fn checksum_only_ingestion_enforces_compressed_size_and_records_actual_length() -> Result<()> {
        let bytes = example_tar()?;
        let source = source(&bytes, PackageCompression::Tar);
        let directory = tempfile::tempdir()?;
        let store = NativeStore::open(directory.path())?;
        assert!(
            store
                .import_package(
                    source.identity,
                    ArchiveLength::AtMost(source.size - 1),
                    policy(),
                    &bytes[..],
                    PackageDecoder::InProcess
                )
                .is_err()
        );
        assert!(
            store
                .import_package(
                    source.identity,
                    ArchiveLength::Exact(source.size + 1),
                    policy(),
                    &bytes[..],
                    PackageDecoder::InProcess
                )
                .is_err()
        );
        assert_eq!(store.stats()?.trees, 0);
        let package = store.import_package(
            source.identity,
            ArchiveLength::AtMost(source.size),
            policy(),
            &bytes[..],
            PackageDecoder::InProcess,
        )?;
        assert_eq!(package.source(), source);
        assert_eq!(
            store
                .lookup_package(source.identity, policy())?
                .context("missing verified source")?
                .source(),
            source
        );
        Ok(())
    }

    #[test]
    fn checksum_mismatch_and_expansion_limit_do_not_publish() -> Result<()> {
        let bytes = example_tar()?;
        let directory = tempfile::tempdir()?;
        let store = NativeStore::open(directory.path())?;
        let mut wrong = source(&bytes, PackageCompression::Tar);
        wrong.identity.sha256[0] ^= 1;
        assert!(
            store
                .import_package(
                    wrong.identity,
                    ArchiveLength::Exact(wrong.size),
                    policy(),
                    &bytes[..],
                    PackageDecoder::InProcess
                )
                .is_err()
        );
        let limited = PackagePolicy {
            max_expanded_bytes: 2,
            ..policy()
        };
        assert!(
            store
                .import_package(
                    source(&bytes, PackageCompression::Tar).identity,
                    ArchiveLength::Exact(u64::try_from(bytes.len())?),
                    limited,
                    &bytes[..],
                    PackageDecoder::InProcess
                )
                .is_err()
        );
        assert_eq!(store.stats()?.blobs, 0);
        assert_eq!(store.stats()?.trees, 0);
        Ok(())
    }
}

#[cfg(test)]
mod runtime_environment_tests {
    use super::*;
    use crate::{COMPILER_METADATA_PATH, CompilerDriver, read_compiler_descriptors};

    #[test]
    fn imports_runtime_directly_and_binds_release_metadata() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let store = NativeStore::open(temp.path())?;
        let mut archive = tar::Builder::new(Vec::new());
        let mut header = tar::Header::new_gnu();
        header.set_mode(0o4755);
        header.set_size(4);
        header.set_cksum();
        archive.append_data(&mut header, "usr/bin/gcc", &b"tool"[..])?;
        let archive = archive.into_inner()?;
        let compiler = TreePath::new(b"usr/bin/gcc".to_vec())?;
        let roles = BTreeMap::from([(
            compiler.clone(),
            CompilerDriver::Gcc {
                version: "16.2.1".into(),
                cxx: false,
            },
        )]);
        assert!(
            store
                .import_runtime_environment(archive.as_slice(), &roles, || {
                    anyhow::bail!("failed image export")
                })
                .is_err()
        );
        let tree = store.import_runtime_environment(archive.as_slice(), &roles, || Ok(()))?;
        let TreeEntry::File { blob, metadata } = &tree.manifest().entries[&compiler] else {
            anyhow::bail!("missing imported compiler")
        };
        assert_eq!(*metadata, TreeMetadata::compiler_file(0o755));
        assert_eq!(blob.id, ContentId::of(b"tool"));
        let TreeEntry::File { blob, .. } =
            &tree.manifest().entries[COMPILER_METADATA_PATH.as_bytes()]
        else {
            anyhow::bail!("missing environment descriptor")
        };
        assert_eq!(
            read_compiler_descriptors(tree.open_decoded(blob.id)?)?,
            roles
        );
        Ok(())
    }
}
