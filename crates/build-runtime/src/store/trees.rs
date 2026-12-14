use std::{
    collections::BTreeMap,
    fs::File,
    sync::{Arc, MutexGuard},
};

use anyhow::{Context, Result, ensure};

use redb::{ReadTransaction, ReadableDatabase, ReadableTable, TableHandle, WriteTransaction};

use super::packages::PackagePublication;
use super::{
    Eviction, Inner, LeasedContent, NativeStore, Pins, Publication, SINGLETON_TREES, StagedBlob,
    TREES, UploadReservation, encoding,
    space::{Root, UsageRoot},
};
use crate::{BlobRef, ContentId, TreeId, TreeManifest, TreeRecipe, VerifiedOwnerManifest};

#[derive(Clone, Copy)]
enum TreeEviction {
    Any,
    #[cfg(target_os = "linux")]
    SupersededIncremental,
}

// A root pin and verified declaration, not a proof of blob availability.
// Only full availability validation can turn this into a public content lease.
pub(super) struct PinnedTreeRecord {
    pub(super) _pin: TreePin,
    pub(super) manifest: TreeManifest,
    pub(super) blobs: BTreeMap<ContentId, u64>,
}

mod acquisition;
pub use acquisition::BlobAcquisition;
pub(super) use acquisition::TreeSlots;

enum PublicationManifest<'a> {
    Borrowed(&'a TreeManifest),
    Shared(Arc<TreeManifest>),
}

impl PublicationManifest<'_> {
    fn as_ref(&self) -> &TreeManifest {
        match self {
            Self::Borrowed(manifest) => manifest,
            Self::Shared(manifest) => manifest,
        }
    }

    fn into_shared(self) -> Arc<TreeManifest> {
        match self {
            Self::Borrowed(manifest) => Arc::new(manifest.clone()),
            Self::Shared(manifest) => manifest,
        }
    }
}

pub(super) struct PreparedTree<'a> {
    id: TreeId,
    manifest: PublicationManifest<'a>,
    blobs: Arc<BTreeMap<ContentId, u64>>,
    staged: BTreeMap<ContentId, StagedBlob>,
    existing: bool,
}

impl<'a> PreparedTree<'a> {
    pub(super) fn new(
        store: &NativeStore,
        manifest: &'a TreeManifest,
        staged: Vec<StagedBlob>,
    ) -> Result<Self> {
        let (id, blobs) = manifest.identity_and_blobs()?;
        #[cfg(test)]
        store
            .inner
            .reservation_observation
            .tree_verification(manifest.entries.len(), blobs.len());
        let staged = store.prepare_staging(&blobs, staged)?;
        Ok(Self {
            id,
            manifest: PublicationManifest::Borrowed(manifest),
            blobs: Arc::new(blobs),
            staged,
            existing: false,
        })
    }

    pub(super) fn from_verified(
        store: &NativeStore,
        tree: &VerifiedOwnerManifest<TreeManifest>,
        staged: Vec<StagedBlob>,
    ) -> Result<Self> {
        let staged = store.prepare_staging(tree.blobs(), staged)?;
        Ok(Self {
            id: tree.id(),
            manifest: PublicationManifest::Shared(tree.shared_manifest()),
            blobs: tree.shared_blobs(),
            staged,
            existing: false,
        })
    }

    // Reject malformed/incomplete requests before mutating the shared
    // transaction. A valid request must independently supply missing bytes;
    // another queued request is not its implicit source of content.
    pub(super) fn preflight(
        &mut self,
        store: &NativeStore,
        read: &ReadTransaction,
        publication: &mut Publication,
    ) -> Result<bool> {
        let trees = read.open_table(TREES)?;
        let exists = tree_exists(
            store,
            &trees,
            &read.open_table(SINGLETON_TREES)?,
            self.id,
            self.manifest.as_ref(),
        )?;
        self.existing = exists;
        let complete =
            store.preflight_blobs(read, &self.blobs, &self.staged, exists, publication)?;
        Ok(exists && complete)
    }

    pub(super) fn attach(
        &mut self,
        store: &NativeStore,
        write: &WriteTransaction,
        publication: &mut Publication,
    ) -> Result<()> {
        store.attach_tree(
            write,
            (self.id, self.manifest.as_ref()),
            &self.blobs,
            std::mem::take(&mut self.staged),
            self.existing,
            publication,
        )
    }

    pub(super) fn lease(self, store: &NativeStore) -> Result<TreeLease> {
        store.lease_prepared_tree(self.id, self.manifest.into_shared(), self.blobs)
    }
}

// A single record is authoritative in exactly one of the two tables.
// No full synthetic filesystem declaration is stored for a singleton.
pub(super) enum TreeRecord<'a> {
    Manifest(redb::AccessGuard<'a, &'static [u8]>),
    Retained(BlobRef),
}

impl TreeRecord<'_> {
    fn manifest(&self) -> Result<TreeManifest> {
        match self {
            Self::Manifest(bytes) => Ok(encoding().decode(bytes.value())?),
            Self::Retained(blob) => NativeStore::blob_retention_manifest(*blob),
        }
    }

    fn matches(&self, manifest: &TreeManifest) -> Result<bool> {
        match self {
            Self::Retained(blob) => Ok(singleton_blob(manifest) == Some(*blob)),
            Self::Manifest(bytes) => {
                Ok(encoding().decode::<TreeManifest>(bytes.value())? == *manifest)
            }
        }
    }
}

fn singleton_blob(manifest: &TreeManifest) -> Option<BlobRef> {
    let modified = crate::TreeTimestamp {
        seconds: 0,
        nanoseconds: 0,
    };
    if manifest.entries.len() != 1
        || manifest.root
            != (crate::TreeMetadata {
                mode: 0o755,
                modified,
            })
    {
        return None;
    }
    match manifest.entries.get(b"blob".as_slice())? {
        crate::TreeEntry::File { blob, metadata }
            if *metadata
                == (crate::TreeMetadata {
                    mode: 0o444,
                    modified,
                }) =>
        {
            Some(*blob)
        }
        _ => None,
    }
}

pub(super) fn tree_record<'a>(
    trees: &'a impl ReadableTable<&'static [u8; 32], &'static [u8]>,
    singletons: &impl ReadableTable<&'static [u8; 32], (&'static [u8; 32], u64)>,
    id: TreeId,
) -> Result<Option<TreeRecord<'a>>> {
    if let Some(record) = trees.get(&id.0)? {
        return Ok(Some(TreeRecord::Manifest(record)));
    }
    Ok(singletons.get(&id.0)?.map(|record| {
        let (digest, size) = record.value();
        TreeRecord::Retained(BlobRef {
            id: ContentId(*digest),
            size,
        })
    }))
}

pub(super) fn initialize_records(write: &WriteTransaction) -> Result<()> {
    // Migrate only old canonical singleton declarations once. Ordinary
    // manifests keep their encoding and their existing index rows.
    let initialized = write
        .list_tables()?
        .any(|table| table.name() == SINGLETON_TREES.name());
    let mut trees = write.open_table(TREES)?;
    let mut singletons = write.open_table(SINGLETON_TREES)?;
    if initialized {
        return Ok(());
    }
    let largest = NativeStore::blob_retention_manifest(BlobRef {
        id: ContentId([0; 32]),
        size: u64::MAX,
    })?;
    let max_size = usize::try_from(encoding().encoded_size(&largest)?)?;
    let mut converted = Vec::new();
    for row in trees.iter()? {
        let (id, value) = row?;
        if value.value().len() <= max_size {
            let manifest: TreeManifest = encoding().decode(value.value())?;
            if let Some(blob) = singleton_blob(&manifest) {
                ensure!(
                    manifest.id()?.0 == *id.value(),
                    "invalid singleton tree identity"
                );
                converted.push((*id.value(), blob));
            }
        }
    }
    for (tree, blob) in converted {
        singletons.insert(&tree, (&blob.id.0, blob.size))?;
        trees.remove(&tree)?;
    }
    Ok(())
}

fn tree_exists(
    store: &NativeStore,
    trees: &impl ReadableTable<&'static [u8; 32], &'static [u8]>,
    singletons: &impl ReadableTable<&'static [u8; 32], (&'static [u8; 32], u64)>,
    id: TreeId,
    manifest: &TreeManifest,
) -> Result<bool> {
    let Some(stored) = tree_record(trees, singletons, id)? else {
        return Ok(false);
    };
    let matches = match &stored {
        TreeRecord::Manifest(_) => store.decode_tree_declaration(&stored)? == *manifest,
        TreeRecord::Retained(_) => stored.matches(manifest)?,
    };
    ensure!(matches, "conflicting native tree");
    Ok(true)
}

impl NativeStore {
    #[cfg_attr(
        not(test),
        expect(
            clippy::unused_self,
            reason = "Store-local verification work accounting is test-only"
        )
    )]
    pub(crate) fn verify_tree_declaration(
        &self,
        manifest: TreeManifest,
    ) -> Result<Arc<VerifiedOwnerManifest<TreeManifest>>> {
        let tree = VerifiedOwnerManifest::new(manifest)?;
        #[cfg(test)]
        self.inner
            .reservation_observation
            .tree_verification(tree.manifest().entries.len(), tree.blobs().len());
        Ok(tree)
    }

    #[cfg_attr(
        not(test),
        expect(
            clippy::unused_self,
            reason = "Store-local verification work accounting is test-only"
        )
    )]
    fn decode_tree_declaration(&self, record: &TreeRecord<'_>) -> Result<TreeManifest> {
        let manifest = record.manifest()?;
        #[cfg(test)]
        self.inner
            .reservation_observation
            .tree_decode(manifest.entries.len());
        Ok(manifest)
    }

    /// Open indexed content without requiring a complete tree. The open descriptor
    /// remains valid across eviction. The caller must authorize the blob separately.
    ///
    /// # Errors
    /// Returns an error for inconsistent indexed lengths or storage failures.
    pub fn open_available_blob(&self, blob: BlobRef) -> Result<Option<crate::BlobReader>> {
        Ok(
            Inner::decode_opened(self.open_available_inode(blob)?, blob.size)?
                .map(|(reader, _)| reader),
        )
    }

    /// Open the indexed physical representation for exact CAS transport.
    /// # Errors
    /// Returns an error for inconsistent storage metadata or I/O.
    pub fn open_available_physical(
        &self,
        blob: BlobRef,
    ) -> Result<Option<(File, crate::BlobEncoding)>> {
        Ok(self
            .open_available_inode(blob)?
            .map(|(file, layout)| (file, layout.encoding)))
    }

    /// Open an authorized CAS delivery source and observe its actual
    /// content identity independently of root ownership. Call only after
    /// authorization; speculative checks use `open_available_physical`.
    /// This records successful source opens, not completed transfers.
    /// # Errors
    /// Inconsistent storage metadata or I/O while opening the content.
    pub fn open_delivery_physical(
        &self,
        blob: BlobRef,
    ) -> Result<Option<(File, crate::BlobEncoding)>> {
        // A short-lived indexed pin prevents collection/re-admission from
        // moving the successful source observation to a different residency.
        // Pending-only content uses the ordinary reservation barrier.
        let reservation = self.pin_indexed_blobs(&BTreeMap::from([(blob.id, blob.size)]))?;
        if !reservation.missing().is_empty() {
            return Ok(None);
        }
        let source = self.open_available_physical(blob)?;
        if source.is_some() {
            self.record_delivery_open(blob.id);
        }
        drop(reservation);
        Ok(source)
    }

    fn open_available_inode(&self, blob: BlobRef) -> Result<Option<(File, super::BlobLayout)>> {
        let read = self.inner.db.begin_read()?;
        let live = read.open_table(super::BLOBS)?;
        let pending = read.open_table(super::PENDING_DELETIONS)?;
        let layouts = read.open_table(super::BLOB_LAYOUTS)?;
        super::BlobIndex {
            live: &live,
            pending: &pending,
            layouts: &layouts,
        }
        .open_available(&self.inner, blob)
    }

    /// A canonical single-blob retention root. Uses the ordinary CAS and eviction
    /// policy so incomplete tree acquisitions can share verified bytes without
    /// making a second copy or leaving unaccounted files.
    ///
    /// # Errors
    /// Returns an error for invalid tree metadata.
    pub fn blob_retention_manifest(blob: BlobRef) -> Result<TreeManifest> {
        Self::retention_manifest(std::iter::once(blob))
    }

    /// Canonical retention root for a complete arbitrary content closure.
    ///
    /// Shares physical blobs, admission, eviction and single-flight acquisition
    /// with ordinary input trees. No action fingerprint or fabricated result
    /// receipt is introduced by copying immutable bytes.
    /// # Errors
    /// Returns an error for an empty closure or invalid tree metadata.
    pub fn replica_retention_manifest(blobs: &BTreeMap<ContentId, u64>) -> Result<TreeManifest> {
        Self::retention_manifest(blobs.iter().map(|(&id, &size)| BlobRef { id, size }))
    }

    fn retention_manifest(blobs: impl ExactSizeIterator<Item = BlobRef>) -> Result<TreeManifest> {
        let count = blobs.len();
        ensure!(count > 0, "empty replica closure");
        let singleton = count == 1;
        let modified = crate::TreeTimestamp {
            seconds: 0,
            nanoseconds: 0,
        };
        let metadata = crate::TreeMetadata {
            mode: 0o444,
            modified,
        };
        let entries = blobs
            .map(|blob| {
                let name = if singleton {
                    b"blob".to_vec()
                } else {
                    format!("blob-{}", blake3::Hash::from_bytes(blob.id.0).to_hex()).into_bytes()
                };
                Ok((
                    crate::TreePath::new(name)?,
                    crate::TreeEntry::File { blob, metadata },
                ))
            })
            .collect::<Result<_>>()?;
        Ok(TreeManifest {
            root: crate::TreeMetadata {
                mode: 0o755,
                modified,
            },
            entries,
        })
    }

    /// Record reuse of a retained exact closure, without adding another pin
    /// or fabricating an action-cache access. Called only on replica receivers.
    pub(crate) fn touch_replica_retention(&self, blobs: &BTreeMap<ContentId, u64>) -> Result<()> {
        if blobs.is_empty() {
            return Ok(());
        }
        let root = Self::replica_retention_manifest(blobs)?.id()?;
        self.record_indexed_usage(UsageRoot::Tree(root))
    }

    /// Reserve any already available files before negotiating a tree upload.
    ///
    /// # Errors
    /// Returns an error for an invalid manifest or storage failure.
    pub fn reserve_tree_upload(&self, manifest: &TreeManifest) -> Result<UploadReservation> {
        self.reserve_blobs(&manifest.blobs()?)
    }

    /// Retain one immutable tree root using the shared file-content index.
    /// Publishing the same tree repeatedly is idempotent.
    ///
    /// # Errors
    /// Returns an error for an invalid manifest, missing content or storage failure.
    pub fn publish_tree(&self, manifest: &TreeManifest, staged: Vec<StagedBlob>) -> Result<TreeId> {
        let prepared = PreparedTree::new(self, manifest, staged)?;
        let _mutation = self.inner.lock_mutations()?;
        Ok(self.publish_tree_locked(prepared, None)?.id)
    }

    /// Publish a tree and acquire its delivery lease atomically with respect
    /// to eviction.
    ///
    /// # Errors
    /// Returns an error for invalid manifests, missing blobs or storage failure.
    pub fn publish_tree_pinned(
        &self,
        manifest: &TreeManifest,
        staged: Vec<StagedBlob>,
    ) -> Result<TreeLease> {
        self.publish_tree_indexed_pinned(manifest, staged, None)
    }

    pub(super) fn publish_tree_indexed_pinned(
        &self,
        manifest: &TreeManifest,
        staged: Vec<StagedBlob>,
        package: Option<PackagePublication>,
    ) -> Result<TreeLease> {
        let prepared = PreparedTree::new(self, manifest, staged)?;
        let _mutation = self.inner.lock_mutations()?;
        self.publish_tree_locked(prepared, package)?.lease(self)
    }

    fn publish_tree_locked<'a>(
        &self,
        mut prepared: PreparedTree<'a>,
        package: Option<PackagePublication>,
    ) -> Result<PreparedTree<'a>> {
        let id = prepared.id;
        let mut publication = Publication::default();
        let complete = prepared.preflight(self, &self.inner.db.begin_read()?, &mut publication)?;
        if package.is_none() && complete {
            self.inner.lock_pins()?.touch(UsageRoot::Tree(id));
            return Ok(prepared);
        }
        let write = self.inner.db.begin_write()?;
        prepared.attach(self, &write, &mut publication)?;
        if let Some(package) = package {
            self.attach_package(
                &write,
                package,
                id,
                prepared.manifest.as_ref(),
                &prepared.blobs,
                &mut publication,
            )?;
        }
        publication.commit(&self.inner, write)?;
        self.inner.lock_pins()?.touch(UsageRoot::Tree(id));
        Ok(prepared)
    }

    pub(super) fn attach_tree(
        &self,
        write: &redb::WriteTransaction,
        declaration: (TreeId, &TreeManifest),
        blobs: &BTreeMap<ContentId, u64>,
        staged: BTreeMap<ContentId, StagedBlob>,
        verified_existing: bool,
        publication: &mut Publication,
    ) -> Result<()> {
        let (id, manifest) = declaration;
        let mut trees = write.open_table(TREES)?;
        let mut singletons = write.open_table(SINGLETON_TREES)?;
        let exists = if verified_existing {
            ensure!(
                trees.get(&id.0)?.is_some() || singletons.get(&id.0)?.is_some(),
                "preflight tree disappeared"
            );
            true
        } else {
            tree_exists(self, &trees, &singletons, id, manifest)?
        };
        self.attach_blobs(write, &id.0, blobs, staged, exists, publication)?;
        if !exists {
            if let Some(blob) = singleton_blob(manifest) {
                singletons.insert(&id.0, (&blob.id.0, blob.size))?;
            } else {
                trees.insert(&id.0, encoding().encode(manifest)?.as_slice())?;
            }
        }
        Ok(())
    }

    /// Publish a composed recipe, while pinning all of its input package
    /// trees. The output references the same existing file content.
    ///
    /// # Errors
    /// Returns an error if any package is missing or the recipe conflicts.
    pub fn publish_recipe(&self, recipe: &TreeRecipe) -> Result<TreeId> {
        let lease = self.lease_recipe(recipe)?;
        self.publish_tree(lease.manifest(), Vec::new())
    }

    /// Compose and lease a recipe in memory, without publishing a new CAS
    /// root or copying any content. The source package pins keep every
    /// referenced file live until the composed lease is released.
    ///
    /// # Errors
    /// Returns an error for missing trees, conflicting entries or invalid metadata.
    pub fn lease_recipe(&self, recipe: &TreeRecipe) -> Result<TreeLease> {
        recipe.validate()?;
        let mut leases = BTreeMap::new();
        for layer in &recipe.layers {
            if let std::collections::btree_map::Entry::Vacant(entry) = leases.entry(layer.tree) {
                let lease = self
                    .lookup_tree(layer.tree)?
                    .context("recipe package missing")?;
                entry.insert(Arc::new(lease));
            }
        }
        self.compose_leased_recipe(recipe, &leases)
    }

    pub(crate) fn compose_leased_recipe(
        &self,
        recipe: &TreeRecipe,
        inputs: &BTreeMap<TreeId, Arc<TreeLease>>,
    ) -> Result<TreeLease> {
        let mut leases = BTreeMap::new();
        for layer in &recipe.layers {
            let lease = inputs.get(&layer.tree).context("recipe package missing")?;
            ensure!(
                lease.id() == layer.tree && lease.belongs_to(self),
                "recipe input lease belongs to another tree or store"
            );
            leases
                .entry(layer.tree)
                .or_insert_with(|| Arc::clone(lease));
        }
        let packages = leases
            .iter()
            .map(|(&id, lease)| (id, lease.manifest()))
            .collect();
        let manifest = recipe.compose_verified(&packages)?;
        #[cfg(target_os = "linux")]
        let mut links = BTreeMap::new();
        #[cfg(target_os = "linux")]
        let (id, blobs) = manifest.identity_and_blobs_with_links(&mut links)?;
        #[cfg(not(target_os = "linux"))]
        let (id, blobs) = manifest.identity_and_blobs()?;
        Ok(TreeLease::new(TreeState {
            data: LeasedContent {
                inner: Arc::clone(&self.inner),
                blobs: Arc::new(blobs),
            },
            id,
            manifest: Arc::new(manifest),
            pins: Vec::new(),
            constituents: leases.into_values().collect(),
            #[cfg(target_os = "linux")]
            successful_input: std::sync::atomic::AtomicBool::new(false),
            #[cfg(target_os = "linux")]
            hardlinks: std::sync::OnceLock::from(links),
        }))
    }

    pub(super) fn lease_prepared_tree(
        &self,
        id: TreeId,
        manifest: Arc<TreeManifest>,
        blobs: Arc<BTreeMap<ContentId, u64>>,
    ) -> Result<TreeLease> {
        let mut pins = self.inner.lock_pins()?;
        pins.pin_tree(id)?;
        pins.touch(UsageRoot::Tree(id));
        drop(pins);
        let pin = TreePin {
            inner: Arc::clone(&self.inner),
            id,
        };
        self.remember_tree_value(TreeLease::indexed(pin, manifest, blobs))
    }

    /// Pin a tree while its files are consumed.
    ///
    /// # Errors
    /// Returns an error for invalid metadata, missing content or storage failure.
    pub fn lookup_tree(&self, id: TreeId) -> Result<Option<TreeLease>> {
        if let Some(lease) = self.live_tree_value(id)? {
            self.inner.lock_pins()?.touch(UsageRoot::Tree(id));
            return Ok(Some(lease));
        }
        let pins = self.inner.lock_pins()?;
        let read = self.inner.db.begin_read()?;
        self.lookup_tree_in(id, &read, pins)
    }

    // A verified offered declaration is sufficient to validate an exact
    // stored manifest, but it does not prove that the local bytes exist.
    fn lookup_verified_tree(
        &self,
        tree: &VerifiedOwnerManifest<TreeManifest>,
    ) -> Result<Option<TreeLease>> {
        if let Some(lease) = self.live_tree_value(tree.id())? {
            ensure!(
                std::ptr::eq(lease.manifest(), tree.manifest())
                    || lease.manifest() == tree.manifest(),
                "conflicting native tree"
            );
            self.inner.lock_pins()?.touch(UsageRoot::Tree(tree.id()));
            return Ok(Some(lease));
        }
        let pins = self.inner.lock_pins()?;
        let read = self.inner.db.begin_read()?;
        Self::lookup_tree_record_in(tree.id(), &read, pins, |encoded, pins| {
            self.lease_verified_tree_record(tree, encoded, pins)
        })
    }

    fn lease_verified_tree_record(
        &self,
        tree: &VerifiedOwnerManifest<TreeManifest>,
        record: &TreeRecord<'_>,
        pins: MutexGuard<'_, Pins>,
    ) -> Result<Option<TreeLease>> {
        let id = tree.id();
        let pin = self.pin_indexed_tree(id, pins)?;
        let lease = self.shared_tree_value(id, || {
            ensure!(record.matches(tree.manifest())?, "conflicting native tree");
            #[cfg(test)]
            if matches!(record, TreeRecord::Manifest(_)) {
                self.inner
                    .reservation_observation
                    .tree_decode(tree.manifest().entries.len());
            }
            if !self.blobs_present(tree.blobs())? {
                return Ok(None);
            }
            Ok(Some(TreeLease::indexed(
                pin,
                tree.shared_manifest(),
                tree.shared_blobs(),
            )))
        })?;
        if let Some(lease) = &lease {
            ensure!(
                std::ptr::eq(lease.manifest(), tree.manifest())
                    || lease.manifest() == tree.manifest(),
                "conflicting native tree"
            );
        }
        Ok(lease)
    }

    // Package identity and its tree must be resolved from one index
    // snapshot while eviction cannot remove the root.
    pub(super) fn lookup_tree_in(
        &self,
        id: TreeId,
        read: &ReadTransaction,
        pins: MutexGuard<'_, Pins>,
    ) -> Result<Option<TreeLease>> {
        Self::lookup_tree_record_in(id, read, pins, |encoded, pins| {
            self.lease_indexed_tree_record(id, encoded, pins)
        })
    }

    fn lookup_tree_record_in<T>(
        id: TreeId,
        read: &ReadTransaction,
        pins: MutexGuard<'_, Pins>,
        lease: impl FnOnce(&TreeRecord<'_>, MutexGuard<'_, Pins>) -> Result<Option<T>>,
    ) -> Result<Option<T>> {
        if pins.evicting.contains(&Root::Tree(id)) {
            return Ok(None);
        }
        let trees = read.open_table(TREES)?;
        let singletons = read.open_table(SINGLETON_TREES)?;
        let Some(record) = tree_record(&trees, &singletons, id)? else {
            return Ok(None);
        };
        lease(&record, pins)
    }

    // The caller has resolved the indexed root and checked eviction under
    // this same pin guard. Archive delivery needs only the root pin, not
    // the availability of the expanded file closure.
    pub(super) fn pin_indexed_tree(
        &self,
        id: TreeId,
        mut pins: MutexGuard<'_, Pins>,
    ) -> Result<TreePin> {
        pins.pin_tree(id)?;
        #[cfg(test)]
        self.inner.reservation_observation.tree_pin();
        drop(pins);
        Ok(TreePin {
            inner: Arc::clone(&self.inner),
            id,
        })
    }

    pub(super) fn lease_indexed_tree_record(
        &self,
        id: TreeId,
        record: &TreeRecord<'_>,
        pins: MutexGuard<'_, Pins>,
    ) -> Result<Option<TreeLease>> {
        let pin = self.pin_indexed_tree(id, pins)?;
        self.shared_tree_value(id, || {
            let manifest = self.decode_tree_declaration(record)?;
            let (actual, blobs) = manifest.identity_and_blobs()?;
            #[cfg(test)]
            self.inner
                .reservation_observation
                .tree_verification(manifest.entries.len(), blobs.len());
            ensure!(actual == id, "invalid indexed tree");
            if !self.blobs_present(&blobs)? {
                return Ok(None);
            }
            Ok(Some(TreeLease::indexed(
                pin,
                Arc::new(manifest),
                Arc::new(blobs),
            )))
        })
    }

    // Only owner acquisition may supply an already retained closure. Return
    // an indexed root pin, not a separately usable content lease: the caller
    // must revalidate ownership of the skipped files before committing.
    pub(super) fn pin_owner_tree_record(
        &self,
        id: TreeId,
        record: &TreeRecord<'_>,
        pins: MutexGuard<'_, Pins>,
        required: &BTreeMap<ContentId, u64>,
    ) -> Result<Option<TreePin>> {
        let pin = self.pin_indexed_tree(id, pins)?;
        if let Some(lease) = self.live_tree_value(id)? {
            ensure!(
                required
                    .iter()
                    .all(|(id, size)| lease.blobs().get(id) == Some(size)),
                "owner package closure does not match indexed tree"
            );
        } else {
            let manifest = self.decode_tree_declaration(record)?;
            let (actual, blobs) = manifest.identity_and_blobs()?;
            #[cfg(test)]
            self.inner
                .reservation_observation
                .tree_verification(manifest.entries.len(), blobs.len());
            ensure!(actual == id, "invalid indexed tree");
            ensure!(
                required
                    .iter()
                    .all(|(id, size)| blobs.get(id) == Some(size)),
                "owner package closure does not match indexed tree"
            );
            if !self.blobs_present(required)? {
                return Ok(None);
            }
        }
        self.inner.lock_pins()?.touch(UsageRoot::Tree(id));
        Ok(Some(pin))
    }

    /// Retain the source declaration for a destination that will verify
    /// every imported payload itself. No readable lease is produced.
    pub(super) fn pin_seed_tree(&self, id: TreeId) -> Result<Option<PinnedTreeRecord>> {
        let pins = self.inner.lock_pins()?;
        let read = self.inner.db.begin_read()?;
        Self::lookup_tree_record_in(id, &read, pins, |encoded, pins| {
            self.pin_tree_record(id, encoded, pins).map(Some)
        })
    }

    fn pin_tree_record(
        &self,
        id: TreeId,
        record: &TreeRecord<'_>,
        pins: MutexGuard<'_, Pins>,
    ) -> Result<PinnedTreeRecord> {
        // Pin before validating the manifest and files, without retaining
        // the shared pin mutex during filesystem or digest work.
        let pin = self.pin_indexed_tree(id, pins)?;
        let manifest = self.decode_tree_declaration(record)?;
        let (actual, blobs) = manifest.identity_and_blobs()?;
        #[cfg(test)]
        self.inner
            .reservation_observation
            .tree_verification(manifest.entries.len(), blobs.len());
        ensure!(actual == id, "invalid indexed tree");
        Ok(PinnedTreeRecord {
            _pin: pin,
            manifest,
            blobs,
        })
    }

    /// Remove a tree root, preserving content shared with other trees or actions.
    ///
    /// # Errors
    /// Returns an error for inconsistent metadata or storage failure.
    pub fn evict_tree(&self, id: TreeId) -> Result<Eviction> {
        self.evict_tree_impl(id, TreeEviction::Any)
    }

    #[cfg(target_os = "linux")]
    pub(super) fn evict_retired_incremental(&self, id: TreeId) -> Result<Eviction> {
        self.evict_tree_impl(id, TreeEviction::SupersededIncremental)
    }

    fn evict_tree_impl(&self, id: TreeId, mode: TreeEviction) -> Result<Eviction> {
        #[cfg(target_os = "linux")]
        self.drop_idle_views(Some(id))?;
        let Some(mut claim) = self.inner.claim_eviction(Root::Tree(id))? else {
            return Ok(Eviction::Pinned);
        };
        let write = self.inner.db.begin_write()?;
        match mode {
            TreeEviction::Any => {}
            #[cfg(target_os = "linux")]
            TreeEviction::SupersededIncremental => {
                if !super::incremental::still_retired(&write, id)? {
                    write.commit()?;
                    return Ok(Eviction::Missing);
                }
            }
        }
        let Some(bytes) = Self::retire_tree(&write, id, &mut claim.reclamation)? else {
            return Ok(Eviction::Missing);
        };
        claim.commit(write, Some(UsageRoot::Tree(id)), bytes)
    }

    // The caller owns a mutation claim covering this immutable tree.
    pub(super) fn retire_tree(
        write: &WriteTransaction,
        id: TreeId,
        changes: &mut super::space::ReclamationChanges,
    ) -> Result<Option<u64>> {
        let bytes = {
            let mut singletons = write.open_table(SINGLETON_TREES)?;
            let contents = if let Some(record) = singletons.remove(&id.0)? {
                let (digest, size) = record.value();
                BTreeMap::from([(ContentId(*digest), size)])
            } else {
                let mut trees = write.open_table(TREES)?;
                let Some(record) = trees.remove(&id.0)? else {
                    return Ok(None);
                };
                let manifest: TreeManifest = encoding().decode(record.value())?;
                let (actual, contents) = manifest.identity_and_blobs()?;
                ensure!(actual == id, "invalid indexed tree");
                contents
            };
            let archive_bytes = Self::evict_tree_packages(write, id, &contents, changes)?;
            archive_bytes
                .checked_add(Self::detach_blobs(write, &id.0, contents, changes)?)
                .context("tree eviction size overflow")?
        };
        #[cfg(target_os = "linux")]
        super::incremental::forget_tree(write, id)?;
        Ok(Some(bytes))
    }
}

/// A tree manifest with indexed root or constituent-package pins.
///
/// # Examples
///
/// A local lease prevents eviction of its exact root. An owned decoded
/// reader can outlive that lease because it has an open file descriptor.
///
/// ```
/// use sccache_build::{Eviction, NativeStore};
/// use std::io::Read;
/// # let directory = tempfile::tempdir()?;
/// # let store = NativeStore::open(directory.path())?;
/// let staged = store.stage(b"object".as_slice())?;
/// let blob = staged.reference();
/// let manifest = NativeStore::blob_retention_manifest(blob)?;
/// let lease = store.publish_tree_pinned(&manifest, vec![staged])?;
/// let id = lease.id();
/// assert_eq!(store.evict_tree(id)?, Eviction::Pinned);
/// let mut reader = lease.open_decoded(blob.id)?;
/// drop(lease);
/// assert!(matches!(store.evict_tree(id)?, Eviction::Removed { .. }));
/// assert!(store.lookup_tree(id)?.is_none());
/// let mut actual = Vec::new();
/// reader.read_to_end(&mut actual)?;
/// assert_eq!(actual, b"object");
/// # Ok::<(), anyhow::Error>(())
/// ```
#[derive(Clone)]
pub struct TreeLease {
    state: Arc<TreeState>,
}

struct TreeState {
    data: LeasedContent,
    id: TreeId,
    manifest: Arc<TreeManifest>,
    pins: Vec<TreePin>,
    constituents: Vec<Arc<TreeLease>>,
    #[cfg(target_os = "linux")]
    successful_input: std::sync::atomic::AtomicBool,
    #[cfg(target_os = "linux")]
    hardlinks: std::sync::OnceLock<BTreeMap<crate::TreePath, Vec<crate::TreePath>>>,
}

impl TreeLease {
    fn new(state: TreeState) -> Self {
        Self {
            state: Arc::new(state),
        }
    }

    fn indexed(
        pin: TreePin,
        manifest: Arc<TreeManifest>,
        blobs: Arc<BTreeMap<ContentId, u64>>,
    ) -> Self {
        Self::new(TreeState {
            data: LeasedContent {
                inner: Arc::clone(&pin.inner),
                blobs,
            },
            id: pin.id,
            manifest,
            pins: vec![pin],
            constituents: Vec::new(),
            #[cfg(target_os = "linux")]
            successful_input: std::sync::atomic::AtomicBool::new(false),
            #[cfg(target_os = "linux")]
            hardlinks: std::sync::OnceLock::new(),
        })
    }

    // Successful demand is idempotent while this lease pins the entire
    // immutable closure. A new residency lifetime gets a new lease.
    #[cfg(target_os = "linux")]
    pub(super) fn successful_input_observed(&self) -> bool {
        self.state
            .successful_input
            .load(std::sync::atomic::Ordering::Acquire)
    }

    #[cfg(target_os = "linux")]
    pub(super) fn mark_successful_input(&self) {
        self.state
            .successful_input
            .store(true, std::sync::atomic::Ordering::Release);
    }

    #[cfg(target_os = "linux")]
    fn hardlinks(&self) -> &BTreeMap<crate::TreePath, Vec<crate::TreePath>> {
        self.state
            .hardlinks
            .get_or_init(|| self.state.manifest.hardlink_index())
    }

    pub(crate) fn belongs_to(&self, store: &NativeStore) -> bool {
        Arc::ptr_eq(&self.state.data.inner, &store.inner)
    }

    /// Whether this lease owns a pin on its own indexed identity.
    #[must_use = "distinguishes indexed input trees from composed roots"]
    pub fn is_indexed(&self) -> bool {
        self.state.pins.iter().any(|pin| pin.id == self.state.id)
    }

    /// Whether this lease retains the specified indexed tree.
    #[must_use = "indicates whether eviction must wait for this lease"]
    pub fn holds_tree(&self, id: TreeId) -> bool {
        self.state.pins.iter().any(|pin| pin.id == id)
            || self
                .state
                .constituents
                .iter()
                .any(|lease| lease.holds_tree(id))
    }

    #[must_use = "the identifier names the leased tree"]
    pub fn id(&self) -> TreeId {
        self.state.id
    }

    #[must_use = "the manifest describes the leased tree"]
    pub fn manifest(&self) -> &TreeManifest {
        &self.state.manifest
    }

    #[cfg(all(target_os = "linux", feature = "mapping"))]
    pub(crate) fn shared_manifest(&self) -> Arc<TreeManifest> {
        Arc::clone(&self.state.manifest)
    }
}

impl std::ops::Deref for TreeLease {
    type Target = LeasedContent;

    fn deref(&self) -> &Self::Target {
        &self.state.data
    }
}

pub struct TreePin {
    inner: Arc<Inner>,
    id: TreeId,
}

impl TreePin {
    pub(super) fn open_reference(
        &self,
        blob: BlobRef,
    ) -> Result<(crate::BlobReader, crate::BlobEncoding)> {
        self.inner.open_reference(blob)
    }
}

impl Drop for TreePin {
    fn drop(&mut self) {
        match self.inner.lock_pins() {
            Ok(mut pins) => {
                pins.release_tree(self.id);
                #[cfg(target_os = "linux")]
                if !pins.trees.contains_key(&self.id)
                    && self
                        .inner
                        .incremental_retirement_pending
                        .load(std::sync::atomic::Ordering::Acquire)
                {
                    self.inner.space_wakeup.notify_one();
                }
            }
            Err(error) => log::error!("could not release native store tree lease: {error:#}"),
        }
    }
}

#[cfg(target_os = "linux")]
mod capture;
#[cfg(target_os = "linux")]
mod mount;
#[cfg(target_os = "linux")]
pub use mount::ReadOnlyView;
#[cfg(target_os = "linux")]
pub use mount::{InstallationMount, MountedTree};
#[cfg(target_os = "linux")]
mod overlay;
#[cfg(target_os = "linux")]
pub(super) use overlay::{OverlayPlan, plan_overlays};
#[cfg(target_os = "linux")]
mod materialize;
#[cfg(test)]
mod tests;
