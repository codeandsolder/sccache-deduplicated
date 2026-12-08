use std::{
    borrow::Cow,
    collections::BTreeMap,
    fs::File,
    io::{Read, Seek},
    sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError, Weak},
    time::{Duration, Instant},
};

use anyhow::{Context, Result, ensure};
use bincode::Options;
use redb::{ReadTransaction, ReadableDatabase, ReadableTable, WriteTransaction};

use super::packages::{PackagePublication, PackageRecord, record_origin};
use super::{
    BLOB_PACKAGES, Eviction, Inner, LeasedReader, NativeStore, PACKAGE_ORIGINS, PACKAGES, Pins,
    Publication, StagedBlob, TREE_PACKAGES, TREES, USAGE, UploadReservation, encoding, release_pin,
    space::{Root, UsageRoot},
};
use crate::{BlobRef, ContentId, TreeId, TreeManifest, TreeRecipe};

#[derive(Clone, Copy)]
enum TreeEviction {
    Any,
    #[cfg(target_os = "linux")]
    SupersededIncremental,
}

#[derive(Default)]
pub(super) struct TreeFlights(Mutex<BTreeMap<TreeId, Weak<TreeFlight>>>);

#[derive(Default)]
struct TreeFlight {
    state: Mutex<FlightState>,
    wake: Condvar,
    async_wake: tokio::sync::Notify,
}

#[derive(Default)]
enum FlightState {
    #[default]
    Idle,
    Fetching,
    Ready(Arc<TreeLease>),
}

struct FlightOwner(Arc<TreeFlight>);

impl Drop for FlightOwner {
    fn drop(&mut self) {
        let mut state = self.0.state.lock().unwrap_or_else(PoisonError::into_inner);
        if matches!(*state, FlightState::Fetching) {
            *state = FlightState::Idle;
        }
        drop(state);
        self.0.wake.notify_all();
        self.0.async_wake.notify_waiters();
    }
}

pub(super) struct PreparedTree<'a> {
    id: TreeId,
    manifest: Cow<'a, TreeManifest>,
    blobs: BTreeMap<ContentId, u64>,
    staged: BTreeMap<ContentId, StagedBlob>,
}

impl<'a> PreparedTree<'a> {
    pub(super) fn new(
        store: &NativeStore,
        manifest: Cow<'a, TreeManifest>,
        staged: Vec<StagedBlob>,
    ) -> Result<Self> {
        let id = manifest.id()?;
        let blobs = manifest.blobs()?;
        let staged = store.prepare_staging(&blobs, staged)?;
        Ok(Self {
            id,
            manifest,
            blobs,
            staged,
        })
    }

    // Reject malformed/incomplete requests before mutating the shared
    // transaction. A valid request must independently supply missing bytes;
    // another queued request is not its implicit source of content.
    pub(super) fn preflight(&self, store: &NativeStore, read: &ReadTransaction) -> Result<bool> {
        let trees = read.open_table(TREES)?;
        let exists = tree_exists(&trees, self.id, &self.manifest)?;
        let complete = store.preflight_blobs(read, &self.blobs, &self.staged, exists)?;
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
            self.id,
            &self.manifest,
            &self.blobs,
            std::mem::take(&mut self.staged),
            publication,
        )
    }

    pub(super) fn lease(self, store: &NativeStore) -> Result<TreeLease> {
        store.lease_prepared_tree(self.id, self.manifest.into_owned(), self.blobs)
    }
}

fn tree_exists(
    trees: &impl ReadableTable<&'static [u8; 32], &'static [u8]>,
    id: TreeId,
    manifest: &TreeManifest,
) -> Result<bool> {
    let Some(stored) = trees.get(&id.0)? else {
        return Ok(false);
    };
    let stored: TreeManifest = encoding().deserialize(stored.value())?;
    ensure!(stored == *manifest, "conflicting native tree");
    Ok(true)
}

impl NativeStore {
    /// Open indexed content without requiring a complete tree. The open descriptor
    /// remains valid across eviction. The caller must authorize the blob separately.
    ///
    /// # Errors
    /// Returns an error for inconsistent indexed lengths or storage failures.
    pub fn open_available_blob(&self, blob: BlobRef) -> Result<Option<crate::BlobReader>> {
        self.open_available_physical(blob)?
            .map(|(file, encoding)| crate::BlobReader::open(file, encoding))
            .transpose()
    }

    /// Open the indexed physical representation for exact CAS transport.
    /// # Errors
    /// Returns an error for inconsistent storage metadata or I/O.
    pub fn open_available_physical(
        &self,
        blob: BlobRef,
    ) -> Result<Option<(File, crate::BlobEncoding)>> {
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
        let modified = crate::TreeTimestamp {
            seconds: 0,
            nanoseconds: 0,
        };
        Ok(TreeManifest {
            root: crate::TreeMetadata {
                mode: 0o755,
                modified,
            },
            entries: BTreeMap::from([(
                crate::TreePath::new(b"blob".to_vec())?,
                crate::TreeEntry::File {
                    blob,
                    metadata: crate::TreeMetadata {
                        mode: 0o444,
                        modified,
                    },
                },
            )]),
        })
    }

    /// Canonical retention root for a complete arbitrary content closure.
    ///
    /// Shares physical blobs, admission, eviction and single-flight acquisition
    /// with ordinary input trees. No action fingerprint or fabricated result
    /// receipt is introduced by copying immutable bytes.
    /// # Errors
    /// Returns an error for an empty closure or invalid tree metadata.
    pub fn replica_retention_manifest(blobs: &BTreeMap<ContentId, u64>) -> Result<TreeManifest> {
        ensure!(!blobs.is_empty(), "empty replica closure");
        if let Some((&id, &size)) = blobs.first_key_value().filter(|_| blobs.len() == 1) {
            return Self::blob_retention_manifest(BlobRef { id, size });
        }
        let modified = crate::TreeTimestamp {
            seconds: 0,
            nanoseconds: 0,
        };
        let metadata = crate::TreeMetadata {
            mode: 0o444,
            modified,
        };
        let entries = blobs
            .iter()
            .map(|(&id, &size)| {
                Ok((
                    crate::TreePath::new(
                        format!("blob-{}", blake3::Hash::from_bytes(id.0).to_hex()).into_bytes(),
                    )?,
                    crate::TreeEntry::File {
                        blob: BlobRef { id, size },
                        metadata,
                    },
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

    /// Resolve a tree with one in-flight acquisition per immutable identity.
    /// Waiting consumers share the published lease; failed producers release
    /// ownership so another authorized consumer can retry.
    /// # Errors
    /// Returns an error for cancellation, invalid acquisition or storage failure.
    pub fn acquire_tree(
        &self,
        id: TreeId,
        check: impl Fn() -> Result<()>,
        fetch: impl FnOnce() -> Result<TreeLease>,
    ) -> Result<(Arc<TreeLease>, bool)> {
        check()?;
        if let Some(tree) = self.lookup_tree(id)? {
            return Ok((Arc::new(tree), true));
        }
        let flight = self.tree_flight(id);
        loop {
            check()?;
            let mut state = flight.state.lock().unwrap_or_else(PoisonError::into_inner);
            match &*state {
                FlightState::Ready(lease) => return Ok((Arc::clone(lease), true)),
                FlightState::Idle => {
                    *state = FlightState::Fetching;
                    drop(state);
                    let _owner = FlightOwner(Arc::clone(&flight));
                    let (lease, reused) = match self.lookup_tree(id)? {
                        Some(lease) => (lease, true),
                        None => (fetch()?, false),
                    };
                    let lease = self.complete_flight(id, &flight, lease)?;
                    return Ok((lease, reused));
                }
                FlightState::Fetching => {
                    drop(
                        flight
                            .wake
                            .wait_timeout(state, Duration::from_millis(100))
                            .unwrap_or_else(PoisonError::into_inner),
                    );
                }
            }
        }
    }

    fn tree_flight(&self, id: TreeId) -> Arc<TreeFlight> {
        let mut flights = self
            .inner
            .tree_flights
            .0
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        flights.retain(|_, flight| flight.strong_count() > 0);
        flights.get(&id).and_then(Weak::upgrade).unwrap_or_else(|| {
            let flight = Arc::new(TreeFlight::default());
            flights.insert(id, Arc::downgrade(&flight));
            flight
        })
    }

    fn complete_flight(
        &self,
        id: TreeId,
        flight: &TreeFlight,
        lease: TreeLease,
    ) -> Result<Arc<TreeLease>> {
        ensure!(
            lease.id() == id && Arc::ptr_eq(&lease.inner, &self.inner),
            "tree acquisition returned unrelated content"
        );
        let lease = Arc::new(lease);
        *flight.state.lock().unwrap_or_else(PoisonError::into_inner) =
            FlightState::Ready(Arc::clone(&lease));
        Ok(lease)
    }

    async fn lookup_tree_async(&self, id: TreeId) -> Result<Option<TreeLease>> {
        let store = self.clone();
        tokio::task::spawn_blocking(move || store.lookup_tree(id)).await?
    }

    /// Share a tree flight with synchronous or asynchronous producers.
    /// A follower waits for notification, deadline or cancellation, without
    /// occupying a condition-variable thread. A producer owns the flight
    /// until its fetch future completes or is dropped.
    ///
    /// # Errors
    /// Returns an error for cancellation, timeout, invalid content or failed acquisition.
    pub async fn acquire_tree_async<Fut, Cancel>(
        &self,
        id: TreeId,
        deadline: Instant,
        cancelled: Cancel,
        fetch: impl FnOnce() -> Fut + Send,
    ) -> Result<(Arc<TreeLease>, bool)>
    where
        Fut: std::future::Future<Output = Result<TreeLease>> + Send,
        Cancel: std::future::Future<Output = Result<()>> + Send,
    {
        ensure!(
            Instant::now() < deadline,
            "native tree acquisition deadline exceeded"
        );
        let acquire = async {
            if let Some(tree) = self.lookup_tree_async(id).await? {
                return Ok((Arc::new(tree), true));
            }
            let flight = self.tree_flight(id);
            loop {
                let mut notified = std::pin::pin!(flight.async_wake.notified());
                notified.as_mut().enable();
                let owner = {
                    let mut state = flight.state.lock().unwrap_or_else(PoisonError::into_inner);
                    match &*state {
                        FlightState::Ready(lease) => return Ok((Arc::clone(lease), true)),
                        FlightState::Idle => {
                            *state = FlightState::Fetching;
                            drop(state);
                            Some(FlightOwner(Arc::clone(&flight)))
                        }
                        FlightState::Fetching => None,
                    }
                };
                if let Some(_owner) = owner {
                    let (lease, reused) = match self.lookup_tree_async(id).await? {
                        Some(lease) => (lease, true),
                        None => (fetch().await?, false),
                    };
                    return Ok((self.complete_flight(id, &flight, lease)?, reused));
                }
                notified.await;
            }
        };
        tokio::select! {
            biased;
            result = cancelled => {
                result?;
                anyhow::bail!("native tree acquisition cancelled");
            }
            result = tokio::time::timeout_at(deadline.into(), acquire) => {
                result.context("native tree acquisition deadline exceeded")?
            }
        }
    }

    /// Reserve any already available files before negotiating a tree upload.
    ///
    /// # Errors
    /// Returns an error for an invalid manifest or storage failure.
    pub fn reserve_tree_upload(&self, manifest: &TreeManifest) -> Result<UploadReservation> {
        manifest.validate()?;
        self.reserve_blobs(&manifest.blobs()?)
    }

    /// Retain one immutable tree root using the shared file-content index.
    /// Publishing the same tree repeatedly is idempotent.
    ///
    /// # Errors
    /// Returns an error for an invalid manifest, missing content or storage failure.
    pub fn publish_tree(&self, manifest: &TreeManifest, staged: Vec<StagedBlob>) -> Result<TreeId> {
        let _mutation = self.inner.lock_mutations()?;
        self.publish_tree_locked(manifest, staged, None)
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
        let _mutation = self.inner.lock_mutations()?;
        let id = self.publish_tree_locked(manifest, staged, package)?;
        self.lookup_tree(id)?.context("committed tree missing")
    }

    fn publish_tree_locked(
        &self,
        manifest: &TreeManifest,
        staged: Vec<StagedBlob>,
        package: Option<PackagePublication>,
    ) -> Result<TreeId> {
        let mut prepared = PreparedTree::new(self, Cow::Borrowed(manifest), staged)?;
        let id = prepared.id;
        let complete = prepared.preflight(self, &self.inner.db.begin_read()?)?;
        if package.is_none() && complete {
            self.inner.lock_pins()?.touch(UsageRoot::Tree(id));
            return Ok(id);
        }
        let write = self.inner.db.begin_write()?;
        let mut publication = Publication::default();
        prepared.attach(self, &write, &mut publication)?;
        let blobs = &prepared.blobs;
        {
            if let Some(PackagePublication {
                key: package,
                source,
                original,
                origin,
            }) = package
            {
                let mut packages = write.open_table(PACKAGES)?;
                let previous = packages
                    .get(&package.0)?
                    .map(|entry| encoding().deserialize::<PackageRecord>(entry.value()))
                    .transpose()?;
                let expanded_bytes =
                    manifest.entries.values().try_fold(0_u64, |total, entry| {
                        let bytes = match entry {
                            crate::TreeEntry::File { blob, .. } => blob.size,
                            _ => 0,
                        };
                        total
                            .checked_add(bytes)
                            .context("original package expanded size overflow")
                    })?;
                let mut record = PackageRecord {
                    source,
                    tree: id,
                    archive: original.as_ref().map(StagedBlob::reference),
                    expanded_bytes,
                    entry_count: u64::try_from(manifest.entries.len())?,
                };
                if let Some(previous) = previous {
                    ensure!(
                        previous.source == source
                            && previous.tree == id
                            && previous.expanded_bytes == record.expanded_bytes
                            && previous.entry_count == record.entry_count,
                        "conflicting upstream package tree"
                    );
                    if let Some(archive) = previous.archive {
                        ensure!(
                            record.archive.is_none_or(|new| new == archive),
                            "conflicting upstream package archive"
                        );
                        record.archive = Some(archive);
                        self.inner.check_blob(archive.id, archive.size)?;
                    } else if let Some(original) = original {
                        self.attach_package_archive(
                            &write,
                            package,
                            original,
                            blobs,
                            &mut publication,
                        )?;
                    }
                } else if let Some(original) = original {
                    self.attach_package_archive(
                        &write,
                        package,
                        original,
                        blobs,
                        &mut publication,
                    )?;
                }
                if let Some(origin) = origin {
                    record_origin(&write, package, &record, blobs, origin)?;
                }
                packages.insert(&package.0, encoding().serialize(&record)?.as_slice())?;
                write
                    .open_multimap_table(TREE_PACKAGES)?
                    .insert(&id.0, &package.0)?;
            }
        }
        publication.commit(&self.inner, write)?;
        self.inner.lock_pins()?.touch(UsageRoot::Tree(id));
        Ok(id)
    }

    pub(super) fn attach_tree(
        &self,
        write: &redb::WriteTransaction,
        id: TreeId,
        manifest: &TreeManifest,
        blobs: &BTreeMap<ContentId, u64>,
        staged: BTreeMap<ContentId, StagedBlob>,
        publication: &mut Publication,
    ) -> Result<()> {
        let mut trees = write.open_table(TREES)?;
        let exists = tree_exists(&trees, id, manifest)?;
        self.attach_blobs(write, &id.0, blobs, staged, exists, publication)?;
        if !exists {
            trees.insert(&id.0, encoding().serialize(manifest)?.as_slice())?;
        }
        Ok(())
    }

    fn attach_package_archive(
        &self,
        write: &redb::WriteTransaction,
        package: ContentId,
        original: StagedBlob,
        contents: &BTreeMap<ContentId, u64>,
        publication: &mut Publication,
    ) -> Result<()> {
        let BlobRef { id, size } = original.reference();
        let blobs = BTreeMap::from([(id, size)]);
        let staged = self.prepare_staging(&blobs, vec![original])?;
        self.attach_blobs(write, &package.0, &blobs, staged, false, publication)?;
        let mut reverse = write.open_multimap_table(BLOB_PACKAGES)?;
        for id in contents.keys() {
            reverse.insert(&id.0, &package.0)?;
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
        let (id, blobs) = manifest.identity_and_blobs()?;
        Ok(TreeLease {
            inner: Arc::clone(&self.inner),
            id,
            manifest,
            blobs,
            pins: Vec::new(),
            constituents: leases.into_values().collect(),
        })
    }

    pub(super) fn lease_prepared_tree(
        &self,
        id: TreeId,
        manifest: TreeManifest,
        blobs: BTreeMap<ContentId, u64>,
    ) -> Result<TreeLease> {
        let mut pins = self.inner.lock_pins()?;
        let count = pins.trees.entry(id).or_default();
        *count = count.checked_add(1).context("tree pin count overflow")?;
        pins.touch(UsageRoot::Tree(id));
        drop(pins);
        Ok(TreeLease {
            inner: Arc::clone(&self.inner),
            id,
            manifest,
            blobs,
            pins: vec![TreePin {
                inner: Arc::clone(&self.inner),
                id,
            }],
            constituents: Vec::new(),
        })
    }

    /// Pin a tree while its files are consumed.
    ///
    /// # Errors
    /// Returns an error for invalid metadata, missing content or storage failure.
    pub fn lookup_tree(&self, id: TreeId) -> Result<Option<TreeLease>> {
        let pins = self.inner.lock_pins()?;
        let read = self.inner.db.begin_read()?;
        self.lookup_tree_in(id, &read, pins)
    }

    // Package identity and its tree must be resolved from one index
    // snapshot while eviction cannot remove the root.
    pub(super) fn lookup_tree_in(
        &self,
        id: TreeId,
        read: &ReadTransaction,
        mut pins: MutexGuard<'_, Pins>,
    ) -> Result<Option<TreeLease>> {
        if pins.evicting == Some(Root::Tree(id)) {
            return Ok(None);
        }
        let trees = read.open_table(TREES)?;
        let Some(record) = trees.get(&id.0)? else {
            return Ok(None);
        };
        // A tree's identity is immutable. Pin the root before validating
        // its manifest and files, without retaining the shared pin mutex.
        let count = pins.trees.entry(id).or_default();
        *count = count.checked_add(1).context("tree pin count overflow")?;
        drop(pins);
        let pin = TreePin {
            inner: Arc::clone(&self.inner),
            id,
        };
        let manifest: TreeManifest = encoding().deserialize(record.value())?;
        let (actual, blobs) = manifest.identity_and_blobs()?;
        ensure!(actual == id, "invalid indexed tree");
        if !self.blobs_present(&blobs)? {
            return Ok(None);
        }
        self.inner.lock_pins()?.touch(UsageRoot::Tree(id));
        Ok(Some(TreeLease {
            inner: Arc::clone(&self.inner),
            id,
            manifest,
            blobs,
            pins: vec![pin],
            constituents: Vec::new(),
        }))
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
        let bytes = {
            let mut trees = write.open_table(TREES)?;
            let Some(record) = trees.remove(&id.0)? else {
                return Ok(Eviction::Missing);
            };
            let manifest: TreeManifest = encoding().deserialize(record.value())?;
            ensure!(manifest.id()? == id, "invalid indexed tree");
            let mut packages = write.open_table(PACKAGES)?;
            let mut reverse = write.open_multimap_table(TREE_PACKAGES)?;
            let contents = manifest.blobs()?;
            let mut archive_bytes = 0_u64;
            for key in reverse.remove_all(&id.0)? {
                let package = *key?.value();
                let previous = packages
                    .remove(&package)?
                    .context("missing reverse package reference")?;
                let record: PackageRecord = encoding().deserialize(previous.value())?;
                ensure!(record.tree == id, "inconsistent package index");
                let has_origin = write
                    .open_table(PACKAGE_ORIGINS)?
                    .remove(&package)?
                    .is_some();
                if record.archive.is_some() || has_origin {
                    let mut by_blob = write.open_multimap_table(BLOB_PACKAGES)?;
                    for id in contents.keys() {
                        ensure!(
                            by_blob.remove(&id.0, &package)?,
                            "missing original package content reference"
                        );
                    }
                }
                if let Some(blob) = record.archive {
                    archive_bytes = archive_bytes
                        .checked_add(Self::detach_blobs(
                            &write,
                            &package,
                            BTreeMap::from([(blob.id, blob.size)]),
                        )?)
                        .context("archive eviction size overflow")?;
                }
            }
            archive_bytes
                .checked_add(Self::detach_blobs(&write, &id.0, contents)?)
                .context("tree eviction size overflow")?
        };
        #[cfg(target_os = "linux")]
        super::incremental::forget_tree(&write, id)?;
        write
            .open_table(USAGE)?
            .remove(&UsageRoot::Tree(id).key())?;
        write.commit()?;
        claim.retired_usage = Some(UsageRoot::Tree(id));
        drop(claim);
        Ok(Eviction::Removed {
            unreferenced_logical_bytes: bytes,
        })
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
pub struct TreeLease {
    pub(super) inner: Arc<Inner>,
    id: TreeId,
    manifest: TreeManifest,
    blobs: BTreeMap<ContentId, u64>,
    pins: Vec<TreePin>,
    constituents: Vec<Arc<Self>>,
}

impl TreeLease {
    // Transfer the exact indexed root's RAII pin without retaining its
    // decoded manifest or content map. Composed leases are not eligible.
    pub(super) fn into_indexed_pin(mut self) -> Result<TreePin> {
        ensure!(
            self.constituents.is_empty() && self.pins.len() == 1,
            "expected one indexed tree pin"
        );
        let pin = self.pins.pop().context("missing indexed tree pin")?;
        ensure!(pin.id == self.id, "indexed tree pin identity mismatch");
        Ok(pin)
    }

    pub(crate) fn belongs_to(&self, store: &NativeStore) -> bool {
        Arc::ptr_eq(&self.inner, &store.inner)
    }

    /// Whether this lease owns a pin on its own indexed identity.
    #[must_use = "distinguishes indexed input trees from composed roots"]
    pub fn is_indexed(&self) -> bool {
        self.pins.iter().any(|pin| pin.id == self.id)
    }

    /// Whether this lease retains the specified indexed tree.
    #[must_use = "indicates whether eviction must wait for this lease"]
    pub fn holds_tree(&self, id: TreeId) -> bool {
        self.pins.iter().any(|pin| pin.id == id)
            || self.constituents.iter().any(|lease| lease.holds_tree(id))
    }

    #[must_use = "the identifier names the leased tree"]
    pub const fn id(&self) -> TreeId {
        self.id
    }

    #[must_use = "the manifest describes the leased tree"]
    pub const fn manifest(&self) -> &TreeManifest {
        &self.manifest
    }

    /// Unique content lengths in this verified tree closure.
    #[must_use = "the returned map describes the pinned content"]
    pub const fn blobs(&self) -> &BTreeMap<ContentId, u64> {
        &self.blobs
    }

    /// Open declared content for streaming independently of the tree lease.
    ///
    /// # Errors
    /// Returns an error for undeclared content or storage failure.
    pub fn open_file(&self, id: ContentId) -> Result<File> {
        self.inner.open_declared(&self.blobs, id)
    }

    /// The immutable physical CAS encoding of a declared tree blob.
    ///
    /// # Errors
    /// Returns an error for undeclared content or missing index metadata.
    pub fn physical_encoding(&self, id: ContentId) -> Result<crate::BlobEncoding> {
        ensure!(self.blobs.contains_key(&id), "undeclared tree content");
        self.inner.blob_encoding(id)
    }

    /// Open decoded content as an owned reader. The file descriptor remains
    /// valid independently of the tree lease, including during a network upload.
    ///
    /// # Errors
    /// Returns an error for missing content or an invalid physical payload.
    pub fn open_decoded(&self, id: ContentId) -> Result<crate::BlobReader> {
        crate::BlobReader::open(self.open_file(id)?, self.inner.blob_encoding(id)?)
    }

    /// Open an independent reader for content declared by this tree.
    ///
    /// # Errors
    /// Returns an error for undeclared content or filesystem failure.
    pub fn open_blob(&self, id: ContentId) -> Result<impl Read + Seek + '_> {
        Ok(LeasedReader {
            file: crate::BlobReader::open(self.open_file(id)?, self.inner.blob_encoding(id)?)?,
            _lease: self,
        })
    }
}

pub struct TreePin {
    inner: Arc<Inner>,
    id: TreeId,
}

impl Drop for TreePin {
    fn drop(&mut self) {
        match self.inner.lock_pins() {
            Ok(mut pins) => {
                release_pin(&mut pins.trees, &self.id);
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
pub use mount::MountedTree;
#[cfg(target_os = "linux")]
pub use mount::ReadOnlyView;
#[cfg(target_os = "linux")]
mod overlay;
#[cfg(target_os = "linux")]
pub(super) use overlay::{OverlayPlan, plan_overlays};
#[cfg(target_os = "linux")]
mod materialize;
#[cfg(test)]
mod tests;
