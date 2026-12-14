//! One replaceable advisory Rust session per compatible family on this node.
//! Superseded roots are retired durably; ordinary CAS leases protect readers.
use anyhow::{Context, Result, ensure};

use redb::{
    Database, MultimapTable, MultimapTableDefinition, ReadableDatabase, ReadableMultimapTable,
    ReadableTable, Table, TableDefinition, WriteTransaction,
};
use serde::{Deserialize, Serialize};
use std::{collections::BTreeMap, sync::atomic::Ordering};

use super::{NativeStore, TREE_PACKAGES, encoding};
use crate::{
    ContentId, IncrementalHead, IncrementalPredecessor, IncrementalSupersession, TreeId, TreeLease,
    incremental::IncrementalIdentity,
};

const FAMILIES: TableDefinition<'static, &[u8; 32], &[u8]> =
    TableDefinition::new("rust_incremental_heads");
pub(super) const TREE_FAMILIES: MultimapTableDefinition<'static, &[u8; 32], &[u8; 32]> =
    MultimapTableDefinition::new("rust_incremental_tree_families");
pub(super) const RETIRED: TableDefinition<'static, &[u8; 32], ()> =
    TableDefinition::new("rust_incremental_retired");
// Keep a compact generation watermark even if the physical head is evicted.
const WATERMARKS: TableDefinition<'static, &[u8; 32], u64> =
    TableDefinition::new("rust_incremental_watermarks");
const OUTBOX: TableDefinition<'static, &[u8; 32], &[u8]> =
    TableDefinition::new("rust_incremental_announcements");
const INCARNATION: TableDefinition<'static, u8, &[u8; 16]> =
    TableDefinition::new("rust_incremental_incarnation");
const GENERATION: TableDefinition<'static, u8, u64> =
    TableDefinition::new("rust_incremental_generation");

#[derive(Clone, Copy, Serialize, Deserialize)]
struct Head {
    tree: TreeId,
    disambiguator: crate::ContentId,
    generation: u64,
}

impl Head {
    const fn stamp(self, incarnation: [u8; 16]) -> IncrementalHead {
        IncrementalHead {
            incarnation,
            tree: self.tree,
            generation: self.generation,
        }
    }
}

type HeadRecords<'txn> = Table<'txn, &'static [u8; 32], &'static [u8]>;

fn current_head(
    families: &impl ReadableTable<&'static [u8; 32], &'static [u8]>,
    family: ContentId,
) -> Result<Option<Head>> {
    Ok(families
        .get(&family.0)?
        .map(|record| encoding().decode(record.value()))
        .transpose()?)
}

/// One write-transaction owner for the family relation, retirement markers,
/// generation watermarks and publication notices. Never mutate one of these
/// tables without applying the corresponding index transition.
struct HeadIndex<'txn> {
    families: HeadRecords<'txn>,
    reverse: MultimapTable<'txn, &'static [u8; 32], &'static [u8; 32]>,
    retired: Table<'txn, &'static [u8; 32], ()>,
    watermarks: Table<'txn, &'static [u8; 32], u64>,
    outbox: HeadRecords<'txn>,
}

impl<'txn> HeadIndex<'txn> {
    fn open(write: &'txn WriteTransaction) -> Result<Self> {
        Ok(Self {
            families: write.open_table(FAMILIES)?,
            reverse: write.open_multimap_table(TREE_FAMILIES)?,
            retired: write.open_table(RETIRED)?,
            watermarks: write.open_table(WATERMARKS)?,
            outbox: write.open_table(OUTBOX)?,
        })
    }

    fn current(&self, family: ContentId) -> Result<Option<Head>> {
        current_head(&self.families, family)
    }

    fn watermark(&self, family: ContentId) -> Result<Option<u64>> {
        Ok(self.watermarks.get(&family.0)?.map(|record| record.value()))
    }

    // The previous head was read in this same exclusive write transaction.
    // Replacing a head preserves its undelivered observations until the new
    // notice is assembled; deleting it discards those observations.
    fn transition(
        &mut self,
        family: ContentId,
        previous: Option<Head>,
        next: Option<Head>,
    ) -> Result<()> {
        let generation = next
            .or(previous)
            .context("empty incremental transition")?
            .generation;
        ensure!(
            self.watermark(family)?
                .is_none_or(|watermark| watermark <= generation),
            "incremental generation watermark regressed"
        );
        if let Some(previous) = previous {
            ensure!(
                self.reverse.remove(&previous.tree.0, &family.0)?,
                "missing incremental reverse reference"
            );
        }
        self.watermarks.insert(&family.0, generation)?;
        if let Some(next) = next {
            self.families
                .insert(&family.0, encoding().encode(&next)?.as_slice())?;
            self.reverse.insert(&next.tree.0, &family.0)?;
            self.retired.remove(&next.tree.0)?;
        } else {
            self.families.remove(&family.0)?;
            self.outbox.remove(&family.0)?;
        }
        Ok(())
    }

    fn retire_unreferenced(&mut self, tree: TreeId) -> Result<Option<TreeId>> {
        if self.reverse.get(&tree.0)?.is_empty() {
            self.retired.insert(&tree.0, ())?;
            Ok(Some(tree))
        } else {
            Ok(None)
        }
    }

    fn forget_tree(&mut self, tree: TreeId) -> Result<()> {
        // Snapshot the keys, since a transition mutates the reverse table.
        let families = self
            .reverse
            .get(&tree.0)?
            .map(|family| Ok(ContentId(*family?.value())))
            .collect::<Result<Vec<_>>>()?;
        for family in families {
            let head = self.current(family)?.context("missing incremental head")?;
            ensure!(head.tree == tree, "inconsistent incremental head index");
            self.transition(family, Some(head), None)?;
        }
        self.retired.remove(&tree.0)?;
        Ok(())
    }
}

pub(super) fn initialize(write: &WriteTransaction) -> Result<()> {
    write.open_table(FAMILIES)?;
    write.open_multimap_table(TREE_FAMILIES)?;
    write.open_table(RETIRED)?;
    write.open_table(WATERMARKS)?;
    write.open_table(OUTBOX)?;
    let mut incarnations = write.open_table(INCARNATION)?;
    if incarnations.get(0)?.is_none() {
        let incarnation: [u8; 16] = rand::random();
        incarnations.insert(0, &incarnation)?;
    }
    let mut generations = write.open_table(GENERATION)?;
    if generations.get(0)?.is_none() {
        generations.insert(0, 0)?;
    }
    Ok(())
}

pub(super) fn has_announcements(db: &Database) -> Result<bool> {
    let read = db.begin_read()?;
    Ok(read
        .open_table(OUTBOX)?
        .iter()?
        .next()
        .transpose()?
        .is_some())
}

fn replace_announcement(
    outbox: &mut HeadRecords<'_>,
    identity: IncrementalIdentity,
    successor: IncrementalHead,
    predecessors: Option<Vec<IncrementalPredecessor>>,
) -> Result<IncrementalSupersession> {
    // A replica is advertised for future retirement but does not itself
    // supersede a remote head. A new compilation inherits undelivered
    // observations, with its own observations taking precedence.
    let mut merged = BTreeMap::new();
    if let Some(predecessors) = predecessors {
        if let Some(record) = outbox.get(&identity.family.0)? {
            let previous: IncrementalSupersession = encoding().decode(record.value())?;
            merged.extend(
                previous
                    .predecessors
                    .into_iter()
                    .map(|previous| (previous.worker, previous.head)),
            );
        }
        merged.extend(
            predecessors
                .into_iter()
                .map(|previous| (previous.worker, previous.head)),
        );
    }
    let notice = IncrementalSupersession {
        identity,
        successor,
        predecessors: merged
            .into_iter()
            .map(|(worker, head)| IncrementalPredecessor { worker, head })
            .collect(),
    };
    outbox.insert(&identity.family.0, encoding().encode(&notice)?.as_slice())?;
    Ok(notice)
}

pub(super) fn incarnation(db: &Database) -> Result<[u8; 16]> {
    let read = db.begin_read()?;
    let table = read.open_table(INCARNATION)?;
    Ok(*table
        .get(0)?
        .context("missing incremental incarnation")?
        .value())
}

pub(super) fn generation(db: &Database) -> Result<u64> {
    let read = db.begin_read()?;
    let table = read.open_table(GENERATION)?;
    let generation = table
        .get(0)?
        .context("missing incremental generation")?
        .value();
    Ok(generation)
}

pub(super) fn has_retired(db: &Database) -> Result<bool> {
    let read = db.begin_read()?;
    Ok(read
        .open_table(RETIRED)?
        .iter()?
        .next()
        .transpose()?
        .is_some())
}

pub(super) fn forget_tree(write: &WriteTransaction, tree: TreeId) -> Result<()> {
    HeadIndex::open(write)?.forget_tree(tree)
}

// The check is inside the tree eviction transaction, so a concurrent head
// publication cannot resurrect a tree between the check and root removal.
pub(super) fn still_retired(write: &WriteTransaction, tree: TreeId) -> Result<bool> {
    let mut retired = write.open_table(RETIRED)?;
    if retired.get(&tree.0)?.is_none() {
        return Ok(false);
    }
    if !write
        .open_multimap_table(TREE_FAMILIES)?
        .get(&tree.0)?
        .is_empty()
        || !write
            .open_multimap_table(TREE_PACKAGES)?
            .get(&tree.0)?
            .is_empty()
    {
        retired.remove(&tree.0)?;
        return Ok(false);
    }
    Ok(true)
}

impl NativeStore {
    /// Reserve a node-local generation before execution or remote seed acquisition.
    /// # Errors
    /// The local generation counter is exhausted.
    pub fn begin_incremental(&self) -> Result<u64> {
        self.inner
            .incremental_generation
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |previous| {
                previous.checked_add(1)
            })
            .map(|previous| previous + 1)
            .map_err(|_| anyhow::anyhow!("incremental generation overflow"))
    }

    /// Acquire a lease on the current compatible advisory session.
    /// # Errors
    /// Local metadata or lease acquisition failed.
    pub fn incremental_seed(&self, identity: IncrementalIdentity) -> Result<Option<TreeLease>> {
        let pins = self.inner.lock_pins()?;
        let read = self.inner.db.begin_read()?;
        let families = read.open_table(FAMILIES)?;
        let Some(head) = current_head(&families, identity.family)? else {
            return Ok(None);
        };
        if head.disambiguator != identity.disambiguator {
            // rustc cannot load a different StableCrateId or toolchain.
            // Avoid restoring an incompatible directory into its successor.
            return Ok(None);
        }
        // Resolve the current head and acquire its lease in one consistent
        // index snapshot, before eviction can remove the root.
        self.lookup_tree_in(head.tree, &read, pins)
    }

    /// Retain a verified imported session and advertise its replica stamp.
    /// Import alone never authorizes retiring the source's remote head.
    /// # Errors
    /// The tree is not a verified indexed local tree or storage failed.
    pub fn remember_incremental(
        &self,
        identity: IncrementalIdentity,
        generation: u64,
        tree: TreeLease,
    ) -> Result<()> {
        let _ = self.register_incremental(identity, generation, tree, None)?;
        Ok(())
    }

    /// Retain a completed compiler session and its retryable publication
    /// notice in the same transaction. Importing a seed advertises residency
    /// but does not supersede remote heads.
    /// # Errors
    /// The tree is not a verified indexed local tree or storage failed.
    pub fn publish_incremental(
        &self,
        identity: IncrementalIdentity,
        generation: u64,
        tree: TreeLease,
        predecessors: Vec<IncrementalPredecessor>,
    ) -> Result<Option<IncrementalSupersession>> {
        self.register_incremental(identity, generation, tree, Some(predecessors))
    }

    fn register_incremental(
        &self,
        identity: IncrementalIdentity,
        generation: u64,
        tree: TreeLease,
        predecessors: Option<Vec<IncrementalPredecessor>>,
    ) -> Result<Option<IncrementalSupersession>> {
        ensure!(
            tree.belongs_to(self) && tree.is_indexed(),
            "incremental head requires an indexed local tree"
        );
        let id = tree.id();
        let family = identity.family;
        let mutation = self.inner.lock_mutations()?;
        let write = self.inner.db.begin_write()?;
        // A single transaction updates the head and the invalidation list.
        // The reverse relation permits identical snapshots in several families.
        let mut announcement = None;
        let mut changes = super::space::ReclamationChanges::default();
        let superseded = {
            let mut index = HeadIndex::open(&write)?;
            let current = index.current(family)?;
            let previous_generation = index.watermark(family)?;
            let obsolete = if previous_generation.is_some_and(|previous| previous >= generation)
                || current.is_some_and(|head| head.generation >= generation)
            {
                // An older execution completed after a newer one. Its
                // private snapshot is not the active head.
                id
            } else {
                let head = Head {
                    tree: id,
                    disambiguator: identity.disambiguator,
                    generation,
                };
                changes.root(super::space::EvictionTarget::Tree(id));
                if let Some(previous) = current {
                    changes.root(super::space::EvictionTarget::Tree(previous.tree));
                }
                index.transition(family, current, Some(head))?;
                announcement = Some(replace_announcement(
                    &mut index.outbox,
                    identity,
                    head.stamp(self.inner.incremental_incarnation),
                    predecessors,
                )?);
                current.map_or(id, |previous| previous.tree)
            };
            changes.root(super::space::EvictionTarget::Tree(obsolete));
            index.retire_unreferenced(obsolete)?
        };
        {
            let mut generations = write.open_table(GENERATION)?;
            let previous = generations
                .get(0)?
                .context("missing incremental generation")?
                .value();
            if generation > previous {
                generations.insert(0, generation)?;
            }
        }
        self.inner.reclamation_changes.commit(write, changes)?;
        if announcement.is_some() {
            self.inner
                .incremental_announcements_pending
                .store(true, Ordering::Release);
        }
        drop(mutation);
        drop(tree);
        self.finish_incremental_retirement(superseded)?;
        Ok(announcement)
    }

    /// Cheap heartbeat hint; the durable outbox remains authoritative.
    #[must_use = "the heartbeat must convey pending incremental publications"]
    pub fn has_incremental_announcements(&self) -> bool {
        self.inner
            .incremental_announcements_pending
            .load(Ordering::Acquire)
    }

    /// Return one outstanding announcement, without discarding it.
    /// # Errors
    /// Local outbox read failed.
    pub fn incremental_announcement(&self) -> Result<Option<IncrementalSupersession>> {
        let mutation = self.inner.lock_mutations()?;
        let read = self.inner.db.begin_read()?;
        let outbox = read.open_table(OUTBOX)?;
        let result = outbox
            .iter()?
            .next()
            .transpose()?
            .map(|(_, record)| encoding().decode(record.value()))
            .transpose()?;
        if result.is_none() {
            self.inner
                .incremental_announcements_pending
                .store(false, Ordering::Release);
        }
        drop(outbox);
        drop(read);
        drop(mutation);
        Ok(result)
    }

    /// Discharge only the acknowledged incarnation. A delayed ACK must
    /// never remove a newer local compiler's publication notice.
    /// # Errors
    /// Local outbox write failed.
    pub fn ack_incremental_announcement(
        &self,
        family: ContentId,
        successor: IncrementalHead,
    ) -> Result<()> {
        let mutation = self.inner.lock_mutations()?;
        let write = self.inner.db.begin_write()?;
        let pending = {
            let mut outbox = write.open_table(OUTBOX)?;
            let current: Option<IncrementalSupersession> = outbox
                .get(&family.0)?
                .map(|record| encoding().decode(record.value()))
                .transpose()?;
            if current.is_some_and(|notice| notice.successor == successor) {
                outbox.remove(&family.0)?;
            }
            outbox.iter()?.next().transpose()?.is_some()
        };
        write.commit()?;
        self.inner
            .incremental_announcements_pending
            .store(pending, Ordering::Release);
        drop(mutation);
        Ok(())
    }

    /// Read only the current head incarnation, including incompatible revisions.
    /// # Errors
    /// Local metadata lookup failed.
    pub fn incremental_head(&self, family: ContentId) -> Result<Option<IncrementalHead>> {
        let read = self.inner.db.begin_read()?;
        let families = read.open_table(FAMILIES)?;
        Ok(current_head(&families, family)?
            .map(|head| head.stamp(self.inner.incremental_incarnation)))
    }

    /// Compare and retire an observed predecessor. A delayed or replayed
    /// message must not invalidate a different generation, including an
    /// identical tree republished by a newer execution.
    /// # Errors
    /// Local metadata or retirement failed.
    pub fn retire_incremental(&self, family: ContentId, expected: IncrementalHead) -> Result<bool> {
        let mutation = self.inner.lock_mutations()?;
        let write = self.inner.db.begin_write()?;
        let mut changes = super::space::ReclamationChanges::default();
        let obsolete = {
            let mut index = HeadIndex::open(&write)?;
            let Some(current) = index.current(family)? else {
                return Ok(false);
            };
            if current.stamp(self.inner.incremental_incarnation) != expected {
                return Ok(false);
            }
            changes.root(super::space::EvictionTarget::Tree(current.tree));
            index.transition(family, Some(current), None)?;
            index.retire_unreferenced(current.tree)?
        };
        self.inner.reclamation_changes.commit(write, changes)?;
        drop(mutation);
        self.finish_incremental_retirement(obsolete)?;
        Ok(true)
    }

    fn finish_incremental_retirement(&self, obsolete: Option<TreeId>) -> Result<()> {
        if let Some(obsolete) = obsolete {
            // Evict immediately if unleased; otherwise the durable retirement
            // queue will be retried by maintenance after the final pin drops.
            self.inner
                .incremental_retirement_pending
                .store(true, Ordering::Release);
            let result = self.evict_retired_incremental(obsolete);
            self.inner.space_wakeup.notify_one();
            result?;
        }
        Ok(())
    }

    pub(super) fn reclaim_retired_incremental(&self, limit: usize) -> Result<()> {
        if !self
            .inner
            .incremental_retirement_pending
            .load(Ordering::Acquire)
        {
            return Ok(());
        }
        let candidates = {
            let read = self.inner.db.begin_read()?;
            let retired = read.open_table(RETIRED)?;
            let mut candidates = Vec::new();
            for entry in retired.iter()? {
                if candidates.len() >= limit {
                    break;
                }
                let (tree, _) = entry?;
                let id = TreeId(*tree.value());
                if !self.inner.lock_pins()?.trees.contains_key(&id) {
                    candidates.push(id);
                }
            }
            candidates
        };
        for id in candidates {
            self.evict_retired_incremental(id)?;
        }
        // Serialize clearing the wakeup flag with new retirement publications.
        let _mutation = self.inner.lock_mutations()?;
        self.inner
            .incremental_retirement_pending
            .store(has_retired(&self.inner.db)?, Ordering::Release);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        ActionFingerprint, ActionMode, Artifact, BlobRef, ContentId, Eviction, ResultManifest,
    };
    use std::{collections::BTreeMap, fs, io::Read, path::Path};

    fn snapshot(store: &NativeStore, root: &Path, name: &str) -> Result<TreeLease> {
        fs::write(root.join("query-cache"), name)?;
        store.capture_tree(root)
    }

    #[test]
    fn supersession_reclaims_previous_state_preserving_pins_and_shared_blobs() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let root = temp.path().join("session");
        fs::create_dir(&root)?;
        fs::write(root.join("shared-object"), b"common work product")?;
        let location = temp.path().join("cas");
        let store = NativeStore::open(&location)?;
        let family = IncrementalIdentity {
            family: ContentId::of(b"compiler and crate"),
            disambiguator: ContentId::of(b"stable metadata"),
        };
        fs::write(root.join("obsolete-only"), b"obsolete data")?;
        let first = snapshot(&store, &root, "branch-a")?;
        let first_id = first.id();
        let first_blob = ContentId::of(b"branch-a");
        let shared = ContentId::of(b"common work product");
        // A result independently owns a blob in the superseded snapshot.
        let exact = store.publish(
            &ActionFingerprint {
                schema: "test".into(),
                components: BTreeMap::new(),
            },
            &ResultManifest {
                exit_code: 0,
                outputs: BTreeMap::from([(
                    "object".into(),
                    Artifact::File {
                        blob: BlobRef {
                            id: first_blob,
                            size: 8,
                        },
                        mode: None,
                    },
                )]),
                stdout: None,
                stderr: None,
            },
            vec![],
            ActionMode::Reuse,
        )?;
        fs::remove_file(root.join("obsolete-only"))?;
        store.remember_incremental(family, store.begin_incremental()?, first)?;
        let pinned = store
            .incremental_seed(family)?
            .context("missing initial session")?;
        let second = snapshot(&store, &root, "branch-b")?;
        let second_id = second.id();
        store.remember_incremental(family, store.begin_incremental()?, second)?;
        assert_eq!(
            store
                .incremental_seed(family)?
                .context("missing replacement")?
                .id(),
            second_id
        );
        let mut bytes = Vec::new();
        pinned.open_blob(first_blob)?.read_to_end(&mut bytes)?;
        assert_eq!(bytes, b"branch-a");
        store.maintain_space()?;
        assert!(store.lookup_tree(first_id)?.is_some());
        drop(pinned);
        // Retirement survives restart before the deferred pass.
        drop(store);
        let store = NativeStore::open(&location)?;
        store.maintain_space()?;
        store.collect_garbage(32)?;
        assert!(store.lookup_tree(first_id)?.is_none());
        assert_eq!(store.stats()?.blobs, 3);
        assert!(
            !store
                .inner
                .generated_blob_path(ContentId::of(b"obsolete data"))
                .exists()
        );
        let exact = store
            .lookup(exact.action)?
            .context("supersession removed exact result")?;
        bytes.clear();
        exact.open_blob(first_blob)?.read_to_end(&mut bytes)?;
        assert_eq!(bytes, b"branch-a");
        let seed = store
            .incremental_seed(family)?
            .context("replacement lost after restart")?;
        assert_eq!(seed.id(), second_id);
        bytes.clear();
        seed.open_blob(shared)?.read_to_end(&mut bytes)?;
        assert_eq!(bytes, b"common work product");
        Ok(())
    }

    #[test]
    fn remote_retirement_prevents_stale_completion_and_replayed_deletion() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let root = temp.path().join("session");
        fs::create_dir(&root)?;
        let location = temp.path().join("cas");
        let store = NativeStore::open(&location)?;
        let identity = IncrementalIdentity {
            family: ContentId::of(b"logical crate"),
            disambiguator: ContentId::of(b"compiler"),
        };
        let older = store.begin_incremental()?;
        let first = snapshot(&store, &root, "published")?;
        let manifest = first.manifest().clone();
        let blob = *first.blobs().keys().next().context("missing query cache")?;
        let first_id = first.id();
        store.remember_incremental(identity, store.begin_incremental()?, first)?;
        let observed = store
            .incremental_head(identity.family)?
            .context("missing head")?;
        assert_eq!(observed.tree, first_id);
        let pin = store
            .incremental_seed(identity)?
            .context("missing leased snapshot")?;
        assert!(store.retire_incremental(identity.family, observed)?);
        assert!(store.incremental_seed(identity)?.is_none());
        let mut bytes = Vec::new();
        pin.open_blob(blob)?.read_to_end(&mut bytes)?;
        assert_eq!(bytes, b"published");
        let stale = snapshot(&store, &root, "older execution")?;
        let stale_id = stale.id();
        store.remember_incremental(identity, older, stale)?;
        assert!(store.incremental_head(identity.family)?.is_none());
        assert!(store.lookup_tree(stale_id)?.is_none());

        // Reinstall exactly the same tree bytes with a new generation.
        let again = store.publish_tree_pinned(&manifest, Vec::new())?;
        assert_eq!(again.id(), first_id);
        store.remember_incremental(identity, store.begin_incremental()?, again)?;
        let current = store
            .incremental_head(identity.family)?
            .context("missing new head")?;
        assert_ne!(observed.generation, current.generation);
        assert!(!store.retire_incremental(identity.family, observed)?);
        assert_eq!(store.incremental_head(identity.family)?, Some(current));
        drop(pin);
        drop(store);
        let store = NativeStore::open(&location)?;
        assert!(!store.retire_incremental(identity.family, observed)?);
        assert_eq!(store.incremental_head(identity.family)?, Some(current));
        assert!(store.retire_incremental(identity.family, current)?);
        assert!(store.incremental_head(identity.family)?.is_none());
        Ok(())
    }

    #[test]
    fn incremental_outbox_survives_restart_and_merges_undelivered_predecessors() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let root = temp.path().join("session");
        fs::create_dir(&root)?;
        let identity = IncrementalIdentity {
            family: ContentId::of(b"crate"),
            disambiguator: ContentId::of(b"compiler"),
        };
        let location = temp.path().join("cas");
        let store = NativeStore::open(&location)?;
        let remote = NativeStore::open(&temp.path().join("remote"))?;
        fs::write(root.join("query-cache"), b"remote first")?;
        remote.remember_incremental(
            identity,
            remote.begin_incremental()?,
            remote.capture_tree(&root)?,
        )?;
        let prior = IncrementalPredecessor {
            worker: crate::PeerId::from_digest([2; 32]),
            head: remote
                .incremental_head(identity.family)?
                .context("missing remote head")?,
        };
        fs::write(root.join("query-cache"), b"first")?;
        let first = store
            .publish_incremental(
                identity,
                store.begin_incremental()?,
                store.capture_tree(&root)?,
                vec![prior],
            )?
            .context("missing first notice")?;
        fs::write(root.join("query-cache"), b"remote second")?;
        remote.remember_incremental(
            identity,
            remote.begin_incremental()?,
            remote.capture_tree(&root)?,
        )?;
        let other = IncrementalPredecessor {
            worker: crate::PeerId::from_digest([3; 32]),
            head: remote
                .incremental_head(identity.family)?
                .context("missing second remote head")?,
        };
        fs::write(root.join("query-cache"), b"second")?;
        let second = store
            .publish_incremental(
                identity,
                store.begin_incremental()?,
                store.capture_tree(&root)?,
                vec![other],
            )?
            .context("missing second notice")?;
        assert!(store.has_incremental_announcements());
        store.ack_incremental_announcement(identity.family, first.successor)?;
        assert_eq!(store.incremental_announcement()?, Some(second.clone()));
        drop(store);
        let reopened = NativeStore::open(&location)?;
        assert!(reopened.has_incremental_announcements());
        let outstanding = reopened
            .incremental_announcement()?
            .context("outbox lost on restart")?;
        assert_eq!(outstanding.successor, second.successor);
        assert_eq!(outstanding.predecessors, vec![prior, other]);
        reopened.ack_incremental_announcement(identity.family, second.successor)?;
        assert!(!reopened.has_incremental_announcements());
        assert!(reopened.incremental_announcement()?.is_none());
        assert_eq!(
            reopened.incremental_head(identity.family)?,
            Some(second.successor)
        );
        Ok(())
    }

    #[test]
    fn tree_eviction_retires_every_family_and_preserves_generation_watermarks() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let root = temp.path().join("session");
        fs::create_dir(&root)?;
        let location = temp.path().join("cas");
        let store = NativeStore::open(&location)?;
        let identity = |family: &[u8]| IncrementalIdentity {
            family: ContentId::of(family),
            disambiguator: ContentId::of(b"compiler"),
        };
        let a = identity(b"a");
        let b = identity(b"b");
        let other = identity(b"other");
        let stale_a = store.begin_incremental()?;
        let stale_b = store.begin_incremental()?;
        let shared = snapshot(&store, &root, "shared")?;
        let id = shared.id();
        store.remember_incremental(a, store.begin_incremental()?, shared)?;
        store.remember_incremental(
            b,
            store.begin_incremental()?,
            store.lookup_tree(id)?.context("missing shared tree")?,
        )?;
        let remaining = store
            .publish_incremental(
                other,
                store.begin_incremental()?,
                snapshot(&store, &root, "other")?,
                vec![],
            )?
            .context("missing unrelated notice")?;
        assert!(matches!(store.evict_tree(id)?, Eviction::Removed { .. }));
        assert!(store.incremental_head(a.family)?.is_none());
        assert!(store.incremental_head(b.family)?.is_none());
        assert_eq!(store.incremental_announcement()?, Some(remaining.clone()));
        drop(store);
        let store = NativeStore::open(&location)?;
        for (family, generation, content) in [(a, stale_a, "stale-a"), (b, stale_b, "stale-b")] {
            let stale = snapshot(&store, &root, content)?;
            let id = stale.id();
            store.remember_incremental(family, generation, stale)?;
            assert!(store.incremental_head(family.family)?.is_none());
            assert!(store.lookup_tree(id)?.is_none());
        }
        assert_eq!(store.incremental_announcement()?, Some(remaining.clone()));
        assert_eq!(
            store.incremental_head(other.family)?,
            Some(remaining.successor)
        );
        Ok(())
    }

    #[test]
    fn retirement_stamp_cannot_cross_cas_reset() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let root = temp.path().join("session");
        fs::create_dir(&root)?;
        fs::write(root.join("query-cache"), b"same state")?;
        let identity = IncrementalIdentity {
            family: ContentId::of(b"crate"),
            disambiguator: ContentId::of(b"compiler"),
        };
        let location = temp.path().join("cas");
        let store = NativeStore::open(&location)?;
        store.remember_incremental(
            identity,
            store.begin_incremental()?,
            store.capture_tree(&root)?,
        )?;
        let original = store
            .incremental_head(identity.family)?
            .context("missing old head")?;
        drop(store);
        let reopened = NativeStore::open(&location)?;
        assert_eq!(reopened.incremental_head(identity.family)?, Some(original));
        drop(reopened);
        let fresh = NativeStore::open(&temp.path().join("replacement-cas"))?;
        fresh.remember_incremental(
            identity,
            fresh.begin_incremental()?,
            fresh.capture_tree(&root)?,
        )?;
        let replacement = fresh
            .incremental_head(identity.family)?
            .context("missing replacement head")?;
        assert_eq!(replacement.tree, original.tree);
        assert_eq!(replacement.generation, original.generation);
        assert_ne!(replacement.incarnation, original.incarnation);
        assert!(!fresh.retire_incremental(identity.family, original)?);
        assert_eq!(fresh.incremental_head(identity.family)?, Some(replacement));
        Ok(())
    }

    #[test]
    fn changed_disambiguator_supersedes_but_never_restores_incompatible_tree() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let root = temp.path().join("session");
        fs::create_dir(&root)?;
        let store = NativeStore::open(&temp.path().join("cas"))?;
        let old = IncrementalIdentity {
            family: ContentId::of(b"crate family"),
            disambiguator: ContentId::of(b"old stable crate ID"),
        };
        let new = IncrementalIdentity {
            disambiguator: ContentId::of(b"new stable crate ID"),
            ..old
        };
        let first = snapshot(&store, &root, "old revision")?;
        let first_id = first.id();
        store.remember_incremental(old, store.begin_incremental()?, first)?;
        assert!(store.incremental_seed(new)?.is_none());
        assert!(store.incremental_seed(old)?.is_some());
        let next = snapshot(&store, &root, "new revision")?;
        let next_id = next.id();
        store.remember_incremental(new, store.begin_incremental()?, next)?;
        assert!(store.lookup_tree(first_id)?.is_none());
        assert!(store.incremental_seed(old)?.is_none());
        assert_eq!(
            store
                .incremental_seed(new)?
                .context("missing replacement")?
                .id(),
            next_id
        );
        Ok(())
    }

    #[test]
    fn stale_completion_and_shared_head_do_not_delete_current_state() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let root = temp.path().join("session");
        fs::create_dir(&root)?;
        let store = NativeStore::open(&temp.path().join("cas"))?;
        let a = IncrementalIdentity {
            family: ContentId::of(b"family-a"),
            disambiguator: ContentId::of(b"stable metadata"),
        };
        let b = IncrementalIdentity {
            family: ContentId::of(b"family-b"),
            disambiguator: ContentId::of(b"stable metadata"),
        };
        let first = snapshot(&store, &root, "first")?;
        let first_id = first.id();
        store.remember_incremental(a, store.begin_incremental()?, first)?;
        store.remember_incremental(
            b,
            store.begin_incremental()?,
            store
                .lookup_tree(first_id)?
                .context("missing shared head")?,
        )?;
        let older = store.begin_incremental()?;
        let newer = store.begin_incremental()?;
        let next = snapshot(&store, &root, "next")?;
        let next_id = next.id();
        store.remember_incremental(a, newer, next)?;
        let stale = snapshot(&store, &root, "stale")?;
        let stale_id = stale.id();
        store.remember_incremental(a, older, stale)?;
        assert!(store.lookup_tree(stale_id)?.is_none());
        assert_eq!(
            store.incremental_seed(a)?.context("missing new head")?.id(),
            next_id
        );
        assert_eq!(
            store
                .incremental_seed(b)?
                .context("missing shared head")?
                .id(),
            first_id
        );
        store.remember_incremental(
            b,
            store.begin_incremental()?,
            store.lookup_tree(next_id)?.context("missing next head")?,
        )?;
        assert!(store.lookup_tree(first_id)?.is_none());
        // A retired but pinned snapshot can become current again. The old
        // invalidation must not remove this newly published head.
        let pin = store.incremental_seed(a)?.context("missing head")?;
        let replacement = snapshot(&store, &root, "replacement")?;
        let replacement_id = replacement.id();
        store.remember_incremental(a, store.begin_incremental()?, replacement)?;
        store.remember_incremental(
            b,
            store.begin_incremental()?,
            store
                .lookup_tree(replacement_id)?
                .context("missing replacement")?,
        )?;
        store.remember_incremental(
            a,
            store.begin_incremental()?,
            store
                .lookup_tree(next_id)?
                .context("missing pinned predecessor")?,
        )?;
        drop(pin);
        store.maintain_space()?;
        assert_eq!(
            store
                .incremental_seed(a)?
                .context("reactivated head was deleted")?
                .id(),
            next_id
        );
        store.remember_incremental(
            b,
            store.begin_incremental()?,
            store
                .lookup_tree(next_id)?
                .context("missing reactivated tree")?,
        )?;
        assert!(store.lookup_tree(replacement_id)?.is_none());
        assert!(matches!(
            store.evict_tree(next_id)?,
            Eviction::Removed { .. }
        ));
        assert!(store.incremental_seed(a)?.is_none());
        assert!(store.incremental_seed(b)?.is_none());
        Ok(())
    }
}
