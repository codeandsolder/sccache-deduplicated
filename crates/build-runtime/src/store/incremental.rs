//! One replaceable advisory Rust session per compatible family on this node.
//! Superseded roots are retired durably; ordinary CAS leases protect readers.
use anyhow::{Context, Result, ensure};
use bincode::Options;
use redb::{
    Database, MultimapTableDefinition, ReadableDatabase, ReadableMultimapTable, ReadableTable,
    TableDefinition, WriteTransaction,
};
use serde::{Deserialize, Serialize};
use std::sync::atomic::Ordering;

use super::{NativeStore, TREE_PACKAGES, encoding};
use crate::{TreeId, TreeLease, incremental::IncrementalIdentity};

const FAMILIES: TableDefinition<'static, &[u8; 32], &[u8]> =
    TableDefinition::new("rust_incremental_heads");
pub(super) const TREE_FAMILIES: MultimapTableDefinition<'static, &[u8; 32], &[u8; 32]> =
    MultimapTableDefinition::new("rust_incremental_tree_families");
const RETIRED: TableDefinition<'static, &[u8; 32], ()> =
    TableDefinition::new("rust_incremental_retired");
const GENERATION: TableDefinition<'static, u8, u64> =
    TableDefinition::new("rust_incremental_generation");

#[derive(Clone, Copy, Serialize, Deserialize)]
struct Head {
    tree: TreeId,
    disambiguator: crate::ContentId,
    generation: u64,
}

pub(super) fn initialize(write: &WriteTransaction) -> Result<()> {
    write.open_table(FAMILIES)?;
    write.open_multimap_table(TREE_FAMILIES)?;
    write.open_table(RETIRED)?;
    let mut generations = write.open_table(GENERATION)?;
    if generations.get(0)?.is_none() {
        generations.insert(0, 0)?;
    }
    Ok(())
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
    let mut reverse = write.open_multimap_table(TREE_FAMILIES)?;
    let mut families = write.open_table(FAMILIES)?;
    for family in reverse.remove_all(&tree.0)? {
        let family = *family?.value();
        let head: Head = encoding().deserialize(
            families
                .get(&family)?
                .context("missing incremental head")?
                .value(),
        )?;
        ensure!(head.tree == tree, "inconsistent incremental head index");
        families.remove(&family)?;
    }
    write.open_table(RETIRED)?.remove(&tree.0)?;
    Ok(())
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
        let Some(value) = families.get(&identity.family.0)? else {
            return Ok(None);
        };
        let head: Head = encoding().deserialize(value.value())?;
        if head.disambiguator != identity.disambiguator {
            // rustc cannot load a different StableCrateId or toolchain.
            // Avoid restoring an incompatible directory into its successor.
            return Ok(None);
        }
        // Resolve the current head and acquire its lease in one consistent
        // index snapshot, before eviction can remove the root.
        self.lookup_tree_in(head.tree, &read, pins)
    }

    /// Commit a verified replacement session and retire obsolete roots.
    /// # Errors
    /// The tree is not a verified indexed local tree or storage failed.
    pub fn remember_incremental(
        &self,
        identity: IncrementalIdentity,
        generation: u64,
        tree: TreeLease,
    ) -> Result<()> {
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
        let superseded = {
            let mut families = write.open_table(FAMILIES)?;
            let mut reverse = write.open_multimap_table(TREE_FAMILIES)?;
            let mut retired = write.open_table(RETIRED)?;
            let current = families
                .get(&family.0)?
                .map(|value| encoding().deserialize::<Head>(value.value()))
                .transpose()?;
            let obsolete = if current.is_some_and(|head| head.generation >= generation) {
                // An older execution completed after a newer one. Its
                // private snapshot is not the active head.
                id
            } else {
                let previous = current.map(|head| head.tree);
                if let Some(previous) = previous {
                    ensure!(
                        reverse.remove(&previous.0, &family.0)?,
                        "missing incremental reverse reference"
                    );
                }
                families.insert(
                    &family.0,
                    encoding()
                        .serialize(&Head {
                            tree: id,
                            disambiguator: identity.disambiguator,
                            generation,
                        })?
                        .as_slice(),
                )?;
                reverse.insert(&id.0, &family.0)?;
                retired.remove(&id.0)?;
                previous.unwrap_or(id)
            };
            if reverse.get(&obsolete.0)?.is_empty() {
                retired.insert(&obsolete.0, ())?;
                Some(obsolete)
            } else {
                None
            }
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
        write.commit()?;
        if superseded.is_some() {
            self.inner
                .incremental_retirement_pending
                .store(true, Ordering::Release);
        }
        drop(mutation);
        drop(tree);
        if let Some(obsolete) = superseded {
            // Evict immediately if unleased; otherwise the durable retirement
            // queue will be retried by maintenance after the final pin drops.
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
                .blob_path(ContentId::of(b"obsolete data"))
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
