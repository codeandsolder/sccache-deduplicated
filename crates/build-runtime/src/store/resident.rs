//! Worker-resident immutable execution state. The durable CAS remains the
//! authority; memo entries are weak references to already pinned content,
//! and only the bounded read-only view cache owns idle leases.

use std::{
    collections::{BTreeMap, VecDeque},
    path::{Path, PathBuf},
    sync::{Arc, Mutex, Weak},
};

use anyhow::{Context, Result, anyhow, ensure};

use super::{
    NativeStore, UploadReservation,
    trees::{MountedTree, ReadOnlyView, TreeLease, plan_overlays},
};
use crate::{BlobRef, ContentId, ExecutionRoot, TreeId};

/// The resident portion of an admitted input closure.
///
/// Complete trees protect all their blobs; the remaining partial closure has its
/// own reservation until the worker has acquired the missing trees.
pub struct ResidentInputs {
    trees: BTreeMap<TreeId, Arc<TreeLease>>,
    blobs: UploadReservation,
}

impl ResidentInputs {
    #[must_use = "missing inputs must be acquired before execution"]
    pub fn missing(&self) -> &[BlobRef] {
        self.blobs.missing()
    }

    /// Return the already pinned immutable tree without another store lookup.
    #[must_use = "the resident lease pins verified input content"]
    pub fn tree(&self, id: TreeId) -> Option<Arc<TreeLease>> {
        self.trees.get(&id).cloned()
    }
}

impl NativeStore {
    /// Pin complete resident trees and reserve only the input blobs not
    /// already covered by those leases. No redundant disk probe or
    /// per-blob pin is needed for a verified immutable tree.
    /// # Errors
    /// Returns an error for inconsistent lengths or store failure.
    pub fn reserve_resident_inputs(
        &self,
        trees: impl IntoIterator<Item = TreeId>,
        mut uncovered: BTreeMap<ContentId, u64>,
    ) -> Result<ResidentInputs> {
        let mut leases = BTreeMap::new();
        for id in trees {
            if let Some(tree) = self.lookup_shared_tree(id)? {
                for (id, &size) in tree.blobs() {
                    if let Some(expected) = uncovered.remove(id) {
                        ensure!(size == expected, "inconsistent admitted content length");
                    }
                }
                leases.insert(id, tree);
            }
        }
        let blobs = self.reserve_blobs(&uncovered)?;
        Ok(ResidentInputs {
            trees: leases,
            blobs,
        })
    }
}

const MAX_CACHED_TREE_MOUNTS: usize = 16;
type WeakMemo<K, V> = super::memo::Slots<K, Mutex<Weak<V>>>;

#[derive(Default)]
struct ViewCache {
    entries: BTreeMap<TreeId, Arc<ReadOnlyView>>,
    order: VecDeque<TreeId>,
}

impl ViewCache {
    fn touch(&mut self, key: TreeId) {
        if self.entries.contains_key(&key) {
            self.order.retain(|other| *other != key);
            self.order.push_back(key);
        }
    }

    fn retain(&mut self, key: TreeId, view: Arc<ReadOnlyView>) -> Option<Arc<ReadOnlyView>> {
        // A per-identity flight guarantees that an existing value is the
        // same view. Dropping the redundant Arc cannot destroy the view.
        self.entries.entry(key).or_insert(view);
        self.touch(key);
        if self.entries.len() > MAX_CACHED_TREE_MOUNTS {
            self.order
                .pop_front()
                .and_then(|id| self.entries.remove(&id))
        } else {
            None
        }
    }

    fn retire_idle(&mut self, only: Option<TreeId>) -> Vec<Arc<ReadOnlyView>> {
        let unused: Vec<_> = self
            .entries
            .iter()
            .filter_map(|(&id, view)| {
                (Arc::strong_count(view) == 1
                    && only.is_none_or(|target| id == target || view.lease().holds_tree(target)))
                .then_some(id)
            })
            .collect();
        let retired = unused
            .iter()
            .filter_map(|id| self.entries.remove(id))
            .collect();
        self.order.retain(|key| !unused.contains(key));
        retired
    }
}

#[derive(Default)]
pub(super) struct ResidentRuntime {
    recipes: WeakMemo<ContentId, TreeLease>,
    views: WeakMemo<TreeId, ReadOnlyView>,
    retained: Mutex<ViewCache>,
}

impl ResidentRuntime {
    pub(super) fn recipe(
        &self,
        store: &NativeStore,
        root: &ExecutionRoot,
        inputs: &BTreeMap<TreeId, Arc<TreeLease>>,
        check: &mut crate::Checkpoint<'_>,
    ) -> Result<Arc<TreeLease>> {
        // Even a memo hit must be backed by this action's authorized
        // constituent leases, and the declared composed digest must match.
        for layer in &root.recipe.layers {
            check()?;
            let lease = inputs
                .get(&layer.tree)
                .context("resident recipe input missing")?;
            ensure!(
                lease.belongs_to(store) && lease.id() == layer.tree,
                "resident recipe input mismatch"
            );
        }
        let slot = self.recipes.weak_slot(root.recipe.fingerprint()?)?;
        let mut memo = crate::checkpoint::lock(&slot, check)?;
        if let Some(lease) = memo.upgrade() {
            drop(memo);
            root.verify(lease.id())?;
            return Ok(lease);
        }
        let lease = Arc::new(store.compose_leased_recipe(&root.recipe, inputs)?);
        check()?;
        root.verify(lease.id())?;
        *memo = Arc::downgrade(&lease);
        drop(memo);
        Ok(lease)
    }

    fn retain(&self, key: TreeId, view: Arc<ReadOnlyView>) -> Result<()> {
        let retired = self
            .retained
            .lock()
            .map_err(|_| anyhow!("resident view cache lock poisoned"))?
            .retain(key, view);
        // FUSE unmount/join can be slow.
        drop(retired);
        Ok(())
    }

    pub(super) fn mount(
        &self,
        max_overlays: usize,
        lease: Arc<TreeLease>,
        persistent: &Path,
        scratch: &Path,
        protected: &[PathBuf],
        check: &mut crate::Checkpoint<'_>,
    ) -> Result<MountedTree> {
        let key = lease.id();
        let slot = self.views.weak_slot(key)?;
        let mut memo = crate::checkpoint::lock(&slot, check)?;
        if let Some(view) = memo.upgrade() {
            drop(memo);
            self.retain(key, Arc::clone(&view))?;
            return Ok(MountedTree::from_view(view, scratch));
        }

        // Snapshot only the immutable references under the cache lock.
        // Diffing large manifests and all disk/FUSE work happen outside it.
        let candidates = if max_overlays == 0 {
            Vec::new()
        } else {
            self.retained
                .lock()
                .map_err(|_| anyhow!("resident view cache lock poisoned"))?
                .entries
                .iter()
                .map(|(&id, view)| (id, Arc::downgrade(view)))
                .collect::<Vec<_>>()
        };
        let mut best: Option<(TreeId, Arc<ReadOnlyView>, super::trees::OverlayPlan)> = None;
        for (id, candidate) in candidates {
            check()?;
            let Some(view) = candidate.upgrade() else {
                continue;
            };
            let Some(plan) = plan_overlays(view.manifest(), lease.manifest(), protected) else {
                continue;
            };
            if plan.files.len().saturating_add(plan.directories.len()) > max_overlays
                || plan.materialized_entries >= lease.manifest().entries.len().div_ceil(2)
            {
                continue;
            }
            if best.as_ref().is_none_or(|(_, _, previous)| {
                plan.materialized_entries < previous.materialized_entries
            }) {
                // A nonempty overlay has at least one target entry. Since
                // identities are sorted, this also preserves the tie break.
                let optimal = plan.materialized_entries == 1;
                best = Some((id, view, plan));
                if optimal {
                    break;
                }
            }
        }
        if let Some((base_id, view, plan)) = best {
            // Overlays are private per action, not published as resident
            // views. There is no shared construction left to serialize.
            drop(memo);
            self.retained
                .lock()
                .map_err(|_| anyhow!("resident view cache lock poisoned"))?
                .touch(base_id);
            let mut mounted = MountedTree::from_view(view, scratch);
            let overlay = lease.materialize_overlays(&plan, scratch, check)?;
            let stats = overlay.stats;
            mounted.attach_overlays(overlay);
            log::debug!(
                "native CAS reused immutable tree {base_id:?} with {} changed files, {} changed subtrees, {} block clones, {} copied bytes",
                plan.files.len(),
                plan.directories.len(),
                stats.cloned_files,
                stats.copied_bytes,
            );
            return Ok(mounted);
        }

        let view = Arc::new(ReadOnlyView::mount_fuse(lease, persistent, check)?);
        check()?;
        *memo = Arc::downgrade(&view);
        drop(memo);
        self.retain(key, Arc::clone(&view))?;
        Ok(MountedTree::from_view(view, scratch))
    }

    pub(super) fn drop_idle(&self, only: Option<TreeId>) -> Result<()> {
        let retired = self
            .retained
            .lock()
            .map_err(|_| anyhow!("resident view cache lock poisoned"))?
            .retire_idle(only);
        drop(retired);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Eviction, TreeMetadata, TreeRecipe, TreeTimestamp};
    use std::{fs, sync::Barrier};

    #[test]
    fn resident_tree_leases_are_shared_but_do_not_prevent_eviction() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let source = directory.path().join("source");
        fs::create_dir(&source)?;
        fs::write(source.join("input"), b"resident input")?;
        let store = NativeStore::open(&directory.path().join("store"))?;
        let original = store.capture_tree(&source)?;
        let id = original.id();
        let first = store.lookup_shared_tree(id)?.context("resident tree")?;
        drop(original);
        let second = store.lookup_shared_tree(id)?.context("resident tree")?;
        assert_eq!(first.id(), second.id());
        assert_eq!(first.manifest(), second.manifest());
        assert!(Arc::ptr_eq(&first, &second));
        assert_eq!(store.evict_tree(id)?, Eviction::Pinned);
        drop(first);
        assert_eq!(store.evict_tree(id)?, Eviction::Pinned);
        drop(second);
        assert!(matches!(store.evict_tree(id)?, Eviction::Removed { .. }));
        assert!(store.lookup_shared_tree(id)?.is_none());
        Ok(())
    }

    #[test]
    fn assignment_reserves_only_blobs_not_covered_by_complete_trees() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let source = directory.path().join("source");
        fs::create_dir(&source)?;
        let bytes = b"resident input";
        fs::write(source.join("input"), bytes)?;
        let store = NativeStore::open(&directory.path().join("store"))?;
        let lease = store.capture_tree(&source)?;
        let id = lease.id();
        let blob = ContentId::of(bytes);
        let missing = ContentId::of(b"missing");
        let length = u64::try_from(bytes.len())?;
        let inputs = BTreeMap::from([(blob, length), (missing, 7)]);
        let pins = store.reserve_resident_inputs([id], inputs)?;
        assert_eq!(
            pins.missing(),
            &[BlobRef {
                id: missing,
                size: 7
            }]
        );
        assert!(
            store
                .reserve_resident_inputs([id], BTreeMap::from([(blob, length + 1)]))
                .is_err()
        );
        drop(lease);
        assert_eq!(store.evict_tree(id)?, Eviction::Pinned);
        drop(pins);
        assert!(matches!(store.evict_tree(id)?, Eviction::Removed { .. }));
        Ok(())
    }

    #[test]
    fn composed_view_singleflight_and_constituent_eviction() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let source = directory.path().join("source");
        fs::create_dir(&source)?;
        fs::write(source.join("compiler"), b"toolchain")?;
        let store = NativeStore::open(&directory.path().join("store"))?;
        let captured = store.capture_tree(&source)?;
        let input = store
            .lookup_shared_tree(captured.id())?
            .context("resident input")?;
        drop(captured);
        let id = input.id();
        let recipe = TreeRecipe::union(
            TreeMetadata {
                mode: 0o755,
                modified: TreeTimestamp {
                    seconds: 1,
                    nanoseconds: 0,
                },
            },
            [id],
        );
        let root = ExecutionRoot {
            id: recipe
                .compose(&BTreeMap::from([(id, input.manifest())]))?
                .id()?,
            recipe,
        };
        let inputs = BTreeMap::from([(id, input)]);
        let first = store.resident_recipe(&root, &inputs, &mut || Ok(()))?;
        let second = store.resident_recipe(&root, &inputs, &mut || Ok(()))?;
        assert_eq!(first.id(), root.id);
        assert_eq!(first.manifest(), second.manifest());
        let mut forged = root.clone();
        forged.id = TreeId([0; 32]);
        assert!(
            store
                .resident_recipe(&forged, &inputs, &mut || Ok(()))
                .is_err()
        );
        assert!(
            store
                .resident_recipe(&root, &BTreeMap::new(), &mut || Ok(()))
                .is_err()
        );
        let barrier = Barrier::new(4);
        let views = std::thread::scope(|scope| {
            let handles = (0..4)
                .map(|_| {
                    scope.spawn(|| {
                        barrier.wait();
                        store.mount_tree_protected(
                            usize::MAX,
                            Arc::clone(&first),
                            directory.path(),
                            &[],
                            &mut || Ok(()),
                        )
                    })
                })
                .collect::<Vec<_>>();
            handles
                .into_iter()
                .map(|handle| handle.join().expect("mount worker"))
                .collect::<Result<Vec<_>>>()
        })?;
        let path = views[0].root().to_owned();
        assert!(views.iter().all(|view| view.root() == path));
        assert_eq!(fs::read(path.join("compiler"))?, b"toolchain");
        assert_eq!(store.evict_tree(id)?, Eviction::Pinned);
        drop(views);
        drop(first);
        drop(second);
        drop(inputs);
        assert!(matches!(store.evict_tree(id)?, Eviction::Removed { .. }));
        assert!(!path.exists());
        Ok(())
    }
}
