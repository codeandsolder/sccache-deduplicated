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
    demand: crate::analytics::InputResidency,
}

impl ResidentInputs {
    #[must_use = "missing inputs must be acquired before execution"]
    pub fn missing(&self) -> &[BlobRef] {
        self.blobs.missing()
    }

    /// Exact initial distinct-content residency, before any input transfer.
    #[must_use = "the initial observation measures distinct-content residency"]
    pub const fn demand(&self) -> crate::analytics::InputResidency {
        self.demand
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
        let requested_objects = u64::try_from(uncovered.len())?;
        let requested_bytes = uncovered.values().copied().map(u128::from).sum();
        let mut leases = BTreeMap::new();
        for id in trees {
            if let Some(tree) = self.lookup_shared_tree(id)? {
                leases.insert(id, tree);
            }
        }
        // Both the declaration and each verified resident closure are
        // sorted. Remove resident extents in one merge rather than doing
        // one BTreeMap deletion per SDK object.
        if !leases.is_empty() && !uncovered.is_empty() {
            let mut resident =
                crate::merge_blob_maps(leases.values().map(|tree| tree.blobs())).peekable();
            let mut consistent = true;
            uncovered.retain(|id, expected| {
                while resident.peek().is_some_and(|(key, _)| *key < id) {
                    let _ = resident.next();
                }
                if let Some((_, size)) = resident.next_if(|(key, _)| *key == id) {
                    consistent &= *size == *expected;
                    false
                } else {
                    true
                }
            });
            ensure!(consistent, "inconsistent admitted content length");
        }
        let blobs = self.reserve_blobs(&uncovered)?;
        let missing_objects = u64::try_from(blobs.missing().len())?;
        let missing_bytes = blobs
            .missing()
            .iter()
            .map(|blob| u128::from(blob.size))
            .sum();
        Ok(ResidentInputs {
            trees: leases,
            blobs,
            demand: crate::analytics::InputResidency {
                requested_objects,
                requested_bytes,
                missing_objects,
                missing_bytes,
            },
        })
    }

    /// Observe a completed foreground staging closure, once per distinct
    /// content ID. Unlike tree lookup/publication or a speculative replica,
    /// the caller has actually admitted these bytes for execution.
    /// # Errors
    /// A lease belongs to another store or the usage lock is unavailable.
    pub fn record_input_demand<'a>(
        &self,
        trees: impl IntoIterator<Item = &'a TreeLease>,
    ) -> Result<()> {
        self.observe_input_closure(trees, |pins, id, observed, generation| {
            pins.touch_blob(id, super::space::DemandKind::Input, observed, generation);
        })
    }

    /// Observe successful compilation while the input closure is still leased.
    /// Witness updates are deferred to the normal usage checkpoint or collection.
    /// # Errors
    /// Returns an error for a foreign input lease or poisoned usage lock.
    pub fn record_successful_input_demand<'a>(
        &self,
        trees: impl IntoIterator<Item = &'a TreeLease>,
    ) -> Result<()> {
        let mut unseen = Vec::new();
        for tree in trees {
            ensure!(tree.belongs_to(self), "foreign input demand lease");
            if !tree.successful_input_observed() {
                unseen.push(tree);
            }
        }
        self.observe_input_closure(unseen.iter().copied(), super::Pins::touch_successful_input)?;
        for tree in unseen {
            tree.mark_successful_input();
        }
        Ok(())
    }

    fn observe_input_closure<'a>(
        &self,
        trees: impl IntoIterator<Item = &'a TreeLease>,
        observe: impl Fn(&mut super::Pins, ContentId, u64, u64),
    ) -> Result<()> {
        let maps = trees
            .into_iter()
            .map(|tree| {
                ensure!(tree.belongs_to(self), "foreign input demand lease");
                Ok(tree.blobs())
            })
            .collect::<Result<Vec<_>>>()?;
        let observed = super::space::now_ms();
        let mut ids = crate::merge_blob_maps(maps).map(|(&id, _)| id).peekable();
        while ids.peek().is_some() {
            let mut pins = self.inner.lock_pins()?;
            for id in ids.by_ref().take(256) {
                // The input closure remains leased for the whole observation.
                observe(&mut pins, id, observed, self.inner.demand_generation);
            }
        }
        Ok(())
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
            pins.demand(),
            crate::analytics::InputResidency {
                requested_objects: 2,
                requested_bytes: u128::from(length) + 7,
                missing_objects: 1,
                missing_bytes: 7,
            }
        );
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
    fn overlapping_resident_trees_preserve_exact_missing_inputs_and_demand() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let store = NativeStore::open(directory.path())?;
        let make_tree = |name: &str, unique: &[u8]| -> Result<_> {
            let path = tempfile::tempdir()?;
            fs::write(path.path().join("shared"), b"common SDK input")?;
            fs::write(path.path().join(name), unique)?;
            store.capture_tree(path.path())
        };
        let a = make_tree("a", b"first")?;
        let b = make_tree("b", b"second")?;
        let a = store.lookup_shared_tree(a.id())?.context("resident a")?;
        let b = store.lookup_shared_tree(b.id())?.context("resident b")?;
        let common = ContentId::of(b"common SDK input");
        let missing = ContentId::of(b"missing");
        let mut requested = BTreeMap::from([(missing, 7)]);
        requested.extend(a.blobs());
        requested.extend(b.blobs());
        let pins = store.reserve_resident_inputs([a.id(), b.id()], requested.clone())?;
        assert_eq!(
            pins.missing(),
            &[BlobRef {
                id: missing,
                size: 7
            }]
        );
        assert_eq!(pins.demand().requested_objects, 4);
        requested.insert(common, 1000);
        assert!(
            store
                .reserve_resident_inputs([a.id(), b.id()], requested)
                .is_err()
        );
        for _ in 0..3 {
            store.record_input_demand([a.as_ref(), b.as_ref(), a.as_ref()])?;
            store.record_successful_input_demand([a.as_ref(), b.as_ref()])?;
        }
        let distribution = store.cache_distribution()?;
        assert_eq!(distribution.input_demand.in_epoch.objects, 3);
        assert_eq!(distribution.input_demand.in_epoch.touches, 9);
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

#[cfg(test)]
mod demand_tests {
    use super::*;
    use crate::{ActionFingerprint, ActionMode, Artifact, Eviction, ResultManifest};

    #[test]
    fn demand_is_distinct_from_publication_and_survives_restart_until_gc() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let root = directory.path();
        let blob;
        let first;
        let second;
        {
            let store = NativeStore::open(root)?;
            let stage = store.stage(&b"foreground demand"[..])?;
            blob = stage.reference();
            let mut manifest = NativeStore::blob_retention_manifest(blob)?;
            first = store.publish_tree(&manifest, vec![stage])?;
            manifest.root.mode = 0o700;
            second = store.publish_tree(&manifest, vec![])?;
            let a = store.lookup_tree(first)?.context("missing singleton")?;
            let b = store
                .lookup_tree(second)?
                .context("missing ordinary tree")?;
            assert_eq!(store.cache_distribution()?.input_demand.in_epoch.objects, 0);
            store.record_input_demand([&a, &b])?;
            let report = store.cache_distribution()?;
            assert_eq!(report.input_demand.in_epoch.objects, 1);
            assert_eq!(report.input_demand.in_epoch.touches, 1);
            assert_eq!(report.shared_objects, 1);
            assert_eq!(report.owner_references, 2);
            store.checkpoint_usage()?;
        }
        let store = NativeStore::open(root)?;
        assert_eq!(store.cache_distribution()?.input_demand.in_epoch.touches, 1);
        assert!(matches!(store.evict_tree(first)?, Eviction::Removed { .. }));
        assert_eq!(store.cache_distribution()?.input_demand.in_epoch.touches, 1);
        let pins = store.reserve_blobs(&BTreeMap::from([(blob.id, blob.size)]))?;
        assert!(matches!(
            store.evict_tree(second)?,
            Eviction::Removed { .. }
        ));
        assert_eq!(store.collect_garbage(16)?.blobs, 0);
        assert_eq!(store.eviction_regret()?.collected_blobs, 0);
        // Pending but pinned content can still be attached without transfer,
        // and must retain the observation until its physical collection.
        let fingerprint = ActionFingerprint {
            schema: "demand-test".into(),
            components: BTreeMap::new(),
        };
        let manifest = ResultManifest {
            exit_code: 0,
            outputs: BTreeMap::from([("out".into(), Artifact::File { blob, mode: None })]),
            stdout: None,
            stderr: None,
        };
        let action = store
            .publish(&fingerprint, &manifest, vec![], ActionMode::Reuse)?
            .action;
        drop(pins);
        assert_eq!(store.eviction_regret()?.readmitted_blobs, 0);
        assert_eq!(store.eviction_regret()?.admissions, 1);
        assert_eq!(store.cache_distribution()?.input_demand.in_epoch.touches, 1);
        store.evict(action)?;
        let gc = store.collect_garbage(16)?;
        assert_eq!(gc.blobs, 1);
        assert_eq!(gc.demand_allocated_bytes.input, gc.allocated_bytes);
        assert_eq!(gc.demand_allocated_bytes.either, gc.allocated_bytes);
        assert_eq!(
            gc.demand_allocated_bytes.current_generation,
            gc.allocated_bytes
        );
        assert_eq!(gc.demand_allocated_bytes.delivery, 0);
        let stage = store.stage(&b"foreground demand"[..])?;
        store.publish_tree(&NativeStore::blob_retention_manifest(blob)?, vec![stage])?;
        assert_eq!(store.cache_distribution()?.input_demand.in_epoch.objects, 0);
        let regret = store.eviction_regret()?;
        assert_eq!(regret.readmitted_blobs, 1);
        assert_eq!(regret.readmitted_logical_bytes, blob.size);
        assert_eq!(regret.readmitted_input_blobs, 0);
        assert_eq!(regret.readmitted_successful_execution_blobs, 0);
        store.checkpoint_usage()?;
        drop(store);
        assert_eq!(
            NativeStore::open(root)?
                .cache_distribution()?
                .input_demand
                .in_epoch
                .objects,
            0
        );
        Ok(())
    }
    #[test]
    fn source_delivery_observations_follow_pending_content_lifetime() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let root = directory.path();
        let store = NativeStore::open(root)?;
        let staged = store.stage(&b"retained delivery source"[..])?;
        let blob = staged.reference();
        let manifest = NativeStore::blob_retention_manifest(blob)?;
        let tree = store.publish_tree(&manifest, vec![staged])?;
        assert!(store.open_available_physical(blob)?.is_some());
        assert_eq!(
            store.cache_distribution()?.delivery_demand.in_epoch.objects,
            0
        );
        let absent = BlobRef {
            id: ContentId::of(b"missing"),
            size: 7,
        };
        assert!(store.open_delivery_physical(absent)?.is_none());
        assert_eq!(
            store.cache_distribution()?.delivery_demand.in_epoch.objects,
            0
        );
        assert!(store.open_delivery_physical(blob)?.is_some());
        let report = store.cache_distribution()?;
        assert_eq!(report.delivery_demand.in_epoch.touches, 1);
        assert_eq!(report.input_demand.in_epoch.objects, 0);

        let pins = store.reserve_blobs(&BTreeMap::from([(blob.id, blob.size)]))?;
        assert!(matches!(store.evict_tree(tree)?, Eviction::Removed { .. }));
        assert!(store.open_delivery_physical(blob)?.is_some());
        assert_eq!(store.collect_garbage(16)?.blobs, 0);
        assert_eq!(store.publish_tree(&manifest, vec![])?, tree);
        drop(pins);
        assert_eq!(
            store.cache_distribution()?.delivery_demand.in_epoch.touches,
            2
        );
        store.checkpoint_usage()?;
        drop(store);

        let store = NativeStore::open(root)?;
        assert_eq!(
            store.cache_distribution()?.delivery_demand.in_epoch.touches,
            2
        );
        assert!(matches!(store.evict_tree(tree)?, Eviction::Removed { .. }));
        assert_eq!(store.collect_garbage(16)?.blobs, 1);
        let staged = store.stage(&b"retained delivery source"[..])?;
        store.publish_tree(&manifest, vec![staged])?;
        assert_eq!(
            store.cache_distribution()?.delivery_demand.in_epoch.objects,
            0
        );
        Ok(())
    }
}

#[cfg(test)]
mod regret_tests {
    use super::*;

    #[test]
    fn regret_recovers_pending_collection_and_counts_each_readmitted_lifetime_once() -> Result<()> {
        let directory = crate::store::immediate_allocation_tempdir()?;
        let root = directory.path();
        let bytes = b"regret after recovered collection";
        let store = NativeStore::open(root)?;
        let staged = store.stage(&bytes[..])?;
        let blob = staged.reference();
        let manifest = NativeStore::blob_retention_manifest(blob)?;
        let tree = store.publish_tree(&manifest, vec![staged])?;
        let lease = store.lookup_tree(tree)?.context("missing tree")?;
        store.record_input_demand([&lease])?;
        assert!(store.open_delivery_physical(blob)?.is_some());
        drop(lease);
        assert!(matches!(
            store.evict_tree(tree)?,
            crate::Eviction::Removed { .. }
        ));
        let allocation = store.stats()?.pending_gc_allocated_bytes;
        store.checkpoint_usage()?;
        drop(store);
        let store = NativeStore::open(root)?;
        let recovered = store.eviction_regret()?;
        assert_eq!(recovered.recovered_collections, 1);
        assert_eq!(recovered.collected_blobs, 1);
        assert_eq!(recovered.collected_allocated_bytes, allocation);
        assert_eq!(recovered.collected_demand_allocated_bytes.input, allocation);
        assert_eq!(
            recovered.collected_demand_allocated_bytes.delivery,
            allocation
        );
        assert_eq!(
            recovered.collected_demand_allocated_bytes.either,
            allocation
        );
        assert_eq!(
            recovered
                .collected_demand_allocated_bytes
                .current_generation,
            allocation
        );
        assert_eq!(store.stats()?.pending_gc_blobs, 0);
        let staged = store.stage(&bytes[..])?;
        assert_eq!(store.publish_tree(&manifest, vec![staged])?, tree);
        let published = store.eviction_regret()?;
        assert_eq!(published.readmitted_blobs, 1);
        assert_eq!(published.readmitted_observed_blobs, 0);
        assert_eq!(published.readmitted_prior_allocated_bytes, allocation);
        assert!(store.open_delivery_physical(blob)?.is_some());
        store.checkpoint_usage()?;
        let delivery = store.eviction_regret()?;
        assert_eq!(delivery.readmitted_delivery_blobs, 1);
        assert_eq!(delivery.readmitted_observed_blobs, 1);
        assert_eq!(delivery.readmitted_input_blobs, 0);
        assert_eq!(delivery.readmitted_successful_execution_blobs, 0);
        drop(store);

        let store = NativeStore::open(root)?;
        assert_eq!(store.eviction_regret()?, delivery);
        let lease = store
            .lookup_tree(tree)?
            .context("missing readmitted tree")?;
        store.record_input_demand([&lease])?;
        store.record_successful_input_demand([&lease])?;
        store.record_successful_input_demand([&lease])?;
        assert!(store.open_delivery_physical(blob)?.is_some());
        drop(lease);
        // No explicit checkpoint: collection must commit the outstanding
        // observations before retiring them with this residency.
        store.evict_tree(tree)?;
        let gc = store.collect_garbage(16)?;
        assert_eq!(gc.blobs, 1);
        let reused = store.eviction_regret()?;
        assert_eq!(reused.collected_blobs, 2);
        assert_eq!(reused.readmitted_blobs, 1);
        assert_eq!(reused.readmitted_observed_blobs, 1);
        assert_eq!(reused.readmitted_input_blobs, 1);
        assert_eq!(reused.readmitted_delivery_blobs, 1);
        assert_eq!(reused.readmitted_successful_execution_blobs, 1);
        assert_eq!(reused.retained_witnesses, 1);
        let staged = store.stage(&bytes[..])?;
        store.publish_tree(&manifest, vec![staged])?;
        assert_eq!(store.eviction_regret()?.readmitted_blobs, 2);
        assert_eq!(
            store
                .eviction_regret()?
                .readmitted_successful_execution_blobs,
            1
        );
        Ok(())
    }
}
