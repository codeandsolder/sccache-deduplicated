//! Derived ownership groups and ordered reclamation candidates. The durable
//! blob/owner/allocation indexes remain authoritative. Ordinary maintenance
//! touches only changed content, affected roots and their incident groups.
use std::{
    cmp::Reverse,
    collections::{BTreeMap, BTreeSet, HashMap, HashSet},
    ops::Bound::{Excluded, Unbounded},
    sync::Arc,
};

use anyhow::{Context, Result, ensure};
use redb::{ReadTransaction, ReadableMultimapTable, ReadableTable};

use super::{EvictionPlan, ReclamationChanges, ReclamationDemand, ReclamationPlan};

mod analytics;
use crate::{
    BlobRef, ContentId, ResultId, TreeId,
    analytics::CacheWeight,
    store::{
        BLOB_ROOTS, BLOBS, DEMAND_GENERATION_KEY, NativeStore, PACKAGES, RESULT_ACTIONS, RESULTS,
        SINGLETON_TREES, STORE_EPOCH, TREE_PACKAGES, TREES, encoding,
        packages::PackageRecord,
        space::{
            DemandKind, EvictionTarget, UsageRecord, UsageRoot, retention::RetentionIndex,
            retention_value,
        },
    },
};
use analytics::{Measurement, Measurements, SizeBins, Totals};

type GroupId = usize;
type Owners = Arc<[EvictionTarget]>;

#[derive(Clone, Copy, PartialEq, Eq)]
enum RootKind {
    Ordinary,
    Advisory,
    Singleton,
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct Score {
    non_advisory: bool,
    utility_per_byte: u128,
    potential: Reverse<u64>,
    last_used: u64,
}

fn score(non_advisory: bool, utility: u128, allocated: u64, last_used: u64) -> Score {
    Score {
        non_advisory,
        utility_per_byte: utility.saturating_mul(1 << 20) / u128::from(allocated.max(1)),
        potential: Reverse(allocated),
        last_used,
    }
}

// Keep only the fields used by policy and reporting. The authoritative
// usage record retains checkpoint/eviction-witness details in Pins.
#[derive(Clone, Copy, PartialEq, Eq)]
struct Observation {
    hits: u64,
    last_used_ms: u64,
    heat: u64,
    regeneration_ms: u64,
    current: bool,
}

impl Observation {
    fn project(record: &UsageRecord, generation: Option<u64>) -> Self {
        Self {
            hits: record.hits,
            last_used_ms: record.last_used_ms,
            heat: record.recent_hits_q16,
            regeneration_ms: record.regeneration_ms,
            current: record.demand_generation == generation.unwrap_or_default(),
        }
    }

    fn value(self, logical: u64, anchor: u64) -> u128 {
        retention_value(
            self.heat,
            self.last_used_ms,
            self.regeneration_ms,
            logical,
            anchor,
        )
    }
}

// Most roots have exactly one incident ownership group. Preserve logarithmic
// operations for highly shared roots without allocating a tree node for each
// ordinary result or singleton.
#[derive(Default)]
enum RootGroups {
    #[default]
    Empty,
    One(GroupId),
    Many(BTreeSet<GroupId>),
}

impl RootGroups {
    fn insert(&mut self, id: GroupId) {
        match self {
            Self::Empty => *self = Self::One(id),
            Self::One(existing) if *existing == id => {}
            Self::One(existing) => *self = Self::Many(BTreeSet::from([*existing, id])),
            Self::Many(ids) => {
                ids.insert(id);
            }
        }
    }

    fn remove(&mut self, id: GroupId) {
        match self {
            Self::Empty => {}
            Self::One(existing) => {
                if *existing == id {
                    *self = Self::Empty;
                }
            }
            Self::Many(ids) => {
                ids.remove(&id);
                if ids.len() == 1
                    && let Some(remaining) = ids.pop_first()
                {
                    *self = Self::One(remaining);
                }
            }
        }
    }

    const fn is_empty(&self) -> bool {
        matches!(self, Self::Empty)
    }

    fn iter(&self) -> impl Iterator<Item = &GroupId> {
        let (one, many) = match self {
            Self::Empty => (None, None),
            Self::One(id) => (Some(id), None),
            Self::Many(ids) => (None, Some(ids)),
        };
        one.into_iter()
            .chain(many.into_iter().flat_map(BTreeSet::iter))
    }
}

struct RootState {
    groups: RootGroups,
    references: u64,
    singleton: bool,
    kind: RootKind,
    usage: Option<Observation>,
    pinned: bool,
    utility: u128,
    last_used: u64,
    partial: Option<Score>,
}

#[derive(Clone, Copy)]
struct BlobState {
    group: GroupId,
    size: u64,
    allocated: u64,
    measurement: Option<Measurement>,
    demand: [Option<Observation>; 2],
    pinned: bool,
    value: u128,
}

impl BlobState {
    fn observation(self, generation: Option<u64>) -> ReclamationDemand {
        ReclamationDemand::observed(
            self.allocated,
            self.demand[0].is_some(),
            self.demand[1].is_some(),
            generation.is_some() && self.demand.iter().flatten().any(|entry| entry.current),
        )
    }
}

#[derive(Default)]
struct GroupStats {
    count: usize,
    logical: u64,
    allocated: u64,
    unpinned: u64,
    unpinned_logical: u64,
    unpinned_unmeasured: usize,
    stored: u64,
    measured_objects: u64,
    measured_logical: u64,
    measured_allocated: u64,
    sizes: SizeBins,
    demand: ReclamationDemand,
    demand_value: u128,
}

impl GroupStats {
    fn add(&mut self, blob: BlobState, generation: Option<u64>) {
        self.count += 1;
        self.logical += blob.size;
        self.allocated += blob.allocated;
        if let Some(measurement) = blob.measurement {
            self.sizes.add(blob.size);
            if let Some(stored) = measurement.stored() {
                self.stored += stored;
                self.measured_objects += 1;
                self.measured_logical += blob.size;
                self.measured_allocated += blob.allocated;
            }
        }
        self.add_eligible(blob, generation);
    }

    fn add_eligible(&mut self, blob: BlobState, generation: Option<u64>) {
        if !blob.pinned {
            self.unpinned_logical += blob.size;
            self.unpinned_unmeasured += usize::from(
                blob.measurement
                    .is_some_and(|entry| entry.stored().is_none()),
            );
            self.unpinned += blob.allocated;
            self.demand.merge(blob.observation(generation));
            self.demand_value += blob.value;
        }
    }

    fn remove(&mut self, blob: BlobState, generation: Option<u64>) {
        self.count -= 1;
        self.logical -= blob.size;
        self.allocated -= blob.allocated;
        if let Some(measurement) = blob.measurement {
            self.sizes.remove(blob.size);
            if let Some(stored) = measurement.stored() {
                self.stored -= stored;
                self.measured_objects -= 1;
                self.measured_logical -= blob.size;
                self.measured_allocated -= blob.allocated;
            }
        }
        self.remove_eligible(blob, generation);
    }

    fn remove_eligible(&mut self, blob: BlobState, generation: Option<u64>) {
        if !blob.pinned {
            self.unpinned_logical -= blob.size;
            self.unpinned_unmeasured -= usize::from(
                blob.measurement
                    .is_some_and(|entry| entry.stored().is_none()),
            );
            self.unpinned -= blob.allocated;
            self.demand.subtract(blob.observation(generation));
            self.demand_value -= blob.value;
        }
    }

    fn weight(&self) -> CacheWeight {
        CacheWeight {
            objects: self.count as u64,
            logical_bytes: self.logical,
            stored_bytes: self.stored,
            allocated_bytes: self.measured_allocated,
            measured_objects: self.measured_objects,
            measured_logical_bytes: self.measured_logical,
            ..Default::default()
        }
    }
}

struct Group {
    owners: Owners,
    stats: GroupStats,
    blocked: bool,
    // These are the last aggregate/rank entries installed for this group.
    reported_pinned: u64,
    reported_eligible: u64,
    rank: Option<Score>,
}

impl Group {
    const fn eligible(&self) -> u64 {
        if self.blocked { 0 } else { self.stats.unpinned }
    }
}

pub(super) struct Graph {
    generation: Option<u64>,
    anchor: u64,
    blobs: HashMap<ContentId, BlobState>,
    roots: HashMap<EvictionTarget, RootState>,
    groups: HashMap<GroupId, Group>,
    owner_groups: HashMap<Owners, GroupId>,
    next_group: GroupId,
    dirty_groups: HashSet<GroupId>,
    dirty_roots: HashSet<EvictionTarget>,
    compaction_dirty: HashSet<TreeId>,
    compaction: BTreeSet<TreeId>,
    compaction_cursor: Option<TreeId>,
    // Size buckets let a small eviction batch skip all oversized groups,
    // even if those groups would otherwise dominate the priority queue.
    ranked: BTreeMap<usize, BTreeSet<(Score, GroupId)>>,
    partial: BTreeSet<(Score, EvictionTarget)>,
    by_size: BTreeMap<usize, u64>,
    pinned_allocated: u64,
    analytics: Option<Totals>,
}

fn kind(read: &ReadTransaction, root: EvictionTarget, singleton: bool) -> Result<RootKind> {
    let EvictionTarget::Tree(id) = root else {
        return Ok(RootKind::Ordinary);
    };
    #[cfg(target_os = "linux")]
    if !read
        .open_multimap_table(crate::store::incremental::TREE_FAMILIES)?
        .get(&id.0)?
        .is_empty()
    {
        return Ok(RootKind::Advisory);
    }
    if singleton
        && read
            .open_multimap_table(TREE_PACKAGES)?
            .get(&id.0)?
            .is_empty()
    {
        return Ok(RootKind::Singleton);
    }
    Ok(RootKind::Ordinary)
}

fn reference_count(read: &ReadTransaction, root: EvictionTarget) -> Result<u64> {
    match root {
        EvictionTarget::Result(id) => {
            Ok(read.open_multimap_table(RESULT_ACTIONS)?.get(&id.0)?.len())
        }
        EvictionTarget::Tree(_) => Ok(1),
    }
}

// Every physical owner resolves to one eviction root. Package originals and
// their expanded tree must retire together. Cache this resolution only within
// the read transaction; an index update cannot leave stale package mappings.
struct OwnerReader {
    results: redb::ReadOnlyTable<&'static [u8; 32], &'static [u8]>,
    trees: redb::ReadOnlyTable<&'static [u8; 32], &'static [u8]>,
    singletons: redb::ReadOnlyTable<&'static [u8; 32], (&'static [u8; 32], u64)>,
    packages: redb::ReadOnlyTable<&'static [u8; 32], &'static [u8]>,
    aliases: redb::ReadOnlyMultimapTable<&'static [u8; 32], &'static [u8; 32]>,
    cache: HashMap<[u8; 32], EvictionTarget>,
}

impl OwnerReader {
    fn new(read: &ReadTransaction) -> Result<Self> {
        Ok(Self {
            results: read.open_table(RESULTS)?,
            trees: read.open_table(TREES)?,
            singletons: read.open_table(SINGLETON_TREES)?,
            packages: read.open_table(PACKAGES)?,
            aliases: read.open_multimap_table(RESULT_ACTIONS)?,
            cache: HashMap::new(),
        })
    }

    fn resolve(&mut self, id: [u8; 32]) -> Result<EvictionTarget> {
        if let Some(&root) = self.cache.get(&id) {
            return Ok(root);
        }
        let root = if self.results.get(&id)?.is_some() {
            ensure!(
                !self.aliases.get(&id)?.is_empty(),
                "missing native result alias"
            );
            EvictionTarget::Result(ResultId(id))
        } else if self.trees.get(&id)?.is_some() || self.singletons.get(&id)?.is_some() {
            EvictionTarget::Tree(TreeId(id))
        } else {
            let record = self
                .packages
                .get(&id)?
                .context("unknown eviction blob owner")?;
            let record: PackageRecord = encoding().decode(record.value())?;
            EvictionTarget::Tree(record.tree)
        };
        self.cache.insert(id, root);
        Ok(root)
    }

    fn owners(
        &mut self,
        entries: redb::MultimapValue<'_, &[u8; 32]>,
    ) -> Result<Vec<EvictionTarget>> {
        let mut roots = entries
            .map(|entry| self.resolve(*entry?.value()))
            .collect::<Result<Vec<_>>>()?;
        roots.sort_unstable();
        roots.dedup();
        ensure!(
            !roots.is_empty(),
            "indexed eviction blob has no reverse reference"
        );
        Ok(roots)
    }
}

type IndexedEntry<'a, V> = redb::Result<(redb::AccessGuard<'a, &'static [u8; 32]>, V)>;

fn next_at<'a, V>(
    entries: &mut impl Iterator<Item = IndexedEntry<'a, V>>,
    id: &[u8; 32],
) -> Result<V> {
    for entry in entries {
        let (key, value) = entry?;
        match key.value().cmp(id) {
            std::cmp::Ordering::Less => (),
            std::cmp::Ordering::Equal => return Ok(value),
            std::cmp::Ordering::Greater => break,
        }
    }
    anyhow::bail!("missing live eviction index entry")
}

impl Graph {
    fn new(read: &ReadTransaction, anchor: u64) -> Result<Self> {
        Ok(Self {
            generation: read
                .open_table(STORE_EPOCH)?
                .get(DEMAND_GENERATION_KEY)?
                .map(|value| value.value()),
            anchor,
            blobs: HashMap::new(),
            roots: HashMap::new(),
            groups: HashMap::new(),
            owner_groups: HashMap::new(),
            next_group: 0,
            dirty_groups: HashSet::new(),
            dirty_roots: HashSet::new(),
            compaction_dirty: HashSet::new(),
            compaction: BTreeSet::new(),
            compaction_cursor: None,
            ranked: BTreeMap::new(),
            partial: BTreeSet::new(),
            by_size: BTreeMap::new(),
            pinned_allocated: 0,
            analytics: None,
        })
    }

    pub(super) fn load(read: &ReadTransaction, anchor: u64) -> Result<Self> {
        let mut graph = Self::new(read, anchor)?;
        let blobs = read.open_table(BLOBS)?;
        let owners = read.open_multimap_table(BLOB_ROOTS)?;
        let allocation = crate::store::allocation::allocated(read)?;
        let mut allocations = allocation.iter()?;
        let mut references = owners.iter()?;
        let mut resolver = OwnerReader::new(read)?;
        for entry in blobs.iter()? {
            let (id, size) = entry?;
            let id = ContentId(*id.value());
            let size = size.value();
            let allocated = next_at(&mut allocations, &id.0)?.value();
            let roots = resolver.owners(next_at(&mut references, &id.0)?)?;
            graph.insert_blob(read, BlobRef { id, size }, allocated, roots, None, None)?;
        }
        graph.refresh_compaction(read)?;
        Ok(graph)
    }

    pub(super) fn sync(
        &mut self,
        read: &ReadTransaction,
        mut changes: ReclamationChanges,
    ) -> Result<ReclamationChanges> {
        if changes.is_empty() {
            return Ok(changes);
        }
        let blobs = read.open_table(BLOBS)?;
        let owners = read.open_multimap_table(BLOB_ROOTS)?;
        let allocation = crate::store::allocation::allocated(read)?;
        let mut resolver = OwnerReader::new(read)?;
        let mut touched = ReclamationChanges::default();
        let measurements = self
            .analytics
            .as_ref()
            .map(|_| Measurements::new(read, self.generation))
            .transpose()?;
        let mut affected_groups = HashSet::new();
        for (id, installed) in changes.blobs.drain() {
            if let Some(previous) = self.blobs.get(&id) {
                affected_groups.insert(previous.group);
            }
            if let Some(size) = blobs.get(&id.0)? {
                let roots = resolver.owners(owners.get(&id.0)?)?;
                let allocated = allocation
                    .get(&id.0)?
                    .context("missing indexed allocation")?
                    .value();
                let measurement = if let Some(measurements) = &measurements {
                    if installed.is_none()
                        && let Some(previous) =
                            self.blobs.get(&id).and_then(|blob| blob.measurement)
                    {
                        Some(previous)
                    } else {
                        Some(measurements.measure(id, installed)?)
                    }
                } else {
                    None
                };
                self.insert_blob(
                    read,
                    BlobRef {
                        id,
                        size: size.value(),
                    },
                    allocated,
                    roots,
                    measurement,
                    Some(&mut touched),
                )?;
                if let Some(current) = self.blobs.get(&id) {
                    affected_groups.insert(current.group);
                }
            } else {
                self.remove_blob(id)?;
            }
            touched.blob(id);
        }
        for root in changes.roots {
            if let Some(state) = self.roots.get_mut(&root) {
                state.kind = kind(read, root, state.singleton)?;
                state.references = reference_count(read, root)?;
                self.dirty_roots.insert(root);
                if matches!(root, EvictionTarget::Tree(_)) {
                    affected_groups.extend(state.groups.iter().copied());
                }
            }
            touched.root(root);
        }
        for id in affected_groups {
            if let Some(group) = self.groups.get(&id) {
                Self::mark_compaction(&group.owners, &self.roots, &mut self.compaction_dirty);
            }
        }
        self.refresh_compaction(read)?;
        Ok(touched)
    }

    fn insert_blob(
        &mut self,
        read: &ReadTransaction,
        reference: BlobRef,
        allocated: u64,
        roots: Vec<EvictionTarget>,
        measurement: Option<Measurement>,
        touched: Option<&mut ReclamationChanges>,
    ) -> Result<()> {
        let BlobRef { id, size } = reference;
        if let Some(old) = self.blobs.get_mut(&id)
            && self.groups[&old.group].owners.as_ref() == roots.as_slice()
        {
            if old.allocated != allocated || old.size != size || old.measurement != measurement {
                let previous = *old;
                let group = self
                    .groups
                    .get_mut(&old.group)
                    .context("missing reclamation state: known group")?;
                group.stats.remove(*old, self.generation);
                old.size = size;
                old.allocated = allocated;
                old.measurement = measurement;
                if let Some(totals) = self.analytics.as_mut() {
                    totals.replace(previous, *old);
                }
                old.value = demand_value(old.demand, size, self.anchor);
                group.stats.add(*old, self.generation);
                self.dirty_groups.insert(old.group);
            }
            return Ok(());
        }
        let previous = self.blobs.get(&id).copied();
        self.remove_blob(id)?;
        let group = self.ensure_group(read, roots, touched)?;
        let blob = BlobState {
            group,
            size,
            allocated,
            measurement,
            demand: previous.map_or([None; 2], |blob| blob.demand),
            pinned: previous.is_some_and(|blob| blob.pinned),
            value: previous.map_or(0, |blob| blob.value),
        };
        if let Some(totals) = self.analytics.as_mut() {
            totals.add(blob);
        }
        self.groups
            .get_mut(&group)
            .context("missing reclamation state: known group")?
            .stats
            .add(blob, self.generation);
        self.blobs.insert(id, blob);
        self.dirty_groups.insert(group);
        Ok(())
    }

    fn ensure_group(
        &mut self,
        read: &ReadTransaction,
        roots: Vec<EvictionTarget>,
        mut touched: Option<&mut ReclamationChanges>,
    ) -> Result<GroupId> {
        if let Some(&group) = self.owner_groups.get(roots.as_slice()) {
            return Ok(group);
        }
        let group = self.next_group;
        self.next_group = self
            .next_group
            .checked_add(1)
            .context("eviction group identity overflow")?;
        let owners: Owners = roots.into();
        for &root in owners.iter() {
            if let std::collections::hash_map::Entry::Vacant(entry) = self.roots.entry(root) {
                // Tree identity is immutable. Derive singleton classification
                // once per root, not once per blob on every pressure pass.
                let singleton = match root {
                    EvictionTarget::Tree(tree) => {
                        read.open_table(SINGLETON_TREES)?.get(&tree.0)?.is_some()
                    }
                    EvictionTarget::Result(_) => false,
                };
                entry.insert(RootState {
                    groups: RootGroups::default(),
                    references: reference_count(read, root)?,
                    singleton,
                    kind: kind(read, root, singleton)?,
                    usage: None,
                    pinned: false,
                    utility: 0,
                    last_used: 0,
                    partial: None,
                });
                if let Some(changes) = touched.as_deref_mut() {
                    changes.root(root);
                }
            }
            self.roots
                .get_mut(&root)
                .context("missing reclamation state: inserted root")?
                .groups
                .insert(group);
        }
        Self::mark_compaction(&owners, &self.roots, &mut self.compaction_dirty);
        self.owner_groups.insert(Arc::clone(&owners), group);
        self.groups.insert(
            group,
            Group {
                owners,
                stats: GroupStats::default(),
                blocked: false,
                reported_pinned: 0,
                reported_eligible: 0,
                rank: None,
            },
        );
        Ok(group)
    }

    fn remove_blob(&mut self, id: ContentId) -> Result<()> {
        let Some(blob) = self.blobs.remove(&id) else {
            return Ok(());
        };
        if let Some(totals) = self.analytics.as_mut() {
            totals.remove(blob);
        }
        let group = self
            .groups
            .get_mut(&blob.group)
            .context("missing reclamation state: known group")?;
        group.stats.remove(blob, self.generation);
        if group.stats.count != 0 {
            self.dirty_groups.insert(blob.group);
            return Ok(());
        }
        let group = self
            .groups
            .remove(&blob.group)
            .context("missing reclamation state: known group")?;
        Self::mark_compaction(&group.owners, &self.roots, &mut self.compaction_dirty);
        self.owner_groups.remove(&group.owners);
        self.remove_rank(blob.group, &group);
        self.update_report(
            group.owners.len(),
            group.reported_pinned,
            group.reported_eligible,
            0,
            0,
        );
        self.dirty_groups.remove(&blob.group);
        for &root in group.owners.iter() {
            let state = self
                .roots
                .get_mut(&root)
                .context("missing reclamation state: known root")?;
            state.groups.remove(blob.group);
            if state.groups.is_empty() {
                if let Some(rank) = state.partial {
                    self.partial.remove(&(rank, root));
                }
                self.roots.remove(&root);
                self.dirty_roots.remove(&root);
            } else {
                self.dirty_roots.insert(root);
            }
        }
        Ok(())
    }

    fn mark_compaction(
        owners: &[EvictionTarget],
        roots: &HashMap<EvictionTarget, RootState>,
        dirty: &mut HashSet<TreeId>,
    ) {
        // Only canonical singleton roots can become redundant. A group
        // with no second tree cannot provide the necessary direct coverage.
        if owners
            .iter()
            .filter(|root| matches!(root, EvictionTarget::Tree(_)))
            .take(2)
            .count()
            < 2
        {
            return;
        }
        for &root in owners {
            if let EvictionTarget::Tree(id) = root
                && roots[&root].singleton
            {
                dirty.insert(id);
            }
        }
    }

    fn refresh_compaction(&mut self, read: &ReadTransaction) -> Result<()> {
        if self.compaction_dirty.is_empty() {
            return Ok(());
        }
        let index = RetentionIndex::new(read)?;
        for id in self.compaction_dirty.drain() {
            let eligible = self
                .roots
                .get(&EvictionTarget::Tree(id))
                .is_some_and(|state| {
                    state.kind == RootKind::Singleton
                        && state.groups.iter().any(|group| {
                            self.groups[group].owners.iter().any(|owner| {
                        matches!(owner, EvictionTarget::Tree(other) if *other != id)
                    })
                        })
                });
            if eligible && index.redundant(id)? {
                self.compaction.insert(id);
            } else {
                self.compaction.remove(&id);
            }
        }
        Ok(())
    }

    pub(super) const fn has_compaction_candidates(&self) -> bool {
        !self.compaction.is_empty()
    }

    pub(super) fn compaction_candidates(
        &mut self,
        limit: usize,
        mut pinned: impl FnMut(TreeId) -> bool,
    ) -> Vec<TreeId> {
        let cursor = self.compaction_cursor;
        let lower = cursor.map_or(Unbounded, Excluded);
        let mut candidates = Vec::new();
        let scan_limit = limit.saturating_mul(8).min(self.compaction.len());
        // Rotate through the bounded candidate set so pinned candidates
        // cannot starve the rest. No five-minute suppression of new work.
        for &id in self
            .compaction
            .range((lower, Unbounded))
            .chain(
                self.compaction
                    .range(..)
                    .take_while(|id| cursor.is_some_and(|cursor| **id <= cursor)),
            )
            .take(scan_limit)
        {
            self.compaction_cursor = Some(id);
            if !pinned(id) {
                candidates.push(id);
                if candidates.len() == limit {
                    break;
                }
            }
        }
        candidates
    }

    fn update_report(
        &mut self,
        size: usize,
        old_pinned: u64,
        old_eligible: u64,
        pinned: u64,
        eligible: u64,
    ) {
        self.pinned_allocated = self.pinned_allocated - old_pinned + pinned;
        let entry = self.by_size.entry(size).or_default();
        *entry = *entry - old_eligible + eligible;
        if *entry == 0 {
            self.by_size.remove(&size);
        }
    }

    fn remove_rank(&mut self, id: GroupId, group: &Group) {
        if let Some(rank) = group.rank {
            let size = group.owners.len();
            if let Some(bucket) = self.ranked.get_mut(&size) {
                bucket.remove(&(rank, id));
                if bucket.is_empty() {
                    self.ranked.remove(&size);
                }
            }
        }
    }

    fn observe_blob(
        &mut self,
        id: ContentId,
        demand: [Option<Observation>; 2],
        pinned: bool,
    ) -> Result<()> {
        if let Some(blob) = self.blobs.get_mut(&id) {
            let previous = *blob;
            if update_blob(
                blob,
                demand,
                pinned,
                self.anchor,
                self.generation,
                &mut self.groups,
            )? {
                self.dirty_groups.insert(blob.group);
                if let Some(totals) = self.analytics.as_mut() {
                    totals.replace(previous, *blob);
                }
            }
        }
        Ok(())
    }

    fn observe_root(&mut self, root: EvictionTarget, usage: Option<Observation>, pinned: bool) {
        if let Some(state) = self.roots.get_mut(&root)
            && update_root(state, usage, pinned, &mut self.dirty_groups)
        {
            self.dirty_roots.insert(root);
        }
    }

    pub(super) fn observe_all(
        &mut self,
        usage: &BTreeMap<UsageRoot, UsageRecord>,
        pinned_blobs: &HashSet<ContentId>,
        pinned_roots: &HashSet<EvictionTarget>,
    ) -> Result<()> {
        let generation = self.generation;
        self.observe_projected(
            |root| {
                usage
                    .get(&root)
                    .map(|record| Observation::project(record, generation))
            },
            pinned_blobs,
            pinned_roots,
        )
    }

    fn observe_projected(
        &mut self,
        usage: impl Fn(UsageRoot) -> Option<Observation>,
        pinned_blobs: &HashSet<ContentId>,
        pinned_roots: &HashSet<EvictionTarget>,
    ) -> Result<()> {
        for (&id, blob) in &mut self.blobs {
            let previous = *blob;
            let demand = DemandKind::ALL.map(|kind| usage(UsageRoot::Blob(id, kind)));
            if update_blob(
                blob,
                demand,
                pinned_blobs.contains(&id),
                self.anchor,
                self.generation,
                &mut self.groups,
            )? {
                self.dirty_groups.insert(blob.group);
                if let Some(totals) = self.analytics.as_mut() {
                    totals.replace(previous, *blob);
                }
            }
        }
        for (&root, state) in &mut self.roots {
            if update_root(
                state,
                usage(root.root()),
                pinned_roots.contains(&root),
                &mut self.dirty_groups,
            ) {
                self.dirty_roots.insert(root);
            }
        }
        Ok(())
    }

    pub(super) fn observe_live(
        &mut self,
        store: &NativeStore,
        mut touched: ReclamationChanges,
        reset: bool,
    ) -> Result<()> {
        let mut pins = store.inner.lock_pins()?;
        let usage_changes = pins.reclamation_usage.replace(BTreeSet::new());
        let pin_changes = pins.pin_changes.replace(ReclamationChanges::default());
        let Some((usage_changes, pin_changes)) = usage_changes.zip(pin_changes).filter(|_| !reset)
        else {
            let generation = self.generation;
            // BTreeMap iteration is ordered; a packed snapshot avoids
            // cloning a second tree of full authoritative records.
            let usage = pins
                .usage
                .iter()
                .map(|(&root, record)| (root, Observation::project(record, generation)))
                .collect::<Vec<_>>();
            let pinned_blobs = pins.blobs.keys().copied().collect();
            let pinned_roots = pins
                .trees
                .keys()
                .copied()
                .map(EvictionTarget::Tree)
                .chain(pins.results.keys().copied().map(EvictionTarget::Result))
                .collect();
            drop(pins);
            return self.observe_projected(
                |root| {
                    usage
                        .binary_search_by_key(&root, |(key, _)| *key)
                        .ok()
                        .map(|index| usage[index].1)
                },
                &pinned_blobs,
                &pinned_roots,
            );
        };
        touched.merge(pin_changes);
        for root in usage_changes {
            match root {
                UsageRoot::Result(id) => touched.root(EvictionTarget::Result(id)),
                UsageRoot::Tree(id) => touched.root(EvictionTarget::Tree(id)),
                UsageRoot::Blob(id, _) => touched.blob(id),
            }
        }
        // Snapshot only changed observations under the foreground pin mutex.
        // Ranking, graph updates and database lookups happen outside it.
        let blobs = touched
            .blobs
            .into_keys()
            .filter(|id| self.blobs.contains_key(id))
            .map(|id| {
                (
                    id,
                    DemandKind::ALL.map(|kind| {
                        pins.usage
                            .get(&UsageRoot::Blob(id, kind))
                            .map(|record| Observation::project(record, self.generation))
                    }),
                    pins.blobs.contains_key(&id),
                )
            })
            .collect::<Vec<_>>();
        let roots = touched
            .roots
            .into_iter()
            .filter(|root| self.roots.contains_key(root))
            .map(|root| {
                let pinned = match root {
                    EvictionTarget::Result(id) => pins.results.contains_key(&id),
                    EvictionTarget::Tree(id) => pins.trees.contains_key(&id),
                };
                (
                    root,
                    pins.usage
                        .get(&root.root())
                        .map(|record| Observation::project(record, self.generation)),
                    pinned,
                )
            })
            .collect::<Vec<_>>();
        drop(pins);
        for (id, demand, pinned) in blobs {
            self.observe_blob(id, demand, pinned)?;
        }
        for (root, usage, pinned) in roots {
            self.observe_root(root, usage, pinned);
        }
        Ok(())
    }

    pub(super) fn rebase(&mut self, now: u64) -> Result<()> {
        // Re-anchor rarely to keep the fixed-point range useful over a
        // long daemon lifetime.
        if self.anchor.abs_diff(now) < 7 * 24 * 60 * 60 * 1000 {
            return Ok(());
        }
        self.anchor = now;
        for blob in self.blobs.values_mut() {
            let value = demand_value(blob.demand, blob.size, self.anchor);
            if value != blob.value {
                if !blob.pinned {
                    let group = self
                        .groups
                        .get_mut(&blob.group)
                        .context("missing rebased blob group")?;
                    group.stats.demand_value = group.stats.demand_value - blob.value + value;
                    self.dirty_groups.insert(blob.group);
                }
                blob.value = value;
            }
        }
        self.dirty_roots.extend(self.roots.keys().copied());
        Ok(())
    }

    pub(super) fn refresh_ranks(&mut self) -> Result<()> {
        // First update physical availability for changed groups. This can
        // alter the fractional space/demand credit of every incident root.
        let mut rank_groups = std::mem::take(&mut self.dirty_groups);
        for &id in &rank_groups {
            let group = self
                .groups
                .get_mut(&id)
                .context("missing reclamation state: dirty group exists")?;
            self.dirty_roots.extend(group.owners.iter().copied());
            group.blocked = group.owners.iter().any(|root| self.roots[root].pinned);
            let size = group.owners.len();
            let eligible = group.eligible();
            let pinned = group.stats.allocated - eligible;
            let old_pinned = std::mem::replace(&mut group.reported_pinned, pinned);
            let old_eligible = std::mem::replace(&mut group.reported_eligible, eligible);
            self.update_report(size, old_pinned, old_eligible, pinned, eligible);
        }
        // Root utility includes the loss of collateral content, apportioned
        // across its owners so shared content is not valued repeatedly.
        for root in self.dirty_roots.drain() {
            let state = self
                .roots
                .get_mut(&root)
                .context("missing reclamation state: dirty root exists")?;
            if let Some(rank) = state.partial.take() {
                self.partial.remove(&(rank, root));
            }
            let mut logical = 0_u64;
            let mut share = 0_u128;
            let mut demand = 0_u128;
            let mut explicitly_observed = false;
            for &id in state.groups.iter() {
                let group = &self.groups[&id];
                logical += group.stats.logical;
                if group.eligible() != 0 {
                    let count = group.owners.len() as u128;
                    share += (u128::from(group.eligible()) << 32) / count;
                    demand += group.stats.demand_value / count;
                    explicitly_observed |= group.stats.demand.either != 0;
                }
            }
            let root_value = if state.kind == RootKind::Singleton && explicitly_observed {
                0
            } else {
                state
                    .usage
                    .map_or(0, |usage| usage.value(logical, self.anchor))
            };
            state.utility = root_value.saturating_add(demand);
            state.last_used = state.usage.map_or(0, |usage| usage.last_used_ms);
            if !state.pinned && share != 0 {
                let allocated = u64::try_from(share >> 32).unwrap_or(u64::MAX).max(1);
                let rank = score(
                    state.kind != RootKind::Advisory,
                    state.utility,
                    allocated,
                    state.last_used,
                );
                state.partial = Some(rank);
                self.partial.insert((rank, root));
            }
            rank_groups.extend(state.groups.iter().copied());
        }
        for id in rank_groups {
            let group = self
                .groups
                .get_mut(&id)
                .context("missing reclamation state: rank group exists")?;
            let size = group.owners.len();
            if let Some(rank) = group.rank.take()
                && let Some(bucket) = self.ranked.get_mut(&size)
            {
                bucket.remove(&(rank, id));
                if bucket.is_empty() {
                    self.ranked.remove(&size);
                }
            }
            let eligible = group.eligible();
            if eligible == 0 {
                continue;
            }
            let rank = group_score(&self.roots, &group.owners, eligible, &HashSet::new());
            group.rank = Some(rank);
            self.ranked.entry(size).or_default().insert((rank, id));
        }
        Ok(())
    }

    pub(super) fn select(&self, limit: usize, needed_bytes: u64) -> EvictionPlan {
        let mut report = ReclamationPlan {
            demand_generation: self.generation,
            pinned_allocated_bytes: self.pinned_allocated,
            oversized_group_allocated_bytes: self
                .by_size
                .range((Excluded(limit), Unbounded))
                .map(|(_, bytes)| *bytes)
                .sum(),
            ..Default::default()
        };
        let mut selected = HashSet::new();
        let mut targets = Vec::new();
        let mut batches = Vec::new();
        // Keep the incident groups of selected roots. They are the only
        // groups whose marginal cost/fit can change during this selection.
        let mut incident = HashMap::<GroupId, usize>::new();
        // Track the exact newly unreferenced union as roots are selected,
        // and stop at the actual deficit rather than ranking a full batch.
        let add_root =
            |root, incident: &mut HashMap<GroupId, usize>, report: &mut ReclamationPlan| {
                for &id in self.roots[&root].groups.iter() {
                    let count = incident.entry(id).or_default();
                    *count += 1;
                    let group = &self.groups[&id];
                    let eligible = group.eligible();
                    if *count == group.owners.len() && eligible != 0 {
                        report.predicted_allocated_bytes += eligible;
                        report
                            .predicted_demand_allocated_bytes
                            .merge(group.stats.demand);
                        if group.owners.len() > 1 {
                            report.predicted_shared_allocated_bytes += eligible;
                        }
                    }
                }
            };
        while targets.len() < limit && report.predicted_allocated_bytes < needed_bytes {
            let remaining = limit - targets.len();
            let mut best = None::<(Score, GroupId)>;
            // Disjoint candidates retain their indexed priority. The first
            // untouched entry from each eligible size bucket is sufficient.
            for (_, bucket) in self.ranked.range(..=remaining) {
                if let Some(&candidate) = bucket.iter().find(|(_, id)| !incident.contains_key(id)) {
                    best = Some(best.map_or(candidate, |old| old.min(candidate)));
                }
            }
            for (&id, &covered) in &incident {
                let group = &self.groups[&id];
                if group.eligible() == 0 {
                    continue;
                }
                let needed = group.owners.len() - covered;
                if needed == 0 || needed > remaining {
                    continue;
                }
                let candidate = (
                    group_score(&self.roots, &group.owners, group.eligible(), &selected),
                    id,
                );
                best = Some(best.map_or(candidate, |old| old.min(candidate)));
            }
            let Some((_, id)) = best else { break };
            for &root in self.groups[&id].owners.iter() {
                if selected.insert(root) {
                    targets.push(root);
                    add_root(root, &mut incident, &mut report);
                }
            }
            batches.push(targets.len());
        }
        // Oversized owner sets still need to make bounded progress. These
        // partial candidates have positive fractional space credit only.
        if targets.len() < limit && report.predicted_allocated_bytes < needed_bytes {
            for &(_, root) in &self.partial {
                if selected.insert(root) {
                    targets.push(root);
                    add_root(root, &mut incident, &mut report);
                    batches.push(targets.len());
                    if targets.len() == limit || report.predicted_allocated_bytes >= needed_bytes {
                        break;
                    }
                }
            }
        }
        report.selected_roots = targets.len();
        report.selected_groups = batches.len();
        EvictionPlan {
            targets,
            batch_ends: batches,
            report,
        }
    }
}

fn update_blob(
    blob: &mut BlobState,
    demand: [Option<Observation>; 2],
    pinned: bool,
    anchor: u64,
    generation: Option<u64>,
    groups: &mut HashMap<GroupId, Group>,
) -> Result<bool> {
    if blob.demand == demand && blob.pinned == pinned {
        return Ok(false);
    }
    // A pin transition changes eligibility, not the underlying reuse
    // estimate. In particular, do not redo fixed-point decay arithmetic
    // for every leased input in an otherwise unchanged group.
    let value = if blob.demand == demand {
        blob.value
    } else {
        demand_value(demand, blob.size, anchor)
    };
    let group = groups
        .get_mut(&blob.group)
        .context("missing observed blob group")?;
    group.stats.remove_eligible(*blob, generation);
    blob.demand = demand;
    blob.pinned = pinned;
    blob.value = value;
    group.stats.add_eligible(*blob, generation);
    Ok(true)
}

fn update_root(
    state: &mut RootState,
    usage: Option<Observation>,
    pinned: bool,
    dirty_groups: &mut HashSet<GroupId>,
) -> bool {
    if state.pinned != pinned {
        state.pinned = pinned;
        dirty_groups.extend(state.groups.iter().copied());
    }
    if state.usage == usage {
        return false;
    }
    state.usage = usage;
    true
}

fn group_score(
    roots: &HashMap<EvictionTarget, RootState>,
    group: &[EvictionTarget],
    allocated: u64,
    selected: &HashSet<EvictionTarget>,
) -> Score {
    let mut utility = 0_u128;
    let mut last_used = 0;
    let mut non_advisory = false;
    for root in group.iter().filter(|root| !selected.contains(*root)) {
        let state = &roots[root];
        utility = utility.saturating_add(state.utility);
        last_used = last_used.max(state.last_used);
        non_advisory |= state.kind != RootKind::Advisory;
    }
    score(non_advisory, utility, allocated, last_used)
}

fn demand_value(demand: [Option<Observation>; 2], size: u64, anchor: u64) -> u128 {
    demand
        .into_iter()
        .flatten()
        .map(|usage| usage.value(size, anchor))
        .max()
        .unwrap_or(0)
}

#[cfg(all(test, target_pointer_width = "64"))]
#[test]
fn reclamation_blob_state_memory_budget() {
    // At one million live blobs, every eight bytes of inline state costs
    // at least 8 MB before hash-table capacity. Keep the complete per-blob
    // value below this budget without allocating optional demand records.
    assert!(std::mem::size_of::<BlobState>() <= 144);
}
