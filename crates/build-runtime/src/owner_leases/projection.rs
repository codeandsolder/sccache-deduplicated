//! Owner-derived archive recipes. Cached metadata never grants content access:
//! a live group must authorize the original before deriving or retaining it.
use super::{OwnerLeases, State};
use crate::{
    BlobReader, BlobRef, ContentId, OwnerProjection,
    archive::{ArchiveProjection, ProjectionReader},
    wire::{MAX_ARCHIVE_PROJECTION_BATCH, OwnerLeaseReply, Ticket},
};
use anyhow::{Context, Result, anyhow, ensure};
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::{Arc, Mutex, MutexGuard},
    time::Instant,
};

type Recipe = Arc<ArchiveProjection>;
pub(super) type GroupProjections = BTreeMap<ContentId, BlobRef>;

// One binding node per build group; charge the actual recipe only once
// regardless of how many concurrent builds retain the same original.
const BINDING_BYTES: usize = 256;

struct ActiveRecipe {
    recipe: Recipe,
    groups: BTreeSet<Ticket>,
    charge: usize,
}

/// Live recipe ownership and a reverse index by projected identity. Different
/// original archives can converge to identical projected bytes.
#[derive(Default)]
pub(super) struct ActiveProjections {
    originals: BTreeMap<ContentId, ActiveRecipe>,
    projected: BTreeMap<ContentId, BTreeSet<ContentId>>,
}

impl ActiveProjections {
    fn lookup(&self, original: BlobRef) -> Result<Option<Recipe>> {
        let Some(active) = self.originals.get(&original.id) else {
            return Ok(None);
        };
        ensure!(
            active.recipe.original() == original,
            "active archive original length mismatch"
        );
        Ok(Some(Arc::clone(&active.recipe)))
    }

    fn charge(&self, recipe: &ArchiveProjection) -> Result<usize> {
        if let Some(active) = self.originals.get(&recipe.original().id) {
            ensure!(
                active.recipe.projected() == recipe.projected(),
                "inconsistent archive projection"
            );
            Ok(0)
        } else {
            recipe.retained_bytes()
        }
    }

    fn insert(&mut self, ticket: Ticket, recipe: Recipe, charge: usize) {
        let original = recipe.original().id;
        let projected = recipe.projected().id;
        self.originals
            .entry(original)
            .or_insert_with(|| ActiveRecipe {
                recipe,
                groups: BTreeSet::new(),
                charge,
            })
            .groups
            .insert(ticket);
        self.projected
            .entry(projected)
            .or_default()
            .insert(original);
    }

    pub(super) fn remove_group(&mut self, ticket: Ticket, recipes: &GroupProjections) -> usize {
        let mut released = 0;
        for (&original, projected) in recipes {
            let std::collections::btree_map::Entry::Occupied(mut active) =
                self.originals.entry(original)
            else {
                continue;
            };
            active.get_mut().groups.remove(&ticket);
            if !active.get().groups.is_empty() {
                continue;
            }
            released += active.remove().charge;
            if let std::collections::btree_map::Entry::Occupied(mut index) =
                self.projected.entry(projected.id)
            {
                index.get_mut().remove(&original);
                if index.get().is_empty() {
                    index.remove();
                }
            }
        }
        released
    }

    fn candidates(&self, state: &State, blob: BlobRef) -> Result<Vec<Recipe>> {
        let Some(originals) = self.projected.get(&blob.id) else {
            return Ok(Vec::new());
        };
        let now = Instant::now();
        let mut candidates = Vec::new();
        for original in originals {
            let active = self
                .originals
                .get(original)
                .context("missing active archive recipe")?;
            ensure!(
                active.recipe.projected() == blob,
                "projected blob length mismatch"
            );
            if active.groups.iter().any(|ticket| {
                state
                    .groups
                    .get(ticket)
                    .is_some_and(|group| group.expires > now)
            }) {
                candidates.push(Arc::clone(&active.recipe));
            }
        }
        Ok(candidates)
    }
}

#[derive(Clone)]
enum Derivation {
    Projected(Recipe),
    Unchanged,
}

impl Derivation {
    fn charge(&self) -> Result<usize> {
        match self {
            Self::Projected(recipe) => recipe.retained_bytes(),
            Self::Unchanged => Ok(256),
        }
    }
}

struct Entry {
    original_size: u64,
    derivation: Derivation,
    charge: usize,
    used: u64,
}

#[derive(Default)]
struct MemoState {
    entries: BTreeMap<ContentId, Entry>,
    age: BTreeSet<(u64, ContentId)>,
    sequence: u64,
    bytes: usize,
}

impl MemoState {
    fn get(&mut self, original: BlobRef) -> Result<Option<Derivation>> {
        let Some(entry) = self.entries.get_mut(&original.id) else {
            return Ok(None);
        };
        ensure!(
            entry.original_size == original.size,
            "archive memo original length mismatch"
        );
        self.age.remove(&(entry.used, original.id));
        self.sequence = self
            .sequence
            .checked_add(1)
            .context("archive memo sequence overflow")?;
        entry.used = self.sequence;
        self.age.insert((entry.used, original.id));
        Ok(Some(entry.derivation.clone()))
    }

    fn insert(&mut self, original: BlobRef, derivation: Derivation, limit: usize) -> Result<()> {
        let charge = derivation.charge()?;
        if charge > limit {
            return Ok(());
        }
        // The per-key derivation gate guarantees the entry is absent.
        while charge > limit.saturating_sub(self.bytes) {
            let (_, id) = self.age.pop_first().context("missing archive memo age")?;
            self.bytes -= self
                .entries
                .remove(&id)
                .context("missing archive memo entry")?
                .charge;
        }
        self.sequence = self
            .sequence
            .checked_add(1)
            .context("archive memo sequence overflow")?;
        let used = self.sequence;
        self.age.insert((used, original.id));
        self.entries.insert(
            original.id,
            Entry {
                original_size: original.size,
                derivation,
                charge,
                used,
            },
        );
        self.bytes += charge;
        Ok(())
    }
}

/// Byte-bounded idle memo with bounded per-content single-flight stripes.
/// No idle content pins and no cached failures. The memo can outlive a group
/// but never supplies authorization or guarantees physical residency.
pub(super) struct ProjectionMemo {
    limit: usize,
    state: Mutex<MemoState>,
    gates: [Mutex<()>; 32],
}

impl ProjectionMemo {
    pub(super) fn new(limit: usize) -> Self {
        Self {
            limit,
            state: Mutex::default(),
            gates: std::array::from_fn(|_| Mutex::new(())),
        }
    }

    fn lock(&self) -> Result<MutexGuard<'_, MemoState>> {
        self.state
            .lock()
            .map_err(|_| anyhow!("archive projection memo poisoned"))
    }

    fn lookup(&self, original: BlobRef) -> Result<Option<Derivation>> {
        self.lock()?.get(original)
    }

    fn derive(&self, store: &crate::NativeStore, original: BlobRef) -> Result<Option<Derivation>> {
        if let Some(saved) = self.lookup(original)? {
            return Ok(Some(saved));
        }
        let index = usize::from(original.id.0[0]) % self.gates.len();
        let _gate = self.gates[index]
            .lock()
            .map_err(|_| anyhow!("archive projection gate poisoned"))?;
        if let Some(saved) = self.lookup(original)? {
            return Ok(Some(saved));
        }
        let Some(mut source) = store.open_available_blob(original)? else {
            return Ok(None);
        };
        let derivation = match ArchiveProjection::derive_verified(original, &mut source)? {
            Some(recipe) if recipe.projected() != original => {
                Derivation::Projected(Arc::new(recipe))
            }
            _ => Derivation::Unchanged,
        };
        self.lock()?
            .insert(original, derivation.clone(), self.limit)?;
        Ok(Some(derivation))
    }
}

fn authorized(state: &State, ticket: Ticket, original: BlobRef) -> Result<Option<&super::Group>> {
    let Some(group) = state
        .groups
        .get(&ticket)
        .filter(|group| group.expires > Instant::now())
    else {
        return Ok(None);
    };
    ensure!(
        group.blobs.get(&original.id) == Some(&original.size),
        "archive original is not retained by this owner group"
    );
    Ok(Some(group))
}

impl OwnerLeases {
    pub(super) fn project_archives(
        &self,
        ticket: Ticket,
        originals: &[BlobRef],
    ) -> Result<OwnerLeaseReply> {
        ensure!(
            !originals.is_empty() && originals.len() <= MAX_ARCHIVE_PROJECTION_BATCH,
            "invalid archive projection batch"
        );
        // Authenticate the entire batch before performing the first derivation.
        {
            let state = self.lock()?;
            for &original in originals {
                if authorized(&state, ticket, original)?.is_none() {
                    return Ok(OwnerLeaseReply::Expired);
                }
            }
        }
        let outcomes = originals
            .iter()
            .map(|&original| self.project_archive(ticket, original))
            .collect::<Result<Vec<_>>>()?;
        Ok(OwnerLeaseReply::Projections(outcomes))
    }
}

impl OwnerLeases {
    /// Derive and retain a projection of an exact original already pinned by
    /// this group. Caller must independently authorize the archive's link role.
    /// No client-provided recipe or projected digest is accepted.
    ///
    /// # Errors
    /// Returns an error for an undeclared original, invalid archive or store failure.
    pub fn project_archive(&self, ticket: Ticket, original: BlobRef) -> Result<OwnerProjection> {
        self.reap()?;
        let active = {
            let state = self.lock()?;
            let Some(group) = authorized(&state, ticket, original)? else {
                return Ok(OwnerProjection::Expired);
            };
            if let Some(&projected) = group.projections.get(&original.id) {
                return Ok(OwnerProjection::Projected(projected));
            }
            state.projections.lookup(original)?
        };
        // The immutable CAS descriptor retains source bytes even if a
        // concurrent group release permits unlinking during derivation.
        let derivation = if let Some(recipe) = active {
            Some(Derivation::Projected(recipe))
        } else {
            self.projection_memo.derive(&self.store, original)?
        };
        let mut state = self.lock()?;
        let Some(group) = authorized(&state, ticket, original)? else {
            return Ok(OwnerProjection::Expired);
        };
        if let Some(&projected) = group.projections.get(&original.id) {
            return Ok(OwnerProjection::Projected(projected));
        }
        let recipe = match derivation {
            Some(Derivation::Projected(recipe)) => recipe,
            Some(Derivation::Unchanged) => return Ok(OwnerProjection::Unchanged),
            None => return Ok(OwnerProjection::Unavailable),
        };
        let shared_charge = state.projections.charge(&recipe)?;
        let charge = shared_charge
            .checked_add(BINDING_BYTES)
            .context("archive lease metadata overflow")?;
        if charge > self.max_metadata_bytes.saturating_sub(state.bytes) {
            return Ok(OwnerProjection::Capacity);
        }
        let projected = recipe.projected();
        let group = state
            .groups
            .get_mut(&ticket)
            .context("missing authorized owner group")?;
        group.projections.insert(original.id, projected);
        group.bytes += BINDING_BYTES;
        state.bytes += charge;
        state.projections.insert(ticket, recipe, shared_charge);
        drop(state);
        Ok(OwnerProjection::Projected(projected))
    }

    /// Identify declared blobs with a currently live local recipe without
    /// opening the original archives. The staging reader must recheck
    /// ownership, since the originating lease may close after this lookup.
    /// # Errors
    /// Invalid content lengths or inconsistent owner metadata.
    pub fn available_projections(&self, blobs: &[BlobRef]) -> Result<BTreeSet<ContentId>> {
        let state = self.lock()?;
        let mut available = BTreeSet::new();
        for &blob in blobs {
            if !state.projections.candidates(&state, blob)?.is_empty() {
                available.insert(blob.id);
            }
        }
        drop(state);
        Ok(available)
    }

    /// Open a projected identity from any still-retained exact original.
    /// The caller must first authorize the requested projected blob for the
    /// recipient (the same capability boundary as ordinary CAS delivery).
    /// The owned reader survives concurrent group release and file unlinking.
    ///
    /// # Errors
    /// Inconsistent length, malformed recipe or physical store failure.
    pub fn open_projected(&self, blob: BlobRef) -> Result<Option<ProjectionReader<BlobReader>>> {
        let candidates = {
            let state = self.lock()?;
            state.projections.candidates(&state, blob)?
        };
        for recipe in candidates {
            ensure!(recipe.projected() == blob, "projected blob length mismatch");
            let original = recipe.original();
            if let Some(source) = self.store.open_available_blob(original)? {
                let reader = recipe.reader(original, source)?;
                // Credit the physical original, not the virtual projected
                // digest which has never needed storage. Recipe discovery
                // and availability probes do not count as delivery.
                self.store.record_delivery_open(original.id);
                return Ok(Some(reader));
            }
        }
        Ok(None)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn negative_entries_are_byte_bounded_and_recent_access_survives() -> Result<()> {
        let mut state = MemoState::default();
        let a = BlobRef {
            id: ContentId::of(b"a"),
            size: 1,
        };
        let b = BlobRef {
            id: ContentId::of(b"b"),
            size: 1,
        };
        let c = BlobRef {
            id: ContentId::of(b"c"),
            size: 1,
        };
        state.insert(a, Derivation::Unchanged, 512)?;
        state.insert(b, Derivation::Unchanged, 512)?;
        assert!(matches!(state.get(a)?, Some(Derivation::Unchanged)));
        state.insert(c, Derivation::Unchanged, 512)?;
        assert_eq!(state.bytes, 512);
        assert_eq!(state.entries.len(), 2);
        assert!(state.get(a)?.is_some());
        assert!(state.get(b)?.is_none());
        assert!(state.get(c)?.is_some());
        assert!(state.get(BlobRef { size: 2, ..a }).is_err());
        Ok(())
    }
}
