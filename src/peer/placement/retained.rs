//! Short-lived residency hints from authenticated native publication.
//! The worker's real grace and consumer leases, not this index, own the bytes.

use sccache::{
    build_runtime::{ContentId, ResultManifest},
    dist::{NativeInputBlobs, NativeInputClosure},
};
use std::{
    collections::{BTreeMap, BTreeSet, HashMap},
    sync::Arc,
    time::{Duration, Instant},
};

const MAX_BLOBS: usize = 8192;
const MAX_INPUT_BLOBS: usize = 65_536;

#[derive(Clone, Default)]
struct ExpiringBlobs {
    blobs: BTreeMap<ContentId, (u64, Instant)>,
    expiry: BTreeSet<(Instant, ContentId)>,
}

impl ExpiringBlobs {
    fn contains(&self, id: ContentId, bytes: u64, now: Instant) -> bool {
        self.blobs
            .get(&id)
            .is_some_and(|&(size, expires)| size == bytes && expires > now)
    }

    fn reap(&mut self, now: Instant) {
        while self
            .expiry
            .first()
            .is_some_and(|(expires, _)| *expires <= now)
        {
            if let Some((_, id)) = self.expiry.pop_first() {
                self.blobs.remove(&id);
            }
        }
    }

    fn record(
        &mut self,
        blobs: impl IntoIterator<Item = (ContentId, u64)>,
        expires: Instant,
        now: Instant,
        limit: usize,
    ) {
        self.reap(now);
        if expires <= now {
            return;
        }
        for (id, size) in blobs {
            if let Some(&(previous_size, previous_expiry)) = self.blobs.get(&id) {
                // A duplicate digest can refresh only its existing extent.
                if previous_size != size || previous_expiry >= expires {
                    continue;
                }
                self.expiry.remove(&(previous_expiry, id));
            }
            self.blobs.insert(id, (size, expires));
            self.expiry.insert((expires, id));
            if self.blobs.len() > limit
                && let Some((_, id)) = self.expiry.pop_first()
            {
                self.blobs.remove(&id);
            }
        }
    }
}

// Small, frequently changing input trees are cheaper to record directly.
// Large shared image maps are indexed once and refresh only their expiry.
pub(super) const SHARED_TREE_MIN_BLOBS: usize = 256;
const MAX_SHARED_TREE_REFERENCES: usize = MAX_INPUT_BLOBS * 4;

#[derive(Clone, Default)]
struct SharedInputHints {
    trees: BTreeMap<usize, (Arc<NativeInputBlobs>, Instant)>,
    expiry: BTreeSet<(Instant, usize)>,
    // Shared independently of the short-lived expiry snapshot. Refreshing
    // an already known tree must not copy or iterate the SDK index.
    index: Arc<HashMap<ContentId, Vec<(usize, u64)>>>,
    references: usize,
}

impl SharedInputHints {
    fn contains(&self, id: ContentId, size: u64, now: Instant) -> bool {
        self.index.get(&id).is_some_and(|trees| {
            trees.iter().any(|&(key, bytes)| {
                bytes == size
                    && self
                        .trees
                        .get(&key)
                        .is_some_and(|(_, expires)| *expires > now)
            })
        })
    }

    fn remove_oldest(&mut self) {
        let Some((_, key)) = self.expiry.pop_first() else {
            return;
        };
        let Some((tree, _)) = self.trees.remove(&key) else {
            return;
        };
        self.references -= tree.len();
        let index = Arc::make_mut(&mut self.index);
        for id in tree.keys() {
            if let std::collections::hash_map::Entry::Occupied(mut entry) = index.entry(*id) {
                entry.get_mut().retain(|&(owner, _)| owner != key);
                if entry.get().is_empty() {
                    entry.remove();
                }
            }
        }
    }

    fn reap(&mut self, now: Instant) {
        while self
            .expiry
            .first()
            .is_some_and(|(expires, _)| *expires <= now)
        {
            self.remove_oldest();
        }
    }

    fn record(&mut self, tree: &Arc<NativeInputBlobs>, expires: Instant) {
        // The Arc retained in the entry prevents pointer reuse until removal.
        let key = Arc::as_ptr(tree) as usize;
        if let Some((_, previous)) = self.trees.get_mut(&key) {
            if *previous < expires {
                self.expiry.remove(&(*previous, key));
                *previous = expires;
                self.expiry.insert((expires, key));
            }
            return;
        }
        let index = Arc::make_mut(&mut self.index);
        for (&id, &size) in tree.iter() {
            index.entry(id).or_default().push((key, size));
        }
        self.references += tree.len();
        self.trees.insert(key, (Arc::clone(tree), expires));
        self.expiry.insert((expires, key));
        while self.references > MAX_SHARED_TREE_REFERENCES && self.trees.len() > 1 {
            self.remove_oldest();
        }
    }
}

/// The two evidence sources have different lifetimes and strength.
/// Acquired inputs were verified and pinned at publication, but may be
/// evicted after the job releases its leases. They bridge the heartbeat
/// inventory refresh interval, not the artifact-grace period.
#[derive(Clone, Default)]
pub struct RecentResidency {
    retained: Arc<ExpiringBlobs>,
    acquired: Arc<ExpiringBlobs>,
    shared: Arc<SharedInputHints>,
}

impl RecentResidency {
    pub(crate) fn contains(&self, id: ContentId, bytes: u64, now: Instant) -> bool {
        self.retained.contains(id, bytes, now)
            || self.acquired.contains(id, bytes, now)
            || self.shared.contains(id, bytes, now)
    }

    pub(super) fn contains_tree(&self, tree: &NativeInputBlobs, now: Instant) -> bool {
        self.shared
            .trees
            .get(&(std::ptr::from_ref(tree) as usize))
            .is_some_and(|(_, expires)| *expires > now)
    }

    pub(crate) fn retained(&self, id: ContentId, bytes: u64, now: Instant) -> bool {
        self.retained.contains(id, bytes, now)
    }

    pub(super) fn next_expiry(&self, now: Instant) -> Option<Instant> {
        [&self.retained, &self.acquired]
            .into_iter()
            .filter_map(|tier| {
                tier.expiry
                    .iter()
                    .find(|(at, _)| *at > now)
                    .map(|(at, _)| *at)
            })
            .chain(
                self.shared
                    .expiry
                    .iter()
                    .find(|(at, _)| *at > now)
                    .map(|(at, _)| *at),
            )
            .min()
    }

    pub(crate) fn reap(&mut self, now: Instant) {
        for tier in [&mut self.retained, &mut self.acquired] {
            if tier
                .expiry
                .first()
                .is_some_and(|(expires, _)| *expires <= now)
            {
                Arc::make_mut(tier).reap(now);
            }
        }
        if self
            .shared
            .expiry
            .first()
            .is_some_and(|(expires, _)| *expires <= now)
        {
            Arc::make_mut(&mut self.shared).reap(now);
        }
    }

    pub(crate) fn record(
        &mut self,
        manifest: &ResultManifest,
        anchor: Instant,
        retained_after_begin: Duration,
        now: Instant,
    ) -> anyhow::Result<()> {
        if let Some(expires) = anchor.checked_add(
            retained_after_begin.min(sccache_timing::timeouts().scheduler_result_hint_lifetime()),
        ) {
            Arc::make_mut(&mut self.retained).record(manifest.blobs()?, expires, now, MAX_BLOBS);
        }
        Ok(())
    }

    pub(crate) fn record_inputs(&mut self, inputs: &NativeInputClosure, now: Instant) {
        let Some(expires) =
            now.checked_add(sccache_timing::timeouts().scheduler_input_hint_lifetime())
        else {
            return;
        };
        self.reap(now);
        for tree in inputs.trees() {
            if tree.len() >= SHARED_TREE_MIN_BLOBS {
                Arc::make_mut(&mut self.shared).record(tree, expires);
            } else {
                Arc::make_mut(&mut self.acquired).record(
                    tree.iter().map(|(&id, &size)| (id, size)),
                    expires,
                    now,
                    MAX_INPUT_BLOBS,
                );
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use sccache::build_runtime::{Artifact, BlobRef};

    fn manifest(blob: BlobRef) -> ResultManifest {
        ResultManifest {
            exit_code: 0,
            outputs: BTreeMap::from([("result".into(), Artifact::File { blob, mode: None })]),
            stdout: None,
            stderr: None,
        }
    }

    #[test]
    fn forecast_residency_remains_stable_across_live_updates() {
        let now = Instant::now();
        let first = ContentId::of(b"first");
        let second = ContentId::of(b"second");
        let mut live = RecentResidency::default();
        live.record_inputs(&NativeInputClosure::from(BTreeMap::from([(first, 5)])), now);
        let snapshot = live.clone();
        live.record_inputs(
            &NativeInputClosure::from(BTreeMap::from([(second, 6)])),
            now,
        );
        assert!(live.contains(second, 6, now));
        assert!(!snapshot.contains(second, 6, now));
        live.reap(now + sccache_timing::timeouts().scheduler_input_hint_lifetime());
        assert!(snapshot.contains(first, 5, now));
        assert!(!snapshot.contains(
            first,
            5,
            now + sccache_timing::timeouts().scheduler_input_hint_lifetime()
        ));
    }

    #[test]
    fn shared_input_hints_keep_independent_expiry_across_overlapping_trees_and_snapshots() {
        let now = Instant::now();
        let lifetime = sccache_timing::timeouts().scheduler_input_hint_lifetime();
        let overlap = ContentId::of(b"common SDK input");
        let first_only = ContentId::of(b"only first");
        let second_only = ContentId::of(b"only second");
        let make_tree = |only| {
            let mut blobs = (0..SHARED_TREE_MIN_BLOBS)
                .map(|n| (ContentId::of(&n.to_le_bytes()), 1))
                .collect::<BTreeMap<_, _>>();
            blobs.extend([(overlap, 16), (only, 2)]);
            NativeInputClosure::from(blobs)
        };
        let first = make_tree(first_only);
        let second = make_tree(second_only);
        let mut recent = RecentResidency::default();
        recent.record_inputs(&first, now);
        recent.record_inputs(&second, now);
        let snapshot = recent.clone();
        let later = now + lifetime / 2;
        recent.record_inputs(&second, later);
        assert!(Arc::ptr_eq(&snapshot.shared.index, &recent.shared.index));
        let expired_first = now + lifetime;
        assert!(!recent.contains(first_only, 2, expired_first));
        assert!(recent.contains(second_only, 2, expired_first));
        assert!(recent.contains(overlap, 16, expired_first));
        assert!(!snapshot.contains(overlap, 16, expired_first));
        recent.reap(expired_first);
        assert!(recent.contains(overlap, 16, expired_first));
        assert!(!recent.contains(overlap, 17, expired_first));
        recent.reap(later + lifetime);
        assert!(!recent.contains(overlap, 16, later + lifetime));
        assert!(recent.shared.index.is_empty());
    }

    #[test]
    fn native_recent_acquired_inputs_expire_independently_of_retained_results() -> anyhow::Result<()>
    {
        let now = Instant::now();
        let blob = ContentId::of(b"input");
        let retained = BlobRef {
            id: ContentId::of(b"retained"),
            size: 8,
        };
        let grace = Duration::from_secs(60);
        let mut recent = RecentResidency::default();
        recent.record(&manifest(retained), now, grace, now)?;
        recent.record_inputs(
            &NativeInputClosure::from(BTreeMap::from([(blob, 5), (retained.id, retained.size)])),
            now,
        );
        assert!(recent.contains(blob, 5, now));
        assert!(!recent.retained(blob, 5, now));
        assert!(!recent.contains(blob, 6, now));
        let later = now + sccache_timing::timeouts().scheduler_input_hint_lifetime();
        assert!(!recent.contains(blob, 5, later));
        recent.reap(later);
        assert!(!recent.contains(blob, 5, later));
        assert!(recent.retained(retained.id, retained.size, later));
        assert!(recent.acquired.blobs.is_empty());
        assert!(recent.acquired.expiry.is_empty());
        recent.record_inputs(
            &NativeInputClosure::from(BTreeMap::from([(blob, 5)])),
            later,
        );
        assert!(recent.contains(blob, 5, later));
        assert!(!recent.retained(blob, 5, later));
        recent.reap(now + grace);
        assert!(!recent.contains(retained.id, retained.size, now + grace));
        Ok(())
    }

    #[test]
    fn native_retained_outputs_expire_from_negotiation_not_commit_time() -> anyhow::Result<()> {
        let now = Instant::now();
        let blob = BlobRef {
            id: ContentId::of(b"result"),
            size: 6,
        };
        let manifest = manifest(blob);
        let mut outputs = RecentResidency::default();
        let grace = Duration::from_secs(300);
        let committed = now + Duration::from_secs(120);
        outputs.record(&manifest, now, grace, committed)?;
        assert!(outputs.contains(blob.id, blob.size, committed));
        assert!(!outputs.contains(blob.id, blob.size + 1, committed));
        // A repeated commit cannot extend the original deadline.
        outputs.record(&manifest, now, grace, now + Duration::from_secs(240))?;
        assert!(outputs.contains(blob.id, blob.size, now + Duration::from_secs(299)));
        assert!(!outputs.contains(blob.id, blob.size, now + grace));
        outputs.reap(now + grace);
        assert!(outputs.retained.blobs.is_empty());
        assert!(outputs.retained.expiry.is_empty());
        outputs.record(&manifest, now, grace, now + grace)?;
        assert!(!outputs.contains(blob.id, blob.size, now + grace));
        Ok(())
    }

    #[test]
    fn native_retained_outputs_keep_longest_pin_and_bound_metadata() -> anyhow::Result<()> {
        let now = Instant::now();
        let blob = BlobRef {
            id: ContentId::of(b"result"),
            size: 6,
        };
        let result = manifest(blob);
        let mut outputs = RecentResidency::default();
        outputs.record(&result, now, Duration::from_secs(10), now)?;
        outputs.record(
            &result,
            now + Duration::from_secs(2),
            Duration::from_secs(20),
            now + Duration::from_secs(2),
        )?;
        let refresh = now + Duration::from_secs(3);
        // A shorter replay and a conflicting extent must not shorten or
        // extend the actual pin. Reap across the original deadline.
        outputs.record(&result, now, Duration::from_secs(5), refresh)?;
        outputs.record(
            &manifest(BlobRef { size: 7, ..blob }),
            refresh,
            Duration::from_secs(60),
            refresh,
        )?;
        assert!(!outputs.contains(blob.id, 7, refresh));
        let reaped = now + Duration::from_secs(10);
        outputs.reap(reaped);
        assert!(outputs.contains(blob.id, blob.size, reaped));
        let before_expiry = now + Duration::from_secs(21);
        assert!(outputs.contains(blob.id, blob.size, before_expiry));
        assert!(!outputs.contains(blob.id, blob.size, now + Duration::from_secs(22)));
        assert_eq!(outputs.retained.expiry.len(), 1);
        outputs.reap(now + Duration::from_secs(22));
        assert!(!outputs.contains(blob.id, blob.size, now + Duration::from_secs(22)));
        // Reacquire the result with a short deadline, then exert pressure.
        let pressure = now + Duration::from_secs(23);
        outputs.record(&result, pressure, Duration::from_secs(12), pressure)?;
        let mut large = ResultManifest {
            exit_code: 0,
            outputs: BTreeMap::new(),
            stdout: None,
            stderr: None,
        };
        for n in 0..=MAX_BLOBS {
            large.outputs.insert(
                n.to_string(),
                Artifact::File {
                    blob: BlobRef {
                        id: ContentId::of(&n.to_le_bytes()),
                        size: 1,
                    },
                    mode: None,
                },
            );
        }
        outputs.record(&large, pressure, Duration::from_secs(60), pressure)?;
        assert!(!outputs.contains(blob.id, blob.size, pressure));
        let available = (0..=MAX_BLOBS)
            .filter(|n| outputs.contains(ContentId::of(&n.to_le_bytes()), 1, pressure))
            .count();
        assert_eq!(available, MAX_BLOBS);
        // Both metadata indexes must stay bounded in memory.
        assert!(outputs.retained.blobs.len() <= MAX_BLOBS);
        assert!(outputs.retained.expiry.len() <= MAX_BLOBS);
        let later = pressure + Duration::from_secs(60);
        outputs.reap(later);
        assert!((0..=MAX_BLOBS).all(|n| !outputs.contains(
            ContentId::of(&n.to_le_bytes()),
            1,
            later
        )));
        Ok(())
    }
}
