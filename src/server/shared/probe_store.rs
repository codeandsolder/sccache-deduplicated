//! Retained compiler probe records cross private executor lifetimes, but
//! never cross authenticated caller scopes. The supervisor treats records as
//! opaque bounded bytes; only an executor may interpret and validate paths.
use crate::build_runtime::{ContentId, MetadataClock};
use anyhow::{Result, ensure};
use lru::LruCache;
use serde::{Deserialize, Serialize};
use std::{
    num::NonZeroUsize,
    sync::{
        Arc, Condvar, Mutex,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};

pub const MAX_ENTRY_BYTES: usize = 1024 * 1024;
// Loader witnesses are typically much smaller than the maximum entry.
// Bound both payload memory and per-record index overhead independently.
const ENTRY_LIMIT: NonZeroUsize = NonZeroUsize::MIN.saturating_add(8191);
const PAYLOAD_LIMIT: usize = 64 * 1024 * 1024;
// A single executor cannot pin more maximum-sized observations than the
// complete retained-payload budget.
pub(super) const MAX_PENDING_PROBES: usize = PAYLOAD_LIMIT / MAX_ENTRY_BYTES;
type Key = (ContentId, [u8; 32]);
// Singleflight is a latency optimization, not a dependency between compiler
// processes. A wrapper may issue a nested managed compiler request.
const COALESCE_WAIT: Duration = Duration::from_secs(1);

struct Budget {
    limit: usize,
    used: AtomicUsize,
}

struct RetainedRecord {
    bytes: Box<[u8]>,
    clock: Option<MetadataClock>,
    budget: Arc<Budget>,
}

impl RetainedRecord {
    fn try_new(
        bytes: Vec<u8>,
        clock: Option<MetadataClock>,
        budget: &Arc<Budget>,
    ) -> std::result::Result<Self, Vec<u8>> {
        let size = bytes.len();
        if budget
            .used
            .try_update(Ordering::AcqRel, Ordering::Acquire, |used| {
                used.checked_add(size).filter(|next| *next <= budget.limit)
            })
            .is_err()
        {
            return Err(bytes);
        }
        Ok(Self {
            bytes: bytes.into_boxed_slice(),
            clock,
            budget: Arc::clone(budget),
        })
    }
}

impl Drop for RetainedRecord {
    fn drop(&mut self) {
        self.budget
            .used
            .fetch_sub(self.bytes.len(), Ordering::AcqRel);
    }
}

#[derive(Default)]
struct SlotState {
    entry: Option<Arc<RetainedRecord>>,
    producing: bool,
}

#[derive(Default)]
struct Slot {
    state: Mutex<SlotState>,
    ready: Condvar,
}

impl Slot {
    fn state(&self) -> Result<std::sync::MutexGuard<'_, SlotState>> {
        self.state
            .lock()
            .map_err(|_| anyhow::anyhow!("probe slot poisoned"))
    }

    fn is_empty(&self) -> Result<bool> {
        let state = self.state()?;
        Ok(!state.producing && state.entry.is_none())
    }

    fn lease(&self, wait: bool) -> Result<Option<LeaseState>> {
        let state = self.state()?;
        let mut state = if wait {
            self.ready
                .wait_timeout_while(state, COALESCE_WAIT, |state| {
                    state.producing && state.entry.is_none()
                })
                .map_err(|_| anyhow::anyhow!("probe slot poisoned"))?
                .0
        } else {
            state
        };
        let clock = MetadataClock::capture();
        if state.entry.as_ref().is_some_and(|record| {
            record
                .clock
                .is_some_and(|old| !clock.is_some_and(|now| now.accepts(old)))
        }) {
            state.entry = None;
        }
        if let Some(record) = &state.entry {
            return Ok(Some(LeaseState {
                clock,
                candidate: Some(Arc::clone(record)),
                producer: false,
            }));
        }
        if state.producing {
            return Ok(None);
        }
        state.producing = true;
        drop(state);
        Ok(Some(LeaseState {
            clock,
            candidate: None,
            producer: true,
        }))
    }
}

/// A retained immutable observation is shared by independent validators.
/// Only a missing record requires a producer lease. A stale validator may
/// replace or discard its own snapshot, never a later observation.
struct LeaseState {
    clock: Option<MetadataClock>,
    candidate: Option<Arc<RetainedRecord>>,
    producer: bool,
}

/// An owned observation/producer lease can outlive a broker exchange.
/// Dropping it releases all charges and cold-producer ownership.
pub(super) struct ProbeLease<'a> {
    store: &'a ProbeStore,
    key: Key,
    slot: Arc<Slot>,
    state: LeaseState,
}

impl ProbeLease<'_> {
    pub(super) fn candidate(&self) -> Option<&[u8]> {
        self.state
            .candidate
            .as_ref()
            .map(|record| record.bytes.as_ref())
    }

    pub(super) fn complete(mut self, update: Update) -> Result<()> {
        self.update(update)
    }

    fn update(&mut self, update: Update) -> Result<()> {
        update.validate(self.state.candidate.is_some())?;
        if matches!(update, Update::Keep) {
            return Ok(());
        }
        // Keep lock order identical to index cleanup. No I/O takes place
        // while either mutex is held.
        let mut index = self.store.index()?;
        let mut state = self.slot.state()?;
        let current = match (&state.entry, &self.state.candidate) {
            (Some(current), Some(candidate)) => Arc::ptr_eq(current, candidate),
            (None, None) => self.state.producer && state.producing,
            _ => false,
        };
        if !current {
            return Ok(());
        }
        // Release both our references before admitting a replacement.
        // Other concurrent readers keep the old record charged until
        // their observations are no longer in use.
        state.entry = None;
        self.state.candidate = None;
        match update {
            Update::Publish(bytes) if self.state.clock.is_some_and(MetadataClock::is_current) => {
                state.entry = index.retain(bytes, self.state.clock).map(Arc::new);
            }
            Update::PublishImmutable(bytes) => {
                state.entry = index.retain(bytes, None).map(Arc::new);
            }
            _ => {}
        }
        drop(state);
        drop(index);
        Ok(())
    }
}

impl Drop for ProbeLease<'_> {
    fn drop(&mut self) {
        if self.state.producer {
            let mut state = self
                .slot
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            state.producing = false;
            drop(state);
            self.slot.ready.notify_all();
        }
        // Only the index and this lease may still own the empty slot.
        // Another caller that acquired the same slot prevents removal.
        if self.slot.is_empty().unwrap_or(false)
            && let Ok(mut index) = self.store.index()
            && Arc::strong_count(&self.slot) == 2
            && self.slot.is_empty().unwrap_or(false)
        {
            index.slots.pop(&self.key);
        }
    }
}

#[derive(Debug, Serialize, Deserialize)]
pub enum Update {
    Keep,
    Discard,
    Publish(#[serde(with = "serde_bytes")] Vec<u8>),
    PublishImmutable(#[serde(with = "serde_bytes")] Vec<u8>),
}

impl Update {
    pub(super) fn validate(&self, has_candidate: bool) -> Result<()> {
        match self {
            Self::Keep => ensure!(has_candidate, "cannot retain an absent probe record"),
            Self::Discard => {}
            Self::Publish(bytes) | Self::PublishImmutable(bytes) => ensure!(
                !bytes.is_empty() && bytes.len() <= MAX_ENTRY_BYTES,
                "invalid retained probe size"
            ),
        }
        Ok(())
    }
}

struct Index {
    slots: LruCache<Key, Arc<Slot>>,
    budget: Arc<Budget>,
}

impl Index {
    // The index owns one reference. An additional reference means a
    // producer or validator is using this slot; retired snapshots remain
    // independently charged until their last lease releases them.
    fn evict_idle(&mut self) -> bool {
        let victim = self
            .slots
            .iter()
            .rev()
            .find_map(|(key, slot)| (Arc::strong_count(slot) == 1).then_some(*key));
        victim.is_some_and(|key| self.slots.pop(&key).is_some())
    }

    fn slot(&mut self, key: Key) -> Option<Arc<Slot>> {
        if let Some(slot) = self.slots.get(&key) {
            return Some(Arc::clone(slot));
        }
        if self.slots.len() == self.slots.cap().get() && !self.evict_idle() {
            return None;
        }
        let slot = Arc::new(Slot::default());
        self.slots.put(key, Arc::clone(&slot));
        Some(slot)
    }

    fn retain(
        &mut self,
        mut bytes: Vec<u8>,
        clock: Option<MetadataClock>,
    ) -> Option<RetainedRecord> {
        if bytes.len() > self.budget.limit {
            return None;
        }
        loop {
            match RetainedRecord::try_new(bytes, clock, &self.budget) {
                Ok(record) => return Some(record),
                Err(unretained) => bytes = unretained,
            }
            if !self.evict_idle() {
                return None;
            }
        }
    }
}

pub struct ProbeStore {
    index: Mutex<Index>,
    store: Option<crate::build_runtime::NativeStore>,
    pub(super) installations: super::installations::Installations,
}

impl Default for ProbeStore {
    fn default() -> Self {
        Self::with_limits(ENTRY_LIMIT, PAYLOAD_LIMIT)
    }
}

impl ProbeStore {
    pub(crate) fn with_store(store: Option<crate::build_runtime::NativeStore>) -> Self {
        Self {
            store,
            ..Self::default()
        }
    }

    #[cfg(any(feature = "dist-server", test))]
    pub(crate) fn with_installations(
        mut self,
        installations: super::installations::Installations,
    ) -> Self {
        self.installations = installations;
        self
    }

    pub(crate) fn installation(
        &self,
        root: &std::fs::File,
    ) -> Result<Option<super::installations::Proof>> {
        self.installations.local(root, self.store.as_ref())
    }

    pub(crate) const fn artifact_store(&self) -> Option<&crate::build_runtime::NativeStore> {
        self.store.as_ref()
    }

    fn with_limits(entries: NonZeroUsize, bytes: usize) -> Self {
        Self {
            store: None,
            installations: super::installations::Installations::default(),
            index: Mutex::new(Index {
                slots: LruCache::new(entries),
                budget: Arc::new(Budget {
                    limit: bytes,
                    used: AtomicUsize::new(0),
                }),
            }),
        }
    }

    fn index(&self) -> Result<std::sync::MutexGuard<'_, Index>> {
        self.index
            .lock()
            .map_err(|_| anyhow::anyhow!("probe index poisoned"))
    }

    #[cfg(any(
        test,
        all(
            target_env = "gnu",
            any(target_arch = "x86_64", target_arch = "aarch64")
        )
    ))]
    fn unretained<T>(work: impl FnOnce(Option<&[u8]>) -> Result<(T, Update)>) -> Result<T> {
        let (result, update) = work(None)?;
        update.validate(false)?;
        Ok(result)
    }

    /// Acquire a shared observation or cold producer independently of
    /// the transport exchange that will eventually publish its result.
    ///
    /// An executor with outstanding transactions must not wait for a cold
    /// producer that could need that same transport to finish.
    pub(super) fn begin(
        &self,
        scope: ContentId,
        key: [u8; 32],
        wait: bool,
    ) -> Result<Option<ProbeLease<'_>>> {
        let key = (scope, key);
        let Some(slot) = self.index()?.slot(key) else {
            return Ok(None);
        };
        let Some(state) = slot.lease(wait)? else {
            return Ok(None);
        };
        Ok(Some(ProbeLease {
            store: self,
            key,
            slot,
            state,
        }))
    }

    /// Share retained observations and coalesce cold misses. The index and
    /// slot mutexes are never held across filesystem or IPC operations.
    #[cfg(any(
        test,
        all(
            target_env = "gnu",
            any(target_arch = "x86_64", target_arch = "aarch64")
        )
    ))]
    pub(crate) fn transact<T>(
        &self,
        scope: ContentId,
        key: [u8; 32],
        work: impl FnOnce(Option<&[u8]>) -> Result<(T, Update)>,
    ) -> Result<T> {
        let Some(lease) = self.begin(scope, key, true)? else {
            return Self::unretained(work);
        };
        // Failure authorizes no mutation. The lease's Drop releases the
        // producer and preserves any retained observation.
        let (result, update) = work(lease.candidate())?;
        lease.complete(update)?;
        Ok(result)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nested_transaction_never_waits_indefinitely_or_overwrites_producer() -> Result<()> {
        let store = ProbeStore::default();
        let scope = ContentId::of(b"nested caller");
        let key = [7; 32];
        store.transact(scope, key, |candidate| {
            assert!(candidate.is_none());
            store.transact(scope, key, |nested| {
                assert!(nested.is_none());
                Ok(((), Update::Publish(vec![2])))
            })?;
            Ok(((), Update::Publish(vec![1])))
        })?;
        store.transact(scope, key, |candidate| {
            assert_eq!(candidate, Some([1].as_slice()));
            Ok(((), Update::Keep))
        })
    }

    #[test]
    fn retained_readers_validate_concurrently_and_old_updates_cannot_replace_newer_records()
    -> Result<()> {
        let store = ProbeStore::default();
        let scope = ContentId::of(b"concurrent readers");
        let key = [5; 32];
        store.transact(scope, key, |_| Ok(((), Update::Publish(vec![1]))))?;
        // Simulate overlapping broker calls. The outer consumer still owns
        // its snapshot when the other consumer obtains and replaces it.
        for stale_update in [Update::Discard, Update::Publish(vec![3])] {
            store.transact(scope, key, |_| Ok(((), Update::Publish(vec![1]))))?;
            store.transact(scope, key, |candidate| {
                assert_eq!(candidate, Some([1].as_slice()));
                std::thread::scope(|threads| {
                    let replacement = threads.spawn(|| {
                        store.transact(scope, key, |other| {
                            assert_eq!(other, Some([1].as_slice()));
                            Ok(((), Update::Publish(vec![2])))
                        })
                    });
                    replacement
                        .join()
                        .map_err(|_| anyhow::anyhow!("reader panicked"))?
                })?;
                // Concurrent replacement cannot mutate borrowed bytes.
                assert_eq!(candidate, Some([1].as_slice()));
                Ok(((), stale_update))
            })?;
            store.transact(scope, key, |candidate| {
                assert_eq!(candidate, Some([2].as_slice()));
                Ok(((), Update::Keep))
            })?;
        }
        Ok(())
    }

    #[test]
    fn replaced_snapshot_remains_charged_until_last_reader_releases_it() -> Result<()> {
        let store = ProbeStore::with_limits(NonZeroUsize::MIN.saturating_add(3), 8);
        let scope = ContentId::of(b"retired snapshots");
        let key = [1; 32];
        let put =
            |key, size| store.transact(scope, key, |_| Ok(((), Update::Publish(vec![7; size]))));
        put(key, 4)?;
        store.transact(scope, key, |candidate| {
            assert_eq!(candidate, Some([7; 4].as_slice()));
            put(key, 4)?;
            // The old record is detached from the index but still borrowed.
            // Neither the old nor the replacement may be forgotten under
            // pressure; both are charged against the same budget.
            put([2; 32], 1)?;
            store.transact(scope, [2; 32], |other| {
                assert!(other.is_none());
                Ok(((), Update::Discard))
            })?;
            Ok(((), Update::Keep))
        })?;
        put([2; 32], 4)?;
        store.transact(scope, [2; 32], |candidate| {
            assert_eq!(candidate, Some([7; 4].as_slice()));
            Ok(((), Update::Keep))
        })?;
        store.transact(scope, key, |candidate| {
            assert_eq!(candidate, Some([7; 4].as_slice()));
            Ok(((), Update::Keep))
        })?;
        Ok(())
    }

    #[test]
    fn retained_records_are_scope_bound_and_capacity_limited() -> Result<()> {
        let store = ProbeStore::with_limits(NonZeroUsize::MIN.saturating_add(1), 32);
        let a = ContentId::of(b"caller A");
        let b = ContentId::of(b"caller B");
        let key = [42; 32];
        store.transact(a, key, |candidate| {
            assert!(candidate.is_none());
            Ok(((), Update::Publish(vec![1])))
        })?;
        store.transact(b, key, |candidate| {
            assert!(candidate.is_none());
            Ok(((), Update::Publish(vec![2])))
        })?;
        store.transact(a, key, |candidate| {
            assert_eq!(candidate, Some([1].as_slice()));
            Ok(((), Update::Keep))
        })?;
        store.transact(a, [43; 32], |_| Ok(((), Update::Publish(vec![3]))))?;
        // Observe the recently used entry before the next distinct key
        // needs a new slot at the deliberately tiny index limit.
        store.transact(a, key, |candidate| {
            assert_eq!(candidate, Some([1].as_slice()));
            Ok(((), Update::Keep))
        })?;
        store.transact(b, key, |candidate| {
            assert!(candidate.is_none());
            Ok(((), Update::Discard))
        })?;
        assert!(
            store
                .transact(a, key, |_| Ok((
                    (),
                    Update::Publish(vec![0; MAX_ENTRY_BYTES + 1])
                )))
                .is_err()
        );
        Ok(())
    }

    #[test]
    fn byte_pressure_preserves_recent_small_records_and_releases_replacements() -> Result<()> {
        let store = ProbeStore::with_limits(NonZeroUsize::MIN.saturating_add(7), 12);
        let scope = ContentId::of(b"byte budget");
        let put = |key: u8, size: usize| {
            store.transact(scope, [key; 32], |_| {
                Ok(((), Update::Publish(vec![key; size])))
            })
        };
        let get = |key: u8| {
            store.transact(scope, [key; 32], |candidate| {
                Ok((
                    candidate.map(<[u8]>::to_vec),
                    if candidate.is_some() {
                        Update::Keep
                    } else {
                        Update::Discard
                    },
                ))
            })
        };
        for key in 1..=4 {
            put(key, 3)?;
        }
        assert_eq!(get(1)?, Some(vec![1; 3]));
        put(5, 6)?;
        assert_eq!(get(1)?, Some(vec![1; 3]));
        assert_eq!(get(4)?, Some(vec![4; 3]));
        assert_eq!(get(2)?, None);
        assert_eq!(get(3)?, None);
        assert_eq!(get(5)?, Some(vec![5; 6]));
        // Shrinking a replacement frees its exact old byte charge.
        put(5, 1)?;
        put(6, 5)?;
        for (key, size) in [(1, 3), (4, 3), (5, 1), (6, 5)] {
            assert_eq!(get(key)?, Some(vec![key; size]));
        }
        put(7, 13)?;
        assert_eq!(get(7)?, None);
        assert_eq!(get(6)?, Some(vec![6; 5]));
        Ok(())
    }

    #[test]
    fn active_records_keep_their_charge_and_cannot_be_evicted() -> Result<()> {
        let scope = ContentId::of(b"active lease");
        for entries in [NonZeroUsize::MIN, NonZeroUsize::MIN.saturating_add(1)] {
            let store = ProbeStore::with_limits(entries, 8);
            let a = [1; 32];
            let b = [2; 32];
            store.transact(scope, a, |_| Ok(((), Update::Publish(vec![1; 8]))))?;
            store.transact(scope, a, |candidate| {
                assert_eq!(candidate, Some([1; 8].as_slice()));
                // Neither entry pressure nor byte pressure can evict the
                // active record. The independent computation still succeeds.
                assert_eq!(
                    store.transact(scope, b, |nested| {
                        assert!(nested.is_none());
                        Ok((7, Update::Publish(vec![2; 8])))
                    })?,
                    7
                );
                Ok(((), Update::Keep))
            })?;
            store.transact(scope, a, |candidate| {
                assert_eq!(candidate, Some([1; 8].as_slice()));
                Ok(((), Update::Discard))
            })?;
            store.transact(scope, b, |candidate| {
                assert!(candidate.is_none());
                Ok(((), Update::Publish(vec![2; 8])))
            })?;
            store.transact(scope, b, |candidate| {
                assert_eq!(candidate, Some([2; 8].as_slice()));
                Ok(((), Update::Keep))
            })?;
        }
        Ok(())
    }

    #[test]
    fn small_records_can_exceed_the_previous_count_limit() -> Result<()> {
        let store = ProbeStore::default();
        let scope = ContentId::of(b"small records");
        for index in 0_u32..512 {
            let key = *blake3::hash(&index.to_le_bytes()).as_bytes();
            store.transact(scope, key, |_| Ok(((), Update::Publish(vec![1; 4096]))))?;
        }
        for index in 0_u32..512 {
            let key = *blake3::hash(&index.to_le_bytes()).as_bytes();
            store.transact(scope, key, |candidate| {
                assert_eq!(candidate, Some([1; 4096].as_slice()));
                Ok(((), Update::Keep))
            })?;
        }
        Ok(())
    }
}
