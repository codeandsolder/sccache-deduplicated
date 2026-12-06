//! Retained compiler probe records cross private executor lifetimes, but
//! never cross authenticated caller scopes. The supervisor treats records as
//! opaque bounded bytes; only an executor may interpret and validate paths.
use crate::build_runtime::ContentId;
use anyhow::{Result, ensure};
use lru::LruCache;
use serde::{Deserialize, Serialize};
use std::{
    num::NonZeroUsize,
    sync::{Arc, Condvar, Mutex},
    time::Duration,
};

pub const MAX_ENTRY_BYTES: usize = 1024 * 1024;
const ENTRY_LIMIT: NonZeroUsize = NonZeroUsize::MIN.saturating_add(127);
type Key = (ContentId, [u8; 32]);
// Singleflight is a latency optimization, not a dependency between compiler
// processes. A wrapper may issue a nested managed compiler request.
const COALESCE_WAIT: Duration = Duration::from_secs(1);

#[derive(Default)]
struct SlotState {
    entry: Option<Vec<u8>>,
    active: bool,
}

#[derive(Default)]
struct Slot {
    state: Mutex<SlotState>,
    ready: Condvar,
}

impl Slot {
    fn lease(&self) -> Result<Option<Lease<'_>>> {
        let (mut state, _) = self
            .ready
            .wait_timeout_while(
                self.state
                    .lock()
                    .map_err(|_| anyhow::anyhow!("probe slot poisoned"))?,
                COALESCE_WAIT,
                |state| state.active,
            )
            .map_err(|_| anyhow::anyhow!("probe slot poisoned"))?;
        if state.active {
            return Ok(None);
        }
        state.active = true;
        let entry = state.entry.take();
        drop(state);
        Ok(Some(Lease { slot: self, entry }))
    }
}

/// Release the producer slot even if validation unwinds.
struct Lease<'a> {
    slot: &'a Slot,
    entry: Option<Vec<u8>>,
}

impl Drop for Lease<'_> {
    fn drop(&mut self) {
        let mut state = self
            .slot
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if !std::thread::panicking() {
            state.entry = self.entry.take();
        }
        state.active = false;
        drop(state);
        self.slot.ready.notify_one();
    }
}

#[derive(Debug, Serialize, Deserialize)]
pub enum Update {
    Keep,
    Discard,
    Publish(#[serde(with = "serde_bytes")] Vec<u8>),
}

impl Update {
    fn apply(self, entry: &mut Option<Vec<u8>>) -> Result<()> {
        match self {
            Self::Keep => ensure!(entry.is_some(), "cannot retain an absent probe record"),
            Self::Discard => *entry = None,
            Self::Publish(bytes) => {
                ensure!(
                    !bytes.is_empty() && bytes.len() <= MAX_ENTRY_BYTES,
                    "invalid retained probe size"
                );
                *entry = Some(bytes);
            }
        }
        Ok(())
    }
}

pub struct ProbeStore {
    slots: Mutex<LruCache<Key, Arc<Slot>>>,
}

impl Default for ProbeStore {
    fn default() -> Self {
        Self {
            slots: Mutex::new(LruCache::new(ENTRY_LIMIT)),
        }
    }
}

impl ProbeStore {
    fn slot(&self, key: Key) -> Result<Arc<Slot>> {
        let mut slots = self
            .slots
            .lock()
            .map_err(|_| anyhow::anyhow!("probe index poisoned"))?;
        if let Some(slot) = slots.get(&key) {
            return Ok(Arc::clone(slot));
        }
        let slot = Arc::new(Slot::default());
        slots.put(key, Arc::clone(&slot));
        drop(slots);
        Ok(slot)
    }

    /// Coalesce scoped queries without an indefinite producer dependency.
    ///
    /// The index and slot mutexes are never held across filesystem or IPC
    /// operations. After the coalescing deadline, run independently and
    /// discard that transaction's proposed publication.
    pub(crate) fn transact<T>(
        &self,
        scope: ContentId,
        key: [u8; 32],
        work: impl FnOnce(Option<&[u8]>) -> Result<(T, Update)>,
    ) -> Result<T> {
        let key = (scope, key);
        let slot = self.slot(key)?;
        let Some(mut lease) = slot.lease()? else {
            let (result, update) = work(None)?;
            update.apply(&mut None)?;
            return Ok(result);
        };
        let result = work(lease.entry.as_deref()).and_then(|(result, update)| {
            update.apply(&mut lease.entry)?;
            Ok(result)
        });
        if result.is_err() {
            lease.entry = None;
        }
        let empty = lease.entry.is_none();
        drop(lease);
        if empty {
            let mut slots = self
                .slots
                .lock()
                .map_err(|_| anyhow::anyhow!("probe index poisoned"))?;
            // Remove an empty slot only when no other caller owns or awaits
            // it. An evicted lease cannot remove a newer slot.
            if Arc::strong_count(&slot) == 2
                && slots
                    .peek(&key)
                    .is_some_and(|existing| Arc::ptr_eq(existing, &slot))
            {
                slots.pop(&key);
            }
        }
        result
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
    fn retained_records_are_scope_bound_and_capacity_limited() -> Result<()> {
        let store = ProbeStore::default();
        let a = ContentId::of(b"caller A");
        let b = ContentId::of(b"caller B");
        let key = [42; 32];
        store.transact(a, key, |candidate| {
            assert!(candidate.is_none());
            Ok(((), Update::Publish(vec![1])))
        })?;
        store.transact(b, key, |candidate| {
            assert!(candidate.is_none());
            Ok(((), Update::Discard))
        })?;
        store.transact(a, key, |candidate| {
            assert_eq!(candidate, Some([1].as_slice()));
            Ok(((), Update::Keep))
        })?;
        for index in 0..=ENTRY_LIMIT.get() {
            let key = *blake3::hash(&index.to_le_bytes()).as_bytes();
            store.transact(a, key, |_| Ok(((), Update::Publish(vec![2]))))?;
        }
        assert_eq!(
            store
                .slots
                .lock()
                .map_err(|_| anyhow::anyhow!("probe index poisoned"))?
                .len(),
            ENTRY_LIMIT.get()
        );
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
}
