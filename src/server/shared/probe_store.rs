//! Retained compiler probe records cross private executor lifetimes, but
//! never cross authenticated caller scopes. The supervisor treats records as
//! opaque bounded bytes; only an executor may interpret and validate paths.
use crate::build_runtime::ContentId;
use anyhow::{Result, ensure};
use lru::LruCache;
use serde::{Deserialize, Serialize};
use std::{
    num::NonZeroUsize,
    sync::{Arc, Mutex},
};

pub(crate) const MAX_ENTRY_BYTES: usize = 1024 * 1024;
const ENTRY_LIMIT: NonZeroUsize = NonZeroUsize::MIN.saturating_add(127);
type Key = (ContentId, [u8; 32]);
type Slot = Arc<Mutex<Option<Vec<u8>>>>;

#[derive(Debug, Serialize, Deserialize)]
pub(crate) enum Update {
    Keep,
    Discard,
    Publish(#[serde(with = "serde_bytes")] Vec<u8>),
}

pub(crate) struct ProbeStore {
    slots: Mutex<LruCache<Key, Slot>>,
}

impl Default for ProbeStore {
    fn default() -> Self {
        Self {
            slots: Mutex::new(LruCache::new(ENTRY_LIMIT)),
        }
    }
}

impl ProbeStore {
    fn slot(&self, key: Key) -> Result<Slot> {
        let mut slots = self
            .slots
            .lock()
            .map_err(|_| anyhow::anyhow!("probe index poisoned"))?;
        if let Some(slot) = slots.get(&key) {
            return Ok(Arc::clone(slot));
        }
        let slot = Arc::new(Mutex::new(None));
        slots.put(key, Arc::clone(&slot));
        Ok(slot)
    }

    /// Keep a scoped query's slot through validation and publication.
    /// No filesystem operation occurs while holding the global index lock.
    pub(crate) fn transact<T>(
        &self,
        scope: ContentId,
        key: [u8; 32],
        work: impl FnOnce(Option<&[u8]>) -> Result<(T, Update)>,
    ) -> Result<T> {
        let key = (scope, key);
        let slot = self.slot(key)?;
        let mut entry = slot
            .lock()
            .map_err(|_| anyhow::anyhow!("probe slot poisoned"))?;
        let result = work(entry.as_deref()).and_then(|(result, update)| {
            match update {
                Update::Keep => ensure!(entry.is_some(), "cannot retain an absent probe record"),
                Update::Discard => *entry = None,
                Update::Publish(bytes) => {
                    ensure!(
                        !bytes.is_empty() && bytes.len() <= MAX_ENTRY_BYTES,
                        "invalid retained probe size"
                    );
                    *entry = Some(bytes);
                }
            }
            Ok(result)
        });
        if result.is_err() {
            *entry = None;
        }
        if entry.is_none() {
            let mut slots = self
                .slots
                .lock()
                .map_err(|_| anyhow::anyhow!("probe index poisoned"))?;
            // A slot evicted while in use cannot remove a newer slot.
            if slots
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
