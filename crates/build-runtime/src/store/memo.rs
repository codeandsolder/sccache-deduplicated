//! Per-identity coordination with amortized removal of unused slots.
use std::{
    collections::BTreeMap,
    sync::{Arc, Mutex, Weak},
};

use anyhow::{Result, anyhow};

const MEMO_SWEEP_THRESHOLD: usize = 64;

pub(super) struct Slots<K, V> {
    slots: Mutex<Index<K, V>>,
}

struct Index<K, V> {
    slots: BTreeMap<K, Arc<V>>,
    sweep_at: usize,
}

impl<K, V> Default for Slots<K, V> {
    fn default() -> Self {
        Self {
            slots: Mutex::new(Index {
                slots: BTreeMap::new(),
                sweep_at: MEMO_SWEEP_THRESHOLD,
            }),
        }
    }
}

impl<K: Ord, V: Default> Slots<K, V> {
    pub(super) fn slot(&self, key: K, live: impl Fn(&V) -> bool) -> Result<Arc<V>> {
        let mut index = self
            .slots
            .lock()
            .map_err(|_| anyhow!("memo index lock poisoned"))?;
        if let Some(slot) = index.slots.get(&key) {
            return Ok(Arc::clone(slot));
        }
        if index.slots.len() >= index.sweep_at {
            index
                .slots
                .retain(|_, slot| Arc::strong_count(slot) > 1 || live(slot));
            index.sweep_at = MEMO_SWEEP_THRESHOLD.max(index.slots.len().saturating_mul(2));
        }
        Ok(Arc::clone(index.slots.entry(key).or_default()))
    }
}

pub(super) fn weak_live<V>(value: &Mutex<Weak<V>>) -> bool {
    value
        .try_lock()
        .map_or(true, |value| value.strong_count() > 0)
}

#[cfg(target_os = "linux")]
impl<K: Ord, V> Slots<K, Mutex<Weak<V>>> {
    pub(super) fn weak_slot(&self, key: K) -> Result<Arc<Mutex<Weak<V>>>> {
        self.slot(key, weak_live)
    }
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;
    use anyhow::Context;
    use std::time::Duration;
    type WeakMemo<K, V> = Slots<K, Mutex<Weak<V>>>;

    #[test]
    fn unrelated_identities_do_not_share_a_preparation_lock() -> Result<()> {
        let memo = WeakMemo::<u64, u64>::default();
        let first = memo.weak_slot(1)?;
        let held = first.lock().expect("lock first identity");
        std::thread::scope(|scope| {
            let (send, receive) = std::sync::mpsc::channel();
            let memo = &memo;
            scope.spawn(move || {
                let second = memo.weak_slot(2).expect("second identity");
                let _guard = second.lock().expect("lock second identity");
                send.send(()).expect("receiver");
            });
            let result = receive.recv_timeout(Duration::from_secs(5));
            drop(held);
            result
        })?;
        Ok(())
    }

    #[test]
    fn memo_sweep_preserves_active_flights_and_discards_dead_slots() -> Result<()> {
        let memo = WeakMemo::<usize, usize>::default();
        let held = memo.weak_slot(0)?;
        let value = Arc::new(1);
        *memo.weak_slot(1)?.lock().expect("value slot") = Arc::downgrade(&value);
        for id in 2..MEMO_SWEEP_THRESHOLD * 4 {
            drop(memo.weak_slot(id)?);
        }
        let active = held.lock().expect("active flight");
        assert!(
            memo.weak_slot(0)?.try_lock().is_err(),
            "duplicate active flight"
        );
        drop(active);
        assert_eq!(
            *memo
                .weak_slot(1)?
                .lock()
                .expect("value slot")
                .upgrade()
                .context("live value")?,
            *value,
        );
        assert!(memo.slots.lock().expect("memo index").slots.len() <= MEMO_SWEEP_THRESHOLD);
        Ok(())
    }
}
