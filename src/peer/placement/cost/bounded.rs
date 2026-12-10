//! Bounded observation history with an exact recency index.
//! Refreshing a sample replaces its old index entry, so the index stays
//! bounded even for arbitrarily many observations of one key.
use std::{
    collections::{BTreeMap, BTreeSet},
    time::{Duration, Instant},
};

pub trait Observation {
    fn seen(&self) -> Instant;
}

#[derive(Clone)]
pub struct History<K, V, const LIMIT: usize> {
    entries: BTreeMap<K, V>,
    recency: BTreeSet<(Instant, K)>,
}

impl<K, V, const LIMIT: usize> Default for History<K, V, LIMIT> {
    fn default() -> Self {
        Self {
            entries: BTreeMap::new(),
            recency: BTreeSet::new(),
        }
    }
}

impl<K: Ord + Copy, V: Observation, const LIMIT: usize> History<K, V, LIMIT> {
    pub fn fresh(&self, key: K, now: Instant, lifetime: Duration) -> Option<&V> {
        self.entries
            .get(&key)
            .filter(|sample| now.saturating_duration_since(sample.seen()) < lifetime)
    }

    pub fn insert(&mut self, key: K, sample: V) -> Option<V> {
        let seen = sample.seen();
        // Keep the existing admission policy: a new observation displaces
        // the oldest previous entry, with key order breaking timestamp ties.
        if !self.entries.contains_key(&key)
            && self.entries.len() >= LIMIT
            && let Some((_, oldest)) = self.recency.pop_first()
        {
            self.entries.remove(&oldest);
        }
        let previous = self.entries.insert(key, sample);
        if let Some(old) = &previous {
            self.recency.remove(&(old.seen(), key));
        }
        self.recency.insert((seen, key));
        previous
    }

    pub fn iter(&self) -> impl Iterator<Item = (&K, &V)> {
        self.entries.iter()
    }

    pub fn latest(&self) -> Option<Instant> {
        self.recency.last().map(|(seen, _)| *seen)
    }

    pub const fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    #[cfg(test)]
    pub const fn len(&self) -> usize {
        self.entries.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    impl Observation for (Instant, u64) {
        fn seen(&self) -> Instant {
            self.0
        }
    }

    #[test]
    fn history_retains_recent_observations_and_expires_at_exact_boundary() {
        let start = Instant::now();
        let later = start + Duration::from_secs(1);
        let newest = later + Duration::from_secs(1);
        let lifetime = Duration::from_secs(3);
        let mut history = History::<u8, _, 3>::default();
        for key in [3, 1, 2] {
            history.insert(key, (start, u64::from(key)));
        }
        // Refresh one of the tied oldest observations many times.
        for value in 0..100 {
            history.insert(1, (later, value));
        }
        history.insert(4, (newest, 4));
        assert!(history.fresh(2, newest, lifetime).is_none());
        assert_eq!(
            history.fresh(1, newest, lifetime).map(|sample| sample.1),
            Some(99)
        );
        assert!(history.fresh(3, newest, lifetime).is_some());
        assert_eq!(history.latest(), Some(newest));
        // A checkpoint restoration can arrive out of timestamp order.
        history.insert(5, (start, 5));
        assert!(history.fresh(3, newest, lifetime).is_none());
        assert!(history.fresh(5, newest, lifetime).is_some());
        assert!(history.fresh(5, start + lifetime, lifetime).is_none());
        history.insert(6, (newest, 6));
        assert!(history.fresh(5, newest, lifetime).is_none());
        assert_eq!(history.len(), 3);
    }
}
