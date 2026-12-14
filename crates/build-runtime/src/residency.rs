//! Compact, advisory residency snapshot. False positives affect placement
//! estimates only: every actual input still needs a verified store lease.

use crate::ContentId;
use serde::{Deserialize, Serialize};
use std::sync::Arc;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlobResidency {
    bits: Arc<[u8]>,
}

impl BlobResidency {
    pub const MAX_BYTES: usize = 1024 * 1024;

    /// Allocate twelve bits per indexed blob, subject to a bounded heartbeat.
    /// Returns no summary rather than a saturated, misleading filter.
    #[must_use = "the snapshot is absent when the index exceeds its budget"]
    pub fn for_count(count: u64) -> Option<Self> {
        Self::bytes_for_count(count).map(|bytes| Self {
            bits: vec![0; bytes].into(),
        })
    }

    #[must_use = "untrusted heartbeat summaries must be validated"]
    pub fn valid(&self) -> bool {
        (64..=Self::MAX_BYTES).contains(&self.bits.len())
    }

    fn bytes_for_count(count: u64) -> Option<usize> {
        let bytes = usize::try_from(count.checked_mul(12)?.div_ceil(8))
            .ok()?
            .max(64);
        (bytes <= Self::MAX_BYTES).then_some(bytes)
    }

    fn positions(bytes: usize, id: ContentId) -> [usize; 4] {
        let modulus = bytes * 8;
        std::array::from_fn(|i| {
            let mut digest = [0_u8; 8];
            digest.copy_from_slice(&id.0[i * 8..(i + 1) * 8]);
            // Modulus is bounded to 8 Mi bits and therefore fits usize.
            usize::try_from(u64::from_le_bytes(digest) % modulus as u64).unwrap_or(0)
        })
    }

    pub fn insert(&mut self, id: ContentId) {
        if self.valid() {
            let positions = Self::positions(self.bits.len(), id);
            let bits = Arc::make_mut(&mut self.bits);
            for position in positions {
                bits[position / 8] |= 1 << (position % 8);
            }
        }
    }

    #[must_use = "membership is an advisory scheduling hint"]
    pub fn may_contain(&self, id: ContentId) -> bool {
        self.valid()
            && Self::positions(self.bits.len(), id)
                .into_iter()
                .all(|position| self.bits[position / 8] & (1 << (position % 8)) != 0)
    }
}

// A mutable local counting filter and an immutable wire snapshot. Four-bit
// counters are enough for nearly all cells; exact sparse overflow counts
// handle arbitrary collisions, including adversarially selected digests.
#[cfg(all(unix, feature = "store"))]
pub(crate) struct CountingResidency {
    counters: Vec<u8>,
    overflow: std::collections::HashMap<usize, u32>,
    bits: Vec<u8>,
    snapshot: Option<BlobResidency>,
    count: u64,
}

#[cfg(all(unix, feature = "store"))]
impl CountingResidency {
    const MAX_COUNT: u64 = (BlobResidency::MAX_BYTES as u64 * 8) / 12;

    pub(crate) fn for_count(count: u64) -> Option<Self> {
        if count > Self::MAX_COUNT {
            return None;
        }
        let bytes = BlobResidency::bytes_for_count(
            count.saturating_add(count.div_ceil(4)).min(Self::MAX_COUNT),
        )?;
        Some(Self {
            counters: vec![0; bytes * 4],
            overflow: std::collections::HashMap::new(),
            bits: vec![0; bytes],
            snapshot: None,
            count: 0,
        })
    }

    pub(crate) const fn fits(&self, count: u64) -> bool {
        let capacity = (self.bits.len() as u64 * 8) / 12;
        count <= capacity && (self.bits.len() == 64 || count >= capacity / 2)
    }

    pub(crate) const fn count(&self) -> u64 {
        self.count
    }

    pub(crate) fn insert(&mut self, id: ContentId) {
        for position in BlobResidency::positions(self.bits.len(), id) {
            let cell = &mut self.counters[position / 2];
            let shift = (position % 2) * 4;
            let count = (*cell >> shift) & 15;
            if count == 15 {
                *self.overflow.entry(position).or_default() += 1;
            } else {
                *cell += 1 << shift;
                if count == 0 {
                    self.bits[position / 8] |= 1 << (position % 8);
                    self.snapshot = None;
                }
            }
        }
        self.count += 1;
    }

    pub(crate) fn remove(&mut self, id: ContentId) -> anyhow::Result<()> {
        anyhow::ensure!(self.count != 0, "residency count underflow");
        for position in BlobResidency::positions(self.bits.len(), id) {
            if let std::collections::hash_map::Entry::Occupied(mut overflow) =
                self.overflow.entry(position)
            {
                *overflow.get_mut() -= 1;
                if *overflow.get() == 0 {
                    overflow.remove();
                }
                continue;
            }
            let cell = &mut self.counters[position / 2];
            let shift = (position % 2) * 4;
            let count = (*cell >> shift) & 15;
            anyhow::ensure!(count != 0, "residency counter underflow");
            *cell -= 1 << shift;
            if count == 1 {
                self.bits[position / 8] &= !(1 << (position % 8));
                self.snapshot = None;
            }
        }
        self.count -= 1;
        Ok(())
    }

    pub(crate) fn snapshot(&mut self) -> BlobResidency {
        self.snapshot
            .get_or_insert_with(|| BlobResidency {
                bits: Arc::from(self.bits.as_slice()),
            })
            .clone()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(all(unix, feature = "store"))]
    use anyhow::Context as _;

    #[cfg(all(unix, feature = "store"))]
    #[test]
    fn counting_filter_removes_colliding_members_without_losing_survivors() -> anyhow::Result<()> {
        let mut filter = CountingResidency::for_count(100).context("counting filter")?;
        // Each eight-byte lane produces the same position; the last lane
        // distinguishes the IDs but is also congruent modulo the filter.
        let modulus = (filter.bits.len() * 8) as u64;
        let ids = (0_u64..100)
            .map(|i| {
                let mut id = [0; 32];
                id[24..].copy_from_slice(&(i * modulus).to_le_bytes());
                ContentId(id)
            })
            .collect::<Vec<_>>();
        for &id in &ids {
            filter.insert(id);
        }
        let before = filter.snapshot();
        for &id in &ids[..99] {
            filter.remove(id)?;
        }
        assert!(filter.snapshot().may_contain(ids[99]));
        assert!(Arc::ptr_eq(&before.bits, &filter.snapshot().bits));
        filter.remove(ids[99])?;
        assert!(!filter.snapshot().may_contain(ids[99]));
        assert!(before.may_contain(ids[99]));
        assert_eq!(filter.count(), 0);
        Ok(())
    }

    #[cfg(all(unix, feature = "store"))]
    #[test]
    fn counting_filter_keeps_low_false_positive_rate_during_churn() -> anyhow::Result<()> {
        let mut filter = CountingResidency::for_count(10_000).context("counting filter")?;
        let id = |i: u64| ContentId::of(&i.to_le_bytes());
        for i in 0..10_000 {
            filter.insert(id(i));
        }
        for i in 0..5_000 {
            filter.remove(id(i))?;
            filter.insert(id(10_000 + i));
        }
        let snapshot = filter.snapshot();
        assert!((5_000..15_000).all(|i| snapshot.may_contain(id(i))));
        assert!((0..5_000).filter(|&i| snapshot.may_contain(id(i))).count() < 75);
        Ok(())
    }

    #[test]
    fn snapshot_preserves_advertised_membership_after_live_mutation() -> anyhow::Result<()> {
        let first = ContentId::of(b"first");
        let second = ContentId::of(b"second");
        let mut inventory = BlobResidency::for_count(100).unwrap();
        inventory.insert(first);
        let snapshot = inventory.clone();
        inventory.insert(second);
        assert!(snapshot.may_contain(first));
        assert!(!snapshot.may_contain(second));
        assert!(inventory.may_contain(second));
        let decoded: BlobResidency = sccache_binary_codec::encoding()
            .decode(&sccache_binary_codec::encoding().encode(&snapshot)?)?;
        assert_eq!(decoded, snapshot);
        Ok(())
    }

    #[test]
    fn bounded_snapshot_has_no_false_negatives_and_low_false_positive_rate() {
        let mut filter = BlobResidency::for_count(10_000).unwrap();
        for i in 0_u64..10_000 {
            filter.insert(ContentId::of(&i.to_le_bytes()));
        }
        assert!((0_u64..10_000).all(|i| filter.may_contain(ContentId::of(&i.to_le_bytes()))));
        let false_positives = (10_000_u64..20_000)
            .filter(|i| filter.may_contain(ContentId::of(&i.to_le_bytes())))
            .count();
        assert!(false_positives < 150);
        assert!(BlobResidency::for_count(u64::MAX).is_none());
    }
}
