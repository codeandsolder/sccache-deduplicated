//! Membership-only consumer of the committed CAS mutation journal. Ownership
//! changes, allocation settlement and usage checkpoints do not change the
//! advertised set.
use std::collections::{HashMap, hash_map::Entry};

use anyhow::{Result, ensure};
use redb::{ReadTransaction, ReadableTable, ReadableTableMetadata};

use crate::{BlobResidency, ContentId, residency::CountingResidency, store::BLOBS};

#[derive(Default)]
pub(super) struct MembershipChanges(HashMap<ContentId, bool>);

impl MembershipChanges {
    pub(super) fn record(&mut self, id: ContentId, present: bool) {
        match self.0.entry(id) {
            Entry::Occupied(entry) if *entry.get() != present => {
                entry.remove();
            }
            Entry::Occupied(_) => {}
            Entry::Vacant(entry) => {
                entry.insert(present);
            }
        }
    }

    pub(super) fn merge(&mut self, other: Self) {
        for (id, present) in other.0 {
            self.record(id, present);
        }
    }

    pub(super) fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    pub(super) fn len(&self) -> usize {
        self.0.len()
    }
}

#[derive(Default)]
pub(super) struct ResidencyCache(Option<CountingResidency>);

impl ResidencyCache {
    pub(super) fn snapshot(&mut self) -> Option<BlobResidency> {
        self.0.as_mut().map(CountingResidency::snapshot)
    }

    pub(super) fn refresh(
        &mut self,
        read: &ReadTransaction,
        changes: Option<MembershipChanges>,
    ) -> Result<Option<BlobResidency>> {
        let blobs = read.open_table(BLOBS)?;
        let count = blobs.len()?;
        // Hysteresis avoids repeatedly changing the modulus as the CAS
        // fluctuates around its steady-state population.
        if let (Some(filter), Some(changes)) = (self.0.as_mut(), changes)
            && filter.fits(count)
        {
            for (id, present) in changes.0 {
                if present {
                    filter.insert(id);
                } else {
                    filter.remove(id)?;
                }
            }
            ensure!(
                filter.count() == count,
                "residency journal missed a membership transition"
            );
        } else {
            self.0 = CountingResidency::for_count(count);
            if let Some(filter) = self.0.as_mut() {
                for entry in blobs.iter()? {
                    let (id, _) = entry?;
                    filter.insert(ContentId(*id.value()));
                }
            }
        }
        Ok(self.snapshot())
    }
}
