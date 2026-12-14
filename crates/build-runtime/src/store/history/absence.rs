//! An invocation-scoped negative catalog witness, never a worker residency
//! hint. A publication invalidates only its own action's witnesses.
use std::sync::{
    Arc, Mutex, MutexGuard,
    atomic::{AtomicU64, Ordering},
};

use super::super::memo::Slots;
use crate::ActionKey;
use anyhow::{Result, anyhow};

#[derive(Default)]
pub(super) struct Epoch {
    sequence: AtomicU64,
    writer: Mutex<()>,
}

impl Epoch {
    fn sequence(&self) -> u64 {
        self.sequence.load(Ordering::Acquire)
    }

    pub(super) fn publishing(&self) -> Result<Publication<'_>> {
        // The redb writer is already exclusive. This lock only orders its
        // commit boundary with the next writer acquiring the same key.
        let writer = self
            .writer
            .lock()
            .map_err(|_| anyhow!("result absence publication lock poisoned"))?;
        self.sequence.fetch_add(1, Ordering::AcqRel);
        Ok(Publication {
            epoch: self,
            _writer: writer,
        })
    }
}

pub(super) struct Publication<'a> {
    epoch: &'a Epoch,
    _writer: MutexGuard<'a, ()>,
}

impl Drop for Publication<'_> {
    fn drop(&mut self) {
        self.epoch.sequence.fetch_add(1, Ordering::Release);
    }
}

#[derive(Default)]
pub(super) struct Index(Slots<ActionKey, Epoch>);

impl Index {
    pub(super) fn epoch(&self, action: ActionKey) -> Result<Arc<Epoch>> {
        self.0.slot(action, |_| false)
    }
}

/// A missing receipt observed before a publication began. Holding the
/// witness keeps the action's epoch slot alive; unrelated publications
/// cannot invalidate it.
#[derive(Clone)]
pub struct AbsenceWitness {
    epoch: Arc<Epoch>,
    sequence: u64,
}

impl AbsenceWitness {
    pub(super) fn begin(epoch: Arc<Epoch>) -> Self {
        let sequence = epoch.sequence();
        Self { epoch, sequence }
    }

    pub(crate) fn current(&self) -> bool {
        self.sequence.is_multiple_of(2) && self.epoch.sequence() == self.sequence
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn absence_cannot_be_recorded_during_publication() -> Result<()> {
        let index = Index::default();
        let key = ActionKey([1; 32]);
        let epoch = index.epoch(key)?;
        let before = AbsenceWitness::begin(epoch.clone());
        assert!(before.current());
        let publishing = epoch.publishing()?;
        assert!(!before.current());
        let concurrent = AbsenceWitness::begin(index.epoch(key)?);
        assert!(!concurrent.current());
        drop(publishing);
        assert!(!concurrent.current());
        assert!(AbsenceWitness::begin(index.epoch(key)?).current());
        Ok(())
    }
}
