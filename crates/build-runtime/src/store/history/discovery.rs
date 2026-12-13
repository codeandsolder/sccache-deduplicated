//! Secondary index for distinct discovery receipts in the bounded result catalog.
//! No receipt or CAS bytes live here; history owns the record and eviction.
use std::collections::BTreeSet;

use anyhow::{Result, ensure};
use redb::{ReadTransaction, ReadableTable, TableDefinition, WriteTransaction};

use crate::ActionKey;

type Digest = [u8; 32];
type Candidate = [u8; 40];
const GROUPS: TableDefinition<'static, &Digest, &Digest> =
    TableDefinition::new("discovery_receipt_groups_v1");
const CANDIDATES: TableDefinition<'static, &Candidate, &Digest> =
    TableDefinition::new("discovery_receipt_candidates_v1");

// Charge both directions of the secondary index (including fixed overhead).
pub(super) const INDEX_CHARGE: u64 = 160;

fn candidate(group: ActionKey, generation: u64) -> Candidate {
    let mut key = [0; 40];
    key[..32].copy_from_slice(&group.0);
    key[32..].copy_from_slice(&generation.to_be_bytes());
    key
}

pub(super) fn initialize(write: &WriteTransaction) -> Result<()> {
    write.open_table(GROUPS)?;
    write.open_table(CANDIDATES)?;
    Ok(())
}

pub(super) fn reset(write: &WriteTransaction) -> Result<()> {
    write.open_table(GROUPS)?.retain(|_, _| false)?;
    write.open_table(CANDIDATES)?.retain(|_, _| false)?;
    Ok(())
}

pub(super) fn insert(
    write: &WriteTransaction,
    group: ActionKey,
    action: ActionKey,
    generation: u64,
) -> Result<()> {
    ensure!(
        write
            .open_table(GROUPS)?
            .insert(&action.0, &group.0)?
            .is_none(),
        "duplicate discovery reverse index"
    );
    ensure!(
        write
            .open_table(CANDIDATES)?
            .insert(&candidate(group, generation), &action.0)?
            .is_none(),
        "duplicate discovery candidate"
    );
    Ok(())
}

pub(super) fn forget(write: &WriteTransaction, action: ActionKey, generation: u64) -> Result<u64> {
    let mut groups = write.open_table(GROUPS)?;
    let Some(group) = groups.remove(&action.0)? else {
        return Ok(0);
    };
    let mut candidates = write.open_table(CANDIDATES)?;
    ensure!(
        candidates
            .remove(&candidate(ActionKey(*group.value()), generation))?
            .is_some_and(|removed| removed.value() == &action.0),
        "missing discovery candidate"
    );
    Ok(INDEX_CHARGE)
}

/// Seek the next eligible generation without allocating or scanning unrelated
/// groups. Subsequent owner misses resume below the last candidate.
pub(super) fn next(
    read: &ReadTransaction,
    group: ActionKey,
    rejected: &BTreeSet<u64>,
    before: Option<u64>,
) -> Result<Option<(ActionKey, u64)>> {
    let upper = match before {
        Some(0) => return Ok(None),
        Some(generation) => generation - 1,
        None => u64::MAX,
    };
    let lower = candidate(group, 0);
    let upper = candidate(group, upper);
    let table = read.open_table(CANDIDATES)?;
    for item in table.range(&lower..=&upper)?.rev() {
        let (key, action) = item?;
        let generation = u64::from_be_bytes(key.value()[32..].try_into()?);
        if !rejected.contains(&generation) {
            return Ok(Some((ActionKey(*action.value()), generation)));
        }
    }
    Ok(None)
}
