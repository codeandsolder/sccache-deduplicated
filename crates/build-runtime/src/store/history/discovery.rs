//! Secondary index for distinct discovery receipts in the bounded result catalog.
//! No receipt or CAS bytes live here; history owns the record and eviction.
use std::collections::BTreeSet;

use anyhow::{Context, Result, ensure};
use redb::{
    ReadTransaction, ReadableTable, ReadableTableMetadata, TableDefinition, WriteTransaction,
};

use crate::ActionKey;

type Digest = [u8; 32];
type Candidate = [u8; 40];
const GROUPS: TableDefinition<'static, &Digest, &Candidate> =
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
    let candidate = candidate(group, generation);
    ensure!(
        write
            .open_table(GROUPS)?
            .insert(&action.0, &candidate)?
            .is_none(),
        "duplicate discovery reverse index"
    );
    ensure!(
        write
            .open_table(CANDIDATES)?
            .insert(&candidate, &action.0)?
            .is_none(),
        "duplicate discovery candidate"
    );
    Ok(())
}

fn generation(candidate: &Candidate) -> Result<u64> {
    Ok(u64::from_be_bytes(candidate[32..].try_into()?))
}

fn remove_candidate(
    candidates: &mut redb::Table<'_, &'static Candidate, &'static Digest>,
    action: &Digest,
    candidate: &Candidate,
) -> Result<()> {
    ensure!(
        candidates
            .remove(candidate)?
            .is_some_and(|removed| removed.value() == action),
        "missing discovery candidate"
    );
    Ok(())
}

pub(super) fn forget(write: &WriteTransaction, action: ActionKey, expected: u64) -> Result<()> {
    let mut groups = write.open_table(GROUPS)?;
    let Some(candidate) = groups.remove(&action.0)? else {
        return Ok(());
    };
    ensure!(
        generation(candidate.value())? == expected,
        "discovery index generation mismatch"
    );
    remove_candidate(
        &mut write.open_table(CANDIDATES)?,
        &action.0,
        candidate.value(),
    )
}

/// These are derived indexes. Reopening after an interrupted deployment or
/// a rollback may find aliases the authoritative result history has retired.
/// Reconcile them before using their charges or selecting candidates.
pub(super) fn reconcile(
    write: &WriteTransaction,
    mut current: impl FnMut(ActionKey, u64) -> Result<bool>,
) -> Result<()> {
    let mut groups = write.open_table(GROUPS)?;
    let mut candidates = write.open_table(CANDIDATES)?;
    ensure!(
        groups.len()? == candidates.len()?,
        "discovery index size mismatch"
    );
    let mut retired = Vec::new();
    for entry in groups.iter()? {
        let (action, candidate) = entry?;
        let action = *action.value();
        let candidate = *candidate.value();
        ensure!(
            candidates
                .get(&candidate)?
                .is_some_and(|entry| entry.value() == &action),
            "discovery index mismatch"
        );
        if !current(ActionKey(action), generation(&candidate)?)? {
            retired.push((action, candidate));
        }
    }
    for (action, candidate) in retired {
        groups.remove(&action)?;
        remove_candidate(&mut candidates, &action, &candidate)?;
    }
    Ok(())
}

/// Keep the ordinary receipt counter self-contained; charge derived indexes
/// by their authoritative record count when enforcing the shared budget.
fn charge(table: &impl ReadableTableMetadata) -> Result<u64> {
    table
        .len()?
        .checked_mul(INDEX_CHARGE)
        .context("discovery index size overflow")
}

pub(super) fn write_charge(write: &WriteTransaction) -> Result<u64> {
    charge(&write.open_table(GROUPS)?)
}

pub(super) fn read_charge(read: &ReadTransaction) -> Result<u64> {
    charge(&read.open_table(GROUPS)?)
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
        let generation = generation(key.value())?;
        if !rejected.contains(&generation) {
            return Ok(Some((ActionKey(*action.value()), generation)));
        }
    }
    Ok(None)
}
