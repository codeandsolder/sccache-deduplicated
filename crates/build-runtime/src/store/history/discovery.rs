//! Secondary index for distinct discovery receipts in the bounded result catalog.
//! Replay metadata shares the ordinary history transaction and eviction budget.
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

const PAYLOADS: TableDefinition<'static, &Digest, &[u8]> =
    TableDefinition::new("discovery_replay_metadata_v1");
const PAYLOAD_BYTES: TableDefinition<'static, u8, u64> =
    TableDefinition::new("discovery_replay_charge_v1");

pub(super) fn payload_charge(bytes: &[u8]) -> Result<u64> {
    u64::try_from(bytes.len())?
        .checked_add(48)
        .context("discovery payload charge overflow")
}

fn change_charge(write: &WriteTransaction, change: impl FnOnce(u64) -> Option<u64>) -> Result<()> {
    let mut state = write.open_table(PAYLOAD_BYTES)?;
    let previous = state
        .get(0)?
        .context("missing discovery replay charge")?
        .value();
    state.insert(
        0,
        change(previous).context("invalid discovery replay charge")?,
    )?;
    Ok(())
}

pub(super) fn payload(read: &ReadTransaction, action: ActionKey) -> Result<Option<Vec<u8>>> {
    Ok(read
        .open_table(PAYLOADS)?
        .get(&action.0)?
        .map(|value| value.value().to_vec()))
}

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
    write.open_table(PAYLOADS)?;
    let mut state = write.open_table(PAYLOAD_BYTES)?;
    if state.get(0)?.is_none() {
        state.insert(0, 0)?;
    }
    Ok(())
}

pub(super) fn reset(write: &WriteTransaction) -> Result<()> {
    write.open_table(GROUPS)?.retain(|_, _| false)?;
    write.open_table(CANDIDATES)?.retain(|_, _| false)?;
    write.open_table(PAYLOADS)?.retain(|_, _| false)?;
    write.open_table(PAYLOAD_BYTES)?.insert(0, 0)?;
    Ok(())
}

pub(super) fn insert(
    write: &WriteTransaction,
    group: ActionKey,
    action: ActionKey,
    generation: u64,
    bytes: &[u8],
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
    ensure!(
        write
            .open_table(PAYLOADS)?
            .insert(&action.0, bytes)?
            .is_none(),
        "duplicate discovery replay payload"
    );
    let charge = payload_charge(bytes)?;
    change_charge(write, |previous| previous.checked_add(charge))?;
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
    )?;
    drop(candidate);
    drop(groups);
    let mut payloads = write.open_table(PAYLOADS)?;
    let removed = payloads
        .remove(&action.0)?
        .map(|payload| payload_charge(payload.value()))
        .transpose()?;
    drop(payloads);
    if let Some(charge) = removed {
        change_charge(write, |previous| previous.checked_sub(charge))?;
    }
    Ok(())
}

/// These are derived indexes. Reopening after an interrupted deployment or
/// a rollback may find aliases the authoritative result history has retired.
/// Reconcile them before using their charges or selecting candidates.
pub(super) fn reconcile(
    write: &WriteTransaction,
    mut current: impl FnMut(ActionKey, u64) -> Result<bool>,
) -> Result<Vec<ActionKey>> {
    let mut groups = write.open_table(GROUPS)?;
    let mut candidates = write.open_table(CANDIDATES)?;
    let mut payloads = write.open_table(PAYLOADS)?;
    ensure!(
        groups.len()? == candidates.len()?,
        "discovery index size mismatch"
    );
    let mut retired = Vec::new();
    let mut obsolete = Vec::new();
    let mut bytes = 0_u64;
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
        } else if let Some(payload) = payloads.get(&action)? {
            bytes = bytes
                .checked_add(payload_charge(payload.value())?)
                .context("discovery replay charge overflow")?;
        } else {
            // Previous releases retained only a worker artifact pointer.
            // Retire that obsolete discovery record, not exact result keys.
            obsolete.push(ActionKey(action));
            retired.push((action, candidate));
        }
    }
    for (action, candidate) in retired {
        groups.remove(&action)?;
        remove_candidate(&mut candidates, &action, &candidate)?;
        payloads.remove(&action)?;
    }
    ensure!(
        payloads.len()? == groups.len()?,
        "orphan discovery replay payload"
    );
    drop(payloads);
    drop(candidates);
    drop(groups);
    write.open_table(PAYLOAD_BYTES)?.insert(0, bytes)?;
    Ok(obsolete)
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
    charge(&write.open_table(GROUPS)?)?
        .checked_add(
            write
                .open_table(PAYLOAD_BYTES)?
                .get(0)?
                .context("missing discovery replay charge")?
                .value(),
        )
        .context("discovery charge overflow")
}

pub(super) fn entries(read: &ReadTransaction) -> Result<u64> {
    Ok(read.open_table(GROUPS)?.len()?)
}

pub(super) fn read_charge(read: &ReadTransaction) -> Result<u64> {
    charge(&read.open_table(GROUPS)?)?
        .checked_add(
            read.open_table(PAYLOAD_BYTES)?
                .get(0)?
                .context("missing discovery replay charge")?
                .value(),
        )
        .context("discovery charge overflow")
}

/// Seek the next eligible generation without allocating or scanning unrelated
/// groups. Subsequent replay candidates resume below rejected generations.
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

#[cfg(test)]
pub(super) fn corrupt_payload(write: &WriteTransaction, key: ActionKey) -> Result<()> {
    let mut table = write.open_table(PAYLOADS)?;
    let mut bytes = table
        .get(&key.0)?
        .context("missing test replay")?
        .value()
        .to_vec();
    *bytes.last_mut().context("missing test replay bytes")? ^= 0x80;
    table.insert(&key.0, bytes.as_slice())?;
    Ok(())
}
