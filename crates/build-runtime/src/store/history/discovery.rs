//! Secondary index for distinct discovery receipts in the bounded result catalog.
//! No receipt or CAS bytes live here; history owns the record and eviction.
use std::collections::BTreeSet;

use anyhow::{Result, ensure};
use redb::{
    MultimapTableDefinition, ReadTransaction, ReadableMultimapTable, TableDefinition,
    WriteTransaction,
};

use crate::ActionKey;

type Digest = [u8; 32];
type Candidate = [u8; 40];
const GROUPS: TableDefinition<'static, &Digest, &Digest> =
    TableDefinition::new("discovery_receipt_groups_v1");
const CANDIDATES: MultimapTableDefinition<'static, &Digest, &Candidate> =
    MultimapTableDefinition::new("discovery_receipt_candidates_v1");

// Charge both directions of the secondary index (including fixed overhead).
pub(super) const INDEX_CHARGE: u64 = 160;

fn candidate(action: ActionKey, generation: u64) -> Candidate {
    let mut key = [0; 40];
    key[..8].copy_from_slice(&generation.to_be_bytes());
    key[8..].copy_from_slice(&action.0);
    key
}

pub(super) fn initialize(write: &WriteTransaction) -> Result<()> {
    write.open_table(GROUPS)?;
    write.open_multimap_table(CANDIDATES)?;
    Ok(())
}

pub(super) fn reset(write: &WriteTransaction) -> Result<()> {
    write.open_table(GROUPS)?.retain(|_, _| false)?;
    write.delete_multimap_table(CANDIDATES)?;
    write.open_multimap_table(CANDIDATES)?;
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
        !write
            .open_multimap_table(CANDIDATES)?
            .insert(&group.0, &candidate(action, generation))?,
        "duplicate discovery candidate"
    );
    Ok(())
}

pub(super) fn forget(write: &WriteTransaction, action: ActionKey, generation: u64) -> Result<u64> {
    let mut groups = write.open_table(GROUPS)?;
    let Some(group) = groups.remove(&action.0)? else {
        return Ok(0);
    };
    ensure!(
        write
            .open_multimap_table(CANDIDATES)?
            .remove(group.value(), &candidate(action, generation))?,
        "missing discovery candidate"
    );
    Ok(INDEX_CHARGE)
}

pub(super) fn candidates(
    read: &ReadTransaction,
    group: ActionKey,
    rejected: &BTreeSet<u64>,
) -> Result<Vec<ActionKey>> {
    let table = read.open_multimap_table(CANDIDATES)?;
    let mut keys = Vec::new();
    for entry in table.get(&group.0)?.rev() {
        let key = entry?;
        let (generation, action) = key.value().split_at(8);
        let generation = u64::from_be_bytes(generation.try_into()?);
        if !rejected.contains(&generation) {
            keys.push(ActionKey(action.try_into()?));
        }
    }
    Ok(keys)
}
