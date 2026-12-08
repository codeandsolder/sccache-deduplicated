//! Durable advisory head directory and exact compare-and-retire journal.
//! This catalog contains only metadata, never a worker's CAS payloads.
use super::{ResultCatalog, encoding};
use crate::{ContentId, IncrementalHead, IncrementalPredecessor, IncrementalSupersession, PeerId};
use anyhow::{Context, Result, ensure};
use bincode::Options;
use redb::{
    MultimapTableDefinition, ReadableDatabase, ReadableMultimapTable, ReadableTable,
    ReadableTableMetadata, TableDefinition, WriteTransaction,
};
use serde::{Deserialize, Serialize};

type Key = [u8; 64];
type Digest = [u8; 32];
const HEADS: TableDefinition<'static, &Key, &[u8]> =
    TableDefinition::new("incremental_directory_v1");
const FAMILIES: MultimapTableDefinition<'static, &Digest, &Digest> =
    MultimapTableDefinition::new("incremental_directory_families_v1");
const PENDING: MultimapTableDefinition<'static, &Digest, &Digest> =
    MultimapTableDefinition::new("incremental_directory_pending_v1");
const AGE: TableDefinition<'static, u64, &Key> =
    TableDefinition::new("incremental_directory_age_v1");
const SEQUENCE: TableDefinition<'static, u8, u64> =
    TableDefinition::new("incremental_directory_sequence_v1");

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Retirement {
    pub family: ContentId,
    pub target: IncrementalPredecessor,
    pub producer: PeerId,
    pub successor: IncrementalHead,
}

#[derive(Clone, Copy, Deserialize, Serialize)]
struct Record {
    head: IncrementalHead,
    retirement: Option<Retirement>,
    age: u64,
}

fn digest(peer: PeerId) -> Result<Digest> {
    encoding()
        .serialize(&peer)?
        .try_into()
        .map_err(|_| anyhow::anyhow!("invalid peer digest"))
}

fn key(peer: Digest, family: Digest) -> Key {
    let mut key = [0; 64];
    key[..32].copy_from_slice(&peer);
    key[32..].copy_from_slice(&family);
    key
}

fn parts(key: &Key) -> (Digest, Digest) {
    let mut peer = [0; 32];
    let mut family = [0; 32];
    peer.copy_from_slice(&key[..32]);
    family.copy_from_slice(&key[32..]);
    (peer, family)
}

pub(super) fn initialize(write: &WriteTransaction) -> Result<()> {
    write.open_table(HEADS)?;
    write.open_multimap_table(FAMILIES)?;
    write.open_multimap_table(PENDING)?;
    write.open_table(AGE)?;
    let mut sequence = write.open_table(SEQUENCE)?;
    if sequence.get(0)?.is_none() {
        sequence.insert(0, 0)?;
    }
    Ok(())
}

fn read_record(
    table: &impl ReadableTable<&'static Key, &'static [u8]>,
    key: &Key,
) -> Result<Option<Record>> {
    table
        .get(key)?
        .map(|value| encoding().deserialize(value.value()))
        .transpose()
        .map_err(Into::into)
}

fn remove(write: &WriteTransaction, key: &Key) -> Result<()> {
    let mut table = write.open_table(HEADS)?;
    if let Some(record) = read_record(&table, key)? {
        let (peer, family) = parts(key);
        table.remove(key)?;
        write.open_table(AGE)?.remove(record.age)?;
        write
            .open_multimap_table(FAMILIES)?
            .remove(&family, &peer)?;
        if record.retirement.is_some() {
            write.open_multimap_table(PENDING)?.remove(&peer, &family)?;
        }
    }
    Ok(())
}

fn upsert(
    write: &WriteTransaction,
    peer: PeerId,
    family: ContentId,
    head: IncrementalHead,
    retirement: Option<Retirement>,
) -> Result<()> {
    let peer = digest(peer)?;
    let key = key(peer, family.0);
    let mut table = write.open_table(HEADS)?;
    if let Some(old) = read_record(&table, &key)? {
        // RPCs can finish out of order. Never overwrite a newer incarnation
        // or replace a committed retirement with a replayed publication.
        if (old.head.incarnation == head.incarnation && old.head.generation > head.generation)
            || (old.head == head && old.retirement.is_some() && retirement.is_none())
        {
            return Ok(());
        }
        write.open_table(AGE)?.remove(old.age)?;
    }
    let mut sequence = write.open_table(SEQUENCE)?;
    let age = sequence
        .get(0)?
        .context("missing incremental directory sequence")?
        .value()
        .checked_add(1)
        .context("incremental directory sequence exhausted")?;
    sequence.insert(0, age)?;
    let record = Record {
        head,
        retirement,
        age,
    };
    table.insert(&key, encoding().serialize(&record)?.as_slice())?;
    write.open_table(AGE)?.insert(age, &key)?;
    write
        .open_multimap_table(FAMILIES)?
        .insert(&family.0, &peer)?;
    let mut pending = write.open_multimap_table(PENDING)?;
    if retirement.is_some() {
        pending.insert(&peer, &family.0)?;
    } else {
        pending.remove(&peer, &family.0)?;
    }
    Ok(())
}

fn trim(write: &WriteTransaction, capacity: u64) -> Result<()> {
    let excess = write.open_table(HEADS)?.len()?.saturating_sub(capacity);
    if excess == 0 {
        return Ok(());
    }
    let oldest = write
        .open_table(AGE)?
        .iter()?
        .take(usize::try_from(excess)?)
        .map(|entry| Ok(*entry?.1.value()))
        .collect::<Result<Vec<_>>>()?;
    for key in oldest {
        remove(write, &key)?;
    }
    Ok(())
}

impl ResultCatalog {
    /// Previously verified stamps are candidates only. A successful live
    /// observation overrides these hints before compilation.
    pub(crate) fn incremental_known(
        &self,
        family: ContentId,
    ) -> Result<Vec<IncrementalPredecessor>> {
        let read = self.db.begin_read()?;
        let families = read.open_multimap_table(FAMILIES)?;
        let heads = read.open_table(HEADS)?;
        let mut result = Vec::new();
        for peer in families.get(&family.0)? {
            let peer = *peer?.value();
            let record = read_record(&heads, &key(peer, family.0))?
                .context("missing indexed incremental head")?;
            result.push(IncrementalPredecessor {
                worker: PeerId::from_digest(peer),
                head: record.head,
            });
        }
        Ok(result)
    }

    /// The caller verified the successor on its authenticated producer.
    /// Persist the exact invalidations before attempting any remote deletion.
    pub(crate) fn incremental_publish(
        &self,
        producer: PeerId,
        notice: &IncrementalSupersession,
    ) -> Result<()> {
        let write = self.db.begin_write()?;
        upsert(
            &write,
            producer,
            notice.identity.family,
            notice.successor,
            None,
        )?;
        for &target in &notice.predecessors {
            ensure!(
                target.worker != producer,
                "cannot retire producer's own head"
            );
            upsert(
                &write,
                target.worker,
                notice.identity.family,
                target.head,
                Some(Retirement {
                    family: notice.identity.family,
                    target,
                    producer,
                    successor: notice.successor,
                }),
            )?;
        }
        // Reserve only a small fraction of the existing catalog budget.
        // Each record is fixed-size; allow room for all three indexes and redb pages.
        trim(&write, self.limit / 4096)?;
        write.commit()?;
        Ok(())
    }

    pub(crate) fn incremental_pending(
        &self,
        worker: PeerId,
        after: Option<ContentId>,
        limit: usize,
    ) -> Result<Vec<Retirement>> {
        let read = self.db.begin_read()?;
        let pending = read.open_multimap_table(PENDING)?;
        let heads = read.open_table(HEADS)?;
        let peer = digest(worker)?;
        let mut batch = Vec::new();
        // Advance through families even if the first producer is offline.
        // On reaching the end wrap once, without retrying an entry twice.
        for wrap in [false, true] {
            for family in pending.get(&peer)? {
                let family = *family?.value();
                if after.is_some_and(|cursor| family <= cursor.0) != wrap {
                    continue;
                }
                let record = read_record(&heads, &key(peer, family))?
                    .and_then(|record| record.retirement)
                    .context("missing indexed incremental retirement")?;
                batch.push(record);
                if batch.len() >= limit {
                    return Ok(batch);
                }
            }
            if after.is_none() {
                break;
            }
        }
        Ok(batch)
    }

    /// Both retired and no-longer-current acknowledgements discharge a
    /// notice. An acknowledgement cannot remove a newer journal entry.
    pub(crate) fn incremental_ack(&self, retirement: Retirement) -> Result<()> {
        let key = key(digest(retirement.target.worker)?, retirement.family.0);
        let write = self.db.begin_write()?;
        let current = read_record(&write.open_table(HEADS)?, &key)?;
        if current.and_then(|record| record.retirement) == Some(retirement) {
            remove(&write, &key)?;
            write.commit()?;
        }
        Ok(())
    }
}
