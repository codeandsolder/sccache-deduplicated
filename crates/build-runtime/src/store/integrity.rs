//! Attest immutable CAS inode versions, not pathnames. The filesystem is
//! responsible for integrity of unchanged storage; a new or changed inode
//! must independently prove its logical content identity.
use std::{
    collections::BTreeMap,
    io,
    num::NonZeroUsize,
    sync::{
        Mutex,
        atomic::{AtomicUsize, Ordering},
    },
};

use anyhow::{Context, Result};
use bincode::Options;
use lru::LruCache;
use redb::{Database, ReadableDatabase, ReadableTable, TableDefinition};
use serde::{Deserialize, Serialize};

use super::{BLOB_LAYOUTS, BLOBS, PENDING_DELETIONS, memo};
use crate::{BlobEncoding, BlobReader, BlobRef, ContentId, FileVersion, blob_codec};

pub(super) const ATTESTATIONS: TableDefinition<'static, &[u8; 32], &[u8]> =
    TableDefinition::new("blob_verified_versions_v1");

const CAPACITY: NonZeroUsize = NonZeroUsize::MIN.saturating_add(16_383);
const CHECKPOINT_BATCH: usize = 4096;

#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
struct Attestation {
    version: FileVersion,
    size: u64,
    encoding: u8,
}

#[derive(Clone, Copy)]
struct Observation {
    attestation: Attestation,
    valid: bool,
}

struct State {
    observed: LruCache<ContentId, Observation>,
    pending: BTreeMap<ContentId, Attestation>,
}

impl Default for State {
    fn default() -> Self {
        Self {
            observed: LruCache::new(CAPACITY),
            pending: BTreeMap::new(),
        }
    }
}

#[derive(Default)]
pub(super) struct Integrity {
    state: Mutex<State>,
    pending_count: AtomicUsize,
    flights: memo::Slots<ContentId, Mutex<()>>,
}

impl Integrity {
    fn cached(&self, id: ContentId, attestation: Attestation) -> Result<Option<bool>> {
        let mut state = self
            .state
            .lock()
            .map_err(|_| anyhow::anyhow!("CAS integrity memo poisoned"))?;
        Ok(state
            .observed
            .get(&id)
            .filter(|entry| entry.attestation == attestation)
            .map(|entry| entry.valid))
    }

    fn observe(
        &self,
        id: ContentId,
        attestation: Attestation,
        valid: bool,
        persist: bool,
    ) -> Result<()> {
        let mut state = self
            .state
            .lock()
            .map_err(|_| anyhow::anyhow!("CAS integrity memo poisoned"))?;
        state.observed.put(id, Observation { attestation, valid });
        if persist {
            // Checkpointing is advisory: dropping an observation under pressure
            // only requires another verification, never admits an unchecked hit.
            if state.pending.len() >= CAPACITY.get() && !state.pending.contains_key(&id) {
                state.pending.pop_first();
            }
            state.pending.insert(id, attestation);
            self.pending_count
                .store(state.pending.len(), Ordering::Relaxed);
        }
        drop(state);
        Ok(())
    }

    pub(super) fn verify(
        &self,
        db: &Database,
        reader: &mut BlobReader,
        blob: BlobRef,
        encoding: BlobEncoding,
        version: FileVersion,
    ) -> Result<Option<bool>> {
        // Fresh observations must never age into a memo hit. A same-tick
        // rewrite on ZFS can preserve both timestamps and the inode number.
        if !version.is_mature() {
            return verify_open_inode(reader, blob, version);
        }
        let attestation = Attestation {
            version,
            size: blob.size,
            encoding: encoding as u8,
        };
        if let Some(valid) = self.cached(blob.id, attestation)? {
            return Ok(same_version(reader, version)?.then_some(valid));
        }
        // Only concurrent misses for the same content identity serialize.
        // Neither the state mutex nor the database writer is held while hashing.
        let slot = self.flights.slot(blob.id, |_| false)?;
        let _flight = slot
            .lock()
            .map_err(|_| anyhow::anyhow!("CAS verification slot poisoned"))?;
        if !version.is_mature() {
            return verify_open_inode(reader, blob, version);
        }
        if let Some(valid) = self.cached(blob.id, attestation)? {
            return Ok(same_version(reader, version)?.then_some(valid));
        }
        let persisted = {
            let read = db.begin_read()?;
            let table = read.open_table(ATTESTATIONS)?;
            table
                .get(&blob.id.0)?
                .map(|entry| attestation_encoding().deserialize::<Attestation>(entry.value()))
                .transpose()?
        };
        if persisted == Some(attestation) {
            self.observe(blob.id, attestation, true, false)?;
            return Ok(same_version(reader, version)?.then_some(true));
        }
        let verified = verify_open_inode(reader, blob, version)?;
        if let Some(valid) = verified
            && version.is_mature()
        {
            self.observe(blob.id, attestation, valid, valid)?;
        }
        Ok(verified)
    }

    pub(super) fn checkpoint_due(&self, maintenance: bool) -> bool {
        let pending = self.pending_count.load(Ordering::Relaxed);
        pending >= if maintenance { 1 } else { CHECKPOINT_BATCH }
    }

    // Called with mutation exclusion, outside the ordinary cache-hit path. Persist
    // only observations whose logical identity is still indexed. A stale
    // version is harmless: readers must match the complete opened version.
    pub(super) fn checkpoint(&self, db: &Database, all: bool) -> Result<()> {
        loop {
            let records = {
                let state = self
                    .state
                    .lock()
                    .map_err(|_| anyhow::anyhow!("CAS integrity memo poisoned"))?;
                state
                    .pending
                    .iter()
                    .take(CHECKPOINT_BATCH)
                    .map(|(&id, &attestation)| (id, attestation))
                    .collect::<Vec<_>>()
            };
            if records.is_empty() {
                return Ok(());
            }
            let write = db.begin_write()?;
            {
                let blobs = write.open_table(BLOBS)?;
                let pending = write.open_table(PENDING_DELETIONS)?;
                let layouts = write.open_table(BLOB_LAYOUTS)?;
                let mut table = write.open_table(ATTESTATIONS)?;
                for (id, attestation) in &records {
                    let size = match blobs.get(&id.0)? {
                        Some(entry) => Some(entry.value()),
                        None => pending.get(&id.0)?.map(|entry| entry.value()),
                    };
                    let encoding = layouts.get(&id.0)?.map(|entry| entry.value());
                    if size == Some(attestation.size) && encoding == Some(attestation.encoding) {
                        table.insert(
                            &id.0,
                            attestation_encoding().serialize(attestation)?.as_slice(),
                        )?;
                    }
                }
            }
            write.commit()?;
            let mut state = self
                .state
                .lock()
                .map_err(|_| anyhow::anyhow!("CAS integrity memo poisoned"))?;
            for (id, attestation) in records {
                if state.pending.get(&id) == Some(&attestation) {
                    state.pending.remove(&id);
                }
            }
            self.pending_count
                .store(state.pending.len(), Ordering::Relaxed);
            drop(state);
            if !all {
                return Ok(());
            }
        }
    }
}

fn attestation_encoding() -> impl Options {
    super::encoding().with_varint_encoding()
}

fn same_version(reader: &BlobReader, version: FileVersion) -> Result<bool> {
    Ok(FileVersion::from(&reader.physical_file().metadata()?) == version)
}

fn verify_open_inode(
    reader: &mut BlobReader,
    blob: BlobRef,
    version: FileVersion,
) -> Result<Option<bool>> {
    let verified = match reader.verify_content(blob) {
        Ok(()) => true,
        Err(error)
            if error.is::<crate::BlobIntegrityError>()
                || error
                    .downcast_ref::<io::Error>()
                    .is_some_and(blob_codec::is_invalid_blob_payload) =>
        {
            false
        }
        Err(error) => return Err(error).context("verify resident CAS content"),
    };
    // A different metadata observation is not a corrupt blob. In
    // particular, independently owned seed stores can link or unlink
    // the same immutable inode while this store verifies its bytes.
    // Reopen and verify a fresh version rather than publishing a miss
    // or caching a negative attestation for a moving observation.
    Ok(same_version(reader, version)?.then_some(verified))
}
