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
use lru::LruCache;
use redb::{Database, ReadableDatabase, ReadableTable, TableDefinition};
use serde::{Deserialize, Serialize};

use super::{BLOB_LAYOUTS, BLOBS, PENDING_DELETIONS, memo};
use crate::{BlobEncoding, BlobReader, BlobRef, ContentId, FileVersion, MetadataClock, blob_codec};

pub(super) const ATTESTATIONS: TableDefinition<'static, &[u8; 32], &[u8]> =
    TableDefinition::new("blob_verified_versions_v2");

const CAPACITY: NonZeroUsize = NonZeroUsize::MIN.saturating_add(16_383);
const CHECKPOINT_BATCH: usize = 4096;

/// A racing metadata observation is not evidence that the indexed content
/// is corrupt. Only an unchanged observed version can yield a verdict.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Verification {
    Valid,
    Invalid,
    Changed,
}

#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
struct Attestation {
    version: FileVersion,
    clock: MetadataClock,
    size: u64,
    encoding: u8,
}

impl Attestation {
    fn matches(self, previous: Self) -> bool {
        self.version == previous.version
            && self.size == previous.size
            && self.encoding == previous.encoding
            && self.clock.accepts(previous.clock)
    }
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
    #[cfg(target_os = "linux")]
    leases: super::read_leases::StoreLeases,
    #[cfg(test)]
    digest_bytes: std::sync::atomic::AtomicU64,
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
            .filter(|entry| attestation.matches(entry.attestation))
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

    #[cfg(target_os = "linux")]
    pub(super) fn protect_staged(
        &self,
        stage: &super::StagedBlob,
    ) -> Option<super::read_leases::PendingReadLease> {
        self.leases.protect(
            stage.open_file().ok()?,
            stage.reference,
            stage.encoding,
            FileVersion::from(&stage.metadata),
        )
    }

    pub(super) fn forget_lease(&self, id: ContentId) {
        #[cfg(target_os = "linux")]
        self.leases.forget(id);
        #[cfg(not(target_os = "linux"))]
        let _ = id;
    }

    #[cfg(target_os = "linux")]
    pub(super) fn forget_replaced(&self, id: ContentId, version: FileVersion) {
        self.leases.forget_replaced(id, version.inode_identity());
    }

    #[cfg(target_os = "linux")]
    fn leased_verdict(
        &self,
        reader: &BlobReader,
        blob: BlobRef,
        encoding: BlobEncoding,
        version: FileVersion,
    ) -> Result<Option<Verification>> {
        let Some(lease) = self.leases.hit(blob, encoding, version) else {
            return Ok(None);
        };
        let verdict = observed_verdict(reader, version, true)?;
        Ok(lease.current().then_some(verdict))
    }

    fn digest(
        &self,
        reader: &mut BlobReader,
        blob: BlobRef,
        version: FileVersion,
    ) -> Result<Verification> {
        #[cfg(test)]
        self.digest_bytes.fetch_add(blob.size, Ordering::Relaxed);
        #[cfg(not(test))]
        let _ = self;
        let verdict = verify_open_inode(reader, blob, version)?;
        if verdict == Verification::Valid {
            log::trace!(target: "native_digest_read", "cas bytes={} blob={}", blob.size, blake3::Hash::from_bytes(blob.id.0).to_hex());
        }
        Ok(verdict)
    }

    #[cfg(test)]
    pub(super) fn take_digest_bytes(&self) -> u64 {
        self.digest_bytes.swap(0, Ordering::Relaxed)
    }

    pub(super) fn verify(
        &self,
        db: &Database,
        reader: &mut BlobReader,
        blob: BlobRef,
        encoding: BlobEncoding,
        version: FileVersion,
    ) -> Result<Verification> {
        // A fresh unleased hash must never age into a metadata attestation.
        let attestation = version
            .is_mature()
            .then(MetadataClock::capture)
            .flatten()
            .map(|clock| Attestation {
                version,
                clock,
                size: blob.size,
                encoding: encoding as u8,
            });
        if let Some(attestation) = attestation
            && let Some(verdict) = self.cached_verdict(reader, blob, attestation)?
        {
            return Ok(verdict);
        }
        #[cfg(target_os = "linux")]
        if let Some(verdict) = self.leased_verdict(reader, blob, encoding, version)? {
            if let Some(attestation) = attestation
                && verdict == Verification::Valid
                && attestation.clock.is_current()
            {
                self.observe(blob.id, attestation, true, true)?;
                self.leases.forget(blob.id);
            }
            return Ok(verdict);
        }
        let slot = self.flights.slot(blob.id, |_| false)?;
        let _flight = slot
            .lock()
            .map_err(|_| anyhow::anyhow!("CAS verification slot poisoned"))?;
        let Some(attestation) = attestation.filter(|a| a.clock.is_current() && version.is_mature())
        else {
            return self.verify_unattested(reader, blob, encoding, version);
        };
        if let Some(verdict) = self.cached_verdict(reader, blob, attestation)? {
            return Ok(verdict);
        }
        let persisted = {
            let read = db.begin_read()?;
            let table = read.open_table(ATTESTATIONS)?;
            table
                .get(&blob.id.0)?
                .map(|entry| attestation_encoding().decode::<Attestation>(entry.value()))
                .transpose()?
        };
        if persisted.is_some_and(|previous| attestation.matches(previous)) {
            let verdict = observed_verdict(reader, version, true)?;
            if attestation.clock.is_current() {
                if verdict == Verification::Valid {
                    self.observe(blob.id, attestation, true, false)?;
                }
                return Ok(verdict);
            }
        }
        let verdict = self.digest(reader, blob, version)?;
        if version.is_mature() && attestation.clock.is_current() && verdict != Verification::Changed
        {
            let valid = verdict == Verification::Valid;
            self.observe(blob.id, attestation, valid, valid)?;
        }
        Ok(verdict)
    }

    fn cached_verdict(
        &self,
        reader: &BlobReader,
        blob: BlobRef,
        attestation: Attestation,
    ) -> Result<Option<Verification>> {
        let Some(valid) = self.cached(blob.id, attestation)? else {
            return Ok(None);
        };
        let verdict = observed_verdict(reader, attestation.version, valid)?;
        Ok(attestation.clock.is_current().then_some(verdict))
    }

    fn verify_unattested(
        &self,
        reader: &mut BlobReader,
        blob: BlobRef,
        encoding: BlobEncoding,
        version: FileVersion,
    ) -> Result<Verification> {
        #[cfg(target_os = "linux")]
        {
            if let Some(verdict) = self.leased_verdict(reader, blob, encoding, version)? {
                return Ok(verdict);
            }
            let pending = reader
                .physical_file()
                .try_clone()
                .ok()
                .and_then(|file| self.leases.protect(file, blob, encoding, version));
            let verdict = self.digest(reader, blob, version)?;
            if verdict == Verification::Valid
                && let Some(pending) = pending
            {
                pending.commit();
            }
            Ok(verdict)
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = encoding;
            self.digest(reader, blob, version)
        }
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
                            attestation_encoding().encode(attestation)?.as_slice(),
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

const fn attestation_encoding() -> sccache_binary_codec::Codec {
    // FileVersion has ten i128 fields (at most 19 bytes each), plus
    // the logical u64 size, encoding byte and four 64-bit clock fields.
    super::encoding().with_limit(10 * 19 + 10 + 1 + 4 * 10)
}

fn observed_verdict(
    reader: &BlobReader,
    version: FileVersion,
    valid: bool,
) -> Result<Verification> {
    Ok(
        if FileVersion::from(&reader.physical_file().metadata()?) != version {
            Verification::Changed
        } else if valid {
            Verification::Valid
        } else {
            Verification::Invalid
        },
    )
}

fn verify_open_inode(
    reader: &mut BlobReader,
    blob: BlobRef,
    version: FileVersion,
) -> Result<Verification> {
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
    // Even a digest mismatch is inconclusive if the observation changed.
    // Retry from a fresh layout and metadata on the same opened inode.
    observed_verdict(reader, version, verified)
}
