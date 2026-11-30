//! Worker-owned, expiring leases over exact result closures. The scheduler
//! supplies immutable result metadata; it never acquires worker disk paths.
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::{Mutex, MutexGuard},
    time::{Duration, Instant},
};

use anyhow::{Context, Result, anyhow, ensure};

use crate::{
    ContentId, NativeStore, ResultId, ResultManifest, UploadReservation,
    wire::{LeaseRenewal, OwnerLeaseReply, OwnerLeaseRequest, Ticket},
};

// Conservative metadata charges (not disk usage). Each group owns one
// deduplicated pin set, one content map and a set of exact result IDs.
const GROUP_BYTES: usize = 256;
const RESULT_BYTES: usize = 64;
const BLOB_BYTES: usize = 128;

struct Group {
    expires: Instant,
    results: BTreeSet<ResultId>,
    blobs: BTreeMap<ContentId, u64>,
    pins: Vec<UploadReservation>,
    bytes: usize,
}

#[derive(Default)]
struct State {
    groups: BTreeMap<Ticket, Group>,
    expirations: BTreeSet<(Instant, Ticket)>,
    bytes: usize,
}

impl State {
    fn remove(&mut self, ticket: Ticket) -> Option<Group> {
        let group = self.groups.remove(&ticket)?;
        self.expirations.remove(&(group.expires, ticket));
        self.bytes -= group.bytes;
        Some(group)
    }

    fn expire(&mut self, now: Instant) -> Vec<Group> {
        let mut expired = Vec::new();
        while let Some(&(deadline, ticket)) = self.expirations.first() {
            if deadline > now {
                break;
            }
            self.expirations.pop_first();
            if let Some(group) = self.groups.remove(&ticket) {
                self.bytes -= group.bytes;
                expired.push(group);
            }
        }
        expired
    }

    fn touch(
        expirations: &mut BTreeSet<(Instant, Ticket)>,
        ticket: Ticket,
        group: &mut Group,
        deadline: Instant,
    ) {
        expirations.remove(&(group.expires, ticket));
        group.expires = deadline;
        expirations.insert((deadline, ticket));
    }
}

/// Bounded worker-local retention groups. Every acquired blob is pinned
/// against GC for the lifetime of the group, independent of action refresh
/// or eviction. A worker restart invalidates its outstanding lease tickets.
pub struct OwnerLeases {
    store: NativeStore,
    lifetime: Duration,
    max_metadata_bytes: usize,
    state: Mutex<State>,
}

impl OwnerLeases {
    /// # Errors
    /// Rejects invalid worker lease bounds.
    pub fn new(store: NativeStore, lifetime: Duration, max_metadata_bytes: usize) -> Result<Self> {
        ensure!(
            !lifetime.is_zero()
                && Instant::now().checked_add(lifetime).is_some()
                && max_metadata_bytes >= GROUP_BYTES,
            "invalid owner lease bounds"
        );
        Ok(Self {
            store,
            lifetime,
            max_metadata_bytes,
            state: Mutex::default(),
        })
    }

    fn lock(&self) -> Result<MutexGuard<'_, State>> {
        self.state
            .lock()
            .map_err(|_| anyhow!("owner leases poisoned"))
    }

    fn deadline(&self) -> Result<Instant> {
        Instant::now()
            .checked_add(self.lifetime)
            .context("owner lease deadline overflow")
    }

    const fn renewal(&self) -> LeaseRenewal {
        LeaseRenewal {
            valid_for: self.lifetime,
        }
    }

    /// Expire groups without holding the group lock while releasing CAS pins.
    /// # Errors
    /// Returns an error for poisoned lease state.
    pub fn reap(&self) -> Result<()> {
        let expired = self.lock()?.expire(Instant::now());
        drop(expired);
        Ok(())
    }

    /// Dispatch an authenticated scheduler request. The transport must
    /// authenticate the configured scheduler before invoking this method.
    ///
    /// # Errors
    /// Returns an error for invalid result identity, store or state failure.
    pub fn handle(&self, request: OwnerLeaseRequest) -> Result<OwnerLeaseReply> {
        self.reap()?;
        match request {
            OwnerLeaseRequest::Open => {
                let mut state = self.lock()?;
                if state.bytes.saturating_add(GROUP_BYTES) > self.max_metadata_bytes {
                    return Ok(OwnerLeaseReply::Capacity);
                }
                let group = loop {
                    let ticket = Ticket(rand::random());
                    if !state.groups.contains_key(&ticket) {
                        break ticket;
                    }
                };
                let expires = self.deadline()?;
                state.groups.insert(
                    group,
                    Group {
                        expires,
                        results: BTreeSet::new(),
                        blobs: BTreeMap::new(),
                        pins: Vec::new(),
                        bytes: GROUP_BYTES,
                    },
                );
                state.expirations.insert((expires, group));
                state.bytes += GROUP_BYTES;
                Ok(OwnerLeaseReply::Opened {
                    group,
                    lifetime: self.renewal(),
                })
            }
            OwnerLeaseRequest::Acquire {
                group,
                result,
                manifest,
            } => self.acquire(group, result, &manifest),
            OwnerLeaseRequest::Renew { group: ticket } => {
                let mut state = self.lock()?;
                let State {
                    groups,
                    expirations,
                    ..
                } = &mut *state;
                let Some(group) = groups
                    .get_mut(&ticket)
                    .filter(|group| group.expires > Instant::now())
                else {
                    return Ok(OwnerLeaseReply::Expired);
                };
                State::touch(expirations, ticket, group, self.deadline()?);
                Ok(OwnerLeaseReply::Renewed(self.renewal()))
            }
            OwnerLeaseRequest::Release { group } => {
                let removed = self.lock()?.remove(group);
                drop(removed);
                Ok(OwnerLeaseReply::Released)
            }
        }
    }

    fn acquire(
        &self,
        ticket: Ticket,
        result: ResultId,
        manifest: &ResultManifest,
    ) -> Result<OwnerLeaseReply> {
        ensure!(
            manifest.id()? == result,
            "owner lease result identity mismatch"
        );
        let blobs = manifest.blobs()?;
        {
            let state = self.lock()?;
            let Some(group) = state
                .groups
                .get(&ticket)
                .filter(|group| group.expires > Instant::now())
            else {
                return Ok(OwnerLeaseReply::Expired);
            };
            if group.results.contains(&result) {
                // Even replay verifies physical availability below. An
                // externally lost inode must not be reported as resident.
                ensure!(
                    blobs
                        .iter()
                        .all(|(id, size)| group.blobs.get(id) == Some(size)),
                    "inconsistent owner lease replay"
                );
            }
        }
        // Pin before declaring availability; no Bloom filter or receipt is
        // authoritative. Slow filesystem/index access is outside the lock.
        let mut pins = self.store.reserve_blobs(&blobs)?;
        if !pins.missing().is_empty() {
            return Ok(OwnerLeaseReply::Unavailable);
        }
        let mut state = self.lock()?;
        let State {
            groups,
            expirations,
            bytes,
        } = &mut *state;
        let Some(group) = groups
            .get_mut(&ticket)
            .filter(|group| group.expires > Instant::now())
        else {
            return Ok(OwnerLeaseReply::Expired);
        };
        if group.results.contains(&result) {
            State::touch(expirations, ticket, group, self.deadline()?);
            drop(state);
            drop(pins);
            return Ok(OwnerLeaseReply::Acquired(self.renewal()));
        }
        ensure!(
            blobs
                .iter()
                .all(|(id, size)| group.blobs.get(id).is_none_or(|old| old == size)),
            "inconsistent retained blob size"
        );
        let new_blobs = blobs
            .keys()
            .filter(|id| !group.blobs.contains_key(id))
            .count();
        let charge = new_blobs
            .checked_mul(BLOB_BYTES)
            .and_then(|bytes| bytes.checked_add(RESULT_BYTES))
            .context("owner lease metadata overflow")?;
        if charge > self.max_metadata_bytes.saturating_sub(*bytes) {
            return Ok(OwnerLeaseReply::Capacity);
        }
        let deadline = self.deadline()?;
        pins.discard_covered_pins(&group.blobs)?;
        if new_blobs != 0 {
            group.pins.push(pins);
        }
        group.blobs.extend(blobs);
        group.results.insert(result);
        group.bytes += charge;
        *bytes += charge;
        State::touch(expirations, ticket, group, deadline);
        Ok(OwnerLeaseReply::Acquired(self.renewal()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{ActionFingerprint, ActionMode, Artifact, Eviction};

    fn publish(
        store: &NativeStore,
        marker: &str,
        data: &[u8],
    ) -> Result<(ActionFingerprint, ResultManifest)> {
        let fingerprint = ActionFingerprint {
            schema: marker.into(),
            components: BTreeMap::new(),
        };
        let stage = store.stage(data)?;
        let manifest = ResultManifest {
            outputs: BTreeMap::from([(
                "obj".into(),
                Artifact::File {
                    blob: stage.reference(),
                    mode: None,
                },
            )]),
            stdout: None,
            stderr: None,
        };
        store.publish(&fingerprint, &manifest, vec![stage], ActionMode::Refresh)?;
        Ok((fingerprint, manifest))
    }

    fn open(leases: &OwnerLeases) -> Result<Ticket> {
        let OwnerLeaseReply::Opened { group, .. } = leases.handle(OwnerLeaseRequest::Open)? else {
            anyhow::bail!("expected lease group");
        };
        Ok(group)
    }

    fn acquire(
        leases: &OwnerLeases,
        group: Ticket,
        manifest: &ResultManifest,
    ) -> Result<OwnerLeaseReply> {
        leases.handle(OwnerLeaseRequest::Acquire {
            group,
            result: manifest.id()?,
            manifest: manifest.clone(),
        })
    }

    #[test]
    fn exact_group_survives_refresh_eviction_and_releases_pins() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let store = NativeStore::open(dir.path())?;
        let (action, original) = publish(&store, "action", b"first")?;
        let leases = OwnerLeases::new(store.clone(), Duration::from_secs(60), 4096)?;
        let group = open(&leases)?;
        assert!(matches!(
            acquire(&leases, group, &original)?,
            OwnerLeaseReply::Acquired(_)
        ));
        let (_, updated) = publish(&store, "action", b"second")?;
        assert_ne!(original.id()?, updated.id()?);
        assert!(matches!(
            acquire(&leases, group, &original)?,
            OwnerLeaseReply::Acquired(_)
        ));
        assert!(matches!(
            acquire(&leases, group, &updated)?,
            OwnerLeaseReply::Acquired(_)
        ));
        assert!(matches!(
            store.evict(action.key()?)?,
            Eviction::Removed { .. }
        ));
        store.collect_garbage(32)?;
        let blob = original.outputs["obj"].test_file_blob();
        assert!(store.open_available_physical(blob)?.is_some());
        assert!(matches!(
            leases.handle(OwnerLeaseRequest::Renew { group })?,
            OwnerLeaseReply::Renewed(_)
        ));
        assert_eq!(
            leases.handle(OwnerLeaseRequest::Release { group })?,
            OwnerLeaseReply::Released
        );
        assert_eq!(
            leases.handle(OwnerLeaseRequest::Release { group })?,
            OwnerLeaseReply::Released
        );
        store.collect_garbage(32)?;
        assert!(store.open_available_physical(blob)?.is_none());
        assert_eq!(
            leases.handle(OwnerLeaseRequest::Renew { group })?,
            OwnerLeaseReply::Expired
        );
        Ok(())
    }

    #[test]
    fn distinct_manifests_share_one_pin_and_renewal_entry() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let store = NativeStore::open(dir.path())?;
        let (_, original) = publish(&store, "one", b"first")?;
        let mut alias = original.clone();
        let blob = alias.outputs.remove("obj").context("missing output")?;
        alias.outputs.insert("another".into(), blob);
        assert_ne!(original.id()?, alias.id()?);
        let limit = GROUP_BYTES + 2 * RESULT_BYTES + BLOB_BYTES;
        let leases = OwnerLeases::new(store, Duration::from_secs(60), limit)?;
        let group = open(&leases)?;
        for manifest in [&original, &alias, &original] {
            assert!(matches!(
                acquire(&leases, group, manifest)?,
                OwnerLeaseReply::Acquired(_)
            ));
        }
        assert!(matches!(
            leases.handle(OwnerLeaseRequest::Renew { group })?,
            OwnerLeaseReply::Renewed(_)
        ));
        let state = leases.lock()?;
        assert_eq!(state.bytes, limit);
        assert_eq!(state.expirations.len(), 1);
        assert_eq!(state.groups[&group].pins.len(), 1);
        assert_eq!(state.groups[&group].results.len(), 2);
        Ok(())
    }

    #[test]
    fn exact_availability_expiry_and_deduplicated_metadata_bound() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let store = NativeStore::open(dir.path())?;
        let (_, original) = publish(&store, "one", b"first")?;
        let (_, different) = publish(&store, "two", b"second")?;
        let leases = OwnerLeases::new(
            store.clone(),
            Duration::from_secs(60),
            GROUP_BYTES + RESULT_BYTES + BLOB_BYTES,
        )?;
        let group = open(&leases)?;
        assert!(
            leases
                .handle(OwnerLeaseRequest::Acquire {
                    group,
                    result: different.id()?,
                    manifest: original.clone()
                })
                .is_err()
        );
        assert!(matches!(
            acquire(&leases, group, &original)?,
            OwnerLeaseReply::Acquired(_)
        ));
        assert!(matches!(
            acquire(&leases, group, &original)?,
            OwnerLeaseReply::Acquired(_)
        ));
        assert_eq!(
            acquire(&leases, group, &different)?,
            OwnerLeaseReply::Capacity
        );
        assert_eq!(
            leases.handle(OwnerLeaseRequest::Open)?,
            OwnerLeaseReply::Capacity
        );
        let expired = leases
            .lock()?
            .expire(Instant::now() + Duration::from_secs(61));
        drop(expired);
        assert_eq!(
            leases.handle(OwnerLeaseRequest::Renew { group })?,
            OwnerLeaseReply::Expired
        );
        let new = open(&leases)?;
        assert_ne!(group, new);
        store.evict(
            ActionFingerprint {
                schema: "one".into(),
                components: BTreeMap::new(),
            }
            .key()?,
        )?;
        store.collect_garbage(32)?;
        assert_eq!(
            acquire(&leases, new, &original)?,
            OwnerLeaseReply::Unavailable
        );
        assert!(matches!(
            acquire(&leases, new, &different)?,
            OwnerLeaseReply::Acquired(_)
        ));
        Ok(())
    }
}
