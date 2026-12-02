//! Worker-owned, expiring leases over exact immutable closures. The scheduler
//! supplies immutable result metadata; it never acquires worker disk paths.
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::{Mutex, MutexGuard},
    time::{Duration, Instant},
};

use anyhow::{Context, Result, anyhow, ensure};

use crate::{
    ContentId, NativeStore, PackagePolicy, UploadReservation, VerifiedPackage,
    wire::{LeaseRenewal, OwnerLeaseReply, OwnerLeaseRequest, OwnerObject, OwnerObjectId, Ticket},
};

// Conservative metadata charges (not disk usage). Each group owns one
// deduplicated pin set, one content map and a set of exact object IDs.
const GROUP_BYTES: usize = 256;
const OBJECT_BYTES: usize = 64;
const BLOB_BYTES: usize = 128;

type ObjectPins = (Option<UploadReservation>, Option<VerifiedPackage>);

struct Group {
    expires: Instant,
    objects: BTreeSet<OwnerObjectId>,
    blobs: BTreeMap<ContentId, u64>,
    pins: Vec<UploadReservation>,
    packages: Vec<VerifiedPackage>,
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

/// Bounded worker-local retention groups.
///
/// Every acquired blob is pinned
/// against GC for the lifetime of the group, independent of action refresh
/// or eviction. A worker restart invalidates its outstanding lease tickets.
pub struct OwnerLeases {
    store: NativeStore,
    lifetime: Duration,
    max_metadata_bytes: usize,
    package_policy: Option<PackagePolicy>,
    replica_retention: bool,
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
            package_policy: None,
            replica_retention: false,
            state: Mutex::default(),
        })
    }

    /// Use the same normalization policy as the worker's package provisioner.
    #[must_use = "the returned owner service enables verified package leases"]
    pub const fn with_package_policy(mut self, policy: Option<PackagePolicy>) -> Self {
        self.package_policy = policy;
        self
    }

    /// Account exact replica reuse in the ordinary eviction utility.
    #[must_use = "the returned owner service records replica accesses"]
    pub const fn with_replica_retention(mut self, enabled: bool) -> Self {
        self.replica_retention = enabled;
        self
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
            OwnerLeaseRequest::Acquire {
                group,
                create,
                object,
            } => self.acquire(group, create, &object),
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
                drop(state);
                Ok(OwnerLeaseReply::Renewed(self.renewal()))
            }
            OwnerLeaseRequest::Release { group } => {
                let removed = self.lock()?.remove(group);
                drop(removed);
                Ok(OwnerLeaseReply::Released)
            }
        }
    }

    fn can_acquire(
        &self,
        ticket: Ticket,
        create: bool,
        id: OwnerObjectId,
        blobs: &BTreeMap<ContentId, u64>,
    ) -> Result<bool> {
        let state = self.lock()?;
        if let Some(group) = state.groups.get(&ticket) {
            if group.expires <= Instant::now() {
                return Ok(false);
            }
            if group.objects.contains(&id) {
                ensure!(
                    blobs
                        .iter()
                        .all(|(id, size)| group.blobs.get(id) == Some(size)),
                    "inconsistent owner lease replay"
                );
            }
        } else if !create {
            return Ok(false);
        }
        drop(state);
        Ok(true)
    }

    /// Establish physical availability outside the lease registry lock.
    fn pin_object(
        &self,
        object: &OwnerObject,
        blobs: &BTreeMap<ContentId, u64>,
    ) -> Result<Option<ObjectPins>> {
        if let OwnerObject::Package(expected) = object {
            let Some(policy) = self.package_policy else {
                return Ok(None);
            };
            let Some(package) = self
                .store
                .lookup_package(expected.receipt.source.identity, policy)?
            else {
                return Ok(None);
            };
            if package.receipt() != expected.receipt {
                return Ok(None);
            }
            Ok(Some((None, Some(package))))
        } else {
            let pins = self.store.reserve_blobs(blobs)?;
            if !pins.missing().is_empty() {
                return Ok(None);
            }
            if self.replica_retention {
                self.store.touch_replica_retention(blobs)?;
            }
            Ok(Some((Some(pins), None)))
        }
    }

    fn acquire(
        &self,
        ticket: Ticket,
        create: bool,
        object: &OwnerObject,
    ) -> Result<OwnerLeaseReply> {
        let (id, blobs) = object.verified()?;
        if !self.can_acquire(ticket, create, id, &blobs)? {
            return Ok(OwnerLeaseReply::Expired);
        }
        let Some((mut pins, package)) = self.pin_object(object, &blobs)? else {
            return Ok(OwnerLeaseReply::Unavailable);
        };
        let mut state = self.lock()?;
        let State {
            groups,
            expirations,
            bytes,
        } = &mut *state;
        if let std::collections::btree_map::Entry::Vacant(slot) = groups.entry(ticket) {
            if !create {
                return Ok(OwnerLeaseReply::Expired);
            }
            let charge = blobs
                .len()
                .checked_mul(BLOB_BYTES)
                .and_then(|bytes| bytes.checked_add(OBJECT_BYTES + GROUP_BYTES))
                .context("owner lease metadata overflow")?;
            if charge > self.max_metadata_bytes.saturating_sub(*bytes) {
                return Ok(OwnerLeaseReply::Capacity);
            }
            let expires = self.deadline()?;
            slot.insert(Group {
                expires,
                objects: BTreeSet::from([id]),
                blobs,
                pins: pins.into_iter().collect(),
                packages: package.into_iter().collect(),
                bytes: charge,
            });
            expirations.insert((expires, ticket));
            *bytes += charge;
            drop(state);
            return Ok(OwnerLeaseReply::Acquired(self.renewal()));
        }
        let Some(group) = groups
            .get_mut(&ticket)
            .filter(|group| group.expires > Instant::now())
        else {
            return Ok(OwnerLeaseReply::Expired);
        };
        if group.objects.contains(&id) {
            State::touch(expirations, ticket, group, self.deadline()?);
            drop(state);
            drop(pins);
            drop(package);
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
            .and_then(|bytes| bytes.checked_add(OBJECT_BYTES))
            .context("owner lease metadata overflow")?;
        if charge > self.max_metadata_bytes.saturating_sub(*bytes) {
            return Ok(OwnerLeaseReply::Capacity);
        }
        let deadline = self.deadline()?;
        if let Some(mut pins) = pins.take() {
            pins.discard_covered_pins(&group.blobs)?;
            if new_blobs != 0 {
                group.pins.push(pins);
            }
        }
        if let Some(package) = package {
            group.packages.push(package);
        }
        group.blobs.extend(blobs);
        group.objects.insert(id);
        group.bytes += charge;
        *bytes += charge;
        State::touch(expirations, ticket, group, deadline);
        drop(state);
        Ok(OwnerLeaseReply::Acquired(self.renewal()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::owner_test_support::publish;
    use crate::{
        ActionFingerprint, Eviction, ResultManifest, TreeEntry, TreeId, TreeManifest, TreeMetadata,
        TreePath, TreeTimestamp,
    };

    fn acquire(
        leases: &OwnerLeases,
        group: Ticket,
        create: bool,
        manifest: &ResultManifest,
    ) -> Result<OwnerLeaseReply> {
        leases.handle(OwnerLeaseRequest::Acquire {
            group,
            create,
            object: OwnerObject::Result {
                id: manifest.id()?,
                manifest: manifest.clone(),
            },
        })
    }

    #[test]
    fn exact_group_survives_refresh_eviction_and_releases_pins() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let store = NativeStore::open(dir.path())?;
        let (action, original) = publish(&store, "action", b"first")?;
        let leases = OwnerLeases::new(store.clone(), Duration::from_secs(60), 4096)?;
        let group = Ticket(rand::random());
        assert!(matches!(
            acquire(&leases, group, true, &original)?,
            OwnerLeaseReply::Acquired(_)
        ));
        let (_, updated) = publish(&store, "action", b"second")?;
        assert_ne!(original.id()?, updated.id()?);
        assert!(matches!(
            acquire(&leases, group, false, &original)?,
            OwnerLeaseReply::Acquired(_)
        ));
        assert!(matches!(
            acquire(&leases, group, false, &updated)?,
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
        let limit = GROUP_BYTES + 2 * OBJECT_BYTES + BLOB_BYTES;
        let leases = OwnerLeases::new(store, Duration::from_secs(60), limit)?;
        let group = Ticket(rand::random());
        for (index, manifest) in [&original, &alias, &original].into_iter().enumerate() {
            assert!(matches!(
                acquire(&leases, group, index == 0, manifest)?,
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
        assert_eq!(state.groups[&group].objects.len(), 2);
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
            GROUP_BYTES + OBJECT_BYTES + BLOB_BYTES,
        )?;
        let group = Ticket(rand::random());
        assert!(
            leases
                .handle(OwnerLeaseRequest::Acquire {
                    group,
                    create: true,
                    object: OwnerObject::Result {
                        id: different.id()?,
                        manifest: original.clone()
                    }
                })
                .is_err()
        );
        assert!(matches!(
            acquire(&leases, group, true, &original)?,
            OwnerLeaseReply::Acquired(_)
        ));
        assert!(matches!(
            acquire(&leases, group, false, &original)?,
            OwnerLeaseReply::Acquired(_)
        ));
        assert_eq!(
            acquire(&leases, group, false, &different)?,
            OwnerLeaseReply::Capacity
        );
        assert_eq!(
            acquire(&leases, Ticket(rand::random()), true, &different)?,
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
        let new = Ticket(rand::random());
        assert_ne!(group, new);
        assert_eq!(
            acquire(&leases, group, false, &different)?,
            OwnerLeaseReply::Expired
        );
        store.evict(
            ActionFingerprint {
                schema: "one".into(),
                components: BTreeMap::new(),
            }
            .key()?,
        )?;
        store.collect_garbage(32)?;
        assert_eq!(
            acquire(&leases, new, true, &original)?,
            OwnerLeaseReply::Unavailable
        );
        assert!(leases.lock()?.groups.is_empty());
        assert!(matches!(
            acquire(&leases, new, true, &different)?,
            OwnerLeaseReply::Acquired(_)
        ));
        Ok(())
    }
    #[test]
    fn tree_and_result_share_pins_but_keep_typed_identity() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let store = NativeStore::open(dir.path())?;
        let (action, result) = publish(&store, "one", b"first")?;
        let blob = result.outputs["obj"].test_file_blob();
        let root = TreeMetadata {
            mode: 0o755,
            modified: TreeTimestamp {
                seconds: 1,
                nanoseconds: 0,
            },
        };
        let tree = TreeManifest {
            root,
            entries: BTreeMap::from([(
                TreePath::new(b"input".to_vec())?,
                TreeEntry::File {
                    blob,
                    metadata: TreeMetadata {
                        mode: 0o644,
                        ..root
                    },
                },
            )]),
        };
        // A tree can be owned without a local tree index alias, if all its
        // exact content is already resident through another object.
        let limit = GROUP_BYTES + 2 * OBJECT_BYTES + BLOB_BYTES;
        let leases = OwnerLeases::new(store.clone(), Duration::from_secs(60), limit)?;
        let group = Ticket(rand::random());
        assert!(matches!(
            acquire(&leases, group, true, &result)?,
            OwnerLeaseReply::Acquired(_)
        ));
        assert!(
            leases
                .handle(OwnerLeaseRequest::Acquire {
                    group,
                    create: false,
                    object: OwnerObject::Tree {
                        id: TreeId([0; 32]),
                        manifest: tree.clone()
                    },
                })
                .is_err()
        );
        let request = OwnerLeaseRequest::Acquire {
            group,
            create: false,
            object: OwnerObject::Tree {
                id: tree.id()?,
                manifest: tree.clone(),
            },
        };
        assert!(matches!(
            leases.handle(request.clone())?,
            OwnerLeaseReply::Acquired(_)
        ));
        assert!(matches!(
            leases.handle(request)?,
            OwnerLeaseReply::Acquired(_)
        ));
        {
            let state = leases.lock()?;
            assert_eq!(state.bytes, limit);
            assert_eq!(state.groups[&group].objects.len(), 2);
            assert_eq!(state.groups[&group].pins.len(), 1);
        }
        store.evict(action.key()?)?;
        store.collect_garbage(32)?;
        assert!(store.open_available_physical(blob)?.is_some());
        leases.handle(OwnerLeaseRequest::Release { group })?;
        store.collect_garbage(32)?;
        assert!(store.open_available_physical(blob)?.is_none());
        assert_eq!(
            leases.handle(OwnerLeaseRequest::Acquire {
                group: Ticket(rand::random()),
                create: true,
                object: OwnerObject::Tree {
                    id: tree.id()?,
                    manifest: tree
                },
            })?,
            OwnerLeaseReply::Unavailable
        );
        Ok(())
    }
}
