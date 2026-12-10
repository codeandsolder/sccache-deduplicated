//! Worker-owned, expiring leases over exact immutable closures. The scheduler
//! supplies immutable result metadata; it never acquires worker disk paths.
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::{Mutex, MutexGuard},
    time::{Duration, Instant},
};

use anyhow::{Context, Result, anyhow, ensure};

use crate::{
    ContentId, NativeStore, PackagePolicy, UploadReservation,
    store::TreePin,
    wire::{LeaseRenewal, OwnerLeaseReply, OwnerLeaseRequest, OwnerObject, OwnerObjectId, Ticket},
};

// Conservative metadata charges, not exact allocator accounting. Charge
// the group and tree/map nodes as well as each compact per-object pin and
// each distinct content ID. No decoded package manifests are retained.
const GROUP_BYTES: usize = 1024;
const OBJECT_BYTES: usize = 256;
const BLOB_BYTES: usize = 256;

#[cfg(feature = "archive")]
mod projection;

enum ObjectPins {
    Blobs(UploadReservation),
    Package { _pin: TreePin },
}

impl ObjectPins {
    fn compact(&mut self, covered: Option<&BTreeMap<ContentId, u64>>) -> Result<()> {
        if let Self::Blobs(pins) = self {
            if let Some(covered) = covered {
                pins.discard_covered_pins(covered)?;
            }
            pins.compact_owner_pins()?;
        }
        Ok(())
    }
}

struct Group {
    expires: Instant,
    objects: BTreeMap<OwnerObjectId, ObjectPins>,
    blobs: BTreeMap<ContentId, u64>,
    bytes: usize,
    #[cfg(feature = "archive")]
    projections: projection::GroupProjections,
}

#[cfg(test)]
impl Group {
    fn blob_pin_capacity(&self) -> (usize, usize) {
        self.objects
            .values()
            .filter_map(|pins| match pins {
                ObjectPins::Blobs(pins) => Some(pins.owner_pin_capacity()),
                ObjectPins::Package { .. } => None,
            })
            .fold((0, 0), |(len, capacity), (next_len, next_capacity)| {
                (len + next_len, capacity + next_capacity)
            })
    }
}

#[derive(Default)]
struct State {
    groups: BTreeMap<Ticket, Group>,
    expirations: BTreeSet<(Instant, Ticket)>,
    bytes: usize,
    #[cfg(feature = "archive")]
    projections: projection::ActiveProjections,
}

impl State {
    fn remove(&mut self, ticket: Ticket) -> Option<Group> {
        let group = self.groups.remove(&ticket)?;
        self.expirations.remove(&(group.expires, ticket));
        self.bytes -= group.bytes;
        #[cfg(feature = "archive")]
        {
            self.bytes -= self.projections.remove_group(ticket, &group.projections);
        }
        Some(group)
    }

    fn expire(&mut self, now: Instant) -> Vec<Group> {
        let mut expired = Vec::new();
        while let Some(&(deadline, ticket)) = self.expirations.first() {
            if deadline > now {
                break;
            }
            self.expirations.pop_first();
            if let Some(group) = self.remove(ticket) {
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
    #[cfg(feature = "archive")]
    projection_memo: projection::ProjectionMemo,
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
            #[cfg(feature = "archive")]
            projection_memo: projection::ProjectionMemo::new(max_metadata_bytes / 4),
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
            OwnerLeaseRequest::ProjectArchives { group, originals } => {
                self.project_archives(group, &originals)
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
            if group.objects.contains_key(&id) {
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
            let Some(package) = self.store.lookup_package(
                expected.receipt.source.identity,
                PackagePolicy {
                    retain_original: false,
                    ..policy
                },
            )?
            else {
                return Ok(None);
            };
            if package.receipt() != expected.receipt {
                return Ok(None);
            }
            Ok(Some(ObjectPins::Package {
                _pin: package.into_owner_pin()?,
            }))
        } else {
            let pins = self.store.reserve_blobs(blobs)?;
            if !pins.missing().is_empty() {
                return Ok(None);
            }
            if self.replica_retention {
                self.store.touch_replica_retention(blobs)?;
            }
            Ok(Some(ObjectPins::Blobs(pins)))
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
        let Some(mut pins) = self.pin_object(object, &blobs)? else {
            return Ok(OwnerLeaseReply::Unavailable);
        };
        let mut state = self.lock()?;
        let State {
            groups,
            expirations,
            bytes,
            ..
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
            pins.compact(None)?;
            slot.insert(Group {
                expires,
                objects: BTreeMap::from([(id, pins)]),
                blobs,
                bytes: charge,
                #[cfg(feature = "archive")]
                projections: BTreeMap::new(),
            });
            expirations.insert((expires, ticket));
            *bytes += charge;
            drop(state);
            return Ok(self.acquired(id));
        }
        let Some(group) = groups
            .get_mut(&ticket)
            .filter(|group| group.expires > Instant::now())
        else {
            return Ok(OwnerLeaseReply::Expired);
        };
        if group.objects.contains_key(&id) {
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
            .and_then(|bytes| bytes.checked_add(OBJECT_BYTES))
            .context("owner lease metadata overflow")?;
        if charge > self.max_metadata_bytes.saturating_sub(*bytes) {
            return Ok(OwnerLeaseReply::Capacity);
        }
        let deadline = self.deadline()?;
        pins.compact(Some(&group.blobs))?;
        group.blobs.extend(blobs);
        group.objects.insert(id, pins);
        group.bytes += charge;
        *bytes += charge;
        State::touch(expirations, ticket, group, deadline);
        drop(state);
        Ok(self.acquired(id))
    }

    fn acquired(&self, id: OwnerObjectId) -> OwnerLeaseReply {
        // Scoring is advisory. Do not lose an already committed lease if a
        // cache usage observation fails, and never hold the registry lock
        // across an index lookup.
        if let Err(error) = self.store.record_owner_usage(id) {
            log::warn!("could not record native owner reuse: {error:#}");
        }
        OwnerLeaseReply::Acquired(self.renewal())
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
    use std::{io::Read, sync::Arc};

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
                manifest: Arc::new(manifest.clone()),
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
    fn distinct_manifests_share_a_content_budget_and_survive_renewal() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let store = NativeStore::open(dir.path())?;
        let (action, original) = publish(&store, "one", b"first")?;
        let (_, distinct) = publish(&store, "two", b"second")?;
        let mut alias = original.clone();
        let artifact = alias.outputs.remove("obj").context("missing output")?;
        let blob = artifact.test_file_blob();
        alias.outputs.insert("another".into(), artifact);
        assert_ne!(original.id()?, alias.id()?);
        let limit = GROUP_BYTES + 2 * OBJECT_BYTES + BLOB_BYTES;
        let leases = OwnerLeases::new(store.clone(), Duration::from_secs(60), limit)?;
        let group = Ticket(rand::random());
        for (index, manifest) in [&original, &alias, &original].into_iter().enumerate() {
            assert!(matches!(
                acquire(&leases, group, index == 0, manifest)?,
                OwnerLeaseReply::Acquired(_)
            ));
        }
        assert_eq!(
            acquire(&leases, group, false, &distinct)?,
            OwnerLeaseReply::Capacity
        );
        for _ in 0..128 {
            assert!(matches!(
                leases.handle(OwnerLeaseRequest::Renew { group })?,
                OwnerLeaseReply::Renewed(_)
            ));
        }
        {
            let state = leases.lock()?;
            assert!(state.bytes <= limit);
            // Renewal history must not grow with request count.
            assert_eq!(state.expirations.len(), 1);
            assert_eq!(state.groups[&group].blob_pin_capacity(), (1, 1));
        }
        store.evict(action.key()?)?;
        store.collect_garbage(32)?;
        let mut bytes = Vec::new();
        store
            .open_available_blob(blob)?
            .context("renewed shared content was collected")?
            .read_to_end(&mut bytes)?;
        assert_eq!(bytes, b"first");
        assert!(matches!(
            acquire(&leases, group, false, &alias)?,
            OwnerLeaseReply::Acquired(_)
        ));
        assert_eq!(
            leases.handle(OwnerLeaseRequest::Release { group })?,
            OwnerLeaseReply::Released
        );
        store.collect_garbage(32)?;
        assert!(store.open_available_blob(blob)?.is_none());
        assert_eq!(
            leases.handle(OwnerLeaseRequest::Renew { group })?,
            OwnerLeaseReply::Expired
        );
        assert!(matches!(
            acquire(&leases, Ticket(rand::random()), true, &distinct)?,
            OwnerLeaseReply::Acquired(_)
        ));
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
                        manifest: Arc::new(original.clone())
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
                        manifest: Arc::new(tree.clone())
                    },
                })
                .is_err()
        );
        let request = OwnerLeaseRequest::Acquire {
            group,
            create: false,
            object: OwnerObject::Tree {
                id: tree.id()?,
                manifest: Arc::new(tree.clone()),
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
            assert!(state.bytes <= limit);
            assert_eq!(state.groups[&group].blob_pin_capacity(), (1, 1));
        }
        store.evict(action.key()?)?;
        store.collect_garbage(32)?;
        let mut bytes = Vec::new();
        store
            .open_available_blob(blob)?
            .context("tree/result shared content missing")?
            .read_to_end(&mut bytes)?;
        assert_eq!(bytes, b"first");
        leases.handle(OwnerLeaseRequest::Release { group })?;
        store.collect_garbage(32)?;
        assert!(store.open_available_physical(blob)?.is_none());
        assert_eq!(
            leases.handle(OwnerLeaseRequest::Acquire {
                group: Ticket(rand::random()),
                create: true,
                object: OwnerObject::Tree {
                    id: tree.id()?,
                    manifest: Arc::new(tree)
                },
            })?,
            OwnerLeaseReply::Unavailable
        );
        Ok(())
    }

    #[test]
    fn overlapping_closures_retain_only_new_pin_capacity() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let store = NativeStore::open(dir.path())?;
        let root = TreeMetadata {
            mode: 0o755,
            modified: TreeTimestamp {
                seconds: 1,
                nanoseconds: 0,
            },
        };
        let mut common = BTreeMap::new();
        let mut staged = Vec::new();
        for index in 0..64_u32 {
            let blob = store.stage(&index.to_le_bytes()[..])?;
            common.insert(
                TreePath::new(format!("common-{index}").into_bytes())?,
                TreeEntry::File {
                    blob: blob.reference(),
                    metadata: root,
                },
            );
            staged.push(blob);
        }
        let base = TreeManifest {
            root,
            entries: common.clone(),
        };
        let base_id = store.publish_tree(&base, staged)?;
        let limit = GROUP_BYTES + 12 * OBJECT_BYTES + (64 + 12) * BLOB_BYTES;
        let leases = OwnerLeases::new(store.clone(), Duration::from_secs(60), limit)?;
        let group = Ticket(rand::random());
        let mut tree_ids = Vec::new();
        let mut expected_blobs = BTreeMap::new();
        for index in 0..64_u32 {
            let data = index.to_le_bytes();
            expected_blobs.insert(ContentId::of(&data), data.to_vec());
        }
        for index in 0..12_u32 {
            let data = [0xff, u8::try_from(index)?];
            let blob = store.stage(&data[..])?;
            expected_blobs.insert(blob.reference().id, data.to_vec());
            let mut entries = common.clone();
            entries.insert(
                TreePath::new(b"unique".to_vec())?,
                TreeEntry::File {
                    blob: blob.reference(),
                    metadata: root,
                },
            );
            let manifest = TreeManifest { root, entries };
            let id = store.publish_tree(&manifest, vec![blob])?;
            tree_ids.push(id);
            assert!(matches!(
                leases.handle(OwnerLeaseRequest::Acquire {
                    group,
                    create: index == 0,
                    object: OwnerObject::Tree {
                        id,
                        manifest: Arc::new(manifest)
                    }
                })?,
                OwnerLeaseReply::Acquired(_)
            ));
            let state = leases.lock()?;
            let expected = 65 + usize::try_from(index)?;
            assert_eq!(
                state.groups[&group].blob_pin_capacity(),
                (expected, expected)
            );
        }
        assert_eq!(leases.lock()?.bytes, limit);
        assert!(matches!(
            store.evict_tree(base_id)?,
            Eviction::Removed { .. }
        ));
        for id in tree_ids {
            assert!(matches!(store.evict_tree(id)?, Eviction::Removed { .. }));
        }
        store.collect_garbage(256)?;
        for (&id, expected) in &expected_blobs {
            let blob = crate::BlobRef {
                id,
                size: u64::try_from(expected.len())?,
            };
            let mut bytes = Vec::new();
            store
                .open_available_blob(blob)?
                .context("leased closure lost content")?
                .read_to_end(&mut bytes)?;
            assert_eq!(&bytes, expected);
        }
        leases.handle(OwnerLeaseRequest::Release { group })?;
        store.collect_garbage(256)?;
        for (id, expected) in expected_blobs {
            let blob = crate::BlobRef {
                id,
                size: u64::try_from(expected.len())?,
            };
            assert!(store.open_available_blob(blob)?.is_none());
        }
        Ok(())
    }

    #[test]
    fn directory_only_package_retains_indexed_root_without_manifest() -> Result<()> {
        use crate::{ArchiveLength, PackageCompression, PackageDecoder, PackageIdentity};
        use sha2::{Digest, Sha256};
        let dir = tempfile::tempdir()?;
        let store = NativeStore::open(dir.path())?;
        let modified = TreeTimestamp {
            seconds: 1,
            nanoseconds: 0,
        };
        let policy = PackagePolicy {
            retain_original: false,
            directory: TreeMetadata {
                mode: 0o755,
                modified,
            },
            modified,
            max_entries: 1024,
            max_expanded_bytes: 1 << 20,
            max_tar_bytes: 2 << 20,
            max_metadata_bytes: 1 << 20,
        };
        let mut builder = tar::Builder::new(Vec::new());
        for index in 0..128 {
            let mut header = tar::Header::new_gnu();
            header.set_entry_type(tar::EntryType::Directory);
            header.set_mode(0o755);
            header.set_size(0);
            header.set_cksum();
            builder.append_data(
                &mut header,
                format!("component/dir-{index:04}"),
                std::io::empty(),
            )?;
        }
        let archive = builder.into_inner()?;
        let identity = PackageIdentity {
            sha256: Sha256::digest(&archive).into(),
            compression: PackageCompression::Tar,
        };
        let package = store.import_package(
            identity,
            ArchiveLength::Exact(u64::try_from(archive.len())?),
            policy,
            &archive[..],
            PackageDecoder::InProcess,
        )?;
        let retained = package.retained_package();
        let tree = retained.receipt.tree;
        assert!(retained.manifest.entries.len() >= 128);
        assert!(retained.manifest.blobs()?.is_empty());
        drop(package);
        let limit = GROUP_BYTES + OBJECT_BYTES;
        let leases = OwnerLeases::new(store.clone(), Duration::from_secs(60), limit)?
            .with_package_policy(Some(policy));
        let group = Ticket(rand::random());
        let object = OwnerObject::Package(Arc::new(retained));
        assert!(matches!(
            leases.handle(OwnerLeaseRequest::Acquire {
                group,
                create: true,
                object: object.clone()
            })?,
            OwnerLeaseReply::Acquired(_)
        ));
        assert_eq!(
            leases.handle(OwnerLeaseRequest::Acquire {
                group: Ticket(rand::random()),
                create: true,
                object
            })?,
            OwnerLeaseReply::Capacity
        );
        {
            let state = leases.lock()?;
            assert_eq!(state.bytes, limit);
            assert_eq!(state.groups[&group].blob_pin_capacity(), (0, 0));
            assert!(matches!(
                state.groups[&group].objects.values().next(),
                Some(ObjectPins::Package { .. })
            ));
            drop(state);
        }
        assert_eq!(store.evict_tree(tree)?, Eviction::Pinned);
        drop(
            leases
                .lock()?
                .expire(Instant::now() + Duration::from_secs(61)),
        );
        assert!(matches!(store.evict_tree(tree)?, Eviction::Removed { .. }));
        Ok(())
    }
}
