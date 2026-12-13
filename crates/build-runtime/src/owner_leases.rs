//! Worker-owned, expiring leases over exact immutable closures. The scheduler
//! supplies immutable result metadata; it never acquires worker disk paths.
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::{Mutex, MutexGuard},
    time::{Duration, Instant},
};

use anyhow::{Context, Result, anyhow, ensure};

use crate::{
    ContentId, NativeStore, PackagePolicy, PackageReceipt, UploadReservation,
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
    Blobs {
        _reservation: UploadReservation,
    },
    // The entire closure is already retained by other objects in this group.
    Covered,
    Package {
        receipt: PackageReceipt,
        _pin: TreePin,
    },
}

enum AcquisitionPlan {
    New,
    Extend(BTreeMap<ContentId, u64>),
    Replay,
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
                ObjectPins::Blobs { _reservation: pins } => Some(pins.owner_pin_capacity()),
                ObjectPins::Covered | ObjectPins::Package { .. } => None,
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
    // Bounded single-flight stripes: only acquisitions of the same ticket
    // must serialize. Release/reap can still remove a group during CAS I/O.
    acquisition_gates: [Mutex<()>; 256],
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
            acquisition_gates: std::array::from_fn(|_| Mutex::new(())),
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
            let Some(pin) = self
                .store
                .pin_owner_package(expected.receipt, policy, blobs)?
            else {
                return Ok(None);
            };
            Ok(Some(ObjectPins::Package {
                receipt: expected.receipt,
                _pin: pin,
            }))
        } else if blobs.is_empty() {
            Ok(Some(ObjectPins::Covered))
        } else {
            let mut pins = self.store.reserve_blobs(blobs)?;
            if !pins.missing().is_empty() {
                return Ok(None);
            }
            pins.compact_owner_pins()?;
            Ok(Some(ObjectPins::Blobs { _reservation: pins }))
        }
    }

    fn acquire(
        &self,
        ticket: Ticket,
        create: bool,
        object: &OwnerObject,
    ) -> Result<OwnerLeaseReply> {
        let (id, blobs) = object.verified()?;
        let _gate = self.acquisition_gates[usize::from(ticket.0[0])]
            .lock()
            .map_err(|_| anyhow!("owner acquisition gate poisoned"))?;
        let plan = {
            let state = self.lock()?;
            if let Some(group) = state.groups.get(&ticket) {
                if group.expires <= Instant::now() {
                    return Ok(OwnerLeaseReply::Expired);
                }
                let replay = group.objects.get(&id);
                // Result and tree identities bind the entire manifest. A
                // package identity binds only the upstream archive, so its
                // independently verified receipt must also match.
                if let Some(pins) = replay {
                    ensure!(
                        blobs
                            .iter()
                            .all(|(id, size)| group.blobs.get(id) == Some(size)),
                        "inconsistent owner lease replay"
                    );
                    if let ObjectPins::Package { receipt, .. } = pins {
                        let OwnerObject::Package(expected) = object else {
                            unreachable!("package pin has a typed package identity");
                        };
                        if *receipt != expected.receipt {
                            return Ok(OwnerLeaseReply::Unavailable);
                        }
                    }
                    AcquisitionPlan::Replay
                } else {
                    let mut difference = BTreeMap::new();
                    for (&id, &size) in &blobs {
                        if let Some(&old) = group.blobs.get(&id) {
                            ensure!(old == size, "inconsistent retained blob size");
                        } else {
                            difference.insert(id, size);
                        }
                    }
                    AcquisitionPlan::Extend(difference)
                }
            } else {
                if !create {
                    return Ok(OwnerLeaseReply::Expired);
                }
                AcquisitionPlan::New
            }
        };
        // A live group is append-only. The acquisition gate prevents a
        // concurrent acquisition from changing or recreating it; release
        // and expiry may destroy it, which the commit below detects.
        // No CAS access relies on the skipped content before that commit.
        let replay = matches!(plan, AcquisitionPlan::Replay);
        let pins = match &plan {
            AcquisitionPlan::Replay => None,
            AcquisitionPlan::New => self.pin_object(object, &blobs)?,
            AcquisitionPlan::Extend(difference) => self.pin_object(object, difference)?,
        };
        if replay || pins.is_some() {
            match object {
                OwnerObject::Package(expected) if replay => {
                    // Initial verified package lookup credits its tree.
                    self.store
                        .record_owner_usage(OwnerObjectId::Tree(expected.receipt.tree))?;
                }
                OwnerObject::Package(_) => {}
                _ if self.replica_retention => {
                    // Credit the complete replica closure, not just its delta.
                    self.store.touch_replica_retention(&blobs)?;
                }
                _ => {}
            }
        }
        self.commit_acquisition(ticket, id, blobs, plan, pins)
    }

    fn commit_acquisition(
        &self,
        ticket: Ticket,
        id: OwnerObjectId,
        blobs: BTreeMap<ContentId, u64>,
        plan: AcquisitionPlan,
        pins: Option<ObjectPins>,
    ) -> Result<OwnerLeaseReply> {
        let mut state = self.lock()?;
        let State {
            groups,
            expirations,
            bytes,
            ..
        } = &mut *state;
        // A missing formerly live group must not be recreated even for
        // create=true: its skipped pins may have been released and collected.
        if !matches!(plan, AcquisitionPlan::New)
            && groups
                .get(&ticket)
                .is_none_or(|group| group.expires <= Instant::now())
        {
            return Ok(OwnerLeaseReply::Expired);
        }
        if matches!(plan, AcquisitionPlan::Replay) {
            let group = groups
                .get_mut(&ticket)
                .context("missing replay owner group")?;
            State::touch(expirations, ticket, group, self.deadline()?);
            return Ok(OwnerLeaseReply::Acquired(self.renewal()));
        }
        if pins.is_none() {
            return Ok(OwnerLeaseReply::Unavailable);
        }
        if let std::collections::btree_map::Entry::Vacant(slot) = groups.entry(ticket) {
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
                objects: BTreeMap::from([(id, pins.context("missing owner reservation")?)]),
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
        let group = groups
            .get_mut(&ticket)
            .context("missing existing owner group")?;
        let AcquisitionPlan::Extend(difference) = plan else {
            return Err(anyhow!("missing existing owner difference"));
        };
        let new_blobs = difference.len();
        let charge = new_blobs
            .checked_mul(BLOB_BYTES)
            .and_then(|bytes| bytes.checked_add(OBJECT_BYTES))
            .context("owner lease metadata overflow")?;
        if charge > self.max_metadata_bytes.saturating_sub(*bytes) {
            return Ok(OwnerLeaseReply::Capacity);
        }
        let deadline = self.deadline()?;
        let pins = pins.context("missing owner reservation")?;
        group.blobs.extend(difference);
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
    use crate::{
        ActionFingerprint, Eviction, ResultManifest, TreeEntry, TreeId, TreeManifest, TreeMetadata,
        TreePath, TreeTimestamp,
    };
    use crate::{owner_test_support::publish, store::reservation_observation::Work};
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
            store.take_reservation_work();
            assert!(matches!(
                acquire(&leases, group, index == 0, manifest)?,
                OwnerLeaseReply::Acquired(_)
            ));
            assert_eq!(
                store.take_reservation_work(),
                if index == 0 {
                    Work {
                        calls: 1,
                        probes: 1,
                        pins: 1,
                        tree_pins: 0,
                    }
                } else {
                    Work::default()
                }
            );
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
        for index in 0..512_u32 {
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
            entries: common,
        };
        let base_id = store.publish_tree(&base, staged)?;
        let limit = GROUP_BYTES + 12 * OBJECT_BYTES + (512 + 12) * BLOB_BYTES;
        let leases = OwnerLeases::new(store.clone(), Duration::from_secs(60), limit)?;
        let group = Ticket(rand::random());
        let mut expected_blobs = BTreeMap::new();
        for index in 0..512_u32 {
            let data = index.to_le_bytes();
            expected_blobs.insert(ContentId::of(&data), data.to_vec());
        }
        let tree_ids =
            assert_overlapping_acquisitions(&store, &leases, group, &base, &mut expected_blobs)?;
        assert!(matches!(
            store.evict_tree(base_id)?,
            Eviction::Removed { .. }
        ));
        for id in tree_ids {
            assert!(matches!(store.evict_tree(id)?, Eviction::Removed { .. }));
        }
        store.collect_garbage(1024)?;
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
        store.collect_garbage(1024)?;
        for (id, expected) in expected_blobs {
            let blob = crate::BlobRef {
                id,
                size: u64::try_from(expected.len())?,
            };
            assert!(store.open_available_blob(blob)?.is_none());
        }
        Ok(())
    }

    fn assert_overlapping_acquisitions(
        store: &NativeStore,
        leases: &OwnerLeases,
        group: Ticket,
        base: &TreeManifest,
        expected_blobs: &mut BTreeMap<ContentId, Vec<u8>>,
    ) -> Result<Vec<TreeId>> {
        let mut tree_ids = Vec::new();
        let mut acquisition_time = Duration::ZERO;
        let mut replay_time = Duration::ZERO;
        for index in 0..12_u32 {
            let data = [0xff, u8::try_from(index)?];
            let blob = store.stage(&data[..])?;
            expected_blobs.insert(blob.reference().id, data.to_vec());
            let mut entries = base.entries.clone();
            entries.insert(
                TreePath::new(b"unique".to_vec())?,
                TreeEntry::File {
                    blob: blob.reference(),
                    metadata: base.root,
                },
            );
            let manifest = TreeManifest {
                root: base.root,
                entries,
            };
            let id = store.publish_tree(&manifest, vec![blob])?;
            tree_ids.push(id);
            let object = if index % 2 == 0 {
                OwnerObject::Tree {
                    id,
                    manifest: Arc::new(manifest),
                }
            } else {
                let manifest = ResultManifest {
                    exit_code: 0,
                    outputs: BTreeMap::from([("tree".into(), crate::Artifact::Tree(manifest))]),
                    stdout: None,
                    stderr: None,
                };
                OwnerObject::Result {
                    id: manifest.id()?,
                    manifest: Arc::new(manifest),
                }
            };
            let request = OwnerLeaseRequest::Acquire {
                group,
                create: index == 0,
                object,
            };
            store.take_reservation_work();
            let start = Instant::now();
            assert!(matches!(
                leases.handle(request.clone())?,
                OwnerLeaseReply::Acquired(_)
            ));
            acquisition_time += start.elapsed();
            let newly_pinned = if index == 0 { 513 } else { 1 };
            assert_eq!(
                store.take_reservation_work(),
                Work {
                    calls: 1,
                    probes: newly_pinned,
                    pins: newly_pinned,
                    tree_pins: 0,
                }
            );
            let start = Instant::now();
            for _ in 0..8 {
                assert!(matches!(
                    leases.handle(request.clone())?,
                    OwnerLeaseReply::Acquired(_)
                ));
            }
            replay_time += start.elapsed();
            assert_eq!(store.take_reservation_work(), Work::default());
            let state = leases.lock()?;
            let expected = 513 + usize::try_from(index)?;
            assert_eq!(
                state.groups[&group].blob_pin_capacity(),
                (expected, expected)
            );
        }
        let limit = leases.max_metadata_bytes;
        assert_eq!(leases.lock()?.bytes, limit);
        eprintln!(
            "mixed 513-blob closure workload: 12 acquisitions in {acquisition_time:?}, 96 replays in {replay_time:?}; 524 pins/probes, 12 reservations, zero replay CAS work, {limit} metadata bytes"
        );
        Ok(tree_ids)
    }

    #[test]
    fn missing_delta_and_conflicting_length_do_not_change_live_ownership() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let store = NativeStore::open(dir.path())?;
        let (_, original) = publish(&store, "one", b"first")?;
        let leases = OwnerLeases::new(store.clone(), Duration::from_secs(60), 4096)?;
        let group = Ticket(rand::random());
        acquire(&leases, group, true, &original)?;
        let mut overlapping = original.clone();
        let blob = original.outputs["obj"].test_file_blob();
        let missing = crate::BlobRef {
            id: ContentId::of(b"missing"),
            size: 7,
        };
        overlapping.outputs.insert(
            "missing".into(),
            crate::Artifact::File {
                blob: missing,
                mode: None,
            },
        );
        store.take_reservation_work();
        assert_eq!(
            acquire(&leases, group, false, &overlapping)?,
            OwnerLeaseReply::Unavailable
        );
        assert_eq!(
            store.take_reservation_work(),
            Work {
                calls: 1,
                probes: 0,
                pins: 0,
                tree_pins: 0,
            }
        );
        overlapping.outputs.remove("missing");
        overlapping.outputs.insert(
            "obj".into(),
            crate::Artifact::File {
                blob: crate::BlobRef {
                    size: blob.size + 1,
                    ..blob
                },
                mode: None,
            },
        );
        assert!(acquire(&leases, group, false, &overlapping).is_err());
        assert_eq!(store.take_reservation_work(), Work::default());
        let state = leases.lock()?;
        assert_eq!(state.bytes, GROUP_BYTES + OBJECT_BYTES + BLOB_BYTES);
        assert_eq!(state.groups[&group].blob_pin_capacity(), (1, 1));
        assert_eq!(state.groups[&group].objects.len(), 1);
        Ok(())
    }

    #[test]
    fn replica_reuse_credits_the_full_closure_even_on_replay() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let store = NativeStore::open(dir.path())?;
        let (_, original) = publish(&store, "one", b"first")?;
        let (_, mut new) = publish(&store, "two", b"second")?;
        let delta_tree = NativeStore::replica_retention_manifest(&new.blobs()?)?;
        new.outputs
            .insert("shared".into(), original.outputs["obj"].clone());
        let original_tree = NativeStore::replica_retention_manifest(&original.blobs()?)?;
        let full_tree = NativeStore::replica_retention_manifest(&new.blobs()?)?;
        let original_id = store.publish_tree(&original_tree, Vec::new())?;
        let full_id = store.publish_tree(&full_tree, Vec::new())?;
        let delta_id = store.publish_tree(&delta_tree, Vec::new())?;
        let original_hits = store.tree_usage_hits(original_id)?;
        let full_hits = store.tree_usage_hits(full_id)?;
        let delta_hits = store.tree_usage_hits(delta_id)?;
        let leases = OwnerLeases::new(store.clone(), Duration::from_secs(60), 4096)?
            .with_replica_retention(true);
        let group = Ticket(rand::random());
        store.take_reservation_work();
        for (index, manifest) in [&original, &original, &new, &new].into_iter().enumerate() {
            assert!(matches!(
                acquire(&leases, group, index == 0, manifest)?,
                OwnerLeaseReply::Acquired(_)
            ));
        }
        assert_eq!(
            store.take_reservation_work(),
            Work {
                calls: 2,
                probes: 2,
                pins: 2,
                tree_pins: 0,
            }
        );
        assert_eq!(store.tree_usage_hits(original_id)?, original_hits + 2);
        assert_eq!(store.tree_usage_hits(full_id)?, full_hits + 2);
        assert_eq!(store.tree_usage_hits(delta_id)?, delta_hits);
        Ok(())
    }

    #[test]
    fn concurrent_acquisitions_reserve_each_new_blob_once() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let store = NativeStore::open(dir.path())?;
        let (_, original) = publish(&store, "one", b"first")?;
        let (_, new) = publish(&store, "two", b"second")?;
        let leases = OwnerLeases::new(store.clone(), Duration::from_secs(60), 4096)?;
        let group = Ticket(rand::random());
        acquire(&leases, group, true, &original)?;
        store.take_reservation_work();
        let mut manifests = vec![new.clone(); 8];
        for index in 0..8 {
            let mut alias = new.clone();
            let artifact = alias.outputs.remove("obj").context("missing output")?;
            alias.outputs.insert(format!("alias-{index}"), artifact);
            manifests.push(alias);
        }
        let start = std::sync::Barrier::new(manifests.len());
        std::thread::scope(|scope| -> Result<()> {
            let workers: Vec<_> = manifests
                .iter()
                .map(|manifest| {
                    scope.spawn(|| {
                        start.wait();
                        acquire(&leases, group, false, manifest)
                    })
                })
                .collect();
            for worker in workers {
                assert!(matches!(
                    worker.join().expect("acquisition panicked")?,
                    OwnerLeaseReply::Acquired(_)
                ));
            }
            Ok(())
        })?;
        assert_eq!(
            store.take_reservation_work(),
            Work {
                calls: 1,
                probes: 1,
                pins: 1,
                tree_pins: 0,
            }
        );
        assert_eq!(
            leases.lock()?.bytes,
            GROUP_BYTES + 10 * OBJECT_BYTES + 2 * BLOB_BYTES
        );
        Ok(())
    }

    #[test]
    fn release_or_expiry_during_delta_reservation_cannot_resurrect_group() -> Result<()> {
        enum EndLease {
            Release,
            Reap,
            Expire,
        }
        for end in [EndLease::Release, EndLease::Reap, EndLease::Expire] {
            let dir = tempfile::tempdir()?;
            let store = NativeStore::open(dir.path())?;
            let (action, original) = publish(&store, "one", b"first")?;
            let (other_action, mut new) = publish(&store, "two", b"second")?;
            let original_blob = original.outputs["obj"].test_file_blob();
            let new_blob = new.outputs["obj"].test_file_blob();
            new.outputs
                .insert("shared".into(), original.outputs["obj"].clone());
            let leases = OwnerLeases::new(store.clone(), Duration::from_secs(60), 4096)?;
            let group = Ticket(rand::random());
            acquire(&leases, group, true, &original)?;
            store.evict(action.key()?)?;
            let (entered, resume) = store.pause_next_reservation()?;
            std::thread::scope(|scope| -> Result<()> {
                let worker = scope.spawn(|| acquire(&leases, group, true, &new));
                entered.recv_timeout(Duration::from_secs(30))?;
                match end {
                    EndLease::Release => assert_eq!(
                        leases.handle(OwnerLeaseRequest::Release { group })?,
                        OwnerLeaseReply::Released
                    ),
                    EndLease::Reap => {
                        let expired = leases
                            .lock()?
                            .expire(Instant::now() + Duration::from_secs(61));
                        drop(expired);
                    }
                    EndLease::Expire => {
                        // Expire the deadline without running the reaper: commit
                        // must reject even if the old pins are still resident.
                        let mut state = leases.lock()?;
                        let State {
                            groups,
                            expirations,
                            ..
                        } = &mut *state;
                        State::touch(
                            expirations,
                            group,
                            groups.get_mut(&group).context("missing group")?,
                            Instant::now(),
                        );
                        drop(state);
                    }
                }
                store.collect_garbage(32)?;
                assert_eq!(
                    store.open_available_physical(original_blob)?.is_some(),
                    matches!(end, EndLease::Expire)
                );
                resume.send(())?;
                assert_eq!(
                    worker.join().expect("acquisition panicked")?,
                    OwnerLeaseReply::Expired
                );
                Ok(())
            })?;
            leases.reap()?;
            assert!(leases.lock()?.groups.is_empty());
            assert_eq!(leases.lock()?.bytes, 0);
            store.evict(other_action.key()?)?;
            store.collect_garbage(32)?;
            assert!(store.open_available_physical(original_blob)?.is_none());
            assert!(store.open_available_physical(new_blob)?.is_none());
        }
        Ok(())
    }

    fn import_fixture_package(
        store: &NativeStore,
        builder: tar::Builder<Vec<u8>>,
    ) -> Result<(crate::RetainedPackage, PackagePolicy)> {
        use crate::{ArchiveLength, PackageCompression, PackageDecoder, PackageIdentity};
        use sha2::{Digest, Sha256};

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
        Ok((package.retained_package(), policy))
    }

    fn import_two_file_package(
        store: &NativeStore,
        shared: &[u8],
        unique: &[u8],
    ) -> Result<(crate::RetainedPackage, PackagePolicy)> {
        let mut builder = tar::Builder::new(Vec::new());
        for (path, data) in [("component/shared", shared), ("component/unique", unique)] {
            let mut header = tar::Header::new_gnu();
            header.set_entry_type(tar::EntryType::Regular);
            header.set_mode(0o644);
            header.set_size(u64::try_from(data.len())?);
            header.set_cksum();
            builder.append_data(&mut header, path, data)?;
        }
        import_fixture_package(store, builder)
    }

    #[test]
    fn package_and_blob_owners_share_content_but_preserve_package_root_pin() -> Result<()> {
        for covered in 0..=2 {
            let dir = tempfile::tempdir()?;
            let store = NativeStore::open(dir.path())?;
            let shared = b"package payload";
            let unique = b"additional package file";
            let (action, mut result) = publish(&store, "package-alias", shared)?;
            let blob = result.outputs["obj"].test_file_blob();
            let unique_blob = crate::BlobRef {
                id: ContentId::of(unique),
                size: u64::try_from(unique.len())?,
            };
            let (retained, policy) = import_two_file_package(&store, shared, unique)?;
            let tree = retained.receipt.tree;
            assert_eq!(
                retained.manifest.blobs()?,
                BTreeMap::from([(blob.id, blob.size), (unique_blob.id, unique_blob.size)])
            );
            let limit = GROUP_BYTES + 2 * OBJECT_BYTES + 2 * BLOB_BYTES;
            let leases = OwnerLeases::new(store.clone(), Duration::from_secs(60), limit)?
                .with_package_policy(Some(policy));
            let group = Ticket(rand::random());
            if covered == 2 {
                result.outputs.insert(
                    "extra".into(),
                    crate::Artifact::File {
                        blob: unique_blob,
                        mode: None,
                    },
                );
            }
            let package = OwnerObject::Package(Arc::new(retained));
            let result = OwnerObject::Result {
                id: result.id()?,
                manifest: Arc::new(result),
            };
            let order = if covered == 0 {
                [&package, &result]
            } else {
                [&result, &package]
            };
            for (index, object) in order.into_iter().enumerate() {
                store.take_reservation_work();
                assert!(matches!(
                    leases.handle(OwnerLeaseRequest::Acquire {
                        group,
                        create: index == 0,
                        object: object.clone(),
                    })?,
                    OwnerLeaseReply::Acquired(_)
                ));
                let expected = match object {
                    OwnerObject::Package(_) => Work {
                        probes: 2 - covered,
                        tree_pins: 1,
                        ..Work::default()
                    },
                    _ if index == 0 => Work {
                        calls: 1,
                        probes: covered,
                        pins: covered,
                        ..Work::default()
                    },
                    _ => Work::default(),
                };
                assert_eq!(store.take_reservation_work(), expected);
            }
            let hits = store.tree_usage_hits(tree)?;
            assert!(matches!(
                leases.handle(OwnerLeaseRequest::Acquire {
                    group,
                    create: false,
                    object: package,
                })?,
                OwnerLeaseReply::Acquired(_)
            ));
            assert_eq!(store.tree_usage_hits(tree)?, hits + 1);
            assert_eq!(store.take_reservation_work(), Work::default());
            assert_eq!(leases.lock()?.bytes, limit);
            assert_eq!(store.evict_tree(tree)?, Eviction::Pinned);
            store.evict(action.key()?)?;
            store.collect_garbage(32)?;
            for content in [blob, unique_blob] {
                assert!(store.open_available_physical(content)?.is_some());
            }
            leases.handle(OwnerLeaseRequest::Release { group })?;
            assert!(matches!(store.evict_tree(tree)?, Eviction::Removed { .. }));
            store.collect_garbage(32)?;
            for content in [blob, unique_blob] {
                assert!(store.open_available_physical(content)?.is_none());
            }
        }
        Ok(())
    }

    #[test]
    fn directory_only_package_retains_indexed_root_without_manifest() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let store = NativeStore::open(dir.path())?;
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
        let (retained, policy) = import_fixture_package(&store, builder)?;
        let tree = retained.receipt.tree;
        assert!(retained.manifest.entries.len() >= 128);
        assert!(retained.manifest.blobs()?.is_empty());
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
        store.take_reservation_work();
        assert!(matches!(
            leases.handle(OwnerLeaseRequest::Acquire {
                group,
                create: false,
                object: object.clone(),
            })?,
            OwnerLeaseReply::Acquired(_)
        ));
        assert_eq!(store.take_reservation_work(), Work::default());
        let OwnerObject::Package(package) = &object else {
            unreachable!();
        };
        let mut conflicting = (**package).clone();
        conflicting.receipt.source.size += 1;
        assert_eq!(
            leases.handle(OwnerLeaseRequest::Acquire {
                group,
                create: false,
                object: OwnerObject::Package(Arc::new(conflicting)),
            })?,
            OwnerLeaseReply::Unavailable
        );
        assert_eq!(store.take_reservation_work(), Work::default());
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
