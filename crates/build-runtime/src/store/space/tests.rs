mod pressure;

use std::{collections::BTreeMap, io::Cursor};

use super::*;
use crate::store::{ACTIONS, ActionRecord};
use crate::{
    ActionFingerprint, Artifact, BlobRef, ContentId, ResultManifest, TreeEntry, TreeManifest,
    TreeMetadata, TreePath, TreeTimestamp,
};

fn policy() -> SpacePolicy {
    SpacePolicy {
        min_available_bytes: 100,
        target_available_bytes: 200,
        max_resident_bytes: Some(u64::MAX),
        target_resident_bytes: Some(u64::MAX),
        max_evictions_per_pass: 4,
        gc_batch: 16,
    }
}

fn forecast(bytes: u64) -> SpaceCharges {
    SpaceCharges {
        forecast: bytes,
        ..Default::default()
    }
}

fn incoming_forecast(bytes: u64) -> SpaceDemand {
    SpaceDemand {
        forecast: bytes,
        ..Default::default()
    }
}

fn allocation_for(path: &std::path::Path, content: &[u8]) -> Result<u64> {
    let probe = tempfile::tempdir_in(path)?;
    let store = NativeStore::open(probe.path())?;
    let stage = store.stage(content)?;
    super::super::allocation::bytes(&stage.metadata)
}

fn measured(store: &NativeStore, content: &[u8]) -> Result<u64> {
    super::super::allocation::measure(&store.inner.generated_blob_path(ContentId::of(content)))
}

fn publish(store: &NativeStore, name: &str) -> Result<ActionKey> {
    let blob = BlobRef {
        id: ContentId::of(name.as_bytes()),
        size: u64::try_from(name.len())?,
    };
    let stage = store.stage_expected(blob, Cursor::new(name.as_bytes()))?;
    let manifest = ResultManifest {
        exit_code: 0,
        outputs: BTreeMap::from([("obj".into(), Artifact::File { blob, mode: None })]),
        stdout: None,
        stderr: None,
    };
    let fingerprint = ActionFingerprint {
        schema: "test".into(),
        components: BTreeMap::from([("source".into(), ContentId::of(name.as_bytes()))]),
    };
    Ok(store
        .publish(
            &fingerprint,
            &manifest,
            vec![stage],
            crate::ActionMode::Reuse,
        )?
        .action)
}

fn result_usage(store: &NativeStore, action: ActionKey) -> Result<UsageRoot> {
    let read = store.inner.db.begin_read()?;
    let actions = read.open_table(ACTIONS)?;
    let value = actions.get(&action.0)?.context("missing action")?;
    let record: ActionRecord = encoding().decode(value.value())?;
    Ok(UsageRoot::Result(record.result))
}

fn eviction_roots(store: &NativeStore, count: usize) -> Result<Vec<UsageRoot>> {
    Ok(store
        .eviction_candidates(count)?
        .into_iter()
        .map(EvictionTarget::root)
        .collect())
}

#[test]
fn reclamation_keeps_expensive_results_across_restart_and_new_hits() -> Result<()> {
    let dir = crate::store::immediate_allocation_tempdir()?;
    let store = NativeStore::open(dir.path())?;
    let expensive = publish(&store, "expensive result")?;
    let cheap = publish(&store, "cheap result")?;
    let expensive_lease = store
        .lookup(expensive)?
        .context("missing expensive result")?;
    expensive_lease.record_regeneration(Duration::from_secs(30))?;
    drop(expensive_lease);
    let cheap_lease = store.lookup(cheap)?.context("missing cheap result")?;
    cheap_lease.record_regeneration(Duration::from_millis(10))?;
    drop(cheap_lease);
    for _ in 0..8 {
        drop(store.lookup(cheap)?.context("missing cheap result")?);
    }
    assert_eq!(
        eviction_roots(&store, 1)?,
        vec![result_usage(&store, cheap)?]
    );
    store.checkpoint_usage()?;
    drop(store);
    let store = NativeStore::open(dir.path())?;
    assert_eq!(
        eviction_roots(&store, 1)?,
        vec![result_usage(&store, cheap)?]
    );
    let pin = store.lookup(cheap)?.context("missing cheap result")?;
    assert_eq!(
        eviction_roots(&store, 1)?,
        vec![result_usage(&store, expensive)?]
    );
    drop(pin);
    let plan = store.plan_evictions_for(4, 1)?;
    assert_eq!(
        plan.targets
            .iter()
            .map(|target| target.root())
            .collect::<Vec<_>>(),
        vec![result_usage(&store, cheap)?]
    );
    assert!(matches!(store.evict(cheap)?, Eviction::Removed { .. }));
    assert!(store.lookup(expensive)?.is_some());
    Ok(())
}

#[test]
fn reclamation_prefers_recent_demand_to_stale_popularity() -> Result<()> {
    let dir = crate::store::immediate_allocation_tempdir()?;
    let store = NativeStore::open(dir.path())?;
    let old = publish(&store, "old popular result")?;
    let recent = publish(&store, "recent result")?;
    let root = result_usage(&store, old)?;
    let timestamp = now_ms().saturating_sub(7 * 24 * 60 * 60 * 1000);
    {
        let mut pins = store.inner.lock_pins()?;
        pins.forget_usage(root);
        for _ in 0..256 {
            pins.touch_at(root, timestamp);
        }
    }
    assert_eq!(eviction_roots(&store, 1)?, vec![root]);
    // The existing candidate index must notice real hits, not continue
    // ranking the old snapshot.
    for _ in 0..16 {
        drop(store.lookup(old)?.context("missing old result")?);
    }
    assert_eq!(
        eviction_roots(&store, 1)?,
        vec![result_usage(&store, recent)?]
    );
    Ok(())
}

#[test]
fn offline_preview_matches_the_unpinned_production_plan_without_writes() -> Result<()> {
    let directory = crate::store::immediate_allocation_tempdir()?;
    let store = NativeStore::open(directory.path())?;
    let payload = b"shared allocation";
    let staged = store.stage(&payload[..])?;
    let blob = staged.reference();
    let singleton = NativeStore::blob_retention_manifest(blob)?;
    store.publish_tree(&singleton, vec![staged])?;
    let mut other = singleton;
    other.root.mode = 0o700;
    let other_id = store.publish_tree(&other, vec![])?;
    let lease = store
        .lookup_tree(other_id)?
        .context("missing shared tree")?;
    store.record_input_demand([&lease])?;
    drop(lease);
    assert!(store.open_delivery_physical(blob)?.is_some());
    store.checkpoint_usage()?;
    let expected = store.plan_evictions(2)?.report;
    assert_eq!(expected.selected_roots, 2);
    assert_eq!(
        expected.predicted_allocated_bytes,
        measured(&store, payload)?
    );
    assert_eq!(
        expected.predicted_shared_allocated_bytes,
        expected.predicted_allocated_bytes
    );
    let demand = expected.predicted_demand_allocated_bytes;
    assert_eq!(demand.input, expected.predicted_allocated_bytes);
    assert_eq!(demand.delivery, expected.predicted_allocated_bytes);
    assert_eq!(demand.either, expected.predicted_allocated_bytes);
    assert_eq!(
        demand.current_generation,
        expected.predicted_allocated_bytes
    );
    assert_eq!(
        expected.demand_generation,
        Some(store.inner.demand_generation)
    );
    let allocation = store.stats()?.allocated_bytes;
    drop(store);

    let path = directory.path().join("index.redb");
    let before = std::fs::read(&path)?;
    {
        let audit = crate::NativeIndexAudit::open(&path)?;
        let preview = audit.preview_reclamation(2)?;
        assert_eq!(preview.plan_without_live_pins, expected);
        assert_eq!(preview.live_allocated_bytes, allocation);
        assert_eq!(preview.pending_allocated_bytes, 0);
        assert_eq!(preview.persisted_input_observations, Some(1));
        assert_eq!(preview.persisted_delivery_observations, Some(1));
        assert!(audit.preview_reclamation(0).is_err());
    }
    assert_eq!(std::fs::read(&path)?, before);
    Ok(())
}

#[test]
fn offline_preview_distinguishes_unavailable_observations_from_zero_use() -> Result<()> {
    let directory = crate::store::immediate_allocation_tempdir()?;
    let store = NativeStore::open(directory.path())?;
    publish(&store, "retained old bytes")?;
    store.checkpoint_usage()?;
    let expected = store.plan_evictions(1)?.report;
    drop(store);
    let path = directory.path().join("index.redb");
    let audit = crate::NativeIndexAudit::open(&path)?;
    let current = audit.preview_reclamation(1)?;
    assert_eq!(current.persisted_input_observations, Some(0));
    assert_eq!(current.persisted_delivery_observations, Some(0));
    drop(audit);
    // Model an offline index captured before these observations existed.
    // The audit does not initialize tables or interpret absence as no use.
    {
        let db = redb::Database::open(&path)?;
        let write = db.begin_write()?;
        for kind in DemandKind::ALL {
            write.delete_table(kind.table())?;
        }
        write
            .open_table(super::super::STORE_EPOCH)?
            .remove(super::super::DEMAND_GENERATION_KEY)?;
        write.commit()?;
    }
    let before = std::fs::read(&path)?;
    {
        let audit = crate::NativeIndexAudit::open(&path)?;
        let old = audit.preview_reclamation(1)?;
        assert_eq!(old.persisted_input_observations, None);
        assert_eq!(old.persisted_delivery_observations, None);
        assert_eq!(old.plan_without_live_pins.demand_generation, None);
        assert_eq!(
            old.plan_without_live_pins,
            ReclamationPlan {
                demand_generation: None,
                ..expected
            }
        );
    }
    assert_eq!(std::fs::read(&path)?, before);
    Ok(())
}

#[test]
fn reclamation_plan_counts_only_selected_demand_and_skips_pending_allocations() -> Result<()> {
    let dir = crate::store::immediate_allocation_tempdir()?;
    let store = NativeStore::open(dir.path())?;
    // Place pending allocation records before and between live keys, not
    // merely after them. The planner's ordered join must skip these exactly.
    let mut names = [
        "pending or live a",
        "pending or live b",
        "pending or live c",
        "pending or live d",
        "pending or live e",
        "pending or live f",
        "pending or live g",
        "pending or live h",
    ];
    names.sort_by_key(|name| ContentId::of(name.as_bytes()));
    let mut live_bytes = 0;
    let mut pending_bytes = 0;
    let mut demanded = Vec::new();
    for (i, name) in names.into_iter().enumerate() {
        let stage = store.stage(name.as_bytes())?;
        let blob = stage.reference();
        let tree = NativeStore::blob_retention_manifest(blob)?;
        let id = store.publish_tree(&tree, vec![stage])?;
        let bytes = measured(&store, name.as_bytes())?;
        if i % 2 == 0 {
            assert!(matches!(store.evict_tree(id)?, Eviction::Removed { .. }));
            pending_bytes += bytes;
        } else {
            live_bytes += bytes;
            if i == 1 || i == 3 {
                let lease = store.lookup_tree(id)?.context("missing live input")?;
                store.record_input_demand([&lease])?;
            }
            if i == 1 || i == 5 {
                assert!(store.open_delivery_physical(blob)?.is_some());
            }
            if i != 7 {
                demanded.push(id);
            }
        }
    }
    let stats = store.stats()?;
    assert_eq!(stats.pending_gc_allocated_bytes, pending_bytes);
    let plan = store.plan_evictions(4)?.report;
    assert_eq!(plan.selected_roots, 4);
    assert_eq!(plan.predicted_allocated_bytes, live_bytes);
    let both = measured(&store, names[1].as_bytes())?;
    let input = measured(&store, names[3].as_bytes())?;
    let delivery = measured(&store, names[5].as_bytes())?;
    let demand = plan.predicted_demand_allocated_bytes;
    assert_eq!(demand.input, both + input);
    assert_eq!(demand.delivery, both + delivery);
    assert_eq!(demand.either, both + input + delivery);
    assert_eq!(demand.current_generation, demand.either);

    // Reclaimable demand is counted only in selected content, not in the
    // pinned or otherwise retained population.
    let leases = demanded
        .into_iter()
        .map(|id| store.lookup_tree(id)?.context("missing demanded input"))
        .collect::<Result<Vec<_>>>()?;
    let cold = store.plan_evictions(4)?.report;
    assert_eq!(cold.selected_roots, 1);
    assert_eq!(
        cold.predicted_allocated_bytes,
        measured(&store, names[7].as_bytes())?
    );
    assert_eq!(cold.predicted_demand_allocated_bytes.either, 0);
    assert_eq!(cold.pinned_allocated_bytes, demand.either);
    drop(leases);
    Ok(())
}

#[test]
fn reclamation_demand_distinguishes_historical_and_current_generations() -> Result<()> {
    let dir = crate::store::immediate_allocation_tempdir()?;
    let root = dir.path();
    let open = |epoch| NativeStore::open_inner(root, root, Some((policy(), 18)), epoch);
    let store = open(1)?;
    let stage = store.stage(b"retained generation witness".as_slice())?;
    let blob = stage.reference();
    let tree = NativeStore::blob_retention_manifest(blob)?;
    let id = store.publish_tree(&tree, vec![stage])?;
    let lease = store.lookup_tree(id)?.context("missing old input")?;
    store.record_input_demand([&lease])?;
    drop(lease);
    store.checkpoint_usage()?;
    let bytes = measured(&store, b"retained generation witness")?;
    let initial = store.plan_evictions(1)?.report;
    assert_eq!(
        initial.predicted_demand_allocated_bytes.current_generation,
        bytes
    );
    drop(store);
    let store = open(2)?;
    let historical = store.plan_evictions(1)?.report;
    assert_eq!(historical.predicted_allocated_bytes, bytes);
    assert_eq!(historical.predicted_demand_allocated_bytes.either, bytes);
    assert_eq!(
        historical
            .predicted_demand_allocated_bytes
            .current_generation,
        0
    );
    assert!(historical.demand_generation > initial.demand_generation);
    assert!(store.open_delivery_physical(blob)?.is_some());
    let current = store.plan_evictions(1)?.report;
    assert_eq!(current.predicted_demand_allocated_bytes.input, bytes);
    assert_eq!(current.predicted_demand_allocated_bytes.delivery, bytes);
    assert_eq!(current.predicted_demand_allocated_bytes.either, bytes);
    assert_eq!(
        current.predicted_demand_allocated_bytes.current_generation,
        bytes
    );
    Ok(())
}

#[test]
fn physical_pressure_evicts_oldest_root_but_never_active_leases() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let store = NativeStore::open(temp.path())?;
    let old = publish(&store, "old")?;
    let newer = publish(&store, "newer")?;
    let pin = store.lookup(old)?.context("missing old result")?;
    let root = store.publish_tree(
        &TreeManifest {
            root: TreeMetadata {
                mode: 0o755,
                modified: TreeTimestamp {
                    seconds: 0,
                    nanoseconds: 0,
                },
            },
            entries: BTreeMap::new(),
        },
        vec![],
    )?;
    let result = store
        .lookup(newer)?
        .context("missing newer result")?
        .manifest()
        .id()?;
    let mut evictions = Vec::new();
    // Simulate physical pressure which is relieved by reclaiming the newer
    // action, not by assuming its logical length equals reclaimed disk space.
    let report = store.reclaim(
        policy(),
        || Ok(forecast(10)),
        incoming_forecast(20),
        || {
            Ok(if store.stats()?.actions == 2 {
                100
            } else {
                250
            })
        },
        |event| evictions.push(event),
    )?;
    assert_eq!(report.evicted_roots, 1);
    assert!(report.minimum_satisfied);
    assert_eq!(
        evictions,
        vec![EvictionObservation {
            target: EvictionTarget::Result(result),
            action_aliases: 1,
            unreferenced_logical_bytes: 5,
        }]
    );
    assert!(store.lookup(newer)?.is_none());
    assert!(store.lookup(old)?.is_some());
    assert!(store.lookup_tree(root)?.is_some());
    drop(pin);
    Ok(())
}

#[test]
fn unreclaimable_space_rejects_admission_and_work_is_bounded() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let store = NativeStore::open(temp.path())?;
    let old = publish(&store, "old")?;
    let new = publish(&store, "new")?;
    let mut p = policy();
    p.max_evictions_per_pass = 1;
    let report = store.reclaim(
        p,
        || Ok(forecast(50)),
        incoming_forecast(50),
        || Ok(10),
        |_| {},
    )?;
    assert_eq!(report.evicted_roots, 1);
    assert!(!report.minimum_satisfied);
    assert!(store.lookup(old)?.is_none());
    assert!(store.lookup(new)?.is_some());
    Ok(())
}

#[test]
fn managed_staging_reservations_are_released_and_oversize_rejected() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let store = NativeStore::open_managed(1, temp.path(), temp.path(), policy())?;
    let mut budget = super::StageBudget::new(&store);
    budget.grow_to(4096)?;
    assert_eq!(
        store
            .maintain_space()?
            .context("missing policy")?
            .forecast_bytes,
        4096
    );
    assert!(budget.grow_to(u64::MAX).is_err());
    drop(budget);
    assert_eq!(
        store
            .maintain_space()?
            .context("missing policy")?
            .forecast_bytes,
        0
    );
    let blob = store.stage_expected(
        BlobRef {
            id: ContentId::of(b"abc"),
            size: 3,
        },
        &b"abc"[..],
    )?;
    assert_eq!(blob.reference().size, 3);
    Ok(())
}

fn remote_access(
    owners: &crate::OwnerLeases,
    object: &crate::wire::OwnerObject,
    count: usize,
) -> Result<()> {
    use crate::wire::{OwnerLeaseReply, OwnerLeaseRequest, Ticket};
    for _ in 0..count {
        let group = Ticket(rand::random());
        assert!(matches!(
            owners.handle(OwnerLeaseRequest::Acquire {
                group,
                create: true,
                object: object.clone(),
            })?,
            OwnerLeaseReply::Acquired(_)
        ));
        assert_eq!(
            owners.handle(OwnerLeaseRequest::Release { group })?,
            OwnerLeaseReply::Released
        );
    }
    Ok(())
}

#[test]
fn distributed_reuse_survives_alias_eviction_and_restart() -> Result<()> {
    use crate::wire::OwnerObject;
    let temp = tempfile::tempdir()?;
    let (hot, cold, result) = {
        let store = NativeStore::open(temp.path())?;
        let (first, manifest) = crate::owner_test_support::publish(&store, "hot", b"hot")?;
        let alias = ActionFingerprint {
            schema: "test".into(),
            components: BTreeMap::from([("source".into(), ContentId::of(b"alias"))]),
        };
        let hot = store
            .publish(&alias, &manifest, vec![], crate::ActionMode::Reuse)?
            .action;
        let result = manifest.id()?;
        let owners = crate::OwnerLeases::new(store.clone(), Duration::from_secs(60), 4096)?;
        remote_access(
            &owners,
            &OwnerObject::Result {
                id: result,
                manifest: Arc::new(manifest),
            },
            32,
        )?;
        // Both aliases describe the same immutable output, so dropping the
        // original must not lose the reuse evidence.
        assert!(matches!(
            store.evict(first.key()?)?,
            Eviction::Removed {
                unreferenced_logical_bytes: 0
            }
        ));
        let cold = publish(&store, "cold")?;
        // A little local use should not outscore the many genuine remote hits.
        for _ in 0..4 {
            drop(store.lookup(cold)?.context("missing cold action")?);
        }
        store.checkpoint_usage()?;
        (hot, cold, result)
    };
    let store = NativeStore::open(temp.path())?;
    let mut limit = policy();
    limit.max_evictions_per_pass = 1;
    let report = store.reclaim(
        limit,
        || Ok(forecast(0)),
        incoming_forecast(0),
        || Ok(if store.stats()?.actions == 2 { 0 } else { 300 }),
        |_| {},
    )?;
    assert_eq!(report.evicted_roots, 1);
    assert!(store.lookup(hot)?.is_some());
    assert!(store.lookup(cold)?.is_none());
    store.evict(hot)?;
    store.checkpoint_usage()?;
    drop(store);
    let restored = NativeStore::open(temp.path())?;
    assert!(
        !restored
            .inner
            .lock_pins()?
            .usage
            .contains_key(&UsageRoot::Result(result))
    );
    Ok(())
}

#[test]
fn exact_remote_tree_reuse_keeps_hot_tree_under_pressure() -> Result<()> {
    use crate::wire::OwnerObject;
    let temp = tempfile::tempdir()?;
    let store = NativeStore::open(temp.path())?;
    let metadata = TreeMetadata {
        mode: 0o755,
        modified: TreeTimestamp {
            seconds: 0,
            nanoseconds: 0,
        },
    };
    let publish_tree = |data: &[u8]| -> Result<(TreeId, TreeManifest)> {
        let staged = store.stage(data)?;
        let manifest = TreeManifest {
            root: metadata,
            entries: BTreeMap::from([(
                TreePath::new(b"file".to_vec())?,
                TreeEntry::File {
                    blob: staged.reference(),
                    metadata,
                },
            )]),
        };
        let id = store.publish_tree(&manifest, vec![staged])?;
        Ok((id, manifest))
    };
    let (hot, manifest) = publish_tree(b"hot")?;
    let owners = crate::OwnerLeases::new(store.clone(), Duration::from_secs(60), 4096)?;
    remote_access(
        &owners,
        &OwnerObject::Tree {
            id: hot,
            manifest: Arc::new(manifest),
        },
        32,
    )?;
    let (cold, _) = publish_tree(b"cold")?;
    for _ in 0..4 {
        drop(store.lookup_tree(cold)?.context("missing cold tree")?);
    }
    let mut limit = policy();
    limit.max_evictions_per_pass = 1;
    assert_eq!(
        store
            .reclaim(
                limit,
                || Ok(forecast(0)),
                incoming_forecast(0),
                || Ok(if store.stats()?.trees == 2 { 0 } else { 300 }),
                |_| {},
            )?
            .evicted_roots,
        1
    );
    assert!(store.lookup_tree(hot)?.is_some());
    assert!(store.lookup_tree(cold)?.is_none());
    Ok(())
}

#[test]
fn remote_usage_counts_distinct_admissions_without_ghost_roots() -> Result<()> {
    use crate::wire::{OwnerLeaseReply, OwnerLeaseRequest, OwnerObject, Ticket};
    let temp = tempfile::tempdir()?;
    let store = NativeStore::open(temp.path())?;
    let (action, manifest) = crate::owner_test_support::publish(&store, "original", b"old")?;
    let original = manifest.id()?;
    let object = OwnerObject::Result {
        id: original,
        manifest: Arc::new(manifest),
    };
    let owners = crate::OwnerLeases::new(store.clone(), Duration::from_secs(60), 4096)?;
    let group = Ticket(rand::random());
    let request = OwnerLeaseRequest::Acquire {
        group,
        create: true,
        object: object.clone(),
    };
    let before = store.cache_distribution()?.total.touches;
    for _ in 0..4 {
        assert!(matches!(
            owners.handle(request.clone())?,
            OwnerLeaseReply::Acquired(_)
        ));
    }
    assert!(matches!(
        owners.handle(OwnerLeaseRequest::Renew { group })?,
        OwnerLeaseReply::Renewed(_)
    ));
    assert_eq!(store.cache_distribution()?.total.touches, before + 1);
    // Capacity refusal does not establish reuse.
    let limited = crate::OwnerLeases::new(store.clone(), Duration::from_secs(60), 1024)?;
    assert_eq!(
        limited.handle(OwnerLeaseRequest::Acquire {
            group: Ticket(rand::random()),
            create: true,
            object: object.clone(),
        })?,
        OwnerLeaseReply::Capacity
    );
    assert_eq!(store.cache_distribution()?.total.touches, before + 1);

    // Refresh removes the old last indexed result, but the group still
    // pins its bytes. Another authorized group can acquire those bytes
    // without recreating a retired usage root.
    crate::owner_test_support::publish(&store, "original", b"new")?;
    remote_access(&owners, &object, 2)?;
    store.checkpoint_usage()?;
    let current = store
        .lookup(action.key()?)?
        .context("missing refreshed action")?;
    assert_eq!(
        current.manifest().outputs["obj"].test_file_blob().id,
        ContentId::of(b"new")
    );
    assert!(
        !store
            .inner
            .lock_pins()?
            .usage
            .contains_key(&UsageRoot::Result(original))
    );
    assert_eq!(
        owners.handle(OwnerLeaseRequest::Release { group })?,
        OwnerLeaseReply::Released
    );
    store.collect_garbage(32)?;
    assert_eq!(store.stats()?.results, 1);
    Ok(())
}

#[test]
fn reuse_favors_a_hot_root_over_a_newer_cold_root() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let store = NativeStore::open(temp.path())?;
    let hot = publish(&store, "hot")?;
    for _ in 0..32 {
        drop(store.lookup(hot)?.context("missing hot action")?);
    }
    let cold = publish(&store, "cold")?;
    let mut limit = policy();
    limit.max_evictions_per_pass = 1;
    let report = store.reclaim(
        limit,
        || Ok(forecast(0)),
        incoming_forecast(0),
        || Ok(if store.stats()?.actions == 2 { 0 } else { 300 }),
        |_| {},
    )?;
    assert_eq!(report.evicted_roots, 1);
    assert!(store.lookup(hot)?.is_some());
    assert!(store.lookup(cold)?.is_none());
    Ok(())
}

#[test]
fn empty_gc_and_healthy_space_maintenance_do_not_wait_for_publication() -> Result<()> {
    use std::{sync::mpsc, thread};
    let temp = tempfile::tempdir()?;
    let store = NativeStore::open_managed(1, temp.path(), temp.path(), policy())?;
    let key = publish(&store, "data")?;
    let resident = store.stats()?.allocated_bytes;
    let mutation = store.inner.lock_mutations()?;
    let report = thread::scope(|scope| -> Result<_> {
        let (send, receive) = mpsc::channel();
        let store = &store;
        let worker = scope.spawn(move || {
            send.send(store.maintain_space())
                .map_err(|_| anyhow!("maintenance result receiver closed"))
        });
        let observed = receive.recv_timeout(Duration::from_secs(2));
        drop(mutation);
        worker
            .join()
            .map_err(|_| anyhow!("maintenance worker panicked"))??;
        observed?
    })?
    .context("missing space policy")?;
    assert!(report.minimum_satisfied);
    assert_eq!(report.resident_bytes, resident);
    // A due checkpoint was postponed, not dropped, while publication owned
    // the mutation mutex.
    assert!(
        store
            .inner
            .lock_pins()?
            .dirty_usage
            .contains(&result_usage(&store, key)?)
    );
    store.maintain_space()?;
    assert!(store.inner.lock_pins()?.dirty_usage.is_empty());
    assert!(matches!(store.evict(key)?, Eviction::Removed { .. }));
    assert_eq!(
        store
            .maintain_space()?
            .context("missing space policy")?
            .resident_bytes,
        0
    );
    Ok(())
}

#[test]
fn usage_checkpoint_preserves_touches_after_its_snapshot() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let store = NativeStore::open(temp.path())?;
    let key = publish(&store, "data")?;
    let root = result_usage(&store, key)?;
    let unchanged = result_usage(&store, publish(&store, "unchanged")?)?;
    let snapshot = store.inner.lock_pins()?.usage_snapshot();
    let before = store.inner.lock_pins()?.usage[&root];
    drop(store.lookup(key)?.context("missing result")?);
    persist_usage(&store.inner.db, &snapshot)?;
    {
        let mut pins = store.inner.lock_pins()?;
        pins.finish_usage_checkpoint(&snapshot);
        assert!(pins.dirty_usage.contains(&root));
        assert!(!pins.dirty_usage.contains(&unchanged));
        assert_eq!(pins.usage[&root].hits, before.hits + 1);
    }
    store.checkpoint_usage()?;
    assert!(store.inner.lock_pins()?.dirty_usage.is_empty());
    let read = store.inner.db.begin_read()?;
    let usage = read.open_table(super::super::USAGE)?;
    let saved: UsageRecord = encoding().decode(
        usage
            .get(&root.key())?
            .context("missing checkpoint")?
            .value(),
    )?;
    assert_eq!(saved.hits, before.hits + 1);
    Ok(())
}

#[test]
fn usage_survives_restart_and_is_removed_with_evicted_roots() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let (hot, cold) = {
        let store = NativeStore::open(temp.path())?;
        let hot = publish(&store, "hot")?;
        for _ in 0..32 {
            drop(store.lookup(hot)?.context("missing hot action")?);
        }
        let cold = publish(&store, "cold")?;
        store.checkpoint_usage()?;
        (hot, cold)
    };
    let store = NativeStore::open(temp.path())?;
    let hot_usage = result_usage(&store, hot)?;
    let cold_usage = result_usage(&store, cold)?;
    let usage = store.inner.lock_pins()?;
    assert!(usage.usage.get(&hot_usage).context("usage lost")?.hits > 32);
    drop(usage);
    let mut limit = policy();
    limit.max_evictions_per_pass = 1;
    let report = store.reclaim(
        limit,
        || Ok(forecast(0)),
        incoming_forecast(0),
        || Ok(if store.stats()?.actions == 2 { 0 } else { 300 }),
        |_| {},
    )?;
    assert_eq!(report.evicted_roots, 1);
    assert!(store.lookup(hot)?.is_some());
    assert!(store.lookup(cold)?.is_none());
    drop(store);
    let restored = NativeStore::open(temp.path())?;
    assert!(!restored.inner.lock_pins()?.usage.contains_key(&cold_usage));
    Ok(())
}

#[test]
fn resident_limit_evicts_even_when_filesystem_has_plenty_of_space() -> Result<()> {
    let temp = crate::store::immediate_allocation_tempdir()?;
    let store = NativeStore::open(temp.path())?;
    let first = publish(&store, "aaa")?;
    let second = publish(&store, "bbb")?;
    let newest = publish(&store, "ccccc")?;
    for _ in 0..16 {
        drop(store.lookup(newest)?.context("missing hot new root")?);
    }
    let mut limit = policy();
    let keep = measured(&store, b"ccccc")?;
    limit.max_resident_bytes = Some(keep + measured(&store, b"bbb")?);
    limit.target_resident_bytes = Some(keep);
    let report = store.reclaim(
        limit,
        || Ok(forecast(0)),
        incoming_forecast(0),
        || Ok(100_000),
        |_| {},
    )?;
    assert!(report.minimum_satisfied);
    assert_eq!(report.evicted_roots, 2);
    assert!(report.resident_bytes <= keep);
    assert!(store.lookup(first)?.is_none());
    assert!(store.lookup(second)?.is_none());
    assert!(store.lookup(newest)?.is_some());
    Ok(())
}

#[test]
fn active_content_is_never_evicted_to_meet_a_worker_budget() -> Result<()> {
    let temp = crate::store::immediate_allocation_tempdir()?;
    let store = NativeStore::open(temp.path())?;
    let payload = "keep".repeat(4096);
    let keep = publish(&store, &payload)?;
    let pin = store.lookup(keep)?.context("missing pinned action")?;
    let mut limit = policy();
    let allocation = measured(&store, payload.as_bytes())?;
    ensure!(allocation > 1, "test requires allocated content");
    limit.max_resident_bytes = Some(allocation - 1);
    limit.target_resident_bytes = Some(allocation - 1);
    let report = store.reclaim(
        limit,
        || Ok(forecast(0)),
        incoming_forecast(0),
        || Ok(100_000),
        |_| {},
    )?;
    assert_eq!(report.evicted_roots, 0);
    assert!(!report.minimum_satisfied);
    drop(pin);
    let report = store.reclaim(
        limit,
        || Ok(forecast(0)),
        incoming_forecast(0),
        || Ok(100_000),
        |_| {},
    )?;
    assert!(report.minimum_satisfied);
    assert_eq!(report.resident_bytes, 0);
    Ok(())
}

#[test]
fn clean_shutdown_checkpoints_unflushed_accesses() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let hot = {
        let store = NativeStore::open(temp.path())?;
        let key = publish(&store, "restart")?;
        for _ in 0..6 {
            drop(store.lookup(key)?.context("missing action")?);
        }
        // No explicit checkpoint or maintenance call.
        key
    };
    let reopened = NativeStore::open(temp.path())?;
    let root = result_usage(&reopened, hot)?;
    let pins = reopened.inner.lock_pins()?;
    assert!(
        pins.usage
            .get(&root)
            .context("orderly shutdown lost usage")?
            .hits
            >= 7
    );
    drop(pins);
    Ok(())
}

#[test]
fn staged_files_keep_exact_reservations_until_commit_or_drop() -> Result<()> {
    let temp = crate::store::immediate_allocation_tempdir()?;
    let mut limit = policy();
    let first_bytes = allocation_for(temp.path(), b"12345")?;
    let second_bytes = allocation_for(temp.path(), b"abcdef")?;
    let ceiling = first_bytes.max(second_bytes).max(6);
    limit.max_resident_bytes = Some(ceiling);
    limit.target_resident_bytes = Some(ceiling);
    let store = NativeStore::open_managed(1, temp.path(), temp.path(), limit)?;
    let first = store.stage(&b"12345"[..])?;
    assert_eq!(
        store
            .maintain_space()?
            .context("missing policy")?
            .reserved_bytes,
        first_bytes
    );
    // A second concurrent upload cannot overcommit the worker budget.
    assert!(store.stage(&b"abcdef"[..]).is_err());
    assert_eq!(
        store
            .maintain_space()?
            .context("missing policy")?
            .reserved_bytes,
        first_bytes
    );
    drop(first);
    let second = store.stage(&b"abcdef"[..])?;
    assert_eq!(
        store
            .maintain_space()?
            .context("missing policy")?
            .reserved_bytes,
        second_bytes
    );
    drop(second);
    assert_eq!(
        store
            .maintain_space()?
            .context("missing policy")?
            .reserved_bytes,
        0
    );
    Ok(())
}

#[test]
fn exact_budget_allows_exact_verified_blob_but_rejects_oversize() -> Result<()> {
    let temp = crate::store::immediate_allocation_tempdir()?;
    let mut limit = policy();
    let allocated = allocation_for(temp.path(), b"abc")?;
    limit.max_resident_bytes = Some(allocated.max(3));
    limit.target_resident_bytes = limit.max_resident_bytes;
    let store = NativeStore::open_managed(1, temp.path(), temp.path(), limit)?;
    let expected = BlobRef {
        id: ContentId::of(b"abc"),
        size: 3,
    };
    let exact = store.stage_expected(expected, &b"abc"[..])?;
    assert_eq!(
        store
            .maintain_space()?
            .context("missing policy")?
            .reserved_bytes,
        allocated
    );
    drop(exact);
    assert!(store.stage_expected(expected, &b"abcd"[..]).is_err());
    assert_eq!(
        store
            .maintain_space()?
            .context("missing policy")?
            .reserved_bytes,
        0
    );
    Ok(())
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn captured_output_holds_only_forecast_until_durable_sealing() -> Result<()> {
    let dir = crate::store::immediate_allocation_tempdir()?;
    let store = NativeStore::open_managed(1, dir.path(), dir.path(), policy())?;
    let bytes = b"captured output".repeat(10_000);
    let size = u64::try_from(bytes.len())?;
    let forecast = store.staging_forecast(size, store.physical_encoding())?;
    let captured = store
        .reserve_staging(0)?
        .try_stage_capture(size, bytes.as_slice())?
        .context("capture must fit")?;
    let before = store.space_status()?;
    assert_eq!(before.forecast_bytes, Some(forecast));
    assert_eq!(before.staged_bytes, Some(0));
    assert_eq!(before.reserved_bytes, Some(0));

    let staged = captured.seal().await?;
    assert_eq!(
        staged.reference(),
        BlobRef {
            id: ContentId::of(&bytes),
            size
        }
    );
    let after = store.space_status()?;
    assert_eq!(after.forecast_bytes, Some(0));
    assert_eq!(after.staged_bytes, Some(staged.allocated_bytes()));
    assert_eq!(after.reserved_bytes, Some(0));
    drop(staged);
    let released = store.space_status()?;
    assert_eq!(released.forecast_bytes, Some(0));
    assert_eq!(released.staged_bytes, Some(0));
    assert_eq!(released.reserved_bytes, Some(0));
    Ok(())
}

#[test]
fn staged_release_never_waits_for_space_admission_lock() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let store = NativeStore::open_managed(1, temp.path(), temp.path(), policy())?;
    let staged = store.stage(&b"reservation"[..])?;
    let allocated = staged.allocated_bytes();
    let held = store
        .inner
        .space
        .lock()
        .map_err(|_| anyhow!("poisoned admission lock"))?;
    // The verified staging charge releases without a lock. Publication can
    // hold the mutation lock; a staged-file drop must not take the
    // admission lock as that would admit an ABBA deadlock.
    let already_released = store.inner.space_released.admitted.load(Ordering::Acquire);
    drop(staged);
    assert_eq!(
        store.inner.space_released.admitted.load(Ordering::Acquire),
        already_released + allocated
    );
    drop(held);
    assert_eq!(
        store
            .maintain_space()?
            .context("missing policy")?
            .reserved_bytes,
        0
    );
    Ok(())
}

#[test]
fn eviction_ranking_does_not_block_publication_and_revalidates_action_generation() -> Result<()> {
    use std::{sync::mpsc, thread};
    let temp = tempfile::tempdir()?;
    let store = NativeStore::open(temp.path())?;
    let name = "old";
    let key = publish(&store, name)?;
    let mutation = store.inner.lock_mutations()?;
    let candidates = thread::scope(|scope| -> Result<_> {
        let (send, receive) = mpsc::channel();
        let store = &store;
        let worker = scope.spawn(move || send.send(store.eviction_candidates(1)));
        let observed = receive.recv_timeout(Duration::from_secs(2));
        drop(mutation);
        worker
            .join()
            .map_err(|_| anyhow!("ranking worker panicked"))??;
        observed?
    })?;
    assert_eq!(candidates.len(), 1);
    assert_eq!(candidates[0].root(), result_usage(&store, key)?);
    let staged = store.stage(&b"new"[..])?;
    let manifest = ResultManifest {
        exit_code: 0,
        outputs: BTreeMap::from([(
            "obj".into(),
            Artifact::File {
                blob: staged.reference(),
                mode: None,
            },
        )]),
        stdout: None,
        stderr: None,
    };
    let fingerprint = ActionFingerprint {
        schema: "test".into(),
        components: BTreeMap::from([("source".into(), ContentId::of(name.as_bytes()))]),
    };
    store.publish(
        &fingerprint,
        &manifest,
        vec![staged],
        crate::ActionMode::Refresh,
    )?;
    assert_eq!(candidates[0].evict(&store)?, (Eviction::Missing, 0));
    assert_eq!(
        store
            .lookup(key)?
            .context("refreshed action missing")?
            .manifest(),
        &manifest
    );
    assert_eq!(store.collect_garbage(8)?.blobs, 1);
    Ok(())
}

#[test]
fn bounded_eviction_selection_keeps_only_lowest_utility_roots() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let store = NativeStore::open(temp.path())?;
    let hot = publish(&store, "hot")?;
    let cold = publish(&store, "cold")?;
    let warm = publish(&store, "warm")?;
    for _ in 0..32 {
        drop(store.lookup(hot)?.context("missing hot root")?);
    }
    for _ in 0..8 {
        drop(store.lookup(warm)?.context("missing warm root")?);
    }
    assert_eq!(
        eviction_roots(&store, 1)?,
        vec![result_usage(&store, cold)?]
    );
    assert_eq!(
        eviction_roots(&store, 2)?,
        vec![result_usage(&store, cold)?, result_usage(&store, warm)?]
    );
    assert_eq!(
        eviction_roots(&store, 3)?,
        vec![
            result_usage(&store, cold)?,
            result_usage(&store, warm)?,
            result_usage(&store, hot)?
        ]
    );
    Ok(())
}

#[test]
fn committed_action_releases_staging_reservations_into_resident_accounting() -> Result<()> {
    let temp = crate::store::immediate_allocation_tempdir()?;
    let mut limit = policy();
    let allocated = allocation_for(temp.path(), b"12345")?;
    limit.max_resident_bytes = Some(allocated.max(5));
    limit.target_resident_bytes = limit.max_resident_bytes;
    let store = NativeStore::open_managed(1, temp.path(), temp.path(), limit)?;
    let key = publish(&store, "12345")?;
    let report = store.maintain_space()?.context("missing policy")?;
    assert_eq!(report.reserved_bytes, 0);
    assert_eq!(report.resident_bytes, allocated);
    assert!(report.minimum_satisfied);
    assert!(store.lookup(key)?.is_some());
    Ok(())
}

#[test]
fn committed_tree_releases_staging_reservations_into_resident_accounting() -> Result<()> {
    let temp = crate::store::immediate_allocation_tempdir()?;
    let mut limit = policy();
    let allocated = allocation_for(temp.path(), b"12345")?;
    limit.max_resident_bytes = Some(allocated.max(5));
    limit.target_resident_bytes = limit.max_resident_bytes;
    let store = NativeStore::open_managed(1, temp.path(), temp.path(), limit)?;
    let staged = store.stage(&b"12345"[..])?;
    let metadata = TreeMetadata {
        mode: 0o755,
        modified: TreeTimestamp {
            seconds: 0,
            nanoseconds: 0,
        },
    };
    let tree = TreeManifest {
        root: metadata,
        entries: BTreeMap::from([(
            TreePath::new(b"file".to_vec())?,
            TreeEntry::File {
                blob: staged.reference(),
                metadata,
            },
        )]),
    };
    let tree_id = store.publish_tree(&tree, vec![staged])?;
    let report = store.maintain_space()?.context("missing policy")?;
    assert_eq!(report.reserved_bytes, 0);
    assert_eq!(report.resident_bytes, allocated);
    assert!(report.minimum_satisfied);
    assert!(store.lookup_tree(tree_id)?.is_some());
    Ok(())
}

#[test]
fn eviction_reclaims_cold_result_group_before_hot_exclusive_result() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let store = NativeStore::open(temp.path())?;
    let first = publish(&store, "aliased-payload")?;
    let fingerprint = ActionFingerprint {
        schema: "test".into(),
        components: BTreeMap::from([("source".into(), ContentId::of(b"different-input"))]),
    };
    let shared_blob = BlobRef {
        id: ContentId::of(b"aliased-payload"),
        size: u64::try_from(b"aliased-payload".len())?,
    };
    let manifest = ResultManifest {
        exit_code: 0,
        outputs: BTreeMap::from([(
            "obj".into(),
            Artifact::File {
                blob: shared_blob,
                mode: None,
            },
        )]),
        stdout: None,
        stderr: None,
    };
    let alias = store
        .publish(&fingerprint, &manifest, vec![], crate::ActionMode::Reuse)?
        .action;
    let exclusive = publish(&store, "exclusive")?;
    // The result group can free its content in one pass, so a hot unique
    // result must not be sacrificed merely because the cold one has aliases.
    for _ in 0..32 {
        drop(
            store
                .lookup(exclusive)?
                .context("missing exclusive result")?,
        );
    }
    let result = manifest.id()?;
    assert_eq!(eviction_roots(&store, 1)?, vec![UsageRoot::Result(result)]);
    let candidate = EvictionTarget::Result(result);
    let pin = store.lookup(alias)?.context("missing alias")?;
    assert_eq!(candidate.evict(&store)?, (Eviction::Pinned, 0));
    assert_eq!(
        eviction_roots(&store, 1)?,
        vec![result_usage(&store, exclusive)?]
    );
    drop(pin);
    let mut evictions = Vec::new();
    let mut limits = policy();
    limits.max_evictions_per_pass = 1;
    let report = store.reclaim(
        limits,
        || Ok(forecast(0)),
        incoming_forecast(0),
        || Ok(if store.stats()?.actions == 3 { 10 } else { 250 }),
        |event| evictions.push(event),
    )?;
    assert_eq!(report.evicted_roots, 1);
    assert_eq!(
        evictions,
        vec![EvictionObservation {
            target: candidate,
            action_aliases: 2,
            unreferenced_logical_bytes: shared_blob.size,
        }]
    );
    assert!(store.lookup(first)?.is_none());
    assert!(store.lookup(alias)?.is_none());
    assert!(store.lookup(exclusive)?.is_some());
    Ok(())
}

#[test]
fn eviction_prefers_exclusive_tree_content_over_shared_tree_blobs() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let store = NativeStore::open(temp.path())?;
    let metadata = TreeMetadata {
        mode: 0o755,
        modified: TreeTimestamp {
            seconds: 0,
            nanoseconds: 0,
        },
    };
    let staged = store.stage(&b"shared-tree-content"[..])?;
    let shared = staged.reference();
    let mut manifest = TreeManifest {
        root: metadata,
        entries: BTreeMap::from([(
            TreePath::new(b"file".to_vec())?,
            TreeEntry::File {
                blob: shared,
                metadata,
            },
        )]),
    };
    let first = store.publish_tree(&manifest, vec![staged])?;
    manifest.root.mode = 0o700;
    let second = store.publish_tree(&manifest, vec![])?;
    let staged = store.stage(&b"exclusive-content"[..])?;
    let unique = staged.reference();
    manifest.root.mode = 0o750;
    manifest.entries.insert(
        TreePath::new(b"file".to_vec())?,
        TreeEntry::File {
            blob: unique,
            metadata,
        },
    );
    let exclusive = store.publish_tree(&manifest, vec![staged])?;
    for _ in 0..32 {
        drop(
            store
                .lookup_tree(exclusive)?
                .context("missing exclusive tree")?,
        );
    }
    assert_eq!(eviction_roots(&store, 1)?, vec![UsageRoot::Tree(exclusive)]);
    assert!(matches!(
        store.evict_tree(first)?,
        Eviction::Removed {
            unreferenced_logical_bytes: 0
        }
    ));
    assert_eq!(eviction_roots(&store, 1)?, vec![UsageRoot::Tree(second)]);
    Ok(())
}

#[test]
fn reclamation_plan_counts_physical_allocation_and_excludes_pinned_content() -> Result<()> {
    let temp = crate::store::immediate_allocation_tempdir()?;
    let store = NativeStore::open(temp.path())?;
    let name = "compressible-allocation-".repeat(4096);
    let action = publish(&store, &name)?;
    let lease = store.lookup(action)?.context("missing action")?;
    let actual_blocks = measured(&store, name.as_bytes())?;
    let plan = store.plan_evictions(1)?;
    assert_eq!(plan.targets, []);
    assert_eq!(plan.report.predicted_allocated_bytes, 0);
    assert_eq!(plan.report.pinned_allocated_bytes, actual_blocks);
    drop(lease);
    let plan = store.plan_evictions(1)?;
    assert_eq!(
        plan.targets,
        vec![EvictionTarget::Result(
            store
                .lookup(action)?
                .context("missing action")?
                .manifest()
                .id()?
        )]
    );
    assert_eq!(plan.report.predicted_allocated_bytes, actual_blocks);
    Ok(())
}

#[test]
fn pressure_reclaims_cold_overlapping_roots_before_hot_exclusive_content() -> Result<()> {
    let temp = crate::store::immediate_allocation_tempdir()?;
    let store = NativeStore::open(temp.path())?;
    let cold = store.stage(&b"cold shared payload"[..])?;
    let shared = cold.reference();
    let mut manifest = NativeStore::blob_retention_manifest(shared)?;
    let singleton = store.publish_tree(&manifest, vec![cold])?;
    manifest.root.mode = 0o700;
    let ordinary = store.publish_tree(&manifest, vec![])?;
    let hot = publish(&store, "hot independent payload")?;
    for _ in 0..64 {
        drop(store.lookup(hot)?.context("missing hot result")?);
    }
    let bytes = measured(&store, b"cold shared payload")?;
    let plan = store.plan_evictions(2)?;
    assert_eq!(
        plan.targets.iter().copied().collect::<BTreeSet<_>>(),
        BTreeSet::from([
            EvictionTarget::Tree(singleton),
            EvictionTarget::Tree(ordinary)
        ])
    );
    assert_eq!(plan.report.predicted_allocated_bytes, bytes);
    assert_eq!(plan.report.predicted_shared_allocated_bytes, bytes);
    let mut limits = policy();
    limits.max_evictions_per_pass = 2;
    limits.max_resident_bytes = Some(measured(&store, b"hot independent payload")?);
    limits.target_resident_bytes = limits.max_resident_bytes;
    let report = store.reclaim(
        limits,
        || Ok(forecast(0)),
        incoming_forecast(0),
        || Ok(100_000),
        |_| {},
    )?;
    assert_eq!(report.evicted_roots, 2);
    assert_eq!(report.evicted_groups, 1);
    assert!(!report.plan_invalidated);
    assert!(report.target_satisfied);
    assert!(store.lookup_tree(singleton)?.is_none());
    assert!(store.lookup_tree(ordinary)?.is_none());
    assert!(store.lookup(hot)?.is_some());
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn scratch_reclamation_avoids_unnecessary_durable_eviction_planning() -> Result<()> {
    let directory = crate::store::immediate_allocation_tempdir()?;
    let store = NativeStore::open(directory.path())?;
    let action = publish(&store, "resident content")?;
    let mut observations = 0;
    let report = store.reclaim(
        policy(),
        || Ok(forecast(0)),
        incoming_forecast(0),
        || {
            observations += 1;
            Ok(if observations == 1 { 100 } else { 250 })
        },
        |_| {},
    )?;
    assert!(report.target_satisfied);
    assert!(report.reclamation.is_none());
    assert_eq!(report.evicted_roots, 0);
    assert!(store.lookup(action)?.is_some());
    Ok(())
}

#[test]
fn pressure_report_distinguishes_committed_groups_from_interrupted_plan() -> Result<()> {
    let directory = crate::store::immediate_allocation_tempdir()?;
    let store = NativeStore::open(directory.path())?;
    let a = publish(&store, "independent content A")?;
    let b = publish(&store, "independent content B")?;
    let plan = store.plan_evictions(2)?;
    assert_eq!(plan.report.selected_groups, 2);
    let a_root = result_usage(&store, a)?;
    let mut limits = policy();
    limits.max_evictions_per_pass = 2;
    limits.max_resident_bytes = Some(store.stats()?.allocated_bytes);
    limits.target_resident_bytes = Some(1);
    limits.validate()?;
    let mut pin = None;
    let report = store.reclaim(
        limits,
        || Ok(forecast(0)),
        incoming_forecast(0),
        || Ok(100_000),
        |event| {
            let remaining = if event.target.root() == a_root { b } else { a };
            pin = Some(store.lookup(remaining));
        },
    )?;
    let _lease = pin
        .context("expected one committed group")??
        .context("remaining result missing")?;
    assert_eq!(report.evicted_roots, 1);
    assert_eq!(report.evicted_groups, 1);
    assert!(report.plan_invalidated);
    assert!(!report.target_satisfied);
    assert_eq!(report.collected_blobs, 1);
    assert_eq!(store.stats()?.actions, 1);
    Ok(())
}

#[test]
fn oversized_owner_group_makes_bounded_progress_and_preserves_a_pinned_owner() -> Result<()> {
    let temp = crate::store::immediate_allocation_tempdir()?;
    let store = NativeStore::open(temp.path())?;
    let staged = store.stage(&b"many owners"[..])?;
    let blob = staged.reference();
    let mut manifest = NativeStore::blob_retention_manifest(blob)?;
    let first = store.publish_tree(&manifest, vec![staged])?;
    manifest.root.mode = 0o700;
    let second = store.publish_tree(&manifest, vec![])?;
    manifest.root.mode = 0o750;
    let third = store.publish_tree(&manifest, vec![])?;
    let pin = store.lookup_tree(second)?.context("missing pinned tree")?;
    let bytes = measured(&store, b"many owners")?;
    assert_eq!(
        store.plan_evictions(2)?.report.pinned_allocated_bytes,
        bytes
    );
    assert_eq!(store.plan_evictions(2)?.targets, []);
    drop(pin);
    let plan = store.plan_evictions(2)?;
    assert_eq!(plan.targets.len(), 2);
    assert_eq!(plan.report.selected_groups, 2);
    assert_eq!(plan.report.oversized_group_allocated_bytes, bytes);
    assert_eq!(plan.report.predicted_allocated_bytes, 0);
    for target in plan.targets {
        assert!(matches!(target.evict(&store)?.0, Eviction::Removed { .. }));
    }
    let plan = store.plan_evictions(2)?;
    assert_eq!(plan.targets.len(), 1);
    assert_eq!(plan.report.predicted_allocated_bytes, bytes);
    assert!(
        matches!(plan.targets[0], EvictionTarget::Tree(id) if [first, second, third].contains(&id))
    );
    assert!(matches!(
        plan.targets[0].evict(&store)?.0,
        Eviction::Removed { .. }
    ));
    assert_eq!(store.collect_garbage(16)?.blobs, 1);
    Ok(())
}

#[test]
fn eviction_counts_retained_package_archive_even_when_tree_files_are_shared() -> Result<()> {
    use crate::{
        ArchiveLength, PackageCompression, PackageDecoder, PackageIdentity, PackagePolicy,
    };
    use sha2::{Digest as _, Sha256};

    let mut tar = tar::Builder::new(Vec::new());
    let mut header = tar::Header::new_gnu();
    header.set_size(4);
    header.set_mode(0o644);
    header.set_cksum();
    tar.append_data(&mut header, "pkg/file", &b"DATA"[..])?;
    let compressed = zstd::stream::encode_all(&tar.into_inner()?[..], 1)?;

    let mut limits = PackagePolicy::normalized_archive(20, 16_384, 65_536, 16_384)?;
    limits.retain_original = true;
    let temp = tempfile::tempdir()?;
    let store = NativeStore::open(temp.path())?;
    let original = store.import_package(
        PackageIdentity {
            sha256: Sha256::digest(&compressed).into(),
            compression: PackageCompression::Zstd,
        },
        ArchiveLength::Exact(u64::try_from(compressed.len())?),
        limits,
        &compressed[..],
        PackageDecoder::InProcess,
    )?;
    let original_id = original.tree().id();
    let mut sibling_manifest = original.tree().manifest().clone();
    sibling_manifest.root.mode = 0o700;
    let sibling = store.publish_tree(&sibling_manifest, vec![])?;
    drop(original);

    // The expanded file remains shared with sibling, but the original
    // compressed archive belongs exclusively to the package tree.
    assert_eq!(
        eviction_roots(&store, 1)?,
        vec![UsageRoot::Tree(original_id)]
    );
    assert!(matches!(
        store.evict_tree(original_id)?,
        Eviction::Removed {
            unreferenced_logical_bytes
        } if unreferenced_logical_bytes == u64::try_from(compressed.len())?
    ));
    assert_eq!(store.stats()?.blobs, 1);
    assert!(store.lookup_tree(sibling)?.is_some());
    Ok(())
}

#[tokio::test]
async fn late_duplicate_upload_only_admits_new_physical_content() -> Result<()> {
    use crate::{BlobEncoding, transfer::Transfer};
    let temp = crate::store::immediate_allocation_tempdir()?;
    let payloads = [
        "already resident",
        "independently published",
        "new transfer",
    ];
    let closure = payloads
        .iter()
        .map(|text| (ContentId::of(text.as_bytes()), text.len() as u64))
        .collect();
    let footprint = payloads.iter().try_fold(0_u64, |sum, text| {
        Ok::<_, anyhow::Error>(sum + allocation_for(temp.path(), text.as_bytes())?)
    })?;
    let additional = allocation_for(temp.path(), payloads[2].as_bytes())?;
    let mut limit = policy();
    limit.max_resident_bytes = Some(footprint);
    limit.target_resident_bytes = Some(footprint);
    let store = NativeStore::open_managed(1, temp.path(), temp.path(), limit)?;
    let old = publish(&store, payloads[0])?;
    let manifest = NativeStore::replica_retention_manifest(&closure)?;
    let mut transfer = Transfer::new(&store, store.reserve_blobs(&closure)?)?;
    assert_eq!(transfer.missing().len(), 2);
    for text in &payloads[1..] {
        let bytes = text.as_bytes();
        let blob = BlobRef {
            id: ContentId::of(bytes),
            size: bytes.len() as u64,
        };
        transfer.start(blob, 2)?;
        let mut stage =
            store.prepare_physical_reserved(blob, BlobEncoding::Raw, transfer.budget())?;
        stage.read_from(bytes)?;
        transfer.attach(&store, stage.finish()?)?;
    }
    let late = publish(&store, payloads[1])?;
    transfer.admit(&store)?;
    assert_eq!(store.space_status()?.reserved_bytes, Some(additional));
    store.evict(old)?;
    store.evict(late)?;
    assert_eq!(store.collect_garbage(8)?.blobs, 0);
    let lease = transfer
        .publish_async(&store, crate::VerifiedOwnerManifest::new(manifest)?)
        .await?;
    assert_eq!(store.space_status()?.reserved_bytes, Some(0));
    assert_eq!(store.stats()?.blobs, 3);
    for text in payloads {
        let mut actual = Vec::new();
        std::io::Read::read_to_end(
            &mut lease.open_blob(ContentId::of(text.as_bytes()))?,
            &mut actual,
        )?;
        assert_eq!(actual, text.as_bytes());
    }
    Ok(())
}

#[test]
fn output_headroom_survives_other_staging_and_converts_without_double_charge() -> Result<()> {
    let temp = crate::store::immediate_allocation_tempdir()?;
    let mut limit = policy();
    let input_bytes = allocation_for(temp.path(), b"abc")?;
    let result_bytes = allocation_for(temp.path(), b"result!")?;
    let output_forecast = super::super::allocation::Forecast::new(temp.path())?
        .file(7, crate::BlobEncoding::ZstdChunks)?;
    let ceiling = input_bytes.max(3) + result_bytes.max(output_forecast);
    limit.max_resident_bytes = Some(ceiling);
    limit.target_resident_bytes = Some(ceiling);
    let store = NativeStore::open_managed(1, temp.path(), temp.path(), limit)?;
    let mut output = store.reserve_staging(output_forecast)?;
    let input = store.stage_expected(
        BlobRef {
            id: ContentId::of(b"abc"),
            size: 3,
        },
        &b"abc"[..],
    )?;
    let forecast = store.reserve_staging(ceiling)?;
    assert_eq!(
        store.space_status()?.forecast_bytes,
        Some(ceiling + output.reserved)
    );
    drop(forecast);
    let blob = BlobRef {
        id: ContentId::of(b"result!"),
        size: 7,
    };
    let staged = output.stage_expected(blob, &b"result!"[..])?;
    assert_eq!(
        store
            .maintain_space()?
            .context("missing policy")?
            .reserved_bytes,
        input_bytes + result_bytes
    );
    assert!(
        output
            .stage_expected(
                BlobRef {
                    id: ContentId::of(b"x"),
                    size: output_forecast
                },
                &b"x"[..]
            )
            .is_err()
    );
    let manifest = ResultManifest {
        exit_code: 0,
        outputs: BTreeMap::from([("obj".into(), Artifact::File { blob, mode: None })]),
        stdout: None,
        stderr: None,
    };
    let fingerprint = ActionFingerprint {
        schema: "reserved-output".into(),
        components: BTreeMap::new(),
    };
    let lease = store.publish_pinned(
        &fingerprint,
        &manifest,
        vec![staged],
        crate::ActionMode::Reuse,
    )?;
    drop(output);
    let report = store.maintain_space()?.context("missing policy")?;
    assert_eq!(report.reserved_bytes, input_bytes);
    assert_eq!(report.resident_bytes, result_bytes);
    assert!(matches!(store.stage(&b"new"[..]), Err(error) if error.is::<StageSpaceExhausted>()));
    drop(input);
    assert_eq!(
        store
            .maintain_space()?
            .context("missing policy")?
            .reserved_bytes,
        0
    );
    assert_eq!(store.stats()?.logical_bytes, 7);
    drop(lease);
    Ok(())
}

#[test]
fn rejected_reserved_upload_releases_its_charge() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let mut limit = policy();
    limit.max_resident_bytes = Some(10);
    limit.target_resident_bytes = Some(10);
    let store = NativeStore::open_managed(1, temp.path(), temp.path(), limit)?;
    let blob_forecast = store.staging_forecast(3, store.physical_encoding())?;
    let mut budget = store.reserve_staging(blob_forecast + 7)?;
    assert!(
        budget
            .stage_expected(
                BlobRef {
                    id: ContentId::of(b"abc"),
                    size: 3
                },
                &b"bad"[..]
            )
            .is_err()
    );
    assert_eq!(
        store
            .maintain_space()?
            .context("missing policy")?
            .forecast_bytes,
        7
    );
    drop(budget);
    assert_eq!(
        store
            .maintain_space()?
            .context("missing policy")?
            .forecast_bytes,
        0
    );
    Ok(())
}

#[test]
fn residency_snapshot_tracks_live_outputs_across_eviction_and_restart() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let retained = ContentId::of(b"retained");
    let removed = ContentId::of(b"removed");
    {
        let store = NativeStore::open(dir.path())?;
        let keep = publish(&store, "retained")?;
        let drop_key = publish(&store, "removed")?;
        let before = store.blob_residency()?.context("missing inventory")?;
        assert!(before.may_contain(retained));
        assert!(before.may_contain(removed));
        assert!(matches!(store.evict(drop_key)?, Eviction::Removed { .. }));
        let after = store.blob_residency()?.context("missing inventory")?;
        assert!(after.may_contain(retained));
        assert!(!after.may_contain(removed));
        assert!(store.lookup(keep)?.is_some());
    }
    let store = NativeStore::open(dir.path())?;
    let restored = store.blob_residency()?.context("missing inventory")?;
    assert!(restored.may_contain(retained));
    assert!(!restored.may_contain(removed));
    Ok(())
}

#[test]
fn residency_tracks_owner_changes_and_pending_resurrection() -> Result<()> {
    let dir = crate::store::immediate_allocation_tempdir()?;
    let store = NativeStore::open(dir.path())?;
    let data = b"shared inventory member";
    let stage = store.stage(&data[..])?;
    let blob = stage.reference();
    let singleton = NativeStore::blob_retention_manifest(blob)?;
    let first = store.publish_tree(&singleton, vec![stage])?;
    let before = store.blob_residency()?.context("inventory missing")?;
    let mut second_tree = singleton.clone();
    second_tree.root.mode = 0o700;
    let second = store.publish_tree(&second_tree, vec![])?;
    assert_eq!(
        store.blob_residency()?.context("inventory missing")?,
        before
    );
    assert!(matches!(store.evict_tree(first)?, Eviction::Removed { .. }));
    assert_eq!(
        store.blob_residency()?.context("inventory missing")?,
        before
    );
    // Retire the last owner and resurrect pending content before refreshing.
    assert!(matches!(
        store.evict_tree(second)?,
        Eviction::Removed { .. }
    ));
    let restored = store.publish_tree(&singleton, vec![])?;
    assert_eq!(
        store.blob_residency()?.context("inventory missing")?,
        before
    );
    assert!(matches!(
        store.evict_tree(restored)?,
        Eviction::Removed { .. }
    ));
    let empty = store.blob_residency()?.context("inventory missing")?;
    assert!(!empty.may_contain(blob.id));
    assert!(before.may_contain(blob.id));
    // Resurrection after a refresh is an insertion, not a second owner.
    store.publish_tree(&singleton, vec![])?;
    assert!(
        store
            .blob_residency()?
            .context("inventory missing")?
            .may_contain(blob.id)
    );
    Ok(())
}

#[test]
fn residency_remains_complete_through_capacity_changes() -> Result<()> {
    let dir = crate::store::immediate_allocation_tempdir()?;
    let store = NativeStore::open(dir.path())?;
    let mut actions = Vec::new();
    let mut ids = Vec::new();
    for index in 0..96 {
        let name = format!("residency member {index}");
        actions.push(publish(&store, &name)?);
        ids.push(ContentId::of(name.as_bytes()));
        // Refresh on both sides of the initial capacity limit, with
        // subsequent insertions applied to the new filter.
        if [31, 63, 95].contains(&index) {
            let snapshot = store.blob_residency()?.context("inventory missing")?;
            assert!(ids.iter().all(|&id| snapshot.may_contain(id)));
        }
    }
    for action in actions.drain(..80) {
        assert!(matches!(store.evict(action)?, Eviction::Removed { .. }));
    }
    let snapshot = store.blob_residency()?.context("inventory missing")?;
    assert!(ids[80..].iter().all(|&id| snapshot.may_contain(id)));
    assert!(
        ids[..80]
            .iter()
            .filter(|&&id| snapshot.may_contain(id))
            .count()
            < 5
    );
    Ok(())
}

#[test]
fn observation_does_not_reclaim_or_wait_for_admission() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let store = NativeStore::open_managed(1, temp.path(), temp.path(), policy())?;
    let mut budget = StageBudget::new(&store);
    budget.grow_to(4096)?;
    let before = store.stats()?;
    let observation = store.space_status()?;
    assert_eq!(observation.forecast_bytes, Some(4096));
    assert_eq!(observation.policy, Some(policy()));
    {
        let _admission = store
            .inner
            .space
            .lock()
            .map_err(|_| anyhow!("space poisoned"))?;
        assert_eq!(store.space_status()?.forecast_bytes, None);
    }
    drop(budget);
    assert_eq!(store.space_status()?.forecast_bytes, Some(0));
    assert_eq!(store.stats()?, before);
    Ok(())
}

#[test]
fn maintenance_replenishes_headroom_before_admission_pressure() -> Result<()> {
    let dir = crate::store::immediate_allocation_tempdir()?;
    let store = NativeStore::open(dir.path())?;
    for name in ["aaa", "bbb", "ccc"] {
        publish(&store, name)?;
    }
    let mut limit = policy();
    let unit = measured(&store, b"aaa")?;
    limit.max_resident_bytes = Some(unit * 3);
    limit.target_resident_bytes = Some(unit);
    let report = store.reclaim(
        limit,
        || Ok(forecast(0)),
        incoming_forecast(1),
        || Ok(100_000),
        |_| {},
    )?;
    assert!(report.minimum_satisfied);
    assert_eq!(report.evicted_roots, 2);
    assert_eq!(store.stats()?.actions, 1);
    Ok(())
}

#[test]
fn productive_reclamation_accelerates_as_the_buffer_fills_and_stalls_back_off() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let store = NativeStore::open(dir.path())?;
    let pinned = publish(&store, "pinned")?;
    let _pin = store.lookup(pinned)?.context("missing pinned result")?;
    for name in ["aaa", "bbb"] {
        publish(&store, name)?;
    }
    let mut limit = policy();
    limit.max_evictions_per_pass = 1;

    let moderate = store.reclaim(
        limit,
        || Ok(forecast(10)),
        incoming_forecast(0),
        || Ok(160),
        |_| {},
    )?;
    assert_eq!(moderate.evicted_roots, 1);
    assert!(moderate.minimum_satisfied);
    assert!(!moderate.target_satisfied);
    assert_eq!(moderate.next_pass_after, Duration::from_millis(525));

    let urgent = store.reclaim(
        limit,
        || Ok(forecast(10)),
        incoming_forecast(0),
        || Ok(110),
        |_| {},
    )?;
    assert_eq!(urgent.evicted_roots, 1);
    assert!(urgent.minimum_satisfied);
    assert!(!urgent.target_satisfied);
    assert_eq!(urgent.next_pass_after, URGENT_MAINTENANCE);

    let stalled = store.reclaim(
        limit,
        || Ok(forecast(10)),
        incoming_forecast(0),
        || Ok(90),
        |_| {},
    )?;
    assert_eq!(stalled.evicted_roots, 0);
    assert!(!stalled.minimum_satisfied);
    assert_eq!(stalled.next_pass_after, IDLE_MAINTENANCE);
    assert!(store.lookup(pinned)?.is_some());

    let healthy = store.reclaim(
        limit,
        || Ok(forecast(0)),
        incoming_forecast(0),
        || Ok(200),
        |_| {},
    )?;
    assert!(healthy.target_satisfied);
    assert_eq!(healthy.next_pass_after, IDLE_MAINTENANCE);
    Ok(())
}

#[tokio::test]
async fn admission_consuming_the_ready_buffer_wakes_idle_maintenance() -> Result<()> {
    let dir = crate::store::immediate_allocation_tempdir()?;
    let mut limit = policy();
    let allocation = allocation_for(dir.path(), b"target")?;
    limit.max_resident_bytes = Some(allocation);
    limit.target_resident_bytes = Some(allocation / 2);
    let store = NativeStore::open_managed(1, dir.path(), dir.path(), limit)?;
    let previous = store.maintain_space()?.context("missing policy")?;
    assert!(previous.target_satisfied);
    let _reservation = store.stage(&b"target"[..])?;
    tokio::time::timeout(
        Duration::from_millis(500),
        store.wait_for_space_maintenance(Some(&previous)),
    )
    .await
    .context("reservation did not wake maintenance")?;
    Ok(())
}

#[test]
fn prospective_writes_do_not_consume_resident_capacity() -> Result<()> {
    let dir = crate::store::immediate_allocation_tempdir()?;
    let mut limit = policy();
    let allocated = allocation_for(dir.path(), b"hot")?;
    limit.max_resident_bytes = Some(allocated);
    limit.target_resident_bytes = Some(allocated);
    let store = NativeStore::open_managed(1, dir.path(), dir.path(), limit)?;
    let hot = publish(&store, "hot")?;
    let forecast = allocated.saturating_mul(2);
    let _reservation = store.reserve_staging(forecast)?;
    let report = store.maintain_space()?.context("missing policy")?;
    assert_eq!(report.forecast_bytes, forecast);
    assert_eq!(report.reserved_bytes, 0);
    assert_eq!(report.resident_bytes, allocated);
    assert_eq!(report.evicted_roots, 0);
    assert!(report.target_satisfied);
    assert!(store.lookup(hot)?.is_some());
    Ok(())
}

#[test]
fn full_admission_does_not_evict_until_maintenance_replenishes_headroom() -> Result<()> {
    let dir = crate::store::immediate_allocation_tempdir()?;
    let mut limit = policy();
    let unit = allocation_for(dir.path(), b"aaaa")?;
    limit.max_resident_bytes = Some(unit * 3);
    limit.target_resident_bytes = Some(unit * 2);
    let store = NativeStore::open_managed(1, dir.path(), dir.path(), limit)?;
    for name in ["aaaa", "bbbb", "cccc"] {
        publish(&store, name)?;
    }
    assert!(matches!(store.stage(&b"dddd"[..]), Err(error) if error.is::<StageSpaceExhausted>()));
    assert_eq!(store.stats()?.actions, 3);
    let report = store.maintain_space()?.context("missing policy")?;
    assert_eq!(report.evicted_roots, 1);
    let _admitted = store.stage(&b"dddd"[..])?;
    assert_eq!(store.stats()?.actions, 2);
    Ok(())
}

#[test]
fn maintenance_exclusion_does_not_block_headroom_admission() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let store = NativeStore::open_managed(1, dir.path(), dir.path(), policy())?;
    let _maintenance = store
        .inner
        .space_maintenance
        .lock()
        .map_err(|_| anyhow!("maintenance poisoned"))?;
    let _reservation = store.reserve_staging(4096)?;
    assert!(store.maintain_space()?.is_none());
    Ok(())
}

#[test]
fn quota_only_policy_retains_logical_content_until_physical_pressure() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let store = NativeStore::open(dir.path())?;
    for name in ["aaaa", "bbbb", "cccc"] {
        publish(&store, name)?;
    }
    let mut limit = policy();
    limit.max_resident_bytes = None;
    limit.target_resident_bytes = None;
    limit.min_available_bytes = 1;
    limit.target_available_bytes = 4;
    limit.validate()?;
    let report = store.reclaim(
        limit,
        || Ok(forecast(0)),
        incoming_forecast(0),
        || Ok(100_000),
        |_| {},
    )?;
    assert_eq!(report.evicted_roots, 0);
    assert_eq!(store.stats()?.actions, 3);
    assert!(report.minimum_satisfied);
    Ok(())
}

#[test]
fn quota_only_policy_rejects_impossible_uncompressed_staging() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let mut limit = policy();
    limit.max_resident_bytes = None;
    limit.target_resident_bytes = None;
    let store = NativeStore::open_managed(1, dir.path(), dir.path(), limit)?;
    let capacity = store.staging_limit(limit)?;
    assert!(matches!(
        store.reserve_staging(capacity.saturating_add(1)),
        Err(error) if error.is::<StageSpaceTooLarge>()
    ));
    Ok(())
}

#[test]
#[cfg(target_os = "linux")]
fn execution_respects_physical_watermark_even_without_staging_budget() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let mut limit = policy();
    limit.min_available_bytes = u64::MAX;
    limit.target_available_bytes = u64::MAX;
    let store = NativeStore::open_managed(1, dir.path(), dir.path(), limit)?;
    assert!(store.check_execution_space().is_err());
    drop(store);
    let store = NativeStore::open_managed(1, dir.path(), dir.path(), policy())?;
    store.check_execution_space()?;
    Ok(())
}

#[test]
#[cfg(target_os = "linux")]
fn logical_payload_larger_than_resident_limit_fits_when_allocated_bytes_fit() -> Result<()> {
    let dir = tempfile::tempdir_in("/dev/shm")?;
    let payload = vec![b'x'; 1024 * 1024];
    let actual = allocation_for(dir.path(), &payload)?;
    assert!(actual < u64::try_from(payload.len())?);
    let mut limit = policy();
    limit.max_resident_bytes = Some(actual);
    limit.target_resident_bytes = Some(actual);
    let root = dir.path().join("managed");
    let store = NativeStore::open_managed(1, &root, &root, limit)?;
    let expected = BlobRef {
        id: ContentId::of(&payload),
        size: u64::try_from(payload.len())?,
    };
    let staged = store.stage_expected(expected, payload.as_slice())?;
    assert_eq!(staged.allocated_bytes(), actual);
    let status = store.space_status()?;
    assert_eq!(status.forecast_bytes, Some(0));
    assert_eq!(status.staged_bytes, Some(actual));
    assert_eq!(status.reserved_bytes, Some(actual));
    let manifest = ResultManifest {
        exit_code: 0,
        outputs: BTreeMap::from([(
            "obj".into(),
            Artifact::File {
                blob: expected,
                mode: None,
            },
        )]),
        stdout: None,
        stderr: None,
    };
    let fingerprint = ActionFingerprint {
        schema: "physical-budget".into(),
        components: BTreeMap::new(),
    };
    let lease = store.publish_pinned(
        &fingerprint,
        &manifest,
        vec![staged],
        crate::ActionMode::Reuse,
    )?;
    let report = store.maintain_space()?.context("missing policy")?;
    assert_eq!(report.resident_bytes, actual);
    assert_eq!(report.reserved_bytes, 0);
    assert_eq!(report.staged_bytes, 0);
    assert_eq!(report.forecast_bytes, 0);
    assert!(report.minimum_satisfied);
    assert_eq!(lease.manifest(), &manifest);
    Ok(())
}

#[test]
#[cfg(target_os = "linux")]
fn physical_forecast_precedes_empty_and_incompressible_writes() -> Result<()> {
    use crate::BlobEncoding;
    let dir = tempfile::tempdir_in("/dev/shm")?;
    let store = NativeStore::open_managed(1, dir.path(), dir.path(), policy())?;
    for size in [0, 1, 4056, 4057, 262_144, 262_145] {
        let mut input = vec![0; size];
        blake3::Hasher::new().finalize_xof().fill(&mut input);
        let expected = BlobRef {
            id: ContentId::of(&input),
            size: size as u64,
        };
        let forecast = store.staging_forecast(expected.size, store.physical_encoding())?;
        let mut stage = store.prepare_physical(expected, BlobEncoding::Raw)?;
        assert_eq!(store.space_status()?.forecast_bytes, Some(forecast));
        stage.read_from(input.as_slice())?;
        assert_eq!(store.space_status()?.forecast_bytes, Some(forecast));
        let staged = stage.finish()?;
        assert!(staged.allocated_bytes() <= forecast);
        assert_eq!(store.space_status()?.forecast_bytes, Some(0));
        drop(staged);
        assert_eq!(store.space_status()?.staged_bytes, Some(0));
        assert_eq!(store.space_status()?.reserved_bytes, Some(0));
    }
    Ok(())
}

#[test]
fn unknown_stream_amortizes_reservation_growth_and_releases_headroom() -> Result<()> {
    struct SmallReads<'a> {
        store: &'a NativeStore,
        remaining: &'a [u8],
        observed: &'a mut Vec<u64>,
    }

    impl std::io::Read for SmallReads<'_> {
        fn read(&mut self, out: &mut [u8]) -> std::io::Result<usize> {
            let forecast = self
                .store
                .space_status()
                .map_err(std::io::Error::other)?
                .forecast_bytes
                .ok_or_else(|| std::io::Error::other("missing managed forecast"))?;
            if self.observed.last() != Some(&forecast) {
                self.observed.push(forecast);
            }
            let count = out.len().min(self.remaining.len()).min(4096);
            out[..count].copy_from_slice(&self.remaining[..count]);
            self.remaining = &self.remaining[count..];
            Ok(count)
        }
    }

    let dir = crate::store::immediate_allocation_tempdir()?;
    let store = NativeStore::open_managed(1, dir.path(), dir.path(), policy())?;
    let mut bytes = vec![0_u8; 1 << 20];
    blake3::Hasher::new().finalize_xof().fill(&mut bytes);
    let mut observed = Vec::new();
    let stage = store.stage(SmallReads {
        store: &store,
        remaining: &bytes,
        observed: &mut observed,
    })?;
    assert_eq!(
        stage.reference(),
        BlobRef {
            id: ContentId::of(&bytes),
            size: bytes.len() as u64
        }
    );
    // 256 source reads do not trigger 256 reservations on an idle store.
    assert!(observed.len() < 32, "reservation growth: {observed:?}");
    assert_eq!(store.space_status()?.forecast_bytes, Some(0));
    drop(stage);
    let status = store.space_status()?;
    assert_eq!(status.forecast_bytes, Some(0));
    assert_eq!(status.staged_bytes, Some(0));
    assert_eq!(status.reserved_bytes, Some(0));
    Ok(())
}

#[test]
fn optional_stream_headroom_does_not_cross_the_target_watermark() -> Result<()> {
    let dir = crate::store::immediate_allocation_tempdir()?;
    let store = NativeStore::open_managed(
        1,
        dir.path(),
        dir.path(),
        SpacePolicy {
            target_available_bytes: u64::MAX,
            ..policy()
        },
    )?;
    let mut budget = StageBudget::new(&store);
    budget.grow_with_slack(4096, u64::MAX)?;
    assert_eq!(store.space_status()?.forecast_bytes, Some(4096));
    drop(budget);
    assert_eq!(store.space_status()?.forecast_bytes, Some(0));
    Ok(())
}

#[test]
fn unknown_stream_reserves_header_before_read_and_releases_on_failure() -> Result<()> {
    struct FailingReader<'a>(&'a NativeStore);
    impl std::io::Read for FailingReader<'_> {
        fn read(&mut self, _: &mut [u8]) -> std::io::Result<usize> {
            let forecast = self
                .0
                .staging_forecast(0, self.0.physical_encoding())
                .map_err(std::io::Error::other)?;
            let status = self.0.space_status().map_err(std::io::Error::other)?;
            assert_eq!(status.forecast_bytes, Some(forecast));
            Err(std::io::Error::other("cancelled unknown stream"))
        }
    }
    let dir = tempfile::tempdir()?;
    let store = NativeStore::open_managed(1, dir.path(), dir.path(), policy())?;
    let error = store
        .stage(FailingReader(&store))
        .err()
        .context("unexpected staged result")?;
    assert!(format!("{error:#}").contains("cancelled unknown stream"));
    assert_eq!(store.space_status()?.forecast_bytes, Some(0));
    assert_eq!(std::fs::read_dir(dir.path().join("staging"))?.count(), 0);
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn advisory_incremental_state_is_reclaimed_before_exact_results() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let store = NativeStore::open(&temp.path().join("store"))?;
    let action = publish(&store, "exact object")?;
    let session = temp.path().join("session");
    std::fs::create_dir(&session)?;
    std::fs::write(session.join("query-cache"), b"incremental state")?;
    let tree = store.capture_tree(&session)?;
    let id = tree.id();
    let family = crate::incremental::IncrementalIdentity {
        family: ContentId::of(b"rustc family"),
        disambiguator: ContentId::of(b"stable metadata"),
    };
    store.remember_incremental(family, store.begin_incremental()?, tree)?;
    // A very popular advisory seed is still a replaceable performance hint.
    for _ in 0..100 {
        assert!(store.incremental_seed(family)?.is_some());
    }
    assert_eq!(eviction_roots(&store, 1)?, vec![UsageRoot::Tree(id)]);
    assert!(matches!(store.evict_tree(id)?, Eviction::Removed { .. }));
    assert!(store.incremental_seed(family)?.is_none());
    assert!(store.lookup(action)?.is_some());
    Ok(())
}

fn protect_collateral_demand(kind: DemandKind) -> Result<()> {
    let directory = crate::store::immediate_allocation_tempdir()?;
    let store = NativeStore::open(directory.path())?;
    let cold_shared = store.stage(&b"cold shared payload"[..])?;
    let singleton = NativeStore::blob_retention_manifest(cold_shared.reference())?;
    let singleton_id = store.publish_tree(&singleton, vec![cold_shared])?;
    let hot = store.stage(&b"frequently demanded bytes"[..])?;
    let hot_blob = hot.reference();
    let mut ordinary = singleton;
    ordinary.root.mode = 0o700;
    ordinary.entries.insert(
        TreePath::new(b"hot".to_vec())?,
        TreeEntry::File {
            blob: hot_blob,
            metadata: TreeMetadata {
                mode: 0o444,
                modified: TreeTimestamp {
                    seconds: 0,
                    nanoseconds: 0,
                },
            },
        },
    );
    let ordinary_id = store.publish_tree(&ordinary, vec![hot])?;
    match kind {
        DemandKind::Input => {
            let lease = store
                .lookup_tree(ordinary_id)?
                .context("missing hot tree")?;
            for _ in 0..64 {
                store.record_input_demand([&lease])?;
            }
        }
        DemandKind::Delivery => {
            // The requested source content is owned by an unrelated tree.
            // No tree lookup or exact result alias is needed to serve it.
            for _ in 0..64 {
                assert!(store.open_delivery_physical(hot_blob)?.is_some());
            }
        }
    }
    let alternative = publish(&store, "cold independent payload")?;
    let plan = store.plan_evictions(2)?;
    // Releasing the shared cold blob requires retiring its ordinary owner,
    // which also owns frequently demanded bytes. Prefer cold independent
    // content rather than rank the shared blob as though it lived alone.
    assert_eq!(plan.targets[0].root(), result_usage(&store, alternative)?);
    let mut limits = policy();
    limits.max_resident_bytes =
        Some(store.stats()?.allocated_bytes - measured(&store, b"cold independent payload")?);
    limits.target_resident_bytes = limits.max_resident_bytes;
    let report = store.reclaim(
        limits,
        || Ok(forecast(0)),
        incoming_forecast(0),
        || Ok(100_000),
        |_| {},
    )?;
    assert_eq!(report.evicted_roots, 1);
    assert!(store.lookup(alternative)?.is_none());
    assert!(store.lookup_tree(singleton_id)?.is_some());
    assert!(store.lookup_tree(ordinary_id)?.is_some());
    Ok(())
}

#[test]
fn foreground_input_demand_protects_collateral_content_during_shared_reclamation() -> Result<()> {
    protect_collateral_demand(DemandKind::Input)
}

#[test]
fn source_delivery_demand_protects_content_without_indexed_request_root() -> Result<()> {
    protect_collateral_demand(DemandKind::Delivery)
}

#[test]
fn healthy_maintenance_prunes_only_redundant_singletons() -> Result<()> {
    let temp = crate::store::immediate_allocation_tempdir()?;
    let store = NativeStore::open_managed(1, temp.path(), temp.path(), policy())?;
    let staged = store.stage(&b"shared durable content"[..])?;
    let blob = staged.reference();
    let singleton = NativeStore::blob_retention_manifest(blob)?;
    let synthetic = store.publish_tree(&singleton, vec![staged])?;
    let mut ordinary = singleton;
    ordinary.root.mode = 0o755;
    // The canonical root itself uses 0755, so give the actual tree a
    // different filename instead of relying on metadata-only variation.
    ordinary.entries = BTreeMap::from([(
        TreePath::new(b"input.o".to_vec())?,
        TreeEntry::File {
            blob,
            metadata: TreeMetadata {
                mode: 0o444,
                modified: TreeTimestamp {
                    seconds: 0,
                    nanoseconds: 0,
                },
            },
        },
    )]);
    let durable = store.publish_tree(&ordinary, vec![])?;
    let staged = store.stage(&b"singleton only"[..])?;
    let lonely = store.publish_tree(
        &NativeStore::blob_retention_manifest(staged.reference())?,
        vec![staged],
    )?;
    let action = publish(&store, "result-only coverage")?;
    let only_result_blob = BlobRef {
        id: ContentId::of(b"result-only coverage"),
        size: u64::try_from(b"result-only coverage".len())?,
    };
    let result_singleton = store.publish_tree(
        &NativeStore::blob_retention_manifest(only_result_blob)?,
        vec![],
    )?;
    let before = store.stats()?;
    let report = store.maintain_space()?.context("managed report")?;
    assert_eq!(report.compacted_retention_roots, 1);
    assert_eq!(report.collected_blobs, 0);
    assert!(store.lookup_tree(synthetic)?.is_none());
    assert!(store.lookup_tree(durable)?.is_some());
    assert!(store.lookup_tree(lonely)?.is_some());
    assert!(store.lookup_tree(result_singleton)?.is_some());
    assert!(store.lookup(action)?.is_some());
    let after = store.stats()?;
    assert_eq!(after.blobs, before.blobs);
    assert_eq!(after.allocated_bytes, before.allocated_bytes);
    assert_eq!(after.pending_gc_blobs, 0);
    assert_eq!(after.trees + 1, before.trees);
    drop(store);
    let reopened = NativeStore::open_managed(1, temp.path(), temp.path(), policy())?;
    assert!(reopened.lookup_tree(synthetic)?.is_none());
    assert!(reopened.lookup_tree(durable)?.is_some());
    Ok(())
}

#[test]
fn compaction_follows_new_coverage_and_released_pins_without_a_sweep_delay() -> Result<()> {
    let temp = crate::store::immediate_allocation_tempdir()?;
    let store = NativeStore::open(temp.path())?;
    // Initialize the shared graph before any roots exist.
    assert_eq!(store.compact_retention(8)?, 0);
    let staged = store.stage(&b"new direct coverage"[..])?;
    let singleton = NativeStore::blob_retention_manifest(staged.reference())?;
    let synthetic = store.publish_tree(&singleton, vec![staged])?;
    assert_eq!(store.compact_retention(8)?, 0);
    let mut ordinary = singleton;
    ordinary.root.mode = 0o700;
    let durable = store.publish_tree(&ordinary, vec![])?;
    let lease = store.lookup_tree(synthetic)?.context("missing singleton")?;
    assert_eq!(store.compact_retention(8)?, 0);
    drop(lease);
    assert_eq!(store.compact_retention(8)?, 1);
    assert!(store.lookup_tree(synthetic)?.is_none());
    assert!(store.lookup_tree(durable)?.is_some());
    assert_eq!(store.compact_retention(8)?, 0);
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn compaction_excludes_coverage_that_becomes_incremental() -> Result<()> {
    let temp = crate::store::immediate_allocation_tempdir()?;
    let store = NativeStore::open(temp.path())?;
    let staged = store.stage(&b"advisory coverage"[..])?;
    let singleton = NativeStore::blob_retention_manifest(staged.reference())?;
    let synthetic = store.publish_tree(&singleton, vec![staged])?;
    let mut ordinary = singleton;
    ordinary.root.mode = 0o700;
    let durable = store.publish_tree(&ordinary, vec![])?;
    let singleton_pin = store.lookup_tree(synthetic)?.context("missing singleton")?;
    assert_eq!(store.compact_retention(8)?, 0);
    let identity = crate::IncrementalIdentity {
        family: ContentId::of(b"compaction family"),
        disambiguator: ContentId::of(b"compaction crate"),
    };
    let tree = store
        .lookup_tree(durable)?
        .context("missing incremental tree")?;
    store.remember_incremental(identity, store.begin_incremental()?, tree)?;
    drop(singleton_pin);
    // The same direct ownership remains, but advisory coverage is not durable.
    assert_eq!(store.compact_retention(8)?, 0);
    let head = store
        .incremental_head(identity.family())?
        .context("missing head")?;
    let pin = store.lookup_tree(durable)?.context("missing head tree")?;
    assert!(store.retire_incremental(identity.family(), head)?);
    // Pending retirement must not be mistaken for durable coverage either.
    assert_eq!(store.compact_retention(8)?, 0);
    drop(pin);
    store.reclaim_retired_incremental(8)?;
    assert!(store.lookup_tree(durable)?.is_none());
    assert!(store.lookup_tree(synthetic)?.is_some());
    assert_eq!(store.compact_retention(8)?, 0);
    Ok(())
}

#[test]
fn compaction_and_group_eviction_respect_newly_acquired_leases() -> Result<()> {
    let temp = crate::store::immediate_allocation_tempdir()?;
    let store = NativeStore::open(temp.path())?;
    let staged = store.stage(&b"shared owner group"[..])?;
    let singleton = NativeStore::blob_retention_manifest(staged.reference())?;
    let first = store.publish_tree(&singleton, vec![staged])?;
    let mut ordinary = singleton;
    ordinary.root.mode = 0o700;
    let second = store.publish_tree(&ordinary, vec![])?;
    let plan = store.plan_evictions(2)?;
    assert_eq!(plan.targets.len(), 2);
    assert_eq!(plan.batch_ends, vec![2]);
    let lease = store.lookup_tree(first)?.context("missing singleton")?;
    assert_eq!(store.compact_retention(8)?, 0);
    assert_eq!(store.evict_batch(&plan.targets)?, []);
    assert!(store.lookup_tree(second)?.is_some());
    drop(lease);
    assert_eq!(store.evict_batch(&plan.targets)?.len(), 2);
    let collected = store.collect_garbage(8)?;
    assert_eq!(collected.blobs, 1);
    assert_eq!(
        collected.allocated_bytes,
        plan.report.predicted_allocated_bytes
    );
    Ok(())
}

#[test]
#[cfg(target_os = "linux")]
fn partially_written_forecast_is_only_charged_for_remaining_capacity() -> Result<()> {
    let dir = crate::store::immediate_allocation_tempdir()?;
    let store = NativeStore::open_managed(1, dir.path(), dir.path(), policy())?;
    let mut bytes = vec![0; 1 << 20];
    blake3::Hasher::new().finalize_xof().fill(&mut bytes);
    let blob = BlobRef {
        id: ContentId::of(&bytes),
        size: bytes.len() as u64,
    };
    let forecast = store.staging_forecast(blob.size, store.physical_encoding())?;
    let mut stage = store.prepare_physical(blob, crate::BlobEncoding::Raw)?;
    stage.feed(&bytes[..bytes.len() / 2])?;
    let observed = super::super::allocation::bytes(&stage.file.metadata()?)?.min(forecast);
    assert!(observed > 0);
    {
        let mut ledger = store
            .inner
            .space
            .lock()
            .map_err(|_| anyhow!("native space lock poisoned"))?;
        let (_, credit) =
            ledger.observe_writes(&store, store.available_bytes()?, forecast, u64::MAX)?;
        let charged = ledger.charges.forecast;
        drop(ledger);
        assert_eq!(credit, observed);
        assert_eq!(charged, forecast);
    }
    stage.feed(&bytes[bytes.len() / 2..])?;
    let sealed = stage.finish()?;
    assert_eq!(store.space_status()?.forecast_bytes, Some(0));
    assert!(store.space_status()?.staged_bytes.unwrap_or_default() > 0);
    let mut other = store.prepare_physical(blob, crate::BlobEncoding::Raw)?;
    other.feed(&bytes[..bytes.len() / 2])?;
    drop(other);
    assert_eq!(store.space_status()?.forecast_bytes, Some(0));
    {
        let mut ledger = store
            .inner
            .space
            .lock()
            .map_err(|_| anyhow!("native space lock poisoned"))?;
        let (_, credit) = ledger.observe_writes(&store, store.available_bytes()?, 0, u64::MAX)?;
        drop(ledger);
        assert_eq!(credit, 0);
    }
    drop(sealed);
    assert_eq!(store.space_status()?.staged_bytes, Some(0));
    Ok(())
}

#[tokio::test]
async fn resident_admission_deadline_after_wait_retains_capacity_observation() -> Result<()> {
    use std::sync::atomic::{AtomicUsize, Ordering};

    let dir = crate::store::immediate_allocation_tempdir()?;
    let allocated = allocation_for(dir.path(), b"pinned resident")?;
    let mut limits = policy();
    limits.max_resident_bytes = Some(allocated);
    limits.target_resident_bytes = Some(allocated);
    let store = NativeStore::open_managed(1, dir.path(), dir.path(), limits)?;
    let first = store.stage(&b"pinned resident"[..])?;
    let root = NativeStore::blob_retention_manifest(first.reference())?;
    let id = store.publish_tree(&root, vec![first])?;
    let pinned = store.lookup_tree(id)?.context("missing pinned resident")?;

    let data = b"new verified result";
    let blob = BlobRef {
        id: ContentId::of(data),
        size: data.len() as u64,
    };
    let manifest = ResultManifest {
        exit_code: 0,
        outputs: BTreeMap::from([("obj".into(), Artifact::File { blob, mode: None })]),
        stdout: None,
        stderr: None,
    };
    let existing = store.reserve_upload(&manifest)?;
    let staged = store.seal_expected_physical(blob, crate::BlobEncoding::Raw, &data[..])?;
    let requested = staged.allocated_bytes();
    assert!(requested > 0 && requested <= allocated);
    let origin = Instant::now();
    let deadline = origin + Duration::from_secs(10);
    let observations = AtomicUsize::new(0);
    // Initial attempt and retry-delay calculation see time remaining.
    // The following iteration sees an elapsed deadline, without a timing race.
    let now = || {
        if observations.fetch_add(1, Ordering::Relaxed) < 2 {
            origin
        } else {
            deadline
        }
    };
    let result = store
        .admit_verified_group_until_with_clock(existing, vec![staged], deadline, || Ok(()), now)
        .await;
    let Err(error) = result else {
        anyhow::bail!("pinned resident limit must prevent result admission");
    };
    assert_eq!(observations.load(Ordering::Relaxed), 3);
    assert_eq!(error.to_string(), "resident admission deadline exceeded");
    let pressure = error
        .downcast_ref::<StageSpaceExhausted>()
        .context("deadline must retain the last typed capacity observation")?;
    assert_eq!(pressure.requested, requested);
    assert_eq!(pressure.reserved, 0);
    assert_eq!(pressure.resident, allocated + requested);
    assert_eq!(pressure.limit, allocated);
    assert!(pressure.available > 0);
    assert_eq!(store.stats()?.allocated_bytes, allocated);
    assert_eq!(store.space_status()?.staged_bytes, Some(0));
    assert_eq!(store.space_status()?.reserved_bytes, Some(0));
    assert_eq!(store.evict_tree(id)?, crate::Eviction::Pinned);
    drop(pinned);
    Ok(())
}
