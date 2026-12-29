//! Exercise the result publisher against physical files and the real admission limit.
use super::*;

fn payload(label: &[u8], len: usize) -> Result<String> {
    let mut bytes = vec![0; len];
    blake3::Hasher::new()
        .update(label)
        .finalize_xof()
        .fill(&mut bytes);
    for byte in &mut bytes {
        *byte = b'!' + *byte % 90;
    }
    Ok(String::from_utf8(bytes)?)
}

struct SealedOutput {
    blob: BlobRef,
    manifest: ResultManifest,
    existing: crate::store::UploadReservation,
    staged: Vec<crate::store::StagedBlob>,
}

impl SealedOutput {
    fn new(store: &NativeStore, result: &str) -> Result<Self> {
        let blob = BlobRef {
            id: ContentId::of(result.as_bytes()),
            size: result.len() as u64,
        };
        let manifest = ResultManifest {
            exit_code: 0,
            outputs: BTreeMap::from([("obj".into(), Artifact::File { blob, mode: None })]),
            stdout: None,
            stderr: None,
        };
        let existing = store.reserve_upload(&manifest)?;
        let staged = vec![store.seal_expected_physical(
            blob,
            crate::BlobEncoding::Raw,
            result.as_bytes(),
        )?];
        Ok(Self {
            blob,
            manifest,
            existing,
            staged,
        })
    }
}

fn fingerprint(schema: &str) -> ActionFingerprint {
    ActionFingerprint {
        schema: schema.into(),
        components: BTreeMap::new(),
    }
}

async fn publish_waiting_output(
    store: &NativeStore,
    fp: &ActionFingerprint,
) -> Result<(SpaceReport, u64, Duration)> {
    let result = payload(b"incoming", 112 * 1024)?;
    let SealedOutput {
        blob,
        manifest,
        mut existing,
        mut staged,
    } = SealedOutput::new(store, &result)?;
    let needed = staged[0].allocated_bytes();
    assert!(
        matches!(store.admit_verified_group(&mut existing, &mut staged), Err(e) if e.is::<StageSpaceExhausted>())
    );
    let start = Instant::now();
    let report = store.maintain_space()?.context("expected maintenance")?;
    let (existing, staged) = store
        .admit_verified_group_until(existing, staged, start + Duration::from_secs(30), || Ok(()))
        .await?;
    let lease = store.publish_pinned(fp, &manifest, staged, crate::ActionMode::Reuse)?;
    let elapsed = start.elapsed();
    let mut bytes = String::new();
    lease.open_blob(blob.id)?.read_to_string(&mut bytes)?;
    assert_eq!(bytes, result);
    drop(lease);
    drop(existing);
    Ok((report, needed, elapsed))
}

fn check_readmission(
    store: &NativeStore,
    fp: &ActionFingerprint,
    victim: &str,
    batch: usize,
) -> Result<()> {
    let before = store.eviction_regret()?;
    assert_eq!(before.readmitted_blobs, 0);
    assert!(
        store
            .open_available_physical(BlobRef {
                id: ContentId::of(victim.as_bytes()),
                size: victim.len() as u64
            })?
            .is_none()
    );
    assert!(matches!(store.evict(fp.key()?)?, Eviction::Removed { .. }));
    store.collect_garbage(batch)?;
    let key = publish(store, victim)?;
    assert!(store.lookup(key)?.is_some());
    assert_eq!(store.eviction_regret()?.readmitted_blobs, 1);
    Ok(())
}

async fn pressure_publication(protect_large: bool) -> Result<SpaceReport> {
    let dir = crate::store::immediate_allocation_tempdir()?;
    let mut limits = policy();
    limits.max_evictions_per_pass = 128;
    limits.gc_batch = 32;
    let seed = NativeStore::open_managed(1, dir.path(), dir.path(), limits)?;
    let names = (0..64).map(|i| format!("small-{i}")).collect::<Vec<_>>();
    let small: Vec<_> = names
        .iter()
        .map(|name| publish(&seed, name))
        .collect::<Result<_>>()?;
    let large = payload(b"large", 192 * 1024)?;
    let large_key = publish(&seed, &large)?;
    let shared = payload(b"pinned-shared", 256 * 1024)?;
    let shared_key = publish(&seed, &shared)?;
    let protected = BlobRef {
        id: ContentId::of(shared.as_bytes()),
        size: shared.len() as u64,
    };
    let tree = seed.publish_tree(&NativeStore::blob_retention_manifest(protected)?, vec![])?;
    // A transfer can keep a previously retired, unlinked-from-index blob
    // resident in the pending queue. It is not physical reclaim progress.
    let pending = payload(b"pending transfer", 144 * 1024)?;
    let pending_key = publish(&seed, &pending)?;
    let cap = seed.resident_bytes()?;
    drop(seed);
    limits.max_resident_bytes = Some(cap);
    limits.target_resident_bytes = Some(cap);
    let store = NativeStore::open_managed(1, dir.path(), dir.path(), limits)?;
    let pin = store.lookup_tree(tree)?.context("missing shared tree")?;
    let transfer = store.reserve_blobs(&BTreeMap::from([(
        ContentId::of(pending.as_bytes()),
        pending.len() as u64,
    )]))?;
    assert!(matches!(
        store.evict(pending_key)?,
        Eviction::Removed { .. }
    ));
    let protected_actions = if protect_large {
        std::slice::from_ref(&large_key)
    } else {
        small.as_slice()
    };
    for &key in protected_actions {
        store
            .lookup(key)?
            .context("missing hot result")?
            .record_regeneration(Duration::from_secs(60))?;
    }

    let fp = fingerprint("pressure");
    let (report, needed, elapsed) = publish_waiting_output(&store, &fp).await?;
    let plan = report.reclamation.context("expected pressure plan")?;
    assert_eq!(
        plan.predicted_allocated_bytes,
        report.collected_allocated_bytes
    );
    assert!(report.collected_allocated_bytes >= needed);
    assert!(report.target_satisfied);
    assert!(store.resident_bytes()? <= cap);
    assert!(store.lookup(shared_key)?.is_some());
    assert_eq!(report.collection_failures, 0);
    assert_eq!(store.stats()?.pending_gc_blobs, 1);
    for &key in protected_actions {
        assert!(store.lookup(key)?.is_some());
    }
    drop(pin);
    drop(transfer);
    let victim = if protect_large {
        assert!(report.evicted_groups > 2);
        // A bounded collection can cover many cold roots without changing
        // their ranking, instead of paying a GC transaction per result.
        assert!(report.collection_passes < report.evicted_groups);
        small
            .iter()
            .zip(&names)
            .find_map(|(&k, n)| match store.lookup(k) {
                Ok(None) => Some(Ok(n)),
                Ok(Some(_)) => None,
                Err(e) => Some(Err(e)),
            })
            .transpose()?
            .context("no evicted small result")?
    } else {
        assert_eq!(report.evicted_roots, 1);
        assert!(store.lookup(large_key)?.is_none());
        &large
    };
    check_readmission(&store, &fp, victim, limits.gc_batch)?;
    eprintln!(
        "pressure protect_large={protect_large} needed={needed} cap={cap} pinned={} predicted={} collected={} roots={} groups={} gc_passes={} planning={:?} retirement={:?} gc={:?} publication={elapsed:?} readmitted=1",
        plan.pinned_allocated_bytes,
        plan.predicted_allocated_bytes,
        report.collected_allocated_bytes,
        report.evicted_roots,
        report.evicted_groups,
        report.collection_passes,
        report.timing.planning,
        report.timing.retirement,
        report.timing.garbage_collection
    );
    Ok(report)
}

#[tokio::test]
async fn pressure_collections_publish_verified_result_and_preserve_expensive_and_pinned_roots()
-> Result<()> {
    pressure_publication(true).await?;
    pressure_publication(false).await?;
    Ok(())
}

#[test]
fn waiting_admission_gets_hard_headroom_before_the_soft_target() -> Result<()> {
    let dir = crate::store::immediate_allocation_tempdir()?;
    let store = NativeStore::open(dir.path())?;
    for i in 0..6 {
        publish(&store, &format!("independent-{i}"))?;
    }
    let one = measured(&store, b"independent-0")?;
    let cap = store.resident_bytes()?;
    let mut limits = policy();
    limits.max_resident_bytes = Some(cap);
    limits.target_resident_bytes = Some(cap - 4 * one);
    let mut during_retirement = Vec::new();
    let report = store.reclaim(
        limits,
        || Ok(SpaceCharges::default()),
        SpaceDemand {
            resident: one,
            ..Default::default()
        },
        || Ok(1_000_000),
        |_| during_retirement.push(store.resident_bytes()),
    )?;
    let observed = during_retirement.into_iter().collect::<Result<Vec<_>>>()?;
    assert_eq!(observed.len(), 4);
    assert_eq!(observed[0], cap);
    // A publisher can already use the first physically freed page while
    // maintenance continues toward the less urgent soft watermark.
    assert!(observed[1] <= cap - one);
    assert!(report.target_satisfied);
    Ok(())
}

#[tokio::test]
async fn older_verified_publisher_survives_two_admissions_that_take_its_headroom() -> Result<()> {
    let dir = crate::store::immediate_allocation_tempdir()?;
    let mut limits = policy();
    limits.max_evictions_per_pass = 128;
    let seed = NativeStore::open_managed(1, dir.path(), dir.path(), limits)?;
    for i in 0..64 {
        publish(&seed, &format!("old independent result {i}"))?;
    }
    let cap = seed.resident_bytes()?;
    drop(seed);
    limits.max_resident_bytes = Some(cap);
    limits.target_resident_bytes = Some(cap);
    let store = NativeStore::open_managed(1, dir.path(), dir.path(), limits)?;
    let contents = payload(b"waiting full result", 96 * 1024)?;
    let mut older = SealedOutput::new(&store, &contents)?;
    let deadline = Instant::now() + Duration::from_secs(30);
    let mut competing_leases = Vec::new();
    for label in ["competitor one", "competitor two"] {
        assert!(
            matches!(store.admit_verified_group(&mut older.existing, &mut older.staged), Err(e) if e.is::<StageSpaceExhausted>())
        );
        let report = store.maintain_space()?.context("expected maintenance")?;
        assert!(report.collected_allocated_bytes > 0);
        // Give the smaller caller the first try at newly exposed bytes,
        // keeping its output live while the older caller retries unchanged.
        let small = payload(label.as_bytes(), 24 * 1024)?;
        let SealedOutput {
            blob,
            manifest,
            existing,
            staged,
        } = SealedOutput::new(&store, &small)?;
        let (_pins, stages) = store
            .admit_verified_group_until(existing, staged, deadline, || Ok(()))
            .await?;
        let lease = store.publish_pinned(
            &fingerprint(label),
            &manifest,
            stages,
            crate::ActionMode::Reuse,
        )?;
        competing_leases.push((lease, blob, small));
    }
    assert!(
        matches!(store.admit_verified_group(&mut older.existing, &mut older.staged), Err(e) if e.is::<StageSpaceExhausted>())
    );
    let maintenance = store.clone();
    let (admission, pass) = tokio::join!(
        store.admit_verified_group_until(older.existing, older.staged, deadline, || Ok(())),
        tokio::task::spawn_blocking(move || maintenance.maintain_space()),
    );
    assert!(
        pass??
            .context("expected final maintenance")?
            .collected_allocated_bytes
            > 0
    );
    let (_pins, stages) = admission?;
    let lease = store.publish_pinned(
        &fingerprint("older"),
        &older.manifest,
        stages,
        crate::ActionMode::Reuse,
    )?;
    competing_leases.push((lease, older.blob, contents));
    for (lease, blob, expected) in &competing_leases {
        let mut bytes = String::new();
        lease.open_blob(blob.id)?.read_to_string(&mut bytes)?;
        assert_eq!(&bytes, expected);
    }
    assert!(store.resident_bytes()? <= cap);
    Ok(())
}

#[tokio::test]
#[ignore = "controlled physical-store comparison; run with --ignored --nocapture"]
async fn pressure_publication_benchmark() -> Result<()> {
    for _ in 0..5 {
        pressure_publication(true).await?;
        pressure_publication(false).await?;
    }
    Ok(())
}
