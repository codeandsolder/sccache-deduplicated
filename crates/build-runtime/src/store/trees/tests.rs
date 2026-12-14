use std::collections::BTreeMap;

use anyhow::{Context, Result};

use crate::{
    ActionFingerprint, Artifact, BlobRef, ContentId, Eviction, NativeStore, ResultManifest,
    TreeEntry, TreeManifest, TreeMetadata, TreePath, TreeTimestamp,
};

fn metadata(mode: u32) -> TreeMetadata {
    TreeMetadata {
        mode,
        modified: TreeTimestamp {
            seconds: 1234,
            nanoseconds: 5678,
        },
    }
}

fn sample_tree(blob: BlobRef) -> Result<TreeManifest> {
    let file = TreePath::new(b"bin/compiler".to_vec())?;
    Ok(TreeManifest {
        root: metadata(0o555),
        entries: BTreeMap::from([
            (
                TreePath::new(b"bin".to_vec())?,
                TreeEntry::Directory(metadata(0o555)),
            ),
            (
                file.clone(),
                TreeEntry::File {
                    blob,
                    metadata: metadata(0o755),
                },
            ),
            (
                TreePath::new(b"bin/hardlink".to_vec())?,
                TreeEntry::Hardlink(file),
            ),
            (
                TreePath::new(b"bin/alias".to_vec())?,
                TreeEntry::Symlink {
                    target: b"compiler".to_vec(),
                    modified: metadata(0o755).modified,
                },
            ),
            (
                TreePath::new(vec![0xff])?,
                TreeEntry::File {
                    blob,
                    metadata: metadata(0o444),
                },
            ),
        ]),
    })
}

#[test]
fn retention_manifest_represents_exact_blob_closure_without_action_identity() -> Result<()> {
    let a = BlobRef {
        id: ContentId::of(b"first"),
        size: 5,
    };
    let b = BlobRef {
        id: ContentId::of(b"second"),
        size: 6,
    };
    let one = NativeStore::replica_retention_manifest(&BTreeMap::from([(a.id, a.size)]))?;
    assert_eq!(one, NativeStore::blob_retention_manifest(a)?);
    assert_eq!(
        one.entries
            .keys()
            .next()
            .context("missing retention member")?
            .as_bytes(),
        b"blob"
    );
    let blobs = BTreeMap::from([(a.id, a.size), (b.id, b.size)]);
    let all = NativeStore::replica_retention_manifest(&blobs)?;
    assert_eq!(all.blobs()?, blobs);
    for (path, entry) in all.entries {
        let TreeEntry::File { blob, metadata } = entry else {
            anyhow::bail!("retention member must be a regular file");
        };
        assert_eq!(
            path.as_bytes(),
            format!("blob-{}", blake3::Hash::from_bytes(blob.id.0).to_hex()).as_bytes()
        );
        assert_eq!(metadata.mode, 0o444);
        assert_eq!(metadata.modified.seconds, 0);
        assert_eq!(metadata.modified.nanoseconds, 0);
    }
    assert!(NativeStore::replica_retention_manifest(&BTreeMap::new()).is_err());
    Ok(())
}

#[tokio::test]
async fn verified_ingress_checks_unpinned_physical_content_and_exact_index_record() -> Result<()> {
    use crate::{
        BlobEncoding, PeerId, TreeIngress, TreeIngressLimits, VerifiedOwnerManifest, wire::Ticket,
    };
    use redb::{ReadableDatabase, ReadableTable};
    use std::{io::Read, sync::Arc, time::Duration};

    let dir = tempfile::tempdir()?;
    let store = NativeStore::open(dir.path())?;
    let bytes = b"original content";
    let stage = store.stage(bytes.as_slice())?;
    let blob = stage.reference();
    let tree = sample_tree(blob)?;
    let id = store.publish_tree(&tree, vec![stage])?;
    let proof = VerifiedOwnerManifest::new(tree.clone())?;
    let encoded = super::encoding().encode(&tree)?;
    {
        let read = store.inner.db.begin_read()?;
        let trees = read.open_table(super::TREES)?;
        assert_eq!(
            trees.get(&id.0)?.context("missing durable record")?.value(),
            encoded.as_slice()
        );
    }
    // A cold index record alone is not proof of physical availability.
    std::fs::remove_file(store.inner.generated_blob_path(blob.id))?;
    assert!(store.lookup_shared_verified_tree(&proof)?.is_none());

    let service = Arc::new(TreeIngress::new(
        store.clone(),
        TreeIngressLimits {
            idle_timeout: Duration::from_secs(30),
            metadata_bytes: 64 * 1024,
            concurrent_uploads: 2,
            uploads_per_tree: 1,
        },
    )?);
    let owner = PeerId::from_digest([9; 32]);
    let ticket = Ticket(rand::random());
    assert_eq!(service.offer(ticket, owner, tree.clone())?.missing, [blob]);
    assert!(service.commit(ticket).await.is_err());
    assert!(service.upload_reader(ticket, owner, blob, BlobEncoding::Raw, bytes.as_slice())?);
    assert_eq!(service.commit(ticket).await?, id);
    let live = store
        .lookup_shared_verified_tree(&proof)?
        .context("repaired tree missing")?;
    let mut decoded = Vec::new();
    live.open_blob(blob.id)?.read_to_end(&mut decoded)?;
    assert_eq!(decoded, bytes);
    drop(live);
    service.release(ticket)?;

    // Even an independently valid declaration cannot override a conflicting
    // stored record at that identity. Simulate an invalid index association.
    let mut conflict = tree.clone();
    conflict.root.modified.seconds += 1;
    let conflicting_bytes = super::encoding().encode(&conflict)?;
    let write = store.inner.db.begin_write()?;
    write
        .open_table(super::TREES)?
        .insert(&id.0, conflicting_bytes.as_slice())?;
    write.commit()?;
    assert!(store.lookup_shared_verified_tree(&proof).is_err());
    assert!(service.offer(ticket, owner, tree.clone()).is_err());
    assert!(
        store
            .publish_verified_tree_pinned_async(proof, Vec::new(), ())
            .await
            .is_err()
    );
    // Restore the exact record to confirm the normal path still works.
    let write = store.inner.db.begin_write()?;
    write
        .open_table(super::TREES)?
        .insert(&id.0, encoded.as_slice())?;
    write.commit()?;
    assert_eq!(
        service.offer(ticket, owner, tree)?.missing,
        [] as [BlobRef; 0]
    );
    assert_eq!(service.commit(ticket).await?, id);
    Ok(())
}

#[tokio::test]
async fn concurrent_tree_publications_commit_together_and_isolate_invalid_requests() -> Result<()> {
    use std::sync::atomic::Ordering;
    let temp = tempfile::tempdir()?;
    let store = NativeStore::open(temp.path())?;
    let first = store.stage(&b"first input"[..])?;
    let duplicate = store.stage(&b"first input"[..])?;
    let second = store.stage(&b"second input"[..])?;
    let one = NativeStore::blob_retention_manifest(first.reference())?;
    let two = NativeStore::blob_retention_manifest(second.reference())?;
    let missing = NativeStore::blob_retention_manifest(BlobRef {
        id: ContentId::of(b"not uploaded"),
        size: 12,
    })?;
    let (a, bad, b, replay) = tokio::join!(
        store.publish_tree_pinned_async(one.clone(), vec![first], ()),
        store.publish_tree_pinned_async(missing.clone(), Vec::new(), ()),
        store.publish_tree_pinned_async(two.clone(), vec![second], ()),
        store.publish_tree_pinned_async(one.clone(), vec![duplicate], ()),
    );
    let (a, b, replay) = (a?, b?, replay?);
    assert!(bad.is_err());
    assert_eq!(a.id(), replay.id());
    assert_eq!(a.manifest(), &one);
    assert_eq!(b.manifest(), &two);
    assert_eq!(
        store
            .inner
            .publication_queue
            .committed_batches
            .load(Ordering::Relaxed),
        1
    );
    assert!(store.lookup_tree(missing.id()?)?.is_none());
    assert_eq!(store.stats()?.trees, 2);
    assert_eq!(store.evict_tree(a.id())?, Eviction::Pinned);
    assert_eq!(store.evict_tree(b.id())?, Eviction::Pinned);
    drop((a, b, replay));
    let replay = store.publish_tree_pinned_async(one, Vec::new(), ()).await?;
    assert_eq!(
        store
            .inner
            .publication_queue
            .committed_batches
            .load(Ordering::Relaxed),
        1
    );
    drop(replay);
    Ok(())
}

#[tokio::test]
async fn cancelled_tree_publication_retains_content_until_durable_commit() -> Result<()> {
    use std::{
        future::{Future, poll_fn},
        task::Poll,
        time::Duration,
    };
    for verified in [false, true] {
        let temp = tempfile::tempdir()?;
        let store = NativeStore::open(temp.path())?;
        let staged = store.stage(&b"shared input"[..])?;
        let blob = staged.reference();
        let original = NativeStore::blob_retention_manifest(blob)?;
        let id = store.publish_tree(&original, vec![staged])?;
        let reserve = store.reserve_tree_upload(&original)?;
        let target = sample_tree(blob)?;
        let target_id = target.id()?;
        let published = store
            .inner
            .publications
            .register(std::iter::once(blob.id))?;
        let mut future = Box::pin(async {
            if verified {
                let proof = crate::VerifiedOwnerManifest::new(target)?;
                store
                    .publish_verified_tree_pinned_async(proof, Vec::new(), reserve)
                    .await
            } else {
                store
                    .publish_tree_pinned_async(target, Vec::new(), reserve)
                    .await
            }
        });
        // Poll once to admit it, then drop the response waiter before the drain
        // can run on this single-thread runtime.
        poll_fn(|cx| {
            assert!(future.as_mut().poll(cx).is_pending());
            Poll::Ready(())
        })
        .await;
        drop(future);
        assert!(matches!(store.evict_tree(id)?, Eviction::Removed { .. }));
        assert_eq!(store.collect_garbage(8)?.blobs, 0);
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(5), published.next()).await?,
            std::collections::BTreeSet::from([blob.id])
        );
        let lease = store
            .lookup_tree(target_id)?
            .context("cancelled publication lost its root")?;
        assert_eq!(lease.blobs().get(&blob.id), Some(&blob.size));
        assert_eq!(store.collect_garbage(8)?.blobs, 0);
    }
    Ok(())
}

#[tokio::test]
#[ignore = "CAS group commit benchmark"]
async fn benchmark_cas_group_commit() -> Result<()> {
    use std::{sync::atomic::Ordering, time::Instant};
    for grouped in [false, true] {
        let temp = tempfile::tempdir()?;
        let store = NativeStore::open(temp.path())?;
        let mut jobs = Vec::new();
        for index in 0..256_u32 {
            let bytes = index.to_le_bytes().repeat(1024);
            let staged = store.stage(bytes.as_slice())?;
            let manifest = NativeStore::blob_retention_manifest(staged.reference())?;
            jobs.push((manifest, staged));
        }
        let start = Instant::now();
        if grouped {
            let mut active = Vec::new();
            for (manifest, staged) in jobs {
                let store = store.clone();
                active.push(tokio::spawn(async move {
                    store
                        .publish_tree_pinned_async(manifest, vec![staged], ())
                        .await
                }));
            }
            for job in active {
                drop(job.await??);
            }
        } else {
            for (manifest, staged) in jobs {
                drop(store.publish_tree_pinned(&manifest, vec![staged])?);
            }
        }
        let commits = if grouped {
            store
                .inner
                .publication_queue
                .committed_batches
                .load(Ordering::Relaxed)
        } else {
            256
        };
        assert_eq!(store.stats()?.trees, 256);
        println!(
            "CAS_GROUP_COMMIT grouped={grouped} requests=256 commits={commits} wall_ms={:.3}",
            start.elapsed().as_secs_f64() * 1000.0
        );
    }
    Ok(())
}

#[tokio::test]
#[ignore = "mixed CAS group commit benchmark"]
async fn benchmark_cas_mixed_group_commit() -> Result<()> {
    use crate::ActionMode;
    use std::{sync::atomic::Ordering, time::Instant};
    for grouped in [false, true] {
        let temp = tempfile::tempdir()?;
        let store = NativeStore::open(temp.path())?;
        let mut jobs = Vec::new();
        for index in 0..256_u32 {
            let bytes = index.to_le_bytes().repeat(1024);
            let staged = store.stage(bytes.as_slice())?;
            let fingerprint = ActionFingerprint {
                schema: "publication-benchmark".into(),
                components: BTreeMap::from([("source".into(), staged.reference().id)]),
            };
            jobs.push((index, fingerprint, staged));
        }
        let start = Instant::now();
        let mut active = Vec::new();
        for (index, fingerprint, staged) in jobs {
            let store = store.clone();
            let work = async move {
                let blob = staged.reference();
                if index % 2 == 0 {
                    let manifest = NativeStore::blob_retention_manifest(blob)?;
                    if grouped {
                        drop(
                            store
                                .publish_tree_pinned_async(manifest, vec![staged], ())
                                .await?,
                        );
                    } else {
                        drop(store.publish_tree_pinned(&manifest, vec![staged])?);
                    }
                } else {
                    let manifest = ResultManifest {
                        exit_code: 0,
                        outputs: BTreeMap::from([(
                            "obj".into(),
                            Artifact::File {
                                blob,
                                mode: Some(0o644),
                            },
                        )]),
                        stdout: None,
                        stderr: None,
                    };
                    if grouped {
                        drop(
                            store
                                .publish_pinned_async(
                                    fingerprint,
                                    manifest,
                                    vec![staged],
                                    ActionMode::Reuse,
                                    (),
                                )
                                .await?,
                        );
                    } else {
                        drop(store.publish_pinned(
                            &fingerprint,
                            &manifest,
                            vec![staged],
                            ActionMode::Reuse,
                        )?);
                    }
                }
                Ok::<(), anyhow::Error>(())
            };
            if grouped {
                active.push(tokio::spawn(work));
            } else {
                work.await?;
            }
        }
        for job in active {
            job.await??;
        }
        let commits = if grouped {
            store
                .inner
                .publication_queue
                .committed_batches
                .load(Ordering::Relaxed)
        } else {
            256
        };
        let stats = store.stats()?;
        assert_eq!(stats.trees, 128);
        assert_eq!(stats.actions, 128);
        println!(
            "CAS_MIXED_GROUP_COMMIT grouped={grouped} requests=256 commits={commits} wall_ms={:.3}",
            start.elapsed().as_secs_f64() * 1000.0
        );
    }
    Ok(())
}

/// Measure warm tree/result leases and reservation admission over the same
/// immutable closure, including contention between independent consumers.
#[test]
#[ignore = "CAS metadata contention benchmark"]
fn benchmark_cas_metadata_contention() -> Result<()> {
    use std::{sync::Barrier, time::Instant};
    let temp = tempfile::tempdir()?;
    let store = NativeStore::open(temp.path())?;
    let mut entries = BTreeMap::new();
    let mut staged = Vec::new();
    for index in 0..1024_u32 {
        let data = index.to_le_bytes().repeat(256);
        let blob = store.stage(data.as_slice())?;
        entries.insert(
            TreePath::new(format!("input-{index:04}").into_bytes())?,
            TreeEntry::File {
                blob: blob.reference(),
                metadata: metadata(0o444),
            },
        );
        staged.push(blob);
    }
    let tree = TreeManifest {
        root: metadata(0o555),
        entries,
    };
    let id = store.publish_tree(&tree, staged)?;
    let result = ResultManifest {
        exit_code: 0,
        outputs: BTreeMap::from([("tree".into(), Artifact::Tree(tree.clone()))]),
        stdout: None,
        stderr: None,
    };
    let fingerprint = ActionFingerprint {
        schema: "metadata-benchmark".into(),
        components: BTreeMap::new(),
    };
    let action = store
        .publish(&fingerprint, &result, Vec::new(), crate::ActionMode::Reuse)?
        .action;
    let blobs = tree.blobs()?;
    for (label, retained) in [("CAS_METADATA", false), ("CAS_RETAINED_RESULT", true)] {
        let anchor = if retained {
            Some(store.lookup(action)?.context("retained result missing")?)
        } else {
            None
        };
        for width in [1, 8] {
            let barrier = Barrier::new(width);
            let elapsed = std::thread::scope(|scope| -> Result<_> {
                let jobs = (0..width)
                    .map(|_| {
                        scope.spawn(|| -> Result<_> {
                            barrier.wait();
                            let start = Instant::now();
                            for _ in 0..16 {
                                if retained {
                                    std::hint::black_box(
                                        store
                                            .lookup(action)?
                                            .context("benchmark result missing")?,
                                    );
                                    continue;
                                }
                                let tree =
                                    store.lookup_tree(id)?.context("benchmark tree missing")?;
                                let result =
                                    store.lookup(action)?.context("benchmark result missing")?;
                                let reserved = store.reserve_blobs(&blobs)?;
                                anyhow::ensure!(
                                    reserved.missing().is_empty(),
                                    "benchmark input missing"
                                );
                                std::hint::black_box((&tree, &result, &reserved));
                            }
                            Ok(start.elapsed())
                        })
                    })
                    .collect::<Vec<_>>();
                jobs.into_iter()
                    .map(|job| {
                        job.join()
                            .map_err(|_| anyhow::anyhow!("benchmark worker panicked"))?
                    })
                    .collect::<Result<Vec<_>>>()
            })?;
            let maximum = elapsed.iter().max().context("missing benchmark sample")?;
            println!(
                "{label} threads={width} iterations=16 files=1024 wall_ms={:.3} mean_ms={:.3}",
                maximum.as_secs_f64() * 1000.0,
                elapsed
                    .iter()
                    .map(std::time::Duration::as_secs_f64)
                    .sum::<f64>()
                    * 1000.0
                    / f64::from(u32::try_from(width)?)
            );
        }
        std::hint::black_box(&anchor);
    }
    Ok(())
}

/// Copy representative real C/C++ headers into a deterministic CAS input.
fn compiler_header_corpus(input: &std::path::Path) -> Result<(Vec<String>, u64)> {
    use std::{fs, path::PathBuf};

    let mut todo = vec![PathBuf::from("/usr/include")];
    let mut bytes = 0_u64;
    let mut names = Vec::new();
    while let Some(dir) = todo.pop() {
        let Ok(entries) = fs::read_dir(dir) else {
            continue;
        };
        let mut entries = entries
            .filter_map(std::result::Result::ok)
            .collect::<Vec<_>>();
        entries.sort_by_key(fs::DirEntry::path);
        for entry in entries {
            let kind = entry.file_type()?;
            if kind.is_symlink() {
                continue;
            }
            if kind.is_dir() {
                todo.push(entry.path());
                continue;
            }
            if !kind.is_file() {
                continue;
            }
            let size = entry.metadata()?.len();
            if !(64..=2_000_000).contains(&size)
                || bytes + size > 64 * 1024 * 1024
                || names.len() >= 640
            {
                continue;
            }
            let name = format!("input-{:05}.h", names.len());
            fs::copy(entry.path(), input.join(&name))?;
            names.push(name);
            bytes += size;
        }
        if names.len() >= 640 {
            break;
        }
    }
    anyhow::ensure!(names.len() > 100, "insufficient real compiler inputs");
    Ok((names, bytes))
}

/// Repeatable warm-cache benchmark of real compiler header trees.
/// Only runs explicitly when ignored tests are enabled.
#[test]
#[ignore = "benchmark compressed FUSE trees on ZFS and tmpfs"]
fn benchmark_compressed_views_across_filesystems() -> Result<()> {
    use std::{fs, io, time::Instant};

    let current = std::env::current_dir()?;
    if !crate::store::is_native_zfs(&current)? {
        return Ok(());
    }
    let zfs_dir = tempfile::tempdir_in(current)?;
    let memory_dir = tempfile::tempdir_in("/dev/shm")?;
    let zfs = NativeStore::open(&zfs_dir.path().join("store"))?;
    let non_zfs = NativeStore::open(&memory_dir.path().join("store"))?;
    let input = zfs_dir.path().join("real-compiler-inputs");
    fs::create_dir(&input)?;
    let (names, bytes) = compiler_header_corpus(&input)?;
    eprintln!("BENCH corpus files={} logical_bytes={bytes}", names.len());
    let start = Instant::now();
    let zfs_lease = zfs.capture_tree(&input)?;
    let zfs_capture = start.elapsed().as_micros();
    let start = Instant::now();
    let fuse_lease = non_zfs.capture_tree(&input)?;
    let fuse_capture = start.elapsed().as_micros();
    eprintln!("BENCH capture backend=zfs micros={zfs_capture}");
    eprintln!("BENCH capture backend=fuse micros={fuse_capture}");

    for iteration in 0..6 {
        let begin = Instant::now();
        let view = zfs_lease.materialize(zfs_dir.path(), &mut || Ok(()))?;
        let setup = begin.elapsed().as_micros();
        let start = Instant::now();
        let mut total = 0_u64;
        for name in &names {
            let mut file = fs::File::open(view.root().join(name))?;
            total += io::copy(&mut file, &mut io::sink())?;
        }
        let reading = start.elapsed().as_micros();
        anyhow::ensure!(total == bytes, "ZFS materialized content mismatch");
        let stats = view.stats();
        eprintln!(
            "BENCH run={iteration} backend=zfs setup_us={setup} read_us={reading} clones={} copies={} copied_bytes={}",
            stats.cloned_files, stats.copied_files, stats.copied_bytes,
        );
    }
    for (backend, store, id, parent) in [
        ("zfs_cached", &zfs, zfs_lease.id(), zfs_dir.path()),
        ("fuse", &non_zfs, fuse_lease.id(), memory_dir.path()),
    ] {
        for iteration in 0..6 {
            let lease = store.lookup_tree(id)?.context("benchmark tree missing")?;
            let start = Instant::now();
            let view =
                store.mount_tree_protected(usize::MAX, lease, parent, &[], &mut || Ok(()))?;
            let setup = start.elapsed().as_micros();
            let start = Instant::now();
            let mut total = 0_u64;
            for name in &names {
                let mut file = fs::File::open(view.root().join(name))?;
                total += io::copy(&mut file, &mut io::sink())?;
            }
            let reading = start.elapsed().as_micros();
            anyhow::ensure!(total == bytes, "{backend} materialized content mismatch");
            eprintln!("BENCH run={iteration} backend={backend} setup_us={setup} read_us={reading}");
        }
    }
    Ok(())
}

#[test]
fn compressed_content_materializes_without_fuse() -> Result<()> {
    use std::{io::Read, os::unix::fs::MetadataExt};
    let dir = tempfile::tempdir()?;
    let store = NativeStore::open(dir.path())?;
    let original = b"compiler-output-with-repeating-structure".repeat(18_000);
    let staged = store.stage(original.as_slice())?;
    let blob = staged.reference();
    let tree = TreeManifest {
        root: metadata(0o755),
        entries: BTreeMap::from([
            (
                TreePath::new(b"bin".to_vec())?,
                TreeEntry::Directory(metadata(0o755)),
            ),
            (
                TreePath::new(b"bin/compiler".to_vec())?,
                TreeEntry::File {
                    blob,
                    metadata: metadata(0o755),
                },
            ),
            (
                TreePath::new(b"bin/alias".to_vec())?,
                TreeEntry::Hardlink(TreePath::new(b"bin/compiler".to_vec())?),
            ),
        ]),
    };
    let id = store.publish_tree(&tree, vec![staged])?;
    let lease = store
        .lookup_tree(id)?
        .context("missing compressed test tree")?;
    let view = lease.materialize(dir.path(), &mut || Ok(()))?;
    assert_eq!(std::fs::read(view.root().join("bin/compiler"))?, original);
    assert_eq!(
        std::fs::metadata(view.root().join("bin/compiler"))?.ino(),
        std::fs::metadata(view.root().join("bin/alias"))?.ino()
    );
    assert_eq!(view.stats().cloned_files, 0);
    assert_eq!(view.stats().copied_files, 1);
    let mut physical = Vec::new();
    lease.open_file(blob.id)?.read_to_end(&mut physical)?;
    assert_ne!(physical, original);
    Ok(())
}

#[test]
fn package_trees_and_actions_share_one_blob_index_across_restart() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let store = NativeStore::open(dir.path())?;
    let staged = store.stage(&b"compiler artifact"[..])?;
    let blob = staged.reference();
    let tree = sample_tree(blob)?;
    let tree_id = store.publish_tree(&tree, vec![staged])?;
    let mut other = tree.clone();
    other.root.mode = 0o755;
    let other_id = store.publish_tree(&other, vec![])?;
    assert_ne!(tree_id, other_id);
    let result = ResultManifest {
        exit_code: 0,
        outputs: BTreeMap::from([(
            "output".into(),
            Artifact::File {
                blob,
                mode: Some(0o600),
            },
        )]),
        stdout: None,
        stderr: None,
    };
    let action = ActionFingerprint {
        schema: "test".into(),
        components: BTreeMap::from([("source".into(), ContentId::of(b"anything"))]),
    };
    let published = store.publish(&action, &result, vec![], crate::ActionMode::Reuse)?;
    assert_eq!(store.stats()?.blobs, 1);
    assert_eq!(store.stats()?.trees, 2);
    assert_eq!(store.stats()?.logical_bytes, blob.size);
    drop(store);

    let store = NativeStore::open(dir.path())?;
    let lease = store.lookup_tree(tree_id)?.context("tree missing")?;
    assert_eq!(lease.manifest(), &tree);
    assert_eq!(store.evict_tree(tree_id)?, Eviction::Pinned);
    assert_eq!(
        store.evict_tree(other_id)?,
        Eviction::Removed {
            unreferenced_logical_bytes: 0
        }
    );
    assert_eq!(
        store.evict(published.action)?,
        Eviction::Removed {
            unreferenced_logical_bytes: 0
        }
    );
    drop(lease);
    assert_eq!(
        store.evict_tree(tree_id)?,
        Eviction::Removed {
            unreferenced_logical_bytes: blob.size
        }
    );
    assert_eq!(store.collect_garbage(100)?.blobs, 1);
    Ok(())
}

#[test]
fn recipe_lease_pins_original_packages_without_creating_an_indexed_root() -> Result<()> {
    use crate::{TreeLayer, TreeRecipe};
    let dir = tempfile::tempdir()?;
    let store = NativeStore::open(dir.path())?;
    let staged = store.stage(&b"compiler"[..])?;
    let blob = staged.reference();
    let package = store.publish_tree(&sample_tree(blob)?, vec![staged])?;
    let recipe = TreeRecipe {
        hardlinks: std::collections::BTreeSet::new(),
        directories: metadata(0o755),
        layers: vec![TreeLayer {
            kind: crate::TreeLayerKind::Immutable,
            tree: package,
            source: None,
            destination: Some(TreePath::new(b"toolchain".to_vec())?),
        }],
    };
    let lease = store.lease_recipe(&recipe)?;
    assert_ne!(lease.id(), package);
    assert!(store.lookup_tree(lease.id())?.is_none());
    assert_eq!(store.stats()?.trees, 1);
    assert_eq!(store.evict_tree(package)?, Eviction::Pinned);
    assert_eq!(lease.open_decoded(blob.id)?.len(), blob.size);
    drop(lease);
    assert!(matches!(
        store.evict_tree(package)?,
        Eviction::Removed { .. }
    ));
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn materialization_preserves_modes_links_and_timestamps_without_mutating_cas() -> Result<()> {
    use std::{
        ffi::OsStr,
        fs,
        os::unix::{
            ffi::OsStrExt,
            fs::{MetadataExt, PermissionsExt},
        },
    };

    // These tests require a byte-preserving filesystem; UTF-8-only ZFS
    // datasets reject the fixture name before the code under test runs.
    #[cfg(target_os = "linux")]
    let dir = tempfile::tempdir_in("/dev/shm")?;
    #[cfg(not(target_os = "linux"))]
    let dir = tempfile::tempdir()?;
    let store = NativeStore::open(&dir.path().join("store"))?;
    let staged = store.stage(&b"compiler artifact"[..])?;
    let blob = staged.reference();
    let tree = sample_tree(blob)?;
    let id = store.publish_tree(&tree, vec![staged])?;
    let lease = store.lookup_tree(id)?.context("tree missing")?;
    let materialized = lease.materialize(dir.path(), &mut || Ok(()))?;
    let root = materialized.root();
    let file = root.join("bin/compiler");
    let hardlink = root.join("bin/hardlink");
    let symlink = root.join("bin/alias");
    let distinct = root.join(OsStr::from_bytes(&[0xff]));
    assert_eq!(fs::read(&file)?, b"compiler artifact");
    assert_eq!(fs::metadata(&file)?.ino(), fs::metadata(&hardlink)?.ino());
    assert_ne!(fs::metadata(&file)?.ino(), fs::metadata(&distinct)?.ino());
    assert_eq!(fs::metadata(&file)?.mode() & 0o777, 0o755);
    assert_eq!(fs::metadata(&distinct)?.mode() & 0o777, 0o444);
    assert_eq!(fs::read_link(&symlink)?, std::path::Path::new("compiler"));
    assert_eq!(fs::symlink_metadata(&symlink)?.mtime(), 1234);
    assert_eq!(fs::metadata(root.join("bin"))?.mtime_nsec(), 5678);
    fs::set_permissions(&file, fs::Permissions::from_mode(0o755))?;
    fs::write(&file, b"modified")?;
    let mut original = String::new();
    std::io::Read::read_to_string(&mut lease.open_blob(blob.id)?, &mut original)?;
    assert_eq!(original, "compiler artifact");
    let parent = root
        .parent()
        .context("missing materialized parent")?
        .to_owned();
    drop(materialized);
    assert!(!parent.exists());
    Ok(())
}

#[tokio::test]
async fn independently_published_blobs_wake_waiters_and_keep_content_pinned() -> Result<()> {
    use std::{
        collections::BTreeMap,
        time::{Duration, Instant},
    };
    let dir = tempfile::tempdir()?;
    let store = NativeStore::open(dir.path())?;
    let first = store.stage(&b"first shared input"[..])?;
    let second = store.stage(&b"second shared input"[..])?;
    let blobs = [first.reference(), second.reference()];
    let required = blobs
        .into_iter()
        .map(|blob| (blob.id, blob.size))
        .collect::<BTreeMap<_, _>>();
    let waiter = {
        let store = store.clone();
        let required = required.clone();
        tokio::spawn(async move {
            store
                .await_blobs(
                    required,
                    Instant::now() + Duration::from_secs(5),
                    std::future::pending(),
                )
                .await
        })
    };
    let first_tree = NativeStore::blob_retention_manifest(blobs[0])?;
    let second_tree = NativeStore::blob_retention_manifest(blobs[1])?;
    let first_id = store.publish_tree(&first_tree, vec![first])?;
    tokio::task::yield_now().await;
    let second_id = store.publish_tree(&second_tree, vec![second])?;
    let pins = waiter.await??;
    assert!(!pins.is_empty());
    store.evict_tree(first_id)?;
    store.evict_tree(second_id)?;
    store.collect_garbage(100)?;
    for blob in blobs {
        assert!(store.open_available_physical(blob)?.is_some());
    }
    drop(pins);
    store.collect_garbage(100)?;
    for blob in blobs {
        assert!(store.open_available_physical(blob)?.is_none());
    }
    let err = store
        .await_blobs(
            required.clone(),
            Instant::now() + Duration::from_millis(20),
            std::future::pending(),
        )
        .await;
    assert!(err.is_err());
    let err = store
        .await_blobs(required, Instant::now() + Duration::from_secs(5), async {
            anyhow::bail!("cancelled")
        })
        .await;
    assert!(err.is_err());
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_tree_acquisition_shares_transfer_and_resident_lease() -> Result<()> {
    use std::sync::Arc;
    use std::{
        sync::atomic::{AtomicUsize, Ordering},
        time::{Duration, Instant},
    };
    let directory = tempfile::tempdir()?;
    let store = NativeStore::open(directory.path())?;
    let data = b"shared compiler input";
    let blob = BlobRef {
        id: ContentId::of(data),
        size: data.len() as u64,
    };
    let tree = sample_tree(blob)?;
    let id = tree.id()?;
    let barrier = Arc::new(tokio::sync::Barrier::new(8));
    let transfers = Arc::new(AtomicUsize::new(0));
    let jobs = (0..8)
        .map(|_| {
            let store = store.clone();
            let tree = tree.clone();
            let barrier = Arc::clone(&barrier);
            let transfers = Arc::clone(&transfers);
            tokio::spawn(async move {
                barrier.wait().await;
                store
                    .acquire_tree(
                        id,
                        Instant::now() + Duration::from_secs(5),
                        std::future::pending(),
                        || async {
                            transfers.fetch_add(1, Ordering::Relaxed);
                            let staged = store.stage_expected(blob, &data[..])?;
                            store
                                .publish_tree_pinned_async(tree, vec![staged], ())
                                .await
                        },
                    )
                    .await
            })
        })
        .collect::<Vec<_>>();
    let mut leases = Vec::new();
    for job in jobs {
        leases.push(job.await??);
    }
    assert_eq!(transfers.load(Ordering::Relaxed), 1);
    assert_eq!(leases.iter().filter(|(_, reused)| !reused).count(), 1);
    let resident = store
        .lookup_shared_tree(id)?
        .context("missing resident lease")?;
    assert!(leases.iter().all(
        |(lease, _)| std::ptr::eq(lease.manifest(), resident.manifest())
            && std::ptr::eq(lease.blobs(), resident.blobs())
    ));
    drop(leases);
    assert_eq!(store.evict_tree(id)?, Eviction::Pinned);
    drop(resident);
    assert!(matches!(store.evict_tree(id)?, Eviction::Removed { .. }));
    assert!(store.lookup_shared_tree(id)?.is_none());
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn blob_acquisition_shares_one_producer_and_reuses_other_resident_roots() -> Result<()> {
    use crate::BlobAcquisition;
    use std::{
        sync::{
            Arc,
            atomic::{AtomicUsize, Ordering},
        },
        time::{Duration, Instant},
    };
    let dir = tempfile::tempdir()?;
    let store = NativeStore::open(dir.path())?;
    let data = b"common acquisition";
    let blob = BlobRef {
        id: ContentId::of(data),
        size: data.len() as u64,
    };
    let transfers = AtomicUsize::new(0);
    let deadline = Instant::now() + Duration::from_secs(5);
    let fetch = || async {
        transfers.fetch_add(1, Ordering::Relaxed);
        Ok(BlobAcquisition::staged(store.seal_expected_physical(
            blob,
            crate::BlobEncoding::Raw,
            &data[..],
        )?))
    };
    let (a, b, c) = tokio::join!(
        store.acquire_blob(blob, deadline, std::future::pending(), fetch),
        store.acquire_blob(blob, deadline, std::future::pending(), fetch),
        store.acquire_blob(blob, deadline, std::future::pending(), fetch)
    );
    let (a, b, c) = (a?, b?, c?);
    assert_eq!(transfers.load(Ordering::Relaxed), 1);
    assert!(Arc::ptr_eq(&a, &b) && Arc::ptr_eq(&a, &c));
    let root = sample_tree(blob)?;
    let alternate = store.publish_tree(&root, Vec::new())?;
    let id = a.id();
    drop((a, b, c));
    assert!(matches!(store.evict_tree(id)?, Eviction::Removed { .. }));
    let lease = store
        .acquire_blob(blob, deadline, std::future::pending(), fetch)
        .await?;
    assert_eq!(lease.id(), id);
    assert_eq!(transfers.load(Ordering::Relaxed), 1);
    assert!(matches!(
        store.evict_tree(alternate)?,
        Eviction::Removed { .. }
    ));
    assert_eq!(store.collect_garbage(8)?.blobs, 0);
    let absent = BlobRef {
        id: ContentId::of(b"not present"),
        size: 11,
    };
    assert!(
        store
            .acquire_blob(absent, deadline, std::future::pending(), fetch)
            .await
            .is_err()
    );
    Ok(())
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn blob_acquisition_retains_verified_bytes_during_resident_pressure() -> Result<()> {
    use crate::{BlobAcquisition, BlobEncoding, SpacePolicy};
    use std::{
        sync::atomic::{AtomicUsize, Ordering},
        time::{Duration, Instant},
    };

    let dir = tempfile::tempdir_in("/dev/shm")?;
    let store = NativeStore::open_managed(
        1,
        dir.path(),
        dir.path(),
        SpacePolicy {
            min_available_bytes: 1,
            target_available_bytes: 1,
            max_resident_bytes: Some(4096),
            target_resident_bytes: Some(4096),
            max_evictions_per_pass: 8,
            gc_batch: 16,
        },
    )?;
    let occupied = store.stage(&b"pinned resident"[..])?;
    let root = NativeStore::blob_retention_manifest(occupied.reference())?;
    let id = store.publish_tree(&root, vec![occupied])?;
    let resident = store.lookup_tree(id)?.context("missing pinned resident")?;
    assert_eq!(store.stats()?.allocated_bytes, 4096);

    let data = b"new verified acquisition";
    let blob = BlobRef {
        id: ContentId::of(data),
        size: data.len() as u64,
    };
    let transfers = AtomicUsize::new(0);
    let deadline = Instant::now() + Duration::from_secs(5);
    let mut acquiring =
        std::pin::pin!(
            store.acquire_blob(blob, deadline, std::future::pending(), || async {
                transfers.fetch_add(1, Ordering::Relaxed);
                Ok(BlobAcquisition::staged(store.seal_expected_physical(
                    blob,
                    BlobEncoding::Raw,
                    &data[..],
                )?))
            })
        );

    // Observe actual maintenance demand while the old root is still pinned.
    // The flight must not return a transient refusal or publish the new root.
    loop {
        tokio::select! {
            result = &mut acquiring => {
                result?;
                anyhow::bail!("acquisition published while resident capacity was pinned");
            }
            () = tokio::time::sleep(Duration::from_millis(10)) => {}
        }
        let report = store.maintain_space()?.context("managed policy")?;
        if !report.target_satisfied {
            assert_eq!(report.resident_bytes, 4096);
            assert_eq!(report.staged_bytes, 4096);
            assert_eq!(report.reserved_bytes, 0);
            assert_eq!(report.evicted_roots, 0);
            break;
        }
        anyhow::ensure!(
            Instant::now() < deadline,
            "no resident admission demand observed"
        );
    }
    assert_eq!(transfers.load(Ordering::Relaxed), 1);
    assert_eq!(store.stats()?.blobs, 1);
    drop(resident);

    // Reclamation is outside the acquisition flight; never invoke eviction
    // synchronously from its admission attempt.
    let lease = loop {
        tokio::select! {
            result = &mut acquiring => break result?,
            () = tokio::time::sleep(Duration::from_millis(10)) => {
                store.maintain_space()?;
            }
        }
    };
    let mut actual = Vec::new();
    std::io::Read::read_to_end(&mut lease.open_blob(blob.id)?, &mut actual)?;
    assert_eq!(actual, data);
    assert_eq!(transfers.load(Ordering::Relaxed), 1);
    assert!(store.lookup_tree(id)?.is_none());
    assert_eq!(store.stats()?.allocated_bytes, 4096);
    assert_eq!(store.space_status()?.staged_bytes, Some(0));
    assert_eq!(store.space_status()?.reserved_bytes, Some(0));
    Ok(())
}

#[tokio::test]
async fn failed_tree_acquisition_releases_waiters_and_rejects_foreign_leases() -> Result<()> {
    use std::{
        future::pending,
        time::{Duration, Instant},
    };
    let directory = tempfile::tempdir()?;
    let store = NativeStore::open(&directory.path().join("local"))?;
    let other = NativeStore::open(&directory.path().join("foreign"))?;
    let bytes = b"retry";
    let blob = BlobRef {
        id: ContentId::of(bytes),
        size: bytes.len() as u64,
    };
    let tree = sample_tree(blob)?;
    let id = tree.id()?;
    let foreign =
        other.publish_tree_pinned(&tree, vec![other.stage_expected(blob, &bytes[..])?])?;
    let deadline = Instant::now() + Duration::from_secs(5);
    assert!(
        store
            .acquire_tree(id, deadline, pending(), || async { Ok(foreign) })
            .await
            .is_err()
    );
    let wrong = store.stage(&b"different tree"[..])?;
    let wrong_tree = sample_tree(wrong.reference())?;
    let wrong = store.publish_tree_pinned(&wrong_tree, vec![wrong])?;
    assert!(
        store
            .acquire_tree(id, deadline, pending(), || async { Ok(wrong) })
            .await
            .is_err()
    );
    assert!(store.lookup_tree(id)?.is_none());
    let (started, running) = tokio::sync::oneshot::channel();
    let (release, released) = tokio::sync::oneshot::channel::<()>();
    let leader_store = store.clone();
    let leader = tokio::spawn(async move {
        leader_store
            .acquire_tree(id, deadline, pending(), || async {
                started
                    .send(())
                    .map_err(|()| anyhow::anyhow!("leader observer dropped"))?;
                released.await?;
                anyhow::bail!("producer failed")
            })
            .await
    });
    running.await?;
    let follower_store = store.clone();
    let follower = tokio::spawn(async move {
        follower_store
            .acquire_tree(id, deadline, pending(), || async {
                let staged = follower_store.stage_expected(blob, &bytes[..])?;
                follower_store
                    .publish_tree_pinned_async(tree, vec![staged], ())
                    .await
            })
            .await
    });
    release
        .send(())
        .map_err(|()| anyhow::anyhow!("leader already ended"))?;
    assert!(leader.await?.is_err());
    let (lease, reused) = follower.await??;
    assert!(!reused);
    assert_eq!(lease.id(), id);
    Ok(())
}

#[tokio::test]
async fn tree_producer_deadline_and_cancellation_allow_another_acquisition() -> Result<()> {
    use std::{
        future::pending,
        time::{Duration, Instant},
    };
    let directory = tempfile::tempdir()?;
    let store = NativeStore::open(directory.path())?;
    for (bytes, cancel) in [(b"timeout".as_slice(), false), (b"cancel".as_slice(), true)] {
        let blob = BlobRef {
            id: ContentId::of(bytes),
            size: bytes.len() as u64,
        };
        let manifest = NativeStore::blob_retention_manifest(blob)?;
        let id = manifest.id()?;
        let (started, running) = tokio::sync::oneshot::channel();
        let (cancel_tx, cancel_rx) = tokio::sync::oneshot::channel::<()>();
        let leader_store = store.clone();
        let leader = tokio::spawn(async move {
            leader_store
                .acquire_tree(
                    id,
                    Instant::now()
                        + if cancel {
                            Duration::from_secs(30)
                        } else {
                            Duration::from_secs(1)
                        },
                    async {
                        cancel_rx.await?;
                        anyhow::bail!("test lease cancelled")
                    },
                    || async {
                        started
                            .send(())
                            .map_err(|()| anyhow::anyhow!("producer observer dropped"))?;
                        pending().await
                    },
                )
                .await
        });
        tokio::time::timeout(Duration::from_secs(5), running).await??;
        let follower_store = store.clone();
        let follower = tokio::spawn(async move {
            follower_store
                .acquire_tree(
                    id,
                    Instant::now() + Duration::from_secs(5),
                    pending(),
                    || async {
                        let staged = follower_store.stage_expected(blob, bytes)?;
                        follower_store
                            .publish_tree_pinned_async(manifest, vec![staged], ())
                            .await
                    },
                )
                .await
        });
        if cancel {
            cancel_tx
                .send(())
                .map_err(|()| anyhow::anyhow!("producer already ended"))?;
        }
        let error = tokio::time::timeout(Duration::from_secs(5), leader)
            .await??
            .err()
            .context("stalled producer unexpectedly completed")?;
        assert!(error.to_string().contains(if cancel {
            "test lease cancelled"
        } else {
            "deadline exceeded"
        }));
        let (lease, reused) = tokio::time::timeout(Duration::from_secs(5), follower).await???;
        assert!(!reused);
        assert_eq!(lease.id(), id);
        assert_eq!(lease.blobs().get(&blob.id), Some(&blob.size));
    }
    Ok(())
}

#[test]
fn indexed_tree_repairs_only_physically_missing_content() -> Result<()> {
    let directory = tempfile::tempdir()?;
    let store = NativeStore::open(directory.path())?;
    let good = store.stage(&b"good file"[..])?;
    let bad = store.stage(&b"lost file"[..])?;
    let good_ref = good.reference();
    let bad_ref = bad.reference();
    let mut manifest = sample_tree(good_ref)?;
    manifest.entries.insert(
        TreePath::new(b"lost".to_vec())?,
        TreeEntry::File {
            blob: bad_ref,
            metadata: metadata(0o444),
        },
    );
    let id = store.publish_tree(&manifest, vec![good, bad])?;
    let before = store.stats()?;
    std::fs::remove_file(store.inner.generated_blob_path(bad_ref.id))?;
    assert!(store.lookup_tree(id)?.is_none());
    assert!(!store.inner.lock_pins()?.trees.contains_key(&id));
    let reserve = store.reserve_tree_upload(&manifest)?;
    assert_eq!(reserve.missing(), &[bad_ref]);
    let repaired = store.stage_expected(bad_ref, &b"lost file"[..])?;
    let tree = store.publish_tree_pinned(&manifest, vec![repaired])?;
    let mut bytes = Vec::new();
    std::io::Read::read_to_end(&mut tree.open_blob(good_ref.id)?, &mut bytes)?;
    assert_eq!(bytes, b"good file");
    assert_eq!(store.stats()?, before);
    assert!(store.lookup_tree(id)?.is_some());
    Ok(())
}

#[test]
fn pending_gc_content_is_still_available_until_last_pin_releases() -> Result<()> {
    let directory = tempfile::tempdir()?;
    let store = NativeStore::open(directory.path())?;
    let staged = store.stage(&b"retained by reservation"[..])?;
    let blob = staged.reference();
    let tree = sample_tree(blob)?;
    let id = store.publish_tree(&tree, vec![staged])?;
    let reservation = store.reserve_blobs(&BTreeMap::from([(blob.id, blob.size)]))?;
    assert_eq!(reservation.missing(), []);
    assert!(matches!(store.evict_tree(id)?, Eviction::Removed { .. }));
    assert!(store.lookup_tree(id)?.is_none());
    let mut bytes = Vec::new();
    std::io::Read::read_to_end(
        &mut store
            .open_available_blob(blob)?
            .context("reserved content missing")?,
        &mut bytes,
    )?;
    assert_eq!(bytes, b"retained by reservation");
    drop(reservation);
    store.collect_garbage(16)?;
    assert!(store.open_available_blob(blob)?.is_none());
    Ok(())
}

#[test]
fn result_tree_and_input_tree_share_and_retain_leaf_blobs() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let store = NativeStore::open(dir.path())?;
    let staged = store.stage(&b"codegen unit"[..])?;
    let blob = staged.reference();
    let tree = sample_tree(blob)?;
    let id = store.publish_tree(&tree, vec![staged])?;
    let result = ResultManifest {
        exit_code: 0,
        outputs: BTreeMap::from([
            ("codegen".into(), Artifact::Tree(tree)),
            (
                "object".into(),
                Artifact::File {
                    blob,
                    mode: Some(0o644),
                },
            ),
        ]),
        stdout: None,
        stderr: None,
    };
    let fingerprint = ActionFingerprint {
        schema: "generated-tree-test".into(),
        components: BTreeMap::from([("compiler".into(), ContentId::of(b"rustc"))]),
    };
    let published = store.publish(&fingerprint, &result, vec![], crate::ActionMode::Reuse)?;
    assert_eq!(store.stats()?.blobs, 1);
    let lease = store
        .lookup(published.action)?
        .context("result tree missing")?;
    assert_eq!(
        store.evict_tree(id)?,
        Eviction::Removed {
            unreferenced_logical_bytes: 0
        }
    );
    assert_eq!(store.evict(published.action)?, Eviction::Pinned);
    assert_eq!(lease.manifest(), &result);
    let mut restored = Vec::new();
    std::io::Read::read_to_end(&mut lease.open_blob(blob.id)?, &mut restored)?;
    assert_eq!(restored, b"codegen unit");
    drop(lease);
    assert_eq!(
        store.evict(published.action)?,
        Eviction::Removed {
            unreferenced_logical_bytes: blob.size
        }
    );
    assert_eq!(store.collect_garbage(100)?.blobs, 1);
    Ok(())
}

#[test]
fn compact_retention_records_migrate_and_preserve_shared_ownership() -> Result<()> {
    use redb::{ReadableDatabase, ReadableTable};
    use std::io::Read;
    let dir = tempfile::tempdir()?;
    let store = NativeStore::open(dir.path())?;
    let stage = store.stage(&b"retained bytes"[..])?;
    let blob = stage.reference();
    let singleton = NativeStore::blob_retention_manifest(blob)?;
    let id = store.publish_tree(&singleton, vec![stage])?;
    let ordinary = sample_tree(blob)?;
    let ordinary_id = store.publish_tree(&ordinary, vec![])?;
    {
        let read = store.inner.db.begin_read()?;
        let compact = read.open_table(super::SINGLETON_TREES)?;
        assert_eq!(
            compact.get(&id.0)?.context("missing compact root")?.value(),
            (&blob.id.0, blob.size)
        );
        let trees = read.open_table(super::TREES)?;
        assert!(trees.get(&id.0)?.is_none());
        assert!(trees.get(&ordinary_id.0)?.is_some());
    }
    let write = store.inner.db.begin_write()?;
    write
        .open_table(super::TREES)?
        .insert(&id.0, super::encoding().encode(&singleton)?.as_slice())?;
    write.delete_table(super::SINGLETON_TREES)?;
    write.commit()?;
    drop(store);
    let store = NativeStore::open(dir.path())?;
    let lease = store
        .lookup_tree(id)?
        .context("missing migrated retention root")?;
    assert_eq!(lease.manifest(), &singleton);
    let mut bytes = Vec::new();
    lease.open_blob(blob.id)?.read_to_end(&mut bytes)?;
    assert_eq!(bytes, b"retained bytes");
    drop(lease);
    assert!(matches!(store.evict_tree(id)?, Eviction::Removed { .. }));
    assert!(store.lookup_tree(ordinary_id)?.is_some());
    Ok(())
}
