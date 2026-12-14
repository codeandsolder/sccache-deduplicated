use std::{
    collections::BTreeMap,
    io::{self, Read},
    sync::Barrier,
    thread,
};

use anyhow::{Context, Result};

use super::*;
use crate::Artifact;

fn action(name: &str) -> ActionFingerprint {
    ActionFingerprint {
        schema: "test".into(),
        components: BTreeMap::from([("source".into(), ContentId::of(name.as_bytes()))]),
    }
}

fn result(blob: BlobRef) -> ResultManifest {
    ResultManifest {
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
    }
}

#[test]
fn failed_results_retain_exit_status_and_diagnostics_without_artifacts() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let store = NativeStore::open(dir.path())?;
    let staged = store.stage(&b"compiler error"[..])?;
    let blob = staged.reference();
    let action = action("failed compilation");
    let mut manifest = ResultManifest {
        exit_code: 7,
        outputs: BTreeMap::new(),
        stdout: None,
        stderr: Some(blob),
    };
    let failed = store.publish(&action, &manifest, vec![staged], ActionMode::Reuse)?;
    let lease = store
        .lookup(action.key()?)?
        .context("missing cached failure")?;
    assert_eq!(lease.manifest(), &manifest);
    assert_eq!(lease.manifest().exit_code, 7);
    let mut bytes = Vec::new();
    lease.open_blob(blob.id)?.read_to_end(&mut bytes)?;
    assert_eq!(bytes, b"compiler error");
    drop(lease);
    manifest.exit_code = 8;
    assert_ne!(manifest.id()?, failed.result);
    manifest.outputs = result(blob).outputs;
    assert!(
        store
            .publish(&action, &manifest, Vec::new(), ActionMode::Refresh)
            .is_err()
    );
    let lease = store
        .lookup(action.key()?)?
        .context("lost cached failure")?;
    assert_eq!(lease.manifest().id()?, failed.result);
    Ok(())
}

#[test]
fn fresh_publication_returns_verified_result_and_tree_leases_directly() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let store = NativeStore::open(dir.path())?;
    let first = store.stage(&b"fresh result"[..])?;
    let second = store.stage(&b"fresh tree"[..])?;
    let first_blob = first.reference();
    let second_blob = second.reference();
    let fingerprint = action("fresh publication");
    let manifest = NativeStore::blob_retention_manifest(second_blob)?;
    let result = store.publish_pinned(
        &fingerprint,
        &result(first_blob),
        vec![first],
        ActionMode::Reuse,
    )?;
    let tree = store.publish_tree_pinned(&manifest, vec![second])?;
    assert_eq!(
        store.take_reservation_work().probes,
        0,
        "verified publication must not perform an ordinary CAS availability lookup"
    );
    assert_eq!(result.blobs().get(&first_blob.id), Some(&first_blob.size));
    assert_eq!(tree.blobs().get(&second_blob.id), Some(&second_blob.size));
    let mut bytes = Vec::new();
    result.open_blob(first_blob.id)?.read_to_end(&mut bytes)?;
    assert_eq!(bytes, b"fresh result");
    bytes.clear();
    tree.open_blob(second_blob.id)?.read_to_end(&mut bytes)?;
    assert_eq!(bytes, b"fresh tree");
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn fresh_published_content_reuses_kernel_lease_until_write_break() -> Result<()> {
    for parent in [std::env::temp_dir(), PathBuf::from("/dev/shm")] {
        if !parent.is_dir() {
            continue;
        }
        let directory = tempfile::tempdir_in(&parent)?;
        let store = NativeStore::open(directory.path())?;
        let original = vec![b'a'; 128 * 1024];
        let alternate = vec![b'b'; original.len()];
        let staged = stage_raw(&store, &original)?;
        let blob = staged.reference();
        // Exercise every supported filesystem, without assuming that an
        // overlay/network test environment can acquire local file leases.
        let probe = super::read_leases::StoreLeases::default();
        let Some(support) = probe.protect(
            staged.open_file()?,
            blob,
            staged.encoding,
            crate::FileVersion::from(&staged.metadata),
        ) else {
            eprintln!("kernel read leases unavailable on {}", parent.display());
            continue;
        };
        drop(support);
        let fingerprint = action("fresh retained producer");
        let producer =
            store.publish_pinned(&fingerprint, &result(blob), vec![staged], ActionMode::Reuse)?;
        let start = Instant::now();
        let consumer =
            store.publish_tree_pinned(&NativeStore::blob_retention_manifest(blob)?, Vec::new())?;
        let mut bytes = Vec::new();
        for _ in 0..4 {
            assert!(store.lookup(fingerprint.key()?)?.is_some());
            bytes.clear();
            consumer.open_blob(blob.id)?.read_to_end(&mut bytes)?;
            assert_eq!(bytes, original);
        }
        let hashed = store.inner.integrity.take_digest_bytes();
        eprintln!(
            "{}: fresh producer/consumer lookups and reads took {:?}, {hashed} logical digest bytes",
            parent.display(),
            start.elapsed(),
        );
        assert_eq!(hashed, 0, "fresh retained CAS content must not be rehashed");
        let path = store.inner.physical_blob_path(blob.id, BlobEncoding::Raw);
        let alias = directory.path().join("alias");
        fs::hard_link(&path, &alias)?;
        assert!(store.lookup(fingerprint.key()?)?.is_some());
        assert_eq!(store.inner.integrity.take_digest_bytes(), 0);
        let start = Instant::now();
        rewrite_resident_payload(&alias, &alternate)?;
        assert!(
            start.elapsed() < Duration::from_secs(5),
            "write waited for lease timeout"
        );
        assert!(store.lookup(fingerprint.key()?)?.is_none());
        assert!(producer.open_blob(blob.id).is_err());
        assert!(consumer.open_blob(blob.id).is_err());
        assert!(store.inner.integrity.take_digest_bytes() >= blob.size);
    }
    Ok(())
}

#[test]
fn local_filesystem_policy_and_cross_format_ingest_preserve_logical_content() -> Result<()> {
    use std::{
        io::{Seek, SeekFrom},
        path::Path,
    };
    let dir = tempfile::tempdir()?;
    let store = NativeStore::open(dir.path())?;
    let expected_encoding = if is_native_zfs(dir.path())? {
        BlobEncoding::Raw
    } else {
        BlobEncoding::ZstdChunks
    };
    assert_eq!(store.physical_encoding(), expected_encoding);
    let original = b"native-artifact-over-zfs-arc".repeat(32_000);
    let staged = store.stage(original.as_slice())?;
    let reference = staged.reference();
    assert_eq!(reference.id, ContentId::of(&original));
    assert_eq!(staged.encoding, expected_encoding);
    let mut staged_bytes = Vec::new();
    staged.open_file()?.read_to_end(&mut staged_bytes)?;
    assert_eq!(
        staged_bytes == original,
        expected_encoding == BlobEncoding::Raw
    );

    // Both physical wire representations must be converted to the locally
    // chosen format, with no change to the original content identity.
    let mut compressed = tempfile::tempfile()?;
    assert_eq!(
        blob_codec::encode(original.as_slice(), &mut compressed, None)?,
        reference
    );
    compressed.seek(SeekFrom::Start(0))?;
    for (encoding, reader) in [
        (
            BlobEncoding::Raw,
            Box::new(original.as_slice()) as Box<dyn Read>,
        ),
        (
            BlobEncoding::ZstdChunks,
            Box::new(compressed) as Box<dyn Read>,
        ),
    ] {
        let received = store.stage_expected_physical(reference, encoding, reader)?;
        assert_eq!(received.reference(), reference);
        assert_eq!(received.encoding, expected_encoding);
        let mut reader = BlobReader::open(received.open_file()?, received.encoding)?;
        let mut roundtrip = Vec::new();
        reader.read_to_end(&mut roundtrip)?;
        assert_eq!(roundtrip, original);
    }
    // A filesystem without native compression retains compressed cold content.
    if Path::new("/dev/shm").is_dir() && !is_native_zfs(Path::new("/dev/shm"))? {
        let tmp = tempfile::tempdir_in("/dev/shm")?;
        let other = NativeStore::open(tmp.path())?;
        assert_eq!(other.physical_encoding(), BlobEncoding::ZstdChunks);
        let encoded = other.stage(original.as_slice())?;
        assert_eq!(encoded.encoding, BlobEncoding::ZstdChunks);
        assert_eq!(encoded.reference(), reference);
        assert!(encoded.open_file()?.metadata()?.len() < original.len() as u64);
    }
    Ok(())
}

fn assert_staged_content(staged: &StagedBlob, expected: &[u8]) -> Result<()> {
    assert_eq!(staged.reference().id, ContentId::of(expected));
    let physical = staged.open_file()?;
    assert_eq!(physical.metadata()?.mode() & 0o777, 0o400);
    let mut decoded = Vec::new();
    BlobReader::open(physical, staged.encoding)?.read_to_end(&mut decoded)?;
    assert_eq!(decoded, expected);
    Ok(())
}

#[test]
fn physical_staging_can_mix_direct_and_buffered_ingestion_without_losing_bytes() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let store = NativeStore::open(dir.path())?;
    let mut data = b"staged-physical-content".repeat(40_000);
    let half = data.len() / 2;
    blake3::Hasher::new().finalize_xof().fill(&mut data[..half]);
    let mut compressed = Vec::new();
    let mut source = tempfile::tempfile()?;
    let reference = blob_codec::encode(data.as_slice(), &mut source, None)?;
    std::io::Seek::rewind(&mut source)?;
    source.read_to_end(&mut compressed)?;
    for (encoding, bytes) in [
        (BlobEncoding::Raw, data.as_slice()),
        (BlobEncoding::ZstdChunks, compressed.as_slice()),
    ] {
        let mut staging = store.prepare_physical(reference, encoding)?;
        for (index, batch) in bytes.chunks(109_531).enumerate() {
            if index % 2 == 0 {
                staging.feed(batch)?;
            } else {
                staging.encode_pending(batch)?;
                staging.flush_pending()?;
            }
        }
        staging.finish_encoding()?;
        // A verified codec cannot consume more input or finalize twice.
        assert!(staging.feed(b"trailing").is_err());
        assert!(staging.encode_pending(b"trailing").is_err());
        // Direct finish must still persist the last buffered encoded frame.
        let staged = staging.finish()?;
        assert_staged_content(&staged, &data)?;
    }
    Ok(())
}

#[test]
fn failed_physical_staging_cannot_be_repaired_or_published() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let store = NativeStore::open(dir.path())?;
    let reference = BlobRef {
        id: ContentId::of(b"valid"),
        size: 5,
    };
    for buffered in [false, true] {
        let mut staging = store.prepare_physical(reference, BlobEncoding::Raw)?;
        // A malformed input exceeding the declared size must poison either path.
        let error = if buffered {
            staging.encode_pending(b"too long")
        } else {
            staging.feed(b"too long")
        };
        assert!(error.is_err());
        assert!(staging.feed(b"valid").is_err());
        assert!(staging.encode_pending(b"valid").is_err());
        assert!(staging.finish_encoding().is_err());
        assert!(staging.finish().is_err());

        let mut staging = store.prepare_physical(reference, BlobEncoding::Raw)?;
        staging.feed(b"wrong")?;
        assert!(staging.finish_encoding().is_err());
        assert!(staging.finish().is_err());
    }
    assert_eq!(fs::read_dir(dir.path().join("staging"))?.count(), 0);
    assert_eq!(store.stats()?.blobs, 0);
    Ok(())
}

#[test]
fn destination_write_failure_invalidates_physical_staging() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let store = NativeStore::open(dir.path())?;
    let data = vec![3; 512 * 1024];
    let reference = BlobRef {
        id: ContentId::of(&data),
        size: u64::try_from(data.len())?,
    };
    for buffered in [false, true] {
        let mut staging = store.prepare_physical(reference, BlobEncoding::Raw)?;
        // A read-only descriptor deterministically fails physical writes
        // without changing filesystem permissions or requiring disk pressure.
        let writable = Arc::clone(&staging.file);
        staging.file = Arc::new(File::open(&staging.path)?);
        if buffered {
            staging.encode_pending(&data)?;
            assert!(staging.flush_pending().is_err());
        } else {
            assert!(staging.feed(&data).is_err());
        }
        staging.file = writable;
        assert!(staging.finish_encoding().is_err());
        assert!(staging.finish().is_err());
    }
    assert_eq!(fs::read_dir(dir.path().join("staging"))?.count(), 0);
    Ok(())
}

#[cfg(feature = "async-io")]
#[tokio::test]
async fn physical_staging_requires_verification_before_async_sealing() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let store = NativeStore::open(dir.path())?;
    let data = b"asynchronous physical content".repeat(20_000);
    let reference = BlobRef {
        id: ContentId::of(&data),
        size: u64::try_from(data.len())?,
    };
    let mut staging = store.prepare_physical(reference, BlobEncoding::Raw)?;
    staging.encode_pending(&data)?;
    // Sealing cannot bypass digest verification even if all bytes arrived.
    assert!(staging.finish_file_async().await.is_err());
    let mut staging = store.prepare_physical(reference, BlobEncoding::Raw)?;
    for batch in data.chunks(131_071) {
        staging.encode_pending(batch)?;
        staging = staging.flush_pending_async().await?;
    }
    staging.finish_encoding()?;
    let staging = staging.finish_file_async().await?;
    let staged = staging.finish()?;
    assert_staged_content(&staged, &data)?;
    Ok(())
}

#[cfg(feature = "async-io")]
#[tokio::test]
async fn asynchronous_destination_failure_discards_unpublishable_stage() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let store = NativeStore::open(dir.path())?;
    let data = vec![3; 512 * 1024];
    let reference = BlobRef {
        id: ContentId::of(&data),
        size: u64::try_from(data.len())?,
    };
    let mut staging = store.prepare_physical(reference, BlobEncoding::Raw)?;
    staging.encode_pending(&data)?;
    staging.file = Arc::new(File::open(&staging.path)?);
    assert!(staging.flush_pending_async().await.is_err());
    assert_eq!(fs::read_dir(dir.path().join("staging"))?.count(), 0);
    assert_eq!(store.stats()?.blobs, 0);
    Ok(())
}

#[test]
fn heterogeneous_zfs_and_non_zfs_stores_exchange_all_physical_encodings() -> Result<()> {
    use crate::{TreeEntry, TreeManifest, TreeMetadata, TreePath, TreeTimestamp};
    use std::path::Path;

    // The default tempfile root may be tmpfs even when the checkout is on
    // ZFS. Build the ZFS half on a verified, writable ZFS path rather than
    // testing /home and then accidentally creating the store in /tmp.
    let zfs_parent = std::env::current_dir()?;
    if !is_native_zfs(&zfs_parent)?
        || !Path::new("/dev/shm").is_dir()
        || is_native_zfs(Path::new("/dev/shm"))?
    {
        return Ok(());
    }

    let zfs_dir = tempfile::tempdir_in(&zfs_parent)?;
    let memory_dir = tempfile::tempdir_in("/dev/shm")?;
    let zfs = NativeStore::open(zfs_dir.path())?;
    let non_zfs = NativeStore::open(memory_dir.path())?;
    assert_eq!(zfs.physical_encoding(), BlobEncoding::Raw);
    assert_eq!(non_zfs.physical_encoding(), BlobEncoding::ZstdChunks);
    let metadata = TreeMetadata {
        mode: 0o555,
        modified: TreeTimestamp {
            seconds: 1234,
            nanoseconds: 0,
        },
    };
    let mut incompressible = vec![0_u8; 525_011];
    blake3::Hasher::new()
        .finalize_xof()
        .fill(&mut incompressible);
    let corpus = [
        b"compiler-output-with-structure".repeat(28_000),
        incompressible,
        b"SC-CAS-ZSTD-0002".repeat(41),
        Vec::new(),
    ];

    // Every source-to-destination pairing, including identical backends,
    // must produce the exact same logical content with the receiver's local
    // physical representation. This exercises both source file descriptors
    // and destination CAS index lookup after publication.
    for (direction, (source, destination)) in [
        (&zfs, &zfs),
        (&zfs, &non_zfs),
        (&non_zfs, &zfs),
        (&non_zfs, &non_zfs),
    ]
    .into_iter()
    .enumerate()
    {
        for (sample, original) in corpus.iter().enumerate() {
            let source_staged = source.stage(original.as_slice())?;
            let expected = source_staged.reference();
            assert_eq!(expected.id, ContentId::of(original));
            let mut original_physical = Vec::new();
            source_staged
                .open_file()?
                .read_to_end(&mut original_physical)?;
            let staged = destination.stage_expected_physical(
                expected,
                source_staged.encoding,
                source_staged.open_file()?,
            )?;
            let mut received_physical = Vec::new();
            staged.open_file()?.read_to_end(&mut received_physical)?;
            if source.physical_encoding() == destination.physical_encoding() {
                assert_eq!(received_physical, original_physical);
            }
            assert_eq!(staged.reference(), expected);
            assert_eq!(staged.encoding, destination.physical_encoding());
            let path = TreePath::new(format!("artifact-{direction}-{sample}").into_bytes())?;
            let manifest = TreeManifest {
                root: metadata,
                entries: BTreeMap::from([(
                    path,
                    TreeEntry::File {
                        blob: expected,
                        metadata,
                    },
                )]),
            };
            let id = destination.publish_tree(&manifest, vec![staged])?;
            let lease = destination
                .lookup_tree(id)?
                .context("transferred CAS tree missing")?;
            assert_eq!(
                lease.open_physical(expected.id)?.1,
                destination.physical_encoding()
            );
            let mut recovered = Vec::new();
            lease.open_blob(expected.id)?.read_to_end(&mut recovered)?;
            assert_eq!(&recovered, original);
        }
    }
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn mountinfo_path_preserves_all_linux_escape_sequences() -> Result<()> {
    use std::os::unix::ffi::OsStrExt;

    let original = b"/tmp/space here\ttab\nline\\slash\xff";
    let parsed = mountinfo_path(b"/tmp/space\\040here\\011tab\\012line\\134slash\xff")?;
    assert_eq!(parsed.as_os_str().as_bytes(), original);
    assert!(mountinfo_path(b"/tmp/\\777").is_err());
    assert!(mountinfo_path(b"/tmp/\\09").is_err());
    assert!(mountinfo_path(b"/tmp/\\").is_err());
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn reopening_store_detaches_owned_readonly_fuse_mounts() -> Result<()> {
    use fuser::{Config, Filesystem, MountOption, Session};

    struct EmptyFilesystem;
    impl Filesystem for EmptyFilesystem {}

    let tmp = tempfile::tempdir()?;
    let store = NativeStore::open(tmp.path())?;
    assert!(NativeStore::detach_stopped_views(tmp.path()).is_err());
    let parent = tmp.path().join("mounts").join("build-fuse-abandoned-test");
    let mountpoint = parent.join("root");
    fs::create_dir_all(&mountpoint)?;
    let mut config = Config::default();
    config.mount_options = vec![
        MountOption::RO,
        MountOption::DefaultPermissions,
        MountOption::FSName("sccache-native-cas".into()),
    ];
    let session = Session::new(EmptyFilesystem, &mountpoint, &config)?;
    let service = thread::spawn(move || session.run());
    // A live store must exclude offline reclamation even if an administrator
    // attempts to detach a mounted tree. After its lock is released, offline
    // detach leaves the backing directory and the index unchanged.
    assert!(NativeStore::detach_stopped_views(tmp.path()).is_err());
    drop(store);
    let index = tmp.path().join("index.redb");
    let before = fs::read(&index)?;
    NativeStore::detach_stopped_views(tmp.path())?;
    assert!(
        parent.is_dir(),
        "detach must not delete the backing directory"
    );
    assert_eq!(
        fs::read(&index)?,
        before,
        "detach modified persistent index"
    );
    let _ = service.join();
    // Normal open reclaims the now-unmounted directory.
    let reopened = NativeStore::open(tmp.path())?;
    assert!(!parent.exists(), "stale FUSE view was not removed");
    drop(reopened);
    Ok(())
}

#[test]
fn orphaned_native_views_are_reclaimed_without_following_links() -> Result<()> {
    use std::{
        fs,
        os::unix::fs::{PermissionsExt, symlink},
    };

    let temp = tempfile::tempdir()?;
    let store = NativeStore::open(temp.path())?;
    drop(store);
    let mount_root = temp.path().join("mounts");
    let orphan = mount_root.join("old-cached-zfs-tree");
    let restricted = orphan.join("readonly");
    fs::create_dir_all(restricted.join("nested"))?;
    fs::write(restricted.join("nested/stale"), b"old build data")?;
    let outside = temp.path().join("outside");
    fs::write(&outside, b"keep")?;
    symlink(&outside, orphan.join("redirect"))?;
    fs::set_permissions(&restricted, fs::Permissions::from_mode(0o000))?;
    let reopened = NativeStore::open(temp.path())?;
    assert!(!orphan.exists(), "stale tree should be reclaimed");
    assert_eq!(fs::read(&outside)?, b"keep");
    drop(reopened);
    Ok(())
}

fn stage_raw(store: &NativeStore, content: &[u8]) -> Result<StagedBlob> {
    let mut file = NamedTempFile::new_in(store.root().join("staging"))?;
    let reference =
        crate::encode_native_raw_blob(content, file.as_file_mut(), Some(content.len() as u64))?;
    file.as_file()
        .set_permissions(fs::Permissions::from_mode(0o400))?;
    file.as_file().sync_all()?;
    let metadata = file.as_file().metadata()?;
    let allocation = store.inner.allocation_policy.stage(&metadata)?;
    let reservation = space::StageBudget::new(store).finish_verified(allocation.bytes())?;
    reservation.admit(store, 0, true)?;
    Ok(StagedBlob {
        allocation,
        path: file.into_temp_path(),
        metadata,
        reference,
        encoding: BlobEncoding::Raw,
        owner: Arc::clone(&store.inner),
        reservation,
    })
}

#[test]
fn literal_magic_prefix_in_raw_cas_blob_survives_restart() -> Result<()> {
    use crate::{TreeEntry, TreeManifest, TreeMetadata, TreePath, TreeTimestamp};
    let directory = tempfile::tempdir()?;
    let store = NativeStore::open(directory.path())?;
    let content = b"SC-CAS-ZSTD-0002arbitrary-original-bytes";
    let staged = stage_raw(&store, content)?;
    let reference = staged.reference();
    let metadata = TreeMetadata {
        mode: 0o755,
        modified: TreeTimestamp {
            seconds: 10,
            nanoseconds: 0,
        },
    };
    let tree = TreeManifest {
        root: metadata,
        entries: BTreeMap::from([(
            TreePath::new(b"source".to_vec())?,
            TreeEntry::File {
                blob: reference,
                metadata,
            },
        )]),
    };
    let id = store.publish_tree(&tree, vec![staged])?;
    let lease = store
        .lookup_tree(id)?
        .context("missing raw archive-like content")?;
    let mut decoded = Vec::new();
    lease.open_blob(reference.id)?.read_to_end(&mut decoded)?;
    assert_eq!(decoded, content);
    let mut physical = Vec::new();
    lease.open_file(reference.id)?.read_to_end(&mut physical)?;
    assert_eq!(physical, content);
    drop(lease);
    drop(store);

    let reopened = NativeStore::open(directory.path())?;
    let lease = reopened
        .lookup_tree(id)?
        .context("raw physical kind lost across restart")?;
    decoded.clear();
    lease.open_blob(reference.id)?.read_to_end(&mut decoded)?;
    assert_eq!(decoded, content);
    Ok(())
}

#[test]
fn blob_identity_is_exact_content_and_independent_of_read_chunking() -> Result<()> {
    struct Chunked<'a> {
        data: &'a [u8],
        maximum: usize,
    }

    impl Read for Chunked<'_> {
        fn read(&mut self, output: &mut [u8]) -> io::Result<usize> {
            let count = output.len().min(self.maximum).min(self.data.len());
            output[..count].copy_from_slice(&self.data[..count]);
            self.data = &self.data[count..];
            Ok(count)
        }
    }

    let dir = tempfile::tempdir()?;
    let store = NativeStore::open(dir.path())?;
    let data: Vec<u8> = (0_u8..=250).cycle().take(131_071).collect();
    let expected = BlobRef {
        id: ContentId(*blake3::hash(&data).as_bytes()),
        size: data.len().try_into()?,
    };

    for maximum in [1, 31, 4096, 65_536, data.len()] {
        let staged = store.stage(Chunked {
            data: &data,
            maximum,
        })?;
        assert_eq!(staged.reference(), expected);
    }

    let empty = store.stage(io::empty())?;
    assert_eq!(empty.reference().id, ContentId::of(b""));
    Ok(())
}

#[test]
fn aliases_and_shared_artifacts_reclaim_only_last_reference() -> Result<()> {
    let dir = crate::store::immediate_allocation_tempdir()?;
    let store = NativeStore::open(dir.path())?;
    let stage = store.stage(&b"object"[..])?;
    let object = stage.reference();
    let first = result(object);
    let a = store.publish(&action("a"), &first, vec![stage], crate::ActionMode::Reuse)?;
    let b = store.publish(&action("b"), &first, vec![], crate::ActionMode::Reuse)?;
    assert_eq!(a.result, b.result);
    assert_ne!(a.action, b.action);
    assert_eq!(store.equivalent_actions(a.result)?.len(), 2);
    assert_eq!(
        store.stats()?,
        CacheStats {
            actions: 2,
            results: 1,
            trees: 0,
            blobs: 1,
            logical_bytes: 6,
            allocated_bytes: allocation::measure(&store.inner.generated_blob_path(object.id))?,
            pending_gc_allocated_bytes: 0,
            pending_gc_blobs: 0,
            pending_gc_bytes: 0
        }
    );

    let diagnostics = store.stage(&b"warning"[..])?;
    let mut second = first;
    second.stderr = Some(diagnostics.reference());
    let c = store.publish(
        &action("c"),
        &second,
        vec![diagnostics],
        crate::ActionMode::Reuse,
    )?;
    assert_ne!(c.result, a.result);
    assert_eq!(
        store.stats()?,
        CacheStats {
            actions: 3,
            results: 2,
            trees: 0,
            blobs: 2,
            logical_bytes: 13,
            allocated_bytes: allocation::measure(&store.inner.generated_blob_path(object.id))?
                + allocation::measure(&store.inner.generated_blob_path(ContentId::of(b"warning")))?,
            pending_gc_allocated_bytes: 0,
            pending_gc_blobs: 0,
            pending_gc_bytes: 0
        }
    );

    let lease = store.lookup(b.action)?.context("missing pinned result")?;
    let another_lease = store.lookup(b.action)?.context("missing second pin")?;
    drop(lease);
    assert_eq!(store.evict(b.action)?, Eviction::Pinned);
    assert_eq!(
        store.evict(a.action)?,
        Eviction::Removed {
            unreferenced_logical_bytes: 0
        }
    );
    assert_eq!(
        store.evict(c.action)?,
        Eviction::Removed {
            unreferenced_logical_bytes: 7
        }
    );
    let mut bytes = Vec::new();
    another_lease
        .open_blob(object.id)?
        .read_to_end(&mut bytes)?;
    assert_eq!(bytes, b"object");
    assert!(another_lease.open_blob(ContentId::of(b"warning")).is_err());
    drop(another_lease);
    assert_eq!(
        store.evict(b.action)?,
        Eviction::Removed {
            unreferenced_logical_bytes: 6
        }
    );
    assert_eq!(store.evict(b.action)?, Eviction::Missing);
    assert_eq!(
        store.stats()?,
        CacheStats {
            actions: 0,
            results: 0,
            trees: 0,
            blobs: 0,
            logical_bytes: 0,
            allocated_bytes: 0,
            pending_gc_allocated_bytes: allocation::measure(
                &store.inner.generated_blob_path(object.id)
            )? + allocation::measure(
                &store.inner.generated_blob_path(ContentId::of(b"warning"))
            )?,
            pending_gc_blobs: 2,
            pending_gc_bytes: 13
        }
    );
    assert!(store.inner.generated_blob_path(object.id).exists());
    verify_final_collection(&store, object)
}

fn verify_final_collection(store: &NativeStore, object: BlobRef) -> Result<()> {
    let gc = store.collect_garbage(1)?;
    assert_eq!(gc.blobs, 1);
    assert_eq!(gc.failed, []);
    let gc = store.collect_garbage(1)?;
    assert_eq!(gc.blobs, 1);
    assert_eq!(gc.failed, []);
    assert_eq!(store.stats()?.pending_gc_bytes, 0);
    assert!(!store.inner.generated_blob_path(object.id).exists());
    Ok(())
}

#[tokio::test]
async fn mixed_result_and_tree_publications_share_one_durable_transaction() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let store = NativeStore::open(dir.path())?;
    let first = store.stage(&b"shared result"[..])?;
    let duplicate = store.stage(&b"shared result"[..])?;
    let tree_blob = store.stage(&b"shared result"[..])?;
    let other = store.stage(&b"conflicting result"[..])?;
    let blob = first.reference();
    let manifest = result(blob);
    let tree = NativeStore::blob_retention_manifest(blob)?;
    let bad = result(BlobRef {
        id: ContentId::of(b"missing"),
        size: 7,
    });
    let (a, tree_lease, invalid, alias, conflict) = tokio::join!(
        store.publish_pinned_async(
            action("a"),
            manifest.clone(),
            vec![first],
            ActionMode::Reuse,
            ()
        ),
        store.publish_tree_pinned_async(tree.clone(), vec![tree_blob], ()),
        store.publish_pinned_async(action("invalid"), bad, Vec::new(), ActionMode::Reuse, ()),
        store.publish_pinned_async(
            action("alias"),
            manifest.clone(),
            vec![duplicate],
            ActionMode::Reuse,
            ()
        ),
        store.publish_pinned_async(
            action("a"),
            result(other.reference()),
            vec![other],
            ActionMode::Reuse,
            ()
        ),
    );
    let (a, tree_lease, alias) = (a?, tree_lease?, alias?);
    assert!(invalid.is_err());
    assert!(conflict.is_err());
    assert_eq!(a.manifest(), &manifest);
    assert_eq!(alias.manifest(), &manifest);
    assert_eq!(tree_lease.manifest(), &tree);
    assert_eq!(
        store
            .inner
            .publication_queue
            .committed_batches
            .load(Ordering::Relaxed),
        1
    );
    assert_eq!(store.stats()?.blobs, 1);
    assert_eq!(store.stats()?.actions, 2);
    assert_eq!(store.stats()?.results, 1);
    // The duplicate action forces the conflicting request into a subsequent
    // batch. It must observe the old result once; the initial batch installs
    // its fresh content without any availability lookup.
    assert_eq!(store.take_reservation_work().probes, 1);
    assert_eq!(store.evict(action("a").key()?)?, Eviction::Pinned);
    Ok(())
}

#[tokio::test]
async fn publication_reuses_resident_checks_only_for_the_current_batch() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let store = NativeStore::open(dir.path())?;
    let stage = store.stage(&b"shared resident content"[..])?;
    let blob = stage.reference();
    let manifest = result(blob);
    store.publish(
        &action("initial"),
        &manifest,
        vec![stage],
        ActionMode::Reuse,
    )?;
    store.take_reservation_work();
    let tree = NativeStore::blob_retention_manifest(blob)?;
    let (a, b, retained) = tokio::join!(
        store.publish_pinned_async(
            action("alias-a"),
            manifest.clone(),
            vec![],
            ActionMode::Reuse,
            ()
        ),
        store.publish_pinned_async(
            action("alias-b"),
            manifest.clone(),
            vec![],
            ActionMode::Reuse,
            ()
        ),
        store.publish_tree_pinned_async(tree, vec![], ()),
    );
    let (a, b, retained) = (a?, b?, retained?);
    assert_eq!(store.take_reservation_work().probes, 1);
    for lease in [&a, &b] {
        let mut bytes = Vec::new();
        lease.open_blob(blob.id)?.read_to_end(&mut bytes)?;
        assert_eq!(bytes, b"shared resident content");
    }
    drop((a, b, retained));
    fs::remove_file(store.inner.generated_blob_path(blob.id))?;
    assert!(
        store
            .publish(&action("next"), &manifest, vec![], ActionMode::Reuse)
            .is_err()
    );
    Ok(())
}

#[tokio::test]
async fn resident_and_rejected_publications_release_caller_resources() -> Result<()> {
    use tokio::{sync::oneshot, time::timeout};
    let dir = tempfile::tempdir()?;
    let store = NativeStore::open(dir.path())?;
    let staged = store.stage(b"resident".as_slice())?;
    let blob = staged.reference();
    let manifest = result(blob);
    let tree = NativeStore::blob_retention_manifest(blob)?;
    let fingerprint = action("resident");
    store.publish(&fingerprint, &manifest, vec![staged], ActionMode::Reuse)?;
    store.publish_tree(&tree, Vec::new())?;
    let missing = BlobRef {
        id: ContentId::of(b"missing"),
        size: 7,
    };
    let invalid_tree = NativeStore::blob_retention_manifest(missing)?;
    let [
        (result_retained, result_release),
        (tree_retained, tree_release),
        (bad_result_retained, bad_result_release),
        (bad_tree_retained, bad_tree_release),
    ] = std::array::from_fn(|_| oneshot::channel::<()>());
    let (result_lease, tree_lease, bad_result, bad_tree) = tokio::join!(
        store.publish_pinned_async(
            fingerprint,
            manifest.clone(),
            Vec::new(),
            ActionMode::Reuse,
            result_retained
        ),
        store.publish_tree_pinned_async(tree.clone(), Vec::new(), tree_retained),
        store.publish_pinned_async(
            action("invalid"),
            result(missing),
            Vec::new(),
            ActionMode::Reuse,
            bad_result_retained
        ),
        store.publish_tree_pinned_async(invalid_tree.clone(), Vec::new(), bad_tree_retained),
    );
    let (result_lease, tree_lease) = (result_lease?, tree_lease?);
    assert_eq!(result_lease.manifest(), &manifest);
    assert_eq!(tree_lease.manifest(), &tree);
    assert!(bad_result.is_err());
    assert!(bad_tree.is_err());
    assert!(store.lookup(action("invalid").key()?)?.is_none());
    assert!(store.lookup_tree(invalid_tree.id()?)?.is_none());
    for release in [
        result_release,
        tree_release,
        bad_result_release,
        bad_tree_release,
    ] {
        assert!(
            timeout(std::time::Duration::from_secs(5), release)
                .await?
                .is_err()
        );
    }
    assert_eq!(store.stats()?.actions, 1);
    assert_eq!(store.stats()?.trees, 1);
    Ok(())
}

#[tokio::test]
async fn resident_roots_reject_modified_staging_in_every_publication_path() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let store = NativeStore::open(dir.path())?;
    let first = store.stage(b"resident".as_slice())?;
    let reference = first.reference();
    let manifest = result(reference);
    let fingerprint = action("resident");
    let tree = NativeStore::blob_retention_manifest(reference)?;
    store.publish(&fingerprint, &manifest, vec![first], ActionMode::Reuse)?;
    store.publish_tree(&tree, Vec::new())?;

    let changed = || -> Result<StagedBlob> {
        let stage = store.stage(b"resident".as_slice())?;
        fs::set_permissions(&stage.path, fs::Permissions::from_mode(0o600))?;
        fs::write(&stage.path, b"modified")?;
        Ok(stage)
    };
    assert!(store.publish_tree(&tree, vec![changed()?]).is_err());
    assert!(
        store
            .publish(&fingerprint, &manifest, vec![changed()?], ActionMode::Reuse)
            .is_err()
    );
    let (bad_tree, bad_verified_tree, bad_result, valid) = tokio::join!(
        store.publish_verified_tree_pinned_async(
            crate::VerifiedOwnerManifest::new(tree.clone())?,
            vec![changed()?],
            ()
        ),
        store.publish_tree_pinned_async(tree.clone(), vec![changed()?], ()),
        store.publish_pinned_async(
            fingerprint.clone(),
            manifest.clone(),
            vec![changed()?],
            ActionMode::Reuse,
            ()
        ),
        store.publish_pinned_async(
            action("alias"),
            manifest.clone(),
            Vec::new(),
            ActionMode::Reuse,
            ()
        ),
    );
    assert!(bad_tree.is_err());
    assert!(bad_verified_tree.is_err());
    assert!(bad_result.is_err());
    let valid = valid?;
    let mut bytes = Vec::new();
    valid.open_blob(reference.id)?.read_to_end(&mut bytes)?;
    assert_eq!(bytes, b"resident");
    assert_eq!(
        store
            .lookup_tree(tree.id()?)?
            .context("resident tree missing")?
            .manifest(),
        &tree
    );
    Ok(())
}

#[tokio::test]
async fn result_batch_resurrects_alias_retired_by_earlier_refresh() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let store = NativeStore::open(dir.path())?;
    let original = store.stage(&b"original result"[..])?;
    let old_blob = original.reference();
    let old = result(old_blob);
    let original_lease =
        store.publish_pinned(&action("old"), &old, vec![original], ActionMode::Reuse)?;
    let replacement = store.stage(&b"replacement result"[..])?;
    let replacement_manifest = result(replacement.reference());
    let (refreshed, new_alias) = tokio::join!(
        store.publish_pinned_async(
            action("old"),
            replacement_manifest.clone(),
            vec![replacement],
            ActionMode::Refresh,
            ()
        ),
        store.publish_pinned_async(
            action("new"),
            old.clone(),
            Vec::new(),
            ActionMode::Reuse,
            ()
        ),
    );
    let (refreshed, new_alias) = (refreshed?, new_alias?);
    assert_eq!(refreshed.manifest(), &replacement_manifest);
    assert_eq!(new_alias.manifest(), &old);
    assert_eq!(original_lease.manifest(), &old);
    assert_eq!(store.stats()?.pending_gc_blobs, 0);
    assert_eq!(
        store
            .inner
            .publication_queue
            .committed_batches
            .load(Ordering::Relaxed),
        1
    );
    let mut bytes = Vec::new();
    original_lease
        .open_blob(old_blob.id)?
        .read_to_end(&mut bytes)?;
    assert_eq!(bytes, b"original result");
    Ok(())
}

#[tokio::test]
async fn repaired_result_prevents_conditional_replacement_in_same_batch() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let store = NativeStore::open(dir.path())?;
    let original = store.stage(&b"original result"[..])?;
    let old_blob = original.reference();
    let old = result(old_blob);
    store.publish_pinned(&action("old"), &old, vec![original], ActionMode::Reuse)?;
    std::fs::remove_file(store.inner.generated_blob_path(old_blob.id))?;
    let repair = store.stage(&b"original result"[..])?;
    let replacement = store.stage(&b"replacement result"[..])?;
    let replacement_manifest = result(replacement.reference());
    let (repaired, replaced) = tokio::join!(
        store.publish_pinned_async(
            action("alias"),
            old.clone(),
            vec![repair],
            ActionMode::Reuse,
            ()
        ),
        store.publish_pinned_async(
            action("old"),
            replacement_manifest,
            vec![replacement],
            ActionMode::Reuse,
            ()
        ),
    );
    assert_eq!(repaired?.manifest(), &old);
    assert!(replaced.is_err());
    assert_eq!(
        store
            .lookup(action("old").key()?)?
            .context("missing repaired result")?
            .manifest(),
        &old
    );
    assert_eq!(store.stats()?.results, 1);
    Ok(())
}

#[tokio::test]
async fn cancelled_result_publication_still_commits_and_releases_admission() -> Result<()> {
    use std::{
        future::{Future, poll_fn},
        task::Poll,
        time::Duration,
    };
    let dir = tempfile::tempdir()?;
    let store = NativeStore::open(dir.path())?;
    let staged = store.stage(&b"cancelled waiter result"[..])?;
    let blob = staged.reference();
    let fingerprint = action("cancelled");
    let key = fingerprint.key()?;
    let published = store.inner.publications.register([blob.id])?;
    let mut future = Box::pin(store.publish_pinned_async(
        fingerprint,
        result(blob),
        vec![staged],
        ActionMode::Reuse,
        (),
    ));
    poll_fn(|cx| {
        assert!(future.as_mut().poll(cx).is_pending());
        Poll::Ready(())
    })
    .await;
    drop(future);
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(5), published.next()).await?,
        BTreeSet::from([blob.id])
    );
    assert_eq!(
        store
            .lookup(key)?
            .context("cancelled publication lost result")?
            .manifest(),
        &result(blob)
    );
    Ok(())
}

#[test]
fn publication_is_idempotent_and_conflicts_are_rejected() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let store = NativeStore::open(dir.path())?;
    let stage = store.stage(&b"first"[..])?;
    let manifest = result(stage.reference());
    let fingerprint = action("same");
    let first = store.publish(
        &fingerprint,
        &manifest,
        vec![stage],
        crate::ActionMode::Reuse,
    )?;
    let duplicate = store.publish(&fingerprint, &manifest, vec![], crate::ActionMode::Reuse)?;
    assert!(first.new_action);
    assert!(!duplicate.new_action);
    assert_eq!(first.result, duplicate.result);
    let other = store.stage(&b"other"[..])?;
    assert!(
        store
            .publish(
                &fingerprint,
                &result(other.reference()),
                vec![other],
                crate::ActionMode::Reuse
            )
            .is_err()
    );
    assert_eq!(store.stats()?.actions, 1);
    assert_eq!(
        store
            .lookup(first.action)?
            .context("missing result")?
            .manifest(),
        &manifest
    );
    Ok(())
}

#[test]
fn incomplete_publication_never_installs_or_exposes_partial_results() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let store = NativeStore::open(dir.path())?;
    let staged = store.stage(&b"available"[..])?;
    let reference = staged.reference();
    let mut manifest = result(reference);
    manifest.stdout = Some(BlobRef {
        id: ContentId::of(b"missing"),
        size: 7,
    });
    let fingerprint = action("incomplete");
    assert!(
        store
            .publish(
                &fingerprint,
                &manifest,
                vec![staged],
                crate::ActionMode::Reuse
            )
            .is_err()
    );
    assert!(!store.inner.generated_blob_path(reference.id).exists());
    assert!(store.lookup(fingerprint.key()?)?.is_none());
    assert_eq!(store.stats()?.blobs, 0);
    Ok(())
}

#[test]
fn closing_store_releases_root_flock_even_with_inherited_descriptor() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let store = NativeStore::open(dir.path())?;
    // A fork/exec in another thread may temporarily keep the original open
    // file description alive. Simulate that without racing a subprocess.
    let Inner {
        _root_lock: lock, ..
    } = &*store.inner;
    let inherited = lock.0.try_clone()?;
    assert!(NativeStore::open(dir.path()).is_err());
    drop(store);
    let reopened = NativeStore::open(dir.path())?;
    assert!(NativeStore::open(dir.path()).is_err());
    drop(inherited);
    drop(reopened);
    Ok(())
}

#[test]
fn reopen_recovers_unindexed_content_and_keeps_committed_results() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let store = NativeStore::open(dir.path())?;
    let stage = store.stage(&b"committed"[..])?;
    let manifest = result(stage.reference());
    let published = store.publish(
        &action("persisted"),
        &manifest,
        vec![stage],
        crate::ActionMode::Reuse,
    )?;
    let orphan = ContentId::of(b"unindexed");
    let orphan_path = store.inner.generated_blob_path(orphan);
    fs::create_dir_all(orphan_path.parent().context("missing parent")?)?;
    fs::write(&orphan_path, b"unindexed")?;
    fs::write(dir.path().join("staging").join("interrupted"), b"partial")?;
    drop(store);

    let reopened = NativeStore::open(dir.path())?;
    assert!(!orphan_path.exists());
    assert_eq!(fs::read_dir(dir.path().join("staging"))?.count(), 0);
    let lease = reopened
        .lookup(published.action)?
        .context("missing persisted result")?;
    assert_eq!(lease.manifest(), &manifest);
    let mut bytes = Vec::new();
    lease
        .open_blob(manifest.outputs["obj"].test_file_blob().id)?
        .read_to_end(&mut bytes)?;
    assert_eq!(bytes, b"committed");
    Ok(())
}

// Exercise a real raw/encoded length collision: a stale raw index used to
// accept the replacement compressed container as a valid logical blob.
fn equal_physical_length_fixture() -> Result<Vec<u8>> {
    for size in 40..128 {
        let bytes = vec![b'x'; size];
        let mut file = tempfile::tempfile()?;
        blob_codec::encode(bytes.as_slice(), &mut file, None)?;
        if file.metadata()?.len() == u64::try_from(size)? {
            return Ok(bytes);
        }
    }
    anyhow::bail!("could not construct a raw/encoded physical length collision")
}

#[test]
fn cross_encoding_repair_is_atomic_for_old_and_new_index_snapshots() -> Result<()> {
    use std::borrow::Cow;
    let bytes = equal_physical_length_fixture()?;
    for old_encoding in [BlobEncoding::Raw, BlobEncoding::ZstdChunks] {
        for pending in [false, true] {
            let dir = crate::store::immediate_allocation_tempdir()?;
            let store = NativeStore::open(dir.path())?;
            let stage = |encoding| match encoding {
                BlobEncoding::Raw => stage_raw(&store, &bytes),
                BlobEncoding::ZstdChunks => store.stage(bytes.as_slice()),
            };
            let old = stage(old_encoding)?;
            let blob = old.reference();
            let manifest = result(blob);
            let fingerprint = action("encoding-repair");
            let published = store.publish(&fingerprint, &manifest, vec![old], ActionMode::Reuse)?;
            // A descriptor obtained before the pathname is unlinked remains usable.
            let (original, original_encoding) = store
                .open_available_physical(blob)?
                .context("missing original representation")?;
            assert_eq!(original_encoding, old_encoding);
            if pending {
                assert!(matches!(
                    store.evict(published.action)?,
                    Eviction::Removed { .. }
                ));
            }
            let old_path = store.inner.physical_blob_path(blob.id, old_encoding);
            fs::remove_file(&old_path)?;
            let new_encoding = match old_encoding {
                BlobEncoding::Raw => BlobEncoding::ZstdChunks,
                BlobEncoding::ZstdChunks => BlobEncoding::Raw,
            };
            let replacement = stage(new_encoding)?;
            assert_eq!(replacement.metadata.len(), blob.size);
            let allocation = replacement.allocated_bytes();
            let new_path = store.inner.physical_blob_path(blob.id, new_encoding);
            let mutation = store.inner.lock_mutations()?;
            let before = store.inner.db.begin_read()?;
            let before_layouts = before.open_table(BLOB_LAYOUTS)?;
            let mut prepared = results::PreparedResult::new(
                &store,
                Cow::Borrowed(&fingerprint),
                Cow::Borrowed(&manifest),
                vec![replacement],
                ActionMode::Reuse,
            )?;
            let mut publication = Publication::default();
            let plan = prepared.preflight(&store, &before, &mut publication)?;
            let write = store.inner.db.begin_write()?;
            prepared.attach(&store, &write, &mut publication, &plan)?;
            assert!(new_path.is_file());
            assert!(!old_path.exists());
            assert!(store.open_available_physical(blob)?.is_none());
            publication.commit(&store.inner, write)?;
            // A snapshot taken before commit must never interpret the
            // replacement file using the previous representation.
            assert!(
                store
                    .inner
                    .open_checked_reader(&before_layouts, blob.id, blob.size)?
                    .is_none()
            );
            let lease = store
                .lookup(published.action)?
                .context("missing repaired result")?;
            assert_eq!(lease.open_physical(blob.id)?.1, new_encoding);
            let stats = store.stats()?;
            assert_eq!(stats.blobs, 1);
            assert_eq!(stats.pending_gc_blobs, 0);
            assert_eq!(stats.allocated_bytes, allocation);
            let mut decoded = Vec::new();
            lease.open_blob(blob.id)?.read_to_end(&mut decoded)?;
            assert_eq!(decoded, bytes);
            let mut retained = Vec::new();
            BlobReader::open(original, original_encoding)?.read_to_end(&mut retained)?;
            assert_eq!(retained, bytes);
            drop(lease);
            drop(before_layouts);
            drop(before);
            drop(mutation);
            assert!(matches!(
                store.evict(published.action)?,
                Eviction::Removed { .. }
            ));
            assert_eq!(store.collect_garbage(8)?.blobs, 1);
            assert!(!new_path.exists());
            assert!(!old_path.exists());
            assert_eq!(store.stats()?.pending_gc_allocated_bytes, 0);
        }
    }
    Ok(())
}

#[test]
fn aborted_cross_encoding_repair_never_adopts_an_uncommitted_representation() -> Result<()> {
    use std::borrow::Cow;
    for interrupted in [false, true] {
        let directory = crate::store::immediate_allocation_tempdir()?;
        let bytes = equal_physical_length_fixture()?;
        let store = NativeStore::open(directory.path())?;
        let raw = stage_raw(&store, &bytes)?;
        let blob = raw.reference();
        let fingerprint = action("aborted-format-switch");
        let manifest = result(blob);
        let published = store.publish(&fingerprint, &manifest, vec![raw], ActionMode::Reuse)?;
        let raw_path = store.inner.physical_blob_path(blob.id, BlobEncoding::Raw);
        let encoded_path = store.inner.encoded_blob_path(blob.id);
        fs::remove_file(&raw_path)?;
        let staged = store.stage(bytes.as_slice())?;
        {
            let _mutation = store.inner.lock_mutations()?;
            let read = store.inner.db.begin_read()?;
            let mut prepared = results::PreparedResult::new(
                &store,
                Cow::Borrowed(&fingerprint),
                Cow::Borrowed(&manifest),
                vec![staged],
                ActionMode::Reuse,
            )?;
            let mut publication = Publication::default();
            let plan = prepared.preflight(&store, &read, &mut publication)?;
            drop(read);
            let write = store.inner.db.begin_write()?;
            prepared.attach(&store, &write, &mut publication, &plan)?;
            assert!(encoded_path.exists());
            if interrupted {
                // Model process loss after directory synchronization but
                // before committing the index; destructors would not run.
                store
                    .inner
                    .sync_publication_directories(&publication.directories)?;
                publication.uncommitted.0.clear();
            }
            drop(write);
            drop(publication);
        }
        assert_eq!(encoded_path.exists(), interrupted);
        assert!(store.open_available_physical(blob)?.is_none());
        drop(store);
        let store = NativeStore::open(directory.path())?;
        assert!(!encoded_path.exists());
        assert_eq!(store.inner.blob_encoding(blob.id)?, BlobEncoding::Raw);
        assert!(store.lookup(published.action)?.is_none());
        assert_eq!(store.stats()?.allocated_bytes, 0);
        let staged = store.stage(bytes.as_slice())?;
        let repaired =
            store.publish_pinned(&fingerprint, &manifest, vec![staged], ActionMode::Reuse)?;
        let mut actual = Vec::new();
        repaired.open_blob(blob.id)?.read_to_end(&mut actual)?;
        assert_eq!(actual, bytes);
    }
    Ok(())
}

#[test]
fn startup_keeps_only_indexed_representations_and_clears_abandoned_seed_staging() -> Result<()> {
    let directory = crate::store::immediate_allocation_tempdir()?;
    let store = NativeStore::open(directory.path())?;
    let raw = stage_raw(&store, b"retained raw bytes")?;
    let encoded = store.stage(b"retained encoded bytes".as_slice())?;
    let pending = stage_raw(&store, b"evicted raw bytes")?;
    let fixtures = [raw.reference(), encoded.reference(), pending.reference()];
    for (index, stage) in [raw, encoded, pending].into_iter().enumerate() {
        let published = store.publish(
            &action(&format!("recovery-{index}")),
            &result(stage.reference()),
            vec![stage],
            ActionMode::Reuse,
        )?;
        if index == 2 {
            store.evict(published.action)?;
        }
    }
    let raw_orphan = store.inner.encoded_blob_path(fixtures[0].id);
    let encoded_orphan = store
        .inner
        .physical_blob_path(fixtures[1].id, BlobEncoding::Raw);
    let pending_path = store
        .inner
        .physical_blob_path(fixtures[2].id, BlobEncoding::Raw);
    let pending_orphan = store.inner.encoded_blob_path(fixtures[2].id);
    for path in [&raw_orphan, &encoded_orphan, &pending_orphan] {
        fs::write(path, b"interrupted alternate")?;
    }
    let staging = store.root().join("staging");
    let abandoned = staging.join("interrupted-seed");
    fs::create_dir(&abandoned)?;
    fs::write(abandoned.join("blob"), b"abandoned hardlink scratch")?;
    drop(store);
    let store = NativeStore::open(directory.path())?;
    for path in [&raw_orphan, &encoded_orphan, &pending_path, &pending_orphan] {
        assert!(!path.exists());
    }
    assert_eq!(fs::read_dir(staging)?.count(), 0);
    for (index, bytes) in [b"retained raw bytes".as_slice(), b"retained encoded bytes"]
        .into_iter()
        .enumerate()
    {
        let lease = store
            .lookup(action(&format!("recovery-{index}")).key()?)?
            .context("selected representation lost during recovery")?;
        let mut actual = Vec::new();
        lease
            .open_blob(fixtures[index].id)?
            .read_to_end(&mut actual)?;
        assert_eq!(actual, bytes);
    }
    assert_eq!(store.stats()?.blobs, 2);
    assert_eq!(store.stats()?.pending_gc_blobs, 0);
    Ok(())
}

#[test]
fn startup_reconciles_changed_and_missing_live_allocations() -> Result<()> {
    let directory = crate::store::immediate_allocation_tempdir()?;
    let store = NativeStore::open(directory.path())?;
    let payloads = [b"unchanged".as_slice(), b"removed", b"expanded", b"retired"];
    let mut refs = Vec::new();
    for (index, bytes) in payloads.iter().enumerate() {
        let stage = stage_raw(&store, bytes)?;
        let blob = stage.reference();
        let published = store.publish(
            &action(&format!("allocation-recovery-{index}")),
            &result(blob),
            vec![stage],
            ActionMode::Reuse,
        )?;
        if index == 3 {
            store.evict(published.action)?;
        }
        refs.push(blob);
    }
    let paths = refs
        .iter()
        .map(|blob| store.inner.physical_blob_path(blob.id, BlobEncoding::Raw))
        .collect::<Vec<_>>();
    drop(store);
    fs::remove_file(&paths[1])?;
    fs::set_permissions(&paths[2], fs::Permissions::from_mode(0o600))?;
    fs::write(&paths[2], vec![0x42; 256 * 1024])?;
    fs::set_permissions(&paths[2], fs::Permissions::from_mode(0o400))?;
    let expected = allocation::measure(&paths[0])? + allocation::measure(&paths[2])?;
    let store = NativeStore::open(directory.path())?;
    assert_eq!(store.stats()?.allocated_bytes, expected);
    assert_eq!(store.stats()?.blobs, 3);
    assert_eq!(store.stats()?.pending_gc_blobs, 0);
    assert_eq!(store.stats()?.pending_gc_allocated_bytes, 0);
    assert!(!paths[3].exists());
    assert!(
        store
            .lookup(action("allocation-recovery-0").key()?)?
            .is_some()
    );
    for (index, blob) in refs.iter().copied().enumerate().take(3).skip(1) {
        let fingerprint = action(&format!("allocation-recovery-{index}"));
        assert!(store.lookup(fingerprint.key()?)?.is_none());
        let stage = stage_raw(&store, payloads[index])?;
        let lease =
            store.publish_pinned(&fingerprint, &result(blob), vec![stage], ActionMode::Reuse)?;
        let mut bytes = Vec::new();
        lease.open_blob(blob.id)?.read_to_end(&mut bytes)?;
        assert_eq!(bytes, payloads[index]);
    }
    let expected = paths[..3]
        .iter()
        .map(|path| allocation::measure(path))
        .collect::<Result<Vec<_>>>()?
        .into_iter()
        .sum::<u64>();
    assert_eq!(store.stats()?.allocated_bytes, expected);
    Ok(())
}

#[test]
fn migration_rejects_legacy_cross_encoding_false_hits() -> Result<()> {
    let directory = crate::store::immediate_allocation_tempdir()?;
    let store = NativeStore::open(directory.path())?;
    let bytes = equal_physical_length_fixture()?;
    let compressed = store.stage(bytes.as_slice())?;
    let physical = fs::read(&compressed.path)?;
    assert_eq!(physical.len(), bytes.len());
    drop(compressed);
    let raw = stage_raw(&store, &bytes)?;
    let encoded = store.stage(physical.as_slice())?;
    let raw_ref = raw.reference();
    let encoded_ref = encoded.reference();
    let raw_action = action("legacy-raw-index");
    let encoded_action = action("legacy-encoded-index");
    store.publish(&raw_action, &result(raw_ref), vec![raw], ActionMode::Reuse)?;
    store.publish(
        &encoded_action,
        &result(encoded_ref),
        vec![encoded],
        ActionMode::Reuse,
    )?;

    // Reproduce both wrong-representation states from the old single path
    // publication protocol. The physical and logical lengths agree, and
    // the encoded object is structurally valid but decodes to the wrong ID.
    let raw_path = store
        .inner
        .physical_blob_path(raw_ref.id, BlobEncoding::Raw);
    let legacy_raw = store.inner.encoded_blob_path(raw_ref.id);
    let legacy_encoded = store.inner.encoded_blob_path(encoded_ref.id);
    fs::remove_file(raw_path)?;
    fs::remove_file(&legacy_encoded)?;
    fs::write(&legacy_raw, &physical)?;
    fs::write(&legacy_encoded, &physical)?;
    for path in [&legacy_raw, &legacy_encoded] {
        fs::set_permissions(path, fs::Permissions::from_mode(0o400))?;
    }
    let write = store.inner.db.begin_write()?;
    write.open_table(STORE_PATH_FORMAT)?.remove(0)?;
    write.commit()?;
    drop(store);

    let store = NativeStore::open(directory.path())?;
    assert!(store.lookup(raw_action.key()?)?.is_none());
    assert!(store.lookup(encoded_action.key()?)?.is_none());
    assert!(!legacy_raw.exists());
    assert!(!legacy_encoded.exists());
    assert_eq!(store.stats()?.allocated_bytes, 0);
    for (fingerprint, blob, expected) in [
        (raw_action, raw_ref, bytes),
        (encoded_action, encoded_ref, physical),
    ] {
        let staged = store.stage_expected(blob, expected.as_slice())?;
        let repaired =
            store.publish_pinned(&fingerprint, &result(blob), vec![staged], ActionMode::Reuse)?;
        let mut actual = Vec::new();
        repaired.open_blob(blob.id)?.read_to_end(&mut actual)?;
        assert_eq!(actual, expected);
    }
    Ok(())
}

#[test]
fn raw_path_migration_resumes_without_invalidating_other_blobs() -> Result<()> {
    let directory = crate::store::immediate_allocation_tempdir()?;
    let store = NativeStore::open(directory.path())?;
    let raw = stage_raw(&store, b"legacy archive")?;
    let moved = stage_raw(&store, b"already migrated archive")?;
    let encoded = store.stage(b"encoded object".as_slice())?;
    let fixtures = [raw.reference(), moved.reference(), encoded.reference()];
    for (index, stage) in [raw, moved, encoded].into_iter().enumerate() {
        let manifest = result(stage.reference());
        store.publish(
            &action(&format!("migration-{index}")),
            &manifest,
            vec![stage],
            ActionMode::Reuse,
        )?;
    }
    let old = store
        .inner
        .physical_blob_path(fixtures[0].id, BlobEncoding::Raw);
    let legacy = store.inner.encoded_blob_path(fixtures[0].id);
    fs::rename(&old, &legacy)?;
    // Simulate an existing store with one completed rename before the
    // migration marker was committed.
    let write = store.inner.db.begin_write()?;
    write.open_table(STORE_PATH_FORMAT)?.remove(0)?;
    write.commit()?;
    drop(store);
    for _ in 0..2 {
        let store = NativeStore::open(directory.path())?;
        assert!(old.is_file());
        assert!(!legacy.exists());
        for (index, expected) in [
            b"legacy archive".as_slice(),
            b"already migrated archive",
            b"encoded object",
        ]
        .into_iter()
        .enumerate()
        {
            let lease = store
                .lookup(action(&format!("migration-{index}")).key()?)?
                .context("migration lost an indexed result")?;
            let mut actual = Vec::new();
            lease
                .open_blob(fixtures[index].id)?
                .read_to_end(&mut actual)?;
            assert_eq!(actual, expected);
        }
    }
    Ok(())
}

#[test]
fn missing_content_is_not_returned_as_a_hit() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let store = NativeStore::open(dir.path())?;
    let stage = store.stage(&b"object"[..])?;
    let object = stage.reference();
    let published = store.publish(
        &action("invalid"),
        &result(object),
        vec![stage],
        crate::ActionMode::Reuse,
    )?;
    fs::remove_file(store.inner.generated_blob_path(object.id))?;
    assert!(store.lookup(published.action)?.is_none());
    assert_eq!(
        store.result_receipt(published.action)?,
        Some(result(object))
    );
    let staged = store.stage_expected(object, &b"object"[..])?;
    let repaired = store.publish_pinned(
        &action("invalid"),
        &result(object),
        vec![staged],
        ActionMode::Reuse,
    )?;
    assert_eq!(repaired.manifest(), &result(object));
    assert_eq!(store.stats()?.logical_bytes, 6);
    drop(repaired);
    assert!(matches!(
        store.evict(published.action)?,
        Eviction::Removed { .. }
    ));
    store.collect_garbage(8)?;
    assert!(store.open_available_blob(object)?.is_none());
    Ok(())
}

#[test]
fn existing_leases_reject_replaced_cas_paths_and_wrong_lengths() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let store = NativeStore::open(dir.path())?;
    let bytes = b"leased content";
    let staged = store.stage(bytes.as_slice())?;
    let blob = staged.reference();
    let result = store.publish_pinned(
        &action("checked-open"),
        &result(blob),
        vec![staged],
        ActionMode::Reuse,
    )?;
    let tree =
        store.publish_tree_pinned(&NativeStore::blob_retention_manifest(blob)?, Vec::new())?;
    let unrelated = store.stage(b"another resident blob".as_slice())?;
    let unrelated_ref = unrelated.reference();
    let unrelated_tree = store.publish_tree_pinned(
        &NativeStore::blob_retention_manifest(unrelated_ref)?,
        vec![unrelated],
    )?;
    for lease in [&*result, &*tree] {
        assert!(lease.open_file(unrelated_ref.id).is_err());
        assert!(lease.open_blob(unrelated_ref.id).is_err());
        assert!(lease.open_physical(unrelated_ref.id).is_err());
    }
    assert!(unrelated_tree.open_decoded(unrelated_ref.id).is_ok());
    let path = store.inner.generated_blob_path(blob.id);
    let backup = dir.path().join("retained-inode");
    fs::rename(&path, &backup)?;
    let reject = || {
        assert!(result.open_file(blob.id).is_err());
        assert!(result.open_blob(blob.id).is_err());
        assert!(result.open_physical(blob.id).is_err());
        assert!(tree.open_file(blob.id).is_err());
        assert!(tree.open_decoded(blob.id).is_err());
        assert!(tree.open_physical(blob.id).is_err());
    };
    // A replacement symlink to the original valid inode is still not
    // an admissible CAS pathname.
    std::os::unix::fs::symlink(&backup, &path)?;
    reject();
    fs::remove_file(&path)?;
    fs::create_dir(&path)?;
    reject();
    fs::remove_dir(&path)?;
    #[cfg(target_os = "linux")]
    {
        use rustix::fs::{CWD, Mode, OFlags, mkfifoat, open};
        mkfifoat(CWD, &path, Mode::RUSR | Mode::WUSR)?;
        // Keep a writer open so even a regressed blocking open returns.
        let writer = open(&path, OFlags::RDWR | OFlags::NONBLOCK, Mode::empty())?;
        reject();
        drop(writer);
        fs::remove_file(&path)?;
    }
    let wrong = store.stage(&b"wrong length"[..])?;
    fs::copy(&wrong.path, &path)?;
    reject();
    fs::remove_file(&path)?;
    fs::rename(&backup, &path)?;
    let mut actual = Vec::new();
    tree.open_decoded(blob.id)?.read_to_end(&mut actual)?;
    assert_eq!(actual, bytes);
    actual.clear();
    result.open_blob(blob.id)?.read_to_end(&mut actual)?;
    assert_eq!(actual, bytes);
    Ok(())
}

// Mutate the existing inode, restoring its immutable mode. The alternate
// payload has valid framing and the same physical and logical length.
fn rewrite_resident_payload(path: &Path, replacement: &[u8]) -> Result<()> {
    let before = fs::metadata(path)?;
    assert_eq!(before.len(), u64::try_from(replacement.len())?);
    fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
    fs::write(path, replacement)?;
    fs::set_permissions(path, fs::Permissions::from_mode(0o400))?;
    assert_eq!(fs::metadata(path)?.ino(), before.ino());
    Ok(())
}

#[test]
fn same_length_resident_corruption_is_a_repairable_miss_for_all_encodings() -> Result<()> {
    for (encoding, bytes, alternate) in [
        (
            BlobEncoding::Raw,
            b"raw archive bytes".to_vec(),
            b"bad archive bytes".to_vec(),
        ),
        (
            BlobEncoding::ZstdChunks,
            b"short object bytes".to_vec(),
            b"wrong object bytes".to_vec(),
        ),
        (
            BlobEncoding::ZstdChunks,
            vec![b'a'; 128 * 1024],
            vec![b'b'; 128 * 1024],
        ),
    ] {
        let directory = crate::store::immediate_allocation_tempdir()?;
        let store = NativeStore::open(directory.path())?;
        let stage = |content: &[u8]| match encoding {
            BlobEncoding::Raw => stage_raw(&store, content),
            BlobEncoding::ZstdChunks => store.stage(content),
        };
        let original = stage(&bytes)?;
        let replacement = stage(&alternate)?;
        let blob = original.reference();
        assert_ne!(replacement.reference().id, blob.id);
        assert_eq!(replacement.reference().size, blob.size);
        let physical = fs::read(&replacement.path)?;
        assert_eq!(original.metadata.len(), u64::try_from(physical.len())?);
        if encoding == BlobEncoding::ZstdChunks {
            if bytes.len() < 100 {
                assert!(
                    original.metadata.len() > blob.size,
                    "fixture must use an uncompressed frame"
                );
            } else {
                assert!(
                    original.metadata.len() < blob.size,
                    "fixture must use compression"
                );
            }
        }
        let mut valid_alternate = BlobReader::open(replacement.open_file()?, encoding)?;
        let mut actual = Vec::new();
        valid_alternate.read_to_end(&mut actual)?;
        assert_eq!(actual, alternate);
        drop(replacement);

        let fingerprint = action("same-length-corruption");
        let manifest = result(blob);
        let lease =
            store.publish_pinned(&fingerprint, &manifest, vec![original], ActionMode::Reuse)?;
        let tree =
            store.publish_tree_pinned(&NativeStore::blob_retention_manifest(blob)?, Vec::new())?;
        let path = store.inner.physical_blob_path(blob.id, encoding);
        rewrite_resident_payload(&path, &physical)?;
        assert!(store.lookup(fingerprint.key()?)?.is_none());
        assert!(store.lookup_tree(tree.id())?.is_none());
        assert!(store.open_available_physical(blob)?.is_none());
        assert!(lease.open_blob(blob.id).is_err());
        assert!(tree.open_physical(blob.id).is_err());
        #[cfg(target_os = "linux")]
        {
            let scratch = crate::store::immediate_allocation_tempdir()?;
            assert!(tree.materialize(scratch.path(), &mut || Ok(())).is_err());
            assert_eq!(fs::read_dir(scratch.path())?.count(), 0);
        }
        let reservation = store.reserve_upload(&manifest)?;
        assert_eq!(reservation.missing(), &[blob]);
        let repair = stage(&bytes)?;
        let repaired =
            store.publish_pinned(&fingerprint, &manifest, vec![repair], ActionMode::Reuse)?;
        actual.clear();
        repaired.open_blob(blob.id)?.read_to_end(&mut actual)?;
        assert_eq!(actual, bytes);
        actual.clear();
        tree.open_blob(blob.id)?.read_to_end(&mut actual)?;
        assert_eq!(actual, bytes);
        assert_eq!(store.stats()?.blobs, 1);
    }
    Ok(())
}

fn wait_until_versions_mature(paths: &[&Path]) -> Result<()> {
    use std::time::Duration;
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let mut mature = true;
        for path in paths {
            mature &= crate::FileVersion::from(&fs::metadata(path)?).is_mature();
        }
        if mature {
            return Ok(());
        }
        ensure!(
            Instant::now() < deadline,
            "CAS fixture timestamps did not mature"
        );
        thread::sleep(Duration::from_millis(100));
    }
}

#[test]
fn racing_link_metadata_changes_reverify_the_opened_inode() -> Result<()> {
    for encoding in [BlobEncoding::Raw, BlobEncoding::ZstdChunks] {
        let directory = crate::store::immediate_allocation_tempdir()?;
        let store = NativeStore::open(&directory.path().join("store"))?;
        let bytes = b"immutable fixture content";
        let alternate = b"corrupted fixture content";
        let stage = |content: &[u8]| match encoding {
            BlobEncoding::Raw => stage_raw(&store, content),
            BlobEncoding::ZstdChunks => store.stage(content),
        };
        let original = stage(bytes)?;
        let physical = fs::read(&original.path)?;
        let blob = original.reference();
        let other = stage(alternate)?;
        let corrupt = fs::read(&other.path)?;
        assert_eq!(physical.len(), corrupt.len());
        drop(other);
        let tree = store
            .publish_tree_pinned(&NativeStore::blob_retention_manifest(blob)?, vec![original])?;
        let path = store.inner.physical_blob_path(blob.id, encoding);
        let alias = directory.path().join("worker-alias");

        // Exercise both a freshly observed inode and a mature memoized one.
        for mature in [false, true] {
            if mature {
                wait_until_versions_mature(&[&path])?;
                assert!(store.lookup_tree(tree.id())?.is_some());
            }
            let file = File::open(&path)?;
            let observed = file.metadata()?;
            if mature {
                fs::remove_file(&alias)?;
            } else {
                fs::hard_link(&path, &alias)?;
            }
            assert_ne!(observed.nlink(), file.metadata()?.nlink());
            let mut reader = store
                .inner
                .verify_opened_inode(file, observed, encoding, blob)?
                .context("valid immutable content was lost after a link change")?;
            let mut actual = Vec::new();
            reader.read_to_end(&mut actual)?;
            assert_eq!(actual, bytes);
        }

        // A metadata change is not permission to ignore corruption.
        let file = File::open(&path)?;
        let observed = file.metadata()?;
        fs::hard_link(&path, &alias)?;
        rewrite_resident_payload(&path, &corrupt)?;
        assert!(
            store
                .inner
                .verify_opened_inode(file, observed, encoding, blob)?
                .is_none()
        );

        // The layout itself may have been observed before a racing resize.
        // Rebuild it on the same descriptor; never reuse an old frame index.
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600))?;
        fs::write(&path, [])?;
        fs::set_permissions(&path, fs::Permissions::from_mode(0o400))?;
        let file = File::open(&path)?;
        let observed = file.metadata()?;
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600))?;
        fs::write(&path, &physical)?;
        fs::set_permissions(&path, fs::Permissions::from_mode(0o400))?;
        let mut reader = store
            .inner
            .verify_opened_inode(file, observed, encoding, blob)?
            .context("valid repaired inode did not reopen after stale layout")?;
        let mut actual = Vec::new();
        reader.read_to_end(&mut actual)?;
        assert_eq!(actual, bytes);
    }
    Ok(())
}

#[test]
fn mature_attestations_survive_restart_and_shared_inode_mutations_invalidate_both_stores()
-> Result<()> {
    let directory = tempfile::tempdir()?;
    let source_path = directory.path().join("source");
    let seed_path = directory.path().join("seed");
    let bytes = vec![b'a'; 128 * 1024];
    let alternate = vec![b'b'; bytes.len()];
    let source = NativeStore::open(&source_path)?;
    let seed = NativeStore::open(&seed_path)?;
    let staged = source.stage(bytes.as_slice())?;
    let blob = staged.reference();
    let tree = NativeStore::blob_retention_manifest(blob)?;
    let lease = source.publish_tree_pinned(&tree, vec![staged])?;
    assert_eq!(seed.seed_input_tree(&source, lease.id())?, lease.id());
    let id = lease.id();
    let first = source.inner.generated_blob_path(blob.id);
    let second = seed.inner.generated_blob_path(blob.id);
    assert_eq!(fs::metadata(&first)?.ino(), fs::metadata(&second)?.ino());

    wait_until_versions_mature(&[&first, &second])?;
    for store in [&source, &seed] {
        let mut actual = Vec::new();
        store
            .open_available_blob(blob)?
            .context("missing seeded content")?
            .read_to_end(&mut actual)?;
        assert_eq!(actual, bytes);
        store.maintain_space()?;
        let read = store.inner.db.begin_read()?;
        assert!(
            read.open_table(integrity::ATTESTATIONS)?
                .get(&blob.id.0)?
                .is_some()
        );
    }
    drop(lease);
    drop(source);
    drop(seed);
    let source = NativeStore::open(&source_path)?;
    let seed = NativeStore::open(&seed_path)?;
    for store in [&source, &seed] {
        assert!(store.lookup_tree(id)?.is_some());
        // A persisted mature verification avoids a new content hash and
        // does not generate another checkpoint on ordinary reuse.
        assert!(!store.inner.integrity.checkpoint_due(true));
    }

    let replacement = source.stage(alternate.as_slice())?;
    let physical = fs::read(&replacement.path)?;
    drop(replacement);
    rewrite_resident_payload(&first, &physical)?;
    for store in [&source, &seed] {
        assert!(store.lookup_tree(id)?.is_none());
        assert!(store.open_available_blob(blob)?.is_none());
    }
    let repair = source.stage(bytes.as_slice())?;
    source.publish_tree(&tree, vec![repair])?;
    assert!(source.lookup_tree(id)?.is_some());
    assert!(
        seed.lookup_tree(id)?.is_none(),
        "repair must replace the inode, not modify a shared hardlink"
    );
    let repair = seed.stage(bytes.as_slice())?;
    seed.publish_tree(&tree, vec![repair])?;
    for store in [&source, &seed] {
        let mut actual = Vec::new();
        store
            .lookup_tree(id)?
            .context("repaired tree missing")?
            .open_blob(blob.id)?
            .read_to_end(&mut actual)?;
        assert_eq!(actual, bytes);
        assert!(matches!(store.evict_tree(id)?, Eviction::Removed { .. }));
        assert_eq!(store.collect_garbage(8)?.blobs, 1);
        let read = store.inner.db.begin_read()?;
        assert!(
            read.open_table(integrity::ATTESTATIONS)?
                .get(&blob.id.0)?
                .is_none()
        );
    }
    Ok(())
}

#[test]
fn fresh_verified_version_does_not_age_into_a_trusted_hit() -> Result<()> {
    let directory = tempfile::tempdir()?;
    let store = NativeStore::open(directory.path())?;
    let staged = stage_raw(&store, b"original raw")?;
    let blob = staged.reference();
    let fingerprint = action("fresh-version");
    store.publish(&fingerprint, &result(blob), vec![staged], ActionMode::Reuse)?;
    let path = store.inner.physical_blob_path(blob.id, BlobEncoding::Raw);
    // Refresh ctime immediately before the observation; a fresh verification
    // may authorize this open but not a future reuse of the same version.
    fs::set_permissions(&path, fs::Permissions::from_mode(0o600))?;
    fs::set_permissions(&path, fs::Permissions::from_mode(0o400))?;
    assert!(!crate::FileVersion::from(&fs::metadata(&path)?).is_mature());
    assert!(store.lookup(fingerprint.key()?)?.is_some());
    store.maintain_space()?;
    {
        let read = store.inner.db.begin_read()?;
        assert!(
            read.open_table(integrity::ATTESTATIONS)?
                .get(&blob.id.0)?
                .is_none()
        );
    }
    rewrite_resident_payload(&path, b"modified raw")?;
    wait_until_versions_mature(&[&path])?;
    assert!(store.lookup(fingerprint.key()?)?.is_none());
    let repair = stage_raw(&store, b"original raw")?;
    let repaired =
        store.publish_pinned(&fingerprint, &result(blob), vec![repair], ActionMode::Reuse)?;
    let mut actual = Vec::new();
    repaired.open_blob(blob.id)?.read_to_end(&mut actual)?;
    assert_eq!(actual, b"original raw");
    Ok(())
}

#[test]
fn foreign_staged_content_is_rejected_and_keeps_owner_alive() -> Result<()> {
    let first_dir = tempfile::tempdir()?;
    let second_dir = tempfile::tempdir()?;
    let first = NativeStore::open(first_dir.path())?;
    let second = NativeStore::open(second_dir.path())?;
    let staged = first.stage(&b"contents"[..])?;
    let manifest = result(staged.reference());
    drop(first);
    assert!(NativeStore::open(first_dir.path()).is_err());
    assert!(
        second
            .publish(
                &action("foreign"),
                &manifest,
                vec![staged],
                crate::ActionMode::Reuse
            )
            .is_err()
    );
    assert!(NativeStore::open(first_dir.path()).is_ok());
    Ok(())
}

#[test]
fn concurrent_publishers_share_content_and_result() -> Result<()> {
    let dir = crate::store::immediate_allocation_tempdir()?;
    let store = NativeStore::open(dir.path())?;
    let barrier = Barrier::new(4);
    thread::scope(|scope| -> Result<()> {
        let handles: Vec<_> = (0..4)
            .map(|index| {
                let store = &store;
                let barrier = &barrier;
                scope.spawn(move || -> Result<Published> {
                    let staged = store.stage(&b"identical"[..])?;
                    let manifest = result(staged.reference());
                    barrier.wait();
                    store.publish(
                        &action(&index.to_string()),
                        &manifest,
                        vec![staged],
                        crate::ActionMode::Reuse,
                    )
                })
            })
            .collect();
        for handle in handles {
            handle.join().map_err(|_| anyhow!("publisher panicked"))??;
        }
        Ok(())
    })?;
    assert_eq!(
        store.stats()?,
        CacheStats {
            actions: 4,
            results: 1,
            trees: 0,
            blobs: 1,
            logical_bytes: 9,
            allocated_bytes: allocation::measure(
                &store.inner.generated_blob_path(ContentId::of(b"identical"))
            )?,
            pending_gc_allocated_bytes: 0,
            pending_gc_blobs: 0,
            pending_gc_bytes: 0
        }
    );
    Ok(())
}

#[test]
fn negotiated_content_survives_eviction_and_is_reused_without_upload() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let store = NativeStore::open(dir.path())?;
    let stage = store.stage(&b"shared"[..])?;
    let manifest = result(stage.reference());
    let before = store.reserve_upload(&manifest)?;
    assert_eq!(before.missing(), &[stage.reference()]);
    drop(before);
    let first = store.publish(
        &action("first"),
        &manifest,
        vec![stage],
        crate::ActionMode::Reuse,
    )?;

    let reserved = store.reserve_upload(&manifest)?;
    assert_eq!(reserved.missing(), []);
    assert_eq!(
        store.evict(first.action)?,
        Eviction::Removed {
            unreferenced_logical_bytes: 6
        }
    );
    assert_eq!(store.stats()?.pending_gc_bytes, 6);
    assert_eq!(store.collect_garbage(32)?.blobs, 0);
    let second = store.publish(
        &action("second"),
        &manifest,
        vec![],
        crate::ActionMode::Reuse,
    )?;
    assert_eq!(first.result, second.result);
    assert_eq!(store.stats()?.pending_gc_bytes, 0);
    assert_eq!(store.stats()?.logical_bytes, 6);
    drop(reserved);
    assert_eq!(
        store.evict(second.action)?,
        Eviction::Removed {
            unreferenced_logical_bytes: 6
        }
    );
    assert_eq!(store.collect_garbage(32)?.logical_bytes, 6);
    Ok(())
}

#[test]
fn expected_upload_validates_digest_and_bounds_input() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let store = NativeStore::open(dir.path())?;
    let expected = BlobRef {
        id: ContentId::of(b"abc"),
        size: 3,
    };
    assert!(store.stage_expected(expected, &b"ab"[..]).is_err());
    assert!(store.stage_expected(expected, &b"xyz"[..]).is_err());
    assert!(store.stage_expected(expected, io::repeat(b'a')).is_err());
    let staged = store.stage_expected(expected, &b"abc"[..])?;
    assert_eq!(staged.reference(), expected);
    Ok(())
}

#[test]
fn restart_reclaims_pending_garbage_including_empty_files() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let store = NativeStore::open(dir.path())?;
    let stage = store.stage(&b""[..])?;
    let content = stage.reference();
    let published = store.publish(
        &action("empty"),
        &result(content),
        vec![stage],
        crate::ActionMode::Reuse,
    )?;
    assert_eq!(
        store.evict(published.action)?,
        Eviction::Removed {
            unreferenced_logical_bytes: 0
        }
    );
    assert_eq!(store.stats()?.pending_gc_blobs, 1);
    let path = store.inner.generated_blob_path(content.id);
    assert!(path.exists());
    drop(store);
    let store = NativeStore::open(dir.path())?;
    assert_eq!(store.stats()?.pending_gc_blobs, 0);
    assert!(!path.exists());
    Ok(())
}

#[test]
fn malformed_physical_payloads_are_repaired_for_live_and_pending_content() -> Result<()> {
    for pending in [false, true] {
        let dir = crate::store::immediate_allocation_tempdir()?;
        let store = NativeStore::open(dir.path())?;
        let bytes = b"repair this exact content";
        let stage = store.stage(bytes.as_slice())?;
        let blob = stage.reference();
        let fingerprint = action("original");
        let manifest = result(blob);
        let published = store.publish(&fingerprint, &manifest, vec![stage], ActionMode::Reuse)?;
        if pending {
            assert!(matches!(
                store.evict(published.action)?,
                Eviction::Removed { .. }
            ));
        }
        let path = store.inner.encoded_blob_path(blob.id);
        let mut bad_frame = fs::read(&path)?;
        // Keep the valid header but invalidate the first chunk width.
        bad_frame[32..36].fill(0);
        for corruption in [b"short".to_vec(), vec![0u8; 64], bad_frame] {
            fs::remove_file(&path)?;
            fs::write(&path, corruption)?;
            fs::set_permissions(&path, fs::Permissions::from_mode(0o400))?;
            assert!(store.lookup(published.action)?.is_none());
            assert!(store.open_available_blob(blob)?.is_none());
            let reservation = store.reserve_upload(&manifest)?;
            assert_eq!(reservation.missing(), &[blob]);
            let stage = store.stage_expected(blob, bytes.as_slice())?;
            let repaired =
                store.publish_pinned(&fingerprint, &manifest, vec![stage], ActionMode::Reuse)?;
            let mut actual = Vec::new();
            repaired.open_blob(blob.id)?.read_to_end(&mut actual)?;
            assert_eq!(actual, bytes);
            drop(repaired);
            if pending {
                assert!(matches!(
                    store.evict(published.action)?,
                    Eviction::Removed { .. }
                ));
            }
        }
        let stats = store.stats()?;
        assert_eq!(stats.pending_gc_blobs, u64::from(pending));
    }
    Ok(())
}

#[test]
fn pending_publication_does_not_ignore_invalid_index_encoding() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let store = NativeStore::open(dir.path())?;
    let bytes = b"pending indexed content";
    let stage = store.stage(bytes.as_slice())?;
    let blob = stage.reference();
    let fingerprint = action("pending-index");
    let manifest = result(blob);
    let published = store.publish(&fingerprint, &manifest, vec![stage], ActionMode::Reuse)?;
    store.evict(published.action)?;
    let write = store.inner.db.begin_write()?;
    write
        .open_table(BLOB_LAYOUTS)?
        .insert(&blob.id.0, u8::MAX)?;
    write.commit()?;
    for remove in [false, true] {
        if remove {
            fs::remove_file(store.inner.generated_blob_path(blob.id))?;
        }
        let stage = store.stage_expected(blob, bytes.as_slice())?;
        assert!(
            store
                .publish_pinned(&fingerprint, &manifest, vec![stage], ActionMode::Reuse)
                .is_err()
        );
        assert_eq!(store.stats()?.pending_gc_blobs, 1);
        assert!(store.lookup(published.action)?.is_none());
    }
    Ok(())
}

#[test]
fn physically_missing_pending_blob_can_be_repaired_before_gc() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let store = NativeStore::open(dir.path())?;
    let staged = store.stage(&b"pending repair"[..])?;
    let blob = staged.reference();
    let published = store.publish(
        &action("old"),
        &result(blob),
        vec![staged],
        ActionMode::Reuse,
    )?;
    store.evict(published.action)?;
    fs::remove_file(store.inner.generated_blob_path(blob.id))?;
    let staged = store.stage_expected(blob, &b"pending repair"[..])?;
    let new = store.publish_pinned(
        &action("new"),
        &result(blob),
        vec![staged],
        ActionMode::Reuse,
    )?;
    assert_eq!(new.manifest(), &result(blob));
    assert_eq!(store.stats()?.pending_gc_blobs, 0);
    assert_eq!(store.stats()?.logical_bytes, blob.size);
    Ok(())
}

#[test]
fn garbage_collection_failures_remain_queued() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let store = NativeStore::open(dir.path())?;
    let stage = store.stage(&b"data"[..])?;
    let content = stage.reference();
    let published = store.publish(
        &action("remove"),
        &result(content),
        vec![stage],
        crate::ActionMode::Reuse,
    )?;
    store.evict(published.action)?;
    let path = store.inner.generated_blob_path(content.id);
    fs::remove_file(&path)?;
    fs::create_dir(&path)?;
    let failed = store.collect_garbage(1)?;
    assert_eq!(failed.failed, vec![content.id]);
    assert_eq!(store.eviction_regret()?.collected_blobs, 0);
    assert_eq!(store.eviction_regret()?.retained_witnesses, 0);
    assert_eq!(store.stats()?.pending_gc_bytes, 4);
    fs::remove_dir(&path)?;
    assert_eq!(store.collect_garbage(1)?.logical_bytes, 4);
    assert_eq!(store.stats()?.pending_gc_bytes, 0);
    assert_eq!(store.eviction_regret()?.collected_blobs, 1);
    assert_eq!(store.eviction_regret()?.retained_witnesses, 1);
    Ok(())
}

#[test]
fn garbage_collection_reclaims_healthy_members_of_a_partially_failed_shard() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let store = NativeStore::open(dir.path())?;
    // Three distinct payloads with the same digest prefix are guaranteed
    // within 513 observations. Stage only the selected three.
    let mut by_shard = BTreeMap::<u8, Vec<[u8; 8]>>::new();
    let payloads = (0_u64..=512)
        .find_map(|value| {
            let bytes = value.to_le_bytes();
            let candidates = by_shard.entry(ContentId::of(&bytes).0[0]).or_default();
            candidates.push(bytes);
            (candidates.len() == 3).then(|| std::mem::take(candidates))
        })
        .context("missing same-shard payloads")?;
    let mut contents = Vec::new();
    for (index, bytes) in payloads.iter().enumerate() {
        let stage = store.stage(bytes.as_slice())?;
        let blob = stage.reference();
        let published = store.publish(
            &action(&format!("gc-member-{index}")),
            &result(blob),
            vec![stage],
            ActionMode::Reuse,
        )?;
        store.evict(published.action)?;
        contents.push(blob);
    }
    let damaged = contents[0];
    let path = store.inner.generated_blob_path(damaged.id);
    fs::remove_file(&path)?;
    fs::create_dir(&path)?;
    let reclaimed = store.collect_garbage(contents.len())?;
    assert_eq!(reclaimed.blobs, 2);
    assert_eq!(reclaimed.logical_bytes, 16);
    assert_eq!(reclaimed.failed, [damaged.id]);
    assert_eq!(store.stats()?.pending_gc_bytes, damaged.size);
    for blob in &contents[1..] {
        assert!(!store.inner.generated_blob_path(blob.id).exists());
    }
    fs::remove_dir(&path)?;
    assert_eq!(store.collect_garbage(1)?.logical_bytes, damaged.size);
    assert_eq!(store.stats()?.pending_gc_blobs, 0);
    Ok(())
}

#[test]
fn garbage_collection_reclaims_pending_blobs_after_shard_disappears() -> Result<()> {
    for restart in [false, true] {
        let dir = tempfile::tempdir()?;
        let store = NativeStore::open(dir.path())?;
        let stage = store.stage(&b"data"[..])?;
        let content = stage.reference();
        let published = store.publish(
            &action("remove-shard"),
            &result(content),
            vec![stage],
            crate::ActionMode::Reuse,
        )?;
        store.evict(published.action)?;
        let path = store.inner.generated_blob_path(content.id);
        fs::remove_dir_all(path.parent().context("missing shard parent")?)?;
        let store = if restart {
            drop(store);
            NativeStore::open(dir.path())?
        } else {
            assert_eq!(store.collect_garbage(1)?.logical_bytes, content.size);
            store
        };
        assert_eq!(store.stats()?.pending_gc_blobs, 0);
        let stage = store.stage(&b"data"[..])?;
        store.publish(
            &action("republish"),
            &result(content),
            vec![stage],
            crate::ActionMode::Reuse,
        )?;
        assert!(path.is_file());
    }
    Ok(())
}

#[test]
fn opening_a_nonempty_unowned_directory_is_rejected() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("unrelated");
    fs::write(&path, b"keep me")?;
    assert!(NativeStore::open(dir.path()).is_err());
    assert_eq!(fs::read(&path)?, b"keep me");
    Ok(())
}

#[test]
fn garbage_candidates_are_rechecked_after_resurrection_and_new_reservations() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let store = NativeStore::open(dir.path())?;
    let stage = store.stage(&b"pending content"[..])?;
    let blob = stage.reference();
    let fingerprint = action("gc");
    let manifest = result(blob);
    let key = store
        .publish(&fingerprint, &manifest, vec![stage], ActionMode::Reuse)?
        .action;
    assert!(matches!(store.evict(key)?, Eviction::Removed { .. }));
    let selection = store.select_garbage(8)?;
    assert_eq!(selection, vec![blob.id]);
    let reservation = store.reserve_blobs(&BTreeMap::from([(blob.id, blob.size)]))?;
    assert_eq!(reservation.missing(), []);
    assert_eq!(store.collect_selected_garbage(selection.clone())?.blobs, 0);
    // A fully pinned pending queue can be inspected without mutation exclusion.
    let mutation = store.inner.lock_mutations()?;
    let collected = thread::scope(|scope| -> Result<_> {
        let (send, receive) = std::sync::mpsc::channel();
        let store = &store;
        let worker = scope.spawn(move || send.send(store.collect_garbage(8)));
        let observed = receive.recv_timeout(std::time::Duration::from_secs(2));
        drop(mutation);
        worker.join().map_err(|_| anyhow!("GC reader panicked"))??;
        observed?
    })?;
    assert_eq!(collected.blobs, 0);
    store.publish(&fingerprint, &manifest, Vec::new(), ActionMode::Reuse)?;
    drop(reservation);
    assert_eq!(store.collect_selected_garbage(selection)?.blobs, 0);
    assert!(store.lookup(key)?.is_some());
    assert!(matches!(store.evict(key)?, Eviction::Removed { .. }));
    assert_eq!(store.collect_garbage(8)?.blobs, 1);
    Ok(())
}

#[tokio::test]
async fn refreshed_upload_keeps_old_and_new_content_pinned_until_publication() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let store = NativeStore::open(&dir.path().join("store"))?;
    let foreign = NativeStore::open(&dir.path().join("foreign"))?;
    let mut keys = Vec::new();
    let mut refs = Vec::new();
    for bytes in [b"old".as_slice(), b"new", b"later"] {
        refs.push(BlobRef {
            id: ContentId::of(bytes),
            size: bytes.len() as u64,
        });
    }
    let publish = |name, blob: BlobRef, bytes: &[u8]| -> Result<ActionKey> {
        Ok(store
            .publish(
                &action(name),
                &result(blob),
                vec![store.stage_expected(blob, bytes)?],
                ActionMode::Reuse,
            )?
            .action)
    };
    keys.push(publish("old", refs[0], b"old")?);
    let closure = refs.iter().map(|blob| (blob.id, blob.size)).collect();
    let reservation = store.reserve_blobs(&closure)?;
    assert_eq!(reservation.missing().len(), 2);
    assert!(matches!(store.evict(keys[0])?, Eviction::Removed { .. }));
    keys.push(publish("new", refs[1], b"new")?);
    let reservation = store.refresh_upload(reservation).await?;
    assert_eq!(reservation.missing(), &[refs[2]]);
    assert!(matches!(store.evict(keys[1])?, Eviction::Removed { .. }));
    assert_eq!(store.collect_garbage(8)?.blobs, 0);
    keys.push(publish("later", refs[2], b"later")?);
    let reservation = store.refresh_upload(reservation).await?;
    assert_eq!(reservation.missing(), []);
    assert!(matches!(store.evict(keys[2])?, Eviction::Removed { .. }));
    let reservation = store.refresh_upload(reservation).await?;
    assert_eq!(store.collect_garbage(8)?.blobs, 0);
    assert!(foreign.refresh_upload(reservation).await.is_err());
    assert_eq!(store.collect_garbage(8)?.blobs, 3);
    Ok(())
}

#[test]
fn root_eviction_claim_excludes_only_its_target_and_releases_on_abort() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let store = NativeStore::open(dir.path())?;
    let stage = store.stage(&b"evicted content"[..])?;
    let blob = stage.reference();
    let target = store
        .publish(
            &action("target"),
            &result(blob),
            vec![stage],
            ActionMode::Reuse,
        )?
        .action;
    let unrelated = store
        .publish(
            &action("other"),
            &result(blob),
            Vec::new(),
            ActionMode::Reuse,
        )?
        .action;
    let claim = store
        .inner
        .claim_eviction(space::Root::Action(target))?
        .context("missing eviction claim")?;
    let (other, reserved) = thread::scope(|scope| -> Result<_> {
        let (send, receive) = std::sync::mpsc::channel();
        let store = &store;
        let worker = scope.spawn(move || {
            send.send((|| -> Result<_> {
                ensure!(
                    store.lookup(target)?.is_none(),
                    "evicting action still admits readers"
                );
                let other = store
                    .lookup(unrelated)?
                    .context("unrelated result missing")?;
                let reservation = store.reserve_blobs(&BTreeMap::from([(blob.id, blob.size)]))?;
                Ok((other, reservation))
            })())
            .map_err(|_| anyhow!("eviction reader receiver disconnected"))
        });
        let observed = receive.recv_timeout(std::time::Duration::from_secs(2));
        drop(claim);
        worker
            .join()
            .map_err(|_| anyhow!("eviction reader panicked"))??;
        observed?
    })?;
    assert_eq!(reserved.missing(), []);
    assert!(store.lookup(target)?.is_some());
    assert_eq!(store.evict(unrelated)?, Eviction::Pinned);
    assert!(matches!(store.evict(target)?, Eviction::Removed { .. }));
    drop(other);
    assert!(matches!(store.evict(unrelated)?, Eviction::Removed { .. }));
    assert_eq!(store.collect_garbage(8)?.blobs, 0);
    drop(reserved);
    assert_eq!(store.collect_garbage(8)?.blobs, 1);
    Ok(())
}

#[test]
fn result_eviction_claim_blocks_all_aliases_but_not_unrelated_results() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let store = NativeStore::open(dir.path())?;
    let staged = store.stage(&b"shared result"[..])?;
    let blob = staged.reference();
    let manifest = result(blob);
    let id = manifest.id()?;
    let a = store
        .publish(&action("a"), &manifest, vec![staged], ActionMode::Reuse)?
        .action;
    let b = store
        .publish(&action("b"), &manifest, vec![], ActionMode::Reuse)?
        .action;
    let mut other = manifest;
    other.stderr = Some(blob);
    let c = store
        .publish(&action("c"), &other, vec![], ActionMode::Reuse)?
        .action;

    let claim = store
        .inner
        .claim_eviction(space::Root::Result(id))?
        .context("missing result eviction claim")?;
    thread::scope(|scope| -> Result<()> {
        let (send, receive) = std::sync::mpsc::channel();
        let store = &store;
        let worker = scope.spawn(move || {
            send.send((|| -> Result<()> {
                assert!(store.lookup(a)?.is_none());
                assert!(store.lookup(b)?.is_none());
                assert!(store.lookup(c)?.is_some());
                Ok(())
            })())
            .map_err(|_| anyhow!("result eviction reader disconnected"))
        });
        let observed = receive.recv_timeout(std::time::Duration::from_secs(2));
        drop(claim);
        worker
            .join()
            .map_err(|_| anyhow!("result eviction reader panicked"))??;
        observed?
    })?;

    assert!(store.lookup(a)?.is_some());
    assert!(store.lookup(b)?.is_some());
    // The shared physical blob is still owned by C after the group is gone.
    assert_eq!(
        store.evict_result(id)?,
        (
            Eviction::Removed {
                unreferenced_logical_bytes: 0
            },
            2
        )
    );
    assert!(store.lookup(a)?.is_none());
    assert!(store.lookup(b)?.is_none());
    assert!(store.lookup(c)?.is_some());
    assert_eq!(store.collect_garbage(8)?.blobs, 0);
    assert_eq!(store.stats()?.actions, 1);
    Ok(())
}

#[test]
fn alias_and_result_evictions_share_receipt_policy_without_retiring_shared_content() -> Result<()> {
    for history_limit in [0, 64 * 1024] {
        let dir = tempfile::tempdir()?;
        let store = NativeStore::open(dir.path())?;
        store.enable_result_history(history_limit)?;
        let staged = store.stage(&b"shared with a tree"[..])?;
        let blob = staged.reference();
        let tree =
            store.publish_tree(&NativeStore::blob_retention_manifest(blob)?, vec![staged])?;
        let manifest = result(blob);
        let id = manifest.id()?;
        let actions = ["a", "b", "c"].map(action);
        for fingerprint in &actions {
            store.publish(fingerprint, &manifest, vec![], ActionMode::Reuse)?;
        }
        let first = actions[0].key()?;
        assert_eq!(
            store.evict(first)?,
            Eviction::Removed {
                unreferenced_logical_bytes: 0
            }
        );
        assert!(store.lookup(first)?.is_none());
        assert_eq!(store.result_receipt(first)?.is_some(), history_limit != 0);
        let second = actions[1].key()?;
        let pin = store
            .lookup(second)?
            .context("other alias must remain available")?;
        assert_eq!(store.evict_result(id)?, (Eviction::Pinned, 0));
        drop(pin);
        assert_eq!(
            store.evict_result(id)?,
            (
                Eviction::Removed {
                    unreferenced_logical_bytes: 0
                },
                2
            )
        );
        for fingerprint in &actions {
            let key = fingerprint.key()?;
            assert!(store.lookup(key)?.is_none());
            assert_eq!(store.result_receipt(key)?.is_some(), history_limit != 0);
        }
        assert_eq!(store.collect_garbage(8)?.blobs, 0);
        assert_eq!(
            store.evict_tree(tree)?,
            Eviction::Removed {
                unreferenced_logical_bytes: blob.size
            }
        );
        assert_eq!(store.collect_garbage(8)?.blobs, 1);
    }
    Ok(())
}

#[test]
fn stale_action_snapshot_cannot_pin_content_retired_by_refresh_or_eviction() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let store = NativeStore::open(dir.path())?;
    let old = store.stage(&b"old"[..])?;
    let manifest = result(old.reference());
    let fingerprint = action("refresh");
    let key = store
        .publish(&fingerprint, &manifest, vec![old], ActionMode::Reuse)?
        .action;
    let encoded = {
        let read = store.inner.db.begin_read()?;
        let actions = read.open_table(ACTIONS)?;
        let record = actions.get(&key.0)?.context("missing action")?;
        record.value().to_vec()
    };
    let replacement = store.stage(&b"replacement"[..])?;
    let updated = result(replacement.reference());
    store.publish(
        &fingerprint,
        &updated,
        vec![replacement],
        ActionMode::Refresh,
    )?;
    assert_eq!(store.collect_garbage(8)?.blobs, 1);
    assert!(matches!(
        store.pin_current_result(
            key,
            &encoded,
            manifest.id()?,
            &mut Some(ResultSnapshot {
                manifest: manifest.clone(),
                blobs: manifest.blobs()?
            })
        )?,
        ResultPin::Changed
    ));
    assert_eq!(
        store
            .lookup(key)?
            .context("missing refreshed result")?
            .manifest(),
        &updated
    );
    assert!(matches!(store.evict(key)?, Eviction::Removed { .. }));
    assert!(matches!(
        store.pin_current_result(
            key,
            &encoded,
            manifest.id()?,
            &mut Some(ResultSnapshot {
                manifest: manifest.clone(),
                blobs: manifest.blobs()?
            })
        )?,
        ResultPin::Missing
    ));
    assert_eq!(store.collect_garbage(8)?.blobs, 1);
    Ok(())
}

#[test]
fn lookups_do_not_wait_on_publication_lock() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let store = NativeStore::open(dir.path())?;
    let stage = store.stage(&b"data"[..])?;
    let published = store.publish(
        &action("lookup"),
        &result(stage.reference()),
        vec![stage],
        crate::ActionMode::Reuse,
    )?;
    let mutation = store.inner.lock_mutations()?;
    thread::scope(|scope| -> Result<()> {
        let (send, receive) = std::sync::mpsc::channel();
        let store = &store;
        let handle = scope
            .spawn(move || send.send(store.lookup(published.action).map(|lease| lease.is_some())));
        let observed = receive.recv_timeout(std::time::Duration::from_secs(2));
        drop(mutation);
        handle.join().map_err(|_| anyhow!("reader panicked"))??;
        assert!(observed??);
        Ok(())
    })?;
    Ok(())
}

#[test]
fn availability_preserves_pending_content() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let store = NativeStore::open(dir.path())?;
    let live = store.stage(&b"live"[..])?;
    let pending = store.stage(&b"pending"[..])?;
    let live_ref = live.reference();
    let pending_ref = pending.reference();
    store.publish(
        &action("live"),
        &result(live_ref),
        vec![live],
        ActionMode::Reuse,
    )?;
    let retired = store.publish(
        &action("pending"),
        &result(pending_ref),
        vec![pending],
        ActionMode::Reuse,
    )?;
    store.evict(retired.action)?;
    let missing = BlobRef {
        id: ContentId::of(b"missing"),
        size: 7,
    };
    for (blob, present) in [(missing, false), (pending_ref, true), (live_ref, true)] {
        assert_eq!(store.open_available_physical(blob)?.is_some(), present);
    }
    assert!(
        store
            .open_available_physical(BlobRef {
                id: live_ref.id,
                size: live_ref.size + 1
            })
            .is_err()
    );
    store.collect_garbage(8)?;
    assert!(store.open_available_physical(pending_ref)?.is_none());
    assert!(store.open_available_physical(live_ref)?.is_some());
    Ok(())
}

#[test]
fn live_reservations_do_not_wait_for_publication_but_pending_content_is_protected() -> Result<()> {
    use std::{sync::mpsc, time::Duration};
    let dir = tempfile::tempdir()?;
    let store = NativeStore::open(dir.path())?;
    let stage = store.stage(&b"live and pending"[..])?;
    let blob = stage.reference();
    let published = store.publish(
        &action("live-reserve"),
        &result(blob),
        vec![stage],
        ActionMode::Reuse,
    )?;
    let references = BTreeMap::from([(blob.id, blob.size)]);
    let mutation = store.inner.lock_mutations()?;
    let reservation = thread::scope(|scope| -> Result<_> {
        let (send, receive) = mpsc::channel();
        let store = &store;
        let references = references.clone();
        let worker = scope.spawn(move || send.send(store.reserve_blobs(&references)));
        let observed = receive.recv_timeout(Duration::from_secs(2));
        drop(mutation);
        worker
            .join()
            .map_err(|_| anyhow!("reservation worker panicked"))??;
        observed?
    })?;
    assert_eq!(reservation.missing(), []);
    assert!(matches!(
        store.evict(published.action)?,
        Eviction::Removed { .. }
    ));
    let mutation = store.inner.lock_mutations()?;
    let pending = thread::scope(|scope| -> Result<_> {
        let (send, receive) = mpsc::channel();
        let store = &store;
        let worker = scope.spawn(move || send.send(store.reserve_blobs(&references)));
        assert!(matches!(
            receive.recv_timeout(Duration::from_millis(50)),
            Err(mpsc::RecvTimeoutError::Timeout)
        ));
        drop(mutation);
        let pending = receive.recv_timeout(Duration::from_secs(2))??;
        worker
            .join()
            .map_err(|_| anyhow!("reservation worker panicked"))??;
        Ok(pending)
    })?;
    drop(reservation);
    assert_eq!(pending.missing(), []);
    assert_eq!(store.collect_garbage(8)?.blobs, 0);
    drop(pending);
    assert_eq!(store.collect_garbage(8)?.blobs, 1);
    Ok(())
}

#[test]
fn publication_tracks_unsynced_shards_across_aborted_transactions() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let store = NativeStore::open(dir.path())?;
    let first = store.stage(&b"aborted staging"[..])?;
    let blob = first.reference();
    {
        let _mutation = store.inner.lock_mutations()?;
        let mut publication = Publication::default();
        store.inner.install_blob(first, &mut publication)?;
        assert!(store.inner.dirty_blob_directory.load(Ordering::Relaxed));
    }
    assert!(store.inner.dirty_blob_directory.load(Ordering::Relaxed));
    assert!(store.open_available_physical(blob)?.is_none());
    let replacement = store.stage_expected(blob, &b"aborted staging"[..])?;
    store.publish(
        &action("recovered"),
        &result(blob),
        vec![replacement],
        ActionMode::Reuse,
    )?;
    assert!(!store.inner.dirty_blob_directory.load(Ordering::Relaxed));
    assert!(store.open_available_physical(blob)?.is_some());
    Ok(())
}

#[test]
fn refresh_retains_shared_aliases_and_old_result_leases() -> Result<()> {
    use crate::ActionMode;
    let dir = tempfile::tempdir()?;
    let store = NativeStore::open(dir.path())?;
    let old = store.stage(&b"first"[..])?;
    let old_blob = old.reference();
    let first = result(old_blob);
    let a = store.publish(&action("a"), &first, vec![old], ActionMode::Reuse)?;
    let b = store.publish(&action("b"), &first, vec![], ActionMode::Reuse)?;
    let reader = store.lookup(a.action)?.context("old result missing")?;
    let alias = store.lookup(b.action)?.context("alias missing")?;
    assert_eq!(reader.manifest(), &first);
    assert_eq!(alias.manifest(), &first);
    drop(alias);
    let new = store.stage(&b"second"[..])?;
    let second = result(new.reference());
    let refreshed = store.publish(&action("a"), &second, vec![new], ActionMode::Refresh)?;
    assert_eq!(refreshed.action, a.action);
    assert!(!refreshed.new_action);
    assert_eq!(store.equivalent_actions(a.result)?.len(), 1);
    assert_eq!(
        store.lookup(b.action)?.context("alias lost")?.manifest(),
        &first
    );
    assert_eq!(store.stats()?.results, 2);
    assert_eq!(store.stats()?.pending_gc_blobs, 0);
    store.publish(&action("b"), &second, vec![], ActionMode::Refresh)?;
    assert_eq!(store.equivalent_actions(a.result)?.len(), 0);
    assert_eq!(store.stats()?.results, 1);
    assert_eq!(store.stats()?.pending_gc_blobs, 1);
    assert_eq!(store.collect_garbage(8)?.blobs, 0);
    let mut bytes = Vec::new();
    reader.open_blob(old_blob.id)?.read_to_end(&mut bytes)?;
    assert_eq!(bytes, b"first");
    drop(reader);
    assert_eq!(store.collect_garbage(8)?.blobs, 1);
    assert_eq!(
        store
            .lookup(a.action)?
            .context("refreshed result missing")?
            .manifest(),
        &second
    );
    Ok(())
}

#[test]
fn shared_result_snapshot_still_detects_missing_physical_content() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let store = NativeStore::open(dir.path())?;
    let staged = store.stage(&b"content"[..])?;
    let blob = staged.reference();
    let manifest = result(blob);
    let fingerprint = action("repair");
    let lease = store.publish_pinned(
        &fingerprint,
        &manifest,
        vec![staged],
        crate::ActionMode::Reuse,
    )?;
    let key = fingerprint.key()?;
    fs::remove_file(store.inner.generated_blob_path(blob.id))?;
    assert!(store.lookup(key)?.is_none());
    let repaired = store.stage(&b"content"[..])?;
    let replacement = store.publish_pinned(
        &fingerprint,
        &manifest,
        vec![repaired],
        crate::ActionMode::Reuse,
    )?;
    assert_eq!(lease.manifest(), &manifest);
    assert_eq!(replacement.manifest(), &manifest);
    let reader = store.lookup(key)?.context("repaired result missing")?;
    let mut bytes = Vec::new();
    reader.open_blob(blob.id)?.read_to_end(&mut bytes)?;
    assert_eq!(bytes, b"content");
    drop(reader);
    drop(replacement);
    assert_eq!(store.evict(key)?, Eviction::Pinned);
    drop(lease);
    assert!(matches!(store.evict(key)?, Eviction::Removed { .. }));
    Ok(())
}

#[test]
fn last_result_snapshot_drop_cannot_remove_replacement_pin() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let store = NativeStore::open(dir.path())?;
    let staged = store.stage(&b"content"[..])?;
    let blob = staged.reference();
    let manifest = result(blob);
    let published = store.publish(
        &action("race"),
        &manifest,
        vec![staged],
        crate::ActionMode::Reuse,
    )?;
    let lease = store.lookup(published.action)?.context("missing result")?;
    let old = Arc::clone(&lease.content);
    drop(lease);
    let mut prepared = Some(ResultSnapshot {
        blobs: manifest.blobs()?,
        manifest,
    });
    let replacement = thread::scope(|scope| {
        let mut pins = store.inner.lock_pins()?;
        let weak = pins
            .results
            .get(&published.result)
            .context("missing weak pin")?
            .clone();
        let worker = scope.spawn(move || drop(old));
        let started = Instant::now();
        while weak.strong_count() != 0 && started.elapsed() < std::time::Duration::from_secs(2) {
            thread::yield_now();
        }
        let acquired = if weak.strong_count() == 0 {
            pins.pin_result(
                &store.inner,
                published.action,
                published.result,
                &mut prepared,
            )
        } else {
            Err(anyhow::anyhow!("old content destructor did not start"))
        };
        drop(pins);
        worker
            .join()
            .map_err(|_| anyhow::anyhow!("drop worker panicked"))?;
        acquired
    })?
    .context("replacement pin missing")?;
    // A replacement snapshot must remain reusable without decoding its
    // manifest again, even after the previous destructor completes.
    let reused = store
        .inner
        .lock_pins()?
        .pin_result(&store.inner, published.action, published.result, &mut None)?
        .context("replacement snapshot was discarded")?;
    drop(replacement);
    assert_eq!(store.evict(published.action)?, Eviction::Pinned);
    let mut bytes = Vec::new();
    reused.open_blob(blob.id)?.read_to_end(&mut bytes)?;
    assert_eq!(bytes, b"content");
    drop(reused);
    assert!(matches!(
        store.evict(published.action)?,
        Eviction::Removed { .. }
    ));
    store.collect_garbage(8)?;
    assert!(store.open_available_blob(blob)?.is_none());
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn staging_many_blobs_does_not_hold_file_descriptors() -> Result<()> {
    let directory = tempfile::tempdir()?;
    let store = NativeStore::open(directory.path())?;
    let staging = directory.path().canonicalize()?.join("staging");
    let mut staged = Vec::new();
    for index in 0_u32..256 {
        staged.push(store.stage(index.to_le_bytes().as_slice())?);
    }
    let open = fs::read_dir("/proc/self/fd")?
        .filter_map(Result::ok)
        .filter_map(|entry| fs::read_link(entry.path()).ok())
        .filter(|path| path.starts_with(&staging))
        .count();
    assert_eq!(
        open, 0,
        "staging leaked descriptors for completed transfers"
    );
    assert_eq!(fs::read_dir(&staging)?.count(), staged.len());
    for (index, blob) in staged.iter().enumerate() {
        let mut bytes = Vec::new();
        crate::BlobReader::open(blob.open_file()?, blob.encoding)?.read_to_end(&mut bytes)?;
        assert_eq!(bytes, u32::try_from(index)?.to_le_bytes());
    }
    drop(staged);
    assert_eq!(fs::read_dir(&staging)?.count(), 0);
    Ok(())
}

#[test]
fn replaced_or_modified_staging_file_cannot_be_published() -> Result<()> {
    let directory = tempfile::tempdir()?;
    let store = NativeStore::open(directory.path())?;
    let first = store.stage(b"abc".as_slice())?;
    let path = first.path.to_path_buf();
    fs::remove_file(&path)?;
    fs::write(&path, b"xyz")?;
    assert!(first.open_file().is_err());
    assert!(
        store
            .inner
            .install_blob(first, &mut Publication::default())
            .is_err()
    );

    let second = store.stage(b"abc".as_slice())?;
    fs::set_permissions(&second.path, fs::Permissions::from_mode(0o600))?;
    fs::write(&second.path, b"xyz")?;
    assert!(second.open_file().is_err());
    assert!(
        store
            .inner
            .install_blob(second, &mut Publication::default())
            .is_err()
    );
    assert_eq!(store.stats()?.blobs, 0);
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn staged_fifo_replacement_is_rejected_without_waiting_for_a_writer() -> Result<()> {
    use rustix::fs::{CWD, Mode, OFlags, mkfifoat, open};
    use std::{sync::mpsc, time::Duration};

    let directory = tempfile::tempdir()?;
    let store = NativeStore::open(directory.path())?;
    let staged = store.stage(b"verified content".as_slice())?;
    let path = staged.path.to_path_buf();
    fs::remove_file(&path)?;
    mkfifoat(CWD, &path, Mode::RUSR | Mode::WUSR)?;
    thread::scope(|scope| -> Result<()> {
        let (send, receive) = mpsc::channel();
        let staged = &staged;
        scope.spawn(move || {
            let _ = send.send(staged.open_file().is_err());
        });
        // Release a regressed blocking reader before propagating a timeout.
        let result = receive.recv_timeout(Duration::from_secs(2));
        if result.is_err() {
            let _writer = open(&path, OFlags::RDWR | OFlags::NONBLOCK, Mode::empty())?;
            receive.recv_timeout(Duration::from_secs(2))?;
        }
        assert!(result?);
        Ok(())
    })?;
    assert_eq!(store.stats()?.blobs, 0);
    Ok(())
}

#[test]
fn evicted_result_receipts_survive_restart_and_remain_bounded() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let a = action("a");
    let b = action("b");
    let manifest;
    {
        let store = NativeStore::open(dir.path())?;
        store.enable_result_history(1024)?;
        let blob = store.stage(&b"object"[..])?;
        manifest = result(blob.reference());
        store.publish(&a, &manifest, vec![blob], ActionMode::Reuse)?;
        store.publish(&b, &manifest, vec![], ActionMode::Reuse)?;
        store.evict(a.key()?)?;
        store.evict(b.key()?)?;
        store.collect_garbage(32)?;
        assert_eq!(store.stats()?.blobs, 0);
    }
    let store = NativeStore::open(dir.path())?;
    // Offline eviction also honors the previously configured limit.
    assert_eq!(store.result_receipt(a.key()?)?, Some(manifest.clone()));
    assert_eq!(store.result_receipt(b.key()?)?, Some(manifest));
    let blob = store.stage(&b"new object"[..])?;
    let replacement = result(blob.reference());
    store.publish(&b, &replacement, vec![blob], ActionMode::Refresh)?;
    assert_eq!(store.result_receipt(b.key()?)?, Some(replacement.clone()));
    store.evict(b.key()?)?;
    assert_eq!(store.result_receipt(b.key()?)?, Some(replacement));
    store.enable_result_history(0)?;
    assert!(store.result_receipt(a.key()?)?.is_none());
    assert!(store.result_receipt(b.key()?)?.is_none());
    Ok(())
}

#[test]
fn result_group_eviction_preserves_each_receipt_across_restart() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let a = action("a");
    let b = action("b");
    let manifest;
    {
        let store = NativeStore::open(dir.path())?;
        store.enable_result_history(1024)?;
        let staged = store.stage(&b"object"[..])?;
        manifest = result(staged.reference());
        store.publish(&a, &manifest, vec![staged], ActionMode::Reuse)?;
        store.publish(&b, &manifest, vec![], ActionMode::Reuse)?;
        assert_eq!(
            store.evict_result(manifest.id()?)?,
            (
                Eviction::Removed {
                    unreferenced_logical_bytes: 6
                },
                2
            )
        );
        assert_eq!(store.collect_garbage(32)?.blobs, 1);
        assert_eq!(store.stats()?.actions, 0);
    }
    let store = NativeStore::open(dir.path())?;
    for key in [a.key()?, b.key()?] {
        assert!(store.lookup(key)?.is_none());
        assert_eq!(store.result_receipt(key)?, Some(manifest.clone()));
    }
    Ok(())
}

#[test]
fn result_receipt_budget_evicts_oldest_metadata_only() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let store = NativeStore::open(dir.path())?;
    store.enable_result_history(200)?;
    let staged = store.stage(&b"object"[..])?;
    let manifest = result(staged.reference());
    let first = store.publish(&action("first"), &manifest, vec![staged], ActionMode::Reuse)?;
    let second = store.publish(&action("second"), &manifest, vec![], ActionMode::Reuse)?;
    store.evict(first.action)?;
    assert_eq!(store.result_receipt(first.action)?, Some(manifest.clone()));
    store.evict(second.action)?;
    assert!(store.result_receipt(first.action)?.is_none());
    assert_eq!(store.result_receipt(second.action)?, Some(manifest));
    store.collect_garbage(32)?;
    assert_eq!(store.stats()?.blobs, 0);
    Ok(())
}

#[test]
fn duplicate_misses_count_new_keys_not_replays_and_survive_eviction_and_restart() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let manifest;
    let a = action("a");
    let b = action("b");
    let c = action("c");
    {
        let store = NativeStore::open(dir.path())?;
        store.enable_result_history(4096)?;
        let blob = store.stage(&b"same output"[..])?;
        let object = blob.reference();
        manifest = result(object);
        store.publish(&a, &manifest, vec![blob], ActionMode::Reuse)?;
        store.publish(&b, &manifest, vec![], ActionMode::Reuse)?;
        store.publish(&b, &manifest, vec![], ActionMode::Reuse)?;
        store.publish(&action("forced"), &manifest, vec![], ActionMode::Refresh)?;
        let diag = store.stage(&b"warning"[..])?;
        let mut changed = result(object);
        changed.stderr = Some(diag.reference());
        store.publish(&c, &changed, vec![diag], ActionMode::Reuse)?;
        assert_eq!(
            store.duplicate_misses()?.total,
            crate::analytics::DuplicateTally {
                new_keys: 3,
                identical_outputs: 2,
                identical_results: 1
            }
        );
        for key in [&a, &b, &c, &action("forced")] {
            store.evict(key.key()?)?;
        }
        store.collect_garbage(32)?;
        assert_eq!(store.stats()?.blobs, 0);
    }
    let store = NativeStore::open(dir.path())?;
    let blob = store.stage(&b"same output"[..])?;
    store.publish(&a, &manifest, vec![blob], ActionMode::Reuse)?;
    // Recovery/recompile of a known action does not count as a new-key miss.
    assert_eq!(
        store.duplicate_misses()?.total,
        crate::analytics::DuplicateTally {
            new_keys: 3,
            identical_outputs: 2,
            identical_results: 1
        }
    );
    store.evict(a.key()?)?;
    store.collect_garbage(32)?;
    // Another key can still match an evicted result, even without resident bytes.
    let blob = store.stage(&b"same output"[..])?;
    let other = store.publish(&action("other"), &manifest, vec![blob], ActionMode::Reuse)?;
    assert_eq!(
        store.duplicate_misses()?.total,
        crate::analytics::DuplicateTally {
            new_keys: 4,
            identical_outputs: 3,
            identical_results: 2
        }
    );
    store.evict(other.action)?;
    store.enable_result_history(0)?;
    store.collect_garbage(32)?;
    let blob = store.stage(&b"same output"[..])?;
    store.publish(
        &action("after trim"),
        &manifest,
        vec![blob],
        ActionMode::Reuse,
    )?;
    assert_eq!(
        store.duplicate_misses()?.total,
        crate::analytics::DuplicateTally {
            new_keys: 5,
            identical_outputs: 3,
            identical_results: 2
        }
    );
    Ok(())
}

#[test]
fn epoch_change_clears_live_cache_evicted_receipts_and_duplicate_counters() -> Result<()> {
    use crate::analytics::DuplicateMisses;
    let dir = tempfile::tempdir()?;
    let root = dir.path().join("content");
    let index = dir.path().join("index");
    let policy = SpacePolicy {
        min_available_bytes: 1,
        target_available_bytes: 1,
        max_resident_bytes: Some(1 << 20),
        target_resident_bytes: Some(1 << 20),
        max_evictions_per_pass: 8,
        gc_batch: 16,
    };
    let a = action("a");
    let b = action("b");
    let store = NativeStore::open_managed(9, &root, &index, policy)?;
    store.enable_result_history(4096)?;
    let blob = store.stage(&b"same output"[..])?;
    let id = blob.reference().id;
    let path = store.inner.generated_blob_path(id);
    let manifest = result(blob.reference());
    store.publish(&a, &manifest, vec![blob], ActionMode::Reuse)?;
    store.publish(&b, &manifest, vec![], ActionMode::Reuse)?;
    store.evict(b.key()?)?;
    assert_eq!(store.duplicate_misses()?.total.identical_results, 1);
    assert!(NativeStore::open_managed(10, &root, &index, policy).is_err());
    drop(store);
    let store = NativeStore::open_managed(9, &root, &index, policy)?;
    assert!(store.lookup(a.key()?)?.is_some());
    assert!(store.result_receipt(b.key()?)?.is_some());
    assert_eq!(store.duplicate_misses()?.total.identical_outputs, 1);
    assert!(path.exists());
    drop(store);
    // An incorrectly paired index must not clear the original store.
    assert!(NativeStore::open_managed(10, &dir.path().join("other"), &index, policy).is_err());
    let store = NativeStore::open_managed(10, &root, &index, policy)?;
    assert!(store.lookup(a.key()?)?.is_none());
    assert!(store.result_receipt(b.key()?)?.is_none());
    assert_eq!(store.stats()?.blobs, 0);
    assert!(!path.exists());
    assert_eq!(store.duplicate_misses()?, DuplicateMisses::default());
    let blob = store.stage(&b"same output"[..])?;
    store.publish(&a, &manifest, vec![blob], ActionMode::Reuse)?;
    assert_eq!(store.duplicate_misses()?.total.new_keys, 1);
    assert_eq!(store.duplicate_misses()?.total.identical_outputs, 0);
    drop(store);
    // Reopening the new epoch must retain its own data.
    let store = NativeStore::open_managed(10, &root, &index, policy)?;
    assert!(store.lookup(a.key()?)?.is_some());
    assert_eq!(store.duplicate_misses()?.total.new_keys, 1);
    Ok(())
}

#[test]
fn result_epoch_retires_aliases_and_receipts_but_preserves_shared_cas() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let root = dir.path().join("content");
    let index = dir.path().join("index");
    let policy = SpacePolicy {
        min_available_bytes: 1,
        target_available_bytes: 1,
        max_resident_bytes: Some(1 << 20),
        target_resident_bytes: Some(1 << 20),
        max_evictions_per_pass: 8,
        gc_batch: 16,
    };
    let open = |epoch| NativeStore::open_inner(&root, &index, Some((policy, 18)), epoch);
    let store = open(1)?;
    store.enable_result_history(4096)?;
    let shared = store.stage(&b"shared with a toolchain tree"[..])?;
    let shared_ref = shared.reference();
    let shared_path = store.inner.generated_blob_path(shared_ref.id);
    let tree = NativeStore::blob_retention_manifest(shared_ref)?;
    let tree_id = store.publish_tree(&tree, vec![shared])?;
    let a = action("a");
    let alias = action("alias");
    let exclusive = action("exclusive");
    let shared_result = result(shared_ref);
    store.publish(&a, &shared_result, vec![], ActionMode::Reuse)?;
    store.publish(&alias, &shared_result, vec![], ActionMode::Reuse)?;
    store.evict(alias.key()?)?;
    let output = store.stage(&b"only an obsolete result owns this"[..])?;
    let output_path = store.inner.generated_blob_path(output.reference().id);
    let output_manifest = result(output.reference());
    store.publish(
        &exclusive,
        &output_manifest,
        vec![output],
        ActionMode::Reuse,
    )?;
    assert!(store.lookup(a.key()?)?.is_some());
    assert!(store.result_receipt(alias.key()?)?.is_some());
    assert!(store.lookup(exclusive.key()?)?.is_some());
    assert_eq!(store.duplicate_misses()?.total.new_keys, 3);
    assert!(open(2).is_err(), "live store must exclude epoch migration");
    drop(store);

    let store = open(1)?;
    assert!(store.lookup(a.key()?)?.is_some());
    assert!(store.result_receipt(alias.key()?)?.is_some());
    drop(store);

    let store = open(2)?;
    assert!(store.lookup(a.key()?)?.is_none());
    assert!(store.result_receipt(alias.key()?)?.is_none());
    assert!(store.result_receipt(exclusive.key()?)?.is_none());
    assert_eq!(
        store.duplicate_misses()?,
        crate::analytics::DuplicateMisses::default()
    );
    let stats = store.stats()?;
    assert_eq!(
        (stats.actions, stats.results, stats.trees, stats.blobs),
        (0, 0, 1, 1)
    );
    assert_eq!(stats.logical_bytes, shared_ref.size);
    assert!(shared_path.exists());
    assert!(!output_path.exists());
    assert_eq!(
        store
            .lookup_tree(tree_id)?
            .context("input tree removed")?
            .manifest(),
        &tree
    );
    let mut bytes = Vec::new();
    store
        .lookup_tree(tree_id)?
        .context("input tree removed")?
        .open_blob(shared_ref.id)?
        .read_to_end(&mut bytes)?;
    assert_eq!(bytes, b"shared with a toolchain tree");
    // Republish using the retained bytes without restaging them.
    let fresh = action("fresh");
    store.publish(&fresh, &shared_result, vec![], ActionMode::Reuse)?;
    drop(store);
    let store = open(2)?;
    assert!(store.lookup(fresh.key()?)?.is_some());
    assert_eq!(store.duplicate_misses()?.total.new_keys, 1);
    assert!(store.lookup_tree(tree_id)?.is_some());
    // The existing deployed catalog has no result epoch marker. Exercise
    // adoption of that actual old index shape without any old-key lookup.
    let write = store.inner.db.begin_write()?;
    write.open_table(STORE_EPOCH)?.remove(RESULT_EPOCH_KEY)?;
    write.commit()?;
    drop(store);
    let store = open(2)?;
    assert!(store.lookup(fresh.key()?)?.is_none());
    assert!(store.lookup_tree(tree_id)?.is_some());
    assert_eq!(store.stats()?.logical_bytes, shared_ref.size);
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn demand_cohort_tracks_epoch_activation_and_re_admission() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let root = dir.path().join("content");
    let index = dir.path().join("index");
    let policy = SpacePolicy {
        min_available_bytes: 1,
        target_available_bytes: 1,
        max_resident_bytes: Some(1 << 20),
        target_resident_bytes: Some(1 << 20),
        max_evictions_per_pass: 8,
        gc_batch: 16,
    };
    let open = |epoch| NativeStore::open_inner(&root, &index, Some((policy, 18)), epoch);
    let store = open(1)?;
    let stage = store.stage(&b"retained input"[..])?;
    let blob = stage.reference();
    let tree = NativeStore::blob_retention_manifest(blob)?;
    let id = store.publish_tree(&tree, vec![stage])?;
    let lease = store.lookup_tree(id)?.context("input tree missing")?;
    store.record_input_demand([&lease])?;
    let first = store.cache_distribution()?;
    assert_eq!(first.input_demand.in_epoch.objects, 1);
    assert_eq!(first.retained_at_epoch.objects, 0);
    store.checkpoint_usage()?;
    drop(lease);
    drop(store);

    let store = open(2)?;
    let second = store.cache_distribution()?;
    assert_eq!(second.demand_generation, first.demand_generation + 1);
    assert_eq!(second.input_demand.in_epoch.objects, 0);
    assert_eq!(second.retained_at_epoch.objects, 1);
    assert_eq!(second.input_demand.retained_in_epoch.objects, 0);
    // Successful authorized source opens count independently of local
    // input admissions; mere availability checks do not count.
    assert!(store.open_available_physical(blob)?.is_some());
    assert_eq!(
        store.cache_distribution()?.delivery_demand.in_epoch.objects,
        0
    );
    assert!(store.open_delivery_physical(blob)?.is_some());
    let served = store.cache_distribution()?;
    assert_eq!(served.delivery_demand.retained_in_epoch.objects, 1);
    assert_eq!(served.input_demand.in_epoch.objects, 0);
    assert_eq!(served.retained_reused_in_epoch.objects, 1);
    let lease = store.lookup_tree(id)?.context("retained input missing")?;
    store.record_input_demand([&lease])?;
    assert_eq!(
        store.cache_distribution()?.retained_reused_in_epoch.objects,
        1
    );
    assert_eq!(
        store
            .cache_distribution()?
            .input_demand
            .retained_in_epoch
            .objects,
        1
    );
    store.checkpoint_usage()?;
    drop(lease);
    drop(store);

    let store = open(2)?;
    let reopened = store.cache_distribution()?;
    assert_eq!(reopened.demand_generation, second.demand_generation);
    assert_eq!(reopened.input_demand.retained_in_epoch.objects, 1);
    assert_eq!(reopened.delivery_demand.retained_in_epoch.objects, 1);
    assert_eq!(reopened.retained_reused_in_epoch.objects, 1);
    drop(store);

    // Re-activating a previously used result epoch creates a new observation
    // window rather than incorrectly counting demand from that old epoch.
    let store = open(1)?;
    let rolled_back = store.cache_distribution()?;
    assert_eq!(rolled_back.demand_generation, second.demand_generation + 1);
    assert_eq!(rolled_back.retained_at_epoch.objects, 1);
    assert_eq!(rolled_back.input_demand.retained_in_epoch.objects, 0);
    assert_eq!(rolled_back.delivery_demand.retained_in_epoch.objects, 0);
    assert_eq!(rolled_back.retained_reused_in_epoch.objects, 0);
    assert!(matches!(store.evict_tree(id)?, Eviction::Removed { .. }));
    let gc = store.collect_garbage(16)?;
    assert_eq!(gc.blobs, 1);
    assert_eq!(gc.demand_allocated_bytes.input, gc.allocated_bytes);
    assert_eq!(gc.demand_allocated_bytes.delivery, gc.allocated_bytes);
    assert_eq!(gc.demand_allocated_bytes.either, gc.allocated_bytes);
    assert_eq!(gc.demand_allocated_bytes.current_generation, 0);
    let stage = store.stage(&b"retained input"[..])?;
    assert_eq!(store.publish_tree(&tree, vec![stage])?, id);
    let admitted = store.cache_distribution()?;
    assert_eq!(admitted.retained_at_epoch.objects, 0);
    assert_eq!(admitted.input_demand.in_epoch.objects, 0);
    assert_eq!(admitted.delivery_demand.in_epoch.objects, 0);
    assert_readmitted_generation_demand(&store, id, gc.allocated_bytes)?;

    Ok(())
}

#[cfg(target_os = "linux")]
fn assert_readmitted_generation_demand(
    store: &NativeStore,
    id: crate::TreeId,
    allocated: u64,
) -> Result<()> {
    let regret = store.eviction_regret()?;
    assert_eq!(regret.readmitted_blobs, 1);
    assert_eq!(regret.readmitted_prior_allocated_bytes, allocated);
    assert_eq!(regret.readmitted_input_blobs, 0);
    assert_eq!(regret.readmitted_successful_execution_blobs, 0);
    let lease = store.lookup_tree(id)?.context("missing readmitted tree")?;
    store.record_input_demand([&lease])?;
    store.record_successful_input_demand([&lease])?;
    store.checkpoint_usage()?;
    assert_eq!(store.eviction_regret()?.readmitted_input_blobs, 1);
    assert_eq!(
        store
            .eviction_regret()?
            .readmitted_successful_execution_blobs,
        1
    );
    Ok(())
}

#[test]
fn unmanaged_store_rejects_previous_codec_and_reopens_current_metadata() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let root = dir.path().join("content");
    let fingerprint = action("codec epoch");
    let key = fingerprint.key()?;
    let store = NativeStore::open(&root)?;
    let blob = store.stage(&b"codec transition"[..])?;
    let manifest = result(blob.reference());
    store.publish(&fingerprint, &manifest, vec![blob], ActionMode::Reuse)?;
    // Simulate an old store format, independently of its cache epoch.
    let write = store.inner.db.begin_write()?;
    write.open_table(STORE_EPOCH)?.remove(1)?;
    write.commit()?;
    drop(store);
    let store = NativeStore::open(&root)?;
    assert!(store.lookup(key)?.is_none());
    assert_eq!(store.stats()?.blobs, 0);
    let blob = store.stage(&b"codec transition"[..])?;
    store.publish(&fingerprint, &manifest, vec![blob], ActionMode::Reuse)?;
    drop(store);
    let store = NativeStore::open(&root)?;
    assert!(store.lookup(key)?.is_some());
    Ok(())
}

#[test]
fn separate_index_survives_reopen_and_rejects_wrong_content_root() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let root = dir.path().join("content");
    let index = dir.path().join("metadata");
    let other_index = dir.path().join("other-index");
    let store = NativeStore::open_inner(&root, &index, None, crate::RESULT_EPOCH)?;
    let blob = store.stage(&b"quota-isolated index"[..])?;
    let manifest = result(blob.reference());
    let key = store
        .publish(
            &action("split-index"),
            &manifest,
            vec![blob],
            ActionMode::Reuse,
        )?
        .action;
    assert!(NativeStore::open_inner(&root, &other_index, None, crate::RESULT_EPOCH).is_err());
    drop(store);
    assert!(
        NativeStore::open_inner(
            &dir.path().join("wrong-root"),
            &index,
            None,
            crate::RESULT_EPOCH
        )
        .is_err()
    );
    assert!(NativeStore::open(&root).is_err());
    let store = NativeStore::open_inner(&root, &index, None, crate::RESULT_EPOCH)?;
    assert_eq!(
        store.lookup(key)?.context("missing result")?.manifest(),
        &manifest
    );
    Ok(())
}

#[tokio::test]
async fn duplicate_misses_see_concurrent_publications_in_the_same_transaction() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let store = NativeStore::open(dir.path())?;
    let a = store.stage(&b"same output"[..])?;
    let b = store.stage(&b"same output"[..])?;
    let manifest = result(a.reference());
    let (a, b) = tokio::join!(
        store.publish_pinned_async(
            action("one"),
            manifest.clone(),
            vec![a],
            ActionMode::Reuse,
            ()
        ),
        store.publish_pinned_async(action("two"), manifest, vec![b], ActionMode::Reuse, ()),
    );
    drop(a?);
    drop(b?);
    assert_eq!(
        store.duplicate_misses()?.total,
        crate::analytics::DuplicateTally {
            new_keys: 2,
            identical_outputs: 1,
            identical_results: 1
        }
    );
    Ok(())
}

#[test]
fn external_index_requires_explicit_offline_migration() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let root = dir.path().join("content");
    let index = dir.path().join("metadata");
    let store = NativeStore::open(&root)?;
    let staged = store.stage(&b"retained through migration"[..])?;
    let manifest = result(staged.reference());
    let key = store
        .publish(
            &action("relocated"),
            &manifest,
            vec![staged],
            ActionMode::Reuse,
        )?
        .action;
    drop(store);
    assert!(NativeStore::open_inner(&root, &index, None, crate::RESULT_EPOCH).is_err());
    fs::rename(root.join("index.redb"), index.join("index.redb"))?;
    let store = NativeStore::open_inner(&root, &index, None, crate::RESULT_EPOCH)?;
    assert_eq!(
        store
            .lookup(key)?
            .context("missing relocated result")?
            .manifest(),
        &manifest
    );
    Ok(())
}

#[test]
#[cfg(target_os = "linux")]
fn execution_scratch_reclaims_only_abandoned_private_views() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let store = NativeStore::open(&dir.path().join("store"))?;
    let scratch = dir.path().join("scratch");
    fs::create_dir(&scratch)?;
    fs::create_dir(scratch.join("build-mutable-orphan"))?;
    fs::write(
        scratch.join("build-mutable-orphan").join("output"),
        b"abandoned",
    )?;
    fs::write(scratch.join("unrelated"), b"retain")?;
    let lock = store.claim_execution_scratch(&scratch)?;
    assert!(!scratch.join("build-mutable-orphan").exists());
    assert!(scratch.join("unrelated").is_file());
    assert!(store.claim_execution_scratch(&scratch).is_err());
    drop(lock);
    assert!(store.claim_execution_scratch(&scratch).is_ok());
    Ok(())
}

#[cfg(target_os = "linux")]
mod quota_failure {
    use super::*;
    use redb::{BackendError, StorageBackend, backends::FileBackend};

    #[derive(Debug)]
    struct QuotaFault {
        backend: FileBackend,
        full: Arc<AtomicBool>,
    }

    impl StorageBackend for QuotaFault {
        fn len(&self) -> std::result::Result<u64, BackendError> {
            self.backend.len()
        }
        fn read(&self, offset: u64, out: &mut [u8]) -> std::result::Result<(), BackendError> {
            self.backend.read(offset, out)
        }
        fn set_len(&self, len: u64) -> std::result::Result<(), BackendError> {
            self.backend.set_len(len)
        }
        fn sync_data(&self) -> std::result::Result<(), BackendError> {
            if self.full.load(Ordering::Acquire) {
                return Err(io::Error::from_raw_os_error(libc::EDQUOT).into());
            }
            self.backend.sync_data()
        }
        fn write(&self, offset: u64, bytes: &[u8]) -> std::result::Result<(), BackendError> {
            if self.full.load(Ordering::Acquire) {
                return Err(io::Error::from_raw_os_error(libc::EDQUOT).into());
            }
            self.backend.write(offset, bytes)
        }
    }

    #[test]
    fn quota_io_failure_latches_until_index_reopen() -> Result<()> {
        let file = tempfile::NamedTempFile::new()?;
        let full = Arc::new(AtomicBool::new(false));
        let db = Database::builder()
            .set_cache_size(0)
            .create_with_backend(QuotaFault {
                backend: FileBackend::new(file.reopen()?),
                full: Arc::clone(&full),
            })?;
        let table = TableDefinition::<u64, u64>::new("test");
        let write = db.begin_write()?;
        write.open_table(table)?.insert(1, 42)?;
        assert!(
            !index_requires_restart(&db),
            "ordinary writer contention is not poison"
        );
        write.commit()?;
        let write = db.begin_write()?;
        write.open_table(table)?.insert(2, 43)?;
        full.store(true, Ordering::Release);
        assert!(write.commit().is_err());
        full.store(false, Ordering::Release);
        assert!(
            index_requires_restart(&db),
            "free space alone cannot clear redb's latch"
        );
        drop(db);
        let reopened = Database::open(file.path())?;
        assert!(!index_requires_restart(&reopened));
        let read = reopened.begin_read()?;
        assert_eq!(
            read.open_table(table)?
                .get(1)?
                .context("missing committed data")?
                .value(),
            42
        );
        drop(read);
        let write = reopened.begin_write()?;
        write.open_table(table)?.insert(3, 44)?;
        write.commit()?;
        Ok(())
    }
}

#[test]
fn local_input_seed_shares_only_immutable_content_and_evicts_independently() -> Result<()> {
    let root = tempfile::tempdir()?;
    let source = NativeStore::open(&root.path().join("source"))?;
    let first = NativeStore::open(&root.path().join("first"))?;
    let second = NativeStore::open(&root.path().join("second"))?;
    let stage = source.stage(&b"immutable compiler input"[..])?;
    let blob = stage.reference();
    let manifest = NativeStore::blob_retention_manifest(blob)?;
    let lease = source.publish_tree_pinned(&manifest, vec![stage])?;
    let output = source.stage(&b"private compilation result"[..])?;
    let fingerprint = action("source action");
    source.publish(
        &fingerprint,
        &result(output.reference()),
        vec![output],
        ActionMode::Reuse,
    )?;
    for destination in [&first, &second] {
        assert_eq!(
            destination.seed_input_tree(&source, lease.id())?,
            lease.id()
        );
        let stats = destination.stats()?;
        assert_eq!(stats.actions, 0);
        assert_eq!(stats.results, 0);
        assert_eq!(stats.trees, 1);
        assert_eq!(stats.blobs, 1);
        assert_eq!(stats.logical_bytes, blob.size);
        assert_eq!(
            stats.allocated_bytes,
            allocation::bytes(&lease.open_file(blob.id)?.metadata()?)?
        );
        assert!(destination.lookup(fingerprint.key()?)?.is_none());
        let cloned = destination
            .lookup_tree(lease.id())?
            .context("missing seed")?;
        assert_eq!(
            lease.open_file(blob.id)?.metadata()?.ino(),
            cloned.open_file(blob.id)?.metadata()?.ino()
        );
        let mut actual = Vec::new();
        cloned.open_blob(blob.id)?.read_to_end(&mut actual)?;
        assert_eq!(actual, b"immutable compiler input");
        assert!(destination.seed_input_tree(&source, lease.id()).is_err());
    }
    assert!(matches!(
        first.evict_tree(lease.id())?,
        Eviction::Removed { .. }
    ));
    assert_eq!(
        first.stats()?.pending_gc_allocated_bytes,
        allocation::bytes(&lease.open_file(blob.id)?.metadata()?)?
    );
    first.collect_garbage(128)?;
    assert_eq!(first.stats()?.pending_gc_allocated_bytes, 0);
    drop(first);
    let reopened = NativeStore::open(&root.path().join("first"))?;
    assert_eq!(reopened.stats()?.trees, 0);
    assert!(source.lookup_tree(lease.id())?.is_some());
    assert!(second.lookup_tree(lease.id())?.is_some());
    Ok(())
}

#[test]
fn local_input_seed_rejects_corruption_and_imports_both_physical_encodings() -> Result<()> {
    for encoding in [BlobEncoding::Raw, BlobEncoding::ZstdChunks] {
        let directory = crate::store::immediate_allocation_tempdir()?;
        let source = NativeStore::open(&directory.path().join("source"))?;
        let destination = NativeStore::open(&directory.path().join("destination"))?;
        let stage = |bytes: &[u8]| match encoding {
            BlobEncoding::Raw => stage_raw(&source, bytes),
            BlobEncoding::ZstdChunks => source.stage(bytes),
        };
        let expected = b"immutable input";
        let original = stage(expected)?;
        let alternate = stage(b"corrupted input")?;
        let blob = original.reference();
        let physical = fs::read(&original.path)?;
        let replacement = fs::read(&alternate.path)?;
        drop(alternate);
        let id = source
            .publish_tree_pinned(&NativeStore::blob_retention_manifest(blob)?, vec![original])?
            .id();
        let path = source.inner.physical_blob_path(blob.id, encoding);
        rewrite_resident_payload(&path, &replacement)?;

        // The destination may pin the indexed declaration without reading
        // the source payload. It must still reject valid framing with the
        // wrong logical identity and roll back every attempted attachment.
        assert!(destination.seed_input_tree(&source, id).is_err());
        let stats = destination.stats()?;
        assert_eq!(stats.trees, 0);
        assert_eq!(stats.blobs, 0);
        assert_eq!(stats.allocated_bytes, 0);
        assert!(!destination.inner.encoded_blob_path(blob.id).exists());

        rewrite_resident_payload(&path, &physical)?;
        assert_eq!(destination.seed_input_tree(&source, id)?, id);
        let received = destination
            .lookup_tree(id)?
            .context("missing repaired seed")?;
        let mut bytes = Vec::new();
        received.open_blob(blob.id)?.read_to_end(&mut bytes)?;
        assert_eq!(bytes, expected);
        assert_eq!(
            destination.inner.blob_encoding(blob.id)?,
            destination.physical_encoding()
        );
        assert_eq!(
            source
                .inner
                .physical_blob_path(blob.id, encoding)
                .metadata()?
                .ino()
                == destination
                    .inner
                    .encoded_blob_path(blob.id)
                    .metadata()?
                    .ino(),
            encoding == destination.physical_encoding(),
        );
    }
    Ok(())
}

#[test]
fn managed_local_seed_charges_resident_allocation_and_rejects_over_budget() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let source = NativeStore::open(&dir.path().join("source"))?;
    let stage = source.stage(&b"immutable compiler seed"[..])?;
    let blob = stage.reference();
    let lease =
        source.publish_tree_pinned(&NativeStore::blob_retention_manifest(blob)?, vec![stage])?;
    let allocated = allocation::bytes(&lease.open_file(blob.id)?.metadata()?)?;
    assert!(allocated > 1);
    let policy = |limit| SpacePolicy {
        min_available_bytes: 1,
        target_available_bytes: 1,
        max_resident_bytes: Some(limit),
        target_resident_bytes: Some(limit),
        max_evictions_per_pass: 8,
        gc_batch: 16,
    };
    let small = dir.path().join("small");
    let small = NativeStore::open_managed(1, &small, &small, policy(allocated - 1))?;
    assert!(small.seed_input_tree(&source, lease.id()).is_err());
    assert_eq!(small.stats()?.blobs, 0);
    assert_eq!(small.stats()?.allocated_bytes, 0);
    let enough = dir.path().join("enough");
    let enough = NativeStore::open_managed(1, &enough, &enough, policy(allocated))?;
    // A previous failed transaction can leave an unindexed pathname. The
    // normal immutable publication semantics must replace it, not trust it.
    let orphan = enough.inner.generated_blob_path(blob.id);
    fs::create_dir_all(orphan.parent().context("missing blob directory")?)?;
    fs::write(&orphan, b"stale unindexed content")?;
    assert_eq!(enough.seed_input_tree(&source, lease.id())?, lease.id());
    assert_eq!(enough.stats()?.allocated_bytes, allocated);
    let received = enough.lookup_tree(lease.id())?.context("seed missing")?;
    assert_eq!(
        received.open_file(blob.id)?.metadata()?.ino(),
        lease.open_file(blob.id)?.metadata()?.ino()
    );
    Ok(())
}

#[test]
fn allocated_accounting_survives_aliases_pending_gc_and_restart() -> Result<()> {
    let dir = crate::store::immediate_allocation_tempdir()?;
    let payload = vec![b'x'; 1024 * 1024];
    let id = ContentId::of(&payload);
    let expected;
    {
        let store = NativeStore::open(dir.path())?;
        let staged = store.stage(payload.as_slice())?;
        let manifest = result(staged.reference());
        let first = store.publish(
            &action("physical-first"),
            &manifest,
            vec![staged],
            crate::ActionMode::Reuse,
        )?;
        let second = store.publish(
            &action("physical-second"),
            &manifest,
            vec![],
            crate::ActionMode::Reuse,
        )?;
        expected = allocation::measure(&store.inner.generated_blob_path(id))?;
        let stats = store.stats()?;
        assert_eq!(stats.logical_bytes, 1024 * 1024);
        assert_eq!(stats.allocated_bytes, expected);
        assert_eq!(stats.pending_gc_allocated_bytes, 0);
        let lease = store
            .lookup(first.action)?
            .context("missing first result")?;
        assert_eq!(lease.allocated_blobs()?, BTreeMap::from([(id, expected)]));
        drop(lease);
        assert!(matches!(
            store.evict(first.action)?,
            Eviction::Removed { .. }
        ));
        assert_eq!(store.stats()?.allocated_bytes, expected);
        assert!(matches!(
            store.evict(second.action)?,
            Eviction::Removed { .. }
        ));
        let pending = store.stats()?;
        assert_eq!(pending.allocated_bytes, 0);
        assert_eq!(pending.pending_gc_allocated_bytes, expected);
        // Reattach pending content without retransmitting it.
        let restored = store.publish(
            &action("physical-restored"),
            &manifest,
            vec![],
            crate::ActionMode::Reuse,
        )?;
        assert_eq!(store.stats()?.allocated_bytes, expected);
        assert_eq!(store.stats()?.pending_gc_allocated_bytes, 0);
        assert!(store.lookup(restored.action)?.is_some());
    }
    let store = NativeStore::open(dir.path())?;
    assert_eq!(store.stats()?.allocated_bytes, expected);
    let restored = action("physical-restored").key()?;
    assert!(matches!(store.evict(restored)?, Eviction::Removed { .. }));
    assert_eq!(store.stats()?.pending_gc_allocated_bytes, expected);
    store.collect_garbage(8)?;
    assert_eq!(store.stats()?.pending_gc_allocated_bytes, 0);
    assert!(!store.inner.generated_blob_path(id).exists());
    Ok(())
}
