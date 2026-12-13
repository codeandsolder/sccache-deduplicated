use super::*;
use crate::{
    ContentId, MappedMetadata, MappedTree, SourceDigestCache, TreeEntry, TreeId, TreeManifest,
    TreeMetadata, TreePath, TreeTimestamp,
};
use std::io::{Seek, SeekFrom};

fn decoded_installation_manifest(
    metadata: TreeMetadata,
    blob: BlobRef,
) -> Result<InstallationManifest> {
    let manifest = InstallationManifest {
        source: crate::PackageSource {
            identity: crate::PackageIdentity {
                sha256: [1; 32],
                compression: crate::PackageCompression::Tar,
            },
            size: 0,
        },
        package: TreeId([2; 32]),
        components: BTreeMap::from([(
            "test".into(),
            TreeManifest {
                root: metadata,
                entries: ["tool", "modified", "missing"]
                    .into_iter()
                    .map(|name| {
                        Ok((
                            TreePath::new(name.as_bytes().to_vec())?,
                            TreeEntry::File { blob, metadata },
                        ))
                    })
                    .collect::<Result<BTreeMap<_, _>>>()?,
            },
        )]),
    };
    let mut encoded = Vec::new();
    manifest.write(&mut encoded)?;
    InstallationManifest::read(encoded.as_slice())
}

fn verify_fresh_installation_catalog(
    root: &Path,
    tool: &Path,
    decoded: &InstallationManifest,
    metadata: TreeMetadata,
) -> Result<PreparedTree> {
    let (fresh_catalog, fresh_report) =
        InstallationCatalog::attest(root, std::slice::from_ref(decoded), None)?;
    assert_eq!(fresh_report.verified_files, 1);
    assert!(fresh_catalog.files.is_empty());
    let mut fresh_mapping = MappedTree::new(metadata);
    fresh_mapping.add_file(
        TreePath::new(b"tool".to_vec())?,
        tool.to_path_buf(),
        MappedMetadata::Normalize(metadata.modified),
    )?;
    fresh_mapping.prepare()
}

#[test]
fn mature_installation_catalog_contracts() -> Result<()> {
    let root = tempfile::tempdir()?;
    let verified = prepare_verified_installation(root.path())?;
    let refresh = prepare_local_catalog_refresh(root.path())?;
    // Both independent initial file sets age together. The refresh contract
    // still waits for the second, genuinely modified file to mature.
    std::thread::sleep(std::time::Duration::from_secs(3));
    verified().context("verified installation reuse and mutation")?;
    refresh().context("local catalog refresh")?;
    Ok(())
}

fn prepare_verified_installation(parent: &Path) -> Result<impl FnOnce() -> Result<()> + use<>> {
    let directory = parent.join("verified");
    fs::create_dir(&directory)?;
    let root = directory.join("install");
    fs::create_dir(&root)?;
    let tool = root.join("tool");
    fs::write(&tool, b"original")?;
    fs::write(root.join("modified"), b"modified")?;
    let metadata = TreeMetadata {
        mode: 0o755,
        modified: TreeTimestamp {
            seconds: 0,
            nanoseconds: 0,
        },
    };
    let blob = BlobRef {
        id: ContentId::of(b"original"),
        size: 8,
    };
    let decoded = decoded_installation_manifest(metadata, blob)?;
    let fresh_prepared = verify_fresh_installation_catalog(&root, &tool, &decoded, metadata)?;
    Ok(move || {
        let (still_fresh, _) = InstallationCatalog::from_prepared(&fresh_prepared)?;
        assert!(still_fresh.files.is_empty());
        verify_mature_installation(&directory, decoded, metadata, blob)
    })
}

fn verify_mature_installation(
    directory: &Path,
    decoded: InstallationManifest,
    metadata: TreeMetadata,
    blob: BlobRef,
) -> Result<()> {
    let root = directory.join("install");
    let tool = root.join("tool");
    let (catalog, report) =
        InstallationCatalog::attest(&root, std::slice::from_ref(&decoded), None)?;
    assert_eq!(report.verified_files, 1);
    assert_eq!(report.verified_bytes, 8);
    assert_eq!(report.differing_files, 1);
    assert_eq!(report.missing_files, 1);
    let catalog_path = directory.join("catalog");
    catalog.write(File::create(&catalog_path)?)?;
    let (_, warm) =
        InstallationCatalog::attest(&root, std::slice::from_ref(&decoded), Some(&catalog_path))?;
    assert_eq!(warm.verified_files, 1);
    assert_eq!(warm.reused_files, 1);
    assert_eq!(warm.reused_bytes, 8);
    let cache = SourceDigestCache::default().with_catalogs(vec![catalog_path.clone()]);
    let capture = |cache: Option<&SourceDigestCache>| -> Result<TreeId> {
        let mut mapping = MappedTree::new(metadata);
        mapping.add_file(
            TreePath::new(b"tool".to_vec())?,
            tool.clone(),
            MappedMetadata::Normalize(metadata.modified),
        )?;
        Ok(match cache {
            Some(cache) => mapping.prepare_with_cache(cache, None)?,
            None => mapping.prepare()?,
        }
        .id())
    };
    let original = capture(None)?;
    let mut mapping = MappedTree::new(metadata);
    mapping.add_file(
        TreePath::new(b"tool".to_vec())?,
        tool.clone(),
        MappedMetadata::Normalize(metadata.modified),
    )?;
    let prepared = mapping.prepare()?;
    let (local, local_report) = InstallationCatalog::from_prepared(&prepared)?;
    assert_eq!(local_report.verified_files, 1);
    assert_eq!(local_report.verified_bytes, 8);
    assert!(local.packages.is_empty());
    let local_path = directory.join("local-catalog");
    local.write(File::create(&local_path)?)?;
    let local_cache = SourceDigestCache::default().with_catalogs(vec![local_path]);
    assert_eq!(capture(Some(&local_cache))?, original);
    assert_eq!(local_cache.catalog_hits(), (1, 8));
    assert_eq!(capture(Some(&cache))?, original);
    assert_eq!(cache.catalog_hits(), (1, 8));
    let invocation = crate::InvocationDigests::default();
    let independent = crate::InvocationDigests::default();
    assert_eq!(
        local_cache.file_digests(std::slice::from_ref(&tool), Some(&invocation))?,
        vec![blob],
    );
    assert_eq!(invocation.catalog_reuse(), (1, 8));
    assert_eq!(
        local_cache.file_digests(std::slice::from_ref(&tool), Some(&invocation))?,
        vec![blob],
    );
    assert_eq!(invocation.catalog_reuse(), (1, 8));
    assert_eq!(invocation.reuse(), (1, 8));
    assert_eq!(independent.catalog_reuse(), (0, 0));
    let (mut file, stat) = open_source(&tool)?;
    assert_eq!(cache.digest(&tool, &file, &stat)?, blob);
    assert_eq!(file.stream_position()?, 0);
    file.seek(SeekFrom::Start(0))?;
    fs::write(&tool, b"changed!")?;
    assert!(InstallationCatalog::from_prepared(&prepared).is_err());
    assert_ne!(capture(Some(&local_cache))?, original);
    assert_eq!(local_cache.catalog_hits(), (2, 16));
    assert_ne!(capture(Some(&cache))?, original);
    let (_, changed) = InstallationCatalog::attest(&root, &[decoded], Some(&catalog_path))?;
    assert_eq!(changed.reused_files, 0);
    assert_eq!(changed.differing_files, 2);
    assert_eq!(cache.catalog_hits(), (2, 16));
    let mut stale = catalog;
    stale.boot = b"other boot".to_vec();
    stale.write(File::create(&catalog_path)?)?;
    assert!(InstallationCatalog::load(&catalog_path).is_err());
    let stale_cache = SourceDigestCache::default().with_catalogs(vec![catalog_path]);
    assert_eq!(capture(Some(&stale_cache))?, capture(None)?);
    assert_eq!(stale_cache.catalog_hits(), (0, 0));
    Ok(())
}

#[test]
fn fresh_attestation_does_not_become_memoizable_during_hashing() -> Result<()> {
    use std::cell::Cell;

    let temp = tempfile::tempdir()?;
    fs::write(temp.path().join("tool"), b"original")?;
    let blob = BlobRef {
        id: ContentId::of(b"original"),
        size: 8,
    };
    let manifest = decoded_installation_manifest(TreeMetadata::COMPILER_DIRECTORY, blob)?;
    let matured = Cell::new(false);
    let (catalog, report) = InstallationCatalog::attest_with(
        temp.path(),
        &[manifest],
        None,
        |_| matured.get(),
        |file, stat| {
            let digest = hash_open_source(file, stat)?;
            // Deterministically cross the maturity boundary while hashing.
            matured.set(true);
            Ok(digest)
        },
    )?;
    assert!(matured.get());
    assert_eq!(report.verified_files, 1);
    assert!(catalog.files.is_empty());
    Ok(())
}

#[test]
fn matching_attested_version_must_still_be_mature_at_lookup() -> Result<()> {
    let file = tempfile::tempfile()?;
    let fresh = fstat(&file)?;
    let blob = BlobRef {
        id: ContentId::of(b""),
        size: 0,
    };
    let fresh_record = AttestedFile {
        version: FileVersion::from(&fresh),
        blob,
        clock: MetadataClock::capture().context("clock monitor")?,
    };
    assert_eq!(fresh_record.lookup(&fresh), None);
    let mut mature = fresh;
    mature.st_ctime -= 10;
    mature.st_mtime -= 10;
    let record = AttestedFile {
        version: FileVersion::from(&mature),
        blob,
        clock: MetadataClock::capture().context("clock monitor")?,
    };
    assert_eq!(record.lookup(&mature), Some(blob));
    Ok(())
}

#[test]
fn rejects_catalog_from_before_maturity_at_hash_admission() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let path = temp.path().join("old-catalog");
    let catalog = InstallationCatalog {
        boot: boot_id()?,
        packages: BTreeSet::new(),
        files: BTreeMap::new(),
    };
    write_document(
        File::create(&path)?,
        b"sccache-installation-catalog-v2\0",
        &catalog,
    )?;
    assert!(InstallationCatalog::load(&path).is_err());
    Ok(())
}

fn prepare_local_catalog_refresh(parent: &Path) -> Result<impl FnOnce() -> Result<()> + use<>> {
    use std::cell::Cell;
    let directory = parent.join("refresh");
    fs::create_dir(&directory)?;
    let a = directory.join("a");
    let b = directory.join("b");
    let removed = directory.join("removed");
    fs::write(&a, b"aaaa")?;
    fs::write(&b, b"bbbb")?;
    fs::write(&removed, b"old!")?;
    let initial = [a.clone(), b.clone(), removed];
    let (fresh, report) = InstallationCatalog::attest_local_with(
        initial.clone(),
        None,
        |_| false,
        |_, _| anyhow::bail!("fresh file must not be hashed"),
    )?;
    assert!(fresh.files.is_empty());
    assert_eq!(report.verified_files, 0);
    Ok(move || {
        let (catalog, report) = InstallationCatalog::attest_local(initial, None)?;
        assert_eq!(report.verified_files, 3);
        assert_eq!(report.reused_files, 0);
        assert!(catalog.packages.is_empty());
        let path = directory.join("catalog");
        catalog.write(File::create(&path)?)?;
        let selection = [a.clone(), b.clone(), a.clone()];
        let (warm, report) = InstallationCatalog::attest_local_with(
            selection.clone(),
            Some(&path),
            version_is_mature,
            |_, _| anyhow::bail!("warm file must not be hashed"),
        )?;
        assert_eq!(report.verified_files, 2);
        assert_eq!(report.reused_files, 2);
        assert_eq!(report.reused_bytes, 8);
        assert_eq!(warm.files.len(), 2);
        warm.write(File::create(&path)?)?;

        // A changed file is excluded until mature, and never inherits its old
        // digest. Unselected paths are removed from the refreshed catalog.
        fs::write(&b, b"cccc")?;
        let (fresh_edit, report) =
            InstallationCatalog::attest_local(selection.clone(), Some(&path))?;
        assert_eq!(report.verified_files, 1);
        assert_eq!(report.reused_files, 1);
        assert_eq!(fresh_edit.files.len(), 1);
        std::thread::sleep(std::time::Duration::from_secs(3));
        let hashes = Cell::new(0);
        let (updated, report) = InstallationCatalog::attest_local_with(
            selection,
            Some(&path),
            version_is_mature,
            |file, stat| {
                hashes.set(hashes.get() + 1);
                hash_open_source(file, stat)
            },
        )?;
        assert_eq!(hashes.get(), 1);
        assert_eq!(report.reused_files, 1);
        assert_eq!(report.verified_files, 2);
        let record = updated
            .files
            .get(b.canonicalize()?.as_os_str().as_bytes())
            .context("missing changed attestation")?;
        assert_eq!(record.blob.id, ContentId::of(b"cccc"));

        let mut stale = updated;
        stale.boot = b"previous boot".to_vec();
        stale.write(File::create(&path)?)?;
        hashes.set(0);
        let (_, report) = InstallationCatalog::attest_local_with(
            [a, b],
            Some(&path),
            version_is_mature,
            |file, stat| {
                hashes.set(hashes.get() + 1);
                hash_open_source(file, stat)
            },
        )?;
        assert_eq!(hashes.get(), 2);
        assert_eq!(report.reused_files, 0);
        Ok(())
    })
}
