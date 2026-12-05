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
    let fresh_prepared = fresh_mapping.prepare()?;
    std::thread::sleep(std::time::Duration::from_secs(3));
    let (still_fresh, _) = InstallationCatalog::from_prepared(&fresh_prepared)?;
    assert!(still_fresh.files.is_empty());
    Ok(fresh_prepared)
}

#[test]
fn verified_installation_reuses_digest_without_reading_and_rejects_mutation() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let root = temp.path().join("install");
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
    let _fresh_prepared = verify_fresh_installation_catalog(&root, &tool, &decoded, metadata)?;
    let (catalog, report) =
        InstallationCatalog::attest(&root, std::slice::from_ref(&decoded), None)?;
    assert_eq!(report.verified_files, 1);
    assert_eq!(report.verified_bytes, 8);
    assert_eq!(report.differing_files, 1);
    assert_eq!(report.missing_files, 1);
    let catalog_path = temp.path().join("catalog");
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
            Some(cache) => mapping.prepare_with_cache(cache)?,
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
    let local_path = temp.path().join("local-catalog");
    local.write(File::create(&local_path)?)?;
    let local_cache = SourceDigestCache::default().with_catalogs(vec![local_path]);
    assert_eq!(capture(Some(&local_cache))?, original);
    assert_eq!(local_cache.catalog_hits(), (1, 8));
    assert_eq!(capture(Some(&cache))?, original);
    assert_eq!(cache.catalog_hits(), (1, 8));
    let (mut file, stat) = open_source(&tool)?;
    assert_eq!(cache.digest(&tool, &file, &stat)?, blob);
    assert_eq!(file.stream_position()?, 0);
    file.seek(SeekFrom::Start(0))?;
    fs::write(&tool, b"changed!")?;
    assert!(InstallationCatalog::from_prepared(&prepared).is_err());
    assert_ne!(capture(Some(&local_cache))?, original);
    assert_eq!(local_cache.catalog_hits(), (1, 8));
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
