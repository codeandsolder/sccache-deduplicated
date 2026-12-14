//! Seed compatibility for explicitly declared files outside rustc's dependency graph.
//! Reuse content identities from the admitted manifest; never reopen inputs.
use super::{BTreeSet, ContentId, Result, TreeEntry, TreeManifest, TreePath};
use anyhow::Context;

pub(super) fn identity(
    manifest: &TreeManifest,
    paths: &BTreeSet<TreePath>,
) -> Result<Option<ContentId>> {
    if paths.is_empty() {
        return Ok(None);
    }
    let entries = paths
        .iter()
        .map(|path| {
            let entry = manifest
                .entries
                .get(path)
                .context("missing declared auxiliary input")?;
            let entry = match entry {
                TreeEntry::Hardlink(target) => manifest
                    .entries
                    .get(target)
                    .context("missing auxiliary hardlink target")?,
                entry => entry,
            };
            let TreeEntry::File { blob, .. } = entry else {
                anyhow::bail!("auxiliary input is not a regular file");
            };
            Ok((path, blob.id))
        })
        .collect::<Result<Vec<_>>>()?;
    Ok(Some(ContentId(sccache_binary_codec::encoding().digest(
        b"rust-incremental-auxiliary-inputs-v1",
        &entries,
    )?)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::build_runtime::{BlobRef, TreeMetadata};
    use std::collections::BTreeMap;

    fn manifest(
        source: &[u8],
        dependency: &[u8],
        asset: &[u8],
        docs: &[u8],
    ) -> Result<TreeManifest> {
        let mut entries = BTreeMap::new();
        for (path, content) in [
            ("src/lib.rs", source),
            ("deps/libdep.rlib", dependency),
            ("assets/data", asset),
            ("README.md", docs),
        ] {
            entries.insert(
                TreePath::new(path.as_bytes().to_vec())?,
                TreeEntry::File {
                    blob: BlobRef {
                        id: ContentId::of(content),
                        size: content.len() as u64,
                    },
                    metadata: TreeMetadata::compiler_file(0o644),
                },
            );
        }
        Ok(TreeManifest {
            root: TreeMetadata::COMPILER_DIRECTORY,
            entries,
        })
    }

    #[test]
    fn only_declared_auxiliary_content_changes_seed_compatibility() -> Result<()> {
        let paths = BTreeSet::from([TreePath::new(b"assets/data".to_vec())?]);
        let original = identity(
            &manifest(b"source", b"dependency", b"data", b"docs")?,
            &paths,
        )?;
        assert!(original.is_some());
        assert_eq!(
            original,
            identity(
                &manifest(b"new source", b"new dependency", b"data", b"new docs")?,
                &paths
            )?
        );
        assert_ne!(
            original,
            identity(
                &manifest(b"source", b"dependency", b"changed", b"docs")?,
                &paths
            )?
        );
        assert_eq!(
            None,
            identity(
                &manifest(b"source", b"dependency", b"data", b"docs")?,
                &BTreeSet::new()
            )?
        );
        Ok(())
    }
}
