//! Seed compatibility for explicitly declared files outside rustc's dependency graph.
//! Reuse content identities from the admitted manifest; only read declarations.
use super::{
    BTreeSet, ContentId, NativeCompilerClient, PreparedTree, Result, TreeEntry, TreeLayer,
    TreeManifest, TreePath,
};
use crate::server::shared::installations::PreparedEnvironment;
use anyhow::Context;
use std::{ffi::OsStr, io::Read, os::unix::ffi::OsStrExt, path::Path};

pub(super) fn identity(
    manifest: &TreeManifest,
    paths: &BTreeSet<TreePath>,
    environment: Option<&PreparedEnvironment>,
) -> Result<Option<ContentId>> {
    selected_identity(paths, |path| {
        if let Some(id) = content(manifest, path)? {
            return Ok(id);
        }
        let absolute = Path::new("/").join(OsStr::from_bytes(path.as_bytes()));
        environment
            .map(|image| image.file(&absolute))
            .transpose()?
            .flatten()
            .map(|blob| blob.id)
            .context("missing declared auxiliary input")
    })
}

fn content(manifest: &TreeManifest, path: &TreePath) -> Result<Option<ContentId>> {
    let Some(entry) = manifest.entries.get(path) else {
        return Ok(None);
    };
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
    Ok(Some(blob.id))
}

fn selected_identity(
    paths: &BTreeSet<TreePath>,
    mut lookup: impl FnMut(&TreePath) -> Result<ContentId>,
) -> Result<Option<ContentId>> {
    if paths.is_empty() {
        return Ok(None);
    }
    let entries = paths
        .iter()
        .map(|path| Ok((path, lookup(path)?)))
        .collect::<Result<Vec<_>>>()?;
    Ok(Some(ContentId(sccache_binary_codec::encoding().digest(
        b"rust-incremental-auxiliary-inputs-v1",
        &entries,
    )?)))
}

/// The existing shared immutable memo survives the private executor. The
/// selected package tree is the complete input identity, not a witness.
pub(super) fn retained_identity(
    client: &NativeCompilerClient,
    tree: &PreparedTree,
    layer: &TreeLayer,
) -> Result<Option<ContentId>> {
    let root = layer
        .source
        .as_ref()
        .context("registry layer has no package root")?;
    #[cfg(all(
        target_env = "gnu",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    {
        let key = sccache_binary_codec::encoding().digest(
            b"rust-incremental-registry-declarations-v1",
            &(tree.id(), root),
        )?;
        client
            .compiler_probes()
            .host_facts()
            .memo_value(key, || registry_identity(tree, root))
    }
    #[cfg(not(all(
        target_env = "gnu",
        any(target_arch = "x86_64", target_arch = "aarch64")
    )))]
    {
        let _ = client;
        registry_identity(tree, root)
    }
}

fn registry_identity(tree: &PreparedTree, root: &TreePath) -> Result<Option<ContentId>> {
    let manifest = tree.manifest();
    let cargo_toml = TreePath::new([root.as_bytes(), b"/Cargo.toml"].concat())?;
    let Some(TreeEntry::File { blob, .. }) = manifest.entries.get(&cargo_toml) else {
        anyhow::bail!("retained registry package has no manifest");
    };
    let mut text = String::new();
    tree.open_blob(blob.id)?.read_to_string(&mut text)?;
    let directory = Path::new("/").join(OsStr::from_bytes(root.as_bytes()));
    let declarations = super::super::rust::parse_declared_rust_inputs(&text, &directory)?;
    let paths = declarations
        .files
        .into_iter()
        .map(|file| {
            let path = crate::build_runtime::lexical_path(&file);
            let relative = path
                .strip_prefix(&directory)
                .context("registry auxiliary input is outside package")?;
            TreePath::new(relative.as_os_str().as_bytes().to_vec())
        })
        .collect::<Result<BTreeSet<_>>>()?;
    selected_identity(&paths, |path| {
        let lookup = TreePath::new([root.as_bytes(), b"/", path.as_bytes()].concat())?;
        content(manifest, &lookup)?.context("missing declared registry auxiliary input")
    })
}

pub(super) fn combine(
    local: Option<ContentId>,
    registry: Option<ContentId>,
) -> Result<Option<ContentId>> {
    if registry.is_none() {
        return Ok(local);
    }
    Ok(Some(ContentId(sccache_binary_codec::encoding().digest(
        b"rust-incremental-retained-auxiliary-v1",
        &(local, registry),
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
            None,
        )?;
        assert!(original.is_some());
        assert_eq!(
            original,
            identity(
                &manifest(b"new source", b"new dependency", b"data", b"new docs")?,
                &paths,
                None,
            )?
        );
        assert_ne!(
            original,
            identity(
                &manifest(b"source", b"dependency", b"changed", b"docs")?,
                &paths,
                None,
            )?
        );
        assert_eq!(
            None,
            identity(
                &manifest(b"source", b"dependency", b"data", b"docs")?,
                &BTreeSet::new(),
                None,
            )?
        );
        Ok(())
    }
    fn package(
        stem: &str,
        source: &[u8],
        payload: &[u8],
        declared: bool,
    ) -> Result<(PreparedTree, TreePath)> {
        let root = TreePath::new(stem.as_bytes().to_vec())?;
        let mut mapping = crate::build_runtime::MappedTree::new(TreeMetadata::COMPILER_DIRECTORY);
        let manifest = if declared {
            b"[package.metadata.sccache]\ninputs = [\"data.bin\"]\n".as_slice()
        } else {
            b"[package]\nname = \"sample\"\n".as_slice()
        };
        for (name, data) in [
            ("Cargo.toml", manifest),
            ("lib.rs", source),
            ("data.bin", payload),
        ] {
            let path = TreePath::new(format!("{stem}/{name}").into_bytes())?;
            mapping.add_bytes(path, data.to_vec(), TreeMetadata::compiler_file(0o644))?;
        }
        Ok((mapping.prepare()?, root))
    }

    #[test]
    fn registry_auxiliary_identity_survives_source_versions() -> Result<()> {
        let (original, root) = package("sample-1.0", b"old source", b"payload", true)?;
        let identity = registry_identity(&original, &root)?;
        assert!(identity.is_some());
        let (updated, root) = package("sample-1.1", b"new source", b"payload", true)?;
        assert_eq!(registry_identity(&updated, &root)?, identity);
        let (changed, root) = package("sample-1.2", b"new source", b"new payload", true)?;
        assert_ne!(registry_identity(&changed, &root)?, identity);
        let (undeclared, root) = package("sample-1.3", b"new source", b"payload", false)?;
        assert_eq!(registry_identity(&undeclared, &root)?, None);
        Ok(())
    }
}
