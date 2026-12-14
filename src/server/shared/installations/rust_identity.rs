//! Compiler and target-library identities derived once from admitted CAS metadata.
use crate::build_runtime::ContentId;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub(crate) struct RustIdentity {
    pub(crate) compiler: ContentId,
    targets: BTreeMap<String, ContentId>,
}

impl RustIdentity {
    pub(crate) fn selected(&self, target: &str) -> ContentId {
        let mut digest =
            blake3::Hasher::new_derive_key("sccache Rust implementation and target v1");
        digest.update(self.compiler.as_bytes());
        if let Some(component) = self.targets.get(target) {
            digest.update(component.as_bytes());
        }
        ContentId(*digest.finalize().as_bytes())
    }
}

#[cfg(any(feature = "dist-server", test))]
mod capture {
    use super::*;
    use crate::build_runtime::{
        TreeEntry, TreeManifest, TreePath,
        runtime_receipt::{
            ObservedPath,
            namespace::{ManifestNamespace, ManifestObject, NamespaceLookup},
        },
    };
    use anyhow::{Context, Result, ensure};
    use std::{collections::BTreeSet, ffi::OsStr, os::unix::ffi::OsStrExt as _};

    // Installed Rust target names are encoded in the release metadata and,
    // for embedded images, the rustup component manifests.
    fn target_names(
        tree: &TreeManifest,
        prefix: &[u8],
        declared: &BTreeSet<String>,
    ) -> BTreeSet<String> {
        let mut targets = declared.clone();
        for path in tree.entries.keys() {
            if let Some(name) = path
                .as_bytes()
                .strip_prefix(prefix)
                .and_then(|path| path.strip_prefix(b"lib/rustlib/manifest-rust-std-"))
                .and_then(|name| std::str::from_utf8(name).ok())
            {
                targets.insert(name.to_owned());
            }
        }
        targets
    }

    fn digest(files: &BTreeMap<Vec<u8>, ContentId>) -> Result<ContentId> {
        Ok(ContentId(
            sccache_binary_codec::encoding().digest(b"managed-rust-component-v1\0", files)?,
        ))
    }

    pub(in super::super) fn rust_identity(
        tree: &TreeManifest,
        driver: &TreePath,
        host: &str,
        declared: &BTreeSet<String>,
    ) -> Result<RustIdentity> {
        // Standalone CAS toolchains use bin/rustc; embedded installations
        // use an arbitrary prefix. The prefix is not part of any identity.
        let bytes = driver.as_bytes();
        let split = bytes
            .iter()
            .rposition(|&byte| byte == b'/')
            .context("invalid Rust driver path")?;
        let (prefix, name) = (&bytes[..split], &bytes[split + 1..]);
        let root = prefix
            .strip_suffix(b"bin")
            .context("Rust driver outside bin")?;
        ensure!(
            root.is_empty() || root.ends_with(b"/"),
            "invalid Rust installation prefix"
        );
        let driver_relative = [b"bin/".as_slice(), name].concat();
        let targets = target_names(tree, root, declared);
        let namespace = ManifestNamespace::new(tree, BTreeMap::new())?;
        let mut common = BTreeMap::new();
        let mut selected = BTreeMap::<String, BTreeMap<Vec<u8>, ContentId>>::new();
        for (path, entry) in &tree.entries {
            let Some(relative) = path.as_bytes().strip_prefix(root) else {
                continue;
            };
            if matches!(entry, TreeEntry::Directory(_)) {
                continue;
            }
            let mut target = None;
            if let Some(library) = relative.strip_prefix(b"lib/rustlib/") {
                let component = library
                    .split(|&byte| byte == b'/')
                    .next()
                    .unwrap_or(library);
                if crate::dist::pkg::rustlib_ignored_entry(OsStr::from_bytes(component))
                    || component == b"rustc-src"
                {
                    continue;
                }
                if let Ok(component) = std::str::from_utf8(component)
                    && component != host
                    && targets.contains(component)
                {
                    target = Some(component);
                }
            } else if !relative.starts_with(b"lib/")
                && relative != b"bin/rustc"
                && relative != driver_relative
                && !(name == b"clippy-driver" && relative == b"bin/cargo")
            {
                continue;
            }
            let resolved =
                namespace.resolve(&ObservedPath::new([b"/", path.as_bytes()].concat())?, true)?;
            let NamespaceLookup::Present {
                object: ManifestObject::Entry(TreeEntry::File { blob, .. }),
                ..
            } = resolved
            else {
                continue;
            };
            let files = if let Some(target) = target {
                selected.entry(target.to_owned()).or_default()
            } else {
                &mut common
            };
            files.insert(relative.to_vec(), blob.id);
        }
        ensure!(
            common.contains_key(&driver_relative),
            "missing Rust driver content"
        );
        let targets = selected
            .into_iter()
            .map(|(target, files)| Ok((target, digest(&files)?)))
            .collect::<Result<_>>()?;
        Ok(RustIdentity {
            compiler: digest(&common)?,
            targets,
        })
    }
}
#[cfg(any(feature = "dist-server", test))]
pub(super) use capture::rust_identity;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::build_runtime::{MappedTree, TreeMetadata, TreePath};
    use anyhow::Result;
    use std::collections::BTreeSet;

    #[test]
    fn unrelated_target_and_installation_prefix_do_not_partition_results() -> Result<()> {
        let make = |prefix: &str, host: &[u8], target: &[u8], extra: Option<&[u8]>| -> Result<_> {
            let mut mapping = MappedTree::new(TreeMetadata::COMPILER_DIRECTORY);
            let mut add = |name: &str, bytes: &[u8]| -> Result<()> {
                mapping.add_bytes(
                    TreePath::new(format!("{prefix}{name}").into_bytes())?,
                    bytes.to_vec(),
                    TreeMetadata::compiler_file(0o644),
                )?;
                Ok(())
            };
            for (name, bytes) in [
                ("bin/rustc", b"rustc".as_slice()),
                ("lib/librustc_driver.so", b"frontend"),
                ("lib/rustlib/host/lib/libstd.rlib", host),
                ("lib/rustlib/target/lib/libstd.rlib", target),
                ("lib/rustlib/manifest-rust-std-target", b"metadata"),
            ] {
                add(name, bytes)?;
            }
            if let Some(extra) = extra {
                add("lib/rustlib/extra/lib/libstd.rlib", extra)?;
                add("lib/rustlib/manifest-rust-std-extra", b"metadata")?;
            }
            let tree = mapping.prepare()?;
            rust_identity(
                tree.manifest(),
                &TreePath::new(format!("{prefix}bin/rustc").into_bytes())?,
                "host",
                &BTreeSet::from(["host".to_owned()]),
            )
        };
        let original = make("", b"host std", b"target std", None)?;
        let relocated = make("opt/rust/", b"host std", b"target std", Some(b"extra std"))?;
        assert_eq!(original.compiler, relocated.compiler);
        assert_eq!(original.selected("host"), relocated.selected("host"));
        assert_eq!(original.selected("target"), relocated.selected("target"));
        assert_ne!(original.selected("extra"), relocated.selected("extra"));
        let target_changed = make("", b"host std", b"changed", None)?;
        assert_eq!(original.compiler, target_changed.compiler);
        assert_ne!(
            original.selected("target"),
            target_changed.selected("target")
        );
        let host_changed = make("", b"changed", b"target std", None)?;
        assert_ne!(original.selected("target"), host_changed.selected("target"));
        Ok(())
    }
}
