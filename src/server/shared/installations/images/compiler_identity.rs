//! Admission-time compiler package closure. No compiler, linker or loader
//! query is needed, and no installed file is reread: the image manifest
//! already contains the immutable content identities.
use crate::build_runtime::{
    CompilerDescriptors, CompilerDriver, ContentId, TreeEntry, TreeManifest, TreePath,
};
use anyhow::{Context, Result, ensure};
use std::collections::{BTreeMap, BTreeSet};

use super::image_command;

// APT's installed-only dependency graph follows the actual selected
// packages. Query each unique package owner once; compiler aliases reuse
// the same closure. Package names and file lists are provisioning data,
// never per-compilation commands.
const PACKAGES: &str = r#"
for compiler do
    target=$(readlink -f "$compiler")
    owner=$(dpkg-query -S "$target" | sed -n '1s/: .*//p')
    test -n "$owner"
    printf 'C\0%s\0%s\0' "$compiler" "$owner"
done
"#;

const FILES: &str = r#"
for owner do
    printf 'P\0%s\0' "$owner"
    set -- "$owner"
    case "$owner" in
        cuda-nvcc-*)
            host=$(dpkg-query -S "$(readlink -f /usr/bin/gcc)" | sed -n '1s/: .*//p')
            test -n "$host"
            set -- "$@" "$host"
            ;;
    esac
    dependencies=$(apt-cache depends --installed --recurse --important "$@")
    packages=$(printf '%s\n' "$dependencies" | awk '/^[[:alnum:]][[:alnum:]+.:-]*$/ {print}' | sort -u)
    test -n "$packages"
    # Package names have a restricted Debian grammar; split the sorted list.
    listed=$(dpkg-query -L $packages)
    printf '%s\n' "$listed" | sort -u | while IFS= read -r path; do
        printf 'F\0%s\0' "$path"
    done
done
"#;

fn package_owned(driver: &CompilerDriver) -> bool {
    !matches!(driver, CompilerDriver::Rust { .. })
}

// Documentation and integration files do not affect a sane compiler
// invocation. Keep all other package-owned content, including specs,
// resource headers, compiler data and the runtime dependency closure.
fn relevant(path: &[u8]) -> bool {
    ![
        b"usr/share/doc/".as_slice(),
        b"usr/share/man/",
        b"usr/share/info/",
        b"usr/share/locale/",
        b"usr/share/lintian/",
        b"usr/share/bash-completion/",
    ]
    .iter()
    .any(|prefix| path.starts_with(prefix))
}

fn fields(bytes: &[u8]) -> Result<impl Iterator<Item = &[u8]>> {
    Ok(bytes
        .strip_suffix(b"\0")
        .context("incomplete compiler package metadata")?
        .split(|&byte| byte == 0))
}

fn package_owners(
    image: &str,
    compilers: &CompilerDescriptors,
) -> Result<BTreeMap<TreePath, String>> {
    use std::{ffi::OsStr, os::unix::ffi::OsStrExt as _};
    let mut command = image_command(image, PACKAGES);
    command.arg("--");
    for (path, driver) in compilers {
        if package_owned(driver) {
            command.arg(OsStr::from_bytes(&[b"/", path.as_bytes()].concat()));
        }
    }
    let output = command.output()?;
    ensure!(
        output.status.success(),
        "compiler package owners unavailable: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    if output.stdout.is_empty() {
        return Ok(BTreeMap::new());
    }
    let mut records = fields(&output.stdout)?;
    let mut owners = BTreeMap::new();
    while let Some(record) = records.next() {
        ensure!(record == b"C", "invalid compiler owner record");
        let path = records.next().context("missing compiler path")?;
        let path = TreePath::new(
            path.strip_prefix(b"/")
                .context("relative compiler path")?
                .to_vec(),
        )?;
        let owner =
            std::str::from_utf8(records.next().context("missing compiler package")?)?.to_owned();
        ensure!(
            owners.insert(path, owner).is_none(),
            "duplicate compiler package owner"
        );
    }
    Ok(owners)
}

fn package_files(
    image: &str,
    owners: &BTreeMap<TreePath, String>,
) -> Result<BTreeMap<String, BTreeSet<Vec<u8>>>> {
    let unique = owners.values().collect::<BTreeSet<_>>();
    if unique.is_empty() {
        return Ok(BTreeMap::new());
    }
    let output = image_command(image, FILES)
        .arg("--")
        .args(unique)
        .output()?;
    ensure!(
        output.status.success(),
        "compiler package closure unavailable: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let mut records = fields(&output.stdout)?;
    let mut packages = BTreeMap::<String, BTreeSet<Vec<u8>>>::new();
    let mut current = None;
    while let Some(record) = records.next() {
        let value = records.next().context("missing compiler package field")?;
        match record {
            b"P" => {
                let owner = std::str::from_utf8(value)?.to_owned();
                ensure!(
                    packages.insert(owner.clone(), BTreeSet::new()).is_none(),
                    "duplicate package closure"
                );
                current = Some(owner);
            }
            b"F" => {
                let Some(path) = value.strip_prefix(b"/") else {
                    continue;
                };
                if !path.is_empty() && relevant(path) {
                    packages
                        .get_mut(current.as_ref().context("missing package owner")?)
                        .context("missing compiler package closure")?
                        .insert(path.to_vec());
                }
            }
            _ => anyhow::bail!("invalid compiler package file record"),
        }
    }
    Ok(packages)
}

/// Use actual file content and logical package coordinates. Resolve package
/// list aliases (e.g. /lib -> /usr/lib) through the admitted namespace.
/// Ignore directory metadata and transport partitioning.
fn content_identity(
    namespace: &crate::build_runtime::runtime_receipt::namespace::ManifestNamespace<'_>,
    paths: impl IntoIterator<Item = Vec<u8>>,
) -> Result<ContentId> {
    use crate::build_runtime::runtime_receipt::{
        ObservedPath,
        namespace::{ManifestObject, NamespaceLookup},
    };
    let mut files = BTreeMap::new();
    for path in paths {
        let absolute = [b"/", path.as_slice()].concat();
        if let NamespaceLookup::Present {
            path: resolved,
            object: ManifestObject::Entry(TreeEntry::File { blob, .. }),
        } = namespace.resolve(&ObservedPath::new(absolute)?, true)?
        {
            files.insert(path, (resolved, blob.id));
        }
    }
    ensure!(
        !files.is_empty(),
        "compiler package closure has no files in the image"
    );
    Ok(ContentId(sccache_binary_codec::encoding().digest(
        b"managed-compiler-package-contents-v1\0",
        &files,
    )?))
}

pub(super) fn capture(
    image: &str,
    tree: &TreeManifest,
    compilers: &CompilerDescriptors,
) -> Result<BTreeMap<TreePath, ContentId>> {
    use crate::build_runtime::runtime_receipt::namespace::ManifestNamespace;
    let owners = package_owners(image, compilers)?;
    let files = package_files(image, &owners)?;
    let namespace = ManifestNamespace::new(tree, BTreeMap::new())?;
    let package_ids = files
        .into_iter()
        .map(|(owner, paths)| Ok((owner, content_identity(&namespace, paths)?)))
        .collect::<Result<BTreeMap<_, _>>>()?;
    let mut identities = BTreeMap::new();
    for (path, driver) in compilers {
        let closure = if let Some(owner) = owners.get(path) {
            *package_ids
                .get(owner)
                .context("missing compiler package identity")?
        } else {
            // The embedded Rust distribution is not a Debian package.
            // Select the actual installed toolchain rather than the image.
            ensure!(
                matches!(driver, CompilerDriver::Rust { .. }),
                "compiler has no package owner"
            );
            let root = path
                .as_bytes()
                .rsplitn(3, |&byte| byte == b'/')
                .nth(2)
                .context("invalid installed Rust compiler path")?;
            ensure!(!root.is_empty(), "invalid installed Rust compiler root");
            let prefix = root;
            content_identity(
                &namespace,
                tree.entries
                    .keys()
                    .filter(|entry| {
                        entry
                            .as_bytes()
                            .strip_prefix(prefix)
                            .is_some_and(|suffix| suffix.starts_with(b"/"))
                    })
                    .map(|entry| entry.as_bytes().to_vec()),
            )?
        };
        // Include the selected driver bytes separately; two distinct
        // executables owned by the same package need not behave alike.
        use crate::build_runtime::runtime_receipt::{
            ObservedPath,
            namespace::{ManifestObject, NamespaceLookup},
        };
        let NamespaceLookup::Present {
            object:
                ManifestObject::Entry(TreeEntry::File {
                    blob: executable, ..
                }),
            ..
        } = namespace.resolve(&ObservedPath::new([b"/", path.as_bytes()].concat())?, true)?
        else {
            anyhow::bail!("missing admitted compiler executable");
        };
        identities.insert(
            path.clone(),
            ContentId(
                sccache_binary_codec::encoding()
                    .digest(b"managed-compiler-role-v1\0", &(closure, executable.id))?,
            ),
        );
    }
    Ok(identities)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::build_runtime::{
        BlobRef, TreeMetadata, runtime_receipt::namespace::ManifestNamespace,
    };

    #[test]
    fn unrelated_installed_packages_do_not_partition_compiler_results() -> Result<()> {
        let manifest = |implementation: &[u8], unrelated: &[u8]| -> Result<TreeManifest> {
            let mut entries = BTreeMap::new();
            for name in ["bin", "lib", "opt"] {
                entries.insert(
                    TreePath::new(name.as_bytes().to_vec())?,
                    TreeEntry::Directory(TreeMetadata::COMPILER_DIRECTORY),
                );
            }
            for (name, bytes) in [
                ("bin/compiler", b"driver".as_slice()),
                ("lib/compiler-helper", implementation),
                ("opt/unrelated-sdk", unrelated),
            ] {
                entries.insert(
                    TreePath::new(name.as_bytes().to_vec())?,
                    TreeEntry::File {
                        blob: BlobRef {
                            id: ContentId::of(bytes),
                            size: u64::try_from(bytes.len())?,
                        },
                        metadata: TreeMetadata::compiler_file(0o755),
                    },
                );
            }
            Ok(TreeManifest {
                root: TreeMetadata::COMPILER_DIRECTORY,
                entries,
            })
        };
        let identity = |tree: &TreeManifest| {
            content_identity(
                &ManifestNamespace::new(tree, BTreeMap::new())?,
                [b"bin/compiler".to_vec(), b"lib/compiler-helper".to_vec()],
            )
        };
        let first = identity(&manifest(b"codegen", b"SDK A")?)?;
        assert_eq!(first, identity(&manifest(b"codegen", b"SDK B")?)?);
        assert_ne!(first, identity(&manifest(b"changed codegen", b"SDK A")?)?);
        Ok(())
    }
}
