//! A procedural macro may enumerate project filenames without reading their
//! contents. Preserve the observed directory shape, but admit real content
//! only for independently selected file inputs.
use super::{BTreeMap, BTreeSet, Context, Path, PathBuf, Result};
use crate::util::CompilerKeyHasher;

#[derive(Clone, Debug)]
pub(super) enum Member {
    Regular,
    Output,
    Directory,
    Link(PathBuf),
}

pub(super) type Members = BTreeMap<PathBuf, Member>;

pub(super) fn capture(
    enumerated: &BTreeSet<PathBuf>,
    cwd: &Path,
    library_paths: &[PathBuf],
) -> Result<Members> {
    let mut members = BTreeMap::new();
    for dir in enumerated {
        // Only opaque expansion reaches this path. Its live read_dir may
        // enumerate a caller-owned dependency lease outside the crate cwd.
        // Capture names, never the bytes of unconsumed library candidates.
        // Installed roots remain part of the toolchain, not the action.
        let explicit_search = library_paths.iter().any(|p| cwd.join(p) == *dir);
        if !(dir.starts_with(cwd)
            || explicit_search && super::super::canonical_native::project_coordinate(dir))
        {
            continue;
        }
        for entry in std::fs::read_dir(dir)? {
            let entry = entry?;
            let ty = entry.file_type()?;
            let path = entry.path();
            let member = if ty.is_file() {
                Member::Regular
            } else if ty.is_dir() {
                Member::Directory
            } else if ty.is_symlink() {
                Member::Link(std::fs::read_link(&path)?)
            } else {
                anyhow::bail!(
                    "unsupported special file enumerated during macro expansion: {}",
                    path.display()
                );
            };
            members.insert(path, member);
        }
    }
    Ok(members)
}

pub(super) fn hash(
    members: &Members,
    key: &mut CompilerKeyHasher,
    canonical: impl Fn(&Path) -> PathBuf,
) {
    key.delimiter(b"rust-enumerated-project-members-v1");
    key.update(&(members.len() as u128).to_le_bytes());
    let ordered = members
        .iter()
        .map(|(p, member)| (canonical(p), member))
        .collect::<BTreeMap<_, _>>();
    for (path, member) in ordered {
        super::super::c::hash_length_prefixed(key, path.as_os_str().as_encoded_bytes());
        match member {
            Member::Regular | Member::Output => key.update(b"f"),
            Member::Directory => key.update(b"d"),
            Member::Link(target) => {
                key.update(b"l");
                super::super::c::hash_length_prefixed(key, target.as_os_str().as_encoded_bytes());
            }
        }
    }
}

#[cfg(all(feature = "dist-client", target_os = "linux"))]
pub(super) fn place(
    members: &Members,
    plan: &mut crate::dist::pkg::CompilerInputs,
) -> Result<BTreeMap<crate::build_runtime::TreePath, Member>> {
    let mut parents = BTreeMap::new();
    let mut result = BTreeMap::new();
    for (path, member) in members {
        let parent = path.parent().context("missing enumerated parent")?;
        if !parents.contains_key(parent) {
            parents.insert(parent, PathBuf::from(plan.directory(parent)?));
        }
        let target = parents[parent].join(path.file_name().context("missing enumerated name")?);
        result.insert(
            crate::build_runtime::TreePath::new(
                target
                    .strip_prefix("/")?
                    .as_os_str()
                    .as_encoded_bytes()
                    .to_vec(),
            )?,
            member.clone(),
        );
    }
    Ok(result)
}

#[cfg(all(feature = "dist-client", target_os = "linux"))]
pub(super) fn stage(
    placed: BTreeMap<crate::build_runtime::TreePath, Member>,
    mapping: &mut crate::build_runtime::MappedTree,
) -> Result<()> {
    use crate::build_runtime::{TreeMetadata, TreeTimestamp};
    for (path, member) in placed {
        // A real open or stat during expansion already selected the actual
        // input and wins. Never replace it with a directory-only entry.
        if mapping.contains_path(&path) {
            continue;
        }
        match member {
            Member::Directory => mapping.add_directory(path)?,
            Member::Link(target) => mapping.add_symlink(
                path,
                target.as_os_str().as_encoded_bytes().to_vec(),
                TreeTimestamp::COMPILER,
            )?,
            Member::Regular | Member::Output => mapping.add_bytes(
                path,
                Vec::new(),
                TreeMetadata {
                    // A previous output can appear in the observed listing.
                    // It must be replaceable by this invocation, not installed
                    // as a permanently unreadable / unwritable output.
                    mode: if matches!(member, Member::Output) {
                        0o600
                    } else {
                        0o000
                    },
                    modified: TreeTimestamp::COMPILER,
                },
            )?,
        }
    }
    Ok(())
}
