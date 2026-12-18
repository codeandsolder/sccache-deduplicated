//! GNU ld uses its sysroot's loader configuration for transitive DT_NEEDED,
//! not for ordinary -l operands. Snapshot only the matched config files; the
//! ELF resolver still selects and stages individual libraries in search order.
use super::{BTreeMap, BTreeSet, Context, Path, PathBuf, Result, ensure};
use std::path::Component;

const MAX_FILES: usize = 512;
const MAX_BYTES: u64 = 4 << 20;

pub(super) fn search_paths(
    root: &Path,
    prefix: Option<&Path>,
    physical: &dyn Fn(&Path) -> Result<PathBuf>,
    snapshots: &mut BTreeMap<PathBuf, Vec<u8>>,
) -> Result<Vec<PathBuf>> {
    let mut files = BTreeSet::new();
    let mut remaining = MAX_BYTES;
    let mut directories = Vec::new();
    let mut pending = Vec::new();
    let candidates = prefix
        .and_then(|p| p.strip_prefix("/").ok())
        .map(|p| root.join(p).join("etc/ld.so.conf"))
        .into_iter()
        .chain([root.join("etc/ld.so.conf")]);
    for path in candidates {
        if physical(&path)?.is_file() {
            pending.push(Entry::File(path));
            break;
        }
    }
    while let Some(entry) = pending.pop() {
        let path = match entry {
            Entry::Directory(path) => {
                if !directories.contains(&path) {
                    directories.push(path);
                }
                continue;
            }
            Entry::File(path) if files.insert(path.clone()) => path,
            Entry::File(_) => continue,
        };
        ensure!(
            files.len() <= MAX_FILES,
            "too many GNU ld configuration files"
        );
        let Some(file) = sccache_bounded_io::open_optional_regular(&physical(&path)?)? else {
            continue;
        };
        let bytes = sccache_bounded_io::read_file(file, remaining)?;
        remaining -= bytes.len() as u64;
        let parent = path
            .parent()
            .context("missing loader configuration parent")?;
        let mut next = Vec::new();
        for line in std::str::from_utf8(&bytes)?.lines() {
            let line = line.split('#').next().unwrap_or_default().trim();
            if line.is_empty() {
                continue;
            }
            if let Some(tail) = line
                .strip_prefix("include")
                .filter(|s| s.starts_with([' ', '\t']))
            {
                for pattern in tail.split_ascii_whitespace() {
                    let matched = matching_configs(&parent.join(pattern), physical)?;
                    ensure!(
                        next.len() + matched.len() <= MAX_FILES * 2,
                        "too many GNU ld configuration entries"
                    );
                    next.extend(matched.into_iter().map(Entry::File));
                }
            } else if let Some(value) = line.split(['=', ' ', '\t']).next() {
                next.extend(
                    value
                        .split(':')
                        .filter(|v| !v.is_empty())
                        .map(|v| Entry::Directory(v.into())),
                );
            }
        }
        pending.extend(next.into_iter().rev());
        snapshots.insert(path, bytes);
    }
    Ok(directories)
}

enum Entry {
    File(PathBuf),
    Directory(PathBuf),
}

/// Keep the caller's logical namespace distinct from its local mount path.
/// POSIX glob '*' cannot descend a directory, even when written twice.
fn matching_configs(
    pattern: &Path,
    physical: &dyn Fn(&Path) -> Result<PathBuf>,
) -> Result<Vec<PathBuf>> {
    let mut base = PathBuf::new();
    let mut rest = PathBuf::new();
    for component in pattern.components() {
        let wildcard = matches!(component, Component::Normal(name) if name.to_str().is_some_and(|s| s.contains(['*', '?', '['])));
        if !rest.as_os_str().is_empty() || wildcard {
            rest.push(component);
        } else {
            base.push(component);
        }
    }
    if rest.as_os_str().is_empty() {
        return Ok(vec![base]);
    }
    let directory = physical(&base)?;
    let mut pattern = rest
        .to_str()
        .context("non-UTF8 GNU ld include pattern")?
        .to_owned();
    while pattern.contains("**") {
        pattern = pattern.replace("**", "*");
    }
    let pattern = format!(
        "{}/{}",
        glob::Pattern::escape(directory.to_str().context("non-UTF8 config directory")?),
        pattern
    );
    let options = glob::MatchOptions {
        case_sensitive: true,
        require_literal_separator: true,
        require_literal_leading_dot: true,
    };
    let mut matching = Vec::new();
    for path in glob::glob_with(&pattern, options)? {
        let path = path?;
        if path.is_file() {
            ensure!(
                matching.len() < MAX_FILES,
                "too many GNU ld configuration matches"
            );
            matching.push(base.join(path.strip_prefix(&directory)?));
        }
    }
    matching.sort_unstable();
    Ok(matching)
}
