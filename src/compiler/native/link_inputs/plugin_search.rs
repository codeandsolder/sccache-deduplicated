//! A project-supplied GNU linker plugin can open DSOs at initialization or
//! later, not just load its static `DT_NEEDED` closure. Keep its explicit,
//! project-local runtime search directories sparse and ordered.
use super::{BTreeMap, BTreeSet, OsString, Path, PathBuf, Result, closure, elf};
use object::{Object as _, ObjectSymbol as _, read::ReadCache};
use std::os::unix::ffi::OsStrExt as _;

fn loads_plugins(path: &Path) -> Result<bool> {
    let source = ReadCache::new(sccache_bounded_io::open_regular(path)?);
    let obj = object::File::parse(&source)?;
    Ok(obj
        .dynamic_symbols()
        .any(|sym| sym.is_undefined() && matches!(sym.name_bytes(), Ok(b"dlopen" | b"dlmopen"))))
}

fn shared_library_name(name: &[u8]) -> bool {
    name.ends_with(b".so") || name.windows(4).any(|s| s == b".so.")
}

pub(super) fn declared_runpath_inputs(
    cwd: &Path,
    plugins: &[OsString],
    physical: impl Fn(&Path) -> Result<PathBuf>,
) -> Result<BTreeSet<PathBuf>> {
    let mut result = BTreeSet::new();
    if plugins.is_empty() {
        return Ok(result);
    }
    let project = physical(cwd)?.canonicalize()?;
    for plugin in plugins {
        let logical = cwd.join(plugin);
        let host = physical(&logical)?;
        if !host.is_file() || !host.canonicalize()?.starts_with(&project) {
            continue;
        }
        let Some(info) = elf::DynamicInfo::read(&host)? else {
            continue;
        };
        let dirs = info.runpath.as_ref().unwrap_or(&info.rpath);
        if dirs.is_empty() || !loads_plugins(&host)? {
            continue;
        }
        let mut selected = BTreeMap::new();
        for dir in dirs {
            let path = cwd.join(closure::expand_runtime_path(dir, &logical, info.identity));
            let directory = physical(&path)?;
            if !directory.is_dir() || !directory.canonicalize()?.starts_with(&project) {
                continue;
            }
            for entry in std::fs::read_dir(directory)? {
                let entry = entry?;
                let name = entry.file_name();
                if shared_library_name(name.as_bytes()) && entry.path().is_file() {
                    selected
                        .entry(name.clone())
                        .or_insert_with(|| path.join(name));
                }
            }
        }
        result.extend(selected.into_values());
    }
    Ok(result)
}
