//! An ordinary `CMake` `try_compile` creates a fresh target name even when its
//! object bytes and link semantics did not change. Relocate its one generated
//! object directory in both the executed argv and the immutable input tree.
use std::{
    ffi::{OsStr, OsString},
    fs::File,
    path::{Component, Path, PathBuf},
};

use object::{Object, ObjectKind, read::ReadCache};

use crate::compiler::canonical_native::cmake_probe_root;

pub(super) struct ProbeObjects {
    pub physical: PathBuf,
    pub arguments: Vec<OsString>,
}

impl ProbeObjects {
    pub const LOGICAL: &'static str = "CMakeFiles/cmTC_sccache.dir";

    /// Only plain object-to-executable probes with an already independent
    /// output qualify. In particular do not rename a linker-script selector,
    /// a shared object's `DT_NEEDED` spelling or an input visible to a plugin.
    pub fn discover(cwd: &Path, root: &Path, arguments: &[OsString]) -> Option<Self> {
        if cwd != root || cmake_probe_root(cwd) != Some(cwd) {
            return None;
        }
        let mut projected = Vec::with_capacity(arguments.len());
        let mut directory = None;
        let mut iter = arguments.iter();
        while let Some(arg) = iter.next() {
            if arg == "-o" {
                let output = iter.next()?;
                if Path::new(output).file_name() != Some(output.as_os_str()) {
                    return None;
                }
                projected.extend([arg.clone(), output.clone()]);
                continue;
            }
            if matches!(
                arg.to_str(),
                Some(
                    "-g" | "-g0"
                        | "-g1"
                        | "-g2"
                        | "-g3"
                        | "-O"
                        | "-O0"
                        | "-O1"
                        | "-O2"
                        | "-O3"
                        | "-Os"
                        | "-Og"
                        | "-Oz"
                        | "-v"
                        | "-Wl,-v"
                        | "-pipe"
                        | "-pthread"
                        | "-pie"
                        | "-no-pie"
                )
            ) {
                projected.push(arg.clone());
                continue;
            }
            let path = Path::new(arg);
            let mut pieces = path.strip_prefix("CMakeFiles").ok()?.components();
            let Component::Normal(name) = pieces.next()? else {
                return None;
            };
            let token = name.to_str()?.strip_prefix("cmTC_")?.strip_suffix(".dir")?;
            let suffix = pieces.as_path();
            if token.len() != 5
                || !token.bytes().all(|b| b.is_ascii_hexdigit())
                || suffix.extension() != Some(OsStr::new("o"))
                || !pieces.all(|piece| matches!(piece, Component::Normal(_)))
                || directory.is_some_and(|prior| prior != name)
            {
                return None;
            }
            let physical = cwd.join(path);
            if physical.canonicalize().ok()? != physical {
                return None;
            }
            let bytes = ReadCache::new(File::open(physical).ok()?);
            if object::File::parse(&bytes).ok()?.kind() != ObjectKind::Relocatable {
                return None;
            }
            directory = Some(name);
            projected.push(Path::new(Self::LOGICAL).join(suffix).into_os_string());
        }
        Some(Self {
            physical: cwd.join("CMakeFiles").join(directory?),
            arguments: projected,
        })
    }
}
