//! Relocate a pure ELF link's relative namespace, not just its hash fields.
//! All command tokens remain unchanged. Literal absolute path observations
//! keep their original namespace. Compiler/LTO stages and opaque scripts
//! retain the exact physical execution layout. Search variables are considered
//! only after the actual loader and linker selections have been verified.
use object::{FileKind, Object, ObjectKind, ObjectSection, ReadRef, read::ReadCache};
use std::{
    collections::BTreeMap,
    ffi::{OsStr, OsString},
    fs::File,
    path::{Component, Path, PathBuf},
};

use super::{closure::LinkClosure, driver::DriverPlan};
use crate::compiler::{
    args::ArgsIter,
    clang,
    gcc::{self, ArgData},
    native::link_capture::CapturedInvocation,
};

pub(in crate::compiler::native) const LOGICAL_ROOT: &str = "/__sccache/link-root";

/// Resolve lexical parents for choosing an anchor, not for opening files.
/// The package builder still records the actual symlink topology.
fn lexical(path: &Path) -> PathBuf {
    let mut result = PathBuf::new();
    for component in path.components() {
        match component {
            Component::CurDir => {}
            Component::ParentDir => {
                result.pop();
            }
            other => result.push(other),
        }
    }
    result
}

fn contains_path(path: &Path, root: &Path) -> bool {
    lexical(path).starts_with(root)
        || path
            .canonicalize()
            .is_ok_and(|resolved| resolved.starts_with(root))
}

fn anchor(cwd: &Path, relatives: impl IntoIterator<Item = PathBuf>) -> Option<PathBuf> {
    let mut root = cwd.to_owned();
    for path in relatives {
        let path = lexical(&path);
        while !path.starts_with(&root) {
            if !root.pop() {
                return None;
            }
        }
    }
    (root.is_absolute() && root != Path::new("/")).then_some(root)
}

fn ordinary_elf<'a, R: ReadRef<'a>>(data: R) -> bool {
    if !matches!(FileKind::parse(data), Ok(FileKind::Elf32 | FileKind::Elf64)) {
        return false;
    }
    let Ok(file) = object::File::parse(data) else {
        return false;
    };
    match file.kind() {
        ObjectKind::Dynamic => true,
        ObjectKind::Relocatable => file.sections().all(|section| {
            section.name_bytes().is_ok_and(|name| {
                ![
                    b".gnu.lto_".as_slice(),
                    b".gnu.offload_lto_",
                    b".llvmbc",
                    b".llvm.lto",
                    b".llvm_bc",
                ]
                .iter()
                .any(|prefix| name.starts_with(prefix))
            })
        }),
        _ => false,
    }
}

/// Read section headers, rather than entire archive member contents, to
/// detect objects that can invoke another compiler during linking.
pub(super) fn ordinary_input(path: &Path) -> bool {
    let Ok(file) = File::open(path) else {
        return false;
    };
    let cache = ReadCache::new(file);
    match FileKind::parse(&cache) {
        Ok(FileKind::Archive) => {
            let Ok(archive) = object::read::archive::ArchiveFile::parse(&cache) else {
                return false;
            };
            // Thin members were independently resolved and captured by
            // LinkClosure. Their path literals are also in that closure.
            archive.members().all(|member| {
                member.is_ok_and(|member| {
                    let (offset, size) = member.file_range();
                    member.is_thin() || ordinary_elf(cache.range(offset, size))
                })
            })
        }
        Ok(FileKind::Elf32 | FileKind::Elf64) => ordinary_elf(&cache),
        _ => false,
    }
}

// Diagnostic traces, maps and statistics may show logical worker paths.
// Outputs intended for downstream consumption and LTO still retain their
// actual path relationships until their delivery is independently projected.
fn observes_execution_path(argument: &OsStr) -> bool {
    let bytes = argument.as_encoded_bytes();
    [
        b"--reproduce".as_slice(),
        b"--dependency-file",
        b"--lto-obj-path",
        b"-save-temps",
        b"--save-temps",
    ]
    .iter()
    .any(|option| {
        bytes == *option
            || bytes
                .strip_prefix(*option)
                .is_some_and(|tail| tail.starts_with(b"="))
    }) || bytes.starts_with(b"-flto")
}

fn safe_output_parent(path: &Path) -> bool {
    path.parent().is_some_and(|parent| {
        parent
            .canonicalize()
            .is_ok_and(|physical| physical == lexical(parent))
    })
}

/// Preserve relative geometry and exact absolute operands, including
/// driver-only flags that do not reach the linker.
fn observed_path_roles(
    closure: &LinkClosure,
    capture: &CapturedInvocation,
    environment: &BTreeMap<OsString, OsString>,
) -> Option<(
    std::collections::BTreeSet<PathBuf>,
    std::collections::BTreeSet<PathBuf>,
)> {
    let mut relatives = closure.paths.relative.clone();
    let mut absolute = closure.paths.absolute.clone();
    for name in [
        "PATH",
        "COMPILER_PATH",
        "LIBRARY_PATH",
        "LD_LIBRARY_PATH",
        "LD_RUN_PATH",
    ] {
        if let Some(value) = environment.get(OsStr::new(name)) {
            for path in std::env::split_paths(value) {
                if path.is_absolute() {
                    absolute.insert(path);
                } else {
                    relatives.insert(capture.cwd.join(path));
                }
            }
        }
    }
    // Driver-only path operands (for example -B) need not survive into
    // the linker invocation. Their relative geometry must still be retained.
    for arg in ArgsIter::new(capture.arguments.iter().cloned(), (gcc::ARGS, clang::ARGS))
        .with_double_dashes()
    {
        let arg = arg.ok()?;
        if let Some(
            ArgData::PassThroughPath(path)
            | ArgData::PreprocessorArgumentPath(path)
            | ArgData::Output(path)
            | ArgData::ExtraHashFile(path)
            | ArgData::ClangProfileUse(path)
            | ArgData::DepArgumentPath(path)
            | ArgData::SerializeDiagnostics(path),
        ) = arg.get_data()
        {
            if path.is_absolute() {
                absolute.insert(path.clone());
            } else {
                relatives.insert(capture.cwd.join(path));
            }
        }
    }
    Some((relatives, absolute))
}

/// The selected anchor includes every relative traversal, even currently
/// absent search directories. Moving just cwd would break ../ dependencies.
pub(super) fn discover(
    driver: &DriverPlan,
    closure: &LinkClosure,
    capture: &CapturedInvocation,
    environment: &BTreeMap<OsString, OsString>,
    ordinary_inputs: &dyn Fn() -> bool,
) -> Option<PathBuf> {
    if !driver.native_elf_linker
        || !driver.compilation.tools.is_empty()
        || !driver.compilation.generated.is_empty()
        || !driver.compilation.inputs.is_empty()
        || closure.paths.opaque
        || capture.cwd.canonicalize().ok().as_ref() != Some(&capture.cwd)
        || capture
            .arguments
            .iter()
            .chain(&driver.arguments)
            .any(|arg| observes_execution_path(arg))
        || environment
            .get(OsStr::new("CCC_OVERRIDE_OPTIONS"))
            .is_some_and(|value| !value.is_empty())
        || environment.iter().any(|(name, value)| {
            !value.is_empty()
                && matches!(
                    name.to_str(),
                    Some(
                        "LD_LIBRARY_PATH"
                            | "GCC_EXEC_PREFIX"
                            | "COMPILER_PATH"
                            | "GCC_COMPARE_DEBUG"
                            | "DEPENDENCIES_OUTPUT"
                            | "SUNPRO_DEPENDENCIES"
                    )
                )
        })
    {
        return None;
    }
    let (relatives, absolute) = observed_path_roles(closure, capture, environment)?;
    let root = anchor(&capture.cwd, relatives)?;
    // Unrewritten absolute operands (including paths in script data) must
    // not point into the relocated tree. Avoid collisions with our logical
    // namespace or a caller-selected toolchain inside the moving tree.
    let collision = |path: &Path| path.starts_with(LOGICAL_ROOT);
    if absolute
        .iter()
        .chain(&driver.tools)
        .chain(&driver.discovery.executed_files)
        .chain(&driver.discovery.interpreter_files)
        .chain(&closure.opaque_files)
        .any(|path| contains_path(path, &root) || collision(path))
        || closure
            .files
            .iter()
            .chain(&closure.directories)
            .chain(&closure.outputs)
            .chain(&driver.discovery.files)
            .chain(&driver.discovery.directories)
            .any(|path| collision(path))
        || driver
            .discovery
            .opened_files
            .iter()
            .any(|path| contains_path(path, &root) && !closure.files.contains(path))
        || closure.outputs.iter().any(|path| !safe_output_parent(path))
    {
        return None;
    }
    // A literal path can also occur in a non-path option or environment
    // string, such as a runpath. Do not silently rewrite those bytes.
    let root_bytes = root.as_os_str().as_encoded_bytes();
    if capture
        .arguments
        .iter()
        .chain(&driver.arguments)
        .chain(environment.values())
        .any(|arg| memchr::memmem::find(arg.as_encoded_bytes(), root_bytes).is_some())
    {
        return None;
    }
    // Built-in GCC collect2 plugins are not invoked for code generation
    // when all selected objects and archive members are native ELF. User
    // extensions were rejected before this planner is called.
    if !ordinary_inputs()
        || closure.files.iter().any(|path| {
            !closure.paths.scripts.contains(path)
                && !closure.opaque_files.contains(path)
                && contains_path(path, &root)
                && super::elf::DynamicInfo::read(path)
                    .map_or(true, |info| info.is_some_and(|info| info.soname.is_none()))
        })
    {
        return None;
    }
    Some(root)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn relative_geometry_includes_missing_search_and_parent_paths() {
        let cwd = Path::new("/home/build/lease/obj");
        let paths = [
            cwd.join("../lib/a.o"),
            cwd.join("../missing"),
            cwd.join("sub/../main.o"),
        ];
        assert_eq!(anchor(cwd, paths), Some(PathBuf::from("/home/build/lease")));
        assert_eq!(anchor(cwd, [cwd.join("../../../../usr/lib")]), None);
    }

    #[test]
    fn link_delivery_relationships_are_not_relocated() {
        for arg in ["--dependency-file=deps", "-flto=auto", "-save-temps=obj"] {
            assert!(observes_execution_path(OsStr::new(arg)));
        }
        for arg in [
            "-Lrelative",
            "-lfoo",
            "-o",
            "main.o",
            "--gc-sections",
            "-t",
            "--trace",
            "--verbose=2",
            "-M",
            "--stats",
            "--cref",
        ] {
            assert!(!observes_execution_path(OsStr::new(arg)));
        }
    }
}
