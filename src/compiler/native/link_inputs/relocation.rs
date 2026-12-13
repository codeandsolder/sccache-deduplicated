//! Relocate a pure ELF link's relative namespace, not just its hash fields.
//! Typed absolute operands are lowered to equivalent relative coordinates.
//! Literal absolute path observations retain their original namespace. Built-in
//! LTO backends can execute in the same relative geometry as native links;
//! source compilation, opaque extensions and auxiliary paths retain their
//! physical execution layout. Search variables are considered
//! only after the actual loader and linker selections have been verified.
use object::{FileKind, Object, ObjectKind, ObjectSection, ReadRef, read::ReadCache};
use std::{
    collections::BTreeMap,
    ffi::{OsStr, OsString},
    fs::File,
    os::unix::ffi::{OsStrExt, OsStringExt},
    path::{Path, PathBuf},
};

use super::{closure::LinkClosure, compile::SourceObservation, driver::DriverPlan};
use crate::build_runtime::lexical_path;
use crate::compiler::{
    args::{ArgsIter, Argument},
    clang,
    gcc::{self, ArgData},
    native::link_capture::CapturedInvocation,
};

pub(in crate::compiler::native) const LOGICAL_ROOT: &str = "/__sccache/link-root";

/// An absolute operand in the actual working directory has the same lookup
/// geometry when written relatively. Leave external paths and literal data
/// alone; the eventual relocation proof checks embedded references too.
pub(super) fn relative_operand(cwd: &Path, operand: &OsStr) -> OsString {
    let path = Path::new(operand);
    let Ok(suffix) = path.strip_prefix(cwd) else {
        return operand.to_owned();
    };
    if suffix.as_os_str().is_empty() {
        return ".".into();
    }
    if suffix.as_os_str().as_bytes().starts_with(b"-")
        || suffix.as_os_str().as_bytes().starts_with(b"@")
    {
        return Path::new(".").join(suffix).into_os_string();
    }
    suffix.as_os_str().to_owned()
}

/// Preserve driver syntax and forward ordering. Linker operands use the
/// same typed grammar as dependency discovery, including joined -Wl values.
pub(super) fn relative_driver_arguments(
    arguments: &[OsString],
    cwd: &Path,
) -> anyhow::Result<Vec<OsString>> {
    rewrite_driver_arguments(arguments, &|path| relative_operand(cwd, path), &|_| true)
}

/// The same linker grammar supports both relative lowering and an absolute
/// execution projection. The latter must not rewrite frontend raw inputs:
/// those have their own compiler-observed filename contract.
fn rewrite_driver_arguments(
    arguments: &[OsString],
    rewrite: &dyn Fn(&OsStr) -> OsString,
    raw_input: &dyn Fn(&OsStr) -> bool,
) -> anyhow::Result<Vec<OsString>> {
    let mut parsed = ArgsIter::new(arguments.iter().cloned(), (gcc::ARGS, clang::ARGS))
        .with_double_dashes()
        .collect::<Result<Vec<_>, _>>()?;
    let mut forwarded = Vec::new();
    let mut spans = Vec::new();
    for (index, arg) in parsed.iter_mut().enumerate() {
        match arg {
            Argument::Raw(path) if raw_input(path) => *path = rewrite(path),
            Argument::WithValue(_, ArgData::Output(path), _) => {
                *path = rewrite(path.as_os_str()).into();
            }
            Argument::WithValue("-L" | "-T", ArgData::PassThrough(path), _) => {
                *path = rewrite(path);
            }
            Argument::WithValue(flag @ ("-Wl" | "-Xlinker"), ArgData::PassThrough(value), _) => {
                let begin = forwarded.len();
                if *flag == "-Wl" {
                    forwarded.extend(
                        value
                            .as_bytes()
                            .split(|byte| *byte == b',')
                            .map(|word| OsString::from_vec(word.to_vec())),
                    );
                } else {
                    forwarded.push(value.clone());
                }
                spans.push((index, begin..forwarded.len()));
            }
            _ => {}
        }
    }
    let forwarded = super::closure::rewrite_arguments(forwarded, rewrite)?;
    for (index, span) in spans {
        if let Argument::WithValue(flag, ArgData::PassThrough(value), _) = &mut parsed[index] {
            *value = if *flag == "-Wl" {
                let words = &forwarded[span];
                let mut bytes = Vec::new();
                for (index, word) in words.iter().enumerate() {
                    if index != 0 {
                        bytes.push(b',');
                    }
                    bytes.extend(word.as_bytes());
                }
                OsString::from_vec(bytes)
            } else {
                forwarded[span.start].clone()
            };
        }
    }
    Ok(parsed.iter().flat_map(Argument::iter_os_strings).collect())
}

/// Absolute spelling is retained in the logical namespace. In contrast
/// to relative lowering, this does not change the driver's filename policy.
fn projected_operand(root: &Path, operand: &OsStr) -> OsString {
    Path::new(operand).strip_prefix(root).map_or_else(
        |_| operand.to_owned(),
        |suffix| Path::new(LOGICAL_ROOT).join(suffix).into_os_string(),
    )
}

pub(super) fn project_driver_link_operands(
    arguments: &[OsString],
    root: &Path,
    closure: &LinkClosure,
) -> anyhow::Result<Vec<OsString>> {
    rewrite_driver_arguments(arguments, &|path| projected_operand(root, path), &|path| {
        closure.paths.command_absolute.contains(Path::new(path))
    })
}

/// A single, explicitly named ELF output has no caller-side filename
/// dependency once the ordinary link has a verified relative namespace.
/// Keep the typed operand in separated form for output projection; a
/// forwarded linker operand with the same spelling is not a driver output.
pub(super) fn independent_output_arguments(
    arguments: &[OsString],
    cwd: &Path,
    output: &Path,
) -> Option<Vec<OsString>> {
    use crate::compiler::args::ArgDisposition;
    let mut parsed = ArgsIter::new(arguments.iter().cloned(), (gcc::ARGS, clang::ARGS))
        .with_double_dashes()
        .collect::<Result<Vec<_>, _>>()
        .ok()?;
    let mut selected = false;
    for arg in &mut parsed {
        if let Argument::WithValue("-o", ArgData::Output(path), disposition) = arg {
            if selected || cwd.join(&*path) != output {
                return None;
            }
            *disposition = ArgDisposition::Separated;
            selected = true;
        } else if let Argument::WithValue("-Wl" | "-Xlinker", ArgData::PassThrough(value), _) = arg
        {
            // The linker can override the driver's output with a second
            // selector. Retain the original command in this case; changing
            // just the driver operand would not relocate the actual output.
            if value.as_bytes().split(|byte| *byte == b',').any(|word| {
                word.starts_with(b"-o") || word == b"--output" || word.starts_with(b"--output=")
            }) {
                return None;
            }
        } else if arg.iter_os_strings().any(|token| token == "-o") {
            // Do not mistake a forwarded or positional operand for -o.
            return None;
        }
    }
    selected.then(|| parsed.iter().flat_map(Argument::iter_os_strings).collect())
}

/// GCC's private LTO resolution filename is allocated randomly by the dry
/// run. Ordinary ELF eligibility proves that this plugin is inactive.
fn normalized_driver_arguments(args: Vec<OsString>) -> Vec<OsString> {
    args.into_iter()
        .map(|arg| {
            if arg.as_bytes().starts_with(b"-plugin-opt=-fresolution=") {
                "-plugin-opt=-fresolution=<scratch>".into()
            } else {
                arg
            }
        })
        .collect()
}

fn same_driver_selection(
    original: &DriverPlan,
    candidate: &DriverPlan,
    original_arguments: Vec<OsString>,
) -> bool {
    original.linker == candidate.linker
        && original.tools == candidate.tools
        && original.response_files == candidate.response_files
        && normalized_driver_arguments(original_arguments)
            == normalized_driver_arguments(candidate.arguments.clone())
}

/// Verify the actual linker command as well as its resolved inputs.
pub(super) fn equivalent_driver_arguments(
    original: &DriverPlan,
    candidate: &DriverPlan,
    cwd: &Path,
) -> anyhow::Result<bool> {
    let original_args = super::closure::relative_arguments(original.arguments.clone(), cwd)?;
    Ok(same_driver_selection(original, candidate, original_args))
}

pub(super) fn equivalent_search_selection(original: &DriverPlan, candidate: &DriverPlan) -> bool {
    same_driver_selection(original, candidate, original.arguments.clone())
        && original.discovery.opened_files == candidate.discovery.opened_files
        && original.discovery.executed_files == candidate.discovery.executed_files
        && original.discovery.interpreter_files == candidate.discovery.interpreter_files
}

fn contains_path(path: &Path, root: &Path) -> bool {
    lexical_path(path).starts_with(root)
        || path
            .canonicalize()
            .is_ok_and(|resolved| resolved.starts_with(root))
}

fn anchor(cwd: &Path, relatives: impl IntoIterator<Item = PathBuf>) -> Option<PathBuf> {
    let mut root = cwd.to_owned();
    for path in relatives {
        let path = lexical_path(&path);
        while !path.starts_with(&root) {
            if !root.pop() {
                return None;
            }
        }
    }
    (root.is_absolute() && root != Path::new("/")).then_some(root)
}

/// The backend whose serialized inputs the actual linker can interpret.
/// Never infer the backend solely from a filename or requested -flto flag.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum LinkCodegen {
    Native,
    Gcc,
    Llvm,
}

/// These options can cause deferred compilation to load data or emit files
/// relative to the link-time cwd. The ordinary source/debug coordinate
/// normalization does not describe those contracts.
fn codegen_observes_execution_path(argument: &OsStr) -> bool {
    let bytes = argument.as_encoded_bytes();
    let flags = [
        b"-fprofile-use".as_slice(),
        b"-fprofile-generate",
        b"-fprofile-arcs",
        b"-fprofile-dir",
        b"-fprofile-note",
        b"-fprofile-instr-use",
        b"-fprofile-instr-generate",
        b"-fprofile-sample-use",
        b"-fcs-profile-generate",
        b"-fmemory-profile",
        b"-fauto-profile",
        b"-fbranch-probabilities",
        b"-ftest-coverage",
        b"--coverage",
        b"-fcoverage-mapping",
        b"-fstack-usage",
        b"-fcallgraph-info",
        b"-fsave-optimization-record",
        b"-foptimization-record-file",
        b"-foffload-options",
        b"-save-temps",
    ];
    flags.iter().any(|flag| {
        bytes == *flag
            || bytes
                .strip_prefix(*flag)
                .is_some_and(|tail| tail.starts_with(b"="))
    }) || bytes.starts_with(b"-fdump-")
        || (bytes.starts_with(b"-fopt-info") && bytes.contains(&b'='))
}

fn gcc_lto_options_match(bytes: &[u8]) -> bool {
    bytes
        .split(|byte| *byte == 0)
        .filter(|record| !record.is_empty())
        .all(|record| {
            super::super::super::response_files::gnu_response_words(record).is_ok_and(|args| {
                !super::super::super::c_driver_environment::opaque_driver_extension(&args)
                    && !args.iter().any(|arg| codegen_observes_execution_path(arg))
            })
        })
}

fn relocatable_elf<'a, R: ReadRef<'a>>(data: R, backend: LinkCodegen) -> bool {
    let Ok(file) = object::File::parse(data) else {
        return false;
    };
    if file.kind() == ObjectKind::Dynamic {
        return true;
    }
    if file.kind() != ObjectKind::Relocatable {
        return false;
    }
    let mut gcc_ir = false;
    let mut gcc_options = false;
    for section in file.sections() {
        let Ok(name) = section.name_bytes() else {
            return false;
        };
        if name.starts_with(b".gnu.offload_lto_") {
            return false;
        }
        if name.starts_with(b".gnu.lto_") {
            if backend != LinkCodegen::Gcc {
                return false;
            }
            gcc_ir = true;
            if name == b".gnu.lto_.opts" || name.starts_with(b".gnu.lto_.opts.") {
                if !section.data().is_ok_and(gcc_lto_options_match) {
                    return false;
                }
                gcc_options = true;
            }
        }
        if [b".llvmbc".as_slice(), b".llvm.lto", b".llvm_bc"]
            .iter()
            .any(|prefix| name.starts_with(prefix))
            && backend != LinkCodegen::Llvm
        {
            return false;
        }
    }
    !gcc_ir || gcc_options
}

fn relocatable_member<'a, R: ReadRef<'a>>(data: R, backend: LinkCodegen) -> bool {
    if backend == LinkCodegen::Llvm
        && data
            .read_bytes_at(0, 4)
            .is_ok_and(|magic| matches!(magic, b"BC\xc0\xde" | b"\xde\xc0\x17\x0b"))
    {
        return true;
    }
    matches!(FileKind::parse(data), Ok(FileKind::Elf32 | FileKind::Elf64))
        && relocatable_elf(data, backend)
}

/// Read section headers and the GCC LTO option record, not full archives.
/// Thin archive members have independent closure entries.
pub(super) fn relocatable_input(path: &Path, backend: LinkCodegen) -> bool {
    let Ok(file) = File::open(path) else {
        return false;
    };
    let cache = ReadCache::new(file);
    if matches!(FileKind::parse(&cache), Ok(FileKind::Archive)) {
        let Ok(archive) = object::read::archive::ArchiveFile::parse(&cache) else {
            return false;
        };
        archive.members().all(|member| {
            member.is_ok_and(|member| {
                let (offset, size) = member.file_range();
                member.is_thin() || relocatable_member(cache.range(offset, size), backend)
            })
        })
    } else {
        relocatable_member(&cache, backend)
    }
}

// Diagnostic traces, maps and statistics may show logical worker paths.
// Explicit auxiliary outputs retain their actual path relationships until
// their delivery is independently projected.
fn observes_execution_path(argument: &OsStr) -> bool {
    let bytes = argument.as_encoded_bytes();
    [
        b"--reproduce".as_slice(),
        b"--dependency-file",
        b"--lto-obj-path",
        b"--thinlto-cache-dir",
        b"--thinlto-index-only",
        b"--thinlto-prefix-replace",
        b"--thinlto-object-suffix-replace",
        b"--lto-pass-remarks-output",
        b"--opt-remarks-filename",
        b"-save-temps",
        b"--save-temps",
    ]
    .iter()
    .any(|option| {
        bytes == *option
            || bytes
                .strip_prefix(*option)
                .is_some_and(|tail| tail.starts_with(b"="))
    }) || codegen_observes_execution_path(argument)
}

fn safe_output_parent(path: &Path) -> bool {
    path.parent().is_some_and(|parent| {
        parent
            .canonicalize()
            .is_ok_and(|physical| physical == lexical_path(parent))
    })
}

/// Preserve relative geometry and exact absolute operands, including
/// driver-only flags that do not reach the linker.
fn observed_path_roles(
    closure: &LinkClosure,
    capture: &CapturedInvocation,
    environment: &BTreeMap<OsString, OsString>,
    source: Option<&SourceObservation>,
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
        "CPATH",
        "C_INCLUDE_PATH",
        "CPLUS_INCLUDE_PATH",
        "OBJC_INCLUDE_PATH",
    ] {
        let source_search = matches!(
            name,
            "CPATH" | "C_INCLUDE_PATH" | "CPLUS_INCLUDE_PATH" | "OBJC_INCLUDE_PATH"
        );
        if source_search && source.is_none() {
            continue;
        }
        if let Some(value) = environment.get(OsStr::new(name)) {
            for path in std::env::split_paths(value) {
                if path.is_absolute() {
                    if !source_search {
                        absolute.insert(path);
                    }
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
        if source.is_some()
            && let Argument::Raw(path) = &arg
        {
            let path = Path::new(path);
            if path.is_relative() && path != Path::new("-") && path != Path::new("--") {
                relatives.insert(capture.cwd.join(path));
            }
        }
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
                if source.is_some() && matches!(arg.get_data(), Some(ArgData::Output(_))) {
                    relatives.insert(path.clone());
                }
                if source.is_none()
                    || !matches!(
                        arg.get_data(),
                        Some(ArgData::PreprocessorArgumentPath(_) | ArgData::Output(_))
                    )
                {
                    absolute.insert(path.clone());
                }
            } else {
                relatives.insert(capture.cwd.join(path));
            }
        }
    }
    if let Some(source) = source {
        relatives.insert(capture.cwd.join("../".repeat(source.parents)));
        // Absolute sources are witnessed by the actual frontend and its
        // line markers. Include sibling source directories in the geometry
        // without treating installed headers as project roots.
        relatives.extend(source.absolute_sources.iter().cloned());
        for path in source.module_coordinates() {
            if path.is_absolute() {
                absolute.insert(path.clone());
            } else {
                relatives.insert(capture.cwd.join(path));
            }
        }
    }
    Some((relatives, absolute))
}

fn collision_free(
    driver: &DriverPlan,
    closure: &LinkClosure,
    absolute: &std::collections::BTreeSet<PathBuf>,
    root: &Path,
) -> bool {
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
        .any(|path| contains_path(path, root) || collision(path))
        || closure
            .files
            .iter()
            .chain(&closure.directories)
            .chain(closure.outputs.keys())
            .chain(&driver.discovery.files)
            .chain(&driver.discovery.directories)
            .chain(&driver.compilation.inputs)
            .chain(&driver.compilation.directories)
            .any(|path| collision(path))
        || driver.discovery.opened_files.iter().any(|path| {
            contains_path(path, root)
                && !closure.files.contains(path)
                && !driver.compilation.inputs.contains(path)
        })
        || closure.outputs.keys().any(|path| !safe_output_parent(path))
        || driver
            .compilation
            .auxiliary
            .create_parent_files
            .iter()
            .any(|path| {
                path.parent().is_none_or(|parent| {
                    crate::output_staging::resolve_output_parent(parent)
                        .map_or(true, |(_, resolved)| resolved != lexical_path(parent))
                })
            })
    {
        debug!(
            "link relocation rejected: path collision under {}; absolute={absolute:?}; opened={:?}; outputs={:?}",
            root.display(),
            driver.discovery.opened_files,
            closure.outputs
        );
        return false;
    }
    true
}

/// A projected namespace must account for both rewritable linker operands
/// and literal references that cannot be changed by the compiler driver.
fn namespace_operands_match(
    driver: &DriverPlan,
    closure: &LinkClosure,
    capture: &CapturedInvocation,
    environment: &BTreeMap<OsString, OsString>,
    root: &Path,
    mut absolute: std::collections::BTreeSet<PathBuf>,
    compound: bool,
) -> bool {
    // A caller-selected absolute command operand can move only in a
    // compound namespace, where the driver's typed arguments are projected.
    // A symlink spelling outside that namespace must still remain literal.
    absolute.extend(
        closure
            .paths
            .command_absolute
            .iter()
            .filter(|path| !compound || !path.starts_with(root))
            .cloned(),
    );
    if compound
        && (!crate::compiler::canonical_native::project_coordinate(root)
            || root.components().count() <= 2)
    {
        return false;
    }
    if !collision_free(driver, closure, &absolute, root) {
        return false;
    }
    // A literal path can also occur in a non-path option or environment
    // string, such as a runpath. Do not silently rewrite those bytes.
    let root_bytes = root.as_os_str().as_encoded_bytes();
    let linker_arguments = if compound {
        let Ok(arguments) = super::closure::rewrite_arguments(driver.arguments.clone(), &|path| {
            projected_operand(root, path)
        }) else {
            return false;
        };
        arguments
    } else {
        driver.arguments.clone()
    };
    if linker_arguments
        .iter()
        .chain(
            capture
                .arguments
                .iter()
                .chain(environment.values())
                .filter(|_| !compound),
        )
        .any(|arg| memchr::memmem::find(arg.as_encoded_bytes(), root_bytes).is_some())
    {
        debug!(
            "link relocation rejected: literal reference to {}",
            root.display()
        );
        return false;
    }
    true
}

/// The selected anchor includes every relative traversal, even currently
/// absent search directories. Moving just cwd would break ../ dependencies.
pub(super) fn discover(
    driver: &DriverPlan,
    closure: &LinkClosure,
    capture: &CapturedInvocation,
    environment: &BTreeMap<OsString, OsString>,
    relocatable_inputs: &dyn Fn() -> bool,
    source: Option<&SourceObservation>,
) -> Option<PathBuf> {
    if !(driver.native_elf_linker
        || driver.relocatable_coff_linker()
        || (!driver.links && source.is_some_and(SourceObservation::is_module)))
        || driver.opaque_driver
        || (source.is_none()
            && (!driver.compilation.tools.is_empty()
                || !driver.compilation.generated.is_empty()
                || !driver.compilation.inputs.is_empty()))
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
        debug!(
            "link relocation rejected: backend={}, opaque driver={}, compilation tools={:?}, generated={:?}, inputs={:?}, opaque closure={}, cwd={}, path-observing args={:?}",
            driver.native_elf_linker,
            driver.opaque_driver,
            driver.compilation.tools,
            driver.compilation.generated,
            driver.compilation.inputs,
            closure.paths.opaque,
            capture.cwd.display(),
            capture
                .arguments
                .iter()
                .chain(&driver.arguments)
                .filter(|arg| observes_execution_path(arg))
                .collect::<Vec<_>>()
        );
        return None;
    }
    let (relatives, absolute) = observed_path_roles(closure, capture, environment, source)?;
    let root = anchor(&capture.cwd, relatives.clone()).or_else(|| {
        debug!("link relocation rejected: relative path geometry {relatives:?}");
        None
    })?;
    if !namespace_operands_match(
        driver,
        closure,
        capture,
        environment,
        &root,
        absolute,
        source.is_some(),
    ) {
        return None;
    }
    // The selected backend and its complete input closure must support
    // relocation; unknown serialized formats or extension contracts do not.
    if !relocatable_inputs()
        || (driver.native_elf_linker
            && closure.files.iter().any(|path| {
                !closure.paths.scripts.contains(path)
                    && !closure.opaque_files.contains(path)
                    && contains_path(path, &root)
                    && super::elf::DynamicInfo::read(path)
                        .map_or(true, |info| info.is_some_and(|info| info.soname.is_none()))
            }))
    {
        debug!(
            "link relocation rejected: object or dynamic input observes path under {}",
            root.display()
        );
        return None;
    }
    debug!("link relocation selected {}", root.display());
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
        for arg in ["--dependency-file=deps", "-fprofile-use", "-save-temps=obj"] {
            assert!(observes_execution_path(OsStr::new(arg)));
        }
        for arg in [
            "-Lrelative",
            "-flto=auto",
            "-flto=4",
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
