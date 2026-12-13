//! Auxiliary artifacts declared by the real compiler driver and frontend.
//! Optional files are not synthetic empty files: a compiler may legitimately
//! omit stack usage, coverage or optimization reports for a translation unit.
use std::{
    collections::{BTreeMap, BTreeSet},
    ffi::{OsStr, OsString},
    os::unix::ffi::{OsStrExt, OsStringExt},
    path::{Path, PathBuf},
};

use crate::compiler::{
    args::{ArgsIter, Argument},
    clang,
    gcc::{self, ArgData},
};
use anyhow::{Context, Result, ensure};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(in crate::compiler::native) struct AuxiliaryFile {
    pub required: bool,
    pub append: bool,
}

#[derive(Default)]
pub(in crate::compiler::native) struct AuxiliaryOutputs {
    pub files: BTreeMap<PathBuf, AuxiliaryFile>,
    pub generated_dirs: BTreeSet<PathBuf>,
    pub create_parent_files: BTreeSet<PathBuf>,
    pub fresh: bool,
}

impl AuxiliaryOutputs {
    pub fn file(&mut self, path: PathBuf, required: bool) {
        self.declare(
            path,
            AuxiliaryFile {
                required,
                append: false,
            },
        );
    }

    pub fn declare(&mut self, path: PathBuf, file: AuxiliaryFile) {
        if matches!(
            path.to_str(),
            Some("-" | "/dev/null" | "/dev/stdout" | "/dev/stderr")
        ) {
            return;
        }
        self.files
            .entry(path)
            .and_modify(|previous| {
                previous.required |= file.required;
                previous.append &= file.append;
            })
            .or_insert(file);
    }
    pub fn append_files(&self) -> BTreeSet<PathBuf> {
        self.files
            .iter()
            .filter(|(_, file)| file.append)
            .map(|(path, _)| path.clone())
            .collect()
    }

    pub fn merge(&mut self, other: Self) {
        for (path, file) in other.files {
            self.declare(path, file);
        }
        self.generated_dirs.extend(other.generated_dirs);
        self.create_parent_files.extend(other.create_parent_files);
        self.fresh |= other.fresh;
    }
}

fn flag_name(arg: &Argument<ArgData>) -> Option<&[u8]> {
    match arg {
        Argument::Raw(_) => None,
        Argument::UnknownFlag(flag) => Some(
            flag.as_bytes()
                .split(|byte| *byte == b'=')
                .next()
                .unwrap_or_else(|| flag.as_bytes()),
        ),
        Argument::Flag(flag, _) | Argument::WithValue(flag, _, _) => Some(flag.as_bytes()),
    }
}

/// All driver-only output selectors must use the exact driver path. The
/// dependency query must not execute those side effects on the caller.
pub(super) fn output_only_option(arg: &Argument<ArgData>) -> bool {
    flag_name(arg).is_some_and(|flag| {
        matches!(
            flag,
            b"-MJ"
                | b"-aux-info"
                | b"-fstack-usage"
                | b"-fcallgraph-info"
                | b"-fsave-optimization-record"
                | b"-fno-save-optimization-record"
                | b"-foptimization-record-file"
                | b"-foptimization-record-passes"
                | b"-ftime-trace"
                | b"-ftime-trace-granularity"
                | b"-ftime-report"
                | b"-ftime-report-details"
                | b"--save-stats"
                | b"-fprofile-note"
                | b"-fthin-link-bitcode"
                | b"-fdump-go-spec"
                | b"--serialize-diagnostics"
        ) || flag.starts_with(b"-fdump-")
            || flag.starts_with(b"-fopt-info")
    })
}

pub(in crate::compiler) fn requires_driver(arguments: &[OsString]) -> bool {
    ArgsIter::new(arguments.iter().cloned(), (gcc::ARGS, clang::ARGS))
        .with_double_dashes()
        .any(|arg| {
            arg.is_ok_and(|arg| {
                output_only_option(&arg)
                    || matches!(
                        arg.flag_str(),
                        Some("-dumpbase" | "-dumpbase-ext" | "-dumpdir")
                    )
            })
        })
}

pub(super) fn driver_outputs(arguments: &[OsString]) -> Result<AuxiliaryOutputs> {
    let mut outputs = AuxiliaryOutputs::default();
    let mut compilation_database = None;
    for arg in
        ArgsIter::new(arguments.iter().cloned(), (gcc::ARGS, clang::ARGS)).with_double_dashes()
    {
        let arg = arg?;
        if let Argument::WithValue("-MJ", ArgData::TooHard(path), _) = arg {
            // Clang's driver writes this itself, not its cc1 child.
            compilation_database = Some(PathBuf::from(path));
        }
    }
    if let Some(path) = compilation_database {
        outputs.file(path, true);
    }
    Ok(outputs)
}

#[derive(Default)]
struct GccDumpName {
    directory_prefix: OsString,
    base: Option<OsString>,
    extension: Option<OsString>,
}

impl GccDumpName {
    fn path(&self, remove_extension: bool, suffix: &[u8]) -> Result<PathBuf> {
        let base = self
            .base
            .as_ref()
            .context("GCC auxiliary output has no driver dumpbase")?;
        let base = if remove_extension {
            self.extension
                .as_ref()
                .and_then(|extension| base.as_bytes().strip_suffix(extension.as_bytes()))
                .unwrap_or_else(|| base.as_bytes())
        } else {
            base.as_bytes()
        };
        Ok(PathBuf::from(OsString::from_vec(
            [self.directory_prefix.as_bytes(), base, suffix].concat(),
        )))
    }
    fn parent(&self) -> Result<PathBuf> {
        let path = self.path(false, b"")?;
        Ok(path
            .parent()
            .filter(|parent| !parent.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."))
            .to_owned())
    }
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum GccSidecarKind {
    Stack,
    Callgraph,
    Coverage,
    OptimizationRecord,
    DynamicDump,
}

#[derive(Default)]
struct GccSidecars {
    dump: GccDumpName,
    enabled: BTreeSet<GccSidecarKind>,
    profile_note: Option<PathBuf>,
    aux_info: Option<PathBuf>,
}

/// GCC's ordinary fopen-based writers treat "-" as a literal pathname.
fn gcc_literal_path(path: &[u8]) -> PathBuf {
    if path == b"-" {
        PathBuf::from("./-")
    } else {
        PathBuf::from(OsStr::from_bytes(path))
    }
}

/// GCC opens explicit optimization information and aggregate dump files in
/// append mode. Individual pass dumps and graph sidecars replace their file.
fn explicit_gcc_dump(selector: &[u8], path: &[u8], outputs: &mut AuxiliaryOutputs) {
    let append = selector.starts_with(b"-fopt-info")
        || [
            b"-fdump-tree-all".as_slice(),
            b"-fdump-rtl-all",
            b"-fdump-ipa-all",
        ]
        .iter()
        .any(|prefix| {
            selector
                .strip_prefix(*prefix)
                .is_some_and(|suffix| suffix.is_empty() || suffix.starts_with(b"-"))
        });
    let destination = if matches!(selector, b"-fdump-final-insns" | b"-fdump-go-spec") {
        gcc_literal_path(path)
    } else {
        PathBuf::from(OsStr::from_bytes(path))
    };
    outputs.declare(
        destination,
        AuxiliaryFile {
            required: false,
            append,
        },
    );
    if selector.starts_with(b"-fdump-")
        && selector
            .split(|byte| *byte == b'-')
            .any(|option| option == b"graph")
        && !matches!(path, b"-" | b"/dev/null" | b"/dev/stdout" | b"/dev/stderr")
    {
        outputs.file(
            PathBuf::from(OsString::from_vec([path, b".dot"].concat())),
            false,
        );
    }
}

impl GccSidecars {
    fn option(&mut self, flag: &[u8], outputs: &mut AuxiliaryOutputs) {
        use GccSidecarKind::{Callgraph, Coverage, DynamicDump, OptimizationRecord, Stack};
        match flag {
            b"-fstack-usage" => {
                self.enabled.insert(Stack);
            }
            b"-fno-stack-usage" => {
                self.enabled.remove(&Stack);
            }
            b"-fno-callgraph-info" => {
                self.enabled.remove(&Callgraph);
            }
            b"-ftest-coverage" => {
                self.enabled.insert(Coverage);
            }
            b"-fno-test-coverage" => {
                self.enabled.remove(&Coverage);
            }
            b"-fsave-optimization-record" => {
                self.enabled.insert(OptimizationRecord);
            }
            b"-fno-save-optimization-record" => {
                self.enabled.remove(&OptimizationRecord);
            }
            b"-ftime-report" | b"-ftime-report-details" => outputs.fresh = true,
            // These are modifiers, not requests to produce a dump file.
            b"-fdump-passes"
            | b"-fdump-noaddr"
            | b"-fdump-unnumbered"
            | b"-fdump-unnumbered-links" => {}
            _ => {
                if flag == b"-fcallgraph-info" || flag.starts_with(b"-fcallgraph-info=") {
                    self.enabled.insert(Callgraph);
                } else if let Some(path) = flag.strip_prefix(b"-fprofile-note=") {
                    self.profile_note = Some(gcc_literal_path(path));
                } else if flag.starts_with(b"-fdump-") || flag.starts_with(b"-fopt-info") {
                    if let Some(index) = flag.iter().position(|byte| *byte == b'=') {
                        explicit_gcc_dump(&flag[..index], &flag[index + 1..], outputs);
                    } else if flag.starts_with(b"-fdump-") {
                        // GCC pass-number filenames are not known until execution.
                        self.enabled.insert(DynamicDump);
                    }
                }
            }
        }
    }
    fn finish(self, outputs: &mut AuxiliaryOutputs) -> Result<()> {
        if let Some(path) = self.aux_info {
            outputs.file(path, true);
        }
        for (kind, suffix, strip_extension) in [
            (GccSidecarKind::Stack, b".su".as_slice(), true),
            (GccSidecarKind::Callgraph, b".ci".as_slice(), true),
            (
                GccSidecarKind::OptimizationRecord,
                b".opt-record.json.gz".as_slice(),
                false,
            ),
        ] {
            if self.enabled.contains(&kind) {
                outputs.file(self.dump.path(strip_extension, suffix)?, false);
            }
        }
        if self.enabled.contains(&GccSidecarKind::Coverage) {
            let path = if let Some(path) = self.profile_note {
                path
            } else {
                self.dump.path(true, b".gcno")?
            };
            outputs.file(path, false);
        }
        if self.enabled.contains(&GccSidecarKind::DynamicDump) {
            outputs.generated_dirs.insert(self.dump.parent()?);
        }
        Ok(())
    }
}

fn gcc_outputs(args: &[OsString], outputs: &mut AuxiliaryOutputs) -> Result<()> {
    let mut sidecars = GccSidecars::default();
    let mut args = args.iter();
    while let Some(arg) = args.next() {
        match arg.as_bytes() {
            b"-dumpdir" | b"-dumpbase" | b"-dumpbase-ext" => {
                let value = args
                    .next()
                    .context("missing GCC dump naming operand")?
                    .clone();
                match arg.as_bytes() {
                    b"-dumpdir" => sidecars.dump.directory_prefix = value,
                    b"-dumpbase" => sidecars.dump.base = Some(value),
                    _ => sidecars.dump.extension = Some(value),
                }
            }
            b"-aux-info" => {
                let path = args
                    .next()
                    .context("missing GCC auxiliary info destination")?;
                // Unlike -o, GCC's aux-info treats '-' as a literal file.
                sidecars.aux_info = Some(gcc_literal_path(path.as_bytes()));
            }
            // These operands may themselves look like an output switch.
            b"-o"
            | b"-MF"
            | b"-MD"
            | b"-MMD"
            | b"-MT"
            | b"-MQ"
            | b"-D"
            | b"-U"
            | b"-I"
            | b"-include"
            | b"-imacros"
            | b"-isystem"
            | b"-iquote"
            | b"-idirafter"
            | b"-iprefix"
            | b"-iwithprefix"
            | b"-iwithprefixbefore"
            | b"-isysroot"
            | b"--param" => {
                args.next();
            }
            flag => sidecars.option(flag, outputs),
        }
    }
    sidecars.finish(outputs)
}

fn clang_outputs(args: &[OsString], outputs: &mut AuxiliaryOutputs) -> Result<()> {
    let mut args = args.iter();
    while let Some(arg) = args.next() {
        match arg.as_bytes() {
            b"-stack-usage-file"
            | b"-opt-record-file"
            | b"-split-dwarf-output"
            | b"-serialize-diagnostic-file" => {
                outputs.file(
                    PathBuf::from(args.next().context("missing Clang sidecar destination")?),
                    false,
                );
            }
            b"-ftime-trace" | b"-stats-file" => {
                outputs.fresh = true;
                outputs.file(
                    PathBuf::from(
                        args.next()
                            .context("missing Clang diagnostic destination")?,
                    ),
                    false,
                );
            }
            b"-ftime-report" | b"-ftime-report=per-pass" | b"-ftime-report=per-pass-run" => {
                outputs.fresh = true;
            }
            b"-o" | b"-D" | b"-U" | b"-I" | b"-include" | b"-imacros" | b"-isystem"
            | b"-iquote" | b"-idirafter" | b"-dependency-file" | b"-MT" | b"-MQ" | b"-triple"
            | b"-target-cpu" | b"-tune-cpu" | b"-target-feature" | b"-split-dwarf-file" | b"-x" => {
                args.next();
            }
            flag => {
                if let Some(path) = flag
                    .strip_prefix(b"-ftime-trace=")
                    .or_else(|| flag.strip_prefix(b"-stats-file="))
                {
                    outputs.fresh = true;
                    outputs.file(PathBuf::from(OsStr::from_bytes(path)), true);
                } else if let Some(path) = flag
                    .strip_prefix(b"-coverage-notes-file=")
                    .or_else(|| flag.strip_prefix(b"-fthin-link-bitcode="))
                {
                    outputs.file(PathBuf::from(OsStr::from_bytes(path)), false);
                }
            }
        }
    }
    Ok(())
}

pub(super) fn stage_outputs(program: &Path, args: &[OsString]) -> Result<AuxiliaryOutputs> {
    let mut outputs = AuxiliaryOutputs::default();
    let program = program
        .file_name()
        .and_then(OsStr::to_str)
        .unwrap_or_default();
    if program.starts_with("cc1") {
        gcc_outputs(args, &mut outputs)?;
    } else if args
        .first()
        .is_some_and(|arg| arg == "-cc1" || arg == "-cc1as")
    {
        clang_outputs(args, &mut outputs)?;
    } else if (program == "objcopy" || program.ends_with("-objcopy"))
        && args.first().is_some_and(|arg| arg == "--extract-dwo")
    {
        ensure!(args.len() >= 3, "missing objcopy split dwarf output");
        outputs.file(PathBuf::from(&args[2]), true);
    }
    Ok(outputs)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn actual_gcc_dump_name_and_optional_outputs() -> Result<()> {
        let args = [
            "-dumpdir",
            "sub/prefix-",
            "-dumpbase",
            "custom.ext",
            "-dumpbase-ext",
            ".ext",
            "-fstack-usage",
            "-ftest-coverage",
            "-fsave-optimization-record",
            "-fopt-info-optimized=info.txt",
            "-fdump-tree-optimized",
            "-aux-info",
            "aux.txt",
        ]
        .map(OsString::from);
        let outputs = stage_outputs(Path::new("cc1"), &args)?;
        assert_eq!(
            outputs.files,
            [
                "sub/prefix-custom.su",
                "sub/prefix-custom.gcno",
                "sub/prefix-custom.ext.opt-record.json.gz",
                "info.txt",
                "aux.txt"
            ]
            .into_iter()
            .map(|name| (
                PathBuf::from(name),
                AuxiliaryFile {
                    required: name == "aux.txt",
                    append: name == "info.txt"
                }
            ))
            .collect()
        );
        assert_eq!(
            outputs.generated_dirs,
            BTreeSet::from([PathBuf::from("sub")])
        );
        Ok(())
    }
    #[test]
    fn gcc_explicit_dump_names_distinguish_append_replace_and_graph() -> Result<()> {
        let args = [
            "-dumpbase",
            "a.c",
            "-fopt-info-all=remarks.txt",
            "-fdump-tree-all-graph=combined.txt",
            "-fdump-tree-optimized-graph=one.txt",
            "-fdump-tree-all=both.txt",
            "-fdump-tree-optimized=both.txt",
        ]
        .map(OsString::from);
        let outputs = stage_outputs(Path::new("cc1"), &args)?;
        assert_eq!(
            outputs.files,
            [
                ("remarks.txt", true),
                ("combined.txt", true),
                ("combined.txt.dot", false),
                ("one.txt", false),
                ("one.txt.dot", false),
                ("both.txt", false),
            ]
            .into_iter()
            .map(|(name, append)| (
                PathBuf::from(name),
                AuxiliaryFile {
                    required: false,
                    append
                }
            ))
            .collect()
        );
        Ok(())
    }

    #[test]
    fn gcc_dash_outputs_follow_each_writer_semantics() -> Result<()> {
        for args in [
            vec!["-dumpbase", "a.c", "-ftest-coverage", "-fprofile-note=-"],
            vec!["-dumpbase", "a.c", "-fdump-final-insns=-"],
            vec!["-dumpbase", "a.c", "-aux-info", "-"],
        ] {
            let args = args.into_iter().map(OsString::from).collect::<Vec<_>>();
            let outputs = stage_outputs(Path::new("cc1"), &args)?;
            assert!(outputs.files.contains_key(Path::new("./-")));
        }
        let args =
            ["-dumpbase", "a.c", "-fdump-tree-all=-", "-fopt-info-all=-"].map(OsString::from);
        assert!(stage_outputs(Path::new("cc1"), &args)?.files.is_empty());
        Ok(())
    }

    #[test]
    fn actual_clang_sidecars_and_timing() -> Result<()> {
        let args = [
            "-cc1",
            "-stack-usage-file",
            "x.su",
            "-opt-record-file",
            "x.opt.yaml",
            "-coverage-notes-file=x.gcno",
            "-coverage-data-file=x.gcda",
            "-split-dwarf-file",
            "debug-reference.dwo",
            "-split-dwarf-output",
            "x.dwo",
            "-ftime-trace=x.json",
        ]
        .map(OsString::from);
        let outputs = stage_outputs(Path::new("clang"), &args)?;
        assert_eq!(
            outputs.files,
            ["x.su", "x.opt.yaml", "x.gcno", "x.dwo", "x.json"]
                .into_iter()
                .map(|name| (
                    PathBuf::from(name),
                    AuxiliaryFile {
                        required: name == "x.json",
                        append: false
                    }
                ))
                .collect()
        );
        assert!(outputs.fresh);
        Ok(())
    }
    #[test]
    fn driver_only_sidecar_is_not_a_source_or_macro_operand() -> Result<()> {
        let args = ["-D", "-MJ", "-MJ", "fragment.json", "-c", "a.c"].map(OsString::from);
        assert!(requires_driver(&args));
        assert_eq!(
            driver_outputs(&args)?.files,
            BTreeMap::from([(
                PathBuf::from("fragment.json"),
                AuxiliaryFile {
                    required: true,
                    append: false
                }
            )])
        );
        assert!(!requires_driver(
            &["-o", "-ftime-trace", "a.c"].map(OsString::from)
        ));
        Ok(())
    }
}
