// Copyright 2016 Mozilla Foundation
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

use crate::build_runtime::ContentId;
use crate::compiler::args::{
    ArgDisposition, ArgInfo, ArgToStringResult, ArgsIter, Argument, FromArg, IntoArg,
    PathTransformerFn, SearchableArgInfo,
};
use crate::compiler::c::{
    ArtifactDescriptor, CCompileContext, CCompilerImpl, CCompilerKind, CPreprocessContext,
    ParsedArguments, PreprocessMode,
};
use crate::compiler::c::{assembler_include_dirs, is_native_codegen_arg};

use crate::compiler::{ColorMode, CompilerArguments, Language, clang};
use crate::dist;
use crate::mock_command::{CommandCreatorSync, RunCommand};
use crate::util::{OsStrExt, run_input_output};
use async_trait::async_trait;
use log::Level::Trace;
use std::collections::HashMap;
use std::ffi::{OsStr, OsString};
use std::path::{Path, PathBuf};
use std::process;

use crate::errors::{Result, anyhow};

/// A struct on which to implement `CCompilerImpl`.
#[derive(Clone, Debug)]
pub struct Gcc {
    pub gplusplus: bool,
    pub version: Option<String>,
    pub assembler_digest: Option<ContentId>,
}

pub(super) enum ForwardedDependencyOption {
    Flag,
    Operand,
}

/// GCC module dependency writers are not part of a discovery query.
pub(super) fn module_dependency_writer_option(bytes: &[u8]) -> bool {
    matches!(bytes, b"-Mmodules" | b"-Mno-modules")
        || [
            b"-fdeps-format=".as_slice(),
            b"-fdeps-file=",
            b"-fdeps-target=",
        ]
        .iter()
        .any(|flag| bytes.starts_with(flag))
}

/// GCC cc1 and Clang's comma forwarding differ from their driver options.
pub(super) fn forwarded_dependency_option(
    token: &[u8],
    gcc: bool,
    wp: bool,
) -> Option<ForwardedDependencyOption> {
    if matches!(token, b"-MF" | b"-MT" | b"-MQ" | b"-dependency-file")
        || ((gcc || wp) && matches!(token, b"-MD" | b"-MMD"))
    {
        Some(ForwardedDependencyOption::Operand)
    } else if (gcc && module_dependency_writer_option(token))
        || matches!(token, b"-M" | b"-MM" | b"-MD" | b"-MMD" | b"-MP" | b"-MG")
        || [b"-MF".as_slice(), b"-MT", b"-MQ"]
            .iter()
            .any(|prefix| token.starts_with(prefix) && token.len() > prefix.len())
    {
        Some(ForwardedDependencyOption::Flag)
    } else {
        None
    }
}

#[async_trait]
impl CCompilerImpl for Gcc {
    fn kind(&self) -> CCompilerKind {
        CCompilerKind::Gcc
    }
    fn plusplus(&self) -> bool {
        self.gplusplus
    }
    fn version(&self) -> Option<String> {
        self.version.clone()
    }
    fn assembler_digest(&self) -> Option<ContentId> {
        self.assembler_digest
    }
    fn parse_prepared_arguments(
        &self,
        arguments: &[OsString],
        cwd: &Path,
        _env_vars: &[(OsString, OsString)],
    ) -> CompilerArguments<ParsedArguments> {
        parse_arguments(arguments, cwd, ARGS, self.gplusplus, self.kind())
    }

    async fn preprocess<T>(&self, context: CPreprocessContext<'_, T>) -> Result<process::Output>
    where
        T: CommandCreatorSync,
    {
        let ignorable_whitespace_flags = vec!["-P".to_string()];
        preprocess(
            context,
            GccPreprocessConfig {
                ignorable_whitespace_flags,
                language_to_arg: language_to_gcc_arg,
            },
        )
        .await
    }

    fn generate_native_command(
        &self,
        context: CCompileContext<'_>,
    ) -> Result<crate::compiler::NativeCommand> {
        generate_native_command(context, self.kind(), language_to_gcc_arg)
    }
}

ArgData! { pub
    TooHardFlag,
    TooHard(OsString),
    DiagnosticsColor(OsString),
    DiagnosticsColorFlag,
    NoDiagnosticsColorFlag,
    // Should only be necessary for -Xclang flags - unknown flags not hidden behind
    // that are assumed to not affect compilation
    PassThroughFlag,
    PassThrough(OsString),
    PassThroughPath(PathBuf),
    PreprocessorArgumentFlag,
    PreprocessorArgument(OsString),
    PreprocessorArgumentPath(PathBuf),
    // Used for arguments that shouldn't affect the computed hash
    UnhashedFlag,
    Unhashed(OsString),
    DoCompilation,
    StdinInput,
    Output(PathBuf),
    NeedDepTarget,
    // Though you might think this should be a path as it's a Makefile target,
    // it's not treated as a path by the compiler - it's just written wholesale
    // (including any funny make syntax) into the dep file.
    DepTarget(OsString),
    DepArgumentPath(PathBuf),
    Language(OsString),
    SplitDwarf,
    ProfileGenerate,
    ClangProfileUse(PathBuf),
    TestCoverage,
    Coverage,
    ModuleOnlyFlag,
    ExtraHashFile(PathBuf),
    // Only valid for clang, but this needs to be here since clang shares gcc's arg parsing.
    // For -fmodule-file which can be either "path" or "name=path"
    ExtraHashFileClangModuleFile(OsString),
    // For -fmodule-output
    ClangModuleOutput(OsString),
    XClang(OsString),
    Arch(OsString),
    PedanticFlag,
    Standard(OsString),
    SerializeDiagnostics(PathBuf),
    // Only valid for clang, but this needs to be here since clang shares gcc's
    // arg parsing.
    IntegratedAs,
    NoIntegratedAs,
}

use self::ArgData::{
    Arch, ClangModuleOutput, ClangProfileUse, Coverage, DepArgumentPath, DepTarget,
    DiagnosticsColor, DiagnosticsColorFlag, DoCompilation, ExtraHashFile,
    ExtraHashFileClangModuleFile, IntegratedAs, Language as LanguageArg, ModuleOnlyFlag,
    NeedDepTarget, NoDiagnosticsColorFlag, NoIntegratedAs, Output, PassThrough, PassThroughFlag,
    PassThroughPath, PedanticFlag, PreprocessorArgument, PreprocessorArgumentFlag,
    PreprocessorArgumentPath, ProfileGenerate, SerializeDiagnostics, SplitDwarf, Standard,
    StdinInput, TestCoverage, TooHard, TooHardFlag, Unhashed, UnhashedFlag, XClang,
};

const ARCH_FLAG: &str = "-arch";

// When `.S` input is preprocessed locally, the worker sees plain assembler.
// Driver options for compiler-generated unwind tables are valid for the original
// assembler-with-cpp pipeline but cannot affect an already-preprocessed assembly
// stream; Clang therefore diagnoses them as unused under `-x assembler`.
fn common_arg_is_unused_after_assembler_preprocessing(arg: &OsStr) -> bool {
    matches!(
        arg.to_str(),
        Some(
            "-fasynchronous-unwind-tables"
                | "-fno-asynchronous-unwind-tables"
                | "-funwind-tables"
                | "-fno-unwind-tables"
        )
    )
}

/// GCC and Clang use 1 when a -D operand contains no '='. This also
/// applies to function-like, extended and non-ASCII macro names. Canonicalize
/// separated/concatenated -D and -U spellings without reordering definitions.
#[cfg(all(feature = "dist-client", target_os = "linux"))]
pub(super) fn canonical_macro_options(arguments: &[OsString]) -> Result<Vec<OsString>> {
    let mut result = Vec::new();
    for argument in
        ArgsIter::new(arguments.iter().cloned(), (ARGS, clang::ARGS)).with_double_dashes()
    {
        let argument = argument?;
        if let Argument::WithValue(flag @ ("-D" | "-U"), PreprocessorArgument(value), _) = &argument
            && !value.is_empty()
        {
            let mut canonical = OsString::from(flag);
            canonical.push(value);
            if *flag == "-D" && !value.as_encoded_bytes().contains(&b'=') {
                canonical.push("=1");
            }
            result.push(canonical);
        } else {
            result.extend(argument.iter_os_strings());
        }
    }
    Ok(result)
}

/// Canonicalize aliases and explicit defaults for ordinary C-family frontend
/// actions. Work on parsed tokens to avoid treating an operand as an option.
/// Preserve ordering when other optimization/debug selectors are present.
#[cfg(all(feature = "dist-client", target_os = "linux"))]
pub(super) fn canonical_scalar_options(
    arguments: &[OsString],
    kind: CCompilerKind,
) -> Result<Vec<OsString>> {
    let parsed = ArgsIter::new(arguments.iter().cloned(), (ARGS, clang::ARGS))
        .with_double_dashes()
        .collect::<std::result::Result<Vec<_>, _>>()?;
    let count = |prefix: &[u8]| {
        parsed
            .iter()
            .filter(|arg| {
                !matches!(arg, Argument::Raw(_))
                    && arg.flag_or_raw().as_encoded_bytes().starts_with(prefix)
            })
            .count()
    };
    let optimization = count(b"-O");
    let debug = parsed
        .iter()
        .filter(|arg| {
            !matches!(arg, Argument::Raw(_))
                && super::c::enables_debug_information(arg.flag_or_raw().as_encoded_bytes())
        })
        .count();
    let mut result = Vec::new();
    let mut show_diagnostic_option = true;
    for arg in parsed {
        if let Argument::UnknownFlag(flag) = &arg {
            let canonical = match flag.to_str() {
                Some("-O0") if optimization == 1 => continue,
                Some("-g0") if debug == 0 => continue,
                Some("-O") => Some("-O1"),
                Some("-g") => Some("-g2"),
                // Both drivers show warning option names by default. These
                // switches select the last effective display policy, not a
                // diagnostic category or its error/warning severity.
                Some("-fdiagnostics-show-option" | "-fno-diagnostics-show-option") => {
                    show_diagnostic_option = flag == "-fdiagnostics-show-option";
                    continue;
                }
                Some("-frecord-gcc-switches") if kind == CCompilerKind::Clang => {
                    Some("-frecord-command-line")
                }
                Some("-fno-record-gcc-switches") if kind == CCompilerKind::Clang => {
                    Some("-fno-record-command-line")
                }
                Some("-grecord-gcc-switches") if kind == CCompilerKind::Clang => {
                    Some("-grecord-command-line")
                }
                Some("-gno-record-gcc-switches") if kind == CCompilerKind::Clang => {
                    Some("-gno-record-command-line")
                }
                _ => None,
            };
            if let Some(canonical) = canonical {
                result.push(canonical.into());
                continue;
            }
        }
        result.extend(arg.iter_os_strings());
    }

    if !show_diagnostic_option {
        result.push("-fno-diagnostics-show-option".into());
    }
    Ok(result)
}

/// A named-tool lookup selects an installation component, not a compilation.
/// Retain target, multilib, search and extension options; strip ordinary
/// frontend code-generation and diagnostic settings from the actual query.
#[cfg(all(feature = "dist-client", target_os = "linux", target_env = "gnu"))]
pub(super) fn tool_lookup_arguments(arguments: &[OsString]) -> Result<Vec<OsString>> {
    let mut result = Vec::new();
    for arg in ArgsIter::new(arguments.iter().cloned(), (ARGS, clang::ARGS)).with_double_dashes() {
        let arg = arg?;
        let flag = arg.flag_or_raw().as_encoded_bytes();
        let irrelevant = !matches!(arg, Argument::Raw(_))
            && (matches!(
                flag,
                b"-O"
                    | b"-O0"
                    | b"-O1"
                    | b"-O2"
                    | b"-O3"
                    | b"-Og"
                    | b"-Os"
                    | b"-Oz"
                    | b"-Ofast"
                    | b"-g"
                    | b"-g0"
                    | b"-g1"
                    | b"-g2"
                    | b"-g3"
                    | b"-v"
                    | b"--verbose"
            ) || [
                b"-fdebug-prefix-map=".as_slice(),
                b"-ffile-prefix-map=",
                b"-fmacro-prefix-map=",
                b"-frandom-seed=",
                b"-fdiagnostics-",
                b"-frecord-",
                b"-fno-record-",
                b"-grecord-",
                b"-gno-record-",
            ]
            .iter()
            .any(|prefix| flag.starts_with(prefix))
                || matches!(&arg, Argument::UnknownFlag(_))
                    && flag.starts_with(b"-W")
                    && ![b"-Wa,".as_slice(), b"-Wl,", b"-Wp,"]
                        .iter()
                        .any(|prefix| flag.starts_with(prefix)));
        if !irrelevant {
            result.extend(arg.iter_os_strings());
        }
    }
    Ok(result)
}

pub(super) fn dist_common_args(
    parsed_args: &ParsedArguments,
    worker_reprocesses: bool,
) -> Vec<OsString> {
    if !worker_reprocesses && parsed_args.language == Language::AssemblerToPreprocess {
        parsed_args
            .common_args
            .iter()
            .filter(|arg| !common_arg_is_unused_after_assembler_preprocessing(arg))
            .cloned()
            .collect()
    } else {
        parsed_args.common_args.clone()
    }
}

/// GNU assembler information options that exit without producing an
/// object. Match actual option tokens, not operands with the same spelling.
#[cfg(all(feature = "dist-client", target_os = "linux"))]
pub fn assembler_information_query<'a>(mut args: impl Iterator<Item = &'a OsStr>) -> bool {
    while let Some(arg) = args.next() {
        if matches!(arg.to_str(), Some("--version" | "--help" | "--target-help")) {
            return true;
        }
        if matches!(
            arg.to_str(),
            Some("-o" | "-I" | "--defsym" | "--debug-prefix-map" | "--MD")
        ) {
            args.next();
        }
    }
    false
}

// Mostly taken from https://github.com/ccache/ccache/blob/master/src/ccache/compopt.cpp#L52-L183
pub static ARGS: &[ArgInfo<ArgData>] = &[
    flag!("-", StdinInput),
    flag!("--coverage", Coverage),
    take_arg!("--param", OsString, Separated, PassThrough),
    flag!("--save-temps", TooHardFlag),
    flag!("--save-temps=cwd", TooHardFlag),
    flag!("--save-temps=obj", TooHardFlag),
    take_arg!(
        "--serialize-diagnostics",
        PathBuf,
        Separated,
        SerializeDiagnostics
    ),
    take_arg!("--sysroot", PathBuf, CanBeSeparated(b'='), PassThroughPath),
    take_arg!("-A", OsString, Separated, PreprocessorArgument),
    take_arg!("-B", PathBuf, CanBeSeparated, PassThroughPath),
    take_arg!("-D", OsString, CanBeSeparated, PreprocessorArgument),
    flag!("-E", TooHardFlag),
    take_arg!("-F", PathBuf, CanBeSeparated, PreprocessorArgumentPath),
    take_arg!("-G", OsString, Separated, PassThrough),
    take_arg!("-I", PathBuf, CanBeSeparated, PreprocessorArgumentPath),
    take_arg!("-L", OsString, CanBeSeparated, PassThrough),
    flag!("-M", TooHardFlag),
    flag!("-MD", NeedDepTarget),
    take_arg!("-MF", PathBuf, Separated, DepArgumentPath),
    flag!("-MM", TooHardFlag),
    flag!("-MMD", NeedDepTarget),
    flag!("-MP", NeedDepTarget),
    take_arg!("-MQ", OsString, Separated, DepTarget),
    take_arg!("-MT", OsString, Separated, DepTarget),
    flag!("-P", TooHardFlag),
    take_arg!("-T", OsString, CanBeSeparated, PassThrough),
    take_arg!("-U", OsString, CanBeSeparated, PreprocessorArgument),
    take_arg!("-V", OsString, Separated, PassThrough),
    flag!("-Werror=pedantic", PedanticFlag),
    take_arg!("-Wl", OsString, Concatenated(b','), PassThrough),
    take_arg!("-Wp", OsString, Concatenated(b','), PreprocessorArgument),
    flag!("-Wpedantic", PedanticFlag),
    take_arg!("-Xassembler", OsString, Separated, PassThrough),
    take_arg!("-Xlinker", OsString, Separated, PassThrough),
    take_arg!("-Xpreprocessor", OsString, Separated, PreprocessorArgument),
    take_arg!(ARCH_FLAG, OsString, Separated, Arch),
    take_arg!("-aux-info", OsString, Separated, PassThrough),
    take_arg!("-b", OsString, Separated, PassThrough),
    flag!("-c", DoCompilation),
    take_arg!("-dumpbase", OsString, Separated, PassThrough),
    take_arg!("-dumpbase-ext", OsString, Separated, PassThrough),
    take_arg!("-dumpdir", OsString, Separated, PassThrough),
    take_arg!("-e", OsString, Separated, PassThrough),
    take_arg!("-fcallgraph-info", OsString, Concatenated(b'='), TooHard),
    take_arg!(
        "-fdiagnostics-color",
        OsString,
        Concatenated(b'='),
        DiagnosticsColor
    ),
    // GCC named modules require the native driver's dynamic output contract.
    // Clang's implicit header-module cache is not that contract.
    flag!("-fmodules", TooHardFlag),
    flag!("-fmodules-ts", TooHardFlag),
    flag!("-fno-diagnostics-color", NoDiagnosticsColorFlag),
    flag!("-fno-profile-generate", TooHardFlag),
    flag!("-fno-profile-use", TooHardFlag),
    flag!("-fno-working-directory", PreprocessorArgumentFlag),
    take_arg!("-fplugin", OsString, Concatenated(b'='), TooHard),
    flag!("-fprofile-arcs", ProfileGenerate),
    flag!("-fprofile-generate", ProfileGenerate),
    take_arg!("-fprofile-use", OsString, Concatenated, TooHard),
    flag!("-frepo", TooHardFlag),
    flag!("-fstack-usage", TooHardFlag),
    flag!("-fsyntax-only", TooHardFlag),
    flag!("-ftest-coverage", TestCoverage),
    flag!("-fworking-directory", PreprocessorArgumentFlag),
    flag!("-gsplit-dwarf", SplitDwarf),
    take_arg!(
        "-idirafter",
        PathBuf,
        CanBeSeparated,
        PreprocessorArgumentPath
    ),
    take_arg!(
        "-iframework",
        PathBuf,
        CanBeSeparated,
        PreprocessorArgumentPath
    ),
    take_arg!(
        "-imacros",
        PathBuf,
        CanBeSeparated,
        PreprocessorArgumentPath
    ),
    take_arg!(
        "-imultilib",
        PathBuf,
        CanBeSeparated,
        PreprocessorArgumentPath
    ),
    take_arg!(
        "-include",
        PathBuf,
        CanBeSeparated,
        PreprocessorArgumentPath
    ),
    take_arg!("-index-store-path", OsString, Separated, TooHard),
    take_arg!("-install_name", OsString, Separated, PassThrough),
    take_arg!(
        "-iprefix",
        PathBuf,
        CanBeSeparated,
        PreprocessorArgumentPath
    ),
    take_arg!("-iquote", PathBuf, CanBeSeparated, PreprocessorArgumentPath),
    take_arg!(
        "-isysroot",
        PathBuf,
        CanBeSeparated,
        PreprocessorArgumentPath
    ),
    take_arg!(
        "-isystem",
        PathBuf,
        CanBeSeparated,
        PreprocessorArgumentPath
    ),
    take_arg!("-ivfsstatcache", PathBuf, CanBeSeparated, PassThroughPath),
    take_arg!(
        "-iwithprefix",
        PathBuf,
        CanBeSeparated,
        PreprocessorArgumentPath
    ),
    take_arg!(
        "-iwithprefixbefore",
        PathBuf,
        CanBeSeparated,
        PreprocessorArgumentPath
    ),
    take_arg!("-l", OsString, CanBeSeparated, PassThrough),
    flag!("-nostdinc", PreprocessorArgumentFlag),
    flag!("-nostdinc++", PreprocessorArgumentFlag),
    take_arg!("-o", PathBuf, CanBeSeparated, Output),
    flag!("-pedantic", PedanticFlag),
    flag!("-pedantic-errors", PedanticFlag),
    flag!("-pipe", UnhashedFlag),
    flag!("-remap", PreprocessorArgumentFlag),
    flag!("-save-temps", TooHardFlag),
    flag!("-save-temps=cwd", TooHardFlag),
    flag!("-save-temps=obj", TooHardFlag),
    take_arg!("-std", OsString, Concatenated(b'='), Standard),
    take_arg!(
        "-stdlib",
        OsString,
        Concatenated(b'='),
        PreprocessorArgument
    ),
    flag!("-trigraphs", PreprocessorArgumentFlag),
    take_arg!("-u", OsString, CanBeSeparated, PassThrough),
    take_arg!("-x", OsString, CanBeSeparated, LanguageArg),
    take_arg!("-z", OsString, CanBeSeparated, PassThrough),
    take_arg!("@", OsString, Concatenated, TooHard),
];

/// Resolve the file operand in Clang's -fmodule-file=path and
/// -fmodule-file=name=path forms without losing non-Unicode path bytes.
pub(super) fn clang_module_file_path(cwd: &Path, value: &OsStr) -> PathBuf {
    cwd.join(clang_module_file_parts(value).1)
}

fn record_clang_module_input(
    cwd: &Path,
    value: &OsStr,
    eager: &mut Vec<PathBuf>,
    named: &mut Vec<PathBuf>,
) {
    let (name, path) = clang_module_file_parts(value);
    let inputs = if name.is_empty() { eager } else { named };
    inputs.push(cwd.join(path));
}

/// Retain the optional module-name prefix separately from the filesystem
/// operand. The path may itself contain additional '=' bytes.
pub(super) fn clang_module_file_parts(value: &OsStr) -> (&OsStr, &OsStr) {
    let bytes = value.as_encoded_bytes();
    let index = bytes
        .iter()
        .position(|byte| *byte == b'=')
        .map_or(0, |index| index + 1);
    // SAFETY: both slices are split immediately after an ASCII '=' byte,
    // a valid encoded OsStr boundary (or at the start of the string).
    unsafe {
        (
            OsStr::from_encoded_bytes_unchecked(&bytes[..index]),
            OsStr::from_encoded_bytes_unchecked(&bytes[index..]),
        )
    }
}

/// Parse `arguments`, determining whether it is supported.
///
/// If any of the entries in `arguments` result in a compilation that
/// cannot be cached, return `CompilerArguments::CannotCache`.
/// If the commandline described by `arguments` is not compilation,
/// return `CompilerArguments::NotCompilation`.
/// Otherwise, return `CompilerArguments::Ok(ParsedArguments)`, with
/// the `ParsedArguments` struct containing information parsed from
/// `arguments`.
#[expect(
    clippy::too_many_lines,
    reason = "single-pass argument parser keeps interdependent flag state and ordering visible; splitting would require a state bag threaded through helpers"
)]
pub fn parse_arguments<S>(
    arguments: &[OsString],
    cwd: &Path,
    arg_info: S,
    plusplus: bool,
    kind: CCompilerKind,
) -> CompilerArguments<ParsedArguments>
where
    S: SearchableArgInfo<ArgData>,
{
    enum DepArgumentRequirePath {
        NotNeeded,
        Missing,
        Provided,
    }

    let mut output_arg = None;
    let mut module_output_path = None;
    let mut module_only_flag = false;
    let mut input_arg = None;
    let mut double_dash_input = false;
    let mut dep_target = None;
    let mut dep_flag = OsString::from("-MT");
    let mut common_args = vec![];
    let mut arch_args = vec![];
    let mut unhashed_args = vec![];
    let mut preprocessor_args = vec![];
    let mut dependency_args = vec![];
    let mut extra_hash_files = vec![];
    let mut named_module_files = Vec::new();
    let mut compilation = false;
    let mut multiple_input = false;
    let mut multiple_input_files = Vec::new();
    let mut split_dwarf = false;
    let mut need_explicit_dep_target = false;
    let mut dep_path = None;
    let mut need_explicit_dep_argument_path = DepArgumentRequirePath::NotNeeded;
    let mut language = None;
    // Clang assembles in-process unless told otherwise; the other compilers
    // parsed here always hand off to a separate assembler.
    let mut integrated_assembler = kind == CCompilerKind::Clang;
    let mut compilation_flag = OsString::new();
    let mut profile_generate = false;
    let mut outputs_gcno = false;
    let mut xclangs: Vec<OsString> = vec![];
    let mut color_mode = ColorMode::Auto;
    let mut seen_arch = None;
    let mut serialize_diagnostics = None;

    let mut args_iter = ArgsIter::new(arguments.iter().cloned(), arg_info);
    if kind == CCompilerKind::Clang {
        args_iter = args_iter.with_double_dashes();
    }
    for arg in args_iter {
        let arg = try_or_cannot_cache!(arg, "argument parse");
        if arg.has_at_prefixed_separable_value() {
            cannot_cache!("@");
        }

        match arg.get_data() {
            Some(TooHardFlag | TooHard(_)) => {
                let Some(flag) = arg.flag_str() else {
                    cannot_cache!("unsupported compiler option", format!("{arg:?}"));
                };
                cannot_cache!(flag)
            }
            Some(ModuleOnlyFlag) => module_only_flag = true,
            Some(SplitDwarf) => split_dwarf = true,
            Some(DoCompilation) => {
                let Some(flag) = arg.flag_str() else {
                    cannot_cache!("compilation flag was not representable", format!("{arg:?}"));
                };
                compilation = true;
                compilation_flag = OsString::from(flag);
            }
            Some(StdinInput) => {
                if !matches!(kind, CCompilerKind::Gcc | CCompilerKind::Clang) {
                    cannot_cache!("stdin unsupported by compiler");
                }
                let val = OsString::from("-");
                if input_arg.is_some() {
                    multiple_input = true;
                    multiple_input_files.push(val.clone());
                }
                input_arg = Some(val);
            }
            Some(ProfileGenerate) => profile_generate = true,
            Some(ClangProfileUse(path)) => {
                extra_hash_files.push(clang::resolve_profile_use_path(path, cwd));
            }
            Some(TestCoverage) => outputs_gcno = true,
            Some(Coverage) => {
                outputs_gcno = true;
                profile_generate = true;
            }
            Some(IntegratedAs) => integrated_assembler = true,
            Some(NoIntegratedAs) => integrated_assembler = false,
            Some(DiagnosticsColorFlag) => color_mode = ColorMode::On,
            Some(NoDiagnosticsColorFlag) => color_mode = ColorMode::Off,
            Some(DiagnosticsColor(value)) => {
                color_mode = match value.to_str().unwrap_or("auto") {
                    "" | "always" => ColorMode::On,
                    "never" => ColorMode::Off,
                    _ => ColorMode::Auto,
                };
            }
            Some(Output(p)) => output_arg = Some(p.clone()),
            Some(ClangModuleOutput(p)) => {
                if let Some(p) = p.split_prefix("=") {
                    module_output_path = Some(Some(PathBuf::from(p)));
                } else if p.is_empty() {
                    module_output_path = Some(None);
                } else {
                    cannot_cache!(
                        "unknown module output format",
                        p.to_string_lossy().into_owned()
                    );
                }
            }
            Some(NeedDepTarget) => {
                need_explicit_dep_target = true;
                if matches!(
                    need_explicit_dep_argument_path,
                    DepArgumentRequirePath::NotNeeded
                ) {
                    need_explicit_dep_argument_path = DepArgumentRequirePath::Missing;
                }
            }
            Some(DepTarget(s)) => {
                let Some(flag) = arg.flag_str() else {
                    cannot_cache!(
                        "dependency target flag was not representable",
                        format!("{arg:?}")
                    );
                };
                dep_flag = OsString::from(flag);
                dep_target = Some(s.clone());
            }
            Some(DepArgumentPath(path)) => {
                need_explicit_dep_argument_path = DepArgumentRequirePath::Provided;
                dep_path = Some(path.clone());
            }
            Some(SerializeDiagnostics(path)) => {
                serialize_diagnostics = Some(path.clone());
            }
            Some(
                ExtraHashFile(_)
                | ExtraHashFileClangModuleFile(_)
                | PedanticFlag
                | Standard(_)
                | PassThroughFlag
                | PreprocessorArgumentFlag
                | PreprocessorArgument(_)
                | PreprocessorArgumentPath(_)
                | PassThrough(_)
                | PassThroughPath(_)
                | UnhashedFlag
                | Unhashed(_),
            ) => {}
            Some(LanguageArg(lang)) => {
                language = match lang.to_string_lossy().as_ref() {
                    // From https://gcc.gnu.org/onlinedocs/gcc/Overall-Options.html
                    // and https://github.com/llvm/llvm-project/blob/main/clang/include/clang/Driver/Types.def
                    "assembler" => Some(Language::Assembler),
                    "assembler-with-cpp" => Some(Language::AssemblerToPreprocess),
                    "c" => Some(Language::C),
                    "c-header" => Some(Language::CHeader),
                    "c++" => Some(Language::Cxx),
                    "c++-header" => Some(Language::CxxHeader),
                    "c++-module" => Some(Language::CxxModule),
                    "objective-c" => Some(Language::ObjectiveC),
                    "objective-c-header" => Some(Language::ObjectiveCHeader),
                    "objective-c++" => Some(Language::ObjectiveCxx),
                    "objective-c++-header" => Some(Language::ObjectiveCxxHeader),
                    "cu" | "cuda" => Some(Language::Cuda),
                    "rs" => Some(Language::Rust),
                    "hip" => Some(Language::Hip),
                    _ => cannot_cache!("-x"),
                };
            }
            Some(Arch(arch)) => {
                match seen_arch {
                    Some(s) if &s != arch => {
                        cannot_cache!("multiple architectures require exact driver execution")
                    }
                    _ => {}
                }
                seen_arch = Some(arch.clone());
            }
            Some(XClang(s)) => xclangs.push(s.clone()),
            None => match arg {
                Argument::Raw(ref val) if val == "--" => {
                    if input_arg.is_none() {
                        double_dash_input = true;
                    }
                }
                Argument::Raw(ref val) => {
                    if input_arg.is_some() {
                        multiple_input = true;
                        multiple_input_files.push(val.clone());
                    }
                    input_arg = Some(val.clone());
                }
                Argument::UnknownFlag(_) => {}
                _ => cannot_cache!("unexpected GCC argument variant", format!("{arg:?}")),
            },
        }
        let args = match arg.get_data() {
            Some(
                SplitDwarf
                | ModuleOnlyFlag
                | PedanticFlag
                | Standard(_)
                | ProfileGenerate
                | ClangProfileUse(_)
                | TestCoverage
                | Coverage
                | DiagnosticsColor(_)
                | DiagnosticsColorFlag
                | NoDiagnosticsColorFlag
                | PassThroughFlag
                | PassThrough(_)
                | ClangModuleOutput(_)
                | IntegratedAs
                | NoIntegratedAs
                | PassThroughPath(_),
            ) => &mut common_args,
            Some(UnhashedFlag | Unhashed(_)) => &mut unhashed_args,
            Some(Arch(_)) => &mut arch_args,
            Some(ExtraHashFile(path)) => {
                extra_hash_files.push(cwd.join(path));
                &mut common_args
            }
            Some(ExtraHashFileClangModuleFile(val)) => {
                record_clang_module_input(cwd, val, &mut extra_hash_files, &mut named_module_files);
                &mut common_args
            }
            Some(
                PreprocessorArgument(_) | PreprocessorArgumentFlag | PreprocessorArgumentPath(_),
            ) => &mut preprocessor_args,
            Some(DepArgumentPath(_) | NeedDepTarget) => &mut dependency_args,
            Some(
                DoCompilation
                | StdinInput
                | LanguageArg(_)
                | Output(_)
                | XClang(_)
                | DepTarget(_)
                | SerializeDiagnostics(_),
            ) => continue,
            Some(TooHardFlag | TooHard(_)) => {
                cannot_cache!(
                    "unsupported compiler option",
                    arg.flag_str()
                        .map_or_else(|| format!("{arg:?}"), str::to_owned)
                )
            }
            None => match arg {
                Argument::Raw(_) => continue,
                Argument::UnknownFlag(_) => &mut common_args,
                _ => cannot_cache!("unexpected GCC argument variant", format!("{arg:?}")),
            },
        };

        match arg.get_data() {
            Some(DiagnosticsColor(_) | DiagnosticsColorFlag) => {}
            _ => args.extend(arg.normalize_short_option().iter_os_strings()),
        }
    }

    let mut follows_plugin_arg = false;
    for arg in ArgsIter::new(xclangs.into_iter(), (ARGS, clang::ARGS)) {
        let arg = try_or_cannot_cache!(arg, "argument parse");
        let args = match arg.get_data() {
            Some(
                SplitDwarf | ModuleOnlyFlag | PedanticFlag | Standard(_) | ProfileGenerate
                | ClangProfileUse(_) | TestCoverage | Coverage | DoCompilation | StdinInput
                | LanguageArg(_) | Output(_) | ClangModuleOutput(_) | TooHardFlag | XClang(_)
                | IntegratedAs | NoIntegratedAs | TooHard(_),
            ) => cannot_cache!(
                arg.flag_str()
                    .unwrap_or("Can't handle complex arguments through clang",)
            ),
            None => match arg {
                Argument::Raw(_) if follows_plugin_arg => &mut common_args,
                Argument::Raw(flag) => cannot_cache!(
                    "Can't handle Raw arguments with -Xclang",
                    flag.to_str().unwrap_or("").to_string()
                ),
                Argument::UnknownFlag(flag) => {
                    cannot_cache!(
                        "Can't handle UnknownFlag arguments with -Xclang",
                        flag.to_str().unwrap_or("").to_string()
                    )
                }
                _ => cannot_cache!("unexpected -Xclang argument variant", format!("{arg:?}")),
            },
            Some(
                DiagnosticsColor(_)
                | DiagnosticsColorFlag
                | NoDiagnosticsColorFlag
                | Arch(_)
                | PassThrough(_)
                | PassThroughFlag
                | PassThroughPath(_)
                | SerializeDiagnostics(_),
            ) => &mut common_args,
            Some(UnhashedFlag | Unhashed(_)) => &mut unhashed_args,
            Some(ExtraHashFile(path)) => {
                extra_hash_files.push(cwd.join(path));
                &mut common_args
            }
            Some(ExtraHashFileClangModuleFile(val)) => {
                record_clang_module_input(cwd, val, &mut extra_hash_files, &mut named_module_files);
                &mut common_args
            }
            Some(
                PreprocessorArgumentFlag | PreprocessorArgument(_) | PreprocessorArgumentPath(_),
            ) => &mut preprocessor_args,
            Some(DepTarget(_) | DepArgumentPath(_) | NeedDepTarget) => &mut dependency_args,
        };
        follows_plugin_arg = arg.flag_str() == Some("-plugin-arg");

        for arg in arg.normalize_short_option().iter_os_strings() {
            args.push("-Xclang".into());
            args.push(arg);
        }
    }

    // We only support compilation.
    if !compilation {
        return CompilerArguments::NotCompilation;
    }
    // Can't cache compilations with multiple inputs.
    if multiple_input {
        cannot_cache!(
            "multiple input files",
            format!("{:?}", multiple_input_files)
        );
    }
    let Some(input) = input_arg else {
        cannot_cache!("no input file")
    };
    let language = match language {
        None => {
            let mut lang = Language::from_file_name(Path::new(&input));
            if (lang, plusplus) == (Some(Language::C), true) {
                lang = Some(Language::Cxx);
            }
            lang
        }
        l => l,
    };
    let Some(language) = language else {
        cannot_cache!("unknown source language")
    };
    let mut outputs = HashMap::new();
    let output = if let Some(output) = output_arg {
        output
    } else {
        let default_output = Path::new(&input).with_extension("o");
        let Some(file_name) = default_output.file_name() else {
            cannot_cache!(
                "input path has no file name",
                input.to_string_lossy().into_owned()
            );
        };
        PathBuf::from(file_name)
    };
    if split_dwarf {
        let dwo = output.with_extension("dwo");
        // -gsplit-dwarf doesn't guarantee .dwo file if no -g is specified
        outputs.insert(
            "dwo",
            ArtifactDescriptor {
                path: dwo,
                optional: true,
            },
        );
    }
    if outputs_gcno {
        let gcno = output.with_extension("gcno");
        outputs.insert(
            "gcno",
            ArtifactDescriptor {
                path: gcno,
                optional: false,
            },
        );
        profile_generate = true;
    }

    // If the language doesn't need preprocessing, it doesn't generate a dependency file. See issue #2664
    if language.needs_c_preprocessing() {
        if need_explicit_dep_target {
            dependency_args.push(dep_flag);
            dependency_args.push(dep_target.unwrap_or_else(|| output.clone().into_os_string()));
        }
        if matches!(
            need_explicit_dep_argument_path,
            DepArgumentRequirePath::Missing
        ) {
            dependency_args.push(OsString::from("-MF"));
            dependency_args.push(Path::new(&output).with_extension("d").into_os_string());
        }

        if let Some(path) = dep_path {
            outputs.insert(
                "d",
                ArtifactDescriptor {
                    path,
                    optional: false,
                },
            );
        }
    }

    if let Some(path) = serialize_diagnostics {
        outputs.insert(
            "dia",
            ArtifactDescriptor {
                path,
                optional: false,
            },
        );
    }

    if !module_only_flag {
        outputs.extend(module_output_path.into_iter().map(|p| {
            (
                "module",
                module_artifact_descriptor(Path::new(&input), &output, p.as_deref()),
            )
        }));
    }

    // Sometimes if this is precompiled this will be a module file,
    // however we call it an object because there MUST be an object file output.
    outputs.insert(
        "obj",
        ArtifactDescriptor {
            path: output,
            optional: false,
        },
    );

    CompilerArguments::Ok(ParsedArguments {
        input: input.into(),
        double_dash_input,
        language,
        compilation_flag,
        depfile: None,
        outputs,
        dependency_args,
        preprocessor_args,
        common_args,
        arch_args,
        unhashed_args,
        extra_dist_files: vec![],
        extra_hash_files,
        named_module_files,
        uses_external_assembler: !integrated_assembler,
        msvc_show_includes: false,
        msvc_explicit_language: false,
        profile_generate,
        color_mode,
    })
}

fn module_artifact_descriptor(
    input: &Path,
    output: &Path,
    module_output_path: Option<&Path>,
) -> ArtifactDescriptor {
    let empty_os_string = OsString::new();

    let path = module_output_path.map_or_else(
        || {
            let input_file_name = input.file_name().unwrap_or(&empty_os_string);
            let mut path = output.with_file_name(input_file_name);
            let mut ext = path
                .extension()
                .map_or_default(std::ffi::OsStr::to_os_string);
            ext.push(".pcm");
            path.set_extension(ext);
            path
        },
        std::path::Path::to_path_buf,
    );

    ArtifactDescriptor {
        path,
        optional: false,
    }
}

/// A GCC header unit enables modules without a separate -fmodules option.
#[cfg(all(feature = "dist-client", target_os = "linux"))]
pub(super) fn module_header_option(bytes: &[u8]) -> bool {
    bytes == b"-fmodule-header" || bytes.starts_with(b"-fmodule-header=")
}

/// Named modules can produce an implicit CMI even with ordinary C++ source
/// syntax. The single-object parser cannot describe that output.
#[cfg(all(feature = "dist-client", target_os = "linux"))]
pub(super) fn requires_module_driver(arguments: &[OsString]) -> bool {
    ArgsIter::new(arguments.iter().cloned(), ARGS)
        .with_double_dashes()
        .any(|arg| {
            arg.is_ok_and(|arg| {
                !matches!(arg, Argument::Raw(_)) && {
                    let bytes = arg.flag_or_raw().as_encoded_bytes();
                    matches!(bytes, b"-fmodules" | b"-fmodules-ts" | b"-fmodule-only")
                        || module_header_option(bytes)
                }
            })
        })
}

#[cfg(all(test, feature = "dist-client", target_os = "linux"))]
#[test]
fn gcc_module_driver_respects_typed_operands() {
    let requires = |args: &[&str]| {
        requires_module_driver(&args.iter().map(OsString::from).collect::<Vec<_>>())
    };
    assert!(requires(&["-c", "unit.cpp", "-fmodules-ts"]));
    assert!(requires(&["-c", "unit.cpp", "-fmodules"]));
    assert!(requires(&["-c", "unit.cpp", "-fmodule-only"]));
    assert!(requires(&["-c", "header.h", "-fmodule-header"]));
    assert!(requires(&["-c", "header.h", "-fmodule-header=user"]));
    assert!(!requires(&["-c", "unit.cpp", "-o", "-fmodule-header"]));
    assert!(!requires(&["-c", "unit.cpp", "-o", "-fmodules"]));
    assert!(!requires(&["-c", "--", "-fmodules-ts"]));
}

pub const fn language_to_gcc_arg(lang: Language) -> Option<&'static str> {
    lang.to_gcc_arg()
}

pub struct GccPreprocessConfig<F> {
    pub ignorable_whitespace_flags: Vec<String>,
    pub language_to_arg: F,
}

pub(super) fn preprocess_arguments<F>(
    parsed_args: &ParsedArguments,
    mode: PreprocessMode,
    config: GccPreprocessConfig<F>,
) -> Vec<OsString>
where
    F: Fn(Language) -> Option<&'static str>,
{
    frontend_query_arguments(parsed_args, mode, "-E", config)
}

fn frontend_query_arguments<F>(
    parsed_args: &ParsedArguments,
    mode: PreprocessMode,
    action: &str,
    config: GccPreprocessConfig<F>,
) -> Vec<OsString>
where
    F: Fn(Language) -> Option<&'static str>,
{
    let GccPreprocessConfig {
        ignorable_whitespace_flags,
        language_to_arg,
    } = config;
    let mut arguments = Vec::new();
    let language = language_to_arg(parsed_args.language);
    if let Some(lang) = &language {
        arguments.extend([OsString::from("-x"), OsString::from(*lang)]);
    }
    arguments.push(action.into());
    // When preserving executable preprocessor output, line number info is important for error
    // reporting and to not cause spurious compilation failure (e.g. no exceptions build
    // fails due to exceptions transitively included in the stdlib).
    // With -fprofile-generate line number information is important, so don't use -P.
    if !mode.preserves_locations(parsed_args.profile_generate) {
        arguments.extend(ignorable_whitespace_flags.into_iter().map(OsString::from));
    }
    arguments.extend_from_slice(&parsed_args.preprocessor_args);
    arguments.extend_from_slice(&parsed_args.dependency_args);
    arguments.extend_from_slice(&parsed_args.common_args);
    arguments.extend_from_slice(&parsed_args.arch_args);
    if parsed_args.double_dash_input {
        arguments.push("--".into());
    }
    arguments.push(parsed_args.input.as_os_str().to_owned());
    arguments
}

fn preprocess_cmd<F, T>(
    cmd: &mut T,
    parsed_args: &ParsedArguments,
    cwd: &Path,
    env_vars: &[(OsString, OsString)],
    mode: PreprocessMode,
    config: GccPreprocessConfig<F>,
) where
    F: Fn(Language) -> Option<&'static str>,
    T: RunCommand,
{
    cmd.args(&preprocess_arguments(parsed_args, mode, config))
        .env_clear()
        .envs(env_vars.to_vec())
        .current_dir(cwd);
}

/// A syntax-only AST reader has no flattened preprocessor stream. Keep
/// its provenance separate so empty-source and coordinate rewrites cannot
/// accidentally treat a successful AST validation as a tokenless source.
#[cfg(all(feature = "dist-client", target_os = "linux"))]
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum SourceQuery {
    Preprocessor,
    AstReader,
    ModuleProducer,
}

#[cfg(all(feature = "dist-client", target_os = "linux"))]
impl SourceQuery {
    pub(super) const fn actions(self) -> &'static [&'static str] {
        match self {
            Self::Preprocessor => &["-E"],
            Self::AstReader => &["-fsyntax-only"],
            Self::ModuleProducer => &["-E", "-fsyntax-only"],
        }
    }
}

#[cfg(all(feature = "dist-client", target_os = "linux"))]
fn selected_source_query(
    kind: CCompilerKind,
    executable: &Path,
    args: &ParsedArguments,
    cwd: &Path,
    environment: &std::collections::BTreeMap<OsString, OsString>,
    private: &Path,
) -> Result<SourceQuery> {
    use clang::{AstInput, AstReaderSelection};
    if kind != CCompilerKind::Clang {
        return Ok(SourceQuery::Preprocessor);
    }
    let input = match clang::ast_reader_selection(args) {
        AstReaderSelection::Preprocessor => AstInput::None,
        AstReaderSelection::Explicit(input) => input,
        AstReaderSelection::Driver => {
            let mut arguments = vec!["-o".into(), args.outputs["obj"].path.as_os_str().to_owned()];
            arguments.extend(frontend_query_arguments(
                args,
                PreprocessMode::PreserveSourceLocations,
                "-c",
                GccPreprocessConfig {
                    ignorable_whitespace_flags: Vec::new(),
                    language_to_arg: clang::language_to_clang_arg,
                },
            ));
            let (output, _) = super::driver_plan::query_driver(
                executable,
                &arguments,
                cwd,
                environment,
                private,
            )?;
            let (_, stages) = super::driver_plan::dry_commands(&output.stderr)?;
            clang::selected_ast_input(&stages)
        }
    };
    Ok(match input {
        AstInput::None => SourceQuery::Preprocessor,
        AstInput::Module if args.language == Language::CxxModule => SourceQuery::ModuleProducer,
        AstInput::Module | AstInput::Pch => SourceQuery::AstReader,
    })
}

/// Replace only compiler-provided clock macros for key preprocessing.
/// Explicit command-line definitions and undefinitions remain real inputs.
#[cfg(all(feature = "dist-client", target_os = "linux"))]
pub(super) fn key_clock_arguments(arguments: &mut Vec<OsString>) -> Result<()> {
    let macros = [
        ("__DATE__", r#"-D__DATE__="Jan  1 1970""#),
        ("__TIME__", r#"-D__TIME__="00:00:00""#),
        (
            "__TIMESTAMP__",
            r#"-D__TIMESTAMP__="Thu Jan  1 00:00:00 1970""#,
        ),
    ];
    let mut explicit = [false; 3];
    for argument in
        ArgsIter::new(arguments.iter().cloned(), (ARGS, clang::ARGS)).with_double_dashes()
    {
        if let Argument::WithValue("-D" | "-U", PreprocessorArgument(value), _) = argument? {
            let name = value
                .as_encoded_bytes()
                .split(|byte| matches!(byte, b'=' | b'('))
                .next();
            for (index, (builtin, _)) in macros.iter().enumerate() {
                explicit[index] |= name == Some(builtin.as_bytes());
            }
        }
    }
    let overrides = macros
        .into_iter()
        .zip(explicit)
        .filter(|(_, explicit)| !explicit)
        .map(|((_, definition), _)| OsString::from(definition))
        .collect::<Vec<_>>();
    if !overrides.is_empty() {
        arguments.splice(0..0, overrides);
        let end = arguments
            .iter()
            .position(|arg| arg == "--")
            .unwrap_or(arguments.len());
        arguments.insert(end, "-Wno-builtin-macro-redefined".into());
    }
    Ok(())
}

// Trace the actual source frontend used for the key and caller depfile.
// The preprocessor-only action cannot reproduce PCH reinclusion or
// named-module AST loading. Select the reader without generating code.
#[cfg(all(feature = "dist-client", target_os = "linux"))]
pub(super) fn trace_source_preprocessing(
    kind: CCompilerKind,
    executable: &Path,
    parsed_args: &ParsedArguments,
    cwd: &Path,
    environment: &[(OsString, OsString)],
    stdin: Option<&[u8]>,
    (key_clock, phase, proof): (
        bool,
        crate::server::activity::IntervalKind,
        Option<&super::source_preprocessing::Policy>,
    ),
) -> Result<(
    process::Output,
    super::discovery::DiscoveryPaths,
    SourceQuery,
)> {
    let mut environment: std::collections::BTreeMap<_, _> = environment.iter().cloned().collect();
    if key_clock {
        environment.insert("SOURCE_DATE_EPOCH".into(), "0".into());
    }
    let private = tempfile::Builder::new()
        .prefix("sccache-source-replay-")
        .tempdir()?;
    let query = selected_source_query(
        kind,
        executable,
        parsed_args,
        cwd,
        &environment,
        private.path(),
    )?;
    let mut observed = super::discovery::DiscoveryPaths::default();
    let mut preprocessed = None;
    let mut result = None;
    let excluded = parsed_args
        .outputs
        .values()
        .map(|output| cwd.join(&output.path))
        .collect();
    for &action in query.actions() {
        let mut args = parsed_args.clone();
        if query == SourceQuery::ModuleProducer && action == "-E" {
            // The real AST reader, not the token stream, owns dependency
            // delivery for a producer that imports existing modules.
            args.dependency_args.clear();
        }
        if kind == CCompilerKind::Clang {
            args.common_args = clang::metadata_query_options(args.common_args)?;
        }
        let mut arguments = frontend_query_arguments(
            &args,
            PreprocessMode::PreserveSourceLocations,
            action,
            GccPreprocessConfig {
                ignorable_whitespace_flags: Vec::new(),
                language_to_arg: match kind {
                    CCompilerKind::Clang => {
                        clang::language_to_clang_arg as fn(Language) -> Option<&'static str>
                    }
                    CCompilerKind::Gcc => language_to_gcc_arg,
                    _ => anyhow::bail!("unsupported normalized C preprocessor"),
                },
            },
        );
        if key_clock && action == "-E" {
            key_clock_arguments(&mut arguments)?;
        }
        let depfile = args
            .dependency_args
            .windows(2)
            .rfind(|pair| pair[0] == "-MF")
            .filter(|pair| pair[1] != "-")
            .map(|pair| cwd.join(&pair[1]));
        let (mut output, paths) = super::source_preprocessing::Query {
            executable,
            arguments: &arguments,
            cwd,
            environment: &environment,
            private: private.path(),
            excluded: &excluded,
            stdin,
            phase,
            depfile,
        }
        .run(if query == SourceQuery::Preprocessor {
            proof
        } else {
            None
        })?;
        if query == SourceQuery::Preprocessor {
            observed = paths;
        } else {
            observed.extend(paths);
        }
        let success = output.status.success();
        if query == SourceQuery::ModuleProducer && success {
            if action == "-E" {
                preprocessed = Some(std::mem::take(&mut output.stdout));
            } else if let Some(bytes) = preprocessed.take() {
                output.stdout = bytes;
            }
        }
        result = Some(output);
        if !success {
            break;
        }
    }
    let output = result.ok_or_else(|| anyhow!("missing source query result"))?;
    finalize_source_paths(&mut observed, parsed_args, cwd)?;
    Ok((output, observed, query))
}

/// Exclude caller outputs and retain the original input even for empty
/// preprocessing streams. The same closure feeds source replay packaging.
#[cfg(all(feature = "dist-client", target_os = "linux"))]
fn finalize_source_paths(
    paths: &mut super::discovery::DiscoveryPaths,
    parsed_args: &ParsedArguments,
    cwd: &Path,
) -> Result<()> {
    for output in parsed_args.outputs.values() {
        paths.files.remove(&cwd.join(&output.path));
    }
    if parsed_args.input != Path::new("-") {
        let input = cwd.join(&parsed_args.input);
        if !super::discovery::sandbox_null_input(&input)? {
            paths.files.insert(input);
        }
    }
    Ok(())
}

pub async fn preprocess<F, T>(
    context: CPreprocessContext<'_, T>,
    config: GccPreprocessConfig<F>,
) -> Result<process::Output>
where
    F: Fn(Language) -> Option<&'static str>,
    T: CommandCreatorSync,
{
    let CPreprocessContext {
        creator,
        executable,
        parsed_args,
        cwd,
        env_vars,
        mode,
        stdin,
        ..
    } = context;
    trace!("preprocess");
    let mut cmd = creator.clone().new_command_sync(executable);
    preprocess_cmd(&mut cmd, parsed_args, cwd, env_vars, mode, config);
    if log_enabled!(Trace) {
        trace!("preprocess: {cmd:?}");
    }
    run_input_output(cmd, stdin.map(<[u8]>::to_vec)).await
}

fn dist_assembler_include_args(
    path_transformer: &mut dist::PathTransformer,
    parsed_args: &ParsedArguments,
    cwd: &Path,
) -> Option<Vec<String>> {
    if !matches!(
        parsed_args.language,
        Language::Assembler | Language::AssemblerToPreprocess
    ) {
        return Some(Vec::new());
    }

    assembler_include_dirs(parsed_args, cwd)
        .into_iter()
        .map(|include_dir| {
            path_transformer
                .as_dist_abs(&include_dir)
                .map(|path| format!("-I{path}"))
        })
        .collect()
}

fn worker_preprocessor_arguments(
    arguments: &mut Vec<String>,
    kind: CCompilerKind,
    native_source: bool,
    parsed_args: &ParsedArguments,
    cwd: &Path,
) -> Option<()> {
    #[cfg(not(all(feature = "dist-client", target_os = "linux")))]
    let _ = (parsed_args, cwd);
    if kind == CCompilerKind::Gcc && !native_source {
        arguments.push("-fpreprocessed".into());
    }
    #[cfg(all(feature = "dist-client", target_os = "linux"))]
    if native_source {
        arguments.extend(dist::osstrings_to_strings(
            &super::native::source_preprocessor_arguments(
                &parsed_args.preprocessor_args,
                cwd,
                kind == CCompilerKind::Gcc,
            )
            .ok()?,
        )?);
    }
    Some(())
}

pub fn generate_native_command<F>(
    context: CCompileContext<'_>,
    kind: CCompilerKind,
    language_to_arg: F,
) -> Result<crate::compiler::NativeCommand>
where
    F: Fn(Language) -> Option<&'static str>,
{
    let CCompileContext {
        path_transformer,
        executable,
        parsed_args,
        cwd,
        env_vars,
        native_resolution,
        native_source,
    } = context;
    let out_file = parsed_args
        .outputs
        .get("obj")
        .ok_or_else(|| anyhow!("Missing object file output"))?;
    let out_file = &out_file.path;
    anyhow::ensure!(
        parsed_args.language != Language::Cuda,
        "Clang CUDA requires separate host and device preprocessing"
    );
    anyhow::ensure!(
        native_resolution.is_some()
            || !parsed_args
                .common_args
                .iter()
                .any(|arg| is_native_codegen_arg(arg)),
        "native CPU selection has not been resolved"
    );
    let command = (|| {
        // https://gcc.gnu.org/onlinedocs/gcc-4.9.0/gcc/Overall-Options.html
        let mut language: Option<String> =
            language_to_arg(parsed_args.language).map(std::convert::Into::into);
        let worker_reprocesses = native_source;
        if worker_reprocesses || parsed_args.language.is_c_like_header() {
        } else if let Some(processed_lang) = parsed_args.language.to_c_preprocessed_language() {
            language = Some(language_to_arg(processed_lang)?.into());
        } else if parsed_args.language.needs_c_preprocessing() {
            language.as_mut()?.push_str("-cpp-output");
        }

        let mut arguments: Vec<String> = vec![];
        // Language needs to be before input
        if let Some(lang) = &language {
            arguments.extend(vec!["-x".into(), lang.into()]);
        }
        arguments.push(parsed_args.compilation_flag.clone().into_string().ok()?);
        let input = if parsed_args.input == Path::new("-") {
            "-".into()
        } else {
            path_transformer.as_dist(&parsed_args.input)?
        };
        if !parsed_args.double_dash_input {
            arguments.push(input.clone());
        }
        arguments.extend(["-o".into(), path_transformer.as_dist(out_file)?]);
        worker_preprocessor_arguments(&mut arguments, kind, native_source, parsed_args, cwd)?;
        let common_args = dist_common_args(parsed_args, worker_reprocesses);
        let common_args = match native_resolution {
            Some(resolution) => resolution.rewrite_arguments(common_args),
            None => common_args,
        };
        arguments.extend(dist::osstrings_to_strings(&common_args)?);
        if native_source {
            arguments.extend(dist::osstrings_to_strings(&parsed_args.arch_args)?);
        }
        arguments.extend(dist_assembler_include_args(
            path_transformer,
            parsed_args,
            cwd,
        )?);
        if parsed_args.double_dash_input {
            arguments.extend(["--".into(), input]);
        }
        Some(crate::compiler::NativeCommand {
            address_space: crate::build_runtime::AddressSpaceLayout::Inherited,
            argv0: super::invocation_argv0(executable.as_os_str()),
            executable: path_transformer.as_dist(executable)?,
            arguments,
            env_vars: dist::osstring_tuples_to_strings(env_vars)?,
            cwd: path_transformer.as_dist_abs(cwd)?,
        })
    })();
    command.ok_or_else(|| {
        anyhow!("compiler arguments cannot be represented in native worker paths or environment")
    })
}

#[cfg(test)]
mod test {
    use fs::File;
    use fs_err as fs;
    use itertools::assert_equal;

    #[cfg(all(feature = "dist-client", target_os = "linux"))]
    #[test]
    fn key_clock_macros_are_stable_without_changing_explicit_definitions() -> Result<()> {
        let root = tempfile::tempdir()?;
        fs::write(
            root.path().join("clock.h"),
            b"#define INDIRECT __TIME__\nconst char *stamp = __TIMESTAMP__;\n",
        )?;
        let source = root.path().join("clock.c");
        fs::write(
            &source,
            b"#include \"clock.h\"\nconst char *date = __DATE__, *time = INDIRECT;\n",
        )?;
        let run = |compiler: &str, epoch: &str, key: bool, explicit: bool| -> Result<Vec<u8>> {
            let mut arguments = vec![OsString::from("-E"), "-P".into(), "-Werror".into()];
            if explicit {
                arguments.extend([
                    "-Wno-builtin-macro-redefined".into(),
                    "-D".into(),
                    r#"__DATE__="explicit""#.into(),
                ]);
            }
            arguments.push(source.as_os_str().to_owned());
            if key {
                key_clock_arguments(&mut arguments)?;
            }
            let output = process::Command::new(compiler)
                .args(arguments)
                .env("SOURCE_DATE_EPOCH", if key { "0" } else { epoch })
                .output()?;
            anyhow::ensure!(
                output.status.success(),
                "{}",
                String::from_utf8_lossy(&output.stderr)
            );
            Ok(output.stdout)
        };
        for compiler in ["/usr/bin/gcc", "/usr/bin/clang"] {
            if !Path::new(compiler).is_file() {
                continue;
            }
            let actual = run(compiler, "1700000000", false, false)?;
            let changed = run(compiler, "1800000000", false, false)?;
            assert_ne!(actual, changed);
            let first = run(compiler, "1700000000", true, false)?;
            fs::File::open(&source)?.set_times(
                std::fs::FileTimes::new()
                    .set_modified(std::time::UNIX_EPOCH + std::time::Duration::from_secs(12345)),
            )?;
            fs::File::open(root.path().join("clock.h"))?.set_times(
                std::fs::FileTimes::new()
                    .set_modified(std::time::UNIX_EPOCH + std::time::Duration::from_secs(54321)),
            )?;
            assert_eq!(first, run(compiler, "1800000000", true, false)?);
            assert_ne!(first, actual);
            let explicit = run(compiler, "1800000000", true, true)?;
            assert!(String::from_utf8(explicit)?.contains("explicit"));
        }
        Ok(())
    }

    use std::io::Write;

    use super::*;
    use crate::compiler::*;
    use crate::mock_command::*;
    use crate::test::utils::*;

    fn parse_arguments_(
        arguments: Vec<String>,
        plusplus: bool,
    ) -> CompilerArguments<ParsedArguments> {
        let args = arguments
            .into_iter()
            .map(OsString::from)
            .collect::<Vec<_>>();
        let args = try_or_cannot_cache!(
            super::super::response_files::expand_driver_arguments(
                &args,
                Path::new("."),
                super::super::response_files::Dialect::GccPosix
            ),
            "@"
        );
        parse_arguments(&args, ".".as_ref(), ARGS, plusplus, CCompilerKind::Gcc)
    }

    fn parse_arguments_clang(
        arguments: Vec<String>,
        plusplus: bool,
    ) -> CompilerArguments<ParsedArguments> {
        let args = arguments
            .into_iter()
            .map(OsString::from)
            .collect::<Vec<_>>();
        let args = try_or_cannot_cache!(
            super::super::response_files::expand_driver_arguments(
                &args,
                Path::new("."),
                super::super::response_files::Dialect::LlvmGnu
            ),
            "@"
        );
        parse_arguments(&args, ".".as_ref(), ARGS, plusplus, CCompilerKind::Clang)
    }

    #[test]
    fn test_parse_arguments_sysroot() {
        let parse = |args| match parse_arguments_(args, false) {
            CompilerArguments::Ok(ParsedArguments { common_args, .. }) => common_args,
            o => panic!("Got unexpected parse result: {o:?}"),
        };
        assert_eq!(
            ovec!["--sysroot", "/opt/sysroot"],
            parse(stringvec![
                "-c",
                "foo.c",
                "-o",
                "foo.o",
                "--sysroot",
                "/opt/sysroot"
            ])
        );
        assert_eq!(
            ovec!["--sysroot", "/opt/sysroot"],
            parse(stringvec![
                "-c",
                "foo.c",
                "-o",
                "foo.o",
                "--sysroot=/opt/sysroot"
            ])
        );
    }

    #[test]
    fn test_parse_arguments_simple() {
        let args = stringvec!["-c", "foo.c", "-o", "foo.o"];
        let ParsedArguments {
            input,
            language,
            compilation_flag,
            outputs,
            preprocessor_args,
            msvc_show_includes,
            common_args,
            ..
        } = match parse_arguments_(args, false) {
            CompilerArguments::Ok(args) => args,
            o => panic!("Got unexpected parse result: {o:?}"),
        };
        assert_eq!(Some("foo.c"), input.to_str());
        assert_eq!(Language::C, language);
        assert_eq!(Some("-c"), compilation_flag.to_str());
        assert_map_contains!(
            outputs,
            (
                "obj",
                ArtifactDescriptor {
                    path: "foo.o".into(),
                    optional: false
                }
            )
        );
        assert_eq!(preprocessor_args, [] as [std::ffi::OsString; 0]);
        assert_eq!(common_args, [] as [std::ffi::OsString; 0]);
        assert!(!msvc_show_includes);
    }

    #[test]
    fn test_parse_arguments_external_assembler() {
        // GCC has no integrated assembler, so `as` is always part of what
        // produced the object file.
        let args = stringvec!["-c", "foo.c", "-o", "foo.o"];
        match parse_arguments_(args, false) {
            CompilerArguments::Ok(args) => assert!(args.uses_external_assembler),
            o => panic!("Got unexpected parse result: {o:?}"),
        }
    }

    #[test]
    fn test_parse_arguments_default_name() {
        let args = stringvec!["-c", "foo.c"];
        let ParsedArguments {
            input,
            language,
            outputs,
            preprocessor_args,
            msvc_show_includes,
            common_args,
            ..
        } = match parse_arguments_(args, false) {
            CompilerArguments::Ok(args) => args,
            o => panic!("Got unexpected parse result: {o:?}"),
        };
        assert_eq!(Some("foo.c"), input.to_str());
        assert_eq!(Language::C, language);
        assert_map_contains!(
            outputs,
            (
                "obj",
                ArtifactDescriptor {
                    path: "foo.o".into(),
                    optional: false
                }
            )
        );
        assert_eq!(preprocessor_args, [] as [std::ffi::OsString; 0]);
        assert_eq!(common_args, [] as [std::ffi::OsString; 0]);
        assert!(!msvc_show_includes);
    }

    #[test]
    fn test_parse_arguments_default_outputdir() {
        let args = stringvec!["-c", "/tmp/foo.c"];
        let ParsedArguments { outputs, .. } = match parse_arguments_(args, false) {
            CompilerArguments::Ok(args) => args,
            o => panic!("Got unexpected parse result: {o:?}"),
        };
        assert_map_contains!(
            outputs,
            (
                "obj",
                ArtifactDescriptor {
                    path: "foo.o".into(),
                    optional: false
                }
            )
        );
    }

    #[test]
    fn test_parse_arguments_objc_header_language() {
        let args = stringvec!["-x", "objective-c-header", "-c", "foo.h", "-o", "foo.o"];
        let ParsedArguments {
            input,
            language,
            compilation_flag,
            outputs,
            preprocessor_args,
            msvc_show_includes,
            common_args,
            ..
        } = match parse_arguments_(args, false) {
            CompilerArguments::Ok(args) => args,
            o => panic!("Got unexpected parse result: {o:?}"),
        };
        assert_eq!(Some("foo.h"), input.to_str());
        assert_eq!(Language::ObjectiveCHeader, language);
        assert_eq!(Some("-c"), compilation_flag.to_str());
        assert_map_contains!(
            outputs,
            (
                "obj",
                ArtifactDescriptor {
                    path: "foo.o".into(),
                    optional: false
                }
            )
        );
        assert_eq!(preprocessor_args, [] as [std::ffi::OsString; 0]);
        assert_eq!(common_args, [] as [std::ffi::OsString; 0]);
        assert!(!msvc_show_includes);
    }

    #[test]
    fn test_parse_arguments_split_dwarf() {
        let args = stringvec!["-gsplit-dwarf", "-c", "foo.cpp", "-o", "foo.o"];
        let ParsedArguments {
            input,
            language,
            outputs,
            preprocessor_args,
            msvc_show_includes,
            common_args,
            ..
        } = match parse_arguments_(args, false) {
            CompilerArguments::Ok(args) => args,
            o => panic!("Got unexpected parse result: {o:?}"),
        };
        let mut common_and_arch_args = common_args.clone();
        common_and_arch_args.extend(common_args.clone());
        debug!("common_and_arch_args: {common_and_arch_args:?}");
        assert_eq!(Some("foo.cpp"), input.to_str());
        assert_eq!(Language::Cxx, language);
        assert_map_contains!(
            outputs,
            (
                "obj",
                ArtifactDescriptor {
                    path: "foo.o".into(),
                    optional: false
                }
            ),
            (
                "dwo",
                ArtifactDescriptor {
                    path: "foo.dwo".into(),
                    optional: true
                }
            )
        );
        assert_eq!(preprocessor_args, [] as [std::ffi::OsString; 0]);
        assert!(common_args.contains(&"-gsplit-dwarf".into()));
        assert!(!msvc_show_includes);
    }

    #[test]
    fn test_parse_arguments_linker_options() {
        let args = stringvec![
            // is basically the same as `-z deps`
            "-Wl,--unresolved-symbols=report-all",
            "-z",
            "call-nop=suffix-nop",
            "-z",
            "deps",
            "-c",
            "foo.c",
            "-o",
            "foo.o"
        ];

        let ParsedArguments {
            input,
            language,
            outputs,
            preprocessor_args,
            msvc_show_includes,
            common_args,
            ..
        } = match parse_arguments_(args, false) {
            CompilerArguments::Ok(args) => args,
            o => panic!("Got unexpected parse result: {o:?}"),
        };
        assert_eq!(Some("foo.c"), input.to_str());
        assert_eq!(Language::C, language);
        assert_map_contains!(
            outputs,
            (
                "obj",
                ArtifactDescriptor {
                    path: "foo.o".into(),
                    optional: false
                }
            )
        );
        assert_eq!(preprocessor_args, [] as [std::ffi::OsString; 0]);
        assert_eq!(3, common_args.len());
        assert!(!msvc_show_includes);
    }

    #[test]
    fn test_parse_arguments_coverage_outputs_gcno() {
        let args = stringvec!["--coverage", "-c", "foo.cpp", "-o", "foo.o"];
        let ParsedArguments {
            input,
            language,
            outputs,
            preprocessor_args,
            msvc_show_includes,
            common_args,
            profile_generate,
            ..
        } = match parse_arguments_(args, false) {
            CompilerArguments::Ok(args) => args,
            o => panic!("Got unexpected parse result: {o:?}"),
        };
        assert_eq!(Some("foo.cpp"), input.to_str());
        assert_eq!(Language::Cxx, language);
        assert_map_contains!(
            outputs,
            (
                "obj",
                ArtifactDescriptor {
                    path: "foo.o".into(),
                    optional: false
                }
            ),
            (
                "gcno",
                ArtifactDescriptor {
                    path: PathBuf::from("foo.gcno"),
                    optional: false
                }
            )
        );
        assert_eq!(preprocessor_args, [] as [std::ffi::OsString; 0]);
        assert_eq!(ovec!["--coverage"], common_args);
        assert!(!msvc_show_includes);
        assert!(profile_generate);
    }

    #[test]
    fn test_parse_arguments_depfile_for_raw_assembly_gcc() {
        let args = stringvec!["-c", "foo.s", "-o", "foo.o", "-MD", "-MF", "foo.d"];
        let ParsedArguments {
            input,
            language,
            outputs,
            preprocessor_args,
            ..
        } = match parse_arguments_(args, false) {
            CompilerArguments::Ok(args) => args,
            o => panic!("Got unexpected parse result: {o:?}"),
        };
        assert_eq!(Some("foo.s"), input.to_str());
        assert_eq!(Language::Assembler, language);
        assert_equal(
            outputs,
            vec![(
                "obj",
                ArtifactDescriptor {
                    path: "foo.o".into(),
                    optional: false,
                },
            )],
        );
        assert_eq!(preprocessor_args, [] as [std::ffi::OsString; 0]);
    }

    #[test]
    fn test_parse_arguments_depfile_for_preprocessed_c_clang() {
        let args = stringvec!["-c", "foo.i", "-o", "foo.o", "-MD", "-MF", "foo.d"];
        let ParsedArguments {
            input,
            language,
            outputs,
            preprocessor_args,
            ..
        } = match parse_arguments_clang(args, false) {
            CompilerArguments::Ok(args) => args,
            o => panic!("Got unexpected parse result: {o:?}"),
        };
        assert_eq!(Some("foo.i"), input.to_str());
        assert_eq!(Language::CPreprocessed, language);
        assert_equal(
            outputs,
            vec![(
                "obj",
                ArtifactDescriptor {
                    path: "foo.o".into(),
                    optional: false,
                },
            )],
        );
        assert_eq!(preprocessor_args, [] as [std::ffi::OsString; 0]);
    }

    #[test]
    fn test_parse_arguments_test_coverage_outputs_gcno() {
        let args = stringvec!["-ftest-coverage", "-c", "foo.cpp", "-o", "foo.o"];
        let ParsedArguments {
            input,
            language,
            outputs,
            preprocessor_args,
            msvc_show_includes,
            common_args,
            profile_generate,
            ..
        } = match parse_arguments_(args, false) {
            CompilerArguments::Ok(args) => args,
            o => panic!("Got unexpected parse result: {o:?}"),
        };
        assert_eq!(Some("foo.cpp"), input.to_str());
        assert_eq!(Language::Cxx, language);
        assert_map_contains!(
            outputs,
            (
                "obj",
                ArtifactDescriptor {
                    path: "foo.o".into(),
                    optional: false
                }
            ),
            (
                "gcno",
                ArtifactDescriptor {
                    path: PathBuf::from("foo.gcno"),
                    optional: false
                }
            )
        );
        assert_eq!(preprocessor_args, [] as [std::ffi::OsString; 0]);
        assert_eq!(ovec!["-ftest-coverage"], common_args);
        assert!(!msvc_show_includes);
        assert!(profile_generate);
    }

    #[test]
    fn test_parse_arguments_profile_generate() {
        let args = stringvec!["-fprofile-generate", "-c", "foo.cpp", "-o", "foo.o"];
        let ParsedArguments {
            input,
            language,
            outputs,
            preprocessor_args,
            msvc_show_includes,
            common_args,
            profile_generate,
            ..
        } = match parse_arguments_(args, false) {
            CompilerArguments::Ok(args) => args,
            o => panic!("Got unexpected parse result: {o:?}"),
        };
        assert_eq!(Some("foo.cpp"), input.to_str());
        assert_eq!(Language::Cxx, language);
        assert_map_contains!(
            outputs,
            (
                "obj",
                ArtifactDescriptor {
                    path: "foo.o".into(),
                    optional: false
                }
            )
        );
        assert_eq!(preprocessor_args, [] as [std::ffi::OsString; 0]);
        assert_eq!(ovec!["-fprofile-generate"], common_args);
        assert!(!msvc_show_includes);
        assert!(profile_generate);
    }

    #[test]
    fn test_parse_arguments_extra() {
        let args = stringvec!["-c", "foo.cc", "-fabc", "-o", "foo.o", "-mxyz"];
        let ParsedArguments {
            input,
            language,
            outputs,
            preprocessor_args,
            msvc_show_includes,
            common_args,
            ..
        } = match parse_arguments_(args, false) {
            CompilerArguments::Ok(args) => args,
            o => panic!("Got unexpected parse result: {o:?}"),
        };
        assert_eq!(Some("foo.cc"), input.to_str());
        assert_eq!(Language::Cxx, language);
        assert_map_contains!(
            outputs,
            (
                "obj",
                ArtifactDescriptor {
                    path: "foo.o".into(),
                    optional: false
                }
            )
        );
        assert_eq!(preprocessor_args, [] as [std::ffi::OsString; 0]);
        assert_eq!(ovec!["-fabc", "-mxyz"], common_args);
        assert!(!msvc_show_includes);
    }

    #[test]
    fn test_parse_arguments_values() {
        let args = stringvec![
            "-c", "foo.cxx", "-fabc", "-I", "include", "-o", "foo.o", "-include", "file"
        ];
        let ParsedArguments {
            input,
            language,
            outputs,
            preprocessor_args,
            msvc_show_includes,
            common_args,
            ..
        } = match parse_arguments_(args, false) {
            CompilerArguments::Ok(args) => args,
            o => panic!("Got unexpected parse result: {o:?}"),
        };
        assert_eq!(Some("foo.cxx"), input.to_str());
        assert_eq!(Language::Cxx, language);
        assert_map_contains!(
            outputs,
            (
                "obj",
                ArtifactDescriptor {
                    path: "foo.o".into(),
                    optional: false
                }
            )
        );
        assert_eq!(ovec!["-Iinclude", "-include", "file"], preprocessor_args);
        assert_eq!(ovec!["-fabc"], common_args);
        assert!(!msvc_show_includes);
    }

    #[test]
    fn test_parse_arguments_preprocessor_args() {
        let args = stringvec![
            "-c",
            "foo.c",
            "-fabc",
            "-MF",
            "foo.o.d",
            "-o",
            "foo.o",
            "-MQ",
            "abc",
            "-nostdinc",
            "-A",
            "machine=begonia",
            "-DMAGIC=1",
            "-UOLD_MAGIC"
        ];
        let ParsedArguments {
            input,
            language,
            outputs,
            dependency_args,
            preprocessor_args,
            msvc_show_includes,
            common_args,
            ..
        } = match parse_arguments_(args, false) {
            CompilerArguments::Ok(args) => args,
            o => panic!("Got unexpected parse result: {o:?}"),
        };
        assert_eq!(Some("foo.c"), input.to_str());
        assert_eq!(Language::C, language);
        assert_map_contains!(
            outputs,
            (
                "obj",
                ArtifactDescriptor {
                    path: "foo.o".into(),
                    optional: false
                }
            ),
            (
                "d",
                ArtifactDescriptor {
                    path: "foo.o.d".into(),
                    optional: false
                }
            )
        );
        assert_eq!(ovec!["-MF", "foo.o.d"], dependency_args);
        assert_eq!(
            ovec![
                "-nostdinc",
                "-A",
                "machine=begonia",
                "-DMAGIC=1",
                "-UOLD_MAGIC"
            ],
            preprocessor_args
        );
        assert_eq!(ovec!["-fabc"], common_args);
        assert!(!msvc_show_includes);
    }

    #[test]
    fn test_parse_arguments_unhashed() {
        let unhashed_flags = stringvec!["-pipe"];

        for flag in unhashed_flags {
            let args = stringvec!["-c", "foo.c", "-o", "foo.o", flag];

            let a = match parse_arguments_(args, false) {
                CompilerArguments::Ok(args) => args,
                o => panic!("Got unexpected parse result: {o:?} for flag: {flag:?}"),
            };

            assert_eq!(Language::C, a.language);
            assert_eq!(a.preprocessor_args, [] as [std::ffi::OsString; 0]);
            assert_eq!(a.common_args, [] as [std::ffi::OsString; 0]);
            assert_eq!(ovec![flag], a.unhashed_args,);
        }
    }

    #[test]
    fn test_parse_arguments_double_dash() {
        let args = stringvec!["-c", "-o", "foo.o", "--", "foo.c"];
        let ParsedArguments {
            input,
            double_dash_input,
            common_args,
            ..
        } = match parse_arguments_(args.clone(), false) {
            CompilerArguments::Ok(args) => args,
            o => panic!("Got unexpected parse result: {o:?}"),
        };
        assert_eq!(Some("foo.c"), input.to_str());
        // GCC doesn't support double dashes. If we got one, we'll pass them
        // through to GCC for it to error out.
        assert!(!double_dash_input);
        assert_eq!(ovec!["--"], common_args);

        let ParsedArguments {
            input,
            double_dash_input,
            common_args,
            ..
        } = match parse_arguments_clang(args, false) {
            CompilerArguments::Ok(args) => args,
            o => panic!("Got unexpected parse result: {o:?}"),
        };
        assert_eq!(Some("foo.c"), input.to_str());
        assert!(double_dash_input);
        assert_eq!(common_args, [] as [std::ffi::OsString; 0]);

        let args = stringvec!["-c", "-o", "foo.o", "foo.c", "--"];
        let ParsedArguments {
            input,
            double_dash_input,
            common_args,
            ..
        } = match parse_arguments_clang(args, false) {
            CompilerArguments::Ok(args) => args,
            o => panic!("Got unexpected parse result: {o:?}"),
        };
        assert_eq!(Some("foo.c"), input.to_str());
        // Double dash after input file is ignored.
        assert!(!double_dash_input);
        assert_eq!(common_args, [] as [std::ffi::OsString; 0]);

        let args = stringvec!["-c", "-o", "foo.o", "foo.c", "--", "bar.c"];
        assert_eq!(
            CompilerArguments::CannotCache("multiple input files", Some("[\"bar.c\"]".to_string())),
            parse_arguments_clang(args, false)
        );

        let args = stringvec!["-c", "-o", "foo.o", "foo.c", "--", "-fPIC"];
        assert_eq!(
            CompilerArguments::CannotCache("multiple input files", Some("[\"-fPIC\"]".to_string())),
            parse_arguments_clang(args, false)
        );
    }

    #[test]
    fn test_parse_arguments_too_hard() {
        let too_hard_flags = stringvec![
            "-fstack-usage",
            "-fcallgraph-info",
            "-save-temps",
            "-save-temps=cwd",
            "-save-temps=obj",
            "--save-temps",
            "--save-temps=cwd",
            "--save-temps=obj"
        ];

        for flag in too_hard_flags {
            let args = stringvec!["-c", "foo.c", "-o", "foo.o", flag];

            match parse_arguments_(args, false) {
                CompilerArguments::CannotCache(reason, None) => {
                    assert_eq!(reason, &flag);
                }
                o => {
                    panic!("Got unexpected parse result: {o:?} for flag: {flag:?}");
                }
            }
        }
    }

    #[test]
    fn test_parse_arguments_explicit_dep_target() {
        let args = stringvec![
            "-c", "foo.c", "-MT", "depfile", "-fabc", "-MF", "foo.o.d", "-o", "foo.o"
        ];
        let ParsedArguments {
            input,
            language,
            outputs,
            dependency_args,
            msvc_show_includes,
            common_args,
            ..
        } = match parse_arguments_(args, false) {
            CompilerArguments::Ok(args) => args,
            o => panic!("Got unexpected parse result: {o:?}"),
        };
        assert_eq!(Some("foo.c"), input.to_str());
        assert_eq!(Language::C, language);
        assert_map_contains!(
            outputs,
            (
                "obj",
                ArtifactDescriptor {
                    path: "foo.o".into(),
                    optional: false
                }
            ),
            (
                "d",
                ArtifactDescriptor {
                    path: "foo.o.d".into(),
                    optional: false
                }
            )
        );
        assert_eq!(ovec!["-MF", "foo.o.d"], dependency_args);
        assert_eq!(ovec!["-fabc"], common_args);
        assert!(!msvc_show_includes);
    }

    #[test]
    fn test_parse_arguments_explicit_dep_target_needed() {
        let args = stringvec![
            "-c", "foo.c", "-MT", "depfile", "-fabc", "-MF", "foo.o.d", "-o", "foo.o", "-MD"
        ];
        let ParsedArguments {
            input,
            language,
            outputs,
            dependency_args,
            preprocessor_args,
            msvc_show_includes,
            common_args,
            ..
        } = match parse_arguments_(args, false) {
            CompilerArguments::Ok(args) => args,
            o => panic!("Got unexpected parse result: {o:?}"),
        };
        assert_eq!(Some("foo.c"), input.to_str());
        assert_eq!(Language::C, language);
        assert_map_contains!(
            outputs,
            (
                "obj",
                ArtifactDescriptor {
                    path: "foo.o".into(),
                    optional: false
                }
            ),
            (
                "d",
                ArtifactDescriptor {
                    path: "foo.o.d".into(),
                    optional: false
                }
            )
        );
        assert_eq!(
            ovec!["-MF", "foo.o.d", "-MD", "-MT", "depfile"],
            dependency_args
        );
        assert_eq!(preprocessor_args, [] as [std::ffi::OsString; 0]);
        assert_eq!(ovec!["-fabc"], common_args);
        assert!(!msvc_show_includes);
    }

    #[test]
    fn test_parse_arguments_explicit_mq_dep_target_needed() {
        let args = stringvec![
            "-c", "foo.c", "-MQ", "depfile", "-fabc", "-MF", "foo.o.d", "-o", "foo.o", "-MD"
        ];
        let ParsedArguments {
            input,
            language,
            outputs,
            dependency_args,
            preprocessor_args,
            msvc_show_includes,
            common_args,
            ..
        } = match parse_arguments_(args, false) {
            CompilerArguments::Ok(args) => args,
            o => panic!("Got unexpected parse result: {o:?}"),
        };
        assert_eq!(Some("foo.c"), input.to_str());
        assert_eq!(Language::C, language);
        assert_map_contains!(
            outputs,
            (
                "obj",
                ArtifactDescriptor {
                    path: "foo.o".into(),
                    optional: false
                }
            ),
            (
                "d",
                ArtifactDescriptor {
                    path: "foo.o.d".into(),
                    optional: false
                }
            )
        );
        assert_eq!(
            ovec!["-MF", "foo.o.d", "-MD", "-MQ", "depfile"],
            dependency_args
        );
        assert_eq!(preprocessor_args, [] as [std::ffi::OsString; 0]);
        assert_eq!(ovec!["-fabc"], common_args);
        assert!(!msvc_show_includes);
    }

    #[test]
    fn test_parse_arguments_diagnostics_color() {
        fn get_color_mode(color_flag: &str) -> ColorMode {
            let args = stringvec!["-c", "foo.c", color_flag];
            match parse_arguments_(args, false) {
                CompilerArguments::Ok(args) => args.color_mode,
                o => panic!("Got unexpected parse result: {o:?}"),
            }
        }

        assert_eq!(get_color_mode("-fdiagnostics-color=always"), ColorMode::On);
        assert_eq!(get_color_mode("-fdiagnostics-color=never"), ColorMode::Off);
        assert_eq!(get_color_mode("-fdiagnostics-color=auto"), ColorMode::Auto);
        assert_eq!(get_color_mode("-fno-diagnostics-color"), ColorMode::Off);
        assert_eq!(get_color_mode("-fdiagnostics-color"), ColorMode::On);
    }

    #[test]
    fn color_mode_preprocess() {
        let args = stringvec!["-c", "foo.c", "-fdiagnostics-color"];
        let args = match parse_arguments_(args, false) {
            CompilerArguments::Ok(args) => args,
            o => panic!("Got unexpected parse result: {o:?}"),
        };

        assert!(!args.common_args.contains(&"-fdiagnostics-color".into()));
    }

    #[test_case::test_case(PreprocessMode::NormalizeForKey, false, true; "key only")]
    #[test_case::test_case(PreprocessMode::NormalizeForKey, true, false; "profile overrides normalization")]
    #[test_case::test_case(PreprocessMode::PreserveSourceLocations, false, false; "native plan")]
    fn preprocessing_location_policy(mode: PreprocessMode, profile: bool, stripped: bool) {
        let mut parsed = match parse_arguments_(stringvec!["-c", "foo.c"], false) {
            CompilerArguments::Ok(parsed) => parsed,
            other => panic!("unexpected parse result: {other:?}"),
        };
        parsed.profile_generate = profile;
        let arguments = preprocess_arguments(
            &parsed,
            mode,
            GccPreprocessConfig {
                ignorable_whitespace_flags: vec!["-P".into(), "-fminimize-whitespace".into()],
                language_to_arg: language_to_gcc_arg,
            },
        );
        assert_eq!(arguments.iter().any(|arg| arg == "-P"), stripped);
        assert_eq!(
            arguments.iter().any(|arg| arg == "-fminimize-whitespace"),
            stripped
        );
    }

    #[test]
    fn test_preprocess_cmd_doesnt_rewrite_single_arch() {
        let args = stringvec!["-arch", "arm64", "-c", "foo.cc"];
        let parsed_args = match parse_arguments_(args, false) {
            CompilerArguments::Ok(args) => args,
            o => panic!("Got unexpected parse result: {o:?}"),
        };
        let mut cmd = MockCommand {
            child: None,
            args: vec![],
        };
        preprocess_cmd(
            &mut cmd,
            &parsed_args,
            Path::new(""),
            &[],
            PreprocessMode::PreserveSourceLocations,
            GccPreprocessConfig {
                ignorable_whitespace_flags: vec![],
                language_to_arg: language_to_gcc_arg,
            },
        );
        // make sure the architectures were rewritten to prepocessor defines
        let expected_args = ovec!["-x", "c++", "-E", "-arch", "arm64", "foo.cc"];
        assert_eq!(cmd.args, expected_args);
    }

    #[test]
    fn test_preprocess_double_dash_input() {
        let args = stringvec!["-c", "-o", "foo.o", "--", "foo.c"];
        let parsed_args = match parse_arguments_clang(args, false) {
            CompilerArguments::Ok(args) => args,
            o => panic!("Got unexpected parse result: {o:?}"),
        };
        let mut cmd = MockCommand {
            child: None,
            args: vec![],
        };
        preprocess_cmd(
            &mut cmd,
            &parsed_args,
            Path::new(""),
            &[],
            PreprocessMode::PreserveSourceLocations,
            GccPreprocessConfig {
                ignorable_whitespace_flags: vec![],
                language_to_arg: language_to_gcc_arg,
            },
        );
        let expected_args = ovec!["-x", "c", "-E", "--", "foo.c"];
        assert_eq!(cmd.args, expected_args);
    }

    #[test_case::test_case(&["-pedantic"]; "default")]
    #[test_case::test_case(&["-pedantic-errors", "-std=c++14"]; "iso")]
    #[test_case::test_case(&["-pedantic-errors", "-std=gnu++14"]; "gnu")]
    fn preprocessing_preserves_language_diagnostics(options: &[&str]) {
        let args = options
            .iter()
            .copied()
            .chain(["-c", "foo.cc"])
            .map(str::to_owned)
            .collect();
        let parsed = match parse_arguments_(args, false) {
            CompilerArguments::Ok(args) => args,
            other => panic!("unexpected parse result: {other:?}"),
        };
        let arguments = preprocess_arguments(
            &parsed,
            PreprocessMode::PreserveSourceLocations,
            GccPreprocessConfig {
                ignorable_whitespace_flags: Vec::new(),
                language_to_arg: language_to_gcc_arg,
            },
        );
        for option in options {
            assert!(arguments.iter().any(|arg| arg == *option));
        }
    }

    #[test]
    fn test_parse_arguments_dep_target_needed() {
        let args = stringvec![
            "-c", "foo.c", "-fabc", "-MF", "foo.o.d", "-o", "foo.o", "-MD"
        ];
        let ParsedArguments {
            input,
            language,
            outputs,
            dependency_args,
            msvc_show_includes,
            common_args,
            ..
        } = match parse_arguments_(args, false) {
            CompilerArguments::Ok(args) => args,
            o => panic!("Got unexpected parse result: {o:?}"),
        };
        assert_eq!(Some("foo.c"), input.to_str());
        assert_eq!(Language::C, language);
        assert_map_contains!(
            outputs,
            (
                "obj",
                ArtifactDescriptor {
                    path: "foo.o".into(),
                    optional: false
                }
            ),
            (
                "d",
                ArtifactDescriptor {
                    path: "foo.o.d".into(),
                    optional: false
                }
            )
        );
        assert_eq!(
            ovec!["-MF", "foo.o.d", "-MD", "-MT", "foo.o"],
            dependency_args
        );
        assert_eq!(ovec!["-fabc"], common_args);
        assert!(!msvc_show_includes);
    }

    #[test]
    fn test_parse_arguments_dep_target_and_file_needed() {
        let args = stringvec!["-c", "foo/bar.c", "-fabc", "-o", "foo/bar.o", "-MMD"];
        let ParsedArguments {
            input,
            language,
            outputs,
            dependency_args,
            msvc_show_includes,
            common_args,
            ..
        } = match parse_arguments_(args, false) {
            CompilerArguments::Ok(args) => args,
            o => panic!("Got unexpected parse result: {o:?}"),
        };
        assert_eq!(Some("foo/bar.c"), input.to_str());
        assert_eq!(Language::C, language);
        assert_map_contains!(
            outputs,
            (
                "obj",
                ArtifactDescriptor {
                    path: PathBuf::from("foo/bar.o"),
                    optional: false
                }
            )
        );
        assert_eq!(
            ovec!["-MMD", "-MT", "foo/bar.o", "-MF", "foo/bar.d"],
            dependency_args
        );
        assert_eq!(ovec!["-fabc"], common_args);
        assert!(!msvc_show_includes);
    }

    #[test]
    fn test_parse_arguments_empty_args() {
        assert_eq!(
            CompilerArguments::NotCompilation,
            parse_arguments_(vec!(), false)
        );
    }

    #[test]
    fn test_parse_arguments_not_compile() {
        assert_eq!(
            CompilerArguments::NotCompilation,
            parse_arguments_(stringvec!["-o", "foo"], false)
        );
    }

    #[test]
    fn test_parse_arguments_too_many_inputs_single() {
        assert_eq!(
            CompilerArguments::CannotCache("multiple input files", Some("[\"bar.c\"]".to_string())),
            parse_arguments_(stringvec!["-c", "foo.c", "-o", "foo.o", "bar.c"], false)
        );
    }

    #[test]
    fn test_parse_arguments_too_many_inputs_multiple() {
        assert_eq!(
            CompilerArguments::CannotCache(
                "multiple input files",
                Some("[\"bar.c\", \"baz.c\"]".to_string())
            ),
            parse_arguments_(
                stringvec!["-c", "foo.c", "-o", "foo.o", "bar.c", "baz.c"],
                false
            )
        );
    }

    #[test]
    fn test_parse_arguments_link() {
        assert_eq!(
            CompilerArguments::NotCompilation,
            parse_arguments_(
                stringvec!["-shared", "foo.o", "-o", "foo.so", "bar.o"],
                false
            )
        );
    }

    #[test]
    fn test_parse_arguments_fplugin() {
        assert_eq!(
            CompilerArguments::CannotCache("-fplugin", None),
            parse_arguments_(
                stringvec!["-c", "foo.c", "-fplugin=plugin.so", "-o", "foo.o"],
                false
            )
        );
        assert_eq!(
            CompilerArguments::CannotCache("-fplugin", None),
            parse_arguments_(
                stringvec!["-c", "foo.c", "-fplugin=libcc1plugin", "-o", "foo.o"],
                false
            )
        );
    }

    #[test]
    fn test_parse_arguments_fcallgraph_info_with_markers() {
        assert_eq!(
            CompilerArguments::CannotCache("-fcallgraph-info", None),
            parse_arguments_(
                stringvec!["-c", "foo.c", "-fcallgraph-info=su,da", "-o", "foo.o"],
                false
            )
        );
    }

    #[test]
    fn test_parse_arguments_pgo() {
        assert_eq!(
            CompilerArguments::CannotCache("-fprofile-use", None),
            parse_arguments_(
                stringvec!["-c", "foo.c", "-fprofile-use", "-o", "foo.o"],
                false
            )
        );
        assert_eq!(
            CompilerArguments::CannotCache("-fprofile-use", None),
            parse_arguments_(
                stringvec!["-c", "foo.c", "-fprofile-use=file", "-o", "foo.o"],
                false
            )
        );
    }

    #[test]
    fn test_parse_arguments_cxx20_modules_unsupported() {
        // C++20 modules are not yet supported in GCC mode

        // -fmodules-ts - enables C++20 modules support in GCC
        assert_eq!(
            CompilerArguments::CannotCache("-fmodules-ts", None),
            parse_arguments_(
                stringvec!["-c", "foo.cpp", "-fmodules-ts", "-o", "foo.o"],
                false
            )
        );

        // -fmodules - older/clang-style modules flag
        assert_eq!(
            CompilerArguments::CannotCache("-fmodules", None),
            parse_arguments_(
                stringvec!["-c", "foo.cpp", "-fmodules", "-o", "foo.o"],
                false
            )
        );
    }

    #[test]
    fn test_parse_arguments_response_file() {
        for args in [
            stringvec!["-c", "foo.c", "@foo", "-o", "foo.o"],
            stringvec!["-c", "foo.c", "-o", "@foo"],
        ] {
            assert!(matches!(
                parse_arguments_(args, false),
                CompilerArguments::CannotCache("@", _)
            ));
        }
    }

    #[test]
    fn recursive_response_file_cycles_are_rejected_without_hanging() -> Result<()> {
        use super::super::response_files::{Dialect, expand_driver_arguments};
        let temp = tempfile::tempdir()?;
        fs::write(temp.path().join("self.rsp"), b"@self.rsp")?;
        let args = ovec!["-c", "@self.rsp", "source.c"];
        assert!(expand_driver_arguments(&args, temp.path(), Dialect::GccPosix).is_err());
        fs::write(temp.path().join("first.rsp"), b"@second.rsp")?;
        fs::write(temp.path().join("second.rsp"), b"@first.rsp")?;
        assert!(
            expand_driver_arguments(
                &["@first.rsp", "tail"].map(OsString::from),
                temp.path(),
                Dialect::GccPosix
            )
            .is_err()
        );
        Ok(())
    }

    #[test]
    fn nested_response_file_reuse_remains_supported() -> Result<()> {
        use super::super::response_files::{Dialect, expand_driver_arguments};
        let temp = tempfile::tempdir()?;
        fs::write(temp.path().join("leaf.rsp"), b"-DVALUE=1")?;
        fs::write(temp.path().join("outer.rsp"), b"@leaf.rsp -c source.c")?;
        assert_eq!(
            expand_driver_arguments(
                &["@outer.rsp", "@leaf.rsp"].map(OsString::from),
                temp.path(),
                Dialect::GccPosix
            )?
            .as_ref(),
            ovec!["-DVALUE=1", "-c", "source.c", "-DVALUE=1"]
        );
        fs::write(temp.path().join("empty.rsp"), b"")?;
        assert_eq!(
            expand_driver_arguments(
                &["@empty.rsp", "tail"].map(OsString::from),
                temp.path(),
                Dialect::GccPosix
            )?
            .as_ref(),
            ovec!["tail"]
        );
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn recursive_response_file_symlink_alias_is_detected() -> Result<()> {
        use super::super::response_files::{Dialect, expand_driver_arguments};
        use std::os::unix::fs::symlink;
        let temp = tempfile::tempdir()?;
        fs::write(temp.path().join("actual.rsp"), b"@alias.rsp")?;
        symlink("actual.rsp", temp.path().join("alias.rsp"))?;
        assert!(
            expand_driver_arguments(
                &["@actual.rsp"].map(OsString::from),
                temp.path(),
                Dialect::GccPosix
            )
            .is_err()
        );
        Ok(())
    }

    #[test]
    fn test_parse_index_store_path() {
        assert_eq!(
            CompilerArguments::CannotCache("-index-store-path", None),
            parse_arguments_(
                stringvec![
                    "-c",
                    "foo.c",
                    "-index-store-path",
                    "index.store",
                    "-o",
                    "foo.o"
                ],
                false
            )
        );
    }

    #[test]
    fn distinct_architectures_require_exact_driver() {
        assert_eq!(
            CompilerArguments::CannotCache(
                "multiple architectures require exact driver execution",
                None
            ),
            parse_arguments_(
                stringvec!["-arch", "arm64", "-arch", "x86_64", "-c", "foo.cpp"],
                false
            )
        );
        for args in [
            stringvec!["-arch", "arm64", "-c", "foo.cpp"],
            stringvec!["-arch", "arm64", "-arch", "arm64", "-c", "foo.cpp"],
        ] {
            assert!(matches!(
                parse_arguments_(args, false),
                CompilerArguments::Ok(_)
            ));
        }
    }

    #[test]
    fn at_signs() {
        let td = tempfile::Builder::new()
            .prefix("sccache")
            .tempdir()
            .unwrap();
        File::create(td.path().join("foo"))
            .unwrap()
            .write_all(
                b"\
            -c foo.c -o foo.o\
        ",
            )
            .unwrap();
        let arg = format!("@{}", td.path().join("foo").display());
        let ParsedArguments {
            input,
            language,
            outputs,
            preprocessor_args,
            msvc_show_includes,
            common_args,
            ..
        } = match parse_arguments_(vec![arg], false) {
            CompilerArguments::Ok(args) => args,
            o => panic!("Got unexpected parse result: {o:?}"),
        };
        assert_eq!(Some("foo.c"), input.to_str());
        assert_eq!(Language::C, language);
        assert_map_contains!(
            outputs,
            (
                "obj",
                ArtifactDescriptor {
                    path: "foo.o".into(),
                    optional: false
                }
            )
        );
        assert_eq!(preprocessor_args, [] as [std::ffi::OsString; 0]);
        assert_eq!(common_args, [] as [std::ffi::OsString; 0]);
        assert!(!msvc_show_includes);
    }

    #[test]
    fn test_parse_arguments_response_file_with_quotes() {
        // A response file containing quoted arguments (common with Clang) must
        // be expanded and remain cacheable.
        let td = tempfile::Builder::new()
            .prefix("sccache")
            .tempdir()
            .unwrap();
        File::create(td.path().join("args"))
            .unwrap()
            .write_all(b"-c foo.c -o foo.o \"-DGREETING=hello world\"\n")
            .unwrap();
        let arg = format!("@{}", td.path().join("args").display());
        let ParsedArguments {
            input,
            language,
            outputs,
            preprocessor_args,
            common_args,
            ..
        } = match parse_arguments_(vec![arg], false) {
            CompilerArguments::Ok(args) => args,
            o => panic!("Got unexpected parse result: {o:?}"),
        };
        assert_eq!(Some("foo.c"), input.to_str());
        assert_eq!(Language::C, language);
        assert_map_contains!(
            outputs,
            (
                "obj",
                ArtifactDescriptor {
                    path: "foo.o".into(),
                    optional: false
                }
            )
        );
        assert_eq!(ovec!["-DGREETING=hello world"], preprocessor_args);
        assert_eq!(common_args, [] as [std::ffi::OsString; 0]);
    }

    #[test]
    fn response_file_preserves_empty_include_argument_for_gcc_and_clang() -> Result<()> {
        use super::super::response_files::{Dialect, expand_driver_arguments};
        let temp = tempfile::tempdir()?;
        let path = temp.path().join("args.rsp");
        fs::write(&path, b"-I \"\" -c source.c -o source.o")?;
        let args = [OsString::from(format!("@{}", path.display()))];

        for (kind, dialect) in [
            (CCompilerKind::Gcc, Dialect::GccPosix),
            (CCompilerKind::Clang, Dialect::LlvmGnu),
        ] {
            let expanded = expand_driver_arguments(&args, temp.path(), dialect)?;
            assert_eq!(
                expanded.as_ref(),
                ovec!["-I", "", "-c", "source.c", "-o", "source.o"]
            );
            let parsed = parse_arguments(&expanded, temp.path(), ARGS, false, kind);
            let CompilerArguments::Ok(parsed) = parsed else {
                panic!("response file lost compilation semantics for {kind:?}: {parsed:?}");
            };
            assert_eq!(parsed.input, PathBuf::from("source.c"));
            assert_eq!(parsed.compilation_flag, OsString::from("-c"));
            assert_eq!(parsed.preprocessor_args, ovec!["-I", ""]);
        }
        Ok(())
    }

    #[test]
    #[cfg(feature = "dist-client")]
    fn test_assembler_preprocessed_unused_common_args() {
        for flag in [
            "-fasynchronous-unwind-tables",
            "-fno-asynchronous-unwind-tables",
            "-funwind-tables",
            "-fno-unwind-tables",
        ] {
            assert!(common_arg_is_unused_after_assembler_preprocessing(
                OsStr::new(flag)
            ));
        }
        assert!(!common_arg_is_unused_after_assembler_preprocessing(
            OsStr::new("-fno-PIE")
        ));
        assert!(!common_arg_is_unused_after_assembler_preprocessing(
            OsStr::new("-gdwarf-5")
        ));
    }

    #[test]
    #[cfg(feature = "dist-client")]
    fn test_dist_preprocessed_assembler_drops_preprocessor_args() {
        let parsed_args = match parse_arguments_clang(
            stringvec![
                "-DMAGIC=1",
                "-UOLD_MAGIC",
                "-fno-asynchronous-unwind-tables",
                "-fno-unwind-tables",
                "-c",
                "probe.S",
                "-o",
                "probe.o"
            ],
            false,
        ) {
            CompilerArguments::Ok(args) => args,
            other => panic!("Got unexpected parse result: {other:?}"),
        };
        assert_eq!(
            ovec!["-DMAGIC=1", "-UOLD_MAGIC"],
            parsed_args.preprocessor_args
        );
        assert!(
            parsed_args
                .common_args
                .contains(&OsString::from("-fno-asynchronous-unwind-tables"))
        );
        assert!(
            parsed_args
                .common_args
                .contains(&OsString::from("-fno-unwind-tables"))
        );

        let arguments = dist_assembler_arguments(&parsed_args, false);
        assert!(arguments.windows(2).any(|w| w == ["-x", "assembler"]));
        assert!(!arguments.iter().any(|arg| arg == "-DMAGIC=1"));
        assert!(!arguments.iter().any(|arg| arg == "-UOLD_MAGIC"));
        assert!(
            !arguments
                .iter()
                .any(|arg| arg == "-fno-asynchronous-unwind-tables")
        );
        assert!(!arguments.iter().any(|arg| arg == "-fno-unwind-tables"));
    }

    #[cfg(feature = "dist-client")]
    fn mapped_clang_command(
        fixture: &TestFixture,
        parsed: &ParsedArguments,
    ) -> crate::compiler::NativeCommand {
        let mut paths = dist::PathTransformer::new();
        paths.add_root_mapping(fixture.tempdir.path().to_owned(), "/work");
        generate_native_command(
            CCompileContext {
                path_transformer: &mut paths,
                executable: &fixture.bins[0],
                parsed_args: parsed,
                cwd: fixture.tempdir.path(),
                env_vars: &[],
                native_resolution: None,
                native_source: false,
            },
            CCompilerKind::Clang,
            language_to_gcc_arg,
        )
        .unwrap()
    }

    #[test]
    #[cfg(feature = "dist-client")]
    fn test_dist_assembler_preserves_transformed_include_search_path() {
        for args in [
            stringvec!["-Iincludes", "-c", "probe.S", "-o", "probe.o"],
            stringvec!["-Wa,-I,includes", "-c", "probe.S", "-o", "probe.o"],
            stringvec![
                "-Xassembler",
                "-Iincludes",
                "-c",
                "probe.S",
                "-o",
                "probe.o"
            ],
        ] {
            let parsed_args = match parse_arguments_clang(args, false) {
                CompilerArguments::Ok(args) => args,
                other => panic!("Got unexpected parse result: {other:?}"),
            };

            let f = TestFixture::new();
            let dist_command = mapped_clang_command(&f, &parsed_args);
            assert!(
                dist_command
                    .arguments
                    .iter()
                    .any(|arg| arg == "-I/work/includes"),
                "{:?}",
                dist_command.arguments
            );
            assert_eq!(dist_command.cwd, "/work");
        }
    }

    #[test]
    #[cfg(feature = "dist-client")]
    fn test_dist_preserves_parent_components_in_input_argument() {
        let mut parsed_args =
            match parse_arguments_clang(stringvec!["-c", "eventfd.c", "-o", "eventfd.o"], false) {
                CompilerArguments::Ok(args) => args,
                other => panic!("Got unexpected parse result: {other:?}"),
            };

        let f = TestFixture::new();
        parsed_args.input = f
            .tempdir
            .path()
            .join("arch/arm64/kvm/../../../virt/kvm/eventfd.c");
        let dist_command = mapped_clang_command(&f, &parsed_args);

        assert!(
            dist_command
                .arguments
                .iter()
                .any(|arg| arg == "/work/arch/arm64/kvm/../../../virt/kvm/eventfd.c"),
            "{:?}",
            dist_command.arguments
        );
    }

    #[cfg(feature = "dist-client")]
    fn dist_assembler_arguments(parsed_args: &ParsedArguments, native_source: bool) -> Vec<String> {
        let f = TestFixture::new();
        let dist_command = generate_native_command(
            CCompileContext {
                path_transformer: &mut dist::PathTransformer::new(),
                executable: &f.bins[0],
                parsed_args,
                cwd: f.tempdir.path(),
                env_vars: &[],
                native_resolution: None,
                native_source,
            },
            CCompilerKind::Clang,
            language_to_gcc_arg,
        )
        .unwrap();
        dist_command.arguments
    }

    #[test]
    #[cfg(all(feature = "dist-client", target_os = "linux"))]
    fn test_native_assembler_source_replay_preserves_preprocessor_args() {
        let parsed_args = match parse_arguments_clang(
            stringvec![
                "-DMAGIC=1",
                "-UOLD_MAGIC",
                "-fno-asynchronous-unwind-tables",
                "-fno-unwind-tables",
                "-c",
                "probe.S",
                "-o",
                "probe.o"
            ],
            false,
        ) {
            CompilerArguments::Ok(args) => args,
            other => panic!("Got unexpected parse result: {other:?}"),
        };

        let arguments = dist_assembler_arguments(&parsed_args, true);
        assert!(
            arguments
                .windows(2)
                .any(|w| w == ["-x", "assembler-with-cpp"])
        );
        assert!(arguments.iter().any(|arg| arg == "-DMAGIC=1"));
        assert!(arguments.iter().any(|arg| arg == "-UOLD_MAGIC"));
        assert!(
            arguments
                .iter()
                .any(|arg| arg == "-fno-asynchronous-unwind-tables")
        );
        assert!(arguments.iter().any(|arg| arg == "-fno-unwind-tables"));
    }

    #[test_case::test_case(None; "ordinary")]
    #[test_case::test_case(Some("-v"); "verbose short")]
    #[test_case::test_case(Some("--verbose"); "verbose long")]
    fn test_compile_simple(verbose: Option<&str>) -> Result<()> {
        let f = TestFixture::new();
        let parsed_args = ParsedArguments {
            common_args: verbose.into_iter().map(OsString::from).collect(),
            ..ParsedArguments::test_compile("foo.c", "foo.o", Language::C)
        };
        let compiler = &f.bins[0];
        let mut path_transformer = dist::PathTransformer::new();
        let command = generate_native_command(
            CCompileContext {
                path_transformer: &mut path_transformer,
                executable: compiler,
                parsed_args: &parsed_args,
                cwd: f.tempdir.path(),
                env_vars: &[],
                native_resolution: None,
                native_source: false,
            },
            CCompilerKind::Gcc,
            language_to_gcc_arg,
        );
        let command = command?;
        if let Some(flag) = verbose {
            assert!(command.arguments.iter().any(|arg| arg == flag));
        }
        assert_compile_command_declared(&command)?;
        Ok(())
    }

    #[test]
    #[cfg(feature = "dist-client")]
    fn test_native_codegen_is_not_distributed() {
        let f = TestFixture::new();
        for flag in ["-march=native", "-mcpu=native", "-mtune=native"] {
            let parsed_args =
                match parse_arguments_(stringvec![flag, "-c", "foo.c", "-o", "foo.o"], false) {
                    CompilerArguments::Ok(args) => args,
                    other => panic!("Got unexpected parse result: {other:?}"),
                };
            let mut path_transformer = dist::PathTransformer::new();
            let dist_command = generate_native_command(
                CCompileContext {
                    path_transformer: &mut path_transformer,
                    executable: &f.bins[0],
                    parsed_args: &parsed_args,
                    cwd: f.tempdir.path(),
                    env_vars: &[],
                    native_resolution: None,
                    native_source: false,
                },
                CCompilerKind::Gcc,
                language_to_gcc_arg,
            );
            assert!(
                dist_command.is_err(),
                "{flag} must be rejected unless resolved"
            );
        }
    }

    #[test]
    #[cfg(feature = "dist-client")]
    fn test_clang_native_codegen_is_not_distributed() {
        let f = TestFixture::new();
        for flag in ["-march=native", "-mtune=native"] {
            let parsed_args = match parse_arguments_clang(
                stringvec![flag, "-c", "foo.c", "-o", "foo.o"],
                false,
            ) {
                CompilerArguments::Ok(args) => args,
                other => panic!("Got unexpected parse result: {other:?}"),
            };
            let mut path_transformer = dist::PathTransformer::new();
            let dist_command = generate_native_command(
                CCompileContext {
                    path_transformer: &mut path_transformer,
                    executable: &f.bins[0],
                    parsed_args: &parsed_args,
                    cwd: f.tempdir.path(),
                    env_vars: &[],
                    native_resolution: None,
                    native_source: false,
                },
                CCompilerKind::Clang,
                clang::language_to_clang_arg,
            );
            assert!(
                dist_command.is_err(),
                "{flag} must resolve to the requesting CPU before running remotely"
            );
        }
    }

    #[test]
    fn test_compile_double_dash_input() {
        let args = stringvec!["-c", "-o", "foo.o", "--", "foo.c"];
        let parsed_args = match parse_arguments_clang(args, false) {
            CompilerArguments::Ok(args) => args,
            o => panic!("Got unexpected parse result: {o:?}"),
        };
        let f = TestFixture::new();
        let compiler = &f.bins[0];
        let mut path_transformer = dist::PathTransformer::new();
        let command = generate_native_command(
            CCompileContext {
                path_transformer: &mut path_transformer,
                executable: compiler,
                parsed_args: &parsed_args,
                cwd: f.tempdir.path(),
                env_vars: &[],
                native_resolution: None,
                native_source: false,
            },
            CCompilerKind::Clang,
            language_to_gcc_arg,
        )
        .unwrap();
        assert_eq!(
            command.arguments,
            ["-x", "cpp-output", "-c", "-o", "foo.o", "--", "foo.c"]
        );
    }

    #[test]
    fn test_parse_arguments_plusplus() {
        let args = stringvec!["-c", "foo.c", "-o", "foo.o"];
        let ParsedArguments {
            input,
            language,
            compilation_flag,
            outputs,
            preprocessor_args,
            msvc_show_includes,
            common_args,
            ..
        } = match parse_arguments_(args, true) {
            CompilerArguments::Ok(args) => args,
            o => panic!("Got unexpected parse result: {o:?}"),
        };
        assert_eq!(Some("foo.c"), input.to_str());
        assert_eq!(Language::Cxx, language);
        assert_eq!(Some("-c"), compilation_flag.to_str());
        assert_map_contains!(
            outputs,
            (
                "obj",
                ArtifactDescriptor {
                    path: "foo.o".into(),
                    optional: false
                }
            )
        );
        assert_eq!(preprocessor_args, [] as [std::ffi::OsString; 0]);
        assert_eq!(common_args, [] as [std::ffi::OsString; 0]);
        assert!(!msvc_show_includes);
    }

    #[test]
    fn test_pch_explicit() {
        let args = stringvec!["-c", "-x", "c++-header", "pch.h", "-o", "pch.pch"];
        let parsed_args = match parse_arguments_(args, false) {
            CompilerArguments::Ok(args) => args,
            o => panic!("Got unexpected parse result: {o:?}"),
        };
        let mut cmd = MockCommand {
            child: None,
            args: vec![],
        };
        preprocess_cmd(
            &mut cmd,
            &parsed_args,
            Path::new(""),
            &[],
            PreprocessMode::PreserveSourceLocations,
            GccPreprocessConfig {
                ignorable_whitespace_flags: vec![],
                language_to_arg: language_to_gcc_arg,
            },
        );
        assert!(cmd.args.contains(&"-x".into()) && cmd.args.contains(&"c++-header".into()));
    }

    #[test]
    fn test_pch_implicit() {
        let args = stringvec!["-c", "pch.hpp", "-o", "pch.pch"];
        let parsed_args = match parse_arguments_(args, false) {
            CompilerArguments::Ok(args) => args,
            o => panic!("Got unexpected parse result: {o:?}"),
        };
        let mut cmd = MockCommand {
            child: None,
            args: vec![],
        };
        preprocess_cmd(
            &mut cmd,
            &parsed_args,
            Path::new(""),
            &[],
            PreprocessMode::PreserveSourceLocations,
            GccPreprocessConfig {
                ignorable_whitespace_flags: vec![],
                language_to_arg: language_to_gcc_arg,
            },
        );
        assert!(cmd.args.contains(&"-x".into()) && cmd.args.contains(&"c++-header".into()));
    }

    #[test]
    fn test_pch_generic() {
        let args = stringvec!["-c", "pch.h", "-o", "pch.pch"];
        let parsed_args = match parse_arguments_(args, false) {
            CompilerArguments::Ok(args) => args,
            o => panic!("Got unexpected parse result: {o:?}"),
        };
        let mut cmd = MockCommand {
            child: None,
            args: vec![],
        };
        preprocess_cmd(
            &mut cmd,
            &parsed_args,
            Path::new(""),
            &[],
            PreprocessMode::PreserveSourceLocations,
            GccPreprocessConfig {
                ignorable_whitespace_flags: vec![],
                language_to_arg: language_to_gcc_arg,
            },
        );
        assert!(!cmd.args.contains(&"-x".into()));
    }
}
