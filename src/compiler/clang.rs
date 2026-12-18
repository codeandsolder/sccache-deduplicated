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
use crate::compiler::args::{ArgDisposition, ArgInfo, FromArg};
#[cfg(test)]
use crate::compiler::c::ArtifactDescriptor;
use crate::compiler::c::{
    CCompileContext, CCompilerImpl, CCompilerKind, CPreprocessContext, ParsedArguments,
};
use crate::compiler::gcc::ArgData::{
    ClangModuleOutput, ClangProfileUse, DepArgumentPath, DepTarget, DiagnosticsColorFlag,
    ExtraHashFile, ExtraHashFileClangModuleFile, IntegratedAs, ModuleOnlyFlag,
    NoDiagnosticsColorFlag, NoIntegratedAs, PassThrough, PassThroughFlag, PassThroughPath,
    PreprocessorArgumentFlag, PreprocessorArgumentPath, ProfileGenerate, TooHard, TooHardFlag,
    Unhashed, XClang,
};
use crate::compiler::{CompilerArguments, Language, gcc};
use crate::mock_command::CommandCreatorSync;
use async_trait::async_trait;
use semver::{BuildMetadata, Prerelease, Version};
use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::process;

use crate::errors::Result;

/// A struct on which to implement `CCompilerImpl`.
#[derive(Clone, Debug)]
pub struct Clang {
    /// true iff this is clang++.
    pub clangplusplus: bool,
    /// true iff this is Apple's clang(++).
    pub is_appleclang: bool,
    /// String from __VERSION__ macro.
    pub version: Option<String>,
    /// Identity of the assembler used with -fno-integrated-as.
    pub assembler_digest: Option<ContentId>,
}

impl Clang {
    fn is_minversion(&self, major: u64) -> bool {
        // Apple clang follows its own versioning scheme.
        if self.is_appleclang {
            return false;
        }

        let Some(version_val) = self.version.clone() else {
            return false;
        };

        let Some(version_str) = version_val.split(' ').find(|x| x.contains('.')) else {
            return false;
        };

        let Ok(parsed_version) = Version::parse(version_str.trim_end_matches('"')) else {
            return false;
        };

        parsed_version
            >= (Version {
                major,
                minor: 0,
                patch: 0,
                pre: Prerelease::default(),
                build: BuildMetadata::default(),
            })
    }
}

#[async_trait]
impl CCompilerImpl for Clang {
    fn kind(&self) -> CCompilerKind {
        CCompilerKind::Clang
    }
    fn plusplus(&self) -> bool {
        self.clangplusplus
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
        gcc::parse_arguments(
            arguments,
            cwd,
            (gcc::ARGS, ARGS),
            self.clangplusplus,
            self.kind(),
        )
    }

    async fn preprocess<T>(&self, context: CPreprocessContext<'_, T>) -> Result<process::Output>
    where
        T: CommandCreatorSync,
    {
        let mut ignorable_whitespace_flags = vec!["-P".to_string()];

        // Clang 14 and later support -fminimize-whitespace, which normalizes away non-semantic whitespace which in turn increases cache hit rate.
        // '-fminimize-whitespace' invalid for input of type assembler-with-cpp
        if self.is_minversion(14) && context.parsed_args.language != Language::AssemblerToPreprocess
        {
            ignorable_whitespace_flags.push("-fminimize-whitespace".to_string());
        }

        gcc::preprocess(
            context,
            gcc::GccPreprocessConfig {
                ignorable_whitespace_flags,
                language_to_arg: language_to_clang_arg,
            },
        )
        .await
    }

    fn generate_native_command(
        &self,
        context: CCompileContext<'_>,
    ) -> Result<crate::compiler::NativeCommand> {
        gcc::generate_native_command(context, self.kind(), language_to_clang_arg)
    }
}

/// Parse both driver options and the cc1 options passed through -Xclang.
/// Keep option operands typed; a filename may itself spell an option.
pub(super) fn frontend_options(
    args: &ParsedArguments,
) -> Option<Vec<super::args::Argument<gcc::ArgData>>> {
    use super::args::ArgsIter;
    let mut direct = Vec::new();
    let mut forwarded = Vec::new();
    for arg in ArgsIter::new(
        args.common_args
            .iter()
            .chain(&args.preprocessor_args)
            .cloned(),
        (gcc::ARGS, ARGS),
    )
    .with_double_dashes()
    {
        let arg = arg.ok()?;
        if let Some(XClang(value)) = arg.get_data() {
            forwarded.push(value.clone());
        } else {
            direct.push(arg);
        }
    }
    direct.extend(
        ArgsIter::new(forwarded.into_iter(), (gcc::ARGS, ARGS))
            .collect::<std::result::Result<Vec<_>, _>>()
            .ok()?,
    );
    Some(direct)
}

/// The actual AST input selected by a Clang driver. PCH is distinct
/// because textual preprocessing re-includes its original header rather
/// than reading the serialized frontend state.
#[cfg(all(feature = "dist-client", target_os = "linux"))]
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(super) enum AstInput {
    None,
    Module,
    Pch,
}

#[cfg(all(feature = "dist-client", target_os = "linux"))]
fn ast_input(arg: &super::args::Argument<gcc::ArgData>) -> AstInput {
    if arg.flag_str() == Some("-include-pch") {
        AstInput::Pch
    } else if matches!(arg.get_data(), Some(ExtraHashFileClangModuleFile(_))) {
        AstInput::Module
    } else {
        AstInput::None
    }
}

#[cfg(all(feature = "dist-client", target_os = "linux"))]
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum AstReaderSelection {
    Preprocessor,
    Explicit(AstInput),
    Driver,
}

#[cfg(all(feature = "dist-client", target_os = "linux"))]
pub(super) fn ast_reader_selection(args: &ParsedArguments) -> AstReaderSelection {
    use AstReaderSelection::{Driver, Explicit, Preprocessor};
    if args.compilation_flag != "-c"
        || !(args.language.is_c_like_header()
            || matches!(
                args.language,
                Language::C | Language::Cxx | Language::ObjectiveC | Language::ObjectiveCxx
                    | Language::CxxModule
            ))
        // Avoid allocating an option inventory for ordinary compilations.
        || !args.preprocessor_args.iter().chain(&args.common_args).any(|arg| {
            arg == "-include-pch" || arg == "-include"
                || arg.as_encoded_bytes().starts_with(b"-fmodule-file=")
        })
    {
        return Preprocessor;
    }
    let Some(options) = frontend_options(args) else {
        return Preprocessor;
    };
    if options
        .iter()
        .any(|arg| arg.flag_str() == Some("-verify-pch"))
    {
        return Preprocessor;
    }
    let input = options
        .iter()
        .map(ast_input)
        .max()
        .unwrap_or(AstInput::None);
    if input == AstInput::Pch {
        Explicit(input)
    } else if options.iter().any(|arg| arg.flag_str() == Some("-include")) {
        // A forced textual include can select an adjacent PCH. The real
        // driver determines that even if a named module is also present.
        Driver
    } else if input == AstInput::Module {
        Explicit(input)
    } else {
        Preprocessor
    }
}

#[cfg(all(feature = "dist-client", target_os = "linux"))]
pub(super) fn selected_ast_input(stages: &[super::driver_plan::DriverCommand]) -> AstInput {
    use super::args::ArgsIter;
    stages
        .iter()
        .filter(|(_, args)| args.first().is_some_and(|arg| arg == "-cc1"))
        .flat_map(|(_, args)| {
            ArgsIter::new(args.iter().cloned(), (gcc::ARGS, ARGS)).with_double_dashes()
        })
        .filter_map(std::result::Result::ok)
        .map(|arg| ast_input(&arg))
        .max()
        .unwrap_or(AstInput::None)
}

/// Remove only producer destinations and explicit writer actions from
/// metadata-only queries. Forwarded frontend options have their own
/// operand grammar; a literal filename must not be mistaken for an action.
#[cfg(all(feature = "dist-client", target_os = "linux"))]
pub(super) fn metadata_query_options(arguments: Vec<OsString>) -> Result<Vec<OsString>> {
    use super::args::{ArgsIter, Argument};

    fn writer_option(arg: &Argument<gcc::ArgData>) -> bool {
        matches!(arg.get_data(), Some(ClangModuleOutput(_) | ModuleOnlyFlag))
            || matches!(arg.flag_str(), Some("-emit-pch" | "-fmodules-embed-file"))
    }
    fn flush(result: &mut Vec<OsString>, forwarded: &mut Vec<OsString>) -> Result<()> {
        for arg in ArgsIter::new(std::mem::take(forwarded).into_iter(), (gcc::ARGS, ARGS)) {
            let arg = arg?;
            if !writer_option(&arg) {
                for token in arg.iter_os_strings() {
                    result.extend(["-Xclang".into(), token]);
                }
            }
        }
        Ok(())
    }
    let mut result = Vec::new();
    let mut forwarded = Vec::new();
    for arg in ArgsIter::new(arguments.into_iter(), (gcc::ARGS, ARGS)).with_double_dashes() {
        let arg = arg?;
        if let Some(XClang(value)) = arg.get_data() {
            forwarded.push(value.clone());
        } else {
            flush(&mut result, &mut forwarded)?;
            if !writer_option(&arg) {
                result.extend(arg.iter_os_strings());
            }
        }
    }
    flush(&mut result, &mut forwarded)?;
    Ok(result)
}

/// Clang normally copies the raw driver argv into its command-line and DWARF
/// records, including physical prefix-map operands. Supply the logical argv
/// through the frontend's explicit metadata options instead. Actual input
/// paths and compiler options are unchanged.
#[cfg(all(feature = "dist-client", target_os = "linux"))]
pub(super) fn normalize_recorded_command(
    command: &mut crate::compiler::NativeCommand,
    maps: &[(Vec<u8>, Vec<u8>)],
    relocatable: bool,
) -> Result<()> {
    use super::args::{ArgsIter, Argument};
    let mut record = false;
    let mut dwarf = false;
    let mut execution = Vec::new();
    let mut display = vec![command.executable.clone()];
    let mut end_options = None;
    for arg in ArgsIter::new(
        command.arguments.iter().map(OsString::from),
        (gcc::ARGS, ARGS),
    )
    .with_double_dashes()
    {
        let arg = arg?;
        let flag = match &arg {
            Argument::UnknownFlag(flag) => flag.to_str(),
            _ => None,
        };
        match flag {
            Some("-frecord-command-line" | "-frecord-gcc-switches") => {
                record = true;
                continue;
            }
            Some("-fno-record-command-line" | "-fno-record-gcc-switches") => {
                record = false;
                continue;
            }
            Some("-grecord-command-line" | "-grecord-gcc-switches") => {
                dwarf = true;
                continue;
            }
            Some("-gno-record-command-line" | "-gno-record-gcc-switches") => {
                dwarf = false;
                continue;
            }
            _ => {}
        }
        if matches!(&arg, Argument::Raw(value) if value == "--") {
            end_options.get_or_insert(execution.len());
        }
        let output = matches!(&arg, Argument::WithValue("-o", _, _));
        for (index, token) in arg.iter_os_strings().enumerate() {
            let token = token
                .into_string()
                .map_err(|_| anyhow::anyhow!("non-UTF8 compiler argument"))?;
            let mut canonical = if output && relocatable && index == 1 {
                "/out/object.o".to_owned()
            } else {
                token.clone()
            };
            // Prefix maps are ordered least-specific first. Apply only to
            // metadata text, never to executable arguments or source literals.
            for (from, to) in maps.iter().rev() {
                if let (Ok(from), Ok(to)) = (std::str::from_utf8(from), std::str::from_utf8(to))
                    && !from.is_empty()
                {
                    canonical = canonical.replace(from, to);
                }
            }
            display.push(canonical);
            execution.push(token);
        }
    }
    if !record && !dwarf {
        return Ok(());
    }
    if record {
        display.push("-frecord-command-line".into());
    }
    if dwarf {
        display.push("-grecord-command-line".into());
    }
    let description = shlex::try_join(display.iter().map(String::as_str))
        .map_err(|_| anyhow::anyhow!("cannot quote canonical compiler metadata"))?;
    let mut metadata = Vec::new();
    for (enabled, option) in [
        (record, "-record-command-line"),
        (dwarf, "-dwarf-debug-flags"),
    ] {
        if enabled {
            metadata.extend([
                "-Xclang".to_owned(),
                option.to_owned(),
                "-Xclang".to_owned(),
                description.clone(),
            ]);
        }
    }
    execution.splice(
        end_options.unwrap_or(execution.len())..end_options.unwrap_or(execution.len()),
        metadata,
    );
    command.arguments = execution;
    Ok(())
}

pub const fn language_to_clang_arg(lang: Language) -> Option<&'static str> {
    lang.to_clang_arg()
}

pub static ARGS: &[ArgInfo<gcc::ArgData>] = &[
    flag!("--analyze", TooHardFlag),
    take_arg!("--analyzer-output", OsString, Separated, TooHard),
    // Config files can include other files; refuse rather than hashing one layer.
    take_arg!("--config", OsString, CanBeSeparated(b'='), TooHard),
    take_arg!("--dependent-lib", OsString, Concatenated(b'='), PassThrough),
    take_arg!("--embed-dir", OsString, Concatenated(b'='), TooHard),
    take_arg!(
        "--extract-api-ignores",
        PathBuf,
        Concatenated(b'='),
        ExtraHashFile
    ),
    take_arg!(
        "--hip-device-lib-path",
        PathBuf,
        Concatenated(b'='),
        PassThroughPath
    ),
    take_arg!("--hip-path", PathBuf, Concatenated(b'='), PassThroughPath),
    flag!("--precompile", ModuleOnlyFlag),
    flag!("--precompile-reduced-bmi", ModuleOnlyFlag),
    take_arg!("--rocm-path", PathBuf, Concatenated(b'='), PassThroughPath),
    take_arg!("--save-stats", OsString, Concatenated(b'='), TooHard),
    take_arg!("--serialize-diagnostics", OsString, Separated, PassThrough),
    take_arg!("--symbol-graph-dir", OsString, Concatenated(b'='), TooHard),
    take_arg!("--target", OsString, Separated, PassThrough),
    take_arg!(
        "--vfsoverlay",
        PathBuf,
        CanBeSeparated,
        PreprocessorArgumentPath
    ), // same as -ivfsoverlay
    take_arg!(
        "--warning-suppression-mappings",
        PathBuf,
        Concatenated(b'='),
        ExtraHashFile
    ),
    // Note: for clang we must override the dep options from gcc.rs with `CanBeSeparated`.
    take_arg!("-MF", PathBuf, CanBeSeparated, DepArgumentPath),
    take_arg!("-MJ", OsString, CanBeSeparated, TooHard),
    take_arg!("-MQ", OsString, CanBeSeparated, DepTarget),
    take_arg!("-MT", OsString, CanBeSeparated, DepTarget),
    flag!("-Wno-unknown-cuda-version", PassThroughFlag),
    flag!("-Wno-unused-parameter", PassThroughFlag),
    take_arg!("-Xclang", OsString, Separated, XClang),
    take_arg!("-Xclangas", OsString, CanBeSeparated(b'='), PassThrough),
    take_arg!("-add-plugin", OsString, Separated, PassThrough),
    take_arg!(
        "-debug-info-kind",
        OsString,
        Concatenated(b'='),
        PassThrough
    ),
    take_arg!("-dependency-dot", OsString, Separated, TooHard),
    take_arg!("-dependency-file", PathBuf, Separated, DepArgumentPath),
    flag!("-disable-llvm-passes", PassThroughFlag),
    take_arg!("-dsym-dir", OsString, CanBeSeparated, TooHard),
    take_arg!("-dumpdir", OsString, CanBeSeparated, TooHard),
    flag!("-emit-pch", PassThroughFlag),
    flag!("-fbuiltin-module-map", TooHardFlag),
    take_arg!(
        "-fcodegen-data-generate",
        OsString,
        Concatenated(b'='),
        TooHard
    ),
    flag!("-fcolor-diagnostics", DiagnosticsColorFlag),
    flag!("-fcuda-allow-variadic-functions", PassThroughFlag),
    flag!("-fcxx-modules", TooHardFlag),
    take_arg!("-fdebug-compilation-dir", OsString, Separated, PassThrough),
    take_arg!(
        "-fembed-offload-object",
        PathBuf,
        Concatenated(b'='),
        ExtraHashFile
    ),
    take_arg!(
        "-fexperimental-assignment-tracking",
        OsString,
        Concatenated(b'='),
        PassThrough
    ),
    flag!("-fimplicit-modules", TooHardFlag),
    flag!("-fintegrated-as", IntegratedAs),
    flag!("-fmemory-profile", TooHardFlag),
    take_arg!(
        "-fmemory-profile-use",
        PathBuf,
        Concatenated(b'='),
        ExtraHashFile
    ),
    take_arg!("-fmemory-profile=", OsString, Concatenated, TooHard),
    take_arg!(
        "-fmodule-file",
        OsString,
        Concatenated(b'='),
        ExtraHashFileClangModuleFile
    ),
    flag!("-fmodule-file-home-is-cwd", PassThroughFlag),
    take_arg!("-fmodule-header", OsString, Concatenated(b'='), TooHard),
    take_arg!(
        "-fmodule-map-file",
        PathBuf,
        Concatenated(b'='),
        ExtraHashFile
    ),
    take_arg!("-fmodule-output", OsString, Concatenated, ClangModuleOutput),
    take_arg!(
        "-fmodules-cache-path",
        OsString,
        Concatenated(b'='),
        TooHard
    ),
    take_arg!(
        "-fmodules-embed-file",
        PathBuf,
        Concatenated(b'='),
        PreprocessorArgumentPath
    ),
    flag!("-fmodules-reduced-bmi", PassThroughFlag),
    take_arg!("-fmodules-user-build-path", OsString, Separated, TooHard),
    flag!("-fmodules-validate-system-headers", PassThroughFlag),
    take_arg!(
        "-fms-secure-hotpatch-functions-file",
        PathBuf,
        Concatenated(b'='),
        ExtraHashFile
    ),
    flag!("-fno-color-diagnostics", NoDiagnosticsColorFlag),
    flag!("-fno-integrated-as", NoIntegratedAs),
    flag!("-fno-pch-timestamp", PassThroughFlag),
    flag!("-fno-profile-instr-generate", TooHardFlag),
    flag!("-fno-profile-instr-use", TooHardFlag),
    take_arg!(
        "-fobjc-dispatch-method",
        OsString,
        Concatenated(b'='),
        PassThrough
    ),
    take_arg!(
        "-foptimization-record-file",
        OsString,
        Concatenated(b'='),
        TooHard
    ),
    take_arg!(
        "-foptimization-record-passes",
        OsString,
        Concatenated(b'='),
        PassThrough
    ),
    take_arg!("-fpass-plugin", PathBuf, Concatenated(b'='), ExtraHashFile),
    flag!("-fpch-validate-input-files-content", PassThroughFlag),
    take_arg!("-fplugin", PathBuf, CanBeConcatenated(b'='), ExtraHashFile),
    flag!("-fprebuilt-implicit-modules", TooHardFlag),
    take_arg!("-fprebuilt-module-path", OsString, Concatenated, TooHard),
    flag!("-fprofile-instr-generate", ProfileGenerate),
    // Note: the PathBuf argument is optional
    take_arg!(
        "-fprofile-instr-use",
        PathBuf,
        Concatenated(b'='),
        ClangProfileUse
    ),
    take_arg!(
        "-fprofile-remapping-file",
        PathBuf,
        Concatenated(b'='),
        ExtraHashFile
    ),
    // Note: this overrides the -fprofile-use option in gcc.rs.
    take_arg!(
        "-fprofile-use",
        PathBuf,
        Concatenated(b'='),
        ClangProfileUse
    ),
    take_arg!(
        "-frandomize-layout-seed-file",
        PathBuf,
        Concatenated(b'='),
        ExtraHashFile
    ),
    take_arg!(
        "-fsanitize-blacklist",
        PathBuf,
        Concatenated(b'='),
        ExtraHashFile
    ),
    take_arg!(
        "-fsanitize-ignorelist",
        PathBuf,
        Concatenated(b'='),
        ExtraHashFile
    ),
    take_arg!(
        "-fsanitize-system-ignorelist",
        PathBuf,
        Concatenated(b'='),
        ExtraHashFile
    ),
    take_arg!(
        "-fsave-optimization-record",
        OsString,
        Concatenated(b'='),
        TooHard
    ),
    take_arg!("-fthin-link-bitcode", OsString, Concatenated(b'='), TooHard),
    take_arg!("-ftime-trace", OsString, Concatenated(b'='), TooHard),
    flag!("-fuse-ctor-homing", PassThroughFlag),
    flag!("-fvalidate-ast-input-files-content", PassThroughFlag),
    take_arg!(
        "-fxray-always-instrument",
        PathBuf,
        Concatenated(b'='),
        ExtraHashFile
    ),
    take_arg!(
        "-fxray-attr-list",
        PathBuf,
        Concatenated(b'='),
        ExtraHashFile
    ),
    take_arg!(
        "-fxray-never-instrument",
        PathBuf,
        Concatenated(b'='),
        ExtraHashFile
    ),
    take_arg!("-gcc-toolchain", OsString, Separated, PassThrough),
    flag!("-gcodeview", PassThroughFlag),
    flag!("-gcodeview-command-line", PassThroughFlag),
    flag!("-gno-codeview-command-line", PassThroughFlag),
    take_arg!(
        "-include-pch",
        PathBuf,
        CanBeSeparated,
        PreprocessorArgumentPath
    ),
    flag!("-integrated-as", IntegratedAs),
    take_arg!(
        "-ivfsoverlay",
        PathBuf,
        CanBeSeparated,
        PreprocessorArgumentPath
    ),
    take_arg!("-load", PathBuf, Separated, ExtraHashFile),
    flag!("-mconstructor-aliases", PassThroughFlag),
    take_arg!("-meabi", OsString, Separated, PassThrough),
    take_arg!("-mllvm", OsString, Separated, PassThrough),
    take_arg!("-mmlir", OsString, Separated, PassThrough),
    take_arg!("-module-dependency-dir", OsString, Separated, TooHard),
    flag!("-mrelax-all", PassThroughFlag),
    flag!("-no-integrated-as", NoIntegratedAs),
    flag!("-no-opaque-pointers", PreprocessorArgumentFlag),
    take_arg!(
        "-object-file-name",
        OsString,
        Concatenated(b'='),
        PassThrough
    ),
    // Note: this is ROCm clang specific. Parallelism level shouldn't affect output.
    take_arg!("-parallel-jobs", OsString, Concatenated(b'='), Unhashed),
    take_arg!("-plugin-arg", OsString, Concatenated(b'-'), PassThrough),
    flag!("-relocatable-pch", PassThroughFlag),
    take_arg!(
        "-resource-dir",
        PathBuf,
        CanBeSeparated(b'='),
        PassThroughPath
    ),
    take_arg!("-save-stats", OsString, Concatenated(b'='), TooHard),
    take_arg!("-target", OsString, Separated, PassThrough),
    flag!("-verify", PreprocessorArgumentFlag),
    flag!("-verify-pch", PassThroughFlag),
    take_arg!(
        "-vfsoverlay",
        PathBuf,
        CanBeSeparated,
        PreprocessorArgumentPath
    ), // same as -ivfsoverlay
    take_arg!(
        "-working-directory",
        OsString,
        CanBeSeparated(b'='),
        TooHard
    ),
    take_arg!("/winsysroot", PathBuf, CanBeSeparated, PassThroughPath),
];

// Maps the `-fprofile-use` argument to the actual path of the
// .profdata file Clang will try to use.
pub fn resolve_profile_use_path(arg: &Path, cwd: &Path) -> PathBuf {
    // Note that `arg` might be empty (if no argument was given to
    // -fprofile-use), in which case `path` will be `cwd` after
    // the next statement and "./default.profdata" at the end of the
    // block. This matches Clang's behavior for when no argument is
    // given.
    let mut path = cwd.join(arg);

    assert!(!arg.as_os_str().is_empty() || path == cwd);

    // Clang allows specifying a directory here, in which case it
    // will look for the file `default.profdata` in that directory.
    if path.is_dir() {
        path.push("default.profdata");
    }

    path
}

#[cfg(test)]
mod test {
    use super::*;
    use crate::compiler::gcc;
    use crate::compiler::*;
    use crate::dist;
    use crate::test::utils::*;
    use std::path::PathBuf;

    fn parse_arguments_(arguments: Vec<String>) -> CompilerArguments<ParsedArguments> {
        let arguments = arguments
            .into_iter()
            .map(OsString::from)
            .collect::<Vec<_>>();
        Clang {
            clangplusplus: false,
            is_appleclang: false,
            version: None,
            assembler_digest: None,
        }
        .parse_arguments(&arguments, &std::env::current_dir().unwrap(), &[])
    }

    macro_rules! parses {
        ( $( $s:expr ),* ) => {
            match parse_arguments_(vec![ $( $s.to_string(), )* ]) {
                CompilerArguments::Ok(a) => a,
                o => panic!("Got unexpected parse result: {:?}", o),
            }
        }
    }

    #[test]
    fn test_is_minversion() {
        assert!(
            Clang {
                clangplusplus: false,
                is_appleclang: false,
                version: Some("\"Ubuntu Clang 14.0.0\"".to_string()),
                assembler_digest: None,
            }
            .is_minversion(14)
        );
        assert!(
            !Clang {
                clangplusplus: false,
                is_appleclang: false,
                version: Some("\"Ubuntu Clang 13.0.0\"".to_string()),
                assembler_digest: None,
            }
            .is_minversion(14)
        );
        assert!(Clang {
            clangplusplus: false,
            is_appleclang: false,
            version: Some("\"FreeBSD Clang 14.0.5 (https://github.com/llvm/llvm-project.git llvmorg-14.0.5-0-gc12386ae247c)\"".to_string()),
            assembler_digest: None,
        }.is_minversion(14));
        assert!(!Clang {
            clangplusplus: false,
            is_appleclang: false,
            version: Some("\"FreeBSD Clang 13.0.0 (git@github.com:llvm/llvm-project.git llvmorg-13.0.0-0-gd7b669b3a303)\"".to_string()),
            assembler_digest: None,
        }.is_minversion(14));

        assert!(!Clang {
            clangplusplus: false,
            is_appleclang: true,
            version: Some("\"FreeBSD Clang 14.0.5 (https://github.com/llvm/llvm-project.git llvmorg-14.0.5-0-gc12386ae247c)\"".to_string()),
            assembler_digest: None,
        }.is_minversion(14)); // is_appleclang wins
    }

    #[test]
    fn test_parse_arguments_resource_dir() {
        let a = parses!(
            "-c",
            "foo.c",
            "-o",
            "foo.o",
            "-resource-dir",
            "/usr/lib/clang/15"
        );
        assert_eq!(ovec!["-resource-dir", "/usr/lib/clang/15"], a.common_args);

        let a = parses!(
            "-c",
            "foo.c",
            "-o",
            "foo.o",
            "-resource-dir=/usr/lib/clang/15"
        );
        assert_eq!(ovec!["-resource-dir", "/usr/lib/clang/15"], a.common_args);
    }

    #[test]
    fn test_parse_arguments_simple() {
        let a = parses!("-c", "foo.c", "-o", "foo.o");
        assert_eq!(Some("foo.c"), a.input.to_str());
        assert_eq!(Language::C, a.language);
        assert_map_contains!(
            a.outputs,
            (
                "obj",
                ArtifactDescriptor {
                    path: PathBuf::from("foo.o"),
                    optional: false
                }
            )
        );
        assert_eq!(a.preprocessor_args, [] as [std::ffi::OsString; 0]);
        assert_eq!(a.common_args, [] as [std::ffi::OsString; 0]);
    }

    #[test]
    fn test_parse_arguments_values() {
        let a = parses!(
            "-c",
            "foo.cxx",
            "-arch",
            "xyz",
            "-fabc",
            "-I",
            "include",
            "-o",
            "foo.o",
            "-include",
            "file",
            "/winsysroot../some/dir"
        );
        assert_eq!(Some("foo.cxx"), a.input.to_str());
        assert_eq!(Language::Cxx, a.language);
        assert_map_contains!(
            a.outputs,
            (
                "obj",
                ArtifactDescriptor {
                    path: PathBuf::from("foo.o"),
                    optional: false
                }
            )
        );
        assert_eq!(ovec!["-Iinclude", "-include", "file"], a.preprocessor_args);
        assert_eq!(ovec!["-fabc", "/winsysroot", "../some/dir"], a.common_args);
        assert_eq!(ovec!["-arch", "xyz"], a.arch_args);
    }

    #[test]
    fn test_parse_arguments_cuda() {
        let a = parses!("-c", "foo.cu", "-o", "foo.o");
        assert_eq!(Some("foo.cu"), a.input.to_str());
        assert_eq!(Language::Cuda, a.language);
        assert_map_contains!(
            a.outputs,
            (
                "obj",
                ArtifactDescriptor {
                    path: PathBuf::from("foo.o"),
                    optional: false
                }
            )
        );
        assert_eq!(a.preprocessor_args, [] as [std::ffi::OsString; 0]);
        assert_eq!(a.common_args, [] as [std::ffi::OsString; 0]);
    }

    #[test]
    fn test_parse_arguments_cuda_flags() {
        let a = parses!(
            "-c",
            "foo.cpp",
            "-x",
            "cuda",
            "--cuda-gpu-arch=sm_50",
            "-o",
            "foo.o"
        );
        assert_eq!(Some("foo.cpp"), a.input.to_str());
        assert_eq!(Language::Cuda, a.language);
        assert_map_contains!(
            a.outputs,
            (
                "obj",
                ArtifactDescriptor {
                    path: PathBuf::from("foo.o"),
                    optional: false
                }
            )
        );
        assert_eq!(a.preprocessor_args, [] as [std::ffi::OsString; 0]);
        assert_eq!(ovec!["--cuda-gpu-arch=sm_50"], a.common_args);

        let b = parses!(
            "-c",
            "foo.cpp",
            "-x",
            "cu",
            "--cuda-gpu-arch=sm_50",
            "--no-cuda-include-ptx=sm_50",
            "-o",
            "foo.o"
        );
        assert_eq!(Some("foo.cpp"), b.input.to_str());
        assert_eq!(Language::Cuda, b.language);
        assert_map_contains!(
            b.outputs,
            (
                "obj",
                ArtifactDescriptor {
                    path: PathBuf::from("foo.o"),
                    optional: false
                }
            )
        );
        assert_eq!(b.preprocessor_args, [] as [std::ffi::OsString; 0]);
        assert_eq!(
            ovec!["--cuda-gpu-arch=sm_50", "--no-cuda-include-ptx=sm_50"],
            b.common_args
        );
    }

    #[test]
    fn test_parse_arguments_hip() {
        let a = parses!("-c", "foo.hip", "-o", "foo.o");
        assert_eq!(Some("foo.hip"), a.input.to_str());
        assert_eq!(Language::Hip, a.language);
        assert_map_contains!(
            a.outputs,
            (
                "obj",
                ArtifactDescriptor {
                    path: PathBuf::from("foo.o"),
                    optional: false
                }
            )
        );
        assert_eq!(a.preprocessor_args, [] as [std::ffi::OsString; 0]);
        assert_eq!(a.common_args, [] as [std::ffi::OsString; 0]);
    }

    #[test]
    fn test_parse_arguments_hip_flags() {
        let a = parses!(
            "-c",
            "foo.cpp",
            "-x",
            "hip",
            "--offload-arch=gfx900",
            "-o",
            "foo.o"
        );
        assert_eq!(Some("foo.cpp"), a.input.to_str());
        assert_eq!(Language::Hip, a.language);
        assert_map_contains!(
            a.outputs,
            (
                "obj",
                ArtifactDescriptor {
                    path: PathBuf::from("foo.o"),
                    optional: false
                }
            )
        );
        assert_eq!(a.preprocessor_args, [] as [std::ffi::OsString; 0]);
        assert_eq!(ovec!["--offload-arch=gfx900"], a.common_args);

        let b = parses!(
            "-c",
            "foo.cpp",
            "-x",
            "hip",
            "--offload-arch=gfx900",
            "-o",
            "foo.o"
        );
        assert_eq!(Some("foo.cpp"), b.input.to_str());
        assert_eq!(Language::Hip, b.language);
        assert_map_contains!(
            b.outputs,
            (
                "obj",
                ArtifactDescriptor {
                    path: PathBuf::from("foo.o"),
                    optional: false
                }
            )
        );
        assert_eq!(b.preprocessor_args, [] as [std::ffi::OsString; 0]);
        assert_eq!(ovec!["--offload-arch=gfx900"], b.common_args);
    }

    #[test]
    fn test_parse_arguments_hip_paths() {
        let a = parses!(
            "-c",
            "foo.cpp",
            "-x",
            "hip",
            "--offload-arch=gfx900",
            "-o",
            "foo.o",
            "--hip-path=/usr"
        );
        assert_eq!(Some("foo.cpp"), a.input.to_str());
        assert_eq!(Language::Hip, a.language);
        assert_map_contains!(
            a.outputs,
            (
                "obj",
                ArtifactDescriptor {
                    path: PathBuf::from("foo.o"),
                    optional: false
                }
            )
        );
        assert_eq!(a.preprocessor_args, [] as [std::ffi::OsString; 0]);
        assert_eq!(
            ovec!["--offload-arch=gfx900", "--hip-path=/usr"],
            a.common_args
        );

        let b = parses!(
            "-c",
            "foo.cpp",
            "-x",
            "hip",
            "--offload-arch=gfx900",
            "-o",
            "foo.o",
            "--hip-device-lib-path=/usr/lib64/amdgcn/bitcode"
        );
        assert_eq!(Some("foo.cpp"), b.input.to_str());
        assert_eq!(Language::Hip, b.language);
        assert_map_contains!(
            b.outputs,
            (
                "obj",
                ArtifactDescriptor {
                    path: PathBuf::from("foo.o"),
                    optional: false
                }
            )
        );
        assert_eq!(b.preprocessor_args, [] as [std::ffi::OsString; 0]);
        assert_eq!(
            ovec![
                "--offload-arch=gfx900",
                "--hip-device-lib-path=/usr/lib64/amdgcn/bitcode"
            ],
            b.common_args
        );
    }

    #[test]
    fn test_parse_arguments_hip_unhash_parallel_jobs() {
        let a = parses!(
            "-c",
            "foo.cpp",
            "-x",
            "hip",
            "--offload-arch=gfx900",
            "-parallel-jobs=5",
            "-o",
            "foo.o",
            "--hip-path=/usr"
        );
        assert_eq!(Language::Hip, a.language);
        assert_eq!(a.preprocessor_args, [] as [std::ffi::OsString; 0]);
        assert_eq!(
            ovec!["--offload-arch=gfx900", "--hip-path=/usr"],
            a.common_args
        );
        assert_eq!(ovec!["-parallel-jobs=5"], a.unhashed_args,);
    }

    #[test]
    fn test_dependent_lib() {
        let a = parses!(
            "-c",
            "foo.c",
            "-o",
            "foo.o",
            "-Xclang",
            "--dependent-lib=msvcrt"
        );
        assert_eq!(Some("foo.c"), a.input.to_str());
        assert_eq!(Language::C, a.language);
        assert_map_contains!(
            a.outputs,
            (
                "obj",
                ArtifactDescriptor {
                    path: PathBuf::from("foo.o"),
                    optional: false
                }
            )
        );
        assert_eq!(ovec!["-Xclang", "--dependent-lib=msvcrt"], a.common_args);
    }

    #[test]
    fn test_parse_arguments_others() {
        parses!("-c", "foo.c", "-B", "somewhere", "-o", "foo.o");
        parses!(
            "-c",
            "foo.c",
            "-target",
            "x86_64-apple-darwin11",
            "-o",
            "foo.o"
        );
        parses!("-c", "foo.c", "-gcc-toolchain", "somewhere", "-o", "foo.o");
    }

    #[test]
    fn test_gcodeview() {
        parses!("-c", "foo.c", "-o", "foo.o", "-Xclang", "-gcodeview");
    }

    #[test]
    fn test_ivfsoverlay() {
        let a = parses!(
            "-c",
            "foo.c",
            "-o",
            "foo.o",
            "-Xclang",
            "-ivfsoverlay",
            "-Xclang",
            "/some/overlay.yaml"
        );
        assert_eq!(a.common_args, [] as [std::ffi::OsString; 0]);
        assert_eq!(
            ovec!["-Xclang", "-ivfsoverlay", "-Xclang", "/some/overlay.yaml"],
            a.preprocessor_args
        );
    }

    #[test]
    fn test_emit_pch() {
        let a = parses!(
            "-Xclang",
            "-emit-pch",
            "-Xclang",
            "-include",
            "-Xclang",
            "pch.hxx",
            "-x",
            "c++-header",
            "-o",
            "pch.hxx.pch",
            "-c",
            "pch.hxx.cxx"
        );
        assert_eq!(Some("pch.hxx.cxx"), a.input.to_str());
        assert_eq!(Language::CxxHeader, a.language);
        assert_map_contains!(
            a.outputs,
            (
                "obj",
                ArtifactDescriptor {
                    path: PathBuf::from("pch.hxx.pch"),
                    optional: false
                }
            )
        );
        println!("{a:?}");
        assert_eq!(
            ovec!["-Xclang", "-include", "-Xclang", "pch.hxx"],
            a.preprocessor_args
        );
        assert_eq!(ovec!["-Xclang", "-emit-pch"], a.common_args);
    }

    #[test]
    fn test_parse_clang_short_dependency_arguments_can_be_separated() {
        let args = vec!["-MF", "-MT", "-MQ"];
        let formats = vec![
            "foo.c.d",
            "\"foo.c.d\"",
            "=foo.c.d",
            "./foo.c.d",
            "/somewhere/foo.c.d",
        ];

        for arg in args {
            for format in &formats {
                let parsed_separated = parses!("-c", "foo.c", "-MD", arg, format);
                let parsed = parses!("-c", "foo.c", "-MD", format!("{arg}{format}"));
                assert_eq!(parsed.dependency_args, parsed_separated.dependency_args);
            }
        }
    }

    #[test]
    fn test_parse_arguments_integrated_as() {
        assert!(!parses!("-c", "foo.c", "-o", "foo.o").uses_external_assembler);
        for flag in ["-fno-integrated-as", "-no-integrated-as"] {
            let a = parses!("-c", "foo.c", "-o", "foo.o", flag);
            assert!(a.uses_external_assembler);
            assert_eq!(ovec![flag], a.common_args);
        }
        for flag in ["-fintegrated-as", "-integrated-as"] {
            let a = parses!("-c", "foo.c", "-o", "foo.o", "-fno-integrated-as", flag);
            assert!(!a.uses_external_assembler);
            assert_eq!(ovec!["-fno-integrated-as", flag], a.common_args);
        }
        // We don't track what the flag does when it comes through -Xclang.
        assert_eq!(
            CompilerArguments::CannotCache("-no-integrated-as", None),
            parse_arguments_(stringvec![
                "-c",
                "foo.c",
                "-o",
                "foo.o",
                "-Xclang",
                "-no-integrated-as"
            ])
        );
    }

    #[test]
    fn test_parse_arguments_clangmodules() {
        assert_eq!(
            CompilerArguments::CannotCache("-fcxx-modules", None),
            parse_arguments_(stringvec!["-c", "foo.c", "-fcxx-modules", "-o", "foo.o"])
        );
        assert_eq!(
            CompilerArguments::CannotCache("-fmodules", None),
            parse_arguments_(stringvec!["-c", "foo.c", "-fmodules", "-o", "foo.o"])
        );
    }

    #[test]
    fn test_parse_xclang_invalid() {
        assert_eq!(
            CompilerArguments::CannotCache(
                "Can't handle Raw arguments with -Xclang",
                Some("broken".to_string())
            ),
            parse_arguments_(stringvec![
                "-c", "foo.c", "-o", "foo.o", "-Xclang", "broken"
            ])
        );
        assert_eq!(
            CompilerArguments::CannotCache(
                "Can't handle UnknownFlag arguments with -Xclang",
                Some("-broken".to_string())
            ),
            parse_arguments_(stringvec![
                "-c", "foo.c", "-o", "foo.o", "-Xclang", "-broken"
            ])
        );
        assert_eq!(
            CompilerArguments::CannotCache(
                "argument parse",
                Some("Unexpected end of args".to_string())
            ),
            parse_arguments_(stringvec!["-c", "foo.c", "-o", "foo.o", "-Xclang", "-load"])
        );
    }

    #[test]
    fn test_parse_xclang_load() {
        let a = parses!(
            "-c",
            "foo.c",
            "-o",
            "foo.o",
            "-Xclang",
            "-load",
            "-Xclang",
            "plugin.so"
        );
        println!("A {a:#?}");
        assert_eq!(
            ovec!["-Xclang", "-load", "-Xclang", "plugin.so"],
            a.common_args
        );
        assert_eq!(
            ovec![std::env::current_dir().unwrap().join("plugin.so")],
            a.extra_hash_files
        );
    }

    #[test]
    fn test_parse_xclang_add_plugin() {
        let a = parses!(
            "-c",
            "foo.c",
            "-o",
            "foo.o",
            "-Xclang",
            "-add-plugin",
            "-Xclang",
            "foo"
        );
        assert_eq!(
            ovec!["-Xclang", "-add-plugin", "-Xclang", "foo"],
            a.common_args
        );
    }

    #[test]
    fn test_parse_meabi() {
        // The Linux kernel passes `-meabi gnu` on 32-bit ARM; `gnu` is the
        // option's value, not a second input file.
        let a = parses!("-c", "foo.c", "-o", "foo.o", "-meabi", "gnu");
        assert_eq!(Some("foo.c"), a.input.to_str());
        assert_eq!(ovec!["-meabi", "gnu"], a.common_args);
    }

    #[test]
    fn test_parse_xclang_llvm_stuff() {
        let a = parses!(
            "-c",
            "foo.c",
            "-o",
            "foo.o",
            "-Xclang",
            "-mllvm",
            "-Xclang",
            "-instcombine-lower-dbg-declare=0",
            "-Xclang",
            "-debug-info-kind=constructor"
        );
        assert_eq!(
            ovec![
                "-Xclang",
                "-mllvm",
                "-Xclang",
                "-instcombine-lower-dbg-declare=0",
                "-Xclang",
                "-debug-info-kind=constructor"
            ],
            a.common_args
        );
    }

    #[test]
    fn test_parse_xclang_fexperimental_assignment_tracking() {
        // Test via -Xclang (internal clang flag)
        let a = parses!(
            "-c",
            "foo.c",
            "-o",
            "foo.o",
            "-Xclang",
            "-fexperimental-assignment-tracking=disabled"
        );
        assert_eq!(
            ovec!["-Xclang", "-fexperimental-assignment-tracking=disabled"],
            a.common_args
        );

        // Also works as a direct flag
        let b = parses!(
            "-c",
            "foo.c",
            "-o",
            "foo.o",
            "-fexperimental-assignment-tracking=disabled"
        );
        assert_eq!(
            ovec!["-fexperimental-assignment-tracking=disabled"],
            b.common_args
        );
    }

    #[test]
    fn test_parse_xclang_plugin_arg_blink_gc_plugin() {
        let a = parses!(
            "-c",
            "foo.c",
            "-o",
            "foo.o",
            "-Xclang",
            "-add-plugin",
            "-Xclang",
            "blink-gc-plugin",
            "-Xclang",
            "-plugin-arg-blink-gc-plugin",
            "-Xclang",
            "no-members-in-stack-allocated"
        );
        assert_eq!(
            ovec![
                "-Xclang",
                "-add-plugin",
                "-Xclang",
                "blink-gc-plugin",
                "-Xclang",
                "-plugin-arg-blink-gc-plugin",
                "-Xclang",
                "no-members-in-stack-allocated"
            ],
            a.common_args
        );
    }

    #[test]
    fn test_parse_xclang_plugin_arg_find_bad_constructs() {
        let a = parses!(
            "-c",
            "foo.c",
            "-o",
            "foo.o",
            "-Xclang",
            "-add-plugin",
            "-Xclang",
            "find-bad-constructs",
            "-Xclang",
            "-plugin-arg-find-bad-constructs",
            "-Xclang",
            "check-ipc"
        );
        assert_eq!(
            ovec![
                "-Xclang",
                "-add-plugin",
                "-Xclang",
                "find-bad-constructs",
                "-Xclang",
                "-plugin-arg-find-bad-constructs",
                "-Xclang",
                "check-ipc"
            ],
            a.common_args
        );
    }

    #[test]
    fn test_parse_xclang_verify() {
        let a = parses!("-c", "foo.c", "-o", "foo.o", "-Xclang", "-verify");
        assert_eq!(ovec!["-Xclang", "-verify"], a.preprocessor_args);
    }

    #[test]
    fn test_parse_xclang_no_opaque_pointers() {
        let a = parses!(
            "-c",
            "foo.c",
            "-o",
            "foo.o",
            "-Xclang",
            "-no-opaque-pointers"
        );
        assert_eq!(ovec!["-Xclang", "-no-opaque-pointers"], a.preprocessor_args);
    }

    #[test]
    fn test_parse_xclang_fno_pch_timestamp() {
        let a = parses!(
            "-c",
            "foo.c",
            "-o",
            "foo.o",
            "-Xclang",
            "-fno-pch-timestamp"
        );
        assert_eq!(ovec!["-Xclang", "-fno-pch-timestamp"], a.common_args);
    }

    #[test]
    fn test_parse_xclang_use_ctor_homing() {
        let a = parses!("-c", "foo.c", "-o", "foo.o", "-Xclang", "-fuse-ctor-homing");
        assert_eq!(ovec!["-Xclang", "-fuse-ctor-homing"], a.common_args);
    }

    #[test]
    fn test_parse_xclang_mconstructor_aliases_all() {
        let a = parses!(
            "-c",
            "foo.c",
            "-o",
            "foo.o",
            "-Xclang",
            "-mconstructor-aliases"
        );
        assert_eq!(ovec!["-Xclang", "-mconstructor-aliases"], a.common_args);
    }

    #[test]
    fn test_parse_xclang_mrelax_all() {
        let a = parses!("-c", "foo.c", "-o", "foo.o", "-Xclang", "-mrelax-all");
        assert_eq!(ovec!["-Xclang", "-mrelax-all"], a.common_args);
    }

    #[test]
    fn test_parse_xclang_fobjc_dispatch_method() {
        let a = parses!(
            "-c",
            "foo.c",
            "-o",
            "foo.o",
            "-Xclang",
            "-fobjc-dispatch-method=legacy"
        );
        assert_eq!(
            ovec!["-Xclang", "-fobjc-dispatch-method=legacy"],
            a.common_args
        );
    }

    #[test]
    fn test_parse_fplugin() {
        let a = parses!("-c", "foo.c", "-o", "foo.o", "-fplugin", "plugin.so");
        println!("A {a:#?}");
        assert_eq!(ovec!["-fplugin", "plugin.so"], a.common_args);
        assert_eq!(
            ovec![std::env::current_dir().unwrap().join("plugin.so")],
            a.extra_hash_files
        );
    }

    #[test]
    fn test_parse_fplugin_concatenated() {
        let a = parses!("-c", "foo.c", "-o", "foo.o", "-fplugin=plugin.so");
        println!("A {a:#?}");
        assert_eq!(ovec!["-fplugin", "plugin.so"], a.common_args);
        assert_eq!(
            ovec![std::env::current_dir().unwrap().join("plugin.so")],
            a.extra_hash_files
        );
    }

    #[test]
    fn test_parse_fsanitize_blacklist() {
        let a = parses!(
            "-c",
            "foo.c",
            "-o",
            "foo.o",
            "-fsanitize-blacklist=list.txt"
        );
        assert_eq!(ovec!["-fsanitize-blacklist=list.txt"], a.common_args);
        assert_eq!(
            ovec![std::env::current_dir().unwrap().join("list.txt")],
            a.extra_hash_files
        );
    }

    #[test]
    fn test_parse_fsanitize_ignorelist() {
        let a = parses!(
            "-c",
            "foo.c",
            "-o",
            "foo.o",
            "-fsanitize-ignorelist=list.txt"
        );
        assert_eq!(ovec!["-fsanitize-ignorelist=list.txt"], a.common_args);
        assert_eq!(
            ovec![std::env::current_dir().unwrap().join("list.txt")],
            a.extra_hash_files
        );
    }

    #[test]
    fn test_parse_color_diags() {
        let a = parses!("-c", "foo.c", "-o", "foo.o", "-fcolor-diagnostics");
        assert_eq!(a.color_mode, ColorMode::On);

        let a = parses!("-c", "foo.c", "-o", "foo.o", "-fno-color-diagnostics");
        assert_eq!(a.color_mode, ColorMode::Off);

        let a = parses!("-c", "foo.c", "-o", "foo.o");
        assert_eq!(a.color_mode, ColorMode::Auto);
    }

    #[test]
    fn test_parse_arguments_profile_instr_use() {
        let a = parses!(
            "-c",
            "foo.c",
            "-o",
            "foo.o",
            "-fprofile-instr-use=foo.profdata"
        );
        assert_eq!(ovec!["-fprofile-instr-use=foo.profdata"], a.common_args);
        assert_eq!(
            ovec![std::env::current_dir().unwrap().join("foo.profdata")],
            a.extra_hash_files
        );
    }

    #[test]
    fn test_parse_arguments_profile_use() {
        let a = parses!("-c", "foo.c", "-o", "foo.o", "-fprofile-use=xyz.profdata");

        assert_eq!(ovec!["-fprofile-use=xyz.profdata"], a.common_args);
        assert_eq!(
            ovec![std::env::current_dir().unwrap().join("xyz.profdata")],
            a.extra_hash_files
        );
    }

    #[test]
    fn test_parse_arguments_profile_use_with_directory() {
        let a = parses!("-c", "foo.c", "-o", "foo.o", "-fprofile-use=.");

        assert_eq!(ovec!["-fprofile-use=."], a.common_args);
        assert_eq!(
            ovec![std::env::current_dir().unwrap().join("default.profdata")],
            a.extra_hash_files
        );
    }

    #[test]
    fn test_parse_arguments_profile_use_with_no_argument() {
        let a = parses!("-c", "foo.c", "-o", "foo.o", "-fprofile-use");

        assert_eq!(ovec!["-fprofile-use"], a.common_args);
        assert_eq!(
            ovec![std::env::current_dir().unwrap().join("default.profdata")],
            a.extra_hash_files
        );
    }

    #[test]
    fn test_parse_arguments_pgo_cancellation() {
        assert_eq!(
            CompilerArguments::CannotCache("-fno-profile-use", None),
            parse_arguments_(stringvec![
                "-c",
                "foo.c",
                "-o",
                "foo.o",
                "-fprofile-use",
                "-fno-profile-use"
            ])
        );

        assert_eq!(
            CompilerArguments::CannotCache("-fno-profile-instr-use", None),
            parse_arguments_(stringvec![
                "-c",
                "foo.c",
                "-o",
                "foo.o",
                "-fprofile-instr-use",
                "-fno-profile-instr-use"
            ])
        );

        assert_eq!(
            CompilerArguments::CannotCache("-fno-profile-generate", None),
            parse_arguments_(stringvec![
                "-c",
                "foo.c",
                "-o",
                "foo.o",
                "-fprofile-generate",
                "-fno-profile-generate"
            ])
        );

        assert_eq!(
            CompilerArguments::CannotCache("-fno-profile-instr-generate", None),
            parse_arguments_(stringvec![
                "-c",
                "foo.c",
                "-o",
                "foo.o",
                "-fprofile-instr-generate",
                "-fno-profile-instr-generate"
            ])
        );
    }

    #[test]
    fn test_parse_arguments_cxx20_modules_unsupported() {
        // -fprebuilt-implicit-modules is not supported (implicit module discovery)
        assert_eq!(
            CompilerArguments::CannotCache("-fprebuilt-implicit-modules", None),
            parse_arguments_(stringvec![
                "-c",
                "foo.c",
                "-fprebuilt-implicit-modules",
                "-o",
                "foo.o"
            ])
        );

        // -fprebuilt-module-path is not supported (implicit module path discovery)
        assert_eq!(
            CompilerArguments::CannotCache("-fprebuilt-module-path", None),
            parse_arguments_(stringvec![
                "-c",
                "foo.c",
                "-fprebuilt-module-path=/path/to/modules",
                "-o",
                "foo.o"
            ])
        );
    }

    #[test]
    fn test_parse_arguments_too_hard() {
        for (extra, reason) in [
            (&["--analyze"][..], "--analyze"),
            (&["--analyzer-output", "html"], "--analyzer-output"),
            (&["--config", "clang.cfg"], "--config"),
            (&["--config=clang.cfg"], "--config"),
            (&["--embed-dir=/tmp/embed"], "--embed-dir"),
            (&["--save-stats"], "--save-stats"),
            (&["--save-stats=obj"], "--save-stats"),
            (&["--symbol-graph-dir=/tmp/sg"], "--symbol-graph-dir"),
            (&["-MJ", "compile_commands.json"], "-MJ"),
            (&["-dependency-dot", "deps.dot"], "-dependency-dot"),
            (&["-dsym-dir", "/tmp/dsym"], "-dsym-dir"),
            (&["-dumpdir", "/tmp/dumps"], "-dumpdir"),
            (&["-fbuiltin-module-map"], "-fbuiltin-module-map"),
            (&["-fcodegen-data-generate"], "-fcodegen-data-generate"),
            (
                &["-fcodegen-data-generate=/tmp/cg"],
                "-fcodegen-data-generate",
            ),
            (&["-fimplicit-modules"], "-fimplicit-modules"),
            (&["-fmemory-profile"], "-fmemory-profile"),
            (&["-fmemory-profile=/tmp/memprof"], "-fmemory-profile="),
            (&["-fmodule-header"], "-fmodule-header"),
            (&["-fmodule-header=user"], "-fmodule-header"),
            (
                &["-fmodules-cache-path=/tmp/modules"],
                "-fmodules-cache-path",
            ),
            (
                &["-fmodules-user-build-path", "/tmp/mods"],
                "-fmodules-user-build-path",
            ),
            (
                &["-foptimization-record-file=opt.yaml"],
                "-foptimization-record-file",
            ),
            (
                &["-fsave-optimization-record"],
                "-fsave-optimization-record",
            ),
            (
                &["-fsave-optimization-record=yaml"],
                "-fsave-optimization-record",
            ),
            (&["-fthin-link-bitcode"], "-fthin-link-bitcode"),
            (&["-fthin-link-bitcode=foo.bc"], "-fthin-link-bitcode"),
            (&["-ftime-trace"], "-ftime-trace"),
            (&["-ftime-trace=trace.json"], "-ftime-trace"),
            (
                &["-module-dependency-dir", "/tmp/moddeps"],
                "-module-dependency-dir",
            ),
            (&["-save-stats"], "-save-stats"),
            (&["-save-stats=cwd"], "-save-stats"),
            (&["-working-directory", "/tmp"], "-working-directory"),
            (&["-working-directory=/tmp"], "-working-directory"),
        ] {
            let mut args = stringvec!["-c", "foo.c", "-o", "foo.o"];
            args.extend(extra.iter().copied().map(str::to_string));
            assert_eq!(
                CompilerArguments::CannotCache(reason, None),
                parse_arguments_(args),
                "{extra:?}"
            );
        }
    }

    #[test]
    fn test_parse_arguments_extra_hash_files() {
        let cwd = std::env::current_dir().unwrap();
        let a = parses!(
            "-c",
            "foo.c",
            "-o",
            "foo.o",
            "--extract-api-ignores=ignores.txt",
            "--warning-suppression-mappings=map.txt",
            "-fmemory-profile-use=memprof.prof",
            "-fmodule-map-file=module.modulemap",
            "-fms-secure-hotpatch-functions-file=hotpatch.txt",
            "-fpass-plugin=plugin.so",
            "-fprofile-remapping-file=remap.txt",
            "-frandomize-layout-seed-file=seed.txt",
            "-fsanitize-system-ignorelist=list.txt",
            "-fxray-always-instrument=always.txt",
            "-fxray-attr-list=xray.txt",
            "-fxray-never-instrument=never.txt"
        );
        assert_eq!(
            ovec![
                "--extract-api-ignores=ignores.txt",
                "--warning-suppression-mappings=map.txt",
                "-fmemory-profile-use=memprof.prof",
                "-fmodule-map-file=module.modulemap",
                "-fms-secure-hotpatch-functions-file=hotpatch.txt",
                "-fpass-plugin=plugin.so",
                "-fprofile-remapping-file=remap.txt",
                "-frandomize-layout-seed-file=seed.txt",
                "-fsanitize-system-ignorelist=list.txt",
                "-fxray-always-instrument=always.txt",
                "-fxray-attr-list=xray.txt",
                "-fxray-never-instrument=never.txt"
            ],
            a.common_args
        );
        assert_eq!(
            ovec![
                cwd.join("ignores.txt"),
                cwd.join("map.txt"),
                cwd.join("memprof.prof"),
                cwd.join("module.modulemap"),
                cwd.join("hotpatch.txt"),
                cwd.join("plugin.so"),
                cwd.join("remap.txt"),
                cwd.join("seed.txt"),
                cwd.join("list.txt"),
                cwd.join("always.txt"),
                cwd.join("xray.txt"),
                cwd.join("never.txt")
            ],
            a.extra_hash_files
        );
    }

    #[test]
    fn test_parse_arguments_passthrough() {
        let a = parses!(
            "-c",
            "foo.c",
            "-o",
            "foo.o",
            "-foptimization-record-passes=inline",
            "-mmlir",
            "-allow-unregistered-dialect",
            "-verify-pch"
        );
        assert_eq!(
            ovec![
                "-foptimization-record-passes=inline",
                "-mmlir",
                "-allow-unregistered-dialect",
                "-verify-pch"
            ],
            a.common_args
        );
    }

    #[test]
    fn test_parse_arguments_vfsoverlay() {
        let a = parses!(
            "-c",
            "foo.c",
            "-o",
            "foo.o",
            "-vfsoverlay",
            "overlay.yaml",
            "--vfsoverlay",
            "overlay2.yaml"
        );
        assert_eq!(
            ovec![
                "-vfsoverlay",
                "overlay.yaml",
                "--vfsoverlay",
                "overlay2.yaml"
            ],
            a.preprocessor_args
        );
    }

    #[test]
    fn test_parse_arguments_precompile_reduced_bmi() {
        let a = parses!(
            "-c",
            "module.cppm",
            "-o",
            "module.pcm",
            "--precompile-reduced-bmi",
            "-x",
            "c++-module"
        );
        assert_eq!(Some("module.cppm"), a.input.to_str());
        assert_eq!(Language::CxxModule, a.language);
        assert_eq!(ovec!["--precompile-reduced-bmi"], a.common_args);
    }

    #[test]
    fn test_parse_arguments_cxx20_module_precompile() {
        // Test --precompile flag for creating module interface units
        let a = parses!(
            "-c",
            "module.cppm",
            "-o",
            "module.pcm",
            "--precompile",
            "-x",
            "c++-module"
        );
        assert_eq!(Some("module.cppm"), a.input.to_str());
        assert_eq!(Language::CxxModule, a.language);
        assert_map_contains!(
            a.outputs,
            (
                "obj",
                ArtifactDescriptor {
                    path: PathBuf::from("module.pcm"),
                    optional: false
                }
            )
        );
    }

    // Eager unnamed module files and lazy named mappings retain their
    // separate dependency contracts, without losing the complete option.
    fn assert_module_file_path(flag: &str, expected_path: &str, named: bool) {
        let parsed = parses!("-c", "foo.cpp", "-o", "foo.o", flag);
        assert_eq!(Some("foo.cpp"), parsed.input.to_str());
        assert_eq!(ovec![flag], parsed.common_args);
        let (actual, other) = if named {
            (parsed.named_module_files, parsed.extra_hash_files)
        } else {
            (parsed.extra_hash_files, parsed.named_module_files)
        };
        assert_eq!(
            vec![std::env::current_dir().unwrap().join(expected_path)],
            actual
        );
        assert_eq!(other, [] as [PathBuf; 0]);
    }

    #[test]
    fn test_parse_arguments_cxx20_module_fmodule_file() {
        assert_module_file_path("-fmodule-file=mymodule.pcm", "mymodule.pcm", false);
    }

    #[test]
    fn test_parse_arguments_cxx20_module_fmodule_file_with_name() {
        assert_module_file_path(
            "-fmodule-file=mymodule=path/to/mymodule.pcm",
            "path/to/mymodule.pcm",
            true,
        );
    }

    #[test]
    fn test_parse_arguments_cxx20_module_file_path_containing_equals() {
        assert_module_file_path(
            "-fmodule-file=mymodule=path/mod=foo.pcm",
            "path/mod=foo.pcm",
            true,
        );
    }

    #[cfg(unix)]
    #[test]
    fn test_parse_arguments_cxx20_module_file_preserves_non_unicode_path() {
        use std::os::unix::ffi::OsStringExt;

        let cwd = std::env::current_dir().unwrap();
        let raw_path = OsString::from_vec(b"modules/mod=\xff.pcm".to_vec());
        let mut flag = OsString::from("-fmodule-file=named=");
        flag.push(&raw_path);

        // Exercise both the direct argument and the -Xclang forwarding path.
        for forwarded in [false, true] {
            let mut arguments = ovec!["-c", "consumer.cpp", "-o", "consumer.o"];
            if forwarded {
                arguments.push("-Xclang".into());
            }
            arguments.push(flag.clone());
            let parsed = Clang {
                clangplusplus: false,
                is_appleclang: false,
                version: None,
                assembler_digest: None,
            }
            .parse_arguments(&arguments, &cwd, &[]);
            let CompilerArguments::Ok(parsed) = parsed else {
                panic!("failed to parse non-Unicode module file argument: {parsed:?}");
            };
            assert_eq!(parsed.named_module_files, vec![cwd.join(&raw_path)]);
            assert_eq!(parsed.extra_hash_files, [] as [PathBuf; 0]);
        }
    }

    #[test]
    fn test_parse_arguments_cxx20_module_fmodule_output() {
        // Test -fmodule-output= for generating module output alongside object file
        let a = parses!(
            "-c",
            "module.cppm",
            "-o",
            "module.o",
            "-fmodule-output=module.pcm"
        );
        assert_eq!(Some("module.cppm"), a.input.to_str());
        assert_map_contains!(
            a.outputs,
            (
                "obj",
                ArtifactDescriptor {
                    path: PathBuf::from("module.o"),
                    optional: false
                }
            ),
            (
                "module",
                ArtifactDescriptor {
                    path: PathBuf::from("module.pcm"),
                    optional: false
                }
            )
        );
        assert_eq!(ovec!["-fmodule-output=module.pcm"], a.common_args);
    }

    #[test]
    fn test_parse_arguments_cxx20_module_fmodule_output_implicit_path() {
        // Test -fmodule-output without explicit path (uses input name + .pcm)
        let a = parses!("-c", "mymodule.cppm", "-o", "mymodule.o", "-fmodule-output");
        assert_eq!(Some("mymodule.cppm"), a.input.to_str());
        assert_map_contains!(
            a.outputs,
            (
                "obj",
                ArtifactDescriptor {
                    path: PathBuf::from("mymodule.o"),
                    optional: false
                }
            ),
            (
                "module",
                ArtifactDescriptor {
                    path: PathBuf::from("mymodule.cppm.pcm"),
                    optional: false
                }
            )
        );
    }

    #[test]
    fn test_parse_arguments_cxx20_module_fmodules_reduced_bmi() {
        // Test -fmodules-reduced-bmi flag (Clang 18+)
        let a = parses!(
            "-c",
            "module.cppm",
            "-o",
            "module.o",
            "-fmodule-output=module.pcm",
            "-fmodules-reduced-bmi"
        );
        assert_eq!(Some("module.cppm"), a.input.to_str());
        assert_eq!(
            ovec!["-fmodule-output=module.pcm", "-fmodules-reduced-bmi"],
            a.common_args
        );
    }

    #[test]
    fn test_parse_arguments_cxx20_module_combined_flags() {
        // Test combination of module flags as typically used in practice
        let a = parses!(
            "-c",
            "consumer.cpp",
            "-o",
            "consumer.o",
            "-fmodule-file=mymodule=mymodule.pcm",
            "-fmodule-file=othermodule=other.pcm"
        );
        assert_eq!(Some("consumer.cpp"), a.input.to_str());
        assert_eq!(
            ovec![
                "-fmodule-file=mymodule=mymodule.pcm",
                "-fmodule-file=othermodule=other.pcm"
            ],
            a.common_args
        );
        assert_eq!(
            vec![
                std::env::current_dir().unwrap().join("mymodule.pcm"),
                std::env::current_dir().unwrap().join("other.pcm"),
            ],
            a.named_module_files
        );
        assert_eq!(a.extra_hash_files, [] as [PathBuf; 0]);
    }

    #[test]
    fn test_compile_clang_cuda_does_not_dist_compile() {
        let f = TestFixture::new();
        let parsed_args = ParsedArguments::test_compile("foo.cu", "foo.cu.o", Language::Cuda);
        let compiler = &f.bins[0];
        let mut path_transformer = dist::PathTransformer::new();
        let command = gcc::generate_native_command(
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
            language_to_clang_arg,
        );
        assert!(command.unwrap_err().to_string().contains("Clang CUDA"));
    }
}
