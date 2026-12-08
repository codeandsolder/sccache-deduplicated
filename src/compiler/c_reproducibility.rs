//! Compiler-realized reproducibility options. Never discard an option from
//! the result key without applying the same lowering to the worker command.
use super::Language;
use super::c::{CCompilerKind, ParsedArguments, hash_length_prefixed};
use super::canonical_native::NativeSourcePaths;
use crate::build_runtime::ContentId;
use crate::util::CompilerKeyHasher;
use std::ffi::{OsStr, OsString};
use std::path::Path;

/// The compiler's default producer string is provenance, not source-level
/// debug information. Preserve an explicit recording request, but use the
/// reproducible compiler policy otherwise. Clang also emits wall-clock COFF
/// timestamps unless its integrated assembler is told that MS incremental
/// linking is not required. This is the managed build default; users can
/// explicitly request incremental-linker compatibility.
pub(super) fn normalize_metadata_options(
    kind: CCompilerKind,
    version: Option<&str>,
    args: &mut ParsedArguments,
    environment: &[(OsString, OsString)],
) {
    let Some(major) = version.and_then(|version| {
        version
            .trim_start_matches(|c: char| !c.is_ascii_digit())
            .split(|c: char| !c.is_ascii_digit())
            .next()?
            .parse::<u32>()
            .ok()
    }) else {
        return;
    };
    if !matches!(
        kind,
        CCompilerKind::Gcc if major >= 8
    ) && !matches!(kind, CCompilerKind::Clang if major >= 14)
    {
        return;
    }
    if environment.iter().any(|(name, value)| {
        matches!(
            name.to_str(),
            Some("LD_PRELOAD" | "LD_AUDIT" | "CCC_OVERRIDE_OPTIONS" | "RC_DEBUG_OPTIONS")
        ) && !value.is_empty()
    }) {
        return;
    }
    let source = matches!(
        args.language,
        Language::C
            | Language::Cxx
            | Language::ObjectiveC
            | Language::ObjectiveCxx
            | Language::CPreprocessed
            | Language::CxxPreprocessed
            | Language::ObjectiveCPreprocessed
            | Language::ObjectiveCxxPreprocessed
    );
    #[cfg(all(feature = "dist-client", target_os = "linux"))]
    if kind == CCompilerKind::Clang
        && (source || args.language.is_c_like_header() || args.language == Language::CxxModule)
    {
        normalize_clang_ast_metadata(args);
    }
    let integrated_object = kind == CCompilerKind::Clang
        && !args.uses_external_assembler
        && args.compilation_flag == "-c"
        && (source
            || matches!(
                args.language,
                Language::Assembler | Language::AssemblerToPreprocess
            ));
    if !(source || integrated_object) {
        return;
    }

    let Some((lowered, incremental)) =
        lower_metadata_flags(kind, &args.common_args, source, integrated_object)
    else {
        return;
    };

    // Only the disabled effective recording policy is canonicalized.
    // The usual invocation-sensitive checks still cover plugins, specs,
    // wrappers and diagnostic policies, including options in other groups.
    let previous = std::mem::replace(&mut args.common_args, lowered);
    if super::canonical_native::observes_invocation(args) {
        args.common_args = previous;
        return;
    }
    if source {
        args.common_args.extend([
            "-gno-record-gcc-switches".into(),
            "-fno-record-gcc-switches".into(),
        ]);
    }
    if integrated_object {
        args.common_args.push(if incremental {
            "-mincremental-linker-compatible".into()
        } else {
            "-mno-incremental-linker-compatible".into()
        });
    }
}

/// `CodeView`'s object name and frontend command line are independent of
/// DWARF producer recording. Query the effective driver stage rather than
/// assuming all Windows targets use `CodeView` (MinGW defaults to DWARF).
#[cfg(all(feature = "dist-client", target_os = "linux"))]
pub(super) async fn normalize_codeview(
    executable: &Path,
    version: Option<&str>,
    args: &mut ParsedArguments,
    cwd: &Path,
    environment: &[(OsString, OsString)],
    pool: &tokio::runtime::Handle,
) {
    if !version.is_some_and(|version| {
        version
            .trim_start_matches(|c: char| !c.is_ascii_digit())
            .split(|c: char| !c.is_ascii_digit())
            .next()
            .and_then(|major| major.parse::<u32>().ok())
            .is_some_and(|major| major >= 14)
    }) || args.compilation_flag != "-c"
        || args.uses_external_assembler
        || !super::canonical_native::relocatable_object(args)
        || super::canonical_native::serialized_compiler_paths(args)
        || super::canonical_native::observes_invocation(args)
        || environment.iter().any(|(name, value)| {
            matches!(
                name.to_str(),
                Some("CCC_OVERRIDE_OPTIONS" | "LD_PRELOAD" | "LD_AUDIT")
            ) && !value.is_empty()
        })
    {
        return;
    }
    let options = args.common_args.iter().chain(&args.arch_args);
    if !options
        .clone()
        .any(|arg| super::c::enables_debug_information(arg.as_encoded_bytes()))
    {
        return;
    }
    let explicit_object = options.clone().any(|arg| {
        let bytes = arg.as_encoded_bytes();
        bytes == b"-object-file-name" || bytes.starts_with(b"-object-file-name=")
    });
    if !effective_codeview(executable, args, cwd, environment, pool).await {
        return;
    }
    // Lower both the default and an explicit disabling request, including
    // cc1 forwarding, without leaving an orphaned -Xclang operand.
    let mut normalized = Vec::new();
    let mut iter = std::mem::take(&mut args.common_args).into_iter().peekable();
    while let Some(arg) = iter.next() {
        if arg == "-Xclang"
            && iter
                .peek()
                .is_some_and(|next| next == "-gno-codeview-command-line")
        {
            iter.next();
        } else if arg != "-gno-codeview-command-line" {
            normalized.push(arg);
        }
    }
    normalized.push("-gno-codeview-command-line".into());
    args.common_args = normalized;
    if !explicit_object {
        // This is the actual stable output of the relocatable native object.
        // Forward to cc1 so preprocessing doesn't report an unused driver
        // argument under -Werror.
        args.common_args
            .extend(["-Xclang".into(), "-object-file-name=/out/object.o".into()]);
    }
}

#[cfg(all(feature = "dist-client", target_os = "linux"))]
async fn effective_codeview(
    executable: &Path,
    args: &ParsedArguments,
    cwd: &Path,
    environment: &[(OsString, OsString)],
    pool: &tokio::runtime::Handle,
) -> bool {
    let mut query = args
        .common_args
        .iter()
        .chain(&args.arch_args)
        .cloned()
        .collect::<Vec<_>>();
    query.extend(
        [
            "-###",
            "-x",
            super::c::native_probe_language(args.language),
            "/dev/null",
            "-c",
            "-o",
            "/dev/null",
        ]
        .map(OsString::from),
    );
    let executable = executable.to_owned();
    let cwd = cwd.to_owned();
    let environment =
        super::c_driver_environment::link_environment(&query, environment.to_vec(), false);
    let result = super::preparation::blocking(pool, move || {
        #[cfg(all(
            target_env = "gnu",
            any(target_arch = "x86_64", target_arch = "aarch64")
        ))]
        if let Some(memo) = super::preparation::probe_memo() {
            return memo.run_sync(&super::probe_memo::Invocation::new(
                &executable,
                &cwd,
                &environment,
                query,
                None,
            ));
        }
        Ok(std::process::Command::new(executable)
            .current_dir(cwd)
            .env_clear()
            .envs(environment)
            .args(query)
            .output()?)
    })
    .await;
    let Ok(Ok(output)) = result else {
        return false;
    };
    if !output.status.success() {
        return false;
    }
    let Ok((None, stages)) = super::driver_plan::dry_commands(&output.stderr) else {
        return false;
    };
    stages.iter().any(|(_, args)| {
        args.iter().any(|arg| arg == "-emit-obj") && args.iter().any(|arg| arg == "-gcodeview")
    })
}

/// Clang's AST reader only checks stored content hashes unconditionally
/// when the serialized timestamp is zero. Write those hashes, omit the
/// timestamp on PCH production, and request validation on every managed
/// consumer (including implicit PCH lookup via -include). Forward the system
/// header control to cc1: the driver drops it outside module mode.
/// Explicit module artifacts have a different validation contract.
#[cfg(all(feature = "dist-client", target_os = "linux"))]
fn normalize_clang_ast_metadata(args: &mut ParsedArguments) {
    use super::args::{ArgsIter, Argument};
    use super::{clang, gcc};

    if super::c_driver_environment::opaque_driver_extension(&args.common_args)
        || super::c_driver_environment::opaque_driver_extension(&args.preprocessor_args)
    {
        return;
    }
    let producer = args.language.is_c_like_header()
        || args
            .common_args
            .windows(2)
            .any(|pair| pair[0] == "-Xclang" && pair[1] == "-emit-pch");
    let mut lowered = Vec::with_capacity(args.common_args.len() + 5);
    for argument in ArgsIter::new(args.common_args.iter().cloned(), (gcc::ARGS, clang::ARGS)) {
        let Ok(argument) = argument else {
            return;
        };
        let tokens = argument.iter_os_strings().collect::<Vec<_>>();
        let flag = argument.flag_or_raw().as_encoded_bytes();
        let direct = matches!(argument, Argument::Flag(..) | Argument::UnknownFlag(_))
            && matches!(
                flag,
                b"-fpch-validate-input-files-content" | b"-fmodules-validate-system-headers"
            );
        let forwarded = tokens.len() == 2 && tokens[0] == "-Xclang";
        let frontend = forwarded
            && matches!(
                tokens[1].as_encoded_bytes(),
                b"-fvalidate-ast-input-files-content" | b"-fmodules-validate-system-headers"
            );
        let timestamp = forwarded && producer && tokens[1] == "-fno-pch-timestamp";
        if !(direct || frontend || timestamp) {
            lowered.extend(tokens);
        }
    }
    lowered.extend([
        "-fpch-validate-input-files-content".into(),
        "-Xclang".into(),
        "-fmodules-validate-system-headers".into(),
    ]);
    if producer {
        lowered.extend(["-Xclang".into(), "-fno-pch-timestamp".into()]);
    }
    args.common_args = lowered;
}

fn lower_metadata_flags(
    kind: CCompilerKind,
    arguments: &[OsString],
    source: bool,
    integrated_object: bool,
) -> Option<(Vec<OsString>, bool)> {
    use super::args::{ArgsIter, Argument};
    use super::{clang, gcc};

    // Work on parsed options, not raw token spellings. In particular a
    // value of -Xclang, -mllvm or -Xassembler is not a driver flag.
    let mut recording = [false; 2];
    let mut incremental = false;
    let mut lowered = Vec::with_capacity(arguments.len() + 3);
    let mut reconstructed = Vec::with_capacity(arguments.len());
    for argument in ArgsIter::new(arguments.iter().cloned(), (gcc::ARGS, clang::ARGS)) {
        let argument = argument.ok()?;
        let tokens = argument.iter_os_strings().collect::<Vec<_>>();
        reconstructed.extend(tokens.iter().cloned());
        let flag = match &argument {
            Argument::Flag(..) | Argument::UnknownFlag(_) => {
                argument.flag_or_raw().as_encoded_bytes()
            }
            _ => b"",
        };
        let record = if source {
            recording_switch(kind, flag)
        } else {
            None
        };
        if let Some((field, enabled)) = record {
            recording[field] = enabled;
        } else if integrated_object
            && matches!(
                flag,
                b"-mincremental-linker-compatible" | b"-mno-incremental-linker-compatible"
            )
        {
            incremental = flag == b"-mincremental-linker-compatible";
        } else {
            // Direct frontend / assembler option forwarding can select its
            // own recording or timestamp policy. Leave such an invocation
            // alone rather than rewriting the driver's effective policy.
            if tokens.iter().skip(1).any(|token| {
                let bytes = token.as_encoded_bytes();
                recording_switch(kind, bytes).is_some()
                    || matches!(
                        bytes,
                        b"-mincremental-linker-compatible" | b"-mno-incremental-linker-compatible"
                    )
            }) {
                return None;
            }
            lowered.extend(tokens);
        }
    }
    if reconstructed != arguments || recording.into_iter().any(|enabled| enabled) {
        return None;
    }

    Some((lowered, incremental))
}

fn recording_switch(kind: CCompilerKind, flag: &[u8]) -> Option<(usize, bool)> {
    match flag {
        b"-grecord-gcc-switches" => Some((0, true)),
        b"-gno-record-gcc-switches" => Some((0, false)),
        b"-frecord-gcc-switches" => Some((1, true)),
        b"-fno-record-gcc-switches" => Some((1, false)),
        b"-grecord-command-line" if kind == CCompilerKind::Clang => Some((0, true)),
        b"-gno-record-command-line" if kind == CCompilerKind::Clang => Some((0, false)),
        b"-frecord-command-line" if kind == CCompilerKind::Clang => Some((1, true)),
        b"-fno-record-command-line" if kind == CCompilerKind::Clang => Some((1, false)),
        _ => None,
    }
}

/// DWO lookup includes directory components. Never represent this relationship
/// with a synthetic preprocessor macro: the source can observe macro names.
pub(super) fn split_dwarf_identity(args: &ParsedArguments) -> Option<ContentId> {
    let dwo = args.outputs.get("dwo")?;
    let object = args.outputs.get("obj")?;
    let mut digest = CompilerKeyHasher::new();
    digest.delimiter(b"native-split-dwarf-output-relationship-v1");
    hash_length_prefixed(&mut digest, object.path.as_os_str().as_encoded_bytes());
    hash_length_prefixed(&mut digest, dwo.path.as_os_str().as_encoded_bytes());
    Some(digest.finish())
}

fn random_seed_option(argument: &OsStr) -> bool {
    let bytes = argument.as_encoded_bytes();
    bytes.starts_with(b"-frandom-seed=") || matches!(bytes, b"-frandom-seed" | b"-fno-random-seed")
}

/// GCC uses a random seed for generated names and an independent time-based
/// coverage stamp unless explicitly seeded. Use the actual frontend input
/// and logical translation unit, not a single seed shared by every unit.
/// The seed is a backend option; ordinary preprocessing does not use it.
#[derive(Clone, Copy)]
pub(super) struct SeedInput<'a> {
    pub kind: CCompilerKind,
    pub args: &'a ParsedArguments,
    pub cwd: &'a Path,
    pub paths: Option<&'a NativeSourcePaths>,
    pub compiler: ContentId,
    pub preprocessed: &'a [u8],
}

pub(super) fn implicit_gcc_seed(input: SeedInput<'_>) -> Option<OsString> {
    let SeedInput {
        kind,
        args,
        cwd,
        paths,
        compiler,
        preprocessed,
    } = input;
    if kind != CCompilerKind::Gcc
        || !matches!(
            args.language,
            Language::C
                | Language::Cxx
                | Language::ObjectiveC
                | Language::ObjectiveCxx
                | Language::CPreprocessed
                | Language::CxxPreprocessed
                | Language::ObjectiveCPreprocessed
                | Language::ObjectiveCxxPreprocessed
        )
        || super::canonical_native::observes_invocation(args)
        || args
            .common_args
            .iter()
            .chain(&args.preprocessor_args)
            .chain(&args.arch_args)
            .any(|arg| random_seed_option(arg))
    {
        return None;
    }
    let mut digest = CompilerKeyHasher::new();
    digest.delimiter(b"native-gcc-translation-unit-seed-v2");
    digest.update(compiler.as_bytes());
    digest.delimiter(args.language.as_str().as_bytes());
    let source = cwd.join(&args.input);
    let bytes = source.as_os_str().as_encoded_bytes();
    let logical = paths.map_or_else(
        || std::borrow::Cow::Borrowed(args.input.as_os_str().as_encoded_bytes()),
        |paths| paths.map_bytes(bytes),
    );
    hash_length_prefixed(&mut digest, &logical);
    // Distinguish same-named independent units with different frontend
    // input, but do not include backend switches: equivalent options must
    // not acquire different generated names, stamps or DWARF producers.
    digest.update(preprocessed);
    // GCC accepts a numeric seed directly. Set the high bit so a zero seed
    // can never request its implicit random fallback.
    let id = digest.finish();
    let mut bytes = [0u8; 8];
    bytes.copy_from_slice(&id.as_bytes()[..8]);
    let seed = u64::from_le_bytes(bytes) | (1 << 63);
    Some(format!("-frandom-seed=0x{seed:016x}").into())
}

#[cfg(all(feature = "dist-client", target_os = "linux"))]
mod target {
    use super::{OsString, ParsedArguments, Path};
    use crate::mock_command::{CommandCreatorSync, RunCommand};
    use crate::util::run_input_output;

    async fn run_query<T: CommandCreatorSync>(
        creator: &T,
        executable: &Path,
        cwd: &Path,
        environment: &[(OsString, OsString)],
        arguments: Vec<OsString>,
        pool: &tokio::runtime::Handle,
    ) -> anyhow::Result<std::process::Output> {
        #[cfg(all(
            target_env = "gnu",
            any(target_arch = "x86_64", target_arch = "aarch64")
        ))]
        if let Some(memo) = super::super::preparation::probe_memo() {
            return memo
                .run(
                    super::super::probe_memo::Invocation::new(
                        executable,
                        cwd,
                        environment,
                        arguments,
                        None,
                    ),
                    pool,
                )
                .await;
        }
        let _ = pool;
        let mut command = creator.clone().new_command_sync(executable);
        command
            .args(&arguments)
            .current_dir(cwd)
            .env_clear()
            .envs(environment.to_vec());
        run_input_output(command, None).await
    }

    /// A target switch is not an assembler input merely because it was a
    /// driver input. Compare the entire selected assembler stage and driver
    /// diagnostics. GCC's printed copy of the original argv is provenance.
    fn assembler_plan(output: &std::process::Output) -> Option<Vec<&[u8]>> {
        if !output.status.success() {
            return None;
        }
        let (link, stages) = super::super::driver_plan::dry_commands(&output.stderr).ok()?;
        let [(program, arguments)] = stages.as_slice() else {
            return None;
        };
        let assembler = program.file_name()?.to_str()?;
        if link.is_some()
            || !(assembler == "as"
                || assembler.ends_with("-as")
                || arguments.first().is_some_and(|arg| arg == "-cc1as"))
        {
            return None;
        }
        Some(
            output
                .stderr
                .split(|byte| *byte == b'\n')
                .filter(|line| !line.starts_with(b"COLLECT_GCC_OPTIONS="))
                .collect(),
        )
    }

    /// Identify direct target selectors rather than their forwarded operands.
    /// Keep a whole option family together, including its negative spelling.
    struct TargetArgument {
        tokens: Vec<OsString>,
        family: Option<Vec<u8>>,
    }

    fn target_groups(arguments: &[OsString]) -> Option<Vec<TargetArgument>> {
        use super::super::args::{ArgsIter, Argument};
        use super::super::{clang, gcc};
        let mut groups = Vec::new();
        for arg in
            ArgsIter::new(arguments.iter().cloned(), (gcc::ARGS, clang::ARGS)).with_double_dashes()
        {
            let arg = arg.ok()?;
            let group = match &arg {
                Argument::UnknownFlag(flag) => {
                    let bytes = flag.as_encoded_bytes();
                    bytes
                        .strip_prefix(b"-m")
                        .filter(|tail| !tail.is_empty())
                        .map(|tail| {
                            let name = tail.split(|byte| *byte == b'=').next().unwrap_or(tail);
                            name.strip_prefix(b"no-").unwrap_or(name).to_vec()
                        })
                }
                _ => None,
            };
            groups.push(TargetArgument {
                tokens: arg.iter_os_strings().collect(),
                family: group,
            });
        }
        groups
            .iter()
            .flat_map(|argument| &argument.tokens)
            .eq(arguments)
            .then_some(groups)
    }

    #[test]
    fn target_selection_does_not_remove_forwarded_assembler_operands() -> anyhow::Result<()> {
        let arguments = [
            "-Xassembler",
            "-march=armv8-a",
            "-march=x86-64",
            "-mno-avx",
            "-mavx",
        ]
        .into_iter()
        .map(OsString::from)
        .collect::<Vec<_>>();
        let groups = target_groups(&arguments)
            .ok_or_else(|| anyhow::anyhow!("could not parse driver options"))?;
        let remaining = groups
            .into_iter()
            .filter(|argument| argument.family.is_none())
            .flat_map(|argument| argument.tokens)
            .collect::<Vec<_>>();
        assert_eq!(remaining, arguments[..2]);
        Ok(())
    }

    #[derive(PartialEq, Eq)]
    struct TargetPlan {
        stdout: Vec<u8>,
        diagnostics: Vec<Vec<u8>>,
        stages: Vec<super::super::driver_plan::DriverCommand>,
    }

    fn target_plan(
        output: std::process::Output,
        arguments: &[OsString],
        kind: super::CCompilerKind,
        assembler: bool,
    ) -> Option<TargetPlan> {
        if !output.status.success() {
            return None;
        }
        if kind == super::CCompilerKind::Gcc {
            if !assembler {
                return gcc_cpu_plan(output);
            }
            let diagnostics = assembler_plan(&output)?
                .into_iter()
                .map(<[u8]>::to_vec)
                .collect();
            return Some(TargetPlan {
                stdout: output.stdout,
                diagnostics,
                stages: Vec::new(),
            });
        }
        if assembler {
            assembler_plan(&output)?;
        }
        let (link, mut stages) = super::super::driver_plan::dry_commands(&output.stderr).ok()?;
        if link.is_some()
            || (!assembler
                && stages
                    .first()
                    .is_none_or(|(_, args)| args.first().is_none_or(|arg| arg != "-cc1")))
        {
            return None;
        }
        // Clang's driver puts its original argv in these two metadata operands.
        // Ignore only a generated description of this exact query, not an
        // arbitrary forwarded metadata value. The real reduced invocation
        // will record its own canonical command line.
        for (program, stage) in &mut stages {
            let mut record = false;
            for token in stage {
                if record
                    && super::super::response_files::gnu_response_words(token.as_encoded_bytes())
                        .is_ok_and(|words| {
                            words
                                .first()
                                .is_some_and(|word| Path::new(word) == program.as_path())
                                && words.get(1..) == Some(arguments)
                        })
                {
                    *token = "canonical driver description".into();
                }
                record = matches!(
                    token.to_str(),
                    Some("-record-command-line" | "-dwarf-debug-flags")
                );
            }
        }
        let diagnostics = output
            .stderr
            .split(|byte| *byte == b'\n')
            .filter(|line| {
                !line.first().is_some_and(u8::is_ascii_whitespace)
                    || line.trim_ascii() == b"(in-process)"
            })
            .map(<[u8]>::to_vec)
            .collect();
        Some(TargetPlan {
            stdout: output.stdout,
            diagnostics,
            stages,
        })
    }

    struct TargetQuery<'a, T> {
        creator: &'a T,
        executable: &'a Path,
        kind: super::CCompilerKind,
        args: &'a ParsedArguments,
        cwd: &'a Path,
        environment: &'a [(OsString, OsString)],
        pool: &'a tokio::runtime::Handle,
        source: bool,
    }

    impl<T: CommandCreatorSync> TargetQuery<'_, T> {
        async fn plan(&self, common: Vec<OsString>, preprocess: bool) -> Option<TargetPlan> {
            // Fixed operands let the witnessed query be reused across source
            // files with the same compiler options. No stage is executed.
            let mut probe = self.args.clone();
            probe.common_args = common;
            probe.input = "/dev/null".into();
            probe.outputs.get_mut("obj")?.path = "/out/object.o".into();
            let arguments = if preprocess {
                super::super::gcc::preprocess_arguments(
                    &probe,
                    super::super::c::PreprocessMode::PreserveSourceLocations,
                    super::super::gcc::GccPreprocessConfig {
                        ignorable_whitespace_flags: Vec::new(),
                        language_to_arg: super::super::clang::language_to_clang_arg,
                    },
                )
            } else {
                let command = super::super::gcc::generate_native_command(
                    super::super::c::CCompileContext {
                        path_transformer: &mut crate::dist::PathTransformer::new(),
                        executable: self.executable,
                        parsed_args: &probe,
                        cwd: self.cwd,
                        env_vars: self.environment,
                        native_resolution: None,
                        native_source: self.source && self.args.language.needs_c_preprocessing(),
                    },
                    self.kind,
                    super::Language::to_gcc_arg,
                )
                .ok()?;
                command.arguments.into_iter().map(OsString::from).collect()
            };
            let arguments = std::iter::once(OsString::from("-###"))
                .chain(arguments)
                .collect::<Vec<_>>();
            let output = run_query(
                self.creator,
                self.executable,
                self.cwd,
                self.environment,
                arguments.clone(),
                self.pool,
            )
            .await
            .ok()?;
            target_plan(output, &arguments, self.kind, !self.source)
        }
    }

    /// Reduce direct target option families only when the compiler selects
    /// identical effective stages and emits the same driver diagnostics. For
    /// assembly this is the post-preprocessing worker command; for Clang
    /// source compilation also prove equivalence of the caller preprocessor.
    pub(in crate::compiler) async fn normalize_driver_target<T: CommandCreatorSync>(
        creator: &T,
        executable: &Path,
        kind: super::CCompilerKind,
        args: &ParsedArguments,
        cwd: &Path,
        environment: &[(OsString, OsString)],
        pool: &tokio::runtime::Handle,
    ) -> Option<Vec<OsString>> {
        use std::collections::BTreeSet;
        let assembler = matches!(
            args.language,
            super::Language::Assembler | super::Language::AssemblerToPreprocess
        );
        let source = kind == super::CCompilerKind::Clang
            && matches!(
                args.language,
                super::Language::C
                    | super::Language::Cxx
                    | super::Language::ObjectiveC
                    | super::Language::ObjectiveCxx
            );
        if !(assembler || source)
            || args.compilation_flag != "-c"
            || super::super::canonical_native::observes_invocation(args)
            || args
                .common_args
                .iter()
                .any(|arg| super::super::c::is_native_codegen_arg(arg))
            || environment.iter().any(|(name, value)| {
                matches!(
                    name.to_str(),
                    Some("LD_PRELOAD" | "LD_AUDIT" | "CCC_OVERRIDE_OPTIONS")
                ) && !value.is_empty()
            })
        {
            return None;
        }
        let groups = target_groups(&args.common_args)?;
        let families = groups
            .iter()
            .filter_map(|argument| argument.family.clone())
            .collect::<BTreeSet<_>>();
        if families.is_empty() {
            return None;
        }
        let query = TargetQuery {
            creator,
            executable,
            kind,
            args,
            cwd,
            environment,
            pool,
            source,
        };
        let original = query.plan(args.common_args.clone(), false).await?;
        // Most target selectors are meaningful. Only query preprocessing if
        // a proposed reduction has already matched the compilation plan.
        let original_preprocess = tokio::sync::OnceCell::new();
        let matches = |common: Vec<OsString>| {
            let query = &query;
            let original = &original;
            let original_preprocess = &original_preprocess;
            async move {
                if query.plan(common.clone(), false).await.as_ref() != Some(original) {
                    return false;
                }
                if source {
                    let baseline = original_preprocess
                        .get_or_init(|| query.plan(args.common_args.clone(), true))
                        .await;
                    if let Some(plan) = baseline {
                        return query.plan(common, true).await.as_ref() == Some(plan);
                    }
                    return false;
                }
                true
            }
        };
        reduce_target_groups(&groups, families, matches).await
    }

    /// Diagnostic controls do not contribute to an empty frontend's code.
    /// Value-bearing backend diagnostics (e.g. frame-size limits) remain in
    /// the actual cc1 stage and must still match. Forwarded flags are never
    /// mistaken for direct diagnostic options.
    fn warning_policy(kind: super::CCompilerKind, flag: &[u8]) -> bool {
        flag.starts_with(b"-W")
            && flag.len() > 2
            && !matches!(flag, b"-Wa" | b"-Wp" | b"-Wl")
            && !flag.contains(&b',')
            && (!flag.contains(&b'=')
                || flag.starts_with(b"-Werror=")
                || flag.starts_with(b"-Wno-error=")
                || (kind == super::CCompilerKind::Gcc
                    && [
                        b"-Wframe-larger-than=".as_slice(),
                        b"-Wvla-larger-than=",
                        b"-Walloc-size-larger-than=",
                        b"-Wimplicit-fallthrough=",
                        b"-Warray-bounds=",
                        b"-Wstringop-overflow=",
                        b"-Wformat-overflow=",
                        b"-Wformat-truncation=",
                    ]
                    .iter()
                    .any(|prefix| flag.starts_with(prefix))))
    }

    /// These driver families affect declarations, expressions, functions or
    /// macro expansions, not the native object of a tokenless translation
    /// unit. This is only a candidate: the compiler's actual cc1 expansion
    /// must also agree on every module-level option before it can be used.
    fn empty_driver_option(kind: super::CCompilerKind, flag: &[u8]) -> bool {
        if warning_policy(kind, flag) {
            return true;
        }
        let Some(flag) = flag.strip_prefix(b"-f") else {
            return false;
        };
        let flag = flag.strip_prefix(b"no-").unwrap_or(flag);
        let family = flag.split(|byte| *byte == b'=').next().unwrap_or(flag);
        matches!(
            family,
            b"stack-protector"
                | b"stack-protector-all"
                | b"stack-protector-strong"
                | b"stack-protector-explicit"
                | b"stack-check"
                | b"stack-clash-protection"
                | b"strict-overflow"
                | b"wrapv"
                | b"wrapv-pointer"
                | b"strict-aliasing"
                | b"delete-null-pointer-checks"
                | b"optimize-sibling-calls"
                | b"omit-frame-pointer"
                | b"align-functions"
                | b"align-loops"
                | b"trivial-auto-var-init"
                | b"strict-flex-arrays"
                | b"builtin"
                | b"macro-prefix-map"
                | b"ms-anonymous-structs"
        ) || family.starts_with(b"builtin-")
            || (kind == super::CCompilerKind::Gcc
                && matches!(
                    family,
                    b"min-function-alignment" | b"patchable-function-entry" | b"conserve-stack"
                ))
    }

    pub(in crate::compiler) fn empty_translation_unit_arguments(
        kind: super::CCompilerKind,
        arguments: &[OsString],
    ) -> Option<Vec<OsString>> {
        use super::super::args::{ArgsIter, Argument};
        use super::super::{clang, gcc};
        let mut result = Vec::new();
        for arg in
            ArgsIter::new(arguments.iter().cloned(), (gcc::ARGS, clang::ARGS)).with_double_dashes()
        {
            let arg = arg.ok()?;
            if !matches!(arg, Argument::Raw(_))
                && empty_driver_option(kind, arg.flag_or_raw().as_encoded_bytes())
            {
                continue;
            }
            result.extend(arg.iter_os_strings());
        }
        // A successful canonical backend action is valid for any of the
        // validated request warning policies. If the strict backend rejects
        // anything, execute the original action under its original key.
        match kind {
            super::CCompilerKind::Clang => result.extend([
                "-Weverything".into(),
                "-Werror".into(),
                "-Wno-empty-translation-unit".into(),
            ]),
            super::CCompilerKind::Gcc => {
                result.extend(["-Wall".into(), "-Wextra".into(), "-Werror".into()])
            }
            _ => return None,
        }
        (result != arguments).then_some(result)
    }

    /// Instrumentation and module extensions can synthesize functions even
    /// when the preprocessor produces no source tokens.
    fn empty_stage_observes_module(flag: &[u8]) -> bool {
        [
            b"-fsanitize".as_slice(),
            b"-fprofile",
            b"-fcoverage-mapping",
            b"-fcoverage-mcdc",
            b"-fembed-bitcode",
            b"-finstrument",
            b"-fxray",
            b"-fopenmp",
            b"-fmodules-cache-path",
            b"-fmodules-codegen",
            b"-fmodules-debuginfo",
            b"-fobjc",
            b"-mllvm",
            b"-fpass-plugin",
        ]
        .iter()
        .any(|prefix| flag.starts_with(prefix))
            || matches!(
                flag,
                b"-pg"
                    | b"-mfentry"
                    | b"-mcount"
                    | b"-fmodules"
                    | b"-fcxx-modules"
                    | b"-fimplicit-modules"
            )
    }

    /// Remove only compiler-expanded fields proved inactive by tokenless
    /// source. The rest of the real cc1 command, including target, module
    /// metadata, backend options, assembler and output policy, is exact.
    fn empty_cc1_identity(
        kind: super::CCompilerKind,
        arguments: &[OsString],
    ) -> Option<Vec<OsString>> {
        let mut result = Vec::new();
        let mut iter = arguments.iter();
        while let Some(arg) = iter.next() {
            let flag = arg.as_encoded_bytes();
            if empty_stage_observes_module(flag) {
                return None;
            }
            if kind == super::CCompilerKind::Gcc {
                // GCC's frontend accepts the same direct options as the driver.
                // Keep values of its path- and input-bearing stage operands.
                if matches!(
                    flag,
                    b"-iprefix"
                        | b"-isystem"
                        | b"-idirafter"
                        | b"-iquote"
                        | b"-I"
                        | b"-include"
                        | b"-imacros"
                        | b"-isysroot"
                        | b"-dumpbase"
                        | b"-dumpbase-ext"
                        | b"-dumpdir"
                        | b"-auxbase"
                        | b"-auxbase-strip"
                        | b"-o"
                        | b"-D"
                        | b"-U"
                        | b"--param"
                ) {
                    result.push(arg.clone());
                    result.push(iter.next()?.clone());
                    continue;
                }
                if empty_driver_option(kind, flag) {
                    continue;
                }
                result.push(arg.clone());
                continue;
            }
            if matches!(flag, b"-stack-protector" | b"-function-alignment") {
                iter.next()?;
                continue;
            }
            if warning_policy(kind, flag)
                || matches!(
                    flag,
                    b"-fwrapv"
                        | b"-fwrapv-pointer"
                        | b"-fstack-clash-protection"
                        | b"-fno-delete-null-pointer-checks"
                        | b"-fno-optimize-sibling-calls"
                        | b"-relaxed-aliasing"
                        | b"-fms-anonymous-structs"
                        | b"-fno-builtin"
                )
                || [
                    b"-ftrivial-auto-var-init=".as_slice(),
                    b"-fstrict-flex-arrays=",
                    b"-falign-loops=",
                    b"-mframe-pointer=",
                    b"-fno-builtin-",
                    b"-fmacro-prefix-map=",
                ]
                .iter()
                .any(|prefix| flag.starts_with(prefix))
            {
                continue;
            }
            result.push(arg.clone());
        }
        Some(result)
    }

    type DriverCommand = super::super::driver_plan::DriverCommand;

    fn stage_output(arguments: &[OsString]) -> Option<usize> {
        let mut outputs = arguments
            .iter()
            .enumerate()
            .filter(|(_, argument)| *argument == "-o");
        let (index, _) = outputs.next()?;
        (outputs.next().is_none() && arguments.get(index + 1).is_some()).then_some(index + 1)
    }

    /// GCC prints a fresh temporary assembly filename for every driver query.
    /// Normalize only the proven producer-to-consumer edge, not arbitrary paths.
    fn gcc_empty_plan(mut stages: Vec<DriverCommand>) -> Option<Vec<DriverCommand>> {
        let [frontend, assembler] = stages.as_mut_slice() else {
            return None;
        };
        if !matches!(frontend.0.file_name()?.to_str()?, "cc1" | "cc1plus")
            || !assembler
                .0
                .file_name()?
                .to_str()
                .is_some_and(|name| name == "as" || name.ends_with("-as"))
        {
            return None;
        }
        let frontend_output = stage_output(&frontend.1)?;
        let assembler_output = stage_output(&assembler.1)?;
        if assembler.1[assembler_output] != "/out/object.o" {
            return None;
        }
        let scratch = &frontend.1[frontend_output];
        let input = assembler.1.len().checked_sub(1)?;
        if input == assembler_output
            || &assembler.1[input] != scratch
            || !Path::new(scratch).is_absolute()
            || Path::new(scratch).extension().is_none_or(|ext| ext != "s")
            || frontend.1.iter().filter(|arg| *arg == scratch).count() != 1
            || assembler.1.iter().filter(|arg| *arg == scratch).count() != 1
        {
            return None;
        }
        frontend.1[frontend_output] = "/out/tokenless-assembly.s".into();
        assembler.1[input] = frontend.1[frontend_output].clone();
        Some(stages)
    }

    pub(in crate::compiler) struct EmptyTranslationUnitQuery<'a, T> {
        pub kind: super::CCompilerKind,
        pub creator: &'a T,
        pub executable: &'a Path,
        pub original: &'a ParsedArguments,
        pub candidate: &'a ParsedArguments,
        pub cwd: &'a Path,
        pub environment: &'a [(OsString, OsString)],
        pub pool: &'a tokio::runtime::Handle,
    }

    impl<T: CommandCreatorSync> EmptyTranslationUnitQuery<'_, T> {
        fn command(&self, args: &ParsedArguments) -> Option<Vec<OsString>> {
            let mut probe = args.clone();
            probe.outputs.get_mut("obj")?.path = "/out/object.o".into();
            let command = super::super::gcc::generate_native_command(
                super::super::c::CCompileContext {
                    path_transformer: &mut crate::dist::PathTransformer::new(),
                    executable: self.executable,
                    parsed_args: &probe,
                    cwd: self.cwd,
                    env_vars: self.environment,
                    native_resolution: None,
                    native_source: true,
                },
                self.kind,
                super::Language::to_gcc_arg,
            )
            .ok()?;
            Some(command.arguments.into_iter().map(OsString::from).collect())
        }

        async fn stages(&self, args: &ParsedArguments) -> Option<Vec<DriverCommand>> {
            let arguments = std::iter::once(OsString::from("-###"))
                .chain(self.command(args)?)
                .collect();
            let output = run_query(
                self.creator,
                self.executable,
                self.cwd,
                self.environment,
                arguments,
                self.pool,
            )
            .await
            .ok()?;
            if !output.status.success() {
                return None;
            }
            let (None, mut stages) =
                super::super::driver_plan::dry_commands(&output.stderr).ok()?
            else {
                return None;
            };
            if self.kind == super::CCompilerKind::Gcc {
                return gcc_empty_plan(stages);
            }
            if stages.len() != 1 {
                return None;
            }
            let stage = stages.pop()?;
            if stage.1.first().is_none_or(|arg| arg != "-cc1")
                || stage.1.iter().filter(|arg| *arg == "-emit-obj").count() != 1
                || stage.1.iter().filter(|arg| *arg == "-o").count() != 1
                || !stage
                    .1
                    .windows(2)
                    .any(|pair| pair[0] == "-o" && pair[1] == "/out/object.o")
            {
                return None;
            }
            Some(vec![stage])
        }

        async fn gcc_syntax(&self, args: &ParsedArguments) -> Option<std::process::Output> {
            // Validate through the driver as it can reject options that
            // never reach cc1, including target-specific driver settings.
            let mut syntax = self.command(args)?;
            let action = syntax.iter_mut().find(|arg| *arg == "-c")?;
            *action = "-fsyntax-only".into();
            let output = run_query(
                self.creator,
                self.executable,
                self.cwd,
                self.environment,
                syntax,
                self.pool,
            )
            .await
            .ok()?;
            (output.status.success() && output.stdout.is_empty()).then_some(output)
        }

        async fn validate_gcc(&self) -> Option<Vec<u8>> {
            let (original, candidate) = tokio::join!(
                self.gcc_syntax(self.original),
                self.gcc_syntax(self.candidate),
            );
            let (original, candidate) = (original?, candidate?);
            // The independently proven codegen/assembler identity is above.
            // Here the *delivery contract* must also agree: GCC driver
            // warnings (e.g. missing STAGING_DIR in OpenWrt) are already
            // returned by the shared worker action. Do not duplicate them
            // or silently substitute different request-specific diagnostics.
            (original.stderr == candidate.stderr).then(Vec::new)
        }

        /// The actual frontend validates the request's options and warning
        /// policy without generating an object. The dry-run stage is parsed
        /// structurally; neither diagnostic wording nor equality of stderr
        /// strings is an artifact identity test.
        pub async fn validate(&self) -> Option<Vec<u8>> {
            let (original, candidate) =
                tokio::join!(self.stages(self.original), self.stages(self.candidate),);
            let (original, candidate) = (original?, candidate?);
            let ((program, original), other_stages) = original.split_first()?;
            let ((candidate_program, candidate), candidate_stages) = candidate.split_first()?;
            let original_identity = empty_cc1_identity(self.kind, original)?;
            let candidate_identity = empty_cc1_identity(self.kind, candidate)?;
            if program != candidate_program
                || original_identity != candidate_identity
                || other_stages != candidate_stages
            {
                log::debug!(
                    "Tokenless compiler module-level arguments differ: original={original_identity:?}; candidate={candidate_identity:?}"
                );
                return None;
            }
            if self.kind == super::CCompilerKind::Gcc {
                return self.validate_gcc().await;
            }
            let mut syntax = Vec::new();
            let mut iter = original.iter().cloned();
            while let Some(arg) = iter.next() {
                if arg == "-o" {
                    iter.next()?;
                } else if arg == "-emit-obj" {
                    syntax.push("-fsyntax-only".into());
                } else {
                    syntax.push(arg);
                }
            }
            let output = run_query(
                self.creator,
                program,
                self.cwd,
                self.environment,
                syntax,
                self.pool,
            )
            .await
            .ok()?;
            (output.status.success() && output.stdout.is_empty()).then_some(output.stderr)
        }
    }

    fn gcc_cpu_family(family: &[u8]) -> bool {
        matches!(family, b"arch" | b"cpu" | b"tune")
    }

    /// Find a maximal set of redundant target families, always comparing
    /// the complete candidate to the original witnessed semantics.
    async fn reduce_target_groups<F, Fut>(
        groups: &[TargetArgument],
        families: std::collections::BTreeSet<Vec<u8>>,
        matches: F,
    ) -> Option<Vec<OsString>>
    where
        F: Fn(Vec<OsString>) -> Fut,
        Fut: std::future::Future<Output = bool>,
    {
        let without = |removed: &std::collections::BTreeSet<Vec<u8>>| {
            groups
                .iter()
                .filter(|argument| {
                    argument
                        .family
                        .as_ref()
                        .is_none_or(|family| !removed.contains(family))
                })
                .flat_map(|argument| argument.tokens.iter().cloned())
                .collect::<Vec<_>>()
        };
        let reduced = without(&families);
        if matches(reduced.clone()).await {
            return Some(reduced);
        }
        if families.len() == 1 {
            return None;
        }
        let mut removed = std::collections::BTreeSet::new();
        for family in families {
            removed.insert(family.clone());
            if !matches(without(&removed)).await {
                removed.remove(&family);
            }
        }
        (!removed.is_empty()).then(|| without(&removed))
    }

    fn gcc_cpu_plan(output: std::process::Output) -> Option<TargetPlan> {
        if !output.status.success() || !output.stdout.is_empty() {
            return None;
        }
        let (None, stages) = super::super::driver_plan::dry_commands(&output.stderr).ok()? else {
            return None;
        };
        let mut stages = super::super::driver_plan::gcc_codegen_stages(
            stages,
            std::ffi::OsStr::new("/out/object.o"),
        )?;
        let frontend = stages.first_mut()?;
        frontend.1 = target_groups(&frontend.1)?
            .into_iter()
            .filter(|argument| {
                argument
                    .family
                    .as_deref()
                    .is_none_or(|family| !gcc_cpu_family(family))
            })
            .flat_map(|argument| argument.tokens)
            .collect();
        // Keep driver-level diagnostics and the actual tool search results.
        // COLLECT_GCC_OPTIONS is just the textual description of the query.
        let diagnostics = output
            .stderr
            .split(|byte| *byte == b'\n')
            .filter(|line| {
                !line.first().is_some_and(u8::is_ascii_whitespace)
                    && !line.starts_with(b"COLLECT_GCC_OPTIONS=")
            })
            .map(<[u8]>::to_vec)
            .collect();
        Some(TargetPlan {
            stdout: output.stdout,
            stages,
            diagnostics,
        })
    }

    impl<T: CommandCreatorSync> TargetQuery<'_, T> {
        async fn query(&self, arguments: Vec<OsString>) -> Option<std::process::Output> {
            let output = run_query(
                self.creator,
                self.executable,
                self.cwd,
                self.environment,
                arguments,
                self.pool,
            )
            .await
            .ok()?;
            output.status.success().then_some(output)
        }

        fn options(&self, common: &[OsString], extra: &[&str]) -> Vec<OsString> {
            common
                .iter()
                .chain(&self.args.arch_args)
                .cloned()
                .chain(extra.iter().map(OsString::from))
                .collect()
        }

        async fn table(&self, common: &[OsString]) -> Option<std::process::Output> {
            let output = self
                .query(self.options(
                    common,
                    &[
                        "-Q",
                        "--help=target",
                        "--help=params",
                        "--help=optimizers",
                        "-x",
                        super::super::c::native_probe_language(self.args.language),
                        "/dev/null",
                        "-S",
                        "-o",
                        "/dev/null",
                    ],
                ))
                .await?;
            // A successful driver information query is not necessarily a
            // frontend option table (e.g. --version). Require CPU fields.
            output
                .stdout
                .split(|byte| *byte == b'\n')
                .any(|line| {
                    [b"-march=".as_slice(), b"-mcpu=", b"-mtune="]
                        .iter()
                        .any(|name| line.trim_ascii_start().starts_with(name))
                })
                .then_some(output)
        }

        async fn macros(&self, common: &[OsString]) -> Option<std::process::Output> {
            self.query(self.options(
                common,
                &[
                    "-dM",
                    "-E",
                    "-x",
                    super::super::c::native_probe_language(self.args.language),
                    "/dev/null",
                ],
            ))
            .await
        }
    }

    fn gcc_cpu_eligible(args: &ParsedArguments, environment: &[(OsString, OsString)]) -> bool {
        !(super::super::canonical_native::observes_invocation(args)
            || args
                .common_args
                .iter()
                .any(|arg| super::super::c::is_native_codegen_arg(arg))
            || environment.iter().any(|(name, value)| {
                matches!(
                    name.to_str(),
                    Some(
                        "LD_PRELOAD"
                            | "LD_AUDIT"
                            | "CCC_OVERRIDE_OPTIONS"
                            | "GCC_EXEC_PREFIX"
                            | "COMPILER_PATH"
                    )
                ) && !value.is_empty()
            })
            || !args.common_args.iter().any(|arg| {
                [b"-march=".as_slice(), b"-mcpu=", b"-mtune="]
                    .iter()
                    .any(|prefix| arg.as_encoded_bytes().starts_with(prefix))
            })
            || args.language.is_c_like_header()
            || matches!(
                args.language,
                super::Language::Assembler | super::Language::AssemblerToPreprocess
            )
            || !matches!(args.compilation_flag.to_str(), Some("-c" | "-S")))
    }

    /// Compare compiler-observed state rather than a hard-coded architecture
    /// name. An explicit selector can suppress a driver-injected default
    /// (e.g. -mtune=generic) while leaving the actual target state unchanged.
    /// Require equivalent frontend options, macros, selected stages, and
    /// diagnostics before executing and hashing the reduced invocation.
    pub(in crate::compiler) async fn normalize_gcc_cpu<T: CommandCreatorSync>(
        creator: &T,
        executable: &Path,
        args: &mut ParsedArguments,
        cwd: &Path,
        environment: &[(OsString, OsString)],
        pool: &tokio::runtime::Handle,
    ) {
        use std::collections::BTreeSet;
        if !gcc_cpu_eligible(args, environment) {
            return;
        }
        let Some(groups) = target_groups(&args.common_args) else {
            return;
        };
        let families = groups
            .iter()
            .filter_map(|argument| argument.family.as_ref())
            .filter(|family| gcc_cpu_family(family))
            .cloned()
            .collect::<BTreeSet<_>>();
        if families.is_empty() {
            return;
        }
        let query = TargetQuery {
            creator,
            executable,
            kind: super::CCompilerKind::Gcc,
            args,
            cwd,
            environment,
            pool,
            source: true,
        };
        let Some(original) = query.table(&args.common_args).await else {
            return;
        };
        let original_macros = tokio::sync::OnceCell::new();
        let original_plan = tokio::sync::OnceCell::new();
        let matches = |common: Vec<OsString>| {
            let (query, original, original_macros, original_plan) =
                (&query, &original, &original_macros, &original_plan);
            async move {
                let Some(table) = query.table(&common).await else {
                    return false;
                };
                if table.stdout != original.stdout || table.stderr != original.stderr {
                    return false;
                }
                // Compare built-in preprocessor state and the actual selected
                // frontend/assembler graph only after the option tables agree.
                let (macros, plan, candidate_macros, candidate_plan) = tokio::join!(
                    original_macros.get_or_init(|| query.macros(&query.args.common_args)),
                    original_plan.get_or_init(|| query.plan(query.args.common_args.clone(), false)),
                    query.macros(&common),
                    query.plan(common.clone(), false),
                );
                let (Some(macros), Some(plan), Some(candidate_macros), Some(candidate_plan)) =
                    (macros, plan, candidate_macros, candidate_plan)
                else {
                    return false;
                };
                macros.stdout == candidate_macros.stdout
                    && macros.stderr == candidate_macros.stderr
                    && *plan == candidate_plan
            }
        };
        if let Some(reduced) = reduce_target_groups(&groups, families, matches).await {
            args.common_args = reduced;
        }
    }
}

#[cfg(all(feature = "dist-client", target_os = "linux"))]
pub(super) use target::{
    EmptyTranslationUnitQuery, empty_translation_unit_arguments, normalize_driver_target,
    normalize_gcc_cpu,
};
