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
    use super::{OsStr, OsString, ParsedArguments, Path};
    use crate::mock_command::{CommandCreatorSync, RunCommand};
    use crate::util::run_input_output;

    fn tuning(argument: &OsStr) -> bool {
        argument.as_encoded_bytes().starts_with(b"-mtune=")
    }

    /// The compiler's own effective target/parameter table is the authority
    /// on whether an explicit tuning request is redundant. A configured
    /// default varies with target, ABI, architecture, and compiler build.
    /// Keep target/ISA switches (including native selection) intact.
    pub(in crate::compiler) async fn normalize_tuning<T: CommandCreatorSync>(
        creator: &T,
        executable: &Path,
        args: &mut ParsedArguments,
        cwd: &Path,
        environment: &[(OsString, OsString)],
        pool: &tokio::runtime::Handle,
    ) {
        if super::super::canonical_native::observes_invocation(args)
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
            || !args.common_args.iter().any(|arg| tuning(arg))
            || args.language.is_c_like_header()
        {
            return;
        }
        #[cfg(not(all(
            target_env = "gnu",
            any(target_arch = "x86_64", target_arch = "aarch64")
        )))]
        let _ = pool;
        let language = args.language;
        let arch_args = &args.arch_args;
        let query = |common: &[OsString]| {
            let arguments = common
                .iter()
                .chain(arch_args)
                .cloned()
                .chain(
                    [
                        "-Q",
                        "--help=target",
                        "--help=params",
                        "-x",
                        super::super::c::native_probe_language(language),
                        "/dev/null",
                        "-S",
                        "-o",
                        "/dev/null",
                    ]
                    .into_iter()
                    .map(OsString::from),
                )
                .collect::<Vec<_>>();
            async move {
                #[cfg(all(
                    target_env = "gnu",
                    any(target_arch = "x86_64", target_arch = "aarch64")
                ))]
                if let Some(memo) = super::super::preparation::probe_memo() {
                    let invocation = super::super::probe_memo::Invocation::new(
                        executable,
                        cwd,
                        environment,
                        arguments,
                        None,
                    );
                    return super::super::preparation::blocking(pool, move || {
                        memo.run_sync(&invocation)
                    })
                    .await?;
                }
                let mut command = creator.clone().new_command_sync(executable);
                command
                    .args(&arguments)
                    .current_dir(cwd)
                    .env_clear()
                    .envs(environment.to_vec());
                run_input_output(command, None).await
            }
        };
        let without = args
            .common_args
            .iter()
            .filter(|arg| !tuning(arg))
            .cloned()
            .collect::<Vec<_>>();
        let Ok(original) = query(&args.common_args).await else {
            return;
        };
        let Ok(implicit) = query(&without).await else {
            return;
        };
        if original.status.success()
            && implicit.status.success()
            && original.stdout == implicit.stdout
            && original.stderr == implicit.stderr
            && original
                .stdout
                .windows(b"-mtune=".len())
                .any(|bytes| bytes == b"-mtune=")
        {
            args.common_args = without;
        }
    }
}

#[cfg(all(feature = "dist-client", target_os = "linux"))]
pub(super) use target::normalize_tuning;
