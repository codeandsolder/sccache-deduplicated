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
use crate::compiler::FileObjectSource;
use crate::compiler::{
    ColorMode, Compilation, Compiler, CompilerArguments, CompilerDiscovery, CompilerHasher,
    CompilerKind, GenerateHashKeyContext, HashResult, Language,
};
#[cfg(all(feature = "dist-client", target_os = "linux"))]
use crate::compiler::{NativePackaging, packaging::CToolchainScope};
use crate::dist;
#[cfg(feature = "dist-client")]
use crate::dist::pkg;
use crate::mock_command::CommandCreatorSync;
use crate::util::{
    CompilerKeyHasher, decode_path, hash_all, strip_basedirs, strip_basedirs_from_arg,
};
use async_trait::async_trait;
use fs_err as fs;
use std::borrow::Cow;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::ffi::{OsStr, OsString};
use std::fmt;
use std::path::{Path, PathBuf};
use std::process;
use std::sync::{Arc, LazyLock};

use crate::errors::{Context, ProcessError, Result, bail};
use anyhow::ensure;

#[cfg(all(feature = "dist-client", target_os = "linux"))]
use super::DiscoveryIntent;
use super::NativeEligibility;
use super::c_tokens::{identifier_continue, word_at, word_len};
use super::canonical_native::{NativeSourcePaths, PreprocessedAnalysis, relocatable_object};

/// A generic implementation of the `Compiler` trait for C/C++ compilers.
#[derive(Clone)]
pub struct CCompiler<I>
where
    I: CCompilerImpl,
{
    executable: PathBuf,
    executable_digest: ContentId,
    #[cfg(all(
        feature = "dist-client",
        target_os = "linux",
        target_env = "gnu",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    raw_executable_digest: ContentId,
    #[cfg(all(feature = "dist-client", target_os = "linux"))]
    script_driver: bool,
    compiler: I,
}

/// A generic implementation of the `CompilerHasher` trait for C/C++ compilers.
#[derive(Debug, Clone)]
pub struct CCompilerHasher<I>
where
    I: CCompilerImpl,
{
    parsed_args: ParsedArguments,
    #[cfg(all(feature = "dist-client", target_os = "linux"))]
    original_arguments: Vec<OsString>,
    stdin: Option<Arc<[u8]>>,
    executable: PathBuf,
    executable_digest: ContentId,
    #[cfg(all(
        feature = "dist-client",
        target_os = "linux",
        target_env = "gnu",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    raw_executable_digest: ContentId,
    compiler: I,
}

/// Artifact produced by a C/C++ compiler.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ArtifactDescriptor {
    /// Path to the artifact.
    pub path: PathBuf,
    /// Whether the artifact is an optional object file.
    pub optional: bool,
}

/// The results of parsing a compiler commandline.
#[expect(
    clippy::struct_excessive_bools,
    reason = "parsed compiler flags are independent command-line facts; packing them would obscure names and parser state"
)]
#[derive(Debug, PartialEq, Eq, Clone)]
pub struct ParsedArguments {
    /// The input source file.
    pub input: PathBuf,
    /// Whether to prepend the input with `--`
    pub double_dash_input: bool,
    /// The type of language used in the input source file.
    pub language: Language,
    /// The flag required to compile for the given language
    pub compilation_flag: OsString,
    /// The file in which to generate dependencies.
    pub depfile: Option<PathBuf>,
    /// Output files and whether it's optional, keyed by a simple name, like "obj".
    pub outputs: HashMap<&'static str, ArtifactDescriptor>,
    /// Commandline arguments for dependency generation.
    pub dependency_args: Vec<OsString>,
    /// Commandline arguments for the preprocessor (not including `common_args`).
    pub preprocessor_args: Vec<OsString>,
    /// Commandline arguments for the preprocessor or the compiler.
    pub common_args: Vec<OsString>,
    /// Commandline arguments for the compiler that specify the architecture given
    pub arch_args: Vec<OsString>,
    /// Commandline arguments for the preprocessor or the compiler that don't affect the computed hash.
    pub unhashed_args: Vec<OsString>,
    /// Extra unhashed files that need to be sent along with dist compiles.
    pub extra_dist_files: Vec<PathBuf>,
    /// Extra files that need to have their contents hashed.
    pub extra_hash_files: Vec<PathBuf>,
    /// Clang's named module mappings are lazy lookups, unlike eager
    /// unnamed PCM imports. Native AST reader discovery selects the
    /// actual files; other compilation modes retain explicit hashing.
    pub named_module_files: Vec<PathBuf>,
    /// Whether the compiler runs a separate assembler to produce the object file.
    pub uses_external_assembler: bool,
    /// Whether or not the `-showIncludes` argument is passed on MSVC
    pub msvc_show_includes: bool,
    /// Whether the MSVC input was given with `/Tc` or `/Tp`
    pub msvc_explicit_language: bool,
    /// Whether the compilation is generating profiling or coverage data.
    pub profile_generate: bool,
    /// The color mode.
    pub color_mode: ColorMode,
}

#[cfg(test)]
impl ParsedArguments {
    pub(super) fn test_compile(input: &str, output: &str, language: Language) -> Self {
        Self {
            input: input.into(),
            double_dash_input: false,
            language,
            compilation_flag: "-c".into(),
            depfile: None,
            outputs: HashMap::from([(
                "obj",
                ArtifactDescriptor {
                    path: output.into(),
                    optional: false,
                },
            )]),
            dependency_args: vec![],
            preprocessor_args: vec![],
            common_args: vec![],
            arch_args: vec![],
            unhashed_args: vec![],
            extra_dist_files: vec![],
            extra_hash_files: vec![],
            named_module_files: vec![],
            uses_external_assembler: false,
            msvc_show_includes: false,
            msvc_explicit_language: false,
            profile_generate: false,
            color_mode: ColorMode::Auto,
        }
    }
}

pub fn is_native_codegen_arg(arg: &OsStr) -> bool {
    matches!(
        arg.to_str(),
        Some("-march=native" | "-mcpu=native" | "-mtune=native")
    )
}

fn native_codegen_args(parsed_args: &ParsedArguments) -> Vec<OsString> {
    parsed_args
        .common_args
        .iter()
        .filter(|arg| is_native_codegen_arg(arg))
        .cloned()
        .collect()
}

/// Compiler-specific lowering of the final target state on the machine
/// that received the compile request, independent of its chosen worker.
#[derive(Debug, Clone)]
pub struct NativeCodegenResolution {
    fingerprint: ContentId,
    /// Exact compiler-observed target state, not merely a CPU model name.
    /// Apply after the original non-native options so user overrides survive
    /// Clang's driver-to-cc1 argument reordering.
    explicit_args: Vec<OsString>,
}

impl NativeCodegenResolution {
    pub fn rewrite_arguments(&self, args: Vec<OsString>) -> Vec<OsString> {
        let mut resolved = args
            .into_iter()
            .filter(|arg| !is_native_codegen_arg(arg))
            .collect::<Vec<_>>();
        resolved.extend_from_slice(&self.explicit_args);
        resolved
    }
}

fn is_native_driver_frontend(arg: &str) -> bool {
    let executable = arg.rsplit(['/', '\\']).next().unwrap_or(arg);
    matches!(
        executable.strip_suffix(".exe").unwrap_or(executable),
        "-cc1" | "-cc1as" | "cc1" | "cc1plus" | "cc1obj" | "cc1objplus"
    )
}

fn native_driver_args(driver_line: &str) -> Result<Vec<String>> {
    let args = shlex::split(driver_line).context("unparseable compiler native expansion")?;
    if !args.iter().any(|arg| is_native_driver_frontend(arg)) {
        bail!("native probe did not identify GCC/Clang compiler frontend");
    }
    if args
        .iter()
        .any(|arg| is_native_codegen_arg(OsStr::new(arg)))
        || args.windows(2).any(|pair| {
            matches!(pair[0].as_str(), "-target-cpu" | "-tune-cpu") && pair[1] == "native"
        })
    {
        bail!("compiler left native CPU selection unresolved");
    }
    Ok(args)
}

/// Lower the *whole effective target state*, including the caller's explicit
/// feature and tuning overrides. Per-switch expansion is not sufficient:
/// Clang forwards -Xclang feature settings after its ordinary -m switches,
/// even when those were placed earlier in the original command.
fn native_driver_replacement(
    driver_line: &str,
    kind: CCompilerKind,
    native_args: &[OsString],
) -> Result<Vec<OsString>> {
    let args = native_driver_args(driver_line)?;
    match kind {
        CCompilerKind::Gcc => gcc_native_driver_flags(&args, native_args),
        CCompilerKind::Clang => clang_native_driver_flags(&args, native_args),
        _ => bail!("unsupported compiler family for native CPU resolution: {kind:?}"),
    }
}

fn gcc_native_driver_flags(args: &[String], native_args: &[OsString]) -> Result<Vec<OsString>> {
    let mut flags = Vec::new();
    for (index, arg) in args.iter().enumerate() {
        if arg.starts_with("-m") {
            flags.push(OsString::from(arg));
        } else if arg == "--param" {
            let value = args
                .get(index + 1)
                .context("GCC native expansion had a dangling --param")?;
            flags.push(OsString::from("--param"));
            flags.push(OsString::from(value));
        } else if let Some(value) = arg.strip_prefix("--param=") {
            // GCC prints implicit host cache parameters separated,
            // but prints the identical explicit driver flags joined.
            flags.push(OsString::from("--param"));
            flags.push(OsString::from(value));
        }
    }
    if native_args.iter().any(|arg| arg == "-march=native")
        && !flags
            .iter()
            .any(|arg| arg.to_string_lossy().starts_with("-march="))
    {
        bail!("GCC native expansion did not resolve -march");
    }
    if native_args.iter().any(|arg| arg == "-mtune=native")
        && !flags
            .iter()
            .any(|arg| arg.as_encoded_bytes().starts_with(b"-mtune="))
    {
        bail!("GCC native expansion did not resolve tuning");
    }
    if native_args.iter().any(|arg| arg == "-mcpu=native")
        && !flags.iter().any(|arg| {
            arg.as_encoded_bytes().starts_with(b"-mcpu=")
                || arg.as_encoded_bytes().starts_with(b"-march=")
        })
    {
        bail!("GCC native expansion did not resolve CPU");
    }
    Ok(flags)
}

fn clang_native_driver_flags(args: &[String], native_args: &[OsString]) -> Result<Vec<OsString>> {
    let mut flags = Vec::new();
    let cpu = args
        .windows(2)
        .rev()
        .find_map(|pair| (pair[0] == "-target-cpu").then_some(pair[1].as_str()))
        .context("Clang native expansion did not resolve the requested CPU")?;
    ensure!(
        !cpu.is_empty() && cpu != "native",
        "Clang native CPU model unresolved"
    );
    // LLVM's target-cpu is not an architecture name on targets
    // such as AArch64. Use the architecture-specific driver CPU
    // selector instead of feeding a CPU model to -march.
    let triple = args
        .windows(2)
        .find_map(|pair| (pair[0] == "-triple").then_some(pair[1].as_str()));
    let cpu_option = if native_args.iter().any(|arg| arg == "-mcpu=native")
        || triple.is_some_and(|triple| {
            !matches!(
                triple.split('-').next(),
                Some("x86_64" | "i386" | "i486" | "i586" | "i686")
            )
        }) {
        "-mcpu"
    } else {
        "-march"
    };
    flags.push(OsString::from(format!("{cpu_option}={cpu}")));
    if let Some(tune) = args
        .windows(2)
        .rev()
        .find_map(|pair| (pair[0] == "-tune-cpu").then_some(pair[1].as_str()))
    {
        ensure!(
            !tune.is_empty() && tune != "native",
            "Clang tune CPU unresolved"
        );
        flags.push(OsString::from(format!("-mtune={tune}")));
    }
    let forwarding = if args.get(1).is_some_and(|arg| arg == "-cc1as") {
        "-Xclangas"
    } else {
        "-Xclang"
    };
    // cc1 target-feature overrides include VM-masked features and all
    // explicit -mno-* settings. Feed the final state to cc1 last.
    for pair in args.windows(2) {
        if pair[0] == "-target-feature" {
            ensure!(
                pair[1].starts_with('+') || pair[1].starts_with('-'),
                "malformed Clang native feature {}",
                pair[1]
            );
            flags.extend([
                OsString::from(forwarding),
                OsString::from("-target-feature"),
                OsString::from(forwarding),
                OsString::from(&pair[1]),
            ]);
        }
    }
    Ok(flags)
}

/// Keep the compiler and integrated assembler target states independent:
/// their feature sets and tuning options need not be identical.
#[cfg(all(feature = "dist-client", target_os = "linux"))]
#[derive(Default, Debug)]
struct DirectTargetState {
    frontend: Option<Vec<OsString>>,
    gcc_frontends: std::collections::BTreeSet<PathBuf>,
    assembler: Option<Vec<OsString>>,
    // The LTO backend is another consumer of caller-native target state.
    // Preserve the actual linker/plugin options, not guessed cc1 features.
    linker_target: Vec<String>,
}

#[cfg(all(feature = "dist-client", target_os = "linux"))]
impl DirectTargetState {
    fn observe(&mut self, assembler: bool, flags: Vec<OsString>) -> Result<()> {
        let slot = if assembler {
            &mut self.assembler
        } else {
            &mut self.frontend
        };
        if let Some(previous) = slot {
            verify_target_state(previous, &flags)?;
        } else {
            *slot = Some(flags);
        }
        Ok(())
    }

    fn driver_flags(&self) -> Result<Option<Vec<OsString>>> {
        let Some(mut flags) = self.frontend.clone().or_else(|| self.assembler.clone()) else {
            return Ok(None);
        };
        if self.frontend.is_some()
            && let Some(assembler) = &self.assembler
        {
            // Use the common driver CPU selector, but forward the integrated
            // assembler's actual CPU and feature overrides independently.
            let cpu = assembler
                .iter()
                .find_map(|arg| {
                    arg.to_str()?
                        .strip_prefix("-march=")
                        .or_else(|| arg.to_str()?.strip_prefix("-mcpu="))
                })
                .context("integrated assembler CPU not resolved")?;
            flags.extend([
                "-Xclangas".into(),
                "-target-cpu".into(),
                "-Xclangas".into(),
                cpu.into(),
            ]);
            let start = assembler
                .iter()
                .position(|arg| arg == "-Xclangas")
                .unwrap_or(assembler.len());
            flags.extend_from_slice(&assembler[start..]);
        }
        Ok(Some(flags))
    }

    fn verify(&self, actual: &Self) -> Result<()> {
        ensure!(
            self.linker_target == actual.linker_target,
            "lowered linker target differs from caller-native state: {:?} -> {:?}",
            self.linker_target,
            actual.linker_target,
        );
        for (expected, observed) in [
            (&self.frontend, &actual.frontend),
            (&self.assembler, &actual.assembler),
        ] {
            match (expected, observed) {
                (Some(expected), Some(observed)) => verify_target_state(expected, observed)?,
                (None, None) => {}
                _ => bail!("lowered driver changed the compiler/assembler stage set"),
            }
        }
        Ok(())
    }
}

/// GCC's driver can canonicalize aliases when caller-native options are
/// replayed explicitly. Compare the selected frontend's effective target
/// options and parameters without generating code, not just its argv spelling.
#[cfg(all(feature = "dist-client", target_os = "linux"))]
fn verify_gcc_frontend_state(
    expected: &DirectTargetState,
    actual: &DirectTargetState,
    cwd: &Path,
    environment: &[(OsString, OsString)],
) -> Result<()> {
    ensure!(
        expected.gcc_frontends == actual.gcc_frontends
            && !expected.gcc_frontends.is_empty()
            && expected.assembler.is_none()
            && actual.assembler.is_none()
            && expected.linker_target == actual.linker_target,
        "lowered GCC stage set differs from caller-native state"
    );
    let before = expected
        .frontend
        .as_ref()
        .context("missing original GCC frontend")?;
    let after = actual
        .frontend
        .as_ref()
        .context("missing lowered GCC frontend")?;
    for frontend in &expected.gcc_frontends {
        let query = |flags: &[OsString]| -> Result<Vec<u8>> {
            // -Q is a driver option; cc1 itself prints effective values
            // when not passed -quiet. Help exits before preprocessing/codegen.
            let arguments = std::iter::once(OsString::from("-"))
                .chain(flags.iter().cloned())
                .chain(
                    [
                        "--help=target",
                        "--help=params",
                        "--help=undocumented",
                        "-o",
                        "/dev/null",
                    ]
                    .map(OsString::from),
                )
                .collect();
            let output = super::compiler_query::run_sync(
                frontend,
                cwd,
                environment.iter().cloned(),
                arguments,
                None,
                super::compiler_query::Reuse::InstalledInformation,
            )?;
            ensure!(
                output.status.success() && !output.stdout.is_empty(),
                "GCC effective target query failed: {}",
                String::from_utf8_lossy(&output.stderr)
            );
            Ok(output.stdout)
        };
        ensure!(
            query(before)? == query(after)?,
            "lowered GCC effective target differs for {}",
            frontend.display()
        );
    }
    Ok(())
}

/// ELF LTO drivers pass target selections to the linker or its plugin.
#[cfg(all(feature = "dist-client", target_os = "linux"))]
fn linker_target_options(args: &[String]) -> Vec<String> {
    let mut result = Vec::new();
    let mut args = args.iter();
    while let Some(arg) = args.next() {
        let value = match arg.as_str() {
            "-plugin-opt" | "--plugin-opt" | "-mllvm" | "--mllvm" => {
                args.next().map(String::as_str)
            }
            _ => arg
                .strip_prefix("-plugin-opt=")
                .or_else(|| arg.strip_prefix("--plugin-opt="))
                .or_else(|| arg.strip_prefix("-mllvm="))
                .or_else(|| arg.strip_prefix("--mllvm=")),
        };
        if let Some(value) = value
            && [
                "mcpu=", "mattr=", "march=", "mtune=", "-mcpu=", "-mattr=", "-march=", "-mtune=",
            ]
            .iter()
            .any(|prefix| value.starts_with(prefix))
        {
            result.push(value.trim_start_matches('-').to_owned());
        }
    }
    result
}

/// Parse the entire driver transcript. Different translation units must
/// agree within each frontend family, not across cc1 and cc1as.
#[cfg(all(feature = "dist-client", target_os = "linux"))]
fn direct_native_target_flags(
    stderr: &str,
    kind: CCompilerKind,
    native_args: &[OsString],
) -> Result<DirectTargetState> {
    let mut resolved = DirectTargetState::default();
    for record in super::driver_transcript::records(stderr.as_bytes()) {
        let record = record?;
        if record.kind != super::driver_transcript::RecordKind::Stage {
            continue;
        }
        let line = std::str::from_utf8(record.bytes)?;
        let args = shlex::split(line).context("unparseable compiler stage")?;
        let Some(program) = args.first() else {
            continue;
        };
        let assembler =
            kind == CCompilerKind::Clang && args.get(1).is_some_and(|arg| arg == "-cc1as");
        if !assembler
            && !is_native_driver_frontend(program)
            && args.get(1).is_none_or(|arg| arg != "-cc1")
        {
            if kind == CCompilerKind::Clang {
                resolved.linker_target.extend(linker_target_options(&args));
            }
            continue;
        }
        if kind == CCompilerKind::Gcc {
            resolved.gcc_frontends.insert(PathBuf::from(program));
        }
        resolved.observe(
            assembler,
            native_driver_replacement(line, kind, native_args)?,
        )?;
    }
    Ok(resolved)
}

/// Repeated overrides in a driver transcript are ordered; compare the
/// last value of each actual target switch and forwarded feature.
#[cfg(all(feature = "dist-client", target_os = "linux"))]
fn canonical_target_state(flags: &[OsString]) -> BTreeMap<Vec<u8>, Vec<u8>> {
    let mut state = BTreeMap::new();
    let mut args = flags.iter();
    while let Some(arg) = args.next() {
        let bytes = arg.as_encoded_bytes();
        if matches!(bytes, b"-Xclang" | b"-Xclangas") {
            if args.next().is_some_and(|arg| arg == "-target-feature")
                && args
                    .next()
                    .is_some_and(|arg| arg.as_encoded_bytes() == bytes)
                && let Some(feature) = args.next()
            {
                let feature = feature.as_encoded_bytes();
                if let Some((sign, name)) = feature.split_first() {
                    state.insert([b"feature:".as_slice(), name].concat(), vec![*sign]);
                }
            }
        } else if bytes == b"--param" {
            if let Some(value) = args.next() {
                let value = value.as_encoded_bytes();
                let name = value.split(|byte| *byte == b'=').next().unwrap_or(value);
                state.insert([b"param:".as_slice(), name].concat(), value.to_vec());
            }
        } else {
            let name = bytes.split(|byte| *byte == b'=').next().unwrap_or(bytes);
            let name = name.strip_prefix(b"-mno-").map_or_else(
                || name.to_vec(),
                |feature| [b"-m".as_slice(), feature].concat(),
            );
            state.insert(name, bytes.to_vec());
        }
    }
    state
}

#[cfg(all(feature = "dist-client", target_os = "linux"))]
fn verify_target_state(expected: &[OsString], actual: &[OsString]) -> Result<()> {
    let expected = canonical_target_state(expected);
    let actual = canonical_target_state(actual);
    if expected != actual {
        let keys = expected
            .keys()
            .chain(actual.keys())
            .collect::<std::collections::BTreeSet<_>>();
        let differing = keys
            .into_iter()
            .filter(|key| expected.get(*key) != actual.get(*key))
            .map(|key| {
                format!(
                    "{}: {:?} -> {:?}",
                    String::from_utf8_lossy(key),
                    expected
                        .get(key)
                        .map(|value| String::from_utf8_lossy(value)),
                    actual.get(key).map(|value| String::from_utf8_lossy(value))
                )
            })
            .collect::<Vec<_>>();
        bail!(
            "lowered driver target differs from caller-native state: {}",
            differing.join(", ")
        );
    }
    Ok(())
}

#[cfg(all(
    feature = "dist-client",
    target_os = "linux",
    target_env = "gnu",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
mod managed_target;

#[cfg(all(feature = "dist-client", target_os = "linux"))]
#[derive(Clone)]
struct DirectTargetArguments {
    original: Vec<OsString>,
    retained: Vec<OsString>,
    native: Vec<OsString>,
    probe: Vec<OsString>,
    separator: Option<usize>,
}

#[cfg(all(feature = "dist-client", target_os = "linux"))]
impl DirectTargetArguments {
    fn parse(arguments: Vec<OsString>) -> Result<Self> {
        use super::{
            args::{ArgsIter, Argument},
            clang, gcc,
        };
        let mut result = Self {
            original: arguments,
            retained: Vec::new(),
            native: Vec::new(),
            probe: Vec::new(),
            separator: None,
        };
        for arg in ArgsIter::new(result.original.iter().cloned(), (gcc::ARGS, clang::ARGS))
            .with_double_dashes()
        {
            let arg = arg?;
            if let Argument::UnknownFlag(flag) = &arg
                && is_native_codegen_arg(flag)
            {
                result.native.push(flag.clone());
                result.probe.push(flag.clone());
                continue;
            }
            if matches!(&arg, Argument::Raw(path) if path == "--") && result.separator.is_none() {
                result.separator = Some(result.retained.len());
            }
            if matches!(
                arg.flag_str(),
                Some(
                    "-B" | "--sysroot"
                        | "-isysroot"
                        | "--target"
                        | "-target"
                        | "--param"
                        | "-gcc-toolchain"
                )
            ) || matches!(&arg, Argument::UnknownFlag(flag) if [b"-m".as_slice(), b"--target=", b"--gcc-toolchain=", b"--param=", b"-specs=", b"--specs="].iter().any(|prefix| flag.as_encoded_bytes().starts_with(prefix)))
            {
                result.probe.extend(arg.iter_os_strings());
            }
            result.retained.extend(arg.iter_os_strings());
        }
        Ok(result)
    }

    fn lower(mut self, flags: Vec<OsString>) -> Vec<OsString> {
        let index = self.separator.unwrap_or(self.retained.len());
        self.retained.splice(index..index, flags);
        self.retained
    }
}

/// Resolve caller-native CPU state before both direct-driver discovery and
/// execution. Only driver dry runs are executed on the caller.
#[cfg(all(feature = "dist-client", target_os = "linux"))]
pub(super) fn lower_direct_native_target(
    executable: &Path,
    arguments: Vec<OsString>,
    cwd: &Path,
    environment: &[(OsString, OsString)],
    kind: CCompilerKind,
) -> Result<Vec<OsString>> {
    if !arguments.iter().any(|arg| is_native_codegen_arg(arg)) {
        return Ok(arguments);
    }
    let parsed = DirectTargetArguments::parse(arguments)?;
    if parsed.native.is_empty() {
        return Ok(parsed.original);
    }
    #[cfg(all(
        target_env = "gnu",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    if let Some(flags) = managed_target::lower(executable, &parsed.original, environment, kind)? {
        return Ok(parsed.lower(flags));
    }
    let flags = resolve_direct_target_flags(
        &parsed,
        executable,
        cwd,
        environment,
        kind,
        super::compiler_query::Reuse::Verified,
    )?;
    Ok(parsed.lower(flags))
}

#[cfg(all(feature = "dist-client", target_os = "linux"))]
fn resolve_direct_target_flags(
    parsed: &DirectTargetArguments,
    executable: &Path,
    cwd: &Path,
    environment: &[(OsString, OsString)],
    kind: CCompilerKind,
    reuse: super::compiler_query::Reuse,
) -> Result<Vec<OsString>> {
    let dry_run = |args: &[OsString]| {
        let arguments = std::iter::once(OsString::from("-###"))
            .chain(args.iter().cloned())
            .collect();
        super::compiler_query::run_sync(
            executable,
            cwd,
            environment.iter().cloned(),
            arguments,
            None,
            reuse,
        )
    };
    let output = crate::util::successful_output(dry_run(&parsed.original)?)?;
    let transcript = String::from_utf8_lossy(&output.stderr);
    let expected = direct_native_target_flags(&transcript, kind, &parsed.native)?;
    let expected_flags = expected.driver_flags()?;
    let flags = if let Some(flags) = expected_flags {
        flags
    } else {
        // Link-only (including GCC LTO) and external assembler actions
        // still need a deterministic target selection. Probe the ordered
        // target switches without executing a frontend.
        let mut probe = vec!["-E".into(), "-x".into(), "c".into(), "-".into()];
        probe.extend_from_slice(&parsed.probe);
        let output = dry_run(&probe)?;
        ensure!(
            output.status.success(),
            "native target discovery failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        let mut flags = direct_native_target_flags(
            &String::from_utf8_lossy(&output.stderr),
            kind,
            &parsed.native,
        )?
        .driver_flags()?
        .context("compiler did not expose a caller-native target")?;
        if kind == CCompilerKind::Clang {
            // There is no cc1 to consume -Xclang. Linker CPU selection is
            // a driver option; frontend-specific features are not link flags.
            if let Some(index) = flags.iter().position(|arg| arg == "-Xclang") {
                flags.truncate(index);
            }
        }
        flags
    };
    let native = parsed.native.clone();
    let lowered = parsed.clone().lower(flags.clone());
    let verified = dry_run(&lowered)?;
    ensure!(
        verified.status.success(),
        "lowered native target was rejected: {}",
        String::from_utf8_lossy(&verified.stderr)
    );
    let actual =
        direct_native_target_flags(&String::from_utf8_lossy(&verified.stderr), kind, &native)?;
    if let Err(error) = expected.verify(&actual) {
        if kind != CCompilerKind::Gcc {
            return Err(error).with_context(|| {
                format!(
                    "{}: caller target verification failed",
                    executable.display()
                )
            });
        }
        verify_gcc_frontend_state(&expected, &actual, cwd, environment).with_context(|| {
            format!(
                "{}: caller target verification failed: {error:#}",
                executable.display()
            )
        })?;
    }
    Ok(flags)
}

#[cfg(all(
    test,
    feature = "dist-client",
    target_os = "linux",
    target_env = "gnu",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
#[tokio::test]
#[ignore = "requires Linux ptrace and seccomp support"]
async fn direct_native_target_queries_respect_admitted_output_limit() -> Result<()> {
    use std::os::unix::fs::PermissionsExt as _;
    let directory = tempfile::tempdir()?;
    let compiler = directory.path().join("compiler");
    fs::write(&compiler, "#!/bin/sh\nprintf 12345678901234567 >&2\n")?;
    fs::set_permissions(&compiler, std::fs::Permissions::from_mode(0o700))?;
    let policy = crate::protocol::NativeNamespacePolicy {
        platform: crate::build_runtime::ContentId::of(b"direct-target-query"),
        build_timeout_secs: 5,
        renewal_interval_secs: 1,
        max_metadata_bytes: 4096,
        max_result_bytes: 16,
    };
    let admission = super::preparation::Admission::new(None, &policy);
    let pool = tokio::runtime::Handle::current();
    let error = admission
        .scope(super::preparation::blocking(&pool, move || {
            lower_direct_native_target(
                &compiler,
                ["-S", "-march=native", "source.c"]
                    .map(OsString::from)
                    .to_vec(),
                directory.path(),
                &[],
                CCompilerKind::Gcc,
            )
        }))
        .await?
        .err()
        .context("direct target query exceeded output budget")?;
    assert!(format!("{error:#}").contains("output"), "{error:#}");
    Ok(())
}

#[cfg(all(test, feature = "dist-client", target_os = "linux"))]
#[test]
fn direct_native_target_lowering_preserves_nonoption_operands() -> Result<()> {
    let arguments = [
        "-D",
        "-march=native",
        "-march=native",
        "-S",
        "--",
        "-mtune=native",
    ]
    .map(OsString::from)
    .to_vec();
    let parsed = DirectTargetArguments::parse(arguments)?;
    assert_eq!(parsed.native, ["-march=native"]);
    assert_eq!(
        parsed.lower(vec!["-march=znver2".into()]),
        [
            "-D",
            "-march=native",
            "-S",
            "-march=znver2",
            "--",
            "-mtune=native"
        ]
    );
    let transcript = " /usr/lib/gcc/cc1 -march=znver2 -mtune=znver2 a.c\n /usr/lib/gcc/cc1plus -march=znver2 -mtune=znver2 b.cc";
    assert_eq!(
        direct_native_target_flags(transcript, CCompilerKind::Gcc, &["-march=native".into()])?
            .driver_flags()?,
        Some(vec!["-march=znver2".into(), "-mtune=znver2".into()])
    );
    let divergent = format!("{transcript}\n /usr/lib/gcc/cc1 -march=skylake a.c");
    assert!(
        direct_native_target_flags(&divergent, CCompilerKind::Gcc, &["-march=native".into()])
            .is_err()
    );
    Ok(())
}

#[cfg(all(test, feature = "dist-client", target_os = "linux"))]
#[test]
fn direct_native_target_preserves_distinct_integrated_assembler_state() -> Result<()> {
    let transcript = " /usr/bin/clang -cc1 -triple x86_64-linux-gnu -target-cpu znver2 -target-feature +avx2 a.c\n /usr/bin/clang -cc1as -triple x86_64-linux-gnu -target-cpu znver2 -target-feature -avx2 a.s";
    let resolved =
        direct_native_target_flags(transcript, CCompilerKind::Clang, &["-march=native".into()])?;
    assert_eq!(
        resolved.driver_flags()?,
        Some(ovec![
            "-march=znver2",
            "-Xclang",
            "-target-feature",
            "-Xclang",
            "+avx2",
            "-Xclangas",
            "-target-cpu",
            "-Xclangas",
            "znver2",
            "-Xclangas",
            "-target-feature",
            "-Xclangas",
            "-avx2"
        ])
    );
    resolved.verify(&resolved)?;
    Ok(())
}

#[cfg(all(test, feature = "dist-client", target_os = "linux"))]
#[test]
fn direct_native_target_verifies_linker_cpu_and_features() -> Result<()> {
    let original =
        " \"/usr/bin/ld.lld\" \"-plugin-opt=mcpu=znver2\" \"-mllvm\" \"-mattr=-avx2\" a.o";
    let resolved =
        direct_native_target_flags(original, CCompilerKind::Clang, &["-march=native".into()])?;
    assert_eq!(resolved.linker_target, ["mcpu=znver2", "mattr=-avx2"]);
    assert!(resolved.driver_flags()?.is_none());
    let changed = original.replace("znver2", "skylake");
    assert!(
        resolved
            .verify(&direct_native_target_flags(
                &changed,
                CCompilerKind::Clang,
                &["-march=native".into()]
            )?)
            .is_err()
    );
    Ok(())
}

#[cfg(all(
    test,
    feature = "dist-client",
    target_os = "linux",
    target_arch = "x86_64"
))]
#[test]
#[ignore = "requires installed native GCC and Clang"]
fn direct_native_target_preserves_caller_macros() -> Result<()> {
    let directory = tempfile::tempdir()?;
    fs::write(directory.path().join("a.c"), b"int a;\n")?;
    fs::write(directory.path().join("b.c"), b"int b;\n")?;
    let environment = std::env::vars_os().collect::<Vec<_>>();
    for (compiler, kind) in [
        ("/usr/bin/gcc", CCompilerKind::Gcc),
        ("/usr/bin/clang", CCompilerKind::Clang),
    ] {
        let compiler = Path::new(compiler);
        if !compiler.is_file() {
            continue;
        }
        let arguments = ["-S", "-march=native", "-mno-avx2", "a.c", "b.c"]
            .map(OsString::from)
            .to_vec();
        let lowered = lower_direct_native_target(
            compiler,
            arguments.clone(),
            directory.path(),
            &environment,
            kind,
        )?;
        assert!(!lowered.iter().any(|arg| is_native_codegen_arg(arg)));
        let query = |arguments: &[OsString]| -> Result<Vec<u8>> {
            let output = crate::compiler::process_command(compiler)
                .current_dir(directory.path())
                .env_clear()
                .envs(environment.iter().cloned())
                .args(["-E", "-dM", "-x", "c", "/dev/null"])
                .args(
                    arguments
                        .iter()
                        .filter(|arg| !matches!(arg.to_str(), Some("-S" | "a.c" | "b.c"))),
                )
                .output()?;
            ensure!(
                output.status.success(),
                "{}",
                String::from_utf8_lossy(&output.stderr)
            );
            let mut lines = output
                .stdout
                .split(|byte| *byte == b'\n')
                .map(<[u8]>::to_vec)
                .collect::<Vec<_>>();
            lines.sort_unstable();
            Ok(lines.join(&b'\n'))
        };
        assert_eq!(query(&lowered)?, query(&arguments)?, "{compiler:?}");
    }
    Ok(())
}

#[cfg(all(
    test,
    feature = "dist-client",
    target_os = "linux",
    target_arch = "x86_64"
))]
#[test]
#[ignore = "requires installed Clang with -Xclangas"]
fn direct_native_target_preserves_actual_assembler_state() -> Result<()> {
    let compiler = Path::new("/usr/bin/clang");
    if !compiler.is_file() {
        return Ok(());
    }
    let help = crate::compiler::process_command(compiler)
        .arg("--help-hidden")
        .output()?;
    if !String::from_utf8_lossy(&help.stdout).contains("-Xclangas") {
        return Ok(());
    }
    let directory = tempfile::tempdir()?;
    fs::write(directory.path().join("a.c"), b"int a;\n")?;
    fs::write(directory.path().join("a.s"), b".text\n")?;
    let environment = std::env::vars_os().collect::<Vec<_>>();
    for inputs in [vec!["a.s"], vec!["a.c", "a.s"]] {
        let args = ["-c", "-march=native", "-mno-avx2"]
            .into_iter()
            .chain(inputs)
            .map(OsString::from)
            .collect::<Vec<_>>();
        let lowered = lower_direct_native_target(
            compiler,
            args,
            directory.path(),
            &environment,
            CCompilerKind::Clang,
        )?;
        assert!(!lowered.iter().any(|arg| is_native_codegen_arg(arg)));
        assert!(lowered.iter().any(|arg| arg == "-Xclangas"));
    }
    Ok(())
}

#[cfg(all(
    test,
    feature = "dist-client",
    target_os = "linux",
    target_arch = "x86_64"
))]
#[test]
#[ignore = "requires installed native Clang"]
fn direct_native_target_preserves_actual_lto_linker_state() -> Result<()> {
    let compiler = Path::new("/usr/bin/clang");
    if !compiler.is_file() {
        return Ok(());
    }
    let directory = tempfile::tempdir()?;
    fs::write(directory.path().join("a.o"), [])?;
    let environment = std::env::vars_os().collect::<Vec<_>>();
    for options in [vec!["-march=native", "-mno-avx2"], vec!["-mtune=native"]] {
        let args = ["-flto", "a.o", "-o", "a.out"]
            .into_iter()
            .chain(options)
            .map(OsString::from)
            .collect::<Vec<_>>();
        let lowered = lower_direct_native_target(
            compiler,
            args,
            directory.path(),
            &environment,
            CCompilerKind::Clang,
        )?;
        assert!(!lowered.iter().any(|arg| is_native_codegen_arg(arg)));
    }
    Ok(())
}

/// The compiler driver must resolve the ISA in the *requested language*.
/// Probing C for C++ can change frontend options (or reject C++-only flags)
/// and then fingerprint a state different from the actual compilation.
/// For assembly/other modes with no C frontend, use a C frontend solely to
/// determine CPU codegen flags, not the syntax of the source.
pub(super) const fn native_probe_language(language: Language) -> &'static str {
    match language {
        Language::Cxx | Language::CxxHeader | Language::CxxPreprocessed | Language::CxxModule => {
            "c++"
        }
        Language::ObjectiveCxx
        | Language::ObjectiveCxxHeader
        | Language::ObjectiveCxxPreprocessed => "objective-c++",
        Language::ObjectiveC | Language::ObjectiveCHeader | Language::ObjectiveCPreprocessed => {
            "objective-c"
        }
        _ => "c",
    }
}

async fn native_codegen_resolution<T>(
    creator: &T,
    executable: &Path,
    parsed_args: &ParsedArguments,
    cwd: &Path,
    env_vars: &[(OsString, OsString)],
    kind: CCompilerKind,
) -> Result<Option<NativeCodegenResolution>>
where
    T: CommandCreatorSync,
{
    let native_args = native_codegen_args(parsed_args);
    if native_args.is_empty() {
        return Ok(None);
    }

    // Probe once using the entire ordered target-relevant driver argument
    // sequence, including any named CPU and feature masks interleaved with
    // native. The observed cc1 target state is the authoritative expansion.
    let arguments = [
        "-###",
        "-E",
        "-x",
        native_probe_language(parsed_args.language),
        "-",
    ]
    .map(OsString::from)
    .into_iter()
    .chain(parsed_args.common_args.iter().cloned())
    .chain(parsed_args.arch_args.iter().cloned())
    .collect::<Vec<_>>();
    #[cfg(all(
        feature = "dist-client",
        target_os = "linux",
        target_env = "gnu",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    {
        let executable = executable.to_owned();
        let environment = env_vars.to_vec();
        // The shared lowering routine supplies -### itself. Keep exactly
        // the synthetic frontend mode and the ordered caller target flags.
        let query = arguments[1..].to_vec();
        if let Some(flags) =
            super::preparation::blocking(&tokio::runtime::Handle::current(), move || {
                managed_target::lower(&executable, &query, &environment, kind)
            })
            .await??
        {
            return Ok(Some(native_codegen_fact(flags)));
        }
    }
    let output = super::compiler_query::CompilerQuery {
        executable,
        cwd,
        environment: env_vars,
        pool: &tokio::runtime::Handle::current(),
    }
    .run_checked(
        creator,
        arguments,
        Some(Vec::new()),
        super::compiler_query::Reuse::DriverInformation,
    )
    .await?;
    let mut driver_line = None;
    for record in super::driver_transcript::records(&output.stderr) {
        let record = record?;
        if record.kind != super::driver_transcript::RecordKind::Stage {
            continue;
        }
        let line = std::str::from_utf8(record.bytes)?;
        let args = shlex::split(line).context("unparseable compiler stage")?;
        if args
            .first()
            .is_some_and(|arg| is_native_driver_frontend(arg))
            || args
                .get(1)
                .is_some_and(|arg| matches!(arg.as_str(), "-cc1" | "-cc1as"))
        {
            driver_line.get_or_insert(line);
        }
    }
    let driver_line =
        driver_line.context("compiler did not expose a native CPU frontend expansion")?;
    let flags = native_driver_replacement(driver_line, kind, &native_args)?;
    Ok(Some(native_codegen_fact(flags)))
}

fn native_codegen_fact(flags: Vec<OsString>) -> NativeCodegenResolution {
    // The resolved effective CPU switches are the input. Driver transcript
    // paths, including -fdebug-compilation-dir, are not CPU information.
    let mut digest = CompilerKeyHasher::new();
    digest.update(b"sccache-native-target-resolution-v5\0");
    for flag in &flags {
        digest.delimiter(flag.as_encoded_bytes());
    }
    NativeCodegenResolution {
        fingerprint: digest.finish(),
        explicit_args: flags,
    }
}

impl ParsedArguments {
    pub fn output_pretty(&self) -> Cow<'_, str> {
        self.outputs
            .get("obj")
            .and_then(|o| o.path.file_name())
            .map_or(Cow::Borrowed("Unknown filename"), |s| s.to_string_lossy())
    }
}

#[cfg(all(feature = "dist-client", target_os = "linux"))]
struct SourceReplay {
    paths: super::discovery::DiscoveryPaths,
    stdin: Option<Arc<[u8]>>,
    prefix_maps: Option<pkg::SourcePrefixMaps>,
    projection: Option<super::canonical_native::ExecutionProjection>,
}

/// Retain only the payload the selected execution path actually consumes.
#[cfg(all(feature = "dist-client", target_os = "linux"))]
#[derive(Clone)]
enum CSourceInput {
    Replay {
        files: std::collections::BTreeSet<PathBuf>,
        directories: std::collections::BTreeSet<PathBuf>,
        stdin: Option<Arc<[u8]>>,
        prefix_maps: Option<pkg::SourcePrefixMaps>,
        projection: Option<super::canonical_native::ExecutionProjection>,
    },
    File {
        path: PathBuf,
        bytes: Vec<u8>,
        projection: Option<super::canonical_native::ExecutionProjection>,
    },
    Stdin(Arc<[u8]>),
    CanonicalAssembly(Vec<u8>),
    Probe(super::static_probe::Source),
}

#[cfg(all(feature = "dist-client", target_os = "linux"))]
impl CSourceInput {
    fn new(
        replay: Option<SourceReplay>,
        assembly: Option<Vec<u8>>,
        preprocessed: Vec<u8>,
        preprocessed_projection: Option<super::canonical_native::ExecutionProjection>,
        cwd: &Path,
        input: &Path,
    ) -> Self {
        match (replay, assembly) {
            (Some(replay), _) => Self::Replay {
                files: replay.paths.files,
                directories: replay.paths.directories,
                stdin: replay.stdin,
                prefix_maps: replay.prefix_maps,
                projection: replay.projection,
            },
            (None, Some(assembly)) => Self::CanonicalAssembly(assembly),
            (None, None) if input == Path::new("-") => Self::Stdin(preprocessed.into()),
            (None, None) => Self::File {
                path: cwd.join(input),
                bytes: preprocessed,
                projection: preprocessed_projection,
            },
        }
    }

    const fn projection(&self) -> Option<&super::canonical_native::ExecutionProjection> {
        match self {
            Self::Replay { projection, .. } | Self::File { projection, .. } => projection.as_ref(),
            _ => None,
        }
    }

    fn stdin(&self) -> Option<Arc<[u8]>> {
        match self {
            Self::Replay { stdin, .. } => stdin.clone(),
            Self::Stdin(bytes) => Some(Arc::clone(bytes)),
            Self::Probe(source) if source.original == Path::new("-") => Some(source.bytes.clone()),
            Self::File { .. } | Self::CanonicalAssembly(_) | Self::Probe(_) => None,
        }
    }
}

#[cfg(all(feature = "dist-client", target_os = "linux"))]
#[derive(Clone)]
struct EmptyTranslationUnitReplay {
    original_arguments: Vec<OsString>,
    original_key: ContentId,
    diagnostics: Vec<u8>,
}

/// A generic implementation of the `Compilation` trait for C/C++ compilers.
#[derive(Clone)]
struct CCompilation<I: CCompilerImpl> {
    parsed_args: ParsedArguments,
    eligibility: NativeEligibility,
    native_resolution: Option<NativeCodegenResolution>,
    #[cfg(all(feature = "dist-client", target_os = "linux"))]
    address_space: crate::build_runtime::AddressSpaceLayout,
    #[cfg(all(feature = "dist-client", target_os = "linux"))]
    relocate_native_object: bool,
    #[cfg(all(feature = "dist-client", target_os = "linux"))]
    relocate_split_dwarf: bool,
    #[cfg(all(feature = "dist-client", target_os = "linux"))]
    gcov_delivery: Option<Arc<super::artifact_relocation::gcov::CoverageDelivery>>,
    #[cfg(all(feature = "dist-client", target_os = "linux"))]
    source: CSourceInput,
    #[cfg(all(feature = "dist-client", target_os = "linux"))]
    known_executables: Option<HashSet<PathBuf>>,
    #[cfg(all(feature = "dist-client", target_os = "linux"))]
    empty_translation_unit: Option<EmptyTranslationUnitReplay>,
    executable: PathBuf,
    compiler: I,
    cwd: PathBuf,
    env_vars: Vec<(OsString, OsString)>,
}

#[cfg(all(feature = "dist-client", target_os = "linux"))]
pub(super) fn static_probe_compilation<I: CCompilerImpl>(
    compiler: I,
    executable: PathBuf,
    parsed_args: ParsedArguments,
    source: super::static_probe::Source,
    cwd: PathBuf,
    env_vars: Vec<(OsString, OsString)>,
) -> Box<dyn Compilation> {
    let relocate_native_object = super::canonical_native::relocatable_object(&parsed_args);
    Box::new(CCompilation {
        parsed_args,
        eligibility: NativeEligibility::Ready,
        native_resolution: None,
        address_space: crate::build_runtime::AddressSpaceLayout::Inherited,
        relocate_native_object,
        relocate_split_dwarf: false,
        gcov_delivery: None,
        source: CSourceInput::Probe(source),
        known_executables: Some(HashSet::new()),
        empty_translation_unit: None,
        executable,
        compiler,
        cwd,
        env_vars,
    })
}

/// Supported C compilers.
#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub enum CCompilerKind {
    /// GCC
    Gcc,
    /// clang
    Clang,
    /// Diab
    Diab,
    /// Microsoft Visual C++
    Msvc,
    /// NVIDIA CUDA compiler
    Nvcc,
    /// NVIDIA CUDA front-end
    CudaFE,
    /// NVIDIA CUDA optimizer and PTX generator
    Cicc,
    /// NVIDIA CUDA PTX assembler
    Ptxas,
    /// NVIDIA hpc c, c++ compiler
    Nvhpc,
    /// Tasking VX
    TaskingVX,
}

impl CCompilerKind {
    pub(crate) const ALL: [Self; 10] = [
        Self::Gcc,
        Self::Clang,
        Self::Diab,
        Self::Msvc,
        Self::Nvcc,
        Self::CudaFE,
        Self::Cicc,
        Self::Ptxas,
        Self::Nvhpc,
        Self::TaskingVX,
    ];
}

/// Line markers are part of the executable preprocessed input contract.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum PreprocessMode {
    PreserveSourceLocations,
    NormalizeForKey,
}

impl PreprocessMode {
    pub(super) const fn preserves_locations(self, profile_generate: bool) -> bool {
        matches!(self, Self::PreserveSourceLocations) || profile_generate
    }
}

pub struct CPreprocessContext<'a, T> {
    pub stdin: Option<&'a [u8]>,
    pub creator: &'a T,
    pub executable: &'a Path,
    pub parsed_args: &'a ParsedArguments,
    pub cwd: &'a Path,
    pub env_vars: &'a [(OsString, OsString)],
    pub(super) mode: PreprocessMode,
}

pub struct CCompileContext<'a> {
    pub path_transformer: &'a mut dist::PathTransformer,
    pub executable: &'a Path,
    pub parsed_args: &'a ParsedArguments,
    pub cwd: &'a Path,
    pub env_vars: &'a [(OsString, OsString)],
    pub native_resolution: Option<&'a NativeCodegenResolution>,
    pub native_source: bool,
}

/// An interface to a specific C compiler.
#[async_trait]
pub trait CCompilerImpl: Clone + fmt::Debug + Send + Sync + 'static {
    /// Return the kind of compiler.
    fn kind(&self) -> CCompilerKind;
    /// Return true iff this is g++ or clang++.
    fn plusplus(&self) -> bool;
    /// Return the compiler version reported by the compiler executable.
    fn version(&self) -> Option<String>;
    /// Return the identity of the assembler the compiler would run, when it
    /// runs one at all.
    fn assembler_digest(&self) -> Option<ContentId> {
        None
    }
    /// Capture the effective driver argv once, before choosing a planner.
    ///
    /// # Errors
    /// Returns an error when the compiler response-file closure cannot be
    /// read or interpreted with its established dialect.
    fn prepare_arguments<'a>(
        &self,
        arguments: &'a [OsString],
        cwd: &Path,
    ) -> Result<Cow<'a, [OsString]>> {
        use super::response_files::{Dialect, expand_driver_arguments};
        if !arguments
            .iter()
            .any(|arg| arg.as_encoded_bytes().starts_with(b"@") && arg.len() > 1)
        {
            return Ok(Cow::Borrowed(arguments));
        }
        let dialect = match self.kind() {
            CCompilerKind::Gcc => Dialect::gcc(self.version().as_deref()),
            CCompilerKind::Clang => Dialect::clang(arguments, false),
            _ => return Ok(Cow::Borrowed(arguments)),
        };
        expand_driver_arguments(arguments, cwd, dialect)
    }

    /// Parse the same argument snapshot that the driver planner will execute.
    fn parse_prepared_arguments(
        &self,
        arguments: &[OsString],
        cwd: &Path,
        env_vars: &[(OsString, OsString)],
    ) -> CompilerArguments<ParsedArguments>;

    #[cfg(test)]
    fn parse_arguments(
        &self,
        arguments: &[OsString],
        cwd: &Path,
        env_vars: &[(OsString, OsString)],
    ) -> CompilerArguments<ParsedArguments> {
        let arguments = match self.prepare_arguments(arguments, cwd) {
            Ok(arguments) => arguments,
            Err(error) => return CompilerArguments::CannotCache("@", Some(error.to_string())),
        };
        self.parse_prepared_arguments(&arguments, cwd, env_vars)
    }
    /// Clang-CL's include-report prefix, when native source replay is supported.
    #[cfg(all(feature = "dist-client", target_os = "linux"))]
    fn clang_cl_includes_prefix(&self) -> Option<&str> {
        None
    }
    /// Native executable packaging follows the implementation, not driver syntax.
    #[cfg(all(feature = "dist-client", target_os = "linux"))]
    fn native_toolchain_kind(&self) -> CCompilerKind {
        self.kind()
    }
    /// Run the C preprocessor with the specified set of arguments.
    async fn preprocess<T>(&self, context: CPreprocessContext<'_, T>) -> Result<process::Output>
    where
        T: CommandCreatorSync;
    /// Generate a command that can be used to invoke the C compiler to perform
    /// the compilation.
    fn generate_native_command(
        &self,
        context: CCompileContext<'_>,
    ) -> Result<crate::compiler::NativeCommand>;
}

impl<I> CCompiler<I>
where
    I: CCompilerImpl,
{
    pub async fn new(
        compiler: I,
        executable: PathBuf,
        pool: &tokio::runtime::Handle,
        discovery: &CompilerDiscovery,
    ) -> Result<Self> {
        let digest = discovery.hash_toolchain_file(&executable, pool).await?;

        #[cfg(all(feature = "dist-client", target_os = "linux"))]
        let script_driver =
            crate::build_runtime::executable::script_interpreter(&executable)?.is_some();

        Ok(Self::with_identity(
            compiler,
            executable,
            digest,
            #[cfg(all(feature = "dist-client", target_os = "linux"))]
            script_driver,
        ))
    }

    pub(super) fn with_identity(
        compiler: I,
        executable: PathBuf,
        digest: ContentId,
        #[cfg(all(feature = "dist-client", target_os = "linux"))] script_driver: bool,
    ) -> Self {
        Self {
            executable,
            #[cfg(all(
                feature = "dist-client",
                target_os = "linux",
                target_env = "gnu",
                any(target_arch = "x86_64", target_arch = "aarch64")
            ))]
            raw_executable_digest: digest,
            executable_digest: compiler.version().map_or(digest, |version| {
                let mut m = CompilerKeyHasher::new();
                m.update(digest.as_bytes());
                m.update(version.as_bytes());
                m.finish()
            }),
            #[cfg(all(feature = "dist-client", target_os = "linux"))]
            script_driver,
            compiler,
        }
    }

    fn extract_rocm_arg(args: &ParsedArguments, flag: &str) -> Option<PathBuf> {
        args.common_args.iter().find_map(|arg| match arg.to_str() {
            Some(sarg) if sarg.starts_with(flag) => {
                Some(PathBuf::from(sarg[arg.len()..].to_string()))
            }
            _ => None,
        })
    }

    fn extract_rocm_env(env_vars: &[(OsString, OsString)], name: &str) -> Option<PathBuf> {
        env_vars.iter().find_map(|(k, v)| match v.to_str() {
            Some(path) if k == name => Some(PathBuf::from(path.to_string())),
            _ => None,
        })
    }

    // See https://clang.llvm.org/docs/HIPSupport.html for details regarding the
    // order in which the environment variables and command-line arguments control the
    // directory to search for bitcode libraries.
    fn search_hip_device_libs(
        args: &ParsedArguments,
        env_vars: &[(OsString, OsString)],
    ) -> Vec<PathBuf> {
        let rocm_path_arg: Option<PathBuf> = Self::extract_rocm_arg(args, "--rocm-path=");
        let hip_device_lib_path_arg: Option<PathBuf> =
            Self::extract_rocm_arg(args, "--hip-device-lib-path=");
        let rocm_path_env: Option<PathBuf> = Self::extract_rocm_env(env_vars, "ROCM_PATH");
        let hip_device_lib_path_env: Option<PathBuf> =
            Self::extract_rocm_env(env_vars, "HIP_DEVICE_LIB_PATH");

        let hip_device_lib_path: PathBuf = hip_device_lib_path_arg
            .or(hip_device_lib_path_env)
            .or_else(|| rocm_path_arg.map(|path| path.join("amdgcn").join("bitcode")))
            .or_else(|| rocm_path_env.map(|path| path.join("amdgcn").join("bitcode")))
            // This is the default location in official AMD packages and containers.
            .unwrap_or_else(|| PathBuf::from("/opt/rocm/amdgcn/bitcode"));

        hip_device_lib_path.read_dir().ok().map_or_default(|f| {
            let mut device_libs = f
                .flatten()
                .filter(|f| f.path().extension().is_some_and(|ext| ext == "bc"))
                .map(|f| f.path())
                .collect::<Vec<_>>();
            device_libs.sort_unstable();
            device_libs
        })
    }
}

// GCC accepts a dependency operand across forwarding wrappers. Clang
// translates a comma -MD/-MMD pair at driver level; other forwarded
// dependency options reach its frontend. The original argv is never
// reconstructed, so driver-specific target and sidecar behavior survives.
fn dependency_forwarding_only(kind: CCompilerKind, forwarded: &[(OsString, bool)]) -> bool {
    use super::gcc::{ForwardedDependencyOption, forwarded_dependency_option};
    let gcc = kind == CCompilerKind::Gcc;
    let mut operand = None;
    for (value, comma) in forwarded {
        let bytes = value.as_encoded_bytes();
        let mut tokens = bytes.split(|&byte| *comma && byte == b',');
        let mut first = true;
        while let Some(token) = tokens.next() {
            if let Some(accept_option_like) = operand.take() {
                // A response file can be expanded before a frontend sees
                // the operand, and an ambiguous option must not become
                // an unclassified frontend switch.
                if token.is_empty()
                    || token.starts_with(b"@")
                    || (!accept_option_like && token.starts_with(b"-") && token != b"-")
                {
                    return false;
                }
            } else {
                match forwarded_dependency_option(token, gcc, *comma) {
                    Some(ForwardedDependencyOption::Flag) => {}
                    Some(ForwardedDependencyOption::Operand) => {
                        operand = Some(
                            (gcc && token != b"-dependency-file")
                                || (!gcc && matches!(token, b"-MT" | b"-MQ" | b"-dependency-file"))
                                || (!gcc
                                    && *comma
                                    && first
                                    && matches!(token, b"-MD" | b"-MMD")
                                    && tokens.clone().count() == 1),
                        );
                    }
                    None => return false,
                }
            }
            first = false;
        }
    }
    operand.is_none()
}

// Driver version probes may include target selectors but must not contain
// input files, stdin, forwarded options or options with unrelated operands.
fn is_version_probe(args: &[OsString]) -> bool {
    let mut args = args.iter();
    let mut version = false;
    while let Some(arg) = args.next() {
        let bytes = arg.as_encoded_bytes();
        match bytes {
            b"--version" | b"-v" | b"-V" | b"-qversion" | b"-version" => version = true,
            b"-m32" | b"-m64" | b"-mx32" => (),
            b"-target" | b"--target" | b"--sysroot" | b"-arch" => {
                if !args.next().is_some_and(|value| {
                    let bytes = value.as_encoded_bytes();
                    !bytes.is_empty() && !bytes.starts_with(b"-") && !bytes.starts_with(b"@")
                }) {
                    return false;
                }
            }
            _ if [
                b"--target=".as_slice(),
                b"--sysroot=",
                b"-march=",
                b"-mcpu=",
                b"-mtune=",
            ]
            .iter()
            .any(|prefix| {
                bytes
                    .strip_prefix(*prefix)
                    .is_some_and(|value| !value.is_empty())
            }) => {}
            _ => return false,
        }
    }
    version
}

/// Semantic role of an explicit terminal driver option. The spelling is
/// never rewritten in the executed command: aliases can differ in diagnostics.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum DriverQueryOption {
    Scalar,
    Builtin,
    Search,
    DryRun,
    Help,
    Version,
}

#[cfg(all(feature = "dist-client", target_os = "linux"))]
impl DriverQueryOption {
    /// These queries exit before consuming the compilation output operand.
    pub(super) const fn ignores_output(self) -> bool {
        matches!(
            self,
            Self::Scalar | Self::Builtin | Self::Search | Self::DryRun
        )
    }

    pub(super) const fn caller_dependent(self) -> bool {
        matches!(self, Self::Search | Self::DryRun)
    }
}

/// GCC's common.opt declares both single- and double-dash print options.
/// Keep the driver grammar shared by early dispatch, query planning, and
/// cache scope selection; do not mistake arbitrary -dump* options for queries.
pub(super) fn driver_query_option(kind: CCompilerKind, flag: &[u8]) -> Option<DriverQueryOption> {
    use DriverQueryOption::{Builtin, DryRun, Help, Scalar, Search, Version};
    if !matches!(kind, CCompilerKind::Gcc | CCompilerKind::Clang) {
        return None;
    }
    let print = flag
        .strip_prefix(b"-print-")
        .or_else(|| flag.strip_prefix(b"--print-"));
    if let Some(print) = print {
        // Not every -print-* option is terminal (Clang's -print-ivar-layout
        // is a frontend debug flag). Classify the driver information family,
        // not arbitrary prefix matches.
        return match print {
            b"multi-directory"
            | b"multi-lib"
            | b"multi-os-directory"
            | b"multiarch"
            | b"autofdo-gcov-version"
            | b"target-triple"
            | b"effective-triple"
            | b"supported-cpus"
            | b"supported-extensions"
            | b"enabled-extensions"
            | b"targets"
            | b"diagnostic-options"
            | b"diagnostic-categories"
            | b"multi-flags-experimental" => Some(Builtin),
            b"file-name"
            | b"prog-name"
            | b"libgcc-file-name"
            | b"search-dirs"
            | b"sysroot"
            | b"sysroot-headers-suffix"
            | b"runtime-dir"
            | b"resource-dir"
            | b"cxx-stdlib"
            | b"cxx-stdlib-include-dirs"
            | b"library-module-manifest-path"
            | b"rocm-search-dirs" => Some(Search),
            value if value.starts_with(b"file-name=") || value.starts_with(b"prog-name=") => {
                Some(Search)
            }
            _ => None,
        };
    }
    Some(match flag {
        b"-dumpmachine" | b"-dumpversion" | b"-dumpfullversion" => Scalar,
        b"-dumpspecs" if kind == CCompilerKind::Gcc => Builtin,
        b"-###" => DryRun,
        b"--version" => Version,
        b"--help" | b"-help" | b"--help-hidden" | b"-help-hidden" | b"--target-help" => Help,
        value if value.starts_with(b"--help=") => Help,
        b"-fhelp" | b"-ftarget-help" if kind == CCompilerKind::Gcc => Help,
        value if kind == CCompilerKind::Gcc && value.starts_with(b"-fhelp=") => Help,
        b"-fversion" if kind == CCompilerKind::Gcc => Version,
        value if kind == CCompilerKind::Gcc && value.starts_with(b"--completion=") => Builtin,
        _ => return None,
    })
}

/// Recognize explicit no-codegen driver queries before the compilation
/// parser rejects them. Parse option operands, so an output filename or
/// a forwarded option named "-E" is not mistaken for preprocessing.
pub(super) fn is_driver_query(kind: CCompilerKind, args: &[OsString]) -> bool {
    use super::{
        args::{ArgsIter, Argument},
        clang,
        gcc::{self, ArgData},
    };
    if matches!(kind, CCompilerKind::Gcc | CCompilerKind::Clang) && is_version_probe(args) {
        return true;
    }
    if args.len() == 1 {
        let arg = args[0].to_string_lossy();
        if matches!(kind, CCompilerKind::Gcc | CCompilerKind::Clang) {
            return driver_query_option(kind, args[0].as_encoded_bytes()).is_some();
        }
        // Other driver grammars keep their existing single-option contract.
        return matches!(
            arg.as_ref(),
            "--version" | "-v" | "--help" | "-dumpmachine" | "-dumpversion" | "-dumpfullversion"
        ) || arg.starts_with("-print-")
            || arg.starts_with("--help=");
    }
    if !matches!(kind, CCompilerKind::Gcc | CCompilerKind::Clang)
        || args
            .iter()
            .any(|arg| arg.as_encoded_bytes().starts_with(b"@"))
    {
        return false;
    }
    let mut query = false;
    let mut preprocessing = false;
    let mut dependency_forwarding = Vec::new();
    for arg in ArgsIter::new(args.iter().cloned(), (gcc::ARGS, clang::ARGS)).with_double_dashes() {
        let Ok(arg) = arg else {
            return false;
        };
        if let Argument::WithValue(
            flag @ ("-Wp" | "-Xpreprocessor"),
            ArgData::PreprocessorArgument(value),
            _,
        ) = arg
        {
            dependency_forwarding.push((value, flag == "-Wp"));
            continue;
        }
        let bytes = arg.flag_or_raw().as_encoded_bytes();
        // These options allow an invocation to select a different frontend,
        // rewrite driver arguments or run an arbitrary compiler plugin.
        if [
            b"-Xclang".as_slice(),
            b"-Xpreprocessor",
            b"-Wp,",
            b"-fplugin",
            b"-fpass-plugin",
            b"-wrapper",
            b"-specs",
            b"--specs",
            b"-cc1",
            b"-cc1as",
            b"-load",
            b"-add-plugin",
        ]
        .iter()
        .any(|prefix| bytes.starts_with(prefix))
            && !matches!(&arg, Argument::Raw(_))
        {
            return false;
        }
        match arg {
            Argument::Flag("-E" | "-M" | "-MM", _) => preprocessing = true,
            _ if !matches!(&arg, Argument::Raw(_))
                && driver_query_option(kind, bytes).is_some() =>
            {
                query = true;
            }
            _ => {}
        }
    }
    if preprocessing {
        dependency_forwarding_only(kind, &dependency_forwarding)
    } else {
        query && dependency_forwarding.is_empty()
    }
}

// A forwarded assembler version query is still a driver action. Run the
// actual selected assembler on the worker, but discover the output contract
// from its stages rather than assuming every -c invocation produces an object.
#[cfg(all(feature = "dist-client", target_os = "linux"))]
fn assembler_information_query(arguments: &[OsString]) -> bool {
    use super::{
        args::{ArgsIter, Argument},
        clang,
        gcc::{self, ArgData},
    };
    let mut forwarded = Vec::new();
    for arg in
        ArgsIter::new(arguments.iter().cloned(), (gcc::ARGS, clang::ARGS)).with_double_dashes()
    {
        let Ok(arg) = arg else { return false };
        match arg {
            Argument::UnknownFlag(flag) => {
                if let Some(payload) = flag.as_encoded_bytes().strip_prefix(b"-Wa,") {
                    use std::os::unix::ffi::OsStringExt as _;
                    forwarded.extend(
                        payload
                            .split(|&byte| byte == b',')
                            .map(|part| OsString::from_vec(part.to_vec())),
                    );
                }
            }
            Argument::WithValue("-Xassembler", ArgData::PassThrough(value), _) => {
                forwarded.push(value);
            }
            _ => {}
        }
    }
    gcc::assembler_information_query(forwarded.iter().map(OsString::as_os_str))
}

#[cfg(all(test, feature = "dist-client", target_os = "linux"))]
#[test]
fn forwarded_assembler_queries_distinguish_operands() {
    let query = |args: &[&str]| {
        assembler_information_query(&args.iter().map(OsString::from).collect::<Vec<_>>())
    };
    assert!(query(&["-Wa,--version", "-c", "probe.S"]));
    assert!(query(&["-Xassembler", "--help", "-c", "probe.S"]));
    assert!(!query(&["-Wa,-o,--version", "-c", "probe.S"]));
    assert!(!query(&[
        "-Xassembler",
        "-o",
        "-Xassembler",
        "--version",
        "-c",
        "probe.S"
    ]));
    assert!(!query(&["-o", "-Wa,--version", "probe.c"]));
}

/// Actions whose original driver phase, output naming or positional language
/// semantics cannot be represented by the single-object compiler contract.
#[cfg(all(feature = "dist-client", target_os = "linux"))]
fn requires_exact_driver(arguments: &[OsString]) -> bool {
    use super::{
        args::{ArgsIter, Argument},
        clang,
        gcc::{self, ArgData},
    };
    let mut inputs = 0;
    let mut architecture = None;
    let mut implicit_language = true;
    for arg in
        ArgsIter::new(arguments.iter().cloned(), (gcc::ARGS, clang::ARGS)).with_double_dashes()
    {
        let Ok(arg) = arg else { return false };
        match &arg {
            Argument::WithValue(_, ArgData::Arch(arch), _) => {
                if architecture
                    .as_ref()
                    .is_some_and(|previous| previous != arch)
                {
                    return true;
                }
                architecture = Some(arch.clone());
            }
            Argument::Raw(path) if path != "--" => {
                inputs += 1;
                // Clang's IR inputs are compiler stages, not C source.
                // Keep the actual driver plan and its exact input closure.
                if implicit_language
                    && Path::new(path)
                        .extension()
                        .is_some_and(|ext| ext == "bc" || ext == "ll")
                {
                    return true;
                }
            }
            Argument::Flag(_, ArgData::StdinInput) => inputs += 1,
            Argument::WithValue(_, ArgData::Output(path), _) if path == Path::new("-") => {
                return true;
            }
            Argument::WithValue(_, ArgData::Language(language), _)
                if inputs != 0
                    || language == "none"
                    || language == "ir"
                    || language == "cpp-output"
                    || language.as_encoded_bytes().ends_with(b"-cpp-output") =>
            {
                return true;
            }
            Argument::WithValue(_, ArgData::Language(_), _) => {
                implicit_language = false;
            }
            _ => {}
        }
        let name = match &arg {
            Argument::UnknownFlag(flag) => flag.as_os_str(),
            Argument::Flag(flag, _) | Argument::WithValue(flag, _, _) => OsStr::new(flag),
            Argument::Raw(_) => continue,
        };
        if matches!(
            name.to_str(),
            Some(
                "-S" | "-fsyntax-only"
                    | "-save-temps"
                    | "-save-temps=cwd"
                    | "-save-temps=obj"
                    | "--save-temps"
                    | "--save-temps=cwd"
                    | "--save-temps=obj"
            )
        ) {
            return true;
        }
    }
    inputs > 1
}

#[cfg(all(test, feature = "dist-client", target_os = "linux"))]
#[test]
fn prepared_response_snapshot_survives_source_removal_and_keeps_driver_dialect() -> Result<()> {
    use super::gcc::Gcc;
    let directory = tempfile::tempdir()?;
    let cwd = directory.path();
    let response = cwd.join("args.rsp");
    fs::write(&response, br"-c '-DVALUE=c\d' sample.c -o result.o")?;
    let raw = [OsString::from("@args.rsp")];
    let compiler = Gcc {
        gplusplus: false,
        version: Some("16.2.1".into()),
        assembler_digest: None,
    };
    let prepared = compiler.prepare_arguments(&raw, cwd)?;
    fs::remove_file(response)?;
    let CompilerArguments::Ok(parsed) = compiler.parse_prepared_arguments(&prepared, cwd, &[])
    else {
        bail!("prepared GCC invocation was not parsed");
    };
    assert_eq!(parsed.preprocessor_args, [OsString::from(r"-DVALUE=c\d")]);
    assert_eq!(parsed.outputs["obj"].path, Path::new("result.o"));
    assert!(!requires_exact_driver(&prepared));
    assert!(!assembler_information_query(&prepared));
    Ok(())
}

#[cfg(all(test, feature = "dist-client", target_os = "linux"))]
#[test]
fn exact_driver_routes_phase_and_stream_operands() {
    let exact =
        |args: &[&str]| requires_exact_driver(&args.iter().map(OsString::from).collect::<Vec<_>>());
    for args in [
        &["-c", "-o", "-", "probe.c"][..],
        &["-S", "-c", "probe.c"],
        &["-fsyntax-only", "probe.c"],
        &["-save-temps=obj", "-c", "probe.c"],
        &["-c", "a.c", "b.c"],
        &["-x", "none", "-c", "probe.c"],
        &["-c", "probe.c", "-x", "c++"],
        &["-x", "cpp-output", "-c", "probe.i"],
        &["-arch", "arm64", "-arch", "x86_64", "-c", "probe.c"],
    ] {
        assert!(exact(args), "{args:?}");
    }
    for args in [
        &["-c", "-x", "c", "/dev/null", "-o", "probe.o"][..],
        &["-c", "-o", "-S", "probe.c"],
        &["-c", "-include", "header.h", "probe.c"],
        &["-c", "--", "-S"],
    ] {
        assert!(!exact(args), "{args:?}");
    }
}

impl<T: CommandCreatorSync, I: CCompilerImpl> Compiler<T> for CCompiler<I> {
    fn kind(&self) -> CompilerKind {
        CompilerKind::C(self.compiler.kind())
    }
    fn parse_arguments(
        &self,
        arguments: &[OsString],
        cwd: &Path,
        env_vars: &[(OsString, OsString)],
    ) -> CompilerArguments<Box<dyn CompilerHasher<T> + 'static>> {
        let kind = self.compiler.kind();
        if is_driver_query(kind, arguments) {
            return CompilerArguments::NotCompilation;
        }
        let prepared = match self.compiler.prepare_arguments(arguments, cwd) {
            Ok(arguments) => arguments,
            Err(error) => return CompilerArguments::CannotCache("@", Some(error.to_string())),
        };
        let arguments = prepared.as_ref();
        let parsed = self
            .compiler
            .parse_prepared_arguments(arguments, cwd, env_vars);
        #[cfg(all(feature = "dist-client", target_os = "linux"))]
        if matches!(
            self.compiler.kind(),
            CCompilerKind::Gcc | CCompilerKind::Clang
        ) && (self.script_driver
            || matches!(parsed, CompilerArguments::NotCompilation)
            || super::native::direct_link::requires_auxiliary_driver(arguments)
            || assembler_information_query(arguments)
            || requires_exact_driver(arguments)
            || (kind == CCompilerKind::Gcc && super::gcc::requires_module_driver(arguments))
            || matches!(&parsed, CompilerArguments::Ok(args) if
                    matches!(args.language, Language::Assembler | Language::AssemblerToPreprocess)
                        && args.common_args.iter().any(|arg| is_native_codegen_arg(arg))))
        {
            return CompilerArguments::Ok(Box::new(super::native::direct_link::LinkHasher::new(
                self.executable.clone(),
                arguments,
                self.compiler.plusplus(),
                kind,
            )));
        }
        match parsed {
            CompilerArguments::Ok(mut args) => {
                // Handle SCCACHE_EXTRAFILES
                for (k, v) in env_vars {
                    if k.as_os_str() == OsStr::new("SCCACHE_EXTRAFILES") {
                        args.extra_hash_files.extend(std::env::split_paths(&v));
                    }
                }

                // Handle cache invalidation for the ROCm device bitcode libraries. Every HIP
                // object links in some LLVM bitcode libraries (.bc files), so in some sense
                // every HIP object compilation has an direct dependency on those bitcode
                // libraries.
                //
                // The bitcode libraries are unlikely to change **except** when a ROCm version
                // changes, so for correctness we should take these bitcode libraries into
                // account by adding them to `extra_hash_files`.
                //
                // In reality, not every available bitcode library is needed, but that is
                // too much to handle on our side so we just hash every bitcode library we find.
                if args.language == Language::Hip {
                    args.extra_hash_files
                        .extend(Self::search_hip_device_libs(&args, env_vars));
                }

                CompilerArguments::Ok(Box::new(CCompilerHasher {
                    parsed_args: args,
                    #[cfg(all(feature = "dist-client", target_os = "linux"))]
                    original_arguments: arguments.to_vec(),
                    stdin: None,
                    executable: self.executable.clone(),
                    executable_digest: self.executable_digest,
                    #[cfg(all(
                        feature = "dist-client",
                        target_os = "linux",
                        target_env = "gnu",
                        any(target_arch = "x86_64", target_arch = "aarch64")
                    ))]
                    raw_executable_digest: self.raw_executable_digest,
                    compiler: self.compiler.clone(),
                }))
            }
            CompilerArguments::CannotCache(why, extra_info) => {
                CompilerArguments::CannotCache(why, extra_info)
            }
            CompilerArguments::NotCompilation => CompilerArguments::NotCompilation,
        }
    }

    fn box_clone(&self) -> Box<dyn Compiler<T>> {
        Box::new((*self).clone())
    }
}

#[async_trait]
impl<T, I> CompilerHasher<T> for CCompilerHasher<I>
where
    T: CommandCreatorSync,
    I: CCompilerImpl,
{
    #[cfg(all(
        feature = "dist-client",
        target_os = "linux",
        target_env = "gnu",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    fn supports_launcher_lowering(&self) -> bool {
        matches!(
            self.compiler.kind(),
            CCompilerKind::Gcc | CCompilerKind::Clang
        )
    }

    fn requires_stdin(&self) -> bool {
        matches!(
            self.compiler.kind(),
            CCompilerKind::Gcc | CCompilerKind::Clang
        ) && self.parsed_args.input == Path::new("-")
    }

    fn set_stdin(&mut self, input: Option<Vec<u8>>) -> Result<()> {
        anyhow::ensure!(
            input.is_some() == <Self as CompilerHasher<T>>::requires_stdin(self),
            "missing or unexpected C/C++ stdin"
        );
        self.stdin = input.map(Arc::from);
        Ok(())
    }

    #[cfg(all(
        feature = "dist-client",
        target_os = "linux",
        target_env = "gnu",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    async fn try_static_probe(
        &mut self,
        context: &GenerateHashKeyContext<'_, T>,
    ) -> Result<Option<(ContentId, process::Output)>> {
        use super::static_probe_artifact::{Candidate, synthesize};
        if self.compiler.kind() != CCompilerKind::Gcc {
            return Ok(None);
        }
        let Some(candidate) = Candidate::from_parsed(&self.parsed_args, &self.original_arguments)
        else {
            return Ok(None);
        };
        let native = match &context.intent {
            DiscoveryIntent::Native(native) => native,
            #[cfg(test)]
            _ => return Ok(None),
        };
        let Some(managed) = native.managed_environment()? else {
            return Ok(None);
        };
        let executable = self.executable.clone();
        let digest = self.raw_executable_digest;
        let cwd = context.cwd.clone();
        let stdin = self.stdin.clone();
        let environment = context.env_vars.clone();
        super::preparation::blocking(context.pool, move || {
            // Profile or input observation problems decline the optimization.
            // No output is published until staging and witness validation succeed.
            match synthesize(
                &managed,
                &executable,
                digest,
                &cwd,
                candidate,
                stdin.as_deref(),
                &environment,
            ) {
                Ok(result) => Ok(result),
                Err(error) => {
                    debug!("static object admission unavailable: {error:#}");
                    Ok(None)
                }
            }
        })
        .await?
    }

    #[expect(
        clippy::too_many_lines,
        reason = "cache-key construction is an ordered pipeline; keeping hashing and preprocessing decisions contiguous makes key changes auditable"
    )]
    async fn generate_hash_key(
        &mut self,
        context: GenerateHashKeyContext<'_, T>,
    ) -> Result<HashResult> {
        #[cfg(all(feature = "dist-client", target_os = "linux"))]
        let native = match &context.intent {
            DiscoveryIntent::Native(preparation) => Some(preparation.clone()),
            #[cfg(test)]
            DiscoveryIntent::PlanFixture | DiscoveryIntent::KeyOnly => None,
        };
        #[cfg(all(feature = "dist-client", target_os = "linux"))]
        let native_identity = native.is_some();
        #[cfg(not(all(feature = "dist-client", target_os = "linux")))]
        let native_identity = false;
        if let Some(version) = self.compiler.version() {
            crate::server::activity::compiler_details(&version, "", "");
        }
        let GenerateHashKeyContext {
            intent,
            creator,
            cwd,
            mut env_vars,
            pool,
            session,
            ..
        } = context;
        // CL options are already present in the parsed action. They must not
        // change toolchain probes or be reapplied by the worker.
        if self.compiler.kind() == CCompilerKind::Msvc {
            env_vars.retain(|(name, _)| !super::msvc::cl_environment_name(name));
        }
        #[cfg(all(feature = "dist-client", target_os = "linux"))]
        let original_environment = native_identity.then(|| env_vars.clone());
        let env_vars = if native_identity {
            super::c_driver_environment::normalize(
                creator,
                &self.executable,
                self.compiler.kind(),
                &self.parsed_args,
                &cwd,
                env_vars,
            )
            .await?
        } else {
            env_vars
        };
        #[cfg(all(feature = "dist-client", target_os = "linux"))]
        let env_vars = if native_identity
            && matches!(
                self.compiler.kind(),
                CCompilerKind::Gcc | CCompilerKind::Clang
            ) {
            super::c_driver_environment::link_environment(&self.original_arguments, env_vars, false)
        } else if native_identity && self.compiler.clang_cl_includes_prefix().is_some() {
            let opaque = [
                &self.parsed_args.preprocessor_args,
                &self.parsed_args.common_args,
                &self.parsed_args.arch_args,
            ]
            .iter()
            .any(|args| super::c_driver_environment::opaque_driver_extension(args));
            super::c_driver_environment::clang_cl_environment(
                &self.original_arguments,
                env_vars,
                opaque,
            )
        } else {
            env_vars
        };
        let mut parsed_args = self.parsed_args.clone();
        if native_identity {
            super::c_reproducibility::normalize_metadata_options(
                self.compiler.kind(),
                self.compiler.version().as_deref(),
                &mut parsed_args,
                &env_vars,
            );
        }
        #[cfg(all(feature = "dist-client", target_os = "linux"))]
        if native_identity
            && matches!(
                self.compiler.kind(),
                CCompilerKind::Gcc | CCompilerKind::Clang
            )
            && matches!(
                parsed_args.language,
                Language::C | Language::Cxx | Language::ObjectiveC | Language::ObjectiveCxx
            )
            && !super::canonical_native::observes_invocation(&parsed_args)
            && !super::c_driver_environment::opaque_driver_extension(&self.original_arguments)
            && !self
                .original_arguments
                .iter()
                .any(|arg| arg == "-Xclang" || arg.as_encoded_bytes().starts_with(b"-Xclang="))
            && !env_vars.iter().any(|(name, value)| {
                matches!(
                    name.to_str(),
                    Some("CCC_OVERRIDE_OPTIONS" | "GCC_EXEC_PREFIX" | "COMPILER_PATH")
                ) && !value.is_empty()
            })
            && validate_automatic_c_toolchain(&self.executable, &env_vars).is_ok()
        {
            parsed_args.common_args = super::gcc::canonical_scalar_options(
                &parsed_args.common_args,
                self.compiler.kind(),
            )?;
        }
        #[cfg(all(feature = "dist-client", target_os = "linux"))]
        if let Some(preparation) = &native
            && !super::c_driver_environment::opaque_driver_extension(&self.original_arguments)
            && let Some(source) = super::static_probe::capture(
                self.compiler.kind(),
                &parsed_args,
                &cwd,
                self.stdin.as_ref(),
                &env_vars,
            )
            && let Some(generation) = preparation.managed_compiler(&self.executable)?
            && preparation
                .qualify_static_probe(
                    &self.executable,
                    &cwd,
                    &parsed_args,
                    &source,
                    &env_vars,
                    pool,
                )
                .await?
        {
            // The input is actual source, not a guessed preprocessed stream.
            // No local compiler is run. Native execution and the scheduler's
            // runtime receipts establish the full dependency closure; the
            // existing result cache owns both success and failure.
            let key = sccache_binary_codec::encoding().digest(
                b"sccache-static-source-replay-v1\0",
                &(
                    generation,
                    self.executable_digest,
                    &self.executable,
                    source.identity(),
                    source.logical_input(),
                    format!("{:?}", parsed_args.language),
                    &parsed_args.common_args,
                    &parsed_args.preprocessor_args,
                    &parsed_args.arch_args,
                    &env_vars,
                ),
            )?;
            return Ok(HashResult {
                key: ContentId(key),
                compilation: static_probe_compilation(
                    self.compiler.clone(),
                    self.executable.clone(),
                    parsed_args,
                    source,
                    cwd,
                    env_vars,
                ),
            });
        }
        #[cfg(all(feature = "dist-client", target_os = "linux"))]
        if native_identity
            && self.compiler.kind() == CCompilerKind::Gcc
            && !super::c_driver_environment::opaque_driver_extension(&self.original_arguments)
            && validate_automatic_c_toolchain(&self.executable, &env_vars).is_ok()
        {
            super::c_reproducibility::normalize_gcc_cpu(
                creator,
                &self.executable,
                &mut parsed_args,
                &cwd,
                &env_vars,
                pool,
            )
            .await;
        }
        #[cfg(all(feature = "dist-client", target_os = "linux"))]
        if native_identity
            && self.compiler.kind() == CCompilerKind::Clang
            && matches!(
                parsed_args.language,
                Language::C | Language::Cxx | Language::ObjectiveC | Language::ObjectiveCxx
            )
            && parsed_args
                .common_args
                .iter()
                .any(|arg| arg.as_encoded_bytes().starts_with(b"-m"))
            && !super::c_driver_environment::opaque_driver_extension(&self.original_arguments)
            && validate_automatic_c_toolchain(&self.executable, &env_vars).is_ok()
            && let Some(lowered) = super::c_reproducibility::normalize_driver_target(
                creator,
                &self.executable,
                self.compiler.kind(),
                &parsed_args,
                &cwd,
                &env_vars,
                pool,
            )
            .await
        {
            parsed_args.common_args = lowered;
        }
        #[cfg(all(feature = "dist-client", target_os = "linux"))]
        if native_identity && self.compiler.kind() == CCompilerKind::Clang {
            super::c_reproducibility::normalize_codeview(
                &self.executable,
                self.compiler.version().as_deref(),
                &mut parsed_args,
                &cwd,
                &env_vars,
                pool,
            )
            .await;
        }
        // A named mapping need not be opened or even exist. A native
        // syntax-only AST reader observes which modules actually load;
        // the worker's runtime observation covers later lazy loads.
        #[cfg(all(feature = "dist-client", target_os = "linux"))]
        let observes_named_modules = native_identity
            && self.compiler.kind() == CCompilerKind::Clang
            && super::clang::ast_reader_selection(&parsed_args)
                != super::clang::AstReaderSelection::Preprocessor;
        #[cfg(not(all(feature = "dist-client", target_os = "linux")))]
        let observes_named_modules = false;
        if !observes_named_modules {
            parsed_args
                .extra_hash_files
                .append(&mut parsed_args.named_module_files);
        }
        let key_args = parsed_args.clone();
        #[cfg(all(feature = "dist-client", target_os = "linux"))]
        let null_input = if native_identity
            && matches!(
                self.compiler.kind(),
                CCompilerKind::Gcc | CCompilerKind::Clang
            )
            && parsed_args.input != Path::new("-")
        {
            let input = cwd.join(&parsed_args.input);
            let null = super::discovery::sandbox_null_input(&input)?;
            if !null && let Ok(metadata) = fs::metadata(&input) {
                anyhow::ensure!(
                    metadata.is_file(),
                    "compiler source is not a regular file: {}",
                    input.display()
                );
            }
            null
        } else {
            false
        };
        // Cargo's planner coordinates describe the caller's filesystem,
        // not variables consumed by the compiler. Consult the original
        // invocation metadata before narrowing the execution environment.
        // Do not add these variables back to the compiler or action key.
        #[cfg(all(feature = "dist-client", target_os = "linux"))]
        let placement_environment = original_environment.as_deref().unwrap_or(&env_vars);
        #[cfg(not(all(feature = "dist-client", target_os = "linux")))]
        let placement_environment = &env_vars;
        let canonical_native = if native_identity {
            NativeSourcePaths::discover_native(
                placement_environment,
                self.compiler.kind(),
                self.compiler.version().as_deref(),
                &parsed_args,
                &cwd,
            )
        } else {
            NativeSourcePaths::discover(
                placement_environment,
                self.compiler.kind(),
                self.compiler.version().as_deref(),
                &parsed_args,
            )
        };
        #[cfg(all(feature = "dist-client", target_os = "linux"))]
        let fixed_pch_layout = if native_identity
            && super::c_reproducibility::gcc_pch_layout_eligible(self.compiler.kind(), &parsed_args)
            && !super::c_driver_environment::opaque_driver_extension(&self.original_arguments)
            && validate_automatic_c_toolchain(&self.executable, &env_vars).is_ok()
            && let Some(preparation) = &native
        {
            preparation.supports_nonrandomized_address_space().await
        } else {
            false
        };
        #[cfg(all(feature = "dist-client", target_os = "linux"))]
        let canonical_native =
            canonical_native.filter(|paths| !paths.gcc_pch_projection() || fixed_pch_layout);
        let source_projection_required = canonical_native
            .as_ref()
            .is_some_and(NativeSourcePaths::requires_projection);
        if let Some(paths) = &canonical_native {
            parsed_args.common_args.extend(paths.compiler_options());
        }

        #[cfg(all(feature = "dist-client", target_os = "linux"))]
        let mut extra_hashes = if let Some(native) = &native {
            native
                .hash_files(&parsed_args.extra_hash_files, pool)
                .await?
        } else {
            hash_all(&parsed_args.extra_hash_files, pool).await?
        };
        #[cfg(not(all(feature = "dist-client", target_os = "linux")))]
        let mut extra_hashes = hash_all(&parsed_args.extra_hash_files, pool).await?;
        #[cfg(all(
            feature = "dist-client",
            target_os = "linux",
            any(target_arch = "x86_64", target_arch = "aarch64")
        ))]
        let managed_generation = native
            .as_ref()
            .map(|preparation| preparation.managed_compiler(&self.executable))
            .transpose()?
            .flatten();
        #[cfg(all(
            feature = "dist-client",
            target_os = "linux",
            any(target_arch = "x86_64", target_arch = "aarch64")
        ))]
        let native_toolchain = if let Some(generation) = managed_generation {
            Some(CCompilerIdentity {
                executables: HashSet::new(),
                driver: self.executable_digest,
                implementation: vec![generation],
                assembler: None,
            })
        } else if let Some(preparation) = native.clone()
            && matches!(
                self.compiler.native_toolchain_kind(),
                CCompilerKind::Gcc | CCompilerKind::Clang
            )
        {
            let packager = CToolchainPackager {
                executable: self.executable.clone(),
                kind: self.compiler.native_toolchain_kind(),
                cwd: cwd.clone(),
                env_vars: env_vars.clone(),
                known_executables: None,
                driver_args: parsed_args
                    .common_args
                    .iter()
                    .chain(&parsed_args.arch_args)
                    .cloned()
                    .collect(),
            };
            let language = parsed_args.language;
            let external_assembler = parsed_args.uses_external_assembler;
            Some(
                super::preparation::blocking(pool, move || {
                    use crate::server::activity::{IntervalKind, TraceInterval};
                    let _interval = TraceInterval::new(IntervalKind::CCompilerIdentity);
                    packager.compiler_identity(language, external_assembler, &preparation)
                })
                .await??,
            )
        } else {
            None
        };
        #[cfg(not(all(
            feature = "dist-client",
            target_os = "linux",
            any(target_arch = "x86_64", target_arch = "aarch64")
        )))]
        let native_toolchain: Option<CCompilerIdentity> = None;
        #[cfg(all(feature = "dist-client", target_os = "linux"))]
        let known_executables = native_toolchain
            .as_ref()
            .map(|identity| identity.executables.clone());
        let (compiler_digest, assembler_digest) = native_toolchain.map_or_else(
            || {
                (
                    self.executable_digest,
                    parsed_args
                        .uses_external_assembler
                        .then(|| self.compiler.assembler_digest())
                        .flatten(),
                )
            },
            |identity| {
                extra_hashes.extend(identity.implementation);
                (identity.driver, identity.assembler)
            },
        );
        let native_resolution = native_codegen_resolution(
            creator,
            &self.executable,
            &key_args,
            &cwd,
            &env_vars,
            self.compiler.kind(),
        )
        .await;
        let mut eligibility = NativeEligibility::Ready;
        if let Ok(Some(resolution)) = &native_resolution {
            if !native_identity {
                extra_hashes.push(resolution.fingerprint);
            }
        } else if let Err(error) = &native_resolution {
            warn!(
                "Failed to resolve native C/C++ codegen identity; native action cannot be prepared: {error:#}"
            );
            eligibility.reject(format!(
                "unresolved native C/C++ codegen identity: {error:#}"
            ));
        }
        let native_resolution = native_resolution.ok().flatten();
        let absolute_input_path: Cow<'_, _> = if parsed_args.input.is_absolute() {
            Cow::Borrowed(&parsed_args.input)
        } else {
            Cow::Owned(cwd.join(&parsed_args.input))
        };

        #[cfg(all(feature = "dist-client", target_os = "linux"))]
        let native_source = native_identity
            && matches!(
                self.compiler.kind(),
                CCompilerKind::Gcc | CCompilerKind::Clang
            )
            && (matches!(
                parsed_args.language,
                Language::C
                    | Language::Cxx
                    | Language::ObjectiveC
                    | Language::ObjectiveCxx
                    | Language::CxxModule
                    | Language::CHeader
                    | Language::CxxHeader
                    | Language::GenericHeader
                    | Language::ObjectiveCHeader
                    | Language::ObjectiveCxxHeader
            ) || ((null_input || source_projection_required)
                && parsed_args.language == Language::AssemblerToPreprocess));
        #[cfg(not(all(feature = "dist-client", target_os = "linux")))]
        let native_source = false;
        #[cfg(all(feature = "dist-client", target_os = "linux"))]
        let source_executables = if let Some(preparation) = &native {
            if let Some(environment) = preparation.managed_environment()?
                && environment.compiler(&self.executable)?.is_some()
            {
                Some(super::source_preprocessing::Executables::Installed(
                    environment,
                ))
            } else {
                known_executables
                    .clone()
                    .map(super::source_preprocessing::Executables::Discovered)
            }
        } else {
            None
        };
        #[cfg(all(feature = "dist-client", target_os = "linux"))]
        let source_memo = source_executables.as_ref().and_then(|executables| {
            (!super::c_driver_environment::opaque_driver_extension(&self.original_arguments)).then(
                || super::source_preprocessing::Policy {
                    executables: executables.clone(),
                    native_target: native_resolution.as_ref().map(|target| target.fingerprint),
                },
            )
        });
        #[cfg(all(feature = "dist-client", target_os = "linux"))]
        let (source_result, source_observation, env_vars, source_query) = if native_source {
            let arguments = parsed_args
                .preprocessor_args
                .iter()
                .chain(&parsed_args.common_args)
                .chain(&parsed_args.arch_args)
                .cloned()
                .collect::<Vec<_>>();
            let opaque = super::c_driver_environment::opaque_driver_extension(&arguments);
            // The effective driver environment was established before any
            // toolchain or CPU probe. Use that same contract for the source
            // observation, not the original build-process environment.
            let environment = env_vars;
            let executable = self.executable.clone();
            let kind = self.compiler.kind();
            let args = parsed_args.clone();
            let directory = cwd.clone();
            let query_environment = environment.clone();
            let stdin = self.stdin.clone();
            let memo = source_memo.clone();
            let (output, paths, query) = super::preparation::blocking(pool, move || {
                super::gcc::trace_source_preprocessing(
                    kind,
                    &executable,
                    &args,
                    &directory,
                    &query_environment,
                    stdin.as_deref(),
                    (
                        true,
                        crate::server::activity::IntervalKind::CPreprocessor,
                        memo.as_ref(),
                    ),
                )
            })
            .await??;
            let opaque_executable = source_executables.as_ref().is_some_and(|known| {
                paths
                    .executed_files
                    .iter()
                    .any(|path| !known.contains(path))
            });
            let mut environment = super::c_driver_environment::link_environment(
                &arguments,
                environment,
                opaque_executable,
            );
            // No caller epoch means the real compiler should use its clock.
            // Only the key query receives a synthetic epoch.
            environment.retain(|(name, _)| name != "SOURCE_DATE_EPOCH");
            if let Some(epoch) = original_environment.as_ref().and_then(|env| {
                env.iter()
                    .rev()
                    .find(|(name, _)| name == "SOURCE_DATE_EPOCH")
            }) {
                environment.push(epoch.clone());
            }
            environment.sort_unstable_by(|a, b| a.0.cmp(&b.0));
            // Only ordinary compiler source discovery can use relative
            // semantic coordinates. User extensions and unexpected helpers
            // can observe the entire physical namespace.
            let ast_reader = query == super::gcc::SourceQuery::AstReader;
            let absolute_identity = opaque || opaque_executable || ast_reader;
            // The original preprocessing and executable closure have already
            // been observed. Canonical macro spelling is used in the replay
            // argv, key, recorded metadata and verbose diagnostics alike.
            // Actual macro values and ordering remain distinct.
            if matches!(kind, CCompilerKind::Gcc | CCompilerKind::Clang)
                && known_executables.is_some()
                && !opaque
                && !opaque_executable
                && validate_automatic_c_toolchain(&self.executable, &environment).is_ok()
                && !super::c_driver_environment::opaque_driver_extension(&self.original_arguments)
                && !environment
                    .iter()
                    .any(|(name, value)| name == "CCC_OVERRIDE_OPTIONS" && !value.is_empty())
            {
                parsed_args.preprocessor_args =
                    super::gcc::canonical_macro_options(&parsed_args.preprocessor_args)?;
            }
            // Preserve all macro control options. Path operands are mapped
            // only when the compiler itself uses the corresponding prefix map.
            let mut digest = CompilerKeyHasher::audited("c-source-preprocessor-v2");
            digest.audit_field("options/cwd");
            digest.delimiter(b"native-source-preprocessor-options-v2");
            if absolute_identity {
                hash_length_prefixed(&mut digest, cwd.as_os_str().as_encoded_bytes());
            }
            digest.audit_field("options/arguments");
            let options = super::native::source_preprocessor_arguments(
                &parsed_args.preprocessor_args,
                &cwd,
                kind == CCompilerKind::Gcc,
            )?;
            for arg in super::args::ArgsIter::new(
                options.iter().cloned(),
                (super::gcc::ARGS, super::clang::ARGS),
            )
            .with_double_dashes()
            {
                let arg = arg?;
                let strings = arg
                    .iter_strings(|path| {
                        let path = path.as_os_str().as_encoded_bytes();
                        let mapped = canonical_native
                            .as_ref()
                            .map_or(Cow::Borrowed(path), |maps| maps.map_bytes(path));
                        String::from_utf8(mapped.into_owned()).ok()
                    })
                    .collect::<std::result::Result<Vec<_>, _>>()
                    .map_err(|error| anyhow::anyhow!("invalid source argument: {error:?}"))?;
                for value in strings {
                    let value = canonical_native.as_ref().map_or_else(
                        || OsString::from(&value),
                        |paths| paths.argument_identity(OsStr::new(&value)),
                    );
                    hash_length_prefixed(&mut digest, value.as_encoded_bytes());
                }
            }
            // PATH and loader selection are represented by the actual
            // compiler implementation and source observation closure.
            digest.audit_field("options/environment");
            for (name, value) in &environment {
                if matches!(name.to_str(), Some("PATH" | "LD_LIBRARY_PATH" | "TMPDIR"))
                    || name == "SOURCE_DATE_EPOCH"
                {
                    continue;
                }
                hash_length_prefixed(&mut digest, name.as_encoded_bytes());
                if matches!(
                    name.to_str(),
                    Some(
                        "CPATH"
                            | "C_INCLUDE_PATH"
                            | "CPLUS_INCLUDE_PATH"
                            | "OBJC_INCLUDE_PATH"
                            | "COMPILER_PATH"
                            | "LIBRARY_PATH"
                    )
                ) {
                    let paths = std::env::split_paths(value).map(|path| {
                        use std::os::unix::ffi::OsStringExt as _;
                        let bytes = path.as_os_str().as_encoded_bytes();
                        let mapped = canonical_native
                            .as_ref()
                            .map_or(Cow::Borrowed(bytes), |maps| maps.map_bytes(bytes));
                        OsString::from_vec(mapped.into_owned())
                    });
                    hash_length_prefixed(
                        &mut digest,
                        std::env::join_paths(paths)?.as_encoded_bytes(),
                    );
                } else {
                    hash_length_prefixed(&mut digest, value.as_encoded_bytes());
                }
            }
            digest.audit_field("options/stdin");
            if let Some(stdin) = &self.stdin {
                hash_length_prefixed(&mut digest, stdin);
            }
            extra_hashes.push(digest.finish());
            (
                Some(output),
                Some((opaque_executable, paths, absolute_identity)),
                environment,
                query,
            )
        } else if let Some(prefix) = self
            .compiler
            .clang_cl_includes_prefix()
            .filter(|_| native_identity)
        {
            // Clang-CL's BMI reader validates source identities. Preserve the
            // original source closure, not a flattened preprocessed surrogate.
            let executable = self.executable.clone();
            let args = parsed_args.clone();
            let directory = cwd.clone();
            let environment = env_vars.clone();
            let prefix = prefix.to_owned();
            let (output, paths) = super::preparation::blocking(pool, move || {
                super::msvc::trace_source_preprocessing(
                    &executable,
                    &args,
                    &directory,
                    &environment,
                    &prefix,
                )
            })
            .await??;
            let mut digest = CompilerKeyHasher::audited("clang-cl-source-replay-v1");
            hash_arguments(&mut digest, &parsed_args.preprocessor_args, &[]);
            for (name, value) in &env_vars {
                if name == "SOURCE_DATE_EPOCH" {
                    continue;
                }
                hash_length_prefixed(&mut digest, name.as_os_str().as_encoded_bytes());
                hash_length_prefixed(&mut digest, value.as_os_str().as_encoded_bytes());
            }
            extra_hashes.push(digest.finish());
            let opaque_executable = source_executables.as_ref().is_some_and(|known| {
                paths
                    .executed_files
                    .iter()
                    .any(|path| !known.contains(path))
            });
            let mut environment = env_vars;
            environment.retain(|(name, _)| name != "SOURCE_DATE_EPOCH");
            environment.extend(
                original_environment
                    .as_ref()
                    .and_then(|env| {
                        env.iter()
                            .rev()
                            .find(|(name, _)| name == "SOURCE_DATE_EPOCH")
                    })
                    .cloned(),
            );
            environment.sort_unstable_by(|a, b| a.0.cmp(&b.0));
            (
                Some(output),
                Some((opaque_executable, paths, true)),
                environment,
                super::gcc::SourceQuery::Preprocessor,
            )
        } else if native_identity
            && self.compiler.kind() == CCompilerKind::Gcc
            && parsed_args.language.needs_c_preprocessing()
        {
            let executable = self.executable.clone();
            let args = parsed_args.clone();
            let directory = cwd.clone();
            let query_environment = env_vars.clone();
            let stdin = self.stdin.clone();
            let (output, _, _) = super::preparation::blocking(pool, move || {
                super::gcc::trace_source_preprocessing(
                    CCompilerKind::Gcc,
                    &executable,
                    &args,
                    &directory,
                    &query_environment,
                    stdin.as_deref(),
                    (
                        false,
                        crate::server::activity::IntervalKind::CPreprocessor,
                        None,
                    ),
                )
            })
            .await??;
            (
                Some(output),
                None,
                env_vars,
                super::gcc::SourceQuery::Preprocessor,
            )
        } else {
            (None, None, env_vars, super::gcc::SourceQuery::Preprocessor)
        };
        #[cfg(all(feature = "dist-client", target_os = "linux"))]
        let native_source = native_source || source_observation.is_some();
        #[cfg(all(feature = "dist-client", target_os = "linux"))]
        let ast_reader = source_query == super::gcc::SourceQuery::AstReader;
        #[cfg(not(all(feature = "dist-client", target_os = "linux")))]
        let source_result: Option<process::Output> = None;
        #[cfg(not(all(feature = "dist-client", target_os = "linux")))]
        let ast_reader = false;

        let preprocessor_output = if parsed_args.language.needs_c_preprocessing() {
            let result = if let Some(output) = source_result {
                if output.status.success() {
                    Ok(output)
                } else {
                    Err(ProcessError(output).into())
                }
            } else {
                self.compiler
                    .preprocess(CPreprocessContext {
                        stdin: self.stdin.as_deref(),
                        creator,
                        executable: &self.executable,
                        parsed_args: &parsed_args,
                        cwd: &cwd,
                        env_vars: &env_vars,
                        mode: if intent.prepares_native_plan() || canonical_native.is_some() {
                            PreprocessMode::PreserveSourceLocations
                        } else {
                            PreprocessMode::NormalizeForKey
                        },
                    })
                    .await
            };
            let out_pretty = parsed_args.output_pretty().into_owned();
            let result = result.map_err(|e| {
                debug!("[{out_pretty}]: preprocessor failed: {e:?}");
                e
            });

            let outputs = parsed_args.outputs.clone();
            let args_cwd = cwd.clone();

            let preprocessor_result = result.or_else(move |err| {
                // Errors remove all traces of potential output.
                debug!("removing files {outputs:?}");

                let v: std::result::Result<(), std::io::Error> =
                    outputs.values().try_for_each(|output| {
                        let mut path = args_cwd.clone();
                        path.push(&output.path);
                        match fs::symlink_metadata(&path) {
                            // Never unlink devices or descriptor aliases on failure.
                            Ok(metadata) if metadata.is_file() => fs::remove_file(&path),
                            _ => Ok(()),
                        }
                    });
                if v.is_err() {
                    warn!("Could not remove files after preprocessing failed!");
                }

                match err.downcast::<ProcessError>() {
                    Ok(ProcessError(output)) => {
                        debug!(
                            "[{out_pretty}]: preprocessor returned error status {:?}",
                            output.status.code()
                        );
                        // Drop the stdout since it's the preprocessor output,
                        // just hand back stderr and the exit status.
                        bail!(ProcessError(process::Output {
                            stdout: vec!(),
                            ..output
                        }))
                    }
                    Err(err) => Err(err),
                }
            })?;

            trace!(
                "[{}]: Preprocessor output is {} bytes",
                parsed_args.output_pretty(),
                preprocessor_result.stdout.len()
            );

            preprocessor_result.stdout
        } else if let Some(stdin) = &self.stdin {
            stdin.to_vec()
        } else {
            // No preprocessing is supported - input is already preprocessed
            std::fs::read(absolute_input_path.as_path())?
        };

        let has_assembler_external_input = {
            #[cfg(all(feature = "dist-client", target_os = "linux"))]
            let _interval = crate::server::activity::TraceInterval::new(
                crate::server::activity::IntervalKind::CInlineAssemblyScan,
            );
            if matches!(
                parsed_args.language,
                Language::Assembler | Language::AssemblerToPreprocess
            ) {
                contains_assembler_file_directive(&preprocessor_output)
            } else {
                contains_inline_assembler_file_directive(&preprocessor_output)
            }
        };
        #[cfg(all(feature = "dist-client", target_os = "linux"))]
        let additional_executable = source_observation
            .as_ref()
            .is_some_and(|(opaque, _, _)| *opaque);
        #[cfg(all(feature = "dist-client", target_os = "linux"))]
        if native_identity
            && (has_assembler_external_input || additional_executable)
            && matches!(
                self.compiler.kind(),
                CCompilerKind::Gcc | CCompilerKind::Clang
            )
        {
            // The real driver stage graph owns assembler include order and
            // wrapper-selected executable paths. Preserve the actual argv
            // and use the exact immutable driver action identity.
            let mut hasher = super::native::direct_link::LinkHasher::new(
                self.executable.clone(),
                &self.original_arguments,
                self.compiler.plusplus(),
                self.compiler.kind(),
            );
            <super::native::direct_link::LinkHasher as CompilerHasher<T>>::set_stdin(
                &mut hasher,
                self.stdin.as_ref().map(|bytes| bytes.to_vec()),
            )?;
            return hasher
                .generate_hash_key(GenerateHashKeyContext {
                    intent,
                    creator,
                    cwd,
                    env_vars: original_environment.context("missing native driver environment")?,
                    pool,
                    session,
                })
                .await;
        }
        if matches!(
            self.compiler.kind(),
            CCompilerKind::Gcc | CCompilerKind::Clang
        ) && has_assembler_external_input
        {
            // GCC/Clang do not report assembler .include/.incbin inputs in -M/-MD
            // dependencies. For actual assembly inputs, discover the literal file
            // graph ourselves so its contents participate in the object key and the
            // same files are available to distributed workers. Other languages can
            // contain assembler directives inside inline-asm strings; decoding those
            // through the front-end is intentionally left to the compiler, so keep
            // such plans rejected rather than risking stale objects.
            if matches!(
                parsed_args.language,
                Language::Assembler | Language::AssemblerToPreprocess
            ) {
                match assembler_file_dependencies(&preprocessor_output, &cwd, &parsed_args) {
                    AssemblerDependencyScan::Complete(paths) => {
                        let paths: Vec<_> = paths
                            .into_iter()
                            .filter(|path| !parsed_args.extra_hash_files.contains(path))
                            .collect();
                        extra_hashes.extend(hash_all(&paths, &pool.clone()).await?);
                        parsed_args.extra_hash_files.extend(paths);
                    }
                    AssemblerDependencyScan::Incomplete(reason) => {
                        debug!("assembler external-input scan incomplete: {reason}");
                        eligibility.reject(format!(
                            "assembler external input discovery incomplete: {reason}"
                        ));
                    }
                }
            } else {
                debug!(
                    "assembler file directive outside an assembly input; rejecting unresolved native plan"
                );
                eligibility.reject(
                    "inline assembly references external files without a resolved input closure",
                );
            }
        }

        #[cfg(all(feature = "dist-client", target_os = "linux"))]
        let key_args = {
            let mut key_args = key_args;
            if native_identity
                && !native_source
                && matches!(
                    key_args.language,
                    Language::Assembler | Language::AssemblerToPreprocess
                )
                && key_args
                    .common_args
                    .iter()
                    .any(|arg| arg.as_encoded_bytes().starts_with(b"-m"))
                && native_resolution.is_none()
                && matches!(
                    self.compiler.kind(),
                    CCompilerKind::Gcc | CCompilerKind::Clang
                )
                && known_executables.as_ref().is_some_and(|tools| {
                    tools
                        .iter()
                        .all(|tool| validate_automatic_c_toolchain(tool, &env_vars).is_ok())
                })
                && !super::c_driver_environment::opaque_driver_extension(&self.original_arguments)
                && let Some(lowered) = super::c_reproducibility::normalize_driver_target(
                    creator,
                    &self.executable,
                    self.compiler.kind(),
                    &key_args,
                    &cwd,
                    &env_vars,
                    pool,
                )
                .await
            {
                // The worker has the same common arguments plus injected
                // coordinate maps. Keep those maps and the original source
                // preprocessing, but execute the reduced assembler command.
                parsed_args
                    .common_args
                    .splice(..key_args.common_args.len(), lowered.iter().cloned());
                key_args.common_args = lowered;
            }
            key_args
        };

        // Hash the same remapped filename identity that the compiler uses for
        // debug information. Do not strip arbitrary source literals or flags.
        let gcov_candidate = native_identity
            && super::canonical_native::relocatable_gcov(
                self.compiler.kind(),
                self.compiler.version().as_deref(),
                &parsed_args,
            );
        let relocate_native_object = native_identity
            && matches!(
                self.compiler.kind(),
                CCompilerKind::Gcc | CCompilerKind::Clang
            )
            && relocatable_object(&parsed_args);
        let project_split_dwarf = native_identity
            && matches!(
                self.compiler.kind(),
                CCompilerKind::Gcc | CCompilerKind::Clang
            )
            && super::canonical_native::projectable_split_dwarf(&parsed_args);
        let relocate_split_dwarf =
            project_split_dwarf && parsed_args.outputs["obj"].path.is_absolute();
        #[cfg(all(feature = "dist-client", target_os = "linux"))]
        let relative_split_output = (project_split_dwarf && !relocate_split_dwarf)
            .then(|| parsed_args.outputs["obj"].path.as_path());
        // Both GCC and Clang can replay the already preprocessed assembly
        // stream in a qualified source coordinate system. Explicit assembler
        // outputs or extensions that observe physical arguments stay literal.
        let can_project_assembly = native_identity
            && !native_source
            && matches!(
                self.compiler.kind(),
                CCompilerKind::Gcc | CCompilerKind::Clang
            )
            && parsed_args.language == Language::AssemblerToPreprocess
            && relocate_native_object
            && parsed_args.extra_hash_files.is_empty()
            && parsed_args.extra_dist_files.is_empty()
            && !parsed_args.common_args.iter().any(|arg| {
                let value = arg.as_encoded_bytes();
                value == b"-Xassembler"
                    || value.strip_prefix(b"-Wa,").is_some_and(|flags| {
                        flags
                            .split(|byte| *byte == b',')
                            .any(|flag| flag.starts_with(b"-a") || flag.starts_with(b"--listing"))
                    })
            });
        // The GNU section-only normalization is a separate optimization:
        // no instructions or data remain to describe in DWARF.
        let canonical_assembly = (can_project_assembly
            && self.compiler.kind() == CCompilerKind::Gcc)
            .then(|| super::canonical_native::canonical_section_only_assembly(&preprocessor_output))
            .flatten();
        let canonical_section_assembly = canonical_assembly.is_some();
        // Create an argument vector containing both common and arch args, to
        // use in creating a hash key
        #[cfg(feature = "dist-client")]
        let mut common_and_arch_args = if native_identity
            && matches!(
                self.compiler.kind(),
                CCompilerKind::Gcc | CCompilerKind::Clang
            )
            && parsed_args.language == Language::AssemblerToPreprocess
        {
            super::gcc::dist_common_args(&key_args, false)
        } else {
            key_args.common_args.clone()
        };
        #[cfg(not(feature = "dist-client"))]
        let mut common_and_arch_args = key_args.common_args.clone();
        // Native workers execute the lowered target arguments. Key that
        // exact representation instead of both the request and a separate
        // fingerprint of its expansion.
        #[cfg(feature = "dist-client")]
        if native_identity && let Some(resolution) = &native_resolution {
            common_and_arch_args = resolution.rewrite_arguments(common_and_arch_args);
        }
        common_and_arch_args.extend(key_args.arch_args.clone());
        if let Some(paths) = &canonical_native {
            common_and_arch_args = common_and_arch_args
                .iter()
                .map(|argument| paths.argument_identity(argument))
                .collect();
        }
        let debug_compilation_dir = (!canonical_section_assembly
            && matches!(
                self.compiler.kind(),
                CCompilerKind::Gcc | CCompilerKind::Clang
            ))
        .then(|| {
            effective_debug_compilation_dir(
                self.compiler.kind(),
                self.compiler.version().as_deref(),
                parsed_args.language,
                &cwd,
                &common_and_arch_args,
            )
        })
        .flatten()
        .map(|directory| {
            // Cargo's canonical source path identity is realized by injected
            // compiler prefix maps. Those maps rewrite DW_AT_comp_dir too;
            // hash the *emitted* directory, not the physical OUT_DIR/CWD.
            canonical_native.as_ref().map_or_else(
                || directory.clone(),
                |paths| paths.map_bytes(&directory).into_owned(),
            )
        });
        if native_identity && debug_compilation_dir.is_none() && !native_source {
            // Debug path flags and prefix-map operands are delivery metadata.
            // Any actual preprocessor macro effect is already in its output.
            common_and_arch_args.retain(|arg| !debug_path_option(arg));
        }
        if canonical_section_assembly {
            // The synthetic section-only input has no source locations.
            // Remove the same maps from execution, not just its identity.
            parsed_args
                .common_args
                .retain(|arg| !debug_path_option(arg));
        }

        #[cfg(all(feature = "dist-client", target_os = "linux"))]
        // Construct the normalized execution namespace from the observed
        // source closure and typed command operands. Do not execute a second
        // frontend to qualify the transformation.
        let projection = if (gcov_candidate
            || canonical_native
                .as_ref()
                .is_some_and(NativeSourcePaths::serialized_ast_projection)
            || (relocate_native_object && super::canonical_native::serialized_ir(&parsed_args))
            || ((relocate_native_object || project_split_dwarf)
                && !super::canonical_native::serialized_compiler_paths(&parsed_args)))
            && self.stdin.is_none()
            && !super::canonical_native::observes_invocation(&parsed_args)
            && !super::canonical_native::assembly_observes_coordinates(
                parsed_args.language,
                &preprocessor_output,
            )
            && let Some(paths) = &canonical_native
            && native.is_some()
            && let Some((_, observed, false)) = &source_observation
            && let Some(projection) = super::canonical_native::ExecutionProjection::new(paths)
                .with_relative_geometry(
                    &cwd,
                    &parsed_args.input,
                    observed,
                    &preprocessor_output,
                    relative_split_output,
                ) {
            let mut transformer = dist::PathTransformer::new();
            projection.configure(&mut transformer);
            let candidate = self
                .compiler
                .generate_native_command(CCompileContext {
                    path_transformer: &mut transformer,
                    executable: &self.executable,
                    parsed_args: &parsed_args,
                    cwd: &cwd,
                    env_vars: &env_vars,
                    native_resolution: native_resolution.as_ref(),
                    native_source: true,
                })
                .and_then(|mut command| {
                    if gcov_candidate || paths.gcc_pch_projection() {
                        anyhow::ensure!(
                            projection.serialized_source_names_match(&preprocessor_output, &cwd),
                            "projection changes a serialized GCC source filename"
                        );
                    }
                    projection.command(&mut command)?;
                    if let Some(output) = relative_split_output {
                        projection.verify_relative_output(&cwd, output, &command.cwd)?;
                    }
                    anyhow::ensure!(
                        command.executable == self.executable.to_string_lossy(),
                        "source projection overlaps compiler executable"
                    );
                    let original = parsed_args
                        .preprocessor_args
                        .iter()
                        .chain(&parsed_args.common_args)
                        .chain(&parsed_args.arch_args)
                        .cloned()
                        .collect::<Vec<_>>();
                    anyhow::ensure!(
                        projection.filename_contracts_match(
                            &preprocessor_output,
                            &original,
                            &command.arguments,
                            &cwd,
                        ),
                        "projected explicit filename contract differs"
                    );
                    Ok(command)
                });
            let candidate = match candidate {
                Ok(_) => {
                    let observed = observed.clone();
                    let additional = parsed_args
                        .extra_hash_files
                        .iter()
                        .chain(&parsed_args.extra_dist_files)
                        .cloned()
                        .collect::<Vec<_>>();
                    super::preparation::blocking(pool, move || {
                        projection.validate_placements(&observed, additional)?;
                        Ok(projection)
                    })
                    .await?
                }
                Err(error) => Err(error),
            };
            match candidate {
                Ok(projection) => Some(projection),
                Err(error) => {
                    debug!("Canonical source command unavailable: {error:#}");
                    None
                }
            }
        } else {
            None
        };
        #[cfg(all(feature = "dist-client", target_os = "linux"))]
        let projected = projection.is_some();
        #[cfg(all(feature = "dist-client", target_os = "linux"))]
        let address_space = if fixed_pch_layout
            && source_observation
                .as_ref()
                .is_some_and(|(_, _, absolute)| !absolute)
        {
            crate::build_runtime::AddressSpaceLayout::NonRandomized
        } else {
            crate::build_runtime::AddressSpaceLayout::Inherited
        };
        #[cfg(all(feature = "dist-client", target_os = "linux"))]
        let gcov_delivery = projection
            .as_ref()
            .filter(|_| gcov_candidate)
            .map(|projection| Arc::new(projection.gcov_delivery(&cwd)));
        #[cfg(all(feature = "dist-client", target_os = "linux"))]
        let relocate_gcov = gcov_delivery.is_some();
        #[cfg(not(all(feature = "dist-client", target_os = "linux")))]
        let relocate_gcov = false;
        #[cfg(not(all(feature = "dist-client", target_os = "linux")))]
        let projected = false;

        // Preserve the actual filesystem and option identity when the
        // compiler can serialize paths that are not ordinary debug markers.
        // We still realize the requested/default debug maps, and still use
        // deterministic backend options, but cannot alias these receipts.
        let exact_source_coordinates = native_identity
            && (((ast_reader
                || super::canonical_native::serialized_compiler_paths(&parsed_args)
                || gcov_candidate
                || source_projection_required)
                && !projected)
                || (canonical_native.is_some()
                    && super::canonical_native::assembly_observes_coordinates(
                        parsed_args.language,
                        &preprocessor_output,
                    )));
        if exact_source_coordinates {
            let mut digest = CompilerKeyHasher::audited("c-serialized-source-coordinates");
            digest.delimiter(b"native-c-physical-source-coordinates-v1");
            hash_length_prefixed(&mut digest, cwd.as_os_str().as_encoded_bytes());
            hash_length_prefixed(
                &mut digest,
                parsed_args.input.as_os_str().as_encoded_bytes(),
            );
            for arguments in [
                &parsed_args.preprocessor_args,
                &parsed_args.common_args,
                &parsed_args.arch_args,
            ] {
                hash_arguments(&mut digest, arguments, &[]);
            }
            extra_hashes.push(digest.finish());
        }

        #[cfg(all(feature = "dist-client", target_os = "linux"))]
        let relative = !exact_source_coordinates
            && source_observation
                .as_ref()
                .is_some_and(|(_, _, absolute)| !absolute);
        #[cfg(not(all(feature = "dist-client", target_os = "linux")))]
        let relative = false;
        let analysis = {
            #[cfg(all(feature = "dist-client", target_os = "linux"))]
            let _interval = crate::server::activity::TraceInterval::new(
                crate::server::activity::IntervalKind::CSourceAnalysis,
            );
            PreprocessedAnalysis::new(&preprocessor_output, canonical_native.as_ref(), relative)
        };
        #[cfg(all(feature = "dist-client", target_os = "linux"))]
        let source_replay = source_observation.map(|(_, paths, absolute_identity)| {
            let prefix_maps = if absolute_identity || exact_source_coordinates {
                Vec::new()
            } else {
                let mut maps = NativeSourcePaths::relative_source_maps(
                    &cwd,
                    &parsed_args.input,
                    &paths,
                    analysis.relative_parents,
                );
                if let Some(paths) = &canonical_native {
                    maps.extend(paths.source_prefix_maps());
                }
                maps
            };
            SourceReplay {
                paths,
                stdin: self.stdin.clone(),
                prefix_maps: (projection.is_none() && !source_projection_required)
                    .then_some(prefix_maps),
                projection,
            }
        });
        if let Some(identity) = canonical_native.as_ref().and_then(|paths| {
            paths.builtin_file_identity(&preprocessor_output, &key_args, &cwd, self.compiler.kind())
        }) {
            extra_hashes.push(identity);
        }
        let mapped_input = analysis.key_bytes;
        let key_input = if native_identity {
            if !relocate_native_object && !relocate_split_dwarf && !relocate_gcov {
                // Some outputs reference a companion by name, or encode the
                // runtime profiling destination. Preserve only that actual
                // relationship, never arbitrary source/debug directories.
                let mut digest = CompilerKeyHasher::new();
                digest.delimiter(b"native-output-relationships-v1");
                let mut outputs = parsed_args
                    .outputs
                    .iter()
                    .filter(|(name, _)| **name != "d")
                    .collect::<Vec<_>>();
                outputs.sort_unstable_by_key(|(name, _)| *name);
                for (name, output) in outputs {
                    digest.delimiter(name.as_bytes());
                    let path = if parsed_args.profile_generate {
                        cwd.join(&output.path)
                    } else {
                        PathBuf::from(output.path.file_name().unwrap_or_default())
                    };
                    digest.delimiter(path.as_os_str().as_encoded_bytes());
                }
                extra_hashes.push(digest.finish());
            }
            canonical_assembly.as_deref().map_or_else(
                || {
                    if exact_source_coordinates {
                        Cow::Borrowed(preprocessor_output.as_slice())
                    } else if debug_compilation_dir.is_some() || native_source {
                        Cow::Borrowed(mapped_input.as_ref())
                    } else {
                        NativeSourcePaths::native_line_marker_identity(&mapped_input)
                    }
                },
                Cow::Borrowed,
            )
        } else {
            if let Some(paths) = &canonical_native {
                extra_hashes.push(paths.context_digest(
                    &self.parsed_args,
                    &cwd,
                    &mapped_input,
                    false,
                ));
            }
            Cow::Borrowed(mapped_input.as_ref())
        };
        let basedirs = if canonical_native.is_some() || native_identity {
            &[][..]
        } else {
            session.basedirs()
        };

        if native_identity
            && let Some(seed) =
                super::c_reproducibility::implicit_gcc_seed(super::c_reproducibility::SeedInput {
                    kind: self.compiler.kind(),
                    args: &parsed_args,
                    cwd: &cwd,
                    paths: canonical_native.as_ref(),
                    compiler: compiler_digest,
                    preprocessed: &key_input,
                })
        {
            common_and_arch_args.push(seed.clone());
            parsed_args.common_args.push(seed);
        }

        if relocate_gcov {
            extra_hashes.push(ContentId::of(b"native-gcov-delivery-v1"));
        }
        if relocate_split_dwarf {
            extra_hashes.push(ContentId::of(b"native-split-dwarf-delivery-v1"));
        } else if let Some(identity) = super::c_reproducibility::split_dwarf_identity(&parsed_args)
        {
            extra_hashes.push(identity);
        }

        let compute_key = |arguments: &[OsString], input: &[u8]| {
            HashKeyParams::new(compiler_digest, parsed_args.language, arguments, input)
                .with_extra_hashes(&extra_hashes)
                .with_env_vars(&env_vars)
                .with_plusplus(self.compiler.plusplus())
                .with_basedirs(basedirs)
                .with_assembler_digest(assembler_digest)
                .with_native_output_policy(
                    native_identity.then_some((relocate_native_object, canonical_section_assembly)),
                )
                .with_input_file_name(if canonical_section_assembly {
                    None
                } else {
                    hashed_input_file_name(self.parsed_args.language, &self.parsed_args.input)
                })
                .with_debug_compilation_dir(debug_compilation_dir.as_deref())
                .compute()
        };
        let key = compute_key(&common_and_arch_args, &key_input);
        #[cfg(all(feature = "dist-client", target_os = "linux"))]
        let (key, empty_translation_unit) = if native_source
            && self.stdin.is_none()
            && matches!(
                self.compiler.kind(),
                CCompilerKind::Clang | CCompilerKind::Gcc
            )
            && matches!(parsed_args.language, Language::C | Language::Cxx)
            && parsed_args.compilation_flag == "-c"
            && (self.compiler.kind() == CCompilerKind::Gcc || !parsed_args.uses_external_assembler)
            && parsed_args.dependency_args.is_empty()
            && relocate_native_object
            && !relocate_split_dwarf
            && !relocate_gcov
            && !exact_source_coordinates
            && debug_compilation_dir.is_none()
            && native_resolution.is_none()
            && !super::canonical_native::observes_invocation(&parsed_args)
            && !super::c_driver_environment::opaque_driver_extension(&self.original_arguments)
            && validate_automatic_c_toolchain(&self.executable, &env_vars).is_ok()
            && !env_vars.iter().any(|(name, value)| {
                !value.is_empty()
                    && matches!(
                        name.to_str(),
                        Some("CCC_OVERRIDE_OPTIONS" | "GCC_EXEC_PREFIX" | "COMPILER_PATH")
                    )
            })
            && !self.original_arguments.iter().any(|arg| {
                let flag = arg.as_encoded_bytes();
                flag.starts_with(b"-Xclang")
                    || flag.starts_with(b"-frecord-")
                    || flag.starts_with(b"-grecord-")
                    || flag.starts_with(b"-R")
                    || flag.starts_with(b"-Wno-error")
                    || flag.starts_with(b"-mllvm")
            })
            && parsed_args.common_args.iter().any(|arg| arg == "-Werror")
            && super::canonical_native::tokenless_translation_unit(&preprocessor_output)
            && let Some(replay) = &source_replay
            && !source_projection_required
            && (replay.prefix_maps.is_some() || replay.projection.is_some())
            && let Some(arguments) = super::c_reproducibility::empty_translation_unit_arguments(
                self.compiler.kind(),
                &parsed_args.common_args,
            )
            && let Some(key_arguments) = super::c_reproducibility::empty_translation_unit_arguments(
                self.compiler.kind(),
                &common_and_arch_args,
            ) {
            let mut candidate = parsed_args.clone();
            candidate.common_args = arguments;
            let validation = super::c_reproducibility::EmptyTranslationUnitQuery {
                kind: self.compiler.kind(),
                creator,
                executable: &self.executable,
                original: &parsed_args,
                candidate: &candidate,
                cwd: &cwd,
                environment: &env_vars,
                pool,
            }
            .validate()
            .await;
            // Removed code-generation options can also define preprocessor
            // macros and consequently change the builtin line counters.
            // Verify that both streams are tokenless and that the observed
            // source closure is unchanged; key the candidate's actual stream
            // (including its line markers), not the request's discarded ones.
            let candidate_input = if validation.is_some() {
                let kind = self.compiler.kind();
                let executable = self.executable.clone();
                let candidate = candidate.clone();
                let directory = cwd.clone();
                let environment = env_vars.clone();
                let memo = source_memo.clone();
                let observed = super::preparation::blocking(pool, move || {
                    super::gcc::trace_source_preprocessing(
                        kind,
                        &executable,
                        &candidate,
                        &directory,
                        &environment,
                        None,
                        (
                            true,
                            crate::server::activity::IntervalKind::CTokenlessPreprocessor,
                            memo.as_ref(),
                        ),
                    )
                })
                .await?;
                observed.ok().and_then(|(output, paths, query)| {
                    (query == super::gcc::SourceQuery::Preprocessor
                        && output.status.success()
                        && super::canonical_native::tokenless_translation_unit(&output.stdout)
                        && paths.files == replay.paths.files
                        && paths.opened_files == replay.paths.opened_files
                        && paths.directories == replay.paths.directories
                        && paths.executed_files == replay.paths.executed_files
                        && paths.interpreter_files == replay.paths.interpreter_files)
                        .then_some(output.stdout)
                })
            } else {
                None
            };
            // The candidate has the same observed source closure and execution
            // geometry; its actual preprocessed stream supplies the cache key.
            if let (Some(diagnostics), Some(input)) = (validation, candidate_input) {
                let canonical_input =
                    PreprocessedAnalysis::new(&input, canonical_native.as_ref(), relative);
                let canonical_key = compute_key(&key_arguments, &canonical_input.key_bytes);
                let original_arguments =
                    std::mem::replace(&mut parsed_args.common_args, candidate.common_args);
                (
                    canonical_key,
                    Some(EmptyTranslationUnitReplay {
                        original_arguments,
                        original_key: key,
                        diagnostics,
                    }),
                )
            } else {
                (key, None)
            }
        } else {
            (key, None)
        };

        // A preprocessed assembly action still has an execution namespace:
        // the actual assembler can select additional files at runtime.
        // Its already admitted source stream does not require another
        // preprocessing probe, but its relative paths must use the same
        // canonical execution frame as an original-source replay.
        #[cfg(all(feature = "dist-client", target_os = "linux"))]
        let preprocessed_projection = if can_project_assembly
            && !canonical_section_assembly
            && !exact_source_coordinates
            && !super::canonical_native::observes_invocation(&parsed_args)
            && let Some(paths) = &canonical_native
        {
            super::canonical_native::ExecutionProjection::new(paths).with_relative_geometry(
                &cwd,
                &parsed_args.input,
                &super::discovery::DiscoveryPaths::default(),
                &preprocessor_output,
                None,
            )
        } else {
            None
        };
        // The integrated assembler can checksum its preprocessed input in
        // DWARF. Normalize the actual stream rather than merely its key.
        #[cfg(all(feature = "dist-client", target_os = "linux"))]
        let preprocessor_output = if native_identity
            && !native_source
            && parsed_args.language == Language::AssemblerToPreprocess
            && !exact_source_coordinates
            && canonical_native.is_some()
        {
            mapped_input.into_owned()
        } else {
            preprocessor_output
        };
        #[cfg(all(feature = "dist-client", target_os = "linux"))]
        let source = CSourceInput::new(
            source_replay,
            canonical_assembly,
            preprocessor_output,
            preprocessed_projection,
            &cwd,
            &parsed_args.input,
        );
        Ok(HashResult {
            key,
            compilation: Box::new(CCompilation {
                parsed_args,
                eligibility,
                native_resolution,
                #[cfg(all(feature = "dist-client", target_os = "linux"))]
                address_space,
                #[cfg(all(feature = "dist-client", target_os = "linux"))]
                relocate_native_object,
                #[cfg(all(feature = "dist-client", target_os = "linux"))]
                relocate_split_dwarf,
                #[cfg(all(feature = "dist-client", target_os = "linux"))]
                gcov_delivery,
                #[cfg(all(feature = "dist-client", target_os = "linux"))]
                source,
                #[cfg(all(feature = "dist-client", target_os = "linux"))]
                known_executables,
                #[cfg(all(feature = "dist-client", target_os = "linux"))]
                empty_translation_unit,
                executable: self.executable.clone(),
                compiler: self.compiler.clone(),
                cwd,
                env_vars,
            }),
        })
    }

    fn color_mode(&self) -> ColorMode {
        self.parsed_args.color_mode
    }

    fn output_pretty(&self) -> Cow<'_, str> {
        self.parsed_args.output_pretty()
    }

    fn box_clone(&self) -> Box<dyn CompilerHasher<T>> {
        Box::new((*self).clone())
    }

    fn language(&self) -> Language {
        self.parsed_args.language
    }
}

#[derive(Debug, PartialEq, Eq)]
pub(super) enum AssemblerDependencyScan {
    Complete(Vec<PathBuf>),
    Incomplete(String),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum AssemblerFileDirective {
    Include,
    Incbin,
}

#[derive(Debug, PartialEq, Eq)]
enum AssemblerDependency {
    File(AssemblerFileDirective, PathBuf),
    Unparsable,
}

#[derive(Debug, PartialEq, Eq)]
enum AssemblerFileOperand {
    Name(Vec<u8>),
    Unparsable,
}

/// Decode the numeric escapes used by C strings and assembler filenames.
/// Both assemblers consume at most three octal digits, or the complete
/// hexadecimal run, and truncate the result to one byte.
fn numeric_byte_escape(bytes: &[u8], cursor: &mut usize, first: u8) -> Option<u8> {
    let (radix, limit, mut value) = if first == b'x' {
        (16, usize::MAX, 0_u8)
    } else {
        (8, 2, first - b'0')
    };
    let start = *cursor;
    while *cursor - start < limit {
        let Some(digit) = bytes
            .get(*cursor)
            .and_then(|byte| char::from(*byte).to_digit(radix))
        else {
            break;
        };
        value = value
            .wrapping_mul(u8::try_from(radix).ok()?)
            .wrapping_add(u8::try_from(digit).ok()?);
        *cursor += 1;
    }
    (first != b'x' || *cursor != start).then_some(value)
}

const fn common_byte_escape(escaped: u8) -> Option<u8> {
    Some(match escaped {
        b'a' => 7,
        b'b' => 8,
        b't' => b'\t',
        b'n' => b'\n',
        b'v' => 11,
        b'f' => 12,
        b'r' => b'\r',
        b'e' | b'E' => 27,
        b'\\' | b'\'' | b'"' | b'?' => escaped,
        _ => return None,
    })
}

fn assembler_quoted_name(body: &[u8]) -> Option<(Vec<u8>, usize)> {
    let mut name = Vec::new();
    let mut cursor = 0;
    while let Some(&byte) = body.get(cursor) {
        cursor += 1;
        match byte {
            b'"' => return (!name.is_empty() && !name.contains(&0)).then_some((name, cursor)),
            b'\n' | b'\r' => return None,
            b'\\' => {
                let escaped = *body.get(cursor)?;
                cursor += 1;
                let decoded = if matches!(escaped, b'0'..=b'7' | b'x') {
                    numeric_byte_escape(body, &mut cursor, escaped)?
                } else {
                    // GNU as permits unrecognized escaped characters and
                    // strips the backslash; LLVM rejects them during assembly.
                    if matches!(escaped, b'a' | b'e' | b'E') {
                        escaped
                    } else {
                        common_byte_escape(escaped).unwrap_or(escaped)
                    }
                };
                name.push(decoded);
            }
            _ => name.push(byte),
        }
    }
    None
}

fn parse_assembler_file_operand(after_directive: &[u8]) -> Option<(AssemblerFileOperand, usize)> {
    if after_directive
        .first()
        .is_some_and(|c| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'.' | b'$'))
    {
        return None;
    }
    let whitespace = after_directive
        .iter()
        .take_while(|&&byte| matches!(byte, b' ' | b'\t'))
        .count();
    let rest = &after_directive[whitespace..];
    let Some(body) = rest.strip_prefix(b"\"") else {
        return (rest.len() != after_directive.len())
            .then_some((AssemblerFileOperand::Unparsable, 0));
    };
    Some(match assembler_quoted_name(body) {
        Some((name, consumed)) => (
            AssemblerFileOperand::Name(name),
            after_directive.len() - body.len() + consumed,
        ),
        None => (AssemblerFileOperand::Unparsable, 0),
    })
}

fn assembler_dependency_at(slice: &[u8]) -> Option<(AssemblerDependency, usize)> {
    let (directive, directive_len, after_directive) =
        if let Some(rest) = slice.strip_prefix(INCBIN_DIRECTIVE) {
            (AssemblerFileDirective::Incbin, INCBIN_DIRECTIVE.len(), rest)
        } else {
            let rest = slice.strip_prefix(INCLUDE_DIRECTIVE)?;
            (
                AssemblerFileDirective::Include,
                INCLUDE_DIRECTIVE.len(),
                rest,
            )
        };

    Some(match parse_assembler_file_operand(after_directive)? {
        (AssemblerFileOperand::Name(name), spanned) => {
            let Ok(path) = decode_path(&name) else {
                return Some((AssemblerDependency::Unparsable, directive_len));
            };
            (
                AssemblerDependency::File(directive, path),
                directive_len + spanned,
            )
        }
        (AssemblerFileOperand::Unparsable, _) => (AssemblerDependency::Unparsable, directive_len),
    })
}

/// Only recognize statement boundaries in actual assembler text. Quoted
/// data is not an assembler statement, even if it contains ".incbin".
fn starts_assembler_statement(bytes: &[u8], pos: usize) -> bool {
    pos == 0
        || !bytes
            .get(pos - 1)
            .is_some_and(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'$' | b'.'))
}

fn assembler_dependencies_in(bytes: &[u8]) -> Vec<AssemblerDependency> {
    let mut dependencies = Vec::new();
    let mut offset = 0;
    while let Some(pos) = memchr::memchr3(b'.', b'"', b'/', &bytes[offset..]) {
        let start = offset + pos;
        if bytes.get(start..start + 2) == Some(b"/*") {
            offset = memchr::memmem::find(&bytes[start + 2..], b"*/")
                .map_or(bytes.len(), |end| start + end + 4);
            continue;
        }
        if bytes[start] == b'"' {
            offset = skip_plain_quoted(bytes, start, b'"');
            continue;
        }
        match assembler_dependency_at(&bytes[start..]) {
            Some((dependency, spanned)) if starts_assembler_statement(bytes, start) => {
                dependencies.push(dependency);
                offset = start + spanned;
            }
            _ => offset = start + 1,
        }
    }
    dependencies
}

fn contains_assembler_file_directive(bytes: &[u8]) -> bool {
    !assembler_dependencies_in(bytes).is_empty()
}

// Preprocessing output may retain directives (notably macro definitions
// with GCC -g3 or -dD). Their replacement lists are not executable C tokens.
// Keep the original bytes for hashing and replay; skip them only for the
// inline-assembly dependency scan.
fn preprocessing_directive(bytes: &[u8], pos: usize) -> bool {
    bytes.get(pos) == Some(&b'#')
        && bytes[memchr::memrchr(b'\n', &bytes[..pos]).map_or(0, |end| end + 1)..pos]
            .iter()
            .all(u8::is_ascii_whitespace)
}

fn skip_directive_literal(bytes: &[u8], mut pos: usize, quote: u8) -> usize {
    if quote == b'"'
        && let Some((_, _, end)) = c_raw_string(bytes, pos)
    {
        return end;
    }
    pos += 1;
    while let Some(&byte) = bytes.get(pos) {
        match byte {
            b'\n' => return pos,
            b'\\' => pos = (pos + 2).min(bytes.len()),
            value if value == quote => return pos + 1,
            _ => pos += 1,
        }
    }
    pos
}

fn directive_line_continues(bytes: &[u8], newline: usize) -> bool {
    let line = memchr::memrchr(b'\n', &bytes[..newline]).map_or(0, |end| end + 1);
    bytes[line..newline].trim_ascii_end().ends_with(b"\\")
}

fn skip_preprocessing_directive(bytes: &[u8], start: usize) -> usize {
    let mut pos = start + 1;
    while let Some(&byte) = bytes.get(pos) {
        match byte {
            b'\n' if directive_line_continues(bytes, pos) => pos += 1,
            b'\n' => return pos + 1,
            b'"' | b'\'' => pos = skip_directive_literal(bytes, pos, byte),
            b'/' if bytes.get(pos + 1) == Some(&b'*') => {
                pos = memchr::memmem::find(&bytes[pos + 2..], b"*/")
                    .map_or(bytes.len(), |end| pos + end + 4);
            }
            b'/' if bytes.get(pos + 1) == Some(&b'/') => {
                while let Some(end) = memchr::memchr(b'\n', &bytes[pos..]) {
                    pos += end;
                    if !directive_line_continues(bytes, pos) {
                        return pos + 1;
                    }
                    pos += 1;
                }
                return bytes.len();
            }
            _ => pos += word_len(&bytes[pos..]).max(1),
        }
    }
    pos
}

fn skip_c_space_and_comments(bytes: &[u8], mut pos: usize) -> usize {
    loop {
        while bytes.get(pos).is_some_and(u8::is_ascii_whitespace) {
            pos += 1;
        }
        if bytes.get(pos..pos + 2) == Some(b"/*") {
            pos = memchr::memmem::find(&bytes[pos + 2..], b"*/")
                .map_or(bytes.len(), |end| pos + end + 4);
        } else if bytes.get(pos..pos + 2) == Some(b"//") {
            pos = memchr::memchr(b'\n', &bytes[pos + 2..]).map_or(bytes.len(), |end| pos + end + 2);
        } else if preprocessing_directive(bytes, pos) {
            pos = skip_preprocessing_directive(bytes, pos);
        } else {
            return pos;
        }
    }
}

/// End of a C++ raw string, including the closing quote. The quote is
/// preceded by the R of the literal prefix.
fn c_raw_string(bytes: &[u8], quote: usize) -> Option<(usize, usize, usize)> {
    if quote == 0 || bytes.get(quote - 1) != Some(&b'R') {
        return None;
    }
    let delimiter = bytes.get(quote + 1..)?;
    let open = delimiter.iter().take(17).position(|byte| *byte == b'(')?;
    let delimiter = &delimiter[..open];
    if delimiter
        .iter()
        .any(|byte| byte.is_ascii_whitespace() || matches!(byte, b'\\' | b')'))
    {
        return None;
    }
    let body = quote + open + 2;
    let close = [b")".as_slice(), delimiter, b"\""].concat();
    let end = memchr::memmem::find(bytes.get(body..)?, &close)? + body;
    Some((body, end, end + close.len()))
}

fn skip_c_quoted(bytes: &[u8], pos: usize, quote: u8) -> usize {
    debug_assert_eq!(bytes.get(pos), Some(&quote));
    if quote == b'"'
        && let Some((_, _, end)) = c_raw_string(bytes, pos)
    {
        return end;
    }
    skip_plain_quoted(bytes, pos, quote)
}

fn skip_plain_quoted(bytes: &[u8], mut pos: usize, quote: u8) -> usize {
    pos += 1;
    while let Some(tail) = bytes.get(pos..) {
        let Some(next) = memchr::memchr2(b'\\', quote, tail) else {
            break;
        };
        pos += next + 1;
        if bytes[pos - 1] == quote {
            return pos;
        }
        pos += 1;
    }
    bytes.len()
}

fn matching_c_paren(bytes: &[u8], open: usize) -> Option<usize> {
    if bytes.get(open) != Some(&b'(') {
        return None;
    }
    let mut depth = 1usize;
    let mut pos = open + 1;
    while pos < bytes.len() {
        match bytes[pos] {
            b'"' | b'\'' => pos = skip_c_quoted(bytes, pos, bytes[pos]),
            b'/' if bytes.get(pos + 1) == Some(&b'*') || bytes.get(pos + 1) == Some(&b'/') => {
                pos = skip_c_space_and_comments(bytes, pos);
            }
            b'#' if preprocessing_directive(bytes, pos) => {
                pos = skip_preprocessing_directive(bytes, pos);
            }
            b'(' => {
                depth += 1;
                pos += 1;
            }
            b')' => {
                depth -= 1;
                if depth == 0 {
                    return Some(pos);
                }
                pos += 1;
            }
            _ => pos += word_len(&bytes[pos..]).max(1),
        }
    }
    None
}

fn c_escape(bytes: &[u8], cursor: &mut usize, output: &mut Vec<u8>) -> Option<()> {
    let escaped = *bytes.get(*cursor)?;
    *cursor += 1;
    if let Some(byte) = common_byte_escape(escaped) {
        output.push(byte);
        return Some(());
    }
    match escaped {
        b'\n' => {}
        b'0'..=b'7' | b'x' => output.push(numeric_byte_escape(bytes, cursor, escaped)?),
        b'u' | b'U' => {
            let count = if escaped == b'u' { 4 } else { 8 };
            let digits = bytes.get(*cursor..*cursor + count)?;
            let scalar = u32::from_str_radix(std::str::from_utf8(digits).ok()?, 16).ok()?;
            *cursor += count;
            let mut utf8 = [0; 4];
            output.extend_from_slice(char::from_u32(scalar)?.encode_utf8(&mut utf8).as_bytes());
        }
        _ => return None,
    }
    Some(())
}

/// The first operand of a GNU asm statement is a sequence of concatenated
/// C/C++ literals. Decode it before searching for directives so split string
/// tokens, numeric escapes and raw strings cannot hide a file reference.
fn inline_assembly_template(operand: &[u8]) -> Option<(Vec<u8>, bool)> {
    let mut pos = skip_c_space_and_comments(operand, 0);
    let mut template = Vec::new();
    let mut found = false;
    loop {
        if pos == operand.len() || operand.get(pos) == Some(&b':') {
            return found.then_some((template, pos != operand.len()));
        }
        // GNU asm expects ordinary character strings. UTF-8 literals have
        // the same byte representation; other encodings are not guessed.
        if operand.get(pos..pos + 2) == Some(b"u8") {
            pos += 2;
        }
        if operand.get(pos..pos + 2) == Some(b"R\"") {
            let (start, end, next) = c_raw_string(operand, pos + 1)?;
            template.extend_from_slice(&operand[start..end]);
            pos = next;
        } else if operand.get(pos) == Some(&b'"') {
            pos += 1;
            loop {
                match *operand.get(pos)? {
                    b'"' => {
                        pos += 1;
                        break;
                    }
                    b'\\' => {
                        pos += 1;
                        c_escape(operand, &mut pos, &mut template)?;
                    }
                    byte => {
                        template.push(byte);
                        pos += 1;
                    }
                }
            }
        } else {
            return None;
        }
        found = true;
        pos = skip_c_space_and_comments(operand, pos);
    }
}

/// Detect assembler file directives only inside GNU C/C++ inline-asm statements.
///
/// Searching arbitrary C strings causes false positives for ordinary text such as
/// `".include %s"`. GNU inline asm is syntactically anchored by `asm`, `__asm` or
/// `__asm__`, optionally followed by the standard qualifiers, and a parenthesized
/// operand list. Restrict the expensive/correctness fallback to those regions.
fn contains_inline_assembler_file_directive(bytes: &[u8]) -> bool {
    inline_assembly_matches(bytes, |operand| {
        inline_assembly_template(operand)
            .is_none_or(|(template, _)| contains_assembler_file_directive(&template))
    })
}

/// Literal inline assembler files use the same recursive include graph as
/// standalone assembly. Unsupported nonliteral templates are explicit errors,
/// never successful cache entries with an incomplete dependency declaration.
#[cfg(test)]
fn inline_assembler_file_dependencies(
    bytes: &[u8],
    cwd: &Path,
    include_dirs: &[PathBuf],
) -> Result<Vec<PathBuf>> {
    let mut files = Vec::new();
    let mut failure = None;
    inline_assembly_matches(bytes, |operand| {
        let Some((template, extended)) = inline_assembly_template(operand) else {
            failure = Some(
                "nonliteral inline assembler template requires execution-time dependency discovery"
                    .to_owned(),
            );
            return true;
        };
        if !contains_assembler_file_directive(&template) {
            return false;
        }
        if extended && assembler_dependencies_in(&template).iter().any(|dependency| matches!(dependency,
            AssemblerDependency::File(_, path) if path.as_os_str().as_encoded_bytes().contains(&b'%'))) {
            failure = Some("substituted inline assembler filename requires execution-time dependency discovery".to_owned());
            return true;
        }
        match assembler_file_dependencies_in_dirs(&template, cwd, include_dirs) {
            AssemblerDependencyScan::Complete(paths) => {
                files.extend(paths);
                false
            }
            AssemblerDependencyScan::Incomplete(reason) => {
                failure = Some(reason);
                true
            }
        }
    });
    if let Some(reason) = failure {
        bail!("{reason}");
    }
    files.sort_unstable();
    files.dedup();
    Ok(files)
}

fn inline_assembly_operand(bytes: &[u8], after_ident: usize) -> Option<(usize, usize)> {
    let mut cursor = skip_c_space_and_comments(bytes, after_ident);
    loop {
        let start = cursor;
        while bytes
            .get(cursor)
            .is_some_and(|byte| identifier_continue(*byte))
        {
            cursor += 1;
        }
        if matches!(
            &bytes[start..cursor],
            b"volatile"
                | b"__volatile"
                | b"__volatile__"
                | b"inline"
                | b"__inline"
                | b"__inline__"
                | b"goto"
        ) {
            cursor = skip_c_space_and_comments(bytes, cursor);
        } else {
            cursor = start;
            break;
        }
    }
    Some((cursor + 1, matching_c_paren(bytes, cursor)?))
}

/// Skip comments and literals before a potential assembly keyword.
/// Return the first unexamined byte, which can be past the candidate.
fn inline_assembly_code_before(bytes: &[u8], mut pos: usize, candidate: usize) -> usize {
    let mut lexical = pos;
    let mut directive = pos;
    while pos < candidate {
        // Keep the next event of each kind rather than repeatedly scanning
        // the remaining source for a distant (or absent) delimiter.
        if lexical <= pos {
            lexical = memchr::memchr3(b'"', b'\'', b'/', &bytes[pos..candidate])
                .map_or(candidate, |offset| pos + offset);
        }
        if directive <= pos {
            directive = memchr::memchr(b'#', &bytes[pos..candidate])
                .map_or(candidate, |offset| pos + offset);
        }
        let event = lexical.min(directive);
        if event == candidate {
            return pos;
        }
        pos = match bytes[event] {
            b'\'' => word_at(bytes, pos, event)
                .map_or_else(|| skip_c_quoted(bytes, event, b'\''), |word| word.end),
            b'"' => skip_c_quoted(bytes, event, b'"'),
            b'/' if matches!(bytes.get(event + 1), Some(b'*' | b'/')) => {
                skip_c_space_and_comments(bytes, event)
            }
            b'#' if preprocessing_directive(bytes, event) => {
                skip_preprocessing_directive(bytes, event)
            }
            _ => event + 1,
        };
    }
    pos
}

/// A GNU inline-assembly operand can contain assembler directives as well as
/// instructions. Search for keyword candidates and inspect lexical context
/// only up to the last candidate, rather than tokenize unrelated C++ text.
pub(super) fn inline_assembly_matches(
    bytes: &[u8],
    mut predicate: impl FnMut(&[u8]) -> bool,
) -> bool {
    let mut pos = 0;
    for candidate in memchr::memmem::find_iter(bytes, b"asm") {
        if candidate < pos {
            continue;
        }
        pos = inline_assembly_code_before(bytes, pos, candidate);
        if pos > candidate {
            continue;
        }
        let Some(word) = word_at(bytes, pos, candidate) else {
            pos = candidate + b"asm".len();
            continue;
        };
        pos = word.end;
        if !matches!(&bytes[word], b"asm" | b"__asm" | b"__asm__") {
            continue;
        }
        if let Some((start, close)) = inline_assembly_operand(bytes, pos) {
            if predicate(&bytes[start..close]) {
                return true;
            }
            pos = close + 1;
        }
    }
    false
}

/// Return GCC/Clang `-I` directories in assembler search order.
///
/// GCC argument parsing normalizes the two-token spelling (`-I dir`) to a
/// single `-Idir` argument before this point.
fn absolutize_assembler_include_dir(path: PathBuf, cwd: &Path) -> PathBuf {
    if path.is_absolute() {
        path
    } else {
        cwd.join(path)
    }
}

fn preprocessor_assembler_include_dirs(parsed_args: &ParsedArguments, cwd: &Path) -> Vec<PathBuf> {
    parsed_args
        .preprocessor_args
        .iter()
        .filter_map(|arg| {
            arg.as_encoded_bytes()
                .strip_prefix(b"-I")
                .filter(|path| !path.is_empty())
                .and_then(|path| decode_path(path).ok())
        })
        .map(|path| absolutize_assembler_include_dir(path, cwd))
        .collect()
}

fn driver_assembler_include_dirs(
    parsed_args: &ParsedArguments,
    cwd: &Path,
) -> Result<Vec<PathBuf>> {
    let mut assembler_args = Vec::<Vec<u8>>::new();
    let mut i = 0;
    while i < parsed_args.common_args.len() {
        let arg = parsed_args.common_args[i].as_encoded_bytes();
        if let Some(rest) = arg.strip_prefix(b"-Wa,") {
            assembler_args.extend(rest.split(|byte| *byte == b',').map(<[u8]>::to_vec));
        } else if arg == b"-Xassembler" {
            i += 1;
            let value = parsed_args
                .common_args
                .get(i)
                .context("-Xassembler is missing its argument")?;
            assembler_args.push(value.as_encoded_bytes().to_vec());
        }
        i += 1;
    }

    assembler_stage_include_dirs(assembler_args.iter().map(Vec::as_slice), cwd)
}

/// Extract the actual assembler's search order from its argument tokens.
/// Used by the legacy single-object planner.
pub(super) fn assembler_stage_include_dirs<'a>(
    mut args: impl Iterator<Item = &'a [u8]>,
    cwd: &Path,
) -> Result<Vec<PathBuf>> {
    let mut include_dirs = Vec::new();
    while let Some(arg) = args.next() {
        // These stage operands can themselves begin with -I. They are
        // values, not assembler include selectors.
        if matches!(
            arg,
            b"-o"
                | b"--defsym"
                | b"--debug-prefix-map"
                | b"--MD"
                | b"-triple"
                | b"-filetype"
                | b"-main-file-name"
                | b"-target-cpu"
                | b"-target-feature"
                | b"-fdebug-compilation-dir"
                | b"-dwarf-debug-producer"
                | b"-dwarf-version"
                | b"-mrelocation-model"
                | b"-D"
                | b"-U"
                | b"-include"
                | b"-imacros"
                | b"-isystem"
                | b"-iquote"
                | b"-idirafter"
                | b"-internal-isystem"
                | b"-internal-externc-isystem"
                | b"-resource-dir"
                | b"-fcoverage-compilation-dir"
                | b"-ferror-limit"
                | b"-x"
        ) {
            args.next().context("missing assembler option operand")?;
            continue;
        }
        let path = if arg == b"-I" {
            let value = args
                .next()
                .context("assembler -I is missing its directory")?;
            decode_path(value).context("assembler -I directory is not a valid path")?
        } else if let Some(value) = arg.strip_prefix(b"-I").filter(|value| !value.is_empty()) {
            decode_path(value).context("assembler -I directory is not a valid path")?
        } else {
            continue;
        };
        include_dirs.push(absolutize_assembler_include_dir(path, cwd));
    }

    Ok(include_dirs)
}

pub(super) fn assembler_include_dirs(parsed_args: &ParsedArguments, cwd: &Path) -> Vec<PathBuf> {
    let mut include_dirs = preprocessor_assembler_include_dirs(parsed_args, cwd);
    if let Ok(driver_dirs) = driver_assembler_include_dirs(parsed_args, cwd) {
        include_dirs.extend(driver_dirs);
    }
    include_dirs
}

fn assembler_dependency_include_dirs(
    parsed_args: &ParsedArguments,
    cwd: &Path,
) -> std::result::Result<Vec<PathBuf>, String> {
    let preprocessor_dirs = preprocessor_assembler_include_dirs(parsed_args, cwd);
    let driver_dirs =
        driver_assembler_include_dirs(parsed_args, cwd).map_err(|error| error.to_string())?;

    // ParsedArguments keeps preprocessor and pass-through arguments in separate
    // vectors, so their original interleaving is no longer recoverable. If both
    // forms contribute assembler search paths, choosing either concatenation could
    // resolve a duplicate file name differently from the compiler. Preserve
    // correctness by rejecting such an unresolved translation unit.
    if !preprocessor_dirs.is_empty() && !driver_dirs.is_empty() {
        return Err(
            "assembler include path mixes -I with -Wa/-Xassembler -I; original search order is unavailable"
                .to_owned(),
        );
    }

    Ok(if driver_dirs.is_empty() {
        preprocessor_dirs
    } else {
        driver_dirs
    })
}

fn resolve_assembler_file(
    path: &Path,
    cwd: &Path,
    include_dirs: &[PathBuf],
) -> Result<Option<PathBuf>> {
    // All candidates come from the physical caller namespace. A genuinely
    // absent literal is not a discovery error: the assembler may never
    // execute the directive (conditional assembly or an unused macro).
    // If it later appears, the path and bytes join the immutable input
    // closure and change the action identity.
    let candidates = std::iter::once(cwd).chain(include_dirs.iter().map(PathBuf::as_path));
    for directory in candidates {
        let candidate = directory.join(path);
        match fs::metadata(&candidate) {
            Ok(metadata) if metadata.is_file() => return Ok(Some(candidate)),
            Ok(_) => bail!(
                "assembler input is not a regular file: {}",
                candidate.display()
            ),
            Err(error)
                if matches!(
                    error.kind(),
                    std::io::ErrorKind::NotFound | std::io::ErrorKind::NotADirectory
                ) => {}
            Err(error) => {
                return Err(error)
                    .with_context(|| format!("inspect assembler input {}", candidate.display()));
            }
        }
        if path.is_absolute() {
            break;
        }
    }
    Ok(None)
}

fn assembler_file_dependencies(
    bytes: &[u8],
    cwd: &Path,
    parsed_args: &ParsedArguments,
) -> AssemblerDependencyScan {
    let include_dirs = match assembler_dependency_include_dirs(parsed_args, cwd) {
        Ok(include_dirs) => include_dirs,
        Err(reason) => return AssemblerDependencyScan::Incomplete(reason),
    };
    assembler_file_dependencies_in_dirs(bytes, cwd, &include_dirs)
}

pub(super) fn assembler_file_dependencies_in_dirs(
    bytes: &[u8],
    cwd: &Path,
    include_dirs: &[PathBuf],
) -> AssemblerDependencyScan {
    let mut pending = vec![(None, bytes.to_vec())];
    let mut visited_includes = HashSet::new();
    let mut dependencies = Vec::new();
    let mut seen_dependencies = HashSet::new();

    while let Some((source, contents)) = pending.pop() {
        for dependency in assembler_dependencies_in(&contents) {
            let (directive, filename) = match dependency {
                AssemblerDependency::File(directive, filename) => (directive, filename),
                AssemblerDependency::Unparsable => {
                    return AssemblerDependencyScan::Incomplete(format!(
                        "assembler directive has a non-literal or unsupported file operand in {}",
                        source.as_deref().map_or_else(
                            || "preprocessed input".to_owned(),
                            |p: &Path| p.display().to_string()
                        )
                    ));
                }
            };
            let path = match resolve_assembler_file(&filename, cwd, include_dirs) {
                Ok(Some(path)) => path,
                // The exact worker action observes absence as well. If the
                // directive is active, the compiler returns its own error;
                // if inactive, no nonexistent input needs to be packaged.
                Ok(None) => continue,
                Err(error) => return AssemblerDependencyScan::Incomplete(error.to_string()),
            };
            if seen_dependencies.insert(path.clone()) {
                dependencies.push(path.clone());
            }
            if directive == AssemblerFileDirective::Include && visited_includes.insert(path.clone())
            {
                match fs::read(&path) {
                    Ok(contents) => pending.push((Some(path), contents)),
                    Err(error) => {
                        return AssemblerDependencyScan::Incomplete(format!(
                            "cannot read assembler include {}: {error}",
                            path.display()
                        ));
                    }
                }
            }
        }
    }

    AssemblerDependencyScan::Complete(dependencies)
}

const INCBIN_DIRECTIVE: &[u8] = b".incbin";
const INCLUDE_DIRECTIVE: &[u8] = b".include";

impl<I: CCompilerImpl> Compilation for CCompilation<I> {
    #[cfg(all(feature = "dist-client", target_os = "linux"))]
    fn native_exact_replay(&self) -> Option<(Box<dyn Compilation>, Option<ContentId>)> {
        if let Some(original) = &self.empty_translation_unit {
            let mut replay = self.clone();
            replay
                .parsed_args
                .common_args
                .clone_from(&original.original_arguments);
            replay.empty_translation_unit = None;
            return Some((Box::new(replay), Some(original.original_key)));
        }
        if self.source.projection().is_none() && !self.relocate_split_dwarf {
            return None;
        }
        let mut replay = self.clone();
        replay.relocate_split_dwarf = false;
        replay.gcov_delivery = None;
        if let CSourceInput::Replay {
            projection,
            prefix_maps,
            ..
        } = &mut replay.source
        {
            *projection = None;
            *prefix_maps = None;
        }
        if let CSourceInput::File { projection, .. } = &mut replay.source {
            *projection = None;
        }
        Some((Box::new(replay), None))
    }

    #[cfg(all(feature = "dist-client", target_os = "linux"))]
    fn native_delivery_messages(&self) -> (Vec<u8>, Vec<u8>) {
        (
            self.empty_translation_unit
                .as_ref()
                .map_or_else(Vec::new, |validation| validation.diagnostics.clone()),
            Vec::new(),
        )
    }

    #[cfg(all(feature = "dist-client", target_os = "linux"))]
    fn native_diagnostic_source(&self) -> Option<(PathBuf, PathBuf)> {
        match &self.source {
            CSourceInput::Probe(source) => source.diagnostic_source(),
            _ => None,
        }
    }

    #[cfg(all(feature = "dist-client", target_os = "linux"))]
    fn native_stdin(&self) -> Option<Arc<[u8]>> {
        self.source.stdin()
    }

    #[cfg(all(feature = "dist-client", target_os = "linux"))]
    fn native_relocatable_output(&self) -> bool {
        self.relocate_native_object
    }

    #[cfg(all(feature = "dist-client", target_os = "linux"))]
    fn native_relocatable_split_dwarf(&self) -> bool {
        self.relocate_split_dwarf
    }

    #[cfg(all(feature = "dist-client", target_os = "linux"))]
    fn native_gcov_delivery(
        &self,
    ) -> Option<Arc<super::artifact_relocation::gcov::CoverageDelivery>> {
        self.gcov_delivery.clone()
    }

    fn generate_native_command(
        &self,
        path_transformer: &mut dist::PathTransformer,
    ) -> Result<crate::compiler::NativeCommand> {
        #[cfg(all(feature = "dist-client", target_os = "linux"))]
        let canonical;
        #[cfg(all(feature = "dist-client", target_os = "linux"))]
        let parsed = if matches!(self.source, CSourceInput::CanonicalAssembly(_)) {
            canonical = ParsedArguments {
                input: PathBuf::from(EMPTY_ASSEMBLY_PATH),
                ..self.parsed_args.clone()
            };
            &canonical
        } else if let CSourceInput::Probe(source) = &self.source
            && source.closed
        {
            path_transformer.add_root_mapping(self.cwd.clone(), super::static_probe::ROOT);
            canonical = ParsedArguments {
                input: source.logical_input(),
                double_dash_input: false,
                ..self.parsed_args.clone()
            };
            &canonical
        } else {
            &self.parsed_args
        };
        #[cfg(not(all(feature = "dist-client", target_os = "linux")))]
        let parsed = &self.parsed_args;
        self.eligibility.require_ready()?;
        #[cfg(all(feature = "dist-client", target_os = "linux"))]
        if let Some(projection) = self.source.projection() {
            projection.configure(path_transformer);
        }
        let command = self.compiler.generate_native_command(CCompileContext {
            path_transformer,
            executable: &self.executable,
            parsed_args: parsed,
            cwd: &self.cwd,
            env_vars: &self.env_vars,
            native_resolution: self.native_resolution.as_ref(),
            native_source: {
                #[cfg(all(feature = "dist-client", target_os = "linux"))]
                {
                    matches!(
                        self.source,
                        CSourceInput::Replay { .. } | CSourceInput::Probe(_)
                    )
                }
                #[cfg(not(all(feature = "dist-client", target_os = "linux")))]
                {
                    false
                }
            },
        })?;
        #[cfg(all(feature = "dist-client", target_os = "linux"))]
        let command = {
            let mut command = command;
            command.address_space = self.address_space;
            if let Some(projection) = self.source.projection() {
                projection.command(&mut command)?;
            }
            if self.compiler.kind() == CCompilerKind::Clang
                && !super::canonical_native::observes_invocation(parsed)
                && !self
                    .env_vars
                    .iter()
                    .any(|(name, value)| name == "CCC_OVERRIDE_OPTIONS" && !value.is_empty())
                && let CSourceInput::Replay { prefix_maps, .. } = &self.source
            {
                super::clang::normalize_recorded_command(
                    &mut command,
                    prefix_maps.as_deref().unwrap_or_default(),
                    self.relocate_native_object,
                )?;
            }
            command
        };
        Ok(command)
    }

    #[cfg(all(feature = "dist-client", target_os = "linux"))]
    fn into_native_packaging(
        self: Box<Self>,
        path_transformer: dist::PathTransformer,
    ) -> Result<NativePackaging> {
        use super::packaging::CPackagingPolicy;
        validate_automatic_c_toolchain(&self.executable, &self.env_vars)?;
        let policy = if self.source.projection().is_some() {
            let mut physical = self.compiler.generate_native_command(CCompileContext {
                path_transformer: &mut dist::PathTransformer::new(),
                executable: &self.executable,
                parsed_args: &self.parsed_args,
                cwd: &self.cwd,
                env_vars: &self.env_vars,
                native_resolution: self.native_resolution.as_ref(),
                native_source: matches!(
                    self.source,
                    CSourceInput::Replay { .. } | CSourceInput::Probe(_)
                ),
            })?;
            physical.address_space = self.address_space;
            let physical = Box::new(physical.into_spec()?);
            if matches!(
                self.source,
                CSourceInput::Replay { .. } | CSourceInput::Probe(_)
            ) {
                CPackagingPolicy::ProjectedSourceReplay(physical)
            } else {
                CPackagingPolicy::ProjectedPreprocessed(physical)
            }
        } else if let CSourceInput::Replay { prefix_maps, .. } = &self.source {
            if prefix_maps.is_some() {
                CPackagingPolicy::SourceReplay
            } else {
                CPackagingPolicy::ExactSourceReplay
            }
        } else if matches!(self.source, CSourceInput::Probe(_)) {
            CPackagingPolicy::RawProbe
        } else if matches!(
            self.compiler.kind(),
            CCompilerKind::Gcc | CCompilerKind::Clang
        ) && !self.parsed_args.profile_generate
            && !self.parsed_args.language.is_c_like_header()
        {
            CPackagingPolicy::Preprocessed
        } else {
            CPackagingPolicy::Full
        };
        // A preprocessor proves source dependencies, not all codegen
        // dependencies. Assembly macros, inline assembly and compiler-
        // generated directives can select files without a literal .incbin
        // token. Keep the existing optimized input preparation, but let
        // the actual worker execution establish its complete closure.
        let observe = matches!(
            self.compiler.kind(),
            CCompilerKind::Gcc | CCompilerKind::Clang
        ) && !matches!(self.source, CSourceInput::CanonicalAssembly(_));
        let Self {
            parsed_args,
            cwd,
            source,
            known_executables,
            executable,
            compiler,
            env_vars,
            ..
        } = *self;
        trace!(
            "Native C inputs: {}",
            crate::util::debug_display(&parsed_args.input)
        );

        let inputs_packager = CInputsPackager {
            source,
            path_transformer,
            extra_dist_files: parsed_args.extra_dist_files,
            extra_hash_files: parsed_args.extra_hash_files,
        };
        let driver_args = parsed_args
            .common_args
            .into_iter()
            .chain(parsed_args.arch_args)
            .collect();
        let toolchain_packager = CToolchainPackager {
            executable,
            kind: compiler.native_toolchain_kind(),
            cwd,
            env_vars,
            driver_args,
            known_executables,
        };
        Ok(NativePackaging::c(
            inputs_packager,
            toolchain_packager,
            policy,
            observe,
        ))
    }

    fn outputs<'a>(&'a self) -> Box<dyn Iterator<Item = FileObjectSource> + 'a> {
        Box::new(
            self.parsed_args
                .outputs
                .iter()
                .map(|(k, output)| FileObjectSource {
                    key: k.to_string(),
                    path: output.path.clone(),
                    optional: output.optional,
                }),
        )
    }
}

#[cfg(all(feature = "dist-client", target_os = "linux"))]
pub(super) fn validate_automatic_c_toolchain(
    executable: &Path,
    env_vars: &[(OsString, OsString)],
) -> Result<()> {
    use std::io::Read as _;
    for (name, value) in env_vars {
        ensure!(
            !matches!(name.to_str(), Some("LD_PRELOAD" | "LD_AUDIT")) || value.is_empty(),
            "native C toolchain cannot automatically capture {}",
            name.to_string_lossy()
        );
    }
    let mut magic = [0; 2];
    fs::File::open(executable)?.read_exact(&mut magic)?;
    ensure!(
        magic != *b"#!",
        "native C compiler script requires direct driver discovery: {}",
        executable.display()
    );
    Ok(())
}

#[cfg(all(test, feature = "dist-client", target_os = "linux"))]
#[test]
fn automatic_c_toolchain_reports_unresolved_execution_contracts() -> Result<()> {
    let directory = tempfile::tempdir()?;
    let compiler = directory.path().join("compiler");
    fs::write(&compiler, b"\x7fELF")?;
    validate_automatic_c_toolchain(&compiler, &[])?;
    for variable in ["LD_PRELOAD", "LD_AUDIT"] {
        validate_automatic_c_toolchain(&compiler, &[(variable.into(), "".into())])?;
        let error =
            validate_automatic_c_toolchain(&compiler, &[(variable.into(), "extension.so".into())])
                .expect_err("unresolved loader override must be rejected");
        assert!(error.to_string().contains(variable));
    }
    fs::write(&compiler, b"#!/bin/sh\n")?;
    let error = validate_automatic_c_toolchain(&compiler, &[])
        .expect_err("script requires driver discovery");
    assert!(error.to_string().contains("direct driver discovery"));
    fs::remove_file(&compiler)?;
    assert!(validate_automatic_c_toolchain(&compiler, &[]).is_err());
    Ok(())
}

#[cfg(all(feature = "dist-client", target_os = "linux"))]
const EMPTY_ASSEMBLY_PATH: &str = "/sccache/empty-assembly.s";

#[cfg(all(feature = "dist-client", target_os = "linux"))]
pub(super) struct CInputsPackager {
    source: CSourceInput,
    path_transformer: dist::PathTransformer,
    extra_dist_files: Vec<PathBuf>,
    extra_hash_files: Vec<PathBuf>,
}

#[cfg(all(feature = "dist-client", target_os = "linux"))]
impl CInputsPackager {
    pub(super) fn native_mapping(self) -> Result<pkg::NativeInputPlan> {
        let Self {
            source,
            path_transformer,
            extra_dist_files,
            extra_hash_files,
        } = self;
        let mut inputs = pkg::CompilerInputs::new(path_transformer);
        let mut canonical = None;
        let mut probe = None;
        let mut source_prefix_maps = None;
        match source {
            CSourceInput::File { path, bytes, .. } => {
                if super::discovery::sandbox_null_input(&path)? {
                    ensure!(
                        bytes.is_empty(),
                        "cannot overlay compiler source bytes on the sandbox null device"
                    );
                } else {
                    inputs.file(&path, Some(bytes))?;
                }
            }
            CSourceInput::Replay {
                files,
                directories,
                prefix_maps,
                ..
            } => {
                for directory in directories {
                    inputs.directory(&directory)?;
                }
                for file in files {
                    inputs.file(&file, None)?;
                }
                source_prefix_maps = prefix_maps;
            }
            CSourceInput::CanonicalAssembly(bytes) => canonical = Some(bytes),
            CSourceInput::Stdin(_) => {}
            CSourceInput::Probe(source) => {
                if source.closed
                    && source.original != Path::new("-")
                    && source.original != Path::new("/dev/null")
                {
                    probe = Some((source.logical_input(), source.bytes));
                }
            }
        }
        for input_path in extra_hash_files.iter().chain(&extra_dist_files) {
            inputs.file(input_path, None)?;
        }
        let mut plan = inputs.into_native_input_plan()?;
        plan.source_prefix_maps = source_prefix_maps;
        if let Some((path, bytes)) = probe {
            use crate::build_runtime::{TreeMetadata, TreePath};
            plan.mapping.add_bytes(
                TreePath::new(path.as_os_str().as_encoded_bytes()[1..].to_vec())?,
                bytes.to_vec(),
                TreeMetadata::compiler_file(0o444),
            )?;
        }
        if let Some(assembly) = canonical {
            use crate::build_runtime::{TreeMetadata, TreePath};
            plan.mapping.add_bytes(
                TreePath::new(EMPTY_ASSEMBLY_PATH.as_bytes()[1..].to_vec())?,
                assembly,
                TreeMetadata {
                    mode: 0o444,
                    modified: TreeMetadata::COMPILER_DIRECTORY.modified,
                },
            )?;
        }
        Ok(plan)
    }
}

/// Content of the actual driver, selected compilation implementation and
/// external assembler. The version banner is not another compiler input.
struct CCompilerIdentity {
    #[cfg(all(feature = "dist-client", target_os = "linux"))]
    executables: HashSet<PathBuf>,
    driver: ContentId,
    implementation: Vec<ContentId>,
    assembler: Option<ContentId>,
}

#[cfg(all(feature = "dist-client", target_os = "linux"))]
pub(super) struct CToolchainPackager {
    executable: PathBuf,
    kind: CCompilerKind,
    cwd: PathBuf,
    env_vars: Vec<(OsString, OsString)>,
    driver_args: Vec<OsString>,
    known_executables: Option<HashSet<PathBuf>>,
}

#[cfg(all(target_os = "linux", feature = "dist-client"))]
impl CToolchainPackager {
    pub(super) fn executable(&self) -> &Path {
        &self.executable
    }

    pub(super) const fn gnu_driver_arguments(&self) -> bool {
        matches!(self.kind, CCompilerKind::Gcc | CCompilerKind::Clang)
    }
}

#[cfg(all(feature = "dist-client", target_os = "linux"))]
struct CExecutionInventory {
    executables: Vec<PathBuf>,
    helpers: Vec<(OsString, PathBuf)>,
    planned: bool,
}

#[cfg(all(
    feature = "dist-client",
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
struct AdditionalStageCode<'a> {
    known: Option<&'a HashSet<PathBuf>>,
    files: Vec<PathBuf>,
    seen: HashSet<PathBuf>,
}

#[cfg(all(
    feature = "dist-client",
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
impl AdditionalStageCode<'_> {
    fn observe(&mut self, executable: &Path, libraries: &[PathBuf]) -> Result<()> {
        let Some(known) = self.known else {
            return Ok(());
        };
        let executable = executable.canonicalize()?;
        if !known.contains(&executable) {
            for path in std::iter::once(executable)
                .chain(super::c_toolchain::compiler_code_paths(libraries, None)?)
            {
                if self.seen.insert(path.clone()) {
                    self.files.push(path);
                }
            }
        }
        Ok(())
    }
}

#[cfg(all(
    test,
    feature = "dist-client",
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
#[test]
fn real_cross_gcc_package_preserves_executable_helper_search_path() -> Result<()> {
    use std::os::unix::ffi::OsStringExt;

    let Some(executable) = std::env::var_os("SCCACHE_TEST_CROSS_GCC") else {
        return Ok(());
    };
    let executable = PathBuf::from(executable);
    let output = process::Command::new(&executable)
        .arg("-print-prog-name=as")
        .output()?;
    if !output.status.success() {
        bail!("GCC failed while identifying its assembler");
    }
    let assembler = PathBuf::from(OsString::from_vec(output.stdout.trim_ascii_end().to_vec()));
    assert!(assembler.is_absolute() && assembler.is_file());

    let temp = tempfile::tempdir()?;
    let packager = CToolchainPackager {
        executable,
        kind: CCompilerKind::Gcc,
        cwd: temp.path().to_owned(),
        env_vars: Vec::new(),
        driver_args: Vec::new(),
        known_executables: None,
    };
    let store = crate::build_runtime::NativeStore::open(&temp.path().join("store"))?;
    let tree = packager
        .package_builder(CToolchainScope::Full, None)?
        .0
        .into_native_toolchain()?
        .mapping
        .prepare()?
        .import(&store)?;
    let view = tree.materialize(temp.path(), &mut || Ok(()))?;
    let root = view.root();
    assert!(
        root.join(assembler.strip_prefix("/")?).is_file(),
        "packaged GCC assembler must resolve using the driver's original path"
    );
    Ok(())
}

#[cfg(all(
    feature = "dist-client",
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
impl CToolchainPackager {
    fn compiler_identity(
        &self,
        language: Language,
        external_assembler: bool,
        preparation: &super::native::NativePreparation,
    ) -> Result<CCompilerIdentity> {
        let driver = preparation
            .installed_file_digests(std::slice::from_ref(&self.executable))?
            .into_iter()
            .next()
            .context("missing driver digest")?;
        let driver = driver.id;
        let mut executables = HashSet::from([self.executable.canonicalize()?]);
        let mut files = super::c_toolchain::selected_compiler_libraries(
            &self.executable,
            &self.env_vars,
            &self.cwd,
            None,
        )?;
        if self.kind == CCompilerKind::Gcc {
            let frontend = match language {
                // Raw assembly bypasses the frontend; assembly-with-cpp
                // actually executes cc1 during preprocessing and replay.
                Language::Assembler => None,
                Language::Cxx
                | Language::CxxHeader
                | Language::CxxPreprocessed
                | Language::CxxModule => Some("cc1plus"),
                Language::ObjectiveC
                | Language::ObjectiveCHeader
                | Language::ObjectiveCPreprocessed => Some("cc1obj"),
                Language::ObjectiveCxx
                | Language::ObjectiveCxxHeader
                | Language::ObjectiveCxxPreprocessed => Some("cc1objplus"),
                _ => Some("cc1"),
            };
            if let Some(name) = frontend {
                let path = self
                    .named_tool("prog", name, CToolchainScope::Preprocessed)?
                    .context("GCC selected frontend unavailable")?;
                files.extend(super::c_toolchain::selected_compiler_libraries(
                    &path,
                    &self.env_vars,
                    &self.cwd,
                    None,
                )?);
                executables.insert(path.canonicalize()?);
                files.push(path);
            }
            if let Some(path) = self.named_tool("file", "specs", CToolchainScope::Preprocessed)? {
                files.push(path);
            }
        }
        let mut seen = HashSet::new();
        // Preserve selection order, not installation pathname order. A path
        // alias for the same selected implementation is not another input.
        let mut selected = Vec::new();
        for path in files {
            if seen.insert(path.canonicalize()?) {
                selected.push(path);
            }
        }
        let implementation = preparation
            .installed_file_digests(&selected)?
            .into_iter()
            .map(|blob| blob.id)
            .collect::<Vec<_>>();
        let mut diagnostic_files = vec![self.executable.clone()];
        diagnostic_files.extend(selected);
        let mut diagnostic_digests = vec![driver];
        diagnostic_digests.extend(implementation.iter().copied());
        let assembler = if external_assembler {
            let path = self
                .named_tool("prog", "as", CToolchainScope::Preprocessed)?
                .context("selected assembler unavailable")?;
            executables.insert(path.canonicalize()?);
            let mut identity = CompilerKeyHasher::new();
            identity.delimiter(b"c-selected-assembler-v1");
            let libraries = super::c_toolchain::selected_compiler_libraries(
                &path,
                &self.env_vars,
                &self.cwd,
                None,
            )?;
            let selected = std::iter::once(path).chain(libraries).collect::<Vec<_>>();
            for blob in preparation.installed_file_digests(&selected)? {
                identity.update(blob.id.as_bytes());
                diagnostic_digests.push(blob.id);
            }
            diagnostic_files.extend(selected);
            Some(identity.finish())
        } else {
            None
        };
        crate::server::activity::compiler_libraries(&diagnostic_files, &diagnostic_digests);
        Ok(CCompilerIdentity {
            executables,
            driver,
            implementation,
            assembler,
        })
    }

    fn named_tool_output(&self, kind: &str, name: &str) -> Result<process::Output> {
        let argument = OsString::from(format!("-print-{kind}-name={name}"));
        #[cfg(target_env = "gnu")]
        if matches!(self.kind, CCompilerKind::Gcc | CCompilerKind::Clang)
            && !super::c_driver_environment::opaque_driver_extension(&self.driver_args)
            && !self.env_vars.iter().any(|(name, value)| {
                matches!(
                    name.to_str(),
                    Some("LD_PRELOAD" | "LD_AUDIT" | "CCC_OVERRIDE_OPTIONS")
                ) && !value.is_empty()
            })
            && validate_automatic_c_toolchain(&self.executable, &self.env_vars).is_ok()
        {
            let mut arguments = super::gcc::tool_lookup_arguments(&self.driver_args)?;
            let environment = super::c_driver_environment::link_environment(
                &arguments,
                self.env_vars.clone(),
                false,
            );
            arguments.push(argument);
            return super::compiler_query::run_sync(
                &self.executable,
                &self.cwd,
                environment,
                arguments,
                None,
                super::compiler_query::Reuse::Verified,
            );
        }

        let mut arguments = self.driver_args.clone();
        arguments.push(argument);
        super::compiler_query::run_sync(
            &self.executable,
            &self.cwd,
            self.env_vars.iter().cloned(),
            arguments,
            None,
            super::compiler_query::Reuse::CaptureOnly,
        )
    }

    fn named_tool(
        &self,
        kind: &str,
        name: &str,
        scope: CToolchainScope,
    ) -> Result<Option<PathBuf>> {
        use std::os::unix::ffi::OsStringExt;
        let output = self.named_tool_output(kind, name)?;
        if !output.status.success() {
            return Ok(None);
        }
        let mut bytes = output.stdout;
        if bytes.last() == Some(&b'\n') {
            bytes.pop();
        }
        let path = PathBuf::from(OsString::from_vec(bytes));
        if path.is_absolute() {
            return Ok(path.is_file().then_some(path));
        }
        if path.components().count() > 1 {
            let path = self.cwd.join(path);
            return Ok(path.is_file().then_some(path));
        }
        if kind != "prog" {
            return Ok(None);
        }
        let search = self
            .env_vars
            .iter()
            .rev()
            .find(|(key, _)| key == "PATH")
            .map_or_else(
                || OsString::from("/bin:/usr/bin"),
                |(_, value)| value.clone(),
            );
        let Some(path) = which::which_in(path, Some(search), &self.cwd).ok() else {
            return Ok(None);
        };
        // PATH aliases are not execution inputs. Package the selected
        // executable, rather than the spelling of the caller's search dir.
        if scope == CToolchainScope::Preprocessed {
            Ok(Some(path.canonicalize()?))
        } else {
            Ok(Some(path))
        }
    }
}

#[cfg(feature = "dist-client")]
#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
impl CToolchainPackager {
    /// Discover a driver installation only after a source-query cache miss.
    /// Its selected files are supplied as runtime inputs, not an additional
    /// prerequisite to replaying an already retained dependency closure.
    pub(super) fn probe_bootstrap(
        kind: CCompilerKind,
        command: &crate::build_runtime::CommandSpec,
    ) -> Result<pkg::NativeToolchain> {
        use std::os::unix::ffi::OsStringExt as _;
        let packager = Self {
            executable: PathBuf::from(OsString::from_vec(command.executable.as_bytes().to_vec())),
            kind,
            cwd: PathBuf::from(OsString::from_vec(command.cwd.as_bytes().to_vec())),
            env_vars: command
                .environment
                .iter()
                .map(|(name, value)| {
                    (
                        OsString::from_vec(name.clone()),
                        OsString::from_vec(value.clone()),
                    )
                })
                .collect(),
            driver_args: command
                .arguments
                .iter()
                .cloned()
                .map(OsString::from_vec)
                .collect(),
            known_executables: None,
        };
        packager
            .package_builder(CToolchainScope::Full, None)?
            .0
            .into_native_toolchain()
    }

    pub(super) fn supports_stage_planning(&self) -> bool {
        matches!(self.kind, CCompilerKind::Gcc | CCompilerKind::Clang)
            && !self
                .env_vars
                .iter()
                .any(|(name, value)| name == "CCC_OVERRIDE_OPTIONS" && !value.is_empty())
    }

    fn planned_helpers(
        &self,
        command: &crate::build_runtime::CommandSpec,
        scope: CToolchainScope,
    ) -> Result<Vec<(OsString, PathBuf)>> {
        use std::os::unix::ffi::{OsStrExt, OsStringExt};
        let arguments = command
            .arguments
            .iter()
            .cloned()
            .map(OsString::from_vec)
            .collect::<Vec<_>>();
        let environment = self.env_vars.iter().cloned().collect::<BTreeMap<_, _>>();
        let private = tempfile::Builder::new()
            .prefix("sccache-c-stage-plan-")
            .tempdir()?;
        let (output, _) = super::driver_plan::query_driver(
            &self.executable,
            &arguments,
            &self.cwd,
            &environment,
            private.path(),
        )?;
        let (link, stages) = super::driver_plan::dry_commands(&output.stderr)?;
        ensure!(link.is_none(), "C compile plan contains a linker stage");
        let path = environment
            .get(OsStr::new("PATH"))
            .map_or_else(|| OsStr::new("/bin:/usr/bin"), OsString::as_os_str);
        let mut selected = Vec::new();
        let mut seen = HashSet::new();
        for (program, _) in stages {
            let name = program
                .file_name()
                .context("driver stage has no executable name")?
                .to_owned();
            let physical =
                if program.is_absolute() || program.as_os_str().as_bytes().contains(&b'/') {
                    let selected = self.cwd.join(program);
                    // GCC may expand a PATH-selected stage to an absolute
                    // spelling in its dry run. The same driver will search
                    // the admitted private PATH at execution. Do not retain
                    // the caller's /bin versus /usr/bin alias solely because
                    // the driver already expanded the search result.
                    if scope == CToolchainScope::Preprocessed
                        && which::which_in(&name, Some(path), &self.cwd)
                            .is_ok_and(|candidate| candidate == selected)
                    {
                        selected.canonicalize()?
                    } else {
                        selected
                    }
                } else {
                    let selected =
                        which::which_in(&program, Some(path), &self.cwd).with_context(|| {
                            format!(
                                "selected C driver helper unavailable: {}",
                                program.display()
                            )
                        })?;
                    if scope == CToolchainScope::Preprocessed {
                        selected.canonicalize()?
                    } else {
                        selected
                    }
                };
            ensure!(
                physical.is_file(),
                "selected C driver helper unavailable: {}",
                physical.display()
            );
            if seen.insert((name.clone(), physical.clone())) {
                selected.push((name, physical));
            }
        }
        Ok(selected)
    }

    fn execution_inventory(
        &self,
        scope: CToolchainScope,
        command: Option<&crate::build_runtime::CommandSpec>,
    ) -> Result<CExecutionInventory> {
        let planned = command.is_some();
        let selected = if let Some(command) = command {
            self.planned_helpers(command, scope)?
        } else {
            // Opaque driver extensions and other compiler families do not
            // expose a proven non-executing stage graph.
            let programs: &[&str] = match self.kind {
                CCompilerKind::Gcc => &[
                    "as",
                    "objcopy",
                    "ld",
                    "collect2",
                    "lto-wrapper",
                    "lto1",
                    "cc1",
                    "cc1plus",
                ],
                CCompilerKind::Nvhpc => &["as", "objcopy", "llc", "acclnk"],
                _ => &["as", "objcopy"],
            };
            let mut selected = Vec::new();
            for name in programs {
                if let Some(path) = self.named_tool("prog", name, scope)? {
                    selected.push((OsString::from(name), path));
                }
            }
            selected
        };
        let mut executables = vec![self.executable.clone()];
        executables.extend(selected.iter().map(|(_, path)| path.clone()));
        Ok(CExecutionInventory {
            executables,
            helpers: selected,
            planned,
        })
    }

    fn add_driver_files(
        &self,
        builder: &mut pkg::ToolchainPackageBuilder,
        scope: CToolchainScope,
        planned: bool,
    ) -> Result<()> {
        if Path::new("/etc/ld.so.conf").is_file() {
            builder.add_file("/etc/ld.so.conf".into())?;
        }
        let ld_conf_dir = Path::new("/etc/ld.so.conf.d");
        if ld_conf_dir.is_dir() {
            builder.add_dir_contents(ld_conf_dir)?;
        }
        let add_named_file =
            |builder: &mut pkg::ToolchainPackageBuilder, name: &str| -> Result<()> {
                if let Some(path) = self.named_tool("file", name, scope)? {
                    builder.add_file(path)?;
                }
                Ok(())
            };
        match self.kind {
            CCompilerKind::Clang => {
                if let Some(limits_h) = self.named_tool("file", "include/limits.h", scope)? {
                    let include_dir = limits_h
                        .parent()
                        .context("clang builtin limits.h path has no parent directory")?;
                    builder.add_dir_contents(include_dir)?;
                }
            }
            CCompilerKind::Gcc => {
                add_named_file(builder, "specs")?;
                if !planned {
                    add_named_file(builder, "liblto_plugin.so")?;
                }
            }
            CCompilerKind::Cicc
            | CCompilerKind::CudaFE
            | CCompilerKind::Ptxas
            | CCompilerKind::Nvcc => {}
            CCompilerKind::Nvhpc => {
                for name in ["cpp1", "cpp2", "opt"] {
                    add_named_file(builder, name)?;
                }
            }
            CCompilerKind::Diab | CCompilerKind::Msvc | CCompilerKind::TaskingVX => {
                bail!(
                    "distributed toolchain packaging is not implemented for {:?}",
                    self.kind
                );
            }
        }
        Ok(())
    }

    pub(super) fn package_builder(
        &self,
        scope: CToolchainScope,
        command: Option<&crate::build_runtime::CommandSpec>,
    ) -> Result<(pkg::ToolchainPackageBuilder, Vec<PathBuf>)> {
        use crate::server::activity::{IntervalKind, TraceInterval};
        let inventory_span = TraceInterval::new(IntervalKind::CToolchainInventory);
        info!("Generating toolchain {}", self.executable.display());
        let inventory = self.execution_inventory(scope, command)?;
        let mut builder = pkg::ToolchainPackageBuilder::new();
        builder.add_common()?;
        self.add_driver_files(&mut builder, scope, inventory.planned)?;
        drop(inventory_span);
        // Bind additional actual stages to the very same selected runtime
        // closure used to construct the immutable toolchain, not another probe.
        let mut additional = AdditionalStageCode {
            known: if inventory.planned {
                self.known_executables.as_ref()
            } else {
                None
            },
            files: Vec::new(),
            seen: HashSet::new(),
        };
        if scope == CToolchainScope::Preprocessed {
            super::c_toolchain::prepare_search(
                &mut builder,
                &inventory.executables,
                &inventory.helpers,
                &self.env_vars,
                &self.cwd,
                &mut |executable, libraries| additional.observe(executable, libraries),
            )?;
        } else if inventory.planned {
            let mut seen = HashSet::new();
            for executable in inventory.executables {
                if !seen.insert(executable.clone()) {
                    continue;
                }
                let libraries = super::dynamic_dependencies::selected_runtime_files(
                    &executable,
                    &self.env_vars,
                    &self.cwd,
                )?;
                additional.observe(&executable, &libraries)?;
                builder.add_resolved_executable(&executable, &libraries, &self.cwd)?;
            }
        } else {
            for executable in inventory.executables {
                builder.add_executable_and_deps(executable, &self.env_vars, &self.cwd)?;
            }
        }
        Ok((builder, additional.files))
    }
}

#[cfg(all(
    test,
    feature = "dist-client",
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
mod reachable_stage_tests {
    use super::*;
    use crate::build_runtime::{CommandSpec, PreparedTree, SourceDigestCache, TreeEntry, TreePath};
    use std::{
        collections::BTreeSet,
        os::unix::ffi::OsStrExt,
        time::{Duration, Instant},
    };

    fn gcc_packager(cwd: &Path) -> Result<CToolchainPackager> {
        Ok(CToolchainPackager {
            executable: which::which("gcc")?,
            kind: CCompilerKind::Gcc,
            cwd: cwd.canonicalize()?,
            env_vars: vec![
                ("PATH".into(), "/usr/bin:/bin".into()),
                ("LC_ALL".into(), "C".into()),
            ],
            driver_args: Vec::new(),
            known_executables: None,
        })
    }

    fn command(
        packager: &CToolchainPackager,
        language: &str,
        extra: &[&str],
    ) -> Result<CommandSpec> {
        crate::compiler::NativeCommand {
            address_space: crate::build_runtime::AddressSpaceLayout::Inherited,
            argv0: None,
            executable: packager
                .executable
                .to_str()
                .context("non-UTF8 compiler")?
                .into(),
            arguments: ["-x", language, "-c", "/dev/null", "-o", "/out/object.o"]
                .into_iter()
                .chain(extra.iter().copied())
                .map(str::to_owned)
                .collect(),
            env_vars: Vec::new(),
            cwd: packager.cwd.to_str().context("non-UTF8 directory")?.into(),
        }
        .into_spec()
    }

    fn select_known(packager: &mut CToolchainPackager, command: &CommandSpec) -> Result<()> {
        let known = packager
            .planned_helpers(command, CToolchainScope::Preprocessed)?
            .into_iter()
            .map(|(_, path)| path.canonicalize())
            .chain(std::iter::once(packager.executable.canonicalize()))
            .collect::<std::io::Result<HashSet<_>>>()?;
        packager.known_executables = Some(known);
        Ok(())
    }

    fn capture(
        packager: &CToolchainPackager,
        cache: &SourceDigestCache,
        planned: Option<&CommandSpec>,
    ) -> Result<(PreparedTree, Vec<PathBuf>)> {
        let (builder, additional) =
            packager.package_builder(CToolchainScope::Preprocessed, planned)?;
        let tree = builder
            .into_native_toolchain()?
            .mapping
            .prepare_with_cache(cache, None)?;
        Ok((tree, additional))
    }

    fn tree_path(path: &Path) -> Result<TreePath> {
        TreePath::new(path.strip_prefix("/")?.as_os_str().as_bytes().to_vec())
    }

    // GCC installations may emit target-prefixed binutils names, unqualified
    // names or absolute paths. Compare the selected physical executable,
    // not the distribution-specific spelling of the driver's program.
    fn gcc_selected_tool(packager: &CToolchainPackager, name: &str) -> Result<PathBuf> {
        Ok(packager
            .named_tool("prog", name, CToolchainScope::Preprocessed)?
            .with_context(|| format!("missing installed GCC tool {name}"))?
            .canonicalize()?)
    }

    #[cfg(target_env = "gnu")]
    #[tokio::test]
    #[ignore = "requires GCC and Linux ptrace"]
    async fn repeated_gcc_tool_queries_follow_changed_search_candidates() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let mut packager = gcc_packager(temp.path())?;
        packager.executable = "/usr/bin/gcc".into();
        let preferred = temp.path().join("preferred");
        fs::create_dir(&preferred)?;
        let candidate = preferred.join("cc1");
        let specs = preferred.join("specs");
        packager.driver_args.push("-B".into());
        let mut prefix = preferred.into_os_string();
        prefix.push("/");
        packager.driver_args.push(prefix);
        let original = gcc_selected_tool(&packager, "cc1")?;
        let original_specs = packager.named_tool("file", "specs", CToolchainScope::Preprocessed)?;
        let mut variant = gcc_packager(temp.path())?;
        variant.executable = packager.executable.clone();
        variant.driver_args.clone_from(&packager.driver_args);
        variant.driver_args.extend(
            [
                "-O2",
                "-g",
                "-Werror",
                "-fdebug-prefix-map=/different/checkout=/src",
            ]
            .map(OsString::from),
        );
        variant
            .env_vars
            .push(("CARGO_MANIFEST_DIR".into(), "/different/checkout".into()));
        let default_specs = process::Command::new(&packager.executable)
            .arg("-dumpspecs")
            .current_dir(&packager.cwd)
            .env_clear()
            .envs(packager.env_vars.iter().cloned())
            .output()?;
        ensure!(
            default_specs.status.success(),
            "GCC could not report its default specs"
        );
        let store = Arc::new(crate::server::shared::probe_store::ProbeStore::default());
        let (transport, broker) = crate::server::shared::digests::test_transport(
            ContentId::of(b"GCC tool lookup fixture"),
            store,
        )?;
        let admission = super::super::preparation::Admission::default().with_probes(Arc::new(
            super::super::probe_memo::ProbeMemo::shared(transport),
        ));
        // Observe the missing preferred candidates after the fixture's
        // directory timestamp race window, then change the search results.
        tokio::time::sleep(Duration::from_secs(4)).await;
        let query = || gcc_selected_tool(&packager, "cc1");
        let query_specs = || packager.named_tool("file", "specs", CToolchainScope::Preprocessed);
        let result = admission
            .scope(async {
                for _ in 0..2 {
                    assert_eq!(query()?, original);
                    assert_eq!(query_specs()?, original_specs);
                }
                assert_eq!(gcc_selected_tool(&variant, "cc1")?, original);
                assert_eq!(
                    variant.named_tool("file", "specs", CToolchainScope::Preprocessed)?,
                    original_specs
                );
                std::os::unix::fs::symlink("/usr/bin/true", &candidate)?;
                fs::write(&specs, default_specs.stdout)?;
                assert_eq!(query()?, Path::new("/usr/bin/true").canonicalize()?);
                assert_eq!(
                    query_specs()?
                        .context("new specs were not selected")?
                        .canonicalize()?,
                    specs.canonicalize()?
                );
                assert_eq!(
                    gcc_selected_tool(&variant, "cc1")?,
                    Path::new("/usr/bin/true").canonicalize()?
                );
                fs::remove_file(candidate)?;
                fs::remove_file(specs)?;
                assert_eq!(query()?, original);
                assert_eq!(query_specs()?, original_specs);
                Ok(())
            })
            .await;
        drop(admission);
        broker
            .join()
            .map_err(|_| anyhow::anyhow!("memo broker panicked"))??;
        result
    }

    #[test]
    #[ignore = "requires installed Clang-CL and Linux ptrace"]
    fn clang_cl_packages_selected_llvm_driver_and_builtin_headers() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let compiler = super::super::msvc::Msvc {
            includes_prefix: "Note: including file:".into(),
            is_clang: true,
            version: None,
        };
        let mut packager = CToolchainPackager {
            executable: which::which("clang-cl")?,
            kind: compiler.native_toolchain_kind(),
            cwd: temp.path().canonicalize()?,
            env_vars: vec![
                ("PATH".into(), "/usr/bin:/bin".into()),
                ("LC_ALL".into(), "C".into()),
            ],
            driver_args: Vec::new(),
            known_executables: None,
        };
        fs::write(
            packager.cwd.join("unit.c"),
            b"#include <limits.h>\nint answer = CHAR_BIT;\n",
        )?;
        let command = crate::compiler::NativeCommand {
            address_space: crate::build_runtime::AddressSpaceLayout::Inherited,
            argv0: None,
            executable: packager
                .executable
                .to_str()
                .context("non-UTF8 compiler")?
                .into(),
            arguments: ["/c", "/nologo", "unit.c", "/Founit.obj"]
                .into_iter()
                .map(str::to_owned)
                .collect(),
            env_vars: Vec::new(),
            cwd: packager.cwd.to_str().context("non-UTF8 directory")?.into(),
        }
        .into_spec()?;
        select_known(&mut packager, &command)?;
        let header = packager
            .named_tool("file", "include/limits.h", CToolchainScope::Preprocessed)?
            .context("missing Clang-CL builtin limits.h")?;
        let (tree, _) = capture(&packager, &SourceDigestCache::default(), Some(&command))?;
        for path in [
            &packager.executable,
            &packager.executable.canonicalize()?,
            &header,
        ] {
            assert!(
                tree.manifest().entries.contains_key(&tree_path(path)?),
                "{path:?}"
            );
        }
        Ok(())
    }

    #[test]
    #[ignore = "requires installed GCC C and C++ frontends"]
    fn gcc_execution_inventory_follows_actual_compilation_stages() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let packager = gcc_packager(temp.path())?;
        for (language, extra, expected) in [
            ("c", &[][..], &["cc1", "as"][..]),
            (
                "c++",
                &["-g", "-gsplit-dwarf"][..],
                &["cc1plus", "as", "objcopy"][..],
            ),
            ("c", &["-flto"][..], &["cc1", "as"][..]),
            ("c-header", &[][..], &["cc1"][..]),
            ("assembler", &[][..], &["as"][..]),
            ("assembler-with-cpp", &[][..], &["cc1", "as"][..]),
        ] {
            let selected = packager.planned_helpers(
                &command(&packager, language, extra)?,
                CToolchainScope::Preprocessed,
            )?;
            let actual = selected
                .iter()
                .map(|(_, path)| path.canonicalize())
                .collect::<std::io::Result<Vec<_>>>()?;
            let expected = expected
                .iter()
                .map(|name| gcc_selected_tool(&packager, name))
                .collect::<Result<Vec<_>>>()?;
            assert_eq!(actual, expected, "{language} {extra:?}");
        }
        Ok(())
    }

    #[test]
    #[ignore = "requires installed GCC C and C++ frontends"]
    fn gcc_execution_inventory_excludes_unreachable_and_binds_split_dwarf_code() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let mut packager = gcc_packager(temp.path())?;
        let ordinary = command(&packager, "c", &[])?;
        let unreachable = packager
            .named_tool("prog", "collect2", CToolchainScope::Preprocessed)?
            .context("missing installed collect2")?
            .canonicalize()?;
        select_known(&mut packager, &ordinary)?;
        let cache = SourceDigestCache::default();
        let (tree, extra) = capture(&packager, &cache, Some(&ordinary))?;
        assert_eq!(extra, [] as [PathBuf; 0]);
        assert!(
            !tree
                .manifest()
                .entries
                .contains_key(&tree_path(&unreachable)?)
        );
        let cxx = command(&packager, "c++", &[])?;
        select_known(&mut packager, &cxx)?;
        let split = command(&packager, "c++", &["-g", "-gsplit-dwarf"])?;
        let objcopy = gcc_selected_tool(&packager, "objcopy")?;
        let (tree, additional) = capture(&packager, &cache, Some(&split))?;
        assert_eq!(additional.first(), Some(&objcopy));
        for file in additional {
            assert!(
                tree.manifest().entries.contains_key(&tree_path(&file)?),
                "{file:?}"
            );
        }
        Ok(())
    }

    fn measure(
        packager: &CToolchainPackager,
        cache: &SourceDigestCache,
        planned: Option<&CommandSpec>,
    ) -> Result<(Duration, usize, u64)> {
        let start = Instant::now();
        let (tree, _) = capture(packager, cache, planned)?;
        let elapsed = start.elapsed();
        let mut blobs = BTreeSet::new();
        let mut bytes = 0;
        for entry in tree.manifest().entries.values() {
            if let TreeEntry::File { blob, .. } = entry
                && blobs.insert(blob.id)
            {
                bytes += blob.size;
            }
        }
        Ok((elapsed, blobs.len(), bytes))
    }

    #[test]
    #[ignore = "requires installed GCC; compares broad and action-specific capture"]
    fn gcc_reachable_toolchain_capture_benchmark() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let packager = gcc_packager(temp.path())?;
        let cache = SourceDigestCache::default();
        for (language, extra) in [
            ("c", &[][..]),
            ("c++", &["-g", "-gsplit-dwarf"][..]),
            ("assembler", &[][..]),
        ] {
            let command = command(&packager, language, extra)?;
            let _ = measure(&packager, &cache, None)?;
            let _ = measure(&packager, &cache, Some(&command))?;
            let mut old = Vec::new();
            let mut new = Vec::new();
            for index in 0..7 {
                if index % 2 == 0 {
                    old.push(measure(&packager, &cache, None)?);
                    new.push(measure(&packager, &cache, Some(&command))?);
                } else {
                    new.push(measure(&packager, &cache, Some(&command))?);
                    old.push(measure(&packager, &cache, None)?);
                }
            }
            old.sort_unstable();
            new.sort_unstable();
            println!(
                "{language} {extra:?}: broad {:?}, reachable {:?}",
                old[3], new[3]
            );
            assert!(new[3].1 < old[3].1);
            assert!(new[3].2 < old[3].2);
        }
        Ok(())
    }
}

pub(super) const INPUT_FILE_NAME_DOMAIN: &[u8] = b"c-input-file-name-v1";

/// The file name of `input` to put in the hash key, if any.
///
/// The inputs of nvcc's device-code steps are its own temporaries, named after
/// the source, and identical device code from different sources is meant to be
/// shared.
/// The exact directory emitted as debug compilation metadata, after the
/// compiler's last matching prefix-map rule. Worktrees may safely share C/C++
/// objects without debug information or when their debug directories map to
/// the same path, but not when emitted `DW_AT_comp_dir` would differ.
///
/// The original (not previously transformed) path is tested against each
/// mapping, with the last match winning; both GCC and Clang use this order.
/// These switches select a debugging information level on GCC/Clang.
/// Modifiers such as `-gcolumn-info`, `-gz`, and `-gstrict-dwarf` do not
/// enable it by themselves; treating every `-g*` option as an enabler would
/// unnecessarily partition cache entries for ordinary optimized builds.
pub(super) fn enables_debug_information(arg: &[u8]) -> bool {
    matches!(
        arg,
        b"-g" | b"-ggdb" | b"-gline-tables-only" | b"-gmlt" | b"-gmodules" | b"-gcodeview"
    ) || matches!(
        arg,
        b"-g1" | b"-g2" | b"-g3" | b"-ggdb1" | b"-ggdb2" | b"-ggdb3"
    ) || arg.starts_with(b"-gdwarf-")
}

fn debug_path_option(arg: &OsStr) -> bool {
    let bytes = arg.as_encoded_bytes();
    if let Some(operand) = bytes.strip_prefix(b"-Wa,--debug-prefix-map=") {
        // A forwarded argument may contain additional assembler switches.
        return !operand.contains(&b',');
    }
    [
        b"-fdebug-prefix-map=".as_slice(),
        b"-ffile-prefix-map=",
        b"-fmacro-prefix-map=",
        b"-fdebug-compilation-dir=",
        b"--debug-prefix-map=",
    ]
    .iter()
    .any(|prefix| bytes.starts_with(prefix))
}

fn effective_debug_compilation_dir(
    kind: CCompilerKind,
    version: Option<&str>,
    language: Language,
    cwd: &Path,
    args: &[OsString],
) -> Option<Vec<u8>> {
    let mut debug_enabled = false;
    let mut clang_debug_forced = false;
    let mut clang_frontend_next = false;
    let mut explicit_directory = None;
    let mut maps = Vec::new();
    let mut args = args.iter().map(|arg| arg.as_encoded_bytes());
    while let Some(arg) = args.next() {
        // `-Xclang -debug-info-kind=limited` enables DWARF without `-g`.
        // It is forwarded directly to Clang's frontend, independently of the
        // driver's -g option order. Do not confuse it with a regular option.
        if arg == b"-Xclang" {
            clang_frontend_next = true;
            continue;
        }
        if std::mem::take(&mut clang_frontend_next) {
            if let Some(kind) = arg.strip_prefix(b"-debug-info-kind=") {
                clang_debug_forced = kind != b"none";
            }
            if let Some(path) = arg.strip_prefix(b"-fdebug-compilation-dir=") {
                explicit_directory = Some(path.to_vec());
            }
            // Frontend options can also contain normal debug prefix mappings.
            // Apply them through the same last-match rule below.
        }
        if matches!(arg, b"-g0" | b"-ggdb0") {
            debug_enabled = false;
        } else if enables_debug_information(arg) {
            debug_enabled = true;
        }
        if let Some(path) = arg.strip_prefix(b"-fdebug-compilation-dir=") {
            explicit_directory = Some(path.to_vec());
        } else if arg == b"-fdebug-compilation-dir" {
            explicit_directory = args.next().map(<[u8]>::to_vec);
        }
        for option in [b"-fdebug-prefix-map=".as_slice(), b"-ffile-prefix-map="] {
            if let Some(mapping) = arg.strip_prefix(option)
                && let Some((from, to)) = super::canonical_native::debug_prefix_map_operands(
                    kind, version, language, mapping,
                )
            {
                maps.push((from.to_vec(), to.to_vec()));
            }
        }
    }
    if !(debug_enabled || clang_debug_forced) {
        return None;
    }
    let original =
        explicit_directory.unwrap_or_else(|| cwd.as_os_str().as_encoded_bytes().to_vec());
    let mut effective = original.clone();
    for (from, to) in maps {
        if original.starts_with(&from) {
            effective = to;
            effective.extend_from_slice(&original[from.len()..]);
        }
    }
    Some(effective)
}

pub(super) fn hashed_input_file_name(language: Language, input: &Path) -> Option<&OsStr> {
    match language {
        Language::CudaFE | Language::Ptx | Language::Cubin => None,
        _ => input.file_name(),
    }
}

/// The cache is versioned by the inputs to `HashKeyParams::compute`.
pub const CACHE_VERSION: &[u8] = b"21";

/// Environment variables that are factored into the cache key.
static CACHED_ENV_VARS: LazyLock<HashSet<&'static OsStr>> = LazyLock::new(|| {
    super::c_driver_environment::DARWIN_ENVIRONMENT
        .iter()
        .copied()
        .chain(std::iter::once("CCC_OVERRIDE_OPTIONS"))
        .map(OsStr::new)
        .collect()
});

/// Feed normalized compiler arguments into the digest with unambiguous boundaries.
///
/// C compiler argv may contain non-UTF-8 bytes, including 0xff on Unix.
/// A one-byte separator therefore aliases a single argument containing that
/// byte with two distinct arguments. Frame both count and byte lengths.
pub fn hash_arguments(m: &mut CompilerKeyHasher, arguments: &[OsString], basedirs: &[Vec<u8>]) {
    m.delimiter(b"c-argv-v1");
    m.update(&(arguments.len() as u128).to_le_bytes());
    for argument in canonical_argument_bytes(arguments, basedirs) {
        hash_length_prefixed(m, &argument);
    }
}

fn canonical_argument_bytes<'a>(
    arguments: &'a [OsString],
    basedirs: &'a [Vec<u8>],
) -> impl Iterator<Item = Cow<'a, [u8]>> {
    let mut literal_operand = false;
    arguments.iter().map(move |argument| {
        let bytes = argument.as_encoded_bytes();
        let literal = std::mem::take(&mut literal_operand);
        if literal {
            Cow::Borrowed(bytes)
        } else {
            literal_operand = matches!(bytes, b"-D" | b"/D" | b"-U" | b"/U");
            strip_basedirs_from_arg(bytes, basedirs)
        }
    })
}

/// Distinguish length and payload even when arbitrary, non-UTF8 bytes occur.
pub(super) fn hash_length_prefixed(m: &mut CompilerKeyHasher, bytes: &[u8]) {
    m.update(&(bytes.len() as u128).to_le_bytes());
    m.update(bytes);
}

/// Preserve the identity and cardinality of auxiliary inputs separately from
/// the optional external assembler. They may coincidentally have equal digests.
pub(super) fn hash_auxiliary_inputs(
    m: &mut CompilerKeyHasher,
    extra_hashes: &[ContentId],
    assembler_digest: Option<ContentId>,
) {
    m.delimiter(b"c-auxiliary-inputs-v2");
    m.update(&(extra_hashes.len() as u128).to_le_bytes());
    for hash in extra_hashes {
        hash_length_prefixed(m, hash.as_bytes());
    }
    if let Some(digest) = assembler_digest {
        m.update(&[1]);
        hash_length_prefixed(m, digest.as_bytes());
    } else {
        m.update(&[0]);
    }
}

/// A source filename is embedded in some C objects but not in others.
/// Keep presence distinct from the next hash field, even for empty names.
pub(super) fn hash_input_file_name_marker(m: &mut CompilerKeyHasher, present: bool) {
    m.delimiter(INPUT_FILE_NAME_DOMAIN);
    m.update(&[u8::from(present)]);
}

/// Hash the effective compiler environment dependencies, not the order
/// of the caller's environment vector or superseded assignments.
pub(super) fn hash_cached_env_vars(
    m: &mut CompilerKeyHasher,
    env_vars: &[(OsString, OsString)],
    dependencies: &HashSet<&'static OsStr>,
) {
    m.delimiter(b"c-cached-env-v2");
    let effective = env_vars
        .iter()
        .filter(|(name, _)| dependencies.contains(name.as_os_str()))
        .map(|(name, value)| (name.as_os_str(), value.as_os_str()))
        .collect::<BTreeMap<_, _>>();
    m.update(&(effective.len() as u128).to_le_bytes());
    for (name, value) in effective {
        hash_length_prefixed(m, name.as_encoded_bytes());
        hash_length_prefixed(m, value.as_encoded_bytes());
    }
}

/// Parameters for computing a hash key for C/C++ compilation caching.
///
/// Construct with required fields via [`HashKeyParams::new`], then add optional
/// fields with builder methods.
///
/// # Example
/// ```ignore
/// let hash = HashKeyParams::new(
///     ContentId::of(b"compiler"),          // compiler_digest
///     Language::C,        // language
///     &args,             // arguments
///     output             // preprocessor_output
/// )
/// .with_extra_hashes(&extra)
/// .with_plusplus(true)
/// .compute();
/// ```
#[derive(Debug, Clone)]
pub struct HashKeyParams<'a> {
    compiler_digest: ContentId,
    language: Language,
    arguments: &'a [OsString],
    extra_hashes: &'a [ContentId],
    env_vars: &'a [(OsString, OsString)],
    preprocessor_output: &'a [u8],
    plusplus: bool,
    basedirs: &'a [Vec<u8>],
    assembler_digest: Option<ContentId>,
    native_output_policy: Option<(bool, bool)>,
    input_file_name: Option<&'a OsStr>,
    debug_compilation_dir: Option<&'a [u8]>,
}

impl<'a> HashKeyParams<'a> {
    /// Creates a new hash key parameter set with required fields.
    ///
    /// Optional fields have default values and can be set via `with_*` methods.
    ///
    /// # Arguments
    /// * `compiler_digest` - Hash of the compiler executable
    /// * `language` - Source language being compiled
    /// * `arguments` - Compiler arguments
    /// * `preprocessor_output` - Preprocessed source to hash
    pub const fn new(
        compiler_digest: ContentId,
        language: Language,
        arguments: &'a [OsString],
        preprocessor_output: &'a [u8],
    ) -> Self {
        Self {
            compiler_digest,
            language,
            arguments,
            preprocessor_output,
            extra_hashes: &[],
            env_vars: &[],
            plusplus: false,
            basedirs: &[],
            assembler_digest: None,
            native_output_policy: None,
            input_file_name: None,
            debug_compilation_dir: None,
        }
    }

    /// Sets additional hash data to include in the cache key.
    pub const fn with_extra_hashes(mut self, extra_hashes: &'a [ContentId]) -> Self {
        self.extra_hashes = extra_hashes;
        self
    }

    /// Sets the environment variables to consider for caching.
    pub const fn with_env_vars(mut self, env_vars: &'a [(OsString, OsString)]) -> Self {
        self.env_vars = env_vars;
        self
    }

    /// Sets whether this is a C++ compiler (affects clang/clang++ distinction).
    pub const fn with_plusplus(mut self, plusplus: bool) -> Self {
        self.plusplus = plusplus;
        self
    }

    /// Sets the base directories for path normalization.
    pub const fn with_basedirs(mut self, basedirs: &'a [Vec<u8>]) -> Self {
        self.basedirs = basedirs;
        self
    }

    /// Sets the identity of the assembler the compiler will run, if any.
    pub const fn with_assembler_digest(mut self, assembler_digest: Option<ContentId>) -> Self {
        self.assembler_digest = assembler_digest;
        self
    }

    /// Distinguish native output policies from real auxiliary file identities.
    const fn with_native_output_policy(mut self, policy: Option<(bool, bool)>) -> Self {
        self.native_output_policy = policy;
        self
    }

    /// Sets the file name, without its directory, of the source being compiled.
    pub const fn with_input_file_name(mut self, input_file_name: Option<&'a OsStr>) -> Self {
        self.input_file_name = input_file_name;
        self
    }

    /// Adds the effective debug compilation directory when debug metadata
    /// includes one. Omitting it preserves nondebug cache identity.
    pub const fn with_debug_compilation_dir(mut self, directory: Option<&'a [u8]>) -> Self {
        self.debug_compilation_dir = directory;
        self
    }

    /// Computes the hash key based on the configured parameters.
    ///
    /// If `basedirs` are provided, paths in the preprocessor output will be normalized by
    /// stripping the longest matching basedir prefix. This enables cache hits across different
    /// absolute paths (similar to ccache's `CCACHE_BASEDIR`).
    ///
    /// # Note
    /// If you change any of the inputs to the hash, you should change `CACHE_VERSION`.
    pub fn compute(&self) -> ContentId {
        let mut m = CompilerKeyHasher::audited("c-frontend");
        m.audit_field("sccache.key.compiler");
        m.update(self.compiler_digest.as_bytes());
        // clang and clang++ have different behavior despite being byte-for-byte identical binaries, so
        // we have to incorporate that into the hash as well.
        m.audit_field("sccache.key.driver_mode");
        m.update(&[u8::from(self.plusplus)]);
        m.audit_field("sccache.key.schema");
        m.update(CACHE_VERSION);
        m.audit_field("sccache.key.language");
        m.update(self.language.as_str().as_bytes());
        m.audit_field("sccache.key.arguments");
        hash_arguments(&mut m, self.arguments, self.basedirs);
        m.audit_field("sccache.key.auxiliary");
        hash_auxiliary_inputs(&mut m, self.extra_hashes, self.assembler_digest);
        m.audit_field("sccache.key.native_output_policy");
        if let Some((relocatable, canonical_assembly)) = self.native_output_policy {
            m.update(&[1, u8::from(relocatable), u8::from(canonical_assembly)]);
        } else {
            m.update(&[0]);
        }
        // The compiler writes the source's file name into the object (the
        // STT_FILE symbol on ELF), and -P leaves it out of the preprocessed
        // output, so two sources that preprocess the same would share an
        // object naming only one of them. The directory is left out: the
        // symbol does not record it, and keeping it would cost cache hits
        // across checkouts.
        m.audit_field("sccache.key.input_basename");
        hash_input_file_name_marker(&mut m, self.input_file_name.is_some());
        if let Some(input_file_name) = self.input_file_name {
            hash_length_prefixed(&mut m, input_file_name.as_encoded_bytes());
        }

        m.audit_field("sccache.key.environment");
        hash_cached_env_vars(&mut m, self.env_vars, &CACHED_ENV_VARS);

        // Version only the debug-dependent keys: objects without debug data
        // retain their existing cache identity, while old unsafe debug hits
        // cannot alias the additional domain and directory payload.
        m.audit_field("sccache.key.debug_compdir");
        if let Some(dir) = self.debug_compilation_dir {
            m.delimiter(b"c-effective-debug-compdir-v1");
            hash_length_prefixed(&mut m, dir);
        }

        // Strip basedirs from preprocessor output if configured
        let preprocessor_output_to_hash = strip_basedirs(self.preprocessor_output, self.basedirs);

        m.audit_field("sccache.key.preprocessed");
        m.update(&preprocessor_output_to_hash);
        let digest = m.finish();
        if crate::server::activity::trace_context().is_some() {
            let fields = self.input_evidence();
            super::input_evidence::emit("c-input-details-v4", digest, fields);
        }
        digest
    }

    fn input_evidence(&self) -> Vec<(String, ContentId)> {
        use super::input_evidence::indexed_fields;
        let canonical = canonical_argument_bytes(self.arguments, self.basedirs).collect::<Vec<_>>();
        let arguments = canonical.iter().map(|bytes| ContentId::of(bytes));
        let auxiliary = self.extra_hashes.iter().copied();
        indexed_fields("arguments", arguments)
            .into_iter()
            .chain(indexed_fields("auxiliary", auxiliary))
            .chain(super::input_evidence::c_option_families(
                self.arguments,
                &canonical,
            ))
            .collect()
    }
}

#[cfg(test)]
mod test {
    use super::*;
    use crate::mock_command::*;
    use crate::test::utils::*;

    #[test]
    fn c_evidence_separates_argument_and_auxiliary_changes() {
        let arguments = ovec!["-Wall", "-O2"];
        let changed_arguments = ovec!["-Wall", "-O3"];
        let auxiliary = [ContentId::of(b"source")];
        let changed_auxiliary = [ContentId::of(b"header")];
        let evidence = |args: &[OsString], aux: &[ContentId]| {
            HashKeyParams::new(ContentId::of(b"gcc"), Language::C, args, b"source")
                .with_extra_hashes(aux)
                .input_evidence()
        };
        let original = evidence(&arguments, &auxiliary);
        let different_args = evidence(&changed_arguments, &auxiliary);
        let different_aux = evidence(&arguments, &changed_auxiliary);
        assert_eq!(original[0], different_args[0]);
        assert_ne!(original[1], different_args[1]);
        assert_eq!(original[2], different_args[2]);
        assert_eq!(&original[..2], &different_aux[..2]);
        assert_ne!(original[2], different_aux[2]);
    }

    #[test]
    fn c_evidence_identifies_option_changes_without_positional_noise() {
        let fields = |args: &[&str]| {
            let args = args.iter().map(OsString::from).collect::<Vec<_>>();
            HashKeyParams::new(ContentId::of(b"gcc"), Language::C, &args, b"source")
                .input_evidence()
                .into_iter()
                .collect::<BTreeMap<_, _>>()
        };
        let base = fields(&[
            "-O2",
            "-Wall",
            "-D",
            "VALUE=/private/path",
            "-mavx",
            "-mno-avx",
        ]);
        let inserted = fields(&[
            "-O2",
            "-Wextra",
            "-Wall",
            "-D",
            "VALUE=/private/path",
            "-mavx",
            "-mno-avx",
        ]);
        assert_eq!(base["option/-O"], inserted["option/-O"]);
        assert_eq!(base["option/-D"], inserted["option/-D"]);
        assert_eq!(base["option/-Wall"], inserted["option/-Wall"]);
        assert!(!base.contains_key("option/-Wextra"));
        assert!(inserted.contains_key("option/-Wextra"));
        let changed = fields(&[
            "-O3",
            "-Wall",
            "-D",
            "VALUE=/other/path",
            "-mno-avx",
            "-mavx",
        ]);
        for family in ["option/-O", "option/-D", "option/-mavx"] {
            assert_ne!(base[family], changed[family]);
        }
        assert_eq!(base["option/-Wall"], changed["option/-Wall"]);
        assert!(
            base.keys()
                .all(|label| !label.contains("VALUE") && !label.contains("private"))
        );
    }

    #[cfg(all(feature = "dist-client", target_os = "linux"))]
    #[test]
    fn cargo_native_paths_reuse_real_compiler_keys_and_preserve_depfiles() -> Result<()> {
        use crate::compiler::gcc::Gcc;
        use crate::session::CompilationSession;

        let runtime = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .worker_threads(2)
            .build()?;
        let compiler_path = which::which("g++")?;
        let compiler = native_gcc_fixture(&compiler_path)?;
        let creator = <ProcessCommandCreator as CommandCreatorSync>::new(
            &crate::jobserver::Client::new_num(2),
        );
        let session = CompilationSession::for_test();
        let work = tempfile::tempdir()?;

        for (name, source) in [
            (
                "test.cc",
                b"extern \"C\" const char *name() { return __FILE__; }\nextern \"C\" const char *base() { return __BASE_FILE__; }\n".as_slice(),
            ),
            (
                "test.S",
                b".text\n.globl native_cargo_test\nnative_cargo_test:\n ret\n".as_slice(),
            ),
        ] {
            let mut first = None;
            for (session_name, fingerprint) in [("first", "package-a"), ("second", "package-b")] {
                let tree = work.path().join(session_name);
                let out = tree.join("debug/build").join(fingerprint).join("out");
                let cwd = out.join("cmake");
                std::fs::create_dir_all(&cwd)?;
                std::fs::write(tree.join("CACHEDIR.TAG"), b"")?;
                let input = out.join(name);
                std::fs::write(&input, source)?;
                let object = cwd.join("result.o");
                let depfile = cwd.join("result.d");
                let env: Vec<_> = std::env::vars_os()
                    .filter(|(key, _)| key != "OUT_DIR" && key != "SCCACHE_CANONICAL_TARGET_ROOT")
                    .chain([
                        ("OUT_DIR".into(), out.into_os_string()),
                        ("SCCACHE_CANONICAL_TARGET_ROOT".into(), work.path().join("target").into_os_string()),
                    ])
                    .collect();
                let arguments = vec![
                    "-g".into(),
                    "-O2".into(),
                    "-MMD".into(),
                    "-MF".into(),
                    depfile.as_os_str().into(),
                    "-c".into(),
                    input.as_os_str().into(),
                    "-o".into(),
                    object.as_os_str().into(),
                ];
                let CompilerArguments::Ok(parsed_args) =
                    compiler.parse_arguments(&arguments, &cwd, &env)
                else {
                    bail!("real compiler invocation was rejected");
                };
                let mut hasher = CCompilerHasher {
                    parsed_args,
                    #[cfg(all(feature = "dist-client", target_os = "linux"))]
                    original_arguments: arguments,
                    stdin: None,
                    executable: compiler_path.clone(),
                    executable_digest: ContentId::of(b"same-compiler"),
                    #[cfg(all(feature = "dist-client", target_os = "linux", target_env = "gnu",
                        any(target_arch = "x86_64", target_arch = "aarch64")))]
                    raw_executable_digest: ContentId::of(b"same-compiler"),
                    compiler: compiler.clone(),
                };
                let hash = runtime.block_on(
                    <CCompilerHasher<Gcc> as CompilerHasher<ProcessCommandCreator>>::generate_hash_key(
                        &mut hasher,
                        GenerateHashKeyContext {
                            intent: DiscoveryIntent::PlanFixture,
                            creator: &creator,
                            cwd,
                            env_vars: env,
                            pool: runtime.handle(),
                            session: session.clone(),

                        },
                    ),
                )?;
                verify_c_native_command(hash.compilation, &depfile, &input)?;
                let bytes = std::fs::read(&object)?;
                if let Some((expected_key, expected_object)) = &first {
                    assert_eq!(&hash.key, expected_key, "cache key differed for {name}");
                    assert_eq!(&bytes, expected_object, "object differed for {name}");
                } else {
                    first = Some((hash.key, bytes));
                }
            }
        }
        Ok(())
    }

    #[cfg(all(feature = "dist-client", target_os = "linux"))]
    fn native_gcc_fixture(compiler_path: &Path) -> Result<crate::compiler::gcc::Gcc> {
        let version = std::process::Command::new(compiler_path)
            .arg("-dumpfullversion")
            .output()?;
        let version = String::from_utf8(version.stdout)?.trim().to_owned();
        Ok(crate::compiler::gcc::Gcc {
            gplusplus: true,
            version: Some(version),
            assembler_digest: Some(ContentId::of(b"same-assembler")),
        })
    }

    #[cfg(all(feature = "dist-client", target_os = "linux"))]
    fn verify_c_native_command(
        compilation: Box<dyn Compilation>,
        depfile: &Path,
        input: &Path,
    ) -> Result<()> {
        let deps = std::fs::read_to_string(depfile)?;
        assert!(deps.contains(input.to_str().context("UTF-8 input")?));
        assert!(!deps.contains("/__sccache/"));
        let mut transformer = dist::PathTransformer::new();
        let command = compilation.generate_native_command(&mut transformer)?;
        assert!(
            command
                .arguments
                .iter()
                .any(|arg| arg.starts_with("-ffile-prefix-map="))
        );
        let logical = transformer
            .as_dist_abs(input)
            .context("fixture input mapping")?;
        assert_eq!(Path::new(&logical), input);
        let (inputs, _) = compilation
            .into_native_packaging(transformer)?
            .discover_inputs()?;
        let prepared = inputs.mapping.prepare()?;
        let path = logical
            .strip_prefix('/')
            .context("absolute fixture input")?;
        let crate::build_runtime::TreeEntry::File { blob, .. } = prepared
            .manifest()
            .entries
            .get(path.as_bytes())
            .context("fixture input missing")?
        else {
            bail!("fixture input is not a regular file");
        };
        let mut reader = prepared.open_blob(blob.id)?;
        let mut bytes = Vec::new();
        std::io::Read::read_to_end(&mut reader, &mut bytes)?;
        std::fs::write(input, bytes)?;
        let output = std::process::Command::new(command.executable)
            .args(command.arguments)
            .env_clear()
            .envs(command.env_vars)
            .current_dir(command.cwd)
            .output()?;
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        Ok(())
    }

    fn native_parsed_arguments() -> ParsedArguments {
        ParsedArguments {
            input: "foo.c".into(),
            double_dash_input: false,
            language: Language::C,
            compilation_flag: "-c".into(),
            depfile: None,
            outputs: HashMap::new(),
            dependency_args: vec![],
            preprocessor_args: vec![],
            common_args: ovec!["-march=native"],
            arch_args: vec![],
            unhashed_args: vec![],
            extra_dist_files: vec![],
            extra_hash_files: vec![],
            named_module_files: vec![],
            uses_external_assembler: false,
            msvc_show_includes: false,
            msvc_explicit_language: false,
            profile_generate: false,
            color_mode: ColorMode::Auto,
        }
    }

    fn assembler_parsed_arguments(preprocessor_args: Vec<OsString>) -> ParsedArguments {
        let mut args = native_parsed_arguments();
        args.language = Language::AssemblerToPreprocess;
        args.common_args.clear();
        args.preprocessor_args = preprocessor_args;
        args
    }

    #[cfg(all(feature = "dist-client", feature = "native-store", target_os = "linux"))]
    #[test]
    fn native_source_replay_preserves_observed_files_and_coordinates() -> Result<()> {
        use crate::build_runtime::NativeStore;
        let temp = tempfile::tempdir()?;
        let root = temp.path().join("source");
        fs::create_dir_all(&root)?;
        let file = root.join("original.c");
        fs::write(&file, b"#include \"dependency.h\"")?;
        let stdin: Arc<[u8]> = Arc::from(b"original stdin".as_slice());
        let prefix_maps = vec![(b"/physical/".to_vec(), b"".to_vec())];
        let source = CSourceInput::Replay {
            files: std::collections::BTreeSet::from([file]),
            directories: std::collections::BTreeSet::from([root.clone()]),
            stdin: Some(Arc::clone(&stdin)),
            prefix_maps: Some(prefix_maps.clone()),
            projection: None,
        };
        assert_eq!(
            source.stdin().context("missing replay stdin")?.as_ref(),
            stdin.as_ref()
        );
        let mut path_transformer = dist::PathTransformer::new();
        path_transformer.add_root_mapping(root, "/work");
        let plan = CInputsPackager {
            source,
            path_transformer,
            extra_dist_files: Vec::new(),
            extra_hash_files: Vec::new(),
        }
        .native_mapping()?;
        assert_eq!(plan.source_prefix_maps, Some(prefix_maps));
        let store = NativeStore::open(&temp.path().join("store"))?;
        let tree = plan.mapping.prepare()?.import(&store)?;
        let view = tree.materialize(temp.path(), &mut || Ok(()))?;
        assert_eq!(
            fs::read(view.root().join("work/original.c"))?,
            b"#include \"dependency.h\""
        );
        Ok(())
    }

    #[cfg(all(feature = "dist-client", target_os = "linux"))]
    #[test]
    fn native_preprocessed_stdin_retains_one_shared_payload() -> Result<()> {
        let bytes = vec![b'x'; 1024 * 1024];
        let source = CSourceInput::new(None, None, bytes, None, Path::new("/work"), Path::new("-"));
        let first = source.stdin().context("missing stdin")?;
        let second = source.stdin().context("missing stdin")?;
        assert!(Arc::ptr_eq(&first, &second));
        assert_eq!(first.len(), 1024 * 1024);
        assert!(first.iter().all(|&byte| byte == b'x'));
        let assembly = CSourceInput::new(
            None,
            Some(b".text\n".to_vec()),
            vec![b'x'; 1024 * 1024],
            None,
            Path::new("/work"),
            Path::new("-"),
        );
        assert!(matches!(assembly, CSourceInput::CanonicalAssembly(bytes) if bytes == b".text\n"));
        Ok(())
    }

    #[cfg(all(feature = "dist-client", feature = "native-store", target_os = "linux"))]
    #[test]
    fn native_c_input_mapping_preserves_generated_content_and_lexical_paths() -> Result<()> {
        use crate::build_runtime::NativeStore;
        let temp = tempfile::tempdir()?;
        let root = temp.path().join("source");
        std::fs::create_dir_all(root.join("empty/deep"))?;
        std::fs::write(root.join("source.c"), b"#include \"header.h\"")?;
        std::fs::write(root.join("data.bin"), b"binary dependency")?;
        let mut transformer = dist::PathTransformer::new();
        transformer.add_root_mapping(root.clone(), "/work");
        let packager = CInputsPackager {
            source: CSourceInput::File {
                path: root.join("empty/deep/../../source.c"),
                bytes: b"int f(void) { return 42; }".to_vec(),
                projection: None,
            },
            path_transformer: transformer,
            extra_dist_files: vec![root.join("empty/../data.bin")],
            extra_hash_files: Vec::new(),
        };
        let store = NativeStore::open(&temp.path().join("store"))?;
        let tree = packager
            .native_mapping()?
            .mapping
            .prepare()?
            .import(&store)?;
        let view = tree.materialize(temp.path(), &mut || Ok(()))?;
        assert_eq!(
            std::fs::read(view.root().join("work/empty/deep/../../source.c"))?,
            b"int f(void) { return 42; }"
        );
        assert_eq!(
            std::fs::read(view.root().join("work/empty/../data.bin"))?,
            b"binary dependency"
        );
        Ok(())
    }

    // Scalar lexical traversal is the independent candidate-discovery
    // reference, not an alternative production path.
    fn scalar_inline_operands(bytes: &[u8], mut visit: impl FnMut(&[u8])) {
        let mut pos = 0;
        while pos < bytes.len() {
            match bytes[pos] {
                b'"' | b'\'' => pos = skip_c_quoted(bytes, pos, bytes[pos]),
                b'/' if matches!(bytes.get(pos + 1), Some(b'*' | b'/')) => {
                    pos = skip_c_space_and_comments(bytes, pos);
                }
                b'#' if preprocessing_directive(bytes, pos) => {
                    pos = skip_preprocessing_directive(bytes, pos);
                }
                _ => {
                    let start = pos;
                    pos += word_len(&bytes[pos..]).max(1);
                    if matches!(&bytes[start..pos], b"asm" | b"__asm" | b"__asm__")
                        && let Some((start, close)) = inline_assembly_operand(bytes, pos)
                    {
                        visit(&bytes[start..close]);
                        pos = close + 1;
                    }
                }
            }
        }
    }

    fn assert_inline_candidate_equivalence(bytes: &[u8]) {
        let mut expected = Vec::new();
        scalar_inline_operands(bytes, |operand| expected.push(operand.to_vec()));
        let mut actual = Vec::new();
        assert!(!inline_assembly_matches(bytes, |operand| {
            actual.push(operand.to_vec());
            false
        }));
        assert_eq!(
            actual,
            expected,
            "source: {}",
            String::from_utf8_lossy(bytes)
        );
        assert_eq!(
            inline_assembly_matches(bytes, |_| true),
            !expected.is_empty()
        );
    }

    #[test]
    fn inline_assembly_candidates_match_scalar_lexical_traversal() {
        let fragments: &[&[u8]] = &[
            b"asm",
            b"__asm",
            b"__asm__",
            b"fooasm",
            b"__asm_suffix",
            b"99",
            b"1'000",
            b"1e+",
            b".5e-",
            b"x$",
            b"(",
            b")",
            b" volatile ",
            b" goto ",
            b"inline",
            b"\n",
            b";",
            br#""asm(ignored)""#,
            br#"R"delim(asm("x"))delim""#,
            b"'a'",
            b"/* asm */",
            b"// asm\n",
            b"/",
            b"*",
            b"\\",
            b"\"",
            br#"asm("nop")"#,
            br#"asm(".incbin \"data.bin\"")"#,
            b"\xff",
            b"\0",
        ];
        for first in fragments {
            for second in fragments {
                for third in fragments {
                    let input = [*first, *second, *third].concat();
                    assert_inline_candidate_equivalence(&input);
                }
            }
        }
        let source = br#"
            int asm_suffix;
            asm volatile("nop");
            const char *literal = "asm(\"ignored\")";
            /* asm("ignored"); */
            __asm__ goto ("branch" : : : : target);
            __asm__("final");
        "#;
        let mut operands = Vec::new();
        inline_assembly_matches(source, |operand| {
            operands.push(operand.to_vec());
            false
        });
        assert_eq!(
            operands,
            [
                br#""nop""#.to_vec(),
                br#""branch" : : : : target"#.to_vec(),
                br#""final""#.to_vec(),
            ]
        );
    }

    #[test]
    fn preprocessing_numbers_do_not_hide_inline_assembly() {
        let source = br#"
            constexpr auto decimal = 1'000;
            constexpr auto binary = 0b1010'0011;
            constexpr auto exponent = 0x1'f.fp+2;
            constexpr auto fraction = .5e-1'0;
            const char ch = 'a';
            asm(".incbin \"payload.bin\"");
            asm volatile("nop" : : "i" (1'000));
            __asm__("last");
        "#;
        let mut operands = Vec::new();
        inline_assembly_matches(source, |operand| {
            operands.push(operand.to_vec());
            false
        });
        assert_eq!(
            operands,
            [
                br#"".incbin \"payload.bin\"""#.to_vec(),
                br#""nop" : : "i" (1'000)"#.to_vec(),
                br#""last""#.to_vec(),
            ]
        );
        assert!(contains_inline_assembler_file_directive(source));
        assert!(!inline_assembly_matches(
            br#"1e+asm("not a keyword"); 0x1p-asm("not a keyword"); x$asm("not a keyword");"#,
            |_| true,
        ));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn preprocessed_numeric_separators_preserve_real_file_dependencies() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let source = directory.path().join("input.cc");
        let dependency = directory.path().join("payload.bin");
        fs::write(&dependency, b"external assembler data")?;
        fs::write(
            &source,
            br#"constexpr auto count = 1'000;
asm(".incbin \"payload.bin\"");
"#,
        )?;
        let output = process::Command::new("c++")
            .args(["-std=c++14", "-E"])
            .arg(&source)
            .output()?;
        ensure!(output.status.success(), "C++ preprocessing failed");
        assert!(contains_inline_assembler_file_directive(&output.stdout));
        assert_eq!(
            inline_assembler_file_dependencies(&output.stdout, directory.path(), &[])?,
            vec![dependency],
        );
        Ok(())
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn preprocessor_debug_macro_records_are_not_inline_assembly() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let dependency = directory.path().join("payload.bin");
        fs::write(&dependency, b"external assembler data")?;
        let included = directory.path().join("included.bin");
        fs::write(&included, b"included assembler data")?;
        fs::write(
            directory.path().join("template.inc"),
            b"\".incbin \\\"included.bin\\\"\"\n",
        )?;
        let source = directory.path().join("input.cc");
        fs::write(
            &source,
            br#"
#define REDIRECT(name, alias) name __asm__(#alias)
#define ASSEMBLE(template) __asm__(template)
#define UNUSED ASSEMBLE(".incbin \"absent.bin\"")
#define MULTILINE(template) /* macro comment
asm(not_code) */ ASSEMBLE(template)
#define RAW R"raw(
asm(not_code)
)raw"
extern int REDIRECT(function(), alias);
const char *unused = RAW;
#if ACTIVE
MULTILINE(".incbin \"payload.bin\"");
asm(
#include "template.inc"
);
#else
ASSEMBLE("nop");
#endif
"#,
        )?;
        for active in ["0", "1"] {
            let output = process::Command::new("c++")
                .args(["-std=c++17", "-E", "-g3", "-dD", "-CC"])
                .arg(format!("-DACTIVE={active}"))
                .arg(&source)
                .output()?;
            ensure!(output.status.success(), "C++ preprocessing failed");
            assert!(
                output
                    .stdout
                    .windows(b"#define ASSEMBLE".len())
                    .any(|part| part == b"#define ASSEMBLE")
            );
            let dependencies =
                inline_assembler_file_dependencies(&output.stdout, directory.path(), &[])?;
            if active == "1" {
                assert!(contains_inline_assembler_file_directive(&output.stdout));
                assert_eq!(dependencies, [included.clone(), dependency.clone()]);
            } else {
                assert!(!contains_inline_assembler_file_directive(&output.stdout));
                assert_eq!(dependencies, [] as [PathBuf; 0]);
            }
        }
        Ok(())
    }

    #[test]
    fn quoted_and_comment_skip_handles_escapes_and_unterminated_input() {
        for input in [
            br#""ordinary" rest"#.as_slice(),
            br#""escaped \" quote and \\ slash" end"#,
            br#""unterminated"#,
            b"\"trailing escape\\",
        ] {
            let mut end = 1;
            while let Some(&byte) = input.get(end) {
                end += 1;
                if byte == b'\\' {
                    end = (end + 1).min(input.len());
                } else if byte == b'"' {
                    break;
                }
            }
            assert_eq!(skip_plain_quoted(input, 0, b'"'), end);
        }
        for (input, rest) in [
            (
                b" /* text */ // text\n token".as_slice(),
                b"token".as_slice(),
            ),
            (b"/* unterminated", b""),
            (b"// unterminated", b""),
            (b"/operator", b"/operator"),
        ] {
            assert_eq!(&input[skip_c_space_and_comments(input, 0)..], rest);
        }
    }

    #[test]
    #[ignore = "controlled lexical traversal benchmark"]
    fn inline_assembly_candidate_benchmark() -> Result<()> {
        use std::{hint::black_box, time::Instant};

        let template = br#"
            namespace example { template<class T> struct container {
                T value; T get() const { return value; }
            }; }
            const char *text = "ordinary text with \"escaped quotes\"";
            // harmless comment
        "#;
        let no_candidates = template.repeat(32_768);
        let mut sparse = no_candidates.clone();
        sparse.extend_from_slice(br#"__asm__("nop");"#);
        let dense = [template.as_slice(), br#"__asm__("nop");"#]
            .concat()
            .repeat(32_768);
        let directory = tempfile::tempdir()?;
        let source = directory.path().join("headers.cc");
        fs::write(&source, b"#include <iostream>\n#include <vector>\n#include <map>\n#include <ranges>\n#include <thread>\n")?;
        let preprocessed = process::Command::new("c++")
            .args(["-std=c++23", "-E"])
            .arg(&source)
            .output()?;
        ensure!(preprocessed.status.success(), "C++ preprocessing failed");
        for (label, bytes) in [
            ("no candidates", no_candidates.as_slice()),
            ("sparse candidate", sparse.as_slice()),
            ("dense candidates", dense.as_slice()),
            ("real standard headers", preprocessed.stdout.as_slice()),
        ] {
            assert_inline_candidate_equivalence(bytes);
            let start = Instant::now();
            for _ in 0..4 {
                scalar_inline_operands(black_box(bytes), |operand| {
                    black_box(operand);
                });
            }
            let scalar = start.elapsed() / 4;
            let start = Instant::now();
            for _ in 0..4 {
                black_box(inline_assembly_matches(black_box(bytes), |operand| {
                    black_box(operand);
                    false
                }));
            }
            let candidates = start.elapsed() / 4;
            println!(
                "{label}, {} bytes: scalar {scalar:?}, candidate scan {candidates:?}",
                bytes.len()
            );
        }
        Ok(())
    }

    #[test]
    fn test_assembler_dependency_statement_boundaries() {
        assert_eq!(
            assembler_dependencies_in(b"opts.include = 1;\n"),
            [] as [crate::compiler::c::AssemblerDependency; 0]
        );
        assert_eq!(
            assembler_dependencies_in(b"x = y.incbin + 1;\n"),
            [] as [crate::compiler::c::AssemblerDependency; 0]
        );
        assert_eq!(
            assembler_dependencies_in(b"cfg->opts.incbin(path);\n"),
            [] as [crate::compiler::c::AssemblerDependency; 0]
        );
        assert_eq!(
            assembler_dependencies_in(b".incbinary \"blob.bin\"\n"),
            [] as [crate::compiler::c::AssemblerDependency; 0]
        );

        assert_eq!(
            assembler_dependencies_in(b"nop;.incbin \"blob.bin\"\n"),
            vec![AssemblerDependency::File(
                AssemblerFileDirective::Incbin,
                PathBuf::from("blob.bin")
            )]
        );
        assert_eq!(
            assembler_dependencies_in(b"payload:.incbin \"blob.bin\"\n"),
            vec![AssemblerDependency::File(
                AssemblerFileDirective::Incbin,
                PathBuf::from("blob.bin")
            )]
        );
        assert!(!contains_assembler_file_directive(
            br#".ascii ".incbin \"not-a-file\"""#
        ));
        assert!(!contains_assembler_file_directive(
            br#"/* .incbin "not-a-file" */"#
        ));
        for line_break in [b"\\n".as_slice(), b"\\012".as_slice(), b"\\x0a".as_slice()] {
            let mut source = b"asm(\"nop".to_vec();
            source.extend_from_slice(line_break);
            source.extend_from_slice(b".incbin \\\"blob.bin\\\"\");");
            assert!(contains_inline_assembler_file_directive(&source));
        }
    }

    #[test]
    fn test_inline_assembler_dependency_classifier_ignores_ordinary_c_strings() {
        assert!(!contains_inline_assembler_file_directive(
            b"const char *fmt = \".include %s\";"
        ));
        assert!(!contains_inline_assembler_file_directive(
            b"log(\".incbin \\\"blob.bin\\\"\");"
        ));
        assert!(!contains_inline_assembler_file_directive(
            b"struct opts { int include; }; opts.include = 1;"
        ));

        assert!(contains_inline_assembler_file_directive(
            b"__asm__(\".incbin \\\"blob.bin\\\"\");"
        ));
        assert!(contains_inline_assembler_file_directive(
            b"asm volatile (\"nop\\n.incbin \\\"blob.bin\\\"\" : : : \"memory\");"
        ));
        assert!(contains_inline_assembler_file_directive(
            b"__asm__ goto (\".include \\\"inner.s\\\"\" : : : : target);"
        ));
    }

    #[test]
    fn assembler_filename_escapes_match_gnu_and_llvm() {
        for (spelling, decoded) in [
            (br#".incbin "a\040b""#.as_slice(), "a b"),
            (br#".incbin "a\\b""#.as_slice(), "a\\b"),
            (br#".include "a\"b""#.as_slice(), "a\"b"),
            (br#".incbin "a\tb""#.as_slice(), "a\tb"),
            (br#".incbin "a\x20z""#.as_slice(), "a z"),
            (br#".incbin "a\ez""#.as_slice(), "aez"),
        ] {
            let dependencies = assembler_dependencies_in(spelling);
            assert!(
                matches!(dependencies.as_slice(), [AssemblerDependency::File(_, path)] if path == Path::new(decoded))
            );
        }
    }

    #[test]
    fn inline_assembler_literal_templates_decode_before_file_discovery() -> Result<()> {
        let directory = tempfile::tempdir()?;
        fs::write(directory.path().join("blob.bin"), b"payload")?;
        for source in [
            br#"asm("." "incbin " "\"blob.bin\"");"#.as_slice(),
            br#"asm("\x2e" "incbin \"blob.bin\"");"#.as_slice(),
            br#"asm(R"raw(.incbin "blob.bin")raw");"#.as_slice(),
            br#"asm volatile(".incbin \"blob.bin\"" : : : "memory");"#.as_slice(),
        ] {
            assert!(contains_inline_assembler_file_directive(source));
            assert_eq!(
                inline_assembler_file_dependencies(source, directory.path(), &[])?,
                [directory.path().join("blob.bin")]
            );
        }
        assert!(!contains_inline_assembler_file_directive(
            br#"const char *str = R"raw(asm(".incbin \"blob.bin\""))raw";"#
        ));
        assert!(
            inline_assembler_file_dependencies(
                br#"asm(".incbin \"%c0\"" : : "i"(1));"#,
                directory.path(),
                &[]
            )
            .is_err()
        );
        Ok(())
    }

    #[test]
    fn test_assembler_dependency_unparsable_is_not_silently_ignored() {
        for source in [
            b".incbin BLOB_PATH\n".as_slice(),
            b".include MACRO_PATH\n".as_slice(),
            b".incbin \"\"\n".as_slice(),
            b".incbin \"unterminated\n".as_slice(),
        ] {
            assert_eq!(
                assembler_dependencies_in(source),
                vec![AssemblerDependency::Unparsable]
            );
        }
    }

    #[test]
    fn test_assembler_dependency_scan_resolves_cwd_include_path_and_nested_include() {
        let temp = tempfile::tempdir().unwrap();
        let cwd = temp.path().join("cwd");
        let include = temp.path().join("include");
        std::fs::create_dir_all(&cwd).unwrap();
        std::fs::create_dir_all(&include).unwrap();

        std::fs::write(cwd.join("same.bin"), b"cwd").unwrap();
        std::fs::write(include.join("same.bin"), b"include").unwrap();
        std::fs::write(include.join("nested.bin"), b"nested").unwrap();
        std::fs::write(include.join("inner.s"), b"\t.incbin \"nested.bin\"\n").unwrap();

        let args =
            assembler_parsed_arguments(vec![OsString::from(format!("-I{}", include.display()))]);
        assert_eq!(
            assembler_file_dependencies(
                b"\t.incbin \"same.bin\"\n\t.include \"inner.s\"\n",
                &cwd,
                &args,
            ),
            AssemblerDependencyScan::Complete(vec![
                cwd.join("same.bin"),
                include.join("inner.s"),
                include.join("nested.bin"),
            ])
        );
    }

    #[test]
    fn test_assembler_dependency_include_dirs_support_driver_forms_and_reject_mixed_order() {
        let cwd = Path::new("/work");
        let mut args = assembler_parsed_arguments(Vec::new());
        args.common_args = ovec!["-Wa,-I,wa", "-Xassembler", "-Ixa"];
        assert_eq!(
            assembler_dependency_include_dirs(&args, cwd).unwrap(),
            vec![cwd.join("wa"), cwd.join("xa")]
        );

        args.preprocessor_args = ovec!["-Icpp"];
        assert!(assembler_dependency_include_dirs(&args, cwd).is_err());
    }

    #[test]
    fn test_assembler_dependency_scan_distinguishes_absent_literals_and_dynamic_inputs()
    -> Result<()> {
        let temp = tempfile::tempdir()?;
        let args = assembler_parsed_arguments(Vec::new());
        let source = b".if 0\n.incbin \"missing.bin\"\n.endif\n";
        assert_eq!(
            assembler_file_dependencies(source, temp.path(), &args),
            AssemblerDependencyScan::Complete(Vec::new())
        );
        let file = temp.path().join("missing.bin");
        fs::write(&file, b"now present")?;
        assert_eq!(
            assembler_file_dependencies(source, temp.path(), &args),
            AssemblerDependencyScan::Complete(vec![file.clone()])
        );
        fs::remove_file(&file)?;
        fs::create_dir(&file)?;
        assert!(matches!(
            assembler_file_dependencies(source, temp.path(), &args),
            AssemblerDependencyScan::Incomplete(_)
        ));
        assert!(matches!(
            assembler_file_dependencies(b".incbin BLOB_PATH\n", temp.path(), &args),
            AssemblerDependencyScan::Incomplete(_)
        ));
        Ok(())
    }

    #[test]
    fn test_native_driver_replacement_preserves_complete_cpu_state() -> Result<()> {
        let native = ovec!["-march=native", "-mtune=native"];
        let gcc = native_driver_replacement(
            "/usr/lib/gcc/cc1 -march=znver2 -mavx2 -mno-avx512f -mno-xsaves -mtune=znver2 --param l1-cache-size=32",
            CCompilerKind::Gcc,
            &native,
        )?;
        assert_eq!(
            gcc,
            ovec![
                "-march=znver2",
                "-mavx2",
                "-mno-avx512f",
                "-mno-xsaves",
                "-mtune=znver2",
                "--param",
                "l1-cache-size=32",
            ]
        );
        let gcc_tune = native_driver_replacement(
            "/usr/lib/gcc/cc1 -mtune=znver2 -march=x86-64",
            CCompilerKind::Gcc,
            &[OsString::from("-mtune=native")],
        )?;
        assert_eq!(gcc_tune, ovec!["-mtune=znver2", "-march=x86-64"]);
        let clang = native_driver_replacement(
            "\"/usr/bin/clang\" \"-cc1\" \"-target-cpu\" \"znver2\" \"-tune-cpu\" \"znver2\" \"-target-feature\" \"+avx2\" \"-target-feature\" \"-xsaves\"",
            CCompilerKind::Clang,
            &native,
        )?;
        assert_eq!(
            clang,
            ovec![
                "-march=znver2",
                "-mtune=znver2",
                "-Xclang",
                "-target-feature",
                "-Xclang",
                "+avx2",
                "-Xclang",
                "-target-feature",
                "-Xclang",
                "-xsaves",
            ]
        );
        assert!(
            native_driver_replacement(
                "/usr/lib/gcc/cc1 -march=native",
                CCompilerKind::Gcc,
                &native,
            )
            .is_err()
        );
        Ok(())
    }

    #[test]
    #[cfg(feature = "dist-client")]
    fn test_native_codegen_is_lowered_for_worker_not_local_compiler() -> Result<()> {
        let mut parsed_args = native_parsed_arguments();
        parsed_args.common_args = ovec!["-march=native", "-mno-avx2", "-mtune=native"];
        parsed_args.outputs.insert(
            "obj",
            ArtifactDescriptor {
                path: "foo.o".into(),
                optional: false,
            },
        );
        let resolution = NativeCodegenResolution {
            fingerprint: ContentId::of(b"test-native"),
            explicit_args: ovec!["-march=znver2", "-mno-avx2", "-mno-xsaves", "-mtune=znver2"],
        };
        let mut transformer = dist::PathTransformer::new();
        let remote = crate::compiler::gcc::generate_native_command(
            CCompileContext {
                path_transformer: &mut transformer,
                executable: Path::new("/usr/bin/gcc"),
                parsed_args: &parsed_args,
                cwd: Path::new("/work"),
                env_vars: &[],
                native_resolution: Some(&resolution),
                native_source: false,
            },
            CCompilerKind::Gcc,
            crate::compiler::gcc::language_to_gcc_arg,
        )?;
        let remote_args = remote.arguments;
        let arch = remote_args
            .iter()
            .position(|arg| arg == "-march=znver2")
            .context("resolved CPU missing")?;
        assert_eq!(
            &remote_args[arch..arch + 4],
            ["-march=znver2", "-mno-avx2", "-mno-xsaves", "-mtune=znver2"]
        );
        assert!(!remote_args.iter().any(|arg| arg.ends_with("=native")));
        let lowered = resolution.rewrite_arguments(parsed_args.common_args);
        let explicit = ovec![
            "-mno-avx2",
            "-march=znver2",
            "-mno-avx2",
            "-mno-xsaves",
            "-mtune=znver2"
        ];
        let key = |args: &[OsString]| {
            HashKeyParams::new(ContentId::of(b"gcc"), Language::C, args, b"input").compute()
        };
        assert_eq!(key(&lowered), key(&explicit));
        let mut different = explicit;
        different.push("-mavx2".into());
        assert_ne!(key(&lowered), key(&different));
        Ok(())
    }

    #[test]
    #[cfg(feature = "dist-client")]
    fn test_clang_native_codegen_is_lowered_for_worker() -> Result<()> {
        let mut parsed_args = native_parsed_arguments();
        parsed_args.outputs.insert(
            "obj",
            ArtifactDescriptor {
                path: "foo.o".into(),
                optional: false,
            },
        );
        let resolution = NativeCodegenResolution {
            fingerprint: ContentId::of(b"clang-native"),
            explicit_args: ovec![
                "-march=znver2",
                "-Xclang",
                "-target-feature",
                "-Xclang",
                "-xsaves"
            ],
        };
        let mut transformer = dist::PathTransformer::new();
        let remote = crate::compiler::gcc::generate_native_command(
            CCompileContext {
                path_transformer: &mut transformer,
                executable: Path::new("/usr/bin/clang"),
                parsed_args: &parsed_args,
                cwd: Path::new("/work"),
                env_vars: &[],
                native_resolution: Some(&resolution),
                native_source: false,
            },
            CCompilerKind::Clang,
            crate::compiler::clang::language_to_clang_arg,
        )?;
        let arguments = remote.arguments;
        assert!(arguments.iter().any(|arg| arg == "-march=znver2"));
        assert!(
            arguments
                .windows(4)
                .any(|args| { args == ["-Xclang", "-target-feature", "-Xclang", "-xsaves"] })
        );
        assert!(!arguments.iter().any(|arg| arg.ends_with("=native")));
        Ok(())
    }

    #[test]
    fn test_native_codegen_probe_respects_cxx_language_and_options() -> Result<()> {
        let mut parsed = native_parsed_arguments();
        parsed.language = Language::Cxx;
        parsed.common_args.push(OsString::from("-std=c++20"));
        let creator = new_creator();
        next_command_calls(&creator, |args| {
            assert!(args.windows(2).any(|pair| pair == ["-x", "c++"]));
            assert!(args.iter().any(|arg| arg == "-std=c++20"));
            assert!(args.iter().any(|arg| arg == "-march=native"));
            Ok(MockChild::new(
                exit_status(0),
                "",
                " /usr/lib/gcc/cc1plus -march=znver2 -mtune=znver2 -std=c++20",
            ))
        });
        let result = single_threaded_runtime().block_on(native_codegen_resolution(
            &creator,
            Path::new("/usr/bin/g++"),
            &parsed,
            Path::new("/project"),
            &[],
            CCompilerKind::Gcc,
        ))?;
        assert!(result.is_some());
        assert_eq!(native_probe_language(Language::CxxModule), "c++");
        assert_eq!(
            native_probe_language(Language::ObjectiveCxx),
            "objective-c++"
        );
        assert_eq!(native_probe_language(Language::ObjectiveC), "objective-c");
        assert_eq!(native_probe_language(Language::AssemblerToPreprocess), "c");
        assert!(native_driver_args(" cc1obj -march=znver2 -mtune=znver2").is_ok());
        assert!(native_driver_args(" cc1objplus -march=znver2 -mtune=znver2").is_ok());
        assert!(is_native_driver_frontend(r"C:\gcc\libexec\cc1plus.exe"));
        Ok(())
    }

    #[test]
    fn test_native_codegen_fingerprint_tracks_effective_cpu_state() {
        fn fingerprint(driver_line: &str) -> ContentId {
            let creator = new_creator();
            next_command(
                &creator,
                Ok(MockChild::new(exit_status(0), "", driver_line)),
            );
            single_threaded_runtime()
                .block_on(native_codegen_resolution(
                    &creator,
                    Path::new("/usr/bin/cc"),
                    &native_parsed_arguments(),
                    Path::new("/project"),
                    &[],
                    CCompilerKind::Gcc,
                ))
                .unwrap()
                .unwrap()
                .fingerprint
        }

        let znver2 = fingerprint(r" /usr/lib/gcc/cc1 -march=znver2 -mtune=znver2");
        let znver2_again = fingerprint(r" /usr/lib/gcc/cc1 -march=znver2 -mtune=znver2");
        assert_eq!(
            znver2,
            fingerprint(" /usr/lib/gcc/cc1 \"source\n fake-stage.c\" -march=znver2 -mtune=znver2")
        );
        let skylake = fingerprint(r" /usr/lib/gcc/cc1 -march=skylake -mtune=skylake");

        assert_eq!(znver2, znver2_again);
        assert_ne!(znver2, skylake);
        // A debug directory or compiler installation alias is not a CPU.
        assert_eq!(
            znver2,
            fingerprint(
                " /other/gcc/cc1 -march=znver2 -mtune=znver2 -fdebug-compilation-dir=/other/worktree"
            )
        );
        // Conversely, an effective ISA change must never alias the cache.
        assert_ne!(
            znver2,
            fingerprint(" /usr/lib/gcc/cc1 -march=znver2 -mtune=znver2 -mno-avx2")
        );
    }

    #[test]
    fn test_native_codegen_fingerprint_rejects_unresolved_driver() {
        for driver_line in [
            r" /usr/lib/gcc/cc1 -march=native",
            r" /usr/bin/clang -cc1 -target-cpu native",
        ] {
            let creator = new_creator();
            next_command(
                &creator,
                Ok(MockChild::new(exit_status(0), "", driver_line)),
            );
            let result = single_threaded_runtime().block_on(native_codegen_resolution(
                &creator,
                Path::new("/usr/bin/cc"),
                &native_parsed_arguments(),
                Path::new("/project"),
                &[],
                CCompilerKind::Gcc,
            ));
            assert!(
                result.is_err(),
                "unresolved driver line must not be cacheable: {driver_line}"
            );
        }
    }

    #[test]
    fn debug_compilation_directory_respects_effective_debug_options_and_prefix_maps() {
        let cwd = Path::new("/build/a");
        let effective = |args: Vec<OsString>| {
            effective_debug_compilation_dir(
                CCompilerKind::Clang,
                Some("23"),
                Language::C,
                cwd,
                &args,
            )
        };
        assert_eq!(effective(ovec![]), None);
        assert_eq!(effective(ovec!["-g", "-g0"]), None);
        assert_eq!(effective(ovec!["-ggdb0"]), None);
        assert_eq!(effective(ovec!["-gsplit-dwarf"]), None);
        for option in [
            "-gstrict-dwarf",
            "-gcolumn-info",
            "-gz",
            "-gpubnames",
            "-grecord-gcc-switches",
            "-gcc-toolchain=/path",
        ] {
            assert_eq!(
                effective(ovec![option]),
                None,
                "{option} alone must not emit DWARF"
            );
        }
        assert_eq!(effective(ovec!["-gdwarf-5"]), Some(b"/build/a".to_vec()));
        assert_eq!(effective(ovec!["-gmodules"]), Some(b"/build/a".to_vec()));
        assert_eq!(
            effective(ovec!["-Xclang", "-debug-info-kind=limited"]),
            Some(b"/build/a".to_vec())
        );
        assert_eq!(
            effective(ovec!["-Xclang", "-debug-info-kind=line-tables-only"]),
            Some(b"/build/a".to_vec())
        );
        assert_eq!(effective(ovec!["-Xclang", "-debug-info-kind=none"]), None);
        assert_eq!(
            effective(ovec![
                "-Xclang",
                "-debug-info-kind=limited",
                "-Xclang",
                "-debug-info-kind=none"
            ]),
            None
        );
        assert_eq!(
            effective(ovec![
                "-Xclang",
                "-debug-info-kind=limited",
                "-Xclang",
                "-fdebug-compilation-dir=/fixed"
            ]),
            Some(b"/fixed".to_vec())
        );
        assert_eq!(
            effective(ovec![
                "-g",
                "-Xclang",
                "-fdebug-prefix-map=/build/a=/mapped"
            ]),
            Some(b"/mapped".to_vec())
        );
        assert_eq!(
            effective(ovec!["-Xclang", "-debug-info-kind=limited", "-g0"]),
            Some(b"/build/a".to_vec())
        );
        assert_eq!(effective(ovec!["-g0", "-g"]), Some(b"/build/a".to_vec()));
        assert_eq!(
            effective(ovec!["-gline-tables-only"]),
            Some(b"/build/a".to_vec())
        );
    }

    #[test]
    fn debug_compilation_directory_applies_explicit_directory_and_prefix_map_order() {
        let cwd = Path::new("/build/a");
        let effective = |args: Vec<OsString>| {
            effective_debug_compilation_dir(
                CCompilerKind::Clang,
                Some("23"),
                Language::C,
                cwd,
                &args,
            )
        };
        assert_eq!(
            effective(ovec!["-g", "-fdebug-compilation-dir=/stable"]),
            Some(b"/stable".to_vec())
        );
        assert_eq!(
            effective(ovec!["-g", "-fdebug-compilation-dir", "."]),
            Some(b".".to_vec())
        );
        assert_eq!(
            effective(ovec!["-g", "-fdebug-prefix-map=/build/a=/stable"]),
            Some(b"/stable".to_vec())
        );
        assert_eq!(
            effective(ovec!["-g", "-ffile-prefix-map=/build/a=/stable"]),
            Some(b"/stable".to_vec())
        );
        assert_eq!(
            effective(ovec!["-g", "-fdebug-prefix-map=/build=/virtual"]),
            Some(b"/virtual/a".to_vec())
        );
        assert_eq!(
            effective(ovec![
                "-g",
                "-fdebug-prefix-map=/build=/one",
                "-fdebug-prefix-map=/build/a=/two"
            ]),
            Some(b"/two".to_vec())
        );
        assert_eq!(
            effective(ovec![
                "-g",
                "-fdebug-prefix-map=/build/a=/two",
                "-fdebug-prefix-map=/build=/one"
            ]),
            Some(b"/one/a".to_vec())
        );
    }

    #[test]
    fn debug_coordinates_follow_the_actual_compiler_stage_delimiter() {
        let cwd = Path::new("/build/a=b");
        let args = ovec!["-g", "-fdebug-prefix-map=/build/a=b=/canonical"];
        assert_eq!(
            effective_debug_compilation_dir(
                CCompilerKind::Gcc,
                Some("16"),
                Language::C,
                cwd,
                &args
            ),
            Some(b"/canonical".to_vec())
        );
        assert_eq!(
            effective_debug_compilation_dir(CCompilerKind::Gcc, Some("7"), Language::C, cwd, &args),
            Some(b"b=/canonical=b".to_vec())
        );
        assert_eq!(
            effective_debug_compilation_dir(CCompilerKind::Gcc, None, Language::C, cwd, &args),
            Some(b"/build/a=b".to_vec())
        );
        for (kind, language) in [
            (CCompilerKind::Clang, Language::C),
            (CCompilerKind::Gcc, Language::AssemblerToPreprocess),
            (CCompilerKind::Gcc, Language::Assembler),
        ] {
            assert_eq!(
                effective_debug_compilation_dir(kind, Some("16"), language, cwd, &args),
                Some(b"b=/canonical=b".to_vec())
            );
        }
    }

    #[test]
    fn gcc_and_clang_parsers_retain_debug_path_options_for_cache_identity() {
        let arguments = ovec![
            "-g",
            "-fdebug-prefix-map=/build/a=/virtual",
            "-c",
            "probe.c",
            "-o",
            "probe.o"
        ];
        for (kind, parsed_result) in [
            (
                CCompilerKind::Gcc,
                crate::compiler::gcc::parse_arguments(
                    &arguments,
                    Path::new("/build/a"),
                    crate::compiler::gcc::ARGS,
                    false,
                    CCompilerKind::Gcc,
                ),
            ),
            (
                CCompilerKind::Clang,
                crate::compiler::gcc::parse_arguments(
                    &arguments,
                    Path::new("/build/a"),
                    (crate::compiler::gcc::ARGS, crate::compiler::clang::ARGS),
                    false,
                    CCompilerKind::Clang,
                ),
            ),
        ] {
            let parsed = match parsed_result {
                CompilerArguments::Ok(args) => args,
                other => panic!("{kind:?} failed to recognize a debug-path mapping: {other:?}"),
            };
            let mut flags = parsed.common_args;
            flags.extend(parsed.arch_args);
            assert_eq!(
                effective_debug_compilation_dir(
                    kind,
                    Some("16"),
                    Language::C,
                    Path::new("/build/a"),
                    &flags
                ),
                Some(b"/virtual".to_vec()),
            );
        }
    }

    #[test]
    fn debug_compilation_directory_changes_only_debug_dependent_cache_keys() {
        let args = ovec!["-g"];
        let key = |directory: Option<&[u8]>| {
            HashKeyParams::new(
                ContentId::of(b"cc"),
                Language::C,
                &args,
                b"same-preprocessed-source",
            )
            .with_debug_compilation_dir(directory)
            .compute()
        };
        assert_ne!(key(Some(b"/build/a")), key(Some(b"/build/b")));
        assert_eq!(key(Some(b"/virtual")), key(Some(b"/virtual")));
        assert_eq!(
            key(None),
            HashKeyParams::new(
                ContentId::of(b"cc"),
                Language::C,
                &args,
                b"same-preprocessed-source"
            )
            .compute(),
        );
    }

    #[test]
    fn test_same_content() {
        let args = ovec!["a", "b", "c"];
        let h1 = HashKeyParams::new(ContentId::of(b"abcd"), Language::C, &args, b"hello world")
            .compute();
        let h2 = HashKeyParams::new(ContentId::of(b"abcd"), Language::C, &args, b"hello world")
            .compute();
        assert_eq!(h1, h2);
    }

    #[test]
    fn test_plusplus_differs() {
        let args = ovec!["a", "b", "c"];
        let h1 = HashKeyParams::new(ContentId::of(b"abcd"), Language::C, &args, b"hello world")
            .compute();
        let h2 = HashKeyParams::new(ContentId::of(b"abcd"), Language::C, &args, b"hello world")
            .with_plusplus(true)
            .compute();
        assert_neq!(h1, h2);
    }

    #[test]
    fn test_assembler_digest_differs() {
        let args = ovec!["a", "b", "c"];
        let h1 = HashKeyParams::new(ContentId::of(b"abcd"), Language::C, &args, b"hello world")
            .compute();
        let h2 = HashKeyParams::new(ContentId::of(b"abcd"), Language::C, &args, b"hello world")
            .with_assembler_digest(Some(ContentId::of(b"abcd")))
            .compute();
        let h3 = HashKeyParams::new(ContentId::of(b"abcd"), Language::C, &args, b"hello world")
            .with_assembler_digest(Some(ContentId::of(b"efgh")))
            .compute();
        assert_neq!(h1, h2);
        assert_neq!(h2, h3);
        // Not knowing the assembler must keep the key the compiler alone would give,
        // so that caches predating assembler tracking stay usable.
        let h4 = HashKeyParams::new(ContentId::of(b"abcd"), Language::C, &args, b"hello world")
            .with_assembler_digest(None)
            .compute();
        assert_eq!(h1, h4);
    }

    #[test]
    fn test_input_file_name_differs() {
        let args = ovec!["a", "b", "c"];
        let hash_for = |input: &str| {
            HashKeyParams::new(ContentId::of(b"abcd"), Language::C, &args, b"")
                .with_input_file_name(Path::new(input).file_name())
                .compute()
        };
        assert_neq!(hash_for("alpha.c"), hash_for("beta.c"));
        assert_eq!(hash_for("alpha.c"), hash_for("src/alpha.c"));
        assert_eq!(hash_for("/a/alpha.c"), hash_for("/b/alpha.c"));
    }

    #[test]
    fn test_device_code_input_file_name_ignored() {
        let args = ovec!["a", "b", "c"];
        let hash_for = |language: Language, input: &str| {
            HashKeyParams::new(ContentId::of(b"abcd"), language, &args, b"device code")
                .with_input_file_name(hashed_input_file_name(language, Path::new(input)))
                .compute()
        };
        // nvcc names the inputs of its device-code steps after the source, so
        // two sources with the same device code must still share these entries.
        assert_eq!(
            hash_for(Language::CudaFE, "alpha.cpp1.ii"),
            hash_for(Language::CudaFE, "beta.cpp1.ii")
        );
        assert_eq!(
            hash_for(Language::Ptx, "alpha.cpp1.ii"),
            hash_for(Language::Ptx, "beta.cpp1.ii")
        );
        assert_eq!(
            hash_for(Language::Cubin, "alpha.ptx"),
            hash_for(Language::Cubin, "beta.ptx")
        );
        // Everything else keeps the file name in the key.
        assert_neq!(
            hash_for(Language::C, "alpha.c"),
            hash_for(Language::C, "beta.c")
        );
        assert_neq!(
            hash_for(Language::Cuda, "alpha.cu"),
            hash_for(Language::Cuda, "beta.cu")
        );
    }

    #[test]
    fn test_header_differs() {
        let args = ovec!["a", "b", "c"];
        let h1 = HashKeyParams::new(ContentId::of(b"abcd"), Language::C, &args, b"hello world")
            .compute();
        let h2 = HashKeyParams::new(
            ContentId::of(b"abcd"),
            Language::CHeader,
            &args,
            b"hello world",
        )
        .compute();
        assert_neq!(h1, h2);
    }

    #[test]
    fn test_plusplus_header_differs() {
        let args = ovec!["a", "b", "c"];
        let h1 = HashKeyParams::new(ContentId::of(b"abcd"), Language::Cxx, &args, b"hello world")
            .with_plusplus(true)
            .compute();
        let h2 = HashKeyParams::new(
            ContentId::of(b"abcd"),
            Language::CxxHeader,
            &args,
            b"hello world",
        )
        .with_plusplus(true)
        .compute();
        assert_neq!(h1, h2);
    }

    #[test]
    fn test_hash_key_executable_contents_differs() {
        let args = ovec!["a", "b", "c"];
        let h1 = HashKeyParams::new(ContentId::of(b"abcd"), Language::C, &args, b"hello world")
            .compute();
        let h2 = HashKeyParams::new(ContentId::of(b"wxyz"), Language::C, &args, b"hello world")
            .compute();
        assert_neq!(h1, h2);
    }

    #[test]
    fn test_hash_key_args_differs() {
        let abc = ovec!["a", "b", "c"];
        let xyz = ovec!["x", "y", "z"];
        let ab = ovec!["a", "b"];
        let a = ovec!["a"];

        let h_abc =
            HashKeyParams::new(ContentId::of(b"abcd"), Language::C, &abc, b"hello world").compute();
        let h_xyz =
            HashKeyParams::new(ContentId::of(b"abcd"), Language::C, &xyz, b"hello world").compute();
        let h_ab =
            HashKeyParams::new(ContentId::of(b"abcd"), Language::C, &ab, b"hello world").compute();
        let h_a =
            HashKeyParams::new(ContentId::of(b"abcd"), Language::C, &a, b"hello world").compute();

        assert_neq!(h_abc, h_xyz);
        assert_neq!(h_abc, h_ab);
        assert_neq!(h_abc, h_a);
    }

    #[test]
    fn test_destination_cpu_flags_partition_c_cache() {
        let key = |args: &[&str]| {
            let arguments: Vec<_> = args.iter().map(OsString::from).collect();
            HashKeyParams::new(
                ContentId::of(b"gcc-toolchain-digest"),
                Language::C,
                &arguments,
                b"same preprocessed C source",
            )
            .compute()
        };
        let v2 = key(&["-O3", "-march=x86-64-v2"]);
        let v4 = key(&["-O3", "-march=x86-64-v4"]);
        assert_ne!(v2, v4, "effective GCC -march must partition C cache");
        assert_eq!(v2, key(&["-O3", "-march=x86-64-v2"]));
    }

    #[cfg(unix)]
    #[test]
    fn test_hash_key_non_unicode_argument_boundaries() {
        use std::os::unix::ffi::OsStringExt as _;

        let merged = [OsString::from_vec(b"-DVALUE=a\xff-DOTHER=b".to_vec())];
        let split = [OsString::from("-DVALUE=a"), OsString::from("-DOTHER=b")];
        // A non-UTF8 byte inside an argument cannot be interpreted as a
        // separator between two distinct arguments.
        let key = |args: &[OsString]| {
            HashKeyParams::new(
                ContentId::of(b"compiler"),
                Language::C,
                args,
                b"same preprocessed content",
            )
            .compute()
        };
        assert_ne!(key(&merged), key(&split));
    }

    #[test]
    fn test_hash_key_separates_auxiliary_hashes_from_external_assembler() {
        let compiler_args = [OsString::from("-c")];
        let digest = ContentId::of(b"shared digest");
        let hashes = [digest];
        // Identical contents in different semantic roles must not alias.
        let extra = HashKeyParams::new(
            ContentId::of(b"compiler"),
            Language::C,
            &compiler_args,
            b"input",
        )
        .with_extra_hashes(&hashes)
        .compute();
        let assembler = HashKeyParams::new(
            ContentId::of(b"compiler"),
            Language::C,
            &compiler_args,
            b"input",
        )
        .with_assembler_digest(Some(digest))
        .compute();
        assert_ne!(extra, assembler);
    }

    #[cfg(unix)]
    #[test]
    fn test_hash_key_environment_field_boundaries() {
        use std::os::unix::ffi::OsStringExt as _;

        let name = OsString::from("SDKROOT");
        let other = OsString::from("MACOSX_DEPLOYMENT_TARGET");
        let collapsed = [(
            name.clone(),
            OsString::from_vec(b"a\xffMACOSX_DEPLOYMENT_TARGET\xff=b".to_vec()),
        )];
        let split = [(name, OsString::from("a")), (other, OsString::from("b"))];
        let args = [OsString::from("-c")];
        let key = |env: &[(OsString, OsString)]| {
            HashKeyParams::new(ContentId::of(b"compiler"), Language::C, &args, b"input")
                .with_env_vars(env)
                .compute()
        };
        assert_ne!(key(&collapsed), key(&split));
    }

    #[test]
    fn test_hash_key_environment_uses_effective_assignments() {
        let base: [(OsString, OsString); 2] = [
            ("SDKROOT".into(), "one".into()),
            ("MACOSX_DEPLOYMENT_TARGET".into(), "two".into()),
        ];
        let reversed = [base[1].clone(), base[0].clone()];
        let overwritten = [
            ("SDKROOT".into(), "discarded".into()),
            base[1].clone(),
            base[0].clone(),
        ];
        let key = |env: &[(OsString, OsString)]| {
            HashKeyParams::new(ContentId::of(b"compiler"), Language::C, &[], b"input")
                .with_env_vars(env)
                .compute()
        };
        assert_eq!(key(&base), key(&reversed));
        assert_eq!(key(&base), key(&overwritten));
        assert_ne!(key(&base), key(&overwritten[..2]));
    }

    #[test]
    fn test_arbitrary_cache_buster_is_not_a_compiler_input() {
        let env = [(
            OsString::from("SCCACHE_C_CUSTOM_CACHE_BUSTER"),
            OsString::from("arbitrary"),
        )];
        let key = |env: &[(OsString, OsString)]| {
            HashKeyParams::new(ContentId::of(b"compiler"), Language::C, &[], b"input")
                .with_env_vars(env)
                .compute()
        };
        assert_eq!(key(&[]), key(&env));
    }

    #[test]
    fn test_hash_key_preprocessed_content_differs() {
        let args = ovec!["a", "b", "c"];
        let h1 = HashKeyParams::new(ContentId::of(b"abcd"), Language::C, &args, b"hello world")
            .compute();
        let h2 =
            HashKeyParams::new(ContentId::of(b"abcd"), Language::C, &args, b"goodbye").compute();
        assert_neq!(h1, h2);
    }

    #[test]
    fn test_hash_key_env_var_differs() {
        let args = ovec!["a", "b", "c"];
        for var in CACHED_ENV_VARS.iter() {
            let h1 = HashKeyParams::new(ContentId::of(b"abcd"), Language::C, &args, b"hello world")
                .compute();

            let vars1 = vec![(OsString::from(var), OsString::from("something"))];
            let h2 = HashKeyParams::new(ContentId::of(b"abcd"), Language::C, &args, b"hello world")
                .with_env_vars(&vars1)
                .compute();

            let vars2 = vec![(OsString::from(var), OsString::from("something else"))];
            let h3 = HashKeyParams::new(ContentId::of(b"abcd"), Language::C, &args, b"hello world")
                .with_env_vars(&vars2)
                .compute();

            assert_neq!(h1, h2);
            assert_neq!(h2, h3);
        }
    }

    #[test]
    fn test_extra_hash_data() {
        let args = ovec!["a", "b", "c"];
        let extra_data = [ContentId::of(b"hello"), ContentId::of(b"world")];

        let h1 = HashKeyParams::new(ContentId::of(b"abcd"), Language::C, &args, b"hello world")
            .with_extra_hashes(&extra_data)
            .compute();
        let h2 = HashKeyParams::new(ContentId::of(b"abcd"), Language::C, &args, b"hello world")
            .compute();

        assert_neq!(h1, h2);
    }

    #[test]
    fn test_hash_key_basedirs() {
        let args = ovec!["a", "b", "c"];
        let preprocessed1 = b"# 1 \"/home/user1/project/src/main.c\"\nint main() { return 0; }";
        let preprocessed2 = b"# 1 \"/home/user2/project/src/main.c\"\nint main() { return 0; }";
        let basedirs = [
            b"/home/user1/project".to_vec(),
            b"/home/user2/project".to_vec(),
        ];

        // Helper to compute with basedirs
        let hash_with_basedirs = |output: &[u8], dirs: &[Vec<u8>]| {
            HashKeyParams::new(ContentId::of(b"abcd"), Language::C, &args, output)
                .with_basedirs(dirs)
                .compute()
        };

        // Test 1: Same hash with different absolute paths when basedir is used
        let h1 = hash_with_basedirs(preprocessed1, &basedirs);
        let h2 = hash_with_basedirs(preprocessed2, &basedirs);
        assert_eq!(h1, h2);

        // Test 2: Same hash with single basedir that matches each
        assert_eq!(
            hash_with_basedirs(preprocessed1, &basedirs[..1]),
            hash_with_basedirs(preprocessed2, &basedirs[1..])
        );

        // Test 3: Different hashes without basedir
        assert_neq!(
            HashKeyParams::new(ContentId::of(b"abcd"), Language::C, &args, preprocessed1).compute(),
            HashKeyParams::new(ContentId::of(b"abcd"), Language::C, &args, preprocessed2).compute()
        );

        // Test 4: Works for C++ files too
        let preprocessed_cpp1 =
            b"# 1 \"/home/user1/project/src/main.cpp\"\nint main() { return 0; }";
        let preprocessed_cpp2 =
            b"# 1 \"/home/user2/project/src/main.cpp\"\nint main() { return 0; }";
        let h_cpp1 = HashKeyParams::new(
            ContentId::of(b"abcd"),
            Language::Cxx,
            &args,
            preprocessed_cpp1,
        )
        .with_plusplus(true)
        .with_basedirs(&basedirs)
        .compute();
        let h_cpp2 = HashKeyParams::new(
            ContentId::of(b"abcd"),
            Language::Cxx,
            &args,
            preprocessed_cpp2,
        )
        .with_plusplus(true)
        .with_basedirs(&basedirs)
        .compute();
        assert_eq!(h_cpp1, h_cpp2);

        // Test 5: Doesn't work with trailing slash in basedir, they must be normalized in config
        let basedir_slash = b"/home/user1/project/".to_vec();
        let h_slash = hash_with_basedirs(preprocessed1, std::slice::from_ref(&basedir_slash));
        assert_neq!(h1, h_slash);

        // Test 6: Multiple basedirs - longest match wins
        let multi_basedirs = vec![
            b"/home/user1".to_vec(),
            b"/home/user1/project".to_vec(), // This should match (longest)
        ];
        assert_eq!(h1, hash_with_basedirs(preprocessed1, &multi_basedirs));
    }

    #[cfg(target_os = "windows")]
    #[test]
    fn test_hash_key_basedirs_windows_escaped_backslashes() {
        // On Windows, paths in preprocessor output are C string literals with
        // escaped backslashes (e.g. MSVC: #line 1 "D:\\dir\\file.c", clang:
        // # 1 "D:\\dir\\file.c"). The same source compiled from two different
        // directories must produce the same hash when both are basedirs.
        let args = ovec!["a", "b", "c"];
        let preprocessed1 =
            b"#line 1 \"D:\\\\dev\\\\user1\\\\project\\\\src\\\\main.c\"\nint main() { return 0; }";
        let preprocessed2 =
            b"#line 1 \"E:\\\\work\\\\user2\\\\checkout\\\\src\\\\main.c\"\nint main() { return 0; }";
        // As normalized by Config: lowercase, forward slashes, trailing slash
        let basedirs = [
            b"d:/dev/user1/project/".to_vec(),
            b"e:/work/user2/checkout/".to_vec(),
        ];

        let hash_with_basedirs = |output: &[u8], dirs: &[Vec<u8>]| {
            HashKeyParams::new(ContentId::of(b"abcd"), Language::C, &args, output)
                .with_basedirs(dirs)
                .compute()
        };

        // Same hash with different absolute (escaped backslash) paths
        let h1 = hash_with_basedirs(preprocessed1, &basedirs);
        let h2 = hash_with_basedirs(preprocessed2, &basedirs);
        assert_eq!(h1, h2);

        // Different hashes without basedirs
        assert_neq!(
            HashKeyParams::new(ContentId::of(b"abcd"), Language::C, &args, preprocessed1).compute(),
            HashKeyParams::new(ContentId::of(b"abcd"), Language::C, &args, preprocessed2).compute()
        );
    }

    #[test]
    fn test_language_from_file_name() {
        fn t(extension: &str, expected: Language) {
            let path_str = format!("input.{extension}");
            let path = Path::new(&path_str);
            let actual = Language::from_file_name(path);
            assert_eq!(actual, Some(expected));
        }

        t("s", Language::Assembler);
        t("S", Language::AssemblerToPreprocess);
        t("sx", Language::AssemblerToPreprocess);

        t("c", Language::C);

        t("i", Language::CPreprocessed);

        t("C", Language::Cxx);
        t("cc", Language::Cxx);
        t("cp", Language::Cxx);
        t("cpp", Language::Cxx);
        t("CPP", Language::Cxx);
        t("cxx", Language::Cxx);
        t("c++", Language::Cxx);

        t("ii", Language::CxxPreprocessed);

        t("h", Language::GenericHeader);

        t("hh", Language::CxxHeader);
        t("H", Language::CxxHeader);
        t("hp", Language::CxxHeader);
        t("hxx", Language::CxxHeader);
        t("hpp", Language::CxxHeader);
        t("HPP", Language::CxxHeader);
        t("h++", Language::CxxHeader);
        t("tcc", Language::CxxHeader);

        t("m", Language::ObjectiveC);

        t("mi", Language::ObjectiveCPreprocessed);

        t("M", Language::ObjectiveCxx);
        t("mm", Language::ObjectiveCxx);

        t("mii", Language::ObjectiveCxxPreprocessed);

        t("cu", Language::Cuda);
        t("hip", Language::Hip);
    }

    #[test]
    fn test_language_from_file_name_none() {
        fn t(extension: &str) {
            let path_str = format!("input.{extension}");
            let path = Path::new(&path_str);
            let actual = Language::from_file_name(path);
            let expected = None;
            assert_eq!(actual, expected);
        }

        // gcc parses file-extensions as case-sensitive
        t("Cp");
        t("Cpp");
        t("Hp");
        t("Hpp");
        t("Mm");
        t("Cu");
    }
}
