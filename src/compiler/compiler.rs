// Copyright 2016 Mozilla Foundation
// SPDX-FileCopyrightText: Copyright (c) 2023 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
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
    ArgDisposition, ArgInfo, ArgToStringResult, ArgsIter, FromArg, IntoArg, NormalizedDisposition,
    PathTransformerFn,
};
use crate::compiler::c::{CCompiler, CCompilerKind};
use crate::compiler::cicc::Cicc;
use crate::compiler::clang::Clang;
use crate::compiler::cudafe::CudaFE;
use crate::compiler::embedded_c::EmbeddedC;
use crate::compiler::gcc::Gcc;
use crate::compiler::msvc;
use crate::compiler::msvc::Msvc;
use crate::compiler::nvcc::Nvcc;
use crate::compiler::nvcc::NvccHostCompiler;
use crate::compiler::nvhpc::Nvhpc;
use crate::compiler::ptxas::Ptxas;
use crate::compiler::rust::{Rust, RustupProxy, is_clippy_driver};
use crate::dist;
#[cfg(test)]
use crate::mock_command::exit_status;
use crate::mock_command::{CommandChild, CommandCreatorSync, RunCommand};
use crate::server;
use crate::server::activity::{self, Phase};
use crate::session::CompilationSession;
use crate::util::{CompilerKeyHasher, fmt_duration_as_secs, resolve_compiler_avoiding_wrapper};
use async_trait::async_trait;
use fs::File;
use fs_err as fs;
use serde::{Deserialize, Serialize};
use std::borrow::Cow;
use std::env;
use std::ffi::{OsStr, OsString};
use std::fmt;
use std::future::Future;
use std::io::prelude::*;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::process::{self, Stdio};
use std::str;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime};
use tempfile::TempDir;

#[cfg(test)]
use crate::errors::anyhow;
use crate::errors::{Context, ProcessError, Result, bail};

/// Supported compilers.
#[derive(Debug, PartialEq, Eq, Clone)]
pub enum CompilerKind {
    /// A C compiler.
    C(CCompilerKind),
    /// A Rust compiler.
    Rust,
}

#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub enum Language {
    AssemblerToPreprocess,
    Assembler,
    C,
    Cxx,
    GenericHeader,
    CHeader,
    CPreprocessed,
    CxxHeader,
    CxxPreprocessed,
    ObjectiveC,
    ObjectiveCHeader,
    ObjectiveCPreprocessed,
    ObjectiveCxx,
    ObjectiveCxxPreprocessed,
    ObjectiveCxxHeader,
    Cuda,
    CudaFE,
    Ptx,
    Cubin,
    Rust,
    Hip,
    CxxModule,
}

impl Language {
    pub(crate) const ALL: [Self; 22] = [
        Self::AssemblerToPreprocess,
        Self::Assembler,
        Self::C,
        Self::Cxx,
        Self::GenericHeader,
        Self::CHeader,
        Self::CPreprocessed,
        Self::CxxHeader,
        Self::CxxPreprocessed,
        Self::ObjectiveC,
        Self::ObjectiveCHeader,
        Self::ObjectiveCPreprocessed,
        Self::ObjectiveCxx,
        Self::ObjectiveCxxPreprocessed,
        Self::ObjectiveCxxHeader,
        Self::Cuda,
        Self::CudaFE,
        Self::Ptx,
        Self::Cubin,
        Self::Rust,
        Self::Hip,
        Self::CxxModule,
    ];

    pub fn from_file_name(file: &Path) -> Option<Self> {
        match file.extension().and_then(|e| e.to_str()) {
            // gcc: https://gcc.gnu.org/onlinedocs/gcc/Overall-Options.html
            Some("s") => Some(Self::Assembler),
            Some("S" | "sx") => Some(Self::AssemblerToPreprocess),
            Some("c") => Some(Self::C),
            // Could be C or C++
            Some("h") => Some(Self::GenericHeader),
            Some("i") => Some(Self::CPreprocessed),
            Some("C" | "cc" | "cp" | "cpp" | "CPP" | "cxx" | "c++") => Some(Self::Cxx),
            Some("ii") => Some(Self::CxxPreprocessed),
            Some("H" | "hh" | "hp" | "hpp" | "HPP" | "hxx" | "h++" | "tcc") => {
                Some(Self::CxxHeader)
            }
            Some("cppm" | "ixx") => Some(Self::CxxModule),
            Some("m") => Some(Self::ObjectiveC),
            Some("mi") => Some(Self::ObjectiveCPreprocessed),
            Some("M" | "mm") => Some(Self::ObjectiveCxx),
            Some("mii") => Some(Self::ObjectiveCxxPreprocessed),
            Some("cu") => Some(Self::Cuda),
            Some("ptx") => Some(Self::Ptx),
            Some("cubin") => Some(Self::Cubin),
            // TODO cy
            Some("rs") => Some(Self::Rust),
            Some("hip") => Some(Self::Hip),
            e => {
                trace!("Unknown source extension: {}", e.unwrap_or("(None)"));
                None
            }
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::AssemblerToPreprocess => "assemblerToPreprocess",
            Self::Assembler => "assembler",
            Self::C => "c",
            Self::CHeader => "cHeader",
            Self::CPreprocessed => "cPreprocessed",
            Self::Cxx => "c++",
            Self::CxxHeader => "c++Header",
            Self::CxxPreprocessed => "c++Preprocessed",
            Self::GenericHeader => "c/c++",
            Self::ObjectiveC | Self::ObjectiveCHeader => "objc",
            Self::ObjectiveCPreprocessed => "objcPreprocessed",
            Self::ObjectiveCxx | Self::ObjectiveCxxHeader => "objc++",
            Self::ObjectiveCxxPreprocessed => "objc++Preprocessed",
            Self::Cuda | Self::CudaFE => "cuda",
            Self::Ptx => "ptx",
            Self::Cubin => "cubin",
            Self::Rust => "rust",
            Self::Hip => "hip",
            Self::CxxModule => "c++-module",
        }
    }

    pub const fn needs_c_preprocessing(self) -> bool {
        !matches!(
            self,
            Self::Assembler
                | Self::CPreprocessed
                | Self::CxxPreprocessed
                | Self::ObjectiveCPreprocessed
                | Self::ObjectiveCxxPreprocessed
                | Self::Rust
        )
    }

    pub const fn is_c_like_header(self) -> bool {
        matches!(
            self,
            Self::CHeader
                | Self::CxxHeader
                | Self::ObjectiveCHeader
                | Self::ObjectiveCxxHeader
                | Self::GenericHeader
        )
    }

    pub const fn to_c_preprocessed_language(self) -> Option<Self> {
        match self {
            Self::AssemblerToPreprocess => Some(Self::Assembler),
            Self::C => Some(Self::CPreprocessed),
            Self::Cxx => Some(Self::CxxPreprocessed),
            Self::ObjectiveC => Some(Self::ObjectiveCPreprocessed),
            Self::ObjectiveCxx => Some(Self::ObjectiveCxxPreprocessed),
            _ => None,
        }
    }

    /// Common implementation for GCC and Clang language argument mapping
    const fn to_compiler_arg(self, cuda_arg: &'static str) -> Option<&'static str> {
        match self {
            Self::AssemblerToPreprocess => Some("assembler-with-cpp"),
            Self::Assembler => Some("assembler"),
            Self::C => Some("c"),
            Self::CHeader => Some("c-header"),
            Self::CPreprocessed => Some("cpp-output"),
            Self::Cxx => Some("c++"),
            Self::CxxHeader => Some("c++-header"),
            Self::CxxPreprocessed => Some("c++-cpp-output"),
            Self::ObjectiveC => Some("objective-c"),
            Self::ObjectiveCHeader => Some("objective-c-header"),
            Self::ObjectiveCPreprocessed => Some("objective-c-cpp-output"),
            Self::ObjectiveCxx => Some("objective-c++"),
            Self::ObjectiveCxxHeader => Some("objective-c++-header"),
            Self::ObjectiveCxxPreprocessed => Some("objective-c++-cpp-output"),
            Self::Cuda => Some(cuda_arg),
            Self::CudaFE | Self::Ptx | Self::Cubin | Self::Rust | Self::GenericHeader => None,
            // Let the compiler decide
            Self::Hip => Some("hip"),
            // Let the compiler decide
            Self::CxxModule => Some("c++-module"),
        }
    }

    /// Returns the GCC-specific language argument for the `-x` flag
    /// <https://gcc.gnu.org/onlinedocs/gcc/Overall-Options.html>
    pub const fn to_gcc_arg(self) -> Option<&'static str> {
        self.to_compiler_arg("cu")
    }

    /// Returns the Clang-specific language argument for the `-x` flag
    /// <https://github.com/llvm/llvm-project/blob/main/clang/include/clang/Driver/Types.def>
    pub const fn to_clang_arg(self) -> Option<&'static str> {
        self.to_compiler_arg("cuda")
    }
}

impl CompilerKind {
    pub fn lang_kind(lang: Language) -> String {
        match lang {
            Language::AssemblerToPreprocess | Language::Assembler => "Assembler",
            Language::C
            | Language::CHeader
            | Language::CPreprocessed
            | Language::Cxx
            | Language::CxxHeader
            | Language::CxxModule
            | Language::CxxPreprocessed
            | Language::GenericHeader
            | Language::ObjectiveC
            | Language::ObjectiveCHeader
            | Language::ObjectiveCPreprocessed
            | Language::ObjectiveCxx
            | Language::ObjectiveCxxHeader
            | Language::ObjectiveCxxPreprocessed => "C/C++",
            Language::Cuda => "CUDA",
            Language::CudaFE => "CUDA (Device code)",
            Language::Ptx => "PTX",
            Language::Cubin => "CUBIN",
            Language::Rust => "Rust",
            Language::Hip => "HIP",
        }
        .to_string()
    }
    pub fn lang_comp_kind(&self, lang: Language) -> String {
        let textual_lang = lang.as_str().to_owned();
        match self {
            Self::C(CCompilerKind::Clang) => textual_lang + " [clang]",
            Self::C(CCompilerKind::Diab) => textual_lang + " [diab]",
            Self::C(CCompilerKind::Gcc) => textual_lang + " [gcc]",
            Self::C(CCompilerKind::Msvc) => textual_lang + " [msvc]",
            Self::C(CCompilerKind::Nvcc) => textual_lang + " [nvcc]",
            Self::C(CCompilerKind::CudaFE) => textual_lang + " [cudafe++]",
            Self::C(CCompilerKind::Cicc) => textual_lang + " [cicc]",
            Self::C(CCompilerKind::Ptxas) => textual_lang + " [ptxas]",
            Self::C(CCompilerKind::Nvhpc) => textual_lang + " [nvhpc]",
            Self::C(CCompilerKind::TaskingVX) => textual_lang + " [taskingvx]",
            Self::Rust => textual_lang,
        }
    }
}

pub type CompilerProxyFuture =
    Pin<Box<dyn Future<Output = Result<(PathBuf, SystemTime)>> + Send + 'static>>;

/// An interface to a compiler for argument parsing.
pub trait Compiler<T>: Send + Sync + 'static
where
    T: CommandCreatorSync,
{
    /// Return the kind of compiler.
    fn kind(&self) -> CompilerKind;
    /// Determine whether `arguments` are supported by this compiler.
    fn parse_arguments(
        &self,
        arguments: &[OsString],
        cwd: &Path,
        env_vars: &[(OsString, OsString)],
    ) -> CompilerArguments<Box<dyn CompilerHasher<T> + 'static>>;
    fn box_clone(&self) -> Box<dyn Compiler<T>>;
}

impl<T: CommandCreatorSync> Clone for Box<dyn Compiler<T>> {
    fn clone(&self) -> Self {
        self.box_clone()
    }
}

pub trait CompilerProxy<T>: Send + Sync + 'static
where
    T: CommandCreatorSync + Sized,
{
    /// Maps the executable to be used in `cwd` to the true, proxied compiler.
    ///
    /// Returns the absolute path to the true compiler and the timestamp of
    /// timestamp of the true compiler. Iff the resolution fails,
    /// the returned future resolves to an error with more information.
    fn resolve_proxied_executable(
        &self,
        creator: T,
        cwd: PathBuf,
        env_vars: &[(OsString, OsString)],
    ) -> CompilerProxyFuture;

    /// Create a clone of `Self` and puts it in a `Box`
    fn box_clone(&self) -> Box<dyn CompilerProxy<T>>;
}

impl<T: CommandCreatorSync> Clone for Box<dyn CompilerProxy<T>> {
    fn clone(&self) -> Self {
        self.box_clone()
    }
}

/// Discovery intent determines which observations are needed. Real execution
/// always carries its preparation resources; fixture-only discovery can inspect
/// native lowering or semantic keys without contacting the scheduler.
pub(super) enum DiscoveryIntent {
    #[cfg(all(feature = "dist-client", target_os = "linux"))]
    Native(super::native::NativePreparation),
    #[cfg(test)]
    PlanFixture,
    #[cfg(any(test, not(all(feature = "dist-client", target_os = "linux"))))]
    KeyOnly,
}

impl DiscoveryIntent {
    pub(super) const fn prepares_native_plan(&self) -> bool {
        match self {
            #[cfg(all(feature = "dist-client", target_os = "linux"))]
            Self::Native(_) => true,
            #[cfg(test)]
            Self::PlanFixture => true,
            #[cfg(any(test, not(all(feature = "dist-client", target_os = "linux"))))]
            Self::KeyOnly => false,
        }
    }
}

/// A rejected compiler plan retains its first unresolved contract. Discovery
/// fixtures can still inspect its key, but it can never become a worker command.
#[derive(Clone, Debug)]
pub(super) enum NativeEligibility {
    Ready,
    Rejected(Cow<'static, str>),
}

impl NativeEligibility {
    pub(super) const fn is_ready(&self) -> bool {
        matches!(self, Self::Ready)
    }

    pub(super) fn reject(&mut self, reason: impl Into<Cow<'static, str>>) {
        if self.is_ready() {
            *self = Self::Rejected(reason.into());
        }
    }

    pub(super) fn require_ready(&self) -> Result<()> {
        match self {
            Self::Ready => Ok(()),
            Self::Rejected(reason) => bail!("native execution plan rejected: {reason}"),
        }
    }
}

pub struct GenerateHashKeyContext<'a, T> {
    pub(super) intent: DiscoveryIntent,
    pub creator: &'a T,
    pub cwd: PathBuf,
    pub env_vars: Vec<(OsString, OsString)>,
    pub pool: &'a tokio::runtime::Handle,
    pub session: Arc<CompilationSession>,
}

pub struct CacheCompileContext<'a, T: CommandCreatorSync> {
    pub service: &'a server::SccacheService<T>,
    pub creator: T,
    pub session: Arc<CompilationSession>,
    pub arguments: Vec<OsString>,
    pub cwd: PathBuf,
    pub env_vars: Vec<(OsString, OsString)>,
    pub planned: Option<crate::build_runtime::CompilerPlanRequest>,
    pub cache_control: CacheControl,
    pub pool: tokio::runtime::Handle,
    /// Completed stages belong to the caller request, not one namespace attempt.
    pub reports: &'a mut Vec<crate::protocol::NativeCompileReport>,
    #[cfg(all(
        feature = "dist-client",
        target_os = "linux",
        target_env = "gnu",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    pub(crate) selected_driver: Option<super::wrapper::SelectedDriver>,
}

/// An interface to a compiler for hash key generation, the result of
/// argument parsing.
#[async_trait]
pub trait CompilerHasher<T>: fmt::Debug + Send + 'static
where
    T: CommandCreatorSync,
{
    /// Given information about a compiler command, generate a hash key
    /// that can be used for cache lookups, as well as any additional
    /// information that can be reused for compilation if necessary.
    async fn generate_hash_key(
        &mut self,
        context: GenerateHashKeyContext<'_, T>,
    ) -> Result<HashResult>;

    /// Optional profile-authorized compiler-free object generation.
    /// Returning None keeps the ordinary native compiler result contract.
    #[cfg(all(feature = "dist-client", target_os = "linux"))]
    async fn try_static_probe(
        &mut self,
        _context: &GenerateHashKeyContext<'_, T>,
    ) -> Result<Option<(ContentId, process::Output)>> {
        Ok(None)
    }

    /// Only typed C object actions can replace an opaque launcher invocation.
    #[cfg(all(
        feature = "dist-client",
        target_os = "linux",
        target_env = "gnu",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    fn supports_launcher_lowering(&self) -> bool {
        false
    }

    /// Whether this parsed invocation consumes source from the caller's stdin.
    fn requires_stdin(&self) -> bool {
        false
    }

    /// Set the immutable captured source before any compiler discovery.
    fn set_stdin(&mut self, input: Option<Vec<u8>>) -> Result<()> {
        anyhow::ensure!(
            input.is_none(),
            "compiler invocation does not consume stdin"
        );
        Ok(())
    }

    /// Return the state of any `--color` option passed to the compiler.
    fn color_mode(&self) -> ColorMode;

    /// Discover a compiler's inputs and submit a native CAS action. There is
    /// no alternate archive or client execution contract.
    async fn get_cached_or_compile(
        &mut self,
        context: CacheCompileContext<'_, T>,
    ) -> Result<(CompileResult, process::Output)> {
        #[cfg(not(all(feature = "dist-client", target_os = "linux")))]
        {
            let _ = context;
            bail!("Native distributed compilation requires a Linux distributed client");
        }
        #[cfg(all(feature = "dist-client", target_os = "linux"))]
        {
            let CacheCompileContext {
                service,
                creator,
                session,
                arguments,
                cwd,
                env_vars,
                planned,
                cache_control,
                pool,
                reports,
                #[cfg(all(
                    target_env = "gnu",
                    any(target_arch = "x86_64", target_arch = "aarch64")
                ))]
                selected_driver,
            } = context;
            let mode = cache_control.native_mode()?;
            let native = service.native_compiler().context(
                "Native scheduler configuration required; compilation cannot run locally",
            )?;
            let out_pretty = self.output_pretty().into_owned();
            debug!(
                "[{out_pretty}]: native compilation ({} arguments)",
                arguments.len()
            );
            let invocation =
                super::native::NativePreparation::new(Arc::clone(native)).with_plan(planned);
            #[cfg(all(
                target_env = "gnu",
                any(target_arch = "x86_64", target_arch = "aarch64")
            ))]
            let invocation = invocation.with_selected_driver(selected_driver)?;
            let mut invocation = invocation;
            let mut elapsed = Duration::ZERO;
            loop {
                let preparation = native.acquire_preparation().await?;
                let start = Instant::now();
                activity::phase(Phase::HashInputs);
                let context = GenerateHashKeyContext {
                    intent: DiscoveryIntent::Native(invocation.clone()),
                    creator: &creator,
                    cwd: cwd.clone(),
                    env_vars: env_vars.clone(),
                    pool: &pool,
                    session: Arc::clone(&session),
                };
                if mode == crate::build_runtime::ActionMode::Reuse
                    && invocation.planned().is_none()
                    && let Some((key, output)) =
                        preparation.scope(self.try_static_probe(&context)).await?
                {
                    reports.push(activity::native_stage(
                        crate::protocol::NativeCompileReport {
                            key: crate::build_runtime::ActionKey(key.0),
                            mode,
                            source: crate::protocol::NativeBuildSource::Static,
                            stage: crate::protocol::NativeStage::Compile,
                            successful: true,
                            duration: start.elapsed(),
                        },
                    ));
                    return Ok((CompileResult::Native(start.elapsed()), output));
                }
                let result = preparation.scope(self.generate_hash_key(context)).await;
                debug!(
                    "[{out_pretty}]: generate_hash_key took {}",
                    fmt_duration_as_secs(&start.elapsed())
                );
                let HashResult { key, compilation } = match result {
                    Ok(result) => result,
                    Err(error) => {
                        return match error.downcast::<ProcessError>() {
                            Ok(ProcessError(output)) => Ok((CompileResult::Error, output)),
                            Err(error) => Err(error),
                        };
                    }
                };
                let start = Instant::now();
                let result = Box::pin(super::native::compile(
                    invocation.clone(),
                    preparation,
                    cwd.clone(),
                    compilation,
                    (mode, &key),
                    &pool,
                    reports,
                ))
                .await;
                elapsed += start.elapsed();
                if let Err(error) = &result
                    && let Some(conflict) =
                        error.downcast_ref::<super::native::RuntimeLiteralConflict>()
                    && invocation.constrain_literal_path(conflict.0.clone())
                {
                    debug!("[{out_pretty}]: replanning Rust namespace for {conflict}");
                    continue;
                }
                return result.map(|output| (CompileResult::Native(elapsed), output));
            }
        }
    }

    /// A descriptive string about the file that we're going to be producing.
    ///
    /// This is primarily intended for debug logging and such, not for actual
    /// artifact generation.
    fn output_pretty(&self) -> Cow<'_, str>;

    fn box_clone(&self) -> Box<dyn CompilerHasher<T>>;

    fn language(&self) -> Language;
}

impl<T: CommandCreatorSync> Clone for Box<dyn CompilerHasher<T>> {
    fn clone(&self) -> Self {
        self.box_clone()
    }
}

/// An interface to a compiler for actually invoking compilation.
pub trait Compilation: Send {
    /// Construct the required native worker command, or reject the invocation.
    fn generate_native_command(
        &self,
        path_transformer: &mut dist::PathTransformer,
    ) -> Result<crate::compiler::NativeCommand>;

    /// Recover from an actual artifact or execution-coordinate relocation
    /// failure. A speculative argument substitution supplies the original key
    /// and may also retry on compiler failure. Diagnostic streams never
    /// require replay.
    #[cfg(all(feature = "dist-client", target_os = "linux"))]
    fn native_exact_replay(&self) -> Option<(Box<dyn Compilation>, Option<ContentId>)> {
        None
    }

    /// Rebind a location-independent, compiler-produced probe diagnostic
    /// to the current source operand. This is a delivery-only coordinate.
    #[cfg(all(feature = "dist-client", target_os = "linux"))]
    fn native_diagnostic_source(&self) -> Option<(PathBuf, PathBuf)> {
        None
    }

    /// Immutable stdin bytes, to be declared in an independent native input tree.
    #[cfg(all(feature = "dist-client", target_os = "linux"))]
    fn native_stdin(&self) -> Option<Arc<[u8]>> {
        None
    }

    /// Select worker-owned Rust incremental compilation for this invocation.
    #[cfg(all(feature = "dist-client", target_os = "linux"))]
    fn native_rust_incremental(&self) -> bool {
        false
    }

    /// Compiler-owned temporary directories, privately writable and not published.
    #[cfg(all(feature = "dist-client", target_os = "linux"))]
    fn native_scratch_directories(&self) -> Vec<PathBuf> {
        Vec::new()
    }

    /// Artifacts delivered by the origin before worker execution, not
    /// part of the worker input namespace or output collection.
    #[cfg(all(feature = "dist-client", target_os = "linux"))]
    fn native_caller_outputs(&self) -> Vec<PathBuf> {
        self.outputs()
            .filter(|output| output.key == "d")
            .map(|output| output.path)
            .collect()
    }

    #[cfg(all(feature = "dist-client", target_os = "linux"))]
    fn native_omit_dep_info_target(&self) -> bool {
        false
    }

    /// Compiler-generated deltas appended to an existing regular file.
    #[cfg(all(feature = "dist-client", target_os = "linux"))]
    fn native_append_files(&self) -> std::collections::BTreeSet<PathBuf> {
        std::collections::BTreeSet::new()
    }

    /// Compiler-selected file outputs that may create parent directories.
    #[cfg(all(feature = "dist-client", target_os = "linux"))]
    fn native_create_parent_files(&self) -> std::collections::BTreeSet<PathBuf> {
        std::collections::BTreeSet::new()
    }

    /// Directories in which the compiler produces dynamically named files.
    #[cfg(all(feature = "dist-client", target_os = "linux"))]
    fn native_generated_file_directories(&self) -> Vec<PathBuf> {
        Vec::new()
    }

    /// Compiler-owned directory for independent, named output artifacts.
    /// The frontend lowers its typed output-directory operand to this path.
    #[cfg(all(feature = "dist-client", target_os = "linux"))]
    fn native_private_output_directory(&self) -> Option<&'static str> {
        None
    }

    /// The native compiler produces an independent primary artifact at a
    /// fixed sandbox path; the caller's filename is only a delivery destination.
    #[cfg(all(feature = "dist-client", target_os = "linux"))]
    fn native_relocatable_output(&self) -> bool {
        false
    }

    #[cfg(all(feature = "dist-client", target_os = "linux"))]
    fn native_relocatable_split_dwarf(&self) -> bool {
        false
    }

    #[cfg(all(feature = "dist-client", target_os = "linux"))]
    fn native_gcov_delivery(&self) -> Option<std::sync::Arc<super::CoverageDelivery>> {
        None
    }

    /// Per-request delivery diagnostics. These are never stored in the shared
    /// result. The first buffer follows successful discovery; the second is
    /// emitted only once the requested artifacts have been delivered.
    #[cfg(all(feature = "dist-client", target_os = "linux"))]
    fn native_delivery_messages(&self) -> (Vec<u8>, Vec<u8>) {
        (Vec::new(), Vec::new())
    }

    /// The original Rust native link stage's local namespace, if this
    /// compilation uses an independently cacheable codegen action.
    #[cfg(all(feature = "dist-client", target_os = "linux"))]
    fn native_link_layout(&self) -> Option<&super::rust_link::NativeLinkLayout> {
        None
    }

    /// Exact environment observations that the final distributed command must preserve.
    #[cfg(feature = "dist-client")]
    fn dist_environment_dependencies(&self) -> Vec<(OsString, Option<OsString>)> {
        Vec::new()
    }

    /// Discover inputs and the deferred toolchain inventory for native execution.
    #[cfg(all(feature = "dist-client", target_os = "linux"))]
    fn into_native_packaging(
        self: Box<Self>,
        path_transformer: dist::PathTransformer,
    ) -> Result<super::NativePackaging>;

    /// Returns an iterator over the results of this compilation.
    ///
    /// Each item is a descriptive (and unique) name of the output paired with
    /// the path where it'll show up.
    fn outputs<'a>(&'a self) -> Box<dyn Iterator<Item = FileObjectSource> + 'a>;
}

/// Cache object sourced by a file.
#[derive(Clone)]
pub struct FileObjectSource {
    /// Identifier for this object. Should be unique within a compilation unit.
    /// Note that a compilation unit is a single source file in C/C++ and a crate in Rust.
    pub key: String,
    /// Absolute path to the file.
    pub path: PathBuf,
    /// Whether the file must be present on disk and is essential for the compilation.
    pub optional: bool,
}

/// Result of generating a hash from a compiler command.
pub struct HashResult {
    /// The hash key of the inputs.
    pub key: ContentId,
    /// An object to use for the actual compilation, if necessary.
    pub compilation: Box<dyn Compilation + 'static>,
}

/// Possible results of parsing compiler arguments.
#[derive(Debug, PartialEq, Eq)]
pub enum CompilerArguments<T> {
    /// Commandline can be handled.
    Ok(T),
    /// Cannot cache this compilation.
    CannotCache(&'static str, Option<String>),
    /// This commandline is not a compile.
    NotCompilation,
}

macro_rules! cannot_cache {
    ($why:expr) => {
        return CompilerArguments::CannotCache($why, None)
    };
    ($why:expr, $extra_info:expr) => {
        return CompilerArguments::CannotCache($why, Some($extra_info))
    };
}

macro_rules! try_or_cannot_cache {
    ($arg:expr, $why:expr) => {{
        match $arg {
            Ok(arg) => arg,
            Err(e) => cannot_cache!($why, e.to_string()),
        }
    }};
}

/// Result of a scheduler-owned compilation.
#[derive(Debug, PartialEq, Eq)]
pub enum CompileResult {
    /// Input discovery failed.
    Error,
    /// Native pipeline duration; completed stages are retained by the request.
    Native(Duration),
}

/// The state of `--color` options passed to a compiler.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, Default)]
pub enum ColorMode {
    Off,
    On,
    #[default]
    Auto,
}

/// Control of caching behavior.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum CacheControl {
    /// Default caching behavior.
    Default,
    /// The caller explicitly requested uncached execution, which is not supported.
    RejectUncached,
    /// Ignore existing cache entries, force recompilation.
    ForceRecache,
}

#[cfg(all(feature = "dist-client", target_os = "linux"))]
impl CacheControl {
    pub(crate) fn native_mode(self) -> Result<crate::build_runtime::ActionMode> {
        use crate::build_runtime::ActionMode;
        match self {
            Self::Default => Ok(ActionMode::Reuse),
            Self::ForceRecache => Ok(ActionMode::Refresh),
            Self::RejectUncached => {
                bail!(
                    "native compile requires a cacheable identity; uncached execution is prohibited"
                )
            }
        }
    }
}

/// Creates a future that will write `contents` to `path` inside of a temporary
/// directory.
///
/// The future will resolve to the temporary directory and an absolute path
/// inside that temporary directory with a file that has the same filename as
/// `path` contains the `contents` specified.
///
/// Note that when the `TempDir` is dropped it will delete all of its contents
/// including the path returned.
pub async fn write_temp_file(
    pool: &tokio::runtime::Handle,
    path: &Path,
    contents: Vec<u8>,
) -> Result<(TempDir, PathBuf)> {
    let path = path.to_owned();
    pool.spawn_blocking(move || {
        let dir = tempfile::Builder::new().prefix("sccache").tempdir()?;
        let src = dir.path().join(path);
        let mut file = File::create(&src)?;
        file.write_all(&contents)?;
        Ok::<_, anyhow::Error>((dir, src))
    })
    .await?
    .context("failed to write temporary file")
}

/// Returns true if the given path looks like a program known to have
/// a rustc compatible interface.
fn is_rustc_like<P: AsRef<Path>>(p: P) -> bool {
    let path = p.as_ref();
    is_clippy_driver(path)
        || path
            .file_stem()
            .and_then(OsStr::to_str)
            .is_some_and(|name| name.eq_ignore_ascii_case("rustc"))
}

/// Returns true if the given path looks like cudafe++
fn is_nvidia_cudafe<P: AsRef<Path>>(p: P) -> bool {
    matches!(
        p.as_ref()
            .file_stem()
            .map(|s| s.to_string_lossy().to_lowercase())
            .as_deref(),
        Some("cudafe++")
    )
}

/// Returns true if the given path looks like cicc
fn is_nvidia_cicc<P: AsRef<Path>>(p: P) -> bool {
    matches!(
        p.as_ref()
            .file_stem()
            .map(|s| s.to_string_lossy().to_lowercase())
            .as_deref(),
        Some("cicc")
    )
}

/// Returns true if the given path looks like ptxas
fn is_nvidia_ptxas<P: AsRef<Path>>(p: P) -> bool {
    matches!(
        p.as_ref()
            .file_stem()
            .map(|s| s.to_string_lossy().to_lowercase())
            .as_deref(),
        Some("ptxas")
    )
}

/// Returns true if the given path looks like a c compiler program
///
/// This does not check c compilers, it only report programs that are definitely not rustc
fn is_gnu_driver_name(p: &Path) -> bool {
    let Some(name) = p.file_name().and_then(OsStr::to_str) else {
        return false;
    };
    let name = name.to_ascii_lowercase();
    let name = name.strip_suffix(".exe").unwrap_or(&name);
    // GNU and LLVM distribute target-prefixed and version-suffixed drivers.
    // This is only query routing: their actual family is still determined by
    // the C discovery query, not inferred from the executable spelling.
    let driver = name.rsplit_once('-').map_or(name, |(prefix, suffix)| {
        if !suffix.is_empty()
            && suffix
                .split('.')
                .all(|part| !part.is_empty() && part.bytes().all(|byte| byte.is_ascii_digit()))
        {
            prefix
        } else {
            name
        }
    });
    ["gcc", "g++", "clang", "clang++", "clang-cl", "cc", "c++"]
        .iter()
        .any(|family| {
            driver == *family
                || driver
                    .strip_suffix(family)
                    .is_some_and(|target| target.ends_with('-'))
        })
}

fn is_known_c_compiler<P: AsRef<Path>>(p: P) -> bool {
    let p = p.as_ref();
    is_gnu_driver_name(p)
        || p.file_stem().and_then(OsStr::to_str).is_some_and(|name| {
            matches!(
                name.to_ascii_lowercase().as_str(),
                "cl" | "nvc" | "nvc++" | "nvcc"
            )
        })
}

/// Version and sysroot discovery of the known Rust driver does not run
/// source or build scripts. Preserve Rustup selection only at the proxy
/// boundary, and leave explicitly arbitrary wrappers to their own contract.
#[cfg(all(
    feature = "dist-client",
    target_os = "linux",
    target_env = "gnu",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
fn rust_discovery_environment<'a>(
    executable: &Path,
    arguments: &[OsString],
    environment: &'a [(OsString, OsString)],
) -> Cow<'a, [(OsString, OsString)]> {
    if !is_rustc_like(executable)
        || !matches!(arguments, [arg] if arg == "-vV" || arg == "--print=sysroot")
        || !crate::build_runtime::executable::script_interpreter(executable)
            .is_ok_and(|script| script.is_none())
        || environment.iter().any(|(name, value)| {
            !value.is_empty() && matches!(name.to_str(), Some("LD_PRELOAD" | "LD_AUDIT"))
        })
    {
        return Cow::Borrowed(environment);
    }
    let direct = executable
        .parent()
        .and_then(Path::parent)
        .is_some_and(|root| root.join("lib/rustlib").is_dir());
    let mut effective = super::rust::fact_environment(environment, false);
    effective.retain(|(name, _)| name != "RUSTC_BOOTSTRAP");
    if !direct {
        effective.extend(
            environment
                .iter()
                .filter(|(name, _)| {
                    name.as_encoded_bytes().starts_with(b"RUSTUP_")
                        || matches!(name.to_str(), Some("HOME" | "CARGO_HOME" | "USERPROFILE"))
                })
                .cloned(),
        );
    }
    Cow::Owned(effective)
}

/// Installed compiler inputs needed during discovery. Native compilation
/// shares the content memo with its subsequent executable-tree preparation.
#[derive(Clone, Default)]
pub struct CompilerDiscovery {
    #[cfg(all(feature = "dist-client", target_os = "linux"))]
    pub native_digests: Option<Arc<crate::build_runtime::SourceDigestCache>>,
    #[cfg(all(
        feature = "dist-client",
        target_os = "linux",
        target_env = "gnu",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    pub(crate) native_probes: Option<Arc<super::probe_memo::ProbeMemo>>,
}

impl CompilerDiscovery {
    /// A native query has explicit invocation and lifetime ownership. Test
    /// command creators and non-native configurations use the ordinary
    /// command path, but no longer retain unvalidated compiler objects.
    async fn native_probe(
        &self,
        executable: &Path,
        cwd: &Path,
        environment: &[(OsString, OsString)],
        arguments: Vec<OsString>,
        source: Option<Vec<u8>>,
        pool: &tokio::runtime::Handle,
    ) -> Result<Option<process::Output>> {
        #[cfg(all(
            feature = "dist-client",
            target_os = "linux",
            target_env = "gnu",
            any(target_arch = "x86_64", target_arch = "aarch64")
        ))]
        if let Some(memo) = &self.native_probes {
            let environment = if source.is_none() {
                rust_discovery_environment(executable, &arguments, environment)
            } else {
                Cow::Borrowed(environment)
            };
            let invocation = super::probe_memo::Invocation::new(
                executable,
                cwd,
                &environment,
                arguments,
                source.map(super::probe_memo::ProbeInput::SourceFile),
            );
            return memo.run(invocation, pool).await.map(Some);
        }
        let _ = (executable, cwd, environment, arguments, source, pool);
        Ok(None)
    }

    const fn uses_native_identity(&self) -> bool {
        #[cfg(all(
            feature = "dist-client",
            target_os = "linux",
            any(target_arch = "x86_64", target_arch = "aarch64")
        ))]
        {
            self.native_digests.is_some()
        }
        #[cfg(not(all(
            feature = "dist-client",
            target_os = "linux",
            any(target_arch = "x86_64", target_arch = "aarch64")
        )))]
        {
            false
        }
    }

    async fn probe_sysroot<T: CommandCreatorSync>(
        &self,
        creator: T,
        executable: &Path,
        cwd: &Path,
        env: &[(OsString, OsString)],
        pool: &tokio::runtime::Handle,
    ) -> Result<PathBuf> {
        use super::compiler_query::{CompilerQuery, Reuse};
        use crate::util::successful_output;
        let arguments = vec!["--print=sysroot".into()];
        let output = if let Some(output) = self
            .native_probe(executable, cwd, env, arguments.clone(), None, pool)
            .await?
        {
            successful_output(output)?
        } else {
            CompilerQuery {
                executable,
                cwd,
                environment: env,
                pool,
            }
            .run_checked(&creator, arguments, None, Reuse::Verified)
            .await?
        };
        let sysroot = String::from_utf8(output.stdout).context("Error parsing sysroot")?;
        Ok(PathBuf::from(sysroot.trim_end()))
    }

    /// Hash one installed tool with the same verified content memo used
    /// by native toolchain capture. Legacy discovery keeps its digest format.
    pub async fn hash_toolchain_file(
        &self,
        path: &Path,
        pool: &tokio::runtime::Handle,
    ) -> Result<ContentId> {
        #[cfg(all(feature = "dist-client", target_os = "linux"))]
        if let Some(cache) = &self.native_digests {
            let path = path.to_owned();
            let cache = Arc::clone(cache);
            return pool
                .spawn_blocking(move || {
                    let blob = cache.file_digest(&path)?;
                    Ok(blob.id)
                })
                .await?;
        }
        CompilerKeyHasher::file(path, pool).await
    }

    pub async fn hash_toolchain_files(
        &self,
        files: &[PathBuf],
        pool: &tokio::runtime::Handle,
    ) -> Result<Vec<ContentId>> {
        #[cfg(all(feature = "dist-client", target_os = "linux"))]
        if let Some(cache) = &self.native_digests {
            let files = files.to_vec();
            let cache = Arc::clone(cache);
            return pool
                .spawn_blocking(move || {
                    Ok(cache
                        .file_digests(&files, None)?
                        .into_iter()
                        .map(|blob| blob.id)
                        .collect())
                })
                .await?;
        }
        futures::future::try_join_all(
            files
                .iter()
                .map(|path| self.hash_toolchain_file(path, pool)),
        )
        .await
    }
}

/// If `executable` is a known compiler, return `Some(Box<Compiler>)`.
async fn detect_compiler<T>(
    creator: T,
    executable: &Path,
    cwd: &Path,
    args: &[OsString],
    env: &[(OsString, OsString)],
    pool: &tokio::runtime::Handle,
    discovery: CompilerDiscovery,
) -> Result<(Box<dyn Compiler<T>>, Option<Box<dyn CompilerProxy<T>>>)>
where
    T: CommandCreatorSync,
{
    trace!("detect_compiler: {}", executable.display());
    // First, see if this looks like rustc.

    let maybe_rustc_executable = if is_rustc_like(executable) {
        Some(executable.to_path_buf())
    } else if env.iter().any(|(k, _)| k == OsStr::new("CARGO")) {
        // If not, detect the scenario where cargo is configured to wrap rustc with something other than sccache.
        // This happens when sccache is used as a `RUSTC_WRAPPER` and another tool is used as a
        // `RUSTC_WORKSPACE_WRAPPER`. In that case rustc will be the first argument rather than the command.
        //
        // The check for the `CARGO` env acts as a guardrail against false positives.
        // https://doc.rust-lang.org/cargo/reference/environment-variables.html#environment-variables-cargo-reads
        args.iter()
            .next()
            .filter(|arg1| is_rustc_like(arg1))
            .map(PathBuf::from)
    } else {
        None
    };

    let pool = pool.clone();

    let rustc_executable = if let Some(ref rustc_executable) = maybe_rustc_executable {
        rustc_executable
    } else if is_nvidia_cudafe(executable) {
        debug!("Found cudafe++");
        return CCompiler::new(
            CudaFE {
                // TODO: Use nvcc --version
                version: Some(String::new()),
            },
            executable.to_owned(),
            &pool,
            &discovery,
        )
        .await
        .map(|c| (Box::new(c) as Box<dyn Compiler<T>>, None));
    } else if is_nvidia_cicc(executable) {
        debug!("Found cicc");
        return CCompiler::new(
            Cicc {
                // TODO: Use nvcc --version
                version: Some(String::new()),
            },
            executable.to_owned(),
            &pool,
            &discovery,
        )
        .await
        .map(|c| (Box::new(c) as Box<dyn Compiler<T>>, None));
    } else if is_nvidia_ptxas(executable) {
        debug!("Found ptxas");
        return CCompiler::new(
            Ptxas {
                // TODO: Use nvcc --version
                version: Some(String::new()),
            },
            executable.to_owned(),
            &pool,
            &discovery,
        )
        .await
        .map(|c| (Box::new(c) as Box<dyn Compiler<T>>, None));
    } else if is_known_c_compiler(executable) {
        let cc = detect_c_compiler(
            creator,
            executable,
            args,
            cwd,
            env.to_vec(),
            pool,
            &discovery,
        )
        .await;
        return cc.map(|c| (c, None));
    } else {
        // Even if it does not look like rustc like it might still be rustc driver
        // so we do full check
        executable
    };

    match resolve_rust_compiler(
        creator.clone(),
        executable,
        rustc_executable.to_path_buf(),
        env,
        cwd.to_path_buf(),
        discovery.clone(),
        pool.clone(),
    )
    .await
    {
        Ok(res) => Ok(res),
        Err(e) => {
            // in case we attempted to test for rustc while it didn't look like it, fallback to c compiler detection one lat time
            if maybe_rustc_executable.is_none() {
                let executable = executable.to_path_buf();
                let cc = detect_c_compiler(
                    creator,
                    executable,
                    args,
                    cwd,
                    env.to_vec(),
                    pool,
                    &discovery,
                )
                .await;
                cc.map(|c| (c, None))
            } else {
                Err(e)
            }
        }
    }
}

/// A compiler whose invoked file is the actual compiler member of its
/// reported installation is already resolved. Rustup's proxy lives outside
/// the selected sysroot. Compare filesystem resolution, not path spelling:
/// toolchain aliases and symlinked installations are common.
fn direct_rust_toolchain_member(executable: &Path, sysroot: &Path) -> bool {
    if !executable.is_absolute() || !sysroot.is_absolute() || !is_rustc_like(executable) {
        return false;
    }
    let Some(name) = executable.file_name() else {
        return false;
    };
    sysroot.canonicalize().is_ok_and(|root| {
        executable.canonicalize().is_ok_and(|actual| {
            actual.starts_with(&root)
                && root
                    .join("bin")
                    .join(name)
                    .canonicalize()
                    .is_ok_and(|installed| installed == actual)
        })
    })
}

/// Tries to verify that provided executable is really rust compiler
/// or rust driver
async fn resolve_rust_compiler<T>(
    creator: T,
    executable: &Path,
    rustc_executable: PathBuf,
    env: &[(OsString, OsString)],
    cwd: PathBuf,
    discovery: CompilerDiscovery,
    pool: tokio::runtime::Handle,
) -> Result<(Box<dyn Compiler<T>>, Option<Box<dyn CompilerProxy<T>>>)>
where
    T: CommandCreatorSync,
{
    // A wrapper operand belongs to the actual query; other compilation
    // arguments do not participate in compiler version discovery.
    let mut probe_arguments = Vec::new();
    if rustc_executable != executable {
        probe_arguments.push(rustc_executable.as_os_str().to_owned());
    }
    probe_arguments.push("-vV".into());
    let output = if let Some(output) = discovery
        .native_probe(executable, &cwd, env, probe_arguments.clone(), None, &pool)
        .await?
    {
        output
    } else {
        super::compiler_query::CompilerQuery {
            executable,
            cwd: &cwd,
            environment: env,
            pool: &pool,
        }
        .run(
            &creator,
            probe_arguments,
            None,
            super::compiler_query::Reuse::Verified,
        )
        .await?
    };
    if !output.status.success() {
        return Err(ProcessError(output).into());
    }
    let rustc_vv = String::from_utf8(output.stdout.clone())
        .ok()
        .filter(|stdout| stdout.starts_with("rustc "))
        .ok_or(ProcessError(output));

    // rustc -vV verification status
    match rustc_vv {
        Ok(rustc_verbose_version) => {
            // The sysroot is required for compiler construction anyway.
            // A direct installed member needs no behavioral +stable probe
            // (which a real compiler interprets as a source filename).
            let reported = discovery
                .probe_sysroot(creator.clone(), &rustc_executable, &cwd, env, &pool)
                .await;
            let direct = reported
                .as_ref()
                .is_ok_and(|root| direct_rust_toolchain_member(&rustc_executable, root));
            let (proxy, resolved_rustc) = if direct {
                (None, rustc_executable.clone())
            } else {
                resolve_rustup_proxy(creator.clone(), &rustc_executable, &cwd, env).await
            };
            let sysroot = if resolved_rustc == rustc_executable {
                reported?
            } else {
                discovery
                    .probe_sysroot(creator, &resolved_rustc, &cwd, env, &pool)
                    .await?
            };
            debug!(
                "Using rustc at path: {}",
                crate::util::debug_display(&resolved_rustc)
            );
            let compiler = Rust::new(
                resolved_rustc,
                sysroot,
                &rustc_verbose_version,
                discovery,
                pool,
            )
            .await?;
            Ok((Box::new(compiler), proxy))
        }
        Err(e) => Err(e).context("Failed to launch subprocess for compiler determination"),
    }
}

async fn resolve_rustup_proxy<T: CommandCreatorSync>(
    creator: T,
    executable: &Path,
    cwd: &Path,
    env: &[(OsString, OsString)],
) -> (Option<Box<dyn CompilerProxy<T>>>, PathBuf) {
    match RustupProxy::find_proxy_executable(executable, "rustup", creator.clone(), cwd, env).await
    {
        Ok(Ok(Some(proxy))) => match proxy
            .resolve_proxied_executable(creator, cwd.to_owned(), env)
            .await
        {
            Ok((resolved, _)) => {
                trace!(
                    "Resolved path with rustup proxy {}",
                    crate::util::debug_display(&resolved)
                );
                return (Some(Box::new(proxy)), resolved);
            }
            Err(error) => trace!("Could not resolve compiler with rustup proxy: {error}"),
        },
        Ok(Ok(None)) => trace!("Did not find rustup"),
        Ok(Err(error)) | Err(error) => {
            trace!("Did not find rustup due to {error}, compiling without proxy");
        }
    }
    (None, executable.to_owned())
}

ArgData! {
    PassThrough(OsString),
}
use self::ArgData::PassThrough as Detect_PassThrough;

// Establish a set of compiler flags that are required for
// valid execution of the compiler even in preprocessor mode.
// If the requested compiler invocatiomn has any of these arguments
// propagate them when doing our compiler vendor detection
//
// Current known required flags:
// ccbin/compiler-bindir needed for nvcc
//  This flag specifies the host compiler to use otherwise
//  gcc is expected to exist on the PATH. So if gcc doesn't exist
//  compiler detection fails if we don't pass along the ccbin arg
static ARGS: &[ArgInfo<ArgData>] = &[
    take_arg!(
        "--compiler-bindir",
        OsString,
        CanBeSeparated(b'='),
        Detect_PassThrough
    ),
    take_arg!("-ccbin", OsString, CanBeSeparated(b'='), Detect_PassThrough),
];

// Use the same typed projection to construct the actual vendor query and
// its memo key. Ordinary compilation arguments never enter this query.
fn vendor_detection_arguments(arguments: &[OsString]) -> Vec<OsString> {
    let mut required = Vec::new();
    for argument in ArgsIter::new(arguments.iter().cloned(), ARGS).flatten() {
        if let Some(Detect_PassThrough(_)) = argument.get_data() {
            required.extend(
                argument
                    .normalize(NormalizedDisposition::Concatenated)
                    .iter_os_strings(),
            );
        }
    }
    required
}

/// Ask `executable` for the version of the assembler it would run.
///
/// Going through the compiler rather than looking for `as` ourselves means the
/// answer accounts for the search paths the compiler was built with.
async fn assembler_version<T>(
    creator: &T,
    executable: &Path,
    extra_args: &[&str],
    env: &[(OsString, OsString)],
) -> Option<String>
where
    T: CommandCreatorSync,
{
    let mut cmd = creator.clone().new_command_sync(executable);
    cmd.stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .envs(env.iter().map(|s| (&s.0, &s.1)))
        .args(extra_args)
        .arg("-Wa,--version")
        // Empty input from stdin and the object to stdout, so that asking for a
        // version leaves nothing behind. The assembler prints its version and
        // exits without assembling, so the object never materializes.
        .arg("-x")
        .arg("assembler")
        .arg("-c")
        .arg("-")
        .arg("-o")
        .arg("-");
    trace!("assembler_version: {cmd:?}");
    let output = cmd.spawn().await.ok()?.wait_with_output().await.ok()?;

    if !output.status.success() {
        debug!(
            "Failed to get the assembler version: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        return None;
    }
    // The rest of what `--version` prints is copyright boilerplate.
    let version = str::from_utf8(&output.stdout)
        .ok()?
        .lines()
        .next()?
        .trim()
        .to_owned();
    if version.is_empty() {
        return None;
    }
    Some(version)
}

/// Ask `executable` where the assembler it would run lives.
async fn assembler_path<T>(
    creator: &T,
    executable: &Path,
    extra_args: &[&str],
    cwd: &Path,
    env: &[(OsString, OsString)],
) -> Option<PathBuf>
where
    T: CommandCreatorSync,
{
    let mut cmd = creator.clone().new_command_sync(executable);
    cmd.stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .envs(env.iter().map(|s| (&s.0, &s.1)))
        .args(extra_args)
        .arg("-print-prog-name=as");
    trace!("assembler_path: {cmd:?}");
    let output = cmd.spawn().await.ok()?.wait_with_output().await.ok()?;

    if !output.status.success() {
        return None;
    }
    let name = str::from_utf8(&output.stdout).ok()?.trim();
    if name.is_empty() {
        return None;
    }
    // GCC answers with a bare name when it leaves finding the assembler to
    // $PATH, and clang does the same when there is nothing to find, so finish
    // the search the way the compiler will: against the client's $PATH.
    let paths = env
        .iter()
        .find(|(k, _)| k == "PATH")
        .map(|(_, v)| v.clone())
        .or_else(|| env::var_os("PATH"));
    which::which_in(name, paths, cwd).ok()
}

/// Identify the assembler `executable` hands the compilation off to.
///
/// GCC never assembles by itself, and clang doesn't either when its integrated
/// assembler is disabled, so without this the object file depends on a program
/// that nothing in the cache key accounts for. The assembler gets identified the
/// same way the compiler is, by both its contents and the version it reports:
/// the contents catch a rebuild that didn't bump the version, the version speaks
/// for wrappers like Apple's `as`, where the binary we find isn't what ends up
/// doing the work.
async fn detect_assembler<T>(
    creator: &T,
    executable: &Path,
    extra_args: &[&str],
    cwd: &Path,
    env: &[(OsString, OsString)],
    pool: &tokio::runtime::Handle,
    discovery: &CompilerDiscovery,
) -> Option<ContentId>
where
    T: CommandCreatorSync,
{
    let version = assembler_version(creator, executable, extra_args, env).await;
    let path = assembler_path(creator, executable, extra_args, cwd, env).await;
    let contents = match &path {
        Some(path) => discovery
            .hash_toolchain_file(path, pool)
            .await
            .map_err(|e| debug!("Failed to hash assembler {}: {e}", path.display()))
            .ok(),
        None => None,
    };
    if version.is_none() && contents.is_none() {
        return None;
    }
    debug!("Found assembler {version:?} at {path:?}");

    let mut m = CompilerKeyHasher::new();
    m.update(version.unwrap_or_default().as_bytes());
    if let Some(contents) = contents {
        m.update(&[1]);
        m.update(contents.as_bytes());
    } else {
        m.update(&[0]);
    }
    Some(m.finish())
}

#[expect(
    clippy::too_many_lines,
    reason = "compiler detection is an ordered probe sequence; keeping priority and fallback rules contiguous prevents accidental reordering"
)]
async fn detect_c_compiler<T, P>(
    creator: T,
    executable: P,
    arguments: &[OsString],
    cwd: &Path,
    env: Vec<(OsString, OsString)>,
    pool: tokio::runtime::Handle,
    discovery: &CompilerDiscovery,
) -> Result<Box<dyn Compiler<T>>>
where
    T: CommandCreatorSync,
    P: AsRef<Path>,
{
    trace!("detect_c_compiler");

    // NVCC needs to be first as msvc, clang, or gcc could
    // be the underlying host compiler for nvcc
    // Both clang and clang-cl define _MSC_VER on Windows, so we first
    // check for MSVC, then check whether _MT is defined, which is the
    // difference between clang and clang-cl.
    // NVHPC needs a custom version line since `__VERSION__` evaluates
    // to the EDG version.
    //
    // We prefix the information we need with `compiler_id` and `compiler_version`
    // so that we can support compilers that insert pre-amble code even in `-E` mode
    let test = b"
#if defined(__NVCC__) && defined(__NVCOMPILER)
compiler_id=nvcc-nvhpc
compiler_version=__CUDACC_VER_MAJOR__.__CUDACC_VER_MINOR__.__CUDACC_VER_BUILD__
#elif defined(__NVCC__) && defined(_MSC_VER)
compiler_id=nvcc-msvc
compiler_version=__CUDACC_VER_MAJOR__.__CUDACC_VER_MINOR__.__CUDACC_VER_BUILD__
#elif defined(__NVCC__)
compiler_id=nvcc
compiler_version=__CUDACC_VER_MAJOR__.__CUDACC_VER_MINOR__.__CUDACC_VER_BUILD__
#elif defined(_MSC_VER) && !defined(__clang__)
compiler_id=msvc
#elif defined(_MSC_VER) && defined(_MT)
compiler_id=msvc-clang
#elif defined(__NVCOMPILER)
compiler_id=nvhpc
compiler_version=__NVCOMPILER_MAJOR__.__NVCOMPILER_MINOR__.__NVCOMPILER_PATCHLEVEL__
#elif defined(__clang__) && defined(__cplusplus) && defined(__apple_build_version__)
compiler_id=apple-clang++
#elif defined(__clang__) && defined(__cplusplus)
compiler_id=clang++
#elif defined(__clang__) && defined(__apple_build_version__)
compiler_id=apple-clang
#elif defined(__clang__)
compiler_id=clang
#elif defined(__GNUC__) && defined(__cplusplus)
compiler_id=g++
#elif defined(__GNUC__)
compiler_id=gcc
#elif defined(__DCC__)
compiler_id=diab
#elif defined(__CTC__)
compiler_id=tasking_vx
#else
compiler_id=unknown
#endif
compiler_version=__VERSION__
"
    .to_vec();
    // Resolve the executable in the actual caller context before forming
    // the probe. The memo records this executable and every executed helper.
    let executable = executable.as_ref();
    let resolved_executable = resolve_compiler_avoiding_wrapper(executable, &env);
    let mut probe_arguments = vendor_detection_arguments(arguments);
    probe_arguments.push("-E".into());
    #[cfg(all(feature = "dist-client", target_os = "linux"))]
    let probe_environment = if discovery.uses_native_identity()
        && is_gnu_driver_name(&resolved_executable)
        && !env
            .iter()
            .any(|(name, value)| name == "CCC_OVERRIDE_OPTIONS" && !value.is_empty())
        && super::c::validate_automatic_c_toolchain(&resolved_executable, &env).is_ok()
    {
        let mut effective =
            super::c_driver_environment::link_environment(&probe_arguments, env.clone(), false);
        // The vendor-identification source contains no clock macros.
        effective.retain(|(name, _)| name != "SOURCE_DATE_EPOCH");
        effective
    } else {
        env.clone()
    };
    #[cfg(not(all(feature = "dist-client", target_os = "linux")))]
    let probe_environment = env.clone();
    let output = if let Some(output) = discovery
        .native_probe(
            &resolved_executable,
            cwd,
            &probe_environment,
            probe_arguments.clone(),
            Some(test.clone()),
            &pool,
        )
        .await?
    {
        output
    } else {
        let (tempdir, src) = write_temp_file(&pool, "testfile.c".as_ref(), test).await?;
        let mut cmd = creator.clone().new_command_sync(&resolved_executable);
        cmd.stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .env_clear()
            .envs(env.iter().map(|(name, value)| (name, value)))
            .current_dir(cwd)
            .args(&probe_arguments)
            .arg(src);
        trace!("compiler {cmd:?}");
        let output = cmd
            .spawn()
            .await?
            .wait_with_output()
            .await
            .context("failed to read child output")?;
        drop(tempdir);
        output
    };

    let Ok(stdout) = str::from_utf8(&output.stdout) else {
        bail!("Failed to parse output")
    };
    let mut lines = stdout.lines().filter_map(|line| {
        let line = line.trim();
        line.strip_prefix("compiler_id=")
            .or_else(|| line.strip_prefix("compiler_version="))
    });
    if let Some(kind) = lines.next() {
        let executable = resolved_executable;
        let version = lines
            .next()
            // In case the compiler didn't expand the macro.
            .filter(|&line| line != "__VERSION__")
            .map(str::to_owned);
        match kind {
            "clang" | "clang++" | "apple-clang" | "apple-clang++" => {
                debug!("Found {kind}");
                let assembler_digest = if discovery.uses_native_identity() {
                    // Native C identity resolves the actual assembler with
                    // the action's arguments and verified input inventory.
                    None
                } else {
                    detect_assembler(
                        &creator,
                        &executable,
                        &["-fno-integrated-as"],
                        cwd,
                        &env,
                        &pool,
                        discovery,
                    )
                    .await
                };
                return CCompiler::new(
                    Clang {
                        clangplusplus: kind.ends_with("++"),
                        is_appleclang: kind.starts_with("apple-"),
                        version: version.clone(),
                        assembler_digest,
                    },
                    executable,
                    &pool,
                    discovery,
                )
                .await
                .map(|c| Box::new(c) as Box<dyn Compiler<T>>);
            }
            "diab" => {
                debug!("Found diab");
                return CCompiler::new(
                    EmbeddedC::Diab {
                        version: version.clone(),
                    },
                    executable,
                    &pool,
                    discovery,
                )
                .await
                .map(|c| Box::new(c) as Box<dyn Compiler<T>>);
            }
            "gcc" | "g++" => {
                debug!("Found {kind}");
                let assembler_digest = if discovery.uses_native_identity() {
                    None
                } else {
                    detect_assembler(&creator, &executable, &[], cwd, &env, &pool, discovery).await
                };
                return CCompiler::new(
                    Gcc {
                        gplusplus: kind == "g++",
                        version: version.clone(),
                        assembler_digest,
                    },
                    executable,
                    &pool,
                    discovery,
                )
                .await
                .map(|c| Box::new(c) as Box<dyn Compiler<T>>);
            }
            "msvc" | "msvc-clang" => {
                let is_clang = kind == "msvc-clang";
                debug!("Found MSVC (is clang: {is_clang})");
                let prefix = msvc::detect_showincludes_prefix(
                    &creator,
                    executable.as_ref(),
                    is_clang,
                    env,
                    &pool,
                )
                .await?;
                trace!("showIncludes prefix: '{prefix}'");

                return CCompiler::new(
                    Msvc {
                        includes_prefix: prefix,
                        is_clang,
                        version: version.clone(),
                    },
                    executable,
                    &pool,
                    discovery,
                )
                .await
                .map(|c| Box::new(c) as Box<dyn Compiler<T>>);
            }
            "nvcc" | "nvcc-msvc" | "nvcc-nvhpc" => {
                let host_compiler = match kind {
                    "nvcc-nvhpc" => NvccHostCompiler::Nvhpc,
                    "nvcc-msvc" => NvccHostCompiler::Msvc,
                    "nvcc" | &_ => NvccHostCompiler::Gcc,
                };
                let host_compiler_version = lines
                    .next()
                    // In case the compiler didn't expand the macro.
                    .filter(|&line| line != "__VERSION__")
                    .map(str::to_owned);

                return CCompiler::new(
                    Nvcc {
                        host_compiler,
                        host_compiler_version,
                        version,
                    },
                    executable,
                    &pool,
                    discovery,
                )
                .await
                .map(|c| Box::new(c) as Box<dyn Compiler<T>>);
            }
            "nvhpc" => {
                debug!("Found NVHPC");
                return CCompiler::new(
                    Nvhpc {
                        nvcplusplus: kind == "nvc++",
                        version: version.clone(),
                    },
                    executable,
                    &pool,
                    discovery,
                )
                .await
                .map(|c| Box::new(c) as Box<dyn Compiler<T>>);
            }
            "tasking_vx" => {
                debug!("Found Tasking VX");
                return CCompiler::new(EmbeddedC::TaskingVx, executable, &pool, discovery)
                    .await
                    .map(|c| Box::new(c) as Box<dyn Compiler<T>>);
            }
            _ => (),
        }
    }

    let stderr = String::from_utf8_lossy(&output.stderr);
    debug!("nothing useful in detection output {stdout:?}");
    debug!("compiler status: {}", output.status);
    debug!("compiler stderr:\n{stderr}");

    bail!(stderr.into_owned())
}

#[cfg(all(
    feature = "dist-client",
    target_os = "linux",
    target_env = "gnu",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
fn compiler_from_installation<T: CommandCreatorSync>(
    executable: PathBuf,
    root: PathBuf,
    driver: crate::build_runtime::CompilerDriver,
    digest: ContentId,
) -> Result<Box<dyn Compiler<T>>> {
    use crate::build_runtime::{CompilerDriver as D, CudaHost};
    // All driver roles share the same manifest-backed construction, with no
    // subprocess, wrapper qualification or executable digest read.
    macro_rules! c {
        ($driver:expr) => {
            Box::new(CCompiler::with_identity($driver, executable, digest, false))
        };
    }
    let compiler: Box<dyn Compiler<T>> = match driver {
        D::Rust {
            verbose_version,
            clippy_metadata,
        } => {
            if crate::build_runtime::rust_response::is_native_clippy_driver(&executable) {
                anyhow::ensure!(
                    clippy_metadata.as_deref()
                        == Some(sccache_rust_build::CLIPPY_METADATA_CAPABILITY),
                    "native Clippy has no matching declared metadata ABI"
                );
            }
            Box::new(Rust::from_installation(executable, root, verbose_version)?)
        }
        D::Gcc { version, cxx } => c!(Gcc {
            gplusplus: cxx,
            version: Some(version),
            assembler_digest: None
        }),
        D::Clang {
            version,
            cxx,
            apple,
        } => c!(Clang {
            clangplusplus: cxx,
            is_appleclang: apple,
            version: Some(version),
            assembler_digest: None
        }),
        D::ClangCl {
            version,
            includes_prefix,
        } => c!(Msvc {
            includes_prefix,
            is_clang: true,
            version: Some(version)
        }),
        D::Msvc {
            version,
            includes_prefix,
        } => c!(Msvc {
            includes_prefix,
            is_clang: false,
            version: Some(version)
        }),
        D::Nvcc {
            version,
            host,
            host_version,
        } => c!(Nvcc {
            host_compiler: match host {
                CudaHost::Gcc => NvccHostCompiler::Gcc,
                CudaHost::Msvc => NvccHostCompiler::Msvc,
                CudaHost::Nvhpc => NvccHostCompiler::Nvhpc,
            },
            host_compiler_version: Some(host_version),
            version: Some(version),
        }),
        D::CudaFrontend { version } => c!(CudaFE {
            version: Some(version)
        }),
        D::CudaOptimizer { version } => c!(Cicc {
            version: Some(version)
        }),
        D::CudaAssembler { version } => c!(Ptxas {
            version: Some(version)
        }),
        D::Nvhpc { version, cxx } => c!(Nvhpc {
            nvcplusplus: cxx,
            version: Some(version)
        }),
        D::Diab { version } => c!(EmbeddedC::Diab {
            version: Some(version)
        }),
        D::TaskingVx => c!(EmbeddedC::TaskingVx),
    };
    Ok(compiler)
}

/// If `executable` is a known compiler, return a `Box<Compiler>` containing information about it.
pub async fn get_compiler_info<T>(
    creator: T,
    executable: &Path,
    cwd: &Path,
    args: &[OsString],
    env: &[(OsString, OsString)],
    pool: &tokio::runtime::Handle,
    discovery: CompilerDiscovery,
) -> Result<(Box<dyn Compiler<T>>, Option<Box<dyn CompilerProxy<T>>>)>
where
    T: CommandCreatorSync,
{
    #[cfg(all(
        feature = "dist-client",
        target_os = "linux",
        target_env = "gnu",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    if let Some(memo) = &discovery.native_probes {
        let executable = cwd.join(executable);
        let memo = Arc::clone(memo);
        if let Some(managed) = super::preparation::blocking(pool, move || {
            if let Some(environment) = memo.managed_environment()?
                && let Some(compiler) = environment.compiler(&executable)?
            {
                return Ok(Some(compiler));
            }
            crate::server::shared::installations::compiler_descriptor(&executable, |root| {
                memo.installation(root)
            })
        })
        .await??
        {
            return Ok((
                compiler_from_installation(
                    managed.executable,
                    managed.root,
                    managed.driver,
                    managed.digest,
                )?,
                None,
            ));
        }
    }
    let pool = pool.clone();
    detect_compiler(creator, executable, cwd, args, env, &pool, discovery).await
}

#[cfg(test)]
mod test {
    use super::*;
    use crate::mock_command::*;
    use crate::test::utils::*;
    use std::sync::Arc;
    use test_case::test_case;

    #[cfg(all(feature = "dist-client", target_os = "linux"))]
    #[test]
    fn cache_control_is_resolved_before_discovery() -> Result<()> {
        use crate::build_runtime::ActionMode;
        assert_eq!(CacheControl::Default.native_mode()?, ActionMode::Reuse);
        assert_eq!(
            CacheControl::ForceRecache.native_mode()?,
            ActionMode::Refresh
        );
        let error = CacheControl::RejectUncached
            .native_mode()
            .expect_err("uncached execution cannot become a native action");
        assert!(
            error
                .to_string()
                .contains("uncached execution is prohibited")
        );
        Ok(())
    }

    #[cfg(all(feature = "dist-client", target_os = "linux"))]
    #[test]
    fn toolchain_content_digests_follow_file_changes_and_symlink_targets() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let library = dir.path().join("library.so");
        fs::write(&library, b"library contents")?;
        let alias = dir.path().join("libalias.so");
        std::os::unix::fs::symlink(&library, &alias)?;
        let files = vec![library.clone(), alias];
        let runtime = single_threaded_runtime();
        let pool = runtime.handle();
        let discovery = CompilerDiscovery {
            native_digests: Some(Arc::new(crate::build_runtime::SourceDigestCache::default())),
            ..CompilerDiscovery::default()
        };
        let other = dir.path().join("other.so");
        fs::write(&other, b"other library")?;
        for contents in [
            b"library contents".as_slice(),
            b"changed contents".as_slice(),
        ] {
            fs::write(&library, contents)?;
            let expected = [ContentId::of(contents); 2];
            assert_eq!(
                runtime.block_on(discovery.hash_toolchain_files(&files, pool))?,
                expected
            );
        }
        fs::remove_file(&files[1])?;
        std::os::unix::fs::symlink(&other, &files[1])?;
        assert_eq!(
            runtime.block_on(discovery.hash_toolchain_files(&files, pool))?,
            [
                ContentId::of(b"changed contents"),
                ContentId::of(b"other library")
            ]
        );
        fs::remove_file(other)?;
        assert!(
            runtime
                .block_on(discovery.hash_toolchain_files(&files, pool))
                .is_err()
        );
        Ok(())
    }

    #[test]
    fn test_c_preprocessing_consistent() {
        let languages = Language::ALL;

        for lang in languages {
            let maybe_processed = lang.to_c_preprocessed_language();

            if let Some(processed) = maybe_processed {
                assert!(
                    !processed.needs_c_preprocessing(),
                    "{processed:?} should not need preprocessing - it is a result of {lang:?} processing"
                );
            }

            if !lang.needs_c_preprocessing() {
                assert!(
                    maybe_processed.is_none(),
                    "{lang:?} should not be processed, but it produces the {maybe_processed:?} as a C preprocessing result"
                );

                assert!(
                    !lang.is_c_like_header(),
                    "{lang:?} should not be processed, but it is a C-like header and can be used as preprocessor input"
                );
            }
        }
    }

    #[test_case("gcc: error: unrecognized command-line option '-vV'; did you mean '-v'?", "\n\ncompiler_id=gcc", CCompilerKind::Gcc, true; "gcc")]
    #[test_case("clang: error: unknown argument: '-vV'", "compiler_id=clang\n", CCompilerKind::Clang, true; "clang")]
    #[test_case("no -vV", "compiler_id=nvcc\n", CCompilerKind::Nvcc, false; "nvcc")]
    #[test_case("no -vV", "compiler_id=nvhpc\n", CCompilerKind::Nvhpc, false; "nvhpc")]
    #[test_case("no -vV", "\ncompiler_id=diab\n", CCompilerKind::Diab, false; "diab")]
    fn test_detect_c_kind(
        stderr: &str,
        probe: &str,
        expected: CCompilerKind,
        assembler: bool,
    ) -> Result<()> {
        let f = TestFixture::new();
        let creator = new_creator();
        let runtime = single_threaded_runtime();
        next_command(&creator, Ok(MockChild::new(exit_status(1), "", stderr)));
        next_command(&creator, Ok(MockChild::new(exit_status(0), probe, "")));
        if assembler {
            next_assembler(&creator, "GNU assembler (GNU Binutils) 2.42", "");
        }
        let c = detect_compiler(
            creator,
            &f.bins[0],
            f.tempdir.path(),
            &[],
            &[],
            runtime.handle(),
            CompilerDiscovery::default(),
        )
        .wait()?
        .0;
        assert_eq!(CompilerKind::C(expected), c.kind());
        Ok(())
    }

    #[test]
    fn test_detect_compiler_assembler_probes() -> Result<()> {
        let f = TestFixture::new();
        let runtime = single_threaded_runtime();
        let pool = runtime.handle();
        for (name, kind, integrated_as) in [
            ("gcc", "gcc", false),
            ("clang", "clang", true),
            ("mips-openwrt-linux-musl-gcc-14.2", "gcc", false),
            ("aarch64-linux-gnu-clang-21", "clang", true),
        ] {
            let compiler = f.mk_bin(name)?;
            let creator = new_creator();
            next_command(
                &creator,
                Ok(MockChild::new(
                    exit_status(0),
                    format!("compiler_id={kind}"),
                    "",
                )),
            );
            for (probe, output) in [
                ("-Wa,--version", "GNU assembler (GNU Binutils) 2.42"),
                ("-print-prog-name=as", "as"),
            ] {
                next_command_calls(&creator, move |args| {
                    assert!(args.iter().any(|arg| arg == probe), "{args:?}");
                    // Clang answers for its own integrated assembler unless that
                    // one is turned off; gcc has none to turn off.
                    assert_eq!(
                        integrated_as,
                        args.iter().any(|arg| arg == "-fno-integrated-as"),
                        "{args:?}"
                    );
                    Ok(MockChild::new(exit_status(0), output, ""))
                });
            }
            detect_compiler(
                creator,
                &compiler,
                f.tempdir.path(),
                &[],
                &[],
                pool,
                CompilerDiscovery::default(),
            )
            .wait()?;
        }
        Ok(())
    }

    #[test]
    fn test_detect_compiler_must_be_clang() -> Result<()> {
        let f = TestFixture::new();
        let creator = new_creator();
        let runtime = single_threaded_runtime();
        let pool = runtime.handle();
        let clang = f.mk_bin("clang")?;
        next_command(
            &creator,
            Ok(MockChild::new(exit_status(0), "compiler_id=clang\n", "")),
        );
        next_assembler(&creator, "GNU assembler (GNU Binutils) 2.42", "");
        let c = detect_compiler(
            creator,
            &clang,
            f.tempdir.path(),
            &[],
            &[],
            pool,
            CompilerDiscovery::default(),
        )
        .wait()?
        .0;
        assert_eq!(CompilerKind::C(CCompilerKind::Clang), c.kind());
        Ok(())
    }

    #[test]
    fn test_detect_compiler_vv_clang() -> Result<()> {
        let f = TestFixture::new();
        let creator = new_creator();
        let runtime = single_threaded_runtime();
        let pool = runtime.handle();
        next_command(
            &creator,
            Ok(MockChild::new(exit_status(0), "clang: 13\n", "")),
        );
        next_command(
            &creator,
            Ok(MockChild::new(exit_status(0), "compiler_id=clang\n", "")),
        );
        next_assembler(&creator, "GNU assembler (GNU Binutils) 2.42", "");
        let c = detect_compiler(
            creator,
            &f.bins[0],
            f.tempdir.path(),
            &[],
            &[],
            pool,
            CompilerDiscovery::default(),
        )
        .wait()?
        .0;
        assert_eq!(CompilerKind::C(CCompilerKind::Clang), c.kind());
        Ok(())
    }

    #[test]
    fn test_detect_compiler_kind_msvc() -> Result<()> {
        drop(env_logger::try_init());
        let creator = new_creator();
        let runtime = single_threaded_runtime();
        let pool = runtime.handle();
        let f = TestFixture::new();
        let srcfile = f.touch("test.h")?;
        let mut s = srcfile
            .to_str()
            .ok_or_else(|| anyhow!("test header path is not UTF-8"))?;
        if s.starts_with("\\\\?\\") {
            s = &s[4..];
        }
        let prefix = String::from("blah: ");
        let stderr = format!("{prefix}{s}\r\n");
        // Compiler detection output
        next_command(
            &creator,
            Ok(MockChild::new(
                exit_status(1),
                "",
                "msvc-error: unknown argument: '-vV'",
            )),
        );
        next_command(
            &creator,
            Ok(MockChild::new(exit_status(0), "\ncompiler_id=msvc\n", "")),
        );
        // showincludes prefix detection output
        next_command(
            &creator,
            Ok(MockChild::new(exit_status(0), String::new(), stderr)),
        );
        let c = detect_compiler(
            creator,
            &f.bins[0],
            f.tempdir.path(),
            &[],
            &[],
            pool,
            CompilerDiscovery::default(),
        )
        .wait()?
        .0;
        assert_eq!(CompilerKind::C(CCompilerKind::Msvc), c.kind());
        Ok(())
    }

    #[test]
    fn test_detect_compiler_kind_rustc() -> Result<()> {
        let f = TestFixture::new();
        // Windows uses bin, everything else uses lib. Just create both.
        fs::create_dir(f.tempdir.path().join("lib"))?;
        fs::create_dir(f.tempdir.path().join("bin"))?;
        let rustc = f.mk_bin("rustc.exe")?;
        let creator = new_creator();
        let runtime = single_threaded_runtime();
        let pool = runtime.handle();
        populate_rustc_command_mock(&creator, &f)?;
        let c = detect_compiler(
            creator,
            &rustc,
            f.tempdir.path(),
            &[],
            &[],
            pool,
            CompilerDiscovery::default(),
        )
        .wait()?
        .0;
        assert_eq!(CompilerKind::Rust, c.kind());
        Ok(())
    }

    #[test]
    fn nvcc_vendor_query_projects_host_selection_not_compilation_arguments() {
        let arguments = |args: &[&str]| args.iter().map(OsString::from).collect::<Vec<_>>();
        let first = vendor_detection_arguments(&arguments(&[
            "-c",
            "one.cu",
            "-ccbin",
            "/host/one",
            "-o",
            "one.o",
        ]));
        let same = vendor_detection_arguments(&arguments(&["-O2", "-ccbin=/host/one", "two.cu"]));
        let different = vendor_detection_arguments(&arguments(&["-ccbin", "/host/two", "one.cu"]));
        let long =
            vendor_detection_arguments(&arguments(&["--compiler-bindir", "/host/one", "one.cu"]));
        assert_eq!(first, arguments(&["-ccbin=/host/one"]));
        assert_eq!(first, same);
        assert_eq!(different, arguments(&["-ccbin=/host/two"]));
        assert_eq!(long, arguments(&["--compiler-bindir=/host/one"]));
    }

    #[test]
    fn installed_rust_compiler_needs_only_version_and_sysroot_queries() -> Result<()> {
        let f = TestFixture::new();
        fs::create_dir(f.tempdir.path().join("lib"))?;
        fs::create_dir(f.tempdir.path().join("bin"))?;
        let rustc = f.mk_bin("bin/rustc.exe")?;
        let creator = new_creator();
        let sysroot = f
            .tempdir
            .path()
            .to_str()
            .context("sysroot path is not UTF-8")?
            .to_owned();
        next_command_calls(&creator, |args| {
            assert_eq!(args, ["-vV"]);
            Ok(MockChild::new(
                exit_status(0),
                "rustc 1.99.0\nhost: x86_64-unknown-linux-gnu\n",
                "",
            ))
        });
        next_command_calls(&creator, move |args| {
            assert_eq!(args, ["--print=sysroot"]);
            Ok(MockChild::new(exit_status(0), &sysroot, ""))
        });
        let runtime = single_threaded_runtime();
        let (compiler, proxy) = runtime.block_on(detect_compiler(
            creator,
            &rustc,
            f.tempdir.path(),
            &[],
            &[],
            runtime.handle(),
            CompilerDiscovery::default(),
        ))?;
        assert_eq!(compiler.kind(), CompilerKind::Rust);
        assert!(proxy.is_none());
        Ok(())
    }

    #[test]
    fn external_rustup_proxy_still_resolves_the_selected_compiler() -> Result<()> {
        let f = TestFixture::new();
        let sysroot = f.tempdir.path().join("toolchain");
        fs::create_dir_all(sysroot.join("bin"))?;
        fs::create_dir_all(sysroot.join("lib"))?;
        let rustc = f.mk_bin("toolchain/bin/rustc.exe")?;
        let proxy = f.mk_bin("rustc.exe")?;
        f.mk_bin("rustup")?;
        let creator = new_creator();
        let root = sysroot
            .to_str()
            .context("sysroot path is not UTF-8")?
            .to_owned();
        let resolved = rustc
            .to_str()
            .context("compiler path is not UTF-8")?
            .to_owned();
        for (args, stdout) in [
            (
                vec!["-vV"],
                "rustc 1.99.0\nhost: x86_64-unknown-linux-gnu\n".to_owned(),
            ),
            (vec!["--print=sysroot"], root.clone()),
            (vec!["+stable"], String::new()),
            (vec!["--version"], "rustup 1.99.0".to_owned()),
            (vec!["which", "rustc"], resolved),
            (vec!["--print=sysroot"], root),
        ] {
            next_command_calls(&creator, move |actual| {
                assert_eq!(actual, args);
                Ok(MockChild::new(exit_status(0), &stdout, ""))
            });
        }
        let runtime = single_threaded_runtime();
        let (compiler, proxy) = runtime.block_on(detect_compiler(
            creator,
            &proxy,
            f.tempdir.path(),
            &[],
            &[],
            runtime.handle(),
            CompilerDiscovery::default(),
        ))?;
        assert_eq!(compiler.kind(), CompilerKind::Rust);
        assert!(proxy.is_some());
        Ok(())
    }

    #[test]
    fn test_is_rustc_like() {
        assert!(is_rustc_like("rustc"));
        assert!(is_rustc_like("rustc.exe"));
        assert!(is_rustc_like("/path/to/rustc.exe"));
        assert!(is_rustc_like("/path/to/rustc"));
        assert!(is_rustc_like("/PATH/TO/RUSTC.EXE"));
        assert!(is_rustc_like("/Path/To/RustC.Exe"));
        assert!(is_rustc_like("/path/to/clippy-driver"));
        assert!(is_rustc_like("/path/to/clippy-driver.exe"));
        assert!(is_rustc_like("/PATH/TO/CLIPPY-DRIVER.EXE"));
        assert!(is_rustc_like("/Path/To/Clippy-Driver.Exe"));
        assert!(is_rustc_like("/path/to/sccache-clippy-driver"));
        assert!(is_rustc_like("/PATH/TO/SCCACHE-CLIPPY-DRIVER.EXE"));
        assert!(!is_rustc_like("rust"));
        assert!(!is_rustc_like("RUST"));
    }

    fn populate_rustc_command_mock(
        creator: &Arc<std::sync::Mutex<MockCommandCreator>>,
        f: &TestFixture,
    ) -> Result<()> {
        // rustc --vV
        next_command(
            creator,
            Ok(MockChild::new(
                exit_status(0),
                "\
rustc 1.27.0 (3eda71b00 2018-06-19)
binary: rustc
commit-hash: 3eda71b00ad48d7bf4eef4c443e7f611fd061418
commit-date: 2018-06-19
host: x86_64-unknown-linux-gnu
release: 1.27.0
LLVM version: 6.0",
                "",
            )),
        );
        // rustc --print=sysroot
        let sysroot = f
            .tempdir
            .path()
            .to_str()
            .ok_or_else(|| anyhow!("temporary rustc sysroot path is not UTF-8"))?;
        let sysroot = sysroot.to_owned();
        next_command_calls(creator, move |args| {
            assert_eq!(args, ["--print=sysroot"]);
            Ok(MockChild::new(exit_status(0), &sysroot, ""))
        });
        next_command_calls(creator, |args| {
            assert_eq!(args, ["+stable"]);
            Ok(MockChild::new(exit_status(1), "", "not a proxy"))
        });
        Ok(())
    }

    #[test]
    fn test_detect_compiler_kind_rustc_workspace_wrapper() -> Result<()> {
        let f = TestFixture::new();
        // Windows uses bin, everything else uses lib. Just create both.
        fs::create_dir(f.tempdir.path().join("lib"))?;
        fs::create_dir(f.tempdir.path().join("bin"))?;
        let rustc = f.mk_bin("rustc-workspace-wrapper")?;
        let wrapped_rustc = f.mk_bin("rustc.exe")?;
        let creator = new_creator();
        let runtime = single_threaded_runtime();
        let pool = runtime.handle();
        populate_rustc_command_mock(&creator, &f)?;
        let c = detect_compiler(
            creator,
            &rustc,
            f.tempdir.path(),
            // Specifying an extension tests the ignoring
            &[wrapped_rustc.into_os_string()],
            &[(OsString::from("CARGO"), OsString::from("CARGO"))],
            pool,
            CompilerDiscovery::default(),
        )
        .wait()?
        .0;
        assert_eq!(CompilerKind::Rust, c.kind());

        // Test we don't detect rustc if the first arg is not rustc
        let creator = new_creator();
        next_command(&creator, Ok(MockChild::new(exit_status(1), "", "no -vV")));
        populate_rustc_command_mock(&creator, &f)?;
        assert!(
            detect_compiler(
                creator,
                &rustc,
                f.tempdir.path(),
                &[OsString::from("not-rustc")],
                &[(OsString::from("CARGO"), OsString::from("CARGO"))],
                pool,
                CompilerDiscovery::default(),
            )
            .wait()
            .is_err()
        );

        // Test we detect rustc if the CARGO env is not defined
        let creator = new_creator();
        populate_rustc_command_mock(&creator, &f)?;
        assert!(
            detect_compiler(
                creator,
                &rustc,
                f.tempdir.path(),
                &[OsString::from("rustc")],
                &[],
                pool,
                CompilerDiscovery::default(),
            )
            .wait()
            .is_ok()
        );
        Ok(())
    }

    #[test]
    fn test_detect_compiler_kind_unknown() {
        let f = TestFixture::new();
        let creator = new_creator();
        let runtime = single_threaded_runtime();
        let pool = runtime.handle();
        next_command(&creator, Ok(MockChild::new(exit_status(1), "", "no -vV")));
        next_command(
            &creator,
            Ok(MockChild::new(exit_status(0), "something", "")),
        );
        assert!(
            detect_compiler(
                creator,
                "/foo/bar".as_ref(),
                f.tempdir.path(),
                &[],
                &[],
                pool,
                CompilerDiscovery::default()
            )
            .wait()
            .is_err()
        );
    }

    #[test]
    fn test_detect_compiler_kind_process_fail() {
        let f = TestFixture::new();
        let creator = new_creator();
        let runtime = single_threaded_runtime();
        let pool = runtime.handle();
        next_command(&creator, Ok(MockChild::new(exit_status(1), "", "no -vV")));
        next_command(&creator, Ok(MockChild::new(exit_status(1), "", "")));
        assert!(
            detect_compiler(
                creator,
                "/foo/bar".as_ref(),
                f.tempdir.path(),
                &[],
                &[],
                pool,
                CompilerDiscovery::default()
            )
            .wait()
            .is_err()
        );
    }

    #[test]
    fn test_compiler_version_affects_hash() -> Result<()> {
        let f = TestFixture::new();
        let clang = f.mk_bin("clang")?;
        let creator = new_creator();
        let runtime = single_threaded_runtime();
        let pool = runtime.handle();
        let arguments = ovec!["-c", "foo.c", "-o", "foo.o"];
        let cwd = f.tempdir.path();
        // Write a dummy input file so the preprocessor cache mode can work
        std::fs::write(f.tempdir.path().join("foo.c"), "whatever")?;

        let results = [11, 12]
            .iter()
            .map(|version| -> Result<_> {
                let output = format!("compiler_id=clang\ncompiler_version=\"{version}.0.0\"");
                next_command(&creator, Ok(MockChild::new(exit_status(0), output, "")));
                next_assembler(&creator, "GNU assembler (GNU Binutils) 2.42", "");
                let c = detect_compiler(
                    creator.clone(),
                    &clang,
                    f.tempdir.path(),
                    &[],
                    &[],
                    pool,
                    CompilerDiscovery::default(),
                )
                .wait()?
                .0;
                next_command(
                    &creator,
                    Ok(MockChild::new(exit_status(0), "preprocessor output", "")),
                );
                let mut hasher = match c.parse_arguments(&arguments, ".".as_ref(), &[]) {
                    CompilerArguments::Ok(h) => h,
                    o => bail!("Bad result from parse_arguments: {o:?}"),
                };
                hasher
                    .generate_hash_key(GenerateHashKeyContext {
                        intent: DiscoveryIntent::KeyOnly,
                        creator: &creator,
                        cwd: cwd.to_path_buf(),
                        env_vars: vec![],
                        pool,
                        session: CompilationSession::for_test(),
                    })
                    .wait()
            })
            .collect::<Result<Vec<_>>>()?;
        assert_eq!(results.len(), 2);
        assert_ne!(results[0].key, results[1].key);
        Ok(())
    }

    #[test]
    fn test_assembler_affects_hash() -> Result<()> {
        let f = TestFixture::new();
        let clang = f.mk_bin("clang")?;
        let creator = new_creator();
        let runtime = single_threaded_runtime();
        let pool = runtime.handle();
        let cwd = f.tempdir.path();
        // Write a dummy input file so the preprocessor cache mode can work
        std::fs::write(f.tempdir.path().join("foo.c"), "whatever")?;

        let key = |version: &str, path: &str, arguments: &[OsString]| -> Result<_> {
            next_command(
                &creator,
                Ok(MockChild::new(
                    exit_status(0),
                    "compiler_id=clang\ncompiler_version=\"16.0.0\"",
                    "",
                )),
            );
            next_assembler(&creator, version, path);
            let c = detect_compiler(
                creator.clone(),
                &clang,
                f.tempdir.path(),
                &[],
                &[],
                pool,
                CompilerDiscovery::default(),
            )
            .wait()?
            .0;
            next_command(
                &creator,
                Ok(MockChild::new(exit_status(0), "preprocessor output", "")),
            );
            let mut hasher = match c.parse_arguments(arguments, ".".as_ref(), &[]) {
                CompilerArguments::Ok(h) => h,
                o => bail!("Bad result from parse_arguments: {o:?}"),
            };
            Ok(hasher
                .generate_hash_key(GenerateHashKeyContext {
                    intent: DiscoveryIntent::KeyOnly,
                    creator: &creator,
                    cwd: cwd.to_path_buf(),
                    env_vars: vec![],
                    pool,
                    session: CompilationSession::for_test(),
                })
                .wait()?
                .key)
        };

        // Two assemblers reporting the same version, one of them a rebuild.
        let mk_as = |name, contents: &'static str| -> Result<String> {
            let path = mk_bin_contents(f.tempdir.path(), name, |mut f| {
                f.write_all(contents.as_bytes())
            })?;
            Ok(path
                .to_str()
                .ok_or_else(|| anyhow!("assembler test path is not UTF-8"))?
                .to_owned())
        };
        let as1 = mk_as("as1", "assembler")?;
        let as2 = mk_as("as2", "assembler, rebuilt")?;
        let (as1, as2) = (as1.as_str(), as2.as_str());
        let version = "GNU assembler (GNU Binutils) 2.42";

        let external = ovec!["-c", "foo.c", "-o", "foo.o", "-fno-integrated-as"];
        assert_ne!(
            key(version, as1, &external)?,
            key("GNU assembler (GNU Binutils) 2.44", as1, &external)?
        );
        assert_ne!(key(version, as1, &external)?, key(version, as2, &external)?);

        // With the integrated assembler, which is the default, no external
        // assembler runs and none of this is our business.
        let integrated = ovec!["-c", "foo.c", "-o", "foo.o"];
        assert_eq!(
            key(version, as1, &integrated)?,
            key("GNU assembler (GNU Binutils) 2.44", as2, &integrated)?
        );
        Ok(())
    }

    #[test]
    fn test_assembler_incbin_payload_affects_hash() -> Result<()> {
        let f = TestFixture::new();
        let clang = f.mk_bin("clang")?;
        let creator = new_creator();
        let runtime = single_threaded_runtime();
        let pool = runtime.handle();
        let cwd = f.tempdir.path();
        std::fs::write(cwd.join("foo.S"), ".incbin \"blob.bin\"\n")?;

        next_command(
            &creator,
            Ok(MockChild::new(
                exit_status(0),
                "compiler_id=clang\ncompiler_version=\"16.0.0\"",
                "",
            )),
        );
        next_assembler(&creator, "GNU assembler (GNU Binutils) 2.42", "");
        let compiler = detect_compiler(
            creator.clone(),
            &clang,
            cwd,
            &[],
            &[],
            pool,
            CompilerDiscovery::default(),
        )
        .wait()?
        .0;
        let arguments = ovec!["-c", "foo.S", "-o", "foo.o"];

        let key_for = |payload: &[u8]| -> Result<ContentId> {
            std::fs::write(cwd.join("blob.bin"), payload)?;
            next_command(
                &creator,
                Ok(MockChild::new(exit_status(0), ".incbin \"blob.bin\"\n", "")),
            );
            let mut hasher = match compiler.parse_arguments(&arguments, cwd, &[]) {
                CompilerArguments::Ok(hasher) => hasher,
                other => bail!("Bad result from parse_arguments: {other:?}"),
            };
            Ok(hasher
                .generate_hash_key(GenerateHashKeyContext {
                    intent: DiscoveryIntent::PlanFixture,
                    creator: &creator,
                    cwd: cwd.to_path_buf(),
                    env_vars: vec![],
                    pool,
                    session: CompilationSession::for_test(),
                })
                .wait()?
                .key)
        };

        let first = key_for(b"payload-one")?;
        let second = key_for(b"payload-two")?;
        assert_ne!(first, second);
        Ok(())
    }

    #[test_case("-fPIC", "-fno-pic", false; "common args")]
    #[test_case("-DHELLO", "-DHI", true; "preprocessor args")]
    fn test_argument_hash_equivalence(first: &str, second: &str, equivalent: bool) -> Result<()> {
        let f = TestFixture::new();
        let creator = new_creator();
        let runtime = single_threaded_runtime();
        let pool = runtime.handle();
        let output = "compiler_id=clang\ncompiler_version=\"16.0.0\"";
        let arguments = [
            ovec!["-c", "foo.c", "-o", "foo.o", first],
            ovec!["-c", "foo.c", "-o", "foo.o", second],
            ovec!["-c", "foo.c", "-o", "foo.o"],
        ];
        let cwd = f.tempdir.path();
        // Write a dummy input file so the preprocessor cache mode can work
        std::fs::write(f.tempdir.path().join("foo.c"), "whatever")?;

        let results = arguments
            .iter()
            .map(|argument| -> Result<_> {
                next_command(
                    &creator,
                    Ok(MockChild::new(
                        exit_status(1),
                        "",
                        "clang: error: unknown argument: '-vV'",
                    )),
                );
                next_command(&creator, Ok(MockChild::new(exit_status(0), output, "")));
                next_assembler(&creator, "GNU assembler (GNU Binutils) 2.42", "");
                let c = detect_compiler(
                    creator.clone(),
                    &f.bins[0],
                    f.tempdir.path(),
                    &[],
                    &[],
                    pool,
                    CompilerDiscovery::default(),
                )
                .wait()?
                .0;
                next_command(
                    &creator,
                    Ok(MockChild::new(exit_status(0), "preprocessor output", "")),
                );
                let mut hasher = match c.parse_arguments(argument, ".".as_ref(), &[]) {
                    CompilerArguments::Ok(h) => h,
                    o => bail!("Bad result from parse_arguments: {o:?}"),
                };
                hasher
                    .generate_hash_key(GenerateHashKeyContext {
                        intent: DiscoveryIntent::KeyOnly,
                        creator: &creator,
                        cwd: cwd.to_path_buf(),
                        env_vars: vec![],
                        pool,
                        session: CompilationSession::for_test(),
                    })
                    .wait()
            })
            .collect::<Result<Vec<_>>>()?;

        assert_eq!(results.len(), 3);
        for (left, right) in [(0, 1), (1, 2), (0, 2)] {
            assert_eq!(results[left].key == results[right].key, equivalent);
        }
        Ok(())
    }

    #[test]
    fn test_preprocessed_file_works_without_preprocessor_call() -> Result<()> {
        let f = TestFixture::new();
        let clang = f.mk_bin("clang")?;
        let creator = new_creator();
        let runtime = single_threaded_runtime();
        let pool = runtime.handle();
        let output = "compiler_id=clang\ncompiler_version=\"16.0.0\"";
        let cwd = f.tempdir.path();

        let results = ["foo.c", "foo.i"]
            .iter()
            .map(|file| -> Result<_> {
                let arguments = ovec!["-c", file, "-o", "foo.o"];

                // Write a dummy input file so the preprocessor cache mode can work
                std::fs::write(f.tempdir.path().join(file), "int foo(void) { return 0; }")?;

                next_command(&creator, Ok(MockChild::new(exit_status(0), output, "")));
                next_assembler(&creator, "GNU assembler (GNU Binutils) 2.42", "");
                let c = detect_compiler(
                    creator.clone(),
                    &clang,
                    f.tempdir.path(),
                    &[],
                    &[],
                    pool,
                    CompilerDiscovery::default(),
                )
                .wait()?
                .0;

                // Only run the preprocessor on the non-preprocessed file
                if !file.ends_with('i') {
                    next_command(
                        &creator,
                        Ok(MockChild::new(exit_status(0), "preprocessor output", "")),
                    );
                }
                let mut hasher = match c.parse_arguments(&arguments, ".".as_ref(), &[]) {
                    CompilerArguments::Ok(h) => h,
                    o => bail!("Bad result from parse_arguments: {o:?}"),
                };
                hasher
                    .generate_hash_key(GenerateHashKeyContext {
                        intent: DiscoveryIntent::KeyOnly,
                        creator: &creator,
                        cwd: cwd.to_path_buf(),
                        env_vars: vec![],
                        pool,
                        session: CompilationSession::for_test(),
                    })
                    .wait()
            })
            .collect::<Result<Vec<_>>>()?;
        assert_eq!(results.len(), 2);
        assert_ne!(results[0].key, results[1].key);
        Ok(())
    }

    #[cfg(all(
        feature = "dist-client",
        target_os = "linux",
        target_env = "gnu",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "single integration fixture exercises one mounted generation and multiple compiler roles"
    )]
    fn managed_compiler_descriptors_need_no_compiler_process() -> Result<()> {
        use crate::build_runtime::{CompilerDriver as D, InstallationMount, NativeStore, TreePath};
        use crate::server::shared::{
            digests::test_transport, installations::Installations, probe_store::ProbeStore,
        };
        use std::{
            collections::{BTreeMap, BTreeSet},
            os::unix::fs::{PermissionsExt, symlink},
        };
        let temp = tempfile::tempdir()?;
        let root = temp.path().canonicalize()?;
        let source = root.join("source");
        fs::create_dir_all(source.join("bin"))?;
        let rust_version = "rustc 1.102.0-nightly (abc 2026-12-02)\nhost: x86_64-unknown-linux-gnu\nrelease: 1.102.0-nightly\n";
        // These files are intentionally not usable compilers. A version
        // query, preprocessing probe or executable invocation cannot work.
        let drivers = [
            (
                "rustc",
                D::Rust {
                    verbose_version: rust_version.into(),
                    clippy_metadata: None,
                },
                CompilerKind::Rust,
            ),
            (
                "gcc",
                D::Gcc {
                    version: "16.2.1".into(),
                    cxx: false,
                },
                CompilerKind::C(CCompilerKind::Gcc),
            ),
            (
                "clang",
                D::Clang {
                    version: "23.1.5".into(),
                    cxx: false,
                    apple: false,
                },
                CompilerKind::C(CCompilerKind::Clang),
            ),
            (
                "ptxas",
                D::CudaAssembler {
                    version: "13.1".into(),
                },
                CompilerKind::C(CCompilerKind::Ptxas),
            ),
        ];
        let mut descriptors = BTreeMap::new();
        for (name, driver, _) in &drivers {
            let path = source.join("bin").join(name);
            fs::write(&path, name.as_bytes())?;
            fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755))?;
            descriptors.insert(
                TreePath::new(format!("bin/{name}").into_bytes())?,
                driver.clone(),
            );
        }
        symlink("gcc", source.join("bin/g++"))?;
        descriptors.insert(
            TreePath::new(b"bin/g++".to_vec())?,
            D::Gcc {
                version: "16.2.1".into(),
                cxx: true,
            },
        );
        let store = NativeStore::open(&root.join("store"))?;
        let mounted = root.join("mounted");
        fs::create_dir(&mounted)?;
        let mount = InstallationMount::new(store.capture_tree(&source)?, &mounted, false)?;
        let probes = Arc::new(ProbeStore::with_store(Some(store)).with_installations(
            Installations::fixture_with_compilers(mount, BTreeSet::new(), descriptors)?,
        ));
        let (transport, broker) = test_transport(ContentId::of(b"compiler-role-table"), probes)?;
        let environment =
            crate::server::shared::installations::prepared_installation(&mounted, |descriptor| {
                transport.installation(descriptor)
            })?;
        let tool = TreePath::new(b"bin/gcc".to_vec())?;
        let crate::build_runtime::TreeEntry::File { blob, .. } =
            environment.manifest().entries[&tool]
        else {
            anyhow::bail!("managed environment lacks compiler");
        };
        assert_eq!(blob.id, ContentId::of(b"gcc"));
        assert!(environment.open_blob(blob.id).is_ok());
        drop(environment);
        let environment = crate::server::shared::installations::ManagedEnvironment::select(
            &mounted,
            |descriptor| transport.installation(descriptor),
        )?
        .context("missing environment")?;
        let metadata_only = crate::server::shared::installations::ManagedEnvironment::select(
            &mounted,
            |descriptor| {
                let mut proof = transport
                    .installation(descriptor)?
                    .context("missing installation")?;
                proof.libraries = Arc::new(|_| {
                    anyhow::bail!("compiler identity must not request the complete tree")
                });
                Ok(Some(proof))
            },
        )?
        .context("missing metadata-only environment")?;
        assert_eq!(
            metadata_only
                .compiler(Path::new("/bin/g++"))?
                .context("missing C++ role")?
                .digest,
            ContentId::of(b"gcc")
        );
        drop(metadata_only);
        let alias = environment
            .compiler(Path::new("/bin/g++"))?
            .context("missing C++ role")?;
        assert!(matches!(alias.driver, D::Gcc { cxx: true, .. }));
        assert_eq!(alias.digest, ContentId::of(b"gcc"));
        assert!(environment.file(Path::new("/bin/missing"))?.is_none());
        drop(environment);
        let discovery = CompilerDiscovery {
            native_digests: Some(Arc::default()),
            native_probes: Some(Arc::new(super::super::probe_memo::ProbeMemo::shared(
                transport.clone(),
            ))),
        };
        let runtime = single_threaded_runtime();
        let creator = new_creator();
        for cwd in [&root, &source] {
            for (name, _, kind) in &drivers {
                let (compiler, proxy) = runtime.block_on(get_compiler_info(
                    creator.clone(),
                    &mounted.join("bin").join(name),
                    cwd,
                    &[],
                    &[],
                    runtime.handle(),
                    discovery.clone(),
                ))?;
                assert_eq!(&compiler.kind(), kind);
                assert!(proxy.is_none());
            }
            let (_, proxy) = runtime.block_on(get_compiler_info(
                creator.clone(),
                &mounted.join("bin/g++"),
                cwd,
                &[],
                &[],
                runtime.handle(),
                discovery.clone(),
            ))?;
            assert!(proxy.is_none());
        }
        drop(discovery);
        drop(transport);
        broker.join().expect("installation broker panicked")?;
        Ok(())
    }

    #[test]
    fn test_get_compiler_info() -> Result<()> {
        let creator = new_creator();
        let runtime = single_threaded_runtime();
        let pool = runtime.handle();
        let f = TestFixture::new();
        // Pretend to be GCC.
        let gcc = f.mk_bin("gcc")?;
        next_command(
            &creator,
            Ok(MockChild::new(exit_status(0), "compiler_id=gcc", "")),
        );
        next_assembler(&creator, "GNU assembler (GNU Binutils) 2.42", "");
        let c = get_compiler_info(
            creator,
            &gcc,
            f.tempdir.path(),
            &[],
            &[],
            pool,
            CompilerDiscovery::default(),
        )
        .wait()?
        .0;
        // digest of an empty file.
        assert_eq!(CompilerKind::C(CCompilerKind::Gcc), c.kind());
        Ok(())
    }

    #[test]
    fn missing_native_configuration_never_starts_compiler() -> Result<()> {
        let creator = new_creator();
        let fixture = TestFixture::new();
        let gcc = fixture.mk_bin("gcc")?;
        let runtime = single_threaded_runtime();
        let pool = runtime.handle().clone();
        let cwd = fixture.tempdir.path();
        next_command(
            &creator,
            Ok(MockChild::new(exit_status(0), "compiler_id=gcc", "")),
        );
        next_assembler(&creator, "GNU assembler (GNU Binutils) 2.42", "");
        let compiler = get_compiler_info(
            creator.clone(),
            &gcc,
            cwd,
            &[],
            &[],
            &pool,
            CompilerDiscovery::default(),
        )
        .wait()?
        .0;
        for arguments in [ovec!["--version"], ovec!["-E", "foo.c"]] {
            assert!(matches!(
                compiler.parse_arguments(&arguments, cwd, &[]),
                CompilerArguments::NotCompilation
            ));
        }
        let commands = vec![ovec!["-c", "foo.c", "-o", "foo.o"]];
        #[cfg(all(feature = "dist-client", target_os = "linux"))]
        let commands = {
            let mut commands = commands;
            // A missing scheduler must not silently switch a compound driver
            // operation to the retired finished-artifact parser.
            let link = ovec!["foo.o", "-o", "foo"];
            let CompilerArguments::Ok(hasher) = compiler.parse_arguments(&link, cwd, &[]) else {
                bail!("native link invocation was not recognized");
            };
            assert_eq!(hasher.output_pretty(), "native link");
            commands.push(link);
            commands
        };
        let session = CompilationSession::for_test();
        let service = server::SccacheService::mock_with_session(session.clone(), pool.clone());
        // No compiler process is queued after discovery.
        for arguments in commands {
            let CompilerArguments::Ok(mut hasher) = compiler.parse_arguments(&arguments, cwd, &[])
            else {
                bail!("test compiler was not recognized");
            };
            let error = runtime
                .block_on(hasher.get_cached_or_compile(CacheCompileContext {
                    service: &service,
                    creator: creator.clone(),
                    session: session.clone(),
                    arguments,
                    cwd: cwd.to_owned(),
                    env_vars: vec![],
                    #[cfg(all(
                        feature = "dist-client",
                        target_os = "linux",
                        target_env = "gnu",
                        any(target_arch = "x86_64", target_arch = "aarch64")
                    ))]
                    selected_driver: None,
                    planned: None,
                    cache_control: CacheControl::Default,
                    pool: pool.clone(),
                    reports: &mut Vec::new(),
                }))
                .expect_err("compile must require native configuration");
            assert!(format!("{error:#}").contains("Native"));
        }
        assert!(!cwd.join("foo.o").exists());
        assert!(!cwd.join("foo").exists());
        Ok(())
    }
}

#[test]
fn argument_table_matches_grammar() {
    super::args::tests::assert_table_grammar(ARGS);
}
