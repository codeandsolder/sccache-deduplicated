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

use super::compiler_query::{CompilerQuery, Reuse};
use super::native_archive::{ArchiveIdentity, ArchiveUse, hash_all_archives};
use super::rust_native_library::{ArchiveRequest, Library, NativeLibraries};
use crate::build_runtime::ContentId;
use crate::compiler::FileObjectSource;
use crate::compiler::args::{
    ArgAssignment, ArgDisposition, ArgInfo, ArgParseError, ArgParseResult, ArgToStringResult,
    ArgsIter, Argument, FromArg, IntoArg, NormalizedDisposition, PathTransformerFn,
};
use crate::compiler::canonical_paths::CanonicalRustPaths;
use crate::compiler::{
    ColorMode, Compilation, Compiler, CompilerArguments, CompilerDiscovery, CompilerHasher,
    CompilerKind, CompilerProxy, GenerateHashKeyContext, HashResult, Language,
    c::ArtifactDescriptor,
};
#[cfg(all(feature = "dist-client", target_os = "linux"))]
use crate::compiler::{NativePackaging, packaging::RustToolchainScope};
use crate::dist;
#[cfg(feature = "dist-client")]
use crate::dist::pkg;
use crate::mock_command::{CommandCreatorSync, RunCommand};
use crate::util::{CompilerKeyHasher, fmt_duration_as_secs, hash_all, run_input_output};
use crate::util::{HashToDigest, OsStrExt};
use async_trait::async_trait;
use fs_err as fs;
use log::Level::Trace;
use serde::Serialize;
use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::env::consts::DLL_EXTENSION;
use std::env::consts::EXE_SUFFIX;
use std::ffi::{OsStr, OsString};
use std::future::Future;
use std::hash::Hash;
#[cfg(any(feature = "dist-client", test))]
use std::io::Read;
use std::iter;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::process;
use std::sync::{Arc, LazyLock};
use std::time::{self, SystemTime};
use walkdir::WalkDir;
mod clippy;
mod command;
#[cfg(all(feature = "dist-client", target_os = "linux"))]
mod crate_types;
mod input_evidence;
mod input_roles;
mod operands;
#[cfg(all(feature = "dist-client", target_os = "linux"))]
mod planned;
use input_roles::{
    RustInputRoles, extern_bindings, extern_operands, hash_rust_extern_bindings,
    split_link_coordinate_identity,
};
#[cfg(all(
    feature = "dist-client",
    target_os = "linux",
    target_env = "gnu",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
mod installed;
mod outputs;
#[cfg(all(feature = "dist-client", target_os = "linux"))]
mod workspace;

use crate::errors::{Context, Result, anyhow, bail};

/// Resolve an environment path relative to the compiler cwd, preserving its
/// lexical spelling until the native layout has recorded its traversal.
fn absolute_env_path(env_vars: &[(OsString, OsString)], name: &str, cwd: &Path) -> Option<PathBuf> {
    let value = env_vars
        .iter()
        .rev()
        .find_map(|(key, value)| (key == name).then_some(value))?;
    if value.is_empty() {
        return None;
    }
    Some(cwd.join(value))
}

#[cfg(test)]
fn clippy_config_inputs(directory: &Path) -> Vec<PathBuf> {
    super::clippy_policy::ClippyPolicy::from_start(directory.to_owned()).files
}

/// Directory in the sysroot containing binary to which rustc is linked.
const BINS_DIR: &str = "bin";

fn rust_dist_cargo_executable(sysroot: &Path) -> Option<PathBuf> {
    let bin = sysroot.join(BINS_DIR);
    let real_cargo = bin.join(format!("cargo.real{EXE_SUFFIX}"));
    if real_cargo.is_file() {
        return Some(real_cargo);
    }
    let cargo = bin.join(format!("cargo{EXE_SUFFIX}"));
    cargo.is_file().then_some(cargo)
}

/// Directory in the sysroot containing shared libraries to which rustc is linked.
#[cfg(not(windows))]
const LIBS_DIR: &str = "lib";

/// Directory in the sysroot containing shared libraries to which rustc is linked.
#[cfg(windows)]
const LIBS_DIR: &str = "bin";

/// A struct on which to hang a `Compiler` impl.
#[derive(Debug, Clone)]
pub struct Rust {
    /// The path to the rustc executable.
    executable: PathBuf,
    /// The host triple for this rustc.
    host: String,
    /// The verbose version for this rustc.
    ///
    /// Used for compiler capability discovery; executable and library
    /// content digests identify the compiler result.
    ///
    /// Looks like the following:
    ///
    /// ```shell
    /// :) rustc -vV
    /// rustc 1.66.1 (90743e729 2023-01-10)
    /// binary: rustc
    /// commit-hash: 90743e7298aca107ddaa0c202a4d3604e29bfeb6
    /// commit-date: 2023-01-10
    /// host: x86_64-unknown-linux-gnu
    /// release: 1.66.1
    /// LLVM version: 15.0.2
    /// ```
    version: String,
    /// The path to the rustc sysroot.
    sysroot: PathBuf,
    /// Compiler inventory for discovery without a native digest memo. Native
    /// identity resolves loaded compiler files at invocation time.
    compiler_shlibs_digests: Vec<ContentId>,
}

/// A struct on which to hang a `CompilerHasher` impl.
#[derive(Debug, Clone)]
pub struct RustHasher {
    /// The path to the rustc executable, not the rustup proxy.
    executable: PathBuf,
    /// The host triple for this rustc.
    host: String,
    /// The version for this rustc.
    version: String,
    /// The path to the rustc sysroot.
    sysroot: PathBuf,
    /// Compiler inventory for discovery without a native digest memo. Native
    /// identity resolves loaded compiler files at invocation time.
    compiler_shlibs_digests: Vec<ContentId>,
    /// Parsed arguments from the rustc invocation
    parsed_args: ParsedArguments,
    stdin: Option<Arc<[u8]>>,
    // Normally resolved lazily only for invocations that actually request
    // target-cpu=native. Tests may inject a profile to avoid spawning rustc.
    native_profile: Option<String>,
}

/// a lookup proxy for determining the actual compiler used per file or directory
#[derive(Debug, Clone)]
pub struct RustupProxy {
    proxy_executable: PathBuf,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum IncrementalMode {
    Disabled,
    WorkerPrivate,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RustLinkMode {
    None,
    Split,
    Whole,
}

#[derive(Debug, Clone, PartialEq)]
pub struct ParsedArguments {
    incremental: IncrementalMode,
    /// The full commandline, with all parsed arguments
    arguments: Vec<Argument<ArgData>>,
    /// The location of compiler outputs.
    output_dir: PathBuf,
    /// General rustc output naming requires an exact execution contract.
    exact_outputs: bool,
    /// Paths to extern crates used in the compile.
    externs: Vec<PathBuf>,
    /// The directories searched for rlibs
    crate_link_paths: Vec<PathBuf>,
    /// Native libraries and their command-line overrides.
    native_libraries: NativeLibraries,
    /// Native search paths, in compiler search order.
    static_link_paths: Vec<PathBuf>,
    /// The crate name passed to --crate-name.
    crate_name: String,
    /// The crate types that will be generated
    crate_types: CrateTypes,
    /// If dependency info is being emitted, the name of the dep info file.
    dep_info: Option<PathBuf>,
    /// If `-Z profile` has been enabled, we will use a GCC-compatible, gcov-based
    /// coverage implementation.
    ///
    /// This is not supported in latest stable rust anymore, but we still keep it here
    /// for the old nightly rustc.
    ///
    /// We need to add the profile into our outputs to enable distributed compilation.
    ///
    /// For more information, see <https://doc.rust-lang.org/rustc/instrument-coverage.html>
    gcno: Option<PathBuf>,
    /// Requested output kinds.
    emit: HashSet<String>,
    /// Metadata-only invocations produce this file regardless of crate type.
    metadata_only_output: Option<String>,
    link_mode: RustLinkMode,
    split_link_metadata: Option<String>,
    /// The value of any `--color` option passed on the commandline.
    color_mode: ColorMode,
    /// Whether `--json` was passed to this invocation.
    has_json: bool,
    /// A `--target` parameter that specifies a path to a JSON file.
    target_json: Option<PathBuf>,
}

#[cfg(all(feature = "dist-client", target_os = "linux"))]
#[derive(Debug, Clone, Default)]
struct RustDelivery {
    dep_info: Option<PathBuf>,
    discovery: Vec<u8>,
    success: Vec<u8>,
}

/// A struct on which to hang a `Compilation` impl.
#[derive(Debug, Clone)]
#[cfg_attr(
    all(feature = "dist-client", target_os = "linux"),
    expect(
        clippy::struct_excessive_bools,
        reason = "independent input, incremental, output and delivery policies"
    )
)]
pub struct RustCompilation {
    #[cfg(all(feature = "dist-client", target_os = "linux"))]
    planned: bool,
    #[cfg(all(feature = "dist-client", target_os = "linux"))]
    incremental: bool,
    #[cfg(all(feature = "dist-client", target_os = "linux"))]
    result_policy: super::packaging::RustResultPolicy,
    #[cfg(all(feature = "dist-client", target_os = "linux"))]
    standalone_source_projection: bool,
    #[cfg(all(feature = "dist-client", target_os = "linux"))]
    private_output_directory: Option<&'static str>,
    #[cfg(all(feature = "dist-client", target_os = "linux"))]
    projected_dependency_dirs: BTreeSet<PathBuf>,
    stdin: Option<Arc<[u8]>>,
    exact_outputs: bool,
    /// The path to the rustc executable, not the rustup proxy.
    executable: PathBuf,
    /// The host triple for this rustc.
    host: String,
    /// Effective target tuple, resolved before canonical path relocation.
    #[cfg(feature = "dist-client")]
    target: String,
    /// The sysroot for this rustc
    sysroot: PathBuf,
    /// All arguments passed to rustc
    arguments: Vec<Argument<ArgData>>,
    /// The compiler inputs.
    inputs: Vec<PathBuf>,
    #[cfg(feature = "dist-client")]
    generated_files: BTreeMap<PathBuf, Vec<u8>>,
    #[cfg(all(feature = "dist-client", target_os = "linux"))]
    delivery: RustDelivery,
    /// The compiler outputs.
    outputs: HashMap<String, ArtifactDescriptor>,
    /// The directories searched for rlibs
    crate_link_paths: Vec<PathBuf>,
    #[cfg(feature = "dist-client")]
    clippy_policy_dirs: Vec<PathBuf>,
    #[cfg(feature = "dist-client")]
    observed_dirs: Vec<PathBuf>,
    /// The crate name being compiled.
    crate_name: String,
    /// The current working directory
    cwd: PathBuf,
    /// The environment variables
    env_vars: Vec<(OsString, OsString)>,
    /// Environment variables rustc reported as explicit source dependencies.
    /// These values are observable through `env!`/`option_env!` and must not be
    /// rewritten before compilation.
    env_dep_names: HashSet<OsString>,
    eligibility: NativeEligibility,
    #[cfg(feature = "dist-client")]
    dlltool_files: Vec<PathBuf>,
    #[cfg(feature = "dist-client")]
    dlltool_search_dirs: Vec<PathBuf>,
    canonical_paths: Option<CanonicalRustPaths>,
    #[cfg(all(feature = "dist-client", target_os = "linux"))]
    native_link: Option<super::rust_link::NativeLinkLayout>,
}

// The selection of crate types for this compilation
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CrateTypes {
    rlib: bool,
    staticlib: bool,
    cdylib: bool,
}

/// Emit types that we will cache.
static ALLOWED_EMIT: LazyLock<HashSet<&'static str>> =
    LazyLock::new(|| ["link", "metadata", "dep-info"].iter().copied().collect());

/// Version number for cache key.
const CACHE_VERSION: &[u8] = b"30";

#[derive(Clone, Copy)]
enum DependencyProbe {
    Source,
    Metadata,
    Link,
    ExpandedLibraries {
        binary_dependencies: bool,
        link: bool,
    },
}

impl DependencyProbe {
    const fn new(binary_dependencies: bool, link: bool, expanded: bool) -> Self {
        if expanded {
            Self::ExpandedLibraries {
                binary_dependencies,
                link,
            }
        } else if !binary_dependencies {
            Self::Source
        } else if link {
            Self::Link
        } else {
            Self::Metadata
        }
    }

    const fn expands_libraries(self) -> bool {
        matches!(self, Self::ExpandedLibraries { .. })
    }

    const fn link_dependencies(self) -> bool {
        matches!(
            self,
            Self::Link
                | Self::ExpandedLibraries {
                    binary_dependencies: true,
                    link: true
                }
        )
    }

    const fn binary_dependencies(self) -> bool {
        matches!(
            self,
            Self::Metadata
                | Self::Link
                | Self::ExpandedLibraries {
                    binary_dependencies: true,
                    ..
                }
        )
    }
}

struct RustDepInfoRequest<'a, T> {
    stdin: Option<&'a [u8]>,
    creator: &'a T,
    crate_name: &'a str,
    executable: &'a Path,
    arguments: &'a [OsString],
    cwd: &'a Path,
    env_vars: &'a [(OsString, OsString)],
    pool: &'a tokio::runtime::Handle,
    probe: DependencyProbe,
    link_names: Option<LinkOutputNames>,
    trace_reads: bool,
    normalize_metadata: bool,
    clippy_source: Option<&'a clippy::Invocation>,
}

fn dependency_probe_arguments(
    arguments: &[OsString],
    scratch: &Path,
    dep_file: &Path,
    probe: DependencyProbe,
) -> Vec<OsString> {
    let mut arguments = arguments.to_vec();
    // rustc validates the link destination even without code generation.
    // Always use private scratch, never the caller's default output name
    // (which may collide with a source directory, e.g. Cargo's xtask).
    let mut out_dir = OsString::from("--out-dir=");
    out_dir.push(scratch);
    arguments.push(out_dir);
    // Explicit destinations are required for multi-output and expanded-source
    // invocations. Rustc ignores -o as a dep-info filename when emitting link
    // output too, even if code generation is disabled.
    let mut emit = OsString::from(if probe.link_dependencies() {
        "--emit=link,dep-info="
    } else {
        "--emit=dep-info="
    });
    emit.push(dep_file);
    arguments.push(emit);
    if probe.expands_libraries() {
        arguments.push("-Zunpretty=expanded".into());
    }
    if probe.binary_dependencies() {
        arguments.push("-Zbinary-dep-depinfo".into());
    }
    if probe.binary_dependencies() || probe.expands_libraries() {
        arguments.extend(["-Zno-analysis".into(), "-Zno-codegen".into()]);
    }
    arguments
}

#[cfg(all(feature = "dist-client", target_os = "linux"))]
async fn normalized_dependency_query<T: CommandCreatorSync>(
    request: &RustDepInfoRequest<'_, T>,
    prepared: super::rust_response::PreparedArguments<'_>,
    private: tempfile::TempDir,
) -> Result<(
    process::Output,
    super::discovery::DiscoveryPaths,
    tempfile::TempDir,
)> {
    // The native prepass observes the actual environment and successful
    // metadata probes. Keep all scratch paths alive for the blocking query.
    let cwd = request.cwd.to_owned();
    let executable = request.executable.to_owned();
    let prepared = prepared.into_owned();
    let environment = request.env_vars.iter().cloned().collect();
    let stdin = request.stdin.map(<[u8]>::to_vec);
    let mode = if request.trace_reads {
        crate::build_runtime::DiscoveryMode::NormalizeAndObserve
    } else {
        crate::build_runtime::DiscoveryMode::NormalizeOnly
    };
    super::preparation::blocking(request.pool, move || {
        let response_scratch = prepared.scratch_path().map(Path::to_owned);
        let excluded = response_scratch.iter().cloned().collect();
        let (output, mut paths) = super::discovery::DiscoveryPaths::query_native(
            &executable,
            &prepared.args,
            &cwd,
            &environment,
            private.path(),
            &excluded,
            stdin.as_deref(),
            mode,
        )?;
        if let Some(scratch) = response_scratch {
            paths.exclude_scratch(&scratch);
        }
        Ok((output, paths, private))
    })
    .await?
}

/// Run `rustc --emit=dep-info` to discover source files and env-deps.
///
/// The raw dep-info is retained so the caller can derive the real compilation's
/// dep-info locally instead of restoring one from a cache entry or build server.
async fn get_source_files_and_env_deps<T>(
    request: RustDepInfoRequest<'_, T>,
) -> Result<(ParsedDepFile, Vec<Library>, BTreeSet<PathBuf>)>
where
    T: CommandCreatorSync,
{
    let RustDepInfoRequest {
        stdin,
        creator,
        crate_name,
        executable,
        arguments,
        cwd,
        env_vars,
        pool,
        probe,
        link_names,
        trace_reads,
        normalize_metadata,
        clippy_source,
    } = request;
    let start = time::Instant::now();
    let temp_dir = tempfile::Builder::new()
        .prefix("sccache")
        .tempdir()
        .context("Failed to create temp dir")?;
    let dep_file = temp_dir.path().join("deps.d");
    let mut spawn_arguments =
        dependency_probe_arguments(arguments, temp_dir.path(), &dep_file, probe);
    if let Some(clippy) = clippy_source {
        clippy.source_probe(&mut spawn_arguments);
    }
    let prepared = super::rust_response::prepare(executable, &spawn_arguments)?;
    #[cfg(all(feature = "dist-client", target_os = "linux"))]
    let compiler_interval = crate::server::activity::TraceInterval::new(
        crate::server::activity::IntervalKind::RustDiscoveryCompiler,
    );
    let (discovery, observed_files, observed_dirs, temp_dir) = if trace_reads || normalize_metadata
    {
        #[cfg(all(feature = "dist-client", target_os = "linux"))]
        {
            let (output, paths, temp_dir) =
                normalized_dependency_query(&request, prepared, temp_dir).await?;
            let output = crate::util::successful_output(output)?;
            if trace_reads {
                (output, paths.files, paths.directories, temp_dir)
            } else {
                (output, BTreeSet::new(), BTreeSet::new(), temp_dir)
            }
        }
        #[cfg(not(all(feature = "dist-client", target_os = "linux")))]
        bail!("native compiler observation requires Linux distributed support");
    } else {
        let mut cmd = creator.clone().new_command_sync(executable);
        cmd.args(&prepared.args)
            .env_clear()
            .envs(env_vars.to_vec())
            .current_dir(cwd);
        trace!("[{crate_name}]: get dep-info: {cmd:?}");
        (
            run_input_output(cmd, stdin.map(<[u8]>::to_vec)).await?,
            BTreeSet::new(),
            BTreeSet::new(),
            temp_dir,
        )
    };

    #[cfg(all(feature = "dist-client", target_os = "linux"))]
    drop(compiler_interval);
    #[cfg(all(feature = "dist-client", target_os = "linux"))]
    let _parse_interval = crate::server::activity::TraceInterval::new(
        crate::server::activity::IntervalKind::RustDiscoveryParse,
    );
    let cwd = cwd.to_owned();
    let name = crate_name.to_owned();
    let parsed = crate::util::blocking_input_work(pool, move || {
        let mut parsed = parse_dep_file(&dep_file, &cwd, link_names)
            .with_context(|| format!("Failed to parse dep info for {name}"))?;
        // Retain distinct lexical aliases so the worker can reproduce
        // the actual path traversal, not merely reopen the target inode.
        parsed.files.extend(observed_files);
        parsed.files.sort();
        parsed.files.dedup();
        let libraries = if probe.expands_libraries() {
            super::rust_native_library::expanded_libraries(&discovery.stdout)?
        } else {
            Vec::new()
        };
        Ok::<_, anyhow::Error>((parsed, libraries, temp_dir))
    })
    .await?;
    parsed.map(move |(parsed, libraries, temp_dir)| {
        trace!(
            "[{crate_name}]: got {} source files and {} env-deps from dep-info in {}",
            parsed.files.len(),
            parsed.env_deps.len(),
            fmt_duration_as_secs(&start.elapsed())
        );
        drop(temp_dir);
        (parsed, libraries, observed_dirs)
    })
}

type EnvDependencies = Vec<(OsString, Option<OsString>)>;
struct ParsedDepFile {
    files: Vec<PathBuf>,
    env_deps: EnvDependencies,
    text: String,
    linked_outputs: Option<Vec<String>>,
}

#[derive(Clone, Copy)]
struct LinkOutputNames {
    omit_dep_info_target: bool,
}
/// Parse dependency info from `file`, returning source paths, env-deps and raw text.
fn parse_dep_file(
    file: &Path,
    cwd: &Path,
    link_names: Option<LinkOutputNames>,
) -> Result<ParsedDepFile> {
    let text = fs::read_to_string(file)?;
    let rules = dep_info_rules(&text)?;
    let files = rules.source_paths(cwd);
    let linked_outputs = link_names
        .map(|policy| rules.linked_outputs(file, policy))
        .transpose()?;
    let env_deps = parse_env_dep_info(&text);
    Ok(ParsedDepFile {
        files,
        env_deps,
        text,
        linked_outputs,
    })
}

struct DepInfoRules<'a> {
    prerequisites: Vec<String>,
    targets: Vec<&'a str>,
    records: &'a str,
}

impl DepInfoRules<'_> {
    fn source_paths(&self, cwd: &Path) -> Vec<PathBuf> {
        let mut files = self
            .prerequisites
            .iter()
            .map(|name| cwd.join(decode_make_prerequisite(name)))
            .collect::<Vec<_>>();
        files.sort();
        files.dedup();
        files
    }

    fn linked_outputs(&self, dep_file: &Path, policy: LinkOutputNames) -> Result<Vec<String>> {
        let mut targets = self.targets.as_slice();
        if !policy.omit_dep_info_target {
            let (first, rest) = targets
                .split_first()
                .context("missing dep-info output rule")?;
            anyhow::ensure!(
                Path::new(first) == dep_file,
                "unexpected dep-info output rule"
            );
            targets = rest;
        }
        // Output targets use literal path spelling, unlike Make prerequisites.
        // rustc --print file-names reports the final component of each output.
        targets
            .iter()
            .map(|target| {
                Path::new(target)
                    .file_name()
                    .and_then(OsStr::to_str)
                    .map(str::to_owned)
                    .context("invalid rustc linked output name")
            })
            .collect()
    }
}

/// Rustc escapes spaces, but not backslashes, in Make prerequisite names.
/// A combined target rule is consequently ambiguous when a filename ends
/// in a literal backslash. The one-filename phony rules are authoritative.
/// Verify the combined rule against those records rather than splitting it.
fn dep_info_rules(dep_info: &str) -> Result<DepInfoRules<'_>> {
    // Rustc emits one combined rule for each requested output, then the
    // authoritative individual prerequisite rules and metadata comments.
    let mut records = dep_info.trim_start_matches('\n');
    let mut targets = Vec::new();
    while let Some(line) = records.lines().next() {
        if line.starts_with("# env-dep:") || line.starts_with("# checksum:") || !line.contains(": ")
        {
            break;
        }
        targets.push(line);
        records = records
            .split_once('\n')
            .map_or("", |(_, rest)| rest)
            .trim_start_matches('\n');
    }
    if !targets.is_empty() && targets.iter().all(|target| target.ends_with(": ")) {
        // With stdin-only input there are no prerequisite records. Rustc
        // writes the first empty rule with a space, and subsequent empty
        // output rules with a bare colon.
        while let Some(line) = records.lines().next() {
            if line.starts_with("# env-dep:") || line.starts_with("# checksum:") {
                break;
            }
            anyhow::ensure!(
                line.ends_with(':') || line.ends_with(": "),
                "invalid empty rustc dep-info rule"
            );
            targets.push(line);
            records = records
                .split_once('\n')
                .map_or("", |(_, rest)| rest)
                .trim_start_matches('\n');
        }
        let targets = targets
            .into_iter()
            .map(|target| {
                target
                    .strip_suffix(": ")
                    .or_else(|| target.strip_suffix(':'))
                    .context("invalid empty rustc dep-info target")
            })
            .collect::<Result<Vec<_>>>()?;
        return Ok(DepInfoRules {
            prerequisites: Vec::new(),
            targets,
            records,
        });
    }
    let mut prerequisites = Vec::new();
    for line in records.lines().filter(|line| !line.is_empty()) {
        if line.starts_with("# env-dep:") || line.starts_with("# checksum:") {
            break;
        }
        let name = line
            .strip_suffix(':')
            .context("invalid rustc dep-info prerequisite rule")?;
        anyhow::ensure!(!name.is_empty(), "empty rustc dep-info prerequisite");
        prerequisites.push(name.to_owned());
    }
    anyhow::ensure!(
        !prerequisites.is_empty() || !targets.is_empty(),
        "rustc dep-info contains no prerequisite rules"
    );
    // With no file inputs rustc writes one empty target followed by
    // other output rules ending in a bare colon. They are not dependencies.
    let suffix = format!(": {}", prerequisites.join(" "));
    let targets = targets
        .into_iter()
        .map(|target| {
            target
                .strip_suffix(&suffix)
                .context("rustc dep-info target and prerequisite rules disagree")
        })
        .collect::<Result<Vec<_>>>()?;
    Ok(DepInfoRules {
        prerequisites,
        targets,
        records,
    })
}

/// Deliver the dependency records emitted by the actual worker. Only
/// filesystem coordinates change; observed environment values are data.
#[cfg(all(feature = "dist-client", target_os = "linux"))]
pub(super) fn relocate_planned_dep_info(
    text: &str,
    plan: &crate::build_runtime::CompilerPlanRequest,
    transformer: &dist::PathTransformer,
    omit_dep_target: bool,
) -> Result<String> {
    let rules = dep_info_rules(text)?;
    let relocate = |spelling: &str| -> Result<String> {
        let path = decode_make_prerequisite(spelling);
        if Path::new(&path).is_absolute() {
            Ok(transformer
                .to_local(&path)?
                .to_str()
                .context("non-UTF8 dep-info path")?
                .replace(' ', "\\ "))
        } else {
            Ok(spelling.to_owned())
        }
    };
    let prerequisites = rules
        .prerequisites
        .iter()
        .map(|name| relocate(name))
        .collect::<Result<Vec<_>>>()?;
    let joined = prerequisites.join(" ");
    let mut result = String::new();
    for target in plan
        .dep_info
        .iter()
        .filter(|_| !omit_dep_target)
        .chain(plan.outputs.iter())
    {
        result.push_str(
            target
                .as_path()
                .to_str()
                .context("non-UTF8 dep-info output")?,
        );
        result.push_str(": ");
        result.push_str(&joined);
        result.push_str("\n\n");
    }
    for path in prerequisites {
        result.push_str(&path);
        result.push_str(":\n");
    }
    for line in rules.records.lines() {
        if line.starts_with("# env-dep:") {
            result.push_str(line);
            result.push('\n');
        } else if let Some(record) = line.strip_prefix("# checksum:") {
            // rustc's checksum records contain the algorithm/digest and
            // length followed by a potentially space-containing filename.
            let (digest, rest) = record
                .split_once(' ')
                .context("invalid dep-info checksum")?;
            let (length, filename) = rest
                .split_once(' ')
                .context("invalid dep-info checksum length")?;
            result.push_str("# checksum:");
            result.push_str(digest);
            result.push(' ');
            result.push_str(length);
            result.push(' ');
            result.push_str(&relocate(filename)?);
            result.push('\n');
        }
    }
    Ok(result)
}

fn decode_make_prerequisite(spelling: &str) -> String {
    let mut path = String::new();
    let mut iter = spelling.chars().peekable();
    while let Some(c) = iter.next() {
        if c == '\\' && iter.peek() == Some(&' ') {
            path.push(' ');
            iter.next();
        } else {
            path.push(c);
        }
    }
    path
}

#[cfg(test)]
fn parse_dep_info<T: AsRef<Path>>(dep_info: &str, cwd: T) -> Result<Vec<PathBuf>> {
    Ok(dep_info_rules(dep_info)?.source_paths(cwd.as_ref()))
}

fn parse_env_dep_info(dep_info: &str) -> EnvDependencies {
    dep_info
        .lines()
        .filter_map(|line| {
            let entry = line.strip_prefix("# env-dep:")?;
            let (name, value) = entry
                .split_once('=')
                .map_or((entry, None), |(name, value)| (name, Some(value)));
            Some((
                unescape_dep_env(name).into(),
                value.map(|value| unescape_dep_env(value).into()),
            ))
        })
        .collect()
}

/// Hash every explicit compiler observation literally, including absence.
/// The value may escape into a delivered executable, not merely select a
/// compile-time file. A canonical virtual path is not a caller-visible path.
fn hash_observed_environment(
    digest: &mut CompilerKeyHasher,
    dependencies: &[(OsString, Option<OsString>)],
) {
    digest.delimiter(b"rust-observed-environment-v3");
    digest.update(&(dependencies.len() as u128).to_le_bytes());
    for (name, observed) in dependencies {
        name.hash(&mut HashToDigest { digest });
        observed.as_deref().hash(&mut HashToDigest { digest });
    }
}

/// Undo rustc's escaping of `\`, newlines and carriage returns
/// in env-dep names and values.
fn unescape_dep_env(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars();
    while let Some(c) = chars.next() {
        if c != '\\' {
            out.push(c);
            continue;
        }
        match chars.next() {
            Some('n') => out.push('\n'),
            Some('r') => out.push('\r'),
            Some(c) => out.push(c),
            None => out.push('\\'),
        }
    }
    out
}

/// Derive the real compilation's dep-info from the dep-info-only prepass.
///
/// The prepass target is temporary and must never be cached or copied verbatim.
/// This replaces it with one rule per real output while preserving rustc's phony
/// prerequisite and env-dep records. Extra prerequisites are added to every rule.
fn dep_info_with_targets<'a>(
    dep_info: &str,
    targets: impl IntoIterator<Item = &'a Path>,
    extra_prerequisites: impl IntoIterator<Item = &'a Path>,
) -> Result<String> {
    let DepInfoRules {
        prerequisites,
        records,
        ..
    } = dep_info_rules(dep_info)?;

    let extra_prerequisites = extra_prerequisites
        .into_iter()
        .map(|p| p.to_string_lossy().replace(' ', "\\ "))
        .collect::<Vec<_>>();
    let prerequisites = extra_prerequisites
        .iter()
        .map(String::as_str)
        .chain(prerequisites.iter().map(String::as_str))
        .collect::<Vec<_>>()
        .join(" ");

    let mut out = String::new();
    for target in targets {
        out.push_str(&target.to_string_lossy());
        out.push_str(": ");
        out.push_str(&prerequisites);
        out.push_str("\n\n");
    }
    for prerequisite in &extra_prerequisites {
        out.push_str(prerequisite);
        out.push_str(":\n");
    }
    out.push_str(records);
    Ok(out)
}

/// Run `rustc --print file-names` to get the outputs of compilation.
async fn get_compiler_outputs<T>(
    stdin: Option<&[u8]>,
    creator: &T,
    executable: &Path,
    arguments: Vec<OsString>,
    cwd: &Path,
    env_vars: &[(OsString, OsString)],
    identity: Option<ContentId>,
) -> Result<Vec<String>>
where
    T: Clone + CommandCreatorSync,
{
    let start = time::Instant::now();
    let mut arguments = arguments;
    arguments.extend([OsString::from("--print"), OsString::from("file-names")]);
    let outputs = CompilerQuery {
        executable,
        cwd,
        environment: env_vars,
        pool: &tokio::runtime::Handle::current(),
    }
    .parsed_fact(creator, &arguments, stdin, identity, |stdout| {
        let output = std::str::from_utf8(stdout).context("Error parsing rustc output")?;
        Ok(output.lines().map(str::to_owned).collect::<Vec<_>>())
    })
    .await?;
    if log_enabled!(Trace) {
        trace!(
            "get_compiler_outputs in {}: {outputs:?}",
            fmt_duration_as_secs(&start.elapsed())
        );
    }
    Ok(outputs)
}

const STATIC_ARCHIVE_PROBE_NAME: &str = "sccache_native_archive_probe";

#[derive(Debug)]
struct StaticArchiveNaming {
    prefix: String,
    suffix: String,
    target_libdir: PathBuf,
}

impl StaticArchiveNaming {
    fn parse(output: &[u8], probe_name: &str) -> Result<Self> {
        let output = std::str::from_utf8(output).context("invalid rustc archive naming output")?;
        let mut lines = output.lines();
        let (prefix, suffix) = lines
            .next()
            .and_then(|line| line.split_once(probe_name))
            .context("rustc did not report a static archive filename")?;
        let target_libdir = lines
            .next()
            .map(PathBuf::from)
            .context("rustc did not report a target libdir")?;
        anyhow::ensure!(
            lines.next().is_none(),
            "unexpected rustc archive naming output"
        );
        Ok(Self {
            prefix: prefix.to_owned(),
            suffix: suffix.to_owned(),
            target_libdir,
        })
    }

    fn select(&self, request: &ArchiveRequest, paths: &[PathBuf], cwd: &Path) -> Option<PathBuf> {
        let names = if request.verbatim {
            vec![request.name.clone()]
        } else {
            let preferred = format!("{}{}{}", self.prefix, request.name, self.suffix);
            let unix = format!("lib{}.a", request.name);
            if preferred == unix {
                vec![preferred]
            } else {
                vec![preferred, unix]
            }
        };
        // rustc checks each directory in order and the target's naming
        // convention before its Unix fallback within that directory.
        paths.iter().find_map(|path| {
            let directory = path
                .to_str()
                .and_then(|path| path.strip_prefix("@RUSTC_BUILTIN"))
                .map_or_else(
                    || cwd.join(path),
                    |suffix| cwd.join(&self.target_libdir).join("builtin").join(suffix),
                );
            names
                .iter()
                .map(|name| directory.join(name))
                .find(|path| path.exists())
        })
    }
}

#[derive(Debug)]
struct SelectedArchive {
    path: PathBuf,
    lookup: Option<PathBuf>,
}

impl ParsedArguments {
    fn archive_requests(&self, source: Vec<Library>) -> Vec<ArchiveRequest> {
        if !self.emit.contains("link") {
            return Vec::new();
        }
        self.native_libraries.archive_requests(
            source,
            self.crate_types.rlib,
            self.crate_types.staticlib,
            self.crate_types.cdylib || self.link_mode != RustLinkMode::None,
        )
    }

    async fn selected_staticlibs<T: CommandCreatorSync>(
        &self,
        creator: &T,
        executable: &Path,
        cwd: &Path,
        env: &[(OsString, OsString)],
        requests: &[ArchiveRequest],
        builtin_identity: Option<ContentId>,
    ) -> Result<Vec<Option<SelectedArchive>>> {
        if requests.is_empty() {
            return Ok(Vec::new());
        }
        let mut arguments = vec![
            "--print".into(),
            "file-names".into(),
            "--print".into(),
            "target-libdir".into(),
            "--crate-name".into(),
            STATIC_ARCHIVE_PROBE_NAME.into(),
            "--crate-type".into(),
            "staticlib".into(),
            "-".into(),
        ];
        arguments.extend(target_fact_arguments(&self.arguments, cwd));
        if self.arguments.iter().any(|argument| {
            matches!(argument.get_data(), Some(Unstable(ArgAssignment { key: opt, .. })) if option_is(opt, "unstable-options"))
        }) {
            arguments.push("-Zunstable-options".into());
        }
        let output = CompilerQuery {
            executable,
            cwd,
            environment: env,
            pool: &tokio::runtime::Handle::current(),
        }
        .target_fact(creator, &arguments, Some(&[]), builtin_identity)
        .await?;
        let naming = StaticArchiveNaming::parse(&output.stdout, STATIC_ARCHIVE_PROBE_NAME)?;
        Ok(requests
            .iter()
            .map(|request| {
                let selected = naming.select(request, &self.static_link_paths, cwd)?;
                if request.usage == ArchiveUse::Packed
                    && let Some(name) = selected.file_name().and_then(OsStr::to_str)
                {
                    let path = naming.select(
                        &ArchiveRequest {
                            name: name.to_owned(),
                            verbatim: true,
                            usage: request.usage,
                        },
                        &self.static_link_paths,
                        cwd,
                    )?;
                    let lookup = (path != selected).then_some(selected);
                    return Some(SelectedArchive { path, lookup });
                }
                Some(SelectedArchive {
                    path: selected,
                    lookup: None,
                })
            })
            .collect())
    }
}

fn canonical_source_key_records(
    paths: &[PathBuf],
    hashes: Vec<ContentId>,
    canonical: Option<&CanonicalRustPaths>,
    explicit_sources: Option<&[bool]>,
) -> Vec<(PathBuf, ContentId)> {
    let mut pairs = paths
        .iter()
        .zip(hashes)
        .enumerate()
        .filter(|(index, _)| explicit_sources.is_none_or(|roles| !roles[*index]))
        .map(|(_, (path, hash))| {
            let identity =
                canonical.map_or_else(|| path.clone(), |canonical| canonical.to_canonical(path));
            (identity, hash)
        })
        .collect::<Vec<_>>();
    pairs.sort();
    // Multiple physical aliases may resolve to the same worker input.
    // Deduplicate only identical logical path/content pairs, never distinct
    // names or distinct contents.
    pairs.dedup();
    pairs
}

fn cargo_manifest_input(env_vars: &[(OsString, OsString)], cwd: &Path) -> Option<PathBuf> {
    let resolve = |value: &OsString| {
        let path = PathBuf::from(value);
        if path.is_absolute() {
            path
        } else {
            cwd.join(path)
        }
    };

    if let Some(manifest) = env_vars
        .iter()
        .find_map(|(name, value)| (name == "CARGO_MANIFEST_PATH").then(|| resolve(value)))
        && manifest.is_file()
    {
        return Some(manifest);
    }

    let manifest_dir = env_vars
        .iter()
        .find_map(|(name, value)| (name == "CARGO_MANIFEST_DIR").then(|| resolve(value)))?;
    let manifest = manifest_dir.join("Cargo.toml");
    manifest.is_file().then_some(manifest)
}

/// Optional precise declarations for proc macros or other compiler extensions
/// which cannot yet report a file using rustc's tracked-path API.
fn cargo_manifest_declared_inputs(manifest: &Path) -> Result<Vec<PathBuf>> {
    let text = fs::read_to_string(manifest)?;
    let document: toml::Value = toml::from_str(&text).with_context(|| {
        format!(
            "parse compiler input declarations in {}",
            manifest.display()
        )
    })?;
    let Some(inputs) = document
        .get("package")
        .and_then(|package| package.get("metadata"))
        .and_then(|metadata| metadata.get("sccache"))
        .and_then(|metadata| metadata.get("inputs"))
    else {
        return Ok(Vec::new());
    };
    let directory = manifest.parent().context("Cargo manifest has no parent")?;
    let mut files = Vec::new();
    for input in inputs
        .as_array()
        .context("package.metadata.sccache.inputs must be an array of file paths")?
    {
        let path = Path::new(
            input
                .as_str()
                .context("sccache input must be a file path string")?,
        );
        anyhow::ensure!(
            !path.as_os_str().is_empty() && path.is_relative(),
            "sccache input must be relative to the manifest"
        );
        let file = directory.join(path);
        anyhow::ensure!(
            fs::metadata(&file)
                .with_context(|| format!("declared compiler input {}", file.display()))?
                .is_file(),
            "declared sccache input must be a regular file: {}",
            file.display()
        );
        files.push(file);
    }
    files.sort();
    files.dedup();
    Ok(files)
}

/// Environment needed by the compiler or ordinary Cargo procedural macros.
/// Project-provided values are otherwise passed only when rustc reports an
/// observation. System search paths are execution inputs resolved by packaging,
/// not an independent compiler result key.
fn rust_execution_variable(name: &OsStr, clippy: bool) -> bool {
    matches!(
        name.to_str(),
        Some(
            "PATH"
                | "LD_LIBRARY_PATH"
                | "SOURCE_DATE_EPOCH"
                | "RUST_TARGET_PATH"
                | "CARGO"
                | "CARGO_MANIFEST_DIR"
                | "CARGO_MANIFEST_PATH"
                | "CARGO_PKG_NAME"
                | "CARGO_PKG_VERSION"
                | "CARGO_CRATE_NAME"
                | "CARGO_BIN_NAME"
                | "OUT_DIR"
        )
    ) || (clippy
        && matches!(
            name.to_str(),
            Some(
                "CLIPPY_ARGS"
                    | "CLIPPY_CONF_DIR"
                    | "CLIPPY_DISABLE_DOCS_LINKS"
                    | "CARGO_PKG_RUST_VERSION"
                    | "CARGO_PRIMARY_PACKAGE"
            )
        ))
}

/// Kbuild supplies module metadata to its procedural macro through a
/// regular environment lookup, which rustc's dep-info cannot report.
/// Treat the explicitly supplied value as program data, not a path to remap.
fn declared_rust_environment(env: &[(OsString, OsString)]) -> EnvDependencies {
    env.iter()
        .filter(|(name, _)| name == "RUST_MODFILE")
        .map(|(name, value)| (name.clone(), Some(value.clone())))
        .collect()
}

fn merge_declared_rust_environment(
    dependencies: &mut EnvDependencies,
    observed: &mut HashSet<OsString>,
    declared: EnvDependencies,
) {
    for (name, value) in declared {
        observed.insert(name.clone());
        if !dependencies.iter().any(|(key, _)| *key == name) {
            dependencies.push((name, value));
        }
    }
}

fn effective_environment(
    assignments: impl IntoIterator<Item = (OsString, OsString)>,
) -> Vec<(OsString, OsString)> {
    assignments
        .into_iter()
        .collect::<BTreeMap<_, _>>()
        .into_iter()
        .collect()
}

/// rustc checks global bootstrap permission before parsing the crate name,
/// and crate-specific permission after it is known. Keep those distinct;
/// names of other crates cannot affect this compilation.
fn effective_bootstrap(value: &OsStr, crate_name: &str) -> Option<OsString> {
    let value = value.to_str()?;
    if matches!(value, "1" | "-1") || value.starts_with("-allow-unstable-compiler-flags=") {
        Some(value.into())
    } else if value.split(',').any(|name| name == crate_name) {
        Some(crate_name.into())
    } else {
        None
    }
}

/// Rustc authorizes unstable flags using its release channel and the
/// caller's bootstrap permission, including an explicit crate-name list.
fn native_unstable_permission<'a>(
    version: &str,
    env: &'a [(OsString, OsString)],
) -> NativeLinkPolicy<'a> {
    let bootstrap = env
        .iter()
        .rev()
        .find(|(name, _)| name == "RUSTC_BOOTSTRAP")
        .and_then(|(_, value)| value.to_str());
    match bootstrap {
        Some("-1") => NativeLinkPolicy::Whole,
        Some(value) if value.starts_with("-allow-unstable-compiler-flags=") => {
            NativeLinkPolicy::Whole
        }
        Some("1") => NativeLinkPolicy::Split,
        _ if version
            .lines()
            .next()
            .is_some_and(|line| line.contains("-nightly")) =>
        {
            NativeLinkPolicy::Split
        }
        Some(names) => NativeLinkPolicy::Named(names),
        None => NativeLinkPolicy::Whole,
    }
}

/// The same ordered compiler closure already used by the compilation key.
fn compiler_query_identity(digests: &[ContentId]) -> ContentId {
    let mut hash = blake3::Hasher::new_derive_key("sccache rust CPU query compiler v1");
    for digest in digests {
        hash.update(digest.as_bytes());
    }
    ContentId(*hash.finalize().as_bytes())
}

/// Root-parser queries consume the root input and selected target, not the
/// expanded module graph. Physical locations are used only to read those
/// inputs; the original query arguments and content identities select the fact.
#[cfg(all(feature = "dist-client", target_os = "linux"))]
fn root_metadata_paths(
    arguments: &[Argument<ArgData>],
    stdin: Option<&[u8]>,
    cwd: &Path,
    target_spec: Option<&Path>,
) -> Result<Vec<PathBuf>> {
    let mut paths = Vec::new();
    if stdin.is_none() {
        let source = arguments
            .iter()
            .find_map(|argument| match argument {
                Argument::Raw(path) if path != "--" => Some(cwd.join(path)),
                _ => None,
            })
            .context("missing Rust root input")?;
        paths.push(source);
    }
    paths.extend(target_spec.map(Path::to_owned));
    Ok(paths)
}

#[cfg(all(feature = "dist-client", target_os = "linux"))]
fn root_metadata_identity(
    compiler: ContentId,
    digests: &[ContentId],
    stdin: Option<&[u8]>,
) -> Result<ContentId> {
    Ok(ContentId(sccache_binary_codec::encoding().digest(
        b"rust-root-metadata-inputs-v1",
        &(compiler, digests, stdin.map(ContentId::of)),
    )?))
}

/// Keep compiler and loader inputs, not per-crate Cargo metadata or
/// orchestration, in the identity of synthetic host CPU queries.
fn cpu_query_environment(env: &[(OsString, OsString)]) -> Vec<(OsString, OsString)> {
    let mut result = fact_environment(env, false);
    result.retain(|(name, _)| name != "RUSTC_BOOTSTRAP");
    result
}

/// Target facts use only the last effective target and sysroot, with path
/// operands anchored before a query can be reused across directories.
fn target_fact_arguments(arguments: &[Argument<ArgData>], cwd: &Path) -> Vec<OsString> {
    let target = arguments.iter().rev().find_map(|arg| match arg.get_data() {
        Some(Target(ArgTarget::Name(target))) => Some(OsString::from(target)),
        Some(Target(ArgTarget::Path(path))) => Some(cwd.join(path).into_os_string()),
        _ => None,
    });
    let sysroot = arguments.iter().rev().find_map(|arg| match arg.get_data() {
        Some(Sysroot(path)) => Some(cwd.join(path).into_os_string()),
        _ => None,
    });
    [("--target", target), ("--sysroot", sysroot)]
        .into_iter()
        .filter_map(|(flag, value)| Some([OsString::from(flag), value?]))
        .flatten()
        .collect()
}

/// Target facts do not observe Cargo metadata, caller source or arbitrary
/// project-defined environment. Preserve the loader and custom-target context.
pub(super) fn fact_environment(
    env: &[(OsString, OsString)],
    custom_target: bool,
) -> Vec<(OsString, OsString)> {
    // These are compiler/loader inputs, not arbitrary build metadata. The
    // root parser, version, target and CPU queries never run caller macros.
    env.iter()
        .filter(|(name, _)| {
            name.starts_with("LD_")
                || matches!(
                    name.to_str(),
                    Some(
                        "PATH"
                            | "GLIBC_TUNABLES"
                            | "DYLD_LIBRARY_PATH"
                            | "DYLD_FALLBACK_LIBRARY_PATH"
                            | "CLIPPY_ARGS"
                            | "RUSTC_BOOTSTRAP"
                    )
                )
                || (custom_target && name == "RUST_TARGET_PATH")
        })
        .cloned()
        .collect()
}

fn synthetic_query_environment(
    env: &[(OsString, OsString)],
    custom: bool,
) -> Vec<(OsString, OsString)> {
    let mut result = fact_environment(env, custom);
    // This is private compiler introspection, not the caller's compilation.
    result.retain(|(name, _)| name != "RUSTC_BOOTSTRAP");
    result.push(("RUSTC_BOOTSTRAP".into(), "1".into()));
    effective_environment(result)
}

/// Internal compiler introspection may use unstable print-only options.
/// Never pass this environment to source compilation or dependency scanning.
fn compiler_query_environment(
    env: &[(OsString, OsString)],
    unstable: bool,
) -> Vec<(OsString, OsString)> {
    let mut query = env.to_vec();
    if !unstable {
        query.retain(|(name, _)| name != "RUSTC_BOOTSTRAP");
        query.push(("RUSTC_BOOTSTRAP".into(), "1".into()));
    }
    query
}

fn compiler_execution_environment(
    env: &[(OsString, OsString)],
    observed: &HashSet<OsString>,
    crate_name: &str,
    clippy: bool,
) -> Vec<(OsString, OsString)> {
    let mut result = env
        .iter()
        .filter_map(|(name, value)| {
            if observed.contains(name) {
                Some((name.clone(), value.clone()))
            } else if name == "RUSTC_BOOTSTRAP" {
                effective_bootstrap(value, crate_name).map(|value| (name.clone(), value))
            } else {
                rust_execution_variable(name, clippy).then(|| (name.clone(), value.clone()))
            }
        })
        .collect::<Vec<_>>();
    for (name, value) in [
        ("LANG", "C"),
        ("LC_ALL", "C"),
        ("TZ", "UTC"),
        ("HOME", "/tmp"),
        ("TMPDIR", "/tmp"),
    ] {
        if !observed.contains(OsStr::new(name)) {
            result.push((name.into(), value.into()));
        }
    }
    // Instrumented host-side proc macros can initialize the LLVM profile
    // runtime even in a compiler that was not itself instrumented. Do not
    // write incidental compiler profiles into the source checkout or an
    // arbitrary caller-selected runtime profiling directory. The worker's
    // private /dev/null is also valid for LLVM's non-merge profile writer.
    // Direct env!/option_env! observations keep their original value or
    // absence. Initial discovery retains the caller's environment to
    // identify those observations before normalizing execution.
    if cfg!(target_os = "linux") && !observed.contains(OsStr::new("LLVM_PROFILE_FILE")) {
        result.push(("LLVM_PROFILE_FILE".into(), "/dev/null".into()));
    }
    // Explicit source observations retain the real clock. Otherwise the
    // compiler runs in its stable private environment: an inherited build
    // timestamp does not change a Rust frontend or its output-name queries.
    if !observed.contains(OsStr::new("SOURCE_DATE_EPOCH")) {
        result.retain(|(name, _)| name != "SOURCE_DATE_EPOCH");
        result.push(("SOURCE_DATE_EPOCH".into(), "0".into()));
    }
    effective_environment(result)
}

/// Whole-source linking observes the same search environment during
/// dependency discovery, linker capture and final compilation.
fn compiler_link_environment(
    env: &[(OsString, OsString)],
    observed: &HashSet<OsString>,
    crate_name: &str,
    clippy: bool,
    whole_link: bool,
) -> Vec<(OsString, OsString)> {
    let mut execution = compiler_execution_environment(env, observed, crate_name, clippy);
    if whole_link {
        execution.extend(
            env.iter()
                .filter(|(name, _)| super::c_driver_environment::link_caller_variable(name))
                .cloned(),
        );
        execution = effective_environment(execution);
    }
    execution
}

/// Restrict cwd identity to explicit path-remap scopes that deliberately
/// preserve the physical working directory in some compiler outputs.
fn native_normalizes_cwd(arguments: &[Argument<ArgData>]) -> bool {
    arguments
        .iter()
        .rev()
        .find_map(|arg| match arg {
            Argument::WithValue("--remap-path-scope", ArgData::PassThrough(value), _) => Some(
                value
                    .to_str()
                    .is_some_and(|scope| scope.split(',').any(|scope| scope == "all")),
            ),
            _ => None,
        })
        .unwrap_or(true)
}

const NATIVE_REMAPPED_CWD: &str = "/sccache/cwd";
#[cfg(all(feature = "dist-client", target_os = "linux"))]
const STANDALONE_SOURCE_ROOT: &str = "/__sccache/native/rust-source";
#[cfg(all(feature = "dist-client", target_os = "linux"))]
const NATIVE_OUTPUT_DIRECTORY: &str = "/out/rust";

// Coverage filenames are report identities, not merely reproducibility
// metadata. Unlike ordinary codegen they must retain the source namespace.
fn native_coverage_enabled(arguments: &[Argument<ArgData>]) -> bool {
    arguments
        .iter()
        .rev()
        .find_map(|arg| match arg.get_data() {
            Some(CodeGen(ArgAssignment { key: opt, value }))
                if option_is(opt, "instrument-coverage") =>
            {
                Some(super::rust_key_arguments::coverage_enabled(
                    value.as_deref(),
                ))
            }
            _ => None,
        })
        .unwrap_or(false)
}

/// Keep imported compiler source locations virtual in the managed canonical
/// namespace. Installing rust-src or rustc-dev must not change imported source
/// names. The explicit caller source-location policy always takes precedence.
#[cfg(all(feature = "dist-client", target_os = "linux"))]
fn normalize_virtual_source_locations(arguments: &mut Vec<Argument<ArgData>>, version: &str) {
    // Qualified against the deployed modern rustc frontend. Older compilers
    // retain their original options, including the unstable option ABI.
    let qualified = version
        .lines()
        .find_map(|line| line.strip_prefix("release: "))
        .and_then(|release| semver::Version::parse(release).ok())
        .is_some_and(|version| (version.major, version.minor) >= (1, 102));
    if !qualified
        || native_coverage_enabled(arguments)
        || arguments.iter().any(|arg| {
            matches!(
                arg.flag_str(),
                Some("--sysroot" | "--remap-path-prefix" | "--remap-path-scope")
            ) || matches!(arg.get_data(), Some(Unstable(option)) if [
                    "translate-remapped-path-to-local-path",
                    "simulate-remapped-rust-src-base",
                    "remap-cwd-prefix",
                    "codegen-backend",
                ].iter().any(|name| option_is(&option.key, name)))
        })
    {
        return;
    }
    arguments.insert(
        0,
        Argument::WithValue(
            "-Z",
            Unstable(ArgAssignment {
                key: "translate-remapped-path-to-local-path".into(),
                value: Some("no".into()),
            }),
            ArgDisposition::Separated,
        ),
    );
}

/// The package selection follows the effective compiler option, not the
/// installation inventory. An explicit override is interpreted last-wins.
#[cfg(all(feature = "dist-client", target_os = "linux"))]
fn virtual_source_locations(arguments: &[Argument<ArgData>]) -> bool {
    arguments.iter().rev().find_map(|arg| match arg.get_data() {
        Some(Unstable(option)) if option_is(&option.key, "translate-remapped-path-to-local-path") => {
            Some(matches!(option.value.as_deref(), Some("no" | "off" | "false" | "n")))
        }
        _ => None,
    }).unwrap_or(false)
        && !arguments.iter().any(|arg| matches!(arg.get_data(), Some(Unstable(option)) if option_is(&option.key, "simulate-remapped-rust-src-base")))
}

fn explicit_cwd_remap(arguments: &[Argument<ArgData>]) -> Option<&str> {
    arguments.iter().rev().find_map(|arg| match arg.get_data() {
        Some(Unstable(ArgAssignment { key: opt, value })) if option_is(opt, "remap-cwd-prefix") => {
            value.as_deref()
        }
        _ => None,
    })
}

/// Ordered source-map prefixes used by the compiler's actual execution.
/// The automatic cwd map precedes user maps; rustc appends the explicit
/// unstable cwd map last and searches all entries in reverse order.
struct RustPathRemapping {
    prefixes: Vec<(PathBuf, PathBuf)>,
}

impl RustPathRemapping {
    fn new(
        cwd: &Path,
        arguments: &[Argument<ArgData>],
        canonical: Option<&CanonicalRustPaths>,
        automatic: bool,
    ) -> Self {
        let mut prefixes = Vec::new();
        if automatic {
            prefixes.push((cwd.to_owned(), PathBuf::from(NATIVE_REMAPPED_CWD)));
        }
        for arg in arguments {
            if let Argument::WithValue("--remap-path-prefix", PassThrough(value), _) = arg
                && let Some((from, to)) = operands::remap_prefix(value)
            {
                let from = canonical.map_or_else(
                    || PathBuf::from(from),
                    |paths| PathBuf::from(paths.os_to_canonical(from)),
                );
                prefixes.push((from, PathBuf::from(to)));
            }
        }
        if let Some(prefix) = explicit_cwd_remap(arguments) {
            prefixes.push((cwd.to_owned(), PathBuf::from(prefix)));
        }
        Self { prefixes }
    }

    fn map<'a>(&'a self, path: &'a Path) -> Cow<'a, Path> {
        for (from, to) in self.prefixes.iter().rev() {
            if let Ok(rest) = path.strip_prefix(from) {
                return if rest.as_os_str().is_empty() {
                    Cow::Borrowed(to)
                } else {
                    Cow::Owned(to.join(rest))
                };
            }
        }
        Cow::Borrowed(path)
    }
}

/// Determine the actual source-map working directory, not the physical
/// checkout prefix hidden by the compiler's full remapping scope.
fn native_cwd_identity(
    cwd: &Path,
    arguments: &[Argument<ArgData>],
    canonical: Option<&CanonicalRustPaths>,
) -> PathBuf {
    if !native_normalizes_cwd(arguments) {
        return cwd.to_owned();
    }
    RustPathRemapping::new(
        cwd,
        arguments,
        canonical,
        !native_coverage_enabled(arguments),
    )
    .map(cwd)
    .into_owned()
}

/// Bind all discovered files to their observed execution coordinates.
/// For a physical-layout native invocation with full automatic remapping,
/// preserve the path relative to cwd and its effective embedded absolute
/// spelling. Do not retain an arbitrary checkout prefix or collapse distinct
/// relative locations that an explicit remap happens to map to one name.
fn hash_observable_source_records(
    digest: &mut CompilerKeyHasher,
    records: &[(PathBuf, ContentId)],
    cwd: &Path,
    remapping: Option<&RustPathRemapping>,
) {
    let mut identities = records
        .iter()
        .map(|(path, hash)| {
            if let Some(remapping) = remapping
                && let Ok(relative) = path.strip_prefix(cwd)
            {
                (true, relative, remapping.map(path), hash)
            } else {
                (false, path.as_path(), Cow::Borrowed(path.as_path()), hash)
            }
        })
        .collect::<Vec<_>>();
    identities.sort_unstable();
    identities.dedup();
    digest.delimiter(b"rust-observable-source-bindings-v2");
    digest.update(&(identities.len() as u128).to_le_bytes());
    for (relative, path, mapped, hash) in identities {
        digest.update(&[u8::from(relative)]);
        super::c::hash_length_prefixed(digest, path.as_os_str().as_encoded_bytes());
        if relative {
            super::c::hash_length_prefixed(digest, mapped.as_os_str().as_encoded_bytes());
        }
        super::c::hash_length_prefixed(digest, hash.as_bytes());
    }
}

pub(super) use crate::build_runtime::rust_response::is_clippy_driver;
use crate::build_runtime::rust_response::is_native_clippy_driver;

fn clippy_metadata_contract(executable: &Path, arguments: &[Argument<ArgData>]) -> bool {
    let supplied = arguments
        .iter()
        .any(|arg| matches!(arg.get_data(), Some(ClippyMetadata(_))));
    is_native_clippy_driver(executable) == supplied
}

/// Match Clippy's wrapper protocol: its first operand is discarded when
/// the path's file stem is rustc. An ordinary rustc source named rustc
/// is not a wrapper operand.
fn clippy_compiler_arguments<'a>(executable: &Path, arguments: &'a [OsString]) -> &'a [OsString] {
    if is_clippy_driver(executable)
        && arguments.first().and_then(|arg| Path::new(arg).file_stem()) == Some(OsStr::new("rustc"))
    {
        &arguments[1..]
    } else {
        arguments
    }
}

// Encode argument records, not an unframed concatenation of their text.
// Otherwise one -C link-arg containing "-Clink-arg=" can alias two -C options.
fn hash_rust_argument_pairs<'a>(
    digest: &mut CompilerKeyHasher,
    arg_count: usize,
    args: impl Iterator<Item = &'a (OsString, Option<OsString>)>,
) {
    digest.delimiter(b"rust-argv-v1");
    digest.update(&(arg_count as u128).to_le_bytes());
    for (name, value) in args {
        let name_bytes = name.as_encoded_bytes();
        digest.update(&(name_bytes.len() as u128).to_le_bytes());
        digest.update(name_bytes);
        if let Some(value) = value {
            digest.update(&[1]);
            let value_bytes = value.as_encoded_bytes();
            digest.update(&(value_bytes.len() as u128).to_le_bytes());
            digest.update(value_bytes);
        } else {
            digest.update(&[0]);
        }
    }
}

/// Distinguish source, extern, archive and target JSON inputs even if their
/// content digests are equal. The previous flat concatenation lost group sizes.
fn hash_rust_input_group<'a>(
    digest: &mut CompilerKeyHasher,
    domain: &[u8],
    hashes: impl IntoIterator<Item = &'a ContentId, IntoIter: ExactSizeIterator>,
) {
    let hashes = hashes.into_iter();
    digest.delimiter(domain);
    digest.update(&(hashes.len() as u128).to_le_bytes());
    for hash in hashes {
        let bytes = hash.as_bytes();
        digest.update(&(bytes.len() as u128).to_le_bytes());
        digest.update(bytes);
    }
}

#[derive(Clone, Copy)]
enum NativeCpuField {
    Target,
    Tune,
}

impl NativeCpuField {
    fn option(self, data: &ArgData) -> Option<&ArgAssignment<String>> {
        match (self, data) {
            (Self::Target, CodeGen(option)) if option_is(&option.key, "target-cpu") => Some(option),
            (Self::Tune, Unstable(option)) if option_is(&option.key, "tune-cpu") => Some(option),
            _ => None,
        }
    }

    fn requested(self, arguments: &[Argument<ArgData>]) -> bool {
        arguments
            .iter()
            .rev()
            .find_map(|arg| self.option(arg.get_data()?))
            .is_some_and(|option| option.value.as_deref() == Some("native"))
    }

    fn rewrite(self, arguments: &mut [Argument<ArgData>], cpu: &str) -> Option<usize> {
        let mut last = None;
        for (index, arg) in arguments.iter_mut().enumerate() {
            if let Argument::WithValue(_, data, _) = arg
                && self
                    .option(data)
                    .is_some_and(|option| option.value.as_deref() == Some("native"))
                && let CodeGen(option) | Unstable(option) = data
            {
                option.value = Some(cpu.to_owned());
                last = Some(index);
            }
        }
        last
    }
}

/// rustc extracts the first matching macOS fat-archive slice. Built-in
/// Darwin targets have the corresponding `llvm-target` and architecture;
/// custom targets describe those fields explicitly.
fn macho_archive_target(
    target: &str,
    custom: Option<&Path>,
    cwd: &Path,
) -> Option<object::Architecture> {
    let custom_spec;
    let arch = if let Some(path) = custom {
        custom_spec =
            serde_json::from_slice::<serde_json::Value>(&fs::read(cwd.join(path)).ok()?).ok()?;
        if !custom_spec
            .get("llvm-target")?
            .as_str()?
            .contains("-apple-macosx")
        {
            return None;
        }
        custom_spec.get("arch")?.as_str()?
    } else {
        target.strip_suffix("-apple-darwin")?
    };
    match arch {
        "aarch64" | "arm64e" => Some(object::Architecture::Aarch64),
        "x86_64" | "x86_64h" => Some(object::Architecture::X86_64),
        _ => None,
    }
}

/// An archive's embedded external paths cannot be rewritten by argv
/// relocation. Use canonical layout only if the archive still resolves
/// every member to its independently mapped input.
fn thin_archive_members_visible(
    archive: &Path,
    identity: &ArchiveIdentity,
    canonical: &CanonicalRustPaths,
) -> bool {
    use super::canonical_paths::physical_operand;
    if identity.external_members.is_empty() {
        return true;
    }
    let Some(physical_archive) = physical_operand(Path::new("/"), archive) else {
        return false;
    };
    let logical_archive = canonical.to_canonical(&physical_archive);
    let Some(logical_parent) = logical_archive.parent() else {
        return false;
    };
    identity.external_members.iter().all(|member| {
        let Some(physical) = physical_operand(Path::new("/"), &member.path) else {
            return false;
        };
        if !canonical.root_is_known(&physical) {
            return false;
        }
        let logical = logical_parent.join(&member.name);
        super::canonical_paths::logical_absolute_path(&logical).as_ref()
            == Some(&canonical.to_canonical(&physical))
    })
}

/// Retain the namespace needed by the archive format, independently of
/// source and output roots. Absolute member names do not constrain the
/// archive's own location; relative names constrain both endpoints.
#[cfg(all(feature = "dist-client", target_os = "linux"))]
fn constrain_thin_archive_layout(
    archive: &Path,
    identity: &ArchiveIdentity,
    paths: &mut CanonicalRustPaths,
) -> bool {
    if thin_archive_members_visible(archive, identity, paths) {
        return true;
    }
    let members = &identity.external_members;
    if !paths.preserve_literal_namespaces(
        members
            .iter()
            .filter(|member| member.name.is_absolute())
            .map(|member| member.path.as_path()),
    ) {
        return false;
    }
    if thin_archive_members_visible(archive, identity, paths) {
        return true;
    }
    paths.preserve_literal_namespaces(
        std::iter::once(archive).chain(members.iter().map(|member| member.path.as_path())),
    ) && (thin_archive_members_visible(archive, identity, paths)
        || paths.literal_input_is_visible(archive)
            && members
                .iter()
                .all(|member| paths.literal_input_is_visible(&member.path)))
}

fn compilation_target(arguments: &[Argument<ArgData>], host: &str, cwd: &Path) -> Result<String> {
    for arg in arguments.iter().rev() {
        match arg.get_data() {
            Some(Target(ArgTarget::Name(target))) => return Ok(target.clone()),
            Some(Target(ArgTarget::Path(path))) => {
                return super::rust_target::tuple_from_path(&cwd.join(path).canonicalize()?);
            }
            _ => {}
        }
    }
    Ok(host.to_owned())
}

fn rewrite_native_target_cpu(
    arguments: &mut Vec<Argument<ArgData>>,
    baseline_cpu: &str,
    feature_delta: &str,
) {
    let first_user_target_feature = arguments.iter().position(|arg| {
        matches!(
            arg.get_data(),
            Some(CodeGen(ArgAssignment { key: opt, .. })) if option_is(opt, "target-feature")
        )
    });
    let last_rewritten_cpu = NativeCpuField::Target.rewrite(arguments, baseline_cpu);

    if !feature_delta.is_empty() {
        // rustc accumulates target-feature options in command-line order, while
        // target-cpu does not reset an earlier feature override. Put our
        // synthesized baseline before every original target-feature option so
        // the caller's +/- overrides always retain final authority.
        let insert_at = first_user_target_feature
            .unwrap_or_else(|| last_rewritten_cpu.map_or(0, |index| index + 1));
        arguments.insert(
            insert_at,
            Argument::WithValue(
                "-C",
                CodeGen(ArgAssignment {
                    key: "target-feature".to_owned(),
                    value: Some(feature_delta.to_owned()),
                }),
                ArgDisposition::Separated,
            ),
        );
    }
}

fn remove_dep_info_emit(arguments: &mut Vec<Argument<ArgData>>) {
    arguments.retain_mut(|argument| {
        if let Argument::WithValue(_, Emit(value), _) = argument {
            *value = value
                .split(',')
                .filter(|item| *item != "dep-info")
                .collect::<Vec<_>>()
                .join(",");
            !value.is_empty()
        } else {
            true
        }
    });
}

/// Artifact notifications and dependency files belong to the receiving
/// invocation, never to a cached compiler result from another checkout.
/// Return whether the caller requested JSON artifact messages.
fn normalize_native_delivery_arguments(arguments: &mut Vec<Argument<ArgData>>) -> bool {
    remove_dep_info_emit(arguments);
    let mut artifacts = false;
    arguments.retain_mut(|argument| match argument {
        Argument::WithValue(_, Json(value), _) => {
            let flags = value
                .split(',')
                .filter(|flag| {
                    if *flag == "artifacts" {
                        artifacts = true;
                        false
                    } else {
                        true
                    }
                })
                .collect::<Vec<_>>();
            *value = flags.join(",");
            !value.is_empty()
        }
        Argument::WithValue(_, Unstable(ArgAssignment { key: opt, .. }), _) => {
            !option_is(opt, "dep-info-omit-d-target")
        }
        _ => true,
    });
    artifacts
}

/// Lower the same independent fields used for semantic identity into the
/// actual worker invocation. Preserve typed operands outside those fields.
fn normalize_native_execution_arguments(
    arguments: &mut Vec<Argument<ArgData>>,
    exact_outputs: bool,
) -> Result<()> {
    if arguments.iter().any(|arg| arg.flag_or_raw() == "--") {
        return Ok(());
    }
    let mut fields = Vec::new();
    arguments.retain(|argument| {
        if matches!(argument, Argument::Raw(_)) {
            return true;
        }
        let flag = argument.flag_or_raw();
        let value = match argument {
            Argument::WithValue(_, value, _) => Some(value.clone().into_arg_os_string()),
            _ => None,
        };
        // Exact output naming may carry explicit destinations and repeated
        // emission requests. Preserve their original spelling and order;
        // it does not prevent canonicalizing independent codegen and cfg fields.
        if !(exact_outputs && flag == "--emit")
            && super::rust_key_arguments::execution_field(flag, value.as_deref())
        {
            fields.push((flag.to_owned(), value));
            false
        } else {
            true
        }
    });
    let lowered = super::rust_key_arguments::normalize(&fields, None)
        .into_iter()
        .flat_map(|(flag, value)| std::iter::once(flag).chain(value));
    for arg in ArgsIter::new(lowered, ARGS) {
        arguments.push(arg?.normalize(NormalizedDisposition::Separated));
    }
    Ok(())
}

/// Keep typed scheduling operands distinct from similarly spelled raw
/// filenames and values of other options. The actual dependency pass has
/// validated these flags before the result key is constructed.
fn execution_parallelism_argument(argument: &Argument<ArgData>) -> bool {
    match argument.get_data() {
        Some(PassThrough(value))
            if matches!(
                argument.flag_str(),
                Some("-j" | "--jobs" | "--jobs-frontend" | "--jobs-backend" | "--jobs-linker")
            ) =>
        {
            value
                .to_str()
                .and_then(|value| value.parse::<usize>().ok())
                .is_some()
        }
        Some(Unstable(ArgAssignment { key: opt, value })) if option_is(opt, "threads") => value
            .as_deref()
            .and_then(|value| value.parse::<usize>().ok())
            .is_some(),
        _ => false,
    }
}

fn omit_dep_info_target(arguments: &[Argument<ArgData>]) -> bool {
    arguments
        .iter()
        .rev()
        .find_map(|argument| match argument.get_data() {
            Some(Unstable(ArgAssignment { key: opt, value }))
                if option_is(opt, "dep-info-omit-d-target") =>
            {
                Some(!matches!(
                    value.as_deref(),
                    Some("n" | "no" | "off" | "false")
                ))
            }
            _ => None,
        })
        .unwrap_or(false)
}

#[cfg(all(feature = "dist-client", target_os = "linux"))]
impl RustDelivery {
    fn new(parsed: &ParsedArguments, outputs: &[String], artifacts: bool) -> Result<Self> {
        let mut delivery = Self {
            dep_info: parsed
                .dep_info
                .as_ref()
                .map(|name| parsed.output_dir.join(name)),
            ..Self::default()
        };
        if !artifacts {
            return Ok(delivery);
        }
        let pretty = parsed
            .arguments
            .iter()
            .rev()
            .find_map(|arg| match arg {
                Argument::WithValue("--error-format", PassThrough(value), _) => {
                    Some(value == "pretty-json")
                }
                _ => None,
            })
            .unwrap_or(false);
        let append = |buffer: &mut Vec<u8>, path: &Path, emit: &str| -> Result<()> {
            #[derive(Serialize)]
            struct ArtifactMessage<'a> {
                #[serde(rename = "$message_type")]
                message_type: &'static str,
                artifact: std::borrow::Cow<'a, str>,
                emit: &'a str,
            }
            let message = ArtifactMessage {
                message_type: "artifact",
                artifact: path.to_string_lossy(),
                emit,
            };
            if pretty {
                serde_json::to_writer_pretty(&mut *buffer, &message)?;
            } else {
                serde_json::to_writer(&mut *buffer, &message)?;
            }
            buffer.push(b'\n');
            Ok(())
        };
        if let Some(dep_info) = &parsed.dep_info {
            append(
                &mut delivery.discovery,
                &parsed.output_dir.join(dep_info),
                "dep-info",
            )?;
        }
        for emit in ["metadata", "link"] {
            if !parsed.emit.contains(emit) {
                continue;
            }
            for name in outputs {
                if Path::new(name)
                    .extension()
                    .is_some_and(|ext| ext == "rmeta")
                    != (emit == "metadata")
                {
                    continue;
                }
                append(&mut delivery.success, &parsed.output_dir.join(name), emit)?;
            }
        }
        Ok(delivery)
    }
}

fn parse_native_profile(llvm_ir: &str) -> Result<String> {
    let marker = "\"target-cpu\"=\"";
    let start = llvm_ir
        .find(marker)
        .context("native probe LLVM IR did not contain target-cpu")?
        + marker.len();
    let cpu_end = llvm_ir[start..]
        .find('"')
        .context("native probe target-cpu was unterminated")?
        + start;
    let cpu = &llvm_ir[start..cpu_end];

    let feature_marker = "\"target-features\"=\"";
    let features = llvm_ir[cpu_end..]
        .find(feature_marker)
        .and_then(|offset| {
            let start = cpu_end + offset + feature_marker.len();
            llvm_ir[start..]
                .find('"')
                .map(|end| &llvm_ir[start..start + end])
        })
        .unwrap_or("");

    Ok(format!("{cpu}|{features}"))
}

fn parse_cfg_target_features(cfg: &str) -> BTreeSet<String> {
    cfg.lines()
        .filter_map(|line| {
            line.strip_prefix("target_feature=\"")
                .and_then(|feature| feature.strip_suffix('"'))
                .map(str::to_owned)
        })
        .collect()
}

fn explicit_native_feature_delta(
    native_features: &BTreeSet<String>,
    baseline_features: &BTreeSet<String>,
) -> String {
    native_features
        .iter()
        .map(|feature| format!("+{feature}"))
        .chain(
            baseline_features
                .difference(native_features)
                .map(|feature| format!("-{feature}")),
        )
        .collect::<Vec<_>>()
        .join(",")
}

fn native_profile_parts(profile: &str) -> Option<(&str, &str)> {
    let (cpu, features) = profile.split_once('|')?;
    (!cpu.is_empty()).then_some((cpu, features))
}

#[derive(Clone, Copy)]
enum CpuQueryKind {
    Profile,
    Features,
}

impl CompilerQuery<'_> {
    async fn run_rust<T: CommandCreatorSync>(
        &self,
        creator: &T,
        arguments: &[OsString],
        stdin: Option<&[u8]>,
        reuse: Reuse,
    ) -> Result<process::Output> {
        let prepared = super::rust_response::prepare(self.executable, arguments)?;
        trace!("rustc query: {:?}", prepared.args);
        self.run_checked(creator, prepared, stdin.map(<[u8]>::to_vec), reuse)
            .await
    }

    /// Reuse a parsed compiler fact, not the raw compiler output.
    /// Key the original arguments before creating any private response file.
    async fn parsed_fact<T, V>(
        &self,
        creator: &T,
        arguments: &[OsString],
        stdin: Option<&[u8]>,
        identity: Option<ContentId>,
        decode: impl FnOnce(&[u8]) -> Result<V> + Send + 'static,
    ) -> Result<V>
    where
        T: CommandCreatorSync,
        V: Serialize + serde::de::DeserializeOwned + Send + 'static,
    {
        #[cfg(all(
            feature = "dist-client",
            target_os = "linux",
            target_env = "gnu",
            any(target_arch = "x86_64", target_arch = "aarch64")
        ))]
        if let Some(identity) = identity
            && let Some(memo) = super::preparation::probe_memo()
        {
            let key = sccache_binary_codec::encoding().digest(
                b"rust-source-fact-v1",
                &(
                    identity,
                    self.executable,
                    super::invocation_argv0(self.executable.as_os_str()),
                    self.environment,
                    arguments,
                ),
            )?;
            let executable = self.executable.to_owned();
            let cwd = self.cwd.to_owned();
            let environment = self.environment.to_vec();
            let arguments = arguments.to_vec();
            let stdin = stdin.map(<[u8]>::to_vec);
            return super::preparation::blocking(self.pool, move || {
                memo.memo_value(key, || {
                    let prepared = super::rust_response::prepare(&executable, &arguments)?;
                    let output = crate::util::successful_output(super::compiler_query::run_sync(
                        &executable,
                        &cwd,
                        environment,
                        prepared.args.to_vec(),
                        stdin,
                        Reuse::CaptureOnly,
                    )?)?;
                    decode(&output.stdout)
                })
            })
            .await?;
        }
        let _ = identity;
        let output = self
            .run_rust(creator, arguments, stdin, Reuse::CaptureOnly)
            .await?;
        decode(&output.stdout)
    }

    async fn crate_name<T: CommandCreatorSync>(
        &self,
        creator: &T,
        arguments: &[Argument<ArgData>],
        stdin: Option<&[u8]>,
        identity: Option<ContentId>,
    ) -> Result<String> {
        let mut arguments = arguments
            .iter()
            .flat_map(Argument::iter_os_strings)
            .collect::<Vec<_>>();
        let position = arguments
            .iter()
            .position(|arg| arg == "--")
            .unwrap_or(arguments.len());
        arguments.insert(position, "--print=crate-name".into());
        self.parsed_fact(creator, &arguments, stdin, identity, |stdout| {
            let name = std::str::from_utf8(stdout)?.trim();
            anyhow::ensure!(!name.is_empty(), "rustc did not report a crate name");
            Ok(name.to_owned())
        })
        .await
    }

    /// A single compact catalog supplies built-in target membership and
    /// linker metadata. Crate names, custom target search paths, and sysroot
    /// overrides do not affect rustc's built-in definitions.
    pub(super) async fn builtin_target_catalog<T: CommandCreatorSync>(
        &self,
        creator: &T,
        compiler_identity: ContentId,
    ) -> Result<BTreeMap<String, super::rust_target::LinkTargetSpec>> {
        let environment = synthetic_query_environment(self.environment, false);
        let query = CompilerQuery {
            environment: &environment,
            ..*self
        };
        query
            .parsed_fact(
                creator,
                &[
                    "-Zunstable-options".into(),
                    "--print=all-target-specs-json".into(),
                ],
                None,
                Some(compiler_identity),
                |stdout| {
                    let catalog: BTreeMap<String, super::rust_target::LinkTargetSpec> =
                        serde_json::from_slice(stdout)?;
                    anyhow::ensure!(!catalog.is_empty(), "rustc reported no built-in targets");
                    Ok(catalog)
                },
            )
            .await
    }

    pub(super) async fn target_fact<T: CommandCreatorSync>(
        &self,
        creator: &T,
        arguments: &[OsString],
        stdin: Option<&[u8]>,
        builtin_identity: Option<ContentId>,
    ) -> Result<process::Output> {
        let environment = synthetic_query_environment(self.environment, builtin_identity.is_none());
        let query = CompilerQuery {
            environment: &environment,
            ..*self
        };
        query
            .run_rust(
                creator,
                arguments,
                stdin,
                builtin_identity.map_or(Reuse::Verified, Reuse::Immutable),
            )
            .await
    }

    async fn profile<T: CommandCreatorSync>(
        &self,
        creator: T,
        cpu: Option<&str>,
        identity: ContentId,
    ) -> Result<String> {
        parse_native_profile(
            &self
                .query(creator, cpu, identity, CpuQueryKind::Profile)
                .await?,
        )
    }

    async fn features<T: CommandCreatorSync>(
        &self,
        creator: T,
        cpu: Option<&str>,
        identity: ContentId,
    ) -> Result<BTreeSet<String>> {
        Ok(parse_cfg_target_features(
            &self
                .query(creator, cpu, identity, CpuQueryKind::Features)
                .await?,
        ))
    }

    async fn query<T: CommandCreatorSync>(
        &self,
        creator: T,
        cpu: Option<&str>,
        identity: ContentId,
        kind: CpuQueryKind,
    ) -> Result<String> {
        let (arguments, source): (&[&str], Option<&[u8]>) = match kind {
            CpuQueryKind::Profile => (
                &[
                    "-",
                    "--crate-name",
                    "sccache_native_probe",
                    "--crate-type",
                    "lib",
                    "--emit=llvm-ir=-",
                ],
                Some(
                    b"pub fn sccache_native_probe(x:u64)->u64{x.wrapping_mul(17).rotate_left(9)}\n",
                ),
            ),
            CpuQueryKind::Features => (&["--print", "cfg"], None),
        };
        let mut arguments = arguments.iter().map(OsString::from).collect::<Vec<_>>();
        if let Some(cpu) = cpu {
            arguments.extend(["-C".into(), format!("target-cpu={cpu}").into()]);
        }
        let output = self
            .run_checked(
                &creator,
                arguments,
                source.map(<[u8]>::to_vec),
                // The caller's CPU capabilities are stable for the lifetime
                // of the host-local daemon memo, including native queries.
                Reuse::Immutable(identity),
            )
            .await?;
        String::from_utf8(output.stdout).context("Rust CPU probe output was not UTF-8")
    }
}

fn installed_rust_libraries(sysroot: &Path) -> Result<Vec<PathBuf>> {
    let libs_path = sysroot.join(LIBS_DIR);
    let mut libs = fs::read_dir(&libs_path)
        .with_context(|| {
            format!(
                "Failed to list rustc sysroot: `{}`",
                crate::util::debug_display(&libs_path)
            )
        })?
        .filter_map(|e| {
            e.ok().and_then(|e| {
                e.file_type().ok().and_then(|t| {
                    let p = e.path();
                    if (t.is_file() || t.is_symlink() && p.is_file())
                        && p.extension().is_some_and(|e| e == DLL_EXTENSION)
                    {
                        Some(p)
                    } else {
                        None
                    }
                })
            })
        })
        .collect::<Vec<_>>();
    libs.sort();
    Ok(libs)
}

#[cfg(all(
    feature = "dist-client",
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
fn native_rust_compiler_files(
    executable: &Path,
    sysroot: &Path,
    cwd: &Path,
    environment: &[(OsString, OsString)],
) -> Result<Vec<PathBuf>> {
    let root = sysroot.canonicalize()?;
    let compiler = executable.canonicalize()?;
    let mut selected = vec![compiler.clone()];
    selected.extend(
        super::c_toolchain::selected_compiler_libraries(executable, environment, cwd, Some(&root))?
            .into_iter()
            .filter(|path| path != &compiler),
    );
    Ok(selected)
}

impl Rust {
    #[cfg(all(
        feature = "dist-client",
        target_os = "linux",
        target_env = "gnu",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    pub(super) fn from_installation(
        executable: PathBuf,
        sysroot: PathBuf,
        version: String,
    ) -> Result<Self> {
        let host = version
            .lines()
            .find_map(|line| line.strip_prefix("host: "))
            .context("managed compiler metadata has no host triple")?
            .to_owned();
        Ok(Self {
            executable,
            host,
            version,
            sysroot,
            compiler_shlibs_digests: Vec::new(),
        })
    }

    /// Construct a resolved Rust compiler. Native results resolve their actual
    /// loaded compiler libraries per invocation; other discovery uses its
    /// installed toolchain inventory.
    pub async fn new(
        executable: PathBuf,
        sysroot: PathBuf,
        rustc_verbose_version: &str,
        discovery: CompilerDiscovery,
        pool: tokio::runtime::Handle,
    ) -> Result<Self> {
        // Taken from Cargo
        let host = rustc_verbose_version
            .lines()
            .find(|l| l.starts_with("host: "))
            .map(|l| &l[6..])
            .context("rustc verbose version didn't have a line for `host:`")?
            .to_string();

        #[cfg(all(
            feature = "dist-client",
            target_os = "linux",
            any(target_arch = "x86_64", target_arch = "aarch64")
        ))]
        let native_identity = discovery.native_digests.is_some();
        #[cfg(not(all(
            feature = "dist-client",
            target_os = "linux",
            any(target_arch = "x86_64", target_arch = "aarch64")
        )))]
        let native_identity = false;
        let mut libs = if native_identity {
            Vec::new()
        } else {
            installed_rust_libraries(&sysroot)?
        };
        if !native_identity {
            libs.push(executable.clone());
        }
        let digests = discovery.hash_toolchain_files(&libs, &pool).await?;
        Ok(Self {
            executable,
            host,
            version: rustc_verbose_version.to_string(),
            sysroot,
            compiler_shlibs_digests: digests,
        })
    }
}

impl<T> Compiler<T> for Rust
where
    T: CommandCreatorSync,
{
    fn kind(&self) -> CompilerKind {
        CompilerKind::Rust
    }
    /// Parse `arguments` as rustc command-line arguments, determine if
    /// we can cache the result of compilation. This is only intended to
    /// cover a subset of rustc invocations, primarily focused on those
    /// that will occur when cargo invokes rustc.
    ///
    /// Caveats:
    /// * We require --emit.
    /// * We only support `link` and `dep-info` in --emit (and don't support *just* 'dep-info')
    /// * We require `--out-dir`.
    ///
    /// Native invocations use compiler-derived output discovery. Unstable permission selects only the split-link execution strategy.
    fn parse_arguments(
        &self,
        arguments: &[OsString],
        cwd: &Path,
        env_vars: &[(OsString, OsString)],
    ) -> CompilerArguments<Box<dyn CompilerHasher<T> + 'static>> {
        let native_link_policy = if cfg!(all(target_os = "linux", feature = "dist-client")) {
            native_unstable_permission(&self.version, env_vars)
        } else {
            NativeLinkPolicy::Unsupported
        };
        match parse_arguments(
            clippy_compiler_arguments(&self.executable, arguments),
            cwd,
            native_link_policy,
        ) {
            CompilerArguments::Ok(args)
                if !clippy_metadata_contract(&self.executable, &args.arguments) =>
            {
                cannot_cache!(
                    "native Clippy driver and metadata operand must be selected together"
                );
            }
            CompilerArguments::Ok(args) => CompilerArguments::Ok(Box::new(RustHasher {
                executable: self.executable.clone(), // if rustup exists, this must already contain the true resolved compiler path
                host: self.host.clone(),
                version: self.version.clone(),
                sysroot: self.sysroot.clone(),
                compiler_shlibs_digests: self.compiler_shlibs_digests.clone(),

                parsed_args: args,
                stdin: None,
                native_profile: None,
            })),
            CompilerArguments::NotCompilation => CompilerArguments::NotCompilation,
            CompilerArguments::CannotCache(why, extra_info) => {
                CompilerArguments::CannotCache(why, extra_info)
            }
        }
    }

    fn box_clone(&self) -> Box<dyn Compiler<T>> {
        Box::new((*self).clone())
    }
}

impl<T> CompilerProxy<T> for RustupProxy
where
    T: CommandCreatorSync,
{
    fn resolve_proxied_executable(
        &self,
        mut creator: T,
        cwd: PathBuf,
        env: &[(OsString, OsString)],
    ) -> Pin<Box<dyn Future<Output = Result<(PathBuf, SystemTime)>> + Send>> {
        let mut child = creator.new_command_sync(&self.proxy_executable);
        child
            .current_dir(&cwd)
            .env_clear()
            .envs(env.to_vec())
            .args(&["which", "rustc"]);

        Box::pin(async move {
            let output = run_input_output(child, None)
                .await
                .context("Failed to execute rustup which rustc")?;

            let stdout = String::from_utf8(output.stdout)
                .context("Failed to parse output of rustup which rustc")?;

            let proxied_compiler = PathBuf::from(stdout.trim());
            trace!(
                "proxy: rustup which rustc produced: {}",
                crate::util::debug_display(&proxied_compiler)
            );
            // TODO: Delegate FS access to a thread pool if possible
            let attr = fs::metadata(proxied_compiler.as_path())
                .context("Failed to obtain metadata of the resolved, true rustc")?;

            if attr.is_file() {
                attr.modified()
                    .context("Failed to read the resolved rustc modification time")
            } else {
                Err(anyhow!(
                    "proxy: rustup resolved compiler is not of type file"
                ))
            }
            .map(move |mtime| (proxied_compiler, mtime))
        })
    }

    fn box_clone(&self) -> Box<dyn CompilerProxy<T>> {
        Box::new((*self).clone())
    }
}

impl RustupProxy {
    pub fn new<P>(proxy_executable: P) -> Self
    where
        P: AsRef<Path>,
    {
        let proxy_executable = proxy_executable.as_ref().to_owned();
        Self { proxy_executable }
    }

    pub async fn find_proxy_executable<T>(
        compiler_executable: &Path,
        proxy_name: &str,
        mut creator: T,
        cwd: &Path,
        env: &[(OsString, OsString)],
    ) -> Result<Result<Option<Self>>>
    where
        T: CommandCreatorSync,
    {
        enum ProxyPath {
            Candidate(PathBuf),
            ToBeDiscovered,
            None,
        }

        // verification if rustc is a proxy or not
        //
        // the process is multistaged
        //
        // if it is determined that rustc is a proxy,
        // then check if there is a rustup binary next to rustc
        // if not then check if which() knows about a rustup and use that.
        //
        // The produced candidate is then tested if it is a rustup.
        //
        //
        // The test for rustc being a proxy or not is done as follows
        // and follow firefox rustc detection closely:
        //
        // https://searchfox.org/mozilla-central/rev/c79c0d65a183d9d38676855f455a5c6a7f7dadd3/build/moz.configure/rust.configure#23-80
        //
        // which boils down to
        //
        // `rustc +stable` returns retcode 0 if it is the rustup proxy
        // `rustc +stable` returns retcode 1 (!=0) if it is installed via i.e. rpm packages

        // verify rustc is proxy
        let mut child = creator.new_command_sync(compiler_executable);
        child
            .current_dir(cwd)
            .env_clear()
            .envs(env.to_vec())
            .args(&["+stable"]);
        let state = run_input_output(child, None).await.map(move |output| {
            if output.status.success() {
                trace!("proxy: Found a compiler proxy managed by rustup");
                ProxyPath::ToBeDiscovered
            } else {
                trace!("proxy: Found a regular compiler");
                ProxyPath::None
            }
        });

        let state = match state {
            Ok(candidate @ ProxyPath::Candidate(_)) => Ok(candidate),
            Ok(ProxyPath::ToBeDiscovered) => {
                // simple check: is there a rustup in the same parent dir as rustc?
                // that would be the preferred one
                Ok(compiler_executable.parent().map(Path::to_owned).map_or(
                    ProxyPath::ToBeDiscovered,
                    |parent| {
                        let proxy_candidate = parent
                            .join(proxy_name)
                            .with_extension(std::env::consts::EXE_EXTENSION);
                        if proxy_candidate.exists() {
                            trace!(
                                "proxy: Found a compiler proxy at {}",
                                proxy_candidate.display()
                            );
                            ProxyPath::Candidate(proxy_candidate)
                        } else {
                            ProxyPath::ToBeDiscovered
                        }
                    },
                ))
            }
            x => x,
        };
        let state = match state {
            Ok(ProxyPath::ToBeDiscovered) => {
                // still no rustup found, use which crate to find one
                let paths = env
                    .iter()
                    .find(|(key, _)| key == "PATH")
                    .map(|(_, value)| value);
                match which::which_in(proxy_name, paths, cwd) {
                    Ok(proxy_candidate) => {
                        warn!(
                            "proxy: rustup found, but not where it was expected (next to rustc {})",
                            compiler_executable.display()
                        );
                        Ok(ProxyPath::Candidate(proxy_candidate))
                    }
                    Err(e) => {
                        trace!("proxy: rustup is not present: {e}");
                        Ok(ProxyPath::ToBeDiscovered)
                    }
                }
            }
            x => x,
        };

        match state {
            Err(e) => Err(e),
            Ok(ProxyPath::ToBeDiscovered) => Ok(Err(anyhow!(
                "Failed to discover a rustup executable, but rustc behaves like a proxy"
            ))),
            Ok(ProxyPath::None) => Ok(Ok(None)),
            Ok(ProxyPath::Candidate(proxy_executable)) => {
                // verify the candidate is a rustup
                let mut child = creator.new_command_sync(&proxy_executable);
                child
                    .current_dir(cwd)
                    .env_clear()
                    .envs(env.to_vec())
                    .args(&["--version"]);
                let rustup_candidate_check = run_input_output(child, None).await?;

                let stdout = String::from_utf8(rustup_candidate_check.stdout)
                    .map_err(|_e| anyhow!("Response of `rustup --version` is not valid UTF-8"))?;
                Ok(if stdout.trim().starts_with("rustup ") {
                    trace!("PROXY rustup --version produced: {stdout}");
                    Ok(Some(Self::new(&proxy_executable)))
                } else {
                    Err(anyhow!("Unexpected output or `rustup --version`"))
                })
            }
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
struct ArgCrateTypes {
    rlib: bool,
    staticlib: bool,
    cdylib: bool,
    others: HashSet<String>,
}
impl FromArg for ArgCrateTypes {
    fn process(arg: OsString) -> ArgParseResult<Self> {
        let arg = String::process(arg)?;
        let mut crate_types = Self {
            rlib: false,
            staticlib: false,
            cdylib: false,
            others: HashSet::new(),
        };
        for ty in arg.split(',') {
            match ty {
                // It is assumed that "lib" always refers to "rlib", which
                // is true right now but may not be in the future
                "lib" | "rlib" => crate_types.rlib = true,
                "staticlib" => crate_types.staticlib = true,
                "cdylib" => crate_types.cdylib = true,
                other => {
                    crate_types.others.insert(other.to_owned());
                }
            }
        }
        Ok(crate_types)
    }
}
impl ArgCrateTypes {
    fn into_canonical_arg(self) -> String {
        let Self {
            rlib,
            staticlib,
            cdylib,
            others,
        } = self;
        let mut types: Vec<_> = others
            .iter()
            .map(String::as_str)
            .chain(if rlib { Some("rlib") } else { None })
            .chain(if staticlib { Some("staticlib") } else { None })
            .chain(if cdylib { Some("cdylib") } else { None })
            .collect();
        types.sort_unstable();
        types.join(",")
    }
}

impl IntoArg for ArgCrateTypes {
    fn into_arg_os_string(self) -> OsString {
        self.into_canonical_arg().into()
    }

    fn into_arg_string(self, _transformer: PathTransformerFn<'_>) -> ArgToStringResult {
        Ok(self.into_canonical_arg())
    }
}

#[derive(Clone, Debug, PartialEq)]
struct ArgLinkPath {
    kind: String,
    path: PathBuf,
}

impl FromArg for ArgLinkPath {
    fn process(arg: OsString) -> ArgParseResult<Self> {
        let ArgAssignment { key, value } = ArgAssignment::<PathBuf>::process(arg)?;
        Ok(match value {
            Some(path) => Self { kind: key, path },
            // Without a kind rustc searches all library kinds.
            None => Self {
                kind: "all".to_owned(),
                path: PathBuf::from(key),
            },
        })
    }
}

impl IntoArg for ArgLinkPath {
    fn into_arg_os_string(self) -> OsString {
        ArgAssignment {
            key: self.kind,
            value: Some(self.path),
        }
        .into_arg_os_string()
    }

    fn into_arg_string(self, transformer: PathTransformerFn<'_>) -> ArgToStringResult {
        ArgAssignment {
            key: self.kind,
            value: Some(self.path),
        }
        .into_arg_string(transformer)
    }
}

#[derive(Clone, Debug, PartialEq)]
enum ArgTarget {
    Name(String),
    Path(PathBuf),
}
impl FromArg for ArgTarget {
    fn process(arg: OsString) -> ArgParseResult<Self> {
        // Is it obviously a json file path?
        if arg.as_encoded_bytes().ends_with(b".json") {
            return Ok(Self::Path(arg.into()));
        }
        // rustc interprets only a .json suffix as an explicit path. Other
        // names use its built-in-first target search, including custom names.
        Ok(Self::Name(
            arg.into_string().map_err(ArgParseError::InvalidUnicode)?,
        ))
    }
}
impl IntoArg for ArgTarget {
    fn into_arg_os_string(self) -> OsString {
        match self {
            Self::Name(s) => s.into(),
            Self::Path(p) => p.into(),
        }
    }
    fn into_arg_string(self, transformer: PathTransformerFn<'_>) -> ArgToStringResult {
        Ok(match self {
            Self::Name(s) => s,
            Self::Path(p) => p.into_arg_string(transformer)?,
        })
    }
}

ArgData! {
    Stdin,
    OutputFile(PathBuf),
    Sysroot(PathBuf),
    ClippyMetadata(PathBuf),
    NotCompilationFlag,
    NotCompilation(OsString),
    LinkLibrary(ArgAssignment<String>),
    LinkPath(ArgLinkPath),
    Emit(String),
    Extern(ArgAssignment<PathBuf>),
    Color(String),
    Json(String),
    CrateName(String),
    CrateType(ArgCrateTypes),
    OutDir(PathBuf),
    CodeGen(ArgAssignment<String>),
    PassThrough(OsString),
    Target(ArgTarget),
    Unstable(ArgAssignment<String>),
}

use self::ArgData::{
    ClippyMetadata, CodeGen, Color, CrateName, CrateType, Emit, Extern, Json, LinkLibrary,
    LinkPath, NotCompilation, NotCompilationFlag, OutDir, OutputFile, PassThrough, Stdin, Sysroot,
    Target, Unstable,
};

#[cfg(all(feature = "dist-client", target_os = "linux"))]
use super::DiscoveryIntent;
use super::NativeEligibility;
use super::rust_key_arguments::option_is;

// These are taken from https://github.com/rust-lang/rust/blob/b671c32ddc8c36d50866428d83b7716233356721/src/librustc/session/config.rs#L1186
static ARGS: &[ArgInfo<ArgData>] = &[
    flag!("-", Stdin),
    take_arg!("--allow", OsString, CanBeSeparated(b'='), PassThrough),
    take_arg!("--cap-lints", OsString, CanBeSeparated(b'='), PassThrough),
    take_arg!("--cfg", OsString, CanBeSeparated(b'='), PassThrough),
    take_arg!("--check-cfg", OsString, CanBeSeparated(b'='), PassThrough),
    take_arg!(
        "--codegen",
        ArgAssignment<String>,
        CanBeSeparated(b'='),
        CodeGen
    ),
    take_arg!("--color", String, CanBeSeparated(b'='), Color),
    take_arg!("--crate-name", String, CanBeSeparated(b'='), CrateName),
    take_arg!(
        "--crate-type",
        ArgCrateTypes,
        CanBeSeparated(b'='),
        CrateType
    ),
    take_arg!("--deny", OsString, CanBeSeparated(b'='), PassThrough),
    take_arg!(
        "--diagnostic-width",
        OsString,
        CanBeSeparated(b'='),
        PassThrough
    ),
    take_arg!("--edition", OsString, CanBeSeparated(b'='), PassThrough),
    take_arg!("--emit", String, CanBeSeparated(b'='), Emit),
    take_arg!(
        "--error-format",
        OsString,
        CanBeSeparated(b'='),
        PassThrough
    ),
    take_arg!("--explain", OsString, CanBeSeparated(b'='), NotCompilation),
    take_arg!(
        "--extern",
        ArgAssignment<PathBuf>,
        CanBeSeparated(b'='),
        Extern
    ),
    take_arg!("--forbid", OsString, CanBeSeparated(b'='), PassThrough),
    take_arg!("--force-warn", OsString, CanBeSeparated(b'='), PassThrough),
    flag!("--help", NotCompilationFlag),
    take_arg!("--jobs", OsString, CanBeSeparated(b'='), PassThrough),
    take_arg!(
        "--jobs-backend",
        OsString,
        CanBeSeparated(b'='),
        PassThrough
    ),
    take_arg!(
        "--jobs-frontend",
        OsString,
        CanBeSeparated(b'='),
        PassThrough
    ),
    take_arg!("--jobs-linker", OsString, CanBeSeparated(b'='), PassThrough),
    take_arg!("--json", String, CanBeSeparated(b'='), Json),
    take_arg!("--out-dir", PathBuf, CanBeSeparated(b'='), OutDir),
    take_arg!("--pretty", OsString, CanBeSeparated(b'='), NotCompilation),
    take_arg!("--print", OsString, CanBeSeparated(b'='), NotCompilation),
    take_arg!(
        "--remap-path-prefix",
        OsString,
        CanBeSeparated(b'='),
        PassThrough
    ),
    take_arg!(
        "--remap-path-scope",
        OsString,
        CanBeSeparated(b'='),
        PassThrough
    ),
    take_arg!(
        "--sccache-clippy-metadata",
        PathBuf,
        CanBeSeparated(b'='),
        ClippyMetadata
    ),
    take_arg!("--sysroot", PathBuf, CanBeSeparated(b'='), Sysroot),
    take_arg!("--target", ArgTarget, CanBeSeparated(b'='), Target),
    take_arg!("--unpretty", OsString, CanBeSeparated(b'='), NotCompilation),
    flag!("--version", NotCompilationFlag),
    take_arg!("--warn", OsString, CanBeSeparated(b'='), PassThrough),
    take_arg!("-A", OsString, CanBeSeparated, PassThrough),
    take_arg!("-C", ArgAssignment<String>, CanBeSeparated, CodeGen),
    take_arg!("-D", OsString, CanBeSeparated, PassThrough),
    take_arg!("-F", OsString, CanBeSeparated, PassThrough),
    take_arg!("-L", ArgLinkPath, CanBeSeparated, LinkPath),
    flag!("-V", NotCompilationFlag),
    flag!("-Vv", NotCompilationFlag),
    take_arg!("-W", OsString, CanBeSeparated, PassThrough),
    take_arg!("-Z", ArgAssignment<String>, CanBeSeparated, Unstable),
    flag!("-h", NotCompilationFlag),
    take_arg!("-j", OsString, CanBeSeparated, PassThrough),
    take_arg!("-l", ArgAssignment<String>, CanBeSeparated, LinkLibrary),
    take_arg!("-o", PathBuf, CanBeSeparated, OutputFile),
    flag!("-vV", NotCompilationFlag),
];

#[derive(Clone, Copy, PartialEq, Eq)]
enum NativeLinkPolicy<'a> {
    Unsupported,
    Whole,
    Split,
    Named(&'a str),
}

impl NativeLinkPolicy<'_> {
    fn allows(self, crate_name: Option<&str>) -> bool {
        match self {
            Self::Unsupported | Self::Whole => false,
            Self::Split => true,
            Self::Named(names) => crate_name.is_some_and(|name| {
                !name.is_empty() && names.split(',').any(|allowed| allowed == name)
            }),
        }
    }
}

/// Recognize source-free planner queries whose operands cannot load
/// caller files or execute caller extensions. All other queries keep
/// their original environment and use the ordinary filesystem witness.
#[cfg(all(
    feature = "dist-client",
    target_os = "linux",
    target_env = "gnu",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
pub(super) fn closed_planner_query(arguments: &[OsString], targets: &BTreeSet<String>) -> bool {
    let mut print = None;
    for argument in ArgsIter::new(arguments.iter().cloned(), ARGS).with_double_dashes() {
        let Ok(argument) = argument else {
            return false;
        };
        let flag = argument.flag_str();
        match argument.get_data() {
            Some(NotCompilation(value)) if flag == Some("--print") => {
                if print.replace(value.clone()).is_some()
                    || !matches!(value.to_str(), Some("cfg" | "file-names"))
                {
                    return false;
                }
            }
            Some(Target(ArgTarget::Name(target))) if targets.contains(target) => {}
            Some(Stdin | CrateName(_) | CrateType(_)) => {}
            Some(PassThrough(_))
                if matches!(
                    flag,
                    Some(
                        "--cfg"
                            | "--check-cfg"
                            | "--edition"
                            | "--allow"
                            | "--warn"
                            | "--deny"
                            | "--forbid"
                            | "--force-warn"
                            | "--cap-lints"
                            | "-A"
                            | "-W"
                            | "-D"
                            | "-F"
                    )
                ) => {}
            Some(CodeGen(ArgAssignment { key, .. })) if closed_codegen_option(key) => {}
            Some(Unstable(ArgAssignment { key, .. }))
                if matches!(
                    key.replace('_', "-").as_str(),
                    "unstable-options"
                        | "sanitizer"
                        | "panic-abort-tests"
                        | "threads"
                        | "share-generics"
                        | "macro-backtrace"
                ) => {}
            None if matches!(
                argument.flag_or_raw().to_str(),
                Some("--test" | "-O" | "-g")
            ) => {}
            _ => return false,
        }
    }
    print.is_some()
}

#[cfg(all(
    feature = "dist-client",
    target_os = "linux",
    target_env = "gnu",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
fn closed_codegen_option(key: &str) -> bool {
    matches!(
        key.replace('_', "-").as_str(),
        "code-model"
            | "codegen-units"
            | "debug-assertions"
            | "debuginfo"
            | "default-linker-libraries"
            | "dwarf-version"
            | "embed-bitcode"
            | "embed-metadata"
            | "extra-filename"
            | "force-frame-pointers"
            | "force-unwind-tables"
            | "instrument-coverage"
            | "jump-tables"
            | "link-dead-code"
            | "linker-flavor"
            | "linker-features"
            | "lto"
            | "no-prepopulate-passes"
            | "no-redzone"
            | "no-vectorize-loops"
            | "no-vectorize-slp"
            | "opt-level"
            | "overflow-checks"
            | "panic"
            | "prefer-dynamic"
            | "relocation-model"
            | "relro-level"
            | "rpath"
            | "split-debuginfo"
            | "strip"
            | "symbol-mangling-version"
            | "target-cpu"
            | "target-feature"
            | "unsafe-allow-abi-mismatch"
    )
}

#[cfg(all(
    test,
    feature = "dist-client",
    target_os = "linux",
    target_env = "gnu",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
#[test]
fn planner_metadata_queries_distinguish_immutable_and_caller_inputs() {
    let targets = BTreeSet::from(["aarch64-unknown-linux-gnu".to_owned()]);
    let closed = |args: &[&str]| {
        closed_planner_query(
            &args.iter().copied().map(OsString::from).collect::<Vec<_>>(),
            &targets,
        )
    };
    assert!(closed(&["--print", "cfg"]));
    assert!(closed(&[
        "--cfg",
        "seed",
        "-Ctarget-cpu=native",
        "--print=cfg"
    ]));
    assert!(closed(&[
        "-C",
        "opt-level=3",
        "--print=file-names",
        "--crate-name",
        "probe",
        "--crate-type",
        "rlib",
        "-Cextra-filename=-tag",
        "--target",
        "aarch64-unknown-linux-gnu",
        "-"
    ]));
    for args in [
        &["--print=cfg", "--target", "custom.json"][..],
        &["--print=cfg", "--target", "unqualified-target"][..],
        &["--print=cfg", "-Zcodegen-backend=./backend.so"][..],
        &["--print=cfg", "-Cprofile-use=./profile"][..],
        &["--print=cfg", "--sysroot", "/other"][..],
        &["--print=cfg", "caller.rs"][..],
        &["--print=file-names", "@args"][..],
        &["--print=cfg", "--print=target-libdir"][..],
    ] {
        assert!(!closed(args), "{args:?}");
    }
}

#[expect(
    clippy::too_many_lines,
    reason = "single-pass argument parser keeps interdependent flag state and ordering visible; splitting would require a state bag threaded through helpers"
)]
fn parse_arguments(
    arguments: &[OsString],
    cwd: &Path,
    native_link_policy: NativeLinkPolicy<'_>,
) -> CompilerArguments<ParsedArguments> {
    let mut args = vec![];

    let mut emit: Option<HashSet<String>> = None;
    let mut input = None;
    let mut output_dir = None;
    let mut output_file: Option<PathBuf> = None;
    let mut explicit_emits = false;
    let mut explicit_sysroot = false;
    let mut clippy_metadata = false;
    let mut crate_name = None;
    let mut crate_types = CrateTypes {
        rlib: false,
        staticlib: false,
        cdylib: false,
    };
    let mut other_crate_types = HashSet::new();
    let mut test_harness = false;
    let mut target_name: Option<String> = None;
    let mut has_opaque_linker_args = false;
    let mut extra_filename = None;
    let mut externs = vec![];
    let mut crate_link_paths = vec![];
    let mut native_libraries = NativeLibraries::default();
    let mut static_link_paths: Vec<PathBuf> = vec![];
    let mut color_mode = ColorMode::Auto;
    let mut has_json = false;
    let mut gcno = false;
    let mut incremental = IncrementalMode::Disabled;
    let mut target_json = None;

    // Custom iterator to expand `@` arguments which stand for reading a file
    // and interpreting it as a list of more arguments.
    let it = try_or_cannot_cache!(
        super::rust_response::expand(arguments, cwd),
        "Rust response file"
    )
    .into_iter();
    let parsed: Vec<_> = ArgsIter::new(it, ARGS).collect();
    // Cargo commonly puts the stdin input before --print=file-names.
    // Query classification must not depend on the order of otherwise
    // unsupported compilation options. Parse rather than scan strings:
    // "--print" can itself be the value of another argument.
    if parsed.iter().any(|arg| {
        arg.as_ref()
            .is_ok_and(|arg| matches!(arg.get_data(), Some(NotCompilationFlag | NotCompilation(_))))
    }) {
        return CompilerArguments::NotCompilation;
    }

    for arg in parsed {
        let arg = try_or_cannot_cache!(arg, "argument parse");
        match arg.get_data() {
            Some(Sysroot(_)) => explicit_sysroot = true,
            Some(ClippyMetadata(path)) => {
                if std::mem::replace(&mut clippy_metadata, true) || path.as_os_str().is_empty() {
                    cannot_cache!("invalid native Clippy metadata input");
                }
            }

            Some(Stdin) => {
                if input.replace("-".into()).is_some() {
                    cannot_cache!("multiple input files");
                }
            }
            Some(NotCompilationFlag | NotCompilation(_)) => {
                return CompilerArguments::NotCompilation;
            }
            Some(LinkLibrary(ArgAssignment { key, value })) => match value {
                Some(name) => native_libraries.push(Some(key), name),
                None => native_libraries.push(None, key),
            },
            Some(LinkPath(ArgLinkPath { kind, path })) => {
                // "crate" is not typically necessary as cargo will normally
                // emit explicit --extern arguments
                if kind == "crate" || kind == "dependency" || kind == "all" {
                    crate_link_paths.push(cwd.join(path));
                }
                if kind == "native" || kind == "all" {
                    static_link_paths.push(path.clone());
                }
            }
            Some(Emit(value)) => {
                explicit_emits |= value.contains('=');
                emit.get_or_insert_with(HashSet::new)
                    .extend(value.split(',').map(|item| {
                        item.split_once('=')
                            .map_or(item, |(kind, _)| kind)
                            .to_owned()
                    }));
            }
            Some(CrateType(ArgCrateTypes {
                rlib,
                staticlib,
                cdylib,
                others,
            })) => {
                other_crate_types.extend(others.iter().cloned());
                crate_types.rlib |= rlib;
                crate_types.staticlib |= staticlib;
                crate_types.cdylib |= cdylib;
            }
            Some(CrateName(value)) => crate_name = Some(value.clone()),
            Some(OutDir(value)) => output_dir = Some(value.clone()),
            Some(OutputFile(value)) => output_file = Some(value.clone()),
            Some(Extern(ArgAssignment {
                value: Some(path), ..
            })) => externs.push(path.clone()),
            Some(Extern(ArgAssignment { value: None, .. })) => {}
            Some(CodeGen(ArgAssignment { key: opt, value })) => {
                match (opt.replace('_', "-").as_str(), value) {
                    ("extra-filename", Some(value)) => extra_filename = Some(value.to_owned()),
                    ("extra-filename", None) => cannot_cache!("extra-filename"),
                    ("linker" | "link-arg" | "link-args", _) => {
                        has_opaque_linker_args = true;
                    }
                    ("incremental", Some(path))
                        if cfg!(all(feature = "dist-client", target_os = "linux"))
                            && !path.is_empty() =>
                    {
                        // Discovery must never create caller-owned incremental
                        // state. The worker selects its own private session.
                        incremental = IncrementalMode::WorkerPrivate;
                        continue;
                    }
                    ("incremental", _) => cannot_cache!("unsupported incremental invocation"),
                    (_, _) => (),
                }
            }
            Some(Unstable(ArgAssignment { key: opt, value })) => match value.as_deref() {
                value if option_is(opt, "packed-bundled-libs") => {
                    native_libraries.packed = !matches!(value, Some("n" | "no" | "off" | "false"));
                }
                value if option_is(opt, "link-directives") => {
                    native_libraries.source_directives =
                        !matches!(value, Some("n" | "no" | "off" | "false"));
                }
                _ if option_is(opt, "no-link") || option_is(opt, "link-only") => {
                    // An explicit stage invocation has a different output
                    // contract from an ordinary --emit=link compilation.
                    cannot_cache!("explicit Rust link stage", opt.clone());
                }
                Some("y" | "yes" | "on") | None if opt == "profile" => {
                    gcno = true;
                }
                _ => (),
            },
            Some(Color(value)) => {
                // We'll just assume the last specified value wins.
                color_mode = match value.as_ref() {
                    "always" => ColorMode::On,
                    "never" => ColorMode::Off,
                    _ => ColorMode::Auto,
                };
            }
            Some(Json(_)) => {
                has_json = true;
            }
            Some(PassThrough(value)) => {
                if arg.flag_str() == Some("--error-format")
                    && matches!(value.to_str(), Some("json" | "pretty-json"))
                {
                    has_json = true;
                }
            }
            Some(Target(target)) => match target {
                ArgTarget::Path(json_path) => {
                    target_json = Some(json_path.to_owned());
                    target_name = None;
                }
                ArgTarget::Name(name) => {
                    target_json = None;
                    target_name = Some(name.clone());
                }
            },
            None => {
                match arg {
                    Argument::Raw(ref val) => {
                        if input.is_some() {
                            // Can't cache compilations with multiple inputs.
                            cannot_cache!(
                                "multiple input files",
                                format!("prev = {input:?}, next = {arg:?}")
                            );
                        }
                        input = Some(val.clone());
                    }
                    Argument::UnknownFlag(ref flag) => {
                        test_harness |= flag == "--test";
                    }
                    _ => {
                        cannot_cache!("unexpected Rust argument variant", format!("{arg:?}"));
                    }
                }
            }
        }
        // We'll drop --color arguments, we're going to pass --color=always and the client will
        // strip colors if necessary.
        match arg.get_data() {
            Some(Color(_)) => {}
            _ => args.push(arg.normalize(NormalizedDisposition::Separated)),
        }
    }

    // Unwrap required values.
    macro_rules! req {
        ($x:ident) => {
            let Some($x) = $x else {
                debug!("Can't cache compilation, missing `{}`", stringify!($x));
                cannot_cache!(concat!("missing ", stringify!($x)));
            };
        };
    }
    req!(input);
    drop(input);
    let implicit_crate_type = !test_harness
        && !crate_types.rlib
        && !crate_types.staticlib
        && !crate_types.cdylib
        && other_crate_types.is_empty();
    let native_split = native_link_policy.allows(crate_name.as_deref());
    let native = native_link_policy != NativeLinkPolicy::Unsupported;
    if explicit_sysroot && !native {
        cannot_cache!("unsupported compiler option", "--sysroot".to_owned());
    }
    let mut exact_outputs = (native && implicit_crate_type)
        || output_file.is_some()
        || explicit_emits
        || explicit_sysroot
        || output_dir.is_none()
        || crate_name.is_none()
        || emit.as_ref().is_none_or(|kinds| {
            kinds
                .iter()
                .any(|kind| !ALLOWED_EMIT.contains(kind.as_str()))
                || !kinds.contains("link") && !kinds.contains("metadata")
        });
    if !native {
        if output_file.is_some() {
            cannot_cache!("unsupported compiler option", "-o".to_owned());
        }
        if output_dir.is_none() {
            cannot_cache!("missing output_dir");
        }
        if crate_name.is_none() {
            cannot_cache!("missing crate_name");
        }
        if emit.is_none() {
            cannot_cache!("missing emit");
        }
        if explicit_emits
            || emit.as_ref().is_some_and(|kinds| {
                kinds
                    .iter()
                    .any(|kind| !ALLOWED_EMIT.contains(kind.as_str()))
            })
        {
            cannot_cache!("unsupported --emit");
        }
        if emit.as_ref().is_some_and(|kinds| {
            !kinds.is_empty() && !kinds.contains("link") && !kinds.contains("metadata")
        }) {
            return CompilerArguments::NotCompilation;
        }
    }
    let output_dir = output_dir.unwrap_or_else(|| PathBuf::from("."));
    let emit = emit.unwrap_or_else(|| HashSet::from(["link".to_owned()]));
    // An implicit crate name is discovered by rustc before hashing.
    let crate_name = crate_name.unwrap_or_default();
    let metadata_only = emit.contains("metadata") && !emit.contains("link");
    // -Zno-link is a tracked rustc option. Every linked artifact in the
    // native split-link pipeline is produced by the same codegen contract,
    // including Rust metadata-bearing outputs. Consumers receive the actual
    // generated crate identity; no unsplit artifact is substituted.
    let native_leaf = test_harness
        || implicit_crate_type
        || crate_types.staticlib
        || crate_types.cdylib
        || other_crate_types
            .iter()
            .any(|kind| matches!(kind.as_str(), "bin" | "dylib" | "proc-macro"));
    let split_link = native_leaf && emit.contains("link") && !metadata_only && native_split;
    // The target's own component linker is already part of the selected
    // immutable Rust toolchain, so it needs no external driver planning.
    let bundled_component_link = target_name.as_deref() == Some("wasm32-wasip2")
        && crate_types.cdylib
        && !crate_types.rlib
        && !crate_types.staticlib
        && !has_opaque_linker_args
        && other_crate_types.is_empty()
        && !test_harness;
    let full_link =
        native_leaf && emit.contains("link") && native && !native_split && !bundled_component_link;
    exact_outputs |= full_link;
    if emit.contains("link") && !split_link && !full_link {
        // General linked Rust artifacts remain non-cacheable: their native
        // linker inputs are opaque. A test harness always links an executable,
        // irrespective of an explicit crate type.
        if !other_crate_types.is_empty() {
            let mut others: Vec<_> = other_crate_types.into_iter().collect();
            others.sort_unstable();
            cannot_cache!("crate-type", others.join(","))
        }
        if test_harness {
            cannot_cache!("crate-type", "test harness".to_owned())
        }
        if crate_types
            == (CrateTypes {
                rlib: false,
                staticlib: false,
                cdylib: false,
            })
        {
            cannot_cache!("crate-type", "No crate-type passed".to_owned())
        }
        // wasm32-wasip2's component linker ships inside the Rust sysroot.
        if crate_types.cdylib && !bundled_component_link {
            cannot_cache!("crate-type", "cdylib".to_owned())
        }
    }
    // --print file-names reports the *linked* output even for --emit=metadata.
    // Rust metadata instead uses lib<crate-name><extra-filename>.rmeta, even
    // for executable targets where the file is an empty Cargo marker.
    let metadata_filename = || {
        format!(
            "lib{crate_name}{}.rmeta",
            extra_filename.as_deref().unwrap_or_default()
        )
    };
    let metadata_only_output = metadata_only.then(metadata_filename);
    let split_link_metadata = (split_link && emit.contains("metadata")).then(metadata_filename);

    // Figure out the dep-info filename, if emitting dep-info.
    let dep_info = if emit.contains("dep-info") && !exact_outputs {
        let mut dep_info = crate_name.clone();
        if let Some(extra_filename) = extra_filename.clone() {
            dep_info.push_str(&extra_filename[..]);
        }
        dep_info.push_str(".d");
        Some(dep_info)
    } else {
        None
    };

    // Figure out the gcno filename, if producing gcno files with `-Zprofile`.
    let gcno = if gcno && emit.contains("link") {
        let mut gcno = crate_name.clone();
        if let Some(extra_filename) = extra_filename {
            gcno.push_str(&extra_filename[..]);
        }
        gcno.push_str(".gcno");
        Some(gcno)
    } else {
        None
    };

    // We'll figure out the source files and outputs later in
    // `generate_hash_key` where we can run rustc.
    // Cargo doesn't deterministically order --externs, and we need the hash inputs in a
    // deterministic order.
    externs.sort();
    CompilerArguments::Ok(ParsedArguments {
        incremental,
        arguments: args,
        output_dir,
        exact_outputs,
        crate_types,
        externs,
        crate_link_paths,
        native_libraries,
        static_link_paths,
        crate_name,
        dep_info: dep_info.map(std::convert::Into::into),
        gcno: gcno.map(std::convert::Into::into),
        emit,
        metadata_only_output,
        link_mode: if split_link {
            RustLinkMode::Split
        } else if full_link {
            RustLinkMode::Whole
        } else {
            RustLinkMode::None
        },
        split_link_metadata,
        color_mode,
        has_json,
        target_json,
    })
}

fn native_link_only_argument(argument: &Argument<ArgData>) -> bool {
    matches!(
        argument.get_data(),
        Some(CodeGen(ArgAssignment { key: opt, .. }))
            if matches!(opt.as_str(), "link-arg" | "link-args" | "link_arg" | "link_args")
    )
}

#[cfg(all(feature = "dist-client", target_os = "linux"))]
mod provenance_roles;
#[cfg(all(feature = "dist-client", target_os = "linux"))]
pub(super) use provenance_roles::provenance_roles;

#[cfg(all(feature = "dist-client", target_os = "linux"))]
#[derive(Default)]
pub(super) struct NativeLinkDiscovery {
    pub target: Option<OsString>,
    pub sysroot: Option<PathBuf>,
    pub crate_name: Option<String>,
    pub linker: Option<OsString>,
    pub flavor: Option<String>,
    pub lld: Option<bool>,
}

#[cfg(all(feature = "dist-client", target_os = "linux"))]
pub(super) fn native_link_discovery(args: &[OsString]) -> Result<NativeLinkDiscovery> {
    let mut discovery = NativeLinkDiscovery::default();
    for argument in ArgsIter::new(args.iter().cloned(), ARGS).with_double_dashes() {
        let argument = argument?;
        match argument.get_data() {
            Some(Target(target)) => discovery.target = Some(target.clone().into_arg_os_string()),
            Some(Sysroot(path)) => discovery.sysroot = Some(path.clone()),
            Some(CrateName(name)) => discovery.crate_name = Some(name.clone()),
            Some(CodeGen(ArgAssignment {
                key: opt,
                value: Some(value),
            })) => match opt.as_str() {
                "linker" => discovery.linker = Some(value.into()),
                "linker-flavor" => discovery.flavor = Some(value.clone()),
                "linker-features" => {
                    for feature in value.split(',') {
                        match feature {
                            "+lld" => discovery.lld = Some(true),
                            "-lld" => discovery.lld = Some(false),
                            _ => {}
                        }
                    }
                }
                _ => {}
            },
            _ => {}
        }
    }
    Ok(discovery)
}

pub(super) fn is_compiler_query(args: &[OsString], cwd: &Path) -> bool {
    let Ok(expanded) = super::rust_response::expand(args, cwd) else {
        return false;
    };
    let mut query = false;
    for argument in ArgsIter::new(expanded.into_iter(), ARGS).with_double_dashes() {
        let Ok(argument) = argument else {
            return false;
        };
        match argument.get_data() {
            Some(NotCompilationFlag) => query = true,
            Some(NotCompilation(value)) if argument.flag_str() == Some("--print") => {
                let Some(value) = value.to_str() else {
                    return false;
                };
                if !matches!(
                    value,
                    "cfg"
                        | "check-cfg"
                        | "crate-name"
                        | "file-names"
                        | "sysroot"
                        | "target-libdir"
                        | "target-list"
                        | "target-spec-json"
                        | "target-cpus"
                        | "target-features"
                        | "relocation-models"
                        | "code-models"
                        | "tls-models"
                        | "calling-conventions"
                        | "stack-protector-strategies"
                        | "deployment-target"
                        | "all-target-specs-json"
                        | "host-tuple"
                        | "split-debuginfo"
                ) {
                    return false;
                }
                query = true;
            }
            Some(NotCompilation(_)) if argument.flag_str() == Some("--explain") => query = true,
            Some(NotCompilation(_)) => return false,
            _ => {}
        }
    }
    query
}

/// Identify the source operand using the same typed argument grammar as
/// compiler hashing. Retain the expanded argv itself, not a reserialization:
/// linker options, repeated options, and option spellings remain exact.
#[cfg(target_os = "linux")]
pub(super) fn native_link_stage_input(
    mut expanded: Vec<OsString>,
    cwd: &Path,
    resolve_directory: impl FnMut(&Path, &Path) -> Result<PathBuf>,
) -> Result<super::rust_link::RustLinkStages> {
    use anyhow::ensure;
    use std::cell::Cell;

    let consumed = Cell::new(0);
    let mut input = None;
    let mut after_separator = false;
    let mut emit = None;
    let mut out_dir = None;
    let mut output_file = None;
    let mut explicit_outputs = Vec::new();
    let mut codegen_arguments = Vec::with_capacity(expanded.len());
    let mut clippy_metadata = None;
    let mut previous = 0;
    for argument in ArgsIter::new(
        expanded
            .iter()
            .cloned()
            .inspect(|_| consumed.set(consumed.get() + 1)),
        ARGS,
    )
    .with_double_dashes()
    {
        let argument = argument?;
        let end = consumed.get();
        // These options are consumed exclusively by the native linker.
        // Keep their exact original spelling in the link-stage arguments,
        // but exclude them from the generated-tree action identity.
        if !native_link_only_argument(&argument) {
            codegen_arguments.extend_from_slice(&expanded[previous..end]);
        }
        // The link-only stage uses rustc, not clippy-driver. This option
        // belongs exclusively to the Clippy frontend and its diagnostics.
        if matches!(argument.get_data(), Some(ClippyMetadata(_))) {
            ensure!(
                clippy_metadata.replace(previous..end).is_none(),
                "multiple Clippy metadata operands"
            );
        }
        previous = end;
        match &argument {
            Argument::Raw(value) if value == "--" && !after_separator => after_separator = true,
            Argument::Raw(_) => {
                ensure!(
                    input.replace(end - 1).is_none(),
                    "multiple Rust source operands"
                );
            }
            _ => match argument.get_data() {
                Some(Unstable(option))
                    if option_is(&option.key, "no-link") || option_is(&option.key, "link-only") =>
                {
                    bail!("Rust invocation already specifies a link stage");
                }
                Some(NotCompilationFlag | NotCompilation(_)) => bail!("not a Rust compilation"),
                Some(Stdin) => {
                    ensure!(
                        input.replace(end - 1).is_none(),
                        "multiple Rust source operands"
                    );
                }
                Some(OutDir(path)) => out_dir = Some(path.clone()),
                Some(OutputFile(path)) => {
                    output_file = Some(path.clone());
                }
                Some(Emit(value)) => {
                    explicit_outputs.extend(value.split(',').filter_map(|kind| {
                        let (_, path) = kind.split_once('=')?;
                        (path != "-").then(|| PathBuf::from(path))
                    }));
                    let emits_link = value
                        .split(',')
                        .any(|kind| kind == "link" || kind.starts_with("link="));
                    emit = Some(emit.unwrap_or(false) || emits_link);
                }
                _ => {}
            },
        }
    }
    ensure!(
        emit.unwrap_or(true),
        "Rust invocation does not emit a linked artifact"
    );
    let mut input = input.context("missing Rust source operand")?;
    if let Some(range) = clippy_metadata {
        if range.end <= input {
            input -= range.len();
        }
        expanded.drain(range);
    }
    super::rust_link::RustLinkStages::from_parsed(
        super::rust_link::ParsedLinkArguments {
            original: expanded,
            codegen: codegen_arguments,
            input,
        },
        cwd,
        out_dir.as_deref(),
        output_file.as_deref(),
        &explicit_outputs,
        resolve_directory,
    )
}

#[async_trait]
impl<T> CompilerHasher<T> for RustHasher
where
    T: CommandCreatorSync,
{
    #[expect(
        clippy::too_many_lines,
        reason = "Rust cache-key construction is an ordered cache-key ABI; keeping every hashed input in one pipeline makes omissions and reordering auditable"
    )]
    async fn generate_hash_key(
        &mut self,
        context: GenerateHashKeyContext<'_, T>,
    ) -> Result<HashResult> {
        let GenerateHashKeyContext {
            intent,
            creator,
            cwd,
            env_vars,
            pool,
            ..
        } = context;
        #[cfg(all(feature = "dist-client", target_os = "linux"))]
        let native = match &intent {
            DiscoveryIntent::Native(preparation) => Some(preparation),
            #[cfg(test)]
            DiscoveryIntent::PlanFixture | DiscoveryIntent::KeyOnly => None,
        };
        anyhow::ensure!(
            self.stdin.is_some()
                == self
                    .parsed_args
                    .arguments
                    .iter()
                    .any(|arg| matches!(arg.get_data(), Some(Stdin))),
            "missing or unexpected captured Rust stdin"
        );
        let env_vars = effective_environment(env_vars);
        #[cfg(all(
            feature = "dist-client",
            target_os = "linux",
            any(target_arch = "x86_64", target_arch = "aarch64")
        ))]
        let managed_generation = native
            .map(|preparation| preparation.managed_compiler(&self.executable))
            .transpose()?
            .flatten();
        #[cfg(all(
            feature = "dist-client",
            target_os = "linux",
            any(target_arch = "x86_64", target_arch = "aarch64")
        ))]
        let compiler_shlibs_digests: Cow<'_, [ContentId]> = if let Some(generation) =
            managed_generation
        {
            let environment = native
                .context("managed Rust environment")?
                .managed_environment()?
                .context("managed Rust environment")?;
            let compiler = environment
                .compiler(&self.executable)?
                .context("managed Rust compiler")?;
            Cow::Owned(vec![generation, compiler.digest])
        } else if let Some(native) = &native
            && (native.planned().is_none()
                || self.parsed_args.crate_name.is_empty()
                || self.parsed_args.link_mode != RustLinkMode::None
                || compilation_target(&self.parsed_args.arguments, &self.host, &cwd)? != self.host
                || NativeCpuField::Target.requested(&self.parsed_args.arguments)
                || NativeCpuField::Tune.requested(&self.parsed_args.arguments))
        {
            let executable = self.executable.clone();
            let sysroot = self.sysroot.clone();
            let directory = cwd.clone();
            let environment = compiler_execution_environment(
                &env_vars,
                &HashSet::new(),
                &self.parsed_args.crate_name,
                is_clippy_driver(&executable),
            );
            let files = {
                use crate::server::activity::{IntervalKind, TraceInterval};
                let _interval = TraceInterval::new(IntervalKind::RustCompilerClosure);
                super::preparation::blocking(pool, move || {
                    native_rust_compiler_files(&executable, &sysroot, &directory, &environment)
                })
                .await??
            };
            let digests = native
                .hash_compiler_inputs(&files, &self.sysroot, pool)
                .await?;
            crate::server::activity::compiler_libraries(&files, &digests);
            Cow::Owned(digests)
        } else {
            Cow::Borrowed(self.compiler_shlibs_digests.as_slice())
        };
        #[cfg(not(all(
            feature = "dist-client",
            target_os = "linux",
            any(target_arch = "x86_64", target_arch = "aarch64")
        )))]
        let compiler_shlibs_digests = Cow::Borrowed(self.compiler_shlibs_digests.as_slice());
        let mut effective_arguments = self.parsed_args.arguments.clone();
        // rustc canonicalizes explicit JSON paths before deriving the target
        // tuple from the file stem. Package that same resolved file, not a
        // symlink alias whose filename would change the worker's crate hash.
        let explicit_target = self
            .parsed_args
            .target_json
            .as_ref()
            .map(|path| cwd.join(path).canonicalize())
            .transpose()?;
        // A JSON-suffixed alias can resolve to a file without that suffix.
        // Keep its original spelling and physical symlink topology in that
        // case: rustc must first recognize the argument as a JSON path.
        let explicit_alias = explicit_target
            .as_ref()
            .is_some_and(|path| !path.as_os_str().as_encoded_bytes().ends_with(b".json"));
        if let Some(path) = &explicit_target {
            for argument in &mut effective_arguments {
                if let Argument::WithValue(_, Target(ArgTarget::Path(operand)), _) = argument {
                    *operand = if explicit_alias {
                        cwd.join(&*operand)
                    } else {
                        path.clone()
                    };
                }
            }
        }
        let native_target = NativeCpuField::Target.requested(&effective_arguments);
        let native_tune = NativeCpuField::Tune.requested(&effective_arguments);
        let native_requested = native_target || native_tune;
        // An explicit sysroot is a caller-selected namespace, not the
        // installed compiler's implicit sysroot. Preserve its physical spelling.
        let explicit_sysroot =
            effective_arguments
                .iter()
                .rev()
                .find_map(|arg| match arg.get_data() {
                    Some(Sysroot(path)) => Some(cwd.join(path)),
                    _ => None,
                });
        let target = compilation_target(&effective_arguments, &self.host, &cwd)?;
        crate::server::activity::compiler_details(&self.version, &self.host, &target);
        let compiler_identity = compiler_query_identity(&compiler_shlibs_digests);
        let (named_target, builtin_target) = if explicit_target.is_none() && target != self.host {
            let unstable_options = effective_arguments.iter().any(|arg| {
                matches!(arg.get_data(), Some(Unstable(ArgAssignment { key: opt, .. })) if opt == "unstable-options")
            });
            let resolved = super::rust_target::TargetQuery {
                creator,
                query: CompilerQuery {
                    executable: &self.executable,
                    cwd: &cwd,
                    environment: &env_vars,
                    pool,
                },
                compiler_identity,
                target: &target,
                sysroot: explicit_sysroot.as_deref(),
                crate_name: &self.parsed_args.crate_name,
                unstable_options,
            }
            .discover()
            .await?;
            match resolved {
                super::rust_target::ResolvedTarget::Builtin(spec) => (None, Some(spec)),
                super::rust_target::ResolvedTarget::Custom(spec) => (Some(spec), None),
            }
        } else {
            (None, None)
        };
        #[cfg(not(all(feature = "dist-client", target_os = "linux")))]
        let _ = builtin_target;
        let target_spec = explicit_target
            .as_ref()
            .or_else(|| named_target.as_ref().map(|spec| &spec.path));
        #[cfg(all(feature = "dist-client", target_os = "linux"))]
        let root_identity = if let Some(native) = native
            && (self.parsed_args.crate_name.is_empty()
                || (self.parsed_args.link_mode != RustLinkMode::None
                    && crate_types::requires_root(&effective_arguments)))
        {
            let paths = root_metadata_paths(
                &effective_arguments,
                self.stdin.as_deref(),
                &cwd,
                target_spec.map(PathBuf::as_path),
            )?;
            let digests = native.hash_files(&paths, pool).await?;
            Some(root_metadata_identity(
                compiler_identity,
                &digests,
                self.stdin.as_deref(),
            )?)
        } else {
            None
        };
        #[cfg(not(all(feature = "dist-client", target_os = "linux")))]
        let root_identity = None;
        if self.parsed_args.crate_name.is_empty() {
            let fact_env = if root_identity.is_some() {
                fact_environment(&env_vars, target_spec.is_some())
            } else {
                env_vars.clone()
            };
            self.parsed_args.crate_name = CompilerQuery {
                executable: &self.executable,
                cwd: &cwd,
                environment: &fact_env,
                pool,
            }
            .crate_name(
                creator,
                &self.parsed_args.arguments,
                self.stdin.as_deref(),
                root_identity,
            )
            .await?;
        }
        trace!("[{}]: generate_hash_key", self.parsed_args.crate_name);

        let target_key = if explicit_target.is_some() {
            Some(OsString::from(format!("{target}.json")))
        } else if target != self.host {
            Some(OsString::from(&target))
        } else {
            None
        };
        let mut eligibility = NativeEligibility::Ready;
        let dlltool_result = if self.parsed_args.metadata_only_output.is_some() {
            Ok(None)
        } else {
            let explicit =
                effective_arguments
                    .iter()
                    .rev()
                    .find_map(|argument| match argument.get_data() {
                        Some(CodeGen(ArgAssignment { key: opt, value })) if opt == "dlltool" => {
                            value.as_deref()
                        }
                        _ => None,
                    });
            super::rust_dlltool::discover(
                &target,
                target_spec.map(PathBuf::as_path),
                explicit,
                &env_vars,
                &cwd,
                pool,
            )
            .await
        };
        let dlltool_unresolved = dlltool_result.is_err();
        let dlltool_plan = match dlltool_result {
            Ok(plan) => plan,
            Err(error) => {
                warn!(
                    "Rust codegen auxiliary dependency discovery failed; native action cannot be prepared: {error:#}"
                );
                eligibility.reject(format!(
                    "unresolved Rust codegen auxiliary dependency: {error:#}"
                ));
                None
            }
        };

        // Synthetic CPU queries do not compile caller source or execute its
        // macros. Cargo package metadata and orchestration are not inputs.
        let cpu_identity = compiler_identity;
        let cpu_environment = cpu_query_environment(&env_vars);
        let cpu_queries = CompilerQuery {
            executable: &self.executable,
            cwd: &cwd,
            environment: &cpu_environment,
            pool,
        };
        let resolved_native_profile = if native_requested {
            let profile = if let Some(profile) = self.native_profile.as_ref() {
                profile.clone()
            } else {
                match cpu_queries
                    .profile((*creator).clone(), Some("native"), cpu_identity)
                    .await
                {
                    Ok(profile) => profile,
                    Err(error) => {
                        warn!(
                            "Failed to resolve rustc native CPU profile; native action cannot be prepared: {error:#}"
                        );
                        eligibility
                            .reject(format!("unresolved rustc native CPU profile: {error:#}"));
                        format!("unresolved:{}", self.host)
                    }
                }
            };
            Some(profile)
        } else {
            None
        };

        if native_requested && intent.prepares_native_plan() && eligibility.is_ready() {
            if target != self.host || target_spec.is_some() {
                eligibility.reject(format!(
                    "native CPU lowering is not proven for cross target {target}"
                ));
                warn!(
                    "distributed Rust native CPU request targets {target}; native action rejected because native resolution is only proven for host target {}",
                    self.host
                );
            } else if let Some(profile) = resolved_native_profile.as_ref()
                && let Some((cpu, _llvm_features)) = native_profile_parts(profile)
            {
                if native_target {
                    let native_features = cpu_queries
                        .features((*creator).clone(), Some("native"), cpu_identity)
                        .await;
                    let baseline_profile = cpu_queries
                        .profile((*creator).clone(), None, cpu_identity)
                        .await;
                    match (native_features, baseline_profile) {
                        (Ok(native_features), Ok(baseline_profile)) => {
                            if let Some((baseline_cpu, _)) = native_profile_parts(&baseline_profile)
                            {
                                match cpu_queries
                                    .features((*creator).clone(), Some(baseline_cpu), cpu_identity)
                                    .await
                                {
                                    Ok(baseline_features) => {
                                        // Do not send the resolved CPU model itself: a VM or
                                        // firmware can mask individual ISA features while LLVM
                                        // still names the physical CPU model. Instead start from
                                        // rustc's deterministic target baseline and explicitly
                                        // reproduce every rustc-recognized host feature. LLVM-only
                                        // model features remain disabled rather than guessed.
                                        let feature_delta = explicit_native_feature_delta(
                                            &native_features,
                                            &baseline_features,
                                        );
                                        rewrite_native_target_cpu(
                                            &mut effective_arguments,
                                            baseline_cpu,
                                            &feature_delta,
                                        );
                                    }
                                    Err(error) => {
                                        eligibility.reject(format!("unresolved rustc baseline target features for {baseline_cpu}: {error:#}"));
                                        warn!(
                                            "Failed to resolve rustc baseline target features for {baseline_cpu}; native action rejected: {error:#}"
                                        );
                                    }
                                }
                            } else {
                                eligibility
                                    .reject("rustc default CPU profile has no explicit CPU name");
                                warn!(
                                    "rustc default CPU profile did not contain an explicit CPU name; native action rejected"
                                );
                            }
                        }
                        (Err(error), _) | (_, Err(error)) => {
                            eligibility.reject(format!(
                                "unresolved explicit native feature set for {cpu}: {error:#}"
                            ));
                            warn!(
                                "Failed to resolve a safe explicit rustc native feature set for {cpu}; native action rejected: {error:#}"
                            );
                        }
                    }
                }
                if eligibility.is_ready() && native_tune {
                    // `tune-cpu` changes scheduling choices rather than the ISA.
                    // The native profile already gives us rustc/LLVM's local CPU
                    // name, so use that exact explicit tuning model remotely.
                    let _ = NativeCpuField::Tune.rewrite(&mut effective_arguments, cpu);
                }
            } else {
                eligibility.reject("rustc native CPU profile has no explicit CPU name");
                warn!(
                    "rustc native CPU profile did not contain an explicit CPU name; native action rejected"
                );
            }
        }

        #[cfg(all(feature = "dist-client", target_os = "linux"))]
        let native_backend = native.is_some();
        #[cfg(not(all(feature = "dist-client", target_os = "linux")))]
        let native_backend = false;
        let native_discovery = native_backend && eligibility.is_ready();
        if native_discovery {
            effective_arguments.retain(|argument| {
                !matches!(argument.get_data(), Some(Unstable(option))
                    if option_is(&option.key, "ignore-directory-in-diagnostics-source-blocks"))
            });
        }

        #[cfg(all(feature = "dist-client", target_os = "linux"))]
        let external_linkers =
            if native_discovery && self.parsed_args.link_mode != RustLinkMode::None {
                let unstable = native_unstable_permission(&self.version, &env_vars)
                    .allows(Some(&self.parsed_args.crate_name));
                let query_env = compiler_query_environment(
                    &fact_environment(&env_vars, target_spec.is_some()),
                    unstable,
                );
                let types = crate_types::discover(
                    &effective_arguments,
                    self.stdin.as_deref(),
                    creator,
                    &CompilerQuery {
                        executable: &self.executable,
                        cwd: &cwd,
                        environment: &query_env,
                        pool,
                    },
                    (target_spec.is_none()).then_some(compiler_identity),
                    root_identity,
                )
                .await?;
                self.parsed_args.crate_types = types.archives();
                if !types.requires_split_link() {
                    self.parsed_args.link_mode = RustLinkMode::None;
                }
                types.external_linkers()
            } else {
                0
            };
        #[cfg(all(feature = "dist-client", target_os = "linux"))]
        let builtin_link_target = if external_linkers != 0 && target_spec.is_none() {
            Some(match builtin_target {
                Some(spec) => spec,
                None => CompilerQuery {
                    executable: &self.executable,
                    cwd: &cwd,
                    environment: &env_vars,
                    pool,
                }
                .builtin_target_catalog(creator, compiler_identity)
                .await?
                .remove(&target)
                .context("missing built-in linker target")?,
            })
        } else {
            None
        };
        let output_dir = cwd.join(&self.parsed_args.output_dir);
        // rustc creates --out-dir even when dep-info is not requested.
        // Establish that output directory before packaging its topology.
        if native_discovery {
            fs::create_dir_all(&output_dir).with_context(|| {
                format!("create Rust output directory {}", output_dir.display())
            })?;
        }
        let canonical_output_dir =
            super::canonical_paths::physical_operand(&cwd, &self.parsed_args.output_dir);
        let cargo_target =
            effective_arguments
                .iter()
                .rev()
                .find_map(|argument| match argument.get_data() {
                    Some(Target(ArgTarget::Name(name))) => Some(OsStr::new(name)),
                    Some(Target(ArgTarget::Path(_))) => Some(OsStr::new(&target)),
                    _ => None,
                });
        let clippy_invocation = (native_discovery
            && self.version.contains("-nightly")
            && is_clippy_driver(&self.executable))
        .then(|| {
            let arguments = effective_arguments
                .iter()
                .flat_map(Argument::iter_os_strings)
                .collect::<Vec<_>>();
            clippy::Invocation::new(&arguments, &env_vars)
        });
        let clippy_enabled = clippy_invocation
            .as_ref()
            .is_none_or(clippy::Invocation::enabled);
        let clippy_policy = (is_clippy_driver(&self.executable) && clippy_enabled)
            .then(|| super::clippy_policy::ClippyPolicy::discover(&env_vars, &cwd))
            .flatten();
        let mut canonical_paths = canonical_output_dir
            .as_ref()
            .filter(|_| {
                (!explicit_alias || native_discovery)
                    && (!self.parsed_args.exact_outputs
                        || native_discovery
                            && !self.parsed_args.emit.contains("dep-info")
                            && self.parsed_args.link_mode == RustLinkMode::None)
                    && !operands::requires_physical_layout(&effective_arguments)
            })
            .and_then(|output_dir| {
                CanonicalRustPaths::from_env_with_output_dir(
                    &env_vars,
                    &cwd,
                    &self.sysroot,
                    Some(output_dir),
                    cargo_target,
                )
            });
        if native_discovery && let Some(paths) = canonical_paths.as_mut() {
            #[cfg(all(feature = "dist-client", target_os = "linux"))]
            paths.register_compiler_alias(&self.executable);
            #[cfg(all(
                feature = "dist-client",
                target_os = "linux",
                any(target_arch = "x86_64", target_arch = "aarch64")
            ))]
            if managed_generation.is_some() {
                paths.preserve_toolchain_placement();
            }
            if native_coverage_enabled(&effective_arguments) {
                paths.preserve_coverage_source_roots();
            } else {
                paths.normalize_generated_root(&env_vars);
            }
        }
        if dlltool_unresolved
            || !native_discovery
                && canonical_paths.as_ref().is_some_and(|canonical| {
                    dlltool_plan
                        .as_ref()
                        .is_some_and(|plan| !plan.canonical_visible(canonical))
                })
        {
            canonical_paths = None;
        }
        #[cfg(all(feature = "dist-client", target_os = "linux"))]
        if native_discovery
            && !self.parsed_args.exact_outputs
            && !is_clippy_driver(&self.executable)
            && canonical_paths
                .as_ref()
                .is_some_and(CanonicalRustPaths::relocates_toolchain)
            && native_unstable_permission(&self.version, &env_vars)
                .allows(Some(&self.parsed_args.crate_name))
        {
            // Apply the same effective option in discovery, hashing and
            // worker execution, not just in the result identity.
            normalize_virtual_source_locations(&mut effective_arguments, &self.version);
        }

        #[cfg(all(feature = "dist-client", target_os = "linux"))]
        if let Some(native) = native
            && let Some(plan) = native.planned()
        {
            eligibility.require_ready()?;
            if let Some(paths) = canonical_paths.as_mut()
                && !paths.preserve_literal_namespaces(
                    native.literal_paths().iter().map(PathBuf::as_path),
                )
            {
                canonical_paths = None;
            }
            return self.lower_planned(
                plan,
                cwd,
                env_vars,
                target,
                effective_arguments,
                canonical_paths,
                target_spec.cloned(),
                builtin_link_target,
                dlltool_plan,
                clippy_policy,
                external_linkers,
            );
        }

        // Validate the original argument set during discovery before removing
        // caller-specific dependency emission and artifact notifications from
        // the actual native compiler action.
        let prepass_os_string_arguments: Vec<(OsString, Option<OsString>)> = effective_arguments
            .iter()
            .map(|arg| {
                (
                    arg.flag_or_raw().to_owned(),
                    match arg {
                        Argument::WithValue(_, value, _) => {
                            Some(value.clone().into_arg_os_string())
                        }
                        _ => None,
                    },
                )
            })
            .collect();

        // `filtered_arguments` omits --emit and --out-dir arguments. It is used
        // for invoking rustc with `--emit=dep-info` to discover the complete set
        // of source inputs before deciding whether canonical mode is safe.
        let mut filtered_arguments = prepass_os_string_arguments
            .iter()
            .filter_map(|(arg, val)| {
                if arg == "--emit" || arg == "--out-dir" || arg == "-o" {
                    None
                } else {
                    Some((arg, val))
                }
            })
            .flat_map(|(arg, val)| std::iter::once(arg).chain(val))
            .cloned()
            .collect::<Vec<_>>();
        if self.parsed_args.exact_outputs
            && native_unstable_permission(&self.version, &env_vars)
                .allows(Some(&self.parsed_args.crate_name))
        {
            // Dependency selection can vary with the requested codegen
            // kinds. Keep the kinds but never their caller destinations.
            let kinds = self
                .parsed_args
                .emit
                .iter()
                .filter(|kind| kind.as_str() != "dep-info")
                .cloned()
                .collect::<BTreeSet<_>>();
            if !kinds.is_empty() {
                filtered_arguments.push(
                    format!("--emit={}", kinds.into_iter().collect::<Vec<_>>().join(",")).into(),
                );
            }
        }
        let (clippy_response_inputs, clippy_response_arguments) = clippy_invocation
            .as_ref()
            .map(|invocation| invocation.response_inputs(&filtered_arguments, &cwd))
            .transpose()?
            .unwrap_or_default();
        // Find all the source files and hash them.
        let cargo_manifest = cargo_manifest_input(&env_vars, &cwd);
        let mut declared_inputs = cargo_manifest
            .as_deref()
            .map(cargo_manifest_declared_inputs)
            .transpose()?
            .unwrap_or_default();
        let clippy_metadata =
            effective_arguments
                .iter()
                .find_map(|argument| match argument.get_data() {
                    Some(ClippyMetadata(path)) => Some(cwd.join(path)),
                    _ => None,
                });
        if let Some(path) = &clippy_metadata {
            anyhow::ensure!(
                fs::metadata(path)?.is_file(),
                "native Clippy metadata is not a regular file"
            );
            // The input is authoritative even when a dep-info-only probe
            // never reaches Clippy's late lint pass. Hash and package it as
            // an independent input, not a filesystem observation heuristic.
            declared_inputs.push(path.clone());
        }

        let has_dynamic_extern = self
            .parsed_args
            .externs
            .iter()
            .any(|path| path.extension().is_some_and(|ext| ext == DLL_EXTENSION));
        let precise_dependencies = native_discovery;
        let unstable_options = native_unstable_permission(&self.version, &env_vars)
            .allows(Some(&self.parsed_args.crate_name));
        let binary_dependencies = native_discovery && unstable_options;
        // rustc's crate locator selects metadata-only inputs for rlib and
        // metadata outputs; link-aware binary dep-info reports all selected
        // library flavors for linked outputs, including forced externs.
        let metadata_inputs_only = self.parsed_args.metadata_only_output.is_some()
            || (self.parsed_args.crate_types.rlib
                && !self.parsed_args.crate_types.staticlib
                && !self.parsed_args.crate_types.cdylib
                && self.parsed_args.link_mode == RustLinkMode::None);
        // Arbitrary codegen backends can inspect explicit operands after
        // the dependency probe. Keep the opaque extension contract for them.
        let custom_backend = effective_arguments.iter().any(|arg| {
            matches!(arg.get_data(), Some(Unstable(ArgAssignment { key: opt, .. })) if option_is(opt, "codegen-backend"))
        });
        let known_opaque = has_dynamic_extern || custom_backend;
        let needs_native_libraries = self.parsed_args.emit.contains("link")
            && self.parsed_args.native_libraries.source_directives
            && !self.parsed_args.static_link_paths.is_empty();
        let discover_native_libraries = needs_native_libraries && unstable_options;
        if needs_native_libraries && !discover_native_libraries {
            // Older stable compilers cannot report expanded native link directives.
            // Do not admit a result under an incomplete archive identity.
            // Native execution can discover this closure from actual rustc
            // archive selection, even when expansion is unavailable.
            if !native_discovery {
                eligibility
                    .reject("native Rust archive discovery requires unstable compiler options");
            }
        }
        let link_names = (binary_dependencies
            && self.parsed_args.emit.contains("link")
            && !self.parsed_args.exact_outputs)
            .then(|| LinkOutputNames {
                omit_dep_info_target: omit_dep_info_target(&effective_arguments),
            });
        let source_hashes_pool = pool.clone();
        let source_files_and_hashes_and_env_deps = async {
            let discover =
                async |environment: &[(OsString, OsString)],
                       trace_reads,
                       expand_libraries,
                       output_names,
                       clippy_source: Option<&clippy::Invocation>| {
                    #[cfg(all(feature = "dist-client", target_os = "linux"))]
                    let _interval = crate::server::activity::TraceInterval::new(
                        crate::server::activity::IntervalKind::RustDependencyDiscovery,
                    );
                    // Expanded output can accompany the same link-aware dep-info
                    // query. Preserve --emit=link so rustc selects the actual
                    // linkable externs rather than metadata-only companions.
                    get_source_files_and_env_deps(RustDepInfoRequest {
                        stdin: self.stdin.as_deref(),
                        creator,
                        crate_name: &self.parsed_args.crate_name,
                        executable: &self.executable,
                        arguments: &filtered_arguments,
                        cwd: &cwd,
                        env_vars: environment,
                        pool,
                        probe: DependencyProbe::new(
                            binary_dependencies,
                            self.parsed_args.emit.contains("link"),
                            expand_libraries,
                        ),
                        link_names: output_names,
                        trace_reads,
                        normalize_metadata: native_discovery,
                        clippy_source,
                    })
                    .await
                };
            let declared_environment = declared_rust_environment(&env_vars);
            let mut observed = declared_environment
                .iter()
                .map(|(name, _)| name.clone())
                .collect::<HashSet<_>>();
            let execution_environment = |observed: &HashSet<OsString>| {
                let mut execution = compiler_link_environment(
                    &env_vars,
                    observed,
                    &self.parsed_args.crate_name,
                    is_clippy_driver(&self.executable),
                    self.parsed_args.link_mode == RustLinkMode::Whole,
                );
                super::rust_target::normalize_search_environment(
                    &mut execution,
                    observed,
                    named_target.as_ref(),
                );
                execution
            };
            // When the complete incoming environment is already the
            // execution environment, collect the observations and output
            // names in one probe. Still recheck the fixed point after newly
            // reported env dependencies; do not assume arbitrary macros
            // cannot observe a changed environment.
            let needs_observation = native_discovery && (known_opaque || !binary_dependencies);
            let initial_observation =
                needs_observation && execution_environment(&observed) == env_vars;
            let (
                ParsedDepFile {
                    files: mut source_files,
                    mut env_deps,
                    text: mut dep_info_text,
                    linked_outputs,
                },
                mut libraries,
                mut observed_dirs,
            ) = discover(
                &env_vars,
                initial_observation,
                // Only request expansion when these observations can be used.
                discover_native_libraries && (!needs_observation || initial_observation),
                link_names,
                None,
            )
            .await?;
            observed.extend(env_deps.iter().map(|(name, _)| name.clone()));
            let mut opaque = known_opaque
                || (binary_dependencies
                    && source_files.iter().any(|path| {
                        !path.starts_with(&self.sysroot)
                            && path.extension().is_some_and(|ext| ext == DLL_EXTENSION)
                    }));
            if native_discovery && (opaque || !binary_dependencies) {
                let mut previous = initial_observation.then(|| env_vars.clone());
                loop {
                    let execution = execution_environment(&observed);
                    if previous.as_ref() == Some(&execution) {
                        break;
                    }
                    let (
                        ParsedDepFile {
                            files,
                            env_deps: deps,
                            text,
                            ..
                        },
                        discovered_libraries,
                        directories,
                    ) = discover(&execution, true, discover_native_libraries, None, None).await?;
                    observed_dirs = directories;
                    libraries = discovered_libraries;
                    observed.extend(deps.iter().map(|(name, _)| name.clone()));
                    source_files = files;
                    env_deps = deps;
                    dep_info_text = text;
                    previous = Some(execution);
                }
            }
            observed_dirs.extend(
                explicit_sysroot
                    .iter()
                    .filter(|path| path.is_dir())
                    .cloned(),
            );
            opaque |= native_discovery
                && source_files.iter().any(|path| {
                    !path.starts_with(&self.sysroot)
                        && path.extension().is_some_and(|ext| ext == DLL_EXTENSION)
                });
            // The raw dep-info is still delivered to Cargo. Only remove the
            // artificial driver observations from the result identity, after
            // rustc itself has reported the real source observations with the
            // same effective frontend arguments. Opaque macros can inspect
            // the entire process environment without reporting env! deps.
            if !opaque
                && let Some(clippy) = clippy_invocation.as_ref()
                && clippy.tracks_driver_environment()
            {
                // This comparison consumes only source and environment dependencies.
                match discover(&env_vars, false, false, None, Some(clippy)).await {
                    Ok((
                        ParsedDepFile {
                            files: source_inputs,
                            env_deps: source_env,
                            ..
                        },
                        _,
                        _,
                    )) if source_inputs.iter().all(|path| source_files.contains(path)) => {
                        clippy.separate_environment(
                            &mut env_deps,
                            &source_env,
                            clippy_policy.is_some(),
                        );
                        observed.retain(|name| {
                            !clippy.synthetic_environment(name)
                                || env_deps.iter().any(|(key, _)| key == name)
                        });
                    }
                    Ok(_) => debug!(
                        "Clippy source probe reported different inputs; retaining driver observations"
                    ),
                    Err(error) => debug!(
                        "Clippy source probe failed; retaining driver observations: {error:#}"
                    ),
                }
            }
            // Keep the build-system declaration in the execution and key
            // contracts, but leave the original rustc dep-info text untouched.
            merge_declared_rust_environment(&mut env_deps, &mut observed, declared_environment);
            #[cfg(feature = "dist-client")]
            let binary_inputs = if precise_dependencies {
                rust_selected_binary_inputs(
                    &source_files,
                    &self.parsed_args.crate_link_paths,
                    !metadata_inputs_only,
                )?
            } else {
                RustBinaryInputs::default()
            };
            #[cfg(feature = "dist-client")]
            source_files.extend(binary_inputs.companions);
            #[cfg(feature = "dist-client")]
            let mut link_metadata = binary_inputs.metadata;
            #[cfg(feature = "dist-client")]
            let mut link_archives = binary_inputs.archives;
            #[cfg(not(feature = "dist-client"))]
            let link_metadata = BTreeSet::<PathBuf>::new();
            #[cfg(not(feature = "dist-client"))]
            let link_archives = BTreeSet::<PathBuf>::new();
            source_files.extend(clippy_response_inputs.iter().cloned());
            if let Some(policy) = &clippy_policy {
                source_files.extend(policy.files.iter().cloned());
            }
            if let Some(manifest) = cargo_manifest.as_ref()
                && (opaque || !native_discovery || !declared_inputs.is_empty())
            {
                source_files.push(manifest.clone());
            }
            if precise_dependencies {
                let physical_sysroot = self.sysroot.canonicalize()?;
                for path in &mut source_files {
                    if path.starts_with(&self.sysroot) {
                        *path = physical_sysroot.join(path.strip_prefix(&self.sysroot)?);
                    }
                }
                // Installed toolchain inputs are captured separately and
                // never projected from the mutable compiler input layer.
                #[cfg(feature = "dist-client")]
                {
                    let mutable = |path: &PathBuf| {
                        !path.starts_with(&self.sysroot) && !path.starts_with(&physical_sysroot)
                    };
                    link_metadata.retain(mutable);
                    link_archives.retain(mutable);
                }
            }
            #[cfg(all(feature = "dist-client", target_os = "linux"))]
            let workspace_inputs = if native_discovery
                && is_clippy_driver(&self.executable)
                && clippy_enabled
                && clippy_metadata.is_none()
                && cargo_manifest.is_some()
                && let Some(cargo) = rust_dist_cargo_executable(&self.sysroot)
            {
                let cwd = cwd.clone();
                let environment = compiler_execution_environment(
                    &env_vars,
                    &observed,
                    &self.parsed_args.crate_name,
                    true,
                );
                let _interval = crate::server::activity::TraceInterval::new(
                    crate::server::activity::IntervalKind::CargoMetadataDiscovery,
                );
                super::preparation::blocking(pool, move || {
                    workspace::discover(&cargo, &cwd, environment)
                })
                .await??
            } else {
                workspace::Inputs::default()
            };
            #[cfg(all(feature = "dist-client", target_os = "linux"))]
            {
                source_files.extend(workspace_inputs.files.iter().cloned());
            }
            source_files.extend(declared_inputs.iter().cloned());
            source_files.sort();
            source_files.dedup();
            #[cfg(all(feature = "dist-client", target_os = "linux"))]
            let source_hashes = if let Some(native) = &native {
                native
                    .hash_compiler_inputs(&source_files, &self.sysroot, &source_hashes_pool)
                    .await?
            } else {
                hash_all(&source_files, &source_hashes_pool).await?
            };
            #[cfg(not(all(feature = "dist-client", target_os = "linux")))]
            let source_hashes = hash_all(&source_files, &source_hashes_pool).await?;
            #[cfg(not(all(feature = "dist-client", target_os = "linux")))]
            let workspace_inputs = ();
            Ok((
                source_files,
                source_hashes,
                env_deps,
                dep_info_text,
                observed,
                opaque,
                libraries,
                observed_dirs,
                workspace_inputs,
                linked_outputs,
                link_metadata,
                link_archives,
            ))
        };

        // Hash the contents of the externs listed on the commandline.
        trace!(
            "[{}]: hashing {} externs",
            self.parsed_args.crate_name,
            self.parsed_args.externs.len()
        );
        let abs_externs = self
            .parsed_args
            .externs
            .iter()
            .map(|e| cwd.join(e))
            .collect::<Vec<_>>();
        #[cfg(all(feature = "dist-client", target_os = "linux"))]
        let extern_hashes = async {
            if binary_dependencies {
                Ok::<_, anyhow::Error>(Vec::new())
            } else if let Some(native) = &native {
                Ok(native
                    .hash_files(&abs_externs, pool)
                    .await?
                    .into_iter()
                    .map(Some)
                    .collect::<Vec<_>>())
            } else {
                Ok(hash_all(&abs_externs, pool)
                    .await?
                    .into_iter()
                    .map(Some)
                    .collect::<Vec<_>>())
            }
        };
        #[cfg(not(all(feature = "dist-client", target_os = "linux")))]
        let extern_hashes = async {
            Ok::<_, anyhow::Error>(
                hash_all(&abs_externs, pool)
                    .await?
                    .into_iter()
                    .map(Some)
                    .collect::<Vec<_>>(),
            )
        };
        // The selected target specification is a real compiler input;
        // rustc binary dep-info does not report it.
        let target_json_files = if explicit_alias {
            self.parsed_args
                .target_json
                .iter()
                .map(|path| cwd.join(path))
                .collect::<Vec<_>>()
        } else {
            target_spec.into_iter().cloned().collect::<Vec<_>>()
        };
        let target_json_hash = hash_all(&target_json_files, pool);

        // Reuse the initial link-aware dep-info targets when available. Other
        // output contracts still require their own compiler query in the original
        // namespace, before selecting a canonical input layout.
        let discover_outputs =
            |identity: Option<[u8; 32]>, environment: Vec<(OsString, OsString)>| {
                let parsed = &self.parsed_args;
                let stdin = self.stdin.as_deref();
                let executable = &self.executable;
                let cwd = &cwd;
                let arguments = &prepass_os_string_arguments;
                async move {
                    if link_names.is_some() {
                        return Ok(None);
                    }
                    if parsed.exact_outputs {
                        let query_env = compiler_query_environment(&environment, unstable_options);
                        return outputs::discover(
                            parsed, stdin, creator, executable, cwd, &query_env, identity,
                        )
                        .await
                        .map(Some);
                    }
                    if let Some(metadata) = &parsed.metadata_only_output {
                        return Ok(Some(vec![metadata.clone()]));
                    }
                    let arguments = arguments
                        .iter()
                        .flat_map(|(arg, val)| iter::once(arg).chain(val.as_ref()))
                        .cloned()
                        .collect();
                    get_compiler_outputs(
                        stdin,
                        creator,
                        executable,
                        arguments,
                        cwd,
                        &environment,
                        identity.map(ContentId),
                    )
                    .await
                    .map(Some)
                }
            };

        // Foreign actions already have a source dependency pass. Reuse its
        // actual content identities instead of independently witnessing a
        // second output-discovery query on every hit.
        let outputs = async {
            if native_discovery {
                Ok(None)
            } else {
                discover_outputs(None, env_vars.clone()).await
            }
        };

        // Perform all hashing operations on the files.
        let (
            (
                source_files,
                source_hashes,
                mut env_deps,
                dep_info_text,
                env_dep_names,
                opaque,
                libraries,
                observed_dirs,
                workspace_inputs,
                linked_outputs,
                link_metadata,
                link_archives,
            ),
            extern_hashes,
            target_json_hash,
            outputs,
        ) = futures::try_join!(
            source_files_and_hashes_and_env_deps,
            extern_hashes,
            target_json_hash,
            outputs
        )?;
        let outputs = if native_discovery
            && linked_outputs.is_none()
            && link_names.is_none()
            && (self.parsed_args.exact_outputs || self.parsed_args.metadata_only_output.is_none())
        {
            // Include the complete discovered source/extern/target closure
            // and the original effective invocation. Output paths are the
            // caller's real destinations, never the temporary query roots.
            let mut query_environment = compiler_link_environment(
                &env_vars,
                &env_dep_names,
                &self.parsed_args.crate_name,
                is_clippy_driver(&self.executable),
                self.parsed_args.link_mode == RustLinkMode::Whole,
            );
            super::rust_target::normalize_search_environment(
                &mut query_environment,
                &env_dep_names,
                named_target.as_ref(),
            );
            let identity = sccache_binary_codec::encoding().digest(
                b"sccache rust output contract v2",
                &(
                    compiler_identity,
                    &cwd,
                    &prepass_os_string_arguments,
                    self.parsed_args
                        .arguments
                        .iter()
                        .flat_map(Argument::iter_os_strings)
                        .collect::<Vec<_>>(),
                    &query_environment,
                    self.stdin.as_deref().map(ContentId::of),
                    (&source_files, &source_hashes),
                    (&abs_externs, &extern_hashes),
                    (&target_json_files, &target_json_hash),
                ),
            )?;
            discover_outputs(Some(identity), query_environment).await?
        } else if native_discovery && linked_outputs.is_none() {
            discover_outputs(None, env_vars.clone()).await?
        } else {
            outputs
        };
        let mut outputs = linked_outputs
            .or(outputs)
            .context("missing rustc output names")?;

        #[cfg(not(all(feature = "dist-client", target_os = "linux")))]
        let _ = (workspace_inputs, link_metadata, link_archives);
        #[cfg(all(feature = "dist-client", target_os = "linux"))]
        let mut observed_dirs = observed_dirs;
        #[cfg(all(feature = "dist-client", target_os = "linux"))]
        let workspace_presence = workspace_inputs.presence_paths.as_slice();
        #[cfg(not(all(feature = "dist-client", target_os = "linux")))]
        let workspace_presence: &[PathBuf] = &[];
        #[cfg(all(feature = "dist-client", target_os = "linux"))]
        if native_discovery && let Some(paths) = canonical_paths.as_mut() {
            paths.allow_literal_inputs();
        }

        let archive_requests = self.parsed_args.archive_requests(libraries);
        let selected_staticlibs = self
            .parsed_args
            .selected_staticlibs(
                creator,
                &self.executable,
                &cwd,
                &env_vars,
                &archive_requests,
                (target_spec.is_none()).then_some(compiler_identity),
            )
            .await?;
        let archive_inputs = selected_staticlibs
            .iter()
            .zip(&archive_requests)
            .filter_map(|(selected, request)| {
                selected
                    .as_ref()
                    .map(|selected| (selected.path.clone(), request.usage))
            })
            .collect::<Vec<_>>();
        let archive_lookup_paths = selected_staticlibs
            .iter()
            .flatten()
            .filter_map(|selected| selected.lookup.clone())
            .collect::<Vec<_>>();
        let abs_staticlibs = archive_inputs
            .iter()
            .map(|(path, _)| path.clone())
            .collect::<Vec<_>>();
        let archive_target = if !abs_staticlibs.is_empty() && !self.parsed_args.crate_types.cdylib {
            macho_archive_target(&target, target_spec.map(PathBuf::as_path), &cwd)
        } else {
            None
        };
        let staticlib_hashes = hash_all_archives(
            &archive_inputs,
            pool,
            archive_target,
            native_discovery && self.parsed_args.link_mode == RustLinkMode::None,
            &source_files,
        )
        .await?;
        #[cfg(not(feature = "dist-client"))]
        debug_assert!(
            staticlib_hashes
                .iter()
                .all(|archive| archive.generated.is_none())
        );
        #[cfg(feature = "dist-client")]
        let mut staticlib_hashes = staticlib_hashes;
        #[cfg(feature = "dist-client")]
        let generated_files = abs_staticlibs
            .iter()
            .zip(&mut staticlib_hashes)
            .filter_map(|(path, archive)| {
                archive
                    .generated
                    .take()
                    .map(|bytes| path.canonicalize().map(|path| (path, bytes)))
            })
            .collect::<std::io::Result<BTreeMap<_, _>>>()?;
        #[cfg(feature = "dist-client")]
        if !generated_files.is_empty() {
            for (path, archive) in abs_staticlibs.iter().zip(&mut staticlib_hashes) {
                if !archive.external_members.is_empty()
                    && generated_files
                        .get(&path.canonicalize()?)
                        .is_some_and(|bytes| bytes.starts_with(&object::archive::MAGIC))
                {
                    archive.external_members.clear();
                }
            }
        }
        let archive_members = staticlib_hashes
            .iter()
            .flat_map(|archive| {
                archive
                    .external_members
                    .iter()
                    .map(|member| member.path.clone())
            })
            .collect::<Vec<_>>();
        if !native_discovery
            && canonical_paths.as_ref().is_some_and(|canonical| {
                abs_staticlibs
                    .iter()
                    .zip(&staticlib_hashes)
                    .any(|(path, archive)| !thin_archive_members_visible(path, archive, canonical))
            })
        {
            debug!("Thin archive member paths require physical input layout");
            canonical_paths = None;
        }

        #[cfg(all(feature = "dist-client", target_os = "linux"))]
        let generated_files = {
            let mut generated_files = generated_files;
            workspace_inputs.add_presence_files(
                &mut generated_files,
                source_files
                    .iter()
                    .chain(&abs_externs)
                    .chain(&abs_staticlibs)
                    .chain(&archive_lookup_paths)
                    .chain(&archive_members)
                    .chain(&target_json_files)
                    .chain(&declared_inputs),
            )?;
            generated_files
        };

        let input_roles = precise_dependencies
            .then(|| {
                RustInputRoles::new(
                    &source_files,
                    &source_hashes,
                    &abs_externs,
                    &target_json_files,
                )
            })
            .transpose()?;
        let extern_hashes = if binary_dependencies {
            let roles = input_roles.as_ref().context("missing Rust input roles")?;
            #[cfg(all(feature = "dist-client", target_os = "linux"))]
            let hashes = roles
                .complete_extern_hashes(
                    &source_hashes,
                    &abs_externs,
                    opaque,
                    native
                        .as_ref()
                        .context("missing native input preparation")?,
                    pool,
                )
                .await?;
            #[cfg(not(all(feature = "dist-client", target_os = "linux")))]
            let hashes = roles.selected_extern_hashes(&source_hashes);
            hashes
        } else {
            extern_hashes
        };

        // All constraints only remove relocation roots or add literal
        // placements. Re-evaluate the independent consumers until the same
        // namespace satisfies all of them, before projecting Cargo metadata.
        #[cfg(all(feature = "dist-client", target_os = "linux"))]
        let constraint_inputs = source_files
            .iter()
            .chain(&observed_dirs)
            .chain(&abs_externs)
            .chain(&abs_staticlibs)
            .chain(&archive_lookup_paths)
            .chain(&archive_members)
            .chain(&target_json_files)
            .chain(std::iter::once(&cwd))
            .chain(canonical_output_dir.iter())
            .chain(
                self.parsed_args
                    .crate_link_paths
                    .iter()
                    .filter(|path| path.is_dir()),
            )
            .chain(&workspace_inputs.presence_paths)
            .chain(&workspace_inputs.directories)
            .chain(clippy_policy.iter().flat_map(|policy| &policy.directories))
            .map(PathBuf::as_path)
            .collect::<Vec<_>>();
        #[cfg(all(feature = "dist-client", target_os = "linux"))]
        let constrain_layout = |paths: &mut CanonicalRustPaths| {
            loop {
                let previous = paths.clone();
                if let Some(invocation) = &clippy_invocation {
                    paths.constrain_opaque_arguments(
                        invocation
                            .arguments()
                            .iter()
                            .chain(&clippy_response_arguments)
                            .map(OsString::as_os_str),
                    );
                }
                if native.is_some_and(|native| {
                    !paths.preserve_literal_namespaces(
                        native.literal_paths().iter().map(PathBuf::as_path),
                    )
                }) || !paths.constrain_observed_environment(&env_vars, &env_dep_names, &cwd)
                    || !operands::constrain_layout(&effective_arguments, paths, &cwd)
                    || explicit_alias
                        && !paths.preserve_literal_namespaces(
                            target_json_files.iter().map(PathBuf::as_path),
                        )
                    || !paths.preserve_literal_input_paths(constraint_inputs.iter().copied())
                    || !paths.preserve_alias_namespaces(constraint_inputs.iter().copied())
                    || !abs_staticlibs
                        .iter()
                        .zip(&staticlib_hashes)
                        .all(|(archive, identity)| {
                            constrain_thin_archive_layout(archive, identity, paths)
                        })
                    || clippy_policy
                        .as_ref()
                        .is_some_and(|policy| !policy.constrain_layout(paths))
                    || dlltool_plan
                        .as_ref()
                        .is_some_and(|plan| !plan.constrain_layout(paths))
                    || named_target
                        .as_ref()
                        .is_some_and(|spec| !spec.constrain_layout(paths, &cwd, &env_dep_names))
                {
                    return false;
                }
                if *paths == previous {
                    return true;
                }
            }
        };
        #[cfg(all(feature = "dist-client", target_os = "linux"))]
        if native_discovery
            && let Some(paths) = canonical_paths.as_mut()
            && !constrain_layout(paths)
        {
            canonical_paths = None;
        }
        #[cfg(all(feature = "dist-client", target_os = "linux"))]
        let workspace_projection = if !workspace_inputs.is_empty()
            && let Some(paths) = canonical_paths.as_mut()
        {
            let cargo = rust_dist_cargo_executable(&self.sysroot)
                .context("missing Cargo workspace metadata executable")?;
            let environment = compiler_execution_environment(
                &env_vars,
                &env_dep_names,
                &self.parsed_args.crate_name,
                true,
            );
            #[cfg(all(
                target_env = "gnu",
                any(target_arch = "x86_64", target_arch = "aarch64")
            ))]
            let identities = workspace_inputs
                .files
                .iter()
                .map(|path| {
                    let position = source_files.binary_search(path).map_err(|_| {
                        anyhow::anyhow!("missing workspace input identity: {}", path.display())
                    })?;
                    Ok((path.clone(), source_hashes[position]))
                })
                .collect::<Result<Vec<_>>>()?;
            let verify = |candidate: CanonicalRustPaths| {
                let graph = workspace_inputs.clone();
                let directory = cwd.clone();
                let cargo = cargo.clone();
                let environment = environment.clone();
                let observed = env_dep_names.clone();
                #[cfg(all(
                    target_env = "gnu",
                    any(target_arch = "x86_64", target_arch = "aarch64")
                ))]
                let identities = identities.clone();
                async move {
                    super::preparation::blocking(pool, move || {
                        #[cfg(all(
                            target_env = "gnu",
                            any(target_arch = "x86_64", target_arch = "aarch64")
                        ))]
                        {
                            graph.memoized_projection(
                                &cargo,
                                &directory,
                                &environment,
                                &observed,
                                &candidate,
                                &identities,
                            )
                        }
                        #[cfg(not(all(
                            target_env = "gnu",
                            any(target_arch = "x86_64", target_arch = "aarch64")
                        )))]
                        graph.verify_projection(
                            &cargo,
                            &directory,
                            &environment,
                            &observed,
                            &candidate,
                        )
                    })
                    .await
                    .map(|result| {
                        result
                            .map_err(|error| {
                                debug!("Cargo workspace projection rejected: {error:#}");
                                error
                            })
                            .ok()
                    })
                }
            };
            let mut verified = verify(paths.clone()).await?;
            if verified.is_none() {
                let previous = paths.clone();
                if paths.preserve_workspace_namespace(
                    std::iter::once(cwd.as_path()).chain(workspace_inputs.physical_paths()),
                ) && constrain_layout(paths)
                    && *paths != previous
                {
                    verified = verify(paths.clone()).await?;
                }
                if verified.is_none() {
                    canonical_paths = None;
                }
            }
            verified
        } else {
            None
        };
        #[cfg(all(feature = "dist-client", target_os = "linux"))]
        if let Some(paths) = canonical_paths
            .as_ref()
            .filter(|_| workspace_projection.is_some())
        {
            observed_dirs.extend(workspace_inputs.projected_directories(paths).cloned());
        } else {
            observed_dirs.extend(workspace_inputs.directories.iter().cloned());
        }
        if !native_discovery
            && canonical_paths.as_ref().is_some_and(|paths| {
                clippy_policy
                    .as_ref()
                    .is_some_and(|policy| !policy.canonical_visible(paths))
                    || dlltool_plan
                        .as_ref()
                        .is_some_and(|plan| !plan.canonical_visible(paths))
            })
        {
            canonical_paths = None;
        }

        if let Some(canonical) = canonical_paths.as_ref()
            && let Some(path) = source_files
                .iter()
                .chain(abs_externs.iter())
                .chain(abs_staticlibs.iter())
                .chain(archive_lookup_paths.iter())
                .chain(archive_members.iter())
                .chain(target_json_files.iter())
                // Cwd and typed output directories participate in the same
                // namespace as inputs. The native executor derives writable
                // mounts from the actual output declarations, not from root
                // names such as /target or /intermediate.
                .chain(std::iter::once(&cwd))
                .chain(canonical_output_dir.iter())
                // An rmeta can implicitly load a host proc macro through -L
                // dependency, even when no direct --extern names that macro.
                // A split layout must cover these search directories too.
                .chain(self.parsed_args.crate_link_paths.iter().filter(|path| {
                    !native_discovery || !canonical.absent_directory_is_visible(path)
                }))
                .find(|path| {
                    if native_discovery {
                        !canonical.native_input_is_visible(path)
                    } else {
                        !canonical.root_is_known(path)
                    }
                })
        {
            warn!(
                "canonical Rust path mapping does not cover {}; using the physical native path layout",
                path.display()
            );
            canonical_paths = None;
        }

        let mut env_vars = env_vars;
        if native_discovery {
            super::rust_target::normalize_search_environment(
                &mut env_vars,
                &env_dep_names,
                named_target.as_ref(),
            );
        }
        let observes_relocated_environment = canonical_paths.as_ref().is_some_and(|canonical| {
            let mapped = canonical.env_to_canonical(&env_vars);
            env_dep_names.iter().any(|name| {
                let original = env_vars.iter().rev().find(|(key, _)| key == name);
                let rewritten = mapped.iter().rev().find(|(key, _)| key == name);
                original != rewritten
                    && !original.is_some_and(|(key, value)| {
                        canonical.preserves_literal_environment_path(key, value)
                    })
            })
        });
        let clippy_has_physical_operands = canonical_paths
            .as_ref()
            .zip(clippy_invocation.as_ref())
            .is_some_and(|(paths, invocation)| {
                invocation
                    .arguments()
                    .iter()
                    .chain(&clippy_response_arguments)
                    .any(|argument| paths.normalize_os_value(argument) != *argument)
            });
        if !native_discovery && (observes_relocated_environment || clippy_has_physical_operands) {
            // An observed absolute path is program data, and may also be used
            // by include!/include_str! during compilation. Preserve both the
            // value and the input layout rather than rewriting the value or
            // forcing compilation onto this host. The ordinary distributed
            // layout packages inputs at their physical Unix paths.
            debug!(
                "Rust source observes a relocated environment value; using the physical input layout"
            );
            canonical_paths = None;
        }

        if let Some(canonical) = canonical_paths.as_ref() {
            let mut relocated = effective_arguments.clone();
            if operands::prepare(&mut relocated, canonical, &cwd).is_some() {
                if !native_discovery {
                    remove_dep_info_emit(&mut relocated);
                }
                effective_arguments = relocated;
            } else {
                debug!(
                    "Relative Rust operand cannot safely be relocated; using physical input layout"
                );
                canonical_paths = None;
            }
        }

        #[cfg(all(feature = "dist-client", target_os = "linux"))]
        if workspace_projection.is_some() && canonical_paths.is_none() {
            observed_dirs.extend(workspace_inputs.directories.iter().cloned());
        }
        let artifacts = native_discovery
            && !self.parsed_args.exact_outputs
            && normalize_native_delivery_arguments(&mut effective_arguments);
        #[cfg(not(all(feature = "dist-client", target_os = "linux")))]
        let _ = artifacts;

        // The dependency pass validated the original invocation. Lower its
        // independent semantic fields before both hashing and execution,
        // including linked actions, so the exact runtime context cannot undo
        // the frontend's canonical argument identity.
        let normalize_execution = native_discovery
            && !opaque
            && !is_clippy_driver(&self.executable)
            && super::rust_key_arguments::parallel_frontend_qualified(&self.version);
        if normalize_execution {
            // Scheduling controls for ordinary non-linking rustc invocations
            // are worker policy. Keep them for native linker invocations.
            if self.parsed_args.link_mode == RustLinkMode::None && !self.parsed_args.exact_outputs {
                effective_arguments.retain(|argument| !execution_parallelism_argument(argument));
            }
            normalize_native_execution_arguments(
                &mut effective_arguments,
                self.parsed_args.exact_outputs,
            )?;
        }
        let hash_os_string_arguments = effective_arguments
            .iter()
            .filter(|argument| {
                self.parsed_args.link_mode != RustLinkMode::Split
                    || !native_link_only_argument(argument)
            })
            .map(|argument| {
                let mut argument = argument.clone();
                if let Some(paths) = &canonical_paths {
                    operands::map_paths(&mut argument, |_, path| {
                        Some(PathBuf::from(paths.os_to_canonical(path.as_os_str())))
                    })
                    .context("invalid canonical Rust operand")?;
                }
                Ok((
                    argument.flag_or_raw().to_owned(),
                    match argument {
                        Argument::WithValue(_, value, _) => Some(value.into_arg_os_string()),
                        _ => None,
                    },
                ))
            })
            .collect::<Result<Vec<_>>>()?;

        let extern_operands = extern_operands(
            &self.parsed_args.arguments,
            &cwd,
            &abs_externs,
            &extern_hashes,
        )?;
        let split_link_coordinates = (self.parsed_args.link_mode == RustLinkMode::Split)
            .then(|| {
                split_link_coordinate_identity(
                    (&source_files, &source_hashes),
                    &extern_operands,
                    &effective_arguments,
                    &cwd,
                    canonical_paths.as_ref(),
                )
            })
            .transpose()?;
        let source_records = canonical_source_key_records(
            &source_files,
            source_hashes,
            canonical_paths.as_ref(),
            input_roles.as_ref().map(RustInputRoles::explicit_sources),
        );
        let extern_bindings = extern_bindings(&extern_operands);
        // Preserve the request-to-archive association, not filesystem sort
        // order. Empty slots cannot alias another library's contents.
        let mut archive_digests = staticlib_hashes.into_iter().map(|archive| archive.digest);
        let staticlib_hashes = selected_staticlibs
            .iter()
            .map(|path| {
                if path.is_some() {
                    archive_digests
                        .next()
                        .map(Some)
                        .context("missing selected archive digest")
                } else {
                    Ok(None)
                }
            })
            .collect::<Result<Vec<_>>>()?;

        // If you change any of the inputs to the hash, you should change `CACHE_VERSION`.
        let mut m = CompilerKeyHasher::audited("rust-frontend");
        m.audit_field("sccache.key.schema");
        // Hash inputs:
        // 1. A version
        m.update(CACHE_VERSION);
        if self.parsed_args.incremental == IncrementalMode::WorkerPrivate {
            m.delimiter(b"rustc-incremental-v1");
        }
        if let Some(stdin) = &self.stdin {
            m.audit_field("sccache.key.stdin");
            m.delimiter(stdin);
        }
        if is_clippy_driver(&self.executable) {
            m.delimiter(b"clippy-driver");
        }
        m.audit_field("sccache.key.clippy_policy");
        if let Some(policy) = &clippy_policy {
            policy.hash_identity(&mut m, canonical_paths.as_ref());
        }
        m.audit_field("sccache.key.discovery_contract");
        if precise_dependencies {
            m.delimiter(b"rust-selected-binary-dependencies-v1");
        }
        if cargo_manifest.is_some() && !native_discovery {
            m.update(b"cargo-manifest-input-v1");
        }
        if !declared_inputs.is_empty() {
            m.update(b"explicit-compiler-inputs-v1");
        }
        if self.parsed_args.metadata_only_output.is_some() && !self.parsed_args.crate_types.rlib {
            m.update(b"rust-metadata-output-v1");
        }
        // 2. compiler_shlibs_digests
        m.audit_field("sccache.key.compiler_libraries");
        for d in compiler_shlibs_digests.iter() {
            m.update(d.as_bytes());
        }
        // The selected auxiliary closure participates in result identity.
        m.audit_field("sccache.key.dlltool");
        if let Some(plan) = &dlltool_plan {
            m.delimiter(b"rust-dlltool-closure-v1");
            m.delimiter(plan.identity.as_bytes());
        }
        // rustc parses independent codegen fields and output/cfg sets. Key
        // their effective representation rather than their raw spelling.
        let key_arguments =
            super::rust_key_arguments::normalize(&hash_os_string_arguments, target_key.as_deref());
        m.audit_field("sccache.key.arguments");
        hash_rust_argument_pairs(&mut m, key_arguments.len(), key_arguments.iter());
        m.audit_field("sccache.key.native_cpu");
        if NativeCpuField::Target.requested(&effective_arguments)
            || NativeCpuField::Tune.requested(&effective_arguments)
        {
            // Only a command that still asks LLVM to select its native CPU
            // needs host identity. Explicit lowering is already in argv.
            if let Some(profile) = resolved_native_profile.as_ref() {
                profile.hash(&mut HashToDigest { digest: &mut m });
            } else {
                eligibility.reject("unresolved native CPU identity");
            }
        }
        // 4. The digest of all source files (this includes src file from cmdline).
        // 5. The digest of all files listed on the commandline (self.externs).
        // 6. The digests of the native archives actually consumed by rustc.
        // 7. The digest of the content of the target json file specified via `--target` (if any).
        m.audit_field("sccache.key.sources");
        let coverage = native_discovery && native_coverage_enabled(&effective_arguments);
        if opaque || coverage || self.parsed_args.link_mode == RustLinkMode::Split {
            // These result contracts already bind execution coordinates.
            hash_rust_input_group(
                &mut m,
                b"rust-sources-v2",
                source_records.iter().map(|(_, hash)| hash),
            );
        } else {
            let execution_cwd = canonical_paths
                .as_ref()
                .map_or_else(|| cwd.clone(), |paths| paths.canonical_cwd(&cwd));
            let remapping = (native_discovery
                && execution_cwd == cwd
                && !self.parsed_args.exact_outputs
                && native_normalizes_cwd(&effective_arguments))
            .then(|| {
                RustPathRemapping::new(
                    &execution_cwd,
                    &effective_arguments,
                    canonical_paths.as_ref(),
                    true,
                )
            });
            hash_observable_source_records(
                &mut m,
                &source_records,
                &execution_cwd,
                remapping.as_ref(),
            );
        }
        if opaque || coverage {
            m.delimiter(if coverage {
                b"native-coverage-source-observations-v1"
            } else {
                b"native-opaque-source-observations-v1"
            });
            m.update(&(source_records.len() as u128).to_le_bytes());
            for (path, hash) in &source_records {
                super::c::hash_length_prefixed(&mut m, path.as_os_str().as_encoded_bytes());
                super::c::hash_length_prefixed(&mut m, hash.as_bytes());
            }
        }
        m.audit_field("sccache.key.observed_directories");
        if !observed_dirs.is_empty() {
            let directories = observed_dirs
                .iter()
                .map(|path| {
                    canonical_paths
                        .as_ref()
                        .map_or_else(|| path.clone(), |paths| paths.to_canonical(path))
                })
                .collect::<BTreeSet<_>>();
            m.delimiter(b"native-observed-directory-paths-v1");
            m.update(&(directories.len() as u128).to_le_bytes());
            for path in directories {
                super::c::hash_length_prefixed(&mut m, path.as_os_str().as_encoded_bytes());
            }
        }
        #[cfg(all(feature = "dist-client", target_os = "linux"))]
        {
            m.audit_field("sccache.key.workspace_metadata");
            workspace_inputs.hash_identity(
                &mut m,
                canonical_paths.as_ref(),
                workspace_projection
                    .as_deref()
                    .filter(|_| canonical_paths.is_some()),
            )?;
        }
        m.audit_field("sccache.key.extern_bindings");
        hash_rust_extern_bindings(&mut m, &extern_bindings);
        if let Some(coordinates) = split_link_coordinates {
            m.audit_field("sccache.key.link_coordinates");
            m.delimiter(b"rust-split-link-coordinates-v3");
            m.delimiter(coordinates.as_bytes());
        }
        m.audit_field("sccache.key.static_libraries");
        // A split codegen action consumes only archives that are actually
        // bundled into compiler artifacts. Direct linker archives belong to
        // the exact link plan/root identity instead. A file independently
        // read by Rust source or an executed macro remains in source_records.
        let codegen_archives = archive_requests
            .iter()
            .zip(&staticlib_hashes)
            .filter_map(|(request, digest)| {
                (self.parsed_args.link_mode != RustLinkMode::Split
                    || request.usage != ArchiveUse::Link)
                    .then_some(digest)
            })
            .collect::<Vec<_>>();
        m.delimiter(b"rust-selected-staticlibs-v3");
        m.update(&(codegen_archives.len() as u128).to_le_bytes());
        for archive in codegen_archives {
            if let Some(id) = archive {
                m.update(&[1]);
                m.update(id.as_bytes());
            } else {
                m.update(&[0]);
            }
        }
        m.audit_field("sccache.key.target_json");
        hash_rust_input_group(&mut m, b"rust-target-json-v2", &target_json_hash);
        // 8. Source observations and effective compiler controls are inputs.
        // Cargo is an orchestrator; the spelling of an environment variable
        // is not evidence that the compiler consumed its value.
        m.audit_field("sccache.key.observed_environment");
        env_deps.sort();
        env_deps.dedup();
        let execution = compiler_link_environment(
            &env_vars,
            &env_dep_names,
            &self.parsed_args.crate_name,
            is_clippy_driver(&self.executable),
            self.parsed_args.link_mode == RustLinkMode::Whole,
        );
        // Empty sets add no identity. rustc reports unset and empty distinctly;
        // neither the caller environment nor an old-layout salt is necessary.
        if !env_deps.is_empty() {
            hash_observed_environment(&mut m, &env_deps);
        }
        let mut env_vars: Vec<_> = env_vars
            .iter()
            // Filter out RUSTC_COLOR since we control color usage with command line flags.
            // rustc reports an error when both are present.
            .filter(|(k, _)| k != "RUSTC_COLOR" || env_dep_names.contains(k))
            .cloned()
            .collect();
        env_vars.sort();
        m.audit_field("sccache.key.compiler_environment");
        m.delimiter(b"native-compiler-environment-contract-v3");
        // The pinned rustc/LLVM compiler does not consume an epoch
        // for ordinary Rust codegen. Keep it when opaque macros or
        // unsplit native linking can actually consume it.
        let epoch_needed =
            opaque || (!metadata_inputs_only && self.parsed_args.link_mode != RustLinkMode::Split);
        if opaque {
            // Older opaque compiler results could have observed physical
            // source mtimes or permissions. Do not reuse those results
            // across the new deterministic input metadata contract.
            m.delimiter(b"native-opaque-input-metadata-v1");
        }
        for (name, value) in &execution {
            if env_deps.iter().any(|(observed, _)| observed == name) {
                continue;
            }
            if name == "RUSTC_BOOTSTRAP"
                || (epoch_needed && name == "SOURCE_DATE_EPOCH")
                || (opaque
                    && matches!(
                        name.to_str(),
                        Some(
                            "CARGO_PKG_NAME"
                                | "CARGO_PKG_VERSION"
                                | "CARGO_CRATE_NAME"
                                | "CARGO_BIN_NAME"
                        )
                    ))
            {
                name.hash(&mut HashToDigest { digest: &mut m });
                value.hash(&mut HashToDigest { digest: &mut m });
            }
        }
        m.audit_field("sccache.key.clippy_environment");
        if is_clippy_driver(&self.executable) {
            if let Some(clippy) = &clippy_invocation {
                m.delimiter(b"clippy-effective-driver-v1");
                m.update(&[u8::from(clippy.enabled())]);
                for argument in clippy.arguments() {
                    m.delimiter(argument.as_encoded_bytes());
                }
            }
            // Clippy lint flags arrive through CLIPPY_ARGS, not rustc argv.
            // Hash the environment seen by the canonical compiler, rather
            // than the physical spelling of the relocated policy directory.
            // Explicit env!/option_env! observations remain separately hashed
            // above, and the actual policy files are hashed as source inputs.
            for (var, val) in env_vars.iter().filter(|(k, _)| {
                if native_discovery {
                    !env_deps.iter().any(|(name, _)| name == k)
                        && match k.to_str() {
                            Some("CLIPPY_ARGS") => clippy_invocation.is_none() || opaque,
                            Some("CLIPPY_CONF_DIR" | "CARGO_PRIMARY_PACKAGE") => opaque,
                            Some("CLIPPY_DISABLE_DOCS_LINKS" | "CARGO_PKG_RUST_VERSION") => {
                                clippy_enabled || opaque
                            }
                            _ => false,
                        }
                } else {
                    k.starts_with("CLIPPY_") || k == "CARGO_PKG_RUST_VERSION"
                }
            }) {
                let value = canonical_paths.as_ref().map_or_else(
                    || val.clone(),
                    |paths| paths.env_value_to_canonical(var, val),
                );
                var.hash(&mut HashToDigest { digest: &mut m });
                m.update(b"=");
                value.hash(&mut HashToDigest { digest: &mut m });
            }
        }
        // 9. The cwd of the compile. This will wind up in the rlib.
        let hash_cwd = canonical_paths
            .as_ref()
            .map_or_else(|| cwd.clone(), |canonical| canonical.canonical_cwd(&cwd));
        m.audit_field("sccache.key.cwd");
        if native_discovery {
            if opaque {
                m.delimiter(b"native-opaque-process-cwd-v1");
                hash_cwd.hash(&mut HashToDigest { digest: &mut m });
            }
            let effective_cwd = if self.parsed_args.exact_outputs {
                hash_cwd
            } else {
                native_cwd_identity(&hash_cwd, &effective_arguments, canonical_paths.as_ref())
            };
            if effective_cwd != Path::new(NATIVE_REMAPPED_CWD) {
                effective_cwd.hash(&mut HashToDigest { digest: &mut m });
            }
        } else {
            hash_cwd.hash(&mut HashToDigest { digest: &mut m });
        }
        // The driver and shared-library contents already identify the
        // compiler. Its version banner is discovery data, not another input.

        if !self.parsed_args.exact_outputs
            && let Some(metadata) = &self.parsed_args.split_link_metadata
            && !outputs.contains(metadata)
        {
            outputs.push(metadata.clone());
        }
        if !self.parsed_args.exact_outputs
            && self.parsed_args.emit.contains("metadata")
            && self.parsed_args.metadata_only_output.is_none()
        {
            // --print file-names only reports the linked outputs.
            let metadata = outputs
                .iter()
                .filter_map(|name| name.strip_suffix(".rlib"))
                .map(|stem| format!("{stem}.rmeta"))
                .collect::<Vec<_>>();
            for name in metadata {
                if !outputs.contains(&name) {
                    outputs.push(name);
                }
            }
        }

        // Write dep-info from the local prepass rather than restoring it from a
        // cache entry or distributed build server. A cached dep-info can name paths
        // from another checkout or machine and is not a portable compiler artifact.
        if let Some(dep_info_name) = &self.parsed_args.dep_info {
            let dep_info = self.parsed_args.output_dir.join(dep_info_name);
            let targets = (!omit_dep_info_target(&self.parsed_args.arguments))
                .then_some(dep_info.clone())
                .into_iter()
                .chain(outputs.iter().map(|o| self.parsed_args.output_dir.join(o)))
                .collect::<Vec<_>>();
            let text = dep_info_with_targets(
                &dep_info_text,
                targets.iter().map(PathBuf::as_path),
                declared_inputs
                    .iter()
                    .map(PathBuf::as_path)
                    .chain(clippy_response_inputs.iter().map(PathBuf::as_path)),
            )
            .with_context(|| {
                format!(
                    "Failed to derive dep-info for {}",
                    self.parsed_args.crate_name
                )
            })?;
            let path = cwd.join(&dep_info);
            if let Some(parent) = path.parent() {
                fs::create_dir_all(parent)?;
            }
            fs::write(&path, text)
                .with_context(|| format!("Failed to write dep-info to {}", path.display()))?;
        }

        #[cfg(all(feature = "dist-client", target_os = "linux"))]
        let delivery = RustDelivery::new(&self.parsed_args, &outputs, artifacts)?;

        // Convert output files into a map of basename -> full
        // path, and remove some unneeded / non-existing ones,
        // see https://github.com/rust-lang/rust/pull/68799.
        let artifact_dir = if canonical_paths.is_some() {
            canonical_output_dir
                .as_deref()
                .unwrap_or(&self.parsed_args.output_dir)
        } else {
            &self.parsed_args.output_dir
        };
        let mut outputs = outputs
            .into_iter()
            .map(|o| {
                let p = artifact_dir.join(&o);
                let name = if self.parsed_args.exact_outputs {
                    canonical_paths.as_ref().map_or_else(
                        || o.clone(),
                        |paths| {
                            paths
                                .to_canonical(&cwd.join(&p))
                                .to_string_lossy()
                                .into_owned()
                        },
                    )
                } else {
                    o
                };
                (
                    name,
                    ArtifactDescriptor {
                        path: p,
                        optional: false,
                    },
                )
            })
            .collect::<HashMap<_, _>>();
        if let Some(gcno) = &self.parsed_args.gcno {
            let p = artifact_dir.join(gcno);
            outputs.insert(
                gcno.to_string_lossy().into_owned(),
                ArtifactDescriptor {
                    path: p,
                    optional: true,
                },
            );
        }
        let mut arguments = effective_arguments;
        // Request color output unless json was requested. The client will strip colors if needed.
        if !self.parsed_args.has_json
            && !env_dep_names.contains(std::ffi::OsStr::new("RUSTC_COLOR"))
        {
            arguments.push(Argument::WithValue(
                "--color",
                ArgData::Color("always".into()),
                ArgDisposition::Separated,
            ));
        }

        let inputs = source_files
            .iter()
            .chain(workspace_presence)
            .chain(abs_externs.iter())
            .chain(abs_staticlibs.iter())
            .chain(archive_lookup_paths.iter())
            .chain(archive_members.iter())
            .chain(target_json_files.iter())
            .cloned()
            .collect();

        let digest = m.finish();
        input_evidence::record(digest, &source_records, &extern_bindings, &env_deps);
        let key = digest;

        #[cfg(all(feature = "dist-client", target_os = "linux"))]
        let native_link = (self.parsed_args.link_mode != RustLinkMode::None).then(|| {
            if self.parsed_args.link_mode == RustLinkMode::Whole {
                return super::rust_link::NativeLinkLayout {
                    dep_info: None,
                    environment: env_vars.clone(),
                    codegen_only: BTreeSet::new(),
                    link_metadata: BTreeSet::new(),
                    link_archives: BTreeSet::new(),
                    external_linkers,
                    split_codegen: false,
                    builtin_target: builtin_link_target,
                };
            }
            let mut retained = abs_externs
                .iter()
                .zip(&extern_hashes)
                .filter_map(|(path, digest)| digest.is_some().then_some(path))
                .cloned()
                .collect::<std::collections::BTreeSet<_>>();
            retained.extend(
                source_files
                    .iter()
                    .filter(|path| {
                        self.parsed_args
                            .crate_link_paths
                            .iter()
                            .any(|directory| path.starts_with(directory))
                            || path.extension().is_some_and(|ext| {
                                ext == "rlib" || ext == "rmeta" || ext == DLL_EXTENSION
                            })
                    })
                    .cloned(),
            );
            let mut independent = abs_staticlibs
                .iter()
                .chain(&archive_lookup_paths)
                .chain(&archive_members)
                .chain(&target_json_files)
                .chain(&declared_inputs)
                .cloned()
                .collect::<BTreeSet<_>>();
            // Path-valued compiler options can also appear in dep-info.
            // Treat any value that actually names a discovered file as a
            // separate input role rather than inferring it from a suffix.
            for argument in &self.parsed_args.arguments {
                let value = match argument.get_data() {
                    Some(
                        CodeGen(ArgAssignment {
                            value: Some(value), ..
                        })
                        | Unstable(ArgAssignment {
                            value: Some(value), ..
                        }),
                    ) => Some(PathBuf::from(value)),
                    _ => None,
                };
                if let Some(value) = value {
                    independent.insert(cwd.join(value));
                }
            }
            let (link_metadata, link_archives) = if binary_dependencies
                && !custom_backend
                && !is_clippy_driver(&self.executable)
            {
                (
                    input_roles::exclusive_compiler_paths(
                        link_metadata,
                        &abs_externs,
                        &independent,
                    ),
                    // A single -Zlink-only invocation can also assemble
                    // an archive; the external linker closure does not
                    // prove that internal archive writer's input roles.
                    if self.parsed_args.crate_types.rlib || self.parsed_args.crate_types.staticlib {
                        BTreeSet::new()
                    } else {
                        input_roles::exclusive_compiler_paths(
                            link_archives,
                            &abs_externs,
                            &independent,
                        )
                    },
                )
            } else {
                (BTreeSet::new(), BTreeSet::new())
            };
            retained.extend(independent);
            retained.extend(link_metadata.iter().cloned());
            retained.extend(link_archives.iter().cloned());
            let codegen_only = source_files
                .iter()
                .chain(workspace_presence)
                .chain(&abs_externs)
                .filter(|path| !retained.contains(*path))
                .cloned()
                .collect();
            super::rust_link::NativeLinkLayout {
                dep_info: self
                    .parsed_args
                    .dep_info
                    .as_ref()
                    .map(|name| cwd.join(&self.parsed_args.output_dir).join(name)),
                environment: env_vars.clone(),
                codegen_only,
                link_metadata,
                link_archives,
                external_linkers,
                split_codegen: true,
                builtin_target: builtin_link_target,
            }
        });
        #[cfg(all(feature = "dist-client", target_os = "linux"))]
        let standalone_source_projection = native_discovery
            && native.is_none_or(|native| native.literal_paths().is_empty())
            && canonical_paths.is_none()
            && self
                .parsed_args
                .emit
                .iter()
                .any(|kind| !matches!(kind.as_str(), "metadata" | "dep-info"))
            && !opaque
            && !custom_backend
            && !is_clippy_driver(&self.executable)
            && self.stdin.is_none()
            && !self.parsed_args.exact_outputs
            && self.parsed_args.link_mode == RustLinkMode::None
            && !native_coverage_enabled(&arguments)
            && native_normalizes_cwd(&arguments)
            && !operands::requires_physical_layout(&arguments)
            && operands::standalone_source_projection(
                &cwd,
                &arguments,
                source_files.iter().chain(&observed_dirs),
            );
        #[cfg(all(feature = "dist-client", target_os = "linux"))]
        let relocate_output_directory = native_discovery
            && !opaque
            && !custom_backend
            && !is_clippy_driver(&self.executable)
            && !self.parsed_args.exact_outputs
            && self.parsed_args.link_mode == RustLinkMode::None
            && self.parsed_args.emit.contains("link")
            && !native_coverage_enabled(&arguments)
            && native_normalizes_cwd(&arguments)
            && !operands::requires_physical_layout(&arguments);
        if !opaque
            && !custom_backend
            && self.parsed_args.link_mode != RustLinkMode::Whole
            && let Some(clippy) = &clippy_invocation
        {
            clippy.normalize_environment(&mut env_vars, &env_dep_names);
        }

        Ok(HashResult {
            key,
            compilation: Box::new(RustCompilation {
                #[cfg(all(feature = "dist-client", target_os = "linux"))]
                planned: false,
                #[cfg(all(feature = "dist-client", target_os = "linux"))]
                incremental: self.parsed_args.incremental == IncrementalMode::WorkerPrivate,
                #[cfg(all(feature = "dist-client", target_os = "linux"))]
                standalone_source_projection,
                #[cfg(all(feature = "dist-client", target_os = "linux"))]
                private_output_directory: relocate_output_directory
                    .then_some(NATIVE_OUTPUT_DIRECTORY),
                #[cfg(all(feature = "dist-client", target_os = "linux"))]
                result_policy: super::packaging::RustResultPolicy::new(
                    // Relocated inputs must also be qualified for metadata-only
                    // actions: an absolute include can retain a caller spelling
                    // even when the dependency query succeeded physically.
                    self.parsed_args
                        .emit
                        .iter()
                        .any(|kind| !matches!(kind.as_str(), "metadata" | "dep-info"))
                        || opaque
                        || custom_backend
                        || canonical_paths
                            .as_ref()
                            .is_some_and(CanonicalRustPaths::relocates_inputs),
                    !self.parsed_args.exact_outputs,
                    !needs_native_libraries
                        && archive_requests.is_empty()
                        && !custom_backend
                        && self.parsed_args.link_mode != RustLinkMode::Whole,
                ),
                #[cfg(all(feature = "dist-client", target_os = "linux"))]
                projected_dependency_dirs: if binary_dependencies
                    && !opaque
                    && !needs_native_libraries
                    && archive_requests.is_empty()
                    && !self.parsed_args.exact_outputs
                    && self.parsed_args.link_mode != RustLinkMode::Whole
                    && !is_clippy_driver(&self.executable)
                {
                    compiler_projected_dependency_dirs(
                        &self.parsed_args,
                        &cwd,
                        &observed_dirs,
                        &source_files,
                    )
                } else {
                    BTreeSet::new()
                },
                stdin: self.stdin.clone(),
                exact_outputs: self.parsed_args.exact_outputs,
                executable: self.executable.clone(),
                host: self.host.clone(),
                #[cfg(feature = "dist-client")]
                target,
                sysroot: self.sysroot.clone(),
                arguments,
                inputs,
                #[cfg(feature = "dist-client")]
                generated_files,
                #[cfg(all(feature = "dist-client", target_os = "linux"))]
                delivery,
                outputs,
                crate_link_paths: self.parsed_args.crate_link_paths.clone(),
                #[cfg(feature = "dist-client")]
                clippy_policy_dirs: clippy_policy
                    .map_or_else(Vec::new, |policy| policy.directories),
                #[cfg(feature = "dist-client")]
                observed_dirs: observed_dirs.into_iter().collect(),
                crate_name: self.parsed_args.crate_name.clone(),
                cwd,
                env_vars,
                env_dep_names,
                eligibility,
                #[cfg(feature = "dist-client")]
                dlltool_search_dirs: dlltool_plan
                    .as_ref()
                    .map_or_else(Vec::new, |plan| plan.search_dirs.clone()),
                #[cfg(feature = "dist-client")]
                dlltool_files: dlltool_plan.map_or_else(Vec::new, |plan| plan.files),
                canonical_paths,
                #[cfg(all(feature = "dist-client", target_os = "linux"))]
                native_link,
            }),
        })
    }

    fn requires_stdin(&self) -> bool {
        self.parsed_args
            .arguments
            .iter()
            .any(|arg| matches!(arg.get_data(), Some(Stdin)))
    }

    fn set_stdin(&mut self, input: Option<Vec<u8>>) -> Result<()> {
        anyhow::ensure!(
            input.is_some() == <Self as CompilerHasher<T>>::requires_stdin(self),
            "missing or unexpected Rust stdin"
        );
        self.stdin = input.map(Arc::from);
        Ok(())
    }

    fn color_mode(&self) -> ColorMode {
        self.parsed_args.color_mode
    }

    fn output_pretty(&self) -> Cow<'_, str> {
        Cow::Borrowed(&self.parsed_args.crate_name)
    }

    fn box_clone(&self) -> Box<dyn CompilerHasher<T>> {
        Box::new((*self).clone())
    }

    fn language(&self) -> Language {
        Language::Rust
    }
}

/// rustc creates temporary codegen units in its default output directory,
/// even when every final emit has an independent explicit destination. Only
/// declared final outputs are collected from these private writable views.
#[cfg(all(feature = "dist-client", target_os = "linux"))]
fn exact_rust_scratch_directories<'a>(
    arguments: &[Argument<ArgData>],
    cwd: &Path,
    outputs: impl IntoIterator<Item = &'a Path>,
) -> Vec<PathBuf> {
    let out_dir = arguments
        .iter()
        .rev()
        .find_map(|argument| match argument.get_data() {
            Some(OutDir(path)) => Some(path.as_path()),
            _ => None,
        });
    let output_file = arguments
        .iter()
        .rev()
        .find_map(|argument| match argument.get_data() {
            Some(OutputFile(path)) => Some(path.as_path()),
            _ => None,
        });
    let mut directories = vec![out_dir.map_or_else(|| cwd.to_owned(), |path| cwd.join(path))];
    // rustc writes a temporary artifact beside the explicit emit name before
    // streaming it. A dash names stdout, but its scratch parent is cwd.
    if arguments.iter().any(|argument| {
        matches!(argument.get_data(), Some(Emit(value)) if value.split(',').any(|entry| entry.split_once('=').is_some_and(|(_, path)| path == "-")))
    }) {
        directories.push(cwd.to_owned());
    }
    if let Some(path) = output_file {
        // Stream and null destinations still need ordinary disk scratch;
        // neither /dev nor a stream itself is a writable output directory.
        if path == Path::new("-") || path == Path::new("/dev/null") {
            directories.push(cwd.to_owned());
        } else if let Some(parent) = path.parent() {
            directories.push(cwd.join(parent));
        }
    }

    // Split linking merges nested output overlays, but each explicit
    // output's parent must still exist in the immutable input tree.
    directories.extend(outputs.into_iter().filter_map(|output| {
        let path = cwd.join(output);
        if matches!(
            path.to_str(),
            Some("/dev/null" | "/dev/stdout" | "/dev/stderr")
        ) {
            return None;
        }
        path.parent().map(Path::to_owned)
    }));
    directories.sort();
    directories.dedup();
    directories
}

impl Compilation for RustCompilation {
    #[cfg(all(feature = "dist-client", target_os = "linux"))]
    fn native_rust_incremental(&self) -> bool {
        self.incremental
    }

    #[cfg(all(feature = "dist-client", target_os = "linux"))]
    fn native_private_output_directory(&self) -> Option<&'static str> {
        self.private_output_directory
    }

    #[cfg(all(feature = "dist-client", target_os = "linux"))]
    fn native_stdin(&self) -> Option<Arc<[u8]>> {
        self.stdin.clone()
    }

    #[cfg(all(feature = "dist-client", target_os = "linux"))]
    fn native_scratch_directories(&self) -> Vec<PathBuf> {
        if !self.exact_outputs {
            return Vec::new();
        }
        exact_rust_scratch_directories(
            &self.arguments,
            &self.cwd,
            self.outputs.values().map(|output| output.path.as_path()),
        )
    }

    fn generate_native_command(
        &self,
        path_transformer: &mut dist::PathTransformer,
    ) -> Result<crate::compiler::NativeCommand> {
        self.eligibility.require_ready()?;
        trace!("[{}]: compile", self.crate_name);
        if let Some(canonical) = &self.canonical_paths {
            canonical.add_to_transformer(path_transformer);
        }
        #[cfg(all(feature = "dist-client", target_os = "linux"))]
        if self.standalone_source_projection {
            path_transformer.add_replannable_root_mapping(self.cwd.clone(), STANDALONE_SOURCE_ROOT);
            let resolved = self.cwd.canonicalize()?;
            if resolved != self.cwd {
                path_transformer.add_replannable_root_mapping(resolved, STANDALONE_SOURCE_ROOT);
            }
        }
        let mut arguments = self.native_arguments(path_transformer)?;
        let env_vars = self.native_environment(path_transformer)?;
        self.append_native_remaps(path_transformer, &mut arguments)?;
        let sysroot_executable = self.sysroot.join(BINS_DIR).join(
            self.executable
                .file_name()
                .context("missing Rust compiler executable name")?,
        );
        Ok(crate::compiler::NativeCommand {
            address_space: crate::build_runtime::AddressSpaceLayout::Inherited,
            argv0: None,
            executable: path_transformer
                .as_dist(&sysroot_executable)
                .context("Rust compiler executable has no worker mapping")?,
            arguments,
            env_vars,
            cwd: path_transformer
                .as_dist_abs(&self.cwd)
                .context("Rust compiler cwd has no worker mapping")?,
        })
    }

    #[cfg(all(feature = "dist-client", target_os = "linux"))]
    fn native_caller_outputs(&self) -> Vec<PathBuf> {
        self.delivery.dep_info.iter().cloned().collect()
    }

    #[cfg(all(feature = "dist-client", target_os = "linux"))]
    fn native_omit_dep_info_target(&self) -> bool {
        omit_dep_info_target(&self.arguments)
    }

    #[cfg(all(feature = "dist-client", target_os = "linux"))]
    fn native_delivery_messages(&self) -> (Vec<u8>, Vec<u8>) {
        (
            self.delivery.discovery.clone(),
            self.delivery.success.clone(),
        )
    }

    #[cfg(all(feature = "dist-client", target_os = "linux"))]
    fn native_link_layout(&self) -> Option<&super::rust_link::NativeLinkLayout> {
        self.native_link.as_ref()
    }

    #[cfg(feature = "dist-client")]
    fn dist_environment_dependencies(&self) -> Vec<(OsString, Option<OsString>)> {
        self.env_dep_names
            .iter()
            .map(|name| {
                let observed = self
                    .env_vars
                    .iter()
                    .rev()
                    .find(|(key, _)| key == name)
                    .map(|(_, value)| value.as_os_str());
                (name.clone(), observed.map(OsStr::to_owned))
            })
            .collect()
    }

    #[cfg(all(feature = "dist-client", target_os = "linux"))]
    fn into_native_packaging(
        self: Box<Self>,
        path_transformer: dist::PathTransformer,
    ) -> Result<NativePackaging> {
        self.validate_toolchain()?;
        let policy = self.result_policy;
        let virtual_source_locations =
            !is_clippy_driver(&self.executable) && virtual_source_locations(&self.arguments);
        let Self {
            inputs,
            generated_files,
            crate_link_paths,
            projected_dependency_dirs,
            clippy_policy_dirs,
            observed_dirs,
            sysroot,
            env_vars,
            env_dep_names,
            canonical_paths,
            dlltool_files,
            host,
            target,
            executable,
            cwd,
            native_link,
            planned,
            ..
        } = *self;
        let physical_sysroot = sysroot.canonicalize()?;
        let (toolchain_inputs, inputs): (Vec<_>, Vec<_>) = inputs
            .into_iter()
            .partition(|path| path.starts_with(&sysroot) || path.starts_with(&physical_sysroot));
        let mut input_dirs = rust_input_directories(
            crate_link_paths,
            &cwd,
            &env_vars,
            &env_dep_names,
            canonical_paths.as_ref(),
            &executable,
            clippy_policy_dirs,
        )?;
        input_dirs.extend(observed_dirs);
        input_dirs.sort();
        input_dirs.dedup();
        trace!("Declared Rust inputs: {inputs:?}");

        #[cfg(all(
            target_os = "linux",
            any(target_arch = "x86_64", target_arch = "aarch64")
        ))]
        let runtime = RustRuntimeSearch {
            executable,
            cwd,
            environment: env_vars,
            preserve_libraries: planned || env_dep_names.contains(OsStr::new("LD_LIBRARY_PATH")),
        };
        let (codegen_only, link_metadata, link_archives) =
            native_link.map_or_else(Default::default, |layout| {
                (
                    layout.codegen_only,
                    layout.link_metadata,
                    layout.link_archives,
                )
            });
        let inputs_packager = RustInputsPackager {
            input_dirs,
            projected_dependency_dirs,

            inputs,
            codegen_only,
            link_metadata,
            link_archives,
            generated_files,
            path_transformer,
        };
        let canonical = canonical_paths
            .as_ref()
            .is_some_and(CanonicalRustPaths::relocates_toolchain);
        let toolchain_packager = RustToolchainPackager {
            #[cfg(all(
                target_os = "linux",
                any(target_arch = "x86_64", target_arch = "aarch64")
            ))]
            runtime,
            sysroot,
            declared_inputs: toolchain_inputs,
            virtual_source_locations,
            canonical,
            host,
            target,
            dlltool_files,
        };

        Ok(NativePackaging::rust(
            inputs_packager,
            toolchain_packager,
            policy,
        ))
    }

    fn outputs<'a>(&'a self) -> Box<dyn Iterator<Item = FileObjectSource> + 'a> {
        Box::new(self.outputs.iter().map(|(k, v)| FileObjectSource {
            key: k.clone(),
            path: v.path.clone(),
            optional: v.optional,
        }))
    }
}

#[cfg(all(feature = "dist-client", target_os = "linux"))]
impl RustCompilation {
    fn validate_toolchain(&self) -> Result<()> {
        anyhow::ensure!(
            !self
                .env_vars
                .iter()
                .any(|(key, _)| key == OsStr::new("CARGO"))
                || rust_dist_cargo_executable(&self.sysroot).is_some(),
            "native Rust toolchain lacks the Cargo executable required by CARGO in {}",
            self.sysroot.display()
        );
        Ok(())
    }
}

/// The actual binary-dependency query selects crate inputs before
/// codegen. Only exclusive typed crate-search directories qualify for
/// that projection; opaque compiler extensions and any independent
/// directory consumer retain the ordinary runtime namespace contract.
#[cfg(all(feature = "dist-client", target_os = "linux"))]
fn compiler_projected_dependency_dirs(
    parsed: &ParsedArguments,
    cwd: &Path,
    observed_dirs: &BTreeSet<PathBuf>,
    sources: &[PathBuf],
) -> BTreeSet<PathBuf> {
    let output = cwd.join(&parsed.output_dir);
    let independent = parsed
        .static_link_paths
        .iter()
        .chain(observed_dirs)
        .map(|path| cwd.join(path))
        .chain([cwd.to_owned(), output])
        .chain(sources.iter().filter(|path| path.is_dir()).cloned())
        .filter_map(|path| path.canonicalize().ok())
        .collect::<BTreeSet<_>>();
    parsed
        .arguments
        .iter()
        .filter_map(|argument| match argument.get_data() {
            Some(LinkPath(ArgLinkPath { kind, path }))
                if matches!(kind.as_str(), "dependency" | "crate") =>
            {
                cwd.join(path).canonicalize().ok()
            }
            _ => None,
        })
        .filter(|path| path.is_dir() && !independent.contains(path))
        .collect()
}

#[cfg(all(feature = "dist-client", target_os = "linux"))]
fn rust_input_directories(
    crate_link_paths: Vec<PathBuf>,
    cwd: &Path,
    env_vars: &[(OsString, OsString)],
    env_dep_names: &HashSet<OsString>,
    canonical_paths: Option<&CanonicalRustPaths>,
    executable: &Path,
    mut input_dirs: Vec<PathBuf>,
) -> Result<Vec<PathBuf>> {
    for directory in crate_link_paths {
        match fs::metadata(&directory) {
            Ok(metadata) if metadata.is_dir() => input_dirs.push(directory),
            Ok(_) => bail!(
                "Rust dependency search path is not a directory: {}",
                directory.display()
            ),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => {
                return Err(error).context("inspect declared Rust dependency search directory");
            }
        }
    }
    // Observed directory values remain literal in native execution even
    // when independent output and toolchain roots have been relocated.
    if canonical_paths.is_none() {
        input_dirs.push(cwd.to_owned());
    }
    for name in [
        "OUT_DIR",
        "CARGO_MANIFEST_DIR",
        "CARGO_HOME",
        "CARGO_TARGET_DIR",
        "RUSTUP_HOME",
        "TMPDIR",
        "TMP",
        "TEMP",
        "TEMPDIR",
        "HOME",
        "CLIPPY_CONF_DIR",
    ] {
        if (env_dep_names.contains(OsStr::new(name))
            || (canonical_paths.is_some() && matches!(name, "OUT_DIR" | "CARGO_MANIFEST_DIR")))
            && let Some(path) = absolute_env_path(env_vars, name, cwd)
            && path.is_dir()
        {
            input_dirs.push(path);
        }
    }
    if canonical_paths.is_none()
        && is_clippy_driver(executable)
        && let Some(path) = absolute_env_path(env_vars, "CLIPPY_CONF_DIR", cwd)
            .or_else(|| absolute_env_path(env_vars, "CARGO_MANIFEST_DIR", cwd))
        && path.is_dir()
    {
        input_dirs.push(path);
    }
    Ok(input_dirs)
}

#[cfg(all(feature = "dist-client", target_os = "linux"))]
pub(super) struct RustInputsPackager {
    input_dirs: Vec<PathBuf>,
    projected_dependency_dirs: BTreeSet<PathBuf>,

    inputs: Vec<PathBuf>,
    codegen_only: std::collections::BTreeSet<PathBuf>,
    link_metadata: std::collections::BTreeSet<PathBuf>,
    link_archives: std::collections::BTreeSet<PathBuf>,
    generated_files: BTreeMap<PathBuf, Vec<u8>>,
    path_transformer: dist::PathTransformer,
}

#[test]
#[cfg(all(feature = "dist-client", target_os = "linux"))]
fn test_rust_inputs_packager_preserves_manifest_at_canonical_path() -> Result<()> {
    use std::os::unix::ffi::OsStrExt;

    let tempdir = tempfile::Builder::new()
        .prefix("sccache_manifest_dist")
        .tempdir()?;
    let crate_dir = tempdir
        .path()
        .join("registry")
        .join("src")
        .join("fast_image_resize-6.1.0");
    let src_dir = crate_dir.join("src");
    fs::create_dir_all(&src_dir)?;

    let lib_rs = src_dir.join("lib.rs");
    let manifest = crate_dir.join("Cargo.toml");
    let protocol = crate_dir.join("wayland.xml");
    fs::write(&lib_rs, b"pub fn marker() {}\n")?;
    fs::write(
        &manifest,
        br#"[package]
name = "fast_image_resize"
version = "6.1.0"
[package.metadata.sccache]
inputs = ["wayland.xml"]
"#,
    )?;
    fs::write(&protocol, b"<protocol name=\"wayland\"/>\n")?;

    let mut path_transformer = dist::PathTransformer::new();
    path_transformer.add_root_mapping(tempdir.path().to_owned(), "/cargo");

    let mut inputs = cargo_manifest_declared_inputs(&manifest)?;
    inputs.extend([lib_rs.clone(), manifest.clone()]);
    assert!(inputs.contains(&lib_rs));
    assert!(inputs.contains(&manifest));
    assert!(inputs.contains(&protocol));

    let packager = RustInputsPackager {
        projected_dependency_dirs: BTreeSet::new(),
        codegen_only: std::collections::BTreeSet::new(),
        link_metadata: std::collections::BTreeSet::new(),
        link_archives: std::collections::BTreeSet::new(),
        generated_files: BTreeMap::new(),
        inputs,
        path_transformer,

        input_dirs: vec![],
    };

    let tree = packager.native_mapping()?.mapping.prepare()?;
    let paths = tree
        .manifest()
        .entries
        .keys()
        .map(|path| PathBuf::from(std::ffi::OsStr::from_bytes(path.as_bytes())))
        .collect::<Vec<_>>();
    assert!(paths.contains(&PathBuf::from(
        "cargo/registry/src/fast_image_resize-6.1.0/src/lib.rs"
    )));
    assert!(paths.contains(&PathBuf::from(
        "cargo/registry/src/fast_image_resize-6.1.0/Cargo.toml"
    )));
    assert!(paths.contains(&PathBuf::from(
        "cargo/registry/src/fast_image_resize-6.1.0/wayland.xml"
    )));
    Ok(())
}

#[test]
#[cfg(all(feature = "dist-client", target_os = "linux"))]
fn test_native_tree_includes_clippy_config_files_and_empty_directory() -> Result<()> {
    use std::os::unix::ffi::OsStrExt;
    let temp = tempfile::tempdir()?;
    let policy = temp.path().join("policy");
    fs::create_dir_all(&policy)?;
    fs::write(policy.join("clippy.toml"), b"disallowed-names = []\n")?;
    fs::write(
        policy.join(".clippy.toml"),
        b"avoid-breaking-exported-api = true\n",
    )?;

    for empty in [false, true] {
        if empty {
            for name in ["clippy.toml", ".clippy.toml"] {
                fs::remove_file(policy.join(name))?;
            }
            assert_eq!(clippy_config_inputs(&policy), [] as [std::path::PathBuf; 0]);
        }
        let mut transformer = dist::PathTransformer::new();
        transformer.add_root_mapping(policy.clone(), "/clippy-config");
        let packager = RustInputsPackager {
            projected_dependency_dirs: BTreeSet::new(),
            codegen_only: std::collections::BTreeSet::new(),
            link_metadata: std::collections::BTreeSet::new(),
            link_archives: std::collections::BTreeSet::new(),
            generated_files: BTreeMap::new(),
            input_dirs: vec![policy.clone()],

            inputs: if empty {
                vec![]
            } else {
                clippy_config_inputs(&policy)
            },
            path_transformer: transformer,
        };
        let tree = packager.native_mapping()?.mapping.prepare()?;
        let paths = tree
            .manifest()
            .entries
            .keys()
            .map(|path| PathBuf::from(std::ffi::OsStr::from_bytes(path.as_bytes())))
            .collect::<Vec<_>>();
        assert!(paths.iter().any(|p| p == Path::new("clippy-config")));
        if !empty {
            for name in ["clippy.toml", ".clippy.toml"] {
                assert!(paths.contains(&PathBuf::from("clippy-config").join(name)));
            }
        }
    }
    Ok(())
}

#[cfg(feature = "dist-client")]
fn metadata_v12_header(bytes: &[u8]) -> Option<(bool, [u8; 16])> {
    let header = bytes.get(..40)?;
    if !header.starts_with(b"rust\0\0\0\x0c") {
        return None;
    }
    let stub = header[16..24] == [0; 8];
    Some((stub, header[24..40].try_into().ok()?))
}

/// Read just the fixed metadata header of the archive member, not the
/// potentially enormous object code or full metadata.
#[cfg(feature = "dist-client")]
fn rlib_metadata_hash(path: &Path) -> Result<Option<(bool, [u8; 16])>> {
    use object::{
        Object, ObjectSection,
        read::{ReadCache, ReadRef, archive::ArchiveFile},
    };
    let cache = ReadCache::new(fs::File::open(path)?);
    let archive = ArchiveFile::parse(&cache).context("read Rust library archive")?;
    for member in archive.members() {
        let member = member?;
        if member.name() != b"lib.rmeta" {
            continue;
        }
        let (offset, size) = member.file_range();
        let range = cache.range(offset, size);
        let direct = range
            .read_bytes_at(0, size.min(40))
            .map_err(|()| anyhow!("read Rust metadata member header"))?;
        let header = if direct.starts_with(b"rust") {
            direct
        } else {
            let object = object::File::parse(range).context("read Rust metadata object")?;
            let Some(section) = object
                .section_by_name(".rmeta")
                .or_else(|| object.section_by_name("__rmeta"))
            else {
                return Ok(None);
            };
            let Some((offset, size)) = section.file_range() else {
                return Ok(None);
            };
            range
                .read_bytes_at(offset, size.min(40))
                .map_err(|()| anyhow!("read Rust metadata section header"))?
        };
        return Ok(metadata_v12_header(header));
    }
    Ok(None)
}

#[cfg(feature = "dist-client")]
fn rlib_stub_hash(path: &Path) -> Result<Option<[u8; 16]>> {
    Ok(rlib_metadata_hash(path)?.and_then(|(stub, hash)| stub.then_some(hash)))
}

#[cfg(all(test, feature = "dist-client"))]
#[test]
fn wasm_wrapped_rust_metadata_retains_exact_companion() -> Result<()> {
    // Rustc emits lib.rmeta as a WASM object containing a .rmeta custom
    // section, rather than a raw header or an ELF/Mach-O section.
    let directory = tempfile::tempdir()?;
    let library = directory.path().join("libfixture.rlib");
    let companion = library.with_extension("rmeta");
    let hash = [42; 16];
    let mut header = [0; 40];
    header[..8].copy_from_slice(b"rust\0\0\0\x0c");
    header[24..40].copy_from_slice(&hash);
    let mut wasm = b"\0asm\x01\0\0\0".to_vec();
    // Custom section ID, payload length, name length, name, data.
    wasm.extend_from_slice(b"\0\x2f\x06.rmeta");
    wasm.extend_from_slice(&header);
    let mut archive = ar::Builder::new(Vec::new());
    archive.append(
        &ar::Header::new(b"lib.rmeta".to_vec(), u64::try_from(wasm.len())?),
        wasm.as_slice(),
    )?;
    fs::write(&library, archive.into_inner()?)?;
    assert_eq!(rlib_metadata_hash(&library)?, Some((true, hash)));
    assert!(dependency_probe_input(&library, &[]).is_err());
    header[16] = 1;
    fs::write(&companion, header)?;
    assert_eq!(dependency_probe_input(&library, &[])?.as_ref(), companion);
    Ok(())
}

/// Include only matching linkable/metadata companions of compiler-selected
/// libraries. The compiler's dependency list supersedes name-only scanning.
/// Metadata-only compilation does not consume an otherwise unselected
/// linkable sibling. The packager may still deliver complete artifacts.
#[cfg(feature = "dist-client")]
#[derive(Default)]
struct RustBinaryInputs {
    companions: BTreeSet<PathBuf>,
    metadata: BTreeSet<PathBuf>,
    archives: BTreeSet<PathBuf>,
}

#[cfg(feature = "dist-client")]
fn rust_selected_binary_inputs(
    inputs: &[PathBuf],
    search_paths: &[PathBuf],
    include_linkable_companions: bool,
) -> Result<RustBinaryInputs> {
    let mut result = RustBinaryInputs::default();
    for input in inputs {
        match input.extension().and_then(OsStr::to_str) {
            Some("rlib") => {
                if include_linkable_companions {
                    result.archives.insert(input.clone());
                }
                if let Cow::Owned(path) = dependency_probe_input(input, search_paths)? {
                    result.metadata.insert(path.clone());
                    result.companions.insert(path);
                }
            }
            Some("rmeta") if include_linkable_companions => {
                let mut header = [0; 40];
                let mut file = fs::File::open(input)?;
                if file.read_exact(&mut header).is_err() {
                    continue;
                }
                if let Some((false, hash)) = metadata_v12_header(&header) {
                    result.metadata.insert(input.clone());
                    let sibling = input.with_extension("rlib");
                    let name = sibling.file_name().context("missing library basename")?;
                    for candidate in iter::once(sibling.clone())
                        .chain(search_paths.iter().map(|dir| dir.join(name)))
                    {
                        if candidate.is_file()
                            && rlib_metadata_hash(&candidate)
                                .ok()
                                .flatten()
                                .is_some_and(|(_, candidate_hash)| candidate_hash == hash)
                        {
                            result.archives.insert(candidate.clone());
                            result.companions.insert(candidate);
                            break;
                        }
                    }
                }
            }
            _ => {}
        }
    }
    Ok(result)
}

/// rustc's metadata-listing command cannot decode a stub. Locate its full
/// companion, checking the embedded SVH rather than trusting its filename.
#[cfg(feature = "dist-client")]
fn dependency_probe_input<'a>(input: &'a Path, search_paths: &[PathBuf]) -> Result<Cow<'a, Path>> {
    if input.extension() != Some(OsStr::new("rlib")) {
        return Ok(Cow::Borrowed(input));
    }
    let Some(hash) = rlib_stub_hash(input)? else {
        return Ok(Cow::Borrowed(input));
    };
    let sibling = input.with_extension("rmeta");
    let name = sibling
        .file_name()
        .context("Rust metadata companion has no filename")?;
    for candidate in
        iter::once(sibling.clone()).chain(search_paths.iter().map(|dir| dir.join(name)))
    {
        let mut file = match fs::File::open(&candidate) {
            Ok(file) => file,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
            Err(error) => return Err(error.into()),
        };
        let mut header = [0; 40];
        match file.read_exact(&mut header) {
            Ok(()) if metadata_v12_header(&header) == Some((false, hash)) => {
                return Ok(Cow::Owned(candidate));
            }
            Ok(()) => {}
            Err(error) if error.kind() == std::io::ErrorKind::UnexpectedEof => {}
            Err(error) => return Err(error.into()),
        }
    }
    bail!(
        "no full metadata companion with matching crate hash for {}",
        input.display()
    )
}

#[cfg(all(feature = "dist-client", feature = "native-store", target_os = "linux"))]
#[test]
fn native_rust_inputs_retain_complete_dependency_artifacts() -> Result<()> {
    use crate::build_runtime::NativeStore;
    let tmp = tempfile::tempdir()?;
    let source = tmp.path().join("project");
    let deps = source.join("deps");
    fs::create_dir_all(&deps)?;
    let explicit = deps.join("libdirect-abc.rlib");
    let mut bytes = Vec::new();
    {
        let mut archive = ar::Builder::new(&mut bytes);
        archive.append(&ar::Header::new(b"code.o".to_vec(), 4), &b"code"[..])?;
        archive.append(
            &ar::Header::new(b"rust.metadata.bin".to_vec(), 4),
            &b"meta"[..],
        )?;
    }
    fs::write(&explicit, &bytes)?;
    fs::write(deps.join("libtransitive-def.rmeta"), b"metadata")?;
    fs::write(deps.join("unrelated.txt"), b"not a dependency")?;
    fs::write(
        deps.join("libtransitive-other.rlib"),
        b"different build of the same crate",
    )?;
    let mut transformer = dist::PathTransformer::new();
    transformer.add_root_mapping(source, "/work");
    let packager = RustInputsPackager {
        projected_dependency_dirs: BTreeSet::new(),
        codegen_only: std::collections::BTreeSet::new(),
        link_metadata: std::collections::BTreeSet::new(),
        link_archives: std::collections::BTreeSet::new(),
        generated_files: BTreeMap::new(),
        input_dirs: Vec::new(),

        inputs: vec![explicit, deps.join("libtransitive-def.rmeta")],
        path_transformer: transformer,
    };
    let store = NativeStore::open(&tmp.path().join("store"))?;
    let tree = packager
        .native_mapping()?
        .mapping
        .prepare()?
        .import(&store)?;
    let view = tree.materialize(tmp.path(), &mut || Ok(()))?;
    assert_eq!(
        fs::read(view.root().join("work/deps/libdirect-abc.rlib"))?,
        bytes
    );
    assert_eq!(
        fs::read(view.root().join("work/deps/libtransitive-def.rmeta"))?,
        b"metadata"
    );
    assert!(!view.root().join("work/deps/unrelated.txt").exists());
    assert!(
        !view
            .root()
            .join("work/deps/libtransitive-other.rlib")
            .exists()
    );
    Ok(())
}

#[cfg(all(feature = "dist-client", feature = "native-store", target_os = "linux"))]
#[test]
fn canonical_native_generated_inputs_have_stable_metadata_across_leases() -> Result<()> {
    use crate::build_runtime::{
        BlobRef, ContentId, NativeStore, ReferenceBlobProvider, TreeEntry, TreePath,
    };
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    use std::time::{Duration, UNIX_EPOCH};
    let tmp = tempfile::tempdir()?;
    let source = tmp.path().join("project");
    fs::create_dir(&source)?;
    let source_file = source.join("main.rs");
    fs::write(&source_file, b"fn main() {}")?;
    let source_time = UNIX_EPOCH + Duration::from_secs(123);
    fs::File::open(&source_file)?.set_times(std::fs::FileTimes::new().set_modified(source_time))?;
    let content = b"same compiled dependency";
    let blob = BlobRef {
        id: ContentId::of(content),
        size: u64::try_from(content.len())?,
    };
    let capture = |lease: &str, timestamp: u64, reference: bool| -> Result<_> {
        let generated = tmp.path().join(lease);
        fs::create_dir(&generated)?;
        let artifact = generated.join("libdep-123.rmeta");
        fs::write(&artifact, content)?;
        std::fs::set_permissions(&artifact, std::fs::Permissions::from_mode(0o640))?;
        fs::File::open(&artifact)?.set_times(
            std::fs::FileTimes::new().set_modified(UNIX_EPOCH + Duration::from_secs(timestamp)),
        )?;
        let mut transformer = dist::PathTransformer::new();
        transformer.add_root_mapping(source.clone(), "/build");
        transformer.add_root_mapping(generated, "/intermediate");
        let packager = RustInputsPackager {
            projected_dependency_dirs: BTreeSet::new(),
            codegen_only: std::collections::BTreeSet::new(),
            link_metadata: std::collections::BTreeSet::new(),
            link_archives: std::collections::BTreeSet::new(),
            generated_files: BTreeMap::new(),
            input_dirs: Vec::new(),

            inputs: vec![source_file.clone(), artifact.clone()],
            path_transformer: transformer,
        };
        let mapping = packager.native_mapping()?.mapping;
        let prepared = if reference {
            mapping.prepare_with_references(
                &|_, path| {
                    Ok((path == artifact).then(|| {
                        (
                            blob,
                            ReferenceBlobProvider::new(move |_| {
                                Ok(Box::new(std::io::Cursor::new(content)))
                            }),
                        )
                    }))
                },
                None,
            )?
        } else {
            mapping.prepare()?
        };
        assert_eq!(fs::metadata(&artifact)?.mtime(), i64::try_from(timestamp)?);
        Ok(prepared)
    };
    let first = capture("first-lease", 200, false)?;
    let second = capture("second-lease", 300, true)?;
    assert_eq!(first.id(), second.id());
    let generated_path = TreePath::new(b"intermediate/libdep-123.rmeta".to_vec())?;
    let TreeEntry::File { metadata, .. } = second.manifest().entries[&generated_path] else {
        bail!("missing generated dependency")
    };
    assert_eq!(metadata.mode, 0o644);
    let store = NativeStore::open(&tmp.path().join("store"))?;
    let tree = second.import(&store)?;
    let view = tree.materialize(tmp.path(), &mut || Ok(()))?;
    let actual = fs::metadata(view.root().join("intermediate/libdep-123.rmeta"))?;
    assert_eq!(actual.mtime(), metadata.modified.seconds);
    assert_eq!(actual.mode() & 0o777, 0o644);
    assert_eq!(
        fs::metadata(view.root().join("build/main.rs"))?.mtime(),
        metadata.modified.seconds,
    );
    let changed_source_time = UNIX_EPOCH + Duration::from_secs(456);
    fs::File::open(&source_file)?
        .set_times(std::fs::FileTimes::new().set_modified(changed_source_time))?;
    let changed = capture("third-lease", 400, true)?;
    assert_eq!(second.id(), changed.id());
    assert_eq!(fs::metadata(&source_file)?.modified()?, changed_source_time);
    Ok(())
}

#[cfg(all(feature = "dist-client", target_os = "linux"))]
#[test]
fn physical_native_generated_inputs_have_stable_delivery_metadata() -> Result<()> {
    use std::time::{Duration, UNIX_EPOCH};

    let tmp = tempfile::tempdir()?;
    let root = tmp.path().canonicalize()?;
    let target = root.join("target");
    fs::create_dir(&target)?;
    let source = root.join("lib.rs");
    let artifact = target.join("libdep.rlib");
    fs::write(&source, b"pub fn source() {}")?;
    fs::write(&artifact, b"same library")?;
    let capture = || -> Result<_> {
        let transformer = dist::PathTransformer::new();
        let packager = RustInputsPackager {
            projected_dependency_dirs: BTreeSet::new(),
            codegen_only: std::collections::BTreeSet::new(),
            link_metadata: std::collections::BTreeSet::new(),
            link_archives: std::collections::BTreeSet::new(),
            generated_files: BTreeMap::new(),
            inputs: vec![source.clone(), artifact.clone()],
            input_dirs: Vec::new(),
            path_transformer: transformer,
        };
        Ok(packager.native_mapping()?.mapping.prepare()?.id())
    };
    fs::File::open(&artifact)?
        .set_times(std::fs::FileTimes::new().set_modified(UNIX_EPOCH + Duration::from_secs(123)))?;
    let first = capture()?;
    fs::File::open(&artifact)?
        .set_times(std::fs::FileTimes::new().set_modified(UNIX_EPOCH + Duration::from_secs(456)))?;
    assert_eq!(first, capture()?);
    fs::File::open(&source)?
        .set_times(std::fs::FileTimes::new().set_modified(UNIX_EPOCH + Duration::from_secs(789)))?;
    assert_eq!(first, capture()?);
    Ok(())
}

#[cfg(all(feature = "dist-client", target_os = "linux"))]
#[test]
fn selected_rust_dependency_aliases_have_stable_delivery_metadata() -> Result<()> {
    use std::{
        os::unix::fs::symlink,
        time::{Duration, UNIX_EPOCH},
    };

    let tmp = tempfile::tempdir()?;
    let root = tmp.path().canonicalize()?;
    let target = root.join("deps");
    fs::create_dir(&target)?;
    let source = target.join("lib.rs");
    let explicit = root.join("libexplicit.rlib");
    let alias = target.join("alias.rlib");
    let transitive = target.join("libtransitive.rmeta");
    fs::write(&source, b"pub fn source() {}")?;
    fs::write(&explicit, b"explicit compiled dependency")?;
    fs::write(&transitive, b"transitive compiled dependency")?;
    symlink(&explicit, &alias)?;
    let inputs = vec![source.clone(), alias, transitive.clone()];
    let capture = || -> Result<_> {
        let packager = RustInputsPackager {
            projected_dependency_dirs: BTreeSet::new(),
            codegen_only: std::collections::BTreeSet::new(),
            link_metadata: std::collections::BTreeSet::new(),
            link_archives: std::collections::BTreeSet::new(),
            generated_files: BTreeMap::new(),
            inputs: inputs.clone(),
            input_dirs: Vec::new(),
            path_transformer: dist::PathTransformer::new(),
        };
        Ok(packager.native_mapping()?.mapping.prepare()?.id())
    };
    let before = capture()?;
    for artifact in [&explicit, &transitive] {
        fs::File::open(artifact)?.set_times(
            std::fs::FileTimes::new().set_modified(UNIX_EPOCH + Duration::from_secs(123)),
        )?;
    }
    assert_eq!(before, capture()?);
    fs::File::open(&source)?
        .set_times(std::fs::FileTimes::new().set_modified(UNIX_EPOCH + Duration::from_secs(456)))?;
    assert_eq!(before, capture()?);
    Ok(())
}

#[cfg(all(feature = "dist-client", target_os = "linux"))]
impl RustInputsPackager {
    // The native store shares complete dependency artifacts across actions,
    // including metadata and linkable code. Do not introduce a second
    // representation of rlibs merely to reduce a per-job archive.
    pub(super) fn native_mapping(self) -> Result<pkg::NativeInputPlan> {
        // A compiler snapshot is content and executable class. Caller mtimes
        // and discretionary permission bits are not reproducible build inputs.
        self.discover()?.into_native_input_plan()
    }

    fn discover(self) -> Result<pkg::CompilerInputs> {
        let Self {
            inputs,
            codegen_only,
            link_metadata,
            link_archives,
            generated_files,
            path_transformer,
            input_dirs,
            projected_dependency_dirs,
            ..
        } = self;
        let mut plan = pkg::CompilerInputs::new(path_transformer);
        for input_path in inputs {
            let source_only = codegen_only.contains(&input_path);
            let role = if link_metadata.contains(&input_path) {
                pkg::InputRole::RustMetadata
            } else if link_archives.contains(&input_path) {
                pkg::InputRole::RustArchive
            } else if source_only {
                pkg::InputRole::CodegenOnly
            } else {
                pkg::InputRole::Shared
            };
            if input_path.is_dir() {
                for entry in WalkDir::new(&input_path).follow_links(true) {
                    let entry = entry.with_context(|| {
                        format!("read explicitly tracked directory {}", input_path.display())
                    })?;
                    if entry.file_type().is_dir() {
                        plan.directory(entry.path())?;
                    } else if entry.file_type().is_file() {
                        if source_only {
                            plan.codegen_file(entry.path())?;
                        } else {
                            plan.file(entry.path(), None)?;
                        }
                    } else {
                        bail!(
                            "unsupported entry in explicitly tracked directory: {}",
                            entry.path().display()
                        );
                    }
                }
            } else {
                plan.file_with_role(
                    &input_path,
                    |resolved| generated_files.get(resolved).cloned(),
                    role,
                )?;
            }
        }
        for directory in input_dirs {
            plan.directory(&directory)?;
        }
        for directory in projected_dependency_dirs {
            plan.compiler_projected_directory(&directory)?;
        }
        Ok(plan)
    }
}

#[cfg(all(feature = "dist-client", target_os = "linux"))]
pub(super) struct RustToolchainPackager {
    #[cfg(all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    runtime: RustRuntimeSearch,
    sysroot: PathBuf,
    declared_inputs: Vec<PathBuf>,
    virtual_source_locations: bool,
    dlltool_files: Vec<PathBuf>,
    canonical: bool,
    host: String,
    target: String,
}

#[cfg(all(
    feature = "dist-client",
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
struct RustRuntimeSearch {
    executable: PathBuf,
    cwd: PathBuf,
    environment: Vec<(OsString, OsString)>,
    preserve_libraries: bool,
}

#[cfg(all(
    feature = "dist-client",
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
impl RustRuntimeSearch {
    fn prepare(
        &self,
        builder: &mut pkg::ToolchainPackageBuilder,
        sysroot: &Path,
        canonical: bool,
        opaque: bool,
    ) -> Result<()> {
        use std::os::unix::ffi::{OsStrExt, OsStringExt};

        let rustc = sysroot.join(BINS_DIR).join("rustc");
        let cargo = (is_clippy_driver(&self.executable)
            && self.environment.iter().any(|(name, _)| name == "CARGO"))
        .then(|| rust_dist_cargo_executable(sysroot))
        .flatten();
        let executables = std::iter::once(rustc)
            .chain(std::iter::once(self.executable.clone()))
            .chain(cargo)
            .collect::<Vec<_>>();
        if opaque || self.preserve_libraries {
            for executable in executables {
                builder.add_executable_and_deps(executable, &self.environment, &self.cwd)?;
            }
            return Ok(());
        }
        let libraries = super::c_toolchain::prepare_loader_search(
            builder,
            &executables,
            &self.environment,
            &self.cwd,
        )?;
        let libraries = libraries
            .map(|paths| -> Result<_> {
                let root = sysroot.canonicalize()?;
                let paths = std::env::split_paths(OsStr::from_bytes(&paths))
                    .map(|path| {
                        let resolved = self.cwd.join(path).canonicalize()?;
                        Ok(if canonical {
                            resolved.strip_prefix(&root).map_or_else(
                                |_| resolved.clone(),
                                |relative| Path::new("/rust").join(relative),
                            )
                        } else {
                            resolved
                        })
                    })
                    .collect::<Result<Vec<_>>>()?;
                Ok(std::env::join_paths(paths)?.into_vec())
            })
            .transpose()?;
        builder.set_native_search(None, libraries);
        Ok(())
    }
}

// Keep the runtime and unknown rustlib extensions. Only remove directories
// explicitly identified as standard libraries for other installed targets.
#[cfg(all(feature = "dist-client", target_os = "linux"))]
fn rustlib_entries_for_target(
    rustlib: &Path,
    host: &str,
    target: &str,
    virtual_source_locations: bool,
    mut observe: impl FnMut(&Path),
) -> Result<(Vec<PathBuf>, BTreeSet<String>)> {
    observe(rustlib);
    let mut selected = Vec::new();
    let mut other_targets = BTreeSet::new();
    for entry in fs::read_dir(rustlib)? {
        let entry = entry?;
        let path = entry.path();
        let name = entry.file_name();
        let name_str = name.to_str();

        if pkg::rustlib_ignored_entry(&name)
            || (virtual_source_locations && name_str == Some("rustc-src"))
        {
            continue;
        }

        observe(&path);
        if let Some(name) = name_str
            && name != host
            && name != target
            && path.is_dir()
            && {
                let manifest = rustlib.join(format!("manifest-rust-std-{name}"));
                observe(&manifest);
                manifest.is_file()
            }
        {
            other_targets.insert(name.to_owned());
        } else {
            selected.push(path);
        }
    }
    selected.sort();
    Ok((selected, other_targets))
}

#[cfg(all(test, feature = "dist-client", target_os = "linux"))]
#[test]
fn virtual_source_policy_preserves_explicit_compiler_controls() -> Result<()> {
    let modern = "release: 1.102.0-nightly";
    let parse = |args: &[&str]| -> Result<Vec<Argument<ArgData>>> {
        Ok(ArgsIter::new(args.iter().map(OsString::from), ARGS)
            .with_double_dashes()
            .collect::<std::result::Result<Vec<_>, _>>()?)
    };
    let mut implicit = parse(&["--crate-name", "probe", "src/lib.rs"])?;
    normalize_virtual_source_locations(&mut implicit, modern);
    assert!(virtual_source_locations(&implicit));
    let once = implicit.clone();
    normalize_virtual_source_locations(&mut implicit, modern);
    assert_eq!(implicit, once);
    for flag in [
        "-Ztranslate_remapped_path_to_local_path=yes",
        "-Zsimulate-remapped-rust-src-base=/virtual",
        "-Zremap-cwd-prefix=/virtual",
        "-Zcodegen-backend=custom",
        "--remap-path-prefix=/foo=/bar",
        "--remap-path-scope=diagnostics",
        "--sysroot=/explicit",
        "-Cinstrument-coverage",
    ] {
        let mut arguments = parse(&[flag, "src/lib.rs"])?;
        let original = arguments.clone();
        normalize_virtual_source_locations(&mut arguments, modern);
        assert_eq!(arguments, original, "explicit contract {flag}");
    }
    let mut old = parse(&["src/lib.rs"])?;
    let original = old.clone();
    normalize_virtual_source_locations(&mut old, "release: 1.101.0-nightly");
    assert_eq!(old, original);
    assert!(!virtual_source_locations(&parse(&[
        "-Ztranslate-remapped-path-to-local-path=no",
        "-Ztranslate-remapped-path-to-local-path=yes",
    ])?));
    assert!(virtual_source_locations(&parse(&[
        "-Ztranslate-remapped-path-to-local-path=yes",
        "-Ztranslate_remapped_path_to_local_path=false",
    ])?));
    Ok(())
}

#[cfg(all(test, feature = "dist-client", target_os = "linux"))]
#[test]
fn test_rustlib_entries_keep_host_requested_target_and_unknown_extensions() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let rustlib = temp.path();
    let host = "x86_64-unknown-linux-gnu";
    let target = "wasm32-wasip2";
    let unused = "aarch64-unknown-linux-musl";
    for dir in [host, target, unused, "src", "etc", "custom-extension"] {
        fs::create_dir_all(rustlib.join(dir))?;
        fs::write(rustlib.join(dir).join("file"), b"important")?;
    }
    for triple in [host, target, unused] {
        fs::write(
            rustlib.join(format!("manifest-rust-std-{triple}")),
            b"installed",
        )?;
    }
    fs::write(rustlib.join("components"), b"rustc")?;
    let (selected, _) = rustlib_entries_for_target(rustlib, host, target, false, |_| {})?;
    let names: HashSet<_> = selected
        .iter()
        .filter_map(|path| path.file_name().and_then(std::ffi::OsStr::to_str))
        .collect();
    for keep in [host, target, "custom-extension"] {
        assert!(
            names.contains(keep),
            "required rustlib entry missing: {keep}"
        );
    }
    for skip in [
        unused,
        "src",
        "etc",
        "components",
        "manifest-rust-std-x86_64-unknown-linux-gnu",
        "manifest-rust-std-wasm32-wasip2",
        "manifest-rust-std-aarch64-unknown-linux-musl",
    ] {
        assert!(
            !names.contains(skip),
            "unneeded rustlib entry retained: {skip}"
        );
    }
    Ok(())
}

#[cfg(all(
    test,
    feature = "dist-client",
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
fn fixture_rust_toolchain(
    sysroot: &Path,
    host: &str,
    target: &str,
    executable: PathBuf,
) -> RustToolchainPackager {
    RustToolchainPackager {
        runtime: RustRuntimeSearch {
            executable,
            cwd: sysroot.to_owned(),
            environment: Vec::new(),
            // Exercise the real observed-library-preservation path.
            preserve_libraries: true,
        },
        sysroot: sysroot.to_owned(),
        declared_inputs: Vec::new(),
        virtual_source_locations: false,
        canonical: true,
        host: host.to_owned(),
        target: target.to_owned(),
        dlltool_files: Vec::new(),
    }
}

#[cfg(all(
    test,
    feature = "dist-client",
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
#[test]
fn test_native_toolchain_contains_only_required_installed_targets() -> Result<()> {
    use std::os::unix::ffi::OsStrExt;
    let temp = tempfile::tempdir()?;
    let sysroot = temp.path().join("sysroot");
    let bin = sysroot.join(BINS_DIR);
    let lib = sysroot.join(LIBS_DIR);
    let rustlib = lib.join("rustlib");
    fs::create_dir_all(&bin)?;
    let host = "x86_64-unknown-linux-gnu";
    let target = "wasm32-wasip2";
    let unused = "aarch64-unknown-linux-musl";
    for triple in [host, target, unused] {
        let folder = rustlib.join(triple).join("lib");
        fs::create_dir_all(&folder)?;
        fs::write(folder.join("libstd.rlib"), triple.as_bytes())?;
        fs::write(
            rustlib.join(format!("manifest-rust-std-{triple}")),
            b"installed",
        )?;
    }
    fs::write(lib.join("other_runtime"), b"needed")?;
    fs::copy("/bin/true", bin.join("rustc"))?;
    fs::copy("/bin/true", bin.join("sccache-clippy-driver"))?;
    fs::copy("/bin/true", bin.join("unrelated-tool"))?;
    let tree = fixture_rust_toolchain(&sysroot, host, target, bin.join("sccache-clippy-driver"))
        .package_builder(RustToolchainScope::Compiler)?
        .into_native_toolchain()?
        .mapping
        .prepare()?;
    let paths = tree
        .manifest()
        .entries
        .keys()
        .map(|path| PathBuf::from(std::ffi::OsStr::from_bytes(path.as_bytes())))
        .collect::<Vec<_>>();
    let includes = |fragment: &str| {
        paths
            .iter()
            .any(|path| path.to_string_lossy().ends_with(fragment))
    };
    assert!(includes("rust/bin/sccache-clippy-driver"));
    assert!(!includes("rust/bin/unrelated-tool"));
    assert!(includes("rust/lib/other_runtime"));
    assert!(includes(&format!(
        "rust/lib/rustlib/{host}/lib/libstd.rlib"
    )));
    assert!(includes(&format!(
        "rust/lib/rustlib/{target}/lib/libstd.rlib"
    )));
    assert!(!includes(&format!(
        "rust/lib/rustlib/{unused}/lib/libstd.rlib"
    )));
    Ok(())
}

#[cfg(feature = "dist-client")]
#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
impl RustToolchainPackager {
    pub(super) fn managed_executable(&self) -> &Path {
        &self.runtime.executable
    }

    pub(super) fn managed_covers_inputs(
        &self,
        environment: &crate::server::shared::installations::ManagedEnvironment,
    ) -> Result<bool> {
        use std::os::unix::ffi::OsStrExt;
        let layout = environment.layout()?;
        for dependency in self.dlltool_files.iter().chain(&self.declared_inputs) {
            let Ok(path) = dependency.strip_prefix("/") else {
                return Ok(false);
            };
            if layout.entry(path.as_os_str().as_bytes()).is_none()
                && environment.file(dependency)?.is_none()
            {
                return Ok(false);
            }
        }
        Ok(true)
    }

    pub(super) fn package_builder(
        self,
        scope: RustToolchainScope,
    ) -> Result<pkg::ToolchainPackageBuilder> {
        let alias = self.installation_alias();
        let mut builder = self.runtime_builder(scope, alias.as_deref(), None)?;
        self.add_libraries(scope, &self.target, &mut builder, |_, _| {})?;
        Ok(builder)
    }

    fn installation_alias(&self) -> Option<PathBuf> {
        if self.canonical {
            super::canonical_paths::verified_toolchain_alias(
                &self.runtime.executable,
                &self.sysroot,
            )
            .filter(|alias| alias != &self.sysroot)
        } else {
            None
        }
    }

    fn base_builder(&self, alias: Option<&Path>) -> pkg::ToolchainPackageBuilder {
        let mut builder = pkg::ToolchainPackageBuilder::new();
        if self.canonical {
            builder.add_root_mapping(self.sysroot.clone(), PathBuf::from("/rust"));
            // Both independently prepared layers must suppress the same
            // verified installation alias and preserve internal symlinks.
            if let Some(alias) = alias {
                builder.add_root_mapping(alias.to_owned(), PathBuf::from("/rust"));
            }
        }
        builder
    }

    fn runtime_builder(
        &self,
        scope: RustToolchainScope,
        alias: Option<&Path>,
        installed: Option<(&[crate::build_runtime::PreparedTree], &pkg::InstalledFiles)>,
    ) -> Result<pkg::ToolchainPackageBuilder> {
        let mut builder = self.base_builder(alias);
        builder.add_common()?;
        for dependency in &self.dlltool_files {
            builder.add_file(dependency.clone())?;
        }
        self.runtime.prepare(
            &mut builder,
            &self.sysroot,
            self.canonical,
            scope == RustToolchainScope::Opaque,
        )?;
        if scope == RustToolchainScope::Opaque {
            for executable in [
                rust_dist_cargo_executable(&self.sysroot),
                Some(self.sysroot.join(BINS_DIR).join("rustdoc")),
            ]
            .into_iter()
            .flatten()
            {
                if executable.is_file() {
                    builder.add_executable_and_deps(
                        executable,
                        &self.runtime.environment,
                        &self.runtime.cwd,
                    )?;
                }
            }
        }
        for dependency in &self.declared_inputs {
            if dependency.is_dir() {
                builder.add_dir_contents(dependency)?;
            } else {
                builder.add_file(dependency.clone())?;
            }
        }
        if let Some((tree, installed)) = installed {
            builder.reuse_installed_files(tree, installed)?;
        }
        Ok(builder)
    }

    // Only the installed library selection is reusable independently of the
    // invocation. Loader, opaque executable and supplemental input selection
    // still follow the actual caller environment and declared operands.
    fn add_libraries(
        &self,
        scope: RustToolchainScope,
        target: &str,
        builder: &mut pkg::ToolchainPackageBuilder,
        mut observe: impl FnMut(&Path, pkg::InventoryObservation),
    ) -> Result<BTreeSet<String>> {
        let libs_path = self.sysroot.join(LIBS_DIR);
        let rustlib = libs_path.join("rustlib");
        let mut other_targets = BTreeSet::new();
        observe(&libs_path, pkg::InventoryObservation::Directory);
        for entry in fs::read_dir(&libs_path)? {
            let path = entry?.path();
            observe(&path, pkg::InventoryObservation::Lookup);
            let entries = if path == rustlib && path.is_dir() {
                observe(&rustlib, pkg::InventoryObservation::Directory);
                let (entries, excluded) = rustlib_entries_for_target(
                    &rustlib,
                    &self.host,
                    target,
                    self.virtual_source_locations && scope == RustToolchainScope::Compiler,
                    |path| observe(path, pkg::InventoryObservation::Lookup),
                )?;
                other_targets = excluded;
                entries
            } else {
                vec![path]
            };
            for path in entries {
                if path.is_dir() {
                    builder.add_dir_contents_observed(&path, &mut observe)?;
                } else if path.is_file() {
                    builder.add_file(path)?;
                }
            }
        }
        Ok(other_targets)
    }

    pub(super) fn prepare_package(
        self,
        scope: RustToolchainScope,
        native: Option<&super::native::NativePreparation>,
    ) -> Result<(
        pkg::NativeToolchain,
        Vec<crate::build_runtime::PreparedTree>,
    )> {
        #[cfg(target_env = "gnu")]
        if let Some(native) = native {
            let alias = self.installation_alias();
            if let Some(root) = self.verified_installation(native)? {
                let installed =
                    self.managed_libraries(scope, alias.as_deref(), &root, |mapping| {
                        native.prepare_toolchain_mapping(mapping)
                    })?;
                let builder = self.runtime_builder(scope, alias.as_deref(), None)?;
                root.prefetch(builder.reference_sources())?;
                let runtime =
                    builder.into_native_toolchain_with(|file, mapping, destination| {
                        root.add_reference(file, mapping, destination)
                    })?;
                root.validate()?;
                anyhow::ensure!(
                    self.sysroot.canonicalize()? == root.path(),
                    "installation root alias changed during preparation"
                );
                return Ok((runtime, installed));
            }
            let (installed, files) = self.installed_libraries(scope, alias.as_deref(), native)?;
            let runtime = self
                .runtime_builder(scope, alias.as_deref(), Some((&installed, &files)))?
                .into_native_toolchain()?;
            return Ok((runtime, installed));
        }
        #[cfg(not(target_env = "gnu"))]
        let _ = native;
        Ok((
            self.package_builder(scope)?.into_native_toolchain()?,
            Vec::new(),
        ))
    }
}

#[cfg(all(
    test,
    feature = "dist-client",
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
#[test]
fn native_target_selection_does_not_require_installed_host_std() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let sysroot = temp.path();
    let rustlib = sysroot.join(LIBS_DIR).join("rustlib");
    let bins = sysroot.join(BINS_DIR);
    fs::create_dir_all(&bins)?;
    fs::copy("/bin/true", bins.join("rustc"))?;
    let target = "wasm32-wasip2";
    let unrelated = "aarch64-unknown-linux-musl";
    for triple in [target, unrelated] {
        let directory = rustlib.join(triple).join("lib");
        fs::create_dir_all(&directory)?;
        fs::write(directory.join("libstd.rlib"), triple.as_bytes())?;
        fs::write(
            rustlib.join(format!("manifest-rust-std-{triple}")),
            b"installed",
        )?;
    }
    fs::write(rustlib.join("custom-runtime"), b"required")?;
    fs::write(rustlib.join("components"), b"ledger")?;
    let tree = fixture_rust_toolchain(
        sysroot,
        "x86_64-unknown-linux-gnu",
        target,
        bins.join("rustc"),
    )
    .package_builder(RustToolchainScope::Compiler)?
    .into_native_toolchain()?
    .mapping
    .prepare()?;
    let entries = &tree.manifest().entries;
    for keep in [
        "rust/lib/rustlib/wasm32-wasip2/lib/libstd.rlib",
        "rust/lib/rustlib/custom-runtime",
    ] {
        assert!(entries.contains_key(keep.as_bytes()));
    }
    for skip in [
        "rust/lib/rustlib/aarch64-unknown-linux-musl/lib/libstd.rlib",
        "rust/lib/rustlib/components",
    ] {
        assert!(!entries.contains_key(skip.as_bytes()));
    }
    Ok(())
}

#[cfg(all(
    test,
    feature = "dist-client",
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
#[test]
fn test_native_rust_toolchain_ignores_only_installation_ledger() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let sysroot = temp.path();
    let host = "x86_64-unknown-linux-gnu";
    let rustlib = sysroot.join(LIBS_DIR).join("rustlib");
    let std = rustlib.join(host).join("lib");
    let bins = sysroot.join(BINS_DIR);
    fs::create_dir_all(&std)?;
    fs::create_dir_all(&bins)?;
    fs::copy("/bin/true", bins.join("rustc"))?;
    fs::write(std.join("libstd.rlib"), b"std")?;
    fs::write(
        rustlib.join("manifest-rust-std-x86_64-unknown-linux-gnu"),
        b"installed",
    )?;
    fs::write(rustlib.join("custom-runtime"), b"extension")?;
    let ledger = [
        "components",
        "rust-installer-version",
        "multirust-config.toml",
        "multirust-channel-manifest.toml",
    ];
    for name in ledger {
        fs::write(rustlib.join(name), b"first")?;
    }
    fs::copy("/bin/true", bins.join("cargo"))?;
    fs::copy("/bin/true", bins.join("rustdoc"))?;
    let tree = |scope| -> Result<_> {
        fixture_rust_toolchain(sysroot, host, host, bins.join("rustc"))
            .package_builder(scope)?
            .into_native_toolchain()?
            .mapping
            .prepare()
    };
    let compiler = tree(RustToolchainScope::Compiler)?;
    let opaque = tree(RustToolchainScope::Opaque)?;
    let virtual_tree = |scope, declared_inputs: Vec<PathBuf>| -> Result<_> {
        let mut packager = fixture_rust_toolchain(sysroot, host, host, bins.join("rustc"));
        packager.virtual_source_locations = true;
        packager.declared_inputs = declared_inputs;
        packager
            .package_builder(scope)?
            .into_native_toolchain()?
            .mapping
            .prepare()
    };
    let compiler_source = rustlib.join("rustc-src/rust/compiler/rustc/src/main.rs");
    let absent = virtual_tree(RustToolchainScope::Compiler, Vec::new())?;
    fs::create_dir_all(
        compiler_source
            .parent()
            .context("compiler source directory")?,
    )?;
    fs::write(&compiler_source, b"optional installed source")?;
    let present = virtual_tree(RustToolchainScope::Compiler, Vec::new())?;
    assert_eq!(absent.id(), present.id());
    assert_ne!(absent.id(), tree(RustToolchainScope::Compiler)?.id());
    let declared = virtual_tree(RustToolchainScope::Compiler, vec![compiler_source])?;
    assert_ne!(present.id(), declared.id());
    assert_ne!(
        opaque.id(),
        virtual_tree(RustToolchainScope::Opaque, Vec::new())?.id()
    );
    fs::remove_dir_all(rustlib.join("rustc-src"))?;

    for path in [b"rust/bin/cargo".as_slice(), b"rust/bin/rustdoc".as_slice()] {
        assert!(!compiler.manifest().entries.contains_key(path));
        assert!(opaque.manifest().entries.contains_key(path));
    }
    fs::write(bins.join("unrelated-tool"), b"unused")?;
    fs::write(rustlib.join("manifest-unrelated-tool"), b"unused")?;
    assert_eq!(compiler.id(), tree(RustToolchainScope::Compiler)?.id());
    assert_eq!(opaque.id(), tree(RustToolchainScope::Opaque)?.id());
    for name in ledger {
        fs::write(rustlib.join(name), b"changed")?;
    }
    let unused = "wasm32-wasip2";
    fs::create_dir_all(rustlib.join(unused))?;
    fs::write(rustlib.join(unused).join("libstd.rlib"), b"other target")?;
    fs::write(
        rustlib.join(format!("manifest-rust-std-{unused}")),
        b"installed",
    )?;
    assert_eq!(compiler.id(), tree(RustToolchainScope::Compiler)?.id());
    fs::write(std.join("libstd.rlib"), b"changed std")?;
    assert_ne!(compiler.id(), tree(RustToolchainScope::Compiler)?.id());
    Ok(())
}

#[cfg(test)]
mod test {
    use super::*;

    use crate::compiler::*;
    use crate::mock_command::*;
    use crate::session::CompilationSession;
    use crate::test::utils::*;
    use fs::File;
    use itertools::Itertools;
    use std::ffi::OsStr;
    use std::io::{self, Write};
    use std::sync::{Arc, Mutex};
    use test_case::test_case;

    #[test]
    fn exact_rust_outputs_preserve_emit_destinations_and_normalize_independent_options()
    -> Result<()> {
        let lower = |flags: &[&str]| -> Result<Vec<Argument<ArgData>>> {
            let mut args = ArgsIter::new(flags.iter().map(OsString::from), ARGS)
                .map(|arg| arg.map(|arg| arg.normalize(NormalizedDisposition::Separated)))
                .collect::<std::result::Result<Vec<_>, _>>()?;
            normalize_native_execution_arguments(&mut args, true)?;
            Ok(args)
        };
        let first = lower(&[
            "--emit=link=first",
            "--emit=link=second",
            "-Copt-level=2",
            "--cfg=a",
            "--cfg=b",
        ])?;
        let second = lower(&[
            "--cfg=b",
            "-Copt-level=1",
            "--emit=link=first",
            "--cfg=a",
            "--emit=link=second",
            "-Copt-level=2",
        ])?;
        assert_eq!(first, second);
        let changed = lower(&[
            "--emit=link=second",
            "--emit=link=first",
            "-Copt-level=2",
            "--cfg=a",
            "--cfg=b",
        ])?;
        assert_ne!(first, changed);
        Ok(())
    }

    #[test]
    fn crate_types_have_one_canonical_argument_for_hashing_and_execution() -> Result<()> {
        for (input, expected) in [
            (
                "lib,cdylib,staticlib,proc-macro,custom",
                "cdylib,custom,proc-macro,rlib,staticlib",
            ),
            ("staticlib,rlib,lib,bin,bin", "bin,rlib,staticlib"),
            ("cdylib,rlib", "cdylib,rlib"),
            ("", ""),
        ] {
            let parsed = ArgCrateTypes::process(input.into())?;
            let command = parsed.clone().into_arg_os_string();
            let cache_key = parsed.into_arg_string(&mut |_| None)?;

            assert_eq!(command, OsString::from(expected));
            assert_eq!(cache_key, expected);
        }

        Ok(())
    }

    #[test]
    fn native_cpu_query_environment_ignores_crate_metadata() {
        let environment = |name: &str, path: &str| {
            [
                ("CARGO_PKG_NAME".into(), name.into()),
                ("CARGO_MANIFEST_DIR".into(), path.into()),
                ("OUT_DIR".into(), path.into()),
                ("LD_LIBRARY_PATH".into(), "/compiler/lib".into()),
                ("CLIPPY_ARGS".into(), "--cap-lints=allow".into()),
                ("ARBITRARY_BUILD_INPUT".into(), name.into()),
                ("HOME".into(), path.into()),
                ("SOURCE_DATE_EPOCH".into(), name.into()),
            ]
        };
        let first = cpu_query_environment(&environment("first", "/first"));
        assert_eq!(
            first,
            cpu_query_environment(&environment("second", "/second"))
        );
        assert_eq!(
            first,
            [
                ("LD_LIBRARY_PATH".into(), "/compiler/lib".into()),
                ("CLIPPY_ARGS".into(), "--cap-lints=allow".into()),
            ]
        );
    }

    #[cfg(all(
        feature = "dist-client",
        target_os = "linux",
        target_env = "gnu",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    #[tokio::test]
    #[ignore = "requires installed rustc and Linux ptrace"]
    async fn native_cpu_queries_reuse_actual_compiler_results() -> Result<()> {
        let output = process::Command::new("rustup")
            .args(["which", "rustc"])
            .output()?;
        assert!(output.status.success());
        let rustc = PathBuf::from(std::str::from_utf8(&output.stdout)?.trim());
        let directory = tempfile::tempdir()?;
        let creator = new_creator();
        let pool = tokio::runtime::Handle::current();
        let memo = Arc::new(super::super::probe_memo::ProbeMemo::default());
        let admission =
            super::super::preparation::Admission::default().with_probes(Arc::clone(&memo));
        let environment = [("PATH".into(), "/usr/bin:/bin".into())];
        let query = CompilerQuery {
            executable: &rustc,
            cwd: directory.path(),
            environment: &environment,
            pool: &pool,
        };
        let identity = compiler_query_identity(&[ContentId::of(b"installed compiler fixture")]);
        let other_directory = tempfile::tempdir()?;
        let other_query = CompilerQuery {
            cwd: other_directory.path(),
            ..query
        };
        admission
            .scope(async {
                let profile = query
                    .profile(creator.clone(), Some("native"), identity)
                    .await?;
                let features = query
                    .features(creator.clone(), Some("native"), identity)
                    .await?;
                assert!(native_profile_parts(&profile).is_some());
                let hits = memo.hits();
                assert_eq!(
                    other_query
                        .profile(creator.clone(), Some("native"), identity)
                        .await?,
                    profile
                );
                assert_eq!(
                    other_query
                        .features(creator.clone(), Some("native"), identity)
                        .await?,
                    features
                );
                assert_eq!(memo.hits() - hits, 2, "native CPU probes executed again");
                let changed_identity =
                    compiler_query_identity(&[ContentId::of(b"another compiler")]);
                assert_eq!(
                    other_query
                        .profile(creator, Some("native"), changed_identity)
                        .await?,
                    profile
                );
                assert_eq!(
                    memo.hits() - hits,
                    2,
                    "changed compiler identity reused old result"
                );
                Ok(())
            })
            .await
    }

    #[cfg(all(
        feature = "dist-client",
        target_os = "linux",
        target_env = "gnu",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    #[tokio::test]
    #[ignore = "requires installed rustc and Linux ptrace"]
    async fn target_facts_reuse_across_crates_and_workspaces() -> Result<()> {
        let rustc = process::Command::new("rustup")
            .args(["which", "rustc"])
            .output()?;
        assert!(rustc.status.success());
        let rustc = PathBuf::from(std::str::from_utf8(&rustc.stdout)?.trim());
        let creator = new_creator();
        let pool = tokio::runtime::Handle::current();
        let memo = Arc::new(super::super::probe_memo::ProbeMemo::default());
        let admission =
            super::super::preparation::Admission::default().with_probes(Arc::clone(&memo));
        let identity = ContentId::of(b"installed compiler fixture");
        let target = "x86_64-unknown-linux-gnu";
        admission
            .scope(async {
                for (name, opt) in [("first", "0"), ("second", "3")] {
                    let root = tempfile::tempdir()?;
                    let cwd = root.path();
                    // Built-in targets take precedence over a same-named local spec.
                    fs::write(cwd.join(format!("{target}.json")), b"not a target spec")?;
                    let archive = cwd.join("libprobe.a");
                    fs::write(&archive, b"archive")?;
                    let env = [("CARGO_PKG_NAME".into(), name.into())];
                    let query = || CompilerQuery {
                        executable: &rustc,
                        cwd,
                        environment: &env,
                        pool: &pool,
                    };
                    let parsed = parse_arguments(
                        &[
                            "--crate-name",
                            name,
                            "--crate-type",
                            "staticlib",
                            "--target",
                            target,
                            "-C",
                            &format!("opt-level={opt}"),
                            "--emit=link",
                            "--out-dir",
                            "out",
                            "-L",
                            "native=.",
                            "-l",
                            "static=probe",
                            "lib.rs",
                        ]
                        .map(OsString::from),
                        cwd,
                        NativeLinkPolicy::Split,
                    );
                    let CompilerArguments::Ok(parsed) = parsed else {
                        anyhow::bail!("fixture compilation was not parsed");
                    };
                    assert_builtin_link_spec(&creator, query(), identity, target, name).await?;
                    let types = crate_types::discover(
                        &parsed.arguments,
                        None,
                        &creator,
                        &query(),
                        Some(identity),
                        None,
                    )
                    .await?;
                    assert!(types.archives().staticlib);
                    let selected = parsed
                        .selected_staticlibs(
                            &creator,
                            &rustc,
                            cwd,
                            &env,
                            &parsed.archive_requests(Vec::new()),
                            Some(identity),
                        )
                        .await?;
                    assert_eq!(
                        selected
                            .first()
                            .and_then(Option::as_ref)
                            .map(|archive| archive.path.canonicalize())
                            .transpose()?,
                        Some(archive.canonicalize()?)
                    );
                    assert_eq!(memo.hits(), if name == "first" { 0 } else { 3 });
                    if name == "second" {
                        assert_builtin_link_spec(
                            &creator,
                            query(),
                            identity,
                            "aarch64-unknown-linux-musl",
                            name,
                        )
                        .await?;
                        assert_eq!(memo.hits(), 4);
                    }
                }
                Ok(())
            })
            .await
    }

    #[cfg(all(
        feature = "dist-client",
        target_os = "linux",
        target_env = "gnu",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    async fn assert_builtin_link_spec<T: CommandCreatorSync>(
        creator: &T,
        query: CompilerQuery<'_>,
        identity: ContentId,
        target: &str,
        name: &str,
    ) -> Result<()> {
        let super::super::rust_target::ResolvedTarget::Builtin(spec) =
            (super::super::rust_target::TargetQuery {
                creator,
                query,
                compiler_identity: identity,
                target,
                sysroot: None,
                crate_name: name,
                unstable_options: false,
            })
            .discover()
            .await?
        else {
            anyhow::bail!("built-in target resolved to caller file");
        };
        assert_eq!(spec.arch.as_deref(), target.split('-').next());
        assert_eq!(spec.os.as_deref(), Some("linux"));
        assert!(
            spec.linker_flavor
                .as_deref()
                .is_some_and(|flavor| flavor.starts_with("gnu"))
        );
        Ok(())
    }

    #[cfg(all(
        feature = "dist-client",
        target_os = "linux",
        target_env = "gnu",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    #[tokio::test]
    #[ignore = "requires installed rustc and Linux ptrace"]
    async fn root_metadata_reuses_content_across_roots_and_stdin() -> Result<()> {
        let rustc = process::Command::new("rustup")
            .args(["which", "rustc"])
            .output()?;
        anyhow::ensure!(rustc.status.success(), "rustc not installed");
        let rustc = PathBuf::from(std::str::from_utf8(&rustc.stdout)?.trim());
        let pool = tokio::runtime::Handle::current();
        let creator = new_creator();
        let memo = Arc::new(super::super::probe_memo::ProbeMemo::default());
        let admission =
            super::super::preparation::Admission::default().with_probes(Arc::clone(&memo));
        let environment = [("RUSTC_BOOTSTRAP".into(), "1".into())];
        let compiler = ContentId::of(b"installed compiler fixture");
        admission
            .scope(async {
                for (name, kind, from_stdin, expected_hits) in [
                    ("first", "rlib", false, 0),
                    ("first", "rlib", false, 3),
                    ("second", "staticlib", false, 1),
                    ("second", "staticlib", false, 3),
                    ("first", "rlib", true, 1),
                    ("first", "rlib", true, 3),
                    ("second", "staticlib", true, 1),
                    ("second", "staticlib", true, 3),
                ] {
                    let root = tempfile::tempdir()?;
                    let cwd = root.path();
                    let source = format!(
                        "#![crate_name = \"{name}\"]\n#![crate_type = \"{kind}\"]\npub fn f() {{}}"
                    );
                    let stdin = from_stdin.then_some(source.as_bytes());
                    let operand = if from_stdin { "-" } else { "lib.rs" };
                    if !from_stdin {
                        fs::write(cwd.join(operand), &source)?;
                    }
                    let CompilerArguments::Ok(parsed) =
                        parse_arguments(&[OsString::from(operand)], cwd, NativeLinkPolicy::Split)
                    else {
                        bail!("root metadata fixture not parsed");
                    };
                    let paths = root_metadata_paths(&parsed.arguments, stdin, cwd, None)?;
                    let digests = hash_all(&paths, &pool).await?;
                    let identity = Some(root_metadata_identity(compiler, &digests, stdin)?);
                    let query = CompilerQuery {
                        executable: &rustc,
                        cwd,
                        environment: &environment,
                        pool: &pool,
                    };
                    let before = memo.hits();
                    assert_eq!(
                        query
                            .crate_name(&creator, &parsed.arguments, stdin, identity)
                            .await?,
                        name
                    );
                    let types = crate_types::discover(
                        &parsed.arguments,
                        stdin,
                        &creator,
                        &query,
                        Some(compiler),
                        identity,
                    )
                    .await?;
                    assert_eq!(types.archives().rlib, kind == "rlib");
                    assert_eq!(types.archives().staticlib, kind == "staticlib");
                    assert_eq!(
                        memo.hits() - before,
                        expected_hits,
                        "source {name} via {operand}"
                    );
                }
                Ok(())
            })
            .await
    }

    #[test]
    fn test_parse_native_profile() {
        let ir =
            r#"attributes #0 = { "target-cpu"="znver2" "target-features"="+sse2,+avx2,-avx512f" }"#;
        assert_eq!(
            parse_native_profile(ir).unwrap(),
            "znver2|+sse2,+avx2,-avx512f"
        );
    }

    #[test]
    fn test_parse_cfg_target_features() {
        let cfg = "target_arch=\"x86_64\"\ntarget_feature=\"sse2\"\ntarget_feature=\"avx2\"\n";
        assert_eq!(
            parse_cfg_target_features(cfg),
            BTreeSet::from(["avx2".to_owned(), "sse2".to_owned()])
        );
    }

    #[test]
    fn test_explicit_native_feature_delta() {
        let native = BTreeSet::from(["avx2".to_owned(), "sse2".to_owned()]);
        let baseline = BTreeSet::from(["sse2".to_owned(), "sse3".to_owned()]);
        assert_eq!(
            explicit_native_feature_delta(&native, &baseline),
            "+avx2,+sse2,-sse3"
        );
    }

    #[test]
    fn test_rewrite_native_target_cpu() {
        let mut args = vec![Argument::WithValue(
            "-C",
            CodeGen(ArgAssignment {
                key: "target-cpu".into(),
                value: Some("native".into()),
            }),
            ArgDisposition::Separated,
        )];
        assert!(NativeCpuField::Target.requested(&args));
        rewrite_native_target_cpu(&mut args, "x86-64", "+avx2,+sse2");
        assert!(!NativeCpuField::Target.requested(&args));
        assert_eq!(
            args[0].iter_os_strings().collect::<Vec<_>>(),
            vec![OsString::from("-C"), OsString::from("target-cpu=x86-64")]
        );
        assert_eq!(
            args[1].iter_os_strings().collect::<Vec<_>>(),
            vec![
                OsString::from("-C"),
                OsString::from("target-feature=+avx2,+sse2")
            ]
        );
    }

    #[test]
    fn test_rewrite_native_target_cpu_preserves_user_feature_override_order() {
        let target_feature = |value: &str| {
            Argument::WithValue(
                "-C",
                CodeGen(ArgAssignment {
                    key: "target-feature".into(),
                    value: Some(value.into()),
                }),
                ArgDisposition::Separated,
            )
        };
        let target_cpu_native = || {
            Argument::WithValue(
                "-C",
                CodeGen(ArgAssignment {
                    key: "target-cpu".into(),
                    value: Some("native".into()),
                }),
                ArgDisposition::Separated,
            )
        };

        for mut args in [
            vec![target_feature("-avx2"), target_cpu_native()],
            vec![target_cpu_native(), target_feature("-avx2")],
        ] {
            rewrite_native_target_cpu(&mut args, "x86-64", "+avx2,+sse2");
            let features = args
                .iter()
                .filter_map(|arg| match arg.get_data() {
                    Some(CodeGen(ArgAssignment { key: opt, value }))
                        if option_is(opt, "target-feature") =>
                    {
                        value.clone()
                    }
                    _ => None,
                })
                .collect::<Vec<_>>();
            assert_eq!(features, ["+avx2,+sse2", "-avx2"]);
        }
    }

    #[test]
    fn test_native_tune_requested() {
        let args = vec![Argument::WithValue(
            "-Z",
            Unstable(ArgAssignment {
                key: "tune-cpu".into(),
                value: Some("native".into()),
            }),
            ArgDisposition::Separated,
        )];
        assert!(NativeCpuField::Tune.requested(&args));
        assert!(!NativeCpuField::Target.requested(&args));
    }

    #[test]
    fn test_native_cpu_detection_uses_last_value() {
        let codegen = |value: &str| {
            Argument::WithValue(
                "-C",
                CodeGen(ArgAssignment {
                    key: "target-cpu".into(),
                    value: Some(value.into()),
                }),
                ArgDisposition::Separated,
            )
        };
        assert!(!NativeCpuField::Target.requested(&[codegen("native"), codegen("znver2")]));
        assert!(NativeCpuField::Target.requested(&[codegen("znver2"), codegen("native")]));

        let tune = |value: &str| {
            Argument::WithValue(
                "-Z",
                Unstable(ArgAssignment {
                    key: "tune-cpu".into(),
                    value: Some(value.into()),
                }),
                ArgDisposition::Separated,
            )
        };
        assert!(!NativeCpuField::Tune.requested(&[tune("native"), tune("znver2")]));
        assert!(NativeCpuField::Tune.requested(&[tune("znver2"), tune("native")]));
    }

    #[test]
    fn native_bootstrap_permission_matches_compiler_channel() {
        let stable = "rustc 1.99.1";
        let nightly = "rustc 1.100.0-nightly";
        assert!(!native_unstable_permission(stable, &[]).allows(Some("core")));
        assert!(native_unstable_permission(nightly, &[]).allows(None));
        let bootstrap = |value: &str| (OsString::from("RUSTC_BOOTSTRAP"), OsString::from(value));
        for (version, value, name, expected) in [
            (stable, "1", None, true),
            (stable, "core,macros", Some("core"), true),
            (stable, "core,macros", Some("other"), false),
            (stable, "core", None, false),
            (nightly, "-1", Some("core"), false),
            (nightly, "other", Some("core"), true),
            (
                nightly,
                "-allow-unstable-compiler-flags=1",
                Some("core"),
                false,
            ),
        ] {
            assert_eq!(
                native_unstable_permission(version, &[bootstrap(value)]).allows(name),
                expected
            );
        }
        assert!(
            !native_unstable_permission(stable, &[bootstrap("1"), bootstrap("-1")])
                .allows(Some("core"))
        );
    }

    #[test]
    fn native_kbuild_explicit_output_contract() {
        for (args, split_link) in [
            (
                &[
                    "--crate-name",
                    "core",
                    "--crate-type=rlib",
                    "--sysroot=/dev/null",
                    "--emit=dep-info=rust/.core.o.d",
                    "--emit=obj=rust/core.o",
                    "--emit=metadata=rust/libcore.rmeta",
                    "core.rs",
                ][..],
                false,
            ),
            (
                &[
                    "--crate-name",
                    "macros",
                    "--crate-type=proc-macro",
                    "--extern",
                    "proc_macro",
                    "--emit=dep-info=rust/.libmacros.so.d",
                    "--emit=link=rust/libmacros.so",
                    "macros.rs",
                ][..],
                true,
            ),
        ] {
            let args = args.iter().map(OsString::from).collect::<Vec<_>>();
            let CompilerArguments::Ok(parsed) = parse_arguments(
                &args,
                Path::new("."),
                NativeLinkPolicy::Named("core,macros"),
            ) else {
                panic!("Kbuild invocation rejected");
            };
            assert!(parsed.exact_outputs);
            assert_eq!(parsed.link_mode == RustLinkMode::Split, split_link);
            assert!(parsed.dep_info.is_none());
            assert!(parsed.emit.contains("dep-info"));
            if !split_link {
                assert!(parsed.emit.contains("obj"));
                assert!(parsed.emit.contains("metadata"));
                assert!(parsed.arguments.iter().any(|arg| matches!(
                    arg.get_data(), Some(Sysroot(path)) if path == Path::new("/dev/null")
                )));
            }
        }
    }

    #[cfg(all(feature = "dist-client", target_os = "linux"))]
    #[test]
    fn native_kbuild_link_discovery_preserves_compiler_context() -> Result<()> {
        let arguments = [
            "--sysroot=old-root",
            "--crate-name=old",
            "--sysroot",
            "custom-root",
            "--crate-name",
            "macros",
            "--target=custom-host",
            "-Clinker=/usr/bin/gcc",
            "macros.rs",
        ]
        .map(OsString::from);
        let discovery = native_link_discovery(&arguments)?;
        assert_eq!(discovery.sysroot.as_deref(), Some(Path::new("custom-root")));
        assert_eq!(discovery.crate_name.as_deref(), Some("macros"));
        assert_eq!(discovery.target.as_deref(), Some(OsStr::new("custom-host")));
        assert_eq!(
            discovery.linker.as_deref(),
            Some(OsStr::new("/usr/bin/gcc"))
        );
        Ok(())
    }

    #[cfg(all(feature = "dist-client", target_os = "linux"))]
    #[test]
    fn native_kbuild_codegen_scratch_is_independent_of_emit_destinations() {
        let cwd = Path::new("/checkout");
        for (extra, expected) in [
            (
                &["--emit=obj=rust/core.o,metadata=rust/libcore.rmeta"][..],
                vec![cwd.to_owned()],
            ),
            (
                &["--out-dir=private", "--emit=obj=rust/core.o"][..],
                vec![cwd.join("private")],
            ),
            (
                &["--out-dir=private", "-o", "other/core.o"][..],
                vec![cwd.join("other"), cwd.join("private")],
            ),
            (
                &["--out-dir=private", "-o", "/dev/null"][..],
                vec![cwd.to_owned(), cwd.join("private")],
            ),
            (
                &["--out-dir=private", "--emit=metadata=-"][..],
                vec![cwd.to_owned(), cwd.join("private")],
            ),
        ] {
            let arguments = [
                "--crate-name",
                "core",
                "--crate-type=rlib",
                "--sysroot=/dev/null",
                "core.rs",
            ]
            .into_iter()
            .chain(extra.iter().copied())
            .map(OsString::from)
            .collect::<Vec<_>>();
            let CompilerArguments::Ok(parsed) =
                parse_arguments(&arguments, cwd, NativeLinkPolicy::Split)
            else {
                panic!("exact Rust invocation rejected");
            };
            assert_eq!(
                exact_rust_scratch_directories(&parsed.arguments, cwd, []),
                expected
            );
        }
    }

    #[cfg(all(feature = "dist-client", target_os = "linux"))]
    #[test]
    fn native_exact_split_output_parents_exist_inside_codegen_overlay() {
        let cwd = Path::new("/checkout");
        let outputs = [
            Path::new("rust/.libmacros.so.d"),
            Path::new("/checkout/rust/libmacros.so"),
            Path::new("../artifacts/library.so"),
            Path::new("/dev/null"),
            Path::new("/dev/stdout"),
        ];
        assert_eq!(
            exact_rust_scratch_directories(&[], cwd, outputs),
            [cwd.to_owned(), cwd.join("../artifacts"), cwd.join("rust")]
        );
    }

    #[test]
    fn explicit_sysroot_requires_exact_native_identity() {
        let arguments = [
            "--crate-name",
            "lib",
            "--crate-type=rlib",
            "--emit=metadata",
            "--out-dir=out",
            "--sysroot",
            "custom",
            "lib.rs",
        ]
        .map(OsString::from);
        let CompilerArguments::Ok(parsed) =
            parse_arguments(&arguments, Path::new("."), NativeLinkPolicy::Split)
        else {
            panic!("explicit sysroot rejected");
        };
        assert!(parsed.exact_outputs);
    }

    #[test_case::test_case("bin", false, true; "executable")]
    #[test_case::test_case("rlib", true, true; "test_harness")]
    #[test_case::test_case("cdylib", false, true; "native_shared_library")]
    #[test_case::test_case("staticlib", false, true; "native_static_library")]
    #[test_case::test_case("rlib", false, false; "rlib")]
    #[test_case::test_case("proc-macro", false, true; "proc_macro")]
    #[test_case::test_case("dylib", false, true; "rust_dynamic_library")]
    #[test_case::test_case("rlib,cdylib", false, true; "mixed_metadata")]
    #[test_case::test_case("rlib,dylib", false, true; "mixed_rust_metadata")]
    fn native_link_policy_splits_all_linked_crates(
        crate_type: &str,
        test_harness: bool,
        expected: bool,
    ) {
        let mut args = [
            "--crate-name",
            "probe",
            "--crate-type",
            crate_type,
            "--out-dir",
            "out",
            "--emit=metadata,link,dep-info",
            "probe.rs",
        ]
        .map(OsString::from)
        .to_vec();
        if test_harness {
            args.push("--test".into());
        }
        match parse_arguments(&args, Path::new("."), NativeLinkPolicy::Split) {
            CompilerArguments::Ok(parsed) => {
                assert_eq!(parsed.link_mode == RustLinkMode::Split, expected);
                if expected {
                    assert_eq!(
                        parsed.split_link_metadata.as_deref(),
                        Some("libprobe.rmeta")
                    );
                }
            }
            other => panic!("unexpected native policy outcome {other:?}"),
        }
    }

    fn _parse_arguments(arguments: &[String]) -> CompilerArguments<ParsedArguments> {
        let arguments = arguments.iter().map(OsString::from).collect::<Vec<_>>();
        parse_arguments(&arguments, ".".as_ref(), NativeLinkPolicy::Unsupported)
    }

    macro_rules! parses {
        ( $( $s:expr ),* ) => {
            match _parse_arguments(&[ $( $s.to_string(), )* ]) {
                CompilerArguments::Ok(a) => a,
                o => panic!("Got unexpected parse result: {:?}", o),
            }
        }
    }

    macro_rules! fails {
        ( $( $s:expr ),* ) => {
            match _parse_arguments(&[ $( $s.to_string(), )* ]) {
                CompilerArguments::Ok(_) => panic!("Should not have parsed ok: `{}`", stringify!($( $s, )*)),

                o => o,
            }
        }
    }

    const TEST_RUSTC_VERSION: &str = r"
rustc 1.66.1 (90743e729 2023-01-10)
binary: rustc
commit-hash: 90743e7298aca107ddaa0c202a4d3604e29bfeb6
commit-date: 2023-01-10
host: x86_64-unknown-linux-gnu
release: 1.66.1
LLVM version: 15.0.2
";

    #[test]
    fn stdin_is_a_typed_compiler_input() {
        let parsed = parses!(
            "--emit=metadata",
            "--out-dir=out",
            "--crate-name=source",
            "--crate-type=rlib",
            "-"
        );
        assert!(
            parsed
                .arguments
                .iter()
                .any(|arg| matches!(arg.get_data(), Some(Stdin)))
        );
        assert!(matches!(
            fails!(
                "--emit=metadata",
                "--out-dir=out",
                "--crate-name=source",
                "--crate-type=rlib",
                "-",
                "source.rs"
            ),
            CompilerArguments::CannotCache(..)
        ));
    }

    #[test]
    fn test_parse_arguments_simple() {
        let h = parses!(
            "--emit",
            "link",
            "foo.rs",
            "--out-dir",
            "out",
            "--crate-name",
            "foo",
            "--crate-type",
            "lib"
        );
        assert_eq!(h.output_dir.to_str(), Some("out"));
        assert!(h.dep_info.is_none());
        assert_eq!(h.externs, [] as [std::path::PathBuf; 0]);
        let h = parses!(
            "--emit=link",
            "foo.rs",
            "--out-dir",
            "out",
            "--crate-name=foo",
            "--crate-type=lib"
        );
        assert_eq!(h.output_dir.to_str(), Some("out"));
        assert!(h.dep_info.is_none());
        let h = parses!(
            "--emit",
            "link",
            "foo.rs",
            "--out-dir=out",
            "--crate-name=foo",
            "--crate-type=lib"
        );
        assert_eq!(h.output_dir.to_str(), Some("out"));
        assert_eq!(
            parses!(
                "--emit",
                "link",
                "-C",
                "opt-level=1",
                "foo.rs",
                "--out-dir",
                "out",
                "--crate-name",
                "foo",
                "--crate-type",
                "lib"
            ),
            parses!(
                "--emit=link",
                "-Copt-level=1",
                "foo.rs",
                "--out-dir=out",
                "--crate-name=foo",
                "--crate-type=lib"
            )
        );
        let h = parses!(
            "--emit",
            "link,dep-info",
            "foo.rs",
            "--out-dir",
            "out",
            "--crate-name",
            "my_crate",
            "--crate-type",
            "lib",
            "-C",
            "extra-filename=-abcxyz"
        );
        assert_eq!(h.output_dir.to_str(), Some("out"));
        assert_eq!(h.dep_info.unwrap().to_str().unwrap(), "my_crate-abcxyz.d");
    }

    #[test]
    fn test_parse_arguments_rejects_missing_or_unsupported_options() {
        fails!(
            "--emit",
            "link",
            "--out-dir",
            "out",
            "--crate-name=foo",
            "--crate-type=lib"
        );
        fails!(
            "--emit",
            "link",
            "foo.rs",
            "--crate-name=foo",
            "--crate-type=lib"
        );
        fails!(
            "--emit",
            "asm",
            "foo.rs",
            "--out-dir",
            "out",
            "--crate-name=foo",
            "--crate-type=lib"
        );
        fails!(
            "--emit",
            "asm,link",
            "foo.rs",
            "--out-dir",
            "out",
            "--crate-name=foo",
            "--crate-type=lib"
        );
        fails!(
            "--emit",
            "asm,link,dep-info",
            "foo.rs",
            "--out-dir",
            "out",
            "--crate-name=foo",
            "--crate-type=lib"
        );
        fails!(
            "--emit",
            "link",
            "foo.rs",
            "--out-dir",
            "out",
            "--crate-name=foo"
        );
        fails!(
            "--emit",
            "link",
            "foo.rs",
            "--out-dir",
            "out",
            "--crate-type=lib"
        );
    }

    #[test]
    fn test_parse_arguments_cargo_link_invocation() {
        // From an actual cargo compilation, with some args shortened:
        let h = parses!(
            "--crate-name",
            "foo",
            "src/lib.rs",
            "--crate-type",
            "lib",
            "--emit=dep-info,link",
            "-C",
            "debuginfo=2",
            "-C",
            "metadata=d6ae26f5bcfb7733",
            "-C",
            "extra-filename=-d6ae26f5bcfb7733",
            "--out-dir",
            "/foo/target/debug/deps",
            "-L",
            "dependency=/foo/target/debug/deps",
            "--extern",
            "libc=/foo/target/debug/deps/liblibc-89a24418d48d484a.rlib",
            "--extern",
            "log=/foo/target/debug/deps/liblog-2f7366be74992849.rlib"
        );
        assert_eq!(h.output_dir.to_str(), Some("/foo/target/debug/deps"));
        assert_eq!(h.crate_name, "foo");
        assert_eq!(
            h.dep_info.unwrap().to_str().unwrap(),
            "foo-d6ae26f5bcfb7733.d"
        );
        assert_eq!(
            h.externs,
            ovec![
                "/foo/target/debug/deps/liblibc-89a24418d48d484a.rlib",
                "/foo/target/debug/deps/liblog-2f7366be74992849.rlib"
            ]
        );
    }

    #[test]
    fn rust_queries_are_not_rejected_compilations() {
        for args in [
            &[
                "-",
                "--crate-name",
                "___",
                "--print=file-names",
                "--crate-type",
                "bin",
            ][..],
            &["--sysroot", "/some/sysroot", "--print", "target-libdir"],
            &["--print=cfg", "-"],
            &["-vV"],
            &["-Vv"],
            &["-h"],
        ] {
            let args = args.iter().map(OsString::from).collect::<Vec<_>>();
            assert_eq!(
                parse_arguments(&args, Path::new("."), NativeLinkPolicy::Unsupported),
                CompilerArguments::NotCompilation
            );
        }
        // Do not interpret strings consumed by another option as queries.
        assert!(matches!(
            fails!("-", "--cfg", "--print", "--emit=metadata"),
            CompilerArguments::CannotCache(_, _)
        ));
    }

    #[test]
    fn test_parse_arguments_non_cacheable_crate_type_details() {
        let bin = fails!(
            "--emit",
            "link",
            "foo.rs",
            "--out-dir",
            "out",
            "--crate-name",
            "foo",
            "--crate-type",
            "bin"
        );
        assert_eq!(
            bin,
            CompilerArguments::CannotCache("crate-type", Some("bin".to_string()))
        );

        let proc_macro = fails!(
            "--emit",
            "link",
            "foo.rs",
            "--out-dir",
            "out",
            "--crate-name",
            "foo",
            "--crate-type",
            "proc-macro"
        );
        assert_eq!(
            proc_macro,
            CompilerArguments::CannotCache("crate-type", Some("proc-macro".to_string()))
        );

        let multiple = fails!(
            "--emit",
            "link",
            "foo.rs",
            "--out-dir",
            "out",
            "--crate-name",
            "foo",
            "--crate-type",
            "proc-macro,bin"
        );
        assert_eq!(
            multiple,
            CompilerArguments::CannotCache("crate-type", Some("bin,proc-macro".to_string()))
        );

        let missing = fails!(
            "--emit",
            "link",
            "foo.rs",
            "--out-dir",
            "out",
            "--crate-name",
            "foo"
        );
        assert_eq!(
            missing,
            CompilerArguments::CannotCache("crate-type", Some("No crate-type passed".to_string()))
        );
    }

    #[test]
    fn test_metadata_only_all_crate_types_and_test_harness() {
        for crate_type in [
            None,
            Some("bin"),
            Some("lib"),
            Some("proc-macro"),
            Some("dylib"),
            Some("cdylib"),
            Some("staticlib"),
            Some("rlib,staticlib,cdylib"),
        ] {
            for test_harness in [false, true] {
                let mut args = vec![
                    "--crate-name",
                    "foo",
                    "--out-dir",
                    "out",
                    "-C",
                    "extra-filename=-abc",
                    "foo.rs",
                ];
                if let Some(ty) = crate_type {
                    args.extend(["--crate-type", ty]);
                }
                if test_harness {
                    args.push("--test");
                }
                args.extend(["--emit", "dep-info,metadata"]);
                let args = args.into_iter().map(OsString::from).collect::<Vec<_>>();
                let CompilerArguments::Ok(parsed) =
                    parse_arguments(&args, Path::new("."), NativeLinkPolicy::Unsupported)
                else {
                    panic!("metadata-only compile rejected: {args:?}");
                };
                assert_eq!(
                    parsed.metadata_only_output.as_deref(),
                    Some("libfoo-abc.rmeta")
                );
            }
        }
        assert_eq!(
            fails!(
                "--test",
                "--crate-type",
                "lib",
                "--emit",
                "link",
                "--out-dir",
                "out",
                "--crate-name",
                "foo",
                "foo.rs"
            ),
            CompilerArguments::CannotCache("crate-type", Some("test harness".to_owned()))
        );
    }

    #[test]
    fn test_parse_arguments_wasip2_cdylib_is_cacheable() {
        let parsed = parses!(
            "--emit",
            "link",
            "foo.rs",
            "--out-dir",
            "out",
            "--crate-name",
            "foo",
            "--crate-type",
            "cdylib",
            "--target",
            "wasm32-wasip2"
        );
        assert!(parsed.crate_types.cdylib);
        assert!(!parsed.crate_types.rlib);
        assert!(!parsed.crate_types.staticlib);
    }

    #[test]
    fn test_parse_arguments_cdylib_stays_noncachable_outside_wasip2() {
        let native = fails!(
            "--emit",
            "link",
            "foo.rs",
            "--out-dir",
            "out",
            "--crate-name",
            "foo",
            "--crate-type",
            "cdylib"
        );
        assert_eq!(
            native,
            CompilerArguments::CannotCache("crate-type", Some("cdylib".to_string()))
        );

        let custom_linker = fails!(
            "--emit",
            "link",
            "foo.rs",
            "--out-dir",
            "out",
            "--crate-name",
            "foo",
            "--crate-type",
            "cdylib",
            "--target",
            "wasm32-wasip2",
            "-C",
            "linker=/tmp/custom-linker"
        );
        assert_eq!(
            custom_linker,
            CompilerArguments::CannotCache("crate-type", Some("cdylib".to_string()))
        );
    }

    #[test]
    fn explicit_rust_link_stages_do_not_use_completed_library_cache() {
        for option in ["no-link", "link-only", "no-link=yes", "link-only=yes"] {
            let result = fails!(
                "--emit=link",
                "foo.rs",
                "--out-dir",
                "out",
                "--crate-name",
                "foo",
                "--crate-type",
                "rlib",
                "-Z",
                option
            );
            assert_eq!(
                result,
                CompilerArguments::CannotCache(
                    "explicit Rust link stage",
                    Some(option.split('=').next().unwrap().to_owned())
                )
            );
        }
    }

    #[test]
    fn test_parse_arguments_incremental() {
        parses!(
            "--emit",
            "link",
            "foo.rs",
            "--out-dir",
            "out",
            "--crate-name",
            "foo",
            "--crate-type",
            "lib"
        );
        let args = [
            "--emit",
            "link",
            "foo.rs",
            "--out-dir",
            "out",
            "--crate-name",
            "foo",
            "--crate-type",
            "lib",
            "-C",
            "incremental=/foo",
        ]
        .map(OsString::from);
        let parsed = parse_arguments(&args, Path::new("."), NativeLinkPolicy::Unsupported);
        if cfg!(all(feature = "dist-client", target_os = "linux")) {
            let CompilerArguments::Ok(incremental) = parsed else {
                panic!("worker incremental compilation was rejected");
            };
            assert_eq!(incremental.incremental, IncrementalMode::WorkerPrivate);
            assert!(incremental.arguments.iter().all(|arg| !matches!(
                arg.get_data(),
                Some(CodeGen(ArgAssignment { key: opt, .. })) if opt == "incremental"
            )));
        } else {
            assert!(matches!(parsed, CompilerArguments::CannotCache(..)));
        }
    }

    #[test]
    fn native_cpu_detection_and_lowering_support_underscore_spelling() {
        let parsed = parses!(
            "--crate-name",
            "foo",
            "--crate-type",
            "lib",
            "--out-dir",
            "out",
            "--emit=link",
            "foo.rs",
            "-Ctarget_cpu=native",
            "-Ctarget_feature=-avx2",
            "-Ztune_cpu=native"
        );
        let mut args = parsed.arguments;
        assert!(NativeCpuField::Target.requested(&args));
        assert!(NativeCpuField::Tune.requested(&args));
        rewrite_native_target_cpu(&mut args, "x86-64", "+avx2");
        let _ = NativeCpuField::Tune.rewrite(&mut args, "znver2");
        assert!(!NativeCpuField::Target.requested(&args));
        assert!(!NativeCpuField::Tune.requested(&args));
        let features = args
            .iter()
            .filter_map(|arg| match arg.get_data() {
                Some(CodeGen(ArgAssignment { key: opt, value }))
                    if option_is(opt, "target-feature") =>
                {
                    value.as_deref()
                }
                _ => None,
            })
            .collect::<Vec<_>>();
        assert_eq!(features, ["+avx2", "-avx2"]);
    }

    #[test]
    fn repeated_emit_requests_have_one_output_contract() {
        let mut parsed = parses!(
            "--crate-name",
            "foo",
            "--crate-type",
            "lib",
            "foo.rs",
            "--emit=dep-info",
            "--emit=metadata,link",
            "--emit=link",
            "--out-dir",
            "out",
            "-Cextra_filename=-abc"
        );
        assert_eq!(parsed.dep_info, Some("foo-abc.d".into()));
        assert_eq!(
            parsed.emit,
            HashSet::from(["dep-info".into(), "metadata".into(), "link".into()])
        );
        remove_dep_info_emit(&mut parsed.arguments);
        assert_eq!(
            parsed
                .arguments
                .iter()
                .filter_map(|arg| match arg.get_data() {
                    Some(Emit(value)) => Some(value.as_str()),
                    _ => None,
                })
                .collect::<Vec<_>>(),
            ["metadata,link", "link"]
        );
    }

    #[test]
    fn test_parse_arguments_dep_info_no_extra_filename() {
        let h = parses!(
            "--crate-name",
            "foo",
            "--crate-type",
            "lib",
            "src/lib.rs",
            "--emit=dep-info,link",
            "--out-dir",
            "/out"
        );
        assert_eq!(h.dep_info, Some("foo.d".into()));
    }

    #[test]
    fn test_parse_arguments_native_libs() {
        parses!(
            "--crate-name",
            "foo",
            "--crate-type",
            "lib,staticlib",
            "--emit",
            "link",
            "-l",
            "bar",
            "foo.rs",
            "--out-dir",
            "out"
        );
        parses!(
            "--crate-name",
            "foo",
            "--crate-type",
            "lib,staticlib",
            "--emit",
            "link",
            "-l",
            "static=bar",
            "foo.rs",
            "--out-dir",
            "out"
        );
        parses!(
            "--crate-name",
            "foo",
            "--crate-type",
            "lib,staticlib",
            "--emit",
            "link",
            "-l",
            "dylib=bar",
            "foo.rs",
            "--out-dir",
            "out"
        );
    }

    /// `-l` reaches rustc as it was given. In particular a library without a kind must not
    /// become `dylib`: rustc picks the kind per target (e.g. static with `crt-static`).
    #[test_case("bar" ; "without kind")]
    #[test_case("static=bar" ; "static")]
    #[test_case("static:-bundle=bar" ; "static with modifiers")]
    #[test_case("dylib=bar" ; "dylib")]
    fn test_parse_arguments_link_library_is_passed_unchanged(lib: &str) {
        let h = parses!(
            "--crate-name",
            "foo",
            "--crate-type",
            "lib",
            "--emit",
            "link",
            "-l",
            lib,
            "foo.rs",
            "--out-dir",
            "out"
        );
        let arguments: Vec<OsString> = h
            .arguments
            .iter()
            .flat_map(|arg| arg.iter_os_strings())
            .collect();
        let position = arguments.iter().position(|arg| arg == "-l").unwrap();
        assert_eq!(arguments[position + 1], lib);
    }

    #[test_case("static", true ; "without modifiers")]
    #[test_case("static:+bundle", true ; "with bundle")]
    #[test_case("static:+whole-archive", true ; "with whole-archive")]
    #[test_case("static:-bundle", false ; "without bundle")]
    #[test_case("static:+whole-archive,-bundle", false ; "with whole-archive, without bundle")]
    #[test_case("static:-bundle,+whole-archive", false ; "without bundle, with whole-archive")]
    #[test_case("dylib", false ; "dylib, without modifiers")]
    #[test_case("dylib:+as-needed", false ; "dylib, with as-needed")]
    fn test_parse_arguments_static_lib_with_link_modifiers(kind: &str, hashed: bool) {
        let f = TestFixture::new();
        let lib = f.touch("libbar.a").unwrap();
        let h = parses!(
            "--crate-name",
            "foo",
            "--crate-type",
            "lib",
            "--emit",
            "link",
            "-L",
            format!("native={}", lib.parent().unwrap().display()),
            "-l",
            format!("{kind}=bar"),
            "foo.rs",
            "--out-dir",
            "out"
        );
        let expected = if hashed {
            vec![ArchiveRequest {
                name: "bar".into(),
                verbatim: false,
                usage: if kind.contains("+whole-archive") {
                    ArchiveUse::Packed
                } else {
                    ArchiveUse::Members
                },
            }]
        } else {
            vec![]
        };
        assert_eq!(h.archive_requests(Vec::new()), expected);
    }

    #[test_case("static=original:renamed", "librenamed.a"; "renamed")]
    #[test_case("static:+verbatim=archive.custom", "archive.custom"; "verbatim")]
    #[test_case("static:+verbatim=original:renamed.custom", "renamed.custom"; "renamed verbatim")]
    fn test_parse_arguments_static_library_names(spec: &str, file: &str) {
        let f = TestFixture::new();
        let lib = f.touch(file).unwrap();
        let h = parses!(
            "--crate-name",
            "foo",
            "--crate-type",
            "lib",
            "--emit",
            "link",
            "-L",
            format!("native={}", lib.parent().unwrap().display()),
            "-l",
            spec,
            "foo.rs",
            "--out-dir",
            "out"
        );
        let naming = StaticArchiveNaming {
            prefix: "lib".into(),
            suffix: ".a".into(),
            target_libdir: PathBuf::new(),
        };
        assert_eq!(h.archive_requests(Vec::new()).len(), 1);
        assert_eq!(
            naming.select(
                &h.archive_requests(Vec::new())[0],
                &h.static_link_paths,
                f.tempdir.path()
            ),
            Some(lib)
        );
    }

    #[test]
    fn native_archive_selection_uses_target_naming_and_search_order() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let root = temp.path();
        for dir in ["one", "two", "target/builtin/third"] {
            fs::create_dir_all(root.join(dir))?;
        }
        for file in [
            "one/libprobe.a",
            "one/probe.lib",
            "one/probe.a",
            "two/probe.lib",
            "two/archive.custom",
            "target/builtin/third/libbuiltin.a",
        ] {
            fs::write(root.join(file), b"archive")?;
        }
        let naming = StaticArchiveNaming::parse(
            format!("{STATIC_ARCHIVE_PROBE_NAME}.lib\ntarget\n").as_bytes(),
            STATIC_ARCHIVE_PROBE_NAME,
        )?;
        let request = ArchiveRequest {
            name: "probe".into(),
            verbatim: false,
            usage: ArchiveUse::Members,
        };
        let paths = [PathBuf::from("one"), PathBuf::from("two")];
        assert_eq!(
            naming.select(&request, &paths, root),
            Some(root.join("one/probe.lib"))
        );
        fs::remove_file(root.join("one/probe.lib"))?;
        assert_eq!(
            naming.select(&request, &paths, root),
            Some(root.join("one/libprobe.a"))
        );
        fs::remove_file(root.join("one/libprobe.a"))?;
        assert_eq!(
            naming.select(&request, &paths, root),
            Some(root.join("two/probe.lib"))
        );
        let request = ArchiveRequest {
            name: "archive.custom".into(),
            verbatim: true,
            usage: ArchiveUse::Members,
        };
        assert_eq!(
            naming.select(&request, &paths, root),
            Some(root.join("two/archive.custom"))
        );
        let request = ArchiveRequest {
            name: "builtin".into(),
            verbatim: false,
            usage: ArchiveUse::Members,
        };
        assert_eq!(
            naming.select(&request, &[PathBuf::from("@RUSTC_BUILTINthird")], root),
            Some(root.join("target/builtin/third/libbuiltin.a"))
        );
        Ok(())
    }

    #[test]
    fn rust_archive_key_ignores_shadowed_archives_and_metadata_only_inputs() {
        let f = TestFixture::new();
        let base = [
            "--crate-name",
            "foo",
            "--crate-type",
            "lib",
            "--emit",
            "link",
            "foo.rs",
            "--out-dir",
            "out",
            "-lstatic=probe",
        ];
        let key = |directories: &[&'static str], emit, first: u8, second: u8| {
            let mut args = base.to_vec();
            args[5] = emit;
            args.extend_from_slice(directories);
            hash_key(&f, &args, &[], |root| {
                for (directory, byte) in [("one", first), ("two", second)] {
                    let dir = root.join(directory);
                    fs::create_dir_all(&dir)?;
                    create_file(&dir, "libprobe.a", |file| {
                        let mut archive = ar::Builder::new(file);
                        archive.append(&ar::Header::new(b"probe.o".to_vec(), 1), &[byte][..])?;
                        Ok(())
                    })?;
                }
                Ok(())
            })
        };
        let forward = ["-Lnative=one", "-Lnative=two"];
        let reverse = ["-Lnative=two", "-Lnative=one"];
        let original = key(&forward, "link", 1, 2);
        assert_eq!(original, key(&forward, "link", 1, 3));
        assert_ne!(original, key(&forward, "link", 4, 2));
        assert_ne!(original, key(&reverse, "link", 1, 2));
        assert_eq!(original, key(&reverse, "link", 2, 1));
        assert_eq!(
            key(&forward, "metadata", 1, 2),
            key(&reverse, "metadata", 3, 4)
        );
    }

    #[test]
    fn test_static_library_without_bundle_for_component_link() {
        let f = TestFixture::new();
        let lib = f.touch("libbar.a").unwrap();
        let h = parses!(
            "--crate-name",
            "foo",
            "--crate-type",
            "cdylib",
            "--target",
            "wasm32-wasip2",
            "--emit",
            "link",
            "-L",
            format!("native={}", lib.parent().unwrap().display()),
            "-l",
            "static:-bundle=bar",
            "foo.rs",
            "--out-dir",
            "out"
        );
        assert_eq!(
            h.archive_requests(Vec::new()),
            [ArchiveRequest {
                name: "bar".into(),
                verbatim: false,
                usage: ArchiveUse::Link,
            }]
        );
    }

    #[test]
    fn test_parse_arguments_non_rlib_crate() {
        parses!(
            "--crate-type",
            "rlib",
            "--emit",
            "link",
            "foo.rs",
            "--out-dir",
            "out",
            "--crate-name",
            "foo"
        );
        parses!(
            "--crate-type",
            "lib",
            "--emit",
            "link",
            "foo.rs",
            "--out-dir",
            "out",
            "--crate-name",
            "foo"
        );
        parses!(
            "--crate-type",
            "staticlib",
            "--emit",
            "link",
            "foo.rs",
            "--out-dir",
            "out",
            "--crate-name",
            "foo"
        );
        parses!(
            "--crate-type",
            "rlib,staticlib",
            "--emit",
            "link",
            "foo.rs",
            "--out-dir",
            "out",
            "--crate-name",
            "foo"
        );
        fails!(
            "--crate-type",
            "bin",
            "--emit",
            "link",
            "foo.rs",
            "--out-dir",
            "out",
            "--crate-name",
            "foo"
        );
        fails!(
            "--crate-type",
            "rlib,dylib",
            "--emit",
            "link",
            "foo.rs",
            "--out-dir",
            "out",
            "--crate-name",
            "foo"
        );
    }

    #[test]
    fn test_parse_arguments_color() {
        let h = parses!(
            "--emit",
            "link",
            "foo.rs",
            "--out-dir",
            "out",
            "--crate-name",
            "foo",
            "--crate-type",
            "lib"
        );
        assert_eq!(h.color_mode, ColorMode::Auto);
        let h = parses!(
            "--emit",
            "link",
            "foo.rs",
            "--out-dir",
            "out",
            "--crate-name",
            "foo",
            "--crate-type",
            "lib",
            "--color=always"
        );
        assert_eq!(h.color_mode, ColorMode::On);
        let h = parses!(
            "--emit",
            "link",
            "foo.rs",
            "--out-dir",
            "out",
            "--crate-name",
            "foo",
            "--crate-type",
            "lib",
            "--color=never"
        );
        assert_eq!(h.color_mode, ColorMode::Off);
        let h = parses!(
            "--emit",
            "link",
            "foo.rs",
            "--out-dir",
            "out",
            "--crate-name",
            "foo",
            "--crate-type",
            "lib",
            "--color=auto"
        );
        assert_eq!(h.color_mode, ColorMode::Auto);
    }

    #[test]
    fn test_parse_arguments_multiple_inputs() {
        fails!(
            "huh.rs",
            "--emit",
            "link",
            "foo.rs",
            "--out-dir",
            "out",
            "--crate-name",
            "foo",
            "--crate-type",
            "lib"
        );

        fails!(
            "rustc",
            "--emit",
            "link",
            "foo.rs",
            "--out-dir",
            "out",
            "--crate-name",
            "foo",
            "--crate-type",
            "lib"
        );
    }

    #[test]
    fn clippy_wrapper_arguments_follow_driver_protocol() {
        let args = [
            "rustc",
            "/toolchain/bin/rustc",
            "/toolchain/bin/rustc.exe",
            "rustc.rs",
        ];
        for compiler in args {
            let arguments = [
                compiler,
                "foo.rs",
                "--emit=metadata",
                "--out-dir=out",
                "--crate-name=foo",
                "--crate-type=lib",
            ]
            .map(OsString::from);
            for driver in [
                "clippy-driver",
                "clippy-driver.exe",
                "sccache-clippy-driver",
                "sccache-clippy-driver.exe",
            ] {
                let normalized = clippy_compiler_arguments(Path::new(driver), &arguments);
                assert_eq!(normalized, &arguments[1..]);
                assert!(matches!(
                    parse_arguments(normalized, Path::new("."), NativeLinkPolicy::Unsupported),
                    CompilerArguments::Ok(_)
                ));
            }
            assert_eq!(
                clippy_compiler_arguments(Path::new("rustc"), &arguments),
                &arguments
            );
        }
        let source = ["probe.rs", "--emit=metadata"].map(OsString::from);
        assert_eq!(
            clippy_compiler_arguments(Path::new("clippy-driver"), &source),
            &source
        );
    }

    #[test]
    fn test_get_compiler_outputs() {
        let creator = new_creator();
        next_command(
            &creator,
            Ok(MockChild::new(exit_status(0), "foo\nbar\nbaz", "")),
        );
        let outputs = get_compiler_outputs(
            None,
            &creator,
            "rustc".as_ref(),
            ovec!("a", "b"),
            "cwd".as_ref(),
            &[],
            None,
        )
        .wait()
        .unwrap();
        assert_eq!(outputs, &["foo", "bar", "baz"]);
    }

    #[test]
    fn test_get_compiler_outputs_fail() {
        let creator = new_creator();
        next_command(&creator, Ok(MockChild::new(exit_status(1), "", "error")));
        assert!(
            get_compiler_outputs(
                None,
                &creator,
                "rustc".as_ref(),
                ovec!("a", "b"),
                "cwd".as_ref(),
                &[],
                None
            )
            .wait()
            .is_err()
        );
    }

    #[test]
    fn test_parse_dep_info() {
        let deps = "foo: baz.rs abc.rs bar.rs

baz.rs:

abc.rs:

bar.rs:
";
        assert_eq!(
            pathvec!["abc.rs", "bar.rs", "baz.rs"],
            parse_dep_info(deps, "").unwrap()
        );
    }

    #[test]
    fn rust_dep_info_uses_unambiguous_phony_records() -> Result<()> {
        let records = "probe.rs:\nending\\:\nspace\\ \\\\ name:\ncolon:\\ file:\n";
        let combined =
            format!("probe.d: probe.rs ending\\ space\\ \\\\ name colon:\\ file\n\n{records}");
        let expected = pathvec!["colon: file", "ending\\", "probe.rs", "space \\ name"];
        assert_eq!(parse_dep_info(records, "")?, expected);
        assert_eq!(parse_dep_info(&combined, "")?, expected);
        assert!(parse_dep_info("probe.d: probe.rs\n", "").is_err());
        assert!(parse_dep_info("probe.d: probe.rs extra.rs\n\nprobe.rs:\n", "").is_err());
        Ok(())
    }

    #[test]
    fn test_parse_env_dep_info_unescapes() {
        let deps = "# env-dep:OUT_DIR=C:\\\\dir\\\\out\n# env-dep:X=a\\nb\\rc=d\n# env-dep:Y\n";
        assert_eq!(
            parse_env_dep_info(deps),
            [
                ("OUT_DIR".into(), Some(r"C:\dir\out".into())),
                ("X".into(), Some("a\nb\rc=d".into())),
                ("Y".into(), None),
            ]
        );
    }

    #[test]
    fn observed_environment_preserves_presence_and_literal_build_paths() {
        let key = |dep_info: &str| {
            let mut digest = CompilerKeyHasher::new();
            let mut deps = parse_env_dep_info(dep_info);
            deps.sort();
            deps.dedup();
            hash_observed_environment(&mut digest, &deps);
            digest.finish()
        };
        assert_ne!(key("# env-dep:X"), key("# env-dep:X="));
        assert_ne!(key("# env-dep:X="), key("# env-dep:X=1"));
        assert_eq!(key("# env-dep:X=1"), key("# env-dep:X=1\n# env-dep:X=1"));
        for name in [
            "CARGO_BUILD_BUILD_DIR",
            "CARGO_MANIFEST_DIR",
            "OUT_DIR",
            "CARGO_MANIFEST_PATH",
        ] {
            assert_ne!(
                key(&format!("# env-dep:{name}")),
                key(&format!("# env-dep:{name}=/host/first"))
            );
            assert_ne!(
                key(&format!("# env-dep:{name}=/host/first")),
                key(&format!("# env-dep:{name}=/host/second"))
            );
        }
    }

    #[test]
    fn test_parse_dep_info_omit_d_target() {
        let deps = "src/lib.rs:\nsrc/a\\ b.rs:\n\n# env-dep:FOO=bar\n";
        assert_eq!(
            pathvec!["src/a b.rs", "src/lib.rs"],
            parse_dep_info(deps, "").unwrap()
        );
    }

    #[test]
    fn test_dep_info_with_targets() {
        let deps = "/tmp/x/deps.d: src/lib.rs src/../LICENSE\n\nsrc/lib.rs:\nsrc/../LICENSE:\n\n# env-dep:FOO=bar\n# env-dep:BAZ\n";
        let targets = [
            Path::new("out/foo-abc.d"),
            Path::new("out/libfoo-abc.rlib"),
            Path::new("out/libfoo-abc.rmeta"),
        ];
        assert_eq!(
            dep_info_with_targets(deps, targets, []).unwrap(),
            "out/foo-abc.d: src/lib.rs src/../LICENSE\n\nout/libfoo-abc.rlib: src/lib.rs src/../LICENSE\n\nout/libfoo-abc.rmeta: src/lib.rs src/../LICENSE\n\nsrc/lib.rs:\nsrc/../LICENSE:\n\n# env-dep:FOO=bar\n# env-dep:BAZ\n"
        );
    }

    #[cfg(unix)]
    #[test]
    fn linked_dep_info_outputs_preserve_literal_names_and_target_position() -> Result<()> {
        let input = "/tmp/p/deps.d: src.rs\n\n/tmp/p/liba: b\\ c.rlib: src.rs\n\n/tmp/p/sub/leaf.so: src.rs\n\nsrc.rs:\n";
        let rules = dep_info_rules(input)?;
        assert_eq!(
            rules.linked_outputs(
                Path::new("/tmp/p/deps.d"),
                LinkOutputNames {
                    omit_dep_info_target: false
                }
            )?,
            ["liba: b\\ c.rlib", "leaf.so"],
        );
        let collision = "/tmp/p/deps.d: src.rs\n\n/tmp/p/deps.d: src.rs\n\nsrc.rs:\n";
        let rules = dep_info_rules(collision)?;
        assert_eq!(
            rules.linked_outputs(
                Path::new("/tmp/p/deps.d"),
                LinkOutputNames {
                    omit_dep_info_target: false
                }
            )?,
            ["deps.d"],
        );
        let omitted = "/tmp/p/deps.d: src.rs\n\nsrc.rs:\n";
        let rules = dep_info_rules(omitted)?;
        assert_eq!(
            rules.linked_outputs(
                Path::new("/tmp/p/deps.d"),
                LinkOutputNames {
                    omit_dep_info_target: true
                }
            )?,
            ["deps.d"],
        );
        let empty =
            "/tmp/p/deps.d: \n\n/tmp/p/liba.rlib:\n\n/tmp/p/liba.a:\n\n# env-dep:MODE=test\n";
        let rules = dep_info_rules(empty)?;
        assert_eq!(
            rules.linked_outputs(
                Path::new("/tmp/p/deps.d"),
                LinkOutputNames {
                    omit_dep_info_target: false
                }
            )?,
            ["liba.rlib", "liba.a"],
        );
        assert!(
            rules
                .linked_outputs(
                    Path::new("/tmp/p/other.d"),
                    LinkOutputNames {
                        omit_dep_info_target: false
                    }
                )
                .is_err()
        );
        Ok(())
    }

    #[cfg(all(target_os = "linux", feature = "dist-client"))]
    #[test]
    fn linked_dep_info_output_names_match_rustc_print_names() -> Result<()> {
        let rustc = std::env::var_os("RUSTC")
            .or_else(|| option_env!("RUSTC").map(OsString::from))
            .map(PathBuf::from)
            .or_else(|| which::which("rustc").ok())
            .context("rustc not found")?;
        let temp = tempfile::tempdir()?;
        let root = temp.path();
        fs::write(root.join("lib.rs"), "#![feature(no_core)]\n#![no_core]\n")?;
        let dep_file = root.join("deps.d");
        for (target, kind) in [
            ("x86_64-unknown-linux-gnu", "rlib"),
            ("x86_64-unknown-linux-gnu", "rlib,staticlib"),
            ("x86_64-unknown-linux-gnu", "cdylib"),
            ("x86_64-pc-windows-msvc", "cdylib,rlib"),
            ("aarch64-apple-darwin", "dylib,rlib"),
            ("wasm32-unknown-unknown", "cdylib,rlib"),
        ] {
            for (extra, omit, expanded) in [
                ("-1234", false, false),
                ("-a: b\\ c", true, false),
                ("-nested/leaf", false, true),
            ] {
                let args = [
                    "--crate-name".to_owned(),
                    "test_output".to_owned(),
                    format!("--crate-type={kind}"),
                    format!("--target={target}"),
                    format!("-Cextra-filename={extra}"),
                    "lib.rs".to_owned(),
                ];
                let mut args = args.into_iter().map(OsString::from).collect::<Vec<_>>();
                if omit {
                    args.push("-Zdep-info-omit-d-target".into());
                }
                let oracle = process::Command::new(&rustc)
                    .current_dir(root)
                    .args(&args)
                    .args(["--print", "file-names", "--emit=link,metadata"])
                    .output()?;
                anyhow::ensure!(
                    oracle.status.success(),
                    "rustc output oracle: {}",
                    String::from_utf8_lossy(&oracle.stderr)
                );
                let probe = process::Command::new(&rustc)
                    .current_dir(root)
                    .args(dependency_probe_arguments(
                        &args,
                        root,
                        &dep_file,
                        DependencyProbe::new(true, true, expanded),
                    ))
                    .output()?;
                anyhow::ensure!(
                    probe.status.success(),
                    "rustc dependency probe: {}",
                    String::from_utf8_lossy(&probe.stderr)
                );
                let parsed = parse_dep_file(
                    &dep_file,
                    root,
                    Some(LinkOutputNames {
                        omit_dep_info_target: omit,
                    }),
                )?;
                let expected = String::from_utf8(oracle.stdout)?
                    .lines()
                    .map(str::to_owned)
                    .collect::<Vec<_>>();
                assert_eq!(
                    parsed.linked_outputs,
                    Some(expected),
                    "{target} {kind} {extra}"
                );
            }
        }
        Ok(())
    }

    #[test]
    fn dep_info_replaces_all_probe_output_rules() -> Result<()> {
        let input = "probe.d: src.rs lib.rmeta\n\nlibprobe.rlib: src.rs lib.rmeta\n\nsrc.rs:\nlib.rmeta:\n\n# env-dep:MODE=test\n";
        let result = dep_info_with_targets(input, [Path::new("real.d")], [])?;
        assert_eq!(
            result,
            "real.d: src.rs lib.rmeta\n\nsrc.rs:\nlib.rmeta:\n\n# env-dep:MODE=test\n"
        );
        assert!(
            dep_info_rules(
                &input.replace("libprobe.rlib: src.rs lib.rmeta", "libprobe.rlib: wrong.rs")
            )
            .is_err()
        );
        Ok(())
    }

    #[test]
    fn test_dep_info_with_targets_extra_prerequisite() {
        let deps = "/tmp/x/deps.d: src/lib.rs\n\nsrc/lib.rs:\n";
        assert_eq!(
            dep_info_with_targets(
                deps,
                [Path::new("out/foo.d"), Path::new("out/libfoo.rlib")],
                [Path::new("/config/my policy.toml")],
            )
            .unwrap(),
            "out/foo.d: /config/my\\ policy.toml src/lib.rs\n\nout/libfoo.rlib: /config/my\\ policy.toml src/lib.rs\n\n/config/my\\ policy.toml:\nsrc/lib.rs:\n"
        );
    }

    #[test]
    fn test_dep_info_with_targets_omit_d_target() {
        let deps = "src/lib.rs:\nsrc/a\\ b.rs:\n\n# env-dep:FOO=bar\n";
        assert_eq!(
            dep_info_with_targets(deps, [Path::new("foo.d"), Path::new("libfoo.rlib")], [])
                .unwrap(),
            "foo.d: src/lib.rs src/a\\ b.rs\n\nlibfoo.rlib: src/lib.rs src/a\\ b.rs\n\nsrc/lib.rs:\nsrc/a\\ b.rs:\n\n# env-dep:FOO=bar\n"
        );
    }

    #[test]
    fn test_dep_info_with_targets_reports_bad_input() {
        assert!(dep_info_with_targets("", [Path::new("foo.d")], []).is_err());
        let err = dep_info_with_targets("# env-dep:FOO\n", [Path::new("foo.d")], []).unwrap_err();
        assert!(err.to_string().contains("prerequisite"), "{err:#}");
    }

    #[test]
    fn stdin_only_dep_info_can_have_no_file_prerequisites() -> Result<()> {
        let input = "scratch.d: \n\noutput: \n\n# env-dep:VALUE=test\n";
        assert_eq!(parse_dep_info(input, ".")?, [] as [std::path::PathBuf; 0]);
        assert_eq!(
            parse_env_dep_info(input),
            [("VALUE".into(), Some("test".into()))]
        );
        assert_eq!(
            dep_info_with_targets(input, [Path::new("actual")], [])?,
            "actual: \n\n# env-dep:VALUE=test\n"
        );
        Ok(())
    }

    #[test]
    fn test_parse_dep_info_with_escaped_spaces() {
        let deps = r"foo: baz.rs abc\ def.rs

baz.rs:

abc\ def.rs:
";
        assert_eq!(
            pathvec!["abc def.rs", "baz.rs"],
            parse_dep_info(deps, "").unwrap()
        );
    }

    #[cfg(not(windows))]
    #[test]
    fn test_parse_dep_info_cwd() {
        let deps = "foo: baz.rs abc.rs bar.rs

baz.rs:

abc.rs:

bar.rs:
";
        assert_eq!(
            pathvec!["foo/abc.rs", "foo/bar.rs", "foo/baz.rs"],
            parse_dep_info(deps, "foo/").unwrap()
        );

        assert_eq!(
            pathvec!["/foo/bar/abc.rs", "/foo/bar/bar.rs", "/foo/bar/baz.rs"],
            parse_dep_info(deps, "/foo/bar/").unwrap()
        );
    }

    #[cfg(not(windows))]
    #[test]
    fn test_parse_dep_info_abs_paths() {
        let deps = "/foo/foo: /foo/baz.rs /foo/abc.rs /foo/bar.rs

/foo/baz.rs:

/foo/abc.rs:

/foo/bar.rs:
";
        assert_eq!(
            pathvec!["/foo/abc.rs", "/foo/bar.rs", "/foo/baz.rs"],
            parse_dep_info(deps, "/bar/").unwrap()
        );
    }

    #[cfg(windows)]
    #[test]
    fn test_parse_dep_info_cwd() {
        let deps = "foo: baz.rs abc.rs bar.rs

baz.rs:

abc.rs:

bar.rs:
";
        assert_eq!(
            pathvec!["foo/abc.rs", "foo/bar.rs", "foo/baz.rs"],
            parse_dep_info(deps, "foo/").unwrap()
        );

        assert_eq!(
            pathvec![
                "c:/foo/bar/abc.rs",
                "c:/foo/bar/bar.rs",
                "c:/foo/bar/baz.rs"
            ],
            parse_dep_info(deps, "c:/foo/bar/").unwrap()
        );
    }

    #[cfg(windows)]
    #[test]
    fn test_parse_dep_info_abs_paths() {
        let deps = "c:/foo/foo: c:/foo/baz.rs c:/foo/abc.rs c:/foo/bar.rs

c:/foo/baz.rs:
c:/foo/abc.rs:
c:/foo/bar.rs:
";
        assert_eq!(
            pathvec!["c:/foo/abc.rs", "c:/foo/bar.rs", "c:/foo/baz.rs"],
            parse_dep_info(deps, "c:/bar/").unwrap()
        );
    }

    #[test]
    #[cfg(all(target_os = "linux", feature = "dist-client"))]
    fn native_dep_info_reports_exact_transitive_linkable_artifacts() -> Result<()> {
        // This is a compiler-oracle fixture, not a local execution fallback.
        let rustc = std::env::var_os("RUSTC")
            .or_else(|| option_env!("RUSTC").map(OsString::from))
            .map(PathBuf::from)
            .or_else(|| which::which("rustc").ok())
            .context("rustc not found")?;
        let temp = tempfile::tempdir()?;
        let root = temp.path();
        let deps = root.join("deps");
        prepare_transitive_dep_info_fixture(&rustc, root)?;
        let runtime = tokio::runtime::Runtime::new()?;
        let creator = <ProcessCommandCreator as CommandCreatorSync>::new(
            &crate::jobserver::Client::new_num(1),
        );
        let env = std::env::vars_os().collect::<Vec<_>>();
        let inspect = |link: bool, expanded: bool, force: bool| {
            let mut args = vec![
                "--crate-name",
                "main",
                "--crate-type",
                "bin",
                "--extern",
                "middle=deps/libmiddle-2345.rmeta",
                "--extern",
                "spare=deps/libleaf-9999.rmeta",
                "-Ldependency=deps",
            ];
            if link {
                args.extend([
                    "--extern",
                    "middle=deps/libmiddle-2345.rlib",
                    "--extern",
                    "spare=deps/libleaf-9999.rlib",
                ]);
            }
            if force {
                args.extend([
                    "-Zunstable-options",
                    "--extern",
                    "force:spare=deps/libleaf-9999.rmeta",
                    "--extern",
                    "force:spare=deps/libleaf-9999.rlib",
                ]);
            }
            args.push("main.rs");
            let args = args.into_iter().map(OsString::from).collect::<Vec<_>>();
            runtime.block_on(get_source_files_and_env_deps(RustDepInfoRequest {
                stdin: None,
                creator: &creator,
                crate_name: "main",
                executable: &rustc,
                arguments: &args,
                probe: DependencyProbe::new(true, link, expanded),
                link_names: link.then_some(LinkOutputNames {
                    omit_dep_info_target: false,
                }),
                trace_reads: false,
                normalize_metadata: false,
                clippy_source: None,
                cwd: root,
                env_vars: &env,
                pool: runtime.handle(),
            }))
        };
        let (metadata, _, _) = inspect(false, false, false)?;
        let (linked, _, _) = inspect(true, false, false)?;
        assert_eq!(linked.linked_outputs, Some(vec!["main".to_owned()]));
        for (link, original) in [(false, &metadata), (true, &linked)] {
            let (expanded, libraries, _) = inspect(link, true, false)?;
            assert_eq!(expanded.linked_outputs, original.linked_outputs);
            assert_eq!(expanded.files, original.files);
            assert_eq!(expanded.env_deps, original.env_deps);
            assert_eq!(
                NativeLibraries::default().archive_requests(libraries, true, false, false),
                vec![ArchiveRequest {
                    name: "actual".into(),
                    verbatim: false,
                    usage: ArchiveUse::Members
                }]
            );
        }
        assert!(metadata.files.contains(&deps.join("libmiddle-2345.rmeta")));
        assert!(metadata.files.contains(&deps.join("libleaf-1234.rmeta")));
        assert!(!metadata.files.contains(&deps.join("libleaf-1234.rlib")));
        assert!(linked.files.contains(&deps.join("libmiddle-2345.rlib")));
        assert!(linked.files.contains(&deps.join("libleaf-1234.rlib")));
        assert!(linked.files.contains(&deps.join("libleaf-1234.rmeta")));
        verify_link_metadata_observations(&linked.files, &deps)?;
        assert!(
            metadata
                .files
                .iter()
                .chain(&linked.files)
                .all(|path| !path.to_string_lossy().contains("-9999"))
        );
        let (forced, _, _) = inspect(true, false, true)?;
        assert!(forced.files.contains(&deps.join("libleaf-9999.rmeta")));
        assert!(forced.files.contains(&deps.join("libleaf-9999.rlib")));
        Ok(())
    }

    #[test]
    #[cfg(all(target_os = "linux", feature = "dist-client"))]
    fn opaque_initial_dep_info_does_not_require_expanded_source() -> Result<()> {
        let rustc = std::env::var_os("RUSTC")
            .or_else(|| option_env!("RUSTC").map(OsString::from))
            .map(PathBuf::from)
            .or_else(|| which::which("rustc").ok())
            .context("rustc not found")?;
        let sysroot = process::Command::new(&rustc)
            .args(["--print", "sysroot"])
            .output()?;
        anyhow::ensure!(sysroot.status.success(), "rustc sysroot query failed");
        let rustc = PathBuf::from(std::str::from_utf8(&sysroot.stdout)?.trim()).join("bin/rustc");
        let temp = tempfile::tempdir()?;
        let root = temp.path();
        prepare_opaque_probe_fixture(&rustc, root)?;
        let runtime = tokio::runtime::Runtime::new()?;
        let creator = <ProcessCommandCreator as CommandCreatorSync>::new(
            &crate::jobserver::Client::new_num(1),
        );
        let args = [
            "--crate-name",
            "main",
            "--crate-type",
            "bin",
            "--edition=2024",
            "--extern",
            "probe_macro=libprobe_macro.so",
            "-Lnative=.",
            "main.rs",
        ]
        .map(OsString::from);
        let mut env = std::env::vars_os().collect::<Vec<_>>();
        env.retain(|(key, _)| key != "SCCACHE_PROBE_LINK");
        env.push(("SCCACHE_PROBE_LINK".into(), "original".into()));
        let inspect = |environment: &[(OsString, OsString)], expanded, trace_reads| {
            runtime.block_on(get_source_files_and_env_deps(RustDepInfoRequest {
                stdin: None,
                creator: &creator,
                crate_name: "main",
                executable: &rustc,
                arguments: &args,
                probe: DependencyProbe::new(true, true, expanded),
                link_names: Some(LinkOutputNames {
                    omit_dep_info_target: false,
                }),
                trace_reads,
                normalize_metadata: true,
                clippy_source: None,
                cwd: root,
                env_vars: environment,
                pool: runtime.handle(),
            }))
        };
        let (initial, unused, _) = inspect(&env, false, false)?;
        let (expanded, original, _) = inspect(&env, true, false)?;
        assert_eq!(unused, []);
        assert_eq!(initial.files, expanded.files);
        assert_eq!(initial.env_deps, expanded.env_deps);
        assert_eq!(initial.linked_outputs, expanded.linked_outputs);
        assert_eq!(initial.linked_outputs, Some(vec!["main".into()]));
        let archives =
            |libraries| NativeLibraries::default().archive_requests(libraries, true, false, false);
        assert_eq!(archives(original)[0].name, "original");
        let observed = initial
            .env_deps
            .iter()
            .map(|(key, _)| key.clone())
            .collect();
        let execution = compiler_execution_environment(&env, &observed, "main", false);
        let (normalized, libraries, _) = inspect(&execution, true, true)?;
        assert_eq!(archives(libraries)[0].name, "normalized");
        assert!(normalized.files.contains(&root.join("macro-input.txt")));
        let declared = declared_rust_environment(&execution);
        let known = declared.iter().map(|(name, _)| name.clone()).collect();
        let mut canonical = compiler_execution_environment(&execution, &known, "main", false);
        super::super::rust_target::normalize_search_environment(&mut canonical, &known, None);
        let (original, _, _) = inspect(&canonical, false, false)?;
        let (single, libraries, dirs) = inspect(&canonical, true, true)?;
        let mut observed: HashSet<_> = declared_rust_environment(&canonical)
            .into_iter()
            .map(|(name, _)| name)
            .collect();
        observed.extend(original.env_deps.iter().map(|(name, _)| name.clone()));
        let mut fixed = compiler_execution_environment(&canonical, &observed, "main", false);
        super::super::rust_target::normalize_search_environment(&mut fixed, &observed, None);
        assert_eq!(fixed, canonical);
        let (second, repeated_libraries, repeated_dirs) = inspect(&fixed, true, true)?;
        assert_eq!(single.files, second.files);
        assert_eq!(single.env_deps, second.env_deps);
        assert_eq!(single.linked_outputs, original.linked_outputs);
        assert_eq!(archives(libraries), archives(repeated_libraries));
        assert_eq!(dirs, repeated_dirs);
        Ok(())
    }

    #[cfg(all(target_os = "linux", feature = "dist-client"))]
    fn prepare_opaque_probe_fixture(rustc: &Path, root: &Path) -> Result<()> {
        fs::write(root.join("macro-input.txt"), "normalized")?;
        fs::write(
            root.join("main.rs"),
            "probe_macro::emit!(); fn main() { let _ = option_env!(\"SCCACHE_TEST_ENV\"); }",
        )?;
        fs::write(
            root.join("macro.rs"),
            include_str!("../../tests/fixtures/opaque-probe-macro.rs"),
        )?;
        let output = process::Command::new(rustc)
            .current_dir(root)
            .args([
                "--edition=2024",
                "--crate-name",
                "probe_macro",
                "--crate-type",
                "proc-macro",
                "macro.rs",
            ])
            .output()?;
        anyhow::ensure!(
            output.status.success(),
            "rustc oracle: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        Ok(())
    }

    #[cfg(all(target_os = "linux", feature = "dist-client"))]
    fn verify_link_metadata_observations(files: &[PathBuf], deps: &Path) -> Result<()> {
        let selected = rust_selected_binary_inputs(files, &[deps.to_path_buf()], true)?;
        let expected = [
            deps.join("libmiddle-2345.rmeta"),
            deps.join("libleaf-1234.rmeta"),
        ];
        for path in expected {
            assert!(selected.metadata.contains(&path));
        }
        assert!(!selected.metadata.contains(&deps.join("libleaf-9999.rmeta")));
        // A source file's extension alone does not establish a metadata role.
        let ordinary = deps.join("not-metadata.rmeta");
        fs::write(&ordinary, [0; 80])?;
        assert!(
            rust_selected_binary_inputs(&[ordinary], &[], true)?
                .metadata
                .is_empty()
        );
        Ok(())
    }

    #[cfg(all(target_os = "linux", feature = "dist-client"))]
    fn prepare_transitive_dep_info_fixture(rustc: &Path, root: &Path) -> Result<()> {
        fs::create_dir(root.join("deps"))?;
        fs::write(root.join("leaf.rs"), "pub fn leaf() -> u32 { 42 }")?;
        fs::write(
            root.join("middle.rs"),
            "extern crate leaf; pub fn middle() -> u32 { leaf::leaf() }",
        )?;
        fs::write(
            root.join("main.rs"),
            r#"extern crate middle;
macro_rules! active { () => { #[link(name="actual", kind="static")] unsafe extern "C" {} } }
macro_rules! unused { () => { #[link(name="unused", kind="static")] unsafe extern "C" {} } }
active!();
#[cfg(any())] #[link(name="inactive", kind="static")] unsafe extern "C" {}
fn main() { assert_eq!(middle::middle(), 42); let _ = option_env!("SCCACHE_ARCHIVE_TEST"); }"#,
        )?;
        let build = |args: &[&str]| -> Result<()> {
            let result = process::Command::new(rustc)
                .current_dir(root)
                .args(args)
                .output()?;
            anyhow::ensure!(
                result.status.success(),
                "rustc oracle: {}",
                String::from_utf8_lossy(&result.stderr)
            );
            Ok(())
        };
        build(&[
            "--crate-name",
            "leaf",
            "--crate-type",
            "rlib",
            "--emit=metadata,link",
            "-Zembed-metadata=no",
            "-Cmetadata=1234",
            "-Cextra-filename=-1234",
            "--out-dir",
            "deps",
            "leaf.rs",
        ])?;
        build(&[
            "--crate-name",
            "middle",
            "--crate-type",
            "rlib",
            "--emit=metadata,link",
            "-Zembed-metadata=no",
            "-Cmetadata=2345",
            "-Cextra-filename=-2345",
            "--extern",
            "leaf=deps/libleaf-1234.rmeta",
            "--extern",
            "leaf=deps/libleaf-1234.rlib",
            "-Ldependency=deps",
            "--out-dir",
            "deps",
            "middle.rs",
        ])?;
        // An arbitrary unrelated build of the same crate must not enter the
        // closure merely because it shares a crate name or search directory.
        build(&[
            "--crate-name",
            "leaf",
            "--crate-type",
            "rlib",
            "--emit=metadata,link",
            "-Cmetadata=9999",
            "-Cextra-filename=-9999",
            "--out-dir",
            "deps",
            "leaf.rs",
        ])?;
        Ok(())
    }

    fn mock_dep_info_destination(args: &[OsString]) -> Result<PathBuf> {
        args.iter()
            .find_map(|arg| {
                let argument = arg.to_str()?;
                argument
                    .strip_prefix("--emit=")?
                    .split(',')
                    .find_map(|emit| emit.strip_prefix("dep-info="))
                    .map(PathBuf::from)
            })
            .context("dependency probe did not declare its output")
    }

    fn mock_dep_info(creator: &Arc<Mutex<MockCommandCreator>>, dep_srcs: &[&str]) {
        // Mock the `rustc --emit=dep-info` process by writing
        // a dep-info file.
        let mut sorted_deps = dep_srcs
            .iter()
            .map(|s| (*s).to_string())
            .collect::<Vec<String>>();
        sorted_deps.sort();
        next_command_calls(creator, move |args| {
            let mut f = File::create(mock_dep_info_destination(args)?)?;
            writeln!(f, "blah: {}", sorted_deps.iter().join(" "))?;
            for d in &sorted_deps {
                writeln!(f, "{d}:")?;
            }
            Ok(MockChild::new(exit_status(0), "", ""))
        });
    }

    fn mock_file_names(creator: &Arc<Mutex<MockCommandCreator>>, filenames: &[&str]) {
        // Mock the `rustc --print=file-names` process output.
        let stdout = filenames.iter().join("\n");
        next_command_calls(creator, move |args| {
            assert!(
                args.windows(2)
                    .any(|pair| pair[0] == "--print" && pair[1] == "file-names")
            );
            Ok(MockChild::new(exit_status(0), &stdout, ""))
        });
    }

    #[test]
    fn test_metadata_only_output_is_materialized_and_has_local_dep_info() -> Result<()> {
        for crate_type in ["bin", "lib", "staticlib", "cdylib", "proc-macro", "dylib"] {
            let f = TestFixture::new();
            f.touch("foo.rs")?;
            let args = [
                "--crate-name",
                "foo",
                "--crate-type",
                crate_type,
                "--out-dir",
                "out",
                "--emit",
                "metadata,dep-info",
                "-C",
                "extra-filename=-abc",
                "foo.rs",
            ]
            .map(OsString::from);
            let CompilerArguments::Ok(parsed_args) =
                parse_arguments(&args, f.tempdir.path(), NativeLinkPolicy::Unsupported)
            else {
                bail!("could not parse metadata compile for {crate_type}");
            };
            let mut hasher = RustHasher {
                executable: "rustc".into(),
                host: "x86_64-unknown-linux-gnu".into(),
                version: TEST_RUSTC_VERSION.to_string(),
                sysroot: f.tempdir.path().join("sysroot"),
                compiler_shlibs_digests: vec![],
                stdin: None,
                native_profile: Some("test-native".into()),
                parsed_args,
            };
            let creator = new_creator();
            // Exactly one compiler call: source dependency discovery. The
            // --print file-names query describes linked outputs, not metadata.
            mock_dep_info(&creator, &["foo.rs"]);
            let runtime = single_threaded_runtime();
            let pool = runtime.handle().clone();
            let result = hasher
                .generate_hash_key(GenerateHashKeyContext {
                    intent: DiscoveryIntent::PlanFixture,
                    creator: &creator,
                    cwd: f.tempdir.path().to_owned(),
                    env_vars: vec![],
                    pool: &pool,
                    session: CompilationSession::for_test(),
                })
                .wait()?;
            let outputs = result.compilation.outputs().collect::<Vec<_>>();
            assert_eq!(outputs.len(), 1);
            assert_eq!(outputs[0].key, "libfoo-abc.rmeta");
            assert_eq!(outputs[0].path, Path::new("out/libfoo-abc.rmeta"));
            assert!(!outputs[0].optional);
            let dep_info = fs::read_to_string(f.tempdir.path().join("out/foo-abc.d"))?;
            assert!(dep_info.contains("out/libfoo-abc.rmeta: foo.rs"));
        }
        Ok(())
    }

    #[test]
    fn test_generate_hash_key_writes_local_dep_info() {
        let f = TestFixture::new();
        f.touch("foo.rs").unwrap();
        fs::create_dir(f.tempdir.path().join("out")).unwrap();

        let emit = ["dep-info", "link", "metadata"]
            .into_iter()
            .map(str::to_owned)
            .collect();
        let mut hasher = Box::new(RustHasher {
            executable: "rustc".into(),
            host: "x86-64-unknown-unknown-unknown".to_owned(),
            version: TEST_RUSTC_VERSION.to_string(),
            sysroot: f.tempdir.path().join("sysroot"),
            compiler_shlibs_digests: vec![],
            stdin: None,
            native_profile: Some("test-native".into()),
            parsed_args: ParsedArguments {
                incremental: IncrementalMode::Disabled,
                exact_outputs: false,
                arguments: vec![],
                output_dir: "out".into(),
                externs: vec![],
                crate_link_paths: vec![],
                native_libraries: NativeLibraries::default(),
                static_link_paths: vec![],
                crate_name: "foo".into(),
                crate_types: CrateTypes {
                    rlib: true,
                    staticlib: false,
                    cdylib: false,
                },
                dep_info: Some("foo-abc.d".into()),
                emit,
                metadata_only_output: None,
                link_mode: RustLinkMode::None,
                split_link_metadata: None,
                color_mode: ColorMode::Auto,
                has_json: false,
                gcno: None,
                target_json: None,
            },
        });
        let creator = new_creator();
        mock_dep_info(&creator, &["foo.rs"]);
        mock_file_names(&creator, &["libfoo-abc.rlib"]);
        let runtime = single_threaded_runtime();
        let pool = runtime.handle().clone();
        let res = hasher
            .generate_hash_key(GenerateHashKeyContext {
                intent: DiscoveryIntent::KeyOnly,
                creator: &creator,
                cwd: f.tempdir.path().to_owned(),
                env_vars: vec![],
                pool: &pool,
                session: CompilationSession::for_test(),
            })
            .wait()
            .unwrap();

        let mut outputs = res.compilation.outputs().map(|o| o.key).collect::<Vec<_>>();
        outputs.sort();
        assert_eq!(outputs, ["libfoo-abc.rlib", "libfoo-abc.rmeta"]);

        let dep_info = fs::read_to_string(f.tempdir.path().join("out/foo-abc.d")).unwrap();
        assert_eq!(
            dep_info,
            "out/foo-abc.d: foo.rs\n\nout/libfoo-abc.rlib: foo.rs\n\nout/libfoo-abc.rmeta: foo.rs\n\nfoo.rs:\n"
        );
        assert!(!dep_info.contains("deps.d"));
    }

    #[test]
    fn rust_cache_key_tracks_semantic_inputs_and_ignores_operational_environment() -> Result<()> {
        let f = TestFixture::new();
        let source = f.touch("foo.rs")?;
        let dependency = f.touch("bar.rs")?;
        let external = f.touch("bar.rlib")?;
        let write_archive = |byte| write_hash_key_archive(f.tempdir.path(), byte);
        write_archive(0)?;
        let runtime = single_threaded_runtime();
        let pool = runtime.handle().clone();
        let key = |compiler_digest: &str, env_vars: &[(&str, &str)]| -> Result<ContentId> {
            let mut hasher = hash_key_fixture(&f, compiler_digest);
            let creator = new_creator();
            let observed = env_vars
                .iter()
                .find(|(name, _)| *name == "SOURCE_OBSERVED")
                .map(|(_, value)| (*value).to_owned());
            next_command_calls(&creator, move |args| {
                let mut file = File::create(mock_dep_info_destination(args)?)?;
                writeln!(file, "blah: foo.rs bar.rs\nfoo.rs:\nbar.rs:")?;
                if let Some(value) = &observed {
                    writeln!(file, "# env-dep:SOURCE_OBSERVED={value}")?;
                }
                Ok(MockChild::new(exit_status(0), "", ""))
            });
            mock_file_names(&creator, &["foo.rlib", "foo.a"]);
            mock_file_names(
                &creator,
                &["libfoo-sccache_native_archive_probe.a", "/toolchain/lib"],
            );
            let res = hasher
                .generate_hash_key(GenerateHashKeyContext {
                    intent: DiscoveryIntent::KeyOnly,
                    creator: &creator,
                    cwd: f.tempdir.path().to_owned(),
                    env_vars: env_vars
                        .iter()
                        .map(|(name, value)| ((*name).into(), (*value).into()))
                        .collect(),
                    pool: &pool,
                    session: CompilationSession::for_test(),
                })
                .wait()?;
            let mut outputs = res
                .compilation
                .outputs()
                .map(|output| output.key)
                .collect::<Vec<_>>();
            outputs.sort();
            assert_eq!(outputs, ["foo.a", "foo.rlib", "foo.rmeta"]);
            Ok(res.key)
        };
        let env = [
            ("CARGO_PKG_NAME", "foo"),
            ("CARGO_UNRELATED_VARIABLE", "first"),
            ("SOURCE_OBSERVED", "value"),
            ("FOO", "bar"),
            ("CARGO_REGISTRIES_A_TOKEN", "original"),
            ("CARGO_BUILD_JOBS", "1"),
        ];
        let baseline = key("compiler-a", &env)?;
        let operational_change = [
            ("CARGO_BUILD_JOBS", "16"),
            ("CARGO_REGISTRIES_A_TOKEN", "renewed"),
            ("FOO", "changed"),
            ("CARGO_PKG_NAME", "other"),
            ("CARGO_UNRELATED_VARIABLE", "second"),
            ("SOURCE_OBSERVED", "value"),
        ];
        assert_eq!(baseline, key("compiler-a", &operational_change)?);
        assert_ne!(baseline, key("compiler-b", &env)?);
        for (index, should_match) in [(0, true), (2, false)] {
            let mut changed = env;
            changed[index].1 = "other";
            assert_eq!(baseline == key("compiler-a", &changed)?, should_match);
        }
        for path in [source, dependency, external] {
            fs::write(&path, b"changed input")?;
            assert_ne!(
                baseline,
                key("compiler-a", &env)?,
                "input {} was ignored",
                path.display()
            );
            fs::write(&path, b"")?;
            assert_eq!(baseline, key("compiler-a", &env)?);
        }
        write_archive(1)?;
        assert_ne!(baseline, key("compiler-a", &env)?);
        write_archive(0)?;
        assert_eq!(baseline, key("compiler-a", &env)?);
        Ok(())
    }

    fn write_hash_key_archive(directory: &Path, byte: u8) -> Result<()> {
        use ar::{Builder, Header};
        create_file(directory, "libbaz.a", |file| {
            let mut builder = Builder::new(file);
            builder.append(
                &Header::new(b"baz.o".to_vec(), 1024),
                io::repeat(byte).take(1024),
            )?;
            Ok(())
        })?;
        Ok(())
    }

    fn hash_key_fixture(f: &TestFixture, compiler_digest: &str) -> Box<RustHasher> {
        let mut emit = HashSet::new();
        emit.insert("link".to_string());
        emit.insert("metadata".to_string());
        Box::new(RustHasher {
            executable: "rustc".into(),
            host: "x86-64-unknown-unknown-unknown".to_owned(),
            version: TEST_RUSTC_VERSION.to_string(),
            sysroot: f.tempdir.path().join("sysroot"),
            compiler_shlibs_digests: vec![ContentId::of(compiler_digest.as_bytes())],
            stdin: None,
            native_profile: Some("test-native".into()),
            parsed_args: ParsedArguments {
                incremental: IncrementalMode::Disabled,
                exact_outputs: false,
                arguments: vec![
                    Argument::Raw("a".into()),
                    Argument::WithValue(
                        "--cfg",
                        ArgData::PassThrough("xyz".into()),
                        ArgDisposition::Separated,
                    ),
                    Argument::Raw("b".into()),
                    Argument::WithValue(
                        "--extern",
                        ArgData::Extern(ArgAssignment {
                            key: "bar".into(),
                            value: Some("bar.rlib".into()),
                        }),
                        ArgDisposition::Separated,
                    ),
                    Argument::WithValue(
                        "--cfg",
                        ArgData::PassThrough("abc".into()),
                        ArgDisposition::Separated,
                    ),
                ],
                output_dir: "foo/".into(),
                externs: vec!["bar.rlib".into()],
                crate_link_paths: vec![],
                native_libraries: {
                    let mut libraries = NativeLibraries::default();
                    libraries.push(Some("static"), "baz");
                    libraries
                },
                static_link_paths: vec![f.tempdir.path().to_owned()],
                crate_name: "foo".into(),
                crate_types: CrateTypes {
                    rlib: true,
                    staticlib: false,
                    cdylib: false,
                },
                dep_info: None,
                emit,
                metadata_only_output: None,
                link_mode: RustLinkMode::None,
                split_link_metadata: None,
                color_mode: ColorMode::Auto,
                has_json: false,
                gcno: None,
                target_json: None,
            },
        })
    }

    #[test]
    fn rust_cache_argument_hash_preserves_boundaries() {
        let single = [(
            OsString::from("-C"),
            Some(OsString::from("link-arg=a-Clink-arg=b")),
        )];
        let split = [
            (OsString::from("-C"), Some(OsString::from("link-arg=a"))),
            (OsString::from("-C"), Some(OsString::from("link-arg=b"))),
        ];
        // The two argument sequences have identical concatenated text but
        // pass different linker arguments.
        let framed_hash = |args: &[(OsString, Option<OsString>)]| {
            let mut digest = CompilerKeyHasher::new();
            hash_rust_argument_pairs(&mut digest, args.len(), args.iter());
            digest.finish()
        };
        assert_ne!(framed_hash(&single), framed_hash(&split));
        assert_ne!(
            framed_hash(&[(OsString::from("-C"), None)]),
            framed_hash(&[(OsString::from("-C"), Some(OsString::new()))])
        );
        assert_ne!(
            framed_hash(&[(OsString::from("ab"), None)]),
            framed_hash(&[(OsString::from("a"), None), (OsString::from("b"), None),])
        );
    }

    #[test]
    fn rust_cache_input_hash_preserves_roles_and_group_lengths() {
        let identical = ContentId::of(b"identical");
        let source = [identical];
        let external = [identical];

        // Equal content does not make an input source an external crate.
        let mut by_source = CompilerKeyHasher::new();
        hash_rust_input_group(&mut by_source, b"rust-sources-v2", &source);
        hash_rust_extern_bindings(&mut by_source, &[]);
        let mut by_extern = CompilerKeyHasher::new();
        hash_rust_input_group(&mut by_extern, b"rust-sources-v2", &[]);
        hash_rust_extern_bindings(
            &mut by_extern,
            &[(
                "external".into(),
                input_roles::ExternIdentity::Selected(external[0]),
            )],
        );
        assert_ne!(by_source.finish(), by_extern.finish());
    }

    #[test]
    fn test_generate_hash_key_profile_use() {
        // The profile is an input: rustc lists it in its dep-info, which is how its
        // contents reach the key. As an output it was rewritten on every cache hit, and
        // the new mtime made cargo rebuild every crate that had read it.
        let f = TestFixture::new();
        f.touch("foo.rs").unwrap();
        let key_and_outputs = |profile: &[u8]| {
            create_file(f.tempdir.path(), "merged.profdata", |mut f| {
                f.write_all(profile)
            })
            .unwrap();
            let parsed_args = parses!(
                "--emit",
                "link",
                "foo.rs",
                "--out-dir",
                "out",
                "--crate-name",
                "foo",
                "--crate-type",
                "lib",
                "-C",
                "profile-use=merged.profdata"
            );
            let mut hasher = Box::new(RustHasher {
                executable: "rustc".into(),
                host: "x86-64-unknown-unknown-unknown".to_owned(),
                version: TEST_RUSTC_VERSION.to_string(),
                sysroot: f.tempdir.path().join("sysroot"),
                compiler_shlibs_digests: vec![],
                stdin: None,
                native_profile: Some("test-native".into()),
                parsed_args,
            });
            let creator = new_creator();
            mock_dep_info(&creator, &["foo.rs", "merged.profdata"]);
            mock_file_names(&creator, &["libfoo.rlib"]);
            let runtime = single_threaded_runtime();
            let pool = runtime.handle().clone();
            let res = hasher
                .generate_hash_key(GenerateHashKeyContext {
                    intent: DiscoveryIntent::KeyOnly,
                    creator: &creator,
                    cwd: f.tempdir.path().to_owned(),
                    env_vars: vec![],
                    pool: &pool,
                    session: CompilationSession::for_test(),
                })
                .wait()
                .unwrap();
            let outputs = res.compilation.outputs().map(|k| k.key).collect::<Vec<_>>();
            (res.key, outputs)
        };

        let (key, outputs) = key_and_outputs(b"one profile");
        assert_eq!(outputs, ["libfoo.rlib"]);
        assert_eq!(key, key_and_outputs(b"one profile").0);
        assert_ne!(key, key_and_outputs(b"another profile").0);
    }

    fn hash_key<F>(
        f: &TestFixture,
        args: &[&str],
        env_vars: &[(OsString, OsString)],
        pre_func: F,
    ) -> ContentId
    where
        F: Fn(&Path) -> Result<()>,
    {
        hash_key_for_compiler(f, args, env_vars, pre_func, "rustc")
    }

    fn hash_key_for_compiler<F>(
        f: &TestFixture,
        args: &[&str],
        env_vars: &[(OsString, OsString)],
        pre_func: F,
        executable: &str,
    ) -> ContentId
    where
        F: Fn(&Path) -> Result<()>,
    {
        let oargs = args.iter().map(OsString::from).collect::<Vec<OsString>>();
        let parsed_args =
            match parse_arguments(&oargs, f.tempdir.path(), NativeLinkPolicy::Unsupported) {
                CompilerArguments::Ok(parsed_args) => parsed_args,
                o => panic!("Got unexpected parse result: {o:?}"),
            };
        // Just use empty files for sources.
        {
            let src = &"foo.rs";
            let s = format!("Failed to create {src}");
            f.touch(src).expect(&s);
        }
        // as well as externs
        for e in &parsed_args.externs {
            let s = format!("Failed to create {e:?}");
            f.touch(e.to_str().unwrap()).expect(&s);
        }
        pre_func(f.tempdir.path()).expect("Failed to execute pre_func");
        let mut hasher = Box::new(RustHasher {
            executable: executable.into(),
            host: "x86-64-unknown-unknown-unknown".to_owned(),
            version: TEST_RUSTC_VERSION.to_string(),
            sysroot: f.tempdir.path().join("sysroot"),
            compiler_shlibs_digests: vec![],
            stdin: None,
            native_profile: Some("test-native".into()),
            parsed_args,
        });

        let creator = new_creator();
        let runtime = single_threaded_runtime();
        let pool = runtime.handle().clone();

        mock_dep_info(&creator, &["foo.rs"]);
        if hasher.parsed_args.metadata_only_output.is_none() {
            mock_file_names(&creator, &["foo.rlib"]);
        }
        if !hasher.parsed_args.archive_requests(Vec::new()).is_empty() {
            mock_file_names(
                &creator,
                &[
                    &format!("lib{STATIC_ARCHIVE_PROBE_NAME}.a"),
                    "/toolchain/lib",
                ],
            );
        }
        let result = hasher
            .generate_hash_key(GenerateHashKeyContext {
                intent: DiscoveryIntent::KeyOnly,
                creator: &creator,
                cwd: f.tempdir.path().to_owned(),
                env_vars: env_vars.to_owned(),
                pool: &pool,
                session: CompilationSession::for_test(),
            })
            .wait()
            .unwrap();
        result.key
    }

    #[test]
    fn native_clippy_driver_requires_its_metadata_operand() -> Result<()> {
        let root = tempfile::tempdir()?;
        let arguments = [
            "--emit=metadata",
            "foo.rs",
            "--out-dir",
            "out",
            "--crate-name",
            "foo",
            "--crate-type=lib",
        ];
        for supplied in [false, true] {
            let mut args = arguments.map(OsString::from).to_vec();
            if supplied {
                args.extend(["--sccache-clippy-metadata".into(), "lint.json".into()]);
            }
            let CompilerArguments::Ok(parsed) =
                parse_arguments(&args, root.path(), NativeLinkPolicy::Unsupported)
            else {
                bail!("fixture arguments rejected");
            };
            for executable in [
                "rustc",
                "clippy-driver",
                "sccache-clippy-driver",
                "SCCACHE-CLIPPY-DRIVER.EXE",
            ] {
                let expected = supplied == executable.to_ascii_lowercase().starts_with("sccache-");
                assert_eq!(
                    clippy_metadata_contract(Path::new(executable), &parsed.arguments),
                    expected
                );
            }
        }
        Ok(())
    }

    #[test]
    fn native_clippy_metadata_is_an_explicit_cache_input() {
        let fixture = TestFixture::new();
        let args = [
            "--emit",
            "metadata",
            "foo.rs",
            "--out-dir",
            "out",
            "--crate-name",
            "foo",
            "--crate-type",
            "lib",
            "--sccache-clippy-metadata",
            "lint.json",
        ];
        let key = |contents: &[u8]| {
            hash_key_for_compiler(
                &fixture,
                &args,
                &[],
                |root| {
                    fs::write(root.join("lint.json"), contents)?;
                    Ok(())
                },
                "sccache-clippy-driver",
            )
        };
        let original = key(b"first graph");
        assert_eq!(original, key(b"first graph"));
        assert_ne!(original, key(b"changed graph"));
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn native_clippy_metadata_is_not_a_linker_operand() -> Result<()> {
        use super::super::rust_link::RustLinkStages;
        let root = tempfile::tempdir()?;
        let out = root.path().join("out");
        fs::create_dir(&out)?;
        let artifact = out.join("foo.rlink");
        for (before, separate) in [(true, true), (true, false), (false, true), (false, false)] {
            let mut args = vec![
                "--emit=link".into(),
                "--out-dir".into(),
                out.clone().into_os_string(),
                "foo.rs".into(),
            ];
            let metadata: Vec<OsString> = if separate {
                vec!["--sccache-clippy-metadata".into(), "lint.json".into()]
            } else {
                vec!["--sccache-clippy-metadata=lint.json".into()]
            };
            let index = if before { 0 } else { args.len() };
            args.splice(index..index, metadata);
            let stages = RustLinkStages::new(&args, root.path())?;
            assert_eq!(stages.codegen_arguments()[2..], args);
            assert_eq!(
                stages.link_arguments(&artifact),
                vec![
                    "-Z".into(),
                    "link-only".into(),
                    "--emit=link".into(),
                    "--out-dir".into(),
                    out.clone().into_os_string(),
                    artifact.clone().into_os_string()
                ]
            );
        }
        Ok(())
    }

    #[test]
    fn test_destination_cpu_changes_rust_cache_key_not_gcc_only_flags() {
        let f = TestFixture::new();
        let args_v2 = [
            "--emit",
            "metadata",
            "foo.rs",
            "--out-dir",
            "out",
            "--crate-name",
            "foo",
            "--crate-type",
            "lib",
            "-C",
            "target-cpu=x86-64-v2",
        ];
        let args_v4 = [
            "--emit",
            "metadata",
            "foo.rs",
            "--out-dir",
            "out",
            "--crate-name",
            "foo",
            "--crate-type",
            "lib",
            "-C",
            "target-cpu=x86-64-v4",
        ];
        let no_env = &[];
        let gcc_v2 = [(
            OsString::from("CFLAGS_x86_64_unknown_linux_gnu"),
            OsString::from("-march=x86-64-v2"),
        )];
        let gcc_v4 = [(
            OsString::from("CFLAGS_x86_64_unknown_linux_gnu"),
            OsString::from("-march=x86-64-v4"),
        )];
        let key = |args: &[&'static str], env: &[(OsString, OsString)]| {
            hash_key(&f, args, env, |_| Ok(()))
        };
        let rust_v2 = key(&args_v2, no_env);
        let rust_v4 = key(&args_v4, no_env);
        assert_ne!(
            rust_v2, rust_v4,
            "effective target-cpu must partition Rust cache"
        );
        assert_eq!(rust_v2, key(&args_v2, no_env));
        assert_eq!(
            rust_v2,
            key(&args_v2, &gcc_v2),
            "unobserved GCC-only flags cannot change Rust compilation identity"
        );
        assert_eq!(
            rust_v2,
            key(&args_v2, &gcc_v4),
            "unobserved GCC-only flags cannot change Rust compilation identity"
        );
    }

    #[test]
    fn test_external_clippy_config_file_contents_change_cache_key() -> Result<()> {
        let f = TestFixture::new();
        let policy = f.tempdir.path().join("policy");
        fs::create_dir_all(&policy)?;
        let file = policy.join("clippy.toml");
        fs::write(&file, b"disallowed-names = [\"bad_one\"]\n")?;
        let env = vec![(OsString::from("CLIPPY_CONF_DIR"), policy.into_os_string())];
        let args = [
            "--emit",
            "metadata",
            "foo.rs",
            "--out-dir",
            "out",
            "--crate-name",
            "foo",
            "--crate-type",
            "lib",
        ];
        let first = hash_key_for_compiler(&f, &args, &env, |_| Ok(()), "clippy-driver");
        fs::write(&file, b"disallowed-names = [\"bad_two\"]\n")?;
        let second = hash_key_for_compiler(&f, &args, &env, |_| Ok(()), "clippy-driver");
        assert_ne!(
            first, second,
            "changing the external Clippy policy must invalidate cache"
        );
        Ok(())
    }

    #[test]
    fn test_canonical_clippy_policy_location_does_not_change_cache_key() -> Result<()> {
        let a = TestFixture::new();
        let b = TestFixture::new();
        let args = [
            "--emit",
            "metadata",
            "foo.rs",
            "--out-dir",
            "target/out",
            "--crate-name",
            "foo",
            "--crate-type",
            "lib",
        ];
        let policy_env = |fixture: &TestFixture| {
            let root = fixture.tempdir.path();
            vec![
                ("SCCACHE_EXPERIMENTAL_CANONICAL_RUST".into(), "1".into()),
                (
                    "SCCACHE_CANONICAL_BUILD_ROOT".into(),
                    root.as_os_str().to_owned(),
                ),
                (
                    "CARGO_TARGET_DIR".into(),
                    root.join("target").into_os_string(),
                ),
                (
                    "CLIPPY_CONF_DIR".into(),
                    root.join("policy").into_os_string(),
                ),
                (
                    "CLIPPY_ARGS".into(),
                    "-Dclippy::unwrap_used__CLIPPY_HACKERY__".into(),
                ),
            ]
        };
        let policy = |fixture: &TestFixture, contents: &[u8]| -> Result<()> {
            let dir = fixture.tempdir.path().join("policy");
            fs::create_dir_all(&dir)?;
            fs::write(dir.join("clippy.toml"), contents)?;
            Ok(())
        };
        policy(&a, b"disallowed-names = [\"bad_one\"]\n")?;
        policy(&b, b"disallowed-names = [\"bad_one\"]\n")?;
        let env_a = policy_env(&a);
        let env_b = policy_env(&b);
        let key = |fixture: &TestFixture, env: &[(OsString, OsString)]| {
            hash_key_for_compiler(fixture, &args, env, |_| Ok(()), "clippy-driver")
        };
        let first = key(&a, &env_a);
        assert_eq!(first, key(&b, &env_b));
        policy(&b, b"disallowed-names = [\"bad_two\"]\n")?;
        assert_ne!(first, key(&b, &env_b));
        Ok(())
    }

    #[test]
    fn test_clippy_lint_flags_change_the_cache_key() {
        let f = TestFixture::new();
        let args = [
            "--emit",
            "metadata",
            "foo.rs",
            "--out-dir",
            "out",
            "--crate-name",
            "foo",
            "--crate-type",
            "lib",
        ];
        let deny = vec![(
            "CLIPPY_ARGS".into(),
            "-Dclippy::unwrap_used__CLIPPY_HACKERY__".into(),
        )];
        let allow = vec![(
            "CLIPPY_ARGS".into(),
            "-Aclippy::unwrap_used__CLIPPY_HACKERY__".into(),
        )];
        let deny_key = hash_key_for_compiler(&f, &args, &deny, |_| Ok(()), "clippy-driver");
        let allow_key = hash_key_for_compiler(&f, &args, &allow, |_| Ok(()), "clippy-driver");
        let rustc_key = hash_key_for_compiler(&f, &args, &deny, |_| Ok(()), "rustc");
        assert_ne!(
            deny_key, allow_key,
            "different Clippy lint levels must not reuse diagnostics"
        );
        assert_ne!(
            deny_key, rustc_key,
            "Clippy results must not reuse rustc cache entries"
        );
    }

    #[test]
    #[cfg(feature = "dist-client")]
    fn test_noncanonical_distributed_clippy_staticlib_omits_dep_info() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let cwd = temp.path().join("source");
        let output_dir = temp.path().join("external-target/debug/build/ffi/out");
        fs::create_dir_all(&cwd)?;
        let sysroot = temp.path().join("sysroot");
        let clippy = sysroot.join(BINS_DIR).join("clippy-driver");

        for (requested, worker_emit) in [
            ("dep-info,metadata", "metadata"),
            ("metadata,dep-info", "metadata"),
            ("dep-info,link", "link"),
            ("link,dep-info", "link"),
        ] {
            let requested_arguments = [
                "rustc",
                "--crate-name",
                "model_alb_xspice_ffi",
                "--crate-type",
                "staticlib",
                "--emit",
                requested,
                "--out-dir",
                output_dir.to_str().context("non-UTF8 target path")?,
                "src/lib.rs",
            ]
            .map(OsString::from);
            let parsed = match parse_arguments(
                clippy_compiler_arguments(&clippy, &requested_arguments),
                &cwd,
                NativeLinkPolicy::Unsupported,
            ) {
                CompilerArguments::Ok(parsed) => parsed,
                other => bail!("unexpected parse result: {other:?}"),
            };
            let mut arguments = parsed.arguments;
            assert!(!normalize_native_delivery_arguments(&mut arguments));
            let compilation = RustCompilation {
                #[cfg(all(feature = "dist-client", target_os = "linux"))]
                planned: false,
                #[cfg(all(feature = "dist-client", target_os = "linux"))]
                incremental: false,
                #[cfg(all(feature = "dist-client", target_os = "linux"))]
                standalone_source_projection: false,
                #[cfg(all(feature = "dist-client", target_os = "linux"))]
                private_output_directory: None,
                #[cfg(all(feature = "dist-client", target_os = "linux"))]
                result_policy: crate::compiler::packaging::RustResultPolicy::Semantic,
                #[cfg(all(feature = "dist-client", target_os = "linux"))]
                projected_dependency_dirs: BTreeSet::new(),
                stdin: None,
                exact_outputs: false,
                #[cfg(feature = "dist-client")]
                generated_files: BTreeMap::new(),
                #[cfg(all(feature = "dist-client", target_os = "linux"))]
                delivery: RustDelivery::default(),
                executable: clippy.clone(),
                host: "x86_64-unknown-linux-gnu".into(),
                #[cfg(feature = "dist-client")]
                target: "x86_64-unknown-linux-gnu".into(),
                sysroot: sysroot.clone(),

                arguments,
                inputs: vec![cwd.join("src/lib.rs")],
                outputs: HashMap::new(),
                crate_link_paths: vec![],
                #[cfg(feature = "dist-client")]
                clippy_policy_dirs: Vec::new(),
                #[cfg(feature = "dist-client")]
                observed_dirs: Vec::new(),
                #[cfg(feature = "dist-client")]
                crate_name: "model_alb_xspice_ffi".into(),
                #[cfg(feature = "dist-client")]
                cwd: cwd.clone(),
                env_vars: Vec::new(),
                env_dep_names: HashSet::new(),
                eligibility: NativeEligibility::Ready,
                #[cfg(feature = "dist-client")]
                dlltool_files: Vec::new(),
                #[cfg(feature = "dist-client")]
                dlltool_search_dirs: Vec::new(),
                canonical_paths: None,
                #[cfg(all(feature = "dist-client", target_os = "linux"))]
                native_link: None,
            };
            assert_staticlib_clippy_emit(&compilation, &output_dir, worker_emit)?;
        }
        Ok(())
    }

    #[cfg(feature = "dist-client")]
    fn assert_staticlib_clippy_emit(
        compilation: &RustCompilation,
        output_dir: &Path,
        worker_emit: &str,
    ) -> Result<()> {
        let mut transformer = dist::PathTransformer::new();
        let distributed = <RustCompilation as Compilation>::generate_native_command(
            compilation,
            &mut transformer,
        )?;

        assert!(
            distributed
                .arguments
                .windows(2)
                .any(|pair| { pair[0] == "--emit" && pair[1] == worker_emit }),
            "worker must omit locally synthesized dep-info: {worker_emit}"
        );
        assert!(
            !distributed
                .arguments
                .iter()
                .any(|arg| arg.contains("dep-info")),
            "worker must not write a client-local .d output"
        );
        assert!(
            distributed
                .arguments
                .windows(2)
                .any(|pair| { pair[0] == "--out-dir" && pair[1] == output_dir.to_string_lossy() }),
            "preserve the independent client output directory in physical mode"
        );
        Ok(())
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn test_cached_clippy_uses_driver_for_canonical_and_distributed_compilation() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let (compilation, policy) = cached_clippy_fixture(temp.path())?;
        let mut transformer = dist::PathTransformer::new();
        let distributed = compilation.generate_native_command(&mut transformer)?;
        assert_eq!(distributed.executable, "/rust/bin/clippy-driver");
        assert!(
            distributed
                .arguments
                .iter()
                .all(|arg| !arg.starts_with("--remap-path-prefix=/clippy-config="))
        );
        assert_eq!(
            distributed.env_vars.iter().find_map(|(name, value)| {
                (name == "CLIPPY_CONF_DIR").then_some(value.trim_end_matches('/'))
            }),
            Some("/clippy-config")
        );
        #[cfg(feature = "dist-client")]
        {
            verify_native_clippy_environment(&compilation)?;
            verify_noncanonical_clippy_config(&compilation, &policy)?;
        }
        #[cfg(not(feature = "dist-client"))]
        let _ = policy;
        Ok(())
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn native_command_preserves_observed_environment_and_remap_order() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let (mut compilation, _) = cached_clippy_fixture(temp.path())?;
        compilation.canonical_paths = None;
        let generated = compilation.cwd.join("target/generated");
        compilation.inputs.push(generated.join("input.rs"));
        compilation
            .env_vars
            .push(("OUT_DIR".into(), generated.clone().into_os_string()));
        let mut transformer = dist::PathTransformer::new();
        transformer.add_root_mapping(generated.clone(), "/generated");
        let failure = compilation
            .generate_native_command(&mut transformer)
            .err()
            .context("physical source inputs unexpectedly followed a relocated OUT_DIR")?;
        assert!(failure.to_string().contains("relocated OUT_DIR"));

        compilation.env_dep_names.insert("OUT_DIR".into());
        compilation.env_dep_names.insert("PATH".into());
        compilation
            .env_vars
            .push(("PATH".into(), "/explicit/search".into()));
        let mut user_mapping = compilation.cwd.as_os_str().to_owned();
        user_mapping.push("=/user-remap");
        compilation.arguments.push(Argument::WithValue(
            "--remap-path-prefix",
            ArgData::PassThrough(user_mapping.clone()),
            ArgDisposition::Separated,
        ));
        let command = compilation.generate_native_command(&mut transformer)?;
        let cwd_mapping = format!("{}=/sccache/cwd", compilation.cwd.display());
        assert_eq!(
            &command.arguments[..2],
            &["--remap-path-prefix", cwd_mapping.as_str()]
        );
        assert!(command.arguments.windows(2).skip(1).any(|pair| {
            pair[0] == "--remap-path-prefix" && OsStr::new(&pair[1]) == user_mapping
        }));
        for (name, value) in [
            ("OUT_DIR", generated.as_os_str()),
            ("PATH", OsStr::new("/explicit/search")),
        ] {
            assert!(
                command
                    .env_vars
                    .iter()
                    .any(|(key, actual)| key == name && OsStr::new(actual) == value)
            );
        }
        Ok(())
    }

    #[test]
    #[cfg(all(feature = "dist-client", target_os = "linux"))]
    fn planned_rust_preserves_caller_runtime_paths_in_command_identity() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let (mut compilation, _) = cached_clippy_fixture(temp.path())?;
        compilation.planned = true;
        let intermediate = compilation.cwd.join("target");
        compilation
            .env_vars
            .push(("CARGO_TARGET_DIR".into(), intermediate.into_os_string()));
        let mut previous = None;
        for destination in ["published", "alternate"] {
            let final_root = compilation.cwd.join(destination).join("debug");
            let binary = final_root.join("fixture");
            let temp_dir = final_root.join("test-tmp");
            let mut invocation = compilation.clone();
            invocation.env_vars.extend([
                (
                    "CARGO_BIN_EXE_fixture".into(),
                    binary.clone().into_os_string(),
                ),
                (
                    "CARGO_TARGET_TMPDIR".into(),
                    temp_dir.clone().into_os_string(),
                ),
            ]);
            let command = invocation
                .generate_native_command(&mut dist::PathTransformer::new())?
                .into_spec()?;
            assert_eq!(
                command.environment[b"CARGO_BIN_EXE_fixture".as_slice()],
                binary.as_os_str().as_encoded_bytes()
            );
            assert_eq!(
                command.environment[b"CARGO_TARGET_TMPDIR".as_slice()],
                temp_dir.as_os_str().as_encoded_bytes()
            );
            assert_eq!(
                command.environment[b"CARGO_TARGET_DIR".as_slice()],
                b"/target"
            );
            let identity = command.input_components()?;
            if let Some(previous) = previous {
                assert_ne!(
                    identity, previous,
                    "different runtime destinations must not share a test binary"
                );
            }
            previous = Some(identity);
        }
        Ok(())
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn native_manifest_coordinates_follow_unobserved_source_projection() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let (mut compilation, _) = cached_clippy_fixture(temp.path())?;
        compilation.canonical_paths = None;
        let manifest = compilation.cwd.join("Cargo.toml");
        compilation.env_vars.extend([
            (
                "CARGO_MANIFEST_DIR".into(),
                compilation.cwd.as_os_str().to_owned(),
            ),
            (
                "CARGO_MANIFEST_PATH".into(),
                manifest.as_os_str().to_owned(),
            ),
        ]);
        let mut transformer = dist::PathTransformer::new();
        transformer.add_root_mapping(compilation.cwd.clone(), "/project");
        let environment = compilation
            .native_environment(&mut transformer)?
            .into_iter()
            .collect::<BTreeMap<_, _>>();
        assert_eq!(environment["CARGO_MANIFEST_DIR"], "/project");
        assert_eq!(environment["CARGO_MANIFEST_PATH"], "/project/Cargo.toml");
        compilation
            .env_dep_names
            .insert("CARGO_MANIFEST_PATH".into());
        let environment = compilation
            .native_environment(&mut transformer)?
            .into_iter()
            .collect::<BTreeMap<_, _>>();
        assert_eq!(
            OsStr::new(&environment["CARGO_MANIFEST_PATH"]),
            manifest.as_os_str()
        );
        Ok(())
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn relocated_rust_arguments_preserve_literal_cfg_and_remap_destinations() -> Result<()> {
        let rustc = std::env::var_os("RUSTC")
            .or_else(|| option_env!("RUSTC").map(OsString::from))
            .map(PathBuf::from)
            .or_else(|| which::which("rustc").ok())
            .context("rustc not found")?;
        let temp = tempfile::tempdir()?;
        let (mut compilation, _) = cached_clippy_fixture(temp.path())?;
        let root = compilation.cwd.join("source");
        let worker = temp.path().join("worker");
        let destination = root.join("literal");
        let expected = destination.join("lib.rs");
        for directory in [&root, &worker] {
            fs::create_dir_all(directory.join("out"))?;
            fs::write(
                directory.join("lib.rs"),
                format!(
                    r#"#[cfg(not(flavor={literal:?}))] compile_error!("literal cfg was changed");
const _: () = {{
    let actual = file!().as_bytes();
    let expected = {expected:?}.as_bytes();
    assert!(actual.len() == expected.len());
    let mut i = 0;
    while i < expected.len() {{
        assert!(actual[i] == expected[i]);
        i += 1;
    }}
}};
"#,
                    literal = root.to_str().context("source root")?,
                    expected = expected.to_str().context("expected source path")?,
                ),
            )?;
        }
        let args = [
            root.join("lib.rs").into_os_string(),
            "--crate-name=typed_operands".into(),
            "--crate-type=lib".into(),
            "--emit=metadata".into(),
            "--out-dir".into(),
            root.join("out").into_os_string(),
            format!("--cfg=flavor={:?}", root.to_str().context("source root")?).into(),
            format!(
                "--remap-path-prefix={}={}",
                root.display(),
                destination.display()
            )
            .into(),
        ];
        let parsed = match parse_arguments(&args, &root, NativeLinkPolicy::Unsupported) {
            CompilerArguments::Ok(parsed) => parsed,
            other => bail!("unexpected Rust argument result: {other:?}"),
        };
        compilation.arguments = parsed.arguments;
        compilation.exact_outputs = true;
        let mut transformer = dist::PathTransformer::new();
        transformer.add_root_mapping(root.clone(), worker.to_str().context("worker root")?);
        let relocated = compilation.native_arguments(&mut transformer)?;
        let baseline = process::Command::new(&rustc)
            .current_dir(&root)
            .args(&args)
            .output()?;
        anyhow::ensure!(
            baseline.status.success(),
            "baseline rustc failed: {}",
            String::from_utf8_lossy(&baseline.stderr)
        );
        let result = process::Command::new(rustc)
            .current_dir(&worker)
            .args(&relocated)
            .output()?;
        anyhow::ensure!(
            result.status.success(),
            "relocated rustc failed: {}",
            String::from_utf8_lossy(&result.stderr)
        );
        assert!(worker.join("out/libtyped_operands.rmeta").is_file());
        Ok(())
    }

    #[cfg(target_os = "linux")]
    fn cached_clippy_fixture(root: &Path) -> Result<(RustCompilation, PathBuf)> {
        let build = root.join("project");
        let sysroot = root.join("toolchain");
        let bin = sysroot.join(BINS_DIR);
        fs::create_dir_all(&bin)?;
        fs::create_dir_all(&build)?;
        fs::write(
            build.join("Cargo.toml"),
            "[package]\nname='foo'\nversion='0.0.0'\n",
        )?;
        let policy = root.join("external-policy");
        fs::create_dir_all(&policy)?;
        fs::write(policy.join("clippy.toml"), b"disallowed-names = []\n")?;
        let clippy = bin.join(format!("clippy-driver{}", std::env::consts::EXE_SUFFIX));
        let rustc = bin.join(format!("rustc{}", std::env::consts::EXE_SUFFIX));
        fs::write(&clippy, b"clippy-driver")?;
        fs::write(&rustc, b"rustc")?;
        let parsed = match parse_arguments(
            &[
                "foo.rs".into(),
                "--emit".into(),
                "metadata".into(),
                "--crate-name".into(),
                "foo".into(),
                "--crate-type".into(),
                "lib".into(),
                "--out-dir".into(),
                "out".into(),
            ],
            &build,
            NativeLinkPolicy::Unsupported,
        ) {
            CompilerArguments::Ok(parsed) => parsed,
            other => bail!("unexpected parse result: {other:?}"),
        };
        let env = vec![
            ("SCCACHE_EXPERIMENTAL_CANONICAL_RUST".into(), "1".into()),
            (
                "SCCACHE_CANONICAL_BUILD_ROOT".into(),
                build.as_os_str().to_owned(),
            ),
            (
                "SCCACHE_CANONICAL_TARGET_ROOT".into(),
                build.join("target").into_os_string(),
            ),
            ("CLIPPY_CONF_DIR".into(), policy.clone().into_os_string()),
        ];
        let canonical = CanonicalRustPaths::from_env(&env, &build, &sysroot)
            .context("canonical Rust paths are unavailable")?;
        let compilation = RustCompilation {
            #[cfg(all(feature = "dist-client", target_os = "linux"))]
            planned: false,
            #[cfg(all(feature = "dist-client", target_os = "linux"))]
            incremental: false,
            #[cfg(all(feature = "dist-client", target_os = "linux"))]
            standalone_source_projection: false,
            #[cfg(all(feature = "dist-client", target_os = "linux"))]
            private_output_directory: None,
            #[cfg(all(feature = "dist-client", target_os = "linux"))]
            result_policy: crate::compiler::packaging::RustResultPolicy::Semantic,
            #[cfg(all(feature = "dist-client", target_os = "linux"))]
            projected_dependency_dirs: BTreeSet::new(),
            stdin: None,
            exact_outputs: false,
            #[cfg(feature = "dist-client")]
            generated_files: BTreeMap::new(),
            #[cfg(all(feature = "dist-client", target_os = "linux"))]
            delivery: RustDelivery::default(),
            executable: clippy,
            host: "x86_64-unknown-linux-gnu".into(),
            #[cfg(feature = "dist-client")]
            target: "x86_64-unknown-linux-gnu".into(),
            sysroot,
            arguments: parsed.arguments,
            inputs: vec![build.join("foo.rs")],
            outputs: HashMap::new(),
            crate_link_paths: vec![],
            #[cfg(feature = "dist-client")]
            clippy_policy_dirs: Vec::new(),
            #[cfg(feature = "dist-client")]
            observed_dirs: Vec::new(),
            crate_name: "foo".into(),
            cwd: build,
            env_vars: env,
            env_dep_names: HashSet::new(),
            eligibility: NativeEligibility::Ready,
            #[cfg(feature = "dist-client")]
            dlltool_files: Vec::new(),
            #[cfg(feature = "dist-client")]
            dlltool_search_dirs: Vec::new(),
            canonical_paths: Some(canonical),
            #[cfg(all(feature = "dist-client", target_os = "linux"))]
            native_link: None,
        };
        Ok((compilation, policy))
    }

    #[cfg(all(feature = "dist-client", target_os = "linux"))]
    fn verify_native_clippy_environment(compilation: &RustCompilation) -> Result<()> {
        let mut native = compilation.clone();
        native.env_vars.extend([
            ("RUSTC_WRAPPER".into(), "/outer/sccache".into()),
            ("RUSTC_WORKSPACE_WRAPPER".into(), "/outer/clippy".into()),
            ("RUSTC_ICE".into(), "/outer/crashes".into()),
            ("SCCACHE_LOG".into(), "debug".into()),
        ]);
        native.env_dep_names.insert("RUSTC_ICE".into());
        let out = native.cwd.join("target/generated");
        fs::create_dir_all(&out)?;
        native
            .env_vars
            .push(("OUT_DIR".into(), out.clone().into_os_string()));
        native.env_dep_names.insert("OUT_DIR".into());
        native.env_dep_names.insert("ABSENT".into());
        native
            .canonical_paths
            .as_mut()
            .context("missing canonical paths")?
            .normalize_generated_root(&native.env_vars);

        let mut transformer = dist::PathTransformer::new();
        let remote =
            <RustCompilation as Compilation>::generate_native_command(&native, &mut transformer)?;

        let dependencies = <RustCompilation as Compilation>::dist_environment_dependencies(&native);
        assert!(dependencies.contains(&("OUT_DIR".into(), Some(out.into_os_string()))));
        assert!(dependencies.contains(&("ABSENT".into(), None)));
        remote.validate_observed_environment(&dependencies)?;
        assert!(
            remote
                .arguments
                .windows(2)
                .any(|pair| pair == ["--remap-path-prefix", "/build=/sccache/cwd"])
        );

        assert!(!remote.env_vars.iter().any(|(name, _)| matches!(
            name.as_str(),
            "RUSTC_WRAPPER" | "RUSTC_WORKSPACE_WRAPPER" | "SCCACHE_LOG"
        )));
        assert!(
            remote
                .env_vars
                .iter()
                .any(|(name, value)| { name == "RUSTC_ICE" && value == "/outer/crashes" })
        );
        Ok(())
    }

    #[cfg(all(feature = "dist-client", target_os = "linux"))]
    fn verify_noncanonical_clippy_config(
        compilation: &RustCompilation,
        policy: &Path,
    ) -> Result<()> {
        // Physical Unix archives reconstruct the input path relative to
        // the original cwd, so the observed relative value is unchanged.
        let mut noncanonical = compilation.clone();
        noncanonical.canonical_paths = None;
        let (_, config_value) = noncanonical
            .env_vars
            .iter_mut()
            .find(|(name, _)| name == "CLIPPY_CONF_DIR")
            .context("expected Clippy config variable")?;
        *config_value = OsString::from("../external-policy");
        let mut legacy_transformer = dist::PathTransformer::new();
        let legacy_dist = <RustCompilation as Compilation>::generate_native_command(
            &noncanonical,
            &mut legacy_transformer,
        )?;

        assert_eq!(
            legacy_dist.env_vars.iter().find_map(|(name, value)| {
                (name == "CLIPPY_CONF_DIR").then_some(value.as_str())
            }),
            if cfg!(unix) {
                Some("../external-policy")
            } else {
                Some(policy.to_str().context("non-UTF8 policy path")?)
            }
        );
        Ok(())
    }

    #[test]
    fn test_dist_native_resolves_to_equivalent_explicit_cpu() -> Result<()> {
        let f = TestFixture::new();
        f.touch("foo.rs")?;

        let raw = [
            "--emit",
            "link",
            "foo.rs",
            "--out-dir",
            "out",
            "--crate-name",
            "foo",
            "--crate-type",
            "lib",
            "-C",
            "target-cpu=native",
        ];
        let oargs = raw.iter().map(OsString::from).collect::<Vec<_>>();
        let parsed_args =
            match parse_arguments(&oargs, f.tempdir.path(), NativeLinkPolicy::Unsupported) {
                CompilerArguments::Ok(parsed_args) => parsed_args,
                other => bail!("unexpected parse result: {other:?}"),
            };

        let creator = new_creator();
        let runtime = single_threaded_runtime();
        let pool = runtime.handle().clone();

        let run = |profile: Option<&str>, lower_native_cpu: bool| -> Result<_> {
            let mut hasher = RustHasher {
                executable: "rustc".into(),
                host: "x86_64-unknown-linux-gnu".to_owned(),
                version: format!("{TEST_RUSTC_VERSION} {profile:?}"),
                sysroot: f.tempdir.path().join("sysroot"),
                compiler_shlibs_digests: vec![],
                stdin: None,
                native_profile: profile.map(str::to_owned),
                parsed_args: parsed_args.clone(),
            };
            mock_native_cpu_profile(&creator, profile, lower_native_cpu);
            mock_dep_info(&creator, &["foo.rs"]);
            mock_file_names(&creator, &["foo.rlib"]);
            hasher
                .generate_hash_key(GenerateHashKeyContext {
                    intent: if lower_native_cpu {
                        DiscoveryIntent::PlanFixture
                    } else {
                        DiscoveryIntent::KeyOnly
                    },
                    creator: &creator,
                    cwd: f.tempdir.path().to_owned(),
                    env_vars: vec![],
                    pool: &pool,
                    session: CompilationSession::for_test(),
                })
                .wait()
        };

        let local_znver2 = run(Some("znver2|+avx2"), false)?;
        let local_znver5 = run(Some("znver5|+avx512f"), false)?;
        assert_ne!(local_znver2.key, local_znver5.key);

        let dist_znver2 = run(Some("znver2|+avx2"), true)?;

        let dist_other_host = run(Some("znver5|+avx512f"), true)?;
        assert_eq!(
            dist_znver2.key, dist_other_host.key,
            "identical lowered argv must not depend on the originating CPU profile"
        );

        let unresolved_native = run(None, false)?;

        let rejection = unresolved_native
            .compilation
            .generate_native_command(&mut dist::PathTransformer::new())
            .expect_err("unresolved native CPU profile must not produce an executable plan");
        assert!(
            rejection
                .to_string()
                .contains("unresolved rustc native CPU profile")
        );

        let mut transformer = dist::PathTransformer::new();
        let dist_args = dist_znver2
            .compilation
            .generate_native_command(&mut transformer)?
            .arguments;
        assert!(dist_args.iter().any(|arg| arg == "target-cpu=x86-64"));
        assert!(
            dist_args
                .iter()
                .any(|arg| arg == "target-feature=+avx2,+sse2")
        );
        assert!(!dist_args.iter().any(|arg| arg == "target-cpu=native"));

        Ok(())
    }

    fn mock_native_cpu_profile(
        creator: &Arc<Mutex<MockCommandCreator>>,
        profile: Option<&str>,
        lower_native_cpu: bool,
    ) {
        if profile.is_none() {
            next_command(creator, Err(anyhow!("native profile probe failed")));
        } else if lower_native_cpu {
            let native_cfg = "target_feature=\"sse2\"\ntarget_feature=\"avx2\"\n";
            next_command(creator, Ok(MockChild::new(exit_status(0), native_cfg, "")));
            let baseline_ir = r#"attributes #0 = { "target-cpu"="x86-64" }"#;
            next_command(creator, Ok(MockChild::new(exit_status(0), baseline_ir, "")));
            let baseline_cfg = "target_feature=\"sse2\"\n";
            next_command(
                creator,
                Ok(MockChild::new(exit_status(0), baseline_cfg, "")),
            );
        }
    }

    #[test]
    #[cfg(feature = "dist-client")]
    fn test_rust_dist_cargo_executable_falls_back_to_cargo() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let bin = temp.path().join(BINS_DIR);
        fs::create_dir_all(&bin)?;
        let cargo = bin.join(format!("cargo{EXE_SUFFIX}"));
        fs::write(&cargo, b"cargo")?;
        assert_eq!(rust_dist_cargo_executable(temp.path()), Some(cargo));
        Ok(())
    }

    #[test]
    #[cfg(feature = "dist-client")]
    fn test_noncanonical_dist_rewrites_cargo_to_packaged_sysroot_binary() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let sysroot = temp.path().join("sysroot");
        let cargo = sysroot.join(BINS_DIR).join(format!("cargo{EXE_SUFFIX}"));
        let real_cargo = sysroot
            .join(BINS_DIR)
            .join(format!("cargo.real{EXE_SUFFIX}"));
        fs::create_dir_all(cargo.parent().context("Cargo path has no parent")?)?;
        fs::write(&cargo, b"site-wrapper")?;
        fs::write(&real_cargo, b"cargo")?;
        assert_ne!(cargo, real_cargo);

        let parsed = match parse_arguments(
            &[
                OsString::from("foo.rs"),
                OsString::from("--emit"),
                OsString::from("link"),
                OsString::from("--crate-name"),
                OsString::from("foo"),
                OsString::from("--crate-type"),
                OsString::from("lib"),
                OsString::from("--out-dir"),
                OsString::from("out"),
            ],
            temp.path(),
            NativeLinkPolicy::Unsupported,
        ) {
            CompilerArguments::Ok(parsed) => parsed,
            other => bail!("unexpected parse result: {other:?}"),
        };

        let compilation = RustCompilation {
            #[cfg(all(feature = "dist-client", target_os = "linux"))]
            planned: false,
            #[cfg(all(feature = "dist-client", target_os = "linux"))]
            incremental: false,
            #[cfg(all(feature = "dist-client", target_os = "linux"))]
            standalone_source_projection: false,
            #[cfg(all(feature = "dist-client", target_os = "linux"))]
            private_output_directory: None,
            #[cfg(all(feature = "dist-client", target_os = "linux"))]
            result_policy: crate::compiler::packaging::RustResultPolicy::Semantic,
            #[cfg(all(feature = "dist-client", target_os = "linux"))]
            projected_dependency_dirs: BTreeSet::new(),
            stdin: None,
            exact_outputs: false,
            #[cfg(feature = "dist-client")]
            generated_files: BTreeMap::new(),
            #[cfg(all(feature = "dist-client", target_os = "linux"))]
            delivery: RustDelivery::default(),
            executable: sysroot.join(BINS_DIR).join("rustc"),
            host: "x86_64-unknown-linux-gnu".to_owned(),
            #[cfg(feature = "dist-client")]
            target: "x86_64-unknown-linux-gnu".to_owned(),
            sysroot: sysroot.clone(),

            arguments: parsed.arguments,
            inputs: vec![temp.path().join("foo.rs")],
            outputs: HashMap::new(),
            crate_link_paths: vec![],
            #[cfg(feature = "dist-client")]
            clippy_policy_dirs: Vec::new(),
            #[cfg(feature = "dist-client")]
            observed_dirs: Vec::new(),
            #[cfg(feature = "dist-client")]
            crate_name: "foo".to_owned(),
            #[cfg(feature = "dist-client")]
            cwd: temp.path().to_owned(),
            env_vars: vec![(
                OsString::from("CARGO"),
                OsString::from("/usr/local/libexec/cargo-site-wrapper"),
            )],
            env_dep_names: HashSet::new(),
            eligibility: NativeEligibility::Ready,
            #[cfg(feature = "dist-client")]
            dlltool_files: Vec::new(),
            #[cfg(feature = "dist-client")]
            dlltool_search_dirs: Vec::new(),
            canonical_paths: None,
            #[cfg(all(feature = "dist-client", target_os = "linux"))]
            native_link: None,
        };

        let mut transformer = dist::PathTransformer::new();
        let dist_command = <RustCompilation as Compilation>::generate_native_command(
            &compilation,
            &mut transformer,
        )?;

        let cargo_value = dist_command
            .env_vars
            .iter()
            .find_map(|(name, value)| (name == "CARGO").then_some(value));
        let expected_cargo = transformer
            .as_dist(&real_cargo)
            .context("sysroot real Cargo path is not distributable")?;
        assert_eq!(
            cargo_value.map(String::as_str),
            Some(expected_cargo.as_str())
        );
        Ok(())
    }

    #[test]
    #[cfg(all(feature = "dist-client", target_os = "linux"))]
    fn test_noncanonical_dist_without_packaged_cargo_rejects_toolchain() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let sysroot = temp.path().join("sysroot");
        fs::create_dir_all(sysroot.join(BINS_DIR))?;

        let parsed = match parse_arguments(
            &[
                OsString::from("foo.rs"),
                OsString::from("--emit"),
                OsString::from("link"),
                OsString::from("--crate-name"),
                OsString::from("foo"),
                OsString::from("--crate-type"),
                OsString::from("lib"),
                OsString::from("--out-dir"),
                OsString::from("out"),
            ],
            temp.path(),
            NativeLinkPolicy::Unsupported,
        ) {
            CompilerArguments::Ok(parsed) => parsed,
            other => bail!("unexpected parse result: {other:?}"),
        };

        let compilation = RustCompilation {
            #[cfg(all(feature = "dist-client", target_os = "linux"))]
            planned: false,
            #[cfg(all(feature = "dist-client", target_os = "linux"))]
            incremental: false,
            #[cfg(all(feature = "dist-client", target_os = "linux"))]
            standalone_source_projection: false,
            #[cfg(all(feature = "dist-client", target_os = "linux"))]
            private_output_directory: None,
            #[cfg(all(feature = "dist-client", target_os = "linux"))]
            result_policy: crate::compiler::packaging::RustResultPolicy::Semantic,
            #[cfg(all(feature = "dist-client", target_os = "linux"))]
            projected_dependency_dirs: BTreeSet::new(),
            stdin: None,
            exact_outputs: false,
            #[cfg(feature = "dist-client")]
            generated_files: BTreeMap::new(),
            #[cfg(all(feature = "dist-client", target_os = "linux"))]
            delivery: RustDelivery::default(),
            executable: sysroot.join(BINS_DIR).join("rustc"),
            host: "x86_64-unknown-linux-gnu".to_owned(),
            #[cfg(feature = "dist-client")]
            target: "x86_64-unknown-linux-gnu".to_owned(),
            sysroot,

            arguments: parsed.arguments,
            inputs: vec![temp.path().join("foo.rs")],
            outputs: HashMap::new(),
            crate_link_paths: vec![],
            #[cfg(feature = "dist-client")]
            clippy_policy_dirs: Vec::new(),
            #[cfg(feature = "dist-client")]
            observed_dirs: Vec::new(),
            #[cfg(feature = "dist-client")]
            crate_name: "foo".to_owned(),
            #[cfg(feature = "dist-client")]
            cwd: temp.path().to_owned(),
            env_vars: vec![(
                OsString::from("CARGO"),
                OsString::from("/usr/local/libexec/cargo-site-wrapper"),
            )],
            env_dep_names: HashSet::new(),
            eligibility: NativeEligibility::Ready,
            #[cfg(feature = "dist-client")]
            dlltool_files: Vec::new(),
            #[cfg(feature = "dist-client")]
            dlltool_search_dirs: Vec::new(),
            canonical_paths: None,
            #[cfg(all(feature = "dist-client", target_os = "linux"))]
            native_link: None,
        };

        let mut transformer = dist::PathTransformer::new();
        compilation.generate_native_command(&mut transformer)?;
        let error = Box::new(compilation)
            .into_native_packaging(transformer)
            .err()
            .context("missing Cargo must reject the native toolchain")?;
        assert!(error.to_string().contains("lacks the Cargo executable"));
        Ok(())
    }

    #[test]
    fn test_canonical_env_dep_preserves_physical_value_and_key() {
        fn run(f: &TestFixture) -> (ContentId, OsString) {
            let mut hasher = canonical_manifest_hasher(f);

            let manifest = f.tempdir.path().to_owned();
            let env = vec![
                (
                    OsString::from("SCCACHE_EXPERIMENTAL_CANONICAL_RUST"),
                    OsString::from("1"),
                ),
                (
                    OsString::from("SCCACHE_CANONICAL_BUILD_ROOT"),
                    manifest.clone().into_os_string(),
                ),
                (
                    OsString::from("CARGO_MANIFEST_DIR"),
                    manifest.clone().into_os_string(),
                ),
            ];
            let creator = new_creator();
            let runtime = single_threaded_runtime();
            let pool = runtime.handle().clone();
            let manifest_for_dep = manifest.clone();

            next_command_calls(&creator, move |args| {
                let mut file = File::create(mock_dep_info_destination(args)?)?;
                writeln!(file, "blah: foo.rs")?;
                writeln!(file, "foo.rs:")?;
                writeln!(
                    file,
                    "# env-dep:CARGO_MANIFEST_DIR={}",
                    manifest_for_dep.display()
                )?;
                Ok(MockChild::new(exit_status(0), "", ""))
            });
            mock_file_names(&creator, &["foo.rlib"]);

            let result = hasher
                .generate_hash_key(GenerateHashKeyContext {
                    intent: DiscoveryIntent::PlanFixture,
                    creator: &creator,
                    cwd: manifest,
                    env_vars: env,
                    pool: &pool,
                    session: CompilationSession::for_test(),
                })
                .wait()
                .unwrap();

            let mut transformer = dist::PathTransformer::new();
            let distributed = result
                .compilation
                .generate_native_command(&mut transformer)
                .unwrap();
            let manifest_env: OsString = distributed
                .env_vars
                .iter()
                .find(|(name, _)| name == "CARGO_MANIFEST_DIR")
                .map(|(_, value)| OsString::from(value))
                .unwrap();

            #[cfg(unix)]
            {
                assert_eq!(distributed.cwd, f.tempdir.path().to_str().unwrap());
                assert_eq!(
                    transformer
                        .as_dist(&f.tempdir.path().join("foo.rs"))
                        .as_deref(),
                    f.tempdir.path().join("foo.rs").to_str()
                );
            }
            (result.key, manifest_env)
        }

        let a = TestFixture::new();
        let b = TestFixture::new();
        let (key_a, manifest_a) = run(&a);
        let (key_b, manifest_b) = run(&b);

        assert_eq!(manifest_a, a.tempdir.path().as_os_str());
        assert_eq!(manifest_b, b.tempdir.path().as_os_str());
        assert_ne!(key_a, key_b);
    }

    fn canonical_manifest_hasher(f: &TestFixture) -> Box<RustHasher> {
        create_file(f.tempdir.path(), "Cargo.toml", |mut file| {
            file.write_all(b"[package]\nname='foo'\nversion='0.0.0'\n")
        })
        .unwrap();
        f.touch("foo.rs").unwrap();

        let args = [
            "--emit",
            "link",
            "foo.rs",
            "--out-dir",
            "out",
            "--crate-name",
            "foo",
            "--crate-type",
            "lib",
        ];
        let oargs = args.iter().map(OsString::from).collect::<Vec<_>>();
        let parsed_args =
            match parse_arguments(&oargs, f.tempdir.path(), NativeLinkPolicy::Unsupported) {
                CompilerArguments::Ok(parsed_args) => parsed_args,
                other => panic!("Got unexpected parse result: {other:?}"),
            };
        Box::new(RustHasher {
            executable: "rustc".into(),
            host: "x86-64-unknown-unknown-unknown".to_owned(),
            version: TEST_RUSTC_VERSION.to_string(),
            sysroot: f.tempdir.path().join("sysroot"),
            compiler_shlibs_digests: vec![],
            stdin: None,
            native_profile: Some("test-native".into()),
            parsed_args,
        })
    }

    #[test]
    fn test_key_only_layout_preserves_unknown_source() -> Result<()> {
        let f = TestFixture::new();
        f.touch("foo.rs")?;
        let external = tempfile::tempdir()?;
        let external_source = external.path().join("shared.rs");
        fs::write(&external_source, b"pub const SHARED: u8 = 1;\n")?;

        let raw = [
            "--emit",
            "link,dep-info",
            "foo.rs",
            "--out-dir",
            "target/out",
            "--crate-name",
            "foo",
            "--crate-type",
            "lib",
        ];
        let oargs = raw.iter().map(OsString::from).collect::<Vec<_>>();
        let parsed_args =
            match parse_arguments(&oargs, f.tempdir.path(), NativeLinkPolicy::Unsupported) {
                CompilerArguments::Ok(parsed_args) => parsed_args,
                other => bail!("unexpected parse result: {other:?}"),
            };

        let creator = new_creator();
        mock_dep_info(
            &creator,
            &[
                "foo.rs",
                external_source.to_str().context("non-UTF-8 temp path")?,
            ],
        );
        mock_file_names(&creator, &["foo.rlib"]);
        let runtime = single_threaded_runtime();
        let pool = runtime.handle().clone();
        let mut hasher = RustHasher {
            executable: "rustc".into(),
            host: "x86_64-unknown-linux-gnu".to_owned(),
            version: TEST_RUSTC_VERSION.to_string(),
            sysroot: f.tempdir.path().join("sysroot"),
            compiler_shlibs_digests: vec![],
            stdin: None,
            native_profile: Some("test-native".into()),
            parsed_args,
        };
        let env = vec![
            (
                OsString::from("SCCACHE_EXPERIMENTAL_CANONICAL_RUST"),
                OsString::from("1"),
            ),
            (
                OsString::from("SCCACHE_CANONICAL_BUILD_ROOT"),
                f.tempdir.path().as_os_str().to_owned(),
            ),
            (
                OsString::from("SCCACHE_CANONICAL_TARGET_ROOT"),
                f.tempdir.path().join("target").into_os_string(),
            ),
        ];

        let result = hasher
            .generate_hash_key(GenerateHashKeyContext {
                intent: DiscoveryIntent::KeyOnly,
                creator: &creator,
                cwd: f.tempdir.path().to_owned(),
                env_vars: env,
                pool: &pool,
                session: CompilationSession::for_test(),
            })
            .wait()?;

        let mut transformer = dist::PathTransformer::new();
        let command = result
            .compilation
            .generate_native_command(&mut transformer)?;
        let arguments = command.arguments;

        assert_eq!(
            command.cwd,
            transformer
                .as_dist_abs(f.tempdir.path())
                .context("physical cwd")?
        );
        assert!(
            transformer
                .path_mappings()
                .all(|(_, logical)| logical != "/build")
        );
        assert!(
            arguments
                .windows(2)
                .any(|pair| pair[0] == "--emit" && pair[1] == "link,dep-info"),
            "physical native layout did not preserve the caller's dep-info emission"
        );

        Ok(())
    }

    #[test]
    fn canonical_cargo_build_directory_is_independent_of_configuration_source() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let root = temp.path().join("workspace");
        let target = temp.path().join("target");
        let lease = temp.path().join("lease");
        let intermediate = lease.join("ab/0123456789abcdef");
        let output = intermediate.join("debug/deps");
        fs::create_dir_all(&root)?;
        fs::create_dir_all(&target)?;
        fs::create_dir_all(&output)?;
        fs::write(intermediate.join("CACHEDIR.TAG"), "cargo build root")?;
        let base = vec![
            ("SCCACHE_EXPERIMENTAL_CANONICAL_RUST".into(), "1".into()),
            (
                "SCCACHE_CANONICAL_BUILD_ROOT".into(),
                root.clone().into_os_string(),
            ),
            ("CARGO_TARGET_DIR".into(), target.into_os_string()),
        ];
        let name = OsString::from("CARGO_BUILD_BUILD_DIR");
        let mut template = base.clone();
        template.push((
            name.clone(),
            lease.join("{workspace-path-hash}").into_os_string(),
        ));
        let mut concrete = base.clone();
        concrete.push((name.clone(), intermediate.clone().into_os_string()));
        let paths = CanonicalRustPaths::from_env_with_output_dir(
            &base,
            &root,
            Path::new("/rust"),
            Some(&output),
            None,
        )
        .context("canonical paths missing")?;
        assert_eq!(
            paths.intermediate_root.as_deref(),
            Some(intermediate.as_path())
        );
        for env in [&base, &template, &concrete] {
            let rewritten = paths.env_to_canonical(env);
            assert_eq!(rewritten.iter().filter(|(key, _)| key == &name).count(), 1);
            assert!(rewritten.contains(&(name.clone(), "/intermediate".into())));
        }
        // option_env! may observe absence; env! may observe the actual template.
        let observed = HashSet::from([name.clone()]);
        assert!(
            !paths
                .env_to_canonical_preserving(&base, &observed)
                .iter()
                .any(|(key, _)| key == &name)
        );
        assert!(
            paths
                .env_to_canonical_preserving(&template, &observed)
                .contains(&(name, lease.join("{workspace-path-hash}").into_os_string()))
        );
        Ok(())
    }

    #[test]
    fn test_canonical_hash_equal_across_physical_roots() -> Result<()> {
        fn mk_manifest(tempdir: &Path) -> Result<()> {
            create_file(tempdir, "Cargo.toml", |mut f| {
                f.write_all(b"[package]\nname='foo'\nversion='0.0.0'\n")
            })?;
            Ok(())
        }

        let args = [
            "--emit",
            "link",
            "foo.rs",
            "--out-dir",
            "target/out",
            "--crate-name",
            "foo",
            "--crate-type",
            "lib",
        ];
        let a = TestFixture::new();
        let b = TestFixture::new();
        let env_a = vec![
            (
                OsString::from("SCCACHE_EXPERIMENTAL_CANONICAL_RUST"),
                OsString::from("1"),
            ),
            (
                OsString::from("CARGO_TARGET_DIR"),
                a.tempdir.path().join("target").into_os_string(),
            ),
            (
                OsString::from("CARGO_HOME"),
                PathBuf::from("/tmp/sccache-canonical-explicit-home/.cargo").into_os_string(),
            ),
            (
                OsString::from("CARGO_MANIFEST_DIR"),
                a.tempdir.path().as_os_str().to_owned(),
            ),
        ];
        let env_b = vec![
            (
                OsString::from("SCCACHE_EXPERIMENTAL_CANONICAL_RUST"),
                OsString::from("1"),
            ),
            (
                OsString::from("HOME"),
                PathBuf::from("/tmp/sccache-canonical-implicit-home").into_os_string(),
            ),
            (
                OsString::from("CARGO_MANIFEST_DIR"),
                b.tempdir.path().as_os_str().to_owned(),
            ),
        ];

        assert_eq!(
            hash_key(&a, &args, &env_a, mk_manifest),
            hash_key(&b, &args, &env_b, mk_manifest)
        );
        let literal_a = format!(
            "flavor={:?}",
            a.tempdir.path().to_str().context("test root")?
        );
        let literal_b = format!(
            "flavor={:?}",
            b.tempdir.path().to_str().context("test root")?
        );
        let key = |fixture: &TestFixture, env: &[(OsString, OsString)], literal: &str| {
            let args = args
                .iter()
                .copied()
                .chain(["--cfg", literal])
                .collect::<Vec<_>>();
            hash_key(fixture, &args, env, mk_manifest)
        };
        let original = key(&a, &env_a, &literal_a);
        assert_eq!(original, key(&b, &env_b, &literal_a));
        assert_ne!(original, key(&b, &env_b, &literal_b));
        Ok(())
    }

    #[test]
    fn test_cargo_manifest_path_overrides_manifest_dir() -> Result<()> {
        let f = TestFixture::new();
        let default_manifest = f.tempdir.path().join("Cargo.toml");
        let explicit_manifest = f.tempdir.path().join("Explicit.toml");
        fs::write(&default_manifest, b"default")?;
        fs::write(&explicit_manifest, b"explicit")?;

        let env = vec![
            (
                OsString::from("CARGO_MANIFEST_DIR"),
                f.tempdir.path().as_os_str().to_owned(),
            ),
            (
                OsString::from("CARGO_MANIFEST_PATH"),
                explicit_manifest.as_os_str().to_owned(),
            ),
        ];

        assert_eq!(
            cargo_manifest_input(&env, f.tempdir.path()),
            Some(explicit_manifest)
        );
        Ok(())
    }

    #[test]
    fn test_cargo_manifest_contents_affect_hash_key() {
        let f = TestFixture::new();
        let args = [
            "--emit",
            "link",
            "foo.rs",
            "--out-dir",
            "out",
            "--crate-name",
            "foo",
            "--crate-type",
            "lib",
        ];
        let env = vec![(
            OsString::from("CARGO_MANIFEST_DIR"),
            f.tempdir.path().as_os_str().to_owned(),
        )];

        let first = hash_key(&f, &args, &env, |root| {
            fs::write(
                root.join("Cargo.toml"),
                b"[package]
name='foo'
version='1.0.0'
",
            )?;
            Ok(())
        });
        let second = hash_key(&f, &args, &env, |root| {
            fs::write(
                root.join("Cargo.toml"),
                b"[package]
name='foo'
version='2.0.0'
",
            )?;
            Ok(())
        });

        assert_ne!(first, second);
    }

    #[test]
    fn test_cargo_manifest_sidecar_contents_affect_hash_key() {
        let f = TestFixture::new();
        let proc_macro_extern = if cfg!(windows) {
            "macro_dep=macro_dep.dll"
        } else if cfg!(target_os = "macos") {
            "macro_dep=libmacro_dep.dylib"
        } else {
            "macro_dep=libmacro_dep.so"
        };
        let args = [
            "--emit",
            "link",
            "foo.rs",
            "--out-dir",
            "out",
            "--crate-name",
            "foo",
            "--crate-type",
            "lib",
            "--extern",
            proc_macro_extern,
        ];
        let env = vec![(
            OsString::from("CARGO_MANIFEST_DIR"),
            f.tempdir.path().as_os_str().to_owned(),
        )];

        let make_inputs = |protocol: &'static [u8]| {
            move |root: &Path| {
                fs::write(
                    root.join("Cargo.toml"),
                    b"[package]\nname='foo'\nversion='1.0.0'\n[package.metadata.sccache]\ninputs=['wayland.xml']\n",
                )?;
                fs::write(root.join("wayland.xml"), protocol)?;
                Ok(())
            }
        };

        let first = hash_key(&f, &args, &env, make_inputs(b"<protocol name='a'/>"));
        let second = hash_key(&f, &args, &env, make_inputs(b"<protocol name='b'/>"));

        assert_ne!(first, second);
    }

    #[test]
    fn manifest_input_declarations_do_not_inventory_siblings() -> Result<()> {
        let f = TestFixture::new();
        let root = f.tempdir.path();
        let manifest = root.join("Cargo.toml");
        fs::write(root.join("selected.xml"), b"selected")?;
        fs::write(root.join("unrelated.xml"), b"unrelated")?;
        fs::write(
            &manifest,
            "[package]\nname='foo'\nversion='1.0.0'\n[package.metadata.sccache]\ninputs=['selected.xml']\n",
        )?;
        assert_eq!(
            cargo_manifest_declared_inputs(&manifest)?,
            vec![root.join("selected.xml")]
        );
        fs::write(&manifest, "[package]\nname='foo'\nversion='1.0.0'\n")?;
        assert_eq!(
            cargo_manifest_declared_inputs(&manifest)?,
            [] as [std::path::PathBuf; 0]
        );
        fs::write(
            &manifest,
            "[package.metadata.sccache]\ninputs=['missing.xml']\n",
        )?;
        assert!(cargo_manifest_declared_inputs(&manifest).is_err());
        Ok(())
    }

    #[test]
    fn rust_extern_binding_identity_preserves_aliases() {
        let f = TestFixture::new();
        let base = [
            "--emit",
            "link",
            "foo.rs",
            "--out-dir",
            "out",
            "--crate-name",
            "foo",
            "--crate-type",
            "lib",
        ];
        let key = |bindings: &[&'static str]| {
            let args = base
                .iter()
                .copied()
                .chain(bindings.iter().copied())
                .collect::<Vec<_>>();
            hash_key(&f, &args, &[], |dir| {
                create_file(dir, "a.rlib", |mut f| f.write_all(b"first"))?;
                create_file(dir, "z.rlib", |mut f| f.write_all(b"first"))?;
                create_file(dir, "b.rlib", |mut f| f.write_all(b"second"))?;
                Ok(())
            })
        };
        let original = key(&["--extern", "a=a.rlib", "--extern", "b=b.rlib"]);
        assert_eq!(
            original,
            key(&["--extern", "b=b.rlib", "--extern", "a=a.rlib"])
        );
        assert_ne!(
            original,
            key(&["--extern", "a=b.rlib", "--extern", "b=a.rlib"])
        );
        assert_eq!(
            original,
            key(&["--extern", "a=z.rlib", "--extern", "b=b.rlib"]),
            "renaming an extern must not change its position in the result key"
        );
    }

    #[test]
    fn split_link_coordinates_bind_observed_paths_and_extern_names() -> Result<()> {
        let cwd = Path::new("/work");
        let paths = ["liba.rlib", "libb.rlib", "unused.rlib"].map(|name| cwd.join(name));
        let hashes = [
            Some(ContentId::of(b"same")),
            Some(ContentId::of(b"same")),
            None,
        ];
        let args = |names: [&str; 3]| {
            names
                .into_iter()
                .zip(&paths)
                .map(|(name, path)| {
                    Argument::WithValue(
                        "--extern",
                        ArgData::Extern(ArgAssignment {
                            key: name.into(),
                            value: Some(path.clone()),
                        }),
                        ArgDisposition::Separated,
                    )
                })
                .collect::<Vec<_>>()
        };
        let observed = [cwd.join("transitive.rlib")];
        let observed_hashes = [ContentId::of(b"transitive")];
        let key = |observed: &[PathBuf], paths: &[PathBuf], args: &[Argument<ArgData>]| {
            split_link_coordinate_identity(
                (observed, &observed_hashes),
                &extern_operands(args, cwd, paths, &hashes)?,
                args,
                cwd,
                None,
            )
        };
        let original = args(["a", "b", "unused"]);
        let baseline = key(&observed, &paths, &original)?;
        assert_ne!(
            baseline,
            key(&observed, &paths, &args(["b", "a", "unused"]))?
        );
        assert_ne!(
            baseline,
            key(&[cwd.join("different.rlib")], &paths, &original)?
        );
        let mut unused_renamed = original;
        let mut renamed_paths = paths;
        renamed_paths[2] = cwd.join("unused-new.rlib");
        if let Argument::WithValue(_, ArgData::Extern(extern_arg), _) = &mut unused_renamed[2] {
            extern_arg.value = Some(renamed_paths[2].clone());
        }
        assert_eq!(baseline, key(&observed, &renamed_paths, &unused_renamed)?);
        Ok(())
    }

    #[test]
    fn split_link_coordinates_preserve_relative_output_context() -> Result<()> {
        let key = |cwd: &str, output: &str| {
            let args = [Argument::WithValue(
                "--out-dir",
                ArgData::OutDir(PathBuf::from(output)),
                ArgDisposition::Separated,
            )];
            split_link_coordinate_identity((&[], &[]), &[], &args, Path::new(cwd), None)
        };
        let original = key("/work", "out")?;
        assert_ne!(original, key("/work/sub", "../out")?);
        assert_ne!(original, key("/work", "/work/out")?);
        assert_eq!(original, key("/work", "out")?);
        Ok(())
    }

    #[test]
    fn split_link_coordinates_reuse_canonical_worktree_roots() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let key = |checkout: &str| -> Result<ContentId> {
            let root = temp.path().join(checkout);
            let target = root.join("target");
            fs::create_dir_all(target.join("debug/deps"))?;
            fs::write(
                root.join("Cargo.toml"),
                "[package]\nname='fixture'\nversion='0.1.0'\n",
            )?;
            fs::write(target.join("CACHEDIR.TAG"), "cache")?;
            let env = vec![
                ("SCCACHE_EXPERIMENTAL_CANONICAL_RUST".into(), "1".into()),
                ("CARGO_TARGET_DIR".into(), target.as_os_str().to_owned()),
            ];
            let paths = CanonicalRustPaths::from_env(&env, &root, Path::new("/rust-toolchain"))
                .context("missing canonical roots")?;
            let dependency = target.join("debug/deps/libdep.rlib");
            let args = [Argument::WithValue(
                "--extern",
                ArgData::Extern(ArgAssignment {
                    key: "dep".into(),
                    value: Some(dependency.clone()),
                }),
                ArgDisposition::Separated,
            )];
            let externs = [dependency.clone()];
            let hashes = [Some(ContentId::of(b"dependency"))];
            let observed = [root.join("src/main.rs"), dependency];
            let observed_hashes = [ContentId::of(b"source"), ContentId::of(b"dependency")];
            split_link_coordinate_identity(
                (&observed, &observed_hashes),
                &extern_operands(&args, &root, &externs, &hashes)?,
                &args,
                &root,
                Some(&paths),
            )
        };
        assert_eq!(key("first")?, key("second")?);
        Ok(())
    }

    #[test]
    fn rust_pathless_externs_preserve_search_operands() -> Result<()> {
        let extern_arg = ArgAssignment::<PathBuf>::process("proc_macro".into())?;
        assert_eq!(extern_arg.value, None);
        assert_eq!(extern_arg.clone().into_arg_os_string(), "proc_macro");
        let mut transform = |_: &Path| panic!("pathless extern has no path to transform");
        assert_eq!(
            extern_arg.clone().into_arg_string(&mut transform)?,
            "proc_macro"
        );
        let args = [Argument::WithValue(
            "--extern",
            ArgData::Extern(extern_arg),
            ArgDisposition::Separated,
        )];
        assert_eq!(
            extern_bindings(&extern_operands(&args, Path::new("/work"), &[], &[])?),
            vec![(
                "proc_macro".to_owned(),
                input_roles::ExternIdentity::Pathless
            )]
        );
        Ok(())
    }

    #[test]
    fn rust_selected_externs_key_only_selected_contents_and_keep_names() -> Result<()> {
        let root = Path::new("/work");
        let paths = ["libdep.rlib", "libdep.rmeta", "libunused.rlib"].map(|path| root.join(path));
        let args = [
            ("dep", "libdep.rlib"),
            ("dep", "libdep.rmeta"),
            ("unused", "libunused.rlib"),
        ]
        .map(|(name, path)| {
            Argument::WithValue(
                "--extern",
                ArgData::Extern(ArgAssignment {
                    key: name.into(),
                    value: Some(path.into()),
                }),
                ArgDisposition::Separated,
            )
        });
        let discovered = [ContentId::of(b"metadata")];
        let roles = RustInputRoles::new(&paths[1..2], &discovered, &paths, &[])?;
        let hashes = roles.selected_extern_hashes(&discovered);
        assert_eq!(hashes, [None, Some(ContentId::of(b"metadata")), None]);
        let bindings = extern_bindings(&extern_operands(&args, root, &paths, &hashes)?);
        assert_eq!(
            bindings,
            [
                (
                    "dep".to_owned(),
                    input_roles::ExternIdentity::Selected(ContentId::of(b"metadata"))
                ),
                ("unused".to_owned(), input_roles::ExternIdentity::Unselected)
            ]
        );
        let without_sibling = extern_bindings(&extern_operands(
            &args[1..],
            root,
            &paths[1..],
            &hashes[1..],
        )?);
        assert_eq!(bindings, without_sibling);
        let pathless = [Argument::WithValue(
            "--extern",
            ArgData::Extern(ArgAssignment {
                key: "unused".into(),
                value: None,
            }),
            ArgDisposition::Separated,
        )];
        assert_ne!(
            bindings[1..],
            extern_bindings(&extern_operands(&pathless, root, &[], &[])?)
        );
        let changed = roles.selected_extern_hashes(&[ContentId::of(b"new-metadata")]);
        assert_ne!(
            bindings,
            extern_bindings(&extern_operands(&args, root, &paths, &changed)?)
        );
        Ok(())
    }

    fn source_key_hashes<'a>(
        paths: &[PathBuf],
        hashes: Vec<ContentId>,
        explicit_inputs: impl IntoIterator<Item = &'a PathBuf>,
        canonical: Option<&CanonicalRustPaths>,
    ) -> Vec<ContentId> {
        let explicit = explicit_inputs.into_iter().cloned().collect::<Vec<_>>();
        let roles =
            RustInputRoles::new(paths, &hashes, &explicit, &[]).expect("valid test input roles");
        canonical_source_key_records(paths, hashes, canonical, Some(roles.explicit_sources()))
            .into_iter()
            .map(|(_, hash)| hash)
            .collect()
    }

    fn source_hashes_in_order(
        paths: &[PathBuf],
        hashes: Vec<ContentId>,
        canonical: Option<&CanonicalRustPaths>,
    ) -> Vec<ContentId> {
        canonical_source_key_records(paths, hashes, canonical, None)
            .into_iter()
            .map(|(_, hash)| hash)
            .collect()
    }

    #[test]
    fn rust_selected_sources_do_not_repeat_explicit_extern_bindings() {
        let paths = [PathBuf::from("src.rs"), PathBuf::from("liba.rlib")];
        let hashes = vec![ContentId::of(b"source"), ContentId::of(b"extern")];
        assert_eq!(
            source_key_hashes(&paths, hashes.clone(), &paths[1..], None),
            vec![ContentId::of(b"source")]
        );
        assert_eq!(
            source_key_hashes(&paths, hashes, &[], None),
            vec![ContentId::of(b"extern"), ContentId::of(b"source")]
        );
    }

    #[cfg(unix)]
    #[test]
    fn selected_binary_input_aliases_have_one_semantic_role() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let root = temp.path();
        let actual = root.join("libdep.rmeta");
        let alias_a = root.join("alias-a.rmeta");
        let alias_b = root.join("alias-b.rmeta");
        fs::write(&actual, b"selected metadata")?;
        std::os::unix::fs::symlink(&actual, &alias_a)?;
        std::os::unix::fs::symlink(&actual, &alias_b)?;
        let sources = vec![alias_a, root.join("source.rs")];
        let hashes = vec![ContentId::of(b"metadata"), ContentId::of(b"source")];
        let externs = vec![alias_b];
        assert_eq!(
            RustInputRoles::new(&sources, &hashes, &externs, &[])?.selected_extern_hashes(&hashes),
            [Some(ContentId::of(b"metadata"))]
        );
        assert_eq!(
            source_key_hashes(&sources, hashes, &externs, None),
            [ContentId::of(b"source")]
        );
        Ok(())
    }

    #[test]
    fn duplicate_logical_source_records_do_not_change_source_group() {
        let path = PathBuf::from("src.rs");
        let distinct = PathBuf::from("another.rs");
        assert_eq!(
            source_hashes_in_order(
                &[path.clone(), path.clone()],
                vec![ContentId::of(b"a"), ContentId::of(b"a")],
                None
            ),
            [ContentId::of(b"a")]
        );
        assert_eq!(
            source_hashes_in_order(
                &[path.clone(), distinct],
                vec![ContentId::of(b"a"), ContentId::of(b"a")],
                None
            ),
            [ContentId::of(b"a"), ContentId::of(b"a")]
        );
        assert_eq!(
            source_hashes_in_order(
                &[path.clone(), path],
                vec![ContentId::of(b"a"), ContentId::of(b"b")],
                None
            ),
            {
                let mut ids = [ContentId::of(b"a"), ContentId::of(b"b")];
                ids.sort();
                ids
            }
        );
    }

    #[cfg(all(
        feature = "dist-client",
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    #[test]
    fn native_rust_compiler_files_exclude_unloaded_inventory() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let root = temp.path();
        let driver = root.join("rustc");
        fs::copy("/bin/true", &driver)?;
        fs::write(root.join("unused.so"), b"not loaded")?;
        let selected = native_rust_compiler_files(&driver, root, root, &[])?;
        assert_eq!(selected, vec![driver.canonicalize()?]);
        Ok(())
    }

    #[cfg(all(
        feature = "dist-client",
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    #[test]
    #[ignore = "requires a real Rust toolchain and ELF loader"]
    fn native_rust_compiler_files_include_actual_versioned_libraries() -> Result<()> {
        let sysroot = process::Command::new("rustc")
            .args(["--print", "sysroot"])
            .output()?;
        anyhow::ensure!(sysroot.status.success(), "could not discover Rust sysroot");
        let root = PathBuf::from(String::from_utf8(sysroot.stdout)?.trim()).canonicalize()?;
        let driver = root.join("bin/rustc");
        let selected = native_rust_compiler_files(&driver, &root, &root, &[])?;
        assert!(selected.contains(&driver.canonicalize()?));
        let actual = super::super::dynamic_dependencies::ldd_oracle(&driver)?;
        for path in actual {
            let path = path.canonicalize()?;
            if path.starts_with(&root) {
                assert!(selected.contains(&path), "missing {}", path.display());
            }
        }
        Ok(())
    }

    #[test]
    fn compiler_environment_uses_last_assignment() {
        let env = vec![
            ("PATH".into(), "/z".into()),
            ("CARGO_PKG_NAME".into(), "test".into()),
            ("PATH".into(), "/a".into()),
        ];
        let expected = vec![
            ("CARGO_PKG_NAME".into(), "test".into()),
            ("PATH".into(), "/a".into()),
        ];
        assert_eq!(effective_environment(env.clone()), expected);
        assert_eq!(
            compiler_execution_environment(&env, &HashSet::new(), "foo", false),
            compiler_execution_environment(&expected, &HashSet::new(), "foo", false),
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn compiler_profile_routing_is_stable_except_for_source_observations() {
        let first = [(
            "LLVM_PROFILE_FILE".into(),
            "/tmp/test-a/%p-%m.profraw".into(),
        )];
        let second = [(
            "LLVM_PROFILE_FILE".into(),
            "/tmp/test-b/%p-%m.profraw".into(),
        )];
        let unobserved = HashSet::new();
        let normalized = compiler_execution_environment(&first, &unobserved, "consumer", false);
        assert!(normalized.contains(&("LLVM_PROFILE_FILE".into(), "/dev/null".into())));
        assert_eq!(
            normalized,
            compiler_execution_environment(&second, &unobserved, "consumer", false)
        );
        assert_eq!(
            normalized,
            compiler_execution_environment(&[], &unobserved, "consumer", false)
        );
        let observed = HashSet::from(["LLVM_PROFILE_FILE".into()]);
        let explicit = compiler_execution_environment(&first, &observed, "consumer", false);
        assert!(explicit.contains(&first[0]));
        assert_ne!(
            explicit,
            compiler_execution_environment(&second, &observed, "consumer", false)
        );
        assert!(
            !compiler_execution_environment(&[], &observed, "consumer", false)
                .iter()
                .any(|(name, _)| name == "LLVM_PROFILE_FILE")
        );
    }

    #[test]
    fn rust_compiler_clock_normalizes_only_unobserved_epoch() {
        let explicit = [(OsString::from("SOURCE_DATE_EPOCH"), OsString::from("000"))];
        let canonical = [(OsString::from("SOURCE_DATE_EPOCH"), OsString::from("0"))];
        let other = [(OsString::from("SOURCE_DATE_EPOCH"), OsString::from("1"))];
        let execution = |env: &[(OsString, OsString)]| {
            compiler_execution_environment(env, &HashSet::new(), "foo", false)
        };
        assert_eq!(execution(&[]), execution(&explicit));
        assert_eq!(execution(&explicit), execution(&canonical));
        assert_eq!(execution(&canonical), execution(&other));
        let observed = HashSet::from(["SOURCE_DATE_EPOCH".into()]);
        assert_ne!(
            compiler_execution_environment(&[], &observed, "foo", false),
            compiler_execution_environment(&explicit, &observed, "foo", false)
        );
        assert_ne!(
            compiler_execution_environment(&explicit, &observed, "foo", false),
            compiler_execution_environment(&canonical, &observed, "foo", false)
        );
    }

    #[test]
    fn bootstrap_permission_is_scoped_to_the_current_crate() {
        let env = |value: &str| [(OsString::from("RUSTC_BOOTSTRAP"), OsString::from(value))];
        let execution = |value: &str| {
            compiler_execution_environment(&env(value), &HashSet::new(), "foo", false)
        };
        assert_eq!(
            execution("bar,baz"),
            compiler_execution_environment(&[], &HashSet::new(), "foo", false)
        );
        assert_eq!(execution("bar,foo,baz"), execution("foo"));
        assert_ne!(execution("foo"), execution("1"));
        assert_ne!(execution("foo"), execution("-1"));
        let observed = HashSet::from([OsString::from("RUSTC_BOOTSTRAP")]);
        assert_ne!(
            compiler_execution_environment(&env("foo,bar"), &observed, "foo", false),
            compiler_execution_environment(&env("foo"), &observed, "foo", false)
        );
        let obsolete = [(OsString::from("RUSTC_FORCE_UNSTABLE"), OsString::from("1"))];
        assert_eq!(
            compiler_execution_environment(&obsolete, &HashSet::new(), "foo", false),
            compiler_execution_environment(&[], &HashSet::new(), "foo", false)
        );
        assert!(
            compiler_execution_environment(
                &obsolete,
                &HashSet::from([obsolete[0].0.clone()]),
                "foo",
                false
            )
            .contains(&obsolete[0])
        );
    }

    #[test]
    fn declared_kbuild_module_file_is_literal_result_data() {
        let identity = |module_file: Option<&str>, unrelated: &str| {
            let mut env = vec![("UNRELATED".into(), unrelated.into())];
            env.extend(module_file.map(|value| ("RUST_MODFILE".into(), value.into())));
            let mut observed = HashSet::new();
            let mut dependencies = Vec::new();
            merge_declared_rust_environment(
                &mut dependencies,
                &mut observed,
                declared_rust_environment(&env),
            );
            let execution = compiler_execution_environment(&env, &observed, "consumer", false);
            let mut digest = CompilerKeyHasher::new();
            hash_observed_environment(&mut digest, &dependencies);
            (execution, digest.finish())
        };
        let first = identity(Some("drivers/net/first"), "1");
        assert!(
            first
                .0
                .contains(&("RUST_MODFILE".into(), "drivers/net/first".into()))
        );
        assert_eq!(first, identity(Some("drivers/net/first"), "2"));
        assert_ne!(first.1, identity(Some("drivers/net/second"), "1").1);
        assert_ne!(identity(None, "1").1, identity(Some(""), "1").1);

        let env = vec![("RUST_MODFILE".into(), "drivers/net/first".into())];
        let mut dependencies = declared_rust_environment(&env);
        let mut observed = HashSet::new();
        merge_declared_rust_environment(
            &mut dependencies,
            &mut observed,
            declared_rust_environment(&env),
        );
        assert_eq!(dependencies.len(), 1);
    }

    #[test]
    fn compiler_environment_preserves_observed_values_and_discards_orchestration() {
        let base = vec![
            ("GITHUB_RUN_ID".into(), "1".into()),
            ("PATH".into(), "/bin".into()),
            ("CARGO_PKG_NAME".into(), "foo".into()),
            ("CUSTOM_BUILD_INPUT".into(), "a".into()),
            ("CLIPPY_ARGS".into(), "--deny=warnings".into()),
            ("LANG".into(), "pl_PL.UTF-8".into()),
            ("RUSTC_BOOTSTRAP".into(), "1".into()),
        ];
        let mut changed = base.clone();
        changed[0].1 = "2".into();
        changed[5].1 = "C.UTF-8".into();
        changed.push(("RUST_SKILLS2_WORKING_DIRECTORY".into(), "/tmp/lease".into()));
        let no_observations = HashSet::new();
        assert_eq!(
            compiler_execution_environment(&base, &no_observations, "foo", false),
            compiler_execution_environment(&changed, &no_observations, "foo", false)
        );
        let observed = HashSet::from(["GITHUB_RUN_ID".into()]);
        assert_ne!(
            compiler_execution_environment(&base, &observed, "foo", false),
            compiler_execution_environment(&changed, &observed, "foo", false)
        );
        assert!(
            compiler_execution_environment(&base, &no_observations, "foo", true)
                .iter()
                .any(|(name, _)| name == "CLIPPY_ARGS")
        );
        changed[3].1 = "b".into();
        assert_eq!(
            compiler_execution_environment(&base, &no_observations, "foo", false),
            compiler_execution_environment(&changed, &no_observations, "foo", false)
        );
        let observed = HashSet::from(["CUSTOM_BUILD_INPUT".into()]);
        assert_ne!(
            compiler_execution_environment(&base, &observed, "foo", false),
            compiler_execution_environment(&changed, &observed, "foo", false)
        );
    }

    #[test]
    fn rust_link_environment_preserves_sdk_selection_without_polluting_codegen() {
        let env = vec![
            ("STAGING_DIR".into(), "/sdk/target".into()),
            ("LIBRARY_PATH".into(), "/sdk/lib".into()),
            ("GITHUB_RUN_ID".into(), "unrelated".into()),
        ];
        let observed = HashSet::new();
        let codegen = compiler_link_environment(&env, &observed, "probe", false, false);
        let whole = compiler_link_environment(&env, &observed, "probe", false, true);
        assert!(!codegen.iter().any(|(name, _)| name == "STAGING_DIR"));
        assert!(whole.contains(&("STAGING_DIR".into(), "/sdk/target".into())));
        assert!(whole.contains(&("LIBRARY_PATH".into(), "/sdk/lib".into())));
        assert!(!whole.iter().any(|(name, _)| name == "GITHUB_RUN_ID"));
        let observed = HashSet::from(["STAGING_DIR".into()]);
        let codegen = compiler_link_environment(&env, &observed, "probe", false, false);
        assert!(codegen.contains(&("STAGING_DIR".into(), "/sdk/target".into())));
    }

    #[test]
    fn test_equal_hashes_externs() {
        // Put some content in the extern rlibs so we can verify that the content hashes are
        // used in the right order.
        fn mk_files(tempdir: &Path) -> Result<()> {
            create_file(tempdir, "a.rlib", |mut f| f.write_all(b"this is a.rlib"))?;
            create_file(tempdir, "b.rlib", |mut f| f.write_all(b"this is b.rlib"))?;
            Ok(())
        }
        let f = TestFixture::new();
        assert_eq!(
            hash_key(
                &f,
                &[
                    "--emit",
                    "link",
                    "foo.rs",
                    "--extern",
                    "a=a.rlib",
                    "--out-dir",
                    "out",
                    "--crate-name",
                    "foo",
                    "--crate-type",
                    "lib",
                    "--extern",
                    "b=b.rlib"
                ],
                &[],
                mk_files,
            ),
            hash_key(
                &f,
                &[
                    "--extern",
                    "b=b.rlib",
                    "--emit",
                    "link",
                    "--extern",
                    "a=a.rlib",
                    "foo.rs",
                    "--out-dir",
                    "out",
                    "--crate-name",
                    "foo",
                    "--crate-type",
                    "lib"
                ],
                &[],
                mk_files,
            )
        );
    }

    #[test]
    fn test_equal_hashes_link_paths() {
        let f = TestFixture::new();
        assert_eq!(
            hash_key(
                &f,
                &[
                    "--emit",
                    "link",
                    "-L",
                    "x=x",
                    "foo.rs",
                    "--out-dir",
                    "out",
                    "--crate-name",
                    "foo",
                    "--crate-type",
                    "lib",
                    "-L",
                    "y=y"
                ],
                &[],
                |_| Ok(()),
            ),
            hash_key(
                &f,
                &[
                    "-L",
                    "y=y",
                    "--emit",
                    "link",
                    "-L",
                    "x=x",
                    "foo.rs",
                    "--out-dir",
                    "out",
                    "--crate-name",
                    "foo",
                    "--crate-type",
                    "lib"
                ],
                &[],
                |_| Ok(()),
            )
        );
    }

    #[test]
    fn test_equal_hashes_ignored_args() {
        let f = TestFixture::new();
        assert_eq!(
            hash_key(
                &f,
                &[
                    "--emit",
                    "link",
                    "-L",
                    "x=x",
                    "foo.rs",
                    "--out-dir",
                    "out",
                    "--extern",
                    "a=1",
                    "--crate-name",
                    "foo",
                    "--crate-type",
                    "lib",
                    "-L",
                    "y=y"
                ],
                &[],
                |_| Ok(()),
            ),
            hash_key(
                &f,
                &[
                    "-L",
                    "y=a",
                    "--emit",
                    "link",
                    "-L",
                    "x=b",
                    "foo.rs",
                    "--extern",
                    "a=2",
                    "--out-dir",
                    "out2",
                    "--crate-name",
                    "foo",
                    "--crate-type",
                    "lib"
                ],
                &[],
                |_| Ok(()),
            )
        );
    }

    #[test]
    fn test_different_hashes_check_cfg_arg() {
        let f = TestFixture::new();
        assert_ne!(
            hash_key(
                &f,
                &[
                    "--emit",
                    "link",
                    "-L",
                    "x=x",
                    "foo.rs",
                    "--out-dir",
                    "out",
                    "--crate-name",
                    "foo",
                    "--crate-type",
                    "lib",
                ],
                &[],
                |_| Ok(()),
            ),
            hash_key(
                &f,
                &[
                    "--emit",
                    "link",
                    "-L",
                    "x=x",
                    "foo.rs",
                    "--out-dir",
                    "out",
                    "--crate-name",
                    "foo",
                    "--crate-type",
                    "lib",
                    "--check-cfg",
                    "cfg(verbose)",
                ],
                &[],
                |_| Ok(()),
            )
        );
    }

    #[test]
    fn test_equal_hashes_cfg_features() {
        let f = TestFixture::new();
        assert_eq!(
            hash_key(
                &f,
                &[
                    "--emit",
                    "link",
                    "--cfg",
                    "feature=a",
                    "--cfg",
                    "feature=a",
                    "foo.rs",
                    "--out-dir",
                    "out",
                    "--crate-name",
                    "foo",
                    "--crate-type",
                    "lib",
                    "--cfg",
                    "feature=b"
                ],
                &[],
                |_| Ok(()),
            ),
            hash_key(
                &f,
                &[
                    "--cfg",
                    "feature=b",
                    "--emit",
                    "link",
                    "--cfg",
                    "feature=a",
                    "foo.rs",
                    "--out-dir",
                    "out",
                    "--crate-name",
                    "foo",
                    "--crate-type",
                    "lib"
                ],
                &[],
                |_| Ok(()),
            )
        );
    }

    #[test]
    fn test_parse_unstable_profile_flag() {
        let h = parses!(
            "--crate-name",
            "foo",
            "--crate-type",
            "lib",
            "./src/lib.rs",
            "--emit=dep-info,link",
            "--out-dir",
            "/out",
            "-Zprofile"
        );

        assert_eq!(h.gcno, Some("foo.gcno".into()));

        let h = parses!(
            "--crate-name",
            "foo",
            "--crate-type",
            "lib",
            "./src/lib.rs",
            "--emit=dep-info,link",
            "-C",
            "extra-filename=-a1b6419f8321841f",
            "--out-dir",
            "/out",
            "-Zprofile"
        );

        assert_eq!(h.gcno, Some("foo-a1b6419f8321841f.gcno".into()));
    }

    #[test]
    fn native_coverage_cwd_retains_source_identity() {
        let parsed = parses!(
            "--crate-name",
            "foo",
            "--crate-type",
            "lib",
            "src/lib.rs",
            "--emit=link",
            "--out-dir",
            "/out",
            "-Cinstrument-coverage"
        );
        let mut args = parsed.arguments;
        for cwd in [
            "/build",
            "/build/nested/member",
            "/cargo/registry/src/index/pkg-1.0.0",
        ] {
            assert_eq!(
                native_cwd_identity(Path::new(cwd), &args, None),
                Path::new(cwd)
            );
        }
        let override_mapping = Argument::WithValue(
            "--remap-path-prefix",
            PassThrough("/build=/explicit".into()),
            ArgDisposition::Separated,
        );
        args.push(override_mapping);
        assert_eq!(
            native_cwd_identity(Path::new("/build/nested/member"), &args, None),
            Path::new("/explicit/nested/member")
        );
        args.push(Argument::WithValue(
            "-C",
            CodeGen(ArgAssignment {
                key: "instrument_coverage".into(),
                value: Some("off".into()),
            }),
            ArgDisposition::Separated,
        ));
        assert_eq!(
            native_cwd_identity(
                Path::new("/cargo/registry/src/index/pkg-1.0.0"),
                &args,
                None
            ),
            Path::new(NATIVE_REMAPPED_CWD)
        );
    }

    #[test]
    fn observable_source_bindings_preserve_paths_without_checkout_prefixes() {
        let identity = |root: &str, module: &str, args: &[Argument<ArgData>], remap: bool| {
            let cwd = Path::new(root);
            let records = [
                (cwd.join("lib.rs"), ContentId::of(b"root")),
                (cwd.join(module), ContentId::of(b"child")),
                (PathBuf::from("/rust/core.rmeta"), ContentId::of(b"core")),
            ];
            let remapping = remap.then(|| RustPathRemapping::new(cwd, args, None, true));
            let mut digest = CompilerKeyHasher::new();
            hash_observable_source_records(&mut digest, &records, cwd, remapping.as_ref());
            digest.finish()
        };
        assert_eq!(
            identity("/a", "foo.rs", &[], true),
            identity("/z", "foo.rs", &[], true)
        );
        assert_ne!(
            identity("/a", "foo.rs", &[], true),
            identity("/a", "foo/mod.rs", &[], true)
        );
        assert_ne!(
            identity("/a", "foo.rs", &[], false),
            identity("/z", "foo.rs", &[], false)
        );
        let maps = [Argument::WithValue(
            "--remap-path-prefix",
            PassThrough("/a/foo.rs=/specific".into()),
            ArgDisposition::Separated,
        )];
        assert_ne!(
            identity("/a", "foo.rs", &maps, true),
            identity("/z", "foo.rs", &maps, true)
        );
    }

    #[test]
    fn native_cwd_identity_respects_effective_remap_precedence() {
        let parsed = parses!(
            "--crate-name",
            "foo",
            "--crate-type",
            "lib",
            "src/lib.rs",
            "--emit=link",
            "--out-dir",
            "/out",
            "--remap-path-prefix=/one=/custom",
            "--remap-path-prefix=/one/sub=/override"
        );
        let identity = |cwd: &str| native_cwd_identity(Path::new(cwd), &parsed.arguments, None);
        assert_eq!(identity("/two"), Path::new(NATIVE_REMAPPED_CWD));
        assert_eq!(identity("/one"), Path::new("/custom"));
        assert_eq!(identity("/one/sub"), Path::new("/override"));
        assert_eq!(identity("/one/sibling"), Path::new("/custom/sibling"));
        let mut args = parsed.arguments;
        args.push(Argument::WithValue(
            "-Z",
            Unstable(ArgAssignment {
                key: "remap_cwd_prefix".into(),
                value: Some("/explicit".into()),
            }),
            ArgDisposition::Separated,
        ));
        assert_eq!(
            native_cwd_identity(Path::new("/one"), &args, None),
            Path::new("/explicit")
        );
        args.push(Argument::WithValue(
            "--remap-path-scope",
            PassThrough("diagnostics".into()),
            ArgDisposition::Separated,
        ));
        assert_eq!(
            native_cwd_identity(Path::new("/one"), &args, None),
            Path::new("/one")
        );
    }

    #[test]
    fn test_parse_remap_path_prefix() {
        let h = parses!(
            "--crate-name",
            "foo",
            "--crate-type",
            "lib",
            "./src/lib.rs",
            "--emit=dep-info,link",
            "--out-dir",
            "/out",
            "--remap-path-prefix",
            "/home/test=~",
            "--remap-path-prefix",
            "/root=~"
        );
        assert!(h.arguments.contains(&Argument::WithValue(
            "--remap-path-prefix",
            ArgData::PassThrough(OsString::from("/home/test=~")),
            ArgDisposition::Separated
        )));
        assert!(h.arguments.contains(&Argument::WithValue(
            "--remap-path-prefix",
            ArgData::PassThrough(OsString::from("/root=~")),
            ArgDisposition::Separated
        )));
    }

    #[test]
    fn test_parse_target() {
        // Parse a --target argument that is a string (not a path to a .json file).
        let h = parses!(
            "--crate-name",
            "foo",
            "--crate-type",
            "lib",
            "./src/lib.rs",
            "--emit=dep-info,link",
            "--out-dir",
            "/out",
            "--target",
            "string"
        );
        assert!(h.arguments.contains(&Argument::WithValue(
            "--target",
            ArgData::Target(ArgTarget::Name("string".to_owned())),
            ArgDisposition::Separated
        )));
        assert!(h.target_json.is_none());

        // Parse a --target argument that is a path.
        let h = parses!(
            "--crate-name",
            "foo",
            "--crate-type",
            "lib",
            "./src/lib.rs",
            "--emit=dep-info,link",
            "--out-dir",
            "/out",
            "--target",
            "/path/to/target.json"
        );
        assert!(h.arguments.contains(&Argument::WithValue(
            "--target",
            ArgData::Target(ArgTarget::Path(PathBuf::from("/path/to/target.json"))),
            ArgDisposition::Separated
        )));
        assert_eq!(h.target_json, Some(PathBuf::from("/path/to/target.json")));
    }

    #[test]
    fn rustc_and_clippy_policy_have_distinct_result_identities() -> Result<()> {
        let f = TestFixture::new();
        let args = [
            "--emit",
            "metadata",
            "foo.rs",
            "--out-dir",
            "out",
            "--crate-name",
            "foo",
            "--crate-type",
            "lib",
        ];
        let policy = f.tempdir.path().join("policy");
        fs::create_dir_all(&policy)?;
        fs::write(
            policy.join("clippy.toml"),
            b"disallowed-names = [\"test\"]\n",
        )?;
        let env = vec![(OsString::from("CLIPPY_CONF_DIR"), policy.into_os_string())];
        let rustc_key = hash_key_for_compiler(&f, &args, &[], |_| Ok(()), "rustc");
        let clippy_key = hash_key_for_compiler(&f, &args, &env, |_| Ok(()), "clippy-driver");
        assert_ne!(rustc_key, clippy_key);
        Ok(())
    }

    #[test]
    fn test_parse_arguments_response_file() {
        let td = tempfile::Builder::new()
            .prefix("sccache")
            .tempdir()
            .unwrap();
        File::create(td.path().join("args"))
            .unwrap()
            .write_all(b"--emit\nlink,dep-info\nfoo.rs\n--out-dir\nout\n--crate-name\nfoo\n--crate-type\nlib\n")
            .unwrap();
        let arg = format!("@{}", td.path().join("args").display());
        let args: Vec<OsString> = vec![OsString::from(arg)];
        let result = parse_arguments(&args, td.path(), NativeLinkPolicy::Unsupported);
        let parsed = match result {
            CompilerArguments::Ok(args) => args,
            o => panic!("Got unexpected parse result: {o:?}"),
        };
        assert_eq!(parsed.output_dir.to_str(), Some("out"));
        assert!(parsed.dep_info.is_some());
        assert_eq!(parsed.externs, [] as [std::path::PathBuf; 0]);
    }

    #[test]
    fn test_parse_arguments_response_file_missing() {
        // Do not generate a cache key from arguments rustc cannot expand.
        let cwd = Path::new("/nonexistent");
        let args: Vec<OsString> = vec![OsString::from("@missing_file")];
        let result = parse_arguments(&args, cwd, NativeLinkPolicy::Unsupported);
        assert!(matches!(result, CompilerArguments::CannotCache(..)));
    }
}

#[test]
fn argument_table_matches_grammar() {
    super::args::tests::assert_table_grammar(ARGS);
}
