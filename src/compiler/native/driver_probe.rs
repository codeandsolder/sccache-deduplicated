//! Explicit C driver observations. Immutable toolchain facts are ordinary
//! global native actions; caller-dependent observations remain on the client.
//! The supervisor memo is a read-through acceleration of these same answers,
//! not a second distributed cache or a compiler execution admission.
use super::{NativeCompilerClient, broker};
mod static_probe;
use crate::{
    build_runtime::{
        ActionMode, BuildPath, CommandSpec, ContentId, ExecutionRoot, ExecutionSpec, MappedTree,
        OutputKind, OutputSpec, TreeMetadata, TreePath, TreeRecipe, wire::RuntimeDependencies,
    },
    compiler::{
        CCompilerKind,
        args::{ArgsIter, Argument},
        c, c_driver_environment, clang,
        gcc::{self, ArgData},
        probe_memo::{Invocation, ProbeInput},
    },
    protocol::{CompileFinished, NativeBuildSource, NativeCompileReport, NativeStage},
    server::{
        activity::{self, Phase},
        shared::installations::ManagedEnvironment,
    },
};
use anyhow::{Result, ensure};
use std::{
    collections::{BTreeMap, BTreeSet},
    ffi::{OsStr, OsString},
    io::Write,
    os::unix::{ffi::OsStrExt, fs::PermissionsExt, process::ExitStatusExt},
    path::{Path, PathBuf},
    sync::Arc,
    time::Instant,
};
use tokio::runtime::Handle;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "independent dimensions of the driver invocation, not states of a single protocol"
)]
struct QueryShape {
    stdin: bool,
    /// No source files or caller search coordinates participate.
    closed: bool,
    /// The answer contains only built-in compiler facts, not host paths.
    compiler_fact: bool,
    /// A scalar driver identity query does not require the frontend or sysroot.
    scalar: bool,
    native_cpu: bool,
    compile: bool,
    caller_query: bool,
}

fn searches_caller(flag: &[u8]) -> bool {
    flag.starts_with(b"-print-prog-name")
        || flag.starts_with(b"-print-file-name")
        || matches!(
            flag,
            b"-print-search-dirs" | b"-print-libgcc-file-name" | b"-print-runtime-dir"
        )
}

fn query_shape(kind: CCompilerKind, args: &[OsString]) -> Option<QueryShape> {
    query_shape_inner(kind, args, false)
}

#[expect(
    clippy::too_many_lines,
    reason = "one traversal of the parsed driver grammar determines operands and effects"
)]
fn query_shape_inner(
    kind: CCompilerKind,
    args: &[OsString],
    file_object: bool,
) -> Option<QueryShape> {
    if !matches!(kind, CCompilerKind::Gcc | CCompilerKind::Clang)
        || c_driver_environment::opaque_driver_extension(args)
    {
        return None;
    }
    let driver_query = c::is_driver_query(kind, args);
    let mut shape = QueryShape {
        stdin: false,
        closed: true,
        compiler_fact: true,
        scalar: false,
        native_cpu: false,
        compile: false,
        caller_query: false,
    };
    let mut preprocess = false;
    let mut scalar = false;
    let mut scalar_only = true;
    let mut dry_run = false;
    let mut null_source = false;
    let mut syntax_only = false;
    let mut discard_output = false;
    let mut output_count = 0;
    let mut global_safe = true;
    for arg in ArgsIter::new(args.iter().cloned(), (gcc::ARGS, clang::ARGS)).with_double_dashes() {
        let arg = arg.ok()?;
        let flag = arg.flag_or_raw().as_encoded_bytes();
        match &arg {
            Argument::Raw(path) if path == "-" => shape.stdin = true,
            Argument::Raw(path) if path == "/dev/null" => null_source = true,
            Argument::Raw(_) => shape.closed = false,
            _ => {}
        }
        if c::is_native_codegen_arg(arg.flag_or_raw()) {
            shape.native_cpu = true;
        }
        match flag {
            b"-c" | b"-S" => shape.compile = true,
            b"-fsyntax-only" => {
                shape.compile = true;
                syntax_only = true;
            }
            b"-E" | b"-M" | b"-MM" => preprocess = true,
            b"-###" => {
                dry_run = true;
                shape.caller_query = true;
                shape.compiler_fact = false;
            }
            b"-dumpmachine" | b"-dumpversion" | b"-dumpfullversion" => scalar = true,
            b"--version" if kind == CCompilerKind::Gcc => scalar = true,
            // Search results are facts about the caller's installation and
            // search paths. Other built-in driver queries use the normalized
            // managed environment and can be shared across clients.
            value if searches_caller(value) => {
                shape.caller_query = true;
                shape.compiler_fact = false;
            }
            _ => {}
        }
        scalar_only &= matches!(
            flag,
            b"-dumpmachine"
                | b"-dumpversion"
                | b"-dumpfullversion"
                | b"--version"
                | b"-m32"
                | b"-m64"
                | b"-mx32"
        ) || flag.starts_with(b"-march=")
            || flag.starts_with(b"-mcpu=")
            || flag.starts_with(b"-mtune=");
        // Closed source actions may have ordinary language, warning, target,
        // optimization and macro options, but no external inputs or side files.
        let simple_arg = matches!(&arg, Argument::Raw(_))
            || matches!(
                arg.get_data(),
                Some(
                    ArgData::Standard(_)
                        | ArgData::PreprocessorArgumentPath(_)
                        | ArgData::PreprocessorArgumentFlag
                        | ArgData::PreprocessorArgument(_)
                )
            )
            || matches!(
                flag,
                b"-c"
                    | b"-S"
                    | b"-fsyntax-only"
                    | b"-x"
                    | b"-o"
                    | b"-pipe"
                    | b"/dev/null"
                    | b"-"
                    | b"-pedantic"
                    | b"-pedantic-errors"
                    | b"-Q"
            )
            || [b"-W".as_slice(), b"-O", b"-m", b"-std=", b"-D", b"-U"]
                .iter()
                .any(|prefix| flag.starts_with(prefix))
            || flag.starts_with(b"--help=")
            || matches!(
                flag,
                b"-fPIC"
                    | b"-fpic"
                    | b"-fPIE"
                    | b"-fpie"
                    | b"-fno-pic"
                    | b"-fno-pie"
                    | b"-fno-builtin"
                    | b"-ffreestanding"
                    | b"-fno-strict-aliasing"
                    | b"-fno-stack-protector"
                    | b"-fstack-protector"
                    | b"-fstack-protector-strong"
            );
        // Queries with additional driver extensions or operands are still
        // memoized against the caller's observed environment, not treated
        // as a fact of the installed compiler alone.
        global_safe &= simple_arg
            || matches!(
                flag,
                b"-E"
                    | b"-dM"
                    | b"-dD"
                    | b"-dN"
                    | b"-P"
                    | b"-undef"
                    | b"-dumpmachine"
                    | b"-dumpversion"
                    | b"-dumpfullversion"
                    | b"--version"
                    | b"-v"
                    | b"-V"
                    | b"-version"
                    | b"-qversion"
                    | b"--help"
                    | b"--target"
                    | b"-target"
                    | b"-Q"
            )
            || flag.starts_with(b"--help=")
            || (flag.starts_with(b"-print-") && !searches_caller(flag))
            || flag.starts_with(b"--target=");
        match arg.get_data() {
            Some(ArgData::StdinInput) => shape.stdin = true,
            Some(ArgData::Output(path)) if !driver_query => {
                output_count += 1;
                discard_output = path == Path::new("/dev/null");
                if path == Path::new("-")
                    || (path != Path::new("/dev/null")
                        && args.iter().any(|arg| arg == "-fsyntax-only"))
                {
                    return None;
                }
            }
            Some(ArgData::Output(path))
                if path == Path::new("/dev/null") || path == Path::new("-") => {}
            // Dry runs do not create the requested output; all other file
            // producers keep the existing artifact-aware compiler route.
            Some(ArgData::Output(_)) if args.iter().any(|arg| arg == "-###") => {}
            Some(ArgData::TooHardFlag)
                if matches!(flag, b"-fsyntax-only" | b"-E" | b"-M" | b"-MM" | b"-P") => {}
            Some(
                ArgData::TooHard(_)
                | ArgData::TooHardFlag
                | ArgData::Output(_)
                | ArgData::DepArgumentPath(_)
                | ArgData::NeedDepTarget
                | ArgData::SerializeDiagnostics(_)
                | ArgData::ClangModuleOutput(_)
                | ArgData::ProfileGenerate
                | ArgData::TestCoverage
                | ArgData::Coverage
                | ArgData::SplitDwarf
                | ArgData::ModuleOnlyFlag,
            ) => return None,
            Some(
                ArgData::PassThroughPath(_)
                | ArgData::PreprocessorArgumentPath(_)
                | ArgData::ExtraHashFile(_)
                | ArgData::ExtraHashFileClangModuleFile(_)
                | ArgData::ClangProfileUse(_),
            ) => shape.closed = false,
            _ => {}
        }
        if matches!(
            flag,
            b"-Wa"
                | b"-Wl"
                | b"-Wp"
                | b"-Xpreprocessor"
                | b"-Xassembler"
                | b"-Xlinker"
                | b"-Xclang"
                | b"-Xclangas"
                | b"-mllvm"
                | b"-mmlir"
                | b"-aux-info"
                | b"-save-temps"
                | b"--save-temps"
        ) || flag.starts_with(b"-Wa,")
            || flag.starts_with(b"-Wl,")
            || flag.starts_with(b"-Wp,")
            || flag.starts_with(b"-save-temps=")
            || flag.starts_with(b"--save-temps=")
            || flag.starts_with(b"-fdump-")
            || flag.starts_with(b"-fdiagnostics-add-output")
            || flag.starts_with(b"-fdiagnostics-format=sarif-file")
            || flag.starts_with(b"-fdiagnostics-format=json-file")
        {
            return None;
        }
    }
    if driver_query {
        shape.compile = false;
    } else {
        // A syntax check, a stdin compile, or a compile that explicitly
        // discards its output is a source query irrespective of the name,
        // size, or content of the translation unit. Regular artifact-bearing
        // source compiles keep the ordinary compiler pipeline.
        let source_query = syntax_only
            || shape.stdin
            || discard_output
            || (shape.closed && null_source)
            || file_object;
        if !shape.compile
            || output_count > 1
            || (output_count != 1 && !syntax_only)
            || !source_query
        {
            return None;
        }
    }
    shape.compiler_fact &= global_safe;
    shape.scalar = scalar
        && scalar_only
        && shape.closed
        && !shape.stdin
        && !dry_run
        && !preprocess
        && shape.compiler_fact
        && !shape.native_cpu;
    // A real source or a source passed through stdin is not an immutable
    // compiler fact merely because the driver was invoked with -E.
    if preprocess && !shape.closed {
        shape.compiler_fact = false;
    }
    Some(shape)
}

/// Canonicalize only the declared destination, not any other argument.
fn normalize_destination(args: &mut Vec<OsString>, cwd: &Path) -> Option<PathBuf> {
    let mut normalized = Vec::with_capacity(args.len());
    let mut destination = None;
    for arg in ArgsIter::new(args.iter().cloned(), (gcc::ARGS, clang::ARGS)).with_double_dashes() {
        let arg = arg.ok()?;
        if let Some(ArgData::Output(path)) = arg.get_data()
            && path != Path::new("/dev/null")
        {
            destination = Some(cwd.join(path));
            normalized.extend([
                OsString::from("-o"),
                OsString::from("/sccache-probe-output/probe"),
            ]);
        } else {
            normalized.extend(arg.iter_os_strings());
        }
    }
    *args = normalized;
    destination
}

#[derive(serde::Serialize, serde::Deserialize)]
struct ProbeAnswer {
    finished: CompileFinished,
    artifact: Option<Vec<u8>>,
}

fn deliver_probe(bytes: &[u8], destination: &Path) -> Result<()> {
    let parent = destination
        .parent()
        .ok_or_else(|| anyhow::anyhow!("probe destination has no parent"))?;
    let mut stages = crate::output_staging::StageDirectories::default();
    let (stage, file) = stages.create(parent)?;
    (&file).write_all(bytes)?;
    file.set_permissions(std::fs::Permissions::from_mode(
        0o666 & !crate::util::current_umask().unwrap_or(0o022),
    ))?;
    drop(file);
    stage.persist(destination)
}

fn caller_override(name: &OsStr, value: &OsStr) -> bool {
    !value.is_empty()
        && (name.as_encoded_bytes().starts_with(b"LD_")
            || name.as_encoded_bytes().starts_with(b"GCC_")
            || name.as_encoded_bytes().starts_with(b"COLLECT_")
            || name.as_encoded_bytes().starts_with(b"COMPILER_")
            || name.as_encoded_bytes().starts_with(b"CLANG_")
            || name.as_encoded_bytes().starts_with(b"RC_")
            || name.as_encoded_bytes().starts_with(b"LTO_")
            || c_driver_environment::darwin_variable(name)
            || matches!(
                name.to_str(),
                Some(
                    "GLIBC_TUNABLES"
                        | "LIBRARY_PATH"
                        | "CPATH"
                        | "C_INCLUDE_PATH"
                        | "CPLUS_INCLUDE_PATH"
                        | "OBJC_INCLUDE_PATH"
                        | "CXX_MODULE_MAPPER"
                        | "CCC_OVERRIDE_OPTIONS"
                        | "STAGING_DIR"
                        | "DEPENDENCIES_OUTPUT"
                        | "SUNPRO_DEPENDENCIES"
                )
            ))
}

/// The managed base supplies the executable search, locale and temporary
/// namespace. Build-system PATH prefixes and unrelated caller variables are
/// not compiler information. Environment search queries keep their own PATH.
fn closed_environment(environment: &[(OsString, OsString)]) -> Vec<(OsString, OsString)> {
    let mut env = BTreeMap::from([
        (OsString::from("PATH"), OsString::from("/usr/bin:/bin")),
        ("LANG".into(), "C".into()),
        ("LC_ALL".into(), "C".into()),
        ("TZ".into(), "UTC".into()),
        ("TMPDIR".into(), "/tmp".into()),
    ]);
    if let Some((name, value)) = environment
        .iter()
        .rev()
        .find(|(name, _)| name == "SOURCE_DATE_EPOCH")
    {
        env.insert(name.clone(), value.clone());
    }
    env.into_iter().collect()
}

/// The native target expansion is consumed as target flags, not as the
/// driver transcript's host-specific paths. Its complete immutable toolchain
/// and normalized invocation are sufficient within the originating host.
pub fn driver_fact_environment(
    memo: &crate::compiler::probe_memo::ProbeMemo,
    executable: &Path,
    args: &[OsString],
    environment: &mut BTreeMap<OsString, OsString>,
) -> Result<Option<ContentId>> {
    let normalized = c_driver_environment::link_environment(
        args,
        std::mem::take(environment).into_iter().collect(),
        false,
    );
    if let Some(managed) = memo.managed_environment()? {
        let kind = match managed.driver(executable) {
            Some(crate::build_runtime::CompilerDriver::Gcc { .. }) => Some(CCompilerKind::Gcc),
            Some(crate::build_runtime::CompilerDriver::Clang { .. }) => Some(CCompilerKind::Clang),
            _ => None,
        };
        if let Some(shape) = kind.and_then(|kind| query_shape(kind, args))
            && shape.closed
            && !shape.compile
            && (shape.compiler_fact || args.iter().any(|arg| arg == "-###"))
            && !args
                .iter()
                .any(|arg| searches_caller(arg.as_encoded_bytes()))
            && !normalized
                .iter()
                .any(|(name, value)| caller_override(name, value))
        {
            *environment = closed_environment(&normalized)
                .into_iter()
                .filter(|(name, _)| name != "SOURCE_DATE_EPOCH")
                .collect();
            return Ok(Some(ContentId(managed.id().0)));
        }
    }
    *environment = normalized.into_iter().collect();
    Ok(None)
}

pub struct DriverProbe {
    client: Arc<NativeCompilerClient>,
    executable: PathBuf,
    kind: CCompilerKind,
    cwd: PathBuf,
    args: Vec<OsString>,
    environment: Vec<(OsString, OsString)>,
    managed: Option<Arc<ManagedEnvironment>>,
    shape: QueryShape,
    destination: Option<PathBuf>,
    mode: ActionMode,
    pool: Handle,
    // Ordinary file compiles are routed here only after successful static
    // admission. All ordinary unmodelled compiles retain the native planner.
    admitted: Option<compiler_probe_parser::admission::Admitted>,
}

impl NativeCompilerClient {
    /// Internal synthetic driver queries use the exact same global result
    /// cache and local read-through as explicit compiler invocations.
    pub(in crate::compiler) fn installed_driver_fact(
        self: &Arc<Self>,
        executable: &Path,
        cwd: &Path,
        arguments: &[OsString],
        environment: &BTreeMap<OsString, OsString>,
        stdin: Option<&[u8]>,
    ) -> Result<Option<std::process::Output>> {
        let Some(managed) = self.compiler_probes().managed_environment()? else {
            return Ok(None);
        };
        let kind = match managed.driver(executable) {
            Some(crate::build_runtime::CompilerDriver::Gcc { .. }) => CCompilerKind::Gcc,
            Some(crate::build_runtime::CompilerDriver::Clang { .. }) => CCompilerKind::Clang,
            _ => return Ok(None),
        };
        let Some(shape) = query_shape(kind, arguments) else {
            return Ok(None);
        };
        if !shape.closed
            || !shape.compiler_fact
            || shape.native_cpu
            || stdin.is_some_and(|bytes| !bytes.is_empty())
            || shape.stdin != stdin.is_some()
            || environment
                .iter()
                .any(|(name, value)| caller_override(name, value))
        {
            return Ok(None);
        }
        // Internal facts never write to a caller destination. The synthetic
        // option-table compilation explicitly discards its output.
        if shape.compile
            && !arguments
                .windows(2)
                .any(|pair| pair[0] == "-o" && pair[1] == "/dev/null")
        {
            return Ok(None);
        }
        let probe = DriverProbe {
            client: Arc::clone(self),
            executable: executable.to_owned(),
            kind,
            cwd: cwd.to_owned(),
            args: arguments.to_vec(),
            environment: environment
                .iter()
                .map(|(name, value)| (name.clone(), value.clone()))
                .collect(),
            managed: Some(managed),
            shape,
            destination: None,
            mode: ActionMode::Reuse,
            pool: Handle::current(),
            admitted: None,
        };
        let finished = probe.run_sync(stdin.map(<[u8]>::to_vec), false)?;
        let status = std::process::ExitStatus::from_raw(
            finished
                .signal
                .unwrap_or_else(|| finished.retcode.unwrap_or(1) << 8),
        );
        Ok(Some(std::process::Output {
            status,
            stdout: finished.stdout,
            stderr: finished.stderr,
        }))
    }

    /// Recognize indexed drivers before ordinary compiler detection. For an
    /// unmanaged compiler the caller supplies the detected grammar instead.
    #[expect(
        clippy::too_many_arguments,
        reason = "explicit compiler invocation and execution policy"
    )]
    pub(crate) async fn prepare_driver_probe(
        self: &Arc<Self>,
        executable: PathBuf,
        cwd: PathBuf,
        args: &[OsString],
        environment: &[(OsString, OsString)],
        kind: Option<CCompilerKind>,
        cache_control: crate::compiler::CacheControl,
        pool: &Handle,
    ) -> Result<Option<DriverProbe>> {
        let file_candidate = static_probe::file_candidate(args);
        if !file_candidate
            && !args.iter().any(|arg| {
                let flag = arg.as_encoded_bytes();
                matches!(
                    flag,
                    b"/dev/null"
                        | b"-E"
                        | b"-fsyntax-only"
                        | b"-"
                        | b"-o/dev/null"
                        | b"-M"
                        | b"-MM"
                        | b"-###"
                        | b"-v"
                        | b"-V"
                        | b"-version"
                        | b"-qversion"
                        | b"--version"
                        | b"--help"
                ) || [b"-dump".as_slice(), b"-print-", b"--help="]
                    .iter()
                    .any(|prefix| flag.starts_with(prefix))
            })
        {
            return Ok(None);
        }
        let memo = self.compiler_probes();
        let managed =
            crate::compiler::preparation::blocking(pool, move || memo.managed_environment())
                .await??;
        let executable = self.aliases.resolve(executable)?;
        let executable = cwd.join(executable);
        let declared = managed.as_ref().and_then(|env| env.driver(&executable));
        let declared_kind = match declared {
            Some(crate::build_runtime::CompilerDriver::Gcc { .. }) => Some(CCompilerKind::Gcc),
            Some(crate::build_runtime::CompilerDriver::Clang { .. }) => Some(CCompilerKind::Clang),
            _ => None,
        };
        let Some(kind) = declared_kind.or(kind) else {
            return Ok(None);
        };
        let (shape, static_only) = match query_shape(kind, args) {
            Some(shape) => (shape, false),
            None if file_candidate && declared_kind == Some(CCompilerKind::Gcc) => {
                let Some(shape) = query_shape_inner(kind, args, true) else {
                    return Ok(None);
                };
                (shape, true)
            }
            None => return Ok(None),
        };
        // Ambient extensions can perform arbitrary effects. Keep their
        // established execution route rather than memoizing an opaque script.
        if environment.iter().any(|(name, value)| {
            !value.is_empty()
                && matches!(
                    name.to_str(),
                    Some(
                        "LD_PRELOAD"
                            | "LD_AUDIT"
                            | "CCC_OVERRIDE_OPTIONS"
                            | "DEPENDENCIES_OUTPUT"
                            | "SUNPRO_DEPENDENCIES"
                    )
                )
        }) {
            return Ok(None);
        }
        let managed = declared_kind.and(managed);
        if managed.is_none() && c::validate_automatic_c_toolchain(&executable, environment).is_err()
        {
            return Ok(None);
        }
        let epoch = environment
            .iter()
            .rev()
            .find(|(name, _)| name == "SOURCE_DATE_EPOCH")
            .cloned();
        let mut environment =
            c_driver_environment::link_environment(args, environment.to_vec(), false);
        // Match ordinary GNU source replay: use the real caller clock on
        // a miss, but never let it fragment a reusable result.
        environment.retain(|(name, _)| name != "SOURCE_DATE_EPOCH");
        environment.extend(epoch);
        environment.sort_unstable_by(|a, b| a.0.cmp(&b.0));
        if shape.compile && shape.native_cpu {
            return Ok(None);
        }
        let mut args = args.to_vec();
        let destination = if shape.compile {
            normalize_destination(&mut args, &cwd)
        } else {
            None
        };
        let admitted = if static_only {
            // Do not move an ordinary compile into the query route unless
            // the complete source and namespace already admit an artifact.
            let Some(managed) = managed.clone() else {
                return Ok(None);
            };
            if environment
                .iter()
                .any(|(name, value)| caller_override(name, value))
            {
                return Ok(None);
            }
            let (exe, workdir, invocation) = (executable.clone(), cwd.clone(), args.clone());
            let result = crate::compiler::preparation::blocking(pool, move || {
                static_probe::synthesize(&managed, &exe, &workdir, &invocation, None)
            })
            .await?;
            match result {
                Ok(Some(admitted)) => Some(admitted),
                Ok(None) => return Ok(None),
                Err(error) => {
                    trace!("static C file admission unavailable: {error:#}");
                    return Ok(None);
                }
            }
        } else {
            None
        };
        Ok(Some(DriverProbe {
            client: Arc::clone(self),
            executable,
            kind,
            cwd,
            args,
            environment,
            destination,
            managed,
            shape,
            mode: cache_control.native_mode()?,
            pool: pool.clone(),
            admitted,
        }))
    }
}

impl DriverProbe {
    pub(crate) const fn requires_stdin(&self) -> bool {
        self.shape.stdin
    }

    pub(crate) async fn run(self, stdin: Option<Vec<u8>>) -> Result<CompileFinished> {
        ensure!(
            stdin.is_some() == self.shape.stdin,
            "missing or unexpected compiler query stdin"
        );
        activity::phase(Phase::CompilerQuery);
        let pool = self.pool.clone();
        let client = Arc::clone(&self.client);
        crate::compiler::preparation::limit_detection(
            &client,
            crate::compiler::preparation::blocking(&pool, move || self.run_sync(stdin, true)),
        )
        .await?
    }

    fn run_sync(mut self, stdin: Option<Vec<u8>>, report: bool) -> Result<CompileFinished> {
        let overrides = self.environment.iter().any(|(name, value)| {
            caller_override(name, value) && !(self.shape.scalar && name == "STAGING_DIR")
        });
        if self.shape.compile
            && !overrides
            && self.kind == CCompilerKind::Gcc
            && let Some(managed) = &self.managed
        {
            let admitted = match self.admitted.take() {
                Some(admitted) if static_probe::validate_file(managed, &admitted) => Some(admitted),
                _ => static_probe::synthesize(
                    managed,
                    &self.executable,
                    &self.cwd,
                    &self.args,
                    stdin.as_deref(),
                )
                .unwrap_or_else(|error| {
                    trace!("static C probe admission unavailable: {error:#}");
                    None
                }),
            };
            if let Some(admitted) = admitted {
                if let Some(destination) = &self.destination {
                    deliver_probe(&admitted.artifact.bytes, destination)?;
                }
                trace!(
                    "static C probe artifact: {}",
                    blake3::Hash::from_bytes(admitted.receipt.identity()).to_hex()
                );
                return Ok(CompileFinished {
                    retcode: Some(0),
                    ..CompileFinished::default()
                });
            }
        }
        let closed = self.shape.closed && stdin.as_ref().is_none_or(Vec::is_empty) && !overrides;
        let global = closed
            && self.shape.compiler_fact
            && !self.shape.native_cpu
            && (self.managed.is_some() || self.shape.scalar);
        let memo = self.client.compiler_probes();
        if global {
            return self.run_global(stdin, report);
        }
        if !self.shape.caller_query && !self.shape.native_cpu {
            let closed = closed && self.shape.compiler_fact;
            return self.run_observed(stdin.as_deref(), closed);
        }
        let environment = if closed
            && self.managed.is_some()
            && self.shape.compiler_fact
            && self.shape.native_cpu
        {
            closed_environment(&[])
        } else {
            self.environment.clone()
        };
        let invocation = Invocation::new(
            &self.executable,
            &self.cwd,
            &environment,
            self.args,
            stdin.map(ProbeInput::Stdin),
        );
        // Local path queries validate their actual search inputs. Immutable
        // host facts (native CPU, managed compiler) do not need a witness.
        let output = if closed
            && self.shape.compiler_fact
            && self.shape.native_cpu
            && let Some(managed) = &self.managed
        {
            memo.run_immutable(&invocation, ContentId(managed.id().0))?
        } else {
            memo.run_sync(&invocation)?
        };
        Ok(CompileFinished {
            retcode: output.status.code(),
            signal: output.status.signal(),
            stdout: output.stdout,
            stderr: output.stderr,
            ..CompileFinished::default()
        })
    }

    /// Source-bearing queries have real caller dependencies. Submit the
    /// original source and use the same runtime receipt/replay machinery as
    /// ordinary compilation, rather than running a local preprocessor before
    /// checking the global cache. No immutable local memo claims that a
    /// mutable header is a toolchain fact.
    #[expect(
        clippy::too_many_lines,
        reason = "source query preparation and native execution use the ordinary compiler plan in one transaction"
    )]
    fn run_observed(mut self, stdin: Option<&[u8]>, closed: bool) -> Result<CompileFinished> {
        use anyhow::Context as _;
        let started = Instant::now();
        // Closed source actions cannot read a relative operand. Preserve
        // actual executable search, but do not distinguish worktree cwd or
        // temporary output names when the PATH itself is absolute.
        if closed
            && self
                .environment
                .iter()
                .find(|(name, _)| name == "PATH")
                .is_none_or(|(_, path)| std::env::split_paths(path).all(|path| path.is_absolute()))
        {
            self.cwd = PathBuf::from("/");
        }
        let transformer = crate::dist::PathTransformer::new();
        let mut sources = crate::dist::pkg::CompilerInputs::new(transformer.fork_layout());
        for arg in
            ArgsIter::new(self.args.iter().cloned(), (gcc::ARGS, clang::ARGS)).with_double_dashes()
        {
            if let Argument::Raw(path) = arg?
                && path != "-"
                && path != "/dev/null"
            {
                let path = self.cwd.join(path);
                if path.is_file() {
                    sources.file(&path, None)?;
                }
            }
        }
        // A provisioned base already supplies its compiler. For an unmanaged
        // installation bootstrap only the actual driver and its startup ELF
        // dependencies. Existing runtime dependency replay owns all frontend,
        // assembler, header and additional library selections. There is no
        // reason to query every possible GCC helper before looking up a probe.
        let toolchain = if self.managed.is_some() {
            crate::dist::pkg::NativeToolchain {
                mapping: MappedTree::new(TreeMetadata::COMPILER_DIRECTORY),
                search: None,
                coordinates: crate::dist::PathLayout::default(),
                runtime_bootstrap: BTreeSet::new(),
            }
        } else {
            let mut builder = crate::dist::pkg::ToolchainPackageBuilder::new();
            builder.add_common()?;
            builder.add_executable_and_deps(
                self.executable.clone(),
                &self.environment,
                &self.cwd,
            )?;
            builder.into_native_toolchain()?
        };
        let packaging = crate::compiler::NativePackaging::direct_driver(
            sources.into_native_mapping()?,
            toolchain,
            crate::compiler::packaging::DirectDriverStage::Compile,
        );
        let text = |value: OsString| {
            value
                .into_string()
                .map_err(|_| anyhow::anyhow!("non-UTF8 native compiler query operand"))
        };
        let command = crate::compiler::NativeCommand {
            address_space: crate::build_runtime::AddressSpaceLayout::Inherited,
            argv0: crate::compiler::invocation_argv0(self.executable.as_os_str()),
            executable: self
                .executable
                .to_str()
                .context("non-UTF8 compiler path")?
                .to_owned(),
            arguments: self.args.into_iter().map(text).collect::<Result<_>>()?,
            env_vars: self
                .environment
                .into_iter()
                .map(|(name, value)| Ok((text(name)?, text(value)?)))
                .collect::<Result<_>>()?,
            cwd: self
                .cwd
                .to_str()
                .context("non-UTF8 compiler working directory")?
                .to_owned(),
        };
        let outputs = self
            .destination
            .map(|path| -> Result<_> {
                Ok(super::NativeOutput {
                    name: "probe".into(),
                    source: path.clone(),
                    destination: path,
                    remote: Some(BuildPath::new(b"/sccache-probe-output/probe".to_vec())?),
                    private_directory: Some(BuildPath::new(b"/sccache-probe-output".to_vec())?),
                    required: true,
                    kind: OutputKind::File,
                })
            })
            .transpose()?
            .into_iter()
            .collect();
        let native = super::NativePreparation::new(Arc::clone(&self.client));
        let mut plan = super::CompilerPlan::prepare(
            command,
            &self.cwd,
            (outputs, Vec::new()),
            transformer,
            packaging,
            (
                self.client.policy.platform,
                &ContentId::of(b"native-source-query-v1"),
            ),
            (&self.client.toolchain_digests, Some(&native)),
        )?;
        // A missing retained closure is bootstrapped by the ordinary
        // package inventory at preflight, after global lookup. A warm
        // replay supplies only the paths it actually consumed.
        if self.managed.is_none() {
            plan.probe_bootstrap = Some(self.kind);
        }
        plan.spec
            .unkeyed_environment
            .insert(b"SOURCE_DATE_EPOCH".to_vec());
        plan.configure_delivery(stdin, false)?;
        let (result, key) = self.pool.block_on(Arc::clone(&self.client).execute(
            plan,
            Arc::clone(&native.observed),
            self.mode,
            BTreeSet::new(),
            &self.pool,
        ))?;
        Ok(CompileFinished {
            retcode: result.output.status.code(),
            signal: result.output.status.signal(),
            native: vec![activity::native_stage(NativeCompileReport {
                key,
                source: result.source,
                mode: self.mode,
                stage: NativeStage::Command,
                successful: result.output.status.success(),
                duration: started.elapsed(),
            })],
            stdout: result.output.stdout,
            stderr: result.output.stderr,
            ..CompileFinished::default()
        })
    }

    fn run_global(self, stdin: Option<Vec<u8>>, report: bool) -> Result<CompileFinished> {
        let started = Instant::now();
        let memo = self.client.compiler_probes();
        let env = if self.shape.scalar {
            // Scalar driver facts do not consume the source compilation clock.
            closed_environment(&[])
        } else {
            closed_environment(&self.environment)
        };
        let identity = if let Some(managed) = &self.managed {
            ContentId(managed.id().0)
        } else {
            self.client
                .toolchain_digests
                .file_digest(&self.executable)?
                .id
        };
        // The scalar unmanaged query is a fact of the binary and its
        // invocation name. Its installation/worktree prefix is incidental.
        let name = if self.managed.is_some() {
            self.executable.as_os_str()
        } else {
            self.executable
                .file_name()
                .unwrap_or(self.executable.as_os_str())
        };
        let key = sccache_binary_codec::encoding().digest(
            b"sccache-global-c-driver-probe-v3\0",
            &(
                self.client.policy.platform,
                identity,
                name.as_encoded_bytes(),
                crate::compiler::invocation_argv0(self.executable.as_os_str()),
                &self.args,
                &stdin,
            ),
        )?;
        let mode = self.mode;
        let destination = self.destination.clone();
        let (answer, local_hit) = memo.memo_immutable_value(
            key,
            mode == ActionMode::Refresh,
            || self.execute_global(env, stdin, ContentId(key), report),
            |result| result.finished.retcode.is_some() && result.finished.signal.is_none(),
        )?;
        let ProbeAnswer {
            mut finished,
            artifact,
        } = answer;
        if let (Some(bytes), Some(destination)) = (artifact, destination) {
            deliver_probe(&bytes, &destination)?;
        }
        if local_hit {
            for report in &mut finished.native {
                report.source = NativeBuildSource::Hit;
                report.duration = started.elapsed();
                report.mode = mode;
            }
        }
        if report {
            finished.native = finished
                .native
                .into_iter()
                .map(activity::native_stage)
                .collect();
        }
        Ok(finished)
    }

    #[expect(
        clippy::too_many_lines,
        reason = "construct and submit the complete native action and return its result"
    )]
    fn execute_global(
        self,
        environment: Vec<(OsString, OsString)>,
        stdin: Option<Vec<u8>>,
        semantic: ContentId,
        report: bool,
    ) -> Result<ProbeAnswer> {
        let started = Instant::now();
        let image = self
            .managed
            .as_ref()
            .map(|managed| managed.layout())
            .transpose()?;
        let mut inputs = if image.is_some() {
            Vec::new()
        } else {
            // Scalar version facts need only the real driver and its runtime.
            let mut builder = crate::dist::pkg::ToolchainPackageBuilder::new();
            builder.add_common()?;
            builder.add_executable_and_deps(self.executable.clone(), &environment, &self.cwd)?;
            vec![
                builder
                    .into_native_toolchain()?
                    .mapping
                    .prepare_with_cache(&self.client.toolchain_digests, None)?,
            ]
        };
        let mut command = CommandSpec {
            address_space: crate::build_runtime::AddressSpaceLayout::Inherited,
            umask: 0o022,
            executable: BuildPath::new(self.executable.as_os_str().as_bytes().to_vec())?,
            argv0: crate::compiler::invocation_argv0(self.executable.as_os_str())
                .map(|value| value.as_encoded_bytes().to_vec()),
            stdin: None,
            arguments: self
                .args
                .into_iter()
                .map(|arg| arg.as_encoded_bytes().to_vec())
                .collect(),
            cwd: BuildPath::new(b"/".to_vec())?,
            environment: environment
                .into_iter()
                .map(|(name, value)| {
                    (
                        name.as_encoded_bytes().to_vec(),
                        value.as_encoded_bytes().to_vec(),
                    )
                })
                .collect(),
        };
        let mut outputs = BTreeMap::new();
        let mut destinations = BTreeMap::new();
        let mut scratch = BTreeSet::new();
        let temporary = if self.destination.is_some() {
            Some(tempfile::tempdir()?)
        } else {
            None
        };
        if let Some(directory) = &temporary {
            let mut mapping = MappedTree::new(TreeMetadata::COMPILER_DIRECTORY);
            mapping.add_directory(TreePath::new(b"sccache-probe-output".to_vec())?)?;
            inputs.push(mapping.prepare()?);
            outputs.insert(
                "probe".to_owned(),
                OutputSpec {
                    path: BuildPath::new(b"/sccache-probe-output/probe".to_vec())?,
                    required: true,
                    kind: OutputKind::File,
                },
            );
            destinations.insert("probe".to_owned(), directory.path().join("probe"));
        }
        if self.shape.compile {
            scratch.insert(BuildPath::new(b"/tmp".to_vec())?);
        }
        let directories = TreeMetadata::COMPILER_DIRECTORY;
        let (recipe, mounts) = if let Some(image) = &image {
            let coordinates = crate::dist::PathLayout::default();
            let excluded =
                super::image_mount_exclusions(&scratch, &outputs, [&coordinates, &coordinates])?;
            let (layers, mounts) = image.apply(&mut inputs, &excluded)?;
            (
                TreeRecipe {
                    directories,
                    layers,
                    hardlinks: BTreeSet::new(),
                },
                mounts,
            )
        } else {
            (
                TreeRecipe::union(
                    directories,
                    inputs.iter().map(crate::build_runtime::PreparedTree::id),
                ),
                BTreeMap::new(),
            )
        };
        let root = ExecutionRoot::resolve_prepared(recipe, &inputs)?;
        if let Some(bytes) = stdin {
            let mut mapping = MappedTree::new(TreeMetadata::COMPILER_DIRECTORY);
            let path = TreePath::new(b"probe-stdin".to_vec())?;
            let blob = crate::build_runtime::BlobRef {
                id: ContentId::of(&bytes),
                size: bytes.len() as u64,
            };
            mapping.add_bytes(path, bytes, TreeMetadata::compiler_file(0o644))?;
            let tree = mapping.prepare()?;
            command.stdin = Some(crate::build_runtime::CommandInput {
                tree: tree.id(),
                blob,
            });
            inputs.push(tree);
        }
        let spec = ExecutionSpec {
            platform: self.client.policy.platform,
            root,
            command,
            mounts,
            outputs,
            unkeyed_environment: BTreeSet::from([b"SOURCE_DATE_EPOCH".to_vec()]),
            late_link: None,
            runtime_dependencies: RuntimeDependencies::Static,
            rust_argument_offset: None,
            early_outputs: BTreeSet::new(),
            working_inputs: BTreeSet::new(),
            working_producer: None,
            compiler_result: (!self.shape.compile)
                .then_some(crate::build_runtime::CompilerResultIdentity { semantic }),
            scratch,
        };
        let key = if report {
            activity::record_action_fingerprint(&spec)?.1
        } else {
            spec.action_request()?.action_fingerprint()?.key()?
        };
        let result = self.pool.block_on(Arc::clone(&self.client).execute_action(
            broker::ActionSubmission {
                dependency_resolver: None,
                spec,
                mode: self.mode,
                inputs,
                destinations,
                retained: BTreeSet::new(),
                native_descriptors: self.client.native_descriptors.clone(),
                relocate_split_dwarf: false,
                gcov_delivery: None,
            },
            &self.pool,
        ))?;
        let artifact = if result.output.status.success() {
            temporary
                .as_ref()
                .map(|directory| std::fs::read(directory.path().join("probe")))
                .transpose()?
        } else {
            None
        };
        Ok(ProbeAnswer {
            artifact,
            finished: CompileFinished {
                retcode: result.output.status.code(),
                signal: result.output.status.signal(),
                stdout: result.output.stdout,
                stderr: result.output.stderr,
                native: vec![NativeCompileReport {
                    key,
                    source: result.source,
                    mode: self.mode,
                    stage: NativeStage::Command,
                    successful: result.output.status.success(),
                    duration: started.elapsed(),
                }],
                ..CompileFinished::default()
            },
        })
    }
}

#[test]
fn driver_facts_and_caller_queries_have_distinct_scopes() {
    let args = |values: &[&str]| values.iter().map(OsString::from).collect::<Vec<_>>();
    let shape = |values: &[&str]| query_shape(CCompilerKind::Gcc, &args(values));
    assert!(shape(&["-dumpmachine"]).unwrap().scalar);
    assert!(shape(&["-Q", "--help=target"]).unwrap().compiler_fact);
    assert!(shape(&["-E", "-P", "-x", "c", "/dev/null"]).unwrap().closed);
    assert!(shape(&["-dumpversion", "-m32"]).unwrap().compiler_fact);
    assert!(!shape(&["-print-prog-name=ld"]).unwrap().compiler_fact);
    assert!(
        shape(&["-dumpmachine", "-march=native"])
            .unwrap()
            .native_cpu
    );
    assert!(shape(&["-E", "-dM", "-x", "c", "-"]).unwrap().stdin);
    assert!(
        shape(&[
            "-Werror",
            "-Werror=incompatible-pointer-types",
            "-c",
            "-x",
            "c",
            "/dev/null",
            "-o",
            "a.o"
        ])
        .unwrap()
        .compile
    );
    assert!(shape(&["-c", "real.c", "-o", "a.o"]).is_none());
    assert!(shape(&["-fsyntax-only", "-I", "headers", "feature.c"]).is_some());
    assert!(shape(&["-c", "feature.c", "-o", "/dev/null"]).is_some());
    assert!(shape(&["-c", "-x", "c", "-", "-o", "feature.o"]).is_some());
    assert!(shape(&["-E", "-I", "headers", "feature.c"]).is_some());

    assert!(shape(&["-c", "-x", "c", "/dev/null", "-MF", "dep", "-o", "a.o"]).is_none());
    assert!(
        shape(&["-E", "-dM", "-x", "c", "/dev/null"])
            .unwrap()
            .closed
    );
    assert!(!shape(&["-E", "-I", "headers", "probe.c"]).unwrap().closed);
    assert!(shape(&["-E", "-MD", "probe.c"]).is_none());
    assert!(shape(&["-E", "-o", "probe.i", "probe.c"]).is_none());
    assert_eq!(
        closed_environment(&[("PATH".into(), "/arbitrary/worktree/bin".into())]),
        closed_environment(&[
            ("PATH".into(), "/other/bin".into()),
            ("CARGO_MANIFEST_DIR".into(), "/other".into())
        ])
    );
}

#[test]
fn probe_results_replay_to_independent_destinations_and_retain_failures() -> Result<()> {
    use crate::compiler::probe_memo::ProbeMemo;
    use std::cell::Cell;
    let directory = tempfile::tempdir()?;
    let memo = ProbeMemo::default();
    let calls = Cell::new(0);
    let mut previous = None;
    for name in ["first.o", "second.o"] {
        let mut args = ["-c", "-x", "c", "/dev/null", "-o", name]
            .map(OsString::from)
            .to_vec();
        let destination = normalize_destination(&mut args, directory.path())
            .ok_or_else(|| anyhow::anyhow!("missing probe destination"))?;
        if let Some(previous) = &previous {
            assert_eq!(previous, &args);
        }
        previous = Some(args);
        let (answer, hit) = memo.memo_immutable_value(
            [1; 32],
            false,
            || {
                calls.set(calls.get() + 1);
                Ok(ProbeAnswer {
                    finished: CompileFinished {
                        retcode: Some(0),
                        ..CompileFinished::default()
                    },
                    artifact: Some(b"object bytes".to_vec()),
                })
            },
            |answer| answer.finished.retcode.is_some(),
        )?;
        assert_eq!(hit, name == "second.o");
        let bytes = answer
            .artifact
            .ok_or_else(|| anyhow::anyhow!("missing replayed object"))?;
        deliver_probe(&bytes, &destination)?;
        assert_eq!(std::fs::read(destination)?, b"object bytes");
    }
    assert_eq!(calls.get(), 1);
    for _ in 0..2 {
        let (answer, _) = memo.memo_immutable_value(
            [2; 32],
            false,
            || {
                calls.set(calls.get() + 1);
                Ok(ProbeAnswer {
                    finished: CompileFinished {
                        retcode: Some(1),
                        stderr: b"unsupported option".to_vec(),
                        ..CompileFinished::default()
                    },
                    artifact: None,
                })
            },
            |answer| answer.finished.retcode.is_some(),
        )?;
        assert_eq!(answer.finished.retcode, Some(1));
        assert_eq!(answer.finished.stderr, b"unsupported option");
        assert!(answer.artifact.is_none());
    }
    assert_eq!(calls.get(), 2);
    Ok(())
}
