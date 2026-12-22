//! Explicit C driver observations. Immutable toolchain facts are ordinary
//! global native actions; caller-dependent observations remain on the client.
//! The supervisor memo is a read-through acceleration of these same answers,
//! not a second distributed cache or a compiler execution admission.
use super::{NativeCompilerClient, broker};
use crate::{
    build_runtime::{
        ActionMode, BuildPath, CommandSpec, ContentId, ExecutionRoot, ExecutionSpec, MappedTree,
        TreeMetadata, TreePath, TreeRecipe,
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
use anyhow::{Context, Result, ensure};
use std::{
    collections::{BTreeMap, BTreeSet},
    ffi::{OsStr, OsString},
    os::unix::{ffi::OsStrExt, process::ExitStatusExt},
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
    syntax_check: bool,
    source_query: bool,
    caller_query: bool,
}

#[expect(
    clippy::too_many_lines,
    reason = "one traversal of the parsed driver grammar determines operands and effects"
)]
fn query_shape(kind: CCompilerKind, args: &[OsString]) -> Option<QueryShape> {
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
        syntax_check: false,
        source_query: false,
        caller_query: false,
    };
    let mut preprocess = false;
    let mut scalar = false;
    let mut scalar_only = true;
    let mut dry_run = false;
    let mut produces_output = false;
    let mut output_count = 0;
    let mut global_safe = true;
    let parsed = ArgsIter::new(args.iter().cloned(), (gcc::ARGS, clang::ARGS))
        .with_double_dashes()
        .collect::<Result<Vec<_>, _>>()
        .ok()?;
    let option = |arg: &Argument<ArgData>| {
        (!matches!(arg, Argument::Raw(_)))
            .then(|| c::driver_query_option(kind, arg.flag_or_raw().as_encoded_bytes()))
            .flatten()
    };
    let ignores_output = driver_query
        && parsed
            .iter()
            .filter_map(option)
            .any(c::DriverQueryOption::ignores_output);
    for arg in parsed {
        let flag = arg.flag_or_raw().as_encoded_bytes();
        let query = option(&arg);
        if query.is_some_and(c::DriverQueryOption::caller_dependent) {
            shape.caller_query = true;
            shape.compiler_fact = false;
        }
        match &arg {
            Argument::Raw(path) if path == "-" => shape.stdin = true,
            Argument::Raw(path) if path == "/dev/null" => {}
            Argument::Raw(_) => shape.closed = false,
            _ => {}
        }
        if c::is_native_codegen_arg(arg.flag_or_raw()) {
            shape.native_cpu = true;
        }
        match flag {
            b"-fsyntax-only" if !matches!(&arg, Argument::Raw(_)) => {
                shape.syntax_check = true;
            }
            b"-E" | b"-M" | b"-MM" if !matches!(&arg, Argument::Raw(_)) => {
                preprocess = true;
            }
            _ if query == Some(c::DriverQueryOption::DryRun) => dry_run = true,
            _ if query == Some(c::DriverQueryOption::Scalar) => scalar = true,
            b"--version" if kind == CCompilerKind::Gcc => scalar = true,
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
            || query.is_some_and(|query| !query.caller_dependent())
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
            || flag.starts_with(b"--target=");
        match arg.get_data() {
            Some(ArgData::StdinInput) => shape.stdin = true,
            Some(ArgData::Output(path)) if !driver_query => {
                output_count += 1;
                produces_output |= path != Path::new("/dev/null");
            }
            Some(ArgData::Output(path))
                if path == Path::new("/dev/null") || path == Path::new("-") => {}
            // Terminal print and dump queries, like dry runs, do not
            // create a requested output. A preprocessing action may do so.
            Some(ArgData::Output(_)) if ignores_output => {}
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
    shape.source_query = !ignores_output && (preprocess || shape.syntax_check);
    if driver_query {
        shape.syntax_check = false;
        if ignores_output && !dry_run {
            shape.stdin = false;
        }
    } else {
        // A query must actually be an information-only invocation. Real
        // code generation always uses the compiler's semantic/action plan:
        // stdin and /dev/null are input/output transports, not compiler
        // stages. In particular an empty translation unit still needs
        // ordinary option qualification and canonical artifact identity.
        if !shape.syntax_check || output_count > 1 || produces_output {
            return None;
        }
    }
    shape.compiler_fact &= global_safe;
    // Clang's no-input -v transcript reports the caller's candidate and
    // selected GCC installations and multilibs, not just its build version.
    // Use the ordinary origin-side memo for metadata-only search queries.
    if kind == CCompilerKind::Clang
        && c::is_version_probe(args)
        && args.iter().any(|arg| arg == "-v")
    {
        shape.compiler_fact = false;
        shape.caller_query = true;
    }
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

/// Native target facts are local to the submitting CPU and immutable compiler
/// generation. A different project can never change that CPU. Explicit driver
/// or loader overrides are separate inputs and must be observed normally.
type NativeTargetEnvironment = (ContentId, Vec<(OsString, OsString)>);

pub(in crate::compiler) fn native_target_environment(
    memo: &crate::compiler::probe_memo::ProbeMemo,
    executable: &Path,
    environment: &[(OsString, OsString)],
) -> Result<Option<NativeTargetEnvironment>> {
    let Some(managed) = memo.managed_environment()? else {
        return Ok(None);
    };
    if !matches!(
        managed.driver(executable),
        Some(
            crate::build_runtime::CompilerDriver::Gcc { .. }
                | crate::build_runtime::CompilerDriver::Clang { .. }
        )
    ) || environment
        .iter()
        .any(|(name, value)| caller_override(name, value))
    {
        return Ok(None);
    }
    let mut effective = closed_environment(&[]);
    // The chosen linker emulation may affect the target state of a link.
    for (name, value) in environment {
        if matches!(name.to_str(), Some("GNUTARGET" | "LDEMULATION")) {
            effective.push((name.clone(), value.clone()));
        }
    }
    Ok(managed
        .compiler_identity(executable)
        .map(|identity| (identity, effective)))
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
        if let Some(kind) = kind
            && let Some(shape) = query_shape(kind, args)
            && shape.closed
            && !shape.syntax_check
            && (shape.compiler_fact || args.iter().any(|arg| arg == "-###"))
            && !args.iter().any(|arg| {
                c::driver_query_option(kind, arg.as_encoded_bytes())
                    == Some(c::DriverQueryOption::Search)
            })
            && !normalized
                .iter()
                .any(|(name, value)| caller_override(name, value))
        {
            *environment = closed_environment(&normalized)
                .into_iter()
                .filter(|(name, _)| name != "SOURCE_DATE_EPOCH")
                .collect();
            return Ok(if shape.scalar {
                managed.compiler_identity(executable)
            } else {
                Some(ContentId(managed.id().0))
            });
        }
    }
    *environment = normalized.into_iter().collect();
    Ok(None)
}

struct RustPlannerRelease {
    installation: crate::server::shared::installations::VerifiedRoot,
    compiler: ContentId,
}

pub struct DriverProbe {
    client: Arc<NativeCompilerClient>,
    executable: PathBuf,
    kind: Option<CCompilerKind>,
    rust_release: Option<RustPlannerRelease>,
    cwd: PathBuf,
    args: Vec<OsString>,
    environment: Vec<(OsString, OsString)>,
    managed: Option<Arc<ManagedEnvironment>>,
    shape: QueryShape,
    mode: ActionMode,
    pool: Handle,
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
        let probe = DriverProbe {
            client: Arc::clone(self),
            executable: executable.to_owned(),
            kind: Some(kind),
            rust_release: None,
            cwd: cwd.to_owned(),
            args: arguments.to_vec(),
            environment: environment
                .iter()
                .map(|(name, value)| (name.clone(), value.clone()))
                .collect(),
            managed: Some(managed),
            shape,
            mode: ActionMode::Reuse,
            pool: Handle::current(),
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

    /// The native Rust planner issues the same closed compiler queries as
    /// any other client. Admit the selected CAS release and use the ordinary
    /// distributed result cache rather than running rustc in every planner.
    fn rust_planner_probe(
        self: &Arc<Self>,
        executable: PathBuf,
        cwd: PathBuf,
        args: Vec<OsString>,
        mut environment: Vec<(OsString, OsString)>,
        mode: ActionMode,
        pool: Handle,
    ) -> Result<Option<DriverProbe>> {
        use crate::server::shared::installations::{VerifiedRoot, compiler_descriptor};
        if environment
            .iter()
            .any(|(name, value)| caller_override(name, value))
            || super::super::rust::planner_query_uses_native_cpu(&args)
        {
            return Ok(None);
        }
        let memo = self.compiler_probes();
        let managed = memo.managed_environment()?;
        let Some(compiler) = compiler_descriptor(&executable, |file| memo.installation(file))?
        else {
            return Ok(None);
        };
        if !matches!(
            compiler.driver,
            crate::build_runtime::CompilerDriver::Rust { .. }
        ) {
            return Ok(None);
        }
        let file = std::fs::File::open(&compiler.root)?;
        let proof = memo
            .installation(&file)?
            .context("missing managed Rust release")?;
        let root = VerifiedRoot::new(compiler.root.clone(), file, proof)?;
        if !super::super::rust::closed_planner_query(&args, &root.proof.index.targets) {
            return Ok(None);
        }
        let implementation = compiler
            .rust
            .as_ref()
            .context("missing admitted Rust implementation identity")?
            .compiler;
        environment.retain(|(name, _)| name == "RUSTC_BOOTSTRAP");
        Ok(Some(DriverProbe {
            client: Arc::clone(self),
            executable,
            kind: None,
            rust_release: Some(RustPlannerRelease {
                installation: root,
                compiler: implementation,
            }),
            cwd,
            shape: QueryShape {
                stdin: args.iter().any(|arg| arg == "-"),
                closed: true,
                compiler_fact: true,
                scalar: true,
                native_cpu: false,
                syntax_check: false,
                source_query: false,
                caller_query: false,
            },
            args,
            environment,
            managed,
            mode,
            pool,
        }))
    }

    /// Recognize indexed drivers before ordinary compiler detection. For an
    /// unmanaged compiler the caller supplies the detected grammar instead.
    #[expect(
        clippy::too_many_arguments,
        reason = "explicit compiler invocation and execution policy"
    )]
    #[expect(
        clippy::too_many_lines,
        reason = "admission policy for both compiler families"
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
        if kind.is_none()
            && executable.file_name() == Some(OsStr::new("rustc"))
            && args
                .iter()
                .any(|arg| arg == "--print" || arg.as_encoded_bytes().starts_with(b"--print="))
        {
            let client = Arc::clone(self);
            let executable = cwd.join(&executable);
            let args = args.to_vec();
            let environment = environment.to_vec();
            let cwd = cwd.clone();
            let mode = cache_control.native_mode()?;
            let runtime = pool.clone();
            if let Some(probe) = crate::compiler::preparation::blocking(pool, move || {
                client.rust_planner_probe(executable, cwd, args, environment, mode, runtime)
            })
            .await??
            {
                return Ok(Some(probe));
            }
        }
        if !args.iter().any(|arg| {
            let flag = arg.as_encoded_bytes();
            matches!(
                flag,
                b"-E"
                    | b"-fsyntax-only"
                    | b"-M"
                    | b"-MM"
                    | b"-###"
                    | b"-v"
                    | b"-V"
                    | b"-version"
                    | b"-qversion"
                    | b"--version"
                    | b"--help"
            ) || [CCompilerKind::Gcc, CCompilerKind::Clang]
                .into_iter()
                .any(|kind| c::driver_query_option(kind, flag).is_some())
        }) {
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
        let Some(shape) = query_shape(kind, args) else {
            return Ok(None);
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
        if shape.syntax_check && shape.native_cpu {
            return Ok(None);
        }
        let args = args.to_vec();
        Ok(Some(DriverProbe {
            client: Arc::clone(self),
            executable,
            kind: Some(kind),
            rust_release: None,
            cwd,
            args,
            environment,
            managed,
            shape,
            mode: cache_control.native_mode()?,
            pool: pool.clone(),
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

    fn run_sync(self, stdin: Option<Vec<u8>>, report: bool) -> Result<CompileFinished> {
        if self.rust_release.is_some() {
            ensure!(
                stdin.as_ref().is_none_or(Vec::is_empty),
                "managed source-free Rust compiler query requires empty stdin"
            );
            return self.run_global(stdin, report);
        }
        let overrides = self.environment.iter().any(|(name, value)| {
            caller_override(name, value) && !(self.shape.scalar && name == "STAGING_DIR")
        });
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
            return self.run_declared(stdin.as_deref(), closed);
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
            && let Some(identity) = self
                .managed
                .as_ref()
                .and_then(|managed| managed.compiler_identity(&self.executable))
        {
            memo.host_facts().run_immutable(&invocation, identity)?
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
    /// original source and declared inputs using the ordinary native compiler
    /// plan. Mutable headers are not immutable toolchain facts.
    #[expect(
        clippy::too_many_lines,
        reason = "source query preparation and native execution use the ordinary compiler plan in one transaction"
    )]
    fn run_declared(mut self, stdin: Option<&[u8]>, closed: bool) -> Result<CompileFinished> {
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
        if self.shape.source_query && (!closed || self.managed.is_none()) {
            let kind = self
                .kind
                .context("missing C compiler family for source query")?;
            let policy = self.managed.as_ref().map(|environment| {
                crate::compiler::source_preprocessing::Policy {
                    executables: crate::compiler::source_preprocessing::Executables::Installed(
                        Arc::clone(environment),
                    ),
                    native_target: None,
                }
            });
            let paths = super::link_inputs::compile::query_source_paths(
                &self.executable,
                &self.args,
                &self.cwd,
                &self.environment.iter().cloned().collect(),
                kind == CCompilerKind::Gcc,
                stdin,
                policy.as_ref(),
            )?;
            for directory in paths.directories {
                if directory.is_dir() {
                    sources.directory(&directory)?;
                }
            }
            for file in paths.files {
                if file != Path::new("/dev/null") && file.is_file() {
                    sources.file(&file, None)?;
                }
            }
        }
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
        let toolchain = if self.managed.is_some() {
            crate::dist::pkg::NativeToolchain {
                mapping: MappedTree::new(TreeMetadata::COMPILER_DIRECTORY),
                search: None,
                coordinates: crate::dist::PathLayout::default(),
            }
        } else {
            crate::compiler::c::CToolchainPackager::probe_toolchain(
                self.kind
                    .context("missing C compiler family for source query")?,
                &command.clone().into_spec()?,
            )?
        };
        let packaging = crate::compiler::NativePackaging::direct_driver(
            sources.into_native_mapping()?,
            toolchain,
            crate::compiler::packaging::DirectDriverStage::Compile,
        );
        let native = super::NativePreparation::new(Arc::clone(&self.client));
        let mut plan = super::CompilerPlan::prepare(
            command,
            &self.cwd,
            (Vec::new(), Vec::new()),
            transformer,
            (packaging, None),
            (
                self.client.policy.platform,
                &ContentId::of(b"native-source-query-v1"),
            ),
            (&self.client.toolchain_digests, Some(&native)),
        )?;
        plan.spec
            .unkeyed_environment
            .insert(b"SOURCE_DATE_EPOCH".to_vec());
        plan.configure_delivery(stdin, false)?;
        let (result, key) = self.pool.block_on(Arc::clone(&self.client).execute(
            plan,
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
        let env = if self.rust_release.is_some() {
            self.environment.clone()
        } else if self.shape.scalar {
            // Scalar driver facts do not consume the source compilation clock.
            closed_environment(&[])
        } else {
            closed_environment(&self.environment)
        };
        let identity = if let Some(release) = &self.rust_release {
            release.compiler
        } else if let Some(managed) = &self.managed {
            if self.shape.scalar {
                managed
                    .compiler_identity(&self.executable)
                    .context("missing admitted driver identity")?
            } else {
                ContentId(managed.id().0)
            }
        } else {
            self.client
                .toolchain_digests
                .file_digest(&self.executable)?
                .id
        };
        // The scalar unmanaged query is a fact of the binary and its
        // invocation name. Its installation/worktree prefix is incidental.
        let name = if self.rust_release.is_some() {
            OsStr::new("/rust/bin/rustc")
        } else if self.managed.is_some() {
            self.executable.as_os_str()
        } else {
            self.executable
                .file_name()
                .unwrap_or(self.executable.as_os_str())
        };
        let key = if self.rust_release.is_some() {
            sccache_binary_codec::encoding().digest(
                b"sccache-global-rust-planner-fact-v2",
                &(identity, &self.args, &env, &stdin),
            )?
        } else {
            sccache_binary_codec::encoding().digest(
                b"sccache-global-c-driver-probe-v5\0",
                &(
                    // Managed scalar facts depend on the admitted compiler, not worker placement.
                    (self.managed.is_none() || !self.shape.scalar)
                        .then_some(self.client.policy.platform),
                    identity,
                    name.as_encoded_bytes(),
                    crate::compiler::invocation_argv0(self.executable.as_os_str()),
                    &self.args,
                    &stdin,
                ),
            )?
        };
        let mode = self.mode;
        let (mut finished, local_hit) = memo.host_facts().memo_immutable_value(
            key,
            mode == ActionMode::Refresh,
            || self.execute_global(env, stdin, ContentId(key), report),
            |result| result.retcode.is_some() && result.signal.is_none(),
        )?;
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
    ) -> Result<CompileFinished> {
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
        let rust = self
            .rust_release
            .as_ref()
            .map(|release| {
                let tree = release.installation.prepare_tree()?;
                let mut skeleton = MappedTree::new(TreeMetadata::COMPILER_DIRECTORY);
                skeleton.add_directory(TreePath::new(b"rust".to_vec())?)?;
                inputs.push(skeleton.prepare()?);
                Ok::<_, anyhow::Error>(tree)
            })
            .transpose()?;
        let mut command = CommandSpec {
            address_space: crate::build_runtime::AddressSpaceLayout::Inherited,
            umask: 0o022,
            executable: BuildPath::new(if rust.is_some() {
                b"/rust/bin/rustc".to_vec()
            } else {
                self.executable.as_os_str().as_bytes().to_vec()
            })?,
            argv0: if rust.is_some() {
                None
            } else {
                crate::compiler::invocation_argv0(self.executable.as_os_str())
                    .map(|value| value.as_encoded_bytes().to_vec())
            },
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
        let outputs = BTreeMap::new();
        let mut scratch = BTreeSet::new();
        if self.shape.syntax_check {
            scratch.insert(BuildPath::new(b"/tmp".to_vec())?);
        }
        let directories = TreeMetadata::COMPILER_DIRECTORY;
        let (recipe, mut mounts) = if let Some(image) = &image {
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
        if let Some(rust) = rust {
            ensure!(
                mounts
                    .insert(BuildPath::new(b"/rust".to_vec())?, rust.id())
                    .is_none(),
                "system image contains a Rust installation"
            );
            inputs.push(rust);
        }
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
            incremental_auxiliary: None,
            rust_argument_offset: None,
            incremental_toolchain: None,
            early_outputs: BTreeSet::new(),
            working_inputs: BTreeSet::new(),
            compiler_result: (!self.shape.syntax_check)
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
                spec,
                mode: self.mode,
                inputs,
                destinations: BTreeMap::new(),
                retained: BTreeSet::new(),
                native_descriptors: self.client.native_descriptors.clone(),
                relocate_split_dwarf: false,
                gcov_delivery: None,
                planned_dep_info: None,
            },
            &self.pool,
        ))?;
        Ok(CompileFinished {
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
        })
    }
}

#[test]
fn driver_facts_and_caller_queries_have_distinct_scopes() {
    let args = |values: &[&str]| values.iter().map(OsString::from).collect::<Vec<_>>();
    let shape = |values: &[&str]| query_shape(CCompilerKind::Gcc, &args(values));
    assert!(shape(&["-dumpmachine"]).unwrap().scalar);
    let verbose = query_shape(CCompilerKind::Clang, &args(&["-v"])).unwrap();
    assert!(verbose.caller_query && !verbose.compiler_fact);
    assert!(
        !query_shape(CCompilerKind::Clang, &args(&["--version"]))
            .unwrap()
            .caller_query
    );
    for flag in [
        "-print-search-dirs",
        "--print-search-dirs",
        "-print-sysroot",
        "--print-sysroot",
        "--print-file-name=libgcc.a",
        "-print-prog-name=ld",
    ] {
        let query = shape(&[flag]).unwrap();
        assert!(query.caller_query && !query.compiler_fact, "{flag}");
        let query = shape(&["-c", "probe.c", "-o", "ignored.o", flag]).unwrap();
        assert!(query.caller_query && !query.syntax_check, "{flag}");
    }
    for flag in [
        "-dumpspecs",
        "--target-help",
        "-help",
        "-fhelp",
        "-fversion",
    ] {
        let query = shape(&[flag]).unwrap();
        assert!(query.compiler_fact && !query.syntax_check, "{flag}");
    }
    assert!(shape(&["-dumpspecs", "-o", "ignored.o", "probe.c"]).is_some());
    assert!(
        !shape(&["-c", "-x", "c", "-", "--print-search-dirs"])
            .unwrap()
            .stdin
    );
    assert!(shape(&["-c", "probe.c", "-o", "--print-search-dirs"]).is_none());
    assert!(shape(&["-c", "--", "--print-search-dirs"]).is_none());
    assert!(shape(&["-c", "probe.c", "--output", "--print-search-dirs"]).is_none());
    assert!(shape(&["-c", "probe.c", "-print-ivar-layout", "-o", "a.o"]).is_none());
    assert!(
        shape(&["--print-file-name", "libgcc.a"])
            .unwrap()
            .caller_query
    );

    assert!(shape(&["-c", "probe.c", "-dumpbase", "a", "-o", "a.o"]).is_none());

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
        .is_none()
    );
    assert!(shape(&["-c", "real.c", "-o", "a.o"]).is_none());
    assert!(shape(&["-c", "-o", "/dev/null", "--", "-fsyntax-only"]).is_none());
    assert!(shape(&["-fsyntax-only", "-I", "headers", "feature.c"]).is_some());
    assert!(shape(&["-c", "feature.c", "-o", "/dev/null"]).is_none());
    assert!(shape(&["-c", "-x", "c", "-", "-o", "feature.o"]).is_none());
    assert!(shape(&["-c", "-x", "c", "-", "-o", "/dev/stdout"]).is_none());
    assert!(shape(&["-S", "-x", "c", "-", "-o", "-"]).is_none());
    assert!(shape(&["-fsyntax-only", "-x", "c", "-", "-o", "/dev/null"]).is_some());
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
