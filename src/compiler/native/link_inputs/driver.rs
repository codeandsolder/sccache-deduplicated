//! Expand a captured rustc invocation through the real compiler driver's
//! non-executing -### mode. It is not safe to guess GCC's startup objects,
//! multilib directory, or selected linker from the Rust target triple.
use std::{
    collections::{BTreeMap, BTreeSet},
    ffi::{OsStr, OsString},
    os::unix::ffi::{OsStrExt, OsStringExt},
    path::{Path, PathBuf},
    process::Command,
};

use anyhow::{Context, Result, ensure};

use super::{LinkInputs, closure, compile::CompileGraph};
use crate::compiler::discovery::{self, DiscoveryPaths};
#[cfg(test)]
use crate::compiler::driver_plan::DriverCommand;
use crate::compiler::driver_plan::{dry_commands, query_driver};
use crate::compiler::driver_transcript::collect_environment;
use crate::compiler::native::link_capture::CapturedInvocation;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum PluginLoader {
    Bfd,
    Gold,
    Ignored,
    Deferred,
}

impl PluginLoader {
    fn from_version(version: &[u8]) -> Self {
        if version.starts_with(b"GNU ld") {
            Self::Bfd
        } else if version.starts_with(b"GNU gold") {
            Self::Gold
        } else if lld_version(version) {
            Self::Ignored
        } else {
            Self::Deferred
        }
    }
}

/// LLVM permits arbitrary vendor branding before the LLD version
/// marker. Distribution builds must not lose the ELF backend contract.
fn lld_version(version: &[u8]) -> bool {
    let line = version
        .split(|byte| *byte == b'\n')
        .next()
        .unwrap_or_default();
    let mut tokens = line
        .split(u8::is_ascii_whitespace)
        .filter(|token| !token.is_empty());
    while let Some(token) = tokens.next() {
        if token == b"LLD" {
            return tokens
                .next()
                .is_some_and(|number| number.first().is_some_and(u8::is_ascii_digit));
        }
    }
    false
}

#[test]
fn vendor_lld_preserves_link_backend_contract() {
    for version in [
        b"LLD 23.1.4 (compatible with GNU linkers)".as_slice(),
        b"Ubuntu LLD 18.1.3 (compatible with GNU linkers)",
        b"Debian LLVM Project LLD 20.1.2 (compatible with GNU linkers)",
    ] {
        assert!(PluginLoader::from_version(version) == PluginLoader::Ignored);
    }
    for version in [
        b"GNU ld (GNU Binutils) 2.45".as_slice(),
        b"mold 2.42.1",
        b"not LLD version",
    ] {
        assert!(!lld_version(version));
    }
}

pub(super) struct DriverPlan {
    pub executable: PathBuf,
    pub arguments: Vec<OsString>,
    pub links: bool,
    pub linker: Option<PathBuf>,
    pub plugin_loader: PluginLoader,
    pub native_elf_linker: bool,
    pub opaque_driver: bool,
    pub tools: BTreeSet<PathBuf>,
    pub gcc_lto: Option<GccLtoPlan>,
    pub search: closure::LinkerSearch,
    pub response_files: BTreeSet<PathBuf>,
    pub compilation: CompileGraph,
    pub discovery: DiscoveryPaths,
}

#[cfg(test)]
fn dry_link_command(stderr: &[u8]) -> Result<DriverCommand> {
    dry_commands(stderr)?
        .0
        .context("driver dry run did not identify one linker command")
}

// Translate absolute paths and attached path operands for the actual driver
// query. Leave linker option payloads intact: the dry run only forwards
// them and does not execute the linker.
fn translate_argument(
    arg: &OsStr,
    translate: &impl Fn(&Path) -> Result<PathBuf>,
) -> Result<OsString> {
    let bytes = arg.as_bytes();
    if bytes.starts_with(b"/") {
        return Ok(translate(Path::new(arg))?.into_os_string());
    }
    for prefix in [
        b"-B".as_slice(),
        b"-L",
        b"--sysroot=",
        b"--gcc-toolchain=",
        b"-specs=",
        b"--specs=",
        b"-plugin=",
        b"--plugin=",
        b"-plugin-opt=",
        b"--plugin-opt=",
    ] {
        if let Some(path) = bytes
            .strip_prefix(prefix)
            .filter(|path| path.starts_with(b"/"))
        {
            let path = translate(Path::new(OsStr::from_bytes(path)))?;
            return Ok(OsString::from_vec(
                [prefix, path.as_os_str().as_bytes()].concat(),
            ));
        }
    }
    Ok(arg.to_owned())
}

pub(super) fn driver_search_arguments(args: &[OsString]) -> Vec<OsString> {
    let mut result = Vec::new();
    let mut pending = false;
    for arg in args {
        let bytes = arg.as_bytes();
        if pending {
            result.push(arg.clone());
            pending = false;
        } else if matches!(
            bytes,
            b"-B"
                | b"--sysroot"
                | b"-isysroot"
                | b"--gcc-toolchain"
                | b"--target"
                | b"-target"
                | b"-specs"
                | b"--specs"
        ) {
            result.push(arg.clone());
            pending = true;
        } else if [
            b"-B".as_slice(),
            b"--sysroot=",
            b"-isysroot",
            b"--gcc-toolchain=",
            b"-specs=",
            b"--specs=",
            b"--target=",
            b"-fuse-ld=",
            b"-m",
        ]
        .iter()
        .any(|prefix| bytes.starts_with(prefix))
        {
            result.push(arg.clone());
        }
    }
    result
}

/// Use the same typed environment mapping in both directions. Unknown
/// values are literal data; path lists preserve empty and relative entries.
pub(super) fn map_environment_value(
    name: &OsStr,
    value: &OsStr,
    map: &impl Fn(&Path) -> Result<PathBuf>,
) -> Result<OsString> {
    let map_path = |path: PathBuf| {
        if path.is_absolute() {
            let mut mapped = map(&path)?;
            // GCC_EXEC_PREFIX is concatenated with program names. Preserve
            // the trailing separator across a canonical root mapping.
            if path.as_os_str().as_bytes().ends_with(b"/")
                && !mapped.as_os_str().as_bytes().ends_with(b"/")
            {
                mapped.as_mut_os_string().push("/");
            }
            Ok(mapped)
        } else {
            Ok(path)
        }
    };
    match name.to_str() {
        Some(
            "PATH" | "COMPILER_PATH" | "LIBRARY_PATH" | "LD_LIBRARY_PATH" | "LD_RUN_PATH" | "CPATH"
            | "C_INCLUDE_PATH" | "CPLUS_INCLUDE_PATH" | "OBJC_INCLUDE_PATH",
        ) => {
            let paths = std::env::split_paths(value)
                .map(map_path)
                .collect::<Result<Vec<_>>>()?;
            Ok(std::env::join_paths(paths)?)
        }
        Some("LIB") => {
            let paths = value
                .as_bytes()
                .split(|byte| *byte == b';')
                .map(|path| map_path(PathBuf::from(OsStr::from_bytes(path))))
                .collect::<Result<Vec<_>>>()?;
            Ok(OsString::from_vec(
                paths
                    .iter()
                    .map(|path| path.as_os_str().as_bytes())
                    .collect::<Vec<_>>()
                    .join(&b';'),
            ))
        }
        Some(
            "GCC_EXEC_PREFIX" | "STAGING_DIR" | "SDKROOT" | "HOME" | "XDG_CONFIG_HOME"
            | "XDG_DATA_HOME" | "COMPILER_RT_PATH",
        ) => Ok(map_path(PathBuf::from(value))?.into_os_string()),
        _ => Ok(value.to_owned()),
    }
}

pub(super) fn environment(
    input: &LinkInputs,
    capture: &CapturedInvocation,
) -> Result<BTreeMap<OsString, OsString>> {
    capture
        .environment
        .iter()
        .map(|(name, value)| {
            Ok((
                name.clone(),
                map_environment_value(name, value, &|path| input.physical(path))?,
            ))
        })
        .collect()
}

pub(super) fn locate(
    name: &OsStr,
    cwd: &Path,
    environment: &BTreeMap<OsString, OsString>,
    input: &LinkInputs,
) -> Result<PathBuf> {
    let path = Path::new(name);
    if path.is_absolute() {
        return input.physical(path);
    }
    if path.components().count() > 1 {
        return Ok(cwd.join(path));
    }
    which::which_in(path, environment.get(OsStr::new("PATH")), cwd)
        .with_context(|| format!("captured linker tool {} unavailable", path.display()))
}

fn expand_capture(
    input: &LinkInputs,
    capture: &CapturedInvocation,
    syntax: closure::ResponseSyntax,
) -> Result<(Vec<OsString>, BTreeSet<PathBuf>)> {
    let mut response_data = BTreeMap::<PathBuf, &[u8]>::new();
    for (index, bytes) in &capture.responses {
        let arg = capture
            .arguments
            .get(*index)
            .context("response capture index out of bounds")?;
        let path = arg
            .as_bytes()
            .strip_prefix(b"@")
            .context("response capture argument mismatch")?;
        let logical = capture.cwd.join(OsStr::from_bytes(path));
        let resolved = capture.existing_paths.get(&logical).cloned();
        for path in std::iter::once(logical).chain(resolved) {
            if let Some(previous) = response_data.insert(path, bytes.as_slice()) {
                ensure!(previous == bytes, "linker response changed during capture");
            }
        }
    }
    let (expanded, response_files) =
        closure::expand_response(&capture.arguments, syntax, |path| {
            let logical = capture.cwd.join(path);
            let resolved = capture.existing_paths.get(&logical).unwrap_or(&logical);
            if let Some(bytes) = response_data
                .get(&logical)
                .or_else(|| response_data.get(resolved))
            {
                Ok(closure::ResponseSource::Captured(bytes))
            } else {
                Ok(closure::ResponseSource::File(input.physical(&logical)?))
            }
        })?;
    let response_files = response_files
        .into_iter()
        .map(|path| capture.cwd.join(path))
        .collect();

    Ok((expanded, response_files))
}

struct ResolvedDriver {
    linker: Option<PathBuf>,
    arguments: Vec<OsString>,
    tools: BTreeSet<PathBuf>,
    gcc_lto: Option<GccLtoPlan>,
    compilation: CompileGraph,
    discovery: DiscoveryPaths,
}

/// A collect2 dry run identifies the wrapper, but not the compiler and
/// assembler it will launch after the linker plugin claims an IR object.
pub(super) struct GccLtoPlan {
    driver: OsString,
    wrapper: OsString,
    search_arguments: Vec<OsString>,
    collect_environment: BTreeMap<OsString, OsString>,
}

impl GccLtoPlan {
    fn discover(
        command: &[OsString],
        collect_environment: &BTreeMap<OsString, OsString>,
        driver_arguments: &[OsString],
    ) -> Option<Self> {
        // With the ordinary GCC plugin the wrapper may run even when the
        // link command has no -flto: the inputs themselves carry the IR.
        if !command.iter().any(|arg| {
            arg == "-plugin"
                || arg.as_bytes().starts_with(b"-plugin=")
                || arg.as_bytes().starts_with(b"-flto")
        }) {
            return None;
        }
        Some(Self {
            driver: collect_environment
                .get(OsStr::new("COLLECT_GCC"))
                .filter(|value| !value.is_empty())?
                .clone(),
            wrapper: collect_environment
                .get(OsStr::new("COLLECT_LTO_WRAPPER"))
                .filter(|value| !value.is_empty())?
                .clone(),
            search_arguments: driver_search_arguments(driver_arguments),
            collect_environment: collect_environment.clone(),
        })
    }

    pub(super) fn extend_tools(
        &self,
        input: &LinkInputs,
        cwd: &Path,
        environment: &BTreeMap<OsString, OsString>,
        tools: &mut BTreeSet<PathBuf>,
    ) -> Result<DiscoveryPaths> {
        // Query the actual driver's LTRANS stages, not distribution-specific
        // sibling paths or the host's default assembler. No IR is compiled.
        let private = tempfile::Builder::new()
            .prefix("sccache-gcc-lto-plan-")
            .tempdir()?;
        let mut arguments = self.search_arguments.clone();
        arguments.extend(["-x", "lto", "-c", "-fltrans", "/dev/null", "-o"].map(OsString::from));
        arguments.push(private.path().join("ltrans.o").into_os_string());
        let mut environment = environment.clone();
        environment.extend(self.collect_environment.clone());
        environment.remove(OsStr::new("COLLECT_GCC_OPTIONS"));
        let driver = locate(&self.driver, cwd, &environment, input)?;
        let wrapper = locate(&self.wrapper, cwd, &environment, input)?;
        let (output, discovery) =
            query_driver(&driver, &arguments, cwd, &environment, private.path())?;
        let (link, stages) = dry_commands(&output.stderr)?;
        ensure!(link.is_none(), "GCC LTRANS plan contains a linker stage");
        tools.extend([driver, wrapper]);
        for (program, _) in stages {
            tools.insert(locate(program.as_os_str(), cwd, &environment, input)?);
        }

        // Parallel LTRANS (including -flto=auto and object-supplied LTO
        // options) invokes make. Older GCC releases also use touch and mv
        // in generated recipes. Preserve the host's optional availability.
        let make = environment
            .get(OsStr::new("MAKE"))
            .map(|value| super::super::super::response_files::gnu_response_words(value.as_bytes()))
            .transpose()?;
        let make = make
            .as_ref()
            .and_then(|words| words.first())
            .map_or_else(|| OsStr::new("make"), OsString::as_os_str);
        if let Ok(make) = locate(make, cwd, &environment, input)
            && make.is_file()
        {
            tools.insert(make);
            for name in ["/bin/sh", "touch", "mv"] {
                if let Ok(path) = locate(OsStr::new(name), cwd, &environment, input)
                    && path.is_file()
                {
                    tools.insert(path);
                }
            }
        }
        Ok(discovery)
    }
}

/// GCC's driver and collect2 have different executable search algorithms.
/// In particular a multiarch driver can report TARGET-ld while collect2
/// executes the unqualified ld alias. Query the actual selected collect2
/// with its driver-provided search environment and selection switches.
fn collect2_linker(
    program: &Path,
    command: &[OsString],
    collect_environment: &BTreeMap<OsString, OsString>,
    cwd: &Path,
    environment: &BTreeMap<OsString, OsString>,
    private: &Path,
) -> Result<PathBuf> {
    let mut query_env = environment.clone();
    // Do not carry output naming or -save-temps from COLLECT_GCC_OPTIONS
    // into the probe. Selection is controlled by COMPILER_PATH, PATH and
    // the collect2 arguments, not the driver's output name.
    query_env.remove(OsStr::new("COLLECT_GCC_OPTIONS"));
    query_env.extend(collect_environment.clone());
    let mut selection = Vec::new();
    let mut args = command.iter();
    while let Some(arg) = args.next() {
        if arg == "-plugin" {
            selection.push(arg.clone());
            selection.push(
                args.next()
                    .context("missing collect2 plugin operand")?
                    .clone(),
            );
        } else if arg.as_bytes().starts_with(b"-fuse-ld=")
            || arg.as_bytes().starts_with(b"-fno-lto")
        {
            selection.push(arg.clone());
        }
    }
    // --version exits without producing a linked artifact. The output path
    // and all temporary files belong to this isolated discovery directory.
    discovery::selected_child_executable(program, &selection, cwd, &query_env, private)
}

#[derive(Clone, Copy)]
enum DriverMode<'a> {
    CapturedLink {
        generated: &'a BTreeSet<PathBuf>,
        logical_cwd: &'a Path,
    },
    Direct {
        stdin: Option<&'a [u8]>,
    },
}

/// A print-only driver needs the names and existence of generated operands,
/// not a copy of the compiler's transient codegen data. Keep scratch out of
/// both the immutable closure and the final argument namespace.
#[derive(Default)]
struct DriverProbeOperands {
    scratch: Option<tempfile::TempDir>,
    original: BTreeMap<PathBuf, PathBuf>,
}

impl DriverProbeOperands {
    fn prepare(
        &mut self,
        input: &LinkInputs,
        args: &[OsString],
        mode: DriverMode<'_>,
    ) -> Result<Vec<OsString>> {
        args.iter()
            .map(|arg| {
                if let DriverMode::CapturedLink {
                    generated,
                    logical_cwd,
                } = mode
                    && !arg.as_bytes().starts_with(b"-")
                    && generated.contains(&logical_cwd.join(arg))
                {
                    return self.placeholder(logical_cwd.join(arg));
                }
                translate_argument(arg, &|path| input.physical(path))
            })
            .collect()
    }

    fn placeholder(&mut self, logical: PathBuf) -> Result<OsString> {
        if self.scratch.is_none() {
            self.scratch = Some(
                tempfile::Builder::new()
                    .prefix("sccache-driver-generated-")
                    .tempdir()?,
            );
        }
        let root = self
            .scratch
            .as_ref()
            .context("missing driver scratch")?
            .path()
            .canonicalize()?;
        let directory = root.join(self.original.len().to_string());
        std::fs::create_dir(&directory)?;
        let placeholder = directory.join(logical.file_name().context("generated input basename")?);
        std::fs::File::create(&placeholder)?;
        self.original.insert(placeholder.clone(), logical);
        Ok(placeholder.into_os_string())
    }

    fn verify(&self, discovery: &mut DiscoveryPaths) -> Result<()> {
        if let Some(scratch) = &self.scratch {
            let root = scratch.path().canonicalize()?;
            ensure!(
                !discovery
                    .opened_files
                    .iter()
                    .any(|path| path.starts_with(&root)
                        || path
                            .canonicalize()
                            .is_ok_and(|path| path.starts_with(&root))),
                "driver planning query reads generated input contents"
            );
            discovery.exclude_scratch(scratch.path());
        }
        Ok(())
    }

    fn logical(&self, input: &LinkInputs, path: &Path) -> Result<PathBuf> {
        if let Some(logical) = self.original.get(path) {
            return Ok(logical.clone());
        }
        Ok(PathBuf::from(
            input
                .transformer
                .logical_absolute_path(path)
                .context("driver path has no native mapping")?,
        ))
    }
}

fn resolve_driver(
    input: &LinkInputs,
    flavor: &str,
    executable: &Path,
    cwd: &Path,
    environment: &BTreeMap<OsString, OsString>,
    expanded: Vec<OsString>,
    mode: DriverMode<'_>,
) -> Result<ResolvedDriver> {
    let mut tools = BTreeSet::new();
    let mut compilation = CompileGraph::default();
    let mut discovery = DiscoveryPaths::default();
    let mut gcc_lto = None;
    let (linker, arguments) = if flavor.ends_with("-cc") {
        let driver = executable;
        tools.insert(driver.to_owned());
        let mut operands = DriverProbeOperands::default();
        let arguments = operands.prepare(input, &expanded, mode)?;
        let private = tempfile::Builder::new()
            .prefix("sccache-driver-plan-")
            .tempdir()?;
        let output;
        (output, discovery) = query_driver(driver, &arguments, cwd, environment, private.path())?;
        operands.verify(&mut discovery)?;
        let (link, stages) = dry_commands(&output.stderr)?;
        if let DriverMode::Direct { stdin } = mode {
            let stages = stages
                .into_iter()
                .map(|(program, arguments)| {
                    Ok((
                        locate(program.as_os_str(), cwd, environment, input)?,
                        arguments,
                    ))
                })
                .collect::<Result<Vec<_>>>()?;
            compilation = CompileGraph::discover(
                driver,
                &stages,
                &arguments,
                cwd,
                environment,
                private.path(),
                stdin,
            )?;
        } else {
            ensure!(
                stages.is_empty(),
                "captured link driver unexpectedly contains compilation stages"
            );
        }
        let Some((program, command)) = link else {
            ensure!(
                matches!(mode, DriverMode::Direct { .. }),
                "captured link driver did not identify a linker"
            );
            tools.extend(compilation.tools.iter().cloned());
            return Ok(ResolvedDriver {
                linker: None,
                arguments: Vec::new(),
                tools,
                gcc_lto,
                compilation,
                discovery,
            });
        };
        let program = locate(program.as_os_str(), cwd, environment, input)?;
        tools.insert(program.clone());
        let linker = if program.file_name() == Some(OsStr::new("collect2")) {
            let collect_environment = collect_environment(&output.stderr)?;
            gcc_lto = GccLtoPlan::discover(&command, &collect_environment, &arguments);
            collect2_linker(
                &program,
                &command,
                &collect_environment,
                cwd,
                environment,
                private.path(),
            )?
        } else {
            program
        };
        let logical = |path: &Path| operands.logical(input, path);
        let arguments = command
            .iter()
            .map(|arg| translate_argument(arg, &logical))
            .collect::<Result<Vec<_>>>()?;
        (linker, arguments)
    } else {
        (executable.to_owned(), expanded)
    };
    tools.insert(linker.clone());

    tools.extend(compilation.tools.iter().cloned());
    Ok(ResolvedDriver {
        linker: Some(linker),
        arguments,
        tools,
        gcc_lto,
        compilation,
        discovery,
    })
}

fn coff_linker(flavor: &str, program: &Path, arguments: &[OsString]) -> bool {
    if let Some(selector) = arguments.get(..2).filter(|pair| pair[0] == "-flavor") {
        return selector[1] == "link";
    }
    flavor == "msvc"
        || flavor == "msvc-lld"
        || program.file_name().is_some_and(|name| {
            let name = name.as_bytes();
            name.eq_ignore_ascii_case(b"lld-link") || name.eq_ignore_ascii_case(b"link.exe")
        })
}

fn coff_library_path(capture: &CapturedInvocation) -> Vec<PathBuf> {
    capture
        .environment
        .get(OsStr::new("LIB"))
        .map_or_else(Vec::new, |value| {
            value
                .as_bytes()
                .split(|byte| *byte == b';')
                .filter(|path| !path.is_empty())
                .map(|path| PathBuf::from(OsStr::from_bytes(path)))
                .collect()
        })
}

pub(super) fn native_arch(arch: &str) -> bool {
    arch == std::env::consts::ARCH
        || (matches!(arch, "x86" | "i386" | "i486" | "i586" | "i686")
            && std::env::consts::ARCH == "x86_64")
}

impl DriverPlan {
    pub(super) fn discover(
        input: &LinkInputs,
        capture: &CapturedInvocation,
        generated: &BTreeSet<PathBuf>,
    ) -> Result<Self> {
        let target = input
            .rust_target
            .as_ref()
            .context("missing prepared Rust linker target")?;
        let linker_name = target.name.as_os_str();
        let flavor = target.flavor.as_str();
        let environment = environment(input, capture)?;
        let cwd = input.physical(&capture.cwd)?;
        let coff = coff_linker(flavor, Path::new(linker_name), &capture.arguments);
        let syntax = closure::ResponseSyntax::for_linker(coff, &capture.arguments)?;
        let (expanded, response_files) = expand_capture(input, capture, syntax)?;
        Self::from_driver(
            input,
            capture,
            (linker_name, flavor),
            (cwd, environment),
            (expanded, response_files),
            target.native,
            DriverMode::CapturedLink {
                generated,
                logical_cwd: &capture.cwd,
            },
        )
    }

    pub(super) fn discover_direct(
        input: &LinkInputs,
        capture: &CapturedInvocation,
        stdin: Option<&[u8]>,
    ) -> Result<Self> {
        let environment = environment(input, capture)?;
        let cwd = input.physical(&capture.cwd)?;
        let (expanded, response_files) =
            expand_capture(input, capture, closure::ResponseSyntax::Gnu)?;
        let mut query = Command::new(&input.compiler);
        let target = query
            .current_dir(&cwd)
            .env_clear()
            .envs(&environment)
            .args(driver_search_arguments(&expanded))
            .arg("-dumpmachine")
            .output()?;
        ensure!(target.status.success(), "query C link target");
        let target = std::str::from_utf8(&target.stdout)?.trim();
        let native =
            target.contains("linux") && native_arch(target.split('-').next().unwrap_or(""));
        Self::from_driver(
            input,
            capture,
            (input.compiler.as_os_str(), "gnu-cc"),
            (cwd, environment),
            (expanded, response_files),
            native,
            DriverMode::Direct { stdin },
        )
    }

    fn from_driver(
        input: &LinkInputs,
        capture: &CapturedInvocation,
        (linker_name, flavor): (&OsStr, &str),
        (cwd, environment): (PathBuf, BTreeMap<OsString, OsString>),
        (expanded, response_files): (Vec<OsString>, BTreeSet<PathBuf>),
        native: bool,
        mode: DriverMode<'_>,
    ) -> Result<Self> {
        let opaque_driver =
            super::super::super::c_driver_environment::opaque_driver_extension(&expanded);
        let executable = locate(linker_name, &cwd, &environment, input)?;
        let ResolvedDriver {
            linker,
            arguments,
            tools,
            gcc_lto,
            compilation,
            discovery,
        } = resolve_driver(
            input,
            flavor,
            &executable,
            &cwd,
            &environment,
            expanded,
            mode,
        )?;
        let Some(linker) = linker else {
            return Ok(Self {
                executable,
                arguments,
                links: false,
                linker: None,
                plugin_loader: PluginLoader::Deferred,
                native_elf_linker: false,
                opaque_driver,
                tools,
                gcc_lto,
                search: closure::LinkerSearch::default(),
                response_files,
                compilation,
                discovery,
            });
        };
        let mut query = Command::new(&linker);
        query.current_dir(&cwd).env_clear().envs(&environment);
        // rust-lld is the generic multiplexer. Preserve the captured
        // -flavor selector when asking it for version information.
        if let Some(index) = arguments.iter().position(|arg| arg == "-flavor") {
            query
                .arg("-flavor")
                .arg(arguments.get(index + 1).context("missing LLD flavor")?);
        }
        let version = query.arg("--version").output()?;
        ensure!(
            version.status.success(),
            "query selected linker version: {}",
            String::from_utf8_lossy(&version.stderr)
        );
        let bfd = version.stdout.starts_with(b"GNU ld");
        let plugin_loader = PluginLoader::from_version(&version.stdout);
        let (default_search, output_format) = if bfd {
            gnu_linker_defaults(&linker, &arguments, input, &cwd, &environment)?
        } else {
            // ELF lld uses the explicit search paths supplied by its driver.
            (Vec::new(), None)
        };
        let coff = coff_linker(flavor, &linker, &arguments);
        let information = if coff {
            closure::InformationOptions::Unknown
        } else {
            match plugin_loader {
                PluginLoader::Bfd => closure::InformationOptions::Bfd,
                PluginLoader::Gold => closure::InformationOptions::Gold,
                PluginLoader::Ignored => closure::InformationOptions::Lld,
                PluginLoader::Deferred => closure::InformationOptions::Unknown,
            }
        };
        Ok(Self {
            executable,
            arguments,
            links: true,
            linker: Some(linker),
            plugin_loader,
            native_elf_linker: native && !coff && (bfd || plugin_loader == PluginLoader::Ignored),
            opaque_driver,
            tools,
            gcc_lto,
            search: closure::LinkerSearch {
                default_paths: default_search,
                output_format,
                bfd,
                information,
                coff,
                coff_library_path: coff_library_path(capture),
                native,
                ld_library_path: capture
                    .environment
                    .get(OsStr::new("LD_LIBRARY_PATH"))
                    .map_or_else(Vec::new, |value| std::env::split_paths(value).collect()),
                ld_run_path: capture
                    .environment
                    .get(OsStr::new("LD_RUN_PATH"))
                    .map_or_else(Vec::new, |value| std::env::split_paths(value).collect()),
            },
            response_files,
            compilation,
            discovery,
        })
    }
}

fn gnu_linker_defaults(
    linker: &Path,
    arguments: &[OsString],
    input: &LinkInputs,
    cwd: &Path,
    environment: &BTreeMap<OsString, OsString>,
) -> Result<(Vec<PathBuf>, Option<closure::BfdOutputFormat>)> {
    // GNU ld's default script reflects the selected emulation and
    // sysroot; neither is necessarily the compiler's host default.
    let mut command = Command::new(linker);
    command
        .current_dir(cwd)
        .env_clear()
        .envs(environment)
        .arg("--verbose");
    let mut args = arguments.iter();
    let mut endian = closure::OutputEndian::Default;
    let mut explicit_format = None;
    let mut custom_script = false;
    while let Some(arg) = args.next() {
        if arg == "-m" || arg == "--emulation" || arg == "--sysroot" {
            let value = args
                .next()
                .context("missing linker emulation/sysroot operand")?;
            command
                .arg(arg)
                .arg(translate_argument(value, &|path| input.physical(path))?);
        } else if arg.as_bytes().starts_with(b"--sysroot=") {
            command.arg(translate_argument(arg, &|path| input.physical(path))?);
        } else if arg.as_bytes().starts_with(b"--emulation=")
            || arg.as_bytes().starts_with(b"-m") && !arg.as_bytes().starts_with(b"-mmap")
        {
            command.arg(arg);
        } else if arg == "-EB" {
            endian = closure::OutputEndian::Big;
            command.arg(arg);
        } else if arg == "-EL" {
            endian = closure::OutputEndian::Little;
            command.arg(arg);
        } else if arg == "--oformat" || arg == "-oformat" {
            explicit_format = Some(args.next().context("missing linker output format")?.clone());
        } else if let Some(value) = arg
            .as_bytes()
            .strip_prefix(b"--oformat=")
            .or_else(|| arg.as_bytes().strip_prefix(b"-oformat="))
        {
            explicit_format = Some(OsString::from_vec(value.to_vec()));
        } else if arg == "--script" || arg == "--default-script" || arg == "-dT" || arg == "-T" {
            custom_script = true;
            args.next().context("missing linker script")?;
        } else if arg.as_bytes().starts_with(b"--script=")
            || arg.as_bytes().starts_with(b"--default-script=")
            || arg.as_bytes().starts_with(b"-dT")
            || (arg.as_bytes().starts_with(b"-T")
                && ![
                    "-Ttext",
                    "-Tdata",
                    "-Tbss",
                    "-Ttext-segment",
                    "-Trodata-segment",
                    "-Tldata-segment",
                ]
                .iter()
                .any(|prefix| arg.as_bytes().starts_with(prefix.as_bytes())))
        {
            custom_script = true;
        }
    }
    let output = command.output()?;
    ensure!(output.status.success(), "query GNU ld search directories");
    let name = if explicit_format.is_some() || custom_script {
        explicit_format
    } else {
        closure::script_output_formats(&output.stdout, endian)?.pop()
    };
    Ok((
        closure::default_search_paths(&output.stdout)?,
        name.map(|name| closure::BfdOutputFormat { name, endian }),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn coff_grammar_follows_the_selected_linker_not_the_host() {
        let selector = ["-flavor", "link"].map(OsString::from);
        assert!(coff_linker("msvc-lld", Path::new("rust-lld"), &[]));
        assert!(coff_linker("gnu-lld", Path::new("rust-lld"), &selector));
        assert!(coff_linker("gnu-cc", Path::new("/usr/bin/lld-link"), &[]));
        assert!(!coff_linker("gnu-lld", Path::new("rust-lld"), &[]));
        assert!(!coff_linker(
            "wasm-lld",
            Path::new("rust-lld"),
            &["-flavor", "wasm"].map(OsString::from)
        ));
    }

    #[test]
    #[ignore = "requires Clang and Linux filesystem tracing"]
    fn clang_driver_plans_worker_generated_objects() -> Result<()> {
        let scratch = tempfile::tempdir()?;
        let cwd = scratch.path().canonicalize()?;
        let clang = which::which("clang")?;
        let environment = std::env::vars_os().collect::<BTreeMap<_, _>>();
        let transformer = crate::dist::PathTransformer::new();
        let input = LinkInputs::new(
            clang.clone(),
            cwd.clone(),
            environment.clone().into_iter().collect(),
            &transformer,
        );
        let object = cwd.join("worker-only/symbols.o");
        let relative = PathBuf::from("worker-only/unit.rcgu.o");
        let args = vec![
            "-o".into(),
            "out".into(),
            object.clone().into_os_string(),
            relative.clone().into_os_string(),
        ];
        let generated = BTreeSet::from([object.clone(), cwd.join(&relative)]);
        let plan = resolve_driver(
            &input,
            "gnu-cc",
            &clang,
            &cwd,
            &environment,
            args.clone(),
            DriverMode::CapturedLink {
                generated: &generated,
                logical_cwd: &cwd,
            },
        )?;
        assert!(plan.linker.is_some());
        assert!(plan.arguments.contains(&object.clone().into_os_string()));
        assert!(
            plan.arguments
                .contains(&cwd.join(&relative).into_os_string())
        );
        assert!(!object.exists());
        assert!(!cwd.join(relative).exists());
        assert!(!cwd.join("out").exists());
        assert!(
            resolve_driver(
                &input,
                "gnu-cc",
                &clang,
                &cwd,
                &environment,
                args,
                DriverMode::CapturedLink {
                    generated: &BTreeSet::new(),
                    logical_cwd: &cwd
                },
            )
            .is_err()
        );
        Ok(())
    }

    #[test]
    fn clang_in_process_annotation_is_not_a_driver_stage() -> Result<()> {
        let (link, stages) = dry_commands(b"clang version 23\n (in-process)\n \"/usr/bin/clang-23\" \"-cc1\" \"-S\" \"source.c\"\n")?;
        assert!(link.is_none());
        assert_eq!(stages.len(), 1);
        assert_eq!(stages[0].0, Path::new("/usr/bin/clang-23"));
        assert_eq!(stages[0].1, ["-cc1", "-S", "source.c"]);
        Ok(())
    }

    #[test]
    fn dry_run_uses_command_not_driver_diagnostics() -> Result<()> {
        let (program, args) = dry_link_command(b"COLLECT_GCC=/usr/bin/cc\nCOLLECT_GCC_OPTIONS='-o' 'a b'\n /usr/lib/gcc/collect2 \"--hash-style=gnu\" -o \"a b\" -L\"/path with spaces\" -lc\n")?;
        assert_eq!(program, Path::new("/usr/lib/gcc/collect2"));
        assert_eq!(
            args,
            [
                "--hash-style=gnu",
                "-o",
                "a b",
                "-L/path with spaces",
                "-lc"
            ]
        );
        Ok(())
    }
}
