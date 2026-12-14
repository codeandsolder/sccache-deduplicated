//! Expand a captured rustc invocation through the real compiler driver's
//! non-executing -### mode. It is not safe to guess GCC's startup objects,
//! multilib directory, or selected linker from the Rust target triple.
use std::{
    collections::{BTreeMap, BTreeSet},
    ffi::{OsStr, OsString},
    os::unix::ffi::{OsStrExt, OsStringExt},
    path::{Path, PathBuf},
    sync::{Arc, OnceLock},
};

#[cfg(test)]
use std::process::Command;

use anyhow::{Context, Result, ensure};

use super::{LinkInputs, closure, compile::CompileGraph};
use crate::compiler::discovery::{self, DiscoveryPaths};
#[cfg(test)]
use crate::compiler::driver_plan::DriverCommand;
use crate::compiler::driver_plan::{dry_commands, query_driver};
use crate::compiler::driver_transcript::collect_environment;
use crate::compiler::native::link_capture::CapturedInvocation;
use crate::compiler::response_files::{Dialect, GnuQuoteMode, ResponseBudget};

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
        } else if lld_major(version).is_some() {
            Self::Ignored
        } else {
            Self::Deferred
        }
    }

    const fn information(self, coff: bool) -> closure::InformationOptions {
        if coff {
            return closure::InformationOptions::Unknown;
        }
        match self {
            Self::Bfd => closure::InformationOptions::Bfd,
            Self::Gold => closure::InformationOptions::Gold,
            Self::Ignored => closure::InformationOptions::Lld,
            Self::Deferred => closure::InformationOptions::Unknown,
        }
    }
}

/// LLVM permits arbitrary vendor branding before the LLD version
/// marker. Distribution builds must not lose the ELF backend contract.
fn lld_major(version: &[u8]) -> Option<u32> {
    let line = version.split(|byte| *byte == b'\n').next()?;
    let mut tokens = line
        .split(u8::is_ascii_whitespace)
        .filter(|token| !token.is_empty());
    while let Some(token) = tokens.next() {
        if token == b"LLD" {
            let number = tokens.next()?.split(|byte| !byte.is_ascii_digit()).next()?;
            return std::str::from_utf8(number).ok()?.parse().ok();
        }
    }
    None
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
        assert_eq!(lld_major(version), None);
    }
}

#[test]
fn linker_response_dialect_tracks_actual_selected_tool_version() -> Result<()> {
    // Reproduced by asking each installed linker for --help with an
    // intentionally unknown quoted argument. No link needs to execute.
    let arguments = [OsString::from("@args.rsp")];
    for (version, expected) in [
        (
            b"GNU ld (GNU Binutils) 2.47".as_slice(),
            r"--nonexistent-c\d",
        ),
        (b"GNU gold (GNU Binutils 2.47) 1.16", r"--nonexistent-c\d"),
        (
            b"GNU ld (GNU Binutils for Debian) 2.43.1",
            "--nonexistent-cd",
        ),
        (b"GNU gold (GNU Binutils 2.43.1) 1.16", "--nonexistent-cd"),
        (
            b"LLD 23.1.5 (compatible with GNU linkers)",
            "--nonexistent-cd",
        ),
    ] {
        let syntax = linker_response_syntax(version, false, &arguments)?;
        let (expanded, _) = closure::expand_response(
            &arguments,
            Path::new("/captured"),
            syntax,
            &mut ResponseBudget::default(),
            |_| Ok(closure::ResponseSource::Captured(br"'--nonexistent-c\d'")),
        )?;
        assert_eq!(expanded, [OsString::from(expected)]);
    }
    Ok(())
}

#[test]
fn mold_response_dialect_tracks_partial_quoting_transition() -> Result<()> {
    // Upstream v2.40.2 and v2.40.3 response parsers disagree on
    // partially quoted arguments. The Rust rewrite in 3.0 retains
    // the new grammar, including the ten-level nesting ceiling.
    let arguments = [OsString::from("@args.rsp")];
    let input = br#"-L"some/path" "a"b 'c\d'"#;
    for (version, expected) in [
        (
            b"mold 2.40.2 (compatible with GNU ld)".as_slice(),
            vec![r#"-L"some/path""#, "a", "b", "cd"],
        ),
        (
            b"mold 2.40.3 (compatible with GNU ld)",
            vec!["-Lsome/path", "ab", "cd"],
        ),
        (
            b"mold 3.0.0 (compatible with GNU ld)",
            vec!["-Lsome/path", "ab", "cd"],
        ),
    ] {
        let syntax = linker_response_syntax(version, false, &arguments)?;
        let (expanded, _) = closure::expand_response(
            &arguments,
            Path::new("/captured"),
            syntax,
            &mut ResponseBudget::default(),
            |_| Ok(closure::ResponseSource::Captured(input)),
        )?;
        assert_eq!(
            expanded,
            expected.into_iter().map(OsString::from).collect::<Vec<_>>()
        );
    }
    let syntax = linker_response_syntax(b"mold 3.0.0", false, &arguments)?;
    let mut responses = (0..10)
        .map(|index| format!("@{}", index + 1).into_bytes())
        .collect::<Vec<_>>();
    responses.push(b"-lterminal".to_vec());
    let root = Path::new("/captured");
    let source = |path: &Path| -> Result<closure::ResponseSource<'_>> {
        let index = path
            .file_name()
            .and_then(OsStr::to_str)
            .context("response path")?
            .parse::<usize>()?;
        Ok(closure::ResponseSource::Captured(
            responses.get(index).context("response index")?,
        ))
    };
    assert!(
        closure::expand_response(
            &[OsString::from("@0")],
            root,
            syntax,
            &mut ResponseBudget::default(),
            source,
        )
        .is_err()
    );
    let (expanded, _) = closure::expand_response(
        &[OsString::from("@1")],
        root,
        syntax,
        &mut ResponseBudget::default(),
        source,
    )?;
    assert_eq!(expanded, [OsString::from("-lterminal")]);
    Ok(())
}

/// BFD and gold use libiberty from binutils, not the C compiler's
/// bundled copy. The backslash transition first shipped in binutils 2.44.
/// Gold's banner ends with its own version, so inspect its binutils field.
fn binutils_dialect(version: &[u8]) -> Dialect {
    let line = version
        .split(|&byte| byte == b'\n')
        .next()
        .unwrap_or_default();
    let Ok(line) = std::str::from_utf8(line) else {
        return Dialect::GccUnknown;
    };
    let numbers = if line.starts_with("GNU gold") {
        line.split_once('(')
            .and_then(|(_, tail)| tail.split_once(')'))
            .map(|(field, _)| field)
    } else {
        Some(line.rsplit_once(')').map_or(line, |(_, tail)| tail))
    };
    let version = numbers.and_then(|field| {
        field.split_whitespace().rev().find_map(|token| {
            let (major, tail) = token.split_once('.')?;
            let minor = tail
                .split(|character: char| !character.is_ascii_digit())
                .next()?;
            Some((major.parse::<u32>().ok()?, minor.parse::<u32>().ok()?))
        })
    });
    match version {
        Some((major, minor)) if (major, minor) >= (2, 44) => Dialect::GccPosix,
        Some(_) => Dialect::GccLegacy,
        None => Dialect::GccUnknown,
    }
}

fn linker_response_syntax(
    version: &[u8],
    coff: bool,
    arguments: &[OsString],
) -> Result<closure::ResponseSyntax> {
    if let Some(version) = version.strip_prefix(b"mold ") {
        // Upstream v2.40.3 changed partially quoted tokens to join
        // segments. Both older C++ and newer Rust mold limit depth to 10.
        let parsed = std::str::from_utf8(version)
            .ok()
            .and_then(|text| text.split_whitespace().next())
            .and_then(|number| semver::Version::parse(number).ok());
        return Ok(match parsed {
            Some(version) if (version.major, version.minor, version.patch) >= (2, 40, 3) => {
                closure::ResponseSyntax::Mold(GnuQuoteMode::Joined)
            }
            Some(_) => closure::ResponseSyntax::Mold(GnuQuoteMode::Separate),
            None => closure::ResponseSyntax::MoldUnknown,
        });
    }
    match PluginLoader::from_version(version) {
        PluginLoader::Bfd | PluginLoader::Gold => {
            Ok(closure::ResponseSyntax::Dialect(binutils_dialect(version)))
        }
        PluginLoader::Ignored => closure::ResponseSyntax::for_llvm(coff, arguments),
        PluginLoader::Deferred => closure::ResponseSyntax::for_linker(coff, arguments),
    }
}

fn compiler_response_syntax(version: &[u8], arguments: &[OsString]) -> closure::ResponseSyntax {
    let line = version
        .split(|&byte| byte == b'\n')
        .next()
        .unwrap_or_default();
    if line
        .windows(b"clang version".len())
        .any(|part| part == b"clang version")
    {
        return closure::ResponseSyntax::Dialect(Dialect::clang(arguments, false));
    }
    if version
        .windows(b"Free Software Foundation".len())
        .any(|part| part == b"Free Software Foundation")
    {
        let text = std::str::from_utf8(line).ok();
        let major = text.and_then(|text| {
            text.rsplit_once(')')
                .map_or(text, |(_, tail)| tail)
                .split_whitespace()
                .find(|token| token.as_bytes().first().is_some_and(u8::is_ascii_digit))
        });
        return closure::ResponseSyntax::Dialect(Dialect::gcc(major));
    }
    closure::ResponseSyntax::Gnu
}

fn has_response_files(arguments: &[OsString]) -> bool {
    arguments.iter().any(|argument| {
        let bytes = argument.as_bytes();
        bytes.starts_with(b"@") && bytes.len() > 1
    })
}

/// Read-only tool information has the same verified observation contract
/// as compiler-identification and loader queries. Do not retain an
/// unvalidated result or introduce a second cache for linker planning.
fn query_information(
    program: &Path,
    cwd: &Path,
    environment: &BTreeMap<OsString, OsString>,
    arguments: Vec<OsString>,
    reuse: crate::compiler::compiler_query::Reuse,
) -> Result<std::process::Output> {
    crate::compiler::compiler_query::run_sync(
        program,
        cwd,
        environment
            .iter()
            .map(|(key, value)| (key.clone(), value.clone())),
        arguments,
        None,
        reuse,
    )
}

fn query_version(
    program: &Path,
    cwd: &Path,
    environment: &BTreeMap<OsString, OsString>,
    arguments: &[OsString],
) -> Result<Vec<u8>> {
    // rust-lld is a multiplexer. Preserve its leading flavor selector.
    let mut query = arguments
        .get(..2)
        .filter(|pair| pair[0] == "-flavor")
        .map_or_else(Vec::new, <[OsString]>::to_vec);
    query.push("--version".into());
    let version = query_information(
        program,
        cwd,
        environment,
        query,
        crate::compiler::compiler_query::Reuse::InstalledInformation,
    )?;
    ensure!(
        version.status.success(),
        "query selected tool version: {}",
        String::from_utf8_lossy(&version.stderr)
    );
    Ok(version.stdout)
}

/// GNU ld searches its compiled-in script directory *after* normal
/// library directories. Discover it lazily from the selected executable,
/// not from a guessed installation layout or a host directory inventory.
pub(super) struct BfdScriptDirectory {
    linker: PathBuf,
    cwd: PathBuf,
    environment: BTreeMap<OsString, OsString>,
    paths: crate::dist::PathTransformer,
    selected: OnceLock<Option<PathBuf>>,
}

impl BfdScriptDirectory {
    const fn new(
        linker: PathBuf,
        cwd: PathBuf,
        environment: BTreeMap<OsString, OsString>,
        paths: crate::dist::PathTransformer,
    ) -> Self {
        Self {
            linker,
            cwd,
            environment,
            paths,
            selected: OnceLock::new(),
        }
    }

    pub(super) fn directory(&self) -> Result<Option<&Path>> {
        if let Some(selected) = self.selected.get() {
            return Ok(selected.as_deref());
        }
        // The executable itself is not a directory. Using a stable child
        // coordinate gives the shared query memo the same negative lookup
        // across plans, without creating an ephemeral filesystem witness.
        let absent = self.linker.join("sccache-bfd-script-probe.ld");
        // BFD tries the absolute operand, then appends it to its built-in
        // script directory. No user linker script or input is involved.
        let environment = bfd_information_environment(&self.environment);
        let output = query_information(
            &self.linker,
            &self.cwd,
            &environment,
            vec![
                "--verbose".into(),
                "-T".into(),
                absent.as_os_str().to_owned(),
            ],
            crate::compiler::compiler_query::Reuse::InstalledInformation,
        )?;
        ensure!(
            !output.status.success(),
            "BFD missing-script probe unexpectedly succeeded"
        );
        let directory = script_probe_directory(&output.stdout, &absent)?
            .map(|path| {
                self.paths
                    .logical_absolute_path(&path)
                    .map(PathBuf::from)
                    .context("unrepresentable BFD script directory")
            })
            .transpose()?;
        // A plan may reuse this query across multiple closure proofs.
        // Concurrent observations must agree rather than overwrite it.
        let selected = self.selected.get_or_init(|| directory.clone());
        ensure!(
            *selected == directory,
            "BFD script directory changed during planning"
        );
        Ok(selected.as_deref())
    }
}

/// These queries report the installed BFD configuration, not a user link.
/// Keep its loader and emulation inputs, not build-system orchestration.
fn bfd_information_environment(
    environment: &BTreeMap<OsString, OsString>,
) -> BTreeMap<OsString, OsString> {
    let mut selected =
        super::super::super::dynamic_dependencies::loader_probe_environment(environment);
    for name in ["GNUTARGET", "LDEMULATION"] {
        if let Some(value) = environment.get(OsStr::new(name)) {
            selected.insert(name.into(), value.clone());
        }
    }
    selected.insert("LC_ALL".into(), "C".into());
    selected
}

fn script_probe_directory(stdout: &[u8], absent: &Path) -> Result<Option<PathBuf>> {
    const PREFIX: &[u8] = b"cannot find script file ";
    let raw = [PREFIX, absent.as_os_str().as_bytes(), b"\n"].concat();
    let offset = memchr::memmem::find(stdout, &raw)
        .context("BFD missing-script probe did not report the raw filename")?;
    let remaining = &stdout[offset + raw.len()..];
    if remaining.is_empty() {
        return Ok(None);
    }
    let suffix = [b"/".as_slice(), absent.as_os_str().as_bytes(), b"\n"].concat();
    // Strip the entire unique probe operand instead of splitting lines:
    // installation paths themselves can contain whitespace/newlines.
    let directory = remaining
        .strip_prefix(PREFIX)
        .and_then(|bytes| bytes.strip_suffix(suffix.as_slice()))
        .context("unrecognized BFD script directory trace")?;
    let directory = PathBuf::from(OsStr::from_bytes(directory));
    ensure!(
        directory.is_absolute(),
        "BFD script directory is not absolute"
    );
    Ok(Some(directory))
}

// A version probe must not interpret user link inputs or create a repro tar.
fn query_linker_version(
    program: &Path,
    cwd: &Path,
    environment: &BTreeMap<OsString, OsString>,
    arguments: &[OsString],
) -> Result<Vec<u8>> {
    let mut environment = environment.clone();
    for key in ["LINK", "_LINK_", "LLD_REPRODUCE"] {
        environment.remove(OsStr::new(key));
    }
    query_version(program, cwd, &environment, arguments)
}

/// Only an invocation that actually selects a linker needs its target
/// classified. Compile-only wrappers need not implement -dumpmachine.
fn native_driver_target(
    program: &Path,
    cwd: &Path,
    environment: &BTreeMap<OsString, OsString>,
    mut arguments: Vec<OsString>,
) -> Result<bool> {
    arguments.push("-dumpmachine".into());
    let target = query_information(
        program,
        cwd,
        environment,
        arguments,
        crate::compiler::compiler_query::Reuse::Verified,
    )?;
    ensure!(target.status.success(), "query C link target");
    let target = std::str::from_utf8(&target.stdout)?.trim();
    Ok(target.contains("linux") && native_arch(target.split('-').next().unwrap_or_default()))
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
    pub response_files: closure::ResponseFiles,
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

fn captured_response_data(capture: &CapturedInvocation) -> Result<BTreeMap<PathBuf, &[u8]>> {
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
    Ok(response_data)
}

fn expand_capture(
    input: &LinkInputs,
    capture: &CapturedInvocation,
    syntax: closure::ResponseSyntax,
    budget: &mut ResponseBudget,
) -> Result<(Vec<OsString>, closure::ResponseFiles)> {
    let response_data = captured_response_data(capture)?;
    closure::expand_response(
        &capture.arguments,
        &capture.cwd,
        syntax,
        budget,
        |logical| {
            let resolved = capture
                .existing_paths
                .get(logical)
                .map_or(logical, PathBuf::as_path);
            if let Some(bytes) = response_data
                .get(logical)
                .or_else(|| response_data.get(resolved))
            {
                if capture.use_captured_response(logical) {
                    Ok(closure::ResponseSource::Captured(bytes))
                } else {
                    Ok(closure::ResponseSource::File(input.physical(logical)?))
                }
            } else if let Some(bytes) = capture.contents_snapshot(logical)? {
                Ok(closure::ResponseSource::Captured(bytes))
            } else {
                Ok(closure::ResponseSource::File(input.physical(logical)?))
            }
        },
    )
}

#[cfg(test)]
fn captured_generated_responses(
    request: &crate::build_runtime::wire::LinkRequest,
) -> Result<CapturedInvocation> {
    let mut capture = CapturedInvocation::from_request(request)?;
    // These paths are created in the worker's private namespace.
    capture
        .live
        .as_mut()
        .context("missing live capture")?
        .generated
        .extend([
            PathBuf::from("/captured/outer"),
            PathBuf::from("/captured/inner with space"),
            PathBuf::from("/captured/third"),
        ]);
    Ok(capture)
}

#[test]
fn nested_worker_responses_use_actual_parser_and_resumable_snapshots() -> Result<()> {
    use crate::build_runtime::{
        BuildPath,
        runtime_receipt::ObservedPath,
        wire::{
            LinkProbe, LinkProbeKind, LinkProbeOutcome, LinkRequest, LinkResponse,
            LinkResponseSnapshot,
        },
    };
    use crate::compiler::native::link_capture::NeedLinkProbe;
    let transformer = crate::dist::PathTransformer::new();
    let input = LinkInputs::new(
        "/bin/false".into(),
        "/captured".into(),
        Vec::new(),
        &transformer,
    );
    let mut request = LinkRequest {
        arguments: vec![b"@outer".to_vec()],
        cwd: BuildPath::new(b"/captured".to_vec())?,
        environment: BTreeMap::new(),
        responses: BTreeMap::new(),
        snapshots: BTreeMap::new(),
        existing_paths: BTreeMap::new(),
    };
    let syntax = linker_response_syntax(b"LLD 23.1.5 (compatible with GNU linkers)", false, &[])?;
    let expand = |request: &LinkRequest| {
        let capture = captured_generated_responses(request)?;
        expand_capture(&input, &capture, syntax, &mut ResponseBudget::default())
    };
    let invocation = request.invocation_id()?;
    for (name, resolved, contents) in [
        (
            "outer",
            "/tmp/generated-outer",
            br#"@"inner with space""#.as_slice(),
        ),
        (
            "inner with space",
            "/tmp/generated-inner",
            br#""-Lpath with space" @third"#,
        ),
        ("third", "/tmp/generated-third", b"-lselected"),
    ] {
        let error = expand(&request).err().context("missing snapshot demand")?;
        let need = error
            .downcast_ref::<NeedLinkProbe>()
            .context("wrong error for missing snapshot")?;
        let probe = LinkProbe {
            path: ObservedPath::new(format!("/captured/{name}").into_bytes())?,
            kind: LinkProbeKind::Contents,
        };
        assert_eq!(need.0, BTreeSet::from([probe.clone()]));
        request.append_response(LinkResponse {
            invocation,
            snapshots: BTreeMap::from([(
                probe,
                LinkProbeOutcome::Present(LinkResponseSnapshot {
                    resolved: BuildPath::new(resolved.as_bytes().to_vec())?,
                    modified_input: false,
                    bytes: Some(contents.to_vec()),
                }),
            )]),
        })?;
    }
    let (arguments, snapshots) = expand(&request)?;
    assert_eq!(arguments, ["-Lpath with space", "-lselected"]);
    assert_eq!(snapshots.len(), 3);
    let capture = CapturedInvocation::from_request(&request)?;
    assert_eq!(
        capture.existing_paths[Path::new("/captured/third")],
        Path::new("/tmp/generated-third")
    );
    // A response passed from the driver to the linker is queried in the
    // second dialect expansion, not in an independent token scanner.
    let mut snapshots = snapshots;
    let error = prepare_linker_responses(
        &input,
        &capture,
        b"LLD 23.1.5 (compatible with GNU linkers)",
        false,
        vec!["@forwarded".into()],
        &mut snapshots,
        &mut ResponseBudget::default(),
    )
    .err()
    .context("missing forwarded snapshot demand")?;
    assert_eq!(
        error
            .downcast_ref::<NeedLinkProbe>()
            .context("wrong forwarded error")?
            .0,
        BTreeSet::from([LinkProbe {
            path: ObservedPath::new(b"/captured/forwarded".to_vec())?,
            kind: LinkProbeKind::Contents
        }])
    );
    Ok(())
}

#[test]
fn driver_preflights_independent_generated_operands_in_one_batch() -> Result<()> {
    use crate::build_runtime::{
        runtime_receipt::ObservedPath,
        wire::{LinkProbe, LinkProbeKind},
    };
    use crate::compiler::native::link_capture::NeedLinkProbe;
    let cwd = PathBuf::from("/captured");
    let transformer = crate::dist::PathTransformer::new();
    let input = LinkInputs::new(
        PathBuf::from("/bin/false"),
        cwd.clone(),
        Vec::new(),
        &transformer,
    );
    let args = ["a.o", "b.o", "a.o", "c.o"].map(OsString::from);
    let generated = BTreeSet::new();
    let probe = |path: &Path| -> Result<()> {
        Err(NeedLinkProbe(BTreeSet::from([LinkProbe {
            path: ObservedPath::new(path.as_os_str().as_bytes().to_vec())?,
            kind: LinkProbeKind::RegularFile,
        }]))
        .into())
    };
    let mut operands = DriverProbeOperands::default();
    let error = operands
        .prepare(
            &input,
            &args,
            DriverMode::CapturedLink {
                generated: &generated,
                logical_cwd: &cwd,
                probe: &probe,
            },
        )
        .expect_err("missing worker identities");
    let pending = &error
        .downcast_ref::<NeedLinkProbe>()
        .context("wrong preflight error")?
        .0;
    assert_eq!(pending.len(), 3);
    let generated = pending
        .iter()
        .map(|probe| PathBuf::from(OsStr::from_bytes(probe.path.as_bytes())))
        .collect();
    let result = operands.prepare(
        &input,
        &args,
        DriverMode::CapturedLink {
            generated: &generated,
            logical_cwd: &cwd,
            probe: &probe,
        },
    )?;
    assert_eq!(result.len(), args.len());
    for (placeholder, original) in result.iter().zip(&args) {
        assert!(Path::new(placeholder).is_file());
        assert_eq!(
            operands.logical(&input, Path::new(placeholder))?,
            cwd.join(original)
        );
    }
    Ok(())
}

#[test]
fn retained_caller_response_is_read_from_current_origin() -> Result<()> {
    use crate::build_runtime::{
        BuildPath,
        runtime_receipt::ObservedPath,
        wire::{LinkProbe, LinkProbeKind, LinkProbeOutcome, LinkRequest, LinkResponseSnapshot},
    };
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("caller.rsp");
    let transformer = crate::dist::PathTransformer::new();
    let input = LinkInputs::new(
        PathBuf::from("/bin/false"),
        dir.path().to_owned(),
        Vec::new(),
        &transformer,
    );
    let request = LinkRequest {
        arguments: vec![b"@caller.rsp".to_vec()],
        cwd: BuildPath::new(dir.path().as_os_str().as_bytes().to_vec())?,
        environment: BTreeMap::new(),
        responses: BTreeMap::new(),
        snapshots: BTreeMap::from([(
            LinkProbe {
                path: ObservedPath::new(path.as_os_str().as_bytes().to_vec())?,
                kind: LinkProbeKind::Contents,
            },
            LinkProbeOutcome::Present(LinkResponseSnapshot {
                resolved: BuildPath::new(path.as_os_str().as_bytes().to_vec())?,
                modified_input: false,
                bytes: Some(b"-lold".to_vec()),
            }),
        )]),
        existing_paths: BTreeMap::new(),
    };
    let capture = CapturedInvocation::from_request(&request)?;
    let syntax = linker_response_syntax(b"LLD 23.1.5 (compatible with GNU linkers)", false, &[])?;
    for library in ["-lfirst", "-lsecond"] {
        std::fs::write(&path, library)?;
        let (arguments, _) =
            expand_capture(&input, &capture, syntax, &mut ResponseBudget::default())?;
        assert_eq!(arguments, [library]);
    }
    Ok(())
}

struct ResolvedDriver {
    linker: Option<PathBuf>,
    arguments: Vec<OsString>,
    tools: BTreeSet<PathBuf>,
    gcc_lto: Option<GccLtoPlan>,
    compilation: CompileGraph,
    discovery: DiscoveryPaths,
}

/// A collect2 dry run identifies the installed plugin and wrapper, but not
/// the compiler and assembler they will launch after claiming an IR object.
pub(super) struct GccLtoPlan {
    driver: OsString,
    wrapper: OsString,
    plugin: Option<OsString>,
    search_arguments: Vec<OsString>,
    collect_environment: BTreeMap<OsString, OsString>,
}

impl GccLtoPlan {
    fn discover(
        command: &[OsString],
        collect_environment: &BTreeMap<OsString, OsString>,
        driver_arguments: &[OsString],
    ) -> Option<Self> {
        // collect2's command is the driver's actual selection, not a
        // hypothetical second search for liblto_plugin.so. Keep its logical
        // operand alongside the LTO wrapper; the link closure will consume
        // precisely this path.
        let plugin = command.iter().enumerate().find_map(|(index, arg)| {
            let bytes = arg.as_bytes();
            let operand = match bytes {
                b"-plugin" | b"--plugin" => command.get(index + 1)?.as_os_str(),
                _ => OsStr::from_bytes(
                    bytes
                        .strip_prefix(b"-plugin=")
                        .or_else(|| bytes.strip_prefix(b"--plugin="))?,
                ),
            };
            let path = Path::new(operand);
            (path.is_absolute() && path.file_name() == Some(OsStr::new("liblto_plugin.so")))
                .then(|| operand.to_owned())
        });
        // With the ordinary GCC plugin the wrapper may run even when the
        // link command has no -flto: the inputs themselves carry the IR.
        if plugin.is_none()
            && !command.iter().any(|arg| {
                arg == "-plugin"
                    || arg.as_bytes().starts_with(b"-plugin=")
                    || arg.as_bytes().starts_with(b"-flto")
            })
        {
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
            plugin,
            search_arguments: driver_search_arguments(driver_arguments),
            collect_environment: collect_environment.clone(),
        })
    }

    pub(super) fn selects_plugin(&self, plugin: &OsStr) -> bool {
        self.plugin.as_deref() == Some(plugin)
    }

    /// Reuse installed LTO tools without asking the driver for another plan.
    /// Explicit helper search overrides can select a different LTRANS
    /// frontend from the one already identified in the normal driver plan.
    pub(super) fn managed_tools(
        &self,
        input: &LinkInputs,
        capture: &CapturedInvocation,
        managed: &crate::server::shared::installations::ManagedEnvironment,
    ) -> Result<bool> {
        if self
            .search_arguments
            .iter()
            .any(|arg| arg.as_encoded_bytes().starts_with(b"-B"))
            || capture.environment.iter().any(|(name, value)| {
                !value.is_empty()
                    && matches!(
                        name.to_str(),
                        Some("GCC_EXEC_PREFIX" | "COMPILER_PATH" | "MAKE")
                    )
            })
        {
            return Ok(false);
        }
        let cwd = input.physical(&capture.cwd)?;
        let mut environment = environment(input, capture)?;
        environment.extend(self.collect_environment.clone());
        for name in [&self.driver, &self.wrapper] {
            let path = locate(name, &cwd, &environment, input)?;
            if managed.file(&path)?.is_none() {
                return Ok(false);
            }
        }
        Ok(true)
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
        probe: &'a dyn Fn(&Path) -> Result<()>,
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
        // A compiler driver may receive hundreds of generated objects.
        // Discover all independent operand identities before invoking it;
        // never launch its print-only query once per individual operand.
        if let DriverMode::CapturedLink {
            generated,
            logical_cwd,
            probe,
        } = mode
        {
            super::super::link_capture::collect_probes(
                args.iter()
                    .filter(|arg| !arg.as_bytes().starts_with(b"-"))
                    .map(|arg| logical_cwd.join(arg))
                    .filter(|path| !generated.contains(path)),
                |path| probe(&path),
            )?;
        }
        args.iter()
            .map(|arg| {
                if let DriverMode::CapturedLink {
                    generated,
                    logical_cwd,
                    ..
                } = mode
                    && !arg.as_bytes().starts_with(b"-")
                {
                    let path = logical_cwd.join(arg);
                    if generated.contains(&path) {
                        return self.placeholder(path);
                    }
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
        let logical = |path: &Path| operands.logical(input, path);
        let link_arguments = command
            .iter()
            .map(|arg| translate_argument(arg, &logical))
            .collect::<Result<Vec<_>>>()?;
        let linker = if program.file_name() == Some(OsStr::new("collect2")) {
            let collect_environment = collect_environment(&output.stderr)?;
            gcc_lto = GccLtoPlan::discover(&link_arguments, &collect_environment, &arguments);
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
        (linker, link_arguments)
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
        || crate::compiler::driver_plan::coff_linker_program(program)
}

/// LLD adds resource libraries relative to its actual executable, before
/// the caller's LIB list. The COFF grammar omits these in MinGW mode.
fn coff_default_paths(linker: &Path, major: u32) -> Result<Vec<PathBuf>> {
    let binary = linker.canonicalize()?;
    let root = binary
        .parent()
        .and_then(Path::parent)
        .context("COFF linker installation root")?;
    let lib = root.join("lib");
    let runtime = lib.join("clang").join(major.to_string()).join("lib");
    Ok(vec![runtime.join("windows"), runtime, lib])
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
    /// COFF relocation uses the selected LLD's native object contract.
    /// Its target architecture need not match the Unix worker's architecture.
    pub(super) fn relocatable_coff_linker(&self) -> bool {
        self.search.coff && self.plugin_loader == PluginLoader::Ignored
    }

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
        let executable = locate(linker_name, &cwd, &environment, input)?;
        let mut response_budget = ResponseBudget::default();
        // Direct linkers must interpret raw arguments and environment together.
        // Compiler drivers have a separate response expansion stage.
        let (expanded, response_files) = if flavor.ends_with("-cc") {
            let syntax = if has_response_files(&capture.arguments) {
                let version = query_version(&executable, &cwd, &environment, &capture.arguments)?;
                compiler_response_syntax(&version, &capture.arguments)
            } else {
                closure::ResponseSyntax::Gnu
            };
            expand_capture(input, capture, syntax, &mut response_budget)?
        } else {
            (capture.arguments.clone(), BTreeMap::new())
        };
        Self::from_driver(
            input,
            capture,
            (executable, flavor),
            (cwd, environment),
            (expanded, response_files, response_budget),
            Some(target.native),
            DriverMode::CapturedLink {
                generated,
                logical_cwd: &capture.cwd,
                probe: &|path| capture.ensure_file_known(path),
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
        let executable = locate(input.compiler.as_os_str(), &cwd, &environment, input)?;
        let syntax = if has_response_files(&capture.arguments) {
            let version = query_version(&executable, &cwd, &environment, &capture.arguments)?;
            compiler_response_syntax(&version, &capture.arguments)
        } else {
            closure::ResponseSyntax::Gnu
        };
        let mut response_budget = ResponseBudget::default();
        let (expanded, response_files) =
            expand_capture(input, capture, syntax, &mut response_budget)?;
        Self::from_driver(
            input,
            capture,
            (executable, "gnu-cc"),
            (cwd, environment),
            (expanded, response_files, response_budget),
            None,
            DriverMode::Direct { stdin },
        )
    }

    fn from_driver(
        input: &LinkInputs,
        capture: &CapturedInvocation,
        (executable, flavor): (PathBuf, &str),
        (cwd, environment): (PathBuf, BTreeMap<OsString, OsString>),
        (expanded, mut response_files, mut response_budget): (
            Vec<OsString>,
            closure::ResponseFiles,
            ResponseBudget,
        ),
        native: Option<bool>,
        mode: DriverMode<'_>,
    ) -> Result<Self> {
        let opaque_driver = flavor.ends_with("-cc")
            && super::super::super::c_driver_environment::opaque_driver_extension(&expanded);
        let target_arguments = native.is_none().then(|| driver_search_arguments(&expanded));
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
        let native = match target_arguments {
            Some(arguments) => {
                native_driver_target(&input.compiler, &cwd, &environment, arguments)?
            }
            None => native.context("missing captured linker target")?,
        };
        let version = query_linker_version(&linker, &cwd, &environment, &arguments)?;
        let bfd = version.starts_with(b"GNU ld");
        let plugin_loader = PluginLoader::from_version(&version);
        let coff = coff_linker(flavor, &linker, &arguments);
        let arguments = prepare_linker_responses(
            input,
            capture,
            &version,
            coff,
            arguments,
            &mut response_files,
            &mut response_budget,
        )?;
        let opaque_driver = opaque_driver
            || (!flavor.ends_with("-cc")
                && super::super::super::c_driver_environment::opaque_driver_extension(&arguments));
        let mut search = linker_search(
            input,
            capture,
            &arguments,
            &version,
            &linker,
            (cwd, environment),
            (plugin_loader, coff, native),
        )?;
        // A direct driver always executes with runtime dependency observation.
        // Missing libraries are linker diagnostics, not discovery failures.
        if matches!(mode, DriverMode::Direct { .. }) {
            search.missing = closure::MissingInputPolicy::Observed;
        }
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
            search,
            response_files,
            compilation,
            discovery,
        })
    }
}

fn linker_search(
    input: &LinkInputs,
    capture: &CapturedInvocation,
    arguments: &[OsString],
    version: &[u8],
    linker: &Path,
    (cwd, environment): (PathBuf, BTreeMap<OsString, OsString>),
    (plugin_loader, coff, native): (PluginLoader, bool, bool),
) -> Result<closure::LinkerSearch> {
    let bfd = version.starts_with(b"GNU ld");
    let defaults = if bfd {
        gnu_linker_defaults(linker, arguments, input, &cwd, &environment)?
    } else if let Some(major) = lld_major(version).filter(|_| coff) {
        BfdSearchDefaults {
            paths: coff_default_paths(linker, major)?,
            ..Default::default()
        }
    } else {
        // ELF lld uses the explicit search paths supplied by its driver.
        BfdSearchDefaults::default()
    };
    let script_directory = bfd.then(|| {
        Arc::new(BfdScriptDirectory::new(
            linker.to_path_buf(),
            cwd,
            environment,
            input.transformer.fork_layout(),
        ))
    });
    Ok(closure::LinkerSearch {
        missing: if capture.observes_runtime() {
            closure::MissingInputPolicy::Observed
        } else {
            closure::MissingInputPolicy::Strict
        },
        default_paths: defaults.paths,
        default_sysroot: defaults.sysroot,
        output_format: defaults.format,
        script_directory,
        bfd,
        information: plugin_loader.information(coff),
        coff,
        coff_library_path: coff_library_path(capture),
        reproduce: reproduce_destination(plugin_loader, capture),
        native,
        ld_library_path: capture
            .environment
            .get(OsStr::new("LD_LIBRARY_PATH"))
            .map_or_else(Vec::new, |value| std::env::split_paths(value).collect()),
        ld_run_path: capture
            .environment
            .get(OsStr::new("LD_RUN_PATH"))
            .map_or_else(Vec::new, |value| std::env::split_paths(value).collect()),
    })
}

/// LLD COFF prepends both environment strings before expanding any response
/// files. Only the original argv selects the response dialect or suppresses
/// this injection. Preserve the multiplexer selector outside that argv.
fn coff_environment_arguments(
    mut arguments: Vec<OsString>,
    environment: &BTreeMap<OsString, OsString>,
    budget: &mut ResponseBudget,
) -> Result<Vec<OsString>> {
    if !environment.contains_key(OsStr::new("LINK"))
        && !environment.contains_key(OsStr::new("_LINK_"))
    {
        return Ok(arguments);
    }
    if closure::coff_ignores_environment(&arguments)? {
        return Ok(arguments);
    }
    let mut injected = Vec::new();
    for key in ["_LINK_", "LINK"] {
        if let Some(value) = environment.get(OsStr::new(key)) {
            injected.extend(Dialect::windows_environment_words(value, budget)?);
        }
    }
    let prefix = usize::from(arguments.get(..2).is_some_and(|pair| pair[0] == "-flavor")) * 2;
    arguments.splice(prefix..prefix, injected);
    Ok(arguments)
}

fn reproduce_destination(loader: PluginLoader, capture: &CapturedInvocation) -> Option<PathBuf> {
    if loader == PluginLoader::Ignored {
        capture
            .environment
            .get(OsStr::new("LLD_REPRODUCE"))
            .map(PathBuf::from)
    } else {
        None
    }
}

fn prepare_linker_responses(
    input: &LinkInputs,
    capture: &CapturedInvocation,
    version: &[u8],
    coff: bool,
    arguments: Vec<OsString>,
    response_files: &mut closure::ResponseFiles,
    budget: &mut ResponseBudget,
) -> Result<Vec<OsString>> {
    let syntax = linker_response_syntax(version, coff, &arguments)?;
    let arguments = if coff && PluginLoader::from_version(version) == PluginLoader::Ignored {
        coff_environment_arguments(arguments, &capture.environment, budget)?
    } else {
        arguments
    };
    if !has_response_files(&arguments) && !arguments.iter().any(|arg| arg == "@") {
        return Ok(arguments);
    }
    let captured = captured_response_data(capture)?;
    let (expanded, selected) =
        closure::expand_response(&arguments, &capture.cwd, syntax, budget, |logical| {
            let resolved = capture
                .existing_paths
                .get(logical)
                .map_or(logical, PathBuf::as_path);
            if let Some(bytes) = captured
                .get(logical)
                .or_else(|| captured.get(resolved))
                .copied()
                .or_else(|| {
                    response_files
                        .get(logical)
                        .or_else(|| response_files.get(resolved))
                        .map(Vec::as_slice)
                })
            {
                Ok(closure::ResponseSource::Captured(bytes))
            } else if let Some(bytes) = capture.contents_snapshot(logical)? {
                Ok(closure::ResponseSource::Captured(bytes))
            } else {
                Ok(closure::ResponseSource::File(input.physical(logical)?))
            }
        })?;
    for (path, bytes) in selected {
        closure::record_response(response_files, path, bytes)?;
    }
    Ok(expanded)
}

#[derive(Default)]
struct BfdSearchDefaults {
    paths: Vec<PathBuf>,
    sysroot: Option<PathBuf>,
    format: Option<closure::BfdOutputFormat>,
}

fn configured_bfd_sysroot(
    linker: &Path,
    cwd: &Path,
    environment: &BTreeMap<OsString, OsString>,
    paths: &crate::dist::PathTransformer,
) -> Result<Option<PathBuf>> {
    let output = query_information(
        linker,
        cwd,
        &bfd_information_environment(environment),
        vec!["--print-sysroot".into()],
        crate::compiler::compiler_query::Reuse::InstalledInformation,
    )?;
    ensure!(output.status.success(), "query configured GNU ld sysroot");
    let Some(root) = parse_bfd_sysroot(&output.stdout)? else {
        return Ok(None);
    };
    let physical = cwd.join(root);
    Ok(Some(PathBuf::from(
        paths
            .logical_absolute_path(&physical)
            .context("unrepresentable configured GNU ld sysroot")?,
    )))
}

fn parse_bfd_sysroot(stdout: &[u8]) -> Result<Option<PathBuf>> {
    if stdout.is_empty() {
        return Ok(None);
    }
    let bytes = stdout
        .strip_suffix(b"\n")
        .context("unterminated GNU ld sysroot response")?;
    ensure!(!bytes.contains(&0), "NUL in GNU ld sysroot response");
    if bytes.is_empty() || bytes == b"/" {
        return Ok(None);
    }
    Ok(Some(PathBuf::from(OsStr::from_bytes(bytes))))
}

fn gnu_linker_defaults(
    linker: &Path,
    arguments: &[OsString],
    input: &LinkInputs,
    cwd: &Path,
    environment: &BTreeMap<OsString, OsString>,
) -> Result<BfdSearchDefaults> {
    // GNU ld's default script reflects the selected emulation and
    // sysroot; neither is necessarily the compiler's host default.
    let mut query = vec![OsString::from("--verbose")];
    let selection = closure::BfdDefaults::from_arguments(arguments.to_vec())?;
    // A configured cross linker can have a nonempty default root even
    // when there is no sysroot option. Ask the actual selected executable.
    let default_sysroot = if selection.sysroot.is_none() {
        configured_bfd_sysroot(linker, cwd, environment, &input.transformer)?
    } else {
        None
    };
    // A selected custom script replaces the built-in script, including
    // its SEARCH_DIR directives. Do not query or inject absent defaults.
    if selection.custom_script {
        return Ok(BfdSearchDefaults {
            paths: Vec::new(),
            sysroot: default_sysroot,
            format: selection.format.map(|name| closure::BfdOutputFormat {
                name,
                endian: selection.endian,
            }),
        });
    }
    query.extend(selection.script_options.into_iter().map(OsString::from));
    if let Some(emulation) = selection.emulation {
        query.extend(["-m".into(), emulation]);
    }
    let reuse = if selection.sysroot.is_some() {
        crate::compiler::compiler_query::Reuse::Verified
    } else {
        crate::compiler::compiler_query::Reuse::InstalledInformation
    };
    if let Some(sysroot) = selection.sysroot {
        let sysroot = if sysroot.is_absolute() && sysroot != Path::new("/") {
            input.physical(&sysroot)?
        } else {
            sysroot
        };
        let mut option = OsString::from("--sysroot=");
        option.push(sysroot);
        query.push(option);
    }
    match selection.endian {
        closure::OutputEndian::Default => {}
        closure::OutputEndian::Big => {
            query.push("-EB".into());
        }
        closure::OutputEndian::Little => {
            query.push("-EL".into());
        }
    }
    let output = query_information(
        linker,
        cwd,
        &bfd_information_environment(environment),
        query,
        reuse,
    )?;
    ensure!(output.status.success(), "query GNU ld search directories");
    let name = if selection.format.is_some() {
        selection.format
    } else {
        closure::script_output_formats(&output.stdout, selection.endian)?.pop()
    };
    Ok(BfdSearchDefaults {
        paths: closure::default_search_paths(&output.stdout)?,
        sysroot: default_sysroot,
        format: name.map(|name| closure::BfdOutputFormat {
            name,
            endian: selection.endian,
        }),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[ignore = "requires installed GNU ld"]
    fn installed_bfd_default_script_mode_uses_actual_search_paths() -> Result<()> {
        let cwd = tempfile::tempdir()?;
        let linker = which::which("ld")?;
        let version = Command::new(&linker).arg("--version").output()?;
        ensure!(
            version.stdout.starts_with(b"GNU ld"),
            "test requires GNU ld"
        );
        // Compare the actual script, not only its directory list: several
        // modes can have identical SEARCH_DIR directives on this host.
        for args in [
            &["-r"][..],
            &["-Ur"][..],
            &["-shared"][..],
            &["-pie"][..],
            &["-pie", "--no-pie"][..],
            &["-n"][..],
            &["-N", "--no-omagic"][..],
        ] {
            let actual = Command::new(&linker)
                .current_dir(cwd.path())
                .arg("--verbose")
                .args(args)
                .output()?;
            ensure!(
                actual.status.success(),
                "actual script query failed: {args:?}"
            );
            let selection =
                closure::BfdDefaults::from_arguments(args.iter().map(OsString::from).collect())?;
            let projected = Command::new(&linker)
                .current_dir(cwd.path())
                .arg("--verbose")
                .args(&selection.script_options)
                .output()?;
            ensure!(
                projected.status.success(),
                "projected script query failed: {args:?}"
            );
            assert_eq!(projected.stdout, actual.stdout, "{args:?}");
        }
        Ok(())
    }

    #[test]
    fn bfd_sysroot_response_preserves_exact_path_bytes() -> Result<()> {
        assert_eq!(parse_bfd_sysroot(b"")?, None);
        assert_eq!(parse_bfd_sysroot(b"/\n")?, None);
        assert_eq!(
            parse_bfd_sysroot(b"relative/path\n")?,
            Some("relative/path".into())
        );
        let raw = b"/path/with space/line\nbreak/\xff";
        let output = [raw.as_slice(), b"\n"].concat();
        assert_eq!(
            parse_bfd_sysroot(&output)?
                .context("missing sysroot")?
                .as_os_str()
                .as_bytes(),
            raw
        );
        assert!(parse_bfd_sysroot(b"/unterminated").is_err());
        Ok(())
    }

    #[test]
    #[ignore = "requires installed GNU ld"]
    fn installed_bfd_sysroot_selection_matches_preparser() -> Result<()> {
        let cwd = tempfile::tempdir()?;
        let linker = which::which("ld")?;
        let version = Command::new(&linker).arg("--version").output()?;
        ensure!(
            version.stdout.starts_with(b"GNU ld"),
            "test requires GNU ld"
        );
        for (args, expected) in [
            (
                &["--sysroot=/tmp", "--sysroot", "/ignored"][..],
                Some("/tmp"),
            ),
            (&["-o", "--sysroot=/operand"][..], Some("/operand")),
            (&["--sysroot=/first", "--sysroot=/last"][..], Some("/last")),
            (&["--sysroot=/first", "--sysroot=/"][..], None),
        ] {
            let actual = Command::new(&linker)
                .current_dir(cwd.path())
                .args(args)
                .arg("--print-sysroot")
                .output()?;
            ensure!(actual.status.success(), "sysroot probe failed");
            let parsed =
                closure::BfdDefaults::from_arguments(args.iter().map(OsString::from).collect())?;
            let parsed = parsed
                .sysroot
                .filter(|root| !root.as_os_str().is_empty() && root != Path::new("/"));
            assert_eq!(parsed, parse_bfd_sysroot(&actual.stdout)?);
            assert_eq!(parsed.as_deref(), expected.map(Path::new));
        }
        Ok(())
    }

    #[test]
    fn bfd_script_directory_trace_preserves_raw_paths_and_absence() -> Result<()> {
        let absent = Path::new("/usr/bin/ld/sccache-bfd-script-probe.ld");
        let prefix =
            b"GNU ld test\ncannot find script file /usr/bin/ld/sccache-bfd-script-probe.ld\n";
        assert_eq!(script_probe_directory(prefix, absent)?, None);
        let output = [
            prefix.as_slice(),
            b"cannot find script file /custom path/line\nbreak//usr/bin/ld/sccache-bfd-script-probe.ld\n",
        ]
        .concat();
        assert_eq!(
            script_probe_directory(&output, absent)?,
            Some(PathBuf::from("/custom path/line\nbreak"))
        );
        assert!(script_probe_directory(b"unrelated failure", absent).is_err());
        Ok(())
    }

    #[test]
    #[ignore = "requires installed GNU ld and its script directory"]
    fn installed_bfd_script_search_matches_verbose_open() -> Result<()> {
        let linker = which::which("ld")?;
        let version = Command::new(&linker).arg("--version").output()?;
        ensure!(
            version.stdout.starts_with(b"GNU ld"),
            "test requires GNU ld"
        );
        let cwd = tempfile::tempdir()?;
        let environment = std::env::vars_os().collect::<BTreeMap<_, _>>();
        let query = Arc::new(BfdScriptDirectory::new(
            linker.clone(),
            cwd.path().to_owned(),
            environment.clone(),
            crate::dist::PathTransformer::new(),
        ));
        let Some(directory) = query.directory()? else {
            // Some installations provide internal scripts only.
            return Ok(());
        };
        let script = std::fs::read_dir(directory.join("ldscripts"))?
            .filter_map(std::result::Result::ok)
            .find(|entry| entry.path().extension().is_some_and(|ext| ext == "x"))
            .context("no installed default script")?
            .path();
        let name = script.strip_prefix(directory)?;
        let result = Command::new(linker)
            .current_dir(cwd.path())
            .env_clear()
            .envs(environment)
            .env("LC_ALL", "C")
            .arg("--verbose")
            .arg("-T")
            .arg(name)
            .output()?;
        let expected = [
            b"opened script file ".as_slice(),
            script.as_os_str().as_bytes(),
            b"\n",
        ]
        .concat();
        assert!(memchr::memmem::find(&result.stdout, &expected).is_some());
        // The resolver must actually select the same path; an earlier
        // working-directory script must take precedence over this query.
        let args = ["-T".into(), name.as_os_str().to_owned()];
        let discover = || {
            closure::LinkClosure::discover(
                &args,
                cwd.path(),
                closure::LinkerSearch {
                    bfd: true,
                    script_directory: Some(Arc::clone(&query)),
                    ..closure::LinkerSearch::default()
                },
                &|path| Ok(path.to_owned()),
                &|_| false,
            )
        };
        assert!(discover()?.files.contains(&script));
        let local = cwd.path().join(name);
        std::fs::create_dir_all(local.parent().context("script fixture has no parent")?)?;
        std::fs::write(&local, b"/* local script */")?;
        let observed = discover()?;
        assert!(observed.files.contains(&local));
        assert!(!observed.files.contains(&script));
        Ok(())
    }

    #[test]
    fn coff_environment_expands_with_original_argv_policy() -> Result<()> {
        let scratch = tempfile::tempdir()?;
        let cwd = scratch.path().canonicalize()?;
        let transformer = crate::dist::PathTransformer::new();
        let input = LinkInputs::new(
            PathBuf::from("rust-lld"),
            cwd.clone(),
            Vec::new(),
            &transformer,
        );
        let capture = CapturedInvocation {
            arguments: ["-flavor", "link", "@original.rsp", "--rsp-quoting=posix"]
                .map(OsString::from)
                .to_vec(),
            cwd: cwd.clone(),
            environment: BTreeMap::from([
                ("_LINK_".into(), "/pdb:first.pdb".into()),
                (
                    "LINK".into(),
                    r#"/pdb:"second name.pdb" @"ambient options.rsp""#.into(),
                ),
            ]),
            responses: BTreeMap::from([(2, b"/lldignoreenv '/out:original name.exe'".to_vec())]),
            live: None,
            existing_paths: BTreeMap::new(),
        };
        std::fs::write(cwd.join("ambient options.rsp"), b"'/libpath:ambient libs'")?;
        let mut files = BTreeMap::new();
        let expanded = prepare_linker_responses(
            &input,
            &capture,
            b"LLD 23.1.5",
            true,
            capture.arguments.clone(),
            &mut files,
            &mut ResponseBudget::default(),
        )?;
        assert_eq!(
            expanded,
            [
                "-flavor",
                "link",
                "/pdb:first.pdb",
                "/pdb:second name.pdb",
                "/libpath:ambient libs",
                "/lldignoreenv",
                "/out:original name.exe",
                "--rsp-quoting=posix",
            ]
        );
        assert_eq!(files[&cwd.join("original.rsp")], capture.responses[&2]);
        assert_eq!(
            files[&cwd.join("ambient options.rsp")],
            b"'/libpath:ambient libs'"
        );
        let mut ignored = capture.arguments.clone();
        ignored.push("/LLDIGNOREENV".into());
        let mut files = BTreeMap::new();
        let expanded = prepare_linker_responses(
            &input,
            &capture,
            b"LLD 23.1.5",
            true,
            ignored,
            &mut files,
            &mut ResponseBudget::default(),
        )?;
        assert_eq!(
            expanded,
            [
                "-flavor",
                "link",
                "/lldignoreenv",
                "/out:original name.exe",
                "--rsp-quoting=posix",
                "/LLDIGNOREENV"
            ]
        );
        assert_eq!(files.len(), 1);
        Ok(())
    }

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
                probe: &|_| Ok(()),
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
                    logical_cwd: &cwd,
                    probe: &|_| Ok(()),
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
