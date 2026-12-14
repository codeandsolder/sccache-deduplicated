//! Resolve named GNU/LLVM linker inputs in search order. This is discovery:
//! it never launches the linker or recursively inventories a library directory.
//! The caller supplies the path mapping and any already-declared virtual files.
use crate::compiler::response_files::{
    Dialect, GnuQuoteMode, ResponseBudget, ResponseFileExpansion, gnu_response_words_bounded,
    strict_gnu_response_words,
};
use std::{
    collections::{BTreeMap, BTreeSet, VecDeque},
    ffi::{OsStr, OsString},
    fs,
    io::Read,
    os::unix::ffi::{OsStrExt, OsStringExt},
    path::{Path, PathBuf},
};

use anyhow::{Context, Result, bail, ensure};

use super::elf::{DynamicInfo, Identity, RelativeFileIdentity};

mod coff;
pub(super) fn coff_ignores_environment(words: &[OsString]) -> Result<bool> {
    coff::ignores_environment(words)
}

/// Enumerate explicitly selected output paths before a compiler can invoke
/// the linker. The live linker still decides which files are actually emitted.
pub(super) fn explicit_output_paths(
    words: Vec<OsString>,
    coff: bool,
    reproduce: Option<&Path>,
) -> Result<BTreeSet<PathBuf>> {
    if coff {
        return coff::explicit_output_paths(words, reproduce);
    }
    // This is a fragment of the eventual linker argv. The driver's own
    // arguments may supply additional state changes and the primary output.
    let (plan, _) = CommandInputs::parse_words(
        words,
        InformationOptions::Unknown,
        None,
        ArgumentPhase::RawResponse,
    )?;
    Ok(plan
        .side_outputs
        .into_iter()
        .chain(plan.report_outputs)
        .chain(plan.primary_output)
        .chain(plan.reproduce.or_else(|| reproduce.map(Path::to_owned)))
        .collect())
}

/// Explicit linker file operands and search roots. This is a declaration,
/// not an attempt to reproduce the eventual linker's resolution algorithm.
#[derive(Default)]
pub(super) struct DeclaredPaths {
    pub files: BTreeSet<PathBuf>,
    pub search: BTreeSet<PathBuf>,
}

pub(super) fn declared_paths(words: Vec<OsString>, coff: bool) -> Result<DeclaredPaths> {
    if coff {
        return coff::declared_paths(words);
    }
    let (plan, _) = CommandInputs::parse_words(
        words,
        InformationOptions::Unknown,
        None,
        ArgumentPhase::RawResponse,
    )?;
    let mut result = DeclaredPaths::default();
    result.search.extend(plan.rpath_link);
    for operand in plan.operands {
        match operand {
            Operand::File(path, _)
            | Operand::Script(path, _)
            | Operand::OpaqueFile(path)
            | Operand::SymbolsOrDirectory(path, _) => {
                result.files.insert(path);
            }
            Operand::Plugin(path) => {
                result.files.insert(path.into());
            }
            Operand::Search(path) => {
                result.search.insert(path);
            }
            Operand::Library(..) | Operand::NoStandardLibraries => {}
        }
    }
    Ok(result)
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord)]
enum LibraryMode {
    #[default]
    Dynamic,
    Static,
}

#[derive(Debug, PartialEq, Eq)]
enum Operand {
    File(PathBuf, LibraryMode),
    Library(OsString, LibraryMode),
    Script(PathBuf, LibraryMode),
    Search(PathBuf),
    NoStandardLibraries,
    OpaqueFile(PathBuf),
    Plugin(OsString),
    SymbolsOrDirectory(PathBuf, LibraryMode),
}

#[derive(Debug, Default, PartialEq, Eq)]
enum LinkOutput {
    #[default]
    Executable,
    Shared,
    Relocatable,
}

#[derive(Clone, Copy, Debug, Default)]
struct LibraryState {
    mode: LibraryMode,
    as_needed: bool,
    copy_needed: bool,
}

#[derive(Debug, Default)]
struct CommandInputs {
    sysroot: Option<PathBuf>,
    operands: Vec<Operand>,
    rpath: Vec<PathBuf>,
    rpath_link: Vec<PathBuf>,
    output: LinkOutput,
    script_options: Vec<&'static str>,
    primary_output: Option<PathBuf>,
    side_outputs: BTreeSet<PathBuf>,
    reproduce: Option<PathBuf>,
    report_outputs: BTreeSet<PathBuf>,
    allow_shlib_undefined: Option<bool>,
    explicit_input_format: bool,
    information_exit: bool,
    response_quoting: Option<OsString>,
    emulation: Option<OsString>,
    output_endian: OutputEndian,
    output_format: Option<OsString>,
    observes_archive_layout: bool,
    state: LibraryState,
}

/// Only identified GNU-compatible linkers have a known information-exit
/// contract. In particular -v/-V may print a version and still link.
#[derive(Clone, Copy, Default)]
pub(super) enum InformationOptions {
    #[default]
    Unknown,
    Bfd,
    Gold,
    Lld,
}

impl InformationOptions {
    fn exits(self, option: &[u8]) -> bool {
        match self {
            Self::Unknown => false,
            Self::Bfd | Self::Lld => {
                matches!(option, b"--version" | b"-version" | b"--help" | b"-help")
            }
            Self::Gold => matches!(option, b"--version" | b"--help" | b"-help"),
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) enum OutputEndian {
    #[default]
    Default,
    Big,
    Little,
}

/// Extract the BFD default-script query from the same parser that selects
/// linker dependencies, including BFD's early raw sysroot selection.
pub(super) struct BfdDefaults {
    pub emulation: Option<OsString>,
    pub sysroot: Option<PathBuf>,
    pub endian: OutputEndian,
    pub format: Option<OsString>,
    pub custom_script: bool,
    pub script_options: Vec<&'static str>,
}

impl BfdDefaults {
    pub(super) fn from_arguments(words: Vec<OsString>) -> Result<Self> {
        let parsed = CommandInputs::parse(words, InformationOptions::Bfd)?;
        Ok(Self {
            emulation: parsed.emulation,
            sysroot: parsed.sysroot,
            endian: parsed.output_endian,
            format: parsed.output_format,
            script_options: parsed.script_options,
            custom_script: parsed
                .operands
                .iter()
                .any(|operand| matches!(operand, Operand::Script(..))),
        })
    }
}

#[derive(Clone)]
pub(super) struct BfdOutputFormat {
    pub name: OsString,
    pub endian: OutputEndian,
}

#[derive(Clone, Copy, Default, PartialEq, Eq)]
pub(super) enum MissingInputPolicy {
    #[default]
    Strict,
    Observed,
}

#[derive(Clone, Default)]
pub(super) struct LinkerSearch {
    /// A complete worker receipt, not planning, authorizes actual lookup outcomes.
    pub missing: MissingInputPolicy,
    pub default_paths: Vec<PathBuf>,
    pub default_sysroot: Option<PathBuf>,
    pub output_format: Option<BfdOutputFormat>,
    pub script_directory: Option<std::sync::Arc<super::driver::BfdScriptDirectory>>,
    pub bfd: bool,
    pub information: InformationOptions,
    pub coff: bool,
    pub coff_library_path: Vec<PathBuf>,
    pub reproduce: Option<PathBuf>,
    pub native: bool,
    pub ld_library_path: Vec<PathBuf>,
    pub ld_run_path: Vec<PathBuf>,
}

#[derive(Clone, Copy, Default)]
pub(super) enum ResponseSyntax {
    #[default]
    Gnu,
    Dialect(Dialect),
    Mold(GnuQuoteMode),
    MoldUnknown,
}

impl ResponseSyntax {
    pub(super) fn for_linker(coff: bool, words: &[OsString]) -> Result<Self> {
        if coff {
            Self::for_llvm(true, words)
        } else {
            Ok(Self::Gnu)
        }
    }

    pub(super) fn for_llvm(coff: bool, words: &[OsString]) -> Result<Self> {
        // LLVM parses raw argv to select the tokenizer. Reuse the option
        // grammar so an output filename or other operand that happens to
        // spell --rsp-quoting cannot select the style.
        let style = if words
            .iter()
            .any(|word| word.as_bytes().starts_with(b"--rsp-quoting"))
        {
            if coff {
                coff::response_quoting(words)?
            } else {
                CommandInputs::parse_words(
                    words.to_vec(),
                    InformationOptions::Unknown,
                    None,
                    ArgumentPhase::RawResponse,
                )?
                .0
                .response_quoting
            }
        } else {
            None
        };
        let dialect = match style.as_deref().map(OsStrExt::as_bytes) {
            None if coff => Dialect::LlvmWindows,
            None | Some(b"posix") => Dialect::LlvmGnu,
            Some(b"windows") => Dialect::LlvmWindows,
            _ => bail!("invalid LLVM linker response-file quoting"),
        };
        Ok(Self::Dialect(dialect))
    }

    const fn max_response_files(self) -> usize {
        match self {
            Self::Dialect(dialect) => dialect.max_response_files(),
            _ => usize::MAX,
        }
    }

    const fn is_mold(self) -> bool {
        matches!(self, Self::Mold(_) | Self::MoldUnknown)
    }

    const fn max_response_depth(self) -> usize {
        if self.is_mold() { 10 } else { usize::MAX }
    }

    fn words(self, bytes: &[u8], budget: &mut ResponseBudget) -> Result<Vec<OsString>> {
        match self {
            Self::Gnu => {
                // For an unidentified GNU-style tool, accept only tokens
                // common to the known dialects. Never silently change
                // filesystem operands through guessed quoting semantics.
                let mut other = budget.clone();
                let words = gnu_response_words_bounded(bytes, budget)?;
                ensure!(
                    words == Dialect::GccUnknown.words(bytes, &mut other)?,
                    "ambiguous response quoting for an unidentified linker"
                );
                Ok(words)
            }
            Self::Dialect(dialect) => dialect.words(bytes, budget),
            Self::Mold(mode) => strict_gnu_response_words(bytes, budget, mode),
            Self::MoldUnknown => {
                let mut other = budget.clone();
                let joined = strict_gnu_response_words(bytes, budget, GnuQuoteMode::Joined)?;
                ensure!(
                    joined == strict_gnu_response_words(bytes, &mut other, GnuQuoteMode::Separate)?,
                    "ambiguous response quoting for unknown mold version"
                );
                Ok(joined)
            }
        }
    }
}

/// Captured responses are owned by the invocation; ordinary responses
/// resolve to a file in the planning namespace. Keep these sources distinct
/// rather than silently reading a current file in place of captured bytes.
pub(super) enum ResponseSource<'a> {
    Captured(&'a [u8]),
    File(PathBuf),
}

/// Keep exactly the bytes that selected the link closure. The later
/// packaging pass must never substitute a newer version of an @file.
pub(super) type ResponseFiles = BTreeMap<PathBuf, Vec<u8>>;

pub(super) fn record_response(
    files: &mut ResponseFiles,
    path: PathBuf,
    bytes: Vec<u8>,
) -> Result<()> {
    use std::collections::btree_map::Entry;
    match files.entry(path) {
        Entry::Vacant(entry) => {
            entry.insert(bytes);
        }
        Entry::Occupied(entry) => ensure!(
            entry.get() == &bytes,
            "linker response changed during discovery: {}",
            entry.key().display()
        ),
    }
    Ok(())
}

pub(super) fn expand_response<'a>(
    words: &[OsString],
    cwd: &Path,
    syntax: ResponseSyntax,
    budget: &mut ResponseBudget,
    mut source: impl FnMut(&Path) -> Result<ResponseSource<'a>>,
) -> Result<(Vec<OsString>, ResponseFiles)> {
    let mut expansion = ResponseFileExpansion::with_budget(words, budget.clone());
    let mut remaining_files = syntax.max_response_files();
    let mut files = ResponseFiles::new();
    let mut output = Vec::new();
    while let Some(word) = expansion.next_argument() {
        if let Some(response) = word
            .as_bytes()
            .strip_prefix(b"@")
            .filter(|path| !path.is_empty() || syntax.is_mold())
        {
            ensure!(!response.is_empty(), "empty mold response-file path");
            ensure!(
                expansion.depth() < syntax.max_response_depth(),
                "linker response-file nesting limit exceeded"
            );
            remaining_files = remaining_files
                .checked_sub(1)
                .context("linker response-file count limit exceeded")?;
            let path = cwd.join(OsStr::from_bytes(response));
            let split = |bytes: &[u8], budget: &mut ResponseBudget| syntax.words(bytes, budget);
            let bytes = match source(&path)? {
                ResponseSource::Captured(bytes) => expansion
                    .expand_captured(&path, bytes, split)
                    .map(|()| bytes.to_vec()),
                ResponseSource::File(physical) => expansion.expand_checked(&physical, split),
            }
            .with_context(|| format!("expand linker response {}", path.display()))?;
            record_response(&mut files, path, bytes)?;
        } else {
            output.push(word);
        }
    }
    *budget = expansion.into_budget();
    Ok((output, files))
}

/// Keep the original argument positions while parsing the linker grammar.
/// The same parser that selects files identifies which tokens may be lowered;
/// option operands such as SONAME, runpath and symbol names remain literal.
#[derive(Clone, Copy, PartialEq, Eq)]
enum ArgumentPhase {
    Expanded,
    RawResponse,
}

struct WordRewrite<'a> {
    path: &'a dyn Fn(&OsStr) -> OsString,
    words: Vec<OsString>,
}

struct LinkWords<'a> {
    phase: ArgumentPhase,
    pending: VecDeque<OsString>,
    next: usize,
    rewrite: Option<WordRewrite<'a>>,
}

impl LinkWords<'_> {
    fn pop_front(&mut self) -> Option<OsString> {
        let word = self.pending.pop_front()?;
        self.next += 1;
        Some(word)
    }

    fn operand(&mut self) -> Result<Option<OsString>> {
        let operand = self.pop_front();
        ensure!(
            operand.is_some() || self.phase == ArgumentPhase::RawResponse,
            "missing linker option operand"
        );
        Ok(operand)
    }

    fn rewrite_path(&mut self, index: usize, prefix: usize, path: &OsStr, list: bool) {
        let Some(WordRewrite {
            path: rewrite,
            words,
        }) = &mut self.rewrite
        else {
            return;
        };
        let lowered = if list {
            let mut bytes = Vec::new();
            for (index, part) in path.as_bytes().split(|byte| *byte == b':').enumerate() {
                if index != 0 {
                    bytes.push(b':');
                }
                bytes.extend(rewrite(OsStr::from_bytes(part)).as_bytes());
            }
            OsString::from_vec(bytes)
        } else {
            rewrite(path)
        };
        if lowered != path {
            let mut bytes = words[index].as_bytes()[..prefix].to_vec();
            bytes.extend(lowered.as_bytes());
            words[index] = OsString::from_vec(bytes);
        }
    }
}

fn path_value(
    arg: &[u8],
    long: &[u8],
    short: Option<&[u8]>,
    pending: &mut LinkWords<'_>,
    list: bool,
) -> Result<Option<OsString>> {
    let next = pending.next;
    let result = value(arg, long, short, pending)?;
    if let Some(path) = &result {
        let (index, prefix) = if pending.next == next {
            (next - 1, arg.len() - path.as_bytes().len())
        } else {
            (next, 0)
        };
        pending.rewrite_path(index, prefix, path, list);
    }
    Ok(result)
}

/// Lower only operands that the linker parser identified as filesystem paths.
pub(super) fn relative_arguments(words: Vec<OsString>, cwd: &Path) -> Result<Vec<OsString>> {
    rewrite_arguments(words, &|path| {
        super::relocation::relative_operand(cwd, path)
    })
}

pub(super) fn rewrite_arguments(
    words: Vec<OsString>,
    rewrite: &dyn Fn(&OsStr) -> OsString,
) -> Result<Vec<OsString>> {
    let (_, words) = CommandInputs::parse_words(
        words,
        InformationOptions::Unknown,
        Some(rewrite),
        ArgumentPhase::Expanded,
    )?;
    words.context("missing rewritten linker arguments")
}

fn value(
    arg: &[u8],
    long: &[u8],
    short: Option<&[u8]>,
    pending: &mut LinkWords<'_>,
) -> Result<Option<OsString>> {
    if arg == long || short == Some(arg) {
        return pending.operand();
    }
    if let Some(rest) = arg
        .strip_prefix(long)
        .and_then(|rest| rest.strip_prefix(b"="))
    {
        return Ok(Some(OsString::from_vec(rest.to_vec())));
    }
    Ok(short
        .and_then(|short| arg.strip_prefix(short))
        .filter(|rest| !rest.is_empty())
        .map(|rest| OsString::from_vec(rest.to_vec())))
}

impl CommandInputs {
    // Environment search paths are deliberately not command path observations.
    // The verified effective execution environment is considered separately
    // by relocation, after redundant loader search entries are removed.
    fn link_paths(&self, cwd: &Path) -> LinkPaths {
        let mut paths = LinkPaths {
            opaque: self.explicit_input_format
                || !self.side_outputs.is_empty()
                || self.reproduce.is_some(),
            preserve_archive_bytes: self.reproduce.is_some(),
            archive_projection: !self.information_exit
                && self.output != LinkOutput::Relocatable
                && !self.explicit_input_format
                && !self.observes_archive_layout
                && self.side_outputs.is_empty()
                && self.reproduce.is_none(),
            ..LinkPaths::default()
        };
        for path in std::iter::once(
            self.primary_output
                .as_deref()
                .unwrap_or_else(|| Path::new("a.out")),
        )
        .chain(self.report_outputs.iter().map(PathBuf::as_path))
        .chain(self.rpath_link.iter().map(PathBuf::as_path))
        {
            paths.observe_command(cwd, path);
        }
        for path in self
            .reproduce
            .as_deref()
            .into_iter()
            .chain(self.side_outputs.iter().map(PathBuf::as_path))
            .chain(self.rpath.iter().map(PathBuf::as_path))
            .chain(self.sysroot.as_deref())
        {
            paths.observe(cwd, path);
        }
        for operand in &self.operands {
            paths.observe_operand(cwd, operand);
        }
        paths
    }

    fn parse_remaining_option(&mut self, arg: &[u8], pending: &mut LinkWords<'_>) -> Result<()> {
        if let Some(style) = value(arg, b"--rsp-quoting", None, pending)? {
            self.response_quoting = Some(style);
            return Ok(());
        }
        if let Some(plugin) =
            value(arg, b"--plugin", None, pending)?.or(value(arg, b"-plugin", None, pending)?)
        {
            // dlopen uses the host loader, not target -L/sysroot search.
            self.operands.push(Operand::Plugin(plugin));
            return Ok(());
        }
        if value(arg, b"--trace-symbol", Some(b"-y"), pending)?.is_some() {
            return Ok(());
        }
        let mut consumed = false;
        for option in [
            b"--version-script".as_slice(),
            b"--dynamic-list",
            b"--retain-symbols-file",
            b"--symbol-ordering-file",
            b"--section-ordering-file",
            b"--call-graph-ordering-file",
            b"--export-dynamic-symbol-list",
            b"--allow-undefined-file",
        ] {
            if let Some(path) = path_value(arg, option, None, pending, false)? {
                self.operands.push(Operand::OpaqueFile(PathBuf::from(path)));
                consumed = true;
                break;
            }
        }
        if consumed {
            return Ok(());
        }
        // GNU ld accepts both --oformat and -oformat. Interpret these
        // before joined -o, which would otherwise invent an output path.
        if let Some(format) =
            value(arg, b"--oformat", None, pending)?.or(value(arg, b"-oformat", None, pending)?)
        {
            self.observes_archive_layout = true;
            self.output_format = Some(format);
            return Ok(());
        }
        if let Some(path) = path_value(arg, b"--output", Some(b"-o"), pending, false)? {
            self.primary_output = Some(path.into());
            return Ok(());
        }
        // Reports describe the actual normalized link. They are delivered
        // separately, but need not pin physical paths or unprojected archives.
        for option in [b"--Map".as_slice(), b"-Map", b"--why-extract"] {
            if let Some(path) = path_value(arg, option, None, pending, false)? {
                self.report_outputs.insert(path.into());
                return Ok(());
            }
        }
        if let Some(path) = value(arg, b"--reproduce", None, pending)? {
            self.reproduce = Some(path.into());
            return Ok(());
        }
        for option in [b"--dependency-file".as_slice(), b"--lto-obj-path"] {
            if let Some(path) = value(arg, option, None, pending)? {
                self.side_outputs.insert(path.into());
                return Ok(());
            }
        }
        Self::consume_nonfile_option(arg, pending)
    }

    fn consume_nonfile_option(arg: &[u8], pending: &mut LinkWords<'_>) -> Result<()> {
        // A separate short-option operand can itself spell an information
        // option. Do not match short prefixes against longer linker options.
        if matches!(arg, b"-A" | b"-P" | b"-F" | b"-f" | b"-y") {
            drop(pending.operand()?);
            return Ok(());
        }
        // Value-taking options that are not input files. Keep this
        // distinct from positional paths; an output might already exist.
        for (long, short) in [
            (b"--entry".as_slice(), Some(b"-e".as_slice())),
            (b"--architecture", None),
            (b"--audit", None),
            (b"--depaudit", None),
            (b"--filter", None),
            (b"--auxiliary", None),
            (b"--trace-symbol", None),
            (b"--undefined", Some(b"-u")),
            (b"--defsym", None),
            (b"--dynamic-linker", Some(b"-I")),
            (b"-dynamic-linker", None),
            (b"--soname", Some(b"-h")),
            (b"-soname", None),
            (b"--wrap", None),
            (b"--hash-style", None),
            (b"--exclude-libs", None),
            (b"--orphan-handling", None),
            (b"--compress-debug-sections", None),
            (b"--sort-section", None),
            (b"--unresolved-symbols", None),
            (b"--error-limit", None),
            (b"--threads", None),
            (b"--image-base", None),
            (b"-flavor", None),
            (b"--export", None),
            (b"--export-if-defined", None),
            (b"--export-dynamic-symbol", None),
            (b"--initial-memory", None),
            (b"--max-memory", None),
            (b"--global-base", None),
            (b"--table-base", None),
            (b"--stack-size", None),
            (b"--section-start", None),
            (b"--fuse-ld", None),
            (b"-fuse-ld", None),
            (b"-z", None),
        ] {
            if value(arg, long, short, pending)?.is_some() {
                break;
            }
        }
        Ok(())
    }

    /// Preserve script-selection options in order: they can change the
    /// built-in script and affect the library mode of subsequent operands.
    fn apply_script_option(&mut self, arg: &[u8]) -> bool {
        let option = match arg {
            b"-shared" | b"--shared" | b"-Bshareable" => {
                self.output = LinkOutput::Shared;
                "-shared"
            }
            b"-pie" | b"--pie" => {
                self.output = LinkOutput::Executable;
                "-pie"
            }
            b"-no-pie" | b"--no-pie" => {
                self.output = LinkOutput::Executable;
                "--no-pie"
            }
            b"-r" | b"-i" | b"--relocatable" | b"-Ur" | b"--Ur" => {
                self.output = LinkOutput::Relocatable;
                self.state.mode = LibraryMode::Static;
                if matches!(arg, b"-Ur" | b"--Ur") {
                    "-Ur"
                } else {
                    "-r"
                }
            }
            b"-n" | b"--nmagic" | b"-nmagic" => {
                self.state.mode = LibraryMode::Static;
                "-n"
            }
            b"-N" | b"--omagic" | b"-omagic" => {
                self.state.mode = LibraryMode::Static;
                "-N"
            }
            // Restores paging, but not dynamic library search.
            b"-no-omagic" | b"--no-omagic" => "--no-omagic",
            _ => return false,
        };
        self.script_options.push(option);
        true
    }

    /// Handle mode and output policy independently of file operands.
    fn apply_state_option(&mut self, arg: &[u8], states: &mut Vec<LibraryState>) -> Result<bool> {
        if self.apply_script_option(arg) {
            return Ok(true);
        }
        match arg {
            b"-Bstatic" | b"-static" | b"--static" | b"-dn" | b"-non_shared" => {
                self.state.mode = LibraryMode::Static;
            }
            b"-Bdynamic" | b"-dy" | b"-call_shared" => self.state.mode = LibraryMode::Dynamic,
            b"--allow-shlib-undefined" => self.allow_shlib_undefined = Some(true),
            b"--no-allow-shlib-undefined" => self.allow_shlib_undefined = Some(false),
            b"--copy-dt-needed-entries" | b"--add-needed" => self.state.copy_needed = true,
            b"--no-copy-dt-needed-entries" | b"--no-add-needed" => self.state.copy_needed = false,
            b"-EB" => self.output_endian = OutputEndian::Big,
            b"-EL" => self.output_endian = OutputEndian::Little,
            b"--as-needed" => self.state.as_needed = true,
            b"--no-as-needed" => self.state.as_needed = false,
            b"--push-state" => states.push(self.state),
            b"--pop-state" => self.state = states.pop().context("unmatched linker --pop-state")?,
            _ => return Ok(false),
        }
        Ok(true)
    }

    fn parse(words: Vec<OsString>, information: InformationOptions) -> Result<Self> {
        Ok(Self::parse_words(words, information, None, ArgumentPhase::Expanded)?.0)
    }

    fn parse_words(
        words: Vec<OsString>,
        information: InformationOptions,
        rewrite: Option<&dyn Fn(&OsStr) -> OsString>,
        phase: ArgumentPhase,
    ) -> Result<(Self, Option<Vec<OsString>>)> {
        let rewrite = rewrite.map(|path| WordRewrite {
            path,
            words: words.clone(),
        });
        // BFD's get_sysroot runs on the expanded argv before getopt.
        // Only the last joined form matters, even when it is also an
        // operand of another option. The separated form is consumed
        // below, but does not select a root. An empty value is explicit.
        let bfd = matches!(information, InformationOptions::Bfd);
        let sysroot = if bfd {
            words.iter().rev().find_map(|word| {
                word.as_bytes()
                    .strip_prefix(b"--sysroot=")
                    .map(|bytes| PathBuf::from(OsStr::from_bytes(bytes)))
            })
        } else {
            None
        };
        let mut pending = LinkWords {
            phase,
            pending: VecDeque::from(words),
            next: 0,
            rewrite,
        };
        let mut result = Self {
            sysroot,
            ..Self::default()
        };
        let mut states = Vec::new();
        let mut default_script = None;
        let mut end_options = false;
        while let Some(word) = pending.pop_front() {
            let arg = word.as_bytes();
            if end_options || !arg.starts_with(b"-") || arg == b"-" {
                pending.rewrite_path(pending.next - 1, 0, &word, false);
                result
                    .operands
                    .push(Operand::File(PathBuf::from(word), result.state.mode));
            } else if arg == b"--" {
                end_options = true;
            } else if information.exits(arg) {
                // All earlier known option operands have been consumed.
                // Keep possible outputs optional: e.g. LLD --reproduce
                // can write its archive even for a version/help exit.
                result.information_exit = true;
            } else if (phase == ArgumentPhase::RawResponse
                && arg == b"--pop-state"
                && states.is_empty())
                || result.apply_state_option(arg, &mut states)?
            {
                // State-only option; no file operand.
            } else {
                result.parse_link_option(arg, &mut pending, bfd, &mut default_script)?;
            }
        }
        ensure!(
            phase == ArgumentPhase::RawResponse || states.is_empty(),
            "unbalanced linker state stack"
        );
        result.finish_operands(default_script);
        Ok((result, pending.rewrite.map(|rewrite| rewrite.words)))
    }

    fn parse_link_option(
        &mut self,
        arg: &[u8],
        pending: &mut LinkWords<'_>,
        bfd: bool,
        default_script: &mut Option<PathBuf>,
    ) -> Result<()> {
        if let Some(path) = path_value(arg, b"--rpath-link", None, pending, true)?.or(path_value(
            arg,
            b"-rpath-link",
            None,
            pending,
            true,
        )?) {
            self.rpath_link.extend(std::env::split_paths(&path));
        } else if let Some(path) =
            value(arg, b"--rpath", None, pending)?.or(value(arg, b"-rpath", None, pending)?)
        {
            self.rpath.extend(std::env::split_paths(&path));
        } else if value(arg, b"--format", Some(b"-b"), pending)?.is_some() {
            // A user-selected format can interpret archive bytes as a
            // raw input rather than as an archive (e.g. -b binary).
            self.explicit_input_format = true;
        } else if let Some(emulation) = value(arg, b"--emulation", Some(b"-m"), pending)? {
            self.observes_archive_layout |= !emulation.as_bytes().starts_with(b"elf");
            self.emulation = Some(emulation);
        } else if matches!(arg, b"-nostdlib" | b"--nostdlib") {
            self.operands.push(Operand::NoStandardLibraries);
        } else if let Some(path) = path_value(arg, b"--library-path", Some(b"-L"), pending, false)?
        {
            self.operands.push(Operand::Search(PathBuf::from(path)));
        } else if let Some(path) = value(arg, b"--sysroot", None, pending)? {
            if !bfd {
                self.sysroot = Some(PathBuf::from(path));
            }
        } else if let Some(name) = value(arg, b"--library", Some(b"-l"), pending)? {
            self.operands.push(Operand::Library(name, self.state.mode));
        } else if [
            b"-Ttext".as_slice(),
            b"-Ttext-segment",
            b"-Tdata",
            b"-Tbss",
            b"-Trodata-segment",
            b"-Tldata-segment",
        ]
        .iter()
        .any(|option| {
            arg == *option
                || arg
                    .strip_prefix(*option)
                    .is_some_and(|rest| rest.starts_with(b"="))
        }) {
            if !arg.contains(&b'=') {
                drop(pending.operand()?);
            }
        } else if let Some(path) = path_value(arg, b"--script", Some(b"-T"), pending, false)? {
            self.operands
                .push(Operand::Script(PathBuf::from(path), self.state.mode));
        } else if let Some(path) =
            path_value(arg, b"--default-script", Some(b"-dT"), pending, false)?
        {
            *default_script = Some(PathBuf::from(path));
        } else if let Some(path) = value(arg, b"--just-symbols", Some(b"-R"), pending)? {
            // GNU -R accepts either a file (symbols) or a directory (rpath).
            self.operands.push(Operand::SymbolsOrDirectory(
                PathBuf::from(path),
                self.state.mode,
            ));
        } else if let Some(option) = value(arg, b"--plugin-opt", None, pending)?.or(value(
            arg,
            b"-plugin-opt",
            None,
            pending,
        )?) {
            // A standalone absolute plugin argument is an executable
            // helper (e.g. GCC lto-wrapper), not a generated output.
            // Plugin-specific options require their own contract.
            if Path::new(&option).is_absolute() {
                self.operands
                    .push(Operand::OpaqueFile(PathBuf::from(option)));
            }
        } else {
            self.parse_remaining_option(arg, pending)?;
        }
        Ok(())
    }

    fn finish_operands(&mut self, default_script: Option<PathBuf>) {
        // BFD's last --default-script is parsed after all arguments, and
        // only if no explicit -T was supplied. It inherits the final mode.
        if let Some(path) = default_script
            && !self
                .operands
                .iter()
                .any(|operand| matches!(operand, Operand::Script(..)))
        {
            self.operands.push(Operand::Script(path, self.state.mode));
        }
        // Both BFD and LLD force archive-only -l search for a relocatable
        // link, including arguments before -r and after -Bdynamic.
        if self.output == LinkOutput::Relocatable {
            for operand in &mut self.operands {
                match operand {
                    Operand::File(_, mode)
                    | Operand::Script(_, mode)
                    | Operand::Library(_, mode)
                    | Operand::SymbolsOrDirectory(_, mode) => *mode = LibraryMode::Static,
                    _ => {}
                }
            }
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
enum ScriptToken {
    Word(OsString),
    Open,
    Close,
    Separator,
}

// Input-list syntax is not shell syntax: punctuation and C-style comments
// delimit tokens. Quoted names can contain whitespace, commas and parentheses.
fn script_tokens(bytes: &[u8]) -> Result<VecDeque<ScriptToken>> {
    let mut tokens = VecDeque::new();
    let mut rest = bytes;
    while let Some((&first, tail)) = rest.split_first() {
        if first.is_ascii_whitespace() {
            rest = tail;
        } else if rest.starts_with(b"/*") {
            let end = rest[2..]
                .windows(2)
                .position(|pair| pair == b"*/")
                .context("unterminated linker script comment")?;
            rest = &rest[end + 4..];
        } else if matches!(first, b'(' | b')' | b',' | b';') {
            tokens.push_back(match first {
                b'(' => ScriptToken::Open,
                b')' => ScriptToken::Close,
                _ => ScriptToken::Separator,
            });
            rest = tail;
        } else if first == b'"' {
            let end = tail
                .iter()
                .position(|byte| *byte == b'"')
                .context("unterminated linker script string")?;
            tokens.push_back(ScriptToken::Word(OsString::from_vec(tail[..end].to_vec())));
            rest = &tail[end + 1..];
        } else {
            let end = rest
                .iter()
                .enumerate()
                .find_map(|(index, byte)| {
                    (byte.is_ascii_whitespace()
                        || matches!(*byte, b'(' | b')' | b',' | b';' | b'"')
                        || rest[index..].starts_with(b"/*"))
                    .then_some(index)
                })
                .unwrap_or(rest.len());
            ensure!(end > 0, "invalid linker script token");
            tokens.push_back(ScriptToken::Word(OsString::from_vec(rest[..end].to_vec())));
            rest = &rest[end..];
        }
    }
    Ok(tokens)
}

#[derive(Debug, PartialEq, Eq)]
enum ScriptInput {
    File(PathBuf),
    Library(OsString),
    Include(PathBuf),
    Search(PathBuf),
}

fn input_list(tokens: &mut VecDeque<ScriptToken>, output: &mut Vec<ScriptInput>) -> Result<()> {
    ensure!(
        tokens.pop_front() == Some(ScriptToken::Open),
        "missing linker script input list"
    );
    let mut depth = 1_usize;
    while depth != 0 {
        match tokens
            .pop_front()
            .context("unterminated linker script input list")?
        {
            ScriptToken::Close => depth -= 1,
            ScriptToken::Separator => {}
            ScriptToken::Word(word) if word == "AS_NEEDED" => {
                ensure!(
                    tokens.pop_front() == Some(ScriptToken::Open),
                    "missing linker script input list"
                );
                depth += 1;
            }
            ScriptToken::Word(word) => {
                if let Some(name) = word.as_bytes().strip_prefix(b"-l") {
                    ensure!(!name.is_empty(), "empty linker script library");
                    output.push(ScriptInput::Library(OsString::from_vec(name.to_vec())));
                } else {
                    output.push(ScriptInput::File(PathBuf::from(word)));
                }
            }
            ScriptToken::Open => bail!("unexpected nested linker script input list"),
        }
    }
    Ok(())
}

fn script_inputs(bytes: &[u8]) -> Result<Vec<ScriptInput>> {
    let mut tokens = script_tokens(bytes)?;
    let mut result = Vec::new();
    while let Some(token) = tokens.pop_front() {
        let ScriptToken::Word(word) = token else {
            continue;
        };
        match word.as_bytes() {
            b"INPUT" | b"GROUP" | b"STARTUP" if tokens.front() == Some(&ScriptToken::Open) => {
                input_list(&mut tokens, &mut result)?;
            }
            b"INCLUDE" => {
                let Some(ScriptToken::Word(path)) = tokens.pop_front() else {
                    bail!("missing linker script INCLUDE path");
                };
                result.push(ScriptInput::Include(PathBuf::from(path)));
            }
            b"SEARCH_DIR" if tokens.front() == Some(&ScriptToken::Open) => {
                tokens.pop_front();
                let Some(ScriptToken::Word(path)) = tokens.pop_front() else {
                    bail!("missing linker script SEARCH_DIR path");
                };
                ensure!(
                    tokens.pop_front() == Some(ScriptToken::Close),
                    "malformed SEARCH_DIR"
                );
                result.push(ScriptInput::Search(PathBuf::from(path)));
            }
            _ => {}
        }
    }
    Ok(result)
}

/// BFD checks `OUTPUT_FORMAT` in a searched linker script before processing
/// its INPUT/GROUP directives. The optional big/little alternatives are
/// selected by the same -EB/-EL switches as the real linker.
pub(super) fn script_output_formats(script: &[u8], endian: OutputEndian) -> Result<Vec<OsString>> {
    let tokens = script_tokens(script)?.into_iter().collect::<Vec<_>>();
    let mut formats = Vec::new();
    for (index, token) in tokens.iter().enumerate() {
        if !matches!(token, ScriptToken::Word(word) if word == "OUTPUT_FORMAT") {
            continue;
        }
        let name = match &tokens[index + 1..] {
            [
                ScriptToken::Open,
                ScriptToken::Word(default),
                ScriptToken::Close,
                ..,
            ] => default,
            [
                ScriptToken::Open,
                ScriptToken::Word(default),
                ScriptToken::Separator,
                ScriptToken::Word(big),
                ScriptToken::Separator,
                ScriptToken::Word(little),
                ScriptToken::Close,
                ..,
            ] => match endian {
                OutputEndian::Default => default,
                OutputEndian::Big => big,
                OutputEndian::Little => little,
            },
            _ => continue,
        };
        formats.push(name.clone());
    }
    Ok(formats)
}

pub(super) fn default_search_paths(script: &[u8]) -> Result<Vec<PathBuf>> {
    Ok(script_inputs(script)?
        .into_iter()
        .filter_map(|input| match input {
            ScriptInput::Search(path) => Some(path),
            _ => None,
        })
        .collect())
}

/// Path spelling that the linker can observe, distinct from the absolute
/// filesystem locators used to capture the selected dependency bytes.
#[derive(Debug, Default, PartialEq, Eq)]
pub(super) struct LinkPaths {
    /// Literal paths (including script contents and runtime runpaths).
    pub absolute: BTreeSet<PathBuf>,
    /// Absolute command operands the linker grammar can rewrite. Keep
    /// separate from literal paths, even when both refer to the same file.
    pub command_absolute: BTreeSet<PathBuf>,
    pub relative: BTreeSet<PathBuf>,
    pub scripts: BTreeSet<PathBuf>,
    pub opaque: bool,
    pub archive_projection: bool,
    /// A reproduction archive copies input files verbatim, not merely their link semantics.
    pub preserve_archive_bytes: bool,
}

impl LinkPaths {
    fn observe(&mut self, cwd: &Path, path: &Path) {
        if path.is_absolute() {
            self.absolute.insert(path.to_owned());
        } else {
            self.relative.insert(cwd.join(path));
        }
    }

    fn observe_command(&mut self, cwd: &Path, path: &Path) {
        if path.is_absolute() {
            self.command_absolute.insert(path.to_owned());
        } else {
            self.observe(cwd, path);
        }
    }

    fn observe_operand(&mut self, cwd: &Path, operand: &Operand) {
        match operand {
            Operand::File(path, _) | Operand::Script(path, _) => self.observe_command(cwd, path),
            Operand::OpaqueFile(path) | Operand::SymbolsOrDirectory(path, _) => {
                self.observe(cwd, path);
            }
            Operand::Library(..) | Operand::Search(_) | Operand::NoStandardLibraries => {}
            // Plugin lookup belongs to the host loader. Only an absolute
            // compiler-selected built-in plugin can participate in relocation;
            // the caller recognizes that role in the captured driver plan.
            Operand::Plugin(plugin) => {
                let path = Path::new(plugin);
                if path.is_absolute() {
                    self.absolute.insert(path.to_owned());
                } else {
                    self.opaque = true;
                }
            }
        }
    }
}

/// A selection-only GNU linker script has no section selectors, output
/// naming directives or expressions that can observe a relocated filename.
fn selection_script(bytes: &[u8]) -> Result<bool> {
    let mut tokens = script_tokens(bytes)?;
    while let Some(token) = tokens.pop_front() {
        let ScriptToken::Word(word) = token else {
            if token == ScriptToken::Separator {
                continue;
            }
            return Ok(false);
        };
        match word.as_bytes() {
            b"INCLUDE" => {
                if !matches!(tokens.pop_front(), Some(ScriptToken::Word(_))) {
                    return Ok(false);
                }
            }
            b"INPUT" | b"GROUP" | b"STARTUP" | b"SEARCH_DIR" | b"OUTPUT_FORMAT"
            | b"OUTPUT_ARCH" | b"TARGET" => {
                if tokens.pop_front() != Some(ScriptToken::Open) {
                    return Ok(false);
                }
                let mut depth = 1_usize;
                while depth != 0 {
                    match tokens.pop_front() {
                        Some(ScriptToken::Open) => depth += 1,
                        Some(ScriptToken::Close) => depth -= 1,
                        Some(_) => {}
                        None => return Ok(false),
                    }
                }
            }
            _ => return Ok(false),
        }
    }
    Ok(true)
}

/// The selected linker can either promise a file on successful exit or
/// conditionally emit it (e.g. import libraries from lazy COFF exports).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum OutputPresence {
    Required,
    Optional,
}

impl OutputPresence {
    pub(super) const fn required(self) -> bool {
        matches!(self, Self::Required)
    }
}

/// Resolve a GNU-compatible link command in a caller-supplied logical
/// filesystem. Absent candidate paths are never captured. A subsequently
/// created higher-priority candidate changes the resolved path on the next
/// discovery; it does not depend on hashing the directory's contents.
#[derive(Debug, Default, PartialEq, Eq)]
pub(super) struct LinkClosure {
    pub files: BTreeSet<PathBuf>,
    pub archives: BTreeSet<PathBuf>,
    pub opaque_files: BTreeSet<PathBuf>,
    pub plugins: Vec<OsString>,
    pub directories: BTreeSet<PathBuf>,
    pub outputs: BTreeMap<PathBuf, OutputPresence>,
    pub primary_output: Option<PathBuf>,
    pub executable: bool,
    /// Metadata parsed to establish output names or other execution
    /// contracts must be packaged from those exact bytes.
    pub snapshots: BTreeMap<PathBuf, Vec<u8>>,
    pub information_exit: bool,
    pub incomplete: bool,
    pub paths: LinkPaths,
    // Order and selection matter even when the set of accessed files is
    // unchanged. Keep successful transitive lookup observations for
    // verifying alternate loader search contracts.
    needed: Vec<NeededResolution>,
}

#[derive(Debug, PartialEq, Eq)]
struct NeededResolution {
    requester: PathBuf,
    name: OsString,
    candidates: Vec<PathBuf>,
    selected: Option<PathBuf>,
}

/// The caller can supply a file only if no actual worker mutation
/// prevents that pathname from naming it during the live invocation.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum LinkFileState {
    Caller,
    Generated,
    Shadowed,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum InputPresence {
    Physical,
    Generated,
    Shadowed,
    Missing,
}

impl InputPresence {
    fn observe(
        path: &Path,
        file_state: &dyn Fn(&Path) -> Result<LinkFileState>,
        physical: &dyn Fn(&Path) -> Result<PathBuf>,
    ) -> Result<Self> {
        match file_state(path)? {
            LinkFileState::Generated => return Ok(Self::Generated),
            LinkFileState::Shadowed => return Ok(Self::Shadowed),
            LinkFileState::Caller => {}
        }
        match fs::metadata(physical(path)?) {
            Ok(metadata) if metadata.is_file() => Ok(Self::Physical),
            Ok(_) => Ok(Self::Missing),
            Err(error)
                if matches!(
                    error.kind(),
                    std::io::ErrorKind::NotFound | std::io::ErrorKind::NotADirectory
                ) =>
            {
                Ok(Self::Missing)
            }
            Err(error) => Err(error.into()),
        }
    }

    const fn exists(self) -> bool {
        matches!(self, Self::Physical | Self::Generated)
    }
}

impl LinkClosure {
    fn record_input(
        &mut self,
        path: &Path,
        required: bool,
        file_state: &dyn Fn(&Path) -> Result<LinkFileState>,
        physical: &dyn Fn(&Path) -> Result<PathBuf>,
    ) -> Result<InputPresence> {
        let presence = InputPresence::observe(path, file_state, physical)?;
        match presence {
            InputPresence::Physical => {
                self.files.insert(path.to_owned());
            }
            InputPresence::Missing => {
                ensure!(!required, "missing linker input {}", path.display());
                self.incomplete = true;
            }

            InputPresence::Generated | InputPresence::Shadowed => {}
        }
        Ok(presence)
    }
}

// Preserve the recursive linker's depth-first ordering without putting an
// untrusted number of archives, scripts or search continuations on the Rust
// call stack. Search candidates are frozen when that search begins.
enum Visit {
    File {
        path: PathBuf,
        script: Option<PathBuf>,
        mode: LibraryMode,
        force_script: bool,
    },
    Selected {
        path: PathBuf,
        mode: LibraryMode,
        force_script: bool,
    },
    Search {
        name: OsString,
        candidates: std::vec::IntoIter<PathBuf>,
        mode: LibraryMode,
    },
    Directive {
        input: ScriptInput,
        script: PathBuf,
        mode: LibraryMode,
    },
    Finished {
        visit: FileVisit,
        identity: ContainerIdentity,
    },
    Library {
        name: OsString,
        mode: LibraryMode,
    },
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct FileVisit {
    path: PathBuf,
    mode: LibraryMode,
    force_script: bool,
    explicit_phase: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct ContainerIdentity {
    relative: RelativeFileIdentity,
    mode: LibraryMode,
    script: bool,
    sysrooted: bool,
}

#[derive(Default)]
struct Traversal {
    pending: Vec<Visit>,
    active: BTreeSet<ContainerIdentity>,
    // BFD parses command scripts (and their INCLUDE directives) while
    // parsing argv, but defers INPUT/GROUP entries to the link input phase.
    deferred: Option<Vec<Visit>>,
}

impl Traversal {
    fn input(&mut self, visit: Visit) {
        if let Some(deferred) = &mut self.deferred {
            deferred.push(visit);
        } else {
            self.pending.push(visit);
        }
    }

    fn enter(&mut self, visit: FileVisit, identity: ContainerIdentity) -> Result<()> {
        ensure!(
            self.active.insert(identity.clone()),
            "recursive linker container {}",
            visit.path.display()
        );
        self.pending.push(Visit::Finished { visit, identity });
        Ok(())
    }
}

enum Compatibility {
    Match,
    Skip,
    InspectThenSkip,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum SearchOrigin {
    CommandLine,
    Script,
}

struct Resolver<'a> {
    cwd: &'a Path,
    physical: &'a dyn Fn(&Path) -> Result<PathBuf>,
    file_state: &'a dyn Fn(&Path) -> Result<LinkFileState>,
    search: Vec<PathBuf>,
    // BFD's DT_NEEDED fallback visits non-command-line entries only.
    // Keep this order independently of deduplication for ordinary -l.
    implicit_search: Vec<PathBuf>,
    standard_libraries: bool,
    sysroot: Option<PathBuf>,
    closure: LinkClosure,
    visited: BTreeSet<FileVisit>,
    target: Option<Identity>,
    shared_libraries: VecDeque<(PathBuf, DynamicInfo)>,
    observed_dsos: BTreeSet<PathBuf>,
    sonames: BTreeSet<OsString>,
    follow_needed: bool,
    as_needed: bool,
    rpath: Vec<PathBuf>,
    rpath_link: Vec<PathBuf>,
    configuration: LinkerSearch,
}

impl LinkClosure {
    /// Compare the selected graph, not advisory path relocation metadata.
    pub(super) fn same_selection(&self, other: &Self) -> bool {
        self.files == other.files
            && self.archives == other.archives
            && self.opaque_files == other.opaque_files
            && self.plugins == other.plugins
            && self.directories == other.directories
            && self.outputs == other.outputs
            && self.executable == other.executable
            && self.snapshots == other.snapshots
            && self.information_exit == other.information_exit
            && self.incomplete == other.incomplete
            && self.needed == other.needed
    }

    #[cfg(test)]
    pub(super) fn discover(
        words: &[OsString],
        cwd: &Path,
        configuration: LinkerSearch,
        physical: &dyn Fn(&Path) -> Result<PathBuf>,
        virtual_file: &dyn Fn(&Path) -> bool,
    ) -> Result<Self> {
        let syntax = ResponseSyntax::for_linker(configuration.coff, words)?;
        let (expanded, response_files) =
            expand_response(words, cwd, syntax, &mut ResponseBudget::default(), |path| {
                Ok(ResponseSource::File(physical(path)?))
            })?;
        Self::discover_prepared(
            expanded,
            cwd,
            configuration,
            response_files.into_keys().collect(),
            physical,
            &|path| {
                Ok(if virtual_file(path) {
                    LinkFileState::Generated
                } else {
                    LinkFileState::Caller
                })
            },
            &|path, budget| budget.read(&physical(path)?),
        )
    }

    /// The driver has already interpreted the actual selected linker's
    /// response files. Defaults, dependency selection and relocation must
    /// all use those same words, without reading @files again.
    pub(super) fn discover_prepared(
        expanded: Vec<OsString>,
        cwd: &Path,
        configuration: LinkerSearch,
        response_paths: BTreeSet<PathBuf>,
        physical: &dyn Fn(&Path) -> Result<PathBuf>,
        file_state: &dyn Fn(&Path) -> Result<LinkFileState>,
        read_contents: &dyn Fn(&Path, &mut ResponseBudget) -> Result<Vec<u8>>,
    ) -> Result<Self> {
        ensure!(cwd.is_absolute(), "linker cwd must be absolute");
        let mut closure = if configuration.coff {
            coff::discover(
                expanded,
                cwd,
                &configuration,
                response_paths,
                physical,
                file_state,
                read_contents,
            )
        } else {
            Self::discover_elf(
                expanded,
                cwd,
                configuration,
                response_paths,
                physical,
                file_state,
            )
        }?;
        closure.remove_unreachable_optional_outputs(physical)?;
        Ok(closure)
    }

    /// Conditional outputs do not require the caller to create an otherwise
    /// unused directory. Preserve its absence in the sandbox: an actual
    /// attempt to write there must still fail instead of manufacturing a
    /// directory that the original linker could not open.
    fn remove_unreachable_optional_outputs(
        &mut self,
        physical: &dyn Fn(&Path) -> Result<PathBuf>,
    ) -> Result<()> {
        let mut unavailable = Vec::new();
        for (path, presence) in &self.outputs {
            if presence.required() {
                continue;
            }
            let parent = path.parent().context("missing optional output parent")?;
            match physical(parent)?.metadata() {
                Ok(metadata) if metadata.is_dir() => {}
                Ok(_) => unavailable.push(path.clone()),
                Err(error)
                    if matches!(
                        error.kind(),
                        std::io::ErrorKind::NotFound | std::io::ErrorKind::NotADirectory
                    ) =>
                {
                    unavailable.push(path.clone());
                }
                Err(error) => return Err(error.into()),
            }
        }
        for path in unavailable {
            self.outputs.remove(&path);
        }
        Ok(())
    }

    fn elf_outputs(
        cwd: &Path,
        primary: PathBuf,
        side: BTreeSet<PathBuf>,
        reports: BTreeSet<PathBuf>,
        information_exit: bool,
    ) -> BTreeMap<PathBuf, OutputPresence> {
        let presence = if information_exit {
            OutputPresence::Optional
        } else {
            OutputPresence::Required
        };
        std::iter::once(primary)
            .chain(side)
            .chain(reports)
            .map(|path| (cwd.join(path), presence))
            .collect()
    }

    fn discover_elf(
        expanded: Vec<OsString>,
        cwd: &Path,
        configuration: LinkerSearch,
        response_files: BTreeSet<PathBuf>,
        physical: &dyn Fn(&Path) -> Result<PathBuf>,
        file_state: &dyn Fn(&Path) -> Result<LinkFileState>,
    ) -> Result<Self> {
        let information = if configuration.bfd {
            InformationOptions::Bfd
        } else {
            configuration.information
        };
        let mut command = CommandInputs::parse(expanded, information)?;
        if configuration.bfd {
            command.sysroot = command
                .sysroot
                .or_else(|| configuration.default_sysroot.clone())
                .filter(|root| !root.as_os_str().is_empty() && root != Path::new("/"));
        }
        command.reproduce = command
            .reproduce
            .or_else(|| configuration.reproduce.clone());
        let paths = command.link_paths(cwd);
        let CommandInputs {
            sysroot,
            operands,
            rpath,
            rpath_link,
            output,
            script_options: _,
            primary_output,
            mut side_outputs,
            reproduce,
            report_outputs,
            allow_shlib_undefined,
            explicit_input_format,
            information_exit,
            response_quoting: _,
            emulation: _,
            output_endian: _,
            output_format: _,
            observes_archive_layout: _,
            state,
        } = command;
        let primary_output = primary_output.unwrap_or_else(|| PathBuf::from("a.out"));
        let bfd = configuration.bfd;
        let follow_needed = bfd
            && output != LinkOutput::Relocatable
            && (state.copy_needed
                || !allow_shlib_undefined.unwrap_or(output == LinkOutput::Shared));
        let default_paths = configuration.default_paths.clone();
        side_outputs.extend(reproduce.filter(|path| !path.as_os_str().is_empty()));
        let outputs = Self::elf_outputs(
            cwd,
            primary_output.clone(),
            side_outputs,
            report_outputs,
            information_exit,
        );
        let mut resolver = Resolver {
            cwd,
            physical,
            file_state,
            search: Vec::new(),
            implicit_search: Vec::new(),
            standard_libraries: true,
            sysroot: sysroot.map(|path| cwd.join(path)),
            closure: Self {
                primary_output: Some(cwd.join(primary_output)),
                executable: output == LinkOutput::Executable,
                outputs,
                information_exit,
                paths,
                ..Self::default()
            },
            visited: BTreeSet::new(),
            target: None,
            shared_libraries: VecDeque::new(),
            observed_dsos: BTreeSet::new(),
            sonames: BTreeSet::new(),
            follow_needed,
            as_needed: state.as_needed,
            rpath,
            rpath_link,
            configuration,
        };
        // The first pathname candidate of each explicit file is independent.
        // Leave fallback directories and transitive script/archive selection
        // to the ordered resolver below.
        preflight_paths(
            cwd,
            operands.iter().filter_map(|operand| match operand {
                Operand::File(path, _) | Operand::Script(path, _) | Operand::OpaqueFile(path) => {
                    Some(path.as_path())
                }
                _ => None,
            }),
            file_state,
        )?;
        resolver.resolve_operands(operands, default_paths, response_files)?;
        resolver.transitive_shared_libraries()?;
        if explicit_input_format {
            resolver.closure.archives.clear();
        }
        Ok(resolver.closure)
    }
}

fn preflight_paths<'a>(
    cwd: &Path,
    paths: impl IntoIterator<Item = &'a Path>,
    file_state: &dyn Fn(&Path) -> Result<LinkFileState>,
) -> Result<()> {
    super::super::link_capture::collect_probes(paths, |path| {
        file_state(&cwd.join(path)).map(|_| ())
    })
}

impl Resolver<'_> {
    fn resolve_operands(
        &mut self,
        operands: Vec<Operand>,
        default_paths: Vec<PathBuf>,
        response_files: BTreeSet<PathBuf>,
    ) -> Result<()> {
        // In BFD, explicit scripts are parsed at their argv position:
        // SEARCH_DIR and INCLUDE see only paths established so far, and
        // actual input entries are processed after command parsing. LLD
        // precollects every -L and parses scripts with the inputs.
        let mut explicit = BTreeMap::new();
        // LLD treats --nostdlib as a global policy. BFD applies it
        // while parsing argv, without removing earlier SEARCH_DIRs.
        if !self.configuration.bfd
            && operands
                .iter()
                .any(|operand| matches!(operand, Operand::NoStandardLibraries))
        {
            self.standard_libraries = false;
        }
        for (index, operand) in operands.iter().enumerate() {
            match operand {
                Operand::NoStandardLibraries => self.standard_libraries = false,
                Operand::Search(directory) => {
                    self.add_search(directory, SearchOrigin::CommandLine)?;
                }
                Operand::Script(path, mode) if self.configuration.bfd => {
                    let visits = self.parse_explicit_script(path, *mode)?;
                    explicit.insert(index, visits);
                }
                _ => {}
            }
        }
        for directory in default_paths {
            self.add_search(&directory, SearchOrigin::Script)?;
        }
        self.infer_target(&operands)?;
        if self.configuration.missing == MissingInputPolicy::Observed {
            self.preflight_libraries(&operands)?;
        }
        for response in response_files {
            self.record_opaque(&self.cwd.join(response))?;
        }
        for (index, operand) in operands.into_iter().enumerate() {
            if let Some(visits) = explicit.remove(&index) {
                for visit in visits {
                    self.traverse(visit)?;
                }
            } else {
                self.operand(operand)?;
            }
        }
        Ok(())
    }

    fn operand(&mut self, operand: Operand) -> Result<()> {
        match operand {
            Operand::File(path, mode) => self.file(&path, None, mode, false)?,
            Operand::Script(path, mode) => self.file(&path, None, mode, true)?,
            Operand::OpaqueFile(path) => {
                if let Some(path) = self.find(&path, None)? {
                    self.record_opaque(&path)?;
                }
            }
            Operand::Plugin(plugin) => self.closure.plugins.push(plugin),
            Operand::SymbolsOrDirectory(path, mode) => {
                if !(self.physical)(&self.cwd.join(&path))?.is_dir() {
                    self.file(&path, None, mode, false)?;
                    if let Some(path) = self.find(&path, None)? {
                        self.record_opaque(&path)?;
                    }
                }
            }
            Operand::Library(name, mode) => self.traverse(Visit::Library { name, mode })?,
            Operand::Search(_) | Operand::NoStandardLibraries => {}
        }
        Ok(())
    }

    fn infer_target(&mut self, operands: &[Operand]) -> Result<()> {
        // BFD can inspect and skip incompatible candidates before reaching
        // a usable library. The actual dependency file includes the skipped
        // files, so they must also be declared. Infer the target from an
        // explicit object or archive rather than the worker architecture.
        if self.configuration.bfd {
            for operand in operands {
                let Operand::File(path, _) = operand else {
                    continue;
                };
                let path = match self.find(path, None) {
                    Ok(Some(path)) => path,
                    Err(error)
                        if error
                            .downcast_ref::<super::super::link_capture::NeedLinkProbe>()
                            .is_some() =>
                    {
                        return Err(error);
                    }
                    Ok(None) | Err(_) => continue,
                };
                if (self.file_state)(&path)? == LinkFileState::Caller
                    && let Some(identity) = Identity::read(&(self.physical)(&path)?)?
                {
                    self.target = Some(identity);
                    break;
                }
            }
        }
        Ok(())
    }

    fn add_search(&mut self, path: &Path, origin: SearchOrigin) -> Result<()> {
        if origin == SearchOrigin::Script && !self.standard_libraries {
            return Ok(());
        }
        let bytes = path.as_os_str().as_bytes();
        let resolved = if let Some(rest) = bytes
            .strip_prefix(b"=")
            .or_else(|| bytes.strip_prefix(b"$SYSROOT"))
        {
            self.sysroot
                .as_deref()
                .unwrap_or_else(|| Path::new("/"))
                .join(OsStr::from_bytes(rest.strip_prefix(b"/").unwrap_or(rest)))
        } else {
            self.cwd.join(path)
        };
        if bytes.starts_with(b"=") || bytes.starts_with(b"$SYSROOT") {
            self.closure.paths.observe(self.cwd, &resolved);
        } else if origin == SearchOrigin::CommandLine {
            self.closure.paths.observe_command(self.cwd, path);
        } else {
            self.closure.paths.observe(self.cwd, path);
        }
        if origin == SearchOrigin::Script && !self.implicit_search.contains(&resolved) {
            self.implicit_search.push(resolved.clone());
        }
        if !self.search.contains(&resolved) {
            if (self.physical)(&resolved)?.is_dir() {
                self.closure.directories.insert(resolved.clone());
            }
            self.search.push(resolved);
        }
        Ok(())
    }

    fn exists(&self, path: &Path) -> Result<bool> {
        Ok(InputPresence::observe(path, self.file_state, self.physical)?.exists())
    }

    fn find(&mut self, path: &Path, script: Option<&Path>) -> Result<Option<PathBuf>> {
        if path.is_absolute() {
            if let (Some(script), Some(root)) = (script, &self.sysroot)
                && script.starts_with(root)
            {
                return Ok(Some(root.join(path.strip_prefix("/")?)));
            }
            return Ok(Some(path.to_owned()));
        }
        // GNU ld resolves INPUT and INCLUDE relative to cwd, then search
        // directories; the path of a thin archive member is handled separately.
        let local = self.cwd.join(path);
        if self.exists(&local)? {
            return Ok(Some(local));
        }
        for directory in &self.search {
            let candidate = directory.join(path);
            if self.exists(&candidate)? {
                return Ok(Some(candidate));
            }
        }
        if self.configuration.missing == MissingInputPolicy::Observed {
            self.closure.incomplete = true;
            return Ok(None);
        }
        bail!("linker input {} not found", path.display())
    }

    fn find_bfd_script(&mut self, path: &Path) -> Result<Option<PathBuf>> {
        // Command scripts use literal lookup before library search, unlike
        // absolute INPUT paths in a sysrooted script. BFD concatenates
        // search directories even when the requested name starts with /.
        let local = self.cwd.join(path);
        if self.exists(&local)? {
            return Ok(Some(local));
        }
        let suffix = path.strip_prefix("/").unwrap_or(path);
        for directory in &self.search {
            let candidate = directory.join(suffix);
            if self.exists(&candidate)? {
                return Ok(Some(candidate));
            }
        }
        if let Some(query) = &self.configuration.script_directory
            && let Some(directory) = query.directory()?
        {
            let candidate = directory.join(suffix);
            if self.exists(&candidate)? {
                return Ok(Some(candidate));
            }
        }
        if self.configuration.missing == MissingInputPolicy::Observed {
            self.closure.incomplete = true;
            return Ok(None);
        }
        bail!("linker script {} not found", path.display())
    }

    fn compatibility(&mut self, candidate: &Path) -> Result<Compatibility> {
        if !self.configuration.bfd || (self.file_state)(candidate)? != LinkFileState::Caller {
            return Ok(Compatibility::Match);
        }
        let physical = (self.physical)(candidate)?;
        if let Some(identity) = Identity::read(&physical)? {
            return Ok(if self.target.is_some_and(|target| target != identity) {
                // A thin archive can cause BFD to open its member even
                // while deciding whether the archive matches.
                Compatibility::InspectThenSkip
            } else {
                Compatibility::Match
            });
        }
        let Some(format) = &self.configuration.output_format else {
            return Ok(Compatibility::Match);
        };
        let mut file = sccache_bounded_io::open_regular(&physical)?;
        let mut bytes = Vec::new();
        (&mut file).take(64).read_to_end(&mut bytes)?;
        // Non-ELF objects and archives without an identifiable member
        // are not linker scripts.
        if bytes.starts_with(b"!<arch>\n")
            || bytes.starts_with(b"!<thin>\n")
            || bytes.starts_with(b"BC\xc0\xde")
            || bytes.starts_with(b"\xde\xc0\x17\x0b")
            || bytes.starts_with(b"\0asm")
            || object::FileKind::parse(bytes.as_slice()).is_ok()
        {
            return Ok(Compatibility::Match);
        }
        file.read_to_end(&mut bytes)?;
        if script_output_formats(&bytes, format.endian)?
            .iter()
            .any(|name| *name != format.name)
        {
            // The rejected script itself is an observed dependency. Its
            // children are not: BFD never processes its input directives.
            self.record(candidate)?;
            return Ok(Compatibility::Skip);
        }
        Ok(Compatibility::Match)
    }

    fn library_candidates(&self, name: &OsStr, mode: LibraryMode) -> Result<Vec<PathBuf>> {
        let bytes = name.as_bytes();
        ensure!(!bytes.is_empty(), "empty linker library name");
        let names = bytes.strip_prefix(b":").map_or_else(
            || {
                let make =
                    |suffix: &[u8]| OsString::from_vec([b"lib".as_slice(), bytes, suffix].concat());
                match mode {
                    LibraryMode::Static => vec![make(b".a")],
                    LibraryMode::Dynamic => vec![make(b".so"), make(b".a")],
                }
            },
            |exact| vec![OsString::from_vec(exact.to_vec())],
        );
        Ok(self
            .search
            .iter()
            .flat_map(|directory| names.iter().map(move |name| directory.join(name)))
            .collect())
    }

    fn library_visit(&self, name: &OsStr, mode: LibraryMode) -> Result<Visit> {
        Ok(Visit::Search {
            name: name.to_owned(),
            candidates: self.library_candidates(name, mode)?.into_iter(),
            mode,
        })
    }

    /// The established search list is an ordered prefix of any later
    /// script-extended list. Batch only the first unresolved candidate of
    /// each independent explicit library. Never select a candidate here,
    /// probe past a known hit, or guess dependencies inside linker scripts.
    fn preflight_libraries(&self, operands: &[Operand]) -> Result<()> {
        use super::super::link_capture::{NeedLinkProbe, collect_probes};
        collect_probes(operands, |operand| {
            let Operand::Library(name, mode) = operand else {
                return Ok(());
            };
            for path in self.library_candidates(name, *mode)? {
                match self.exists(&path) {
                    Ok(false) => {}
                    Err(error) if error.downcast_ref::<NeedLinkProbe>().is_some() => {
                        return Err(error);
                    }
                    // Compatibility, permission errors, and all later
                    // search decisions belong to the actual ordered resolver.
                    Ok(true) | Err(_) => break,
                }
            }
            Ok(())
        })
    }

    fn resolve_visit(
        &mut self,
        path: PathBuf,
        script: Option<&Path>,
        mode: LibraryMode,
        force_script: bool,
    ) -> Result<Option<Visit>> {
        // BFD searches bare INPUT/GROUP names like libraries, skipping
        // incompatible search candidates. INCLUDE does not use this rule.
        if script.is_some()
            && !force_script
            && !path.is_absolute()
            && self.configuration.bfd
            && !self.exists(&self.cwd.join(&path))?
        {
            let candidates = self
                .search
                .iter()
                .map(|directory| directory.join(&path))
                .collect::<Vec<_>>()
                .into_iter();
            return Ok(Some(Visit::Search {
                name: path.into_os_string(),
                candidates,
                mode,
            }));
        }
        let Some(path) = (if force_script && self.configuration.bfd {
            self.find_bfd_script(&path)?
        } else {
            self.find(&path, script)?
        }) else {
            return Ok(None);
        };
        Ok(Some(Visit::Selected {
            path,
            mode,
            force_script,
        }))
    }

    fn search_visit(
        &mut self,
        name: OsString,
        mut candidates: std::vec::IntoIter<PathBuf>,
        mode: LibraryMode,
        pending: &mut Vec<Visit>,
    ) -> Result<()> {
        while let Some(path) = candidates.next() {
            if !self.exists(&path)? {
                continue;
            }
            match self.compatibility(&path)? {
                Compatibility::Match => {
                    pending.push(Visit::Selected {
                        path,
                        mode,
                        force_script: false,
                    });
                    return Ok(());
                }
                Compatibility::Skip => {}
                Compatibility::InspectThenSkip => {
                    pending.push(Visit::Search {
                        name,
                        candidates,
                        mode,
                    });
                    pending.push(Visit::Selected {
                        path,
                        mode,
                        force_script: false,
                    });
                    return Ok(());
                }
            }
        }
        if self.configuration.missing == MissingInputPolicy::Observed {
            self.closure.incomplete = true;
            return Ok(());
        }
        bail!(
            "linker input {} not found for target",
            name.to_string_lossy()
        )
    }

    fn traverse(&mut self, root: Visit) -> Result<()> {
        self.drive(&mut Traversal {
            pending: vec![root],
            ..Traversal::default()
        })
    }

    fn parse_explicit_script(&mut self, path: &Path, mode: LibraryMode) -> Result<Vec<Visit>> {
        let mut traversal = Traversal {
            pending: vec![Visit::File {
                path: path.to_owned(),
                script: None,
                mode,
                force_script: true,
            }],
            deferred: Some(Vec::new()),
            ..Traversal::default()
        };
        self.drive(&mut traversal)?;
        traversal
            .deferred
            .take()
            .context("missing deferred script input list")
    }

    fn drive(&mut self, traversal: &mut Traversal) -> Result<()> {
        while let Some(visit) = traversal.pending.pop() {
            match visit {
                Visit::File {
                    path,
                    script,
                    mode,
                    force_script,
                } => {
                    if let Some(selected) =
                        self.resolve_visit(path, script.as_deref(), mode, force_script)?
                    {
                        traversal.pending.push(selected);
                    }
                }
                Visit::Selected {
                    path,
                    mode,
                    force_script,
                } => {
                    self.visit_selected(path, mode, force_script, traversal)?;
                }
                Visit::Search {
                    name,
                    candidates,
                    mode,
                } => {
                    self.search_visit(name, candidates, mode, &mut traversal.pending)?;
                }
                Visit::Finished { visit, identity } => {
                    traversal.active.remove(&identity);
                    self.visited.insert(visit);
                }
                Visit::Library { name, mode } => {
                    traversal.pending.push(self.library_visit(&name, mode)?);
                }
                Visit::Directive {
                    input,
                    script,
                    mode,
                } => match input {
                    ScriptInput::File(input) => {
                        self.closure.paths.observe(self.cwd, &input);
                        traversal.input(Visit::File {
                            path: input,
                            script: Some(script),
                            mode,
                            force_script: false,
                        });
                    }
                    ScriptInput::Include(input) => {
                        self.closure.paths.observe(self.cwd, &input);
                        traversal.pending.push(Visit::File {
                            path: input,
                            script: Some(script),
                            mode,
                            force_script: true,
                        });
                    }
                    ScriptInput::Library(name) => traversal.input(Visit::Library { name, mode }),
                    ScriptInput::Search(directory) => {
                        self.add_search(&directory, SearchOrigin::Script)?;
                    }
                },
            }
        }
        Ok(())
    }

    fn transitive_shared_libraries(&mut self) -> Result<()> {
        if !self.follow_needed {
            return Ok(());
        }
        let mut visited_needed = BTreeSet::new();
        // GNU ld walks the append-only DT_NEEDED list in encounter order.
        // A newly discovered DSO goes after all already queued requesters.
        while let Some((path, info)) = self.shared_libraries.pop_front() {
            let search = self.needed_search(&info);
            let needed = info.needed;
            for name in needed {
                if self.sonames.contains(&name) || !visited_needed.insert(name.clone()) {
                    continue;
                }
                let mut candidate = None;
                let mut candidates = Vec::new();
                let mut preferred = false;
                for directory in &search {
                    let path = directory.candidate(self.cwd, &name, &path, info.identity);
                    if !self.exists(&path)? {
                        continue;
                    }
                    candidates.push(path.clone());
                    if (self.file_state)(&path)? == LinkFileState::Generated {
                        candidate = Some(path);
                        break;
                    }
                    let physical = (self.physical)(&path)?;
                    let Some(info) = DynamicInfo::read(&physical)? else {
                        continue;
                    };
                    self.record(&path)?;
                    if self.target.is_some() && info.identity != self.target {
                        continue;
                    }
                    let libc = info.has_libc();
                    if candidate.is_none() || (!preferred && libc) {
                        candidate = Some(path);
                        preferred = libc;
                    }
                    if !self.as_needed || libc {
                        break;
                    }
                }
                self.closure.needed.push(NeededResolution {
                    requester: path.clone(),
                    name: name.clone(),
                    candidates,
                    selected: candidate.clone(),
                });
                if let Some(path) = candidate {
                    self.sonames.insert(name);
                    self.file(&path, None, LibraryMode::Dynamic, false)?;
                }
                // A missing DT_NEEDED library is a warning in GNU ld and
                // can still produce a valid executable. Preserve that
                // behavior; the final sandbox has the same absence.
            }
        }
        Ok(())
    }

    fn needed_search(&self, info: &DynamicInfo) -> Vec<NeededSearch> {
        let mut search = Vec::new();
        search.extend(self.rpath_link.iter().cloned().map(NeededSearch::Runtime));
        let rooted = |directory: &Path| {
            if let Some(root) = &self.sysroot
                && let Ok(relative) = directory.strip_prefix("/")
            {
                return root.join(relative);
            }
            directory.to_owned()
        };
        search.extend(
            self.rpath
                .iter()
                .map(|directory| NeededSearch::Runtime(rooted(directory))),
        );
        if self.configuration.native {
            if self.rpath_link.is_empty() && self.rpath.is_empty() {
                search.extend(
                    self.configuration
                        .ld_run_path
                        .iter()
                        .cloned()
                        .map(NeededSearch::Runtime),
                );
            }
            search.extend(
                self.configuration
                    .ld_library_path
                    .iter()
                    .cloned()
                    .map(NeededSearch::Runtime),
            );
            search.extend(
                info.runpath
                    .as_ref()
                    .unwrap_or(&info.rpath)
                    .iter()
                    .map(|directory| NeededSearch::Runtime(rooted(directory))),
            );
        }
        // BFD's final non-command-line directory search uses literal names,
        // unlike rpath and environment path lists which expand tokens.
        search.extend(
            self.implicit_search
                .iter()
                .cloned()
                .map(NeededSearch::Literal),
        );
        search
    }

    fn record(&mut self, path: &Path) -> Result<bool> {
        Ok(self.closure.record_input(
            path,
            self.configuration.missing != MissingInputPolicy::Observed,
            self.file_state,
            self.physical,
        )? == InputPresence::Physical)
    }

    fn record_opaque(&mut self, path: &Path) -> Result<()> {
        if self.record(path)? {
            self.closure.opaque_files.insert(path.to_owned());
        }
        Ok(())
    }

    fn file(
        &mut self,
        path: &Path,
        script: Option<&Path>,
        mode: LibraryMode,
        force_script: bool,
    ) -> Result<()> {
        self.traverse(Visit::File {
            path: path.to_owned(),
            script: script.map(Path::to_owned),
            mode,
            force_script,
        })
    }

    fn visit_selected(
        &mut self,
        path: PathBuf,
        mode: LibraryMode,
        force_script: bool,
        traversal: &mut Traversal,
    ) -> Result<()> {
        if (self.file_state)(&path)? != LinkFileState::Caller {
            return Ok(());
        }
        let physical = (self.physical)(&path)?;
        if physical.is_dir() {
            // -R can specify a runtime directory rather than an input file.
            return Ok(());
        }
        if !self.record(&path)? {
            return Ok(());
        }
        let visit = FileVisit {
            path: path.clone(),
            mode,
            force_script,
            explicit_phase: traversal.deferred.is_some(),
        };
        if self.visited.contains(&visit) {
            return Ok(());
        }
        let mut file = sccache_bounded_io::open_regular(&physical)?;
        let mut prefix = Vec::new();
        (&mut file).take(64).read_to_end(&mut prefix)?;
        if !force_script {
            if prefix.starts_with(b"!<thin>\n") {
                return self.visit_thin_archive(visit, &physical, file, traversal);
            }
            if prefix.starts_with(b"\x7fELF") {
                self.record_dynamic(path, file)?;
                self.visited.insert(visit);
                return Ok(());
            }
            if prefix.starts_with(b"!<arch>\n") {
                self.closure.archives.insert(path);
                self.visited.insert(visit);
                return Ok(());
            }
            if prefix.starts_with(b"BC\xc0\xde")
                || prefix.starts_with(b"\xde\xc0\x17\x0b")
                || prefix.starts_with(b"\0asm")
                || object::FileKind::parse(prefix.as_slice()).is_ok()
            {
                self.visited.insert(visit);
                return Ok(());
            }
        }
        traversal.enter(
            visit,
            ContainerIdentity {
                relative: RelativeFileIdentity::new(&file, &physical)?,
                mode,
                script: true,
                sysrooted: self
                    .sysroot
                    .as_ref()
                    .is_some_and(|root| path.starts_with(root)),
            },
        )?;
        file.read_to_end(&mut prefix)?;
        self.closure.paths.scripts.insert(path.clone());
        self.closure.paths.opaque |= !selection_script(&prefix)?;
        traversal
            .pending
            .extend(
                script_inputs(&prefix)?
                    .into_iter()
                    .rev()
                    .map(|input| Visit::Directive {
                        input,
                        script: path.clone(),
                        mode,
                    }),
            );
        Ok(())
    }

    fn visit_thin_archive(
        &mut self,
        visit: FileVisit,
        physical: &Path,
        file: fs::File,
        traversal: &mut Traversal,
    ) -> Result<()> {
        let path = &visit.path;
        let mode = visit.mode;
        let identity = ContainerIdentity {
            relative: RelativeFileIdentity::new(&file, physical)?,
            mode,
            script: false,
            sysrooted: false,
        };
        // Classify and inspect members using the same opened descriptor,
        // reading only the archive's metadata, not its entire contents.
        let cache = object::read::ReadCache::new(file);
        let archive = object::read::archive::ArchiveFile::parse(&cache)?;
        let mut members = Vec::new();
        self.closure.archives.insert(path.clone());
        for member in archive.members() {
            let member = member?;
            ensure!(
                member.is_thin(),
                "unexpected embedded member in thin archive"
            );
            let member_path = Path::new(OsStr::from_bytes(member.name()));
            let target = path
                .parent()
                .context("thin archive has no parent")?
                .join(member_path);
            if member_path.is_absolute() || !path.starts_with(self.cwd) {
                self.closure.paths.absolute.insert(target.clone());
            } else {
                self.closure.paths.relative.insert(target.clone());
            }
            members.push(Visit::File {
                path: target,
                script: None,
                mode,
                force_script: false,
            });
        }
        traversal.enter(visit, identity)?;
        traversal.pending.extend(members.into_iter().rev());
        Ok(())
    }

    fn record_dynamic(&mut self, path: PathBuf, file: fs::File) -> Result<()> {
        if self.follow_needed
            && !self.observed_dsos.contains(&path)
            && let Some(info) = DynamicInfo::read_opened(file)?
            && (self.target.is_none() || info.identity == self.target)
        {
            if let Some(soname) = &info.soname {
                self.sonames.insert(soname.clone());
            }
            if let Some(name) = path.file_name() {
                self.sonames.insert(name.to_owned());
            }
            for directory in info.rpath.iter().chain(info.runpath.iter().flatten()) {
                if directory.is_absolute() {
                    self.closure.paths.absolute.insert(directory.clone());
                }
            }
            self.observed_dsos.insert(path.clone());
            self.shared_libraries.push_back((path, info));
        }
        Ok(())
    }
}

enum NeededSearch {
    Runtime(PathBuf),
    Literal(PathBuf),
}

impl NeededSearch {
    fn candidate(
        &self,
        cwd: &Path,
        name: &OsStr,
        requester: &Path,
        identity: Option<Identity>,
    ) -> PathBuf {
        match self {
            Self::Runtime(_) if Path::new(name).is_absolute() => PathBuf::from(name),
            Self::Runtime(directory) => {
                let path = directory.join(name);
                cwd.join(expand_runtime_path(&path, requester, identity))
            }
            Self::Literal(directory) => {
                // BFD concatenates these two names, even for an absolute
                // DT_NEEDED name. Do not let PathBuf::join discard directory.
                cwd.join(directory).join(
                    Path::new(name)
                        .strip_prefix("/")
                        .unwrap_or_else(|_| Path::new(name)),
                )
            }
        }
    }
}

fn expand_runtime_path(path: &Path, parent: &Path, identity: Option<Identity>) -> PathBuf {
    let origin = parent
        .parent()
        .unwrap_or_else(|| Path::new("/"))
        .as_os_str()
        .as_bytes();
    let lib = identity.map_or("lib", Identity::lib_directory).as_bytes();
    let mut expanded = Vec::new();
    for (index, component) in path
        .as_os_str()
        .as_bytes()
        .split(|byte| *byte == b'/')
        .enumerate()
    {
        if index != 0 {
            expanded.push(b'/');
        }
        // Only the last dollar in a component can introduce a recognized
        // token: BFD compares through the next '/' or end-of-string.
        // Earlier dollars stay literal. This also avoids rescanning long
        // unknown components with many dollar signs.
        if let Some(dollar) = memchr::memrchr(b'$', component) {
            let token = &component[dollar + 1..];
            let token = token.strip_prefix(b"{").unwrap_or(token);
            let token = token.strip_suffix(b"}").unwrap_or(token);
            let replacement = match token {
                b"ORIGIN" => Some(origin),
                b"LIB" => Some(lib),
                _ => None,
            };
            if let Some(value) = replacement {
                expanded.extend_from_slice(&component[..dollar]);
                expanded.extend_from_slice(value);
                continue;
            }
        }
        expanded.extend_from_slice(component);
    }
    PathBuf::from(OsString::from_vec(expanded))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn words(args: &[&str]) -> Vec<OsString> {
        args.iter().map(OsString::from).collect()
    }

    fn observed_linker_inputs(
        root: &Path,
        linker: &str,
        args: &[OsString],
    ) -> Result<BTreeSet<PathBuf>> {
        let output = std::process::Command::new(linker)
            .current_dir(root)
            .args(args)
            .output()?;
        ensure!(
            output.status.success(),
            "{linker}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        let dependencies = fs::read_to_string(root.join("dependencies"))?;
        let first = dependencies
            .split("\n\n")
            .next()
            .context("missing dependency rule")?;
        let (_, dependencies) = first
            .split_once(':')
            .context("missing dependency separator")?;
        Ok(dependencies
            .split_whitespace()
            .filter(|word| *word != "\\")
            .map(|word| root.join(word))
            .collect())
    }

    #[test]
    fn response_syntax_preserves_bytes_and_literal_hash() -> Result<()> {
        use crate::compiler::response_files::gnu_response_words as response_words;
        assert_eq!(
            response_words(b"one 'two three' \"four five\" six\\ seven #hash '' \xff")?,
            [
                b"one".as_slice(),
                b"two three",
                b"four five",
                b"six seven",
                b"#hash",
                b"",
                b"\xff"
            ]
            .map(|v| OsString::from_vec(v.to_vec()))
        );
        assert!(response_words(b"unterminated'").is_err());
        Ok(())
    }

    #[test]
    fn coff_response_quoting_and_encoding_match_lld() -> Result<()> {
        let arguments = words(&["-flavor", "link", "@args.rsp"]);
        let windows = ResponseSyntax::for_linker(true, &arguments)?;
        let text = r#"/NOLOGO /OUT:"file with spaces.efi" "a\b.obj" 'literal' /ENTRY:efi_main "#;
        let mut utf16 = vec![0xff, 0xfe];
        utf16.extend(text.encode_utf16().flat_map(u16::to_le_bytes));
        let expected = words(&[
            "/NOLOGO",
            "/OUT:file with spaces.efi",
            "a\\b.obj",
            "'literal'",
            "/ENTRY:efi_main",
        ]);
        assert_eq!(
            windows.words(text.as_bytes(), &mut ResponseBudget::default())?,
            expected
        );
        assert_eq!(
            windows.words(&utf16, &mut ResponseBudget::default())?,
            expected
        );
        let posix = ResponseSyntax::for_linker(true, &words(&["--rsp-quoting=posix"]))?;
        assert_eq!(
            posix.words(
                br"/OUT:'file with spaces.efi' a\ b.obj",
                &mut ResponseBudget::default()
            )?,
            words(&["/OUT:file with spaces.efi", "a b.obj"])
        );
        Ok(())
    }

    #[test]
    fn coff_linker_options_distinguish_inputs_outputs_and_real_absolute_paths() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let root = directory.path();
        for name in ["first", "second", "env"] {
            fs::create_dir(root.join(name))?;
        }
        let source = root.join("NOLOGO.obj");
        fs::write(&source, b"opaque COFF object")?;
        for name in [
            "first/wanted.lib",
            "second/wanted.lib",
            "env/ambient.lib",
            "first/stub.obj",
            "symbols order.txt",
            "module.def",
            "debug stream",
            "app.efi",
            "app.pdb",
            "app.map",
        ] {
            fs::write(root.join(name), b"opaque bytes")?;
        }
        fs::write(root.join("module.def"), b"LIBRARY ignored")?;
        fs::write(
            root.join("inner.rsp"),
            br#"/LiBpAtH:first -libpath:second /defaultlib:wanted /defaultlib:missing /NODEFAULTLIB:missing /defaultlib:ambient /order:@"symbols order.txt" /def:module.def /pdbstream:stream="debug stream" stub"#,
        )?;
        fs::write(
            root.join("args.rsp"),
            b"/NOLOGO /ENTRY:efi_main /SUBSYSTEM:efi_application /WX:NO /noimplib /debug /OUT:app.efi /PDB:app.pdb /map:app.map @inner.rsp",
        )?;
        let mut args = words(&["-flavor", "link", "@args.rsp"]);
        args.push(source.clone().into_os_string());
        let search = LinkerSearch {
            coff: true,
            coff_library_path: vec![root.join("env")],
            ..Default::default()
        };
        let discover = |args: Vec<OsString>| {
            LinkClosure::discover(
                &args,
                root,
                search.clone(),
                &|path| Ok(path.to_owned()),
                &|_| false,
            )
        };
        let closure = discover(args.clone())?;
        let expected = [
            "args.rsp",
            "inner.rsp",
            "NOLOGO.obj",
            "first/wanted.lib",
            "env/ambient.lib",
            "first/stub.obj",
            "symbols order.txt",
            "module.def",
            "debug stream",
        ]
        .map(|name| root.join(name))
        .into_iter()
        .collect::<BTreeSet<_>>();
        assert_eq!(closure.files, expected);
        assert_eq!(
            closure.snapshots.get(&root.join("module.def")),
            Some(&b"LIBRARY ignored".to_vec())
        );
        assert_eq!(
            closure.outputs,
            ["app.efi", "app.pdb", "app.map"]
                .map(|name| (root.join(name), OutputPresence::Required))
                .into_iter()
                .collect()
        );
        args.push("/NODEFAULTLIB".into());
        let suppressed = discover(args.clone())?;
        assert!(!suppressed.files.contains(&root.join("first/wanted.lib")));
        assert!(!suppressed.files.contains(&root.join("env/ambient.lib")));
        assert!(suppressed.files.contains(&source));
        args.push("/missing/absolute.obj".into());
        assert!(discover(args).is_err());
        Ok(())
    }

    fn thin_archive(member: &str, size: usize) -> Vec<u8> {
        // GNU thin archive: header refers to an external member; it has
        // no embedded payload. All fixture names fit the short-name field.
        let name = format!("{member}/");
        format!(
            "!<thin>\n{name:<16}{:<12}{:<6}{:<6}{:<8}{size:<10}`\n",
            0, 0, 0, "644"
        )
        .into_bytes()
    }

    #[test]
    fn deep_thin_archive_chain_and_hardlink_cycle() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let root = dir.path();
        let mut elf = [0; 64];
        elf[..6].copy_from_slice(b"\x7fELF\x02\x01");
        elf[16..18].copy_from_slice(&1_u16.to_le_bytes()); // ET_REL
        elf[18..20].copy_from_slice(&62_u16.to_le_bytes()); // EM_X86_64
        fs::write(root.join("leaf.o"), elf)?;
        let leaf = Identity::read(&root.join("leaf.o"))?.context("missing leaf identity")?;
        let depth = 1024;
        let mut member = "leaf.o".to_owned();
        let mut size = elf.len();
        for index in (0..depth).rev() {
            let name = format!("a{index:04}.a");
            let bytes = thin_archive(&member, size);
            size = bytes.len();
            fs::write(root.join(&name), bytes)?;
            member = name;
        }
        assert_eq!(Identity::read(&root.join(&member))?, Some(leaf));
        let discover = |path: &str| {
            LinkClosure::discover(
                &words(&[path]),
                root,
                LinkerSearch::default(),
                &|p| Ok(p.to_owned()),
                &|_| false,
            )
        };
        let closure = discover(&member)?;
        assert_eq!(closure.archives.len(), depth);
        assert_eq!(closure.files.len(), depth + 1);
        assert!(closure.files.contains(&root.join("leaf.o")));

        let cycle = root.join("cycle.a");
        fs::write(&cycle, thin_archive("alias.a", 68))?;
        fs::hard_link(&cycle, root.join("alias.a"))?;
        assert!(Identity::read(&cycle).is_err());
        assert!(discover("cycle.a").is_err());
        Ok(())
    }

    #[test]
    fn deeply_nested_script_includes_and_input_lists_keep_search_order() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let root = dir.path();
        let depth = 1024;
        fs::create_dir(root.join("selected"))?;
        fs::write(root.join("selected/libwanted.a"), b"!<arch>\n")?;
        for index in 0..depth {
            let name = root.join(format!("s{index:04}.ld"));
            let body = if index + 1 == depth {
                format!(
                    "SEARCH_DIR(selected) INPUT ( {} -lwanted {} )",
                    "AS_NEEDED ( ".repeat(4096),
                    ") ".repeat(4096)
                )
            } else {
                format!("INCLUDE s{:04}.ld", index + 1)
            };
            fs::write(name, body)?;
        }
        let closure = LinkClosure::discover(
            &words(&["-T", "s0000.ld"]),
            root,
            LinkerSearch::default(),
            &|p| Ok(p.to_owned()),
            &|_| false,
        )?;
        assert_eq!(closure.paths.scripts.len(), depth);
        assert!(closure.files.contains(&root.join("selected/libwanted.a")));
        assert_eq!(closure.files.len(), depth + 1);

        fs::write(root.join("cycle.ld"), "INCLUDE alias.ld")?;
        fs::hard_link(root.join("cycle.ld"), root.join("alias.ld"))?;
        assert!(
            LinkClosure::discover(
                &words(&["-T", "cycle.ld"]),
                root,
                LinkerSearch::default(),
                &|p| Ok(p.to_owned()),
                &|_| false,
            )
            .is_err()
        );
        Ok(())
    }

    #[test]
    fn library_mode_follows_each_input_and_relocatable_output() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let root = dir.path();
        for script in ["libscript.a", "script.ld"] {
            fs::write(root.join(script), b"INPUT ( -lwanted )")?;
        }
        // Both are valid archives; the suffix determines search precedence.
        for library in ["libwanted.a", "libwanted.so"] {
            fs::write(root.join(library), b"!<arch>\n")?;
        }
        for bfd in [false, true] {
            let discover = |args: &[&str]| {
                LinkClosure::discover(
                    &words(args),
                    root,
                    LinkerSearch {
                        bfd,
                        ..LinkerSearch::default()
                    },
                    &|p| Ok(p.to_owned()),
                    &|_| false,
                )
            };
            for script in ["-lscript", "script.ld"] {
                let args = ["-L.", "-Bstatic", script, "-Bdynamic", script];
                let closure = discover(&args)?;
                assert!(closure.files.contains(&root.join("libwanted.a")));
                assert!(closure.files.contains(&root.join("libwanted.so")));
                let mut relocatable = args.to_vec();
                relocatable.extend(["-r", "-Bdynamic", "-lwanted"]);
                let closure = discover(&relocatable)?;
                assert!(closure.files.contains(&root.join("libwanted.a")));
                assert!(!closure.files.contains(&root.join("libwanted.so")));
            }
            let explicit = discover(&["-L.", "-Bstatic", "-T", "script.ld", "-Bdynamic"])?;
            assert!(explicit.files.contains(&root.join("libwanted.a")));
            assert!(!explicit.files.contains(&root.join("libwanted.so")));
        }
        Ok(())
    }

    #[test]
    fn bfd_explicit_script_phase_preserves_search_and_include_order() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let root = dir.path();
        for name in ["first", "second"] {
            fs::create_dir(root.join(name))?;
            fs::write(root.join(name).join("libwanted.a"), b"!<arch>\n")?;
        }
        fs::write(root.join("search.ld"), b"SEARCH_DIR(first)")?;
        fs::write(root.join("include.ld"), b"INCLUDE inc.ld")?;
        fs::write(root.join("second/inc.ld"), b"INPUT(first/libwanted.a)")?;
        let discover = |bfd, args: &[&str]| {
            LinkClosure::discover(
                &words(args),
                root,
                LinkerSearch {
                    bfd,
                    ..LinkerSearch::default()
                },
                &|p| Ok(p.to_owned()),
                &|_| false,
            )
        };
        let args = ["-lwanted", "-T", "search.ld", "-Lsecond"];
        let bfd = discover(true, &args)?;
        assert!(bfd.files.contains(&root.join("first/libwanted.a")));
        assert!(!bfd.files.contains(&root.join("second/libwanted.a")));
        let lld = discover(false, &args)?;
        assert!(lld.files.contains(&root.join("second/libwanted.a")));
        assert!(!lld.files.contains(&root.join("first/libwanted.a")));
        let bfd = discover(true, &["-Lsecond", "-T", "search.ld", "-lwanted"])?;
        assert!(bfd.files.contains(&root.join("second/libwanted.a")));
        assert!(!bfd.files.contains(&root.join("first/libwanted.a")));

        let args = ["-T", "include.ld", "-Lsecond"];
        assert!(discover(true, &args).is_err());
        assert!(
            discover(false, &args)?
                .files
                .contains(&root.join("second/inc.ld"))
        );
        assert!(
            discover(true, &["-Lsecond", "-T", "include.ld"])?
                .files
                .contains(&root.join("second/inc.ld"))
        );
        Ok(())
    }

    #[test]
    fn nostdlib_respects_linker_specific_script_search_phase() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let root = dir.path();
        for name in ["script", "command", "default"] {
            fs::create_dir(root.join(name))?;
            fs::write(root.join(name).join("libwanted.a"), b"!<arch>\n")?;
        }
        fs::write(root.join("search.ld"), b"SEARCH_DIR(script)")?;
        let discover = |bfd, args: &[&str]| {
            LinkClosure::discover(
                &words(args),
                root,
                LinkerSearch {
                    bfd,
                    default_paths: vec!["default".into()],
                    ..LinkerSearch::default()
                },
                &|p| Ok(p.to_owned()),
                &|_| false,
            )
        };
        let before = ["-T", "search.ld", "-nostdlib", "-Lcommand", "-lwanted"];
        let after = ["-nostdlib", "-T", "search.ld", "-Lcommand", "-lwanted"];
        let observed = discover(true, &before)?;
        assert!(observed.files.contains(&root.join("script/libwanted.a")));
        for (bfd, args) in [(true, &after), (false, &before), (false, &after)] {
            let observed = discover(bfd, args)?;
            assert!(observed.files.contains(&root.join("command/libwanted.a")));
            assert!(!observed.files.contains(&root.join("script/libwanted.a")));
            assert!(!observed.directories.contains(&root.join("default")));
        }
        assert!(discover(true, &["-nostdlib", "-lwanted"]).is_err());
        assert!(discover(false, &["-nostdlib", "-lwanted"]).is_err());
        Ok(())
    }

    #[test]
    fn bfd_default_script_is_late_and_only_used_without_explicit_script() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let root = dir.path();
        fs::write(root.join("script.ld"), b"INPUT(-lwanted)")?;
        fs::write(root.join("libwanted.a"), b"!<arch>\n")?;
        fs::write(root.join("libwanted.so"), b"!<arch>\n")?;
        let discover = |args: &[&str]| {
            LinkClosure::discover(
                &words(args),
                root,
                LinkerSearch {
                    bfd: true,
                    ..LinkerSearch::default()
                },
                &|p| Ok(p.to_owned()),
                &|_| false,
            )
        };
        let default = discover(&[
            "-L.",
            "-Bstatic",
            "-dT",
            "absent.ld",
            "-dT",
            "script.ld",
            "-Bdynamic",
        ])?;
        assert!(default.files.contains(&root.join("script.ld")));
        assert!(default.files.contains(&root.join("libwanted.so")));
        assert!(!default.files.contains(&root.join("libwanted.a")));
        let explicit = discover(&[
            "-L.",
            "-Bstatic",
            "-dT",
            "absent.ld",
            "-T",
            "script.ld",
            "-Bdynamic",
        ])?;
        assert!(explicit.files.contains(&root.join("libwanted.a")));
        assert!(!explicit.files.contains(&root.join("libwanted.so")));
        Ok(())
    }

    #[test]
    fn direct_linkers_batch_initial_candidates_without_speculative_search() -> Result<()> {
        use super::super::super::link_capture::NeedLinkProbe;
        use crate::build_runtime::{
            runtime_receipt::ObservedPath,
            wire::{LinkProbe, LinkProbeKind},
        };

        let directory = tempfile::tempdir()?;
        let root = directory.path();
        for coff in [false, true] {
            let arguments = if coff {
                words(&[
                    "/out:result.exe",
                    "/libpath:fallback",
                    "one.obj",
                    "two.obj",
                    "one.obj",
                ])
            } else {
                words(&[
                    "-o",
                    "result",
                    "-Lfallback",
                    "one.obj",
                    "two.obj",
                    "one.obj",
                ])
            };
            let expected = ["one.obj", "two.obj"]
                .into_iter()
                .map(|name| {
                    Ok(LinkProbe {
                        path: ObservedPath::new(root.join(name).as_os_str().as_bytes().to_vec())?,
                        kind: LinkProbeKind::RegularFile,
                    })
                })
                .collect::<Result<BTreeSet<_>>>()?;
            let error = LinkClosure::discover_prepared(
                arguments.clone(),
                root,
                LinkerSearch {
                    coff,
                    ..Default::default()
                },
                BTreeSet::new(),
                &|path| Ok(path.to_owned()),
                &|path| {
                    Err(NeedLinkProbe(BTreeSet::from([LinkProbe {
                        path: ObservedPath::new(path.as_os_str().as_bytes().to_vec())?,
                        kind: LinkProbeKind::RegularFile,
                    }]))
                    .into())
                },
                &|path, budget| budget.read(path),
            )
            .expect_err("unobserved linker operands");
            assert_eq!(
                error
                    .downcast_ref::<NeedLinkProbe>()
                    .context("missing batch")?
                    .0,
                expected
            );
            let closure = LinkClosure::discover_prepared(
                arguments,
                root,
                LinkerSearch {
                    coff,
                    ..Default::default()
                },
                BTreeSet::new(),
                &|path| Ok(path.to_owned()),
                &|path| {
                    assert!(path == root.join("one.obj") || path == root.join("two.obj"));
                    Ok(LinkFileState::Generated)
                },
                &|path, budget| budget.read(path),
            )?;
            assert!(closure.files.is_empty());
        }
        Ok(())
    }

    #[test]
    fn independent_library_searches_batch_only_their_first_unknown_candidate() -> Result<()> {
        use super::super::super::link_capture::NeedLinkProbe;
        use crate::build_runtime::{
            runtime_receipt::ObservedPath,
            wire::{LinkProbe, LinkProbeKind},
        };
        let directory = tempfile::tempdir()?;
        let root = directory.path();
        for name in ["first", "second"] {
            fs::create_dir(root.join(name))?;
        }
        fs::write(root.join("first/liba.so"), b"!<arch>\n")?;
        fs::write(root.join("first/liba.a"), b"!<arch>\n")?;
        fs::write(root.join("first/libb.a"), b"!<arch>\n")?;
        let probe = |name: &str| -> Result<LinkProbe> {
            Ok(LinkProbe {
                path: ObservedPath::new(root.join(name).as_os_str().as_bytes().to_vec())?,
                kind: LinkProbeKind::RegularFile,
            })
        };
        let discover = |known: &BTreeSet<LinkProbe>| {
            LinkClosure::discover_prepared(
                words(&["-Lfirst", "-Lsecond", "-la", "-lb", "-o", "result"]),
                root,
                LinkerSearch {
                    missing: MissingInputPolicy::Observed,
                    ..Default::default()
                },
                BTreeSet::new(),
                &|path| Ok(path.to_owned()),
                &|path| {
                    let demand = LinkProbe {
                        path: ObservedPath::new(path.as_os_str().as_bytes().to_vec())?,
                        kind: LinkProbeKind::RegularFile,
                    };
                    if !known.contains(&demand) {
                        return Err(NeedLinkProbe(BTreeSet::from([demand])).into());
                    }
                    // A worker-side mutation hides the caller's first a.so.
                    Ok(if path == root.join("first/liba.so") {
                        LinkFileState::Shadowed
                    } else {
                        LinkFileState::Caller
                    })
                },
                &|path, budget| budget.read(path),
            )
        };
        let mut known = BTreeSet::new();
        for names in [
            ["first/liba.so", "first/libb.so"],
            ["first/liba.a", "first/libb.a"],
        ] {
            let error = discover(&known).expect_err("unobserved library candidates");
            let pending = &error
                .downcast_ref::<NeedLinkProbe>()
                .context("missing library batch")?
                .0;
            assert_eq!(
                pending,
                &names
                    .into_iter()
                    .map(probe)
                    .collect::<Result<BTreeSet<_>>>()?
            );
            known.extend(pending.iter().cloned());
        }
        let closure = discover(&known)?;
        assert_eq!(
            closure.files,
            BTreeSet::from([root.join("first/liba.a"), root.join("first/libb.a")])
        );
        Ok(())
    }

    #[test]
    fn observed_missing_inputs_preserve_other_selected_operands() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let root = directory.path();
        fs::write(root.join("selected.o"), b"!<arch>\n")?;
        for coff in [false, true] {
            let arguments = if coff {
                vec!["/out:image.exe", "absent.obj", "selected.o", "missing.lib"]
            } else {
                vec!["-o", "image", "absent.o", "selected.o", "-lmissing"]
            }
            .into_iter()
            .map(OsString::from)
            .collect::<Vec<_>>();
            let discover = |observed| {
                LinkClosure::discover(
                    &arguments,
                    root,
                    LinkerSearch {
                        missing: if observed {
                            MissingInputPolicy::Observed
                        } else {
                            MissingInputPolicy::Strict
                        },
                        coff,
                        ..Default::default()
                    },
                    &|path| Ok(path.to_owned()),
                    &|_| false,
                )
            };
            assert!(discover(false).is_err());
            let closure = discover(true)?;
            assert_eq!(closure.files, BTreeSet::from([root.join("selected.o")]));
            assert!(closure.outputs.contains_key(&root.join(if coff {
                "image.exe"
            } else {
                "image"
            })));
        }
        Ok(())
    }

    #[test]
    fn shadowed_caller_candidate_does_not_override_later_library() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let root = directory.path();
        for name in ["first", "second"] {
            fs::create_dir(root.join(name))?;
            for library in ["libchosen.a", "chosen.lib"] {
                fs::write(root.join(name).join(library), b"!<arch>\n")?;
            }
        }
        for coff in [false, true] {
            let arguments = if coff {
                words(&[
                    "/out:result.exe",
                    "/libpath:first",
                    "/libpath:second",
                    "chosen.lib",
                ])
            } else {
                words(&["-o", "result", "-Lfirst", "-Lsecond", "-lchosen"])
            };
            let closure = LinkClosure::discover_prepared(
                arguments,
                root,
                LinkerSearch {
                    coff,
                    ..Default::default()
                },
                BTreeSet::new(),
                &|path| Ok(path.to_owned()),
                &|path| {
                    Ok(if path.starts_with(root.join("first")) {
                        LinkFileState::Shadowed
                    } else {
                        LinkFileState::Caller
                    })
                },
                &|path, budget| budget.read(path),
            )?;
            let library = if coff { "chosen.lib" } else { "libchosen.a" };
            assert_eq!(
                closure.files,
                BTreeSet::from([root.join("second").join(library)])
            );
        }
        Ok(())
    }

    #[test]
    fn generated_coff_definition_controls_outputs_without_origin_file() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let root = directory.path();
        let definition = root.join("generated.def");
        let object = root.join("unit.obj");
        let bytes = b"LIBRARY generated.dll\nEXPORTS\nentry\n";
        let closure = LinkClosure::discover_prepared(
            words(&["/dll", "/noimplib", "/def:generated.def", "unit.obj"]),
            root,
            LinkerSearch {
                coff: true,
                ..Default::default()
            },
            BTreeSet::new(),
            &|path| Ok(path.to_owned()),
            &|path| {
                Ok(if path == definition || path == object {
                    LinkFileState::Generated
                } else {
                    LinkFileState::Caller
                })
            },
            &|path, budget| {
                assert_eq!(path, definition);
                budget.charge(u64::try_from(bytes.len())?)?;
                Ok(bytes.to_vec())
            },
        )?;
        assert_eq!(
            closure.outputs,
            BTreeMap::from([(root.join("generated.dll"), OutputPresence::Required)])
        );
        assert_eq!(
            closure.snapshots.get(&definition).map(Vec::as_slice),
            Some(bytes.as_slice())
        );
        assert!(closure.files.is_empty());
        assert!(!definition.exists());
        Ok(())
    }

    #[test]
    fn selected_libraries_only_and_recursive_scripts() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let root = dir.path();
        for name in ["first", "second", "script"] {
            fs::create_dir(root.join(name))?;
        }
        let elf = b"\x7fELF\0\0\0\0";
        let archive = b"!<arch>\n";
        fs::write(root.join("first/libwanted.a"), archive)?;
        fs::write(root.join("second/libwanted.so"), elf)?;
        fs::write(root.join("second/libunrelated.a"), archive)?;
        fs::write(root.join("script/real.so"), elf)?;
        fs::write(root.join("script/other.a"), archive)?;
        fs::write(root.join("script/with space.a"), archive)?;
        fs::write(root.join("first/libscript.so"), b"/* GROUP ( ignored ) */ GROUP ( script/real.so AS_NEEDED ( script/other.a ) ) INCLUDE script/more.ld")?;
        fs::write(
            root.join("script/more.ld"),
            b"INPUT ( \"script/with space.a\" )",
        )?;
        fs::write(
            root.join("args.rsp"),
            b"-Lfirst -Lsecond -lwanted -lscript -o existing",
        )?;
        fs::write(root.join("existing"), b"old output")?;
        let discover = || {
            LinkClosure::discover(
                &words(&["@args.rsp"]),
                root,
                LinkerSearch::default(),
                &|p| Ok(p.to_owned()),
                &|_| false,
            )
        };
        let first = discover()?;
        let expected = [
            "args.rsp",
            "first/libwanted.a",
            "first/libscript.so",
            "script/real.so",
            "script/other.a",
            "script/more.ld",
            "script/with space.a",
        ]
        .map(|name| root.join(name))
        .into_iter()
        .collect::<BTreeSet<_>>();
        assert_eq!(first.files, expected);
        fs::write(root.join("second/libunrelated.a"), b"changed")?;
        assert_eq!(discover()?.files, expected);
        fs::write(root.join("first/libwanted.so"), elf)?;
        let changed = discover()?;
        assert!(changed.files.contains(&root.join("first/libwanted.so")));
        assert!(!changed.files.contains(&root.join("first/libwanted.a")));
        Ok(())
    }

    #[test]
    fn plugin_operands_are_ordered_host_loader_requests() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let closure = LinkClosure::discover(
            &words(&[
                "-Ltarget",
                "--plugin=libhost.so",
                "-plugin",
                "./second.so",
                "-o",
                "program",
            ]),
            temp.path(),
            LinkerSearch::default(),
            &|path| Ok(path.to_owned()),
            &|_| false,
        )?;
        assert_eq!(closure.plugins, ["libhost.so", "./second.so"]);
        assert!(closure.files.is_empty());
        Ok(())
    }

    #[test]
    fn archive_roles_preserve_independently_observed_serialization() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let root = dir.path();
        let archive = root.join("lib.a");
        fs::write(&archive, b"!<arch>\n")?;
        let discover = |args: &[&str]| {
            LinkClosure::discover(
                &words(args),
                root,
                LinkerSearch::default(),
                &|p| Ok(p.to_owned()),
                &|_| false,
            )
        };
        let selected = discover(&["lib.a", "-o", "program"])?;
        assert!(selected.archives.contains(&archive));
        assert!(!selected.opaque_files.contains(&archive));
        let opaque = discover(&["lib.a", "--retain-symbols-file=lib.a", "-o", "program"])?;
        assert!(opaque.archives.contains(&archive));
        assert!(opaque.opaque_files.contains(&archive));
        let binary = discover(&["-b", "binary", "lib.a", "-o", "program"])?;
        assert!(binary.files.contains(&archive));
        assert!(binary.archives.is_empty());
        Ok(())
    }

    #[test]
    fn linker_information_options_distinguish_operands_and_dialects() -> Result<()> {
        for kind in [
            InformationOptions::Bfd,
            InformationOptions::Gold,
            InformationOptions::Lld,
        ] {
            for args in [
                &["--version"][..],
                &["-L", "libs", "--help"],
                &["-o", "program", "-Map", "map", "-help"],
                &["-v", "--version"],
            ] {
                assert!(
                    CommandInputs::parse(words(args), kind)?.information_exit,
                    "{args:?}"
                );
            }
            for args in [
                &["-v"][..],
                &["-V"],
                &["-o", "--version"],
                &["-Map", "--help"],
                &["-L", "--version"],
                &["--version-script", "--version"],
                &["--audit", "--help"],
                &["--filter", "--version"],
                &["-f", "--version"],
                &["-F", "--help"],
                &["-flavor", "--version"],
                &["--", "--version"],
                &["--soname", "--version"],
                &["-e", "--version"],
                &["--version-script=--help"],
            ] {
                assert!(
                    !CommandInputs::parse(words(args), kind)?.information_exit,
                    "{args:?}"
                );
            }
        }
        for kind in [InformationOptions::Bfd, InformationOptions::Lld] {
            assert!(CommandInputs::parse(words(&["-version"]), kind)?.information_exit);
        }
        assert!(
            !CommandInputs::parse(words(&["-version"]), InformationOptions::Gold)?.information_exit
        );
        assert!(
            !CommandInputs::parse(words(&["--version"]), InformationOptions::Unknown)?
                .information_exit
        );
        Ok(())
    }

    #[test]
    fn archive_projection_requires_ordinary_elf_final_link() -> Result<()> {
        for args in [
            &["-o", "program", "lib.rlib"][..],
            &["-m", "elf_x86_64", "-o", "program", "lib.rlib"],
            &["-shared", "-o", "lib.so", "lib.rlib"],
            &["-Map", "report", "lib.rlib"],
            &["--print-map", "lib.rlib"],
            &["-tt", "lib.rlib"],
            &["--trace-symbol", "sym", "lib.rlib"],
            &["--why-extract=report", "lib.rlib"],
        ] {
            assert!(
                CommandInputs::parse(words(args), InformationOptions::Bfd)?
                    .link_paths(Path::new("/"))
                    .archive_projection
            );
        }
        for args in [
            &["-r", "lib.rlib"][..],
            &["--oformat", "binary", "lib.rlib"],
            &["-b", "binary", "lib.rlib"],
            &["-m", "i386pe", "lib.rlib"],
            &["--reproduce=report.tar", "lib.rlib"],
        ] {
            assert!(
                !CommandInputs::parse(words(args), InformationOptions::Bfd)?
                    .link_paths(Path::new("/"))
                    .archive_projection,
                "{args:?}"
            );
        }
        Ok(())
    }

    #[test]
    fn reproduction_selects_exactly_one_output_and_preserves_input_bytes() -> Result<()> {
        let cwd = Path::new("/work");
        for (coff, args, ambient, expected) in [
            (false, &["-o", "image", "unit.o"][..], None, None),
            (
                false,
                &["-o", "image", "unit.o"],
                Some("ambient.tar"),
                Some("ambient.tar"),
            ),
            (
                false,
                &[
                    "-o",
                    "image",
                    "unit.o",
                    "--reproduce=old.tar",
                    "--reproduce",
                    "last.tar",
                ],
                Some("ambient.tar"),
                Some("last.tar"),
            ),
            (
                false,
                &["-o", "image", "unit.o", "--reproduce="],
                Some("ambient.tar"),
                None,
            ),
            (
                true,
                &["/out:image", "/noimplib", "unit.o", "/lldignoreenv"],
                Some("ambient.tar"),
                Some("ambient.tar"),
            ),
            (
                true,
                &[
                    "/out:image",
                    "/noimplib",
                    "unit.o",
                    "/linkrepro:old",
                    "/linkrepro:last",
                ],
                Some("ambient.tar"),
                Some("last/repro.tar"),
            ),
            (
                true,
                &[
                    "/out:image",
                    "/noimplib",
                    "unit.o",
                    "/reproduce:old.tar",
                    "/reproduce:last.tar",
                    "/linkrepro:ignored",
                ],
                Some("ambient.tar"),
                Some("last.tar"),
            ),
            (
                true,
                &[
                    "/out:image",
                    "/noimplib",
                    "unit.o",
                    "/reproduce:",
                    "/linkrepro:ignored",
                ],
                Some("ambient.tar"),
                None,
            ),
        ] {
            let closure = LinkClosure::discover(
                &words(args),
                cwd,
                LinkerSearch {
                    coff,
                    reproduce: ambient.map(PathBuf::from),
                    ..Default::default()
                },
                &|path| Ok(path.to_owned()),
                &|path| path == cwd.join("unit.o"),
            )?;
            let outputs = std::iter::once(cwd.join("image"))
                .chain(expected.map(|path| cwd.join(path)))
                .collect();
            assert_eq!(
                closure.outputs.keys().cloned().collect::<BTreeSet<_>>(),
                outputs,
                "{args:?}"
            );
            let enabled = ambient.is_some();
            assert_eq!(closure.paths.preserve_archive_bytes, enabled);
            if enabled {
                assert!(closure.paths.opaque);
                assert!(!closure.paths.archive_projection);
            }
        }
        Ok(())
    }

    #[test]
    fn coff_definition_only_reproduction_survives_early_return() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let root = temp.path();
        fs::write(
            root.join("module.def"),
            b"LIBRARY module.dll\nEXPORTS\n f\n",
        )?;
        let closure = LinkClosure::discover(
            &words(&["/machine:x64", "/def:module.def", "/implib:module.lib"]),
            root,
            LinkerSearch {
                coff: true,
                reproduce: Some("report.tar".into()),
                ..Default::default()
            },
            &|path| Ok(path.to_owned()),
            &|_| false,
        )?;
        assert_eq!(
            closure.outputs,
            BTreeMap::from([
                (root.join("module.lib"), OutputPresence::Required),
                (root.join("report.tar"), OutputPresence::Required),
            ])
        );
        Ok(())
    }

    #[test]
    fn static_state_and_exact_library_name() -> Result<()> {
        let inputs = CommandInputs::parse(
            words(&[
                "-L",
                "a",
                "--push-state",
                "-Bstatic",
                "-lfoo",
                "--pop-state",
                "-l:bar.so",
                "-z",
                "now",
                "-o",
                "ignored",
                "object.o",
            ]),
            InformationOptions::Unknown,
        )?;
        assert_eq!(
            inputs.operands,
            [
                Operand::Search("a".into()),
                Operand::Library("foo".into(), LibraryMode::Static),
                Operand::Library(":bar.so".into(), LibraryMode::Dynamic),
                Operand::File("object.o".into(), LibraryMode::Dynamic)
            ]
        );
        Ok(())
    }

    #[test]
    #[ignore = "requires installed GNU/LLVM linker and a C runtime startup object"]
    fn dependency_closure_matches_real_linker() -> Result<()> {
        use std::process::Command;
        let dir = tempfile::tempdir()?;
        let root = dir.path();
        for name in ["first", "second", "script"] {
            fs::create_dir(root.join(name))?;
        }
        let crt = Command::new("cc").arg("-print-file-name=crti.o").output()?;
        ensure!(crt.status.success(), "C runtime discovery failed");
        fs::copy(
            Path::new(std::str::from_utf8(&crt.stdout)?.trim()),
            root.join("probe.o"),
        )?;
        for name in ["first/libfoo.a", "second/libfoo.a", "script/nested.a"] {
            fs::write(root.join(name), b"!<arch>\n")?;
        }
        fs::write(root.join("script/outer.ld"), b"GROUP ( script/nested.a )")?;
        let mut args = words(&[
            "-r",
            "-Lfirst",
            "-Lsecond",
            "-lfoo",
            "-T",
            "script/outer.ld",
            "-o",
            "result.o",
            "probe.o",
        ]);
        args.push("--dependency-file=dependencies".into());
        let closure = LinkClosure::discover(
            &args,
            root,
            LinkerSearch::default(),
            &|path| Ok(path.to_owned()),
            &|_| false,
        )?;
        assert_eq!(
            closure.directories,
            [root.join("first"), root.join("second")]
                .into_iter()
                .collect()
        );
        for linker in ["/usr/bin/ld", "/usr/bin/ld.lld"] {
            if !Path::new(linker).exists() {
                continue;
            }
            let observed = observed_linker_inputs(root, linker, &args)?;
            assert_eq!(closure.files, observed, "{linker}");
        }
        Ok(())
    }

    #[test]
    #[ignore = "requires ar and C runtime startup object"]
    fn thin_archive_references_are_part_of_the_closure() -> Result<()> {
        use std::process::Command;
        let dir = tempfile::tempdir()?;
        let root = dir.path();
        fs::create_dir(root.join("objects"))?;
        let crt = Command::new("cc").arg("-print-file-name=crti.o").output()?;
        ensure!(crt.status.success(), "C runtime discovery failed");
        fs::copy(
            Path::new(std::str::from_utf8(&crt.stdout)?.trim()),
            root.join("objects/member.o"),
        )?;
        let archive = Command::new("ar")
            .current_dir(root)
            .args(["crsT", "libthin.a", "objects/member.o"])
            .output()?;
        ensure!(archive.status.success(), "create thin archive");
        let closure = LinkClosure::discover(
            &words(&["libthin.a"]),
            root,
            LinkerSearch::default(),
            &|p| Ok(p.to_owned()),
            &|_| false,
        )?;
        assert_eq!(
            closure.files,
            [root.join("libthin.a"), root.join("objects/member.o")]
                .into_iter()
                .collect()
        );
        Ok(())
    }

    #[test]
    #[ignore = "requires GNU ld, ar and an installed C runtime startup object"]
    fn bfd_records_skipped_incompatible_candidates() -> Result<()> {
        use std::process::Command;
        let dir = tempfile::tempdir()?;
        let root = dir.path();
        for name in ["first", "second"] {
            fs::create_dir(root.join(name))?;
        }
        let crt = Command::new("cc").arg("-print-file-name=crti.o").output()?;
        ensure!(crt.status.success(), "C runtime discovery failed");
        fs::copy(
            Path::new(std::str::from_utf8(&crt.stdout)?.trim()),
            root.join("probe.o"),
        )?;
        let mut bytes = fs::read(root.join("probe.o"))?;
        ensure!(bytes[5] == 1, "test requires little-endian ELF host");
        let host_machine = u16::from_le_bytes([bytes[18], bytes[19]]);
        let other_machine: u16 = if host_machine == 183 { 62 } else { 183 };
        bytes[18..20].copy_from_slice(&other_machine.to_le_bytes());
        fs::write(root.join("first/bad.o"), bytes)?;
        for (archive, member) in [
            ("first/libx.a", "first/bad.o"),
            ("second/libx.a", "probe.o"),
        ] {
            let output = Command::new("ar")
                .current_dir(root)
                .args(["crs", archive, member])
                .output()?;
            ensure!(output.status.success(), "create test archive");
        }
        let args = words(&[
            "-r",
            "-Lfirst",
            "-Lsecond",
            "-lx",
            "-o",
            "result.o",
            "probe.o",
            "--dependency-file=dependencies",
        ]);
        let closure = LinkClosure::discover(
            &args,
            root,
            LinkerSearch {
                bfd: true,
                ..Default::default()
            },
            &|p| Ok(p.to_owned()),
            &|_| false,
        )?;
        let observed = observed_linker_inputs(root, "ld", &args)?;
        assert_eq!(closure.files, observed);
        assert!(closure.files.contains(&root.join("first/libx.a")));
        assert!(closure.files.contains(&root.join("second/libx.a")));
        Ok(())
    }

    #[test]
    #[ignore = "requires GNU ld and an installed C runtime startup object"]
    fn bfd_skips_wrong_format_script_without_opening_its_children() -> Result<()> {
        use std::process::Command;
        let dir = tempfile::tempdir()?;
        let root = dir.path();
        for name in ["first", "second"] {
            fs::create_dir(root.join(name))?;
        }
        let crt = Command::new("cc").arg("-print-file-name=crti.o").output()?;
        ensure!(crt.status.success(), "C runtime discovery failed");
        fs::copy(
            Path::new(std::str::from_utf8(&crt.stdout)?.trim()),
            root.join("probe.o"),
        )?;
        let defaults = Command::new("ld").arg("--verbose").output()?;
        ensure!(defaults.status.success(), "query linker default script");
        let name = script_output_formats(&defaults.stdout, OutputEndian::Default)?
            .pop()
            .context("missing BFD output format")?;
        let other = if name == "elf64-x86-64" {
            "elf64-littleaarch64"
        } else {
            "elf64-x86-64"
        };
        fs::write(
            root.join("first/libx.so"),
            format!("OUTPUT_FORMAT({other})\nGROUP ( nonexistent-child.so )\n"),
        )?;
        let library = Command::new("ld")
            .current_dir(root)
            .args(["-shared", "-o", "second/libx.so", "probe.o"])
            .output()?;
        ensure!(library.status.success(), "create shared library");
        let args = words(&[
            "-shared",
            "-Lfirst",
            "-Lsecond",
            "probe.o",
            "-lx",
            "-o",
            "result.so",
            "--dependency-file=dependencies",
        ]);
        let closure = LinkClosure::discover(
            &args,
            root,
            LinkerSearch {
                bfd: true,
                output_format: Some(BfdOutputFormat {
                    name,
                    endian: OutputEndian::Default,
                }),
                ..Default::default()
            },
            &|p| Ok(p.to_owned()),
            &|_| false,
        )?;
        let observed = observed_linker_inputs(root, "ld", &args)?;
        assert_eq!(closure.files, observed);
        assert!(closure.files.contains(&root.join("first/libx.so")));
        assert!(closure.files.contains(&root.join("second/libx.so")));
        Ok(())
    }

    #[test]
    fn bfd_script_format_respects_explicit_endianness() -> Result<()> {
        let script = b"/* OUTPUT_FORMAT(ignored) */ OUTPUT_FORMAT(\"default\", big, little)";
        for (endian, expected) in [
            (OutputEndian::Default, "default"),
            (OutputEndian::Big, "big"),
            (OutputEndian::Little, "little"),
        ] {
            assert_eq!(
                script_output_formats(script, endian)?,
                vec![OsString::from(expected)]
            );
        }
        Ok(())
    }

    #[test]
    #[ignore = "requires GNU ld, LLVM lld and an installed C runtime startup object"]
    fn bfd_and_lld_have_distinct_transitive_dso_search() -> Result<()> {
        use std::process::Command;
        let dir = tempfile::tempdir()?;
        let root = dir.path();
        fs::create_dir(root.join("dso"))?;
        let crt = Command::new("cc").arg("-print-file-name=crti.o").output()?;
        ensure!(crt.status.success(), "C runtime discovery failed");
        fs::copy(
            Path::new(std::str::from_utf8(&crt.stdout)?.trim()),
            root.join("probe.o"),
        )?;
        for arguments in [
            &[
                "-shared",
                "-soname",
                "libchild.so",
                "-o",
                "dso/libchild.so",
                "probe.o",
            ][..],
            &[
                "-shared",
                "-soname",
                "libparent.so",
                "--no-as-needed",
                "-Ldso",
                "-lchild",
                "-o",
                "libparent.so",
            ][..],
        ] {
            let output = Command::new("ld")
                .current_dir(root)
                .args(arguments)
                .output()?;
            ensure!(
                output.status.success(),
                "create DSO: {}",
                String::from_utf8_lossy(&output.stderr)
            );
        }
        for (linker, bfd) in [("ld", true), ("ld.lld", false)] {
            if !Path::new("/usr/bin").join(linker).exists() {
                continue;
            }
            let args = words(&[
                "-e",
                "_init",
                "-L.",
                "-lparent",
                "-rpath-link",
                "dso",
                "-o",
                "result",
                "probe.o",
                "--dependency-file=dependencies",
            ]);
            let closure = LinkClosure::discover(
                &args,
                root,
                LinkerSearch {
                    bfd,
                    native: true,
                    ..Default::default()
                },
                &|p| Ok(p.to_owned()),
                &|_| false,
            )?;
            let observed = observed_linker_inputs(root, linker, &args)?;
            assert_eq!(closure.files, observed, "{linker}");
            assert_eq!(closure.files.contains(&root.join("dso/libchild.so")), bfd);
        }
        Ok(())
    }

    #[test]
    fn bfd_runtime_tokens_preserve_unknown_suffixes_and_expand_needed_names() {
        let parent = Path::new("/workspace/libparent.so");
        let expand = |path| expand_runtime_path(Path::new(path), parent, None);
        assert_eq!(
            expand("$ORIGIN/${LIB}/libchild.so"),
            Path::new("/workspace/lib/libchild.so")
        );
        assert_eq!(
            expand("$ORIGINsuffix/${LIB}suffix/$PLATFORM/libchild.so"),
            Path::new("$ORIGINsuffix/${LIB}suffix/$PLATFORM/libchild.so")
        );
        assert_eq!(
            expand("$unknown$ORIGIN/libchild.so"),
            Path::new("$unknown/workspace/libchild.so")
        );
        let search = NeededSearch::Runtime("".into());
        assert_eq!(
            search.candidate(
                Path::new("/cwd"),
                OsStr::new("$ORIGIN/child.so"),
                parent,
                None
            ),
            Path::new("/workspace/child.so")
        );
        assert_eq!(
            search.candidate(
                Path::new("/cwd"),
                OsStr::new("/absolute/child.so"),
                parent,
                None
            ),
            Path::new("/absolute/child.so")
        );
        let literal = NeededSearch::Literal("/search/$LIB".into());
        assert_eq!(
            literal.candidate(
                Path::new("/cwd"),
                OsStr::new("/absolute/child.so"),
                parent,
                None
            ),
            Path::new("/search/$LIB/absolute/child.so")
        );
    }

    fn link_fixture(root: &Path, args: &[&str]) -> Result<()> {
        let output = std::process::Command::new("ld")
            .current_dir(root)
            .args(args)
            .output()?;
        ensure!(
            output.status.success(),
            "fixture link failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        Ok(())
    }

    fn bfd_needed_fixture(root: &Path) -> Result<()> {
        use std::process::Command;
        for directory in ["first", "second", "sysroot/first"] {
            fs::create_dir_all(root.join(directory))?;
        }
        let crt = Command::new("cc").arg("-print-file-name=crti.o").output()?;
        ensure!(crt.status.success(), "C runtime discovery failed");
        fs::copy(
            Path::new(std::str::from_utf8(&crt.stdout)?.trim()),
            root.join("probe.o"),
        )?;
        ensure!(
            Command::new("ar")
                .current_dir(root)
                .args(["crs", "empty.a"])
                .status()?
                .success(),
            "create empty archive"
        );
        for (directory, parent) in [("first", "libz.so"), ("second", "liba.so")] {
            link_fixture(
                root,
                &[
                    "-shared",
                    "-soname",
                    "libchild.so",
                    "-o",
                    &format!("{directory}/libchild.so"),
                    "empty.a",
                ],
            )?;
            link_fixture(
                root,
                &[
                    "-shared",
                    "-soname",
                    parent,
                    "--no-as-needed",
                    &format!("-L{directory}"),
                    "-lchild",
                    "-rpath",
                    &format!("$ORIGIN/{directory}"),
                    "-o",
                    parent,
                ],
            )?;
        }
        fs::copy(
            root.join("first/libchild.so"),
            root.join("sysroot/first/libchild.so"),
        )?;
        link_fixture(
            root,
            &[
                "-shared",
                "-soname",
                "libparent.so",
                "--no-as-needed",
                "-Lfirst",
                "-lchild",
                "-rpath",
                "/first",
                "-o",
                "libparent.so",
            ],
        )?;
        Ok(())
    }

    #[test]
    #[ignore = "requires GNU ld, ar and an installed C runtime startup object"]
    fn bfd_needed_queue_respects_requester_order_and_sysroot() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let root = dir.path().canonicalize()?;
        bfd_needed_fixture(&root)?;
        for (inputs, selected) in [
            (&["libz.so", "liba.so"][..], "first/libchild.so"),
            (&["liba.so", "libz.so"][..], "second/libchild.so"),
            (
                &["--sysroot=sysroot", "libparent.so"][..],
                "sysroot/first/libchild.so",
            ),
        ] {
            let mut args = words(&[
                "-e",
                "_init",
                "probe.o",
                "--no-as-needed",
                "-o",
                "result",
                "--dependency-file=dependencies",
            ]);
            args.extend(words(inputs));
            let closure = LinkClosure::discover(
                &args,
                &root,
                LinkerSearch {
                    bfd: true,
                    native: true,
                    ..Default::default()
                },
                &|p| Ok(p.to_owned()),
                &|_| false,
            )?;
            let observed = observed_linker_inputs(&root, "ld", &args)?;
            assert_eq!(closure.files, observed, "{inputs:?}");
            assert!(closure.files.contains(&root.join(selected)));
        }
        Ok(())
    }

    #[test]
    fn bfd_script_exact_filename_skips_incompatible_target() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let root = temp.path();
        for dir in ["host", "target"] {
            fs::create_dir(root.join(dir))?;
        }
        let elf = |machine: u16| {
            let mut bytes = vec![0; 64];
            bytes[..4].copy_from_slice(b"\x7fELF");
            bytes[4] = 2;
            bytes[5] = 1;
            bytes[16..18].copy_from_slice(&1u16.to_le_bytes());
            bytes[18..20].copy_from_slice(&machine.to_le_bytes());
            bytes
        };
        fs::write(root.join("probe.o"), elf(183))?;
        fs::write(root.join("host/libversioned.so.1"), elf(62))?;
        fs::write(root.join("target/libversioned.so.1"), elf(183))?;
        fs::write(
            root.join("target/libversioned.so"),
            b"GROUP ( libversioned.so.1 )",
        )?;
        let closure = LinkClosure::discover(
            &words(&["-Lhost", "-Ltarget", "probe.o", "-lversioned"]),
            root,
            LinkerSearch {
                bfd: true,
                ..Default::default()
            },
            &|path| Ok(path.to_owned()),
            &|_| false,
        )?;
        for file in [
            "probe.o",
            "host/libversioned.so.1",
            "target/libversioned.so.1",
            "target/libversioned.so",
        ] {
            assert!(closure.files.contains(&root.join(file)), "missing {file}");
        }
        Ok(())
    }

    #[test]
    fn prepared_linker_words_select_the_same_defaults_and_dependencies_after_file_change()
    -> Result<()> {
        let directory = tempfile::tempdir()?;
        let root = directory.path();
        let response = root.join("args.rsp");
        let script = root.join("script.ld");
        fs::write(&script, b"SECTIONS {}")?;
        fs::write(
            &response,
            b"-m elf_i386 -EB -oformat=elf32-i386 -o result -dT script.ld",
        )?;
        let (expanded, snapshot) = expand_response(
            &words(&["@args.rsp"]),
            root,
            ResponseSyntax::Gnu,
            &mut ResponseBudget::default(),
            |path| Ok(ResponseSource::File(path.to_owned())),
        )?;
        fs::write(&response, b"-m elf_x86_64 -o different")?;
        let defaults = BfdDefaults::from_arguments(expanded.clone())?;
        assert_eq!(defaults.emulation.as_deref(), Some(OsStr::new("elf_i386")));
        assert_eq!(defaults.endian, OutputEndian::Big);
        assert_eq!(defaults.format.as_deref(), Some(OsStr::new("elf32-i386")));
        assert!(defaults.custom_script);
        let closure = LinkClosure::discover_prepared(
            expanded,
            root,
            LinkerSearch::default(),
            snapshot.into_keys().collect(),
            &|path| Ok(path.to_owned()),
            &|_| Ok(LinkFileState::Caller),
            &|path, budget| budget.read(path),
        )?;
        assert_eq!(
            closure.outputs,
            BTreeMap::from([(root.join("result"), OutputPresence::Required)])
        );
        assert!(closure.files.contains(&script));

        // Values that resemble flags must not change the default-script
        // query. Joined -oformat is not an output-file path.
        let defaults = BfdDefaults::from_arguments(words(&[
            "-o",
            "-EB",
            "--soname",
            "-m",
            "--sysroot=/target",
            "-melf_x86_64",
            "-EL",
        ]))?;
        assert_eq!(
            defaults.emulation.as_deref(),
            Some(OsStr::new("elf_x86_64"))
        );
        assert_eq!(defaults.endian, OutputEndian::Little);
        assert_eq!(defaults.sysroot.as_deref(), Some(Path::new("/target")));
        Ok(())
    }

    #[test]
    fn magic_link_options_affect_subsequent_library_search() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let root = directory.path().canonicalize()?;
        for name in ["libwanted.a", "libwanted.so"] {
            fs::write(root.join(name), b"!<arch>\n")?;
        }
        for bfd in [false, true] {
            for (options, selected) in [
                (&["-n"][..], "libwanted.a"),
                (&["-N"][..], "libwanted.a"),
                (&["-N", "--no-omagic"][..], "libwanted.a"),
                (&["-n", "-Bdynamic"][..], "libwanted.so"),
                (&["-N", "--no-omagic", "-Bdynamic"][..], "libwanted.so"),
            ] {
                let mut args = words(&["-L."]);
                args.extend(words(options));
                args.push("-lwanted".into());
                let closure = LinkClosure::discover(
                    &args,
                    &root,
                    LinkerSearch {
                        bfd,
                        ..Default::default()
                    },
                    &|path| Ok(path.to_owned()),
                    &|_| false,
                )?;
                assert_eq!(closure.files, BTreeSet::from([root.join(selected)]));
            }
        }
        Ok(())
    }

    #[test]
    fn bfd_sysroot_preselection_matches_raw_joined_arguments() -> Result<()> {
        for (args, root) in [
            (
                &["--sysroot=/first", "--sysroot", "/ignored"][..],
                Some("/first"),
            ),
            (&["-o", "--sysroot=/operand"][..], Some("/operand")),
            (&["--sysroot=/first", "--sysroot=/last"][..], Some("/last")),
            (&["--sysroot=/first", "--sysroot="][..], Some("")),
            (&["--sysroot", "/ignored"][..], None),
        ] {
            let selected = BfdDefaults::from_arguments(words(args))?;
            assert_eq!(selected.sysroot.as_deref(), root.map(Path::new));
        }
        let lld = CommandInputs::parse(words(&["--sysroot", "/target"]), InformationOptions::Lld)?;
        assert_eq!(lld.sysroot.as_deref(), Some(Path::new("/target")));
        Ok(())
    }

    #[test]
    fn bfd_configured_sysroot_is_used_unless_explicitly_disabled() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let root = directory.path().canonicalize()?;
        let relative = root.strip_prefix("/")?.join("only-in-configured-root");
        let selected = root.join("target").join(&relative).join("libwanted.a");
        fs::create_dir_all(selected.parent().context("missing library parent")?)?;
        fs::write(&selected, b"!<arch>\n")?;
        let search = format!("-L=/{}", relative.display());
        let discover = |args: &[&str]| {
            LinkClosure::discover(
                &words(args),
                &root,
                LinkerSearch {
                    bfd: true,
                    default_sysroot: Some(root.join("target")),
                    ..Default::default()
                },
                &|p| Ok(p.to_owned()),
                &|_| false,
            )
        };
        let closure = discover(&[&search, "-lwanted"])?;
        assert_eq!(closure.files, BTreeSet::from([selected.clone()]));
        for disable in ["--sysroot=", "--sysroot=/"] {
            assert!(discover(&[disable, &search, "-lwanted"]).is_err());
        }
        let closure = discover(&["--sysroot", "/ignored", &search, "-lwanted"])?;
        assert_eq!(closure.files, BTreeSet::from([selected]));
        Ok(())
    }

    #[test]
    fn driver_and_linker_response_expansion_share_one_metadata_allowance() -> Result<()> {
        let root = Path::new("/captured");
        let mut budget = ResponseBudget::new(4096);
        let input = "a".repeat(1500);
        let arguments = words(&["@args"]);
        let syntax = ResponseSyntax::Dialect(Dialect::LlvmGnu);
        let (expanded, _) = expand_response(&arguments, root, syntax, &mut budget, |_| {
            Ok(ResponseSource::Captured(input.as_bytes()))
        })?;
        assert_eq!(expanded, [OsString::from(&input)]);
        assert!(
            expand_response(&arguments, root, syntax, &mut budget, |_| Ok(
                ResponseSource::Captured(input.as_bytes())
            ),)
            .is_err()
        );
        Ok(())
    }

    #[test]
    fn linker_response_snapshot_rejects_changes_between_references() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let root = directory.path();
        let path = root.join("args.rsp");
        let first = b"-lfirst";
        fs::write(&path, first)?;
        let (expanded, snapshot) = expand_response(
            &words(&["@args.rsp"]),
            root,
            ResponseSyntax::Gnu,
            &mut ResponseBudget::default(),
            |path| Ok(ResponseSource::File(path.to_owned())),
        )?;
        fs::write(&path, b"-lsecond")?;
        assert_eq!(expanded, words(&["-lfirst"]));
        assert_eq!(snapshot[&path], first);

        let mut calls = 0;
        assert!(
            expand_response(
                &words(&["@args.rsp", "@args.rsp"]),
                root,
                ResponseSyntax::Gnu,
                &mut ResponseBudget::default(),
                |path| {
                    calls += 1;
                    if calls == 2 {
                        fs::write(path, first)?;
                    }
                    Ok(ResponseSource::File(path.to_owned()))
                }
            )
            .is_err()
        );
        Ok(())
    }

    #[test]
    fn linker_response_hardlink_cycles_are_rejected_and_reuse_is_valid() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let root = directory.path();
        let path = root.join("first.rsp");
        let alias = root.join("alias.rsp");
        fs::write(&path, b"@alias.rsp")?;
        fs::hard_link(&path, &alias)?;
        let arguments = words(&["@first.rsp", "@alias.rsp"]);
        assert!(
            expand_response(
                &arguments,
                root,
                ResponseSyntax::Gnu,
                &mut ResponseBudget::default(),
                |path| Ok(ResponseSource::File(path.to_owned()))
            )
            .is_err()
        );
        fs::write(&path, b"-lfoo")?;
        let (expanded, snapshot) = expand_response(
            &arguments,
            root,
            ResponseSyntax::Gnu,
            &mut ResponseBudget::default(),
            |path| Ok(ResponseSource::File(path.to_owned())),
        )?;
        assert_eq!(expanded, words(&["-lfoo", "-lfoo"]));
        assert_eq!(snapshot.len(), 2);
        Ok(())
    }

    #[test]
    fn deeply_nested_captured_linker_responses_use_a_bounded_iterative_stack() -> Result<()> {
        const DEPTH: usize = 4096;
        let mut responses = (0..DEPTH - 1)
            .map(|index| format!("@{}", index + 1).into_bytes())
            .collect::<Vec<_>>();
        responses.push(b"-lterminal".to_vec());
        let root = Path::new("/captured");
        let (expanded, snapshot) = expand_response(
            &words(&["@0"]),
            root,
            ResponseSyntax::Dialect(Dialect::LlvmGnu),
            &mut ResponseBudget::default(),
            |path| {
                let index = path
                    .file_name()
                    .and_then(OsStr::to_str)
                    .context("captured response name")?
                    .parse::<usize>()?;
                Ok(ResponseSource::Captured(
                    responses.get(index).context("response index")?,
                ))
            },
        )?;
        assert_eq!(expanded, words(&["-lterminal"]));
        assert_eq!(snapshot.len(), DEPTH);
        assert!(
            expand_response(
                &words(&["@first"]),
                root,
                ResponseSyntax::Gnu,
                &mut ResponseBudget::default(),
                |_| Ok(ResponseSource::Captured(b"@alias")),
            )
            .is_err()
        );
        Ok(())
    }

    #[test]
    fn lld_raw_quoting_selection_distinguishes_option_operands() -> Result<()> {
        let input = br#""--nonexistent-c\d""#;
        for (arguments, expected) in [
            (
                &["-o", "--rsp-quoting=windows", "@args"][..],
                "--nonexistent-cd",
            ),
            (
                &[
                    "--rsp-quoting",
                    "windows",
                    "-o",
                    "--rsp-quoting=posix",
                    "@args",
                ],
                r"--nonexistent-c\d",
            ),
            (
                &["--rsp-quoting=windows", "@args", "--pop-state"],
                r"--nonexistent-c\d",
            ),
            (
                &["--", "--rsp-quoting=windows", "@args"],
                "--nonexistent-cd",
            ),
        ] {
            let syntax = ResponseSyntax::for_llvm(false, &words(arguments))?;
            assert_eq!(
                syntax.words(input, &mut ResponseBudget::default())?,
                words(&[expected])
            );
        }
        let syntax = ResponseSyntax::for_llvm(true, &words(&["--rsp-quoting", "posix", "@args"]))?;
        assert_eq!(
            syntax.words(input, &mut ResponseBudget::default())?,
            words(&["--nonexistent-cd"])
        );
        Ok(())
    }

    #[test]
    fn nested_response_cycles_are_rejected() -> Result<()> {
        let dir = tempfile::tempdir()?;
        fs::write(dir.path().join("a"), b"@b")?;
        fs::write(dir.path().join("b"), b"@a")?;
        assert!(
            LinkClosure::discover(
                &words(&["@a"]),
                dir.path(),
                LinkerSearch::default(),
                &|p| Ok(p.to_owned()),
                &|_| false
            )
            .is_err()
        );
        Ok(())
    }
}
