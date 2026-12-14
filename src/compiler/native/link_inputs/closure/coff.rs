//! COFF linker grammar is independent of GNU ld, even on a Unix host.
use super::{InputPresence, LinkClosure, LinkerSearch, OutputPresence};
use crate::compiler::response_files::ResponseBudget;

mod definition;
mod dependencies;
use anyhow::{Context, Result, bail, ensure};
use std::{
    collections::{BTreeMap, BTreeSet, VecDeque},
    ffi::{OsStr, OsString},
    os::unix::ffi::OsStrExt,
    path::{Path, PathBuf},
};

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Flag {
    NoDefaultLibraries,
    NoImportLibrary,
    IgnoreEnvironment,
    Dll,
    Driver,
    Manifest,
    Mingw,
    ExportAll,
}

/// LLD resolves these selectors only after the ordered debug modes are
/// known. Naming a PDB, its alternate path or an auxiliary source does not
/// itself request a symbol database.
#[derive(Default)]
struct PdbInputs {
    debug: bool,
    enabled: bool,
    destination: Option<PathBuf>,
    source_path: Option<OsString>,
    alternate_path: Option<OsString>,
    natvis: BTreeSet<PathBuf>,
    streams: BTreeMap<OsString, PathBuf>,
}

impl PdbInputs {
    fn destination(self, primary: &Path) -> Option<PathBuf> {
        self.enabled.then(|| {
            self.destination
                .filter(|path| !path.as_os_str().is_empty())
                .unwrap_or_else(|| replace_extension(primary, "pdb"))
        })
    }

    /// LLD writes the source-path value into the PDB's linker environment
    /// and uses it to absolutize module names. The PE's default `CodeView`
    /// path, independently, is the physical absolute PDB destination.
    fn invariant_coordinates(&self, primary: &Path) -> bool {
        !self.enabled
            || (self
                .source_path
                .as_ref()
                .is_some_and(|path| !path.is_empty())
                && (self
                    .alternate_path
                    .as_ref()
                    .is_some_and(|path| !path.is_empty())
                    || self
                        .destination
                        .as_deref()
                        .filter(|path| !path.as_os_str().is_empty())
                        .unwrap_or(primary)
                        .is_absolute()))
    }

    fn sources(&mut self) -> impl Iterator<Item = PathBuf> + use<> {
        let natvis = std::mem::take(&mut self.natvis);
        let streams = std::mem::take(&mut self.streams);
        let enabled = self.enabled;
        natvis
            .into_iter()
            .chain(streams.into_values())
            .filter(move |_| enabled)
    }
}

#[derive(Default)]
struct CoffInputs {
    files: Vec<PathBuf>,
    direct_files: BTreeSet<PathBuf>,
    definition: Option<PathBuf>,
    native_definition: Option<PathBuf>,
    machine: Option<OsString>,
    definitions: definition::Definition,
    explicit_exports: bool,
    default_libraries: Vec<PathBuf>,
    excluded_libraries: Vec<PathBuf>,
    search: Vec<PathBuf>,
    outputs: BTreeMap<String, PathBuf>,
    default_maps: BTreeSet<String>,
    reproduce: Option<PathBuf>,
    linkrepro: Option<PathBuf>,
    flags: BTreeSet<Flag>,
    pdb: PdbInputs,
    response_quoting: Option<OsString>,
    observes_namespace: bool,
}

fn split_once(bytes: &[u8], separator: u8) -> Option<(&[u8], &[u8])> {
    let index = bytes.iter().position(|byte| *byte == separator)?;
    Some((&bytes[..index], &bytes[index + 1..]))
}

fn joined_option_parts(argument: &[u8]) -> Option<(&[u8], &[u8])> {
    let option = argument
        .strip_prefix(b"/")
        .or_else(|| argument.strip_prefix(b"-"))?;
    split_once(option.strip_prefix(b"?").unwrap_or(option), b':')
}

fn path(value: &[u8]) -> PathBuf {
    PathBuf::from(OsStr::from_bytes(value))
}

/// LLVM treats a leading dot as the extension, unlike Rust's Path API.
/// Return a byte offset into the complete native path.
fn extension_start(path: &Path) -> Option<usize> {
    let bytes = path.as_os_str().as_bytes();
    let name = bytes.rsplit(|byte| *byte == b'/').next()?;
    if matches!(name, b"." | b"..") {
        return None;
    }
    name.iter()
        .rposition(|byte| *byte == b'.')
        .map(|index| bytes.len() - name.len() + index)
}

fn replace_extension(path: &Path, extension: &str) -> PathBuf {
    let bytes = path.as_os_str().as_bytes();
    let end = extension_start(path).unwrap_or(bytes.len());
    let mut name = OsStr::from_bytes(&bytes[..end]).to_owned();
    name.push(".");
    name.push(extension);
    name.into()
}

fn library_path(value: &Path) -> PathBuf {
    if value.as_os_str().as_bytes().contains(&b'.') {
        return value.to_owned();
    }
    let mut name = value.as_os_str().to_owned();
    name.push(".lib");
    name.into()
}

const VALUE_OPTIONS: &str = "
align aligncomm alternatename arm64xsameaddress base debugtype delayload dependentloadflag discard-section entry errorlimit exclude-symbols export failifmismatch filealign functionpadmin guard heap
ignore include includeglob includeoptional lldemit lldltocachepolicy lldsavetemps machine
manifestdependency manifestuac mapinfo merge mllvm opt osversion pdbpagesize
section sectionlayout stack subsystem swaprun threads timestamp version wrap thinlto-object-suffix-replace thinlto-prefix-replace thinlto-distributor-arg thinlto-remote-compiler-arg
thinlto-remote-compiler-prepend-arg opt-remarks-passes opt-remarks-format opt-remarks-hotness-threshold delay errorreport idlout ilk ltcg assemblydebug ltcgout maxilksize tlbid tlbout verbose
guardsym
";
const FLAG_OPTIONS: &str = "
lib link help ? nologo noentry noimplib noexp release brepro verbose profile force functionpadmin
dependentloadflag wholearchive start-lib end-lib exclude-all-symbols export-all-symbols kill-at
noseh nodbgdirmerge lldsavetemps thinlto-emit-imports-files thinlto-index-only lto-cs-profile-generate opt-remarks-with-hotness time print-search-paths summary ignoreidl ltcg assemblydebug
throwingnew editandcontinue fastfail kernel pdbcompress emitpogophaseinfo nocoffgrpinfo novcfeature
";
const BOOLEAN_OPTIONS: &str = "
wx allowbind allowisolation appcontainer cetcompat cetcompatstrict cetdynamicapisinproc
cetipvalidationrelaxed dynamicbase fixed highentropyva hotpatchcompatible incremental inferasanlibs
integritycheck largeaddressaware nxcompat safeseh tsaware auto-import runtime-pseudo-reloc demangle
lld-allow-duplicate-weak stdcall-fixup fat-lto-objects lto-pgo-warn-mismatch call-graph-profile-sort
build-id prefetch-inputs emittoolversioninfo
";

fn contains_name(options: &str, name: &[u8]) -> bool {
    options
        .split_ascii_whitespace()
        .any(|option| option.as_bytes() == name)
}

// LLD's COFF Options.td uses case-insensitive slash/dash flags, joined
// colon operands, and a few separate GNU-style options. An unrecognized
// slash spelling must remain a possible Unix filename, not be discarded.
impl CoffInputs {
    fn set(&mut self, flag: Flag, enabled: bool) {
        if enabled {
            self.flags.insert(flag);
        } else {
            self.flags.remove(&flag);
        }
    }

    fn option(&mut self, argument: &[u8]) -> Result<bool> {
        if argument.starts_with(b"--") {
            if let Some(value) = argument.strip_prefix(b"--time-trace=") {
                self.default_maps.remove("time-trace");
                self.outputs.insert("time-trace".into(), path(value));
                return Ok(true);
            }
            if argument == b"--time-trace" {
                self.outputs.remove("time-trace");
                self.default_maps.insert("time-trace".into());
                return Ok(true);
            }
            return Ok(argument == b"--version"
                || argument == b"--color-diagnostics"
                || argument == b"--no-color-diagnostics"
                || argument.starts_with(b"--color-diagnostics=")
                || argument.starts_with(b"--time-trace-granularity="));
        }
        let Some(option) = argument
            .strip_prefix(b"/")
            .or_else(|| argument.strip_prefix(b"-"))
        else {
            return Ok(false);
        };
        if option == b"?" || option == b"??" {
            return Ok(true);
        }
        let option = option.strip_prefix(b"?").unwrap_or(option);
        let (name, value) = match split_once(option, b':') {
            Some((name, value)) => (name, Some(value)),
            None => (option, None),
        };
        let name = name.to_ascii_lowercase();
        let name = name.as_slice();
        if let Some(value) = value {
            self.joined_option(name, value, argument)
        } else {
            Ok(self.flag_option(name))
        }
    }

    fn observe_joined_option(&mut self, name: &[u8]) {
        self.observes_namespace |= name.starts_with(b"thinlto-")
            || name.starts_with(b"lldlto")
            || matches!(
                name,
                b"mllvm"
                    | b"verbose"
                    | b"lldemit"
                    | b"lldsavetemps"
                    | b"lto-sample-profile"
                    | b"lto-cs-profile-file"
                    | b"ltcgout"
            );
    }

    fn joined_option(&mut self, name: &[u8], value: &[u8], argument: &[u8]) -> Result<bool> {
        self.observe_joined_option(name);
        match name {
            b"libpath" => self.search.push(path(value)),
            b"defaultlib" => self.default_libraries.push(library_path(&path(value))),
            b"nodefaultlib" | b"disallowlib" => {
                self.excluded_libraries.push(library_path(&path(value)));
            }
            b"wholearchive" => self.files.push(path(value)),
            b"def" => self.definition = Some(path(value)),
            b"defarm64native" => self.native_definition = Some(path(value)),
            b"machine" => self.machine = Some(OsStr::from_bytes(value).to_owned()),
            b"export" => self.explicit_exports = true,
            b"stub"
            | b"manifestinput"
            | b"call-graph-ordering-file"
            | b"lto-sample-profile"
            | b"lto-cs-profile-file" => {
                self.direct_files.insert(path(value));
            }
            b"linkrepro" => self.linkrepro = Some(path(value).join("repro.tar")),
            b"reproduce" => self.reproduce = Some(path(value)),
            b"order" => {
                let file = value
                    .strip_prefix(b"@")
                    .context("COFF /order expects @file")?;
                self.direct_files.insert(path(file));
            }
            b"natvis" => {
                self.pdb.natvis.insert(path(value));
            }
            b"pdbstream" => {
                let (name, file) = split_once(value, b'=').unwrap_or((value, b""));
                self.pdb
                    .streams
                    .insert(OsStr::from_bytes(name).to_owned(), path(file));
            }
            b"pdb" => self.pdb.destination = Some(path(value)),
            b"pdbaltpath" => self.pdb.alternate_path = Some(OsStr::from_bytes(value).to_owned()),
            b"pdbsourcepath" => self.pdb.source_path = Some(OsStr::from_bytes(value).to_owned()),
            // LLD explicitly warns and ignores /pdbstripped. The real
            // invocation still receives it, but it does not produce a file.
            b"pdbstripped" => {}
            b"out"
            | b"implib"
            | b"manifestfile"
            | b"map"
            | b"lldmap"
            | b"output-def"
            | b"lto-obj-path"
            | b"opt-remarks-filename"
            | b"print-symbol-order"
            | b"thinlto-index-only" => {
                let name = String::from_utf8(name.to_vec())?;
                self.default_maps.remove(&name);
                self.outputs.insert(name, path(value));
            }
            b"debug" => self.debug_modes(value),
            b"manifest" => {
                self.set(
                    Flag::Manifest,
                    !value.eq_ignore_ascii_case(b"no")
                        && !value.to_ascii_lowercase().starts_with(b"embed"),
                );
            }
            // These introduce another file-discovery or execution
            // mechanism; never silently omit its dependencies.
            b"vfsoverlay"
            | b"winsysroot"
            | b"winsdkdir"
            | b"winsdkversion"
            | b"vctoolsdir"
            | b"vctoolsversion"
            | b"diasdkdir"
            | b"thinlto-distributor"
            | b"thinlto-remote-compiler"
            | b"lldltocache"
            | b"dwodir"
            | b"linkreprofullpathrsp" => {
                bail!(
                    "unsupported native COFF linker filesystem option {}",
                    String::from_utf8_lossy(argument)
                );
            }
            _ if contains_name(VALUE_OPTIONS, name) => {}
            b"driver"
                if [b"wdm".as_slice(), b"uponly", b"wdm,uponly", b"uponly,wdm"]
                    .iter()
                    .any(|mode| value.eq_ignore_ascii_case(mode)) =>
            {
                self.set(Flag::Driver, true);
            }
            b"force"
                if [b"unresolved".as_slice(), b"multiple", b"multipleres"]
                    .iter()
                    .any(|mode| value.eq_ignore_ascii_case(mode)) => {}
            _ if value.eq_ignore_ascii_case(b"no") && boolean_flag(name) => {}
            _ => return Ok(false),
        }
        Ok(true)
    }

    fn debug_modes(&mut self, value: &[u8]) {
        for mode in value.split(|byte| *byte == b',') {
            if mode.eq_ignore_ascii_case(b"none") {
                self.pdb.debug = false;
                self.pdb.enabled = false;
            } else if [b"full".as_slice(), b"ghash", b"noghash", b"fastlink"]
                .iter()
                .any(|kind| mode.eq_ignore_ascii_case(kind))
            {
                self.pdb.debug = true;
                self.pdb.enabled = true;
            } else if mode.eq_ignore_ascii_case(b"dwarf") {
                self.pdb.debug = true;
            }
        }
    }

    fn flag_option(&mut self, name: &[u8]) -> bool {
        self.observes_namespace |= name.starts_with(b"thinlto-")
            || matches!(
                name,
                b"verbose"
                    | b"time"
                    | b"summary"
                    | b"print-search-paths"
                    | b"lldsavetemps"
                    | b"lto-cs-profile-generate"
                    | b"lib"
                    | b"help"
                    | b"export-all-symbols"
            );
        match name {
            b"nodefaultlib" => self.set(Flag::NoDefaultLibraries, true),
            b"noimplib" => self.set(Flag::NoImportLibrary, true),
            b"export-all-symbols" => self.set(Flag::ExportAll, true),
            b"lldignoreenv" => self.set(Flag::IgnoreEnvironment, true),
            b"lldmingw" => self.set(Flag::Mingw, true),
            b"dll" => self.set(Flag::Dll, true),
            b"driver" => self.set(Flag::Driver, true),
            b"debug" => self.debug_modes(b"full"),
            b"manifest" => self.set(Flag::Manifest, true),
            b"map" | b"lldmap" => {
                let name = String::from_utf8_lossy(name).into_owned();
                self.outputs.remove(&name);
                self.default_maps.insert(name);
            }
            _ if contains_name(FLAG_OPTIONS, name) => {}
            _ if boolean_flag(name) => {}
            _ => return false,
        }
        true
    }

    fn search_paths(
        &self,
        cwd: &Path,
        configuration: &LinkerSearch,
        physical: &dyn Fn(&Path) -> Result<PathBuf>,
        closure: &mut LinkClosure,
    ) -> Result<Vec<PathBuf>> {
        let mut search = vec![PathBuf::new()];
        search.extend(self.search.iter().cloned());
        if !self.flags.contains(&Flag::Mingw) {
            search.extend(configuration.default_paths.iter().cloned());
            if !self.flags.contains(&Flag::IgnoreEnvironment) {
                search.extend(configuration.coff_library_path.iter().cloned());
            }
        }
        for directory in search.iter().skip(1) {
            closure.paths.observe(cwd, directory);
            let resolved = cwd.join(directory);
            if physical(&resolved)?.is_dir() {
                closure.directories.insert(resolved);
            }
        }
        Ok(search)
    }

    /// LLD prioritizes the last /reproduce over the last /linkrepro,
    /// regardless of relative order. An empty explicit path is still an
    /// override (the real linker diagnoses it); it is not the cwd.
    fn select_reproduction(&mut self, ambient: Option<&Path>) -> bool {
        let selected = self
            .reproduce
            .take()
            .or_else(|| self.linkrepro.take())
            .or_else(|| ambient.map(Path::to_owned));
        if let Some(path) = selected {
            if !path.as_os_str().is_empty() {
                self.outputs.insert("reproduce".into(), path);
            }
            true
        } else {
            false
        }
    }

    fn read_definitions(
        &mut self,
        cwd: &Path,
        read_contents: &dyn Fn(&Path, &mut ResponseBudget) -> Result<Vec<u8>>,
        budget: &mut ResponseBudget,
        snapshots: &mut BTreeMap<PathBuf, Vec<u8>>,
    ) -> Result<()> {
        let Some(definition) = &self.definition else {
            return Ok(());
        };
        let mut read = |file: &Path, budget: &mut ResponseBudget| {
            let logical = cwd.join(file);
            let bytes = read_contents(&logical, budget)?;
            let definition = definition::Definition::parse(&bytes);
            if let Some(previous) = snapshots.insert(logical, bytes.clone()) {
                ensure!(
                    previous == bytes,
                    "module definition changed during discovery"
                );
            }
            Ok::<_, anyhow::Error>(definition)
        };
        self.definitions = read(definition, budget)?;
        self.direct_files.insert(definition.clone());
        // LLD consults the second definition only with ARM64X and /def.
        if self
            .machine
            .as_ref()
            .is_some_and(|machine| machine.as_bytes().eq_ignore_ascii_case(b"arm64x"))
            && let Some(file) = &self.native_definition
        {
            let native = read(file, budget)?;
            if self.definitions.output.is_none() {
                self.definitions.output = native.output;
            }
            self.definitions.exports |= native.exports;
            self.direct_files.insert(file.clone());
        }
        self.explicit_exports |= self.definitions.exports;
        Ok(())
    }

    const fn import_only(&self) -> bool {
        self.files.is_empty() && self.definition.is_some()
    }

    fn primary_output(&self) -> Result<PathBuf> {
        self.outputs
            .get("out")
            .filter(|path| !path.as_os_str().is_empty())
            .cloned()
            .or_else(|| self.definitions.output.clone())
            .or_else(|| {
                self.files
                    .first()
                    .and_then(|file| file.file_name())
                    .map(|name| {
                        replace_extension(
                            Path::new(name),
                            if self.flags.contains(&Flag::Dll) {
                                "dll"
                            } else if self.flags.contains(&Flag::Driver) {
                                "sys"
                            } else {
                                "exe"
                            },
                        )
                    })
            })
            .or_else(|| self.import_only().then(PathBuf::new))
            .context("COFF linker has no output or positional input")
    }

    /// The output path and presence are distinct: a DLL or explicitly
    /// exported image promises an import library, whereas exports from
    /// lazily extracted members and opaque inputs are conditional.
    fn import_library(
        &mut self,
        primary: &Path,
        possible_exports: bool,
    ) -> Option<(PathBuf, OutputPresence)> {
        let explicit = self
            .outputs
            .remove("implib")
            .filter(|path| !path.as_os_str().is_empty());
        if self.flags.contains(&Flag::NoImportLibrary)
            || (!self.import_only() && self.flags.contains(&Flag::Mingw) && explicit.is_none())
        {
            return None;
        }
        let required =
            self.import_only() || self.flags.contains(&Flag::Dll) || self.explicit_exports;
        (required || possible_exports || self.flags.contains(&Flag::ExportAll)).then(|| {
            (
                explicit.unwrap_or_else(|| replace_extension(primary, "lib")),
                if required {
                    OutputPresence::Required
                } else {
                    OutputPresence::Optional
                },
            )
        })
    }

    fn output_paths(
        mut self,
        cwd: &Path,
        paths: &mut super::LinkPaths,
        possible_exports: bool,
    ) -> Result<BTreeMap<PathBuf, OutputPresence>> {
        let primary = self.primary_output()?;
        self.outputs.remove("out");
        let import = self.import_library(&primary, possible_exports);
        let import_only = self.import_only();
        paths.opaque |= self.observes_namespace
            || !self.pdb.invariant_coordinates(&primary)
            || !self.outputs.is_empty()
            || !self.default_maps.is_empty()
            || self.flags.contains(&Flag::Dll)
            || self.flags.contains(&Flag::Manifest)
            || import.is_some()
            || import_only;
        let mut outputs = BTreeMap::new();
        let mut insert = |file: PathBuf, presence: OutputPresence| {
            paths.observe(cwd, &file);
            outputs
                .entry(cwd.join(file))
                .and_modify(|previous| {
                    if presence.required() {
                        *previous = presence;
                    }
                })
                .or_insert(presence);
        };
        if let Some((file, presence)) = import {
            insert(file, presence);
        }
        // Reproduction starts before even the DEF-only import-library
        // exit; all other ordinary image companions remain inactive.
        if let Some(file) = self.outputs.remove("reproduce") {
            insert(file, OutputPresence::Required);
        }
        if import_only {
            return Ok(outputs);
        }
        for name in self.default_maps {
            let destination = if name == "time-trace" {
                replace_extension(&primary, "json")
            } else {
                // LLD getMapFile strips the last dot from the complete
                // output name, not only the filename component.
                let bytes = primary.as_os_str().as_bytes();
                let end = bytes
                    .iter()
                    .rposition(|byte| *byte == b'.')
                    .unwrap_or(bytes.len());
                let mut file = OsStr::from_bytes(&bytes[..end]).to_owned();
                file.push(".map");
                PathBuf::from(file)
            };
            self.outputs.insert(name, destination);
        }
        if let Some(pdb) = self.pdb.destination(&primary) {
            self.outputs.insert("pdb".into(), pdb);
        }
        if self.flags.contains(&Flag::Manifest) {
            self.outputs
                .entry("manifestfile".into())
                .or_insert_with(|| {
                    let mut manifest = primary.as_os_str().to_owned();
                    manifest.push(".manifest");
                    manifest.into()
                });
        }
        insert(primary, OutputPresence::Required);
        for file in self.outputs.into_values() {
            insert(file, OutputPresence::Required);
        }
        Ok(outputs)
    }

    fn parse(words: Vec<OsString>) -> Result<Self> {
        let mut result = Self::default();
        let mut words = words.into_iter();
        if words
            .as_slice()
            .first()
            .is_some_and(|word| word == "-flavor")
        {
            words.next();
            ensure!(
                words.next().as_deref() == Some(OsStr::new("link")),
                "invalid COFF LLD flavor"
            );
        }
        while let Some(word) = words.next() {
            if let Some(style) = word.as_bytes().strip_prefix(b"--rsp-quoting=") {
                result.response_quoting = Some(OsStr::from_bytes(style).to_owned());
                continue;
            }
            if word == "--rsp-quoting" {
                result.response_quoting = words.next();
                continue;
            }
            if !result.option(word.as_bytes())? {
                if word == "-" || !word.as_bytes().starts_with(b"-") {
                    result.files.push(PathBuf::from(word));
                } else {
                    result.observes_namespace = true;
                }
            }
        }
        Ok(result)
    }
}

// Only explicit destinations are needed for the writable-directory plan.
// Default names are located beside the primary compiler output.
pub(super) fn explicit_output_paths(
    words: Vec<OsString>,
    reproduce: Option<&Path>,
) -> Result<BTreeSet<PathBuf>> {
    let mut plan = CoffInputs::parse(words)?;
    plan.select_reproduction(reproduce);
    Ok(plan
        .outputs
        .into_values()
        .chain(plan.pdb.destination)
        .collect())
}

pub(super) fn declared_paths(words: Vec<OsString>) -> Result<super::DeclaredPaths> {
    let mut plan = CoffInputs::parse(words)?;
    let mut files: BTreeSet<_> = plan
        .files
        .into_iter()
        .chain(plan.direct_files)
        .chain(plan.definition)
        .chain(plan.native_definition)
        .chain(plan.pdb.sources())
        .collect();
    files.extend(
        plan.default_libraries
            .into_iter()
            .filter(|path| path.components().count() > 1),
    );
    Ok(super::DeclaredPaths {
        files,
        search: plan.search.into_iter().collect(),
    })
}

pub(super) fn ignores_environment(words: &[OsString]) -> Result<bool> {
    Ok(CoffInputs::parse(words.to_vec())?
        .flags
        .contains(&Flag::IgnoreEnvironment))
}

pub(super) fn response_quoting(words: &[OsString]) -> Result<Option<OsString>> {
    Ok(CoffInputs::parse(words.to_vec())?.response_quoting)
}

fn boolean_flag(name: &[u8]) -> bool {
    contains_name(BOOLEAN_OPTIONS, name)
}

/// A library selected by a lazy archive member may never actually be
/// loaded. Capture all present candidate inputs without making an absent
/// inactive member a discovery error. The real linker remains the authority
/// for extraction order, symbol resolution, and missing-library diagnostics.
struct Resolver<'a> {
    observed: bool,
    cwd: &'a Path,
    physical: &'a dyn Fn(&Path) -> Result<PathBuf>,
    file_state: &'a dyn Fn(&Path) -> Result<super::LinkFileState>,
    search: Vec<PathBuf>,
    excluded: BTreeSet<Vec<u8>>,
    flags: BTreeSet<Flag>,
    debug: bool,
    possible_exports: bool,
    primary: PathBuf,
    closure: LinkClosure,
    pending: VecDeque<(PathBuf, bool)>,
    visited: BTreeSet<PathBuf>,
    budget: ResponseBudget,
}

enum RecordedInput {
    Absent,
    Virtual,
    Physical(PathBuf),
}

impl Resolver<'_> {
    fn exists(&self, path: &Path) -> Result<bool> {
        Ok(InputPresence::observe(&self.cwd.join(path), self.file_state, self.physical)?.exists())
    }

    // LLD tries the exact name and the implied .obj spelling in each
    // search directory, including the empty (relative cwd) entry.
    fn find(&self, name: &Path) -> Result<PathBuf> {
        if name.is_absolute() {
            return Ok(name.to_owned());
        }
        for directory in &self.search {
            let candidate = directory.join(name);
            if self.exists(&candidate)? {
                return Ok(candidate);
            }
            if !name.as_os_str().as_bytes().contains(&b'.') {
                let candidate = candidate.with_extension("obj");
                if self.exists(&candidate)? {
                    return Ok(candidate);
                }
            }
        }
        Ok(name.to_owned())
    }

    fn find_library(&self, name: &Path) -> Result<PathBuf> {
        let candidate = self.find(name)?;
        if self.flags.contains(&Flag::Mingw)
            && candidate == name
            && !name.as_os_str().as_bytes().contains(&b'/')
            && !name.as_os_str().as_bytes().contains(&b'\\')
        {
            let mut alternate = OsString::from("lib");
            alternate.push(name.with_extension("a"));
            return self.find(Path::new(&alternate));
        }
        Ok(candidate)
    }

    fn queue_library(&mut self, name: &Path) -> Result<()> {
        if !self.flags.contains(&Flag::NoDefaultLibraries) {
            let file = self.find_library(name)?;
            if !self
                .excluded
                .contains(&file.as_os_str().as_bytes().to_ascii_lowercase())
            {
                self.pending.push_back((file, false));
            }
        }
        Ok(())
    }

    fn record(&mut self, path: &Path, required: bool) -> Result<RecordedInput> {
        self.closure.paths.observe(self.cwd, path);
        let resolved = self.cwd.join(path);
        match self.closure.record_input(
            &resolved,
            required && !self.observed,
            self.file_state,
            self.physical,
        )? {
            InputPresence::Shadowed | InputPresence::Missing => Ok(RecordedInput::Absent),
            InputPresence::Generated => {
                self.closure.paths.opaque = true;
                self.possible_exports = true;
                Ok(RecordedInput::Virtual)
            }
            InputPresence::Physical => Ok(RecordedInput::Physical(resolved)),
        }
    }

    fn record_opaque(&mut self, path: &Path, required: bool) -> Result<()> {
        if let RecordedInput::Physical(resolved) = self.record(path, required)? {
            self.closure.opaque_files.insert(resolved);
        }
        Ok(())
    }

    /// The original type-server path is tried first, then its Windows
    /// basename beside the dependent object/archive, then beside the PE.
    /// A missing type server is a linker diagnostic, not a discovery error.
    fn type_server(&mut self, path: &Path, dependent: &Path) -> Result<()> {
        let name = path
            .as_os_str()
            .as_bytes()
            .rsplit(|byte| matches!(byte, b'/' | b'\\'))
            .next()
            .context("missing PDB name")?;
        let name = OsStr::from_bytes(name);
        let beside = |file: &Path| file.parent().unwrap_or_else(|| Path::new("")).join(name);
        for candidate in [path.to_owned(), beside(dependent), beside(&self.primary)] {
            if !matches!(self.record(&candidate, false)?, RecordedInput::Absent) {
                break;
            }
        }
        Ok(())
    }

    fn scan_pending(&mut self) -> Result<()> {
        while let Some((path, required)) = self.pending.pop_front() {
            let RecordedInput::Physical(resolved) = self.record(&path, required)? else {
                continue;
            };
            if !self.visited.insert(resolved.clone()) {
                continue;
            }
            self.budget.charge_argument(resolved.as_os_str())?;
            let physical = (self.physical)(&resolved)?;
            let inputs = dependencies::Dependencies::read(&physical, self.debug, &mut self.budget)?;
            self.possible_exports |= inputs.exports || inputs.opaque;
            if inputs.opaque {
                self.closure.paths.opaque = true;
                self.closure.opaque_files.insert(resolved);
            }
            for library in inputs.libraries {
                self.queue_library(&library)?;
            }
            for server in inputs.type_servers {
                self.type_server(&server, &path)?;
            }
            if let Some(parent) = path.parent() {
                for member in inputs.thin_members {
                    self.pending.push_back((parent.join(member), false));
                }
            }
        }
        Ok(())
    }
}

pub(super) fn discover(
    words: Vec<OsString>,
    cwd: &Path,
    configuration: &LinkerSearch,
    response_files: BTreeSet<PathBuf>,
    physical: &dyn Fn(&Path) -> Result<PathBuf>,
    file_state: &dyn Fn(&Path) -> Result<super::LinkFileState>,
    read_contents: &dyn Fn(&Path, &mut ResponseBudget) -> Result<Vec<u8>>,
) -> Result<LinkClosure> {
    let mut plan = CoffInputs::parse(words)?;
    let mut budget = ResponseBudget::default();
    let mut closure = LinkClosure::default();
    plan.read_definitions(cwd, read_contents, &mut budget, &mut closure.snapshots)?;
    let search = plan.search_paths(cwd, configuration, physical, &mut closure)?;
    // Direct names and the initial cwd candidate of positional files do
    // not depend on archive extraction or ordered fallback searches.
    super::preflight_paths(
        cwd,
        plan.direct_files
            .iter()
            .chain(&plan.files)
            .map(PathBuf::as_path),
        file_state,
    )?;
    let mut resolver = Resolver {
        observed: configuration.missing == super::MissingInputPolicy::Observed,
        cwd,
        physical,
        file_state,
        search,
        excluded: BTreeSet::new(),
        flags: plan.flags.clone(),
        debug: plan.pdb.debug,
        possible_exports: false,
        primary: plan.primary_output()?,
        closure,
        pending: VecDeque::new(),
        visited: BTreeSet::new(),
        budget,
    };
    for file in response_files {
        resolver.closure.paths.opaque = true;
        // The driver already captured the exact response bytes.
        resolver.closure.opaque_files.insert(file.clone());
        resolver.closure.files.insert(file);
    }
    for file in std::mem::take(&mut plan.direct_files) {
        resolver.record_opaque(&file, true)?;
    }
    if !plan.import_only() {
        for file in plan.pdb.sources() {
            // LLD warns and continues when an injected PDB source is absent.
            resolver.record(&file, false)?;
        }
    }
    for name in &plan.excluded_libraries {
        let file = resolver.find_library(name)?;
        resolver
            .excluded
            .insert(file.as_os_str().as_bytes().to_ascii_lowercase());
    }
    for file in &plan.files {
        resolver.pending.push_back((resolver.find(file)?, true));
    }
    for name in &plan.default_libraries {
        resolver.queue_library(name)?;
    }
    resolver.scan_pending()?;
    if plan.select_reproduction(configuration.reproduce.as_deref()) {
        resolver.closure.paths.opaque = true;
        resolver.closure.paths.preserve_archive_bytes = true;
        resolver.closure.paths.archive_projection = false;
    }
    if !plan.import_only() {
        resolver.closure.primary_output = Some(cwd.join(&resolver.primary));
    }
    resolver.closure.outputs =
        plan.output_paths(cwd, &mut resolver.closure.paths, resolver.possible_exports)?;
    Ok(resolver.closure)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn effective_debug_modes_own_pdb_outputs_and_inputs() -> Result<()> {
        let cwd = Path::new("/work");
        let parse =
            |arguments: &[&str]| CoffInputs::parse(arguments.iter().map(OsString::from).collect());
        let mut disabled = parse(&[
            "/debug",
            "/pdb:unused.pdb",
            "/natvis:unused.natvis",
            "/pdbstream:name=unused.txt",
            "/debug:none,dwarf",
            "/out:app.exe",
            "unit.obj",
        ])?;
        assert!(disabled.pdb.sources().next().is_none());
        assert_eq!(
            disabled.output_paths(cwd, &mut super::super::LinkPaths::default(), false)?,
            BTreeMap::from([(cwd.join("app.exe"), OutputPresence::Required)])
        );

        let mut enabled = parse(&[
            "/debug:none",
            "/pdb:old.pdb",
            "/pdb:",
            "/pdbstream:stream=old.txt",
            "/pdbstream:stream=active.txt",
            "/natvis:visualizer.natvis",
            "/debug:ghash,nodwarf",
            "/pdbstripped:unsupported.pdb",
            "/out:bin/app.exe",
            "unit.obj",
        ])?;
        assert_eq!(
            enabled.pdb.sources().collect::<BTreeSet<_>>(),
            BTreeSet::from([
                PathBuf::from("active.txt"),
                PathBuf::from("visualizer.natvis")
            ])
        );
        assert_eq!(
            enabled.output_paths(cwd, &mut super::super::LinkPaths::default(), false)?,
            BTreeMap::from([
                (cwd.join("bin/app.exe"), OutputPresence::Required),
                (cwd.join("bin/app.pdb"), OutputPresence::Required)
            ])
        );
        Ok(())
    }
}
