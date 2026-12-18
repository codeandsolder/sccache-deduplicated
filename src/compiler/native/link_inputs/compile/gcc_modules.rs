//! GCC's module mapper chooses CMI destinations independently of -o.
//! The syntax-only reader resolves imports and emits the same module
//! dependency rules without writing CMIs or running the backend.
use super::{AST_DEP_PREFIX, CompileGraph, DEP_PREFIX, DEP_TARGET, gcc_frontend};
use anyhow::{Context, Result, ensure};
use std::{
    collections::{BTreeMap, BTreeSet},
    ffi::{OsStr, OsString},
    os::unix::ffi::OsStrExt,
    path::{Path, PathBuf},
};

/// cc1 uses a filename operand for -MD/-MMD, unlike the driver.
pub(super) fn frontend_options(args: &[OsString]) -> impl Iterator<Item = &OsStr> {
    let mut args = args.iter();
    std::iter::from_fn(move || {
        loop {
            let arg = args.next()?;
            if matches!(
                arg.as_bytes(),
                b"-o"
                    | b"-MD"
                    | b"-MMD"
                    | b"-MF"
                    | b"-MT"
                    | b"-MQ"
                    | b"-D"
                    | b"-U"
                    | b"-A"
                    | b"-I"
                    | b"-include"
                    | b"-imacros"
                    | b"-isystem"
                    | b"-iquote"
                    | b"-idirafter"
                    | b"-iprefix"
                    | b"-iwithprefix"
                    | b"-iwithprefixbefore"
                    | b"-isysroot"
                    | b"-dumpbase"
                    | b"-dumpbase-ext"
                    | b"-dumpdir"
                    | b"-aux-info"
                    | b"--param"
                    | b"--output-pch"
            ) {
                args.next();
            } else {
                return Some(arg.as_os_str());
            }
        }
    })
}

pub(super) fn modules_enabled(args: &[OsString]) -> bool {
    frontend_options(args)
        .filter_map(|arg| match arg.as_bytes() {
            b"-fmodules" | b"-fmodules-ts" => Some(true),
            b"-fno-modules" | b"-fno-modules-ts" => Some(false),
            bytes if crate::compiler::gcc::module_header_option(bytes) => Some(true),
            _ => None,
        })
        .last()
        .unwrap_or(false)
}

/// Header-unit producers have no object output, even when cc1 receives -o.
pub(super) fn header_unit(args: &[OsString]) -> bool {
    modules_enabled(args)
        && frontend_options(args)
            .any(|arg| crate::compiler::gcc::module_header_option(arg.as_bytes()))
}

/// Only module frontends and their private assembler edges qualify for
/// serialized source coordinate projection.
pub(super) fn source_probe(
    stages: &[(PathBuf, Vec<OsString>)],
    arguments: &[OsString],
    query: &[OsString],
    generated: &BTreeSet<PathBuf>,
    cwd: &Path,
) -> Result<Option<super::SourceProbe>> {
    use super::{external_assembler, preprocesses, projection::module_coordinate_contract};
    if arguments.iter().any(|arg| module_coordinate_contract(arg))
        || !stages.iter().all(|(program, args)| {
            if gcc_frontend(program) {
                modules_enabled(args)
                    && preprocesses(program, args)
                    && !frontend_options(args).any(module_coordinate_contract)
            } else {
                external_assembler(program)
                    && args
                        .last()
                        .is_some_and(|source| generated.contains(&cwd.join(source)))
            }
        })
    {
        return Ok(None);
    }
    Ok(Some(super::SourceProbe::for_modules(metadata_arguments(
        query,
        MetadataPhase::Preprocess,
    )?)))
}

enum Mapper<'a> {
    Builtin,
    File(&'a OsStr),
}

impl<'a> Mapper<'a> {
    fn select(args: &'a [OsString], env: &'a BTreeMap<OsString, OsString>) -> Result<Self> {
        let selection = frontend_options(args)
            .filter_map(|arg| {
                arg.as_bytes()
                    .strip_prefix(b"-fmodule-mapper=")
                    .map(OsStr::from_bytes)
            })
            .last()
            .or_else(|| {
                env.get(OsStr::new("CXX_MODULE_MAPPER"))
                    .map(OsString::as_os_str)
            });
        let Some(selection) = selection.filter(|selection| !selection.is_empty()) else {
            return Ok(Self::Builtin);
        };
        let bytes = selection.as_bytes();
        ensure!(
            !matches!(bytes.first(), Some(b'|' | b'=' | b'<' | b'>')) && !bytes.contains(&b':'),
            "GCC module mapper requires a static mapping file"
        );
        let file = bytes
            .split(|byte| *byte == b'?')
            .next()
            .context("missing GCC mapper file")?;
        ensure!(!file.is_empty(), "missing GCC mapper file");
        Ok(Self::File(OsStr::from_bytes(file)))
    }
}

pub(super) struct ModuleAction<'a> {
    mappers: Vec<Mapper<'a>>,
    writes_cmi: bool,
}

impl<'a> ModuleAction<'a> {
    pub(super) fn select(
        stages: &'a [(PathBuf, Vec<OsString>)],
        env: &'a BTreeMap<OsString, OsString>,
    ) -> Result<Option<Self>> {
        let mut mappers = Vec::new();
        let mut writes_cmi = false;
        for (program, args) in stages {
            if !gcc_frontend(program) || !modules_enabled(args) {
                continue;
            }
            mappers.push(Mapper::select(args, env)?);
            writes_cmi |= !frontend_options(args).any(|arg| arg == "-fsyntax-only" || arg == "-E");
        }
        Ok((!mappers.is_empty()).then_some(Self {
            mappers,
            writes_cmi,
        }))
    }

    /// Syntax-only cannot manufacture an earlier frontend's CMI for a
    /// subsequent frontend. Plan destinations without reading an old CMI,
    /// then let the actual observed worker execution establish the closure.
    pub(super) const fn metadata_phase(&self) -> MetadataPhase {
        if self.writes_cmi && self.mappers.len() > 1 {
            MetadataPhase::Plan
        } else {
            MetadataPhase::Reader
        }
    }

    fn prior_cmis(&self, dependencies: &[u8], cwd: &Path) -> Result<BTreeSet<PathBuf>> {
        let mut result = BTreeSet::new();
        for name in prior_module_imports(dependencies)? {
            for mapper in &self.mappers {
                let path = match mapper {
                    Mapper::Builtin => {
                        let name = name.to_string_lossy().replace(':', "-");
                        cwd.join("gcm.cache").join(format!("{name}.gcm"))
                    }
                    Mapper::File(file) => {
                        let text = std::fs::read_to_string(cwd.join(file))?;
                        let mut root = cwd.to_owned();
                        let mut selected = None;
                        for line in text.lines() {
                            if let Some((key, path)) = line.trim().split_once(char::is_whitespace) {
                                if key == "$root" {
                                    root = cwd.join(path.trim_start());
                                } else if key == name.as_os_str() {
                                    selected = Some(path.trim_start());
                                }
                            }
                        }
                        let Some(path) = selected else { continue };
                        root.join(path)
                    }
                };
                if path.is_file() {
                    result.insert(path);
                }
            }
        }
        Ok(result)
    }

    pub(super) fn record(
        &self,
        dependencies: &[u8],
        cwd: &Path,
        opened_files: &BTreeSet<PathBuf>,
        graph: &mut CompileGraph,
    ) -> Result<BTreeSet<PathBuf>> {
        let mut coordinates = dependency_coordinates(dependencies)?;
        for mapper in &self.mappers {
            if let Mapper::File(file) = mapper {
                coordinates.insert(PathBuf::from(file));
                graph.inputs.insert(cwd.join(file));
            }
        }
        // A multi-source -M probe names imports but does not open their
        // CMIs. Resolve only the external imports; a provider earlier in
        // the same driver invocation supplies its own new CMI.
        let prior_cmis = if self.metadata_phase() == MetadataPhase::Plan {
            let paths = self.prior_cmis(dependencies, cwd)?;
            graph.inputs.extend(paths.iter().cloned());
            paths
        } else {
            BTreeSet::new()
        };
        if self.writes_cmi {
            for path in cmi_outputs(dependencies)? {
                coordinates.insert(path.clone());
                let path = cwd.join(path);
                let prior_read = prior_cmis.contains(&path)
                    || opened_files.contains(&path)
                    || path.canonicalize().is_ok_and(|resolved| {
                        opened_files
                            .iter()
                            .any(|input| input.canonicalize().is_ok_and(|input| input == resolved))
                    });
                graph.auxiliary.create_parent_files.insert(path.clone());
                if prior_read {
                    graph.inputs.insert(path.clone());
                    graph.source_probe = None;
                } else {
                    graph.generated.insert(path.clone());
                }
                graph.outputs.insert(path);
            }
        }
        Ok(coordinates)
    }
}

/// Decode GCC's Make-escaped filenames using the shared dependency
/// parser. Logical module targets (including partition names with colons)
/// are not filesystem inputs.
fn make_words(bytes: &[u8]) -> Result<BTreeSet<PathBuf>> {
    super::make_dependencies(&[DEP_TARGET.as_bytes(), b": ", bytes, b"\n"].concat())
}

/// GCC emits the logical imports on a primary target rule, followed by
/// the unit's own provider rule. Preserve that order: an old CMI is an
/// input only if it is read before its replacement is produced.
fn prior_module_imports(bytes: &[u8]) -> Result<BTreeSet<PathBuf>> {
    let mut produced = BTreeSet::new();
    let mut prior = BTreeSet::new();
    let mut line = Vec::new();
    for piece in bytes.split(|byte| *byte == b'\n') {
        if let Some(prefix) = piece.strip_suffix(b"\\") {
            line.extend_from_slice(prefix);
            line.push(b' ');
            continue;
        }
        line.extend_from_slice(piece);
        if let Some(split) = memchr::memmem::find(&line, b": ") {
            let (left, right) = line.split_at(split);
            if left.starts_with(DEP_TARGET.as_bytes()) {
                for input in make_words(&right[2..])? {
                    if input.extension().is_some_and(|ext| ext == "c++-module") {
                        let name = input.with_extension("");
                        if !produced.contains(&name) {
                            prior.insert(name);
                        }
                    }
                }
            } else if left.ends_with(b".c++-module") || left.ends_with(b".c++-header-unit") {
                for name in make_words(left)? {
                    if name.extension().is_some_and(|ext| ext == "c++-module") {
                        produced.insert(name.with_extension(""));
                    }
                }
            }
        }
        line.clear();
    }
    Ok(prior)
}

fn cmi_outputs(bytes: &[u8]) -> Result<BTreeSet<PathBuf>> {
    let edge = [b":| ".as_slice(), DEP_TARGET.as_bytes()].concat();
    let mut result = BTreeSet::new();
    for line in bytes.split(|byte| *byte == b'\n') {
        if let Some(path) = line.strip_suffix(edge.as_slice()) {
            let paths = make_words(path)?;
            ensure!(paths.len() == 1, "invalid GCC CMI destination");
            result.extend(paths);
        } else if let Some(targets) = line.strip_prefix(DEP_TARGET.as_bytes())
            && targets.first().is_some_and(u8::is_ascii_whitespace)
            && let Some(delimiter) = memchr::memmem::find(targets, b": ")
        {
            // Header units omit the named-module order-only edge. GCC
            // declares their selected CMI as an additional primary target.
            result.extend(make_words(&targets[..delimiter])?);
        }
    }
    Ok(result)
}

/// The primary Make rule lists the source and mapper-selected file
/// dependencies. Secondary logical-import edges are not opened files:
/// the traced reader, not this transcript, determines the actual input
/// closure. Use the spelling only to preserve relative traversal and
/// distinguish literal absolute coordinates during projection.
fn dependency_coordinates(bytes: &[u8]) -> Result<BTreeSet<PathBuf>> {
    let mut coordinates = cmi_outputs(bytes)?;
    let mut rule = Vec::new();
    for line in bytes.split(|byte| *byte == b'\n') {
        if let Some(prefix) = line.strip_suffix(b"\\") {
            rule.extend_from_slice(prefix);
            rule.push(b' ');
            continue;
        }
        rule.extend_from_slice(line);
        if rule.starts_with(DEP_TARGET.as_bytes())
            && let Some(delimiter) = memchr::memmem::find(&rule, b": ")
        {
            coordinates.extend(make_words(&rule[delimiter + 2..])?);
        }
        rule.clear();
    }
    Ok(coordinates)
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum MetadataPhase {
    Reader,
    Plan,
    Preprocess,
}

/// Keep typed driver operands intact (a filename or macro value may
/// itself resemble a phase switch). Only remove dependency-writer
/// options and terminal phases from the metadata invocation.
pub(super) fn metadata_arguments(
    query: &[OsString],
    phase: MetadataPhase,
) -> Result<Vec<OsString>> {
    use crate::compiler::{
        args::{ArgsIter, Argument},
        clang, gcc,
    };
    let mut result = match phase {
        MetadataPhase::Preprocess => vec!["-E".into(), "-fpch-preprocess".into()],
        MetadataPhase::Reader | MetadataPhase::Plan => {
            let prefix: &[&str] = if phase == MetadataPhase::Reader {
                &AST_DEP_PREFIX
            } else {
                &DEP_PREFIX
            };
            prefix
                .iter()
                .copied()
                .map(OsString::from)
                .chain(std::iter::once("-Mmodules".into()))
                .collect()
        }
    };
    for arg in ArgsIter::new(
        query[DEP_PREFIX.len()..].iter().cloned(),
        (gcc::ARGS, clang::ARGS),
    )
    .with_double_dashes()
    {
        let arg = arg?;
        if !matches!(arg, Argument::Raw(_)) {
            let bytes = arg.flag_or_raw().as_encoded_bytes();
            if matches!(bytes, b"-c" | b"-S" | b"-E" | b"-fsyntax-only")
                || gcc::module_dependency_writer_option(bytes)
                || (phase != MetadataPhase::Reader && bytes == b"-fmodule-only")
            {
                continue;
            }
        }
        result.extend(arg.iter_os_strings());
    }
    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn header_unit_cmi_is_a_primary_target() -> Result<()> {
        let dep = b"__sccache_compound_input__ gcm.cache/,/my\\ header.h.gcm: my\\ header.h\n./my\\ header.h.c++-module /my\\ header.h.c++-header-unit: gcm.cache/,/my\\ header.h.gcm\n.PHONY: ./my\\ header.h.c++-module /my\\ header.h.c++-header-unit\n";
        assert_eq!(
            cmi_outputs(dep)?,
            BTreeSet::from([PathBuf::from("gcm.cache/,/my header.h.gcm")])
        );
        Ok(())
    }

    #[test]
    fn compiler_selected_cmi_not_logical_import() -> Result<()> {
        let dep = b"__sccache_compound_input__ custom/part\\ file.gcm: unit.cpp mapper imported.gcm\n__sccache_compound_input__ custom/part\\ file.gcm: example.c++-module\nexample:part.c++-module: custom/part\\ file.gcm\n.PHONY: example:part.c++-module\ncustom/part\\ file.gcm:| __sccache_compound_input__\nCXX_IMPORTS += example.c++-module\n";
        assert_eq!(
            cmi_outputs(dep)?,
            BTreeSet::from([PathBuf::from("custom/part file.gcm")])
        );
        Ok(())
    }
}
