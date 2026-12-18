//! Discover the code-generation inputs and generated edges of a compound
//! driver invocation. No compiler code generation or linker execution occurs.
use std::{
    collections::{BTreeMap, BTreeSet},
    ffi::{OsStr, OsString},
    os::unix::ffi::{OsStrExt, OsStringExt},
    path::{Path, PathBuf},
};

use crate::compiler::{
    args::{ArgsIter, Argument},
    clang,
    discovery::DiscoveryPaths,
    gcc::{self, ArgData},
};
use anyhow::{Context, Result, ensure};

const DEP_TARGET: &str = "__sccache_compound_input__";
const DEP_PREFIX: [&str; 5] = ["-M", "-MF", "-", "-MT", DEP_TARGET];
const AST_DEP_PREFIX: [&str; 6] = ["-fsyntax-only", "-MD", "-MF", "-", "-MT", DEP_TARGET];

mod gcc_modules;
mod projection;
pub(super) use projection::{ProjectedSource, SourceObservation, SourceProbe};

#[derive(Default)]
pub(super) struct CompileGraph {
    pub generated: BTreeSet<PathBuf>,
    pub outputs: BTreeSet<PathBuf>,
    pub auxiliary: super::auxiliary::AuxiliaryOutputs,
    pub inputs: BTreeSet<PathBuf>,
    pub tools: BTreeSet<PathBuf>,
    pub directories: BTreeSet<PathBuf>,
    pub(super) assembler_dirs: Vec<PathBuf>,
    pub source_probe: Option<SourceProbe>,
    pub incomplete: bool,
    pub(super) pending_dependencies: Vec<Vec<OsString>>,
}

fn gcc_frontend(program: &Path) -> bool {
    program
        .file_name()
        .and_then(OsStr::to_str)
        .is_some_and(|name| name.starts_with("cc1"))
}

fn external_assembler(program: &Path) -> bool {
    program
        .file_name()
        .and_then(OsStr::to_str)
        .is_some_and(|name| name == "as" || name.ends_with("-as"))
}

fn assembler_information_stage(program: &Path, args: &[OsString]) -> bool {
    external_assembler(program)
        && gcc::assembler_information_query(args.iter().map(OsString::as_os_str))
}

// The driver selects the assembler, source and its ordered search paths.
// Admit all assembler file operands before the real compilation.
fn stage_assembler_dirs(args: &[OsString], cwd: &Path) -> Vec<PathBuf> {
    let mut directories = Vec::new();
    let mut args = args.iter();
    while let Some(arg) = args.next() {
        if arg == "-I" {
            if let Some(path) = args.next() {
                directories.push(cwd.join(path));
            }
        } else if let Some(path) = arg
            .as_encoded_bytes()
            .strip_prefix(b"-I")
            .filter(|p| !p.is_empty())
        {
            directories.push(cwd.join(OsStr::from_bytes(path)));
        }
    }
    directories
}

fn add_assembler_sources(
    cwd: &Path,
    stages: &[(PathBuf, Vec<OsString>)],
    graph: &mut CompileGraph,
    stdin: Option<&[u8]>,
) -> Result<()> {
    for (program, args) in stages {
        if assembler_information_stage(program, args) {
            continue;
        }
        let llvm_ir = args.first().is_some_and(|arg| arg == "-cc1")
            && args.windows(2).any(|p| p[0] == "-x" && p[1] == "ir");
        if !(llvm_ir
            || external_assembler(program)
            || args.first().is_some_and(|arg| arg == "-cc1as"))
        {
            continue;
        }
        let Some(source) = args.last() else {
            continue;
        };
        let source = cwd.join(source);
        let directories = stage_assembler_dirs(args, cwd);
        graph.assembler_dirs.extend(directories.iter().cloned());
        if graph.generated.contains(&source) {
            continue;
        }
        let bytes = if source == cwd.join("-") {
            let Some(stdin) = stdin else {
                continue;
            };
            stdin.to_vec()
        } else if source.is_file() {
            graph.inputs.insert(source.clone());
            std::fs::read(&source)?
        } else {
            continue;
        };
        let bytes = if llvm_ir {
            llvm_module_assembly(&bytes)?
        } else {
            bytes
        };
        graph
            .inputs
            .extend(crate::compiler::c::declared_assembler_inputs(
                &bytes,
                true,
                cwd,
                &directories,
                &graph.generated,
            )?);
    }
    Ok(())
}

/// Collect the module's actual assembly strings, not lookalike directives
/// in IR comments, constants, or debug metadata. LLVM IR uses hex escapes
/// rather than the C string escape grammar. The assembler sees one stream.
fn llvm_module_assembly(bytes: &[u8]) -> Result<Vec<u8>> {
    let mut assembly = Vec::new();
    if bytes.starts_with(b"BC\xc0\xde") || bytes.starts_with(&[0xde, 0xc0, 0x17, 0x0b]) {
        return Ok(assembly);
    }
    for line in bytes.split(|byte| *byte == b'\n') {
        let line = line.trim_ascii_start();
        let Some(rest) = line
            .strip_prefix(b"module")
            .filter(|s| s.first().is_some_and(u8::is_ascii_whitespace))
        else {
            continue;
        };
        let Some(rest) = rest.trim_ascii_start().strip_prefix(b"asm") else {
            continue;
        };
        let Some(mut string) = rest.trim_ascii_start().strip_prefix(b"\"") else {
            continue;
        };
        while let Some((&ch, tail)) = string.split_first() {
            if ch == b'"' {
                break;
            }
            if ch != b'\\' {
                assembly.push(ch);
                string = tail;
            } else if let Some(tail) = tail.strip_prefix(b"\\") {
                assembly.push(b'\\');
                string = tail;
            } else {
                let (hex, tail) = tail
                    .split_at_checked(2)
                    .context("incomplete LLVM assembly escape")?;
                assembly.push(u8::from_str_radix(std::str::from_utf8(hex)?, 16)?);
                string = tail;
            }
        }
        assembly.push(b'\n');
    }
    Ok(assembly)
}

fn preprocesses(program: &Path, args: &[OsString]) -> bool {
    if gcc_frontend(program) {
        return !args.iter().any(|arg| arg == "-fpreprocessed");
    }
    args.iter().any(|arg| arg == "-cc1")
        && !args.windows(2).any(|pair| {
            pair[0] == "-x"
                && pair[1].to_str().is_some_and(|lang| {
                    lang == "cpp-output"
                        || lang.ends_with("-cpp-output")
                        || matches!(lang, "ir" | "assembler")
                })
        })
}

fn output_paths(program: &Path, args: &[OsString]) -> Result<Vec<PathBuf>> {
    let mut outputs = Vec::new();
    let mut dependency = None;
    let mut structured_dependency = None;
    let mut structured_format = false;
    let gcc = gcc_frontend(program);
    let clang = args.first().is_some_and(|arg| arg == "-cc1");
    let module_only = gcc
        && (gcc_modules::header_unit(args)
            || gcc_modules::frontend_options(args)
                .any(|arg| arg == "-fmodule-only" || arg == "-fsyntax-only"));
    let mut args = args.iter();
    while let Some(arg) = args.next() {
        match arg.to_str() {
            Some("-MD" | "-MMD") if gcc => {
                dependency = Some(PathBuf::from(
                    args.next().context("missing GCC dependency output")?,
                ));
            }
            Some("-MF" | "-dependency-file") => {
                dependency = Some(PathBuf::from(
                    args.next().context("missing dependency output")?,
                ));
            }
            Some("-output")
                if program
                    .file_name()
                    .and_then(OsStr::to_str)
                    .is_some_and(|name| {
                        name == "lipo" || name == "llvm-lipo" || name.starts_with("llvm-lipo-")
                    }) =>
            {
                outputs.push(PathBuf::from(
                    args.next().context("missing universal binary output")?,
                ));
            }
            Some("-o") => {
                let path = args.next().context("missing driver stage output operand")?;
                if !module_only {
                    outputs.push(PathBuf::from(path));
                }
            }
            Some("--output-pch") if gcc => {
                outputs.push(PathBuf::from(
                    args.next().context("missing GCC PCH output operand")?,
                ));
            }

            // Do not interpret a dep target or an option's operand as an output.
            Some(
                "-MT" | "-MQ" | "-D" | "-U" | "-I" | "-include" | "-imacros" | "-isystem"
                | "-iquote" | "-idirafter" | "-iprefix" | "-iwithprefix" | "-iwithprefixbefore"
                | "-isysroot" | "-dumpbase" | "-dumpbase-ext" | "-dumpdir",
            ) => {
                args.next();
            }
            _ => {
                if gcc && let Some(format) = arg.as_bytes().strip_prefix(b"-fdeps-format=") {
                    structured_format = format == b"p1689r5";
                    continue;
                }
                if gcc && let Some(path) = arg.as_bytes().strip_prefix(b"-fdeps-file=") {
                    ensure!(
                        !path.is_empty(),
                        "missing GCC structured dependency output operand"
                    );
                    structured_dependency = Some(PathBuf::from(OsStr::from_bytes(path)));
                    continue;
                }
                if clang && let Some(path) = arg.as_bytes().strip_prefix(b"-fmodule-output=") {
                    ensure!(!path.is_empty(), "missing Clang module output operand");
                    outputs.push(PathBuf::from(OsStr::from_bytes(path)));
                    continue;
                }
                if let Some(path) = arg
                    .as_bytes()
                    .strip_prefix(b"-MF")
                    .filter(|path| !path.is_empty())
                {
                    dependency = Some(PathBuf::from(OsStr::from_bytes(path)));
                }
            }
        }
    }
    // GCC cc1 processes dependency output selectors in argument order;
    // -MF may override -MMD, or a later -MMD may replace -MF.
    outputs.extend(dependency);
    if structured_format {
        outputs.extend(structured_dependency);
    }
    outputs.retain(|path| !matches!(path.to_str(), Some("-" | "/dev/null" | "/dev/stdout")));
    Ok(outputs)
}

fn make_dependencies(bytes: &[u8]) -> Result<BTreeSet<PathBuf>> {
    let mut paths = BTreeSet::new();
    let mut word = Vec::new();
    let mut in_rule = false;
    let mut bytes = bytes.iter().copied().peekable();
    while let Some(byte) = bytes.next() {
        match byte {
            b'\\' if matches!(bytes.peek(), Some(b'\n')) => {
                bytes.next();
                if in_rule && !word.is_empty() {
                    paths.insert(PathBuf::from(OsString::from_vec(std::mem::take(&mut word))));
                }
            }
            b'\\' if matches!(bytes.peek(), Some(b' ' | b'\t' | b'#' | b':' | b'\\')) => {
                word.push(bytes.next().context("truncated dependency escape")?);
            }
            b'$' if bytes.peek() == Some(&b'$') => {
                bytes.next();
                word.push(b'$');
            }
            b':' if !in_rule => {
                ensure!(
                    word == DEP_TARGET.as_bytes(),
                    "unexpected make dependency target"
                );
                word.clear();
                in_rule = true;
            }
            b'\n' => {
                if in_rule && !word.is_empty() {
                    paths.insert(PathBuf::from(OsString::from_vec(std::mem::take(&mut word))));
                }
                ensure!(word.is_empty(), "invalid dependency rule");
                in_rule = false;
            }
            b' ' | b'\t' | b'\r' => {
                if in_rule && !word.is_empty() {
                    paths.insert(PathBuf::from(OsString::from_vec(std::mem::take(&mut word))));
                }
            }
            _ => word.push(byte),
        }
    }
    if in_rule && !word.is_empty() {
        paths.insert(PathBuf::from(OsString::from_vec(word)));
    } else {
        ensure!(word.is_empty(), "unterminated dependency rule");
    }
    Ok(paths)
}

// GCC cc1's -MD/-MMD take a filename, unlike the driver options.
// Parse the forwarded preprocessor stream before reconstructing the
// discovery-only argument list. The original execution argv is unchanged.
fn forwarded_dependency_mask(tokens: &[(OsString, bool)], gcc: bool) -> Result<Vec<bool>> {
    let mut keep = vec![true; tokens.len()];
    let mut index = 0;
    while let Some((token, wp)) = tokens.get(index) {
        let bytes = token.as_bytes();
        let dependency = gcc::forwarded_dependency_option(bytes, gcc, *wp);
        if matches!(dependency, Some(gcc::ForwardedDependencyOption::Operand)) {
            ensure!(
                tokens.get(index + 1).is_some(),
                "missing forwarded dependency operand"
            );
            keep[index] = false;
            keep[index + 1] = false;
            index += 2;
        } else if matches!(dependency, Some(gcc::ForwardedDependencyOption::Flag)) {
            keep[index] = false;
            index += 1;
        } else {
            // Keep non-dependency options and their operands together,
            // even when an operand resembles a dependency switch.
            let operand = matches!(
                bytes,
                b"-D"
                    | b"-U"
                    | b"-A"
                    | b"-I"
                    | b"-F"
                    | b"-include"
                    | b"-imacros"
                    | b"-isystem"
                    | b"-iquote"
                    | b"-idirafter"
                    | b"-iprefix"
                    | b"-iwithprefix"
                    | b"-iwithprefixbefore"
                    | b"-isysroot"
                    | b"-iframework"
                    | b"-imultilib"
            );
            index += if operand && tokens.get(index + 1).is_some() {
                2
            } else {
                1
            };
        }
    }
    Ok(keep)
}

fn forwarded_tokens(arg: &Argument<ArgData>) -> Option<Vec<OsString>> {
    let Some(ArgData::PreprocessorArgument(value)) = arg.get_data() else {
        return None;
    };
    match arg.flag_str() {
        Some("-Wp") => Some(
            value
                .as_bytes()
                .split(|&byte| byte == b',')
                .map(|part| OsString::from_vec(part.to_vec()))
                .collect(),
        ),
        Some("-Xpreprocessor") => Some(vec![value.clone()]),
        _ => None,
    }
}

// Clang diagnoses unused linker arguments under -Werror. GCC's driver
// specs may inspect these arguments before selecting its frontend, so keep
// the original GCC invocation where its driver already handles them.
fn clang_linker_only(arg: &Argument<ArgData>) -> bool {
    matches!(
        arg.flag_str(),
        Some(
            "-Wl"
                | "-Xlinker"
                | "-Xclangas"
                | "-Xassembler"
                | "-L"
                | "-l"
                | "-T"
                | "-e"
                | "-u"
                | "-z"
                | "-install_name"
        )
    ) || matches!(arg, Argument::UnknownFlag(flag) if matches!(flag.to_str(), Some(
            "-shared" | "-pie" | "-no-pie" | "-static-pie" | "-rdynamic"
                | "-nostartfiles" | "-s" | "-r"
        )) || flag.as_encoded_bytes().starts_with(b"-fuse-ld=")
            || flag.as_encoded_bytes().starts_with(b"-Wa,"))
}

/// Project driver inputs onto the frontend stages that actually preprocess.
struct ClangDependencyProjection<'a> {
    sources: &'a BTreeSet<PathBuf>,
    language: Vec<OsString>,
    separator: bool,
    separator_emitted: bool,
}

impl<'a> ClangDependencyProjection<'a> {
    const fn new(sources: &'a BTreeSet<PathBuf>) -> Self {
        Self {
            sources,
            language: Vec::new(),
            separator: false,
            separator_emitted: false,
        }
    }

    fn retain(&mut self, arg: &Argument<ArgData>, cwd: &Path, result: &mut Vec<OsString>) -> bool {
        // -M selects a different terminal phase; Clang diagnoses -c,
        // -S and -fsyntax-only as unused under -Werror in that query.
        if clang_linker_only(arg)
            || matches!(arg.get_data(), Some(ArgData::ClangModuleOutput(_)))
            || matches!(arg.flag_str(), Some("-c" | "-S" | "-E" | "-fsyntax-only"))
            || matches!(arg, Argument::UnknownFlag(flag) if matches!(flag.to_str(), Some("-c" | "-S" | "-E" | "-fsyntax-only")))
        {
            return false;
        }
        if matches!(arg.get_data(), Some(ArgData::Language(_))) {
            self.language = arg.iter_os_strings().collect();
            return false;
        }
        if let Argument::Raw(path) = arg {
            if path == "--" && !self.separator {
                self.separator = true;
                return false;
            }
            if !self.sources.contains(&cwd.join(path)) && path != "-" {
                return false;
            }
            result.append(&mut self.language);
            if self.separator && !self.separator_emitted {
                result.push("--".into());
                self.separator_emitted = true;
            }
        } else if matches!(arg.get_data(), Some(ArgData::StdinInput)) {
            result.append(&mut self.language);
        }
        true
    }
}

fn dependency_arguments(
    arguments: &[OsString],
    cwd: &Path,
    gcc: bool,
    clang_sources: Option<&BTreeSet<PathBuf>>,
) -> Result<(Vec<OsString>, BTreeSet<PathBuf>)> {
    let (arguments, inputs) = strip_arguments(arguments, cwd, gcc, clang_sources)?;
    let mut result = DEP_PREFIX.map(OsString::from).to_vec();
    result.extend(arguments);
    Ok((result, inputs))
}

/// Discover source-bearing information queries with the ordinary dependency
/// projection. The original invocation still produces the real output and
/// diagnostics; a failed dependency query retains the inputs it observed.
pub(in crate::compiler::native) fn query_source_paths(
    driver: &Path,
    arguments: &[OsString],
    cwd: &Path,
    environment: &BTreeMap<OsString, OsString>,
    gcc: bool,
    stdin: Option<&[u8]>,
    policy: Option<&crate::compiler::source_preprocessing::Policy>,
) -> Result<DiscoveryPaths> {
    let arguments = ArgsIter::new(arguments.iter().cloned(), (gcc::ARGS, clang::ARGS))
        .with_double_dashes()
        .collect::<std::result::Result<Vec<_>, _>>()?
        .iter()
        .filter(|arg| {
            matches!(arg, Argument::Raw(_))
                || !matches!(
                    arg.flag_or_raw().as_encoded_bytes(),
                    b"-E" | b"-fsyntax-only"
                )
        })
        .flat_map(Argument::iter_os_strings)
        .collect::<Vec<_>>();
    let (query, inputs) = dependency_arguments(&arguments, cwd, gcc, None)?;
    let private = tempfile::Builder::new()
        .prefix("sccache-query-inputs-")
        .tempdir()?;
    let mut paths = DiscoveryPaths {
        files: inputs,
        ..DiscoveryPaths::default()
    };
    for arguments in architecture_dependency_queries(query)? {
        let (output, observed) = crate::compiler::source_preprocessing::Query {
            executable: driver,
            arguments: &arguments,
            cwd,
            environment,
            private: private.path(),
            excluded: &BTreeSet::new(),
            stdin,
            phase: crate::server::activity::IntervalKind::CPreprocessor,
            depfile: None,
        }
        .run(policy)?;
        paths.extend(observed);
        if output.status.success()
            && let Ok(dependencies) = make_dependencies(&output.stdout)
        {
            paths
                .files
                .extend(dependencies.into_iter().map(|path| cwd.join(path)));
        }
    }
    Ok(paths)
}

// The driver cannot emit a single Make dependency rule for a universal
// compilation. Preserve every other typed operand and query each architecture.
fn architecture_dependency_queries(query: Vec<OsString>) -> Result<Vec<Vec<OsString>>> {
    let parsed = ArgsIter::new(query.iter().cloned(), (gcc::ARGS, clang::ARGS))
        .with_double_dashes()
        .collect::<std::result::Result<Vec<_>, _>>()?;
    let architectures = parsed
        .iter()
        .filter_map(|arg| match arg.get_data() {
            Some(ArgData::Arch(arch)) => Some(arch.clone()),
            _ => None,
        })
        .collect::<BTreeSet<_>>();
    if architectures.len() <= 1 {
        return Ok(vec![query]);
    }
    Ok(architectures
        .iter()
        .map(|architecture| {
            parsed.iter().filter(|arg| {
            !matches!(arg.get_data(), Some(ArgData::Arch(arch)) if arch != architecture)
        }).flat_map(Argument::iter_os_strings).collect()
        })
        .collect())
}

pub(in crate::compiler) fn strip_dependency_arguments(
    arguments: &[OsString],
    cwd: &Path,
    gcc: bool,
) -> Result<(Vec<OsString>, BTreeSet<PathBuf>)> {
    strip_arguments(arguments, cwd, gcc, None)
}

fn strip_arguments(
    arguments: &[OsString],
    cwd: &Path,
    gcc: bool,
    clang_sources: Option<&BTreeSet<PathBuf>>,
) -> Result<(Vec<OsString>, BTreeSet<PathBuf>)> {
    let mut result = Vec::new();
    let mut inputs = BTreeSet::new();
    let parsed = ArgsIter::new(arguments.iter().cloned(), (gcc::ARGS, clang::ARGS))
        .with_double_dashes()
        .collect::<std::result::Result<Vec<_>, _>>()?;
    let tokens = parsed
        .iter()
        .flat_map(|arg| {
            let wp = arg.flag_str() == Some("-Wp");
            forwarded_tokens(arg)
                .into_iter()
                .flatten()
                .map(move |token| (token, wp))
        })
        .collect::<Vec<_>>();
    let mut forwarded = forwarded_dependency_mask(&tokens, gcc)?.into_iter();
    let mut projection = clang_sources.map(ClangDependencyProjection::new);
    for arg in parsed {
        if let Argument::Raw(path) = &arg {
            let path = cwd.join(path);
            if crate::compiler::discovery::sandbox_null_input(&path)? || path.is_file() {
                inputs.insert(path);
            } else if let Ok(metadata) = std::fs::metadata(&path) {
                ensure!(
                    metadata.is_dir(),
                    "compiler input is not a regular file: {}",
                    path.display()
                );
            }
        }
        if let Some(projection) = projection.as_mut()
            && !projection.retain(&arg, cwd, &mut result)
        {
            continue;
        }
        if let Some(tokens) = forwarded_tokens(&arg) {
            let mut retained = Vec::new();
            for token in tokens {
                if forwarded
                    .next()
                    .context("forwarded dependency mask mismatch")?
                {
                    retained.push(token);
                }
            }
            // Clang's -Wp comma payload is interpreted by the driver,
            // not identically to -Xpreprocessor. Keep its wrapper.
            if !gcc && arg.flag_str() == Some("-Wp") {
                if !retained.is_empty() {
                    let bytes = retained
                        .iter()
                        .map(|token| token.as_bytes())
                        .collect::<Vec<_>>()
                        .join(&b',');
                    result.push(OsString::from_vec([b"-Wp,".as_slice(), &bytes].concat()));
                }
            } else {
                for token in retained {
                    result.push("-Xpreprocessor".into());
                    result.push(token);
                }
            }
            continue;
        }
        match arg.get_data() {
            Some(
                ArgData::Output(_)
                | ArgData::NeedDepTarget
                | ArgData::DepTarget(_)
                | ArgData::DepArgumentPath(_),
            ) => continue,
            Some(ArgData::ExtraHashFile(path)) => {
                inputs.insert(cwd.join(path));
            }

            _ => {}
        }
        if matches!(
            arg.flag_str(),
            Some(
                "-M" | "-MM"
                    | "-MG"
                    | "-save-temps"
                    | "-save-temps=cwd"
                    | "-save-temps=obj"
                    | "--save-temps"
                    | "--save-temps=cwd"
                    | "--save-temps=obj"
            )
        ) {
            continue;
        }
        if matches!(&arg, Argument::UnknownFlag(flag) if flag == "-MG")
            || (gcc
                && !matches!(&arg, Argument::Raw(_))
                && gcc::module_dependency_writer_option(arg.flag_or_raw().as_encoded_bytes()))
            || super::auxiliary::output_only_option(&arg)
        {
            continue;
        }
        result.extend(arg.iter_os_strings());
    }
    Ok((result, inputs))
}

impl CompileGraph {
    fn stage_output_contracts(
        &mut self,
        stages: &[(PathBuf, Vec<OsString>)],
        cwd: &Path,
        private: &Path,
    ) -> Result<()> {
        let mut information_outputs = BTreeSet::new();
        for (program, args) in stages {
            self.auxiliary
                .merge(super::auxiliary::stage_outputs(program, args)?);
            self.tools.insert(program.clone());
            for path in output_paths(program, args)? {
                let path = cwd.join(path);
                if assembler_information_stage(program, args) {
                    // The declared destination remains a private output even
                    // when the assembler exits without producing it. Do not
                    // treat it as a generated input for a later stage.
                    if !path.starts_with(private) {
                        information_outputs.insert(path);
                    }
                } else {
                    if !path.starts_with(private) {
                        self.outputs.insert(path.clone());
                    }
                    self.generated.insert(path);
                }
            }
        }
        // Normalize auxiliary declarations against the physical cwd.
        for (path, file) in std::mem::take(&mut self.auxiliary.files) {
            let path = cwd.join(path);
            if !path.starts_with(private) {
                self.auxiliary.declare(path, file);
            }
        }
        self.auxiliary.generated_dirs = std::mem::take(&mut self.auxiliary.generated_dirs)
            .into_iter()
            .map(|path| cwd.join(path))
            .filter(|path| !path.starts_with(private))
            .map(|path| path.canonicalize())
            .collect::<std::io::Result<_>>()?;
        self.generated.extend(self.auxiliary.files.keys().cloned());
        for path in information_outputs {
            self.auxiliary.file(path, false);
        }
        Ok(())
    }

    fn record_module_query(
        &mut self,
        modules: &gcc_modules::ModuleAction<'_>,
        result: &std::process::Output,
        cwd: &Path,
        opened_files: &BTreeSet<PathBuf>,
    ) -> Result<()> {
        let coordinates = modules.record(&result.stdout, cwd, opened_files, self)?;
        if let Some(probe) = self.source_probe.as_mut() {
            probe.record_module_query(coordinates, &self.auxiliary.create_parent_files);
        }
        Ok(())
    }

    fn add_observations(&mut self, paths: DiscoveryPaths) {
        self.inputs.extend(paths.files);
        self.inputs.extend(paths.executed_files);
        self.inputs.extend(paths.interpreter_files);
        self.directories.extend(paths.directories);
    }

    fn scan_dependencies(
        &mut self,
        (driver, cwd, private): (&Path, &Path, &Path),
        environment: &BTreeMap<OsString, OsString>,
        queries: Vec<Vec<OsString>>,
        stdin: Option<&[u8]>,
        modules: Option<&gcc_modules::ModuleAction<'_>>,
    ) -> Result<()> {
        let mut environment = environment.clone();
        environment.insert("TMPDIR".into(), private.as_os_str().to_owned());
        for query in queries {
            let (mut result, mut observed) = DiscoveryPaths::query_native(
                driver,
                &query,
                cwd,
                &environment,
                private,
                &self.generated,
                stdin,
                crate::build_runtime::DiscoveryMode::NormalizeAndObserve,
            )?;
            let opened = std::mem::take(&mut observed.opened_files);
            self.add_observations(observed);
            if modules.is_some() && !result.status.success() {
                result.stdout.clear();
                return Err(crate::errors::ProcessError(result).into());
            }
            if let Some(modules) = modules {
                ensure!(
                    !result.stdout.is_empty(),
                    "compound dependency discovery produced no dependency rule"
                );
                self.record_module_query(modules, &result, cwd, &opened)?;
            } else {
                let dependencies = result
                    .status
                    .success()
                    .then(|| make_dependencies(&result.stdout));
                match dependencies {
                    Some(Ok(dependencies)) if !result.stdout.is_empty() => {
                        self.inputs
                            .extend(dependencies.into_iter().map(|path| cwd.join(path)));
                    }
                    _ => {
                        // The original invocation owns its diagnostic and
                        // exit status. Observed replay completes any missing
                        // inputs instead of treating -M as the compilation.
                        self.incomplete = true;
                        break;
                    }
                }
            }
        }
        Ok(())
    }

    fn finish_inputs(&mut self, stdin: bool) -> Result<()> {
        let null_input = self.inputs.remove(Path::new("/dev/null"));
        self.inputs.retain(|path| !self.generated.contains(path));
        ensure!(
            self.incomplete || !self.inputs.is_empty() || stdin || null_input,
            "compound compiler has no declared source inputs"
        );
        Ok(())
    }

    /// The ordinary source scan runs once, in the environment selected for
    /// execution. If relocation needs the preprocessed stream, its observed
    /// file closure supplies the dependencies as well. AST/module queries
    /// retain their specialized earlier discovery.
    pub(super) fn resolve_pending_source(
        &mut self,
        driver: &Path,
        cwd: &Path,
        environment: &BTreeMap<OsString, OsString>,
        project: bool,
    ) -> Result<Option<SourceObservation>> {
        let queries = std::mem::take(&mut self.pending_dependencies);
        if queries.is_empty() {
            return Ok(None);
        }
        let probe = self
            .source_probe
            .take()
            .context("missing ordinary source probe")?;
        {
            let (source, observed) = probe.observe(
                driver,
                cwd,
                environment,
                &self.generated,
                &self.assembler_dirs,
            )?;
            self.add_observations(observed);
            self.incomplete = source.is_none();
            self.finish_inputs(false)?;
            Ok(if project { source } else { None })
        }
    }

    pub(super) fn discover(
        driver: &Path,
        stages: &[(PathBuf, Vec<OsString>)],
        arguments: &[OsString],
        cwd: &Path,
        environment: &BTreeMap<OsString, OsString>,
        private: &Path,
        stdin: Option<&[u8]>,
    ) -> Result<Self> {
        if stages.is_empty() {
            return Ok(Self::default());
        }
        let mut graph = Self {
            auxiliary: super::auxiliary::driver_outputs(arguments)?,
            ..Self::default()
        };
        graph.stage_output_contracts(stages, cwd, private)?;
        // GCC and Clang resolve header search and conditional preprocessing
        // themselves, including system headers and forced includes.
        let gcc = stages.iter().any(|(program, _)| gcc_frontend(program));
        // Clang emits one -cc1 command per translation unit, ending
        // in its selected input filename. Non-preprocessing stages do
        // not belong to the dependency probe.
        let clang_sources = (!gcc).then(|| {
            stages
                .iter()
                .filter(|(program, args)| preprocesses(program, args))
                .filter_map(|(_, args)| args.last())
                .map(|path| cwd.join(path))
                .collect::<BTreeSet<_>>()
        });
        let (mut query, inputs) =
            dependency_arguments(arguments, cwd, gcc, clang_sources.as_ref())?;
        graph.inputs.extend(inputs);
        let modules = gcc_modules::ModuleAction::select(stages, environment)?;
        let ast_reader = !gcc && clang::selected_ast_input(stages) != clang::AstInput::None;
        if let Some(modules) = &modules {
            let phase = modules.metadata_phase();
            if phase == gcc_modules::MetadataPhase::Reader {
                graph.source_probe =
                    gcc_modules::source_probe(stages, arguments, &query, &graph.generated, cwd)?;
            }
            query = gcc_modules::metadata_arguments(&query, phase)?;
        } else if ast_reader {
            query.splice(..DEP_PREFIX.len(), AST_DEP_PREFIX.map(OsString::from));
        } else {
            graph.source_probe = SourceProbe::new(
                stages,
                arguments,
                &query[DEP_PREFIX.len()..],
                &graph.generated,
                cwd,
                gcc,
            )?;
        }
        if modules.is_some()
            || stages
                .iter()
                .any(|(program, args)| preprocesses(program, args))
        {
            let queries = architecture_dependency_queries(query)?;
            if modules.is_none()
                && stdin.is_none()
                && graph.source_probe.is_some()
                && !crate::compiler::c_driver_environment::opaque_driver_extension(arguments)
            {
                graph.pending_dependencies = queries;
            } else {
                graph.scan_dependencies(
                    (driver, cwd, private),
                    environment,
                    queries,
                    stdin,
                    modules.as_ref(),
                )?;
            }
        }
        add_assembler_sources(cwd, stages, &mut graph, stdin)?;
        if graph.pending_dependencies.is_empty() {
            graph.finish_inputs(stdin.is_some())?;
        }
        Ok(graph)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::process::Command;
    #[test]
    #[ignore = "requires Clang and Linux ptrace"]
    fn universal_driver_discovers_both_architecture_headers() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let root = temp.path();
        let private = root.join("discovery");
        std::fs::create_dir(&private)?;
        std::fs::write(root.join("arm.h"), "#define VALUE 1\n")?;
        std::fs::write(root.join("intel.h"), "#define VALUE 2\n")?;
        std::fs::write(
            root.join("universal.c"),
            "#if defined(__aarch64__)\n#include \"arm.h\"\n#elif defined(__x86_64__)\n#include \"intel.h\"\n#else\n#error unexpected architecture\n#endif\nint value = VALUE;\n",
        )?;
        let args = [
            "--target=x86_64-apple-darwin",
            "-arch",
            "x86_64",
            "-arch",
            "arm64",
            "-c",
            "universal.c",
            "-o",
            "universal.o",
        ]
        .map(OsString::from);
        let compiler = Path::new("/usr/bin/clang");
        let environment = BTreeMap::from([("PATH".into(), "/usr/bin:/bin".into())]);
        let (output, _) = crate::compiler::driver_plan::query_driver(
            compiler,
            &args,
            root,
            &environment,
            &private,
        )?;
        let (link, stages) = crate::compiler::driver_plan::dry_commands(&output.stderr)?;
        assert!(link.is_none());
        let mut graph =
            CompileGraph::discover(compiler, &stages, &args, root, &environment, &private, None)?;
        graph.resolve_pending_source(compiler, root, &environment, false)?;
        assert!(graph.inputs.contains(&root.join("arm.h")));
        assert!(graph.inputs.contains(&root.join("intel.h")));
        assert!(graph.outputs.contains(&root.join("universal.o")));
        assert!(!graph.inputs.contains(&root.join("universal.o")));
        Ok(())
    }

    #[test]
    #[ignore = "requires GCC, Clang and Linux ptrace"]
    fn dependency_scan_captures_successful_header_existence_probes() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let root = temp.path();
        let private = root.join("discovery");
        std::fs::create_dir(&private)?;
        let present = root.join("presence only.h");
        std::fs::write(
            &present,
            b"#error existence probe must not read this header\n",
        )?;
        let forced = root.join("forced.h");
        std::fs::write(&forced, b"#define FORCED 1\n")?;
        let source = b"#if __has_include(\"presence only.h\")\n#include \"forced.h\"\n#endif\nint value = 42;\n";
        let arguments = ["-x", "c", "-", "-c", "-o", "object.o"].map(OsString::from);
        let environment = BTreeMap::from([("PATH".into(), "/usr/bin:/bin".into())]);
        for (compiler, stage, flags) in [
            ("/usr/bin/gcc", "/usr/lib/gcc/cc1", vec![]),
            (
                "/usr/bin/clang",
                "/usr/bin/clang",
                vec![OsString::from("-cc1")],
            ),
        ] {
            let stages = [(PathBuf::from(stage), flags)];
            let found = CompileGraph::discover(
                Path::new(compiler),
                &stages,
                &arguments,
                root,
                &environment,
                &private,
                Some(source),
            )?;
            assert!(
                found.inputs.contains(&present),
                "{compiler}: missing existence-only header"
            );
            assert!(
                found.inputs.contains(&forced),
                "{compiler}: missing included header"
            );
            assert!(found.inputs.iter().all(|path| !path.starts_with(&private)));
        }
        // Re-run in the same private directory without the existence-only
        // header. No positive observations from the first queries may leak.
        std::fs::remove_file(&present)?;
        let stages = [(PathBuf::from("/usr/lib/gcc/cc1"), Vec::new())];
        let found = CompileGraph::discover(
            Path::new("/usr/bin/gcc"),
            &stages,
            &arguments,
            root,
            &environment,
            &private,
            Some(source),
        )?;
        assert!(!found.inputs.contains(&present));
        assert!(!found.inputs.contains(&forced));
        Ok(())
    }

    #[test]
    #[ignore = "requires GCC, Clang and Linux ptrace"]
    fn compound_projection_captures_all_source_dependencies_in_one_scan() -> Result<()> {
        use std::os::unix::fs::PermissionsExt as _;
        let temp = tempfile::tempdir()?;
        let root = temp.path();
        let private = root.join("discovery");
        std::fs::create_dir(&private)?;
        for (name, contents) in [
            ("first.c", "#include \"first.h\"\nint first = FIRST;\n"),
            (
                "second.c",
                "#if __has_include(\"present.h\")\n#include \"second.h\"\n#endif\nint second = SECOND;\n",
            ),
            ("first.h", "#define FIRST 1\n"),
            ("second.h", "#define SECOND 2\n"),
            ("present.h", "#error existence-only input\n"),
        ] {
            std::fs::write(root.join(name), contents)?;
        }
        let args = ["first.c", "second.c", "-o", "program"].map(OsString::from);
        let environment = BTreeMap::from([("PATH".into(), "/usr/bin:/bin".into())]);
        for compiler in ["/usr/bin/gcc", "/usr/bin/clang"] {
            let compiler = Path::new(compiler);
            let (output, _) = crate::compiler::driver_plan::query_driver(
                compiler,
                &args,
                root,
                &environment,
                &private,
            )?;
            let (_, stages) = crate::compiler::driver_plan::dry_commands(&output.stderr)?;
            let scan_log = root.join("scans");
            std::fs::write(&scan_log, b"")?;
            let wrapper = root.join("scan-driver");
            // An extra dependency-only invocation is a regression. Record
            // each source query while still running the actual frontend.
            std::fs::write(
                &wrapper,
                format!(
                    "#!/bin/sh\nprintf x >> '{}'\nexec '{}' \"$@\"\n",
                    scan_log.display(),
                    compiler.display(),
                ),
            )?;
            std::fs::set_permissions(&wrapper, std::fs::Permissions::from_mode(0o755))?;
            let mut graph = CompileGraph::discover(
                &wrapper,
                &stages,
                &args,
                root,
                &environment,
                &private,
                None,
            )?;
            graph.generated.insert(scan_log.clone());
            assert!(
                graph
                    .resolve_pending_source(&wrapper, root, &environment, true)?
                    .is_some()
            );
            assert_eq!(std::fs::read(&scan_log)?, b"x");
            for name in ["first.c", "second.c", "first.h", "second.h", "present.h"] {
                assert!(
                    graph.inputs.contains(&root.join(name)),
                    "missing {name} for {compiler:?}"
                );
            }
            assert!(!graph.inputs.contains(&scan_log));
        }
        Ok(())
    }

    #[test]
    fn dependency_rules_preserve_escaped_paths_and_multiple_sources() -> Result<()> {
        let paths = make_dependencies(b"__sccache_compound_input__: a.c a\\ b.h \\\n dollar$$name.h hash\\#name.h\n__sccache_compound_input__: b.c\n")?;
        assert_eq!(
            paths,
            ["a.c", "a b.h", "dollar$name.h", "hash#name.h", "b.c"]
                .into_iter()
                .map(PathBuf::from)
                .collect()
        );
        Ok(())
    }
    #[test]
    fn clang_forwarded_depfile_selectors_preserve_the_driver_wrapper() -> Result<()> {
        let arguments = [
            "-Wp,-MMD,caller.d,-DVALUE=42",
            "-Xpreprocessor",
            "-include",
            "-Xpreprocessor",
            "-MMD",
            "-I",
            "inc",
            "-o",
            "program",
            "main.c",
        ]
        .map(OsString::from);
        let (query, _) = dependency_arguments(
            &arguments,
            Path::new("."),
            false,
            Some(&BTreeSet::from([PathBuf::from("./main.c")])),
        )?;
        assert_eq!(
            query,
            [
                "-M",
                "-MF",
                "-",
                "-MT",
                DEP_TARGET,
                "-Wp,-DVALUE=42",
                "-Xpreprocessor",
                "-include",
                "-Xpreprocessor",
                "-MMD",
                "-I",
                "inc",
                "main.c"
            ]
            .map(OsString::from)
        );
        Ok(())
    }

    #[test]
    fn clang_dependency_probe_replaces_terminal_phase_without_suppressing_warnings() -> Result<()> {
        for phase in ["-c", "-S", "-E", "-fsyntax-only"] {
            let args = [
                "-Werror",
                phase,
                "-fno-integrated-as",
                "-x",
                "c",
                "/dev/null",
                "-o",
                "probe",
            ]
            .map(OsString::from);
            let (query, _) = dependency_arguments(
                &args,
                Path::new("."),
                false,
                Some(&BTreeSet::from([PathBuf::from("/dev/null")])),
            )?;
            assert_eq!(
                query,
                [
                    "-M",
                    "-MF",
                    "-",
                    "-MT",
                    DEP_TARGET,
                    "-Werror",
                    "-fno-integrated-as",
                    "-x",
                    "c",
                    "/dev/null"
                ]
                .map(OsString::from)
            );
        }
        Ok(())
    }

    #[test]
    fn clang_dependency_probe_excludes_link_operands_but_not_source_options() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let cwd = temp.path();
        std::fs::write(cwd.join("input.o"), b"object")?;
        let args = [
            "-Werror",
            "-DVALUE=42",
            "-pthread",
            "-static",
            "-Wl,--fatal-warnings",
            "-Xlinker",
            "--gc-sections",
            "-L",
            "lib",
            "-Lother",
            "-l",
            "m",
            "-lpthread",
            "-T",
            "script.ld",
            "-e",
            "main",
            "-u",
            "symbol",
            "-z",
            "now",
            "-fuse-ld=lld",
            "main.c",
            "input.o",
            "-x",
            "c",
            "extensionless",
            "-x",
            "none",
            "-o",
            "program",
        ]
        .map(OsString::from);
        let (query, inputs) = dependency_arguments(
            &args,
            cwd,
            false,
            Some(&BTreeSet::from([
                cwd.join("main.c"),
                cwd.join("extensionless"),
            ])),
        )?;
        assert_eq!(
            query,
            [
                "-M",
                "-MF",
                "-",
                "-MT",
                DEP_TARGET,
                "-Werror",
                "-DVALUE=42",
                "-pthread",
                "-static",
                "main.c",
                "-x",
                "c",
                "extensionless"
            ]
            .map(OsString::from)
        );
        assert!(inputs.contains(&cwd.join("input.o")));
        assert!(
            strip_dependency_arguments(&args, cwd, false)?
                .0
                .contains(&"-Wl,--fatal-warnings".into())
        );
        Ok(())
    }

    #[test]
    fn forwarded_depfile_controls_do_not_override_discovery() -> Result<()> {
        let args = [
            "-O2",
            "-Wp,-MMD,caller.d,-DVALUE=42",
            "-Xpreprocessor",
            "-MF",
            "-Wp,another.d,-MP,-MT,target",
            "-Xpreprocessor",
            "-include",
            "-Xpreprocessor",
            "-MMD",
            "-I",
            "inc",
            "-o",
            "program",
            "main.c",
        ]
        .map(OsString::from);
        let (query, _) = dependency_arguments(&args, Path::new("."), true, None)?;
        assert_eq!(
            query,
            [
                "-M",
                "-MF",
                "-",
                "-MT",
                DEP_TARGET,
                "-O2",
                "-Xpreprocessor",
                "-DVALUE=42",
                "-Xpreprocessor",
                "-include",
                "-Xpreprocessor",
                "-MMD",
                "-I",
                "inc",
                "main.c"
            ]
            .map(OsString::from)
        );
        Ok(())
    }

    #[test]
    fn gcc_frontend_dependency_file_is_a_real_stage_output() -> Result<()> {
        let args = ["-MMD", "caller.d", "-o", "generated.s"].map(OsString::from);
        assert_eq!(
            output_paths(Path::new("/usr/lib/gcc/cc1"), &args)?,
            [PathBuf::from("generated.s"), PathBuf::from("caller.d")]
        );
        Ok(())
    }

    #[test]
    fn real_gcc_discovery_preserves_headers_without_writing_caller_depfile() -> Result<()> {
        let driver = Path::new("/usr/bin/gcc");
        if !driver.is_file() {
            return Ok(());
        }
        let dir = tempfile::tempdir()?;
        let cwd = dir.path();
        std::fs::write(
            cwd.join("main.c"),
            b"#include <stdio.h>\n#include \"project.h\"\nint main(void) { return VALUE; }\n",
        )?;
        std::fs::write(cwd.join("project.h"), b"#define VALUE 0\n")?;
        for flags in [
            vec!["-Wp,-MMD,caller.d"],
            vec!["-Xpreprocessor", "-MMD", "-Wp,caller.d,-MP"],
            vec!["-MMD", "-MF", "caller.d"],
        ] {
            let arguments = flags
                .into_iter()
                .chain(["main.c", "-o", "program"])
                .map(OsString::from)
                .collect::<Vec<_>>();
            let (query, _) = dependency_arguments(&arguments, cwd, true, None)?;
            let result = Command::new(driver).current_dir(cwd).args(query).output()?;
            ensure!(
                result.status.success(),
                "{}",
                String::from_utf8_lossy(&result.stderr)
            );
            let paths = make_dependencies(&result.stdout)?;
            assert!(paths.contains(Path::new("project.h")));
            assert!(paths.iter().any(|path| path.ends_with("stdio.h")));
            assert!(!cwd.join("caller.d").exists());
            assert!(!cwd.join("program").exists());
        }
        Ok(())
    }
    #[test]
    fn explicit_depfile_replaces_implicit_gcc_name() -> Result<()> {
        let args = [
            "-MMD",
            "implicit.d",
            "-MF",
            "actual.d",
            "-MQ",
            "-o",
            "-o",
            "generated.s",
        ]
        .map(OsString::from);
        assert_eq!(
            output_paths(Path::new("cc1"), &args)?,
            [PathBuf::from("generated.s"), PathBuf::from("actual.d")]
        );
        Ok(())
    }

    #[test]
    fn assembler_version_has_optional_output_and_normal_verbose_assembly_requires_it() -> Result<()>
    {
        for program in ["as", "aarch64-openwrt-linux-musl-as"] {
            let cwd = Path::new("/work");
            let output = cwd.join("probe.o");
            for (flag, optional) in [("--version", true), ("-v", false)] {
                let args = [flag, "-o", "probe.o", "probe.s"]
                    .map(OsString::from)
                    .to_vec();
                let mut graph = CompileGraph::default();
                graph.stage_output_contracts(
                    &[(program.into(), args)],
                    cwd,
                    Path::new("/private"),
                )?;
                if optional {
                    assert!(!graph.auxiliary.files[&output].required);
                    assert!(!graph.generated.contains(&output));
                } else {
                    assert!(graph.outputs.contains(&output));
                    assert!(graph.generated.contains(&output));
                }
            }
        }
        let args = ["-o", "--version", "probe.s"].map(OsString::from);
        assert_eq!(
            output_paths(Path::new("as"), &args)?,
            [PathBuf::from("--version")]
        );
        Ok(())
    }
    #[test]
    fn gcc_dependency_output_selectors_follow_frontend_argument_order() -> Result<()> {
        for (args, expected) in [
            (vec!["-MMD", "implicit.d", "-MFactual.d"], "actual.d"),
            (vec!["-MF", "old.d", "-MMD", "actual.d"], "actual.d"),
            (
                vec!["-MMD", "old.d", "-MF", "another.d", "-MD", "actual.d"],
                "actual.d",
            ),
        ] {
            let args = args.into_iter().map(OsString::from).collect::<Vec<_>>();
            assert_eq!(
                output_paths(Path::new("cc1"), &args)?,
                [PathBuf::from(expected)]
            );
        }
        Ok(())
    }

    #[test]
    fn direct_assembler_planning_declares_nested_dependencies() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let cwd = dir.path();
        for name in ["first", "second"] {
            std::fs::create_dir(cwd.join(name))?;
            std::fs::write(
                cwd.join(name).join("nested.s"),
                b".incbin \"payload.bin\"\n",
            )?;
            std::fs::write(cwd.join(name).join("payload.bin"), name)?;
        }
        std::fs::write(cwd.join("source.s"), b".include \"nested.s\"\n")?;
        for (program, prefix) in [("as", vec![]), ("clang", vec!["-cc1as"])] {
            let args = prefix
                .into_iter()
                .chain(["-I", "second", "-Ifirst", "-o", "result.o", "source.s"])
                .map(OsString::from)
                .collect();
            let stages = [(PathBuf::from(program), args)];
            let mut graph = CompileGraph::default();
            add_assembler_sources(cwd, &stages, &mut graph, None)?;
            assert_eq!(
                graph.inputs,
                BTreeSet::from([
                    cwd.join("source.s"),
                    cwd.join("second/nested.s"),
                    cwd.join("second/payload.bin")
                ])
            );
        }
        Ok(())
    }

    #[test]
    fn only_frontends_that_read_headers_require_dependency_discovery() {
        let args = ["-fpreprocessed", "input.i"].map(OsString::from);
        assert!(!preprocesses(Path::new("cc1"), &args));
        let args = ["-cc1", "-x", "c++-cpp-output", "input.ii"].map(OsString::from);
        assert!(!preprocesses(Path::new("clang"), &args));
        let args = ["-cc1", "-x", "c", "input.c"].map(OsString::from);
        assert!(preprocesses(Path::new("clang"), &args));
        let args = ["-E", "-lang-asm", "/dev/null"].map(OsString::from);
        assert!(preprocesses(Path::new("cc1"), &args));
    }
}
