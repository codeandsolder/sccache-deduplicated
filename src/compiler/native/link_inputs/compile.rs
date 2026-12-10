//! Discover the code-generation inputs and generated edges of a compound
//! driver invocation. No compiler code generation or linker execution occurs.
use std::{
    collections::{BTreeMap, BTreeSet},
    ffi::{OsStr, OsString},
    os::unix::ffi::{OsStrExt, OsStringExt},
    path::{Path, PathBuf},
    sync::Arc,
};

use crate::compiler::{
    args::{ArgsIter, Argument},
    clang,
    discovery::DiscoveryPaths,
    gcc::{self, ArgData},
};
use anyhow::{Context, Result, ensure};

const DEP_TARGET: &str = "__sccache_compound_input__";

#[derive(Default)]
pub(super) struct CompileGraph {
    pub generated: BTreeSet<PathBuf>,
    pub outputs: BTreeSet<PathBuf>,
    pub auxiliary: super::auxiliary::AuxiliaryOutputs,
    pub inputs: BTreeSet<PathBuf>,
    pub tools: BTreeSet<PathBuf>,
    pub directories: BTreeSet<PathBuf>,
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

fn assembly_preprocessing(program: &Path, args: &[OsString]) -> bool {
    args.iter().any(|arg| arg == "-E")
        && (gcc_frontend(program) && args.iter().any(|arg| arg == "-lang-asm")
            || args.iter().any(|arg| arg == "-cc1")
                && args
                    .windows(2)
                    .any(|pair| pair[0] == "-x" && pair[1] == "assembler-with-cpp"))
}

/// Options with operands that must survive preprocessing unchanged, even if
/// an operand happens to have the spelling of an output option.
fn frontend_input_operand(arg: &OsStr) -> bool {
    matches!(
        arg.to_str(),
        Some(
            "-D" | "-U"
                | "-I"
                | "-include"
                | "-imacros"
                | "-isystem"
                | "-iquote"
                | "-idirafter"
                | "-iprefix"
                | "-iwithprefix"
                | "-iwithprefixbefore"
                | "-isysroot"
                | "-dumpbase"
                | "-dumpbase-ext"
                | "-dumpdir"
                | "--param"
                | "-x"
                | "-triple"
                | "-target-cpu"
                | "-tune-cpu"
                | "-target-feature"
                | "-main-file-name"
                | "-resource-dir"
                | "-internal-isystem"
                | "-internal-externc-isystem"
                | "-fdebug-compilation-dir"
                | "-fcoverage-compilation-dir"
                | "-ferror-limit",
        )
    )
}

/// Project an actual frontend stage to preprocessing, retaining its input,
/// target, macro and include arguments but removing code-generation phases
/// and every known output-only operand. No local code generation is used.
fn frontend_preprocessing_arguments(args: &[OsString]) -> Result<Vec<OsString>> {
    let mut result = Vec::new();
    let mut args = args.iter();
    while let Some(arg) = args.next() {
        let bytes = arg.as_bytes();
        match arg.to_str() {
            Some(
                "-o"
                | "-MD"
                | "-MMD"
                | "-MF"
                | "-MT"
                | "-MQ"
                | "-dependency-file"
                | "-serialize-diagnostic-file"
                | "-aux-info"
                | "-stack-usage-file"
                | "-opt-record-file"
                | "-opt-record-format"
                | "-opt-record-passes"
                | "-split-dwarf-output"
                | "-split-dwarf-file"
                | "-ftime-trace"
                | "-stats-file"
                | "-coverage-notes-file"
                | "-coverage-data-file"
                | "-fthin-link-bitcode",
            ) => {
                args.next().context("missing frontend output operand")?;
            }
            Some(
                "-E"
                | "-S"
                | "-emit-obj"
                | "-emit-llvm"
                | "-emit-llvm-bc"
                | "-emit-llvm-only"
                | "-fsyntax-only"
                | "-MP"
                | "-MG"
                | "-sys-header-deps"
                | "-fstack-usage"
                | "-fsave-optimization-record"
                | "-fcallgraph-info"
                | "-ftest-coverage"
                | "-fprofile-arcs"
                | "-ftime-report"
                | "-ftime-report-details"
                | "-fdump-passes",
            ) => {}
            _ if frontend_input_operand(arg) => {
                result.push(arg.clone());
                result.push(
                    args.next()
                        .context("missing frontend input operand")?
                        .clone(),
                );
            }
            _ if [
                b"-fdump-".as_slice(),
                b"-fopt-info",
                b"-fcallgraph-info=",
                b"-fprofile-note=",
                b"-ftime-trace=",
                b"-stats-file=",
                b"-coverage-notes-file=",
                b"-coverage-data-file=",
                b"-fthin-link-bitcode=",
                b"-ftime-report=",
                b"-MF",
            ]
            .iter()
            .any(|prefix| bytes.starts_with(prefix)) => {}
            _ => result.push(arg.clone()),
        }
    }
    result.extend(["-E".into(), "-o".into(), "-".into()]);
    Ok(result)
}

fn primary_stage_output(args: &[OsString], cwd: &Path) -> Option<PathBuf> {
    args.windows(2)
        .rev()
        .find(|pair| pair[0] == "-o")
        .map(|pair| cwd.join(&pair[1]))
}

fn clang_frontend(args: &[OsString]) -> bool {
    args.first().is_some_and(|arg| arg == "-cc1")
}

fn integrated_assembler_frontend(args: &[OsString]) -> bool {
    clang_frontend(args)
        && args.iter().any(|arg| arg == "-emit-obj" || arg == "-S")
        && !args.iter().any(|arg| arg == "-no-integrated-as")
}

fn assembler_source(program: &Path, args: &[OsString], cwd: &Path) -> Option<PathBuf> {
    (external_assembler(program) || args.first().is_some_and(|arg| arg == "-cc1as"))
        .then(|| args.last())
        .flatten()
        .map(|path| cwd.join(path))
}

struct AssemblyDiscovery<'a> {
    cwd: &'a Path,
    environment: &'a BTreeMap<OsString, OsString>,
    private: &'a Path,
    stdin: Option<&'a [u8]>,
    preprocessed: BTreeMap<usize, Arc<[u8]>>,
}

impl AssemblyDiscovery<'_> {
    /// A saved-temporary chain and multiple assembler consumers may share
    /// the same preprocessing stage. Observe it exactly once.
    fn preprocessed_bytes(
        &mut self,
        index: usize,
        stages: &[(PathBuf, Vec<OsString>)],
        graph: &mut CompileGraph,
    ) -> Result<Arc<[u8]>> {
        if let Some(bytes) = self.preprocessed.get(&index) {
            return Ok(Arc::clone(bytes));
        }
        let (program, args) = &stages[index];
        let query = frontend_preprocessing_arguments(args)?;
        let (result, observed) = DiscoveryPaths::query_native(
            program,
            &query,
            self.cwd,
            self.environment,
            self.private,
            &graph.generated,
            self.stdin,
            crate::build_runtime::DiscoveryMode::NormalizeAndObserve,
        )?;
        ensure!(
            result.status.success(),
            "assembler dependency preprocessing failed: {}",
            String::from_utf8_lossy(&result.stderr)
        );
        graph.inputs.extend(observed.files);
        graph.inputs.extend(observed.executed_files);
        graph.inputs.extend(observed.interpreter_files);
        graph.directories.extend(observed.directories);
        let bytes = Arc::<[u8]>::from(result.stdout);
        self.preprocessed.insert(index, Arc::clone(&bytes));
        Ok(bytes)
    }

    fn source_bytes(
        &mut self,
        source: &Path,
        stages: &[(PathBuf, Vec<OsString>)],
        graph: &mut CompileGraph,
    ) -> Result<Option<Arc<[u8]>>> {
        if graph.generated.contains(source) {
            for (index, (program, args)) in stages.iter().enumerate() {
                if assembly_preprocessing(program, args)
                    && output_paths(program, args)?
                        .iter()
                        .any(|path| self.cwd.join(path) == source)
                {
                    return Ok(Some(self.preprocessed_bytes(index, stages, graph)?));
                }
            }
            // Code-generated assembly is not available during planning.
            return Ok(None);
        }
        if source == self.cwd.join("-")
            && let Some(stdin) = self.stdin
        {
            return Ok(Some(Arc::from(stdin)));
        }
        if source == Path::new("/dev/null") {
            // The worker has the corresponding empty character device.
            // Never read arbitrary nonregular sources during discovery.
            use std::os::unix::fs::{FileTypeExt as _, MetadataExt as _};
            let metadata = std::fs::metadata(source)?;
            ensure!(
                metadata.file_type().is_char_device() && metadata.rdev() == libc::makedev(1, 3),
                "assembler null source is not the expected character device"
            );
            return Ok(Some(Arc::from([])));
        }
        ensure!(
            source.is_file(),
            "assembler source is not a regular file: {}",
            source.display()
        );
        graph.inputs.insert(source.to_owned());
        Ok(Some(Arc::from(std::fs::read(source)?)))
    }

    fn frontend_bytes(
        &mut self,
        index: usize,
        stages: &[(PathBuf, Vec<OsString>)],
        graph: &mut CompileGraph,
    ) -> Result<Option<Arc<[u8]>>> {
        let (program, args) = &stages[index];
        if preprocesses(program, args) {
            return Ok(Some(self.preprocessed_bytes(index, stages, graph)?));
        }
        // Saved-temporary and preprocessed-language stages use an earlier
        // generated .i/.ii/.bc input. Follow the actual driver edge back to
        // the producing frontend, never read an obsolete caller-side file.
        let source = if gcc_frontend(program) {
            args.windows(2)
                .find(|pair| pair[0] == "-fpreprocessed")
                .map(|pair| &pair[1])
        } else if clang_frontend(args) {
            args.last()
        } else {
            None
        };
        let Some(source) = source.map(|path| self.cwd.join(path)) else {
            return Ok(None);
        };
        if let Some(producer) = self.frontend_producer(&source, &stages[..index]) {
            return self.frontend_bytes(producer, stages, graph);
        }
        // LLVM bitcode/IR is not a C/C++ token stream. Its module-assembly
        // references require compiler-observed execution-time discovery.
        if args
            .windows(2)
            .any(|pair| pair[0] == "-x" && pair[1] == "ir")
        {
            return Ok(None);
        }
        self.source_bytes(&source, &stages[..index], graph)
    }

    fn frontend_producer(
        &self,
        source: &Path,
        stages: &[(PathBuf, Vec<OsString>)],
    ) -> Option<usize> {
        stages.iter().rposition(|(program, args)| {
            (gcc_frontend(program) || clang_frontend(args))
                && primary_stage_output(args, self.cwd).as_deref() == Some(source)
        })
    }

    fn inline_dependencies(
        &mut self,
        index: usize,
        assembler_args: &[OsString],
        stages: &[(PathBuf, Vec<OsString>)],
        graph: &mut CompileGraph,
    ) -> Result<()> {
        use crate::compiler::c::{
            assembler_stage_include_dirs, inline_assembler_file_dependencies,
        };
        let Some(bytes) = self.frontend_bytes(index, stages, graph)? else {
            return Ok(());
        };
        let directories = assembler_stage_include_dirs(
            assembler_args.iter().map(|arg| arg.as_bytes()),
            self.cwd,
        )?;
        // Literal files are an initial delivery optimization only. Actual
        // direct-driver execution observes all dependency lookups, including
        // substitutions and conditionals a source scan cannot evaluate.
        match inline_assembler_file_dependencies(&bytes, self.cwd, &directories) {
            Ok(paths) => graph.inputs.extend(paths),
            Err(error) => {
                debug!("defer inline assembler dependency discovery to execution: {error:#}");
            }
        }
        Ok(())
    }

    fn discover(
        mut self,
        stages: &[(PathBuf, Vec<OsString>)],
        graph: &mut CompileGraph,
    ) -> Result<()> {
        use crate::compiler::c::{
            AssemblerDependencyScan, assembler_file_dependencies_in_dirs,
            assembler_stage_include_dirs,
        };
        for (index, (program, args)) in stages.iter().enumerate() {
            if integrated_assembler_frontend(args) {
                self.inline_dependencies(index, args, stages, graph)?;
                continue;
            }
            if assembler_information_stage(program, args) {
                continue;
            }
            let Some(source) = assembler_source(program, args, self.cwd) else {
                continue;
            };
            let Some(bytes) = self.source_bytes(&source, stages, graph)? else {
                if let Some(producer) = self.frontend_producer(&source, &stages[..index]) {
                    self.inline_dependencies(
                        producer,
                        &args[..args.len().saturating_sub(1)],
                        stages,
                        graph,
                    )?;
                }
                continue;
            };
            let directories = assembler_stage_include_dirs(
                args.iter()
                    .take(args.len().saturating_sub(1))
                    .map(|arg| arg.as_bytes()),
                self.cwd,
            )?;
            match assembler_file_dependencies_in_dirs(&bytes, self.cwd, &directories) {
                AssemblerDependencyScan::Complete(paths) => graph.inputs.extend(paths),
                AssemblerDependencyScan::Incomplete(reason) => {
                    debug!("defer assembler dependency discovery to execution: {reason}");
                }
            }
        }
        Ok(())
    }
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
    if assembler_information_stage(program, args) {
        // GNU assembler information queries exit before opening an object.
        return Ok(Vec::new());
    }
    let mut outputs = Vec::new();
    let mut dependency = None;
    let mut args = args.iter();
    while let Some(arg) = args.next() {
        match arg.to_str() {
            Some("-MD" | "-MMD") if gcc_frontend(program) => {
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
                outputs.push(PathBuf::from(path));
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
    let mut result = vec![
        "-M".into(),
        "-MF".into(),
        "-".into(),
        "-MT".into(),
        DEP_TARGET.into(),
    ];
    result.extend(arguments);
    Ok((result, inputs))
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
            || super::auxiliary::output_only_option(&arg)
        {
            continue;
        }
        result.extend(arg.iter_os_strings());
    }
    Ok((result, inputs))
}

impl CompileGraph {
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
        for (program, args) in stages {
            graph
                .auxiliary
                .merge(super::auxiliary::stage_outputs(program, args)?);
            graph.tools.insert(program.clone());
            for path in output_paths(program, args)? {
                let path = cwd.join(path);
                if !path.starts_with(private) {
                    graph.outputs.insert(path.clone());
                }
                graph.generated.insert(path);
            }
        }
        // Normalize auxiliary declarations against the same physical cwd as
        // all other driver edges. Private discovery outputs are not results.
        for (path, file) in std::mem::take(&mut graph.auxiliary.files) {
            let path = cwd.join(path);
            if !path.starts_with(private) {
                graph.auxiliary.declare(path, file);
            }
        }
        graph.auxiliary.generated_dirs = std::mem::take(&mut graph.auxiliary.generated_dirs)
            .into_iter()
            .map(|path| cwd.join(path))
            .filter(|path| !path.starts_with(private))
            .map(|path| path.canonicalize())
            .collect::<std::io::Result<_>>()?;
        graph
            .generated
            .extend(graph.auxiliary.files.keys().cloned());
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
        let (query, inputs) = dependency_arguments(arguments, cwd, gcc, clang_sources.as_ref())?;
        graph.inputs.extend(inputs);
        if stages
            .iter()
            .any(|(program, args)| preprocesses(program, args))
        {
            // Make dependency rules do not describe all successful
            // preprocessor path observations (GCC __has_include, for
            // example). Capture those observations in the same scan.
            let mut environment = environment.clone();
            environment.insert("TMPDIR".into(), private.as_os_str().to_owned());
            for query in architecture_dependency_queries(query)? {
                let (result, observed) = DiscoveryPaths::query_native(
                    driver,
                    &query,
                    cwd,
                    &environment,
                    private,
                    &graph.generated,
                    stdin,
                    crate::build_runtime::DiscoveryMode::NormalizeAndObserve,
                )?;
                graph.inputs.extend(observed.files);
                graph.inputs.extend(observed.executed_files);
                graph.inputs.extend(observed.interpreter_files);
                graph.directories.extend(observed.directories);
                ensure!(
                    result.status.success(),
                    "compound compiler dependency discovery failed: {}",
                    String::from_utf8_lossy(&result.stderr)
                );
                ensure!(
                    !result.stdout.is_empty(),
                    "compound dependency discovery produced no dependency rule"
                );
                graph.inputs.extend(
                    make_dependencies(&result.stdout)?
                        .into_iter()
                        .map(|path| cwd.join(path)),
                );
            }
        }
        AssemblyDiscovery {
            cwd,
            environment,
            private,
            stdin,
            preprocessed: BTreeMap::new(),
        }
        .discover(stages, &mut graph)?;
        let null_input = graph.inputs.remove(Path::new("/dev/null"));
        graph.inputs.retain(|path| !graph.generated.contains(path));
        ensure!(
            !graph.inputs.is_empty() || stdin.is_some() || null_input,
            "compound compiler has no declared source inputs"
        );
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
        let graph =
            CompileGraph::discover(compiler, &stages, &args, root, &environment, &private, None)?;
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
    fn assembler_version_declares_no_object_but_normal_verbose_assembly_does() -> Result<()> {
        for program in ["as", "aarch64-openwrt-linux-musl-as"] {
            let args = ["--version", "-o", "probe.o", "probe.s"].map(OsString::from);
            assert_eq!(
                output_paths(Path::new(program), &args)?,
                [] as [std::path::PathBuf; 0]
            );
            let args = ["-v", "-o", "probe.o", "probe.s"].map(OsString::from);
            assert_eq!(
                output_paths(Path::new(program), &args)?,
                [PathBuf::from("probe.o")]
            );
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
    fn direct_assembler_discovery_uses_stage_search_order() -> Result<()> {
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
        let environment = BTreeMap::new();
        for (program, prefix) in [("as", vec![]), ("clang", vec!["-cc1as"])] {
            let args = prefix
                .into_iter()
                .chain(["-I", "second", "-Ifirst", "-o", "result.o", "source.s"])
                .map(OsString::from)
                .collect();
            let stages = [(PathBuf::from(program), args)];
            let mut graph = CompileGraph::default();
            AssemblyDiscovery {
                cwd,
                environment: &environment,
                private: cwd,
                stdin: None,
                preprocessed: BTreeMap::new(),
            }
            .discover(&stages, &mut graph)?;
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
