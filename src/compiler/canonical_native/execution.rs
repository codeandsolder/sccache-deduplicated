//! Realize the source coordinate policy in the worker's filesystem, rather
//! than pretending serialized compiler state has already remapped filenames.
use super::CCompilerKind;
use super::{
    AstCoordinateBase, MarkerName, NativeSourcePaths, PrefixMap, PreprocessedAnalysis,
    gcc_working_directory_marker, prefix_map_operands, prefix_map_text, rewrite_linemarkers,
};
use crate::build_runtime::TreeId;
use crate::compiler::{NativeCommand, args::ArgsIter, clang, gcc};
use crate::dist::{PathTransformer, pkg::CompilerInputs};
use anyhow::{Context, Result, ensure};
use std::collections::{BTreeMap, BTreeSet};
use std::ffi::{OsStr, OsString};
use std::path::{Path, PathBuf};

#[derive(Clone, Debug)]
pub(in crate::compiler) struct ExecutionProjection {
    kind: CCompilerKind,
    language: crate::compiler::Language,
    maps: Vec<PrefixMap>,
    verified_tree: Option<TreeId>,
    explicit_prefix_maps: bool,
    generated_file_maps: bool,
    generated_maps: BTreeSet<String>,
    raw_inputs: BTreeSet<PathBuf>,
    ast_base: Option<AstCoordinateBase>,
}

impl ExecutionProjection {
    pub(in crate::compiler) fn new(paths: &NativeSourcePaths) -> Self {
        Self {
            kind: paths.kind,
            language: paths.language,
            maps: paths.maps.clone(),
            verified_tree: None,
            explicit_prefix_maps: paths.explicit_prefix_maps,
            generated_file_maps: !paths.debug_only,
            generated_maps: paths
                .compiler_options()
                .filter_map(|arg| arg.into_string().ok())
                .collect(),
            raw_inputs: BTreeSet::new(),
            ast_base: paths.ast_base,
        }
    }

    /// The compound driver owns the same source namespace as its linker.
    /// Positional source operands are lowered only when witnessed by its
    /// frontend; other raw driver values are not assumed to be file paths.
    pub(in crate::compiler) fn for_compound(
        kind: CCompilerKind,
        root: &Path,
        logical: &str,
        arguments: &[OsString],
        raw_inputs: BTreeSet<PathBuf>,
    ) -> Option<Self> {
        Some(Self {
            kind,
            language: crate::compiler::Language::C,
            maps: vec![PrefixMap {
                physical: root.to_str()?.to_owned(),
                canonical: logical.to_owned(),
            }],
            verified_tree: None,
            explicit_prefix_maps: arguments.iter().any(|arg| {
                let bytes = arg.as_encoded_bytes();
                bytes.starts_with(b"-fdebug-prefix-map=")
                    || bytes.starts_with(b"-ffile-prefix-map=")
            }),
            generated_file_maps: false,
            generated_maps: BTreeSet::new(),
            raw_inputs,
            ast_base: None,
        })
    }

    /// Serialized GCC AST state retains actual line-table names. The
    /// compiler's special working-directory marker is not a source name.
    pub(in crate::compiler) fn relative_serialized_names(
        bytes: &[u8],
        cwd: &Path,
        root: &Path,
    ) -> bool {
        use std::os::unix::ffi::OsStrExt as _;
        let cwd_marker = gcc_working_directory_marker(bytes, cwd);
        let mut relative = true;
        rewrite_linemarkers(bytes, |encoded| {
            if !cwd_marker.is_some_and(|marker| std::ptr::eq(marker, encoded)) {
                relative &= MarkerName::parse(encoded).is_some_and(|name| {
                    !Path::new(OsStr::from_bytes(&name.decoded)).starts_with(root)
                });
            }
            None
        });
        relative
    }

    pub(in crate::compiler) fn source_names(bytes: &[u8]) -> BTreeSet<PathBuf> {
        use std::os::unix::ffi::OsStringExt as _;
        let mut names = BTreeSet::new();
        rewrite_linemarkers(bytes, |name| {
            if let Some(marker) = MarkerName::parse(name) {
                names.insert(PathBuf::from(OsString::from_vec(
                    marker.decoded.into_owned(),
                )));
            }
            None
        });
        names
    }

    /// Rebase the execution root to include all source-observed parent
    /// traversals. Debug prefix maps remain the caller's original maps;
    /// their source operands are lowered through this separate geometry.
    pub(in crate::compiler) fn with_relative_geometry(
        mut self,
        cwd: &Path,
        input: &Path,
        observations: &super::super::discovery::DiscoveryPaths,
        preprocessed: &[u8],
        relative_output: Option<&Path>,
    ) -> Option<Self> {
        // A declared AST home is the compiler's serialized base. Expanding
        // it to a parent would make those siblings absolute AST references.
        // The restricted source query proves any actual relative traversals
        // without changing the declared reader contract.
        if matches!(
            self.ast_base,
            Some(AstCoordinateBase::WorkingDirectory | AstCoordinateBase::Sysroot)
        ) {
            return Some(self);
        }
        let marker_parents = PreprocessedAnalysis::new(preprocessed, None, true).relative_parents;
        let parents =
            NativeSourcePaths::relative_parent_count(cwd, input, observations, marker_parents)
                .max(relative_output.map_or(0, super::parent_depth));
        if parents == 0 {
            return Some(self);
        }
        let root = cwd.ancestors().nth(parents)?;
        if !super::project_coordinate(root) || root.components().count() <= 2 {
            return None;
        }
        // A pre-existing enclosing source mapping can already represent
        // the complete geometry. Otherwise establish one virtual root.
        let logical_root = self
            .maps
            .iter()
            .rev()
            .find_map(|map| {
                root.strip_prefix(&map.physical)
                    .ok()
                    .map(|suffix| Path::new(&map.canonical).join(suffix))
            })
            .unwrap_or_else(|| PathBuf::from("/__sccache/native/relative-tree"));
        let resolved = root.canonicalize().ok();
        for alias in std::iter::once(root).chain(resolved.as_deref()) {
            let from = alias.to_str()?;
            for map in &mut self.maps {
                if let Ok(suffix) = Path::new(&map.physical).strip_prefix(alias) {
                    logical_root
                        .join(suffix)
                        .to_str()?
                        .trim_end_matches('/')
                        .clone_into(&mut map.canonical);
                }
            }
            if !self.maps.iter().any(|map| map.physical == from) {
                self.maps.push(PrefixMap {
                    physical: from.to_owned(),
                    canonical: logical_root.to_str()?.to_owned(),
                });
            }
        }
        self.maps.sort_by_key(|map| map.physical.len());
        Some(self)
    }

    /// Relative split DWARF companions encode their actual output spelling.
    /// Keep that spelling while proving that the projected cwd and output
    /// parent describe the same placement. Parent traversals extend the
    /// projection; physical aliases cannot silently change its geometry.
    pub(in crate::compiler) fn verify_relative_output(
        &self,
        cwd: &Path,
        output: &Path,
        logical_cwd: &str,
    ) -> Result<()> {
        use super::super::canonical_paths::physical_operand;
        use crate::build_runtime::lexical_path;
        ensure!(output.is_relative(), "output must be relative");
        let parent = output.parent().context("missing output parent")?;
        let physical =
            physical_operand(cwd, parent).context("output parent traversal crosses a symlink")?;
        let mut transformer = PathTransformer::new();
        self.configure(&mut transformer);
        let mut inputs = CompilerInputs::new(transformer);
        let placed = inputs.directory(&physical)?;
        let expected = lexical_path(&Path::new(logical_cwd).join(parent));
        ensure!(
            Path::new(&placed) == expected,
            "relative output geometry differs in projected namespace"
        );
        Ok(())
    }

    pub(in crate::compiler) fn expected_preprocessing(&self, bytes: &[u8]) -> Vec<u8> {
        let paths = NativeSourcePaths {
            kind: self.kind,
            language: self.language,
            maps: self.maps.clone(),
            debug_only: true,
            explicit_prefix_maps: self.explicit_prefix_maps,
            ast_base: self.ast_base,
        };
        PreprocessedAnalysis::new(bytes, Some(&paths), true)
            .key_bytes
            .into_owned()
    }

    pub(in crate::compiler) const fn verified_tree(&self) -> Option<TreeId> {
        self.verified_tree
    }

    pub(in crate::compiler) fn configure(&self, transformer: &mut PathTransformer) {
        for map in &self.maps {
            transformer.add_replannable_root_mapping(PathBuf::from(&map.physical), &map.canonical);
        }
    }

    fn path(&self, path: &Path) -> Option<String> {
        if path.is_absolute() {
            for map in self.maps.iter().rev() {
                if let Ok(suffix) = path.strip_prefix(&map.physical) {
                    if suffix.as_os_str().is_empty() {
                        return Some(map.canonical.clone());
                    }
                    return Path::new(&map.canonical)
                        .join(suffix)
                        .to_str()
                        .map(str::to_owned);
                }
            }
        }
        path.to_str().map(str::to_owned)
    }

    fn prefix_option(&self, token: &str) -> Option<String> {
        for option in [
            "-fdebug-prefix-map=",
            "-ffile-prefix-map=",
            "-fmacro-prefix-map=",
            "-fprofile-prefix-map=",
        ] {
            if let Some((source, destination)) = token
                .strip_prefix(option)
                .and_then(|value| prefix_map_text(self.kind, value))
            {
                // GCC/Clang prefix operands are lexical strings. In
                // particular ROOT and ROOT/ have different replacement
                // semantics; a Path::join of an empty suffix can add '/'.
                let mapped = self.maps.iter().rev().find_map(|map| {
                    source
                        .strip_prefix(&map.physical)
                        .map(|suffix| format!("{}{suffix}", map.canonical))
                });
                let mapped = mapped.as_deref().unwrap_or(source);
                return Some(format!("{option}{mapped}={destination}"));
            }
        }
        None
    }

    /// A projected namespace can already realize every generated filename
    /// mapping. Drop the redundant options only when the complete driver
    /// command has no caller-owned map, competing substitution, forwarded
    /// option grammar or observable command record. In particular an identity
    /// map can shadow a nonidentity map, so individual maps are not removable
    /// merely because their two operands happen to be equal.
    fn generated_maps_are_redundant(&self, command: &NativeCommand) -> Result<bool> {
        if self.generated_maps.is_empty()
            || !matches!(
                self.language,
                crate::compiler::Language::C | crate::compiler::Language::Cxx
            )
            || command
                .env_vars
                .iter()
                .any(|(name, value)| name == "CCC_OVERRIDE_OPTIONS" && !value.is_empty())
        {
            return Ok(false);
        }
        let mut found = false;
        for argument in ArgsIter::new(
            command.arguments.iter().map(OsString::from),
            (gcc::ARGS, clang::ARGS),
        )
        .with_double_dashes()
        {
            let argument = argument?;
            let tokens = argument.iter_os_strings().collect::<Vec<_>>();
            // Managed Clang inputs always request serialized AST validation.
            // That cc1 flag neither remaps filenames nor records driver argv.
            // Unqualified forwarded grammar still prevents elision.
            if self.kind == CCompilerKind::Clang
                && tokens.len() == 2
                && tokens[0] == "-Xclang"
                && super::super::c_reproducibility::clang_ast_validation_frontend_flag(
                    tokens[1].as_encoded_bytes(),
                )
            {
                continue;
            }
            if matches!(argument, crate::compiler::args::Argument::Raw(_)) {
                if tokens
                    .iter()
                    .any(|token| token.as_encoded_bytes().starts_with(b"@"))
                {
                    return Ok(false);
                }
                continue;
            }
            for token in &tokens {
                let Some(token) = token.to_str() else {
                    return Ok(false);
                };
                if token.contains("prefix-map") {
                    if !self.generated_maps.contains(token)
                        || !self.prefix_option(token).is_some_and(|mapped| {
                            mapped.split_once('=').is_some_and(|(_, operands)| {
                                prefix_map_text(self.kind, operands)
                                    .is_some_and(|(from, to)| from == to)
                            })
                        })
                    {
                        return Ok(false);
                    }
                    found = true;
                } else if [
                    "-Xclang",
                    "-Xpreprocessor",
                    "-Xassembler",
                    "-Wp,",
                    "-Wa,",
                    "-frecord-",
                    "-grecord-",
                    "-gcodeview",
                    "-flto",
                    "-save-temps",
                    "-fplugin",
                    "-fpass-plugin",
                    "-fprofile",
                    "-specs",
                    "--specs",
                    "-wrapper",
                    "@",
                ]
                .iter()
                .any(|prefix| token.starts_with(prefix))
                    || matches!(token, "-v" | "-###" | "--verbose" | "--coverage")
                {
                    return Ok(false);
                }
            }
        }
        Ok(found)
    }

    fn arguments(&self, arguments: &[String], elide_generated: bool) -> Result<Vec<String>> {
        let mut result = Vec::new();
        let mut identities = Vec::new();
        for argument in ArgsIter::new(
            arguments.iter().map(OsString::from),
            (gcc::ARGS, clang::ARGS),
        )
        .with_double_dashes()
        {
            let mut argument = argument?;
            // Clang's module options combine a module name and a path in
            // one driver operand; transform only the actual path.
            if let crate::compiler::args::Argument::WithValue(_, data, _) = &mut argument {
                match data {
                    gcc::ArgData::ClangModuleOutput(value) => {
                        if let Some(path) = value.to_str().and_then(|value| value.strip_prefix('='))
                        {
                            let path = self
                                .path(Path::new(path))
                                .context("invalid module output path")?;
                            *value = format!("={path}").into();
                        }
                    }
                    gcc::ArgData::ExtraHashFileClangModuleFile(value) => {
                        let (name, path) = gcc::clang_module_file_parts(value);
                        let mut mapped = name.to_owned();
                        mapped.push(
                            self.path(Path::new(path))
                                .context("invalid module input path")?,
                        );
                        *value = mapped;
                    }
                    _ => {}
                }
            }
            if let crate::compiler::args::Argument::Raw(raw) = &argument
                && self.raw_inputs.contains(Path::new(raw))
            {
                identities.sort_unstable();
                result.append(&mut identities);
                result.push(
                    self.path(Path::new(raw))
                        .context("invalid projected source operand")?,
                );
                continue;
            }
            let tokens = argument
                .iter_strings(|path| self.path(path))
                .collect::<std::result::Result<Vec<_>, _>>()
                .map_err(|error| anyhow::anyhow!("source projection argument: {error:?}"))?;
            // Toolchain selection is observed on the caller, independently of
            // the source filesystem. Do not relocate executable search roots.
            if matches!(
                argument.flag_or_raw().to_str(),
                Some(
                    "-B" | "--sysroot"
                        | "-isysroot"
                        | "-resource-dir"
                        | "-gcc-toolchain"
                        | "--gcc-toolchain"
                )
            ) && !(self.ast_base == Some(AstCoordinateBase::Sysroot)
                && argument.flag_str() == Some("-isysroot")
                && matches!(argument.get_data(), Some(gcc::ArgData::PreprocessorArgumentPath(path))
                    if self.maps.iter().any(|map| path == Path::new(&map.physical))))
            {
                let original = argument.iter_os_strings().collect::<Vec<_>>();
                ensure!(
                    tokens
                        .iter()
                        .map(OsStr::new)
                        .eq(original.iter().map(OsString::as_os_str)),
                    "source layout overlaps compiler search roots"
                );
            }
            if !matches!(argument, crate::compiler::args::Argument::Raw(_))
                && tokens.len() == 1
                && let Some(mapped) = self.prefix_option(&tokens[0])
            {
                // Physical prefix lengths determine the original precedence,
                // but consecutive identity substitutions in the realized
                // namespace have no relative precedence. Canonicalize just
                // that run; never move across a non-identity substitution
                // or any other argument, including a forwarded operand.
                let identity = mapped.split_once('=').is_some_and(|(_, operands)| {
                    prefix_map_text(self.kind, operands).is_some_and(|(from, to)| from == to)
                });
                if identity {
                    if !elide_generated {
                        identities.push(mapped);
                    }
                } else {
                    identities.sort_unstable();
                    result.append(&mut identities);
                    result.push(mapped);
                }
                continue;
            }
            identities.sort_unstable();
            result.append(&mut identities);
            result.extend(tokens);
        }
        identities.sort_unstable();
        result.append(&mut identities);
        Ok(result)
    }

    pub(in crate::compiler) fn command(&self, command: &mut NativeCommand) -> Result<()> {
        // cc1 forwarding is a separate argument grammar; transform its
        // typed operands without treating arbitrary -D strings as paths.
        let elide_generated = self.generated_maps_are_redundant(command)?;
        let mut result = Vec::new();
        let mut driver = Vec::new();
        let mut iter = command.arguments.iter().peekable();
        while let Some(token) = iter.next() {
            if token != "-Xclang" {
                driver.push(token.clone());
                continue;
            }
            result.extend(self.arguments(&std::mem::take(&mut driver), elide_generated)?);
            let mut forwarded = vec![iter.next().context("missing cc1 operand")?.clone()];
            while iter.peek().is_some_and(|next| *next == "-Xclang") {
                iter.next();
                forwarded.push(iter.next().context("missing cc1 operand")?.clone());
            }
            for token in self.arguments(&forwarded, false)? {
                result.extend(["-Xclang".to_owned(), token]);
            }
        }
        result.extend(self.arguments(&driver, elide_generated)?);
        command.arguments = result;
        for (name, value) in &mut command.env_vars {
            if matches!(
                name.as_str(),
                "CPATH" | "C_INCLUDE_PATH" | "CPLUS_INCLUDE_PATH" | "OBJC_INCLUDE_PATH"
            ) {
                let paths = std::env::split_paths(value.as_str())
                    .map(|path| {
                        self.path(&path)
                            .context("invalid projected environment path")
                            .map(PathBuf::from)
                    })
                    .collect::<Result<Vec<_>>>()?;
                *value = std::env::join_paths(paths)?
                    .into_string()
                    .map_err(|_| anyhow::anyhow!("invalid projected environment"))?;
            }
        }
        Ok(())
    }

    /// The preprocessor cannot evaluate frontend-only filename builtins or
    /// describe emitted debug filenames. Check the caller's explicit map
    /// semantics independently of the compiler's ordinary source stream.
    pub(in crate::compiler) fn filename_contracts_match(
        &self,
        original: &[u8],
        original_args: &[OsString],
        projected: &[String],
        physical_cwd: &Path,
    ) -> bool {
        let observes_builtin = [b"__builtin_FILE".as_slice(), b"__builtin_source_location"]
            .iter()
            .any(|token| memchr::memmem::find(original, token).is_some());
        if !observes_builtin && !self.explicit_prefix_maps {
            return true;
        }
        let before = original_args.iter().map(|arg| arg.as_encoded_bytes());
        let after = projected.iter().map(String::as_bytes);
        let macro_before = prefix_maps(self.kind, before.clone(), PrefixRole::Macro);
        let macro_after = prefix_maps(self.kind, after.clone(), PrefixRole::Macro);
        let debug_before = prefix_maps(self.kind, before, PrefixRole::Debug);
        let debug_after = prefix_maps(self.kind, after, PrefixRole::Debug);
        let check = |name: &[u8], builtin: bool| {
            // Match the exact marker spelling expected by the preprocessing
            // proof, including trailing slashes. Prefix-map matching is
            // lexical, not filesystem path normalization.
            let mapped = self.maps.iter().rev().find_map(|map| {
                name.strip_prefix(map.physical.as_bytes())
                    .map(|suffix| [map.canonical.as_bytes(), suffix].concat())
            });
            let mapped = mapped.as_deref().unwrap_or(name);
            let macro_matches = !builtin || !observes_builtin || {
                if self.generated_file_maps {
                    // Cargo's homogeneous -ffile-prefix-map policy has
                    // known compiler precedence. Shadowed parent maps
                    // do not contribute additional filename values.
                    generated_filename(self.kind, name, &macro_before)
                        == generated_filename(self.kind, mapped, &macro_after)
                } else {
                    let lhs = possible_names(name, &macro_before);
                    let rhs = possible_names(mapped, &macro_after);
                    lhs.len() == 1 && lhs == rhs
                }
            };
            let debug_matches = !self.explicit_prefix_maps || {
                let lhs = matching_names(name, &debug_before);
                let rhs = matching_names(mapped, &debug_after);
                // Unmapped debug coordinates may adopt the canonical
                // execution path; an explicit substitution must survive.
                lhs == rhs && lhs.len() <= 1
            };
            if !macro_matches || !debug_matches {
                log::debug!(
                    "Source filename projection mismatch: {:?} -> {:?}; macro {:?} -> {:?}; debug {:?} -> {:?}",
                    String::from_utf8_lossy(name),
                    String::from_utf8_lossy(mapped),
                    possible_names(name, &macro_before),
                    possible_names(mapped, &macro_after),
                    matching_names(name, &debug_before),
                    matching_names(mapped, &debug_after)
                );
            }
            macro_matches && debug_matches
        };
        // The second GCC preamble marker is a debug working-directory
        // coordinate, not a filename that a frontend builtin can return.
        // A later genuine #line with identical bytes remains a source name.
        let cwd_marker = (self.kind == CCompilerKind::Gcc)
            .then(|| gcc_working_directory_marker(original, physical_cwd))
            .flatten();
        let mut matches = check(physical_cwd.as_os_str().as_encoded_bytes(), false);
        rewrite_linemarkers(original, |name| {
            let builtin = !cwd_marker.is_some_and(|marker| std::ptr::eq(marker, name));
            matches &=
                MarkerName::parse(name).is_some_and(|marker| check(&marker.decoded, builtin));
            None
        });
        matches
    }

    pub(in crate::compiler) fn gcov_delivery(
        &self,
        cwd: &Path,
    ) -> super::super::artifact_relocation::gcov::CoverageDelivery {
        super::super::artifact_relocation::gcov::CoverageDelivery {
            cwd: cwd.to_owned(),
            maps: self
                .maps
                .iter()
                .map(|map| {
                    (
                        map.physical.as_bytes().to_vec(),
                        map.canonical.as_bytes().to_vec(),
                    )
                })
                .collect(),
        }
    }

    /// Preserve source spellings serialized in GCC profile and PCH state.
    /// Prefix maps do not rewrite every line-table filename, notably
    /// diagnostic locations retained by PCH consumers. The preamble cwd
    /// marker is not a source filename.
    pub(in crate::compiler) fn serialized_source_names_match(
        &self,
        bytes: &[u8],
        cwd: &Path,
    ) -> bool {
        let cwd_marker = gcc_working_directory_marker(bytes, cwd);
        let mut unchanged = true;
        rewrite_linemarkers(bytes, |name| {
            if !cwd_marker.is_some_and(|marker| std::ptr::eq(marker, name)) {
                unchanged &= MarkerName::parse(name).is_some_and(|marker| {
                    self.maps.iter().all(|map| {
                        !marker.decoded.starts_with(map.physical.as_bytes())
                            && !marker.decoded.starts_with(map.canonical.as_bytes())
                    })
                });
            }
            None
        });
        unchanged
    }

    fn source_inputs(
        &self,
        paths: &super::super::discovery::DiscoveryPaths,
        additional: &[PathBuf],
    ) -> Result<CompilerInputs> {
        let mut transformer = PathTransformer::new();
        self.configure(&mut transformer);
        let mut inputs = CompilerInputs::new(transformer);
        for directory in &paths.directories {
            inputs.directory(directory)?;
        }
        for file in paths.files.iter().chain(additional) {
            inputs.file(file, None)?;
        }
        Ok(inputs)
    }

    fn probe_mapping(
        &self,
        paths: &super::super::discovery::DiscoveryPaths,
        additional: &[PathBuf],
        physical_cwd: &Path,
    ) -> Result<crate::build_runtime::MappedTree> {
        let mut inputs = self.source_inputs(paths, additional)?;
        inputs.directory(physical_cwd)?;
        verify_file_placements(
            &mut inputs,
            paths
                .files
                .iter()
                .chain(additional)
                .chain(&paths.executed_files)
                .chain(&paths.interpreter_files),
        )?;
        inputs.into_native_mapping()
    }

    /// Qualify the original-source replay using its complete captured
    /// content identity before and after the probe. The actual action must
    /// consume the same tree. This follows the mapped-tree quiescence
    /// contract; content verification is not based on mtimes alone.
    pub(in crate::compiler) fn verify(
        mut self,
        paths: &super::super::discovery::DiscoveryPaths,
        additional: &[PathBuf],
        physical_cwd: &Path,
        command: &NativeCommand,
        (query, expected): (gcc::SourceQuery, &[u8]),
        preparation: &super::super::native::NativePreparation,
    ) -> Result<Self> {
        let _proof_interval = crate::server::activity::TraceInterval::new(
            crate::server::activity::IntervalKind::CProjectionProof,
        );
        let capture = || {
            preparation.prepare_mapping(
                self.source_inputs(paths, additional)?
                    .into_native_mapping()?,
            )
        };
        let before = capture()?;
        let mapping = self.probe_mapping(paths, additional, physical_cwd)?;
        let invocations = query
            .actions()
            .iter()
            .map(|&action| {
                preprocessing_invocation(command, self.kind, action)
                    .map(|invocation| (action, invocation))
            })
            .collect::<Result<Vec<_>>>()?;
        let verify = |mapping: crate::build_runtime::MappedTree,
                      control: &crate::build_runtime::QueryControl<'_>| {
            let scratch = tempfile::tempdir()?;
            let root = scratch.path().join("root");
            std::fs::create_dir(&root)?;
            let plan = mapping.discovery_sandbox(&root)?;
            for (action, invocation) in &invocations {
                let _interval = crate::server::activity::TraceInterval::new(
                    crate::server::activity::IntervalKind::CProjectedPreprocessor,
                );
                let output = plan
                    .discovery_output(Path::new("/usr/bin/bwrap"), invocation, control)
                    .context("projected source frontend query failed")?;
                if *action == "-E" {
                    ensure!(
                        output.stdout == expected,
                        "projected preprocessing changed compiler-observed source"
                    );
                }
            }
            Ok(())
        };
        let verified = super::super::preparation::with_discovery_control(|control| {
            let qualify = || -> Result<TreeId> {
                if let Err(error) = verify(mapping.clone(), control) {
                    log::debug!("projected proof query rejected: {error:#}");
                    return Err(error);
                }
                let after = capture()?.id();
                ensure!(
                    before.id() == after,
                    "projected source tree changed during verification"
                );
                Ok(after)
            };
            #[cfg(all(
                target_env = "gnu",
                any(target_arch = "x86_64", target_arch = "aarch64")
            ))]
            if query == gcc::SourceQuery::Preprocessor
                && let Some(result) = ProjectedProof::reuse(
                    paths,
                    &mapping,
                    preparation,
                    physical_cwd,
                    command,
                    expected,
                    before.id(),
                    control,
                    &qualify,
                )?
            {
                return Ok(result);
            }
            qualify()
        })?;
        self.verified_tree = Some(verified);
        Ok(self)
    }
}

#[cfg(all(
    target_env = "gnu",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
struct ProjectedProof<'a> {
    mapping: &'a crate::build_runtime::MappedTree,
    preparation: &'a super::super::native::NativePreparation,
    physical_cwd: &'a Path,
    witness: &'a crate::build_runtime::discovery::ProbeWitness,
}

#[cfg(all(
    target_env = "gnu",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
#[derive(PartialEq, Eq, serde::Serialize)]
struct ProjectedIdentity {
    tree: TreeId,
    versions: BTreeMap<crate::build_runtime::TreePath, crate::build_runtime::DiscoveryFileIdentity>,
    launcher: crate::build_runtime::ContentId,
}

#[cfg(all(
    target_env = "gnu",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
impl ProjectedProof<'_> {
    fn identity(&self) -> Result<ProjectedIdentity> {
        Ok(ProjectedIdentity {
            versions: self.mapping.discovery_versions()?,
            tree: self.preparation.prepare_mapping(self.mapping.clone())?.id(),
            launcher: projected_launcher_identity(self.preparation, self.physical_cwd)?,
        })
    }

    fn current(
        &self,
        identity: &ProjectedIdentity,
        control: &crate::build_runtime::QueryControl<'_>,
    ) -> bool {
        let validate = || -> Result<()> {
            ensure!(
                self.witness.validate_in(self.physical_cwd, control)?,
                "physical witness changed"
            );
            ensure!(
                &self.identity()? == identity,
                "projected input or launcher identity changed"
            );
            Ok(())
        };
        match validate() {
            Ok(()) => true,
            Err(error) => {
                log::debug!("projected proof revalidation failed: {error:#}");
                false
            }
        }
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "query certificate binds the exact tree, invocation, expected stream and query lifetime"
    )]
    fn reuse(
        paths: &super::super::discovery::DiscoveryPaths,
        mapping: &crate::build_runtime::MappedTree,
        preparation: &super::super::native::NativePreparation,
        physical_cwd: &Path,
        command: &NativeCommand,
        expected: &[u8],
        before: TreeId,
        control: &crate::build_runtime::QueryControl<'_>,
        qualify: &impl Fn() -> Result<TreeId>,
    ) -> Result<Option<TreeId>> {
        use crate::build_runtime::ContentId;
        let Some(witness) = &paths.proof else {
            log::debug!("projected proof unavailable: no physical source certificate");
            return Ok(None);
        };
        let Some(memo) = super::super::preparation::probe_memo() else {
            log::debug!("projected proof unavailable: no scoped memo");
            return Ok(None);
        };
        if !witness.validate_in(physical_cwd, control)? {
            log::debug!("projected proof unavailable: physical source certificate became stale");
            return Ok(None);
        }
        let proof = ProjectedProof {
            mapping,
            preparation,
            physical_cwd,
            witness,
        };
        let identity = match proof.identity() {
            Ok(identity) => identity,
            Err(error) => {
                log::debug!("projected proof unavailable: {error:#}");
                return Ok(None);
            }
        };
        let key = sccache_binary_codec::encoding().digest(
            b"c-projected-preprocessing-proof-v8",
            &(
                before,
                &identity,
                command.address_space,
                &command.executable,
                &command.argv0,
                &command.arguments,
                &command.cwd,
                command
                    .env_vars
                    .iter()
                    .filter(|(name, _)| name != "SOURCE_DATE_EPOCH")
                    .collect::<Vec<_>>(),
                ContentId::of(expected),
            ),
        );
        let key = match key {
            Ok(key) => key,
            Err(error) => {
                log::debug!("projected proof key unavailable: {error:#}");
                return Ok(None);
            }
        };
        let verified = memo.qualify_projection(key, |candidate| {
            if candidate && proof.current(&identity, control) {
                control.check()?;
                log::debug!("projected proof reused {}", ContentId(key).to_hex());
                return Ok((before, true));
            }
            let after = qualify()?;
            let retain = proof.current(&identity, control);
            log::debug!(
                "projected proof qualified {} (previous={candidate}, retained={retain})",
                ContentId(key).to_hex()
            );
            Ok((after, retain))
        })?;
        Ok(Some(verified))
    }
}

/// Qualify the exact sandbox launcher and its selected ELF implementation
/// rather than assuming that a stable bwrap executable means stable code.
/// The actual sandbox command clears the launcher environment.
#[cfg(all(
    target_env = "gnu",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
fn projected_launcher_identity(
    preparation: &super::super::native::NativePreparation,
    cwd: &Path,
) -> Result<crate::build_runtime::ContentId> {
    use crate::build_runtime::{ContentId, FileObservation, FileVersion};
    let launcher = Path::new("/usr/bin/bwrap");
    let mut files = vec![launcher.to_owned()];
    files.extend(super::super::dynamic_dependencies::selected_libraries(
        launcher,
        &[],
        cwd,
    )?);
    let versions = || -> Result<Vec<_>> {
        files
            .iter()
            .map(|path| {
                let metadata = std::fs::metadata(path)?;
                let version = FileVersion::from(&metadata);
                ensure!(
                    metadata.is_file(),
                    "invalid sandbox launcher input {}",
                    path.display()
                );
                FileObservation::capture(path, version, true)?
                    .with_context(|| format!("unsettled sandbox launcher input {}", path.display()))
            })
            .collect()
    };
    let before = versions()?;
    let digests = preparation.installed_file_digests(&files)?;
    ensure!(before == versions()?, "sandbox launcher inputs changed");
    Ok(ContentId(sccache_binary_codec::encoding().digest(
        b"c-projected-launcher-identity-v2",
        &(&files, before, digests),
    )?))
}

fn preprocessing_invocation(
    command: &NativeCommand,
    kind: CCompilerKind,
    action: &str,
) -> Result<crate::build_runtime::sandbox::SandboxInvocation> {
    use crate::build_runtime::sandbox::SandboxInvocation;
    let mut arguments = Vec::new();
    for argument in ArgsIter::new(
        command.arguments.iter().map(OsString::from),
        (gcc::ARGS, clang::ARGS),
    )
    .with_double_dashes()
    {
        let argument = argument?;
        match argument.flag_str() {
            Some("-c") => arguments.push(action.into()),
            Some("-o") => {}
            _ => arguments.extend(argument.iter_os_strings()),
        }
    }
    if kind == CCompilerKind::Clang {
        arguments = clang::metadata_query_options(arguments)?;
    }
    let mut environment: BTreeMap<OsString, OsString> = command
        .env_vars
        .iter()
        .map(|(name, value)| (name.into(), value.into()))
        .collect();
    environment.insert("SOURCE_DATE_EPOCH".into(), "0".into());
    SandboxInvocation::new(
        command.executable.clone().into(),
        arguments,
        Path::new(&command.cwd),
        environment,
        0o022,
    )?
    .with_argv0(command.argv0.clone())
}

/// Qualify inode equivalence against actual normalized input placements.
/// Two spellings containing parent traversals can name the same worker
/// inode. Conversely distinct flattened placements of one caller inode
/// would split its observable identity and cannot be qualified.
fn verify_file_placements<'a>(
    inputs: &mut CompilerInputs,
    paths: impl IntoIterator<Item = &'a PathBuf>,
) -> Result<()> {
    use std::os::unix::fs::MetadataExt as _;
    let mut aliases = BTreeMap::new();
    for path in paths {
        let metadata = std::fs::metadata(path)?;
        let resolved = path.canonicalize()?;
        let placement = PathBuf::from(inputs.observed_file_placement(path)?);
        let mapped = placement != resolved;
        if let Some((previous, previous_mapped)) = aliases.insert(
            (metadata.dev(), metadata.ino()),
            (placement.clone(), mapped),
        ) {
            ensure!(
                !(mapped || previous_mapped) || previous == placement,
                "mapped alias would change source file identity: {} vs {}",
                previous.display(),
                placement.display()
            );
        }
    }
    Ok(())
}

#[derive(Clone, Copy)]
enum PrefixRole {
    Macro,
    Debug,
}

fn prefix_maps<'a>(
    kind: CCompilerKind,
    args: impl Iterator<Item = &'a [u8]>,
    role: PrefixRole,
) -> Vec<(&'a [u8], &'a [u8])> {
    args.filter_map(|arg| {
        let option = match role {
            PrefixRole::Macro => b"-fmacro-prefix-map=".as_slice(),
            PrefixRole::Debug => b"-fdebug-prefix-map=".as_slice(),
        };
        let map = arg
            .strip_prefix(option)
            .or_else(|| arg.strip_prefix(b"-ffile-prefix-map="))?;
        prefix_map_operands(kind, map)
    })
    .collect()
}

/// GCC's file-prefix maps are last-match wins. Clang chooses the longest
/// matching prefix, keeping the first entry for a duplicate prefix. Apply
/// this only to our homogeneous generated file-map policy, not arbitrary
/// mixed caller macro/file/debug options.
fn generated_filename(kind: CCompilerKind, name: &[u8], maps: &[(&[u8], &[u8])]) -> Vec<u8> {
    let matches = maps.iter().rev().filter_map(|(from, to)| {
        name.strip_prefix(*from)
            .map(|suffix| (from.len(), *to, suffix))
    });
    let selected = match kind {
        CCompilerKind::Gcc => matches.into_iter().next(),
        CCompilerKind::Clang => matches.max_by_key(|(length, _, _)| *length),
        _ => None,
    };
    selected.map_or_else(|| name.to_vec(), |(_, to, suffix)| [to, suffix].concat())
}

fn matching_names(name: &[u8], maps: &[(&[u8], &[u8])]) -> std::collections::BTreeSet<Vec<u8>> {
    maps.iter()
        .filter_map(|(from, to)| {
            name.strip_prefix(*from)
                .map(|suffix| [*to, suffix].concat())
        })
        .collect()
}

fn possible_names(name: &[u8], maps: &[(&[u8], &[u8])]) -> std::collections::BTreeSet<Vec<u8>> {
    let mut results = matching_names(name, maps);
    if results.is_empty() {
        results.insert(name.to_vec());
    }
    results
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn relative_source_projection_preserves_sibling_geometry() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let root = temp.path().canonicalize()?;
        let mut commands = Vec::new();
        for checkout in [root.join("first"), root.join("second/deep")] {
            let cwd = checkout.join("pkg/build");
            std::fs::create_dir_all(&cwd)?;
            std::fs::create_dir_all(checkout.join("pkg/src"))?;
            std::fs::create_dir_all(checkout.join("include"))?;
            let physical = cwd.to_str().context("cwd")?.to_owned();
            let paths = NativeSourcePaths {
                kind: CCompilerKind::Gcc,
                language: crate::compiler::Language::C,
                maps: vec![PrefixMap {
                    physical: physical.clone(),
                    canonical: "/__sccache/native/build".into(),
                }],
                debug_only: true,
                explicit_prefix_maps: false,
                ast_base: None,
            };
            let markers = format!(
                "# 1 \"{physical}//\"\n# 1 \"../src/probe.c\"\n# 1 \"../../include/dep.h\" 1\n"
            );
            let projection = ExecutionProjection::new(&paths)
                .with_relative_geometry(
                    &cwd,
                    Path::new("../src/probe.c"),
                    &super::super::super::discovery::DiscoveryPaths::default(),
                    markers.as_bytes(),
                    None,
                )
                .context("missing relative projection")?;
            let mut transformer = PathTransformer::new();
            projection.configure(&mut transformer);
            let worker = transformer.as_dist_abs(&cwd).context("worker cwd")?;
            let source = transformer
                .as_dist_abs(&checkout.join("pkg/src/probe.c"))
                .context("worker source")?;
            let header = transformer
                .as_dist_abs(&checkout.join("include/dep.h"))
                .context("worker header")?;
            assert_eq!(source, "/__sccache/native/relative-tree/pkg/src/probe.c");
            assert_eq!(header, "/__sccache/native/relative-tree/include/dep.h");
            assert_eq!(worker, "/__sccache/native/relative-tree/pkg/build");
            let args =
                projection.arguments(&[format!("-fdebug-prefix-map={physical}=/debug")], false)?;
            assert_eq!(args, [format!("-fdebug-prefix-map={worker}=/debug")]);
            commands.push((
                worker,
                projection.expected_preprocessing(markers.as_bytes()),
            ));
        }
        assert_eq!(commands[0], commands[1]);
        Ok(())
    }

    #[test]
    fn projection_qualifies_equivalent_parent_traversals_not_split_inodes() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let root = temp.path().canonicalize()?;
        std::fs::create_dir(root.join("build"))?;
        std::fs::create_dir(root.join("src"))?;
        std::fs::write(root.join("src/probe.c"), b"int probe;")?;
        let inputs = || {
            let mut transformer = PathTransformer::new();
            transformer.add_replannable_root_mapping(root.clone(), "/project");
            CompilerInputs::new(transformer)
        };
        let direct = root.join("src/probe.c");
        let lexical = root.join("build/../src/probe.c");
        let alias = root.join("src/alias.c");
        verify_file_placements(&mut inputs(), [&direct, &lexical])?;
        std::fs::hard_link(&direct, &alias)?;
        assert!(verify_file_placements(&mut inputs(), [&direct, &alias]).is_err());
        Ok(())
    }

    #[test]
    fn projected_maps_preserve_frontend_filename_contracts_with_equals() -> Result<()> {
        for (kind, source, destination) in [
            (CCompilerKind::Gcc, "/physical/a=b", "/mapped"),
            (CCompilerKind::Clang, "/physical/a", "/mapped=b"),
        ] {
            let paths = NativeSourcePaths {
                kind,
                language: crate::compiler::Language::C,
                debug_only: true,
                explicit_prefix_maps: true,
                ast_base: None,
                maps: vec![PrefixMap {
                    physical: source.into(),
                    canonical: "/canonical".into(),
                }],
            };
            let projection = ExecutionProjection::new(&paths);
            let original = format!("-ffile-prefix-map={source}={destination}");
            let projected = projection.arguments(std::slice::from_ref(&original), false)?;
            assert_eq!(
                projected,
                [format!("-ffile-prefix-map=/canonical={destination}")]
            );
            let marker = format!("# 1 \"{source}/unit.c\"\nconst char *name = __builtin_FILE();\n");
            let args = [OsString::from(original)];
            assert!(projection.filename_contracts_match(
                marker.as_bytes(),
                &args,
                &projected,
                Path::new(source),
            ));
            let wrong = [String::from("-ffile-prefix-map=/canonical=/wrong")];
            assert!(!projection.filename_contracts_match(
                marker.as_bytes(),
                &args,
                &wrong,
                Path::new(source),
            ));
        }
        Ok(())
    }

    #[test]
    fn generated_nested_file_maps_preserve_the_effective_filename() -> Result<()> {
        for kind in [CCompilerKind::Gcc, CCompilerKind::Clang] {
            let paths = NativeSourcePaths {
                kind,
                language: crate::compiler::Language::C,
                debug_only: false,
                explicit_prefix_maps: false,
                ast_base: None,
                maps: vec![
                    PrefixMap {
                        physical: "/physical/target".into(),
                        canonical: "/canonical/target".into(),
                    },
                    PrefixMap {
                        physical: "/physical/target/out".into(),
                        canonical: "/canonical/out".into(),
                    },
                    PrefixMap {
                        physical: "/physical/target/out/probe".into(),
                        canonical: "/canonical/probe".into(),
                    },
                ],
            };
            let projection = ExecutionProjection::new(&paths);
            let original = paths.compiler_options().collect::<Vec<_>>();
            let projected = projection.arguments(
                &original
                    .iter()
                    .map(|arg| arg.to_string_lossy().into_owned())
                    .collect::<Vec<_>>(),
                false,
            )?;
            let marker = b"# 1 \"/physical/target/out/probe/source.c\"\nconst char *name = __builtin_FILE();\n";
            assert!(projection.filename_contracts_match(
                marker,
                &original,
                &projected,
                Path::new("/physical/target/out/probe")
            ));
            let mut wrong = projected;
            wrong.retain(|arg| !arg.starts_with("-ffile-prefix-map=/canonical/probe="));
            wrong.push("-ffile-prefix-map=/canonical/probe=/wrong".into());
            assert!(!projection.filename_contracts_match(
                marker,
                &original,
                &wrong,
                Path::new("/physical/target/out/probe")
            ));
        }
        Ok(())
    }

    #[test]
    fn gcc_working_directory_is_not_a_builtin_source_filename() -> Result<()> {
        let cwd = Path::new("/physical/build");
        let paths = NativeSourcePaths {
            kind: CCompilerKind::Gcc,
            language: crate::compiler::Language::C,
            debug_only: true,
            explicit_prefix_maps: false,
            ast_base: None,
            maps: vec![
                PrefixMap {
                    physical: "/physical/build".into(),
                    canonical: "/canonical/build".into(),
                },
                PrefixMap {
                    physical: "/physical/source".into(),
                    canonical: "/canonical/source".into(),
                },
            ],
        };
        let projection = ExecutionProjection::new(&paths);
        let args = [
            "-fmacro-prefix-map=/physical/source/=",
            "-fdebug-prefix-map=/physical/build=/canonical/build",
            "-fdebug-prefix-map=/physical/source=/canonical/source",
        ];
        let original = args.map(OsString::from);
        let projected = projection.arguments(&args.map(str::to_owned), false)?;
        let ordinary = b"# 0 \"/physical/source/native.c\"\n# 1 \"/physical/build//\"\n# 1 \"/physical/source/native.c\"\nconst char *name = __builtin_FILE();\n";
        assert!(projection.filename_contracts_match(ordinary, &original, &projected, cwd));
        let mut explicit_line = ordinary.to_vec();
        explicit_line.extend_from_slice(
            b"# 1 \"/physical/build//\"\nconst char *other = __builtin_FILE();\n",
        );
        assert!(!projection.filename_contracts_match(&explicit_line, &original, &projected, cwd));
        Ok(())
    }

    #[test]
    fn projected_identity_maps_have_stable_order_without_crossing_real_substitutions() -> Result<()>
    {
        for kind in [CCompilerKind::Gcc, CCompilerKind::Clang] {
            let paths = NativeSourcePaths {
                kind,
                language: crate::compiler::Language::C,
                debug_only: false,
                explicit_prefix_maps: false,
                ast_base: None,
                maps: vec![
                    PrefixMap {
                        physical: "/short".into(),
                        canonical: "/source".into(),
                    },
                    PrefixMap {
                        physical: "/very/long/physical/root".into(),
                        canonical: "/registry".into(),
                    },
                ],
            };
            let projection = ExecutionProjection::new(&paths);
            let source = "-ffile-prefix-map=/short=/source".to_owned();
            let registry = "-ffile-prefix-map=/very/long/physical/root=/registry".to_owned();
            let substitution = "-ffile-prefix-map=/short=/other".to_owned();
            let first = projection.arguments(&[source.clone(), registry.clone()], false)?;
            assert_eq!(
                first,
                projection.arguments(&[registry.clone(), source.clone()], false)?
            );
            assert_eq!(
                projection.arguments(
                    &[source.clone(), substitution.clone(), registry.clone()],
                    false
                )?,
                [
                    "-ffile-prefix-map=/source=/source",
                    "-ffile-prefix-map=/source=/other",
                    "-ffile-prefix-map=/registry=/registry"
                ]
            );
            assert_ne!(
                projection.arguments(
                    &[source.clone(), substitution.clone(), registry.clone()],
                    false
                )?,
                projection.arguments(&[substitution, source.clone(), registry], false)?
            );
            assert_eq!(
                projection.arguments(&["--".into(), source.clone()], false)?,
                ["--".to_owned(), source]
            );
        }
        Ok(())
    }

    #[test]
    fn projected_generated_maps_do_not_key_unused_namespace_aliases() -> Result<()> {
        for kind in [CCompilerKind::Gcc, CCompilerKind::Clang] {
            for debug_only in [false, true] {
                let paths = NativeSourcePaths {
                    kind,
                    language: crate::compiler::Language::Cxx,
                    maps: vec![
                        PrefixMap {
                            physical: "/physical".into(),
                            canonical: "/canonical".into(),
                        },
                        PrefixMap {
                            physical: "/physical-alias".into(),
                            canonical: "/canonical".into(),
                        },
                    ],
                    debug_only,
                    explicit_prefix_maps: false,
                    ast_base: None,
                };
                let original = paths.compiler_options().collect::<Vec<_>>();
                let projection = ExecutionProjection::new(&paths);
                let mut command = NativeCommand {
                    address_space: crate::build_runtime::AddressSpaceLayout::Inherited,
                    executable: "/usr/bin/c++".into(),
                    argv0: None,
                    arguments: ["-g", "-c", "/canonical/probe.cc", "-o", "/out/object.o"]
                        .map(str::to_owned)
                        .into_iter()
                        .chain(
                            original
                                .iter()
                                .map(|arg| arg.to_string_lossy().into_owned()),
                        )
                        .collect(),
                    env_vars: Vec::new(),
                    cwd: "/canonical".into(),
                };
                let mut expected = ["-g", "-c", "/canonical/probe.cc", "-o", "/out/object.o"]
                    .map(str::to_owned)
                    .to_vec();
                if kind == CCompilerKind::Clang {
                    // Exercise the real validation policy injected into
                    // ordinary Clang driver invocations.
                    let validation = [
                        "-fpch-validate-input-files-content",
                        "-Xclang",
                        "-fmodules-validate-system-headers",
                    ]
                    .map(str::to_owned);
                    command.arguments.extend(validation.clone());
                    expected.extend(validation);
                }
                let original_command = command.arguments.clone();
                projection.command(&mut command)?;
                assert_eq!(command.arguments, expected);
                if !debug_only {
                    assert!(projection.filename_contracts_match(
                        b"# 1 \"/physical/probe.cc\"\nconst char *name = __builtin_FILE();\n",
                        &original,
                        &command.arguments,
                        Path::new("/physical"),
                    ));
                }
                if kind == CCompilerKind::Clang {
                    assert_forwarded_maps_retained(&projection, &mut command, &original_command)?;
                }
                // An identity map can suppress a competing user substitution.
                // Recording and forwarded options must also retain the maps.
                for flag in [
                    "-ffile-prefix-map=/physical=/elsewhere",
                    "-fmacro-prefix-map=/physical=/elsewhere",
                    "-fdebug-prefix-map=/physical=/elsewhere",
                    "-grecord-gcc-switches",
                    "-frecord-command-line",
                    "-Wp,-fmacro-prefix-map=/physical=/other",
                    "-fcanon-prefix-map",
                    "-v",
                ] {
                    command.arguments = original_command.clone();
                    command.arguments.push(flag.into());
                    projection.command(&mut command)?;
                    assert!(
                        command
                            .arguments
                            .iter()
                            .any(|arg| arg.ends_with("=/canonical") && arg.contains("prefix-map")),
                        "lost identity map with {flag}"
                    );
                }
            }
        }
        Ok(())
    }

    fn assert_forwarded_maps_retained(
        projection: &ExecutionProjection,
        command: &mut NativeCommand,
        original_command: &[String],
    ) -> Result<()> {
        for forwarded in ["-fmacro-prefix-map=/physical=/elsewhere", "-load"] {
            command.arguments = original_command.to_vec();
            command
                .arguments
                .extend(["-Xclang".into(), forwarded.into()]);
            if forwarded == "-load" {
                command
                    .arguments
                    .extend(["-Xclang".into(), "/plugin.so".into()]);
            }
            projection.command(command)?;
            assert!(command.arguments.iter().any(|arg| {
                arg.starts_with("-ffile-prefix-map=/canonical=")
                    || arg.starts_with("-fdebug-prefix-map=/canonical=")
            }));
        }
        Ok(())
    }

    #[test]
    fn projected_prefix_map_preserves_exact_source_spelling() -> Result<()> {
        let paths = NativeSourcePaths {
            kind: CCompilerKind::Gcc,
            language: crate::compiler::Language::C,
            debug_only: true,
            explicit_prefix_maps: true,
            ast_base: None,
            maps: vec![PrefixMap {
                physical: "/physical/project".into(),
                canonical: "/canonical/worker".into(),
            }],
        };
        let projection = ExecutionProjection::new(&paths);
        let original = [
            "-ffile-prefix-map=/physical/project=/source",
            "-fdebug-prefix-map=/physical/project/=/debug/",
            "-fmacro-prefix-map=/physical/project/file.c=unit.c",
        ]
        .map(OsString::from);
        let projected = projection.arguments(
            &original
                .iter()
                .map(|arg| arg.to_string_lossy().into_owned())
                .collect::<Vec<_>>(),
            false,
        )?;
        assert_eq!(
            projected,
            [
                "-ffile-prefix-map=/canonical/worker=/source",
                "-fdebug-prefix-map=/canonical/worker/=/debug/",
                "-fmacro-prefix-map=/canonical/worker/file.c=unit.c",
            ]
        );
        assert_eq!(
            projection.path(Path::new("/physical/project")).as_deref(),
            Some("/canonical/worker")
        );
        Ok(())
    }
}
