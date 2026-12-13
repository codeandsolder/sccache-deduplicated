//! Compiler-qualified source coordinates for a compound driver action.
use super::{architecture_dependency_queries, external_assembler, gcc_frontend, preprocesses};
use crate::{
    build_runtime::{
        DiscoveryMode, MappedTree, TreeId, TreePath, lexical_path, sandbox::SandboxInvocation,
    },
    compiler::{
        CCompilerKind, Language, NativeCommand,
        args::{ArgsIter, Argument},
        canonical_native::{
            ExecutionProjection, PreprocessedAnalysis, assembly_observes_coordinates,
        },
        clang,
        discovery::DiscoveryPaths,
        gcc,
        native::{
            NativePreparation,
            link_capture::CapturedInvocation,
            link_inputs::{closure::LinkClosure, relocation},
        },
    },
    dist::pkg::NativeToolchain,
};
use anyhow::{Context, Result, ensure};
use std::{
    collections::{BTreeMap, BTreeSet},
    ffi::{OsStr, OsString},
    path::{Path, PathBuf},
};

pub(in crate::compiler::native::link_inputs) struct SourceProbe {
    kind: CCompilerKind,
    queries: Vec<Vec<OsString>>,
    raw_inputs: BTreeSet<PathBuf>,
    modules: Option<ModuleQueries>,
}

#[derive(Clone, Default)]
struct ModuleQueries {
    queries: Vec<(Vec<OsString>, Vec<u8>)>,
    coordinates: BTreeSet<PathBuf>,
    outputs: BTreeSet<PathBuf>,
}

impl ModuleQueries {
    fn projected_parents(&self, root: &Path) -> Result<BTreeSet<TreePath>> {
        let mut parents = BTreeSet::new();
        for output in &self.outputs {
            let parent = lexical_path(output.parent().context("missing CMI parent")?);
            if let Ok(relative) = parent.strip_prefix(root) {
                let logical = Path::new(relocation::LOGICAL_ROOT).join(relative);
                parents.insert(TreePath::new(
                    logical
                        .strip_prefix("/")?
                        .as_os_str()
                        .as_encoded_bytes()
                        .to_vec(),
                )?);
            }
        }
        Ok(parents)
    }
}

fn ordinary_frontend(program: &Path, args: &[OsString]) -> bool {
    if !preprocesses(program, args) {
        return false;
    }
    if gcc_frontend(program) {
        return matches!(
            program.file_name().and_then(OsStr::to_str),
            Some("cc1" | "cc1plus" | "cc1obj" | "cc1objplus")
        ) && !args.iter().any(|arg| arg == "-lang-asm" || arg == "-E");
    }
    args.windows(2).any(|pair| {
        pair[0] == "-x"
            && matches!(
                pair[1].to_str(),
                Some("c" | "c++" | "objective-c" | "objective-c++")
            )
    })
}

fn ast_or_invocation_contract(arg: &OsStr) -> bool {
    let bytes = arg.as_encoded_bytes();
    matches!(
        bytes,
        b"-fmodules"
            | b"-fcxx-modules"
            | b"-fmodules-ts"
            | b"-fimplicit-modules"
            | b"-emit-pch"
            | b"-emit-module"
            | b"-emit-module-interface"
            | b"-emit-header-unit"
            | b"-fcanon-prefix-map"
            | b"-frecord-gcc-switches"
            | b"-grecord-gcc-switches"
            | b"-frecord-command-line"
            | b"-grecord-command-line"
            | b"-gcodeview-command-line"
            | b"-record-command-line"
            | b"-dwarf-debug-flags"
            | b"-include-pch"
    ) || [
        b"-fmodule-file".as_slice(),
        b"-fmodule-map-file",
        b"-fmodule-header",
        b"-fmodule-mapper",
        b"-fmodules-cache-path",
        b"-fmodule-output",
        b"-include-pch",
        b"-fdebug-compilation-dir",
        b"-fcoverage-compilation-dir",
    ]
    .iter()
    .any(|flag| {
        bytes == *flag
            || bytes
                .strip_prefix(*flag)
                .is_some_and(|tail| tail.starts_with(b"="))
    })
}

pub(super) fn module_coordinate_contract(arg: &OsStr) -> bool {
    let bytes = arg.as_encoded_bytes();
    ast_or_invocation_contract(arg)
        && !matches!(bytes, b"-fmodules" | b"-fmodules-ts")
        && !crate::compiler::gcc::module_header_option(bytes)
        && !bytes.starts_with(b"-fmodule-mapper=")
}

impl SourceProbe {
    pub(super) fn new(
        stages: &[(PathBuf, Vec<OsString>)],
        arguments: &[OsString],
        query: &[OsString],
        generated: &BTreeSet<PathBuf>,
        cwd: &Path,
        gcc_driver: bool,
    ) -> Result<Option<Self>> {
        // The frontend must be ordinary source compilation. An assembler
        // consuming the frontend's private output is part of that action;
        // a caller-supplied assembly/IR/AST file has a different contract.
        if !stages
            .iter()
            .any(|(program, args)| ordinary_frontend(program, args))
            || stages.iter().any(|(program, args)| {
                if ordinary_frontend(program, args) {
                    // Clang emits default compilation directory options in
                    // its dry transcript. Only caller-selected overrides
                    // constrain the invocation, checked separately below.
                    args.iter().any(|arg| {
                        ast_or_invocation_contract(arg)
                            && !arg
                                .as_encoded_bytes()
                                .starts_with(b"-fdebug-compilation-dir")
                            && !arg
                                .as_encoded_bytes()
                                .starts_with(b"-fcoverage-compilation-dir")
                    })
                } else {
                    !(external_assembler(program)
                        || args.first().is_some_and(|arg| arg == "-cc1as"))
                        || !args
                            .last()
                            .is_some_and(|source| generated.contains(&cwd.join(source)))
                }
            })
            || arguments.iter().any(|arg| ast_or_invocation_contract(arg))
        {
            return Ok(None);
        }
        let raw_inputs = ArgsIter::new(arguments.iter().cloned(), (gcc::ARGS, clang::ARGS))
            .with_double_dashes()
            .filter_map(|arg| match arg {
                Ok(Argument::Raw(raw)) if Path::new(&raw).is_absolute() => Some(raw),
                _ => None,
            })
            .filter(|raw| {
                stages
                    .iter()
                    .any(|(program, args)| ordinary_frontend(program, args) && args.contains(raw))
            })
            .map(PathBuf::from)
            .collect();
        let kind = if gcc_driver {
            CCompilerKind::Gcc
        } else {
            CCompilerKind::Clang
        };
        let mut preprocess = vec!["-E".into()];
        if gcc_driver {
            // GCC may implicitly select an adjacent .gch. Ordinary -E
            // ignores it; this query makes that AST dependency explicit.
            preprocess.push("-fpch-preprocess".into());
        }
        preprocess.extend_from_slice(query);
        Ok(Some(Self {
            kind,
            queries: architecture_dependency_queries(preprocess)?,
            raw_inputs,
            modules: None,
        }))
    }

    pub(super) fn for_modules(query: Vec<OsString>) -> Self {
        Self {
            kind: CCompilerKind::Gcc,
            queries: vec![query],
            raw_inputs: BTreeSet::new(),
            modules: Some(ModuleQueries::default()),
        }
    }

    pub(super) fn record_module_query(
        &mut self,
        query: Vec<OsString>,
        transcript: Vec<u8>,
        coordinates: BTreeSet<PathBuf>,
        outputs: &BTreeSet<PathBuf>,
    ) {
        if let Some(modules) = &mut self.modules {
            modules.queries.push((query, transcript));
            modules.coordinates.extend(coordinates);
            modules.outputs.extend(outputs.iter().cloned());
        }
    }

    pub(in crate::compiler::native::link_inputs) const fn is_module(&self) -> bool {
        self.modules.is_some()
    }

    pub(in crate::compiler::native::link_inputs) fn observe(
        &self,
        driver: &Path,
        cwd: &Path,
        environment: &BTreeMap<OsString, OsString>,
        generated: &BTreeSet<PathBuf>,
    ) -> Result<(SourceObservation, DiscoveryPaths)> {
        let private = tempfile::Builder::new()
            .prefix("sccache-compound-source-")
            .tempdir()?;
        let mut environment = environment.clone();
        environment.insert("TMPDIR".into(), private.path().as_os_str().to_owned());
        let mut paths = DiscoveryPaths::default();
        let mut queries = Vec::new();
        let mut names = BTreeSet::new();
        let mut parents = 0;
        for query in &self.queries {
            let (output, observed) = DiscoveryPaths::query_native(
                driver,
                query,
                cwd,
                &environment,
                private.path(),
                generated,
                None,
                DiscoveryMode::NormalizeAndObserve,
            )?;
            ensure!(
                output.status.success(),
                "compound source preprocessing failed"
            );
            ensure!(
                self.modules.is_none() || output.stderr.is_empty(),
                "GCC module source observation contains diagnostics"
            );
            ensure!(
                memchr::memmem::find(&output.stdout, b"#pragma GCC pch_preprocess").is_none()
                    && !assembly_observes_coordinates(Language::C, &output.stdout),
                "compound frontend uses opaque source coordinates"
            );
            let markers = ExecutionProjection::source_names(&output.stdout);
            ensure!(
                !markers.is_empty(),
                "compound preprocessing omitted source locations"
            );
            names.extend(markers);
            parents =
                parents.max(PreprocessedAnalysis::new(&output.stdout, None, true).relative_parents);
            paths.files.extend(observed.files);
            paths.opened_files.extend(observed.opened_files);
            paths.directories.extend(observed.directories);
            paths.executed_files.extend(observed.executed_files);
            paths.interpreter_files.extend(observed.interpreter_files);
            queries.push((query.clone(), output.stdout));
        }
        paths.exclude_scratch(private.path());
        let raw_inputs = self.raw_inputs.intersection(&names).cloned().collect();
        Ok((
            SourceObservation {
                kind: self.kind,
                queries,
                absolute_sources: raw_inputs,
                parents,
                modules: self.modules.clone(),
            },
            paths,
        ))
    }
}

pub(in crate::compiler::native::link_inputs) struct SourceObservation {
    kind: CCompilerKind,
    queries: Vec<(Vec<OsString>, Vec<u8>)>,
    pub absolute_sources: BTreeSet<PathBuf>,
    pub parents: usize,
    modules: Option<ModuleQueries>,
}

impl SourceObservation {
    pub const fn is_module(&self) -> bool {
        self.modules.is_some()
    }

    pub fn module_coordinates(&self) -> impl Iterator<Item = &PathBuf> {
        self.modules.iter().flat_map(|modules| &modules.coordinates)
    }
}

pub(in crate::compiler::native::link_inputs) struct ProjectedSource {
    pub arguments: Vec<OsString>,
    pub environment: BTreeMap<OsString, OsString>,
    cwd: PathBuf,
    executable: PathBuf,
    queries: Vec<(Vec<OsString>, Vec<u8>)>,
    module_parents: BTreeSet<TreePath>,
    module: bool,
}

fn projected_command(
    projection: &ExecutionProjection,
    executable: &Path,
    cwd: &Path,
    arguments: &[OsString],
    environment: &BTreeMap<OsString, OsString>,
) -> Result<NativeCommand> {
    let text = |value: &OsStr| -> Result<String> {
        Ok(value
            .to_str()
            .context("non-UTF8 compound projection operand")?
            .to_owned())
    };
    let mut command = NativeCommand {
        address_space: crate::build_runtime::AddressSpaceLayout::Inherited,
        executable: text(executable.as_os_str())?,
        argv0: crate::compiler::invocation_argv0(executable.as_os_str()),
        cwd: text(cwd.as_os_str())?,
        arguments: arguments
            .iter()
            .map(|arg| text(arg))
            .collect::<Result<_>>()?,
        env_vars: environment
            .iter()
            .map(|(key, value)| Ok((text(key)?, text(value)?)))
            .collect::<Result<_>>()?,
    };
    projection.command(&mut command)?;
    Ok(command)
}

impl SourceObservation {
    pub fn project(
        &self,
        executable: &Path,
        capture: &CapturedInvocation,
        environment: &BTreeMap<OsString, OsString>,
        root: &Path,
        closure: &LinkClosure,
    ) -> Result<ProjectedSource> {
        if self.is_module() {
            // Serialized line tables retain literal source names even if
            // a prefix map hides them from __FILE__. Unlike the ordinary
            // object proof, a CMI must preserve every actual source name.
            ensure!(
                self.queries.iter().all(|(_, bytes)| {
                    ExecutionProjection::relative_serialized_names(bytes, &capture.cwd, root)
                }),
                "GCC module contains literal source coordinates"
            );
            // An absolute output can also be emitted verbatim into a Make
            // or structured dependency artifact. Retain its exact action.
            ensure!(!ArgsIter::new(capture.arguments.iter().cloned(), (gcc::ARGS, clang::ARGS))
                .with_double_dashes().any(|arg| arg.is_ok_and(|arg| {
                    matches!(arg.get_data(), Some(gcc::ArgData::Output(path) | gcc::ArgData::DepArgumentPath(path))
                        if path.is_absolute() && path.starts_with(root))
                })), "GCC module contains literal output coordinates");
        }
        let projection = ExecutionProjection::for_compound(
            self.kind,
            root,
            relocation::LOGICAL_ROOT,
            &capture.arguments,
            self.absolute_sources.clone(),
        )
        .context("invalid compound coordinate")?;
        let cwd = Path::new(relocation::LOGICAL_ROOT).join(capture.cwd.strip_prefix(root)?);
        let link_arguments =
            relocation::project_driver_link_operands(&capture.arguments, root, closure)?;
        let command =
            projected_command(&projection, executable, &cwd, &link_arguments, environment)?;
        let root_bytes = root.as_os_str().as_encoded_bytes();
        ensure!(
            !command
                .arguments
                .iter()
                .map(String::as_bytes)
                .chain(command.env_vars.iter().map(|(_, value)| value.as_bytes()))
                .any(|arg| memchr::memmem::find(arg, root_bytes).is_some()),
            "compound invocation retains a literal physical coordinate"
        );
        let mut queries = Vec::new();
        for (query, original) in &self.queries {
            ensure!(
                projection.filename_contracts_match(
                    original,
                    &capture.arguments,
                    &command.arguments,
                    &capture.cwd
                ),
                "compound frontend filename contract differs"
            );
            let query = relocation::project_driver_link_operands(query, root, closure)?;
            let query = projected_command(&projection, executable, &cwd, &query, environment)?;
            queries.push((
                query.arguments.into_iter().map(OsString::from).collect(),
                projection.expected_preprocessing(original),
            ));
        }
        if let Some(modules) = &self.modules {
            // Re-run the actual AST reader against the staged namespace.
            // Unlike preprocessing, this exercises mapper lookup and CMI
            // deserialization and verifies the compiler-selected outputs.
            for (query, expected) in &modules.queries {
                let query = projected_command(&projection, executable, &cwd, query, environment)?;
                queries.push((
                    query.arguments.into_iter().map(OsString::from).collect(),
                    expected.clone(),
                ));
            }
        }
        Ok(ProjectedSource {
            arguments: command.arguments.into_iter().map(OsString::from).collect(),
            environment: command
                .env_vars
                .into_iter()
                .map(|(name, value)| (name.into(), value.into()))
                .collect(),
            cwd,
            executable: executable.to_owned(),
            queries,
            module_parents: self
                .modules
                .as_ref()
                .map(|modules| modules.projected_parents(root))
                .transpose()?
                .unwrap_or_default(),
            module: self.is_module(),
        })
    }
}

impl ProjectedSource {
    /// A projected producer uses a stable repository topology. Both the
    /// original frontend and actual AST reader must qualify this inventory.
    pub fn prepare_generated_parents(&self, inputs: &mut MappedTree) -> Result<()> {
        for path in &self.module_parents {
            inputs.add_directory(path.clone())?;
        }
        Ok(())
    }

    /// Qualify the exact inventories which will enter native admission.
    /// The caller rechecks both identities during actual dispatch.
    pub fn verify(
        &self,
        inputs: &MappedTree,
        tools: &NativeToolchain,
        native: &NativePreparation,
    ) -> Result<(TreeId, TreeId)> {
        let capture = || -> Result<(TreeId, TreeId)> {
            Ok((
                native.prepare_mapping(inputs.clone())?.id(),
                native
                    .prepare_toolchain_mapping(tools.mapping.clone())?
                    .id(),
            ))
        };
        let before = capture()?;
        let scratch = tempfile::tempdir()?;
        let root = scratch.path().join("root");
        std::fs::create_dir(&root)?;
        let plan = tools
            .mapping
            .clone()
            .union_for_discovery(inputs.clone())?
            .discovery_sandbox(&root)?;
        for (arguments, expected) in &self.queries {
            let invocation = SandboxInvocation::new(
                self.executable.as_os_str().to_owned(),
                arguments.clone(),
                &self.cwd,
                self.environment
                    .iter()
                    .map(|(key, value)| (key.clone(), value.clone())),
                0o022,
            )?
            .with_argv0(crate::compiler::invocation_argv0(
                self.executable.as_os_str(),
            ))?;
            let result = crate::compiler::preparation::with_discovery_control(|control| {
                plan.discovery_output(Path::new("/usr/bin/bwrap"), &invocation, control)
            })?;
            ensure!(
                result.stdout == *expected && (!self.module || result.stderr.is_empty()),
                "projected compound frontend observation differs"
            );
        }
        ensure!(
            before == capture()?,
            "compound inputs changed during source qualification"
        );
        Ok(before)
    }
}
