//! Plan C/C++ driver link invocations using the same dependency resolver as
//! Rust's native link stage. The driver dry run is discovery, never linking.

pub(in crate::compiler) use super::link_inputs::auxiliary::requires_driver as requires_auxiliary_driver;
use super::{
    link_capture::CapturedInvocation,
    link_inputs::{DirectDriverPlan, DirectDriverReplay, LinkInputs},
};
use crate::{
    build_runtime::MappedTree,
    compiler::FileObjectSource,
    compiler::{
        CCompilerKind, ColorMode, Compilation, CompilerHasher, GenerateHashKeyContext, HashResult,
        Language, NativePackaging,
    },
    dist::{self, pkg},
    mock_command::CommandCreatorSync,
};
use anyhow::{Context, Result, ensure};
use async_trait::async_trait;
use std::{
    borrow::Cow,
    collections::{BTreeMap, BTreeSet},
    ffi::OsString,
    path::PathBuf,
    sync::Arc,
};

#[derive(Debug, Clone)]
pub struct LinkHasher {
    executable: PathBuf,
    arguments: Vec<OsString>,
    plusplus: bool,
    kind: CCompilerKind,
    requires_stdin: bool,
    stdin: Option<Arc<[u8]>>,
}

impl LinkHasher {
    pub(crate) fn new(
        executable: PathBuf,
        arguments: &[OsString],
        plusplus: bool,
        kind: CCompilerKind,
    ) -> Self {
        use crate::compiler::{
            args::{ArgsIter, Argument},
            clang,
            gcc::{self, ArgData},
        };
        // The caller already captured the effective driver argv. Response
        // syntax is transport, not a separate action input.
        let arguments = arguments.to_vec();
        let requires_stdin = ArgsIter::new(arguments.iter().cloned(), (gcc::ARGS, clang::ARGS))
            .with_double_dashes()
            .any(|arg| {
                arg.is_ok_and(|arg| {
                    matches!(arg.get_data(), Some(ArgData::StdinInput))
                        || matches!(arg, Argument::Raw(ref path) if path == "-")
                })
            });
        Self {
            executable,
            arguments,
            plusplus,
            kind,
            requires_stdin,
            stdin: None,
        }
    }
}

#[derive(Clone)]
struct LinkCompilation {
    executable: PathBuf,
    arguments: Vec<OsString>,
    cwd: PathBuf,
    environment: Vec<(OsString, OsString)>,
    tools: pkg::NativeToolchain,
    inputs: MappedTree,
    outputs: Vec<FileObjectSource>,
    generated_dirs: BTreeSet<PathBuf>,
    append_files: BTreeSet<PathBuf>,
    create_parent_files: BTreeSet<PathBuf>,
    fresh: bool,
    links: bool,
    relative_root: Option<PathBuf>,
    independent_output: bool,
    coordinate_replay: Option<DirectDriverReplay>,
    stdin: Option<Arc<[u8]>>,
}

impl LinkCompilation {
    fn discover(
        executable: PathBuf,
        arguments: Vec<OsString>,
        cwd: PathBuf,
        environment: Vec<(OsString, OsString)>,
        stdin: Option<Arc<[u8]>>,
        kind: CCompilerKind,
        native: &super::NativePreparation,
    ) -> Result<Self> {
        ensure!(
            !arguments.iter().any(|argument| {
                argument
                    .as_encoded_bytes()
                    .strip_prefix(b"@")
                    .is_some_and(|name| !name.is_empty())
            }),
            "unresolved compiler response file"
        );
        // Preserve the driver's search environment. In particular library
        // lookup and embedded runpaths can depend on the caller's variables.
        // Never allow an ambient loader injection to alter tool identity.
        ensure!(
            !environment.iter().any(|(name, value)| matches!(
                name.to_str(),
                Some("LD_PRELOAD" | "LD_AUDIT")
            ) && !value.is_empty()),
            "link driver loader injection is not a declared toolchain input"
        );
        // A direct driver action (multiple phases, assembly, linking) uses
        // the same macro spelling policy as a staged compilation. Keep
        // arbitrary extension/wrapper argv and override semantics intact.
        let arguments = if matches!(kind, CCompilerKind::Gcc | CCompilerKind::Clang)
            && !super::super::c_driver_environment::opaque_driver_extension(&arguments)
            && super::super::c::validate_automatic_c_toolchain(&executable, &environment).is_ok()
            && !environment
                .iter()
                .any(|(name, value)| name == "CCC_OVERRIDE_OPTIONS" && !value.is_empty())
        {
            super::super::gcc::canonical_macro_options(&arguments)?
        } else {
            arguments
        };
        let environment =
            super::super::c_driver_environment::link_environment(&arguments, environment, true);
        let arguments = super::super::c::lower_direct_native_target(
            &executable,
            arguments,
            &cwd,
            &environment,
            kind,
        )?;
        let transformer = dist::PathTransformer::new();
        let inputs = LinkInputs::new(
            executable.clone(),
            cwd.clone(),
            environment.clone(),
            &transformer,
        );
        let capture = CapturedInvocation {
            arguments,
            cwd: cwd.clone(),
            environment: environment.iter().cloned().collect(),
            responses: BTreeMap::new(),
            live: None,
            existing_paths: BTreeMap::new(),
        };
        let (
            DirectDriverPlan {
                tools,
                inputs,
                outputs,
                links,
                relative_root,
                independent_output_arguments,
                coordinate_replay,
                environment,
                ..
            },
            arguments,
        ) = inputs.prepare_direct(&capture, stdin.as_deref(), native)?;
        let append_files = outputs
            .files
            .iter()
            .filter(|(_, file)| file.append)
            .map(|(path, _)| path.clone())
            .collect();
        let files = outputs
            .files
            .into_iter()
            .enumerate()
            .map(|(index, (path, file))| FileObjectSource {
                key: format!("link-{index}"),
                path,
                optional: !file.required,
            })
            .collect();
        let independent_output = independent_output_arguments.is_some();
        let arguments = independent_output_arguments.unwrap_or(arguments);
        Ok(Self {
            executable,
            arguments,
            cwd,
            environment: environment.into_iter().collect(),
            tools,
            inputs,
            outputs: files,
            generated_dirs: outputs.generated_dirs,
            create_parent_files: outputs.create_parent_files,
            append_files,
            fresh: outputs.fresh,
            links,
            relative_root,
            independent_output,
            coordinate_replay,
            stdin,
        })
    }
}

#[async_trait]
impl<T: CommandCreatorSync> CompilerHasher<T> for LinkHasher {
    async fn generate_hash_key(
        &mut self,
        context: GenerateHashKeyContext<'_, T>,
    ) -> Result<HashResult> {
        #[cfg(not(test))]
        let crate::compiler::DiscoveryIntent::Native(native) = context.intent;
        #[cfg(test)]
        let crate::compiler::DiscoveryIntent::Native(native) = context.intent else {
            anyhow::bail!("native scheduler is required for linking");
        };
        let executable = self.executable.clone();
        let arguments = self.arguments.clone();
        let stdin = self.stdin.clone();
        let kind = self.kind;
        let compilation = crate::compiler::preparation::blocking(context.pool, move || {
            LinkCompilation::discover(
                executable,
                arguments,
                context.cwd,
                context.env_vars,
                stdin,
                kind,
                &native,
            )
        })
        .await??;
        Ok(HashResult {
            // The final ExecutionSpec is authoritative; link input bytes,
            // argv, environment and output paths participate in its exact key.
            key: crate::build_runtime::ContentId::of(b"native-direct-link-v1"),
            compilation: Box::new(compilation),
        })
    }

    fn requires_stdin(&self) -> bool {
        self.requires_stdin
    }

    fn set_stdin(&mut self, input: Option<Vec<u8>>) -> Result<()> {
        ensure!(
            input.is_some() == self.requires_stdin,
            "missing or unexpected driver stdin"
        );
        self.stdin = input.map(Arc::from);
        Ok(())
    }

    fn color_mode(&self) -> ColorMode {
        ColorMode::Auto
    }
    fn output_pretty(&self) -> Cow<'_, str> {
        Cow::Borrowed("native link")
    }
    fn box_clone(&self) -> Box<dyn CompilerHasher<T>> {
        Box::new(self.clone())
    }
    fn language(&self) -> Language {
        if self.plusplus {
            Language::Cxx
        } else {
            Language::C
        }
    }
}

impl Compilation for LinkCompilation {
    fn native_exact_replay(
        &self,
    ) -> Option<(
        Box<dyn Compilation>,
        Option<crate::build_runtime::ContentId>,
    )> {
        let original = self.coordinate_replay.as_ref()?;
        let mut replay = self.clone();
        replay.inputs = original.inputs.clone();
        replay.arguments.clone_from(&original.arguments);
        replay.environment = original
            .environment
            .iter()
            .map(|(key, value)| (key.clone(), value.clone()))
            .collect();
        replay.relative_root = None;
        replay.independent_output = false;
        replay.coordinate_replay = None;
        Some((Box::new(replay), None))
    }

    fn native_relocatable_output(&self) -> bool {
        self.independent_output
    }

    fn native_requires_refresh(&self) -> bool {
        self.fresh
    }

    fn native_append_files(&self) -> BTreeSet<PathBuf> {
        self.append_files.clone()
    }

    fn native_create_parent_files(&self) -> BTreeSet<PathBuf> {
        self.create_parent_files.clone()
    }

    fn native_generated_file_directories(&self) -> Vec<PathBuf> {
        self.generated_dirs.iter().cloned().collect()
    }

    fn native_stdin(&self) -> Option<Arc<[u8]>> {
        self.stdin.clone()
    }

    fn generate_native_command(
        &self,
        paths: &mut dist::PathTransformer,
    ) -> Result<crate::compiler::NativeCommand> {
        if let Some(root) = &self.relative_root {
            if self.coordinate_replay.is_some() {
                paths.add_replannable_root_mapping(
                    root.clone(),
                    super::link_inputs::relocation::LOGICAL_ROOT,
                );
            } else {
                paths.add_root_mapping(root.clone(), super::link_inputs::relocation::LOGICAL_ROOT);
            }
        }
        Ok(crate::compiler::NativeCommand {
            address_space: crate::build_runtime::AddressSpaceLayout::Inherited,
            argv0: crate::compiler::invocation_argv0(self.executable.as_os_str()),
            executable: paths
                .as_dist_abs(&self.executable)
                .context("link driver path")?,
            cwd: paths
                .as_dist_abs(&self.cwd)
                .context("link working directory")?,
            arguments: self
                .arguments
                .iter()
                .map(|arg| {
                    arg.clone()
                        .into_string()
                        .map_err(|_| anyhow::anyhow!("non-UTF8 link argument"))
                })
                .collect::<Result<_>>()?,
            env_vars: self
                .environment
                .iter()
                .map(|(key, value)| {
                    let key = key
                        .clone()
                        .into_string()
                        .map_err(|_| anyhow::anyhow!("non-UTF8 environment name"))?;
                    let value = value
                        .clone()
                        .into_string()
                        .map_err(|_| anyhow::anyhow!("non-UTF8 environment value"))?;
                    let value = if key == "TMPDIR" && value == "/tmp" {
                        super::runtime_dependencies::TEMP_DIRECTORY.to_owned()
                    } else {
                        value
                    };
                    Ok((key, value))
                })
                .collect::<Result<_>>()?,
        })
    }
    fn into_native_packaging(self: Box<Self>, _: dist::PathTransformer) -> Result<NativePackaging> {
        use crate::compiler::packaging::DirectDriverStage;
        let Self {
            tools,
            inputs,
            links,
            coordinate_replay,
            ..
        } = *self;
        let stage = if links {
            DirectDriverStage::Link
        } else {
            DirectDriverStage::Compile
        };
        Ok(NativePackaging::direct_driver(
            inputs,
            tools,
            stage,
            coordinate_replay.and_then(|replay| replay.verified),
        ))
    }
    fn outputs(&self) -> Box<dyn Iterator<Item = FileObjectSource> + '_> {
        Box::new(self.outputs.iter().cloned())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn direct_driver_response_syntax_is_not_an_input() -> Result<()> {
        let root = tempfile::tempdir()?;
        std::fs::write(root.path().join("first.rsp"), b"-x c - -o 'program'")?;
        std::fs::write(root.path().join("nested.rsp"), b"-x c -")?;
        std::fs::write(
            root.path().join("second.rsp"),
            b"@nested.rsp\n-o \"program\"",
        )?;
        let hasher = |arguments: &[&str]| -> Result<LinkHasher> {
            use crate::compiler::response_files::{Dialect, expand_driver_arguments};
            let args = arguments.iter().map(OsString::from).collect::<Vec<_>>();
            let expanded = expand_driver_arguments(&args, root.path(), Dialect::GccPosix)?;
            Ok(LinkHasher::new(
                PathBuf::from("/usr/bin/gcc"),
                &expanded,
                false,
                CCompilerKind::Gcc,
            ))
        };
        let inline = hasher(&["-x", "c", "-", "-o", "program"])?;
        let first = hasher(&["@first.rsp"])?;
        let second = hasher(&["@second.rsp"])?;
        std::fs::write(
            root.path().join("first.rsp"),
            b"-x c different.c -o changed",
        )?;
        assert_eq!(inline.arguments, first.arguments);
        assert_eq!(inline.arguments, second.arguments);
        assert!(first.requires_stdin && second.requires_stdin);
        Ok(())
    }
}
