//! Plan C/C++ driver link invocations using the same dependency resolver as
//! Rust's native link stage. The driver dry run is discovery, never linking.

pub(in crate::compiler) use super::link_inputs::auxiliary::requires_driver as requires_auxiliary_driver;
use super::{
    CompilerPackagingPolicy,
    link_capture::CapturedInvocation,
    link_inputs::{DirectDriverPlan, LinkInputs},
};
use crate::{
    build_runtime::MappedTree,
    cache::FileObjectSource,
    compiler::{
        CCompileCommand, CCompilerKind, CacheControl, Cacheable, ColorMode, Compilation,
        CompileTransport, CompilerHasher, DistPackagers, GenerateCompileCommandsResult,
        GenerateHashKeyContext, HashResult, Language, SingleCompileCommand,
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
    path::{Path, PathBuf},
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
        cwd: &Path,
        kind: CCompilerKind,
    ) -> Self {
        use crate::compiler::{
            args::{ArgsIter, Argument},
            clang,
            gcc::{self, ArgData},
        };
        // The driver executes these same expanded tokens. Response file
        // names, quoting, whitespace and nesting are transport syntax,
        // not an additional compiler dependency or cache-key input.
        let arguments = gcc::ExpandIncludeFile::new(cwd, arguments).collect::<Vec<_>>();
        let requires_stdin = ArgsIter::new(
            arguments.iter().cloned(),
            (&gcc::ARGS[..], &clang::ARGS[..]),
        )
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
    fresh: bool,
    links: bool,
    relative_root: Option<PathBuf>,
    stdin: Option<Arc<[u8]>>,
}

struct LinkToolchain(pkg::NativeToolchain);
impl pkg::ToolchainPackager for LinkToolchain {
    fn native_mapping(self: Box<Self>, _: pkg::ToolchainScope) -> Result<pkg::NativeToolchain> {
        Ok(self.0)
    }
}
struct LinkInputTree(MappedTree);
impl pkg::InputsPackager for LinkInputTree {
    fn native_mapping(self: Box<Self>) -> Result<pkg::NativeInputPlan> {
        Ok(pkg::NativeInputPlan {
            mapping: self.0,
            codegen_only: BTreeSet::new(),
            source_prefix_maps: None,
        })
    }
}

impl LinkCompilation {
    fn discover(
        executable: PathBuf,
        arguments: Vec<OsString>,
        cwd: PathBuf,
        environment: Vec<(OsString, OsString)>,
        stdin: Option<Arc<[u8]>>,
        kind: CCompilerKind,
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
            arguments.clone(),
            0,
        );
        let capture = CapturedInvocation {
            arguments: arguments.clone(),
            cwd: cwd.clone(),
            environment: environment.iter().cloned().collect(),
            responses: BTreeMap::new(),
            existing_paths: BTreeSet::new(),
        };
        let DirectDriverPlan {
            tools,
            inputs,
            outputs,
            links,
            relative_root,
            preserve_environment,
        } = inputs.prepare_direct(&capture, stdin.as_deref())?;
        let environment = super::super::c_driver_environment::link_environment(
            &arguments,
            environment,
            preserve_environment,
        );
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
        Ok(Self {
            executable,
            arguments,
            cwd,
            environment,
            tools,
            inputs,
            outputs: files,
            generated_dirs: outputs.generated_dirs,
            append_files,
            fresh: outputs.fresh,
            links,
            relative_root,
            stdin,
        })
    }
}

#[async_trait]
impl<T: CommandCreatorSync> CompilerHasher<T> for LinkHasher {
    async fn generate_hash_key(
        &mut self,
        context: GenerateHashKeyContext<'_, T>,
    ) -> Result<HashResult<T>> {
        ensure!(
            context.native.is_some(),
            "native scheduler is required for linking"
        );
        let executable = self.executable.clone();
        let arguments = self.arguments.clone();
        let stdin = self.stdin.clone();
        let kind = self.kind;
        let compilation = context
            .pool
            .spawn_blocking(move || {
                LinkCompilation::discover(
                    executable,
                    arguments,
                    context.cwd,
                    context.env_vars,
                    stdin,
                    kind,
                )
            })
            .await??;
        let cache_control =
            if compilation.fresh && context.cache_control != CacheControl::ForceNoCache {
                CacheControl::ForceRecache
            } else {
                context.cache_control
            };
        Ok(HashResult {
            // The final ExecutionSpec is authoritative; link input bytes,
            // argv, environment and output paths participate in its exact key.
            key: String::new(),
            compilation: Box::new(compilation),
            weak_toolchain_key: String::new(),
            cache_control,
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

impl<T: CommandCreatorSync> Compilation<T> for LinkCompilation {
    fn native_append_files(&self) -> BTreeSet<PathBuf> {
        self.append_files.clone()
    }

    fn native_generated_file_directories(&self) -> Vec<PathBuf> {
        self.generated_dirs.iter().cloned().collect()
    }

    fn native_stdin(&self) -> Option<Arc<[u8]>> {
        self.stdin.clone()
    }

    fn native_packaging_policy(&self) -> CompilerPackagingPolicy {
        if self.links {
            CompilerPackagingPolicy::Link
        } else {
            CompilerPackagingPolicy::CDriverCompile
        }
    }
    fn generate_compile_commands(
        &self,
        paths: &mut dist::PathTransformer,
        _: CompileTransport,
    ) -> GenerateCompileCommandsResult<T> {
        if let Some(root) = &self.relative_root {
            paths.add_root_mapping(root.clone(), super::link_inputs::relocation::LOGICAL_ROOT);
        }
        let remote = dist::CompileCommand {
            umask: crate::util::current_umask(),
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
                    Ok((key, value))
                })
                .collect::<Result<_>>()?,
        };
        Ok((
            CCompileCommand::boxed(SingleCompileCommand {
                executable: self.executable.clone(),
                arguments: self.arguments.clone(),
                cwd: self.cwd.clone(),
                env_vars: self.environment.clone(),
            }),
            Some(remote),
            Cacheable::Yes,
        ))
    }
    fn into_dist_packagers(self: Box<Self>, _: dist::PathTransformer) -> Result<DistPackagers> {
        let Self { tools, inputs, .. } = *self;
        Ok((
            Box::new(LinkInputTree(inputs)),
            Box::new(LinkToolchain(tools)),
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
        let hasher = |arguments: &[&str]| {
            LinkHasher::new(
                PathBuf::from("/usr/bin/gcc"),
                &arguments.iter().map(OsString::from).collect::<Vec<_>>(),
                false,
                root.path(),
                CCompilerKind::Gcc,
            )
        };
        let inline = hasher(&["-x", "c", "-", "-o", "program"]);
        let first = hasher(&["@first.rsp"]);
        let second = hasher(&["@second.rsp"]);
        assert_eq!(inline.arguments, first.arguments);
        assert_eq!(inline.arguments, second.arguments);
        assert!(first.requires_stdin && second.requires_stdin);
        Ok(())
    }
}
