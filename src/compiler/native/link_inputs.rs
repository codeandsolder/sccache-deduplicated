//! Discover native linker dependencies separately from codegen. All
//! discovered paths are represented in the immutable task input tree.
use std::{
    collections::{BTreeMap, BTreeSet},
    ffi::{OsStr, OsString},
    path::{Path, PathBuf},
    process::Command,
};

use anyhow::{Context, Result, ensure};
pub(super) mod auxiliary;
mod closure;
pub(super) mod compile;
mod driver;
mod elf;
pub(super) mod relocation;

use crate::{
    build_runtime::{MappedTree, PreparedTree, SourceDigestCache},
    dist::{PathTransformer, pkg},
};

fn selected_linker<'a>(
    options: &'a super::super::rust::NativeLinkDiscovery,
    spec: &'a serde_json::Value,
) -> Result<(&'a OsStr, &'a str)> {
    let flavor = options
        .flavor
        .as_deref()
        .or_else(|| {
            spec.get("linker-flavor")
                .and_then(serde_json::Value::as_str)
        })
        .context("target does not declare linker flavor")?;
    let name = options
        .linker
        .as_deref()
        .or_else(|| {
            spec.get("linker")
                .and_then(serde_json::Value::as_str)
                .map(OsStr::new)
        })
        .unwrap_or_else(|| {
            if flavor.ends_with("-cc") {
                OsStr::new("cc")
            } else if flavor.contains("lld") || flavor.starts_with("wasm") {
                OsStr::new("rust-lld")
            } else {
                OsStr::new("ld")
            }
        });
    Ok((name, flavor))
}

pub(super) struct DirectDriverPlan {
    pub tools: pkg::NativeToolchain,
    pub inputs: MappedTree,
    pub outputs: auxiliary::AuxiliaryOutputs,
    pub links: bool,
    pub relative_root: Option<PathBuf>,
    pub preserve_environment: bool,
}

pub(super) struct LinkInputs {
    compiler: PathBuf,
    cwd: PathBuf,
    environment: Vec<(OsString, OsString)>,
    transformer: PathTransformer,
    arguments: Vec<OsString>,
    linker_alias: Option<OsString>,
    external_linkers: usize,
}

fn combined_driver_outputs(
    mut auxiliary: auxiliary::AuxiliaryOutputs,
    link_outputs: BTreeSet<PathBuf>,
    compile_outputs: BTreeSet<PathBuf>,
) -> auxiliary::AuxiliaryOutputs {
    for path in link_outputs.into_iter().chain(compile_outputs) {
        auxiliary.file(path, true);
    }
    auxiliary
}

impl LinkInputs {
    pub(super) fn new(
        compiler: PathBuf,
        cwd: PathBuf,
        environment: Vec<(OsString, OsString)>,
        transformer: &PathTransformer,
        arguments: Vec<OsString>,
        external_linkers: usize,
    ) -> Self {
        let mut mapping = PathTransformer::new();
        for (physical, logical) in transformer.path_mappings() {
            mapping.add_root_mapping(physical, &logical);
        }
        Self {
            compiler,
            cwd,
            environment,
            transformer: mapping,
            arguments,
            linker_alias: None,
            external_linkers,
        }
    }

    /// Reconstruct the caller's linker search environment only for link
    /// actions. Codegen intentionally uses the compiler's own tool directory.
    /// Search directories are not mounted: the capture resolves individual
    /// tools and libraries and their exact immutable contents.
    pub(super) fn configure_link_search(
        &self,
        command: &mut crate::build_runtime::CommandSpec,
    ) -> Result<()> {
        use std::os::unix::ffi::OsStrExt;
        let mut mapping = PathTransformer::new();
        for (physical, logical) in self.transformer.path_mappings() {
            mapping.add_root_mapping(physical, &logical);
        }
        for name in [
            "PATH",
            "COMPILER_PATH",
            "LIBRARY_PATH",
            "LD_LIBRARY_PATH",
            "LD_RUN_PATH",
            "GCC_EXEC_PREFIX",
        ] {
            let Some((_, value)) = self.environment.iter().rev().find(|(key, _)| key == name)
            else {
                if name == "PATH" {
                    // Linux execvp uses this search path when PATH is absent.
                    command
                        .environment
                        .insert(b"PATH".to_vec(), b"/bin:/usr/bin".to_vec());
                }
                continue;
            };
            let paths = std::env::split_paths(value)
                .map(|path| {
                    if path.is_absolute() {
                        Ok(PathBuf::from(
                            mapping
                                .as_dist_abs(&path)
                                .context("link search path has no native mapping")?,
                        ))
                    } else {
                        Ok(path)
                    }
                })
                .collect::<Result<Vec<_>>>()?;
            let logical = std::env::join_paths(paths)?;
            command
                .environment
                .insert(name.as_bytes().to_vec(), logical.as_bytes().to_vec());
        }
        if let Some(argument) = &self.linker_alias {
            let position = command
                .arguments
                .iter()
                .position(|arg| arg == b"--")
                .unwrap_or(command.arguments.len());
            command
                .arguments
                .insert(position, argument.as_bytes().to_vec());
        }
        Ok(())
    }

    fn query(&self, executable: &Path, args: &[&OsStr]) -> Result<String> {
        let output = Command::new(executable)
            .args(args)
            .current_dir(&self.cwd)
            .env_clear()
            .envs(self.environment.iter().cloned())
            .output()
            .with_context(|| format!("query linker toolchain {}", executable.display()))?;
        ensure!(
            output.status.success(),
            "linker toolchain query failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        Ok(String::from_utf8(output.stdout)?)
    }

    fn physical(&self, logical: &Path) -> Result<PathBuf> {
        if logical.is_absolute() {
            Ok(self
                .transformer
                .to_local(logical.to_str().context("non-UTF8 logical linker input")?)?)
        } else {
            Ok(self.cwd.join(logical))
        }
    }

    fn target_spec(&self) -> Result<(super::super::rust::NativeLinkDiscovery, serde_json::Value)> {
        let options = super::super::rust::native_link_discovery(&self.arguments)?;
        let mut query = vec![
            OsString::from("-Z"),
            OsString::from("unstable-options"),
            OsString::from("--print"),
            OsString::from("target-spec-json"),
        ];
        if let Some(target) = &options.target {
            query.push("--target".into());
            let target = Path::new(target);
            query.push(if target.extension().is_some_and(|ext| ext == "json") {
                self.physical(target)?.into_os_string()
            } else {
                target.as_os_str().to_owned()
            });
        }
        let spec: serde_json::Value = serde_json::from_str(&self.query(
            &self.compiler,
            &query.iter().map(OsString::as_os_str).collect::<Vec<_>>(),
        )?)?;
        Ok((options, spec))
    }

    pub(super) fn resolve_aliases(
        &mut self,
        aliases: &crate::config::CompilerAliases,
    ) -> Result<()> {
        if aliases.0.is_empty() || self.external_linkers == 0 {
            return Ok(());
        }
        let (options, spec) = self.target_spec()?;
        let (name, _) = selected_linker(&options, &spec)?;
        let path = Path::new(name);
        let selected = if path.is_absolute() {
            self.physical(path)?
        } else if path.components().count() > 1 {
            self.cwd.join(path)
        } else {
            let path_env = self
                .environment
                .iter()
                .rev()
                .find(|(key, _)| key == "PATH")
                .map(|(_, value)| value);
            let Ok(path) = which::which_in(path, path_env, &self.cwd) else {
                // A rustc-private linker can be found through the sysroot
                // rather than PATH. It cannot be one of the PATH aliases.
                return Ok(());
            };
            path
        };
        let resolved = aliases.resolve(selected.clone())?;
        if selected != resolved {
            let logical = self
                .transformer
                .as_dist_abs(&resolved)
                .context("resolved linker has no native mapping")?;
            let mut argument = OsString::from("-Clinker=");
            argument.push(logical);
            let position = self
                .arguments
                .iter()
                .position(|arg| arg == "--")
                .unwrap_or(self.arguments.len());
            self.arguments.insert(position, argument.clone());
            self.linker_alias = Some(argument);
        }
        Ok(())
    }

    pub(super) fn relay(&self) -> Result<Option<(OsString, usize)>> {
        if self.external_linkers == 0 {
            return Ok(None);
        }
        let (options, spec) = self.target_spec()?;
        let (name, _) = selected_linker(&options, &spec)?;
        Ok(Some((
            Path::new(name)
                .file_name()
                .context("linker has no basename")?
                .to_owned(),
            self.external_linkers,
        )))
    }

    pub(super) fn prepare_captured(
        &self,
        capture: &super::link_capture::CapturedInvocation,
        generated_paths: &BTreeSet<PathBuf>,
        cache: &SourceDigestCache,
        client: Option<&super::NativeCompilerClient>,
    ) -> Result<Vec<PreparedTree>> {
        let driver = driver::DriverPlan::discover(self, capture)?;
        let DirectDriverPlan { tools, inputs, .. } =
            self.prepare_mappings(driver, capture, generated_paths, true, false)?;
        let inputs = if let Some(client) = client {
            inputs.prepare_with_references(&|file, _| client.reference(file))?
        } else {
            inputs.prepare()?
        };
        Ok(vec![tools.mapping.prepare_with_cache(cache)?, inputs])
    }

    pub(super) fn prepare_direct(
        &self,
        capture: &super::link_capture::CapturedInvocation,
        stdin: Option<&[u8]>,
    ) -> Result<DirectDriverPlan> {
        let driver = driver::DriverPlan::discover_direct(self, capture, stdin)?;
        let compiler = self.compiler.canonicalize()?;
        // A non-compiling dry run normally executes only the driver. If
        // another image is selected, the wrapper is arbitrary code and
        // its original environment and namespace are part of the action.
        let preserve_search =
            super::super::c_driver_environment::opaque_driver_extension(&capture.arguments)
                || driver
                    .discovery
                    .executed_files
                    .iter()
                    .any(|path| path.canonicalize().map_or(true, |path| path != compiler));
        self.prepare_mappings(
            driver,
            capture,
            &BTreeSet::new(),
            preserve_search,
            stdin.is_none() && !preserve_search,
        )
    }

    fn normalize_archives(
        &self,
        driver: &driver::DriverPlan,
        closure: &closure::LinkClosure,
        preserve_search: bool,
    ) -> Result<BTreeMap<PathBuf, Vec<u8>>> {
        let mut normalized = BTreeMap::new();
        if !preserve_search && !closure.archives.is_empty() {
            let independently_observed = driver
                .response_files
                .iter()
                .chain(&driver.compilation.inputs)
                .chain(&driver.discovery.opened_files)
                .chain(&closure.opaque_files)
                .map(|path| self.physical(path)?.canonicalize().map_err(Into::into))
                .collect::<Result<BTreeSet<_>>>()?;
            for archive in &closure.archives {
                let path = self.physical(archive)?.canonicalize()?;
                if !independently_observed.contains(&path)
                    && !normalized.contains_key(&path)
                    && let Some(bytes) =
                        super::super::native_archive::normalized_link_archive(&path)?
                {
                    normalized.insert(path, bytes);
                }
            }
        }
        Ok(normalized)
    }

    fn linker_plugins(
        &self,
        driver: &driver::DriverPlan,
        closure: &closure::LinkClosure,
        tools: &mut pkg::ToolchainPackageBuilder,
        cwd: &Path,
    ) -> Result<Option<super::super::c_toolchain::LinkerPlugins>> {
        // LLVM lld accepts GNU plugin options for driver compatibility,
        // but implements LTO internally rather than dlopening them.
        if closure.plugins.is_empty() || driver.plugin_loader == driver::PluginLoader::Ignored {
            return Ok(None);
        }
        let linker = driver.linker.clone().context("missing plugin linker")?;
        let arguments = closure
            .plugins
            .iter()
            .map(|plugin| {
                let path = Path::new(plugin);
                if path.is_absolute() {
                    self.physical(path).map(PathBuf::into_os_string)
                } else {
                    Ok(plugin.clone())
                }
            })
            .collect::<Result<Vec<_>>>()?;
        if driver.plugin_loader == driver::PluginLoader::Deferred {
            // Deferred plugin loaders (e.g. mold) do not load a plugin
            // until they encounter actual LTO input. Preserve the explicitly
            // selected DSO; its execution-time dependency closure requires
            // observation of that real link, not an empty linker probe.
            for argument in arguments {
                let path = cwd.join(argument);
                if path.is_file() {
                    tools.add_file(path)?;
                }
            }
            return Ok(None);
        }
        Ok(Some(super::super::c_toolchain::LinkerPlugins {
            linker,
            arguments,
            gold: driver.plugin_loader == driver::PluginLoader::Gold,
        }))
    }

    fn package_builder(&self) -> pkg::ToolchainPackageBuilder {
        let mut builder = pkg::ToolchainPackageBuilder::new();
        for (physical, logical) in self.transformer.path_mappings() {
            builder.add_root_mapping(physical, PathBuf::from(logical));
        }
        builder
    }

    fn discover_link_closure(
        &self,
        driver: &driver::DriverPlan,
        capture: &super::link_capture::CapturedInvocation,
        search: closure::LinkerSearch,
        generated: &dyn Fn(&Path) -> bool,
    ) -> Result<closure::LinkClosure> {
        if driver.links {
            closure::LinkClosure::discover(
                driver.arguments.clone(),
                &capture.cwd,
                search,
                &|path| self.physical(path),
                generated,
            )
        } else {
            Ok(closure::LinkClosure::default())
        }
    }

    /// GCC's implicit LTO plugin can participate in the ordinary ELF proof
    /// only when it is the driver's own selected installed plugin. Arbitrary
    /// explicit extensions and unknown host plugins retain their namespace.
    fn relocatable_plugin_selection(
        &self,
        driver: &driver::DriverPlan,
        closure: &closure::LinkClosure,
        capture: &super::link_capture::CapturedInvocation,
    ) -> bool {
        use std::os::unix::ffi::OsStrExt;
        if closure.plugins.is_empty() || driver.plugin_loader == driver::PluginLoader::Ignored {
            return true;
        }
        let [plugin] = closure.plugins.as_slice() else {
            return false;
        };
        let Ok(path) = self.physical(Path::new(plugin)) else {
            return false;
        };
        if !path.is_absolute()
            || !path.is_file()
            || driver.plugin_loader == driver::PluginLoader::Deferred
        {
            return false;
        }
        let Ok(cwd) = self.physical(&capture.cwd) else {
            return false;
        };
        let Ok(environment) = driver::environment(self, capture) else {
            return false;
        };
        let Ok(output) = std::process::Command::new(&self.compiler)
            .current_dir(cwd)
            .env_clear()
            .envs(environment)
            .args(driver::driver_search_arguments(&capture.arguments))
            .arg("-print-file-name=liblto_plugin.so")
            .output()
        else {
            return false;
        };
        if !output.status.success() {
            return false;
        }
        let selected = Path::new(OsStr::from_bytes(output.stdout.trim_ascii()));
        selected.is_absolute()
            && selected
                .canonicalize()
                .is_ok_and(|selected| path.canonicalize().is_ok_and(|path| path == selected))
    }

    fn relative_link_root(
        &self,
        driver: &driver::DriverPlan,
        closure: &closure::LinkClosure,
        capture: &super::link_capture::CapturedInvocation,
    ) -> Option<PathBuf> {
        // Auxiliary reports can embed paths, unlike ordinary ELF output.
        if !driver.compilation.auxiliary.files.is_empty()
            || !driver.compilation.auxiliary.generated_dirs.is_empty()
            || driver.compilation.auxiliary.fresh
            || !self.relocatable_plugin_selection(driver, closure, capture)
        {
            return None;
        }
        relocation::discover(driver, closure, capture)
    }

    fn prepare_mappings(
        &self,
        driver: driver::DriverPlan,
        capture: &super::link_capture::CapturedInvocation,
        generated_paths: &BTreeSet<PathBuf>,
        preserve_search: bool,
        relocate_relative: bool,
    ) -> Result<DirectDriverPlan> {
        // Captured generated paths are created by rustc itself in the final
        // action. All other paths have to be resolved in the caller's view.
        let generated = |path: &Path| {
            generated_paths.contains(path) || driver.compilation.generated.contains(path)
        };
        let resolve_link =
            |search| self.discover_link_closure(&driver, capture, search, &generated);
        let closure = resolve_link(driver.search.clone())?;
        let relative_root = relocate_relative
            .then(|| self.relative_link_root(&driver, &closure, capture))
            .flatten();
        let environment = driver::environment(self, capture)?
            .into_iter()
            .collect::<Vec<_>>();
        let cwd = self.physical(&capture.cwd)?;
        let caller = environment
            .iter()
            .rev()
            .find(|(name, _)| name == "LD_LIBRARY_PATH")
            .map(|(_, value)| value.as_os_str());
        let compatible = |candidate: Option<&OsStr>| {
            if preserve_search {
                return candidate == caller;
            }
            if candidate == caller || !driver.links || !driver.search.bfd || !driver.search.native {
                return true;
            }
            // The linker may independently search this variable for
            // DT_NEEDED libraries. Compare all observed candidates in order
            // and the selected files, not just the set of file paths.
            let mut search = driver.search.clone();
            search.ld_library_path =
                candidate.map_or_else(Vec::new, |path| std::env::split_paths(path).collect());
            resolve_link(search).is_ok_and(|actual| actual.same_selection(&closure))
        };
        let mut tools = self.package_builder();
        tools.add_common()?;
        let executables = driver.tools.iter().cloned().collect::<Vec<_>>();
        let plugins = self.linker_plugins(&driver, &closure, &mut tools, &cwd)?;
        let libraries = super::super::c_toolchain::prepare_loader_search_with(
            &mut tools,
            &executables,
            &environment,
            &cwd,
            plugins,
            &compatible,
        )?;
        // Use the physical-path-aware package builder for both tools and
        // data; system library aliases such as /lib -> /usr/lib must retain
        // the same symlink topology as the compiler toolchain.
        let mut inputs = self.package_builder();
        if let Some(root) = &relative_root {
            inputs.add_root_mapping(root.clone(), PathBuf::from(relocation::LOGICAL_ROOT));
        }
        let mut normalized = self.normalize_archives(&driver, &closure, preserve_search)?;
        for directory in closure
            .directories
            .into_iter()
            .chain(driver.discovery.directories)
            .chain(driver.compilation.directories)
        {
            let physical = self.physical(&directory)?;
            if physical.is_dir() {
                inputs.add_dir(physical)?;
            }
        }
        for file in closure
            .files
            .into_iter()
            .chain(driver.response_files)
            .chain(driver.compilation.inputs)
            .chain(driver.discovery.files)
            .chain(driver.discovery.executed_files)
            .chain(driver.discovery.interpreter_files)
        {
            if !generated(&file) && !closure.outputs.contains(&file) {
                let physical = self.physical(&file)?;
                if !normalized.is_empty()
                    && let Some(bytes) = normalized.remove(&physical.canonicalize()?)
                {
                    inputs.add_file_bytes(&physical, bytes)?;
                } else {
                    inputs.add_file(physical)?;
                }
            }
        }
        Ok(DirectDriverPlan {
            tools: pkg::NativeToolchain {
                mapping: tools.into_native_mapping()?,
                search: Some(pkg::NativeSearchEnvironment {
                    path: None,
                    libraries,
                }),
            },
            inputs: inputs.into_native_mapping()?,
            outputs: combined_driver_outputs(
                driver.compilation.auxiliary,
                closure.outputs,
                driver.compilation.outputs,
            ),
            links: driver.links,
            relative_root,
            preserve_environment: preserve_search,
        })
    }
}
