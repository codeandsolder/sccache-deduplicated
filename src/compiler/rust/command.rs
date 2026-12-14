//! Lower the verified Rust invocation into its worker arguments and environment.
//! Output normalization and input discovery are owned by the earlier frontend.
#[cfg(not(unix))]
use super::absolute_env_path;
use super::{
    ArgData, ArgDisposition, Argument, BINS_DIR, NATIVE_REMAPPED_CWD, RustCompilation,
    compiler_link_environment, is_clippy_driver, native_coverage_enabled, native_normalizes_cwd,
    rust_dist_cargo_executable,
};
use crate::{
    dist::PathTransformer,
    errors::{Context, Result, anyhow},
};
use std::{collections::HashSet, ffi::OsStr, path::Path};

fn native_cwd_remap(cwd: &Path) -> Argument<ArgData> {
    let mut mapping = cwd.as_os_str().to_owned();
    mapping.push("=");
    mapping.push(NATIVE_REMAPPED_CWD);
    Argument::WithValue(
        "--remap-path-prefix",
        ArgData::PassThrough(mapping),
        ArgDisposition::Separated,
    )
}

impl RustCompilation {
    pub(super) fn native_arguments(
        &self,
        transformer: &mut PathTransformer,
    ) -> Result<Vec<String>> {
        // Prepend the stable cwd mapping before user mappings, which retain
        // their original precedence. Borrow the existing parsed arguments.
        let remap = (!self.exact_outputs
            && native_normalizes_cwd(&self.arguments)
            && !native_coverage_enabled(&self.arguments))
        .then(|| {
            #[cfg(all(feature = "dist-client", target_os = "linux"))]
            if self.standalone_source_projection {
                return native_cwd_remap(Path::new(super::STANDALONE_SOURCE_ROOT));
            }
            let cwd = self
                .canonical_paths
                .as_ref()
                .map_or_else(|| self.cwd.clone(), |paths| paths.canonical_cwd(&self.cwd));
            native_cwd_remap(&cwd)
        });
        let mut arguments = Vec::with_capacity(self.arguments.len() + 2);
        // The automatically generated remap is already in worker coordinates.
        arguments.extend(
            remap
                .iter()
                .flat_map(Argument::iter_os_strings)
                .map(|value| {
                    value
                        .into_string()
                        .map_err(|_| anyhow!("Rust cwd remap is not Unicode"))
                })
                .collect::<Result<Vec<_>>>()?,
        );
        let final_cwd_remap = self.standalone_projection_enabled()
            && super::explicit_cwd_remap(&self.arguments).is_some();
        for (index, argument) in self.arguments.iter().enumerate() {
            let mut argument = argument.clone();
            // rustc applies the explicit cwd map last. A user map inside
            // that cwd is shadowed throughout the projected source tree.
            // Keep its original spelling: translating a shadowed operand
            // would create a different execution context from the same
            // literal map in another checkout. External maps still apply.
            let shadowed = final_cwd_remap
                && matches!(&argument, Argument::WithValue("--remap-path-prefix", _, _));
            #[cfg(all(feature = "dist-client", target_os = "linux"))]
            let private = self
                .private_output_directory
                .filter(|_| matches!(argument.get_data(), Some(ArgData::OutDir(_))));
            super::operands::map_paths(&mut argument, |_, path| {
                if shadowed && path.starts_with(&self.cwd) {
                    return Some(path.to_owned());
                }
                // Lower only the typed delivery operand, never an input
                // that happens to reside in the caller's output directory.
                #[cfg(all(feature = "dist-client", target_os = "linux"))]
                if let Some(directory) = private {
                    return Some(directory.into());
                }
                transformer.as_dist(path).map(std::path::PathBuf::from)
            })
            .with_context(|| format!("cannot lower native Rust path operand {index}"))?;
            for value in argument.iter_os_strings() {
                arguments.push(
                    value
                        .into_string()
                        .map_err(|_| anyhow!("native Rust argument {index} is not Unicode"))?,
                );
            }
        }
        Ok(arguments)
    }

    pub(super) fn native_environment(
        &self,
        transformer: &mut PathTransformer,
    ) -> Result<Vec<(String, String)>> {
        #[cfg(all(feature = "dist-client", target_os = "linux"))]
        if self.planned {
            let mut environment = self
                .env_vars
                .iter()
                .filter(|(name, _)| {
                    name != "SCCACHE_EXPERIMENTAL_CANONICAL_RUST"
                        && !name.as_encoded_bytes().starts_with(b"SCCACHE_CANONICAL_")
                })
                .map(|(name, value)| {
                    // Only compiler-side coordinates follow the worker layout.
                    // CARGO_BIN_EXE_* and CARGO_TARGET_TMPDIR are caller-side
                    // runtime coordinates, often embedded by env! in a test.
                    // Their literal values must reach rustc and its action key.
                    let owned = matches!(
                        name.to_str(),
                        Some(
                            "CARGO_BUILD_BUILD_DIR"
                                | "CARGO_MANIFEST_DIR"
                                | "CARGO_MANIFEST_PATH"
                                | "CARGO_TARGET_DIR"
                                | "OUT_DIR"
                                | "RUSTC"
                                | "RUSTDOC"
                        )
                    );
                    let value = if owned {
                        self.canonical_paths.as_ref().map_or_else(
                            || value.clone(),
                            |paths| paths.env_value_to_canonical(name, value),
                        )
                    } else {
                        value.clone()
                    };
                    Ok((
                        name.to_str()
                            .context("non-UTF8 Rust environment name")?
                            .to_owned(),
                        value
                            .into_string()
                            .map_err(|_| anyhow!("non-UTF8 Rust environment value"))?,
                    ))
                })
                .collect::<Result<Vec<_>>>()?;
            // The frontend selects a worker-owned temporary namespace. It
            // must not write into a caller source or lease directory.
            environment.retain(|(name, _)| name != "TMPDIR");
            environment.push((
                "TMPDIR".into(),
                crate::compiler::native::runtime_dependencies::TEMP_DIRECTORY.into(),
            ));
            return Ok(environment);
        }
        #[cfg(all(feature = "dist-client", target_os = "linux"))]
        let whole_link = self
            .native_link
            .as_ref()
            .is_some_and(|layout| !layout.split_codegen);
        #[cfg(not(all(feature = "dist-client", target_os = "linux")))]
        let whole_link = false;
        let local = compiler_link_environment(
            &self.env_vars,
            &self.env_dep_names,
            &self.crate_name,
            is_clippy_driver(&self.executable),
            whole_link,
        );
        let canonical = self.canonical_paths.as_ref();
        let local = if let Some(paths) = canonical {
            paths.env_to_canonical_preserving(&local, &self.env_dep_names)
        } else {
            local
        };
        let mut environment = local
            .into_iter()
            .map(|(name, value)| {
                let name = name
                    .into_string()
                    .map_err(|_| anyhow!("native Rust environment name is not Unicode"))?;
                let value = value.into_string().map_err(|_| {
                    anyhow!("native Rust environment value for {name} is not Unicode")
                })?;
                Ok((name, value))
            })
            .collect::<Result<Vec<_>>>()?;
        if canonical.is_none() {
            self.map_physical_environment(transformer, &mut environment)?;
        }
        if !whole_link && !self.env_dep_names.contains(OsStr::new("PATH")) {
            self.select_worker_search_path(transformer, &mut environment)?;
        }
        #[cfg(all(feature = "dist-client", target_os = "linux"))]
        if self.result_policy.observes_runtime()
            && !self.env_dep_names.contains(OsStr::new("TMPDIR"))
        {
            for (name, value) in &mut environment {
                if name == "TMPDIR" && value == "/tmp" {
                    crate::compiler::native::runtime_dependencies::TEMP_DIRECTORY.clone_into(value);
                }
            }
        }
        Ok(environment)
    }

    fn map_physical_environment(
        &self,
        transformer: &mut PathTransformer,
        environment: &mut [(String, String)],
    ) -> Result<()> {
        for (name, value) in environment {
            if self.env_dep_names.contains(OsStr::new(name)) {
                continue;
            }
            match name.as_str() {
                "OUT_DIR" => {
                    let mapped = transformer
                        .as_dist(Path::new(value))
                        .context("OUT_DIR has no worker mapping")?;
                    anyhow::ensure!(
                        mapped == *value
                            || self.standalone_projection_enabled()
                            || !self
                                .inputs
                                .iter()
                                .any(|input| input.starts_with(Path::new(value))),
                        "relocated OUT_DIR cannot preserve observed Rust inputs"
                    );
                    *value = mapped;
                }
                "TMPDIR" => value.clear(),
                "CARGO" => {
                    // A site wrapper or rustup proxy may not exist on the
                    // worker. Select the actual packaged executable.
                    if let Some(cargo) = rust_dist_cargo_executable(&self.sysroot) {
                        *value = transformer
                            .as_dist(&cargo)
                            .context("Cargo executable has no worker mapping")?;
                    }
                }
                "CARGO_MANIFEST_DIR" | "CARGO_MANIFEST_PATH" => {
                    *value = transformer
                        .as_dist(Path::new(value))
                        .with_context(|| format!("{name} has no worker mapping"))?;
                }
                // Unix physical layouts preserve spelling and topology.
                #[cfg(not(unix))]
                "CLIPPY_CONF_DIR" if is_clippy_driver(&self.executable) => {
                    let directory = absolute_env_path(&self.env_vars, "CLIPPY_CONF_DIR", &self.cwd)
                        .context("missing Clippy configuration directory")?;
                    *value = transformer
                        .as_dist(&directory)
                        .context("Clippy configuration directory has no worker mapping")?;
                }
                _ => {}
            }
        }
        Ok(())
    }

    fn select_worker_search_path(
        &self,
        transformer: &mut PathTransformer,
        environment: &mut Vec<(String, String)>,
    ) -> Result<()> {
        #[cfg(feature = "dist-client")]
        let dlltool_search_dirs = self.dlltool_search_dirs.as_slice();
        #[cfg(not(feature = "dist-client"))]
        let dlltool_search_dirs: &[std::path::PathBuf] = &[];
        let bin = self.sysroot.join(BINS_DIR);
        let search = std::iter::once(&bin)
            .chain(dlltool_search_dirs)
            .map(|dir| {
                transformer
                    .as_dist_abs(dir)
                    .context("Rust tool search directory has no worker mapping")
            })
            .collect::<Result<Vec<_>>>()?;
        let path = std::env::join_paths(search)?
            .into_string()
            .map_err(|_| anyhow!("native Rust PATH is not Unicode"))?;
        environment.retain(|(name, _)| name != "PATH");
        environment.push(("PATH".into(), path));
        Ok(())
    }

    const fn standalone_projection_enabled(&self) -> bool {
        #[cfg(all(feature = "dist-client", target_os = "linux"))]
        {
            self.standalone_source_projection
        }
        #[cfg(not(all(feature = "dist-client", target_os = "linux")))]
        {
            false
        }
    }

    pub(super) fn append_native_remaps(
        &self,
        transformer: &PathTransformer,
        arguments: &mut Vec<String>,
    ) -> Result<()> {
        // Command and environment translation have now observed the required
        // drive mappings. Canonical roots must not be remapped to caller paths.
        let mut remapped = HashSet::new();
        for (local, logical) in transformer.path_mappings() {
            #[cfg(all(feature = "dist-client", target_os = "linux"))]
            if self.standalone_source_projection && logical == super::STANDALONE_SOURCE_ROOT {
                continue;
            }
            if self
                .canonical_paths
                .as_ref()
                .is_some_and(|paths| paths.is_canonical_mapping(&local, &logical))
            {
                continue;
            }
            let local = local
                .to_str()
                .context("Rust remap destination is not Unicode")?;
            // rustc scans from=to from right to left; '=' is allowed only in from.
            anyhow::ensure!(!local.contains('='), "Rust remap destination contains '='");
            let argument = format!("--remap-path-prefix={logical}={local}");
            if remapped.insert(logical) {
                arguments.push(argument);
            }
        }
        Ok(())
    }
}
