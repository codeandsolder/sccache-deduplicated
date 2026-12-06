//! Lower the verified Rust invocation into its worker arguments and environment.
//! Output normalization and input discovery are owned by the earlier frontend.
#[cfg(not(unix))]
use super::absolute_env_path;
use super::{
    ArgData, ArgDisposition, Argument, BINS_DIR, NATIVE_REMAPPED_CWD, RustCompilation,
    compiler_execution_environment, is_clippy_driver, native_coverage_enabled,
    native_normalizes_cwd, rust_dist_cargo_executable,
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
            let cwd = self
                .canonical_paths
                .as_ref()
                .map_or_else(|| self.cwd.clone(), |paths| paths.canonical_cwd(&self.cwd));
            native_cwd_remap(&cwd)
        });
        let mut arguments = Vec::with_capacity(self.arguments.len() + 2);
        for (index, argument) in remap.iter().chain(&self.arguments).enumerate() {
            if let Argument::Raw(input) = argument {
                // Positional input was not represented as a typed path.
                arguments.push(transformer.as_dist(Path::new(input)).with_context(|| {
                    format!("native Rust positional argument {index} has no worker mapping")
                })?);
            } else {
                for value in argument.iter_strings(|path| transformer.as_dist(path)) {
                    arguments.push(
                        value.with_context(|| {
                            format!("cannot lower native Rust argument {index}")
                        })?,
                    );
                }
            }
        }
        if let Some(canonical) = &self.canonical_paths {
            for argument in &mut arguments {
                *argument = canonical
                    .normalize_os_value(OsStr::new(argument))
                    .into_string()
                    .map_err(|_| anyhow!("normalized Rust argument is not Unicode"))?;
            }
        }
        Ok(arguments)
    }

    pub(super) fn native_environment(
        &self,
        transformer: &mut PathTransformer,
    ) -> Result<Vec<(String, String)>> {
        let local = compiler_execution_environment(
            &self.env_vars,
            &self.env_dep_names,
            &self.crate_name,
            is_clippy_driver(&self.executable),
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
        if !self.env_dep_names.contains(OsStr::new("PATH")) {
            self.select_worker_search_path(transformer, &mut environment)?;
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
                "CARGO_MANIFEST_DIR" => {
                    *value = transformer
                        .as_dist(Path::new(value))
                        .context("CARGO_MANIFEST_DIR has no worker mapping")?;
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

    pub(super) fn append_native_remaps(
        &self,
        transformer: &PathTransformer,
        arguments: &mut Vec<String>,
    ) -> Result<()> {
        // Command and environment translation have now observed the required
        // drive mappings. Canonical roots must not be remapped to caller paths.
        let mut remapped = HashSet::new();
        for (local, logical) in transformer.path_mappings() {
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
            if !remapped.contains(&logical) {
                arguments.push(format!("--remap-path-prefix={logical}={local}"));
                remapped.insert(logical);
            }
        }
        Ok(())
    }
}
