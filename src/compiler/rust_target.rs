//! Resolve the target tuple and selected custom specification, never the
//! contents of all directories searched by rustc.
use std::collections::HashSet;
use std::ffi::{OsStr, OsString};
use std::path::{Path, PathBuf};

use super::canonical_paths::{CanonicalRustPaths, physical_operand};
use super::compiler_query::{CompilerQuery, Reuse};
use crate::errors::{Context, Result};
use crate::mock_command::CommandCreatorSync;

const TARGET_PATH: &str = "RUST_TARGET_PATH";

/// The linker and output-naming fields of rustc's resolved target specification.
/// Deserialize the compiler's catalog directly into these compact records;
/// unneeded target options never enter the retained metadata.
#[derive(Clone, Debug, Default, serde::Deserialize, serde::Serialize)]
#[serde(rename_all = "kebab-case")]
pub(super) struct LinkTargetSpec {
    pub linker: Option<String>,
    pub linker_flavor: Option<String>,
    pub os: Option<String>,
    pub arch: Option<String>,
    pub dll_prefix: Option<String>,
    pub dll_suffix: Option<String>,
    pub staticlib_prefix: Option<String>,
    pub staticlib_suffix: Option<String>,
    pub exe_suffix: Option<String>,
}

pub(super) enum ResolvedTarget {
    Builtin(LinkTargetSpec),
    Custom(NamedTargetSpec),
}

pub(super) fn tuple_from_path(path: &Path) -> Result<String> {
    path.file_stem()
        .and_then(OsStr::to_str)
        .map(str::to_owned)
        .context("custom Rust target has no UTF-8 file stem")
}

/// The search path is the original operand (possibly relative to cwd). For
/// an installed target spec, rustc falls back to its selected target libdir.
pub(super) struct NamedTargetSpec {
    pub path: PathBuf,
    search_dir: Option<PathBuf>,
}

fn search_path_spec(
    target: &str,
    cwd: &Path,
    environment: &[(OsString, OsString)],
) -> Option<NamedTargetSpec> {
    let search = environment
        .iter()
        .rev()
        .find(|(name, _)| name == TARGET_PATH)
        .map_or_else(|| OsStr::new(""), |(_, value)| value.as_os_str());
    let name = format!("{target}.json");
    std::env::split_paths(search).find_map(|dir| {
        let path = cwd.join(&dir).join(&name);
        path.is_file().then_some(NamedTargetSpec {
            path,
            search_dir: Some(dir),
        })
    })
}

pub(super) struct TargetQuery<'a, T> {
    pub creator: &'a T,
    pub query: CompilerQuery<'a>,
    pub compiler_identity: crate::build_runtime::ContentId,
    pub target: &'a str,
    pub sysroot: Option<&'a Path>,
    pub crate_name: &'a str,
    pub unstable_options: bool,
}

impl<T: CommandCreatorSync> TargetQuery<'_, T> {
    async fn print(&self, arguments: &[&str]) -> Result<String> {
        let mut arguments = arguments.iter().map(OsString::from).collect::<Vec<_>>();
        if let Some(sysroot) = self.sysroot {
            arguments.extend(["--sysroot".into(), sysroot.as_os_str().to_owned()]);
        }
        if !self.crate_name.is_empty() {
            arguments.extend(["--crate-name".into(), self.crate_name.into()]);
        }
        let output = self
            .query
            .run_checked(self.creator, arguments, None, Reuse::Verified)
            .await?;
        String::from_utf8(output.stdout).context("invalid rustc target discovery output")
    }

    /// Built-in names take precedence even over an existing same-named JSON
    /// file. Reuse the same compiler catalog for membership and link metadata.
    /// A custom name is resolved through the actual ordered search paths
    /// or rustc's own configured target-library location.
    pub async fn discover(self) -> Result<ResolvedTarget> {
        if let Some(spec) = self
            .query
            .builtin_target_catalog(self.creator, self.compiler_identity)
            .await?
            .remove(self.target)
        {
            return Ok(ResolvedTarget::Builtin(spec));
        }
        if let Some(spec) = search_path_spec(self.target, self.query.cwd, self.query.environment) {
            return Ok(ResolvedTarget::Custom(spec));
        }
        let mut arguments = vec!["--print", "target-libdir", "--target", self.target];
        if self.unstable_options {
            arguments.push("-Zunstable-options");
        }
        let output = self.print(&arguments).await?;
        let libdir = self.query.cwd.join(output.trim_end());
        let path = libdir
            .parent()
            .context("rustc target libdir has no parent")?
            .join("target.json");
        anyhow::ensure!(
            path.is_file(),
            "rustc selected custom target specification is unavailable: {}",
            path.display()
        );
        Ok(ResolvedTarget::Custom(NamedTargetSpec {
            path,
            search_dir: None,
        }))
    }
}

/// Only an unobserved, actually selected external search path needs rewriting.
/// Preserve tracked environment values exactly; installed specs keep rustc's
/// ordinary search contract. Built-in and explicit JSON targets need no search.
pub(super) fn normalize_search_environment(
    environment: &mut Vec<(OsString, OsString)>,
    observed: &HashSet<OsString>,
    named: Option<&NamedTargetSpec>,
) {
    if observed.contains(OsStr::new(TARGET_PATH)) {
        return;
    }
    match named {
        Some(NamedTargetSpec {
            search_dir: Some(dir),
            ..
        }) => {
            environment.retain(|(name, _)| name != TARGET_PATH);
            environment.push((TARGET_PATH.into(), dir.as_os_str().to_owned()));
            environment.sort_by(|a, b| a.0.cmp(&b.0));
        }
        None => environment.retain(|(name, _)| name != TARGET_PATH),
        Some(_) => {}
    }
}

impl NamedTargetSpec {
    pub fn canonical_visible(
        &self,
        paths: &CanonicalRustPaths,
        cwd: &Path,
        observed: &HashSet<OsString>,
    ) -> bool {
        let Some(dir) = &self.search_dir else {
            return true;
        };
        let search = cwd.join(dir);
        // Literal search paths are materialized with their exact symlinks,
        // including targets reached through a parent traversal.
        if paths.literal_input_is_visible(&search)
            && paths.literal_input_is_visible(&self.path)
            && (!dir.is_relative() || paths.literal_input_is_visible(cwd))
        {
            return true;
        }
        let Some(physical_dir) = physical_operand(cwd, dir) else {
            return false;
        };
        let Some(physical_file) = physical_operand(cwd, &self.path) else {
            return false;
        };
        let Ok(relative) = physical_file.strip_prefix(&physical_dir) else {
            return false;
        };
        // Canonical mount mapping does not preserve arbitrary symlink
        // topology. Physical input layout does, including absolute aliases.
        if physical_file.canonicalize().ok().as_ref() != Some(&physical_file) {
            return false;
        }
        let logical_dir = if dir.is_relative() || observed.contains(OsStr::new(TARGET_PATH)) {
            paths.canonical_cwd(cwd).join(dir)
        } else {
            paths.to_canonical(&physical_dir)
        };
        super::canonical_paths::logical_absolute_path(&logical_dir.join(relative)).as_ref()
            == Some(&paths.to_canonical(&physical_file))
    }
    #[cfg(all(feature = "dist-client", target_os = "linux"))]
    pub(super) fn constrain_layout(
        &self,
        paths: &mut CanonicalRustPaths,
        cwd: &Path,
        observed: &HashSet<OsString>,
    ) -> bool {
        if self.canonical_visible(paths, cwd, observed) {
            return true;
        }
        let Some(dir) = &self.search_dir else {
            return false;
        };
        let search = cwd.join(dir);
        paths.preserve_literal_namespaces(
            [self.path.as_path(), search.as_path()]
                .into_iter()
                .chain(dir.is_relative().then_some(cwd)),
        ) && self.canonical_visible(paths, cwd, observed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn target_discovery_observes_changed_compiler_answers() -> Result<()> {
        use crate::mock_command::{MockChild, exit_status};
        use crate::test::utils::{new_creator, next_command, single_threaded_runtime};

        let creator = new_creator();
        let runtime = single_threaded_runtime();
        let temp = tempfile::tempdir()?;
        fs_err::write(temp.path().join("custom.json"), "{}")?;
        let discover = || {
            TargetQuery {
                creator: &creator,
                query: CompilerQuery {
                    executable: Path::new("rustc"),
                    cwd: temp.path(),
                    environment: &[],
                    pool: runtime.handle(),
                },
                compiler_identity: crate::build_runtime::ContentId::of(b"test compiler"),
                target: "custom",
                sysroot: None,
                crate_name: "test",
                unstable_options: false,
            }
            .discover()
        };
        next_command(
            &creator,
            Ok(MockChild::new(
                exit_status(0),
                r#"{"custom":{"linker-flavor":"gnu-cc"}}"#,
                "",
            )),
        );
        let ResolvedTarget::Builtin(spec) = runtime.block_on(discover())? else {
            anyhow::bail!("built-in target was not discovered");
        };
        assert_eq!(spec.linker_flavor.as_deref(), Some("gnu-cc"));
        next_command(
            &creator,
            Ok(MockChild::new(exit_status(0), r#"{"another":{}}"#, "")),
        );
        let ResolvedTarget::Custom(spec) = runtime.block_on(discover())? else {
            anyhow::bail!("custom target was not discovered");
        };
        assert_eq!(spec.path, temp.path().join("custom.json"));
        Ok(())
    }

    #[test]
    fn named_target_search_uses_invocation_cwd_and_order() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let cwd = temp.path();
        for dir in ["one", "two"] {
            fs_err::create_dir(cwd.join(dir))?;
            fs_err::write(cwd.join(dir).join("custom.json"), dir)?;
        }
        let env = vec![(TARGET_PATH.into(), std::env::join_paths(["two", "one"])?)];
        let spec = search_path_spec("custom", cwd, &env).context("missing spec")?;
        assert_eq!(spec.path, cwd.join("two/custom.json"));
        let mut execution = env.clone();
        normalize_search_environment(&mut execution, &HashSet::new(), Some(&spec));
        assert_eq!(execution, vec![(TARGET_PATH.into(), "two".into())]);
        let mut observed = env.clone();
        normalize_search_environment(
            &mut observed,
            &HashSet::from([TARGET_PATH.into()]),
            Some(&spec),
        );
        assert_eq!(observed, env);
        let mut irrelevant = env;
        normalize_search_environment(&mut irrelevant, &HashSet::new(), None);
        assert_eq!(
            irrelevant,
            [] as [(std::ffi::OsString, std::ffi::OsString); 0]
        );
        fs_err::write(cwd.join("custom.json"), "cwd")?;
        assert_eq!(
            search_path_spec("custom", cwd, &[])
                .context("missing cwd spec")?
                .path,
            cwd.join("custom.json")
        );
        Ok(())
    }
}
