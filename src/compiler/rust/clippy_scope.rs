//! Determine the Cargo graph scope from the compiler-expanded crate root.
//! Clippy's print query on the original source does not expand cfg_attr.

use super::{ARGS, ArgData, ArgsIter, Argument, CommandCreatorSync, RunCommand, run_input_output};
use proc_macro2::{Delimiter, TokenStream, TokenTree};
use std::{
    ffi::{OsStr, OsString},
    path::Path,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct CargoLints {
    pub workspace: bool,
    pub resolved: bool,
}

impl CargoLints {
    pub(super) const fn requires_graph(self) -> bool {
        self.workspace || self.resolved
    }
}

pub(super) fn root_attributes(output: &[u8]) -> Option<String> {
    let source = std::str::from_utf8(output).ok()?;
    let mut tokens = source.parse::<TokenStream>().ok()?.into_iter();
    let mut root = TokenStream::new();
    while let Some(TokenTree::Punct(hash)) = tokens.next() {
        if hash.as_char() != '#' {
            break;
        }
        let Some(TokenTree::Punct(bang)) = tokens.next() else {
            break;
        };
        if bang.as_char() != '!' {
            break;
        }
        let Some(TokenTree::Group(group)) = tokens.next() else {
            return None;
        };
        if group.delimiter() != Delimiter::Bracket {
            return None;
        }
        // Expanded crate attributes must not contain unresolved cfg_attr.
        if group.stream().into_iter().next().is_some_and(
            |token| matches!(token, TokenTree::Ident(name) if name == "cfg_attr" || name == "r#cfg_attr"),
        ) {
            return None;
        }
        root.extend([
            TokenTree::Punct(hash),
            TokenTree::Punct(bang),
            TokenTree::Group(group),
        ]);
    }
    Some(root.to_string())
}

fn graph_lints(output: &[u8]) -> Option<CargoLints> {
    let output = std::str::from_utf8(output).ok()?;
    let enabled = |name| {
        let level = output.lines().find_map(|line| {
            let (key, value) = line.split_once('=')?;
            (key == name).then_some(value)
        })?;
        match level {
            "allow" => Some(false),
            "warn" | "deny" | "forbid" | "force-warn" | "expect" => Some(true),
            _ => None,
        }
    };
    Some(CargoLints {
        workspace: [
            enabled("clippy::cargo_common_metadata")?,
            enabled("clippy::negative_feature_names")?,
            enabled("clippy::redundant_feature_names")?,
            enabled("clippy::wildcard_dependencies")?,
        ]
        .into_iter()
        .any(|enabled| enabled),
        resolved: enabled("clippy::multiple_crate_versions")?,
    })
}

/// The expanded root already contains injected crate attributes. Keep all
/// other actual compiler options, in order, and replace the compilation's
/// input/output controls with the private lint-level query.
fn query_arguments(original: &[OsString], clippy: &[OsString]) -> Option<Vec<OsString>> {
    let mut arguments = Vec::new();
    for arg in ArgsIter::new(original.iter().chain(clippy).cloned(), &ARGS[..]).with_double_dashes()
    {
        let arg = arg.ok()?;
        match arg.get_data() {
            Some(
                ArgData::Emit(_) | ArgData::OutDir(_) | ArgData::OutputFile(_) | ArgData::Stdin,
            ) => continue,
            Some(ArgData::Unstable(option))
                if matches!(
                    option.opt.as_str(),
                    "crate-attr"
                        | "unpretty"
                        | "parse-crate-root-only"
                        | "no-analysis"
                        | "no-codegen"
                        | "binary-dep-depinfo"
                ) =>
            {
                continue;
            }
            Some(ArgData::NotCompilation(_) | ArgData::NotCompilationFlag) => return None,
            None if matches!(arg, Argument::Raw(_)) => continue,
            _ => {}
        }
        arguments.extend(arg.iter_os_strings());
    }
    Some(arguments)
}

pub(super) struct Query<'a, T> {
    pub creator: &'a T,
    pub executable: &'a Path,
    pub cwd: &'a Path,
    pub environment: &'a [(OsString, OsString)],
    pub arguments: &'a [OsString],
    pub clippy_arguments: &'a [OsString],
    pub root: &'a str,
}

impl<T: CommandCreatorSync> Query<'_, T> {
    pub(super) async fn run(self) -> Option<CargoLints> {
        let arguments = query_arguments(self.arguments, self.clippy_arguments)?;
        let arguments = arguments
            .iter()
            .map(|arg| arg.to_str())
            .collect::<Option<Vec<_>>>()?;
        let response = tempfile::NamedTempFile::new().ok()?;
        // Clippy decides whether to register its lints before rustc expands
        // response files. Put the exact effective flags in an argument file
        // appended through the driver's own interface, so a cap-lints value
        // supplied by CLIPPY_ARGS cannot accidentally disable registration.
        let encoded = shlex::try_join(arguments).ok()?;
        std::fs::write(response.path(), encoded).ok()?;
        let mut flags = OsString::from("@shell:");
        flags.push(response.path());
        let mut command = self.creator.clone().new_command_sync(self.executable);
        command
            .args(&[
                "-Zshell-argfiles",
                "-Zunstable-options",
                "--print=crate-root-lint-levels",
                "-",
            ])
            .env_clear()
            .envs(
                self.environment
                    .iter()
                    .filter(|(name, _)| name != OsStr::new("CLIPPY_ARGS"))
                    .cloned(),
            )
            .env("CLIPPY_ARGS", flags)
            .current_dir(self.cwd);
        let output = run_input_output(command, Some(self.root.as_bytes().to_vec()))
            .await
            .ok()?;
        output
            .status
            .success()
            .then(|| graph_lints(&output.stdout))
            .flatten()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_expanded_root_attributes_are_used() {
        let root = root_attributes(
            br#"
            #![feature(prelude_import)]
            #![warn(clippy::cargo)]
            mod nested { #![allow(clippy::cargo)] }
            fn f() {}
        "#,
        )
        .unwrap();
        assert!(root.contains("warn"));
        assert!(!root.contains("nested"));
        assert!(!root.contains("allow"));
        assert_eq!(
            root_attributes(b"#![cfg_attr(test, warn(clippy::cargo))]"),
            None
        );
    }

    #[test]
    fn scope_requires_all_five_compiler_levels() {
        let report = b"clippy::cargo_common_metadata=allow\nclippy::negative_feature_names=allow\nclippy::redundant_feature_names=allow\nclippy::wildcard_dependencies=allow\nclippy::multiple_crate_versions=allow\n";
        assert_eq!(
            graph_lints(report),
            Some(CargoLints {
                workspace: false,
                resolved: false
            })
        );
        let report = std::str::from_utf8(report).unwrap().replace(
            "multiple_crate_versions=allow",
            "multiple_crate_versions=force-warn",
        );
        assert_eq!(
            graph_lints(report.as_bytes()),
            Some(CargoLints {
                workspace: false,
                resolved: true
            })
        );
        assert_eq!(graph_lints(b"clippy::cargo_common_metadata=allow"), None);
    }

    #[test]
    fn compiler_expanded_scope_observes_cfg_and_injected_lint_attributes() -> anyhow::Result<()> {
        use crate::mock_command::ProcessCommandCreator;
        use std::{fs, process::Command};

        let sysroot = Command::new("rustc").arg("--print=sysroot").output()?;
        anyhow::ensure!(sysroot.status.success(), "rustc sysroot query failed");
        let executable = std::path::PathBuf::from(std::str::from_utf8(&sysroot.stdout)?.trim())
            .join("bin/clippy-driver");
        let temp = tempfile::tempdir()?;
        let source = temp.path().join("lib.rs");
        fs::write(
            &source,
            "#![cfg_attr(feature = \"metadata\", warn(clippy::cargo))]\npub fn answer() -> u32 { 42 }\n",
        )?;
        let runtime = tokio::runtime::Runtime::new()?;
        let creator = <ProcessCommandCreator as CommandCreatorSync>::new(
            &crate::jobserver::Client::new_num(1),
        );
        let environment = std::env::vars_os()
            .filter(|(name, _)| name != "CLIPPY_ARGS")
            .collect::<Vec<_>>();
        let query = |flags: &[&str], extra: &[&str]| -> anyhow::Result<CargoLints> {
            let arguments = ["--crate-type=rlib", "--edition=2024", "lib.rs"]
                .into_iter()
                .chain(flags.iter().copied())
                .map(OsString::from)
                .collect::<Vec<_>>();
            let output = Command::new(&executable)
                .current_dir(temp.path())
                .env_clear()
                .envs(environment.iter().cloned())
                .env("CLIPPY_ARGS", extra.join("__CLIPPY_HACKERY__"))
                .args(&arguments)
                .args([
                    "-Zunpretty=expanded",
                    "-Zno-analysis",
                    "-Zno-codegen",
                    "--emit=dep-info=expanded.d",
                ])
                .output()?;
            anyhow::ensure!(
                output.status.success(),
                "expanded compiler query: {}",
                String::from_utf8_lossy(&output.stderr)
            );
            let root = root_attributes(&output.stdout)
                .ok_or_else(|| anyhow::anyhow!("expanded root not available"))?;
            let extra = extra.iter().map(OsString::from).collect::<Vec<_>>();
            runtime
                .block_on(
                    Query {
                        creator: &creator,
                        executable: &executable,
                        cwd: temp.path(),
                        environment: &environment,
                        arguments: &arguments,
                        clippy_arguments: &extra,
                        root: &root,
                    }
                    .run(),
                )
                .ok_or_else(|| anyhow::anyhow!("compiler did not report all graph lint levels"))
        };
        let disabled = CargoLints {
            workspace: false,
            resolved: false,
        };
        let both = CargoLints {
            workspace: true,
            resolved: true,
        };
        assert_eq!(query(&[], &[])?, disabled);
        assert_eq!(query(&["--cfg", "feature=\"metadata\""], &[])?, both);
        assert_eq!(query(&["-Zcrate-attr=warn(clippy::cargo)"], &[])?, both);
        assert_eq!(
            query(
                &["--cfg", "feature=\"metadata\""],
                &[
                    "--cap-lints=allow",
                    "--force-warn=clippy::multiple_crate_versions"
                ]
            )?,
            CargoLints {
                workspace: false,
                resolved: true
            }
        );
        Ok(())
    }

    #[test]
    fn query_retains_order_and_removes_expanded_attributes_and_output_controls() {
        let original = [
            "--edition=2024",
            "-Wclippy::cargo",
            "-Zcrate-attr=warn(clippy::cargo)",
            "--emit=metadata",
            "--out-dir",
            "target",
            "src/lib.rs",
        ]
        .map(OsString::from);
        let flags = [
            "--cap-lints=allow",
            "--force-warn=clippy::multiple_crate_versions",
            "-Aclippy::cargo",
        ]
        .map(OsString::from);
        let arguments = query_arguments(&original, &flags).unwrap();
        let parsed = ArgsIter::new(arguments.into_iter(), &ARGS[..])
            .collect::<Result<Vec<_>, _>>()
            .unwrap();
        let flags = parsed.iter().map(Argument::flag_str).collect::<Vec<_>>();
        assert_eq!(
            flags,
            [
                Some("--edition"),
                Some("-W"),
                Some("--cap-lints"),
                Some("--force-warn"),
                Some("-A")
            ]
        );
    }
}
