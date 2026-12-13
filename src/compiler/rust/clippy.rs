//! Effective arguments of the pinned Clippy driver. Its dep-info tracks
//! driver configuration for Cargo's rebuild decisions even when the Rust
//! program never observes that environment.

use crate::errors::Result;
use std::{
    ffi::{OsStr, OsString},
    path::{Path, PathBuf},
};

#[derive(Clone, Copy, PartialEq, Eq)]
enum Mode {
    Rustc,
    Disabled,
    Enabled,
}

pub(super) struct Invocation {
    mode: Mode,
    arguments: Vec<OsString>,
}

impl Invocation {
    pub(super) fn new(arguments: &[OsString], environment: &[(OsString, OsString)]) -> Self {
        // The driver handles this raw switch before constructing Clippy
        // callbacks or interpreting CLIPPY_ARGS, including --no-deps.
        if arguments.iter().any(|arg| arg == "--rustc") {
            return Self {
                mode: Mode::Rustc,
                arguments: Vec::new(),
            };
        }
        let value = |name: &str| {
            environment
                .iter()
                .rev()
                .find(|(key, _)| key == name)
                .and_then(|(_, value)| value.to_str())
        };
        let mut no_deps = false;
        let mut flags = Vec::new();
        for flag in value("CLIPPY_ARGS")
            .unwrap_or_default()
            .split("__CLIPPY_HACKERY__")
        {
            match flag {
                "" => {}
                "--no-deps" => no_deps = true,
                _ => flags.push(OsString::from(flag)),
            }
        }
        let capped = has_arg_value(arguments, "--cap-lints", |value| value == "allow")
            && !has_arg_value(arguments, "--force-warn", |value| {
                value.contains("clippy::")
            });
        let enabled = !capped && (!no_deps || value("CARGO_PRIMARY_PACKAGE").is_some());
        if enabled {
            flags.extend(["--cfg".into(), "clippy".into()]);
        } else {
            flags.clear();
        }
        Self {
            mode: if enabled {
                Mode::Enabled
            } else {
                Mode::Disabled
            },
            arguments: flags,
        }
    }

    pub(super) const fn enabled(&self) -> bool {
        matches!(self.mode, Mode::Enabled)
    }

    pub(super) const fn tracks_driver_environment(&self) -> bool {
        !matches!(self.mode, Mode::Rustc)
    }

    pub(super) const fn arguments(&self) -> &[OsString] {
        self.arguments.as_slice()
    }

    /// Lower driver-only environment to a representative of the effective
    /// invocation. Explicit source observations retain their original
    /// value or absence. An opaque frontend must retain the entire input.
    pub(super) fn normalize_environment(
        &self,
        environment: &mut Vec<(OsString, OsString)>,
        observed: &std::collections::HashSet<OsString>,
    ) {
        // If the program observes CLIPPY_ARGS, it also fixes the driver's
        // interpretation of --no-deps and the primary-package selector.
        if !observed.contains(OsStr::new("CLIPPY_ARGS")) {
            environment.retain(|(name, _)| name != "CLIPPY_ARGS");
            let flags = match self.mode {
                Mode::Rustc => None,
                Mode::Disabled => Some("--no-deps".to_owned()),
                Mode::Enabled => Some(
                    self.arguments[..self.arguments.len() - 2]
                        .iter()
                        .map(|argument| argument.to_string_lossy())
                        .collect::<Vec<_>>()
                        .join("__CLIPPY_HACKERY__"),
                ),
            };
            if let Some(flags) = flags {
                environment.push(("CLIPPY_ARGS".into(), flags.into()));
            }
            if !observed.contains(OsStr::new("CARGO_PRIMARY_PACKAGE")) {
                environment.retain(|(name, _)| name != "CARGO_PRIMARY_PACKAGE");
            }
        }
        if !self.enabled() {
            environment.retain(|(name, _)| {
                observed.contains(name)
                    || !matches!(
                        name.to_str(),
                        Some(
                            "CLIPPY_CONF_DIR"
                                | "CLIPPY_DISABLE_DOCS_LINKS"
                                | "CARGO_PKG_RUST_VERSION"
                        )
                    )
            });
        }
    }

    /// The driver's passthrough mode uses the same rustc frontend without
    /// inserting the driver's artificial Cargo environment dependencies.
    pub(super) fn source_probe(&self, arguments: &mut Vec<OsString>) {
        arguments.insert(0, "--rustc".into());
        arguments.extend(self.arguments.iter().cloned());
    }

    /// The compiler does not list response files in dep-info. They are
    /// nevertheless inputs to the effective driver argument sequence.
    pub(super) fn response_inputs(
        &self,
        arguments: &[OsString],
        cwd: &Path,
    ) -> Result<(Vec<PathBuf>, Vec<OsString>)> {
        if !self
            .arguments
            .iter()
            .any(|arg| arg.as_encoded_bytes().starts_with(b"@"))
        {
            return Ok((Vec::new(), Vec::new()));
        }
        let combined = arguments
            .iter()
            .chain(&self.arguments)
            .cloned()
            .collect::<Vec<_>>();
        let mut files = Vec::new();
        let mut expanded = super::super::rust_response::expand_tracking(&combined, cwd, |path| {
            files.push(path.to_owned());
        })?;
        // The native caller's arguments are already expanded, so only
        // appended Clippy arguments can contribute new response operands.
        expanded.drain(..arguments.len());
        Ok((files, expanded))
    }

    pub(super) fn synthetic_environment(&self, name: &OsStr) -> bool {
        self.tracks_driver_environment()
            && (name == "CLIPPY_ARGS" || (self.enabled() && name == "CLIPPY_CONF_DIR"))
    }

    /// A successful passthrough must agree with the driver on every
    /// non-driver observation. Otherwise the raw driver records remain
    /// authoritative; an ambiguous source observation cannot be discarded.
    pub(super) fn separate_environment(
        &self,
        driver: &mut super::EnvDependencies,
        source: &[(OsString, Option<OsString>)],
        policy_known: bool,
    ) {
        if !source.iter().all(|entry| driver.contains(entry))
            || !driver
                .iter()
                .all(|entry| self.synthetic_environment(&entry.0) || source.contains(entry))
        {
            return;
        }
        driver.retain(|(name, _)| {
            !self.synthetic_environment(name)
                || (name == "CLIPPY_CONF_DIR" && !policy_known)
                || source.iter().any(|(source_name, _)| name == source_name)
        });
    }
}

// Clippy tests all occurrences, not only the last value (rustc's lint
// precedence is independent of the driver's decision to register lints).
fn has_arg_value(arguments: &[OsString], name: &str, predicate: impl Fn(&str) -> bool) -> bool {
    let mut arguments = arguments.iter().filter_map(|arg| arg.to_str());
    while let Some(argument) = arguments.next() {
        let (key, value) = argument
            .split_once('=')
            .map_or((argument, None), |(key, value)| (key, Some(value)));
        if key == name && value.or_else(|| arguments.next()).is_some_and(&predicate) {
            return true;
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn driver_mode_and_effective_flags() {
        let args = ["--cap-lints=allow", "--cap-lints", "warn"].map(OsString::from);
        let flags = [(
            "CLIPPY_ARGS".into(),
            "--no-deps__CLIPPY_HACKERY__-Dwarnings__CLIPPY_HACKERY__".into(),
        )];
        let disabled = Invocation::new(&args, &flags);
        assert!(!disabled.enabled());
        assert_eq!(disabled.arguments(), [] as [OsString; 0]);
        assert!(disabled.synthetic_environment(OsStr::new("CLIPPY_ARGS")));
        assert!(!disabled.synthetic_environment(OsStr::new("CLIPPY_CONF_DIR")));
        let args = ["--cap-lints=allow", "--force-warn", "clippy::unwrap_used"].map(OsString::from);
        let mut env = flags.to_vec();
        assert!(!Invocation::new(&args, &env).enabled());
        env.push(("CARGO_PRIMARY_PACKAGE".into(), "".into()));
        let enabled = Invocation::new(&args, &env);
        assert!(enabled.enabled());
        assert_eq!(
            enabled.arguments(),
            ["-Dwarnings", "--cfg", "clippy"].map(OsString::from)
        );
        assert!(enabled.synthetic_environment(OsStr::new("CLIPPY_CONF_DIR")));
        let mut probe = vec!["source.rs".into(), "--emit=dep-info".into()];
        enabled.source_probe(&mut probe);
        assert_eq!(
            probe,
            [
                "--rustc",
                "source.rs",
                "--emit=dep-info",
                "-Dwarnings",
                "--cfg",
                "clippy"
            ]
            .map(OsString::from)
        );
    }

    #[test]
    fn rustc_passthrough_has_no_driver_observations_or_effective_flags() -> Result<()> {
        let arguments = ["--rustc", "--crate-type=rlib", "source.rs"].map(OsString::from);
        let environment = [
            (
                "CLIPPY_ARGS".into(),
                "@nonexistent.rsp__CLIPPY_HACKERY__".into(),
            ),
            ("CLIPPY_CONF_DIR".into(), "/policy".into()),
            ("CARGO_PRIMARY_PACKAGE".into(), "1".into()),
        ];
        let invocation = Invocation::new(&arguments, &environment);
        assert!(!invocation.enabled());
        assert!(!invocation.tracks_driver_environment());
        assert_eq!(invocation.arguments(), [] as [OsString; 0]);
        // A Clippy-only response operand may be absent without preventing a
        // rustc passthrough compilation. The original source env observations
        // still describe real Rust inputs.
        let directory = tempfile::tempdir()?;
        assert_eq!(
            invocation.response_inputs(&arguments, directory.path())?,
            (Vec::new(), Vec::new())
        );
        for (name, value) in environment {
            assert!(!invocation.synthetic_environment(&name));
            let original = vec![(name, Some(value))];
            let mut observed = original.clone();
            invocation.separate_environment(&mut observed, &original, true);
            assert_eq!(observed, original);
        }
        Ok(())
    }

    #[test]
    fn separates_only_verified_driver_observations() {
        let invocation = Invocation::new(&[], &[]);
        let args = ("CLIPPY_ARGS".into(), Some("flags".into()));
        let policy = ("CLIPPY_CONF_DIR".into(), Some("policy".into()));
        let other = ("VALUE".into(), Some("42".into()));
        let original = vec![args.clone(), policy.clone(), other.clone()];
        let mut driver = original.clone();
        invocation.separate_environment(&mut driver, std::slice::from_ref(&other), true);
        assert_eq!(driver, std::slice::from_ref(&other));
        let mut driver = original.clone();
        invocation.separate_environment(&mut driver, &[args.clone(), other.clone()], true);
        assert_eq!(driver, [args, other.clone()]);
        let mut driver = original.clone();
        invocation.separate_environment(&mut driver, std::slice::from_ref(&other), false);
        assert_eq!(driver, [policy, other]);
        let mut driver = original.clone();
        invocation.separate_environment(&mut driver, &[], true);
        assert_eq!(driver, original);
    }

    #[test]
    fn driver_environment_normalization_preserves_mode_and_observed_values() {
        use std::collections::HashSet;
        for args in [
            vec![],
            vec![OsString::from("--cap-lints=allow")],
            vec![OsString::from("--rustc")],
        ] {
            for primary in [false, true] {
                for flags in ["--no-deps__CLIPPY_HACKERY__-Dwarnings", "-Dwarnings", ""] {
                    let mut original = vec![
                        ("CLIPPY_ARGS".into(), flags.into()),
                        ("CLIPPY_CONF_DIR".into(), "/policy".into()),
                        ("CARGO_PKG_RUST_VERSION".into(), "1.90".into()),
                    ];
                    if primary {
                        original.push(("CARGO_PRIMARY_PACKAGE".into(), "1".into()));
                    }
                    let invocation = Invocation::new(&args, &original);
                    for observed in [
                        HashSet::new(),
                        HashSet::from(["CLIPPY_ARGS".into()]),
                        HashSet::from(["CARGO_PRIMARY_PACKAGE".into()]),
                        HashSet::from(["CLIPPY_CONF_DIR".into()]),
                    ] {
                        let mut normalized = original.clone();
                        invocation.normalize_environment(&mut normalized, &observed);
                        let actual = Invocation::new(&args, &normalized);
                        assert!(actual.mode == invocation.mode);
                        assert_eq!(actual.arguments(), invocation.arguments());
                        for name in observed {
                            let lookup = |env: &[(OsString, OsString)]| {
                                env.iter().find(|(key, _)| *key == name).cloned()
                            };
                            assert_eq!(lookup(&original), lookup(&normalized));
                        }
                    }
                }
            }
        }
    }

    #[test]
    fn tracks_effective_response_files() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let path = directory.path().join("flags.rsp");
        std::fs::write(&path, "--cfg\nfeature=\"enabled\"\n")?;
        let environment = [("CLIPPY_ARGS".into(), "@flags.rsp__CLIPPY_HACKERY__".into())];
        assert_eq!(
            Invocation::new(&[], &environment).response_inputs(&[], directory.path())?,
            (
                vec![path],
                ["--cfg", "feature=\"enabled\"", "--cfg", "clippy"]
                    .map(OsString::from)
                    .to_vec()
            )
        );
        let args = ["--cap-lints=allow"].map(OsString::from);
        assert_eq!(
            Invocation::new(&args, &environment)
                .response_inputs(&args, directory.path())?
                .0,
            [] as [PathBuf; 0]
        );
        Ok(())
    }
}
