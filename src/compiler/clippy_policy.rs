//! Clippy driver selection, environment controls and nearest-policy discovery.

use std::{
    collections::HashSet,
    ffi::{OsStr, OsString},
    path::{Path, PathBuf},
};

use super::canonical_paths::CanonicalRustPaths;
use crate::util::Digest;

const ARGS_SEPARATOR: &str = "__CLIPPY_HACKERY__";

/// Driver-specific controls passed to native Clippy processes. These are
/// potential opaque macro inputs as well as inputs to the driver itself.
pub(super) fn driver_environment_variable(name: &OsStr) -> bool {
    matches!(
        name.to_str(),
        Some(
            "CLIPPY_ARGS"
                | "CLIPPY_CONF_DIR"
                | "CLIPPY_DISABLE_DOCS_LINKS"
                | "CARGO_PKG_RUST_VERSION"
                | "CARGO_PRIMARY_PACKAGE"
        )
    )
}

/// The driver's lint execution branch is distinct from its Cargo rebuild
/// tracking. Match Clippy's argument scan, including separate and joined
/// operands and the force-warn exception to --cap-lints=allow.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct DriverSelection {
    capped: bool,
    no_deps: bool,
    primary: bool,
}

impl DriverSelection {
    pub(super) fn discover(arguments: &[OsString], environment: &[(OsString, OsString)]) -> Self {
        let value = |name| {
            environment
                .iter()
                .rev()
                .find_map(|(key, value)| (key == name).then_some(value))
                .and_then(|value| value.to_str())
        };
        let matches_option = |name: &str, predicate: fn(&str) -> bool| {
            let mut arguments = arguments.iter().filter_map(|arg| arg.to_str());
            while let Some(argument) = arguments.next() {
                let (key, joined) = argument
                    .split_once('=')
                    .map_or((argument, None), |(key, value)| (key, Some(value)));
                if key == name && joined.or_else(|| arguments.next()).is_some_and(predicate) {
                    return true;
                }
            }
            false
        };
        Self {
            capped: matches_option("--cap-lints", |value| value == "allow")
                && !matches_option("--force-warn", |value| value.contains("clippy::")),
            no_deps: value("CLIPPY_ARGS")
                .unwrap_or_default()
                .split(ARGS_SEPARATOR)
                .any(|arg| arg == "--no-deps"),
            primary: value("CARGO_PRIMARY_PACKAGE").is_some(),
        }
    }

    pub(super) const fn inactive(self) -> bool {
        self.capped || (self.no_deps && !self.primary)
    }

    pub(super) const fn primary_selects_lints(self) -> bool {
        self.no_deps && !self.capped && self.primary
    }

    /// Normalize only controls proven not to be consumed by the Rust
    /// program. The real driver still executes in its original lint mode.
    pub(super) fn normalize_environment(
        self,
        environment: &mut Vec<(OsString, OsString)>,
        observed: &HashSet<OsString>,
        opaque: bool,
        synthetic_args: bool,
    ) {
        // An opaque proc macro can use std::env without a rustc env-dep
        // record. Never rewrite its driver-control values.
        if opaque {
            return;
        }
        let inactive = self.inactive();
        let synthetic_args =
            inactive && synthetic_args && !observed.contains(OsStr::new("CLIPPY_ARGS"));
        environment.retain(|(name, _)| {
            if observed.contains(name) {
                return true;
            }
            match name.to_str() {
                Some("CARGO_PRIMARY_PACKAGE") => self.primary_selects_lints(),
                Some("CLIPPY_ARGS") => !synthetic_args,
                Some(
                    "CLIPPY_CONF_DIR" | "CLIPPY_DISABLE_DOCS_LINKS" | "CARGO_PKG_RUST_VERSION",
                ) => !inactive,
                _ => true,
            }
        });
        if self.primary_selects_lints() && !observed.contains(OsStr::new("CARGO_PRIMARY_PACKAGE")) {
            for (name, value) in environment.iter_mut() {
                if name == "CARGO_PRIMARY_PACKAGE" {
                    *value = "1".into();
                }
            }
        }
        // --no-deps must still disable linting for a dependency. A cap
        // alone needs no additional flags, while the other branch needs
        // only this single driver option.
        if synthetic_args && !self.capped {
            environment.push(("CLIPPY_ARGS".into(), "--no-deps".into()));
        }
    }
}

#[derive(Clone, Debug)]
pub(super) struct ClippyPolicy {
    pub(super) start: PathBuf,
    pub(super) files: Vec<PathBuf>,
    pub(super) directories: Vec<PathBuf>,
    selected_directory: Option<PathBuf>,
    physical_names: bool,
}

impl ClippyPolicy {
    pub(super) fn discover(environment: &[(OsString, OsString)], cwd: &Path) -> Option<Self> {
        let start = ["CLIPPY_CONF_DIR", "CARGO_MANIFEST_DIR"]
            .into_iter()
            .find_map(|name| {
                environment
                    .iter()
                    .rev()
                    .find_map(|(key, value)| (key == name).then_some(value))
            })
            .map_or_else(|| cwd.to_owned(), |value| cwd.join(value));
        // The compiler's own discovery reports invalid search origins.
        Some(Self::from_start(start.canonicalize().ok()?))
    }

    pub(super) fn from_start(start: PathBuf) -> Self {
        let mut files = Vec::new();
        let mut directories = Vec::new();
        if start.is_dir() {
            directories.push(start.clone());
        } else if start.is_file() {
            // Clippy canonicalizes its origin before walking ancestors,
            // even when an unusual explicit origin names a regular file.
            files.push(start.clone());
        }
        let mut selected_directory = None;
        let mut physical_names = false;
        for directory in start.ancestors() {
            let entries = [".clippy.toml", "clippy.toml"].map(|name| directory.join(name));
            if !entries.iter().any(|entry| entry.is_file()) {
                continue;
            }
            selected_directory = Some(directory.to_owned());
            for entry in entries {
                if let Ok(resolved) = entry.canonicalize() {
                    physical_names |= entry != resolved;
                    if resolved.is_file() {
                        files.push(entry);
                    } else if resolved.is_dir() {
                        // Clippy may mention an existing second filename in
                        // its duplicate-config warning. Retain its topology,
                        // not the unrelated files inside a directory.
                        directories.push(entry);
                    }
                }
            }
            break;
        }
        Self {
            start,
            files,
            directories,
            selected_directory,
            physical_names,
        }
    }

    pub(super) fn mapping_root(&self) -> &Path {
        self.selected_directory.as_deref().unwrap_or(&self.start)
    }

    pub(super) fn canonical_visible(&self, paths: &CanonicalRustPaths) -> bool {
        // The canonical input packager currently realizes file aliases as
        // regular files. Clippy canonicalizes the selected filename itself;
        // preserve the physical namespace for symlinked policies.
        !self.physical_names
            && paths.root_is_known(&self.start)
            && self.selected_directory.as_ref().is_none_or(|directory| {
                paths.root_is_known(directory)
                    && paths
                        .to_canonical(&self.start)
                        .starts_with(paths.to_canonical(directory))
                    && self
                        .files
                        .iter()
                        .filter(|file| file.parent() == Some(directory))
                        .all(|file| {
                            paths.to_canonical(file).parent()
                                == Some(paths.to_canonical(directory).as_path())
                        })
            })
    }

    pub(super) fn hash_identity(
        &self,
        digest: &mut Digest,
        canonical: Option<&CanonicalRustPaths>,
    ) {
        // File contents are independently hashed as selected source inputs.
        // Names and directory presence affect selection and diagnostics.
        for (role, path) in self
            .files
            .iter()
            .map(|path| (b"file".as_slice(), path))
            .chain(
                self.directories
                    .iter()
                    .filter(|path| *path != &self.start)
                    .map(|path| (b"directory".as_slice(), path)),
            )
        {
            digest.delimiter(role);
            let logical = canonical.map_or_else(|| path.clone(), |paths| paths.to_canonical(path));
            digest.delimiter(logical.as_os_str().as_encoded_bytes());
            if let Ok(resolved) = path.canonicalize()
                && resolved != *path
            {
                let logical = canonical
                    .map_or_else(|| resolved.clone(), |paths| paths.to_canonical(&resolved));
                digest.delimiter(b"resolved");
                digest.delimiter(logical.as_os_str().as_encoded_bytes());
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use anyhow::Result;
    use std::fs;

    #[test]
    fn driver_selection_and_normalization_preserve_effective_lint_mode() {
        let selection = |args: &[&str], env: &[(OsString, OsString)]| {
            DriverSelection::discover(
                &args.iter().copied().map(OsString::from).collect::<Vec<_>>(),
                env,
            )
        };
        let empty = HashSet::new();
        let raw = [
            (
                "CLIPPY_ARGS",
                "--no-deps__CLIPPY_HACKERY__-Dclippy::pedantic",
            ),
            ("CLIPPY_CONF_DIR", "/policy"),
            ("CLIPPY_DISABLE_DOCS_LINKS", "1"),
            ("CARGO_PKG_RUST_VERSION", "1.90"),
        ]
        .map(|(name, value)| (name.into(), value.into()))
        .to_vec();
        let no_deps = selection(&[], &raw);
        assert!(no_deps.inactive());
        let mut normalized = raw.clone();
        no_deps.normalize_environment(&mut normalized, &empty, false, true);
        assert_eq!(normalized, [("CLIPPY_ARGS".into(), "--no-deps".into())]);
        assert!(selection(&[], &normalized).inactive());

        let mut primary = raw.clone();
        primary.push(("CARGO_PRIMARY_PACKAGE".into(), String::new().into()));
        let mode = selection(&[], &primary);
        assert!(!mode.inactive());
        assert!(mode.primary_selects_lints());
        mode.normalize_environment(&mut primary, &empty, false, false);
        assert!(primary.contains(&("CARGO_PRIMARY_PACKAGE".into(), "1".into())));
        assert!(!selection(&[], &primary).inactive());

        for args in [
            vec!["--cap-lints", "allow"],
            vec!["--cap-lints=allow", "--force-warn=unused_variables"],
        ] {
            let mode = selection(&args, &primary);
            assert!(mode.inactive());
            let mut environment = primary.clone();
            mode.normalize_environment(&mut environment, &empty, false, true);
            assert!(environment.is_empty());
            assert!(selection(&args, &environment).inactive());
        }
        let forced = [
            "--cap-lints",
            "allow",
            "--force-warn",
            "clippy::unwrap_used",
        ];
        assert!(!selection(&forced, &primary).inactive());
        assert!(selection(&forced, &raw).inactive());
        let mut opaque = raw.clone();
        no_deps.normalize_environment(&mut opaque, &empty, true, true);
        assert_eq!(opaque, raw);
        let explicit = HashSet::from(["CLIPPY_ARGS".into(), "CLIPPY_CONF_DIR".into()]);
        let mut environment = raw.clone();
        no_deps.normalize_environment(&mut environment, &explicit, false, true);
        assert_eq!(environment, raw[..2]);
    }

    #[test]
    fn search_origin_precedence_and_nearest_directory() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let root = temp.path().canonicalize()?;
        for dir in ["cwd/child", "manifest/child", "external/child"] {
            fs::create_dir_all(root.join(dir))?;
        }
        for file in [
            "cwd/.clippy.toml",
            "manifest/clippy.toml",
            "external/clippy.toml",
            "external/.clippy.toml",
        ] {
            fs::write(root.join(file), "disallowed-names = []")?;
        }
        let cwd = root.join("cwd/child");
        let manifest = (
            "CARGO_MANIFEST_DIR".into(),
            root.join("manifest/child").into_os_string(),
        );
        let explicit = (
            "CLIPPY_CONF_DIR".into(),
            root.join("external/child").into_os_string(),
        );
        let implicit = ClippyPolicy::discover(&[], &cwd).unwrap();
        assert_eq!(implicit.files, [root.join("cwd/.clippy.toml")]);
        let cargo = ClippyPolicy::discover(std::slice::from_ref(&manifest), &cwd).unwrap();
        assert_eq!(cargo.files, [root.join("manifest/clippy.toml")]);
        let policy = ClippyPolicy::discover(&[manifest, explicit], &cwd).unwrap();
        assert_eq!(
            policy.files,
            [
                root.join("external/.clippy.toml"),
                root.join("external/clippy.toml")
            ]
        );
        fs::write(
            root.join("external/child/clippy.toml"),
            "disallowed-names = []",
        )?;
        let nearest = ClippyPolicy::from_start(root.join("external/child"));
        assert_eq!(nearest.files, [root.join("external/child/clippy.toml")]);
        Ok(())
    }
}
