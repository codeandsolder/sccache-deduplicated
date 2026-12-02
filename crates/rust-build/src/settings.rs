use crate::Platform;
use anyhow::{Context, Result, bail, ensure};
use std::{
    collections::BTreeMap,
    ffi::{OsStr, OsString},
    fs,
    path::{Path, PathBuf},
    process::Command,
};
use toml::{Table, Value};

#[derive(Debug)]
pub struct Toolchain {
    pub rustc: PathBuf,
    pub clippy: Option<PathBuf>,
    pub rustdoc: Option<PathBuf>,
    pub host: Platform,
    pub target: Platform,
    pub version: String,
    pub explicit_target: Option<OsString>,
}

fn output(command: &mut Command) -> Result<String> {
    let result = command.output()?;
    ensure!(
        result.status.success(),
        "{}: {}",
        command.get_program().to_string_lossy(),
        String::from_utf8_lossy(&result.stderr)
    );
    Ok(String::from_utf8(result.stdout)?.trim_end().to_owned())
}

/// Resolve the explicitly selected tool or the active toolchain executable.
///
/// # Errors
/// Unavailable executable or failed toolchain selection.
pub fn tool(
    name: &str,
    explicit: Option<&Path>,
    toolchain: Option<&str>,
    cwd: &Path,
) -> Result<PathBuf> {
    let path = std::env::var_os("PATH");
    if let Some(executable) = explicit {
        return Ok(which::which_in(executable, path, cwd)?);
    }
    // A missing rustup executable permits an ordinary system installation.
    // A present but failing rustup must not silently change the toolchain.
    let rustup = match which::which_in("rustup", path.clone(), cwd) {
        Ok(rustup) => rustup,
        Err(which::Error::CannotFindBinaryPath) if toolchain.is_none() => {
            return Ok(which::which_in(name, path, cwd)?);
        }
        Err(error) => return Err(error.into()),
    };
    let mut command = Command::new(rustup);
    command.current_dir(cwd).arg("which");
    if let Some(toolchain) = toolchain {
        command.args(["--toolchain", toolchain]);
    }
    let executable = PathBuf::from(output(command.arg(name))?);
    ensure!(
        executable.is_absolute() && executable.is_file(),
        "rustup returned an invalid {name} executable"
    );
    Ok(executable)
}

/// Select a companion executable from the actual compiler installation.
///
/// # Errors
/// Returns an error if the requested executable is absent or escapes the
/// selected installation.
pub fn installation_tool(root: &Path, name: &str) -> Result<PathBuf> {
    let path = root
        .join("bin")
        .join(format!("{name}{}", std::env::consts::EXE_SUFFIX));
    ensure!(path.is_file(), "{name} missing from selected installation");
    ensure!(
        path.canonicalize()?.starts_with(root),
        "{name} escapes the selected installation"
    );
    Ok(path)
}

impl Toolchain {
    /// Inspect the active compiler and its host and target configurations.
    ///
    /// # Errors
    /// Missing tools, failed compiler probes or invalid target configuration.
    pub fn discover(
        cwd: &Path,
        rustc: Option<&Path>,
        toolchain: Option<&str>,
        target: Option<&OsStr>,
        clippy: bool,
        docs: bool,
    ) -> Result<Self> {
        let rustc = tool("rustc", rustc, toolchain, cwd)?;
        Self::from_compiler(cwd, rustc, target, clippy, docs, None)
    }

    /// Use a specific complete installation (e.g. a read-only ZFS snapshot).
    /// Never pick companion executables from an unrelated live rustup tree.
    ///
    /// # Errors
    /// Invalid installation, missing tools or failed compiler probes.
    pub fn from_root(
        cwd: &Path,
        root: &Path,
        target: Option<&OsStr>,
        clippy: bool,
        docs: bool,
    ) -> Result<Self> {
        let root = cwd.join(root).canonicalize()?;
        let compiler = root
            .join("bin")
            .join(format!("rustc{}", std::env::consts::EXE_SUFFIX));
        Self::from_compiler(cwd, compiler, target, clippy, docs, Some(&root))
    }

    fn from_compiler(
        cwd: &Path,
        rustc: PathBuf,
        target: Option<&OsStr>,
        clippy: bool,
        docs: bool,
        root: Option<&Path>,
    ) -> Result<Self> {
        let sysroot = PathBuf::from(output(
            Command::new(&rustc).current_dir(cwd).arg("--print=sysroot"),
        )?)
        .canonicalize()?;
        if let Some(root) = root {
            ensure!(
                rustc.canonicalize()?.starts_with(root),
                "rustc escapes the selected installation"
            );
            ensure!(
                sysroot == root,
                "rustc reported a different sysroot: {}",
                sysroot.display()
            );
        }
        let version = output(Command::new(&rustc).current_dir(cwd).arg("-vV"))?;
        let host = version
            .lines()
            .find_map(|line| line.strip_prefix("host: "))
            .context("rustc has no host triple")?
            .to_owned();
        let host_cfg = output(
            Command::new(&rustc)
                .current_dir(cwd)
                .args(["--print", "cfg"]),
        )?;
        let host = Platform::parse(host, &host_cfg)?;
        let target_platform = if let Some(target) = target {
            let target_cfg = output(
                Command::new(&rustc)
                    .current_dir(cwd)
                    .args(["--print", "cfg", "--target"])
                    .arg(target),
            )?;
            let triple = Path::new(target)
                .file_stem()
                .and_then(OsStr::to_str)
                .context("target name is not UTF-8")?;
            Platform::parse(triple.into(), &target_cfg)?
        } else {
            host.clone()
        };
        let clippy = clippy
            .then(|| installation_tool(&sysroot, "clippy-driver"))
            .transpose()?;
        let rustdoc = docs
            .then(|| installation_tool(&sysroot, "rustdoc"))
            .transpose()?;
        Ok(Self {
            rustc,
            clippy,
            rustdoc,
            host,
            target: target_platform,
            version,
            explicit_target: target.map(OsStr::to_owned),
        })
    }

    /// Ask the selected compiler for its exact output naming convention.
    ///
    /// # Errors
    /// Unsupported crate types, target or failed compiler query.
    pub fn filenames(&self, crate_types: &[String], host: bool, test: bool) -> Result<Vec<String>> {
        let mut command = Command::new(&self.rustc);
        command
            .args([
                "--print=file-names",
                "--crate-name",
                "sccache_probe",
                "--crate-type",
            ])
            .arg(crate_types.join(","));
        command.args(["-C", "extra-filename=-sccache_tag"]);
        if test {
            command.arg("--test");
        }
        if !host && let Some(target) = &self.explicit_target {
            command.arg("--target").arg(target);
        }
        command.arg("-").stdin(std::process::Stdio::null());
        Ok(output(&mut command)?.lines().map(str::to_owned).collect())
    }
}

#[derive(Default, Debug)]
pub struct Settings {
    pub environment: BTreeMap<OsString, OsString>,
    pub document: Table,
}

fn merge(parent: &mut Table, child: Table) {
    for (name, value) in child {
        if let Some(Value::Table(existing)) = parent.get_mut(&name)
            && let Value::Table(child) = &value
        {
            merge(existing, child.clone());
        } else {
            parent.insert(name, value);
        }
    }
}

fn flags(value: &Value) -> Result<Vec<OsString>> {
    match value {
        Value::Array(values) => values
            .iter()
            .map(|value| {
                Ok(OsString::from(
                    value.as_str().context("rustflags entry not string")?,
                ))
            })
            .collect(),
        Value::String(value) => Ok(value.split_whitespace().map(OsString::from).collect()),
        _ => bail!("invalid rustflags"),
    }
}

impl Settings {
    /// Merge configuration layers and the invocation environment.
    ///
    /// # Errors
    /// Unreadable or malformed configuration.
    pub fn load(cwd: &Path, import_root: Option<&Path>) -> Result<Self> {
        let mut result = Self {
            environment: std::env::vars_os().collect(),
            document: Table::new(),
        };
        let paths = import_root.into_iter().map(Path::to_path_buf).chain(
            cwd.ancestors()
                .collect::<Vec<_>>()
                .into_iter()
                .rev()
                .map(|p| p.join(".cargo")),
        );
        for dir in paths {
            let path = dir.join("config.toml");
            let path = if path.exists() {
                path
            } else {
                dir.join("config")
            };
            if !path.is_file() {
                continue;
            }
            let mut table: Table = toml::from_str(&fs::read_to_string(&path)?)
                .with_context(|| format!("parse {}", path.display()))?;
            if let Some(env) = table.get("env").and_then(Value::as_table) {
                for (key, value) in env {
                    let (value, force, relative) = match value {
                        Value::String(v) => (v.as_str(), false, false),
                        Value::Table(t) => (
                            t.get("value")
                                .and_then(Value::as_str)
                                .context("invalid configured env value")?,
                            t.get("force").and_then(Value::as_bool).unwrap_or(false),
                            t.get("relative").and_then(Value::as_bool).unwrap_or(false),
                        ),
                        _ => bail!("invalid env configuration for {key}"),
                    };
                    if force || !result.environment.contains_key(OsStr::new(key)) {
                        let value = if relative {
                            dir.parent()
                                .context("config has no parent")?
                                .join(value)
                                .into_os_string()
                        } else {
                            value.into()
                        };
                        result.environment.insert(key.into(), value);
                    }
                }
            }
            if let Some(value) = table
                .get_mut("build")
                .and_then(Value::as_table_mut)
                .and_then(|build| build.get_mut("toolchain-root"))
            {
                let root = Path::new(
                    value
                        .as_str()
                        .context("build.toolchain-root must be a path")?,
                );
                let root = if root.is_absolute() {
                    root.to_path_buf()
                } else {
                    dir.parent().context("config has no parent")?.join(root)
                };
                *value = Value::String(
                    root.to_str()
                        .context("toolchain root must be UTF-8")?
                        .to_owned(),
                );
            }
            merge(&mut result.document, table);
        }
        // Never inherit another tool's jobserver or incremental policy.
        for key in [
            "CARGO_MAKEFLAGS",
            "MAKEFLAGS",
            "MFLAGS",
            "CARGO_INCREMENTAL",
            "CARGO_BUILD_INCREMENTAL",
            "RUSTFLAGS",
            "CARGO_ENCODED_RUSTFLAGS",
        ] {
            if matches!(key, "RUSTFLAGS" | "CARGO_ENCODED_RUSTFLAGS") {
                continue;
            }
            result.environment.remove(OsStr::new(key));
        }
        Ok(result)
    }

    /// Return the configured installation root, when present.
    pub fn toolchain_root(&self) -> Option<&Path> {
        self.document
            .get("build")
            .and_then(Value::as_table)
            .and_then(|build| build.get("toolchain-root"))
            .and_then(Value::as_str)
            .map(Path::new)
    }

    /// Return the configured final output directory.
    pub fn target_dir(&self) -> Option<&Path> {
        self.environment
            .get(OsStr::new("CARGO_TARGET_DIR"))
            .map(Path::new)
            .or_else(|| {
                self.document
                    .get("build")
                    .and_then(Value::as_table)
                    .and_then(|v| v.get("target-dir"))
                    .and_then(Value::as_str)
                    .map(Path::new)
            })
    }

    /// Return the configured compiler target.
    #[must_use = "use the configured target"]
    pub fn target(&self) -> Option<&str> {
        self.environment
            .get(OsStr::new("CARGO_BUILD_TARGET"))
            .and_then(|v| v.to_str())
            .or_else(|| {
                self.document
                    .get("build")
                    .and_then(Value::as_table)
                    .and_then(|v| v.get("target"))
                    .and_then(Value::as_str)
            })
    }

    /// Resolve compiler flags using host and target precedence.
    ///
    /// # Errors
    /// Invalid flags or target selectors.
    pub fn rustflags(
        &self,
        platform: &Platform,
        host: bool,
        explicit_target: bool,
    ) -> Result<Vec<OsString>> {
        if host && explicit_target {
            return Ok(Vec::new());
        }
        if let Some(value) = self.environment.get(OsStr::new("CARGO_ENCODED_RUSTFLAGS")) {
            return Ok(value
                .to_string_lossy()
                .split('\u{1f}')
                .filter(|v| !v.is_empty())
                .map(OsString::from)
                .collect());
        }
        if let Some(value) = self.environment.get(OsStr::new("RUSTFLAGS")) {
            return Ok(value
                .to_string_lossy()
                .split_whitespace()
                .map(OsString::from)
                .collect());
        }
        if let Some(value) = self.target_env(platform, "rustflags") {
            return Ok(value
                .to_string_lossy()
                .split_whitespace()
                .map(OsString::from)
                .collect());
        }
        let mut result = Vec::new();
        if let Some(targets) = self.document.get("target").and_then(Value::as_table) {
            for (selector, value) in targets {
                if platform.matches(selector)?
                    && let Some(value) = value.as_table().and_then(|t| t.get("rustflags"))
                {
                    result.extend(flags(value)?);
                }
            }
        }
        if result.is_empty()
            && let Some(value) = self
                .document
                .get("build")
                .and_then(Value::as_table)
                .and_then(|t| t.get("rustflags"))
        {
            result = flags(value)?;
        }
        Ok(result)
    }

    fn target_setting(&self, platform: &Platform, name: &str) -> Result<Option<Value>> {
        let Some(targets) = self.document.get("target").and_then(Value::as_table) else {
            return Ok(None);
        };
        if let Some(value) = targets
            .get(&platform.triple)
            .and_then(Value::as_table)
            .and_then(|t| t.get(name))
        {
            return Ok(Some(value.clone()));
        }
        let mut selected = None;
        for (selector, value) in targets {
            if selector.starts_with("cfg(")
                && platform.matches(selector)?
                && let Some(value) = value.as_table().and_then(|t| t.get(name))
            {
                ensure!(selected.is_none(), "multiple matching cfg {name} settings");
                selected = Some(value.clone());
            }
        }
        Ok(selected)
    }

    fn target_env(&self, platform: &Platform, name: &str) -> Option<&OsString> {
        let variable = format!(
            "CARGO_TARGET_{}_{}",
            platform.triple.replace('-', "_").to_uppercase(),
            name.to_uppercase()
        );
        self.environment.get(OsStr::new(&variable))
    }

    /// Resolve the target-specific linker.
    ///
    /// # Errors
    /// Invalid target selection or linker configuration.
    pub fn linker(&self, platform: &Platform) -> Result<Option<OsString>> {
        if let Some(value) = self.target_env(platform, "linker") {
            return Ok(Some(value.clone()));
        }
        self.target_setting(platform, "linker")?
            .map(|value| Ok(value.as_str().context("linker is not a string")?.into()))
            .transpose()
    }

    /// Resolve the target-specific executable runner and its arguments.
    ///
    /// # Errors
    /// Malformed configuration or unavailable runner executable.
    pub fn runner(
        &self,
        platform: &Platform,
        cwd: &Path,
    ) -> Result<Option<(PathBuf, Vec<OsString>)>> {
        let mut words = if let Some(value) = self.target_env(platform, "runner") {
            value
                .to_string_lossy()
                .split_whitespace()
                .map(OsString::from)
                .collect()
        } else if let Some(value) = self.target_setting(platform, "runner")? {
            flags(&value)?
        } else {
            return Ok(None);
        };
        ensure!(!words.is_empty(), "empty target runner");
        let executable = words.remove(0);
        let executable =
            which::which_in(executable, self.environment.get(OsStr::new("PATH")), cwd)?;
        Ok(Some((executable, words)))
    }
}

#[cfg(all(test, unix))]
mod installation_tests {
    use super::*;
    use std::os::unix::fs::symlink;

    #[test]
    fn companion_must_belong_to_selected_installation() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let root = temp.path().join("toolchain");
        fs::create_dir_all(root.join("bin"))?;
        assert!(installation_tool(&root, "rustdoc").is_err());
        let outside = temp.path().join("rustdoc");
        fs::write(&outside, b"unrelated tool")?;
        symlink(outside, root.join("bin/rustdoc"))?;
        assert!(installation_tool(&root, "rustdoc").is_err());
        fs::remove_file(root.join("bin/rustdoc"))?;
        fs::write(root.join("bin/rustdoc"), b"selected tool")?;
        assert_eq!(
            installation_tool(&root, "rustdoc")?,
            root.join("bin/rustdoc")
        );
        Ok(())
    }
}
