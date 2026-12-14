use crate::{
    Platform,
    filenames::{FilenamePattern, PROBE_NAME, PROBE_TAG, validate_compiler_flags},
    workspace_io::Reader,
};
use anyhow::{Context, Result, bail, ensure};
use semver::Version;
use std::{
    collections::{BTreeMap, BTreeSet},
    ffi::{OsStr, OsString},
    path::{Path, PathBuf},
    process::Command,
    sync::Arc,
};
use toml::{Table, Value};

#[derive(Debug)]
pub struct Toolchain {
    pub rustc: PathBuf,
    sysroot: Option<PathBuf>,
    probe_cwd: PathBuf,
    pub host: Platform,
    pub target: Platform,
    pub version: String,
    pub release: Version,
    pub explicit_target: Option<OsString>,
    host_flags: Arc<CompilerFlags>,
    target_flags: Arc<CompilerFlags>,
}

#[derive(Debug)]
struct CompilerFlags {
    arguments: Vec<OsString>,
    encoded: OsString,
}

impl CompilerFlags {
    fn new(arguments: Vec<OsString>) -> Self {
        let encoded = arguments.join(OsStr::new("\u{1f}"));
        Self { arguments, encoded }
    }
}

fn output(command: &mut Command) -> Result<String> {
    let result = command.output()?;
    query_output(command.get_program(), result)
}

fn query_output(program: &OsStr, result: std::process::Output) -> Result<String> {
    ensure!(
        result.status.success(),
        "{}: {}",
        program.to_string_lossy(),
        String::from_utf8_lossy(&result.stderr)
    );
    Ok(String::from_utf8(result.stdout)?.trim_end().to_owned())
}

/// The executor owns the lifetime and memo policy of synthetic compiler
/// queries. The planner supplies the exact effective command and never
/// needs to know how its answer was obtained.
pub trait CompilerQueries: std::fmt::Debug + Send + Sync {
    /// Run a source-free target or output naming query with empty stdin.
    ///
    /// # Errors
    /// The selected compiler or query service failed.
    fn query(&self, command: &mut Command) -> Result<std::process::Output>;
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

/// Native Clippy is a companion of the exact selected Rust installation.
/// Never select the stock driver or another toolchain as a fallback.
fn installation_compilers(root: &Path) -> Result<Option<sccache_build::CompilerDescriptors>> {
    match std::fs::File::open(root.join(sccache_build::COMPILER_METADATA_PATH)) {
        Ok(file) => Ok(Some(sccache_build::read_compiler_descriptors(file)?)),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            #[cfg(target_os = "linux")]
            {
                use std::os::unix::ffi::OsStrExt;
                let file = match std::fs::File::open(
                    Path::new("/run/sccache-environment")
                        .join(sccache_build::COMPILER_METADATA_PATH),
                ) {
                    Ok(file) => file,
                    Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
                    Err(error) => return Err(error.into()),
                };
                let relative = root.strip_prefix("/")?.as_os_str().as_bytes();
                let mut prefix = relative.to_vec();
                if !prefix.is_empty() {
                    prefix.push(b'/');
                }
                let mut compilers = sccache_build::CompilerDescriptors::default();
                for (path, driver) in sccache_build::read_compiler_descriptors(file)? {
                    if let Some(path) = path.as_bytes().strip_prefix(prefix.as_slice())
                        && !path.is_empty()
                    {
                        compilers.insert(sccache_build::TreePath::new(path.to_vec())?, driver);
                    }
                }
                if compilers.contains_key(b"bin/rustc".as_slice()) {
                    return Ok(Some(compilers));
                }
            }
            Ok(None)
        }
        Err(error) => Err(error.into()),
    }
}

fn native_clippy(sysroot: &Path, cwd: &Path, version: &str) -> Result<PathBuf> {
    let driver = installation_tool(sysroot, "sccache-clippy-driver")
        .context("install the native Clippy companion for the selected Rust toolchain")?;
    if let Some(compilers) = installation_compilers(sysroot)? {
        use sccache_build::CompilerDriver;
        let key = format!("bin/sccache-clippy-driver{}", std::env::consts::EXE_SUFFIX);
        let Some(CompilerDriver::Rust {
            verbose_version,
            clippy_metadata,
        }) = compilers.get(key.as_bytes())
        else {
            bail!("native Clippy not declared in installation metadata");
        };
        ensure!(
            clippy_metadata.as_deref() == Some(crate::CLIPPY_METADATA_CAPABILITY)
                && verbose_version == version,
            "native Clippy compiler or metadata contract mismatch"
        );
        return Ok(driver);
    }
    let probe = |argument: &str| output(Command::new(&driver).current_dir(cwd).arg(argument));
    ensure!(
        probe("--sccache-clippy-metadata-version")? == crate::CLIPPY_METADATA_CAPABILITY,
        "unsupported native Clippy metadata contract"
    );
    ensure!(
        probe("-vV")? == version,
        "native Clippy compiler version mismatch"
    );
    ensure!(
        PathBuf::from(probe("--print=sysroot")?).canonicalize()? == sysroot,
        "native Clippy reported a different sysroot"
    );
    Ok(driver)
}

/// Compiler identity is sufficient for dependency version resolution. Target
/// normalization, cfg fixed points and companion tools belong to execution.
pub struct CompilerIdentity {
    rustc: PathBuf,
    cwd: PathBuf,
    sysroot: Option<PathBuf>,
    version: String,
    release: Version,
}

impl CompilerIdentity {
    /// Inspect an explicitly supplied executable, never an implicit Rustup selection.
    ///
    /// # Errors
    /// Missing executable or invalid version response.
    pub fn from_executable(cwd: &Path, rustc: &Path) -> Result<Self> {
        let rustc = cwd.join(rustc);
        ensure!(
            rustc.is_file(),
            "explicit compiler is not a file: {}",
            rustc.display()
        );
        Self::inspect(cwd, rustc, None)
    }

    #[cfg(test)]
    pub(crate) fn test_toolchain(cwd: &Path) -> Result<Self> {
        Self::from_executable(cwd, &crate::test_support::rustc()?)
    }

    /// Select a compiler in a declared immutable installation.
    ///
    /// # Errors
    /// Invalid installation, escaping executable or incompatible sysroot.
    pub fn from_root(cwd: &Path, root: &Path) -> Result<Self> {
        let root = cwd.join(root).canonicalize()?;
        let compiler = installation_tool(&root, "rustc")?;
        let compilers =
            installation_compilers(&root)?.context("missing managed compiler descriptors")?;
        let key = format!("bin/rustc{}", std::env::consts::EXE_SUFFIX);
        let Some(sccache_build::CompilerDriver::Rust {
            verbose_version, ..
        }) = compilers.get(key.as_bytes())
        else {
            bail!("rustc not declared in installation metadata");
        };
        Self::from_version(cwd, compiler, Some(root), verbose_version.clone())
    }

    fn inspect(cwd: &Path, rustc: PathBuf, sysroot: Option<PathBuf>) -> Result<Self> {
        // A caller can select the mounted binary directly instead of
        // spelling --toolchain-root. Its immutable metadata is identical.
        if let Some(root) = rustc.parent().and_then(Path::parent)
            && let Some(compilers) = installation_compilers(root)?
        {
            let key = format!("bin/rustc{}", std::env::consts::EXE_SUFFIX);
            let Some(sccache_build::CompilerDriver::Rust {
                verbose_version, ..
            }) = compilers.get(key.as_bytes())
            else {
                bail!("rustc not declared in installation metadata");
            };
            let root = root.canonicalize()?;
            return Self::from_version(cwd, rustc, Some(root), verbose_version.clone());
        }
        let version = output(Command::new(&rustc).current_dir(cwd).arg("-vV"))?;
        Self::from_version(cwd, rustc, sysroot, version)
    }

    fn from_version(
        cwd: &Path,
        rustc: PathBuf,
        sysroot: Option<PathBuf>,
        version: String,
    ) -> Result<Self> {
        let release = Version::parse(
            version
                .lines()
                .find_map(|line| line.strip_prefix("release: "))
                .context("rustc release is missing")?,
        )?;
        Ok(Self {
            rustc,
            cwd: cwd.to_owned(),
            sysroot,
            version,
            release,
        })
    }

    /// The compiler release used for minimum Rust version constraints.
    #[must_use = "use the selected compiler release for dependency resolution"]
    pub const fn release(&self) -> &Version {
        &self.release
    }

    /// Extend the selected compiler identity with the actual build platforms.
    ///
    /// # Errors
    /// Invalid target, host or cfg response.
    pub fn platforms(self, target: Option<&OsStr>, settings: &Settings) -> Result<Toolchain> {
        let Self {
            rustc,
            cwd,
            sysroot,
            version,
            release,
        } = self;
        let cwd = cwd.as_path();
        let target = target
            .map(|target| -> Result<OsString> {
                let path = Path::new(target);
                if path.extension() == Some(OsStr::new("json")) {
                    Ok(cwd.join(path).canonicalize()?.into_os_string())
                } else {
                    Ok(target.to_owned())
                }
            })
            .transpose()?;
        let target = target.as_deref();
        let host = version
            .lines()
            .find_map(|line| line.strip_prefix("host: "))
            .context("rustc has no host triple")?
            .to_owned();
        let (host, host_flags) =
            resolve_platform(&rustc, cwd, settings, &host, None, target.is_some())?;
        let host_flags = Arc::new(CompilerFlags::new(host_flags));
        let (target_platform, target_flags) = if let Some(target) = target {
            let triple = target_name(target)?;
            let (platform, flags) =
                resolve_platform(&rustc, cwd, settings, triple, Some(target), true)?;
            (platform, Arc::new(CompilerFlags::new(flags)))
        } else {
            (host.clone(), Arc::clone(&host_flags))
        };
        Ok(Toolchain {
            rustc,
            sysroot,
            probe_cwd: cwd.to_owned(),
            host,
            target: target_platform,
            version,
            release,
            explicit_target: target.map(OsStr::to_owned),
            host_flags,
            target_flags,
        })
    }
}

fn compiler_sysroot(rustc: &Path, cwd: &Path) -> Result<PathBuf> {
    Ok(PathBuf::from(output(
        Command::new(rustc).current_dir(cwd).arg("--print=sysroot"),
    )?)
    .canonicalize()?)
}

impl Toolchain {
    // Platform resolution does not use a companion installation. Only
    // concrete companion selection needs the sysroot, and explicitly pinned
    // installations have already been verified by CompilerIdentity.
    fn companion_root(&self) -> Result<std::borrow::Cow<'_, Path>> {
        self.sysroot.as_deref().map_or_else(
            || compiler_sysroot(&self.rustc, &self.probe_cwd).map(std::borrow::Cow::Owned),
            |root| Ok(std::borrow::Cow::Borrowed(root)),
        )
    }

    pub(crate) fn clippy(&self) -> Result<PathBuf> {
        native_clippy(&self.companion_root()?, &self.probe_cwd, &self.version)
    }

    pub(crate) fn rustdoc(&self) -> Result<PathBuf> {
        installation_tool(&self.companion_root()?, "rustdoc")
    }

    /// Compiler flags used to derive this exact platform configuration.
    #[must_use = "use the flags belonging to the selected platform"]
    pub fn rustflags(&self, host: bool) -> &[OsString] {
        &self.compiler_flags(host).arguments
    }

    pub(crate) fn encoded_rustflags(&self, host: bool) -> &OsStr {
        &self.compiler_flags(host).encoded
    }

    fn compiler_flags(&self, host: bool) -> &CompilerFlags {
        if host {
            &self.host_flags
        } else {
            &self.target_flags
        }
    }

    /// Ask the selected compiler for its exact output naming convention.
    ///
    /// # Errors
    /// Unsupported crate types, target or failed compiler query.
    pub(crate) fn filenames(
        &self,
        crate_types: &[String],
        host: bool,
        test: bool,
        settings: &Settings,
    ) -> Result<Vec<FilenamePattern>> {
        let mut command = Command::new(&self.rustc);
        command
            .current_dir(&self.probe_cwd)
            .env_clear()
            .envs(&settings.environment)
            .args(self.rustflags(host))
            .args([
                "--print=file-names",
                "--crate-name",
                PROBE_NAME,
                "--crate-type",
            ])
            .arg(crate_types.join(","));
        command
            .arg("-C")
            .arg(format!("extra-filename=-{PROBE_TAG}"));
        if test {
            command.arg("--test");
        }
        if !host && let Some(target) = &self.explicit_target {
            command.arg("--target").arg(target);
        }
        command.arg("-").stdin(std::process::Stdio::null());
        settings
            .compiler_query(&mut command)?
            .lines()
            .map(FilenamePattern::parse)
            .collect()
    }
}

fn normalize_target(base: &Path, target: &OsStr) -> OsString {
    if Path::new(target).extension() == Some(OsStr::new("json")) {
        base.join(target).into_os_string()
    } else {
        target.to_owned()
    }
}

fn target_name(target: &OsStr) -> Result<&str> {
    if Path::new(target).extension() == Some(OsStr::new("json")) {
        Path::new(target).file_stem().and_then(OsStr::to_str)
    } else {
        target.to_str()
    }
    .context("target name is not UTF-8")
}

/// Compiler flags can enable cfg predicates that select additional flags.
/// Resolve the actual fixed point before admitting dependencies or scripts;
/// cycles have no coherent build identity and must fail explicitly.
fn resolve_platform(
    rustc: &Path,
    cwd: &Path,
    settings: &Settings,
    triple: &str,
    target: Option<&OsStr>,
    explicit_target: bool,
) -> Result<(Platform, Vec<OsString>)> {
    let host = target.is_none();
    let mut selected = settings.extra_flags(triple, None, host, explicit_target, "rustflags")?;
    let mut seen = BTreeSet::new();
    loop {
        validate_compiler_flags(&selected)?;
        ensure!(
            seen.insert(selected.clone()),
            "cyclic target cfg and rustflags for {triple}"
        );
        let mut command = Command::new(rustc);
        command
            .current_dir(cwd)
            .env_clear()
            .envs(&settings.environment)
            .args(&selected)
            .args(["--print", "cfg"]);
        if let Some(target) = target {
            command.arg("--target").arg(target);
        }
        let cfg = settings.compiler_query(&mut command)?;
        let platform = Platform::parse(triple.to_owned(), &cfg)?;
        let next = settings.rustflags(&platform, host, explicit_target)?;
        if selected == next {
            return Ok((platform, selected));
        }
        selected = next;
    }
}

#[derive(Default, Debug)]
pub struct Settings {
    pub environment: BTreeMap<OsString, OsString>,
    invocation_environment: BTreeMap<OsString, OsString>,
    pub document: Table,
    compiler_queries: Option<Arc<dyn CompilerQueries>>,
}

fn merge(parent: &mut Table, child: Table) -> Result<()> {
    for (name, value) in child {
        match (parent.get_mut(&name), value) {
            (Some(Value::Table(existing)), Value::Table(child)) => {
                merge(existing, child).with_context(|| format!("merge config key {name}"))?;
            }
            (Some(Value::Array(existing)), Value::Array(mut child)) => existing.append(&mut child),
            (Some(existing), value) => {
                ensure!(
                    std::mem::discriminant(existing) == std::mem::discriminant(&value),
                    "incompatible config value types for {name}"
                );
                *existing = value;
            }
            (None, value) => {
                parent.insert(name, value);
            }
        }
    }
    Ok(())
}

/// Resolve paths while their defining file is still known. Environment
/// tables are different: `relative` and `value` can come from different
/// layers, so retain the value's origin until after merging.
fn normalize_layer(
    table: &mut Table,
    directory: &Path,
    env_origins: &mut BTreeMap<String, PathBuf>,
) -> Result<()> {
    let base = directory.parent().context("config has no parent")?;
    if let Some(build) = table.get_mut("build").and_then(Value::as_table_mut) {
        if let Some(Value::String(target)) = build.get_mut("target") {
            *target = normalize_target(base, OsStr::new(target))
                .into_string()
                .map_err(|_| anyhow::anyhow!("configured target must be UTF-8"))?;
        }
        for key in ["target-dir", "toolchain-root"] {
            if let Some(value) = build.get_mut(key) {
                let root = Path::new(
                    value
                        .as_str()
                        .with_context(|| format!("build.{key} must be a path"))?,
                );
                let root = base.join(root);
                *value = Value::String(
                    root.to_str()
                        .context("configured path must be UTF-8")?
                        .to_owned(),
                );
            }
        }
    }
    if let Some(env) = table.get("env") {
        for (key, entry) in env
            .as_table()
            .context("env configuration must be a table")?
        {
            let defines_value = match entry {
                Value::String(_) => true,
                Value::Table(spec) => spec.contains_key("value"),
                _ => bail!("invalid env configuration for {key}"),
            };
            if defines_value {
                env_origins.insert(key.clone(), base.to_path_buf());
            }
        }
    }
    Ok(())
}

fn apply_configured_environment(
    document: &Table,
    origins: &BTreeMap<String, PathBuf>,
    environment: &mut BTreeMap<OsString, OsString>,
) -> Result<()> {
    if let Some(env) = document.get("env") {
        for (key, entry) in env
            .as_table()
            .context("env configuration must be a table")?
        {
            let (value, force, relative) = match entry {
                Value::String(value) => (value.as_str(), false, false),
                Value::Table(spec) => {
                    let flag = |name| -> Result<bool> {
                        spec.get(name)
                            .map(|value| {
                                value
                                    .as_bool()
                                    .with_context(|| format!("env.{key}.{name} must be a boolean"))
                            })
                            .transpose()
                            .map(|value| value.unwrap_or(false))
                    };
                    (
                        spec.get("value")
                            .and_then(Value::as_str)
                            .with_context(|| format!("env.{key}.value must be a string"))?,
                        flag("force")?,
                        flag("relative")?,
                    )
                }
                _ => bail!("invalid env configuration for {key}"),
            };
            if force || !environment.contains_key(OsStr::new(key)) {
                let value = if relative {
                    origins
                        .get(key)
                        .context("missing configured env value origin")?
                        .join(value)
                        .into_os_string()
                } else {
                    value.into()
                };
                environment.insert(key.into(), value);
            }
        }
    }
    Ok(())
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

fn flag_words(value: &OsStr) -> Result<Vec<OsString>> {
    Ok(value
        .to_str()
        .context("compiler flags must be UTF-8")?
        .split_whitespace()
        .map(OsString::from)
        .collect())
}

/// Environment overrides replace string-valued settings, but append to
/// arrays. Preserve that distinction before flattening the argument list.
fn configured_flags(
    value: Option<&Value>,
    override_value: Option<&OsString>,
) -> Result<Vec<OsString>> {
    if let Some(override_value) = override_value {
        let mut result = if let Some(value @ Value::Array(_)) = value {
            flags(value)?
        } else {
            Vec::new()
        };
        result.extend(flag_words(override_value)?);
        return Ok(result);
    }
    value.map(flags).transpose().map(Option::unwrap_or_default)
}

impl Settings {
    /// Use the executor's compiler query service for native planning.
    pub fn set_compiler_queries(&mut self, queries: Arc<dyn CompilerQueries>) {
        self.compiler_queries = Some(queries);
    }

    fn compiler_query(&self, command: &mut Command) -> Result<String> {
        let result = if let Some(queries) = &self.compiler_queries {
            queries.query(command)?
        } else {
            command.output()?
        };
        query_output(command.get_program(), result)
    }

    /// Merge configuration layers and the invocation environment.
    ///
    /// # Errors
    /// Unreadable or malformed configuration.
    pub fn load(cwd: &Path, import_root: Option<&Path>) -> Result<Self> {
        Self::load_with(
            &mut Reader::default(),
            cwd,
            import_root,
            std::env::vars_os().collect(),
        )
    }

    pub(crate) fn load_with(
        reader: &mut Reader,
        cwd: &Path,
        import_root: Option<&Path>,
        invocation_environment: BTreeMap<OsString, OsString>,
    ) -> Result<Self> {
        let mut result = Self {
            environment: invocation_environment.clone(),
            invocation_environment,
            document: Table::new(),
            compiler_queries: None,
        };
        let paths = import_root.into_iter().map(Path::to_path_buf).chain(
            cwd.ancestors()
                .collect::<Vec<_>>()
                .into_iter()
                .rev()
                .map(|p| p.join(".cargo")),
        );
        let mut loaded = BTreeSet::new();
        let mut env_origins = BTreeMap::new();
        for dir in paths {
            let path = dir.join("config");
            let path = if reader.exists(&path)? {
                path
            } else {
                dir.join("config.toml")
            };
            if !reader.is_file(&path)? || !loaded.insert(reader.canonicalize(&path)?) {
                continue;
            }
            let mut table = reader.document(&path)?;
            normalize_layer(&mut table, &dir, &mut env_origins)?;
            merge(&mut result.document, table)
                .with_context(|| format!("merge {}", path.display()))?;
        }
        if let Some(targets) = result.document.get("target") {
            for selector in targets
                .as_table()
                .context("target configuration must be a table")?
                .keys()
            {
                crate::TargetSelector::parse(selector)?;
            }
        }
        apply_configured_environment(&result.document, &env_origins, &mut result.environment)?;
        // Never inherit another tool's jobserver or incremental policy.
        for key in sccache_build::JOBSERVER_ENV
            .into_iter()
            .chain(["CARGO_INCREMENTAL", "CARGO_BUILD_INCREMENTAL"])
        {
            result.environment.remove(OsStr::new(key));
        }
        Ok(result)
    }

    pub(crate) fn invocation_variable(&self, name: &str) -> Option<&OsStr> {
        self.invocation_environment
            .get(OsStr::new(name))
            .map(OsString::as_os_str)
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
        self.invocation_environment
            .get(OsStr::new("CARGO_TARGET_DIR"))
            .or_else(|| {
                self.invocation_environment
                    .get(OsStr::new("CARGO_BUILD_TARGET_DIR"))
            })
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
        self.invocation_environment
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
        self.extra_flags(
            &platform.triple,
            Some(platform),
            host,
            explicit_target,
            "rustflags",
        )
    }

    /// Resolve rustdoc flags from the same configuration precedence as rustc.
    /// # Errors
    /// Invalid flags or target selectors.
    pub fn rustdocflags(
        &self,
        platform: &Platform,
        host: bool,
        explicit_target: bool,
    ) -> Result<Vec<OsString>> {
        self.extra_flags(
            &platform.triple,
            Some(platform),
            host,
            explicit_target,
            "rustdocflags",
        )
    }

    fn extra_flags(
        &self,
        triple: &str,
        platform: Option<&Platform>,
        host: bool,
        explicit_target: bool,
        key: &str,
    ) -> Result<Vec<OsString>> {
        if host && explicit_target {
            return Ok(Vec::new());
        }
        let uppercase = key.to_uppercase();
        let encoded = format!("CARGO_ENCODED_{uppercase}");
        if let Some(value) = self.invocation_environment.get(OsStr::new(&encoded)) {
            let value = value
                .to_str()
                .context("encoded compiler flags must be UTF-8")?;
            return Ok(if value.is_empty() {
                Vec::new()
            } else {
                value.split('\u{1f}').map(OsString::from).collect()
            });
        }
        if let Some(value) = self.invocation_environment.get(OsStr::new(&uppercase)) {
            return flag_words(value);
        }
        let targets = self.document.get("target").and_then(Value::as_table);
        let triple_flags = targets
            .and_then(|table| table.get(triple))
            .and_then(Value::as_table)
            .and_then(|table| table.get(key));
        let mut result = configured_flags(triple_flags, self.target_env(triple, key))?;
        if let (Some(targets), Some(platform)) = (targets, platform) {
            for (selector, value) in targets {
                if selector.starts_with("cfg(")
                    && platform.matches(selector)?
                    && let Some(value) = value.as_table().and_then(|t| t.get(key))
                {
                    result.extend(flags(value)?);
                }
            }
        }
        if !result.is_empty() {
            return Ok(result);
        }
        let build_flags = self
            .document
            .get("build")
            .and_then(Value::as_table)
            .and_then(|table| table.get(key));
        let variable = format!("CARGO_BUILD_{uppercase}");
        configured_flags(
            build_flags,
            self.invocation_environment.get(OsStr::new(&variable)),
        )
    }

    /// Parse each explicit target/links result once, independently of cfg
    /// selectors or environment overlays. The caller shares the immutable
    /// result between units using the same platform.
    pub(crate) fn script_overrides(
        &self,
        platform: &Platform,
    ) -> Result<BTreeMap<String, Arc<crate::ScriptOutput>>> {
        let Some(target) = self
            .document
            .get("target")
            .map(|value| value.as_table().context("expected target table"))
            .transpose()?
            .and_then(|targets| targets.get(&platform.triple))
        else {
            return Ok(BTreeMap::new());
        };
        target
            .as_table()
            .context("expected target platform table")?
            .iter()
            .filter(|(name, _)| {
                !matches!(
                    name.as_str(),
                    "ar" | "linker" | "runner" | "rustflags" | "rustdocflags"
                )
            })
            .map(|(links, value)| {
                let output = crate::ScriptOutput::from_override(
                    value.as_table().context("expected links override table")?,
                )
                .with_context(|| format!("target.{}.{links}", platform.triple))?;
                Ok((links.clone(), Arc::new(output)))
            })
            .collect()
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

    fn target_env(&self, triple: &str, name: &str) -> Option<&OsString> {
        let variable = format!(
            "CARGO_TARGET_{}_{}",
            triple.replace(['-', '.'], "_").to_uppercase(),
            name.to_uppercase()
        );
        self.invocation_environment.get(OsStr::new(&variable))
    }

    /// Resolve the target-specific linker.
    ///
    /// # Errors
    /// Invalid target selection or linker configuration.
    pub fn linker(&self, platform: &Platform) -> Result<Option<OsString>> {
        if let Some(value) = self.target_env(&platform.triple, "linker") {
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
        let mut words = if let Some(value) = self.target_env(&platform.triple, "runner") {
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
    use std::fs;
    use std::os::unix::fs::symlink;

    #[test]
    fn managed_planner_routes_cfg_and_filename_queries_through_selected_service() -> Result<()> {
        use std::{
            os::unix::process::ExitStatusExt as _,
            process::{ExitStatus, Output},
            sync::Mutex,
        };

        #[derive(Debug, Default)]
        struct Queries {
            seen: Mutex<Vec<(PathBuf, PathBuf, Vec<OsString>)>>,
        }

        impl CompilerQueries for Queries {
            fn query(&self, command: &mut Command) -> Result<Output> {
                let arguments = command.get_args().map(OsString::from).collect::<Vec<_>>();
                let stdout = if arguments.iter().any(|arg| arg == "--print=file-names") {
                    b"libsccache_probe-sccache_tag.rlib\n".to_vec()
                } else {
                    b"unix\n".to_vec()
                };
                self.seen
                    .lock()
                    .map_err(|_| anyhow::anyhow!("query log poisoned"))?
                    .push((
                        PathBuf::from(command.get_program()),
                        command
                            .get_current_dir()
                            .context("missing query cwd")?
                            .to_owned(),
                        arguments,
                    ));
                Ok(Output {
                    status: ExitStatus::from_raw(0),
                    stdout,
                    stderr: Vec::new(),
                })
            }
        }

        let temp = tempfile::tempdir()?;
        let root = temp.path().canonicalize()?;
        fs::create_dir(root.join("bin"))?;
        let rustc = root.join("bin/rustc");
        fs::write(
            &rustc,
            b"not an executable; the service supplies compiler facts",
        )?;
        sccache_build::write_compiler_descriptors(
            fs::File::create(root.join(sccache_build::COMPILER_METADATA_PATH))?,
            &BTreeMap::from([(
                sccache_build::TreePath::new(b"bin/rustc".to_vec())?,
                sccache_build::CompilerDriver::Rust {
                    verbose_version:
                        "rustc 1.99.0\nrelease: 1.99.0\nhost: x86_64-unknown-linux-gnu\n".into(),
                    clippy_metadata: None,
                },
            )]),
        )?;
        let mut settings = Settings::default();
        let queries = Arc::new(Queries::default());
        settings.set_compiler_queries(queries.clone());
        let toolchain = CompilerIdentity::from_root(&root, &root)?.platforms(None, &settings)?;
        assert!(toolchain.host.matches("cfg(unix)")?);
        let patterns = toolchain.filenames(&["rlib".into()], true, false, &settings)?;
        assert_eq!(patterns[0].render("demo", Some("tag")), "libdemo-tag.rlib");
        let seen = queries
            .seen
            .lock()
            .map_err(|_| anyhow::anyhow!("query log poisoned"))?;
        assert_eq!(seen.len(), 2);
        for (program, cwd, _) in seen.iter() {
            assert_eq!(program, &rustc);
            assert_eq!(cwd, &root);
        }
        assert_eq!(seen[0].2, ["--print", "cfg"]);
        assert!(seen[1].2.iter().any(|arg| arg == "--print=file-names"));
        drop(seen);
        Ok(())
    }

    #[test]
    fn native_clippy_requires_the_selected_compiler_and_contract() -> Result<()> {
        use std::os::unix::fs::PermissionsExt;
        let temp = tempfile::tempdir()?;
        let root = temp.path().canonicalize()?;
        let bin = root.join("bin");
        fs::create_dir(&bin)?;
        let driver = bin.join("sccache-clippy-driver");
        let fixture = |capability: &str, version: &str, sysroot: &Path| -> Result<()> {
            let script = format!(
                "#!/bin/sh\ncase \"$1\" in\n--sccache-clippy-metadata-version) printf '%s\\n' {capability:?};;\n-vV) printf '%s\\n' {version:?};;\n--print=sysroot) printf '%s\\n' {sysroot:?};;\n*) exit 1;;\nesac\n"
            );
            fs::write(&driver, script)?;
            fs::set_permissions(&driver, fs::Permissions::from_mode(0o755))?;
            Ok(())
        };
        fs::write(bin.join("clippy-driver"), b"stock driver")?;
        assert!(native_clippy(&root, &root, "selected version").is_err());
        fixture("unknown ABI", "selected version", &root)?;
        assert!(native_clippy(&root, &root, "selected version").is_err());
        fixture(
            crate::CLIPPY_METADATA_CAPABILITY,
            "different version",
            &root,
        )?;
        assert!(native_clippy(&root, &root, "selected version").is_err());
        fixture(crate::CLIPPY_METADATA_CAPABILITY, "selected version", &bin)?;
        assert!(native_clippy(&root, &root, "selected version").is_err());
        fixture(crate::CLIPPY_METADATA_CAPABILITY, "selected version", &root)?;
        assert_eq!(native_clippy(&root, &root, "selected version")?, driver);
        assert_eq!(fs::read(bin.join("clippy-driver"))?, b"stock driver");
        Ok(())
    }

    #[test]
    fn platform_selection_does_not_query_companion_sysroot() -> Result<()> {
        use std::os::unix::fs::PermissionsExt;
        let temp = tempfile::tempdir()?;
        let root = temp.path().canonicalize()?;
        let bin = root.join("bin");
        fs::create_dir(&bin)?;
        let rustc = bin.join("rustc");
        let probe_log = root.join("probes");
        let script = format!(
            r#"#!/bin/sh
printf '%s\n' "$*" >> {probe_log:?}
case "$*" in
-vV) printf 'rustc 1.99.0\nrelease: 1.99.0\nhost: x86_64-unknown-linux-gnu\n' ;;
'--print cfg') printf 'unix\n' ;;
--print=sysroot) printf '%s\n' {root:?} ;;
*) exit 1 ;;
esac
"#,
        );
        fs::write(&rustc, script)?;
        fs::set_permissions(&rustc, fs::Permissions::from_mode(0o755))?;
        let settings = Settings::default();
        let toolchain =
            CompilerIdentity::from_executable(&root, &rustc)?.platforms(None, &settings)?;
        assert_eq!(fs::read_to_string(&probe_log)?, "-vV\n--print cfg\n");
        assert!(toolchain.rustdoc().is_err());
        assert_eq!(
            fs::read_to_string(&probe_log)?,
            "-vV\n--print cfg\n--print=sysroot\n"
        );
        fs::write(bin.join("rustdoc"), b"selected companion")?;
        assert_eq!(toolchain.rustdoc()?, bin.join("rustdoc"));
        fs::write(&probe_log, b"")?;
        assert!(CompilerIdentity::from_root(&root, &root).is_err());
        assert_eq!(fs::read_to_string(&probe_log)?, "");
        sccache_build::write_compiler_descriptors(
            fs::File::create(root.join(sccache_build::COMPILER_METADATA_PATH))?,
            &BTreeMap::from([(
                sccache_build::TreePath::new(b"bin/rustc".to_vec())?,
                sccache_build::CompilerDriver::Rust {
                    verbose_version:
                        "rustc 1.99.0\nrelease: 1.99.0\nhost: x86_64-unknown-linux-gnu\n".into(),
                    clippy_metadata: None,
                },
            )]),
        )?;
        let pinned = CompilerIdentity::from_root(&root, &root)?.platforms(None, &settings)?;
        assert_eq!(pinned.rustdoc()?, bin.join("rustdoc"));
        assert_eq!(fs::read_to_string(&probe_log)?, "--print cfg\n");
        Ok(())
    }

    #[test]
    fn immutable_installation_selects_compiler_and_clippy_without_discovery() -> Result<()> {
        use sccache_build::{CompilerDriver, TreePath, write_compiler_descriptors};
        let temp = tempfile::tempdir()?;
        let root = temp.path().canonicalize()?;
        fs::create_dir(root.join("bin"))?;
        // Non-executable bytes ensure any subprocess query fails the test.
        fs::write(root.join("bin/rustc"), b"rustc")?;
        fs::write(root.join("bin/sccache-clippy-driver"), b"clippy")?;
        let version = "rustc 1.102.0-nightly (abc 2026-12-02)\nhost: x86_64-unknown-linux-gnu\nrelease: 1.102.0-nightly\n";
        let descriptors = BTreeMap::from([
            (
                TreePath::new(b"bin/rustc".to_vec())?,
                CompilerDriver::Rust {
                    verbose_version: version.into(),
                    clippy_metadata: None,
                },
            ),
            (
                TreePath::new(b"bin/sccache-clippy-driver".to_vec())?,
                CompilerDriver::Rust {
                    verbose_version: version.into(),
                    clippy_metadata: Some(crate::CLIPPY_METADATA_CAPABILITY.into()),
                },
            ),
        ]);
        write_compiler_descriptors(
            fs::File::create(root.join(sccache_build::COMPILER_METADATA_PATH))?,
            &descriptors,
        )?;
        let identity = CompilerIdentity::from_root(&root, &root)?;
        assert_eq!(identity.release(), &Version::parse("1.102.0-nightly")?);
        assert_eq!(
            native_clippy(&root, &root, version)?,
            root.join("bin/sccache-clippy-driver")
        );
        Ok(())
    }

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

#[cfg(test)]
mod configuration_tests {
    use super::*;
    use std::fs;

    #[test]
    fn config_layers_merge_flags_and_resolve_environment_and_paths() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let root = temp.path();
        let member = root.join("member");
        let parent_dir = root.join(".cargo");
        let child_dir = member.join(".cargo");
        let mut parent: Table = toml::from_str(
            r#"
[build]
target-dir = "build-output"
rustflags = ["--cfg", "parent"]
[env]
MERGED = "parent"
RELATIVE = { value = "assets", relative = true }
PRESERVE = "config"
FORCED = { value = "parent" }
"#,
        )?;
        let mut child: Table = toml::from_str(
            r#"
[build]
rustflags = ["--cfg", "child"]
[env]
MERGED = "child"
FORCED = { value = "child", force = true }
"#,
        )?;
        let mut origins = BTreeMap::new();
        normalize_layer(&mut parent, &parent_dir, &mut origins)?;
        normalize_layer(&mut child, &child_dir, &mut origins)?;
        merge(&mut parent, child)?;
        let mut settings = Settings {
            document: parent,
            invocation_environment: BTreeMap::new(),
            compiler_queries: None,
            environment: BTreeMap::from([
                ("PRESERVE".into(), "process".into()),
                ("FORCED".into(), "process".into()),
            ]),
        };
        apply_configured_environment(&settings.document, &origins, &mut settings.environment)?;
        assert_eq!(
            settings.target_dir(),
            Some(root.join("build-output").as_path())
        );
        assert_eq!(settings.environment[OsStr::new("MERGED")], "child");
        assert_eq!(settings.environment[OsStr::new("PRESERVE")], "process");
        assert_eq!(settings.environment[OsStr::new("FORCED")], "child");
        assert_eq!(
            settings.environment[OsStr::new("RELATIVE")],
            root.join("assets").into_os_string()
        );
        let target = Platform::parse("test".into(), "unix")?;
        assert_eq!(
            settings.rustflags(&target, false, false)?,
            ["--cfg", "parent", "--cfg", "child"]
        );
        Ok(())
    }

    #[test]
    fn relative_environment_uses_the_winning_value_origin_and_merged_flags() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let parent_dir = temp.path().join(".cargo");
        let child_dir = temp.path().join("member/.cargo");
        let mut parent: Table = toml::from_str(
            r#"
[env]
CHILD_VALUE = { value = "parent", relative = true, force = true }
PARENT_VALUE = { value = "parent" }
RAW_VALUE = { value = "raw", relative = true }
"#,
        )?;
        let mut child: Table = toml::from_str(
            r#"
[env]
CHILD_VALUE = { value = "child" }
PARENT_VALUE = { relative = true }
RAW_VALUE = { relative = false }
"#,
        )?;
        let mut origins = BTreeMap::new();
        normalize_layer(&mut parent, &parent_dir, &mut origins)?;
        normalize_layer(&mut child, &child_dir, &mut origins)?;
        merge(&mut parent, child)?;
        let mut environment = BTreeMap::from([("CHILD_VALUE".into(), "process".into())]);
        apply_configured_environment(&parent, &origins, &mut environment)?;
        assert_eq!(
            environment[OsStr::new("CHILD_VALUE")],
            temp.path().join("member/child").into_os_string()
        );
        assert_eq!(
            environment[OsStr::new("PARENT_VALUE")],
            temp.path().join("parent").into_os_string()
        );
        assert_eq!(environment[OsStr::new("RAW_VALUE")], "raw");
        Ok(())
    }

    #[test]
    fn incompatible_configuration_types_fail_instead_of_discarding_a_layer() -> Result<()> {
        let mut parent: Table = toml::from_str("[env]\nVALUE = { value = \"parent\" }")?;
        let child: Table = toml::from_str("[env]\nVALUE = \"child\"")?;
        assert!(merge(&mut parent, child).is_err());
        Ok(())
    }

    #[test]
    fn empty_target_flags_use_build_fallback() -> Result<()> {
        let settings = Settings {
            document: toml::from_str(
                r#"
[build]
rustflags = ["--cfg", "fallback"]
[target.test]
rustflags = []
"#,
            )?,
            ..Settings::default()
        };
        let platform = Platform::parse("test".into(), "unix")?;
        assert_eq!(
            settings.rustflags(&platform, false, false)?,
            ["--cfg", "fallback"]
        );
        Ok(())
    }
    #[test]
    fn flags_merge_target_environment_and_cfg_without_child_environment() -> Result<()> {
        let mut settings = Settings {
            document: toml::from_str(
                r#"
[build]
rustflags = ["--cfg", "fallback"]
[target.test]
rustflags = ["--cfg", "file"]
[target.'cfg(unix)']
rustflags = ["--cfg", "predicate"]
"#,
            )?,
            invocation_environment: BTreeMap::from([(
                "CARGO_TARGET_TEST_RUSTFLAGS".into(),
                "--cfg env".into(),
            )]),
            environment: BTreeMap::from([("RUSTFLAGS".into(), "--cfg child".into())]),
            ..Settings::default()
        };
        let platform = Platform::parse("test".into(), "unix")?;
        assert_eq!(
            settings.rustflags(&platform, false, false)?,
            ["--cfg", "file", "--cfg", "env", "--cfg", "predicate"]
        );
        assert_eq!(
            settings.rustflags(&platform, true, true)?,
            [] as [OsString; 0]
        );
        settings.invocation_environment.insert(
            "CARGO_ENCODED_RUSTFLAGS".into(),
            "one\u{1f}\u{1f}three".into(),
        );
        assert_eq!(
            settings.rustflags(&platform, false, false)?,
            ["one", "", "three"]
        );
        Ok(())
    }

    #[test]
    fn custom_target_paths_preserve_config_origin_and_builtin_dots() -> Result<()> {
        let root = tempfile::tempdir()?;
        let mut document: Table = toml::from_str("[build]\ntarget = \"targets/custom.json\"")?;
        normalize_layer(
            &mut document,
            &root.path().join(".cargo"),
            &mut BTreeMap::new(),
        )?;
        let settings = Settings {
            document,
            ..Settings::default()
        };
        let target = settings.target().context("missing target")?;
        assert_eq!(Path::new(target), root.path().join("targets/custom.json"));
        assert_eq!(target_name(OsStr::new(target))?, "custom");
        assert_eq!(
            target_name(OsStr::new("thumbv8m.main-none-eabi"))?,
            "thumbv8m.main-none-eabi"
        );
        Ok(())
    }
    #[test]
    fn compiler_cfg_reaches_fixed_point_and_rejects_cycles() -> Result<()> {
        let cwd = std::env::current_dir()?;
        let rustc = crate::test_support::rustc()?;
        let settings = Settings {
            document: toml::from_str(
                r#"
[target.probe]
rustflags = ["--cfg", "seed"]
[target.'cfg(seed)']
rustflags = ["--cfg", "second"]
[target.'cfg(second)']
rustflags = ["--cfg", "third"]
"#,
            )?,
            ..Settings::default()
        };
        let (platform, selected) = resolve_platform(&rustc, &cwd, &settings, "probe", None, false)?;
        assert!(platform.matches("cfg(third)")?);
        assert_eq!(selected, settings.rustflags(&platform, true, false)?);
        let (host, selected) = resolve_platform(&rustc, &cwd, &settings, "probe", None, true)?;
        assert_eq!(selected, [] as [OsString; 0]);
        assert!(!host.matches("cfg(seed)")?);
        let cyclic = Settings {
            document: toml::from_str(
                r#"
[target.'cfg(not(cycle))']
rustflags = ["--cfg", "cycle"]
"#,
            )?,
            ..Settings::default()
        };
        assert!(resolve_platform(&rustc, &cwd, &cyclic, "probe", None, false).is_err());
        Ok(())
    }
    #[test]
    fn rejects_malformed_target_configuration_at_load() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let config = temp.path().join(".cargo");
        fs::create_dir(&config)?;
        fs::write(
            config.join("config.toml"),
            "[target.'cfg (unix)']\nrustflags=[]\n",
        )?;
        assert!(Settings::load(temp.path(), None).is_err());
        Ok(())
    }
}
