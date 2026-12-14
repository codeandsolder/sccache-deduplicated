// Copyright 2016 Mozilla Foundation
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

#[cfg(target_os = "windows")]
use crate::util::normalize_win_path;
use directories::ProjectDirs;
#[cfg(any(test, feature = "dist-client"))]
use fs_err as fs;
#[cfg(any(feature = "dist-client", feature = "dist-server"))]
use serde::ser::Serializer;
use serde::{
    Deserialize, Serialize,
    de::{DeserializeOwned, Deserializer},
};
use std::collections::HashMap;
use std::env;
use std::ffi::{OsStr, OsString};
#[cfg(feature = "dist-client")]
use std::io::Write;
use std::path::{Path, PathBuf};
use std::result::Result as StdResult;
use std::str::FromStr;
use typed_path::Utf8TypedPathBuf;

use crate::errors::{Context, Result, bail};

const ORGANIZATION: &str = "Mozilla";
const APP_NAME: &str = "sccache";
#[cfg(test)]
const TEN_GIGS: u64 = 10 * 1024 * 1024 * 1024;

pub const INSECURE_DIST_CLIENT_TOKEN: &str = "dangerously_insecure_client";

#[cfg(all(target_os = "linux", feature = "dist-client", feature = "dist-server"))]
pub mod node;

#[must_use = "check the result to distinguish a valid byte count from invalid input"]
pub fn parse_size(val: &str) -> Option<u64> {
    let multiplier = match val.chars().last().map(|v| v.to_ascii_uppercase()) {
        Some('K') => 1024,
        Some('M') => 1024 * 1024,
        Some('G') => 1024 * 1024 * 1024,
        Some('T') => 1024 * 1024 * 1024 * 1024,
        _ => 1,
    };
    let val = if multiplier > 1 && !val.is_empty() {
        val.split_at(val.len() - 1).0
    } else {
        val
    };
    u64::from_str(val).ok()?.checked_mul(multiplier)
}

#[cfg(any(feature = "dist-client", feature = "dist-server"))]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HTTPUrl(url::Url);
#[cfg(any(feature = "dist-client", feature = "dist-server"))]
impl Serialize for HTTPUrl {
    fn serialize<S>(&self, serializer: S) -> StdResult<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str(self.0.as_str())
    }
}
#[cfg(any(feature = "dist-client", feature = "dist-server"))]
impl<'a> Deserialize<'a> for HTTPUrl {
    fn deserialize<D>(deserializer: D) -> StdResult<Self, D::Error>
    where
        D: Deserializer<'a>,
    {
        use serde::de::Error;
        let helper: String = Deserialize::deserialize(deserializer)?;
        let url = parse_http_url(&helper).map_err(D::Error::custom)?;
        Ok(Self(url))
    }
}
#[cfg(any(feature = "dist-client", feature = "dist-server"))]
fn parse_http_url(url: &str) -> Result<url::Url> {
    use std::net::SocketAddr;
    let url = url.parse::<SocketAddr>().map_or_else(
        |_| url::Url::parse(url),
        |sa| {
            warn!("Url {url} has no scheme, assuming http");
            url::Url::parse(&format!("http://{sa}"))
        },
    )?;
    if url.scheme() != "http" && url.scheme() != "https" {
        bail!("url not http or https")
    }
    // TODO: relative url handling just hasn't been implemented and tested
    if url.path() != "/" {
        bail!("url has a relative path (currently unsupported)")
    }
    Ok(url)
}
#[cfg(any(feature = "dist-client", feature = "dist-server"))]
impl HTTPUrl {
    #[must_use = "the returned wrapper contains the supplied HTTP URL"]
    pub const fn from_url(u: url::Url) -> Self {
        Self(u)
    }
    #[must_use = "the HTTP URL is returned without modifying the wrapper"]
    pub fn to_url(&self) -> url::Url {
        self.0.clone()
    }
}

// Authentication diagnostics deliberately expose only the variant name.
macro_rules! redacted_auth_debug {
    ($ty:ident, $($variant:ident $({ $($fields:tt)* })?),+ $(,)?) => {
        impl std::fmt::Debug for $ty {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                let kind = match self {
                    $(Self::$variant $({ $($fields)* })? => stringify!($variant)),+
                };
                f.debug_struct(stringify!($ty)).field("kind", &kind).finish()
            }
        }
    };
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", deny_unknown_fields)]
pub enum DistAuth {
    #[serde(rename = "token")]
    Token { token: String },
    #[serde(rename = "oauth2_code_grant_pkce")]
    Oauth2CodeGrantPKCE {
        client_id: String,
        auth_url: String,
        token_url: String,
    },
    #[serde(rename = "oauth2_implicit")]
    Oauth2Implicit { client_id: String, auth_url: String },
}

redacted_auth_debug!(
    DistAuth,
    Token { .. },
    Oauth2CodeGrantPKCE { .. },
    Oauth2Implicit { .. }
);

#[cfg(feature = "dist-client")]
impl DistAuth {
    pub(crate) fn save_enrollment_token(&self, token: String) -> Result<()> {
        let auth_url = match self {
            Self::Oauth2CodeGrantPKCE { auth_url, .. } | Self::Oauth2Implicit { auth_url, .. } => {
                auth_url
            }
            Self::Token { .. } => bail!("static credentials do not use the OAuth token cache"),
        };
        CredentialCache::configured()?.save_token(auth_url, token)
    }
}

impl Default for DistAuth {
    fn default() -> Self {
        Self::Token {
            token: INSECURE_DIST_CLIENT_TOKEN.to_owned(),
        }
    }
}

const fn default_native_request_timeout_secs() -> u64 {
    180
}
const fn default_native_build_timeout_secs() -> u64 {
    3600
}
const fn default_native_renewal_interval_secs() -> u64 {
    10
}
#[cfg(feature = "dist-server")]
const fn default_native_idle_timeout_secs() -> u64 {
    300
}
#[cfg(feature = "dist-server")]
const fn default_native_execution_timeout_secs() -> u64 {
    2700
}

/// Explicit scheduler-owned cache and execution policy for a native client.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NativeClientConfig {
    #[cfg(any(feature = "dist-client", feature = "dist-server"))]
    pub endpoint: HTTPUrl,
    #[cfg(not(any(feature = "dist-client", feature = "dist-server")))]
    pub endpoint: String,
    #[serde(default = "default_native_request_timeout_secs")]
    pub request_timeout_secs: u64,
    #[serde(default = "default_native_build_timeout_secs")]
    pub build_timeout_secs: u64,
    #[serde(default = "default_native_renewal_interval_secs")]
    pub renewal_interval_secs: u64,
    /// Root-managed runtime file consumed by the build-attempt supervisor.
    #[serde(default)]
    pub scheduler_recovery_state: Option<PathBuf>,

    pub max_metadata_bytes: u64,
    pub max_result_bytes: u64,
}

impl NativeClientConfig {
    fn validate(&self) -> Result<()> {
        anyhow::ensure!(
            cfg!(all(
                feature = "dist-client",
                target_os = "linux",
                any(target_arch = "x86_64", target_arch = "aarch64")
            )),
            "native compiler mode requires a Linux distributed client"
        );
        anyhow::ensure!(
            self.request_timeout_secs > 0
                && self.build_timeout_secs > 0
                && self.renewal_interval_secs > 0
                && self.max_metadata_bytes > 0
                && self.max_metadata_bytes < u64::MAX
                && self.max_result_bytes > 0
                && self.max_result_bytes < u64::MAX,
            "invalid native compiler client limits"
        );
        anyhow::ensure!(
            self.scheduler_recovery_state
                .as_ref()
                .is_none_or(|path| path.is_absolute()),
            "scheduler recovery state path must be absolute"
        );
        Ok(())
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
#[serde(deny_unknown_fields)]
pub struct DistConfig {
    pub auth: DistAuth,
    pub cluster: Option<sccache_peer_identity::PeerConfig>,
    #[cfg(any(feature = "dist-client", feature = "dist-server"))]
    pub scheduler_url: Option<HTTPUrl>,
    #[cfg(not(any(feature = "dist-client", feature = "dist-server")))]
    pub scheduler_url: Option<String>,
    pub native: Option<NativeClientConfig>,
    pub native_installation_catalogs: Vec<PathBuf>,
    /// Administrator-provisioned immutable CAS installation generations.
    pub native_installation_mounts: Vec<InstallationMountConfig>,
    /// Explicit, caller-owned directory for one native provenance observation run.
    pub native_provenance_directory: Option<PathBuf>,
    /// Absolute path to an administrator-owned measured CAS codec profile.
    pub cas_codec: Option<PathBuf>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InstallationMountConfig {
    pub root: PathBuf,
    pub recipe: PathBuf,
}

/// Initialize the optional process-wide file encoder after daemonization.
/// The profile and native library are administrator-owned local inputs.
/// # Errors
/// Returns invalid configuration, unsupported build feature or initialization errors.
pub fn configure_cas_codec(path: Option<&Path>) -> Result<()> {
    let Some(path) = path else {
        return Ok(());
    };
    anyhow::ensure!(
        path.is_absolute(),
        "CAS codec profile path must be absolute"
    );
    #[cfg(all(unix, feature = "native-store"))]
    {
        let profile = sccache_bounded_io::open_regular(path)
            .and_then(std::io::read_to_string)
            .with_context(|| format!("cannot read CAS codec profile {}", path.display()))?;
        let config = toml::from_str(&profile).context("invalid CAS codec profile")?;
        futures::executor::block_on(crate::build_runtime::configure_cas_codec(&config))
    }
    #[cfg(not(all(unix, feature = "native-store")))]
    bail!("CAS codec configuration requires native-store on Unix")
}

/// An administrator-attested, argument-transparent compiler launcher.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CompilerAlias {
    pub compiler: PathBuf,
    pub blake3: String,
}

/// Exact path mappings, never inferred from the contents of arbitrary scripts.
/// The expected digest prevents a modified launcher from being silently bypassed.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct CompilerAliases(pub HashMap<PathBuf, CompilerAlias>);

impl CompilerAliases {
    fn validate(&self) -> Result<()> {
        for (launcher, alias) in &self.0 {
            if !launcher.is_absolute() || !alias.compiler.is_absolute() {
                bail!(
                    "Compiler alias paths must be absolute: {}",
                    launcher.display()
                );
            }
            if self.0.contains_key(&alias.compiler) {
                bail!(
                    "Compiler alias must name a real compiler, not another alias: {}",
                    launcher.display()
                );
            }
            blake3::Hash::from_hex(&alias.blake3).with_context(|| {
                format!("Invalid compiler alias digest for {}", launcher.display())
            })?;
        }
        Ok(())
    }

    /// Find a configured launcher, including alternate symlink spellings.
    ///
    /// Preserve the requested path of ordinary executables: multicall
    /// compilers can select their language or mode from argv[0].
    fn launcher(&self, executable: &Path) -> Result<Option<&CompilerAlias>> {
        if let Some(alias) = self.0.get(executable) {
            return Ok(Some(alias));
        }
        if self.0.is_empty() {
            return Ok(None);
        }
        let Ok(canonical) = executable.canonicalize() else {
            return Ok(None);
        };
        let mut matched = self.0.get(&canonical);
        for (path, alias) in &self.0 {
            if path != &canonical && path.canonicalize().ok().as_ref() == Some(&canonical) {
                if matched.is_some_and(|existing| existing != alias) {
                    bail!("Conflicting compiler aliases for {}", executable.display());
                }
                matched = Some(alias);
            }
        }
        Ok(matched)
    }

    /// Resolve a trusted launcher before compiler detection and key generation.
    /// A changed launcher is a configuration error, not an alias match.
    pub(crate) fn resolve(&self, executable: PathBuf) -> Result<PathBuf> {
        let Some(alias) = self.launcher(&executable)? else {
            return Ok(executable);
        };
        let file = sccache_bounded_io::open_regular(&executable)
            .with_context(|| format!("open compiler alias {}", executable.display()))?;
        let expected = blake3::Hash::from_hex(&alias.blake3)?;
        let mut digest = blake3::Hasher::new();
        digest.update_reader(file)?;
        if digest.finalize() != expected {
            bail!(
                "Compiler alias digest mismatch for {}; update the alias configuration or remove it",
                executable.display()
            );
        }
        // Reject indirect launcher chains too, even if a configured real
        // compiler path was subsequently replaced by a symlink.
        if self.launcher(&alias.compiler)?.is_some() {
            bail!(
                "Compiler alias must name a real compiler, not another alias: {}",
                executable.display()
            );
        }
        debug!(
            "Resolved transparent compiler alias {} to {}",
            executable.display(),
            alias.compiler.display()
        );
        Ok(alias.compiler.clone())
    }
}

#[cfg(test)]
#[test]
fn compiler_alias_configuration_and_identity() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let launcher = temp.path().join("launcher");
    let compiler = temp.path().join("compiler");
    let script = b"#!/bin/sh\nexec compiler \"$@\"\n";
    fs::write(&launcher, script)?;
    let aliases = CompilerAliases(HashMap::from([(
        launcher.clone(),
        CompilerAlias {
            compiler: compiler.clone(),
            blake3: blake3::hash(script).to_hex().to_string(),
        },
    )]));
    let serialized = toml::to_string(&FileConfig {
        compiler_aliases: aliases.clone(),
        ..Default::default()
    })?;
    let file: FileConfig = toml::from_str(&serialized)?;
    assert_eq!(file.compiler_aliases, aliases);
    file.compiler_aliases.validate()?;
    assert_eq!(file.compiler_aliases.resolve(launcher.clone())?, compiler);
    let unrelated = temp.path().join("unrelated");
    assert_eq!(file.compiler_aliases.resolve(unrelated.clone())?, unrelated);
    fs::write(&launcher, b"#!/bin/sh\nexit 0\n")?;
    assert!(file.compiler_aliases.resolve(launcher).is_err());
    Ok(())
}

#[cfg(all(test, target_os = "linux"))]
#[test]
fn config_and_alias_reads_reject_special_files_and_dangling_names() -> Result<()> {
    use std::os::unix::fs::symlink;
    let temp = tempfile::tempdir()?;
    let path = temp.path().join("config");
    let target = temp.path().join("target");
    assert!(try_read_config_file::<FileConfig>(&path)?.is_none());
    symlink(&target, &path)?;
    assert!(try_read_config_file::<FileConfig>(&path).is_err());
    anyhow::ensure!(
        std::process::Command::new("mkfifo")
            .arg(&target)
            .status()?
            .success(),
        "create FIFO"
    );
    assert!(try_read_config_file::<FileConfig>(&path).is_err());
    let aliases = CompilerAliases(HashMap::from([(
        path.clone(),
        CompilerAlias {
            compiler: temp.path().join("compiler"),
            blake3: blake3::hash(b"").to_hex().to_string(),
        },
    )]));
    assert!(aliases.resolve(path.clone()).is_err());
    fs::remove_file(&target)?;
    fs::write(&target, "")?;
    assert!(try_read_config_file::<FileConfig>(&path)?.is_some());
    Ok(())
}

#[cfg(all(test, unix))]
#[test]
fn compiler_alias_symlink_identity_and_indirect_chains() -> Result<()> {
    use std::os::unix::fs::symlink;

    let temp = tempfile::tempdir()?;
    let root = temp.path().canonicalize()?;
    let wrapper = root.join("wrapper");
    let public = root.join("cc");
    let nested = root.join("host-cc");
    let compiler = root.join("real-cc");
    let compiler_link = root.join("real-c++");
    let script = b"#!/bin/sh\nexec compiler \"$@\"\n";
    fs::write(&wrapper, script)?;
    fs::write(&compiler, b"real compiler")?;
    symlink("wrapper", &public)?;
    symlink("cc", &nested)?;
    symlink("real-cc", &compiler_link)?;
    let mut aliases = CompilerAliases(HashMap::from([(
        wrapper.clone(),
        CompilerAlias {
            compiler: compiler_link.clone(),
            blake3: blake3::hash(script).to_hex().to_string(),
        },
    )]));
    assert_eq!(aliases.resolve(nested.clone())?, compiler_link);
    // Do not change argv[0] of unrelated symlinked compilers.
    assert_eq!(aliases.resolve(compiler_link.clone())?, compiler_link);
    fs::write(&wrapper, b"modified")?;
    assert!(aliases.resolve(public.clone()).is_err());
    fs::write(&wrapper, script)?;
    fs::remove_file(&compiler_link)?;
    symlink("cc", &compiler_link)?;
    assert!(aliases.resolve(nested.clone()).is_err());
    fs::remove_file(&compiler_link)?;
    symlink("real-cc", &compiler_link)?;
    aliases.0.insert(
        public,
        CompilerAlias {
            compiler,
            blake3: blake3::hash(script).to_hex().to_string(),
        },
    );
    assert!(aliases.resolve(nested).is_err());
    Ok(())
}

#[cfg(test)]
#[test]
fn compiler_alias_rejects_relative_paths_and_alias_chains() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let first = temp.path().join("first");
    let second = temp.path().join("second");
    let mut aliases = CompilerAliases(HashMap::from([(
        first.clone(),
        CompilerAlias {
            compiler: PathBuf::from("relative"),
            blake3: blake3::hash(b"").to_hex().to_string(),
        },
    )]));
    assert!(aliases.validate().is_err());
    aliases.0.get_mut(&first).context("first alias")?.compiler = second.clone();
    aliases.0.insert(
        second,
        CompilerAlias {
            compiler: first,
            blake3: blake3::hash(b"").to_hex().to_string(),
        },
    );
    assert!(aliases.validate().is_err());
    Ok(())
}

/// Authorized host UIDs for a root-owned shared compiler service.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SharedDaemonConfig {
    pub socket_gid: u32,
    pub allowed_uids: std::collections::BTreeSet<u32>,
    /// Maximum outstanding private executions, including remote I/O waits.
    /// When absent, allow six executors per local compiler permit.
    #[serde(default)]
    pub max_executors: Option<std::num::NonZeroUsize>,
    /// Concurrent private input-discovery and planning requests. Remote waits
    /// and result delivery do not consume these permits.
    /// Defaults to the local jobserver capacity.
    #[serde(default)]
    pub max_preparations: Option<std::num::NonZeroUsize>,
}

// TODO: fields only pub for tests
#[derive(Clone, Debug, Default, Serialize, Deserialize, Eq, PartialEq)]
#[serde(default)]
#[serde(deny_unknown_fields)]
pub struct FileConfig {
    pub timeouts: Option<sccache_timing::Timeouts>,
    pub dist: DistConfig,
    pub server_startup_timeout_ms: Option<u64>,
    /// Base directories to strip from paths for cache key computation.
    pub basedirs: Vec<String>,
    pub client_side_mode: bool,
    pub shared_daemon: Option<SharedDaemonConfig>,
    pub compiler_aliases: CompilerAliases,
    pub compile_limits: crate::server::activity::CompileLimits,
    pub connection_limits: crate::server::ConnectionLimits,
    pub traces: Option<crate::latency_trace::TraceConfig>,
}

/// Read and parse a configuration file.
///
/// Only a missing file is treated as absent.
///
/// # Errors
///
/// Returns an error for unreadable files or invalid configuration.
pub fn try_read_config_file<T: DeserializeOwned>(path: &Path) -> Result<Option<T>> {
    debug!(
        "Attempting to read config file at {}",
        crate::util::debug_display(path)
    );
    let Some(file) = sccache_bounded_io::open_optional_regular(path)
        .with_context(|| format!("Cannot open config file {}", path.display()))?
    else {
        return Ok(None);
    };
    let string = std::io::read_to_string(file)
        .with_context(|| format!("Cannot read config file {}", path.display()))?;

    let res = if path.extension().is_some_and(|e| e == "json") {
        serde_json::from_str(&string)
            .with_context(|| format!("Failed to load json config file from {}", path.display()))?
    } else {
        toml::from_str(&string)
            .with_context(|| format!("Failed to load toml config file from {}", path.display()))?
    };

    Ok(Some(res))
}

#[derive(Debug, Clone, Default)]
struct Environment {
    vars: HashMap<String, OsString>,
}

impl Environment {
    fn capture() -> Self {
        Self {
            vars: env::vars_os()
                .filter_map(|(name, value)| name.into_string().ok().map(|name| (name, value)))
                .collect(),
        }
    }

    fn var_os(&self, name: &str) -> Option<&OsStr> {
        self.vars.get(name).map(OsString::as_os_str)
    }

    #[cfg(test)]
    fn set(&mut self, name: &str, value: impl AsRef<OsStr>) {
        self.vars
            .insert(name.to_owned(), value.as_ref().to_os_string());
    }

    #[cfg(test)]
    fn remove(&mut self, name: &str) {
        self.vars.remove(name);
    }
}

#[derive(Debug, Default)]
pub struct EnvConfig {
    basedirs: Option<Vec<String>>,
    client_side_mode: Option<bool>,
}

fn string_from_env_var(environment: &Environment, env_var_name: &str) -> Option<String> {
    environment
        .var_os(env_var_name)
        .and_then(OsStr::to_str)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
}

fn bool_from_env_var(environment: &Environment, env_var_name: &str) -> Result<Option<bool>> {
    string_from_env_var(environment, env_var_name)
        .map(|value| match value.to_lowercase().as_str() {
            "true" | "on" | "1" => Ok(true),
            "false" | "off" | "0" => Ok(false),
            _ => bail!("{env_var_name} must be 'true', 'on', '1', 'false', 'off' or '0'."),
        })
        .transpose()
}

fn config_from_environment(environment: &Environment) -> Result<EnvConfig> {
    for name in environment.vars.keys() {
        let retired = [
            "SCCACHE_S3_",
            "SCCACHE_GCS_",
            "SCCACHE_AZURE_",
            "SCCACHE_REDIS_",
            "SCCACHE_MEMCACHED_",
            "SCCACHE_GHA_",
            "SCCACHE_WEBDAV_",
            "SCCACHE_OSS_",
            "SCCACHE_COS_",
            "SCCACHE_MULTILEVEL_",
        ]
        .iter()
        .any(|prefix| name.starts_with(prefix))
            || matches!(
                name.as_str(),
                "SCCACHE_BUCKET"
                    | "SCCACHE_REGION"
                    | "SCCACHE_ENDPOINT"
                    | "SCCACHE_DIR"
                    | "SCCACHE_CACHE_SIZE"
                    | "SCCACHE_SKIP_CACHE_CHECK"
                    | "SCCACHE_DIRECT"
                    | "SCCACHE_LOCAL_RW_MODE"
                    | "SCCACHE_CACHE_ZSTD_LEVEL"
                    | "SCCACHE_REDIS"
                    | "SCCACHE_MEMCACHED"
            );
        if retired {
            bail!("retired cache setting {name}; use the native scheduler CAS");
        }
    }
    // ======= Base directory =======
    // Support multiple paths separated by ';' on Windows and ':' on other platforms
    // to match PATH behavior.
    #[cfg(target_os = "windows")]
    let split_symbol = ';';
    #[cfg(not(target_os = "windows"))]
    let split_symbol = ':';
    let basedirs = environment.var_os("SCCACHE_BASEDIRS").map(|s| {
        s.to_string_lossy()
            .split(split_symbol)
            .filter(|s| !s.is_empty())
            .map(std::borrow::ToOwned::to_owned)
            .collect()
    });

    let client_side_mode = bool_from_env_var(environment, "SCCACHE_CLIENT_SIDE")?;

    Ok(EnvConfig {
        basedirs,
        client_side_mode,
    })
}

#[cfg(feature = "dist-client")]
fn config_file(env_var: &str, leaf: &str) -> Result<PathBuf> {
    let environment = Environment::capture();
    config_file_with_environment(&environment, env_var, leaf)
}

fn config_file_with_environment(
    environment: &Environment,
    env_var: &str,
    leaf: &str,
) -> Result<PathBuf> {
    if let Some(env_value) = environment.var_os(env_var) {
        return Ok(env_value.into());
    }
    let dirs = ProjectDirs::from("", ORGANIZATION, APP_NAME)
        .context("unable to determine the user configuration directory")?;
    Ok(dirs.config_dir().join(leaf))
}

/// Validate explicit process-wide timeout overrides.
fn validate_timeouts(policy: Option<&sccache_timing::Timeouts>) -> Result<()> {
    if let Some(policy) = policy {
        policy
            .validate()
            .map_err(|key| anyhow::anyhow!("invalid timeout configuration: {key}"))?;
    }
    Ok(())
}

/// Install this process's timeout configuration before constructing services.
/// # Errors
/// Invalid or conflicting timeout policies are rejected.
pub fn configure_timeouts(policy: Option<&sccache_timing::Timeouts>) -> Result<()> {
    sccache_timing::install(policy.cloned().unwrap_or_default()).map_err(anyhow::Error::msg)
}

#[derive(Debug, Default, PartialEq, Eq)]
pub struct Config {
    pub timeouts: Option<sccache_timing::Timeouts>,
    pub dist: DistConfig,
    pub server_startup_timeout: Option<std::time::Duration>,
    /// Base directory (or directories) to strip from paths for cache key computation.
    /// Similar to ccache's `CCACHE_BASEDIR`.
    pub basedirs: Vec<Vec<u8>>,
    pub client_side_mode: bool,
    pub shared_daemon: Option<SharedDaemonConfig>,
    pub compiler_aliases: CompilerAliases,
    pub compile_limits: crate::server::activity::CompileLimits,
    pub connection_limits: crate::server::ConnectionLimits,
    pub traces: Option<crate::latency_trace::TraceConfig>,
}

impl Config {
    /// Load the effective sccache configuration.
    ///
    /// # Errors
    ///
    /// Returns an error for invalid environment values or config-file contents,
    /// an unresolvable config path, or an invalid base-directory configuration.
    pub fn load() -> Result<Self> {
        let environment = Environment::capture();
        Self::load_from_environment(&environment)
    }

    fn load_from_environment(environment: &Environment) -> Result<Self> {
        let env_conf = config_from_environment(environment)?;

        let file_conf_path = config_file_with_environment(environment, "SCCACHE_CONF", "config")?;
        let file_conf =
            match try_read_config_file(&file_conf_path).context("Failed to load config file")? {
                Some(config) => config,
                None if environment.var_os("SCCACHE_CONF").is_some() => bail!(
                    "Configured sccache file does not exist: {}",
                    file_conf_path.display()
                ),
                None => FileConfig::default(),
            };

        Self::from_env_and_file_configs(env_conf, file_conf)
    }

    fn from_env_and_file_configs(env_conf: EnvConfig, file_conf: FileConfig) -> Result<Self> {
        let FileConfig {
            timeouts,
            dist,
            server_startup_timeout_ms,
            basedirs: file_basedirs,
            client_side_mode: file_client_side_mode,
            shared_daemon,
            compiler_aliases,
            compile_limits,
            connection_limits,
            traces,
        } = file_conf;
        validate_timeouts(timeouts.as_ref())?;
        compile_limits.validate()?;
        compiler_aliases.validate()?;

        let server_startup_timeout =
            server_startup_timeout_ms.map(std::time::Duration::from_millis);

        let EnvConfig {
            basedirs: env_basedirs,
            client_side_mode: env_client_side_mode,
        } = env_conf;

        // Environment variable takes precedence over file config if it is set
        let basedirs_raw = env_basedirs.unwrap_or(file_basedirs);

        // Validate that all basedirs are absolute paths
        // basedirs_raw is Vec<PathBuf>
        let mut basedirs = Vec::with_capacity(basedirs_raw.len());
        for d in basedirs_raw {
            let p = Utf8TypedPathBuf::from(d);
            if !p.is_absolute() {
                bail!("Basedir path must be absolute: {p:?}");
            }
            // Normalize basedir:
            // remove double separators, cur_dirs, parent_dirs, trailing slashes
            let p_norm = p.normalize();
            let mut bytes = p_norm.to_string().into_bytes();

            // Always add a trailing `/` to basedirs to ensure we only match complete path
            // components
            bytes.push(b'/');

            // normalize windows paths: use slashes and lowercase
            let normalized = {
                #[cfg(target_os = "windows")]
                {
                    normalize_win_path(&bytes)
                }

                #[cfg(not(target_os = "windows"))]
                {
                    bytes
                }
            };
            // push only if not already present
            if !basedirs.contains(&normalized) {
                basedirs.push(normalized);
            }
        }

        if !basedirs.is_empty() && log::log_enabled!(log::Level::Debug) {
            let basedirs_str: Vec<String> = basedirs
                .iter()
                .map(|b| String::from_utf8_lossy(b).into_owned())
                .collect();
            debug!("Using basedirs for path normalization: {basedirs_str:?}");
        }

        // Logging must never change the filesystem namespace used to compile.
        let client_side_mode = env_client_side_mode.unwrap_or(file_client_side_mode);
        if shared_daemon.is_some() {
            anyhow::ensure!(cfg!(target_os = "linux"), "shared daemon is Linux-only");
            anyhow::ensure!(
                !client_side_mode,
                "shared daemon cannot use caller-owned compilation"
            );
        }
        if let Some(native) = &dist.native {
            native.validate()?;
            anyhow::ensure!(
                dist.scheduler_url.is_some(),
                "native compiler mode requires the scheduler status URL"
            );
        }

        if let Some(directory) = &dist.native_provenance_directory {
            anyhow::ensure!(
                directory.is_absolute(),
                "native provenance directory must be absolute"
            );
            anyhow::ensure!(
                cfg!(all(target_os = "linux", feature = "dist-client"))
                    && (dist.native.is_some() || client_side_mode),
                "native provenance requires a Linux native compiler client"
            );
            anyhow::ensure!(
                shared_daemon.is_none(),
                "shared daemon provenance must be collected by a caller-owned session"
            );
        }

        Ok(Self {
            timeouts,
            dist,
            server_startup_timeout,
            basedirs,
            client_side_mode,
            shared_daemon,
            compiler_aliases,
            compile_limits,
            connection_limits,
            traces,
        })
    }
}

#[derive(Clone, Default, Serialize, Deserialize)]
#[serde(default)]
#[serde(deny_unknown_fields)]
pub struct CachedDistConfig {
    pub auth_tokens: HashMap<String, String>,
}

impl std::fmt::Debug for CachedDistConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CachedDistConfig")
            .field("auth_token_count", &self.auth_tokens.len())
            .finish()
    }
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
#[serde(deny_unknown_fields)]
pub struct CachedFileConfig {
    pub dist: CachedDistConfig,
}

/// Persistent OAuth credential file. Reads are fresh and side-effect free;
/// writers serialize read-modify-replace using a stable sibling lock inode.
#[cfg(feature = "dist-client")]
struct CredentialCache {
    path: PathBuf,
}

#[cfg(feature = "dist-client")]
impl CredentialCache {
    fn configured() -> Result<Self> {
        Ok(Self {
            path: config_file("SCCACHE_CACHED_CONF", "cached-config")?,
        })
    }

    fn resolved_path(&self) -> Result<Option<PathBuf>> {
        match std::fs::symlink_metadata(&self.path) {
            Ok(_) => Ok(Some(self.path.canonicalize()?)),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(error) => Err(error.into()),
        }
    }

    fn read_at(path: &Path) -> Result<CachedFileConfig> {
        Ok(try_read_config_file(path)?.unwrap_or_default())
    }

    #[cfg(test)]
    fn token(&self, auth_url: &str) -> Result<String> {
        let mut config = match self.resolved_path()? {
            Some(path) => Self::read_at(&path)?,
            None => CachedFileConfig::default(),
        };
        config
            .dist
            .auth_tokens
            .remove(auth_url)
            .with_context(|| format!("token for url {auth_url} not present in cached config"))
    }

    fn save_token(&self, auth_url: &str, token: String) -> Result<()> {
        let parent = self
            .path
            .parent()
            .filter(|path| !path.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        fs::create_dir_all(parent)?;
        // An intentional alias must not split the reader/writer contract:
        // lock and replace the same resolved cache name for every caller.
        let path = match self.resolved_path()? {
            Some(path) => path,
            None => parent.canonicalize()?.join(
                self.path
                    .file_name()
                    .context("missing cached config filename")?,
            ),
        };
        let parent = path.parent().context("missing resolved cache parent")?;
        let mut lock_name = path
            .file_name()
            .context("missing cached config filename")?
            .to_os_string();
        lock_name.push(".lock");
        let mut options = std::fs::OpenOptions::new();
        options.read(true).write(true).create(true).truncate(false);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt as _;
            options
                .mode(0o600)
                .custom_flags(libc::O_NONBLOCK | libc::O_NOFOLLOW);
        }
        #[cfg(windows)]
        {
            use std::os::windows::fs::OpenOptionsExt as _;
            options.custom_flags(
                windows_sys::Win32::Storage::FileSystem::FILE_FLAG_OPEN_REPARSE_POINT,
            );
        }
        let lock = options.open(parent.join(lock_name))?;
        anyhow::ensure!(
            lock.metadata()?.is_file(),
            "credential lock is not a regular file"
        );
        lock.lock().context("lock credential cache")?;
        let mut config = Self::read_at(&path)?;
        config.dist.auth_tokens.insert(auth_url.to_owned(), token);
        let serialized = if path.extension().is_some_and(|ext| ext == "json") {
            serde_json::to_string_pretty(&config)?
        } else {
            toml::to_string(&config)?
        };
        sccache_atomic_file::replace(&path, sccache_atomic_file::Durability::File, |file| {
            Ok(file.write_all(serialized.as_bytes())?)
        })
        .context("replace credential cache")?;
        // A reader sees either complete version. The lock remains on its
        // separate inode across replacement, preventing lost writer updates.
        lock.unlock().context("unlock credential cache")?;
        Ok(())
    }
}

/// Remove retired peer settings by their exact document paths, preserving
/// every other value (including explicit JSON nulls and TOML types).
#[cfg(feature = "dist-server")]
fn migrate_peer_config<T: DeserializeOwned>(
    path: &Path,
    retired: &[&[&str]],
    renamed: &[(&str, &str)],
    validate: impl FnOnce(&T) -> Result<()>,
    check_retired: impl Fn(&[&str], serde_json::Value) -> Result<()>,
) -> Result<Option<String>> {
    let mut changed = false;
    if path.extension().is_some_and(|ext| ext == "json") {
        let mut value: serde_json::Value =
            try_read_config_file(path)?.context("peer configuration unavailable")?;
        let object = value
            .as_object_mut()
            .context("peer configuration must be an object")?;
        for &(old, new) in renamed {
            if let Some(value) = object.remove(old) {
                anyhow::ensure!(
                    !object.contains_key(new),
                    "conflicting settings {old} and {new}"
                );
                object.insert(new.to_owned(), value);
                changed = true;
            }
        }
        for fields in retired {
            let (key, parents) = fields.split_last().context("empty retired setting path")?;
            if let Some(removed) = parents
                .iter()
                .try_fold(&mut value, |value, field| value.get_mut(*field))
                .and_then(serde_json::Value::as_object_mut)
                .and_then(|object| object.remove(*key))
            {
                check_retired(fields, removed)?;
                changed = true;
            }
        }
        let config = T::deserialize(&value).context("invalid migrated peer configuration")?;
        validate(&config)?;
        return if changed {
            Ok(Some(serde_json::to_string_pretty(&value)?))
        } else {
            Ok(None)
        };
    }
    let mut table: toml::Table =
        try_read_config_file(path)?.context("peer configuration unavailable")?;
    for &(old, new) in renamed {
        if let Some(value) = table.remove(old) {
            anyhow::ensure!(
                !table.contains_key(new),
                "conflicting settings {old} and {new}"
            );
            table.insert(new.to_owned(), value);
            changed = true;
        }
    }
    for fields in retired {
        let (key, parents) = fields.split_last().context("empty retired setting path")?;
        if let Some(removed) = parents
            .iter()
            .try_fold(&mut table, |table, field| {
                table.get_mut(*field)?.as_table_mut()
            })
            .and_then(|table| table.remove(*key))
        {
            check_retired(fields, serde_json::to_value(removed)?)?;
            changed = true;
        }
    }
    let config: T = table
        .clone()
        .try_into()
        .context("invalid migrated peer configuration")?;
    validate(&config)?;
    if changed {
        Ok(Some(toml::to_string(&table)?))
    } else {
        Ok(None)
    }
}

#[cfg(feature = "dist-server")]
pub(crate) fn explicit_routes(
    primary: std::net::SocketAddr,
    alternatives: Option<&[std::net::SocketAddr]>,
) -> Result<Option<sccache_peer_identity::RouteSet>> {
    alternatives.map(|alternatives| {
        let routes = sccache_peer_identity::RouteSet::new(primary, alternatives.iter().copied());
        if !routes.valid() || routes.alternatives.len() != alternatives.len() {
            bail!("advertised_routes must contain at most eight distinct eligible alternate endpoints, excluding public_addr");
        }
        Ok(routes)
    }).transpose()
}

#[cfg(feature = "dist-server")]
pub mod scheduler {
    use std::net::SocketAddr;
    use std::path::{Path, PathBuf};

    use crate::errors::{Context, Result, bail};

    use serde::{Deserialize, Serialize};

    #[derive(Serialize, Deserialize)]
    #[serde(tag = "type")]
    #[serde(deny_unknown_fields)]
    pub enum NodeTokenAuth {
        #[serde(rename = "DANGEROUSLY_INSECURE")]
        Insecure,
        #[serde(rename = "token")]
        Token { token: String },
        #[serde(rename = "jwt_validate")]
        JwtValidate {
            audience: String,
            issuer: String,
            jwks_url: String,
        },
        #[serde(rename = "proxy_token")]
        ProxyToken {
            url: String,
            cache_secs: Option<u64>,
        },
    }

    redacted_auth_debug!(
        NodeTokenAuth,
        Insecure,
        Token { .. },
        JwtValidate { .. },
        ProxyToken { .. }
    );

    #[derive(Serialize, Deserialize)]
    #[serde(tag = "type")]
    #[serde(deny_unknown_fields)]
    pub enum NodeIdentityAuth {
        #[serde(rename = "DANGEROUSLY_INSECURE")]
        Insecure,
        #[serde(rename = "jwt_hs256")]
        JwtHS256 { secret_key: String },
        #[serde(rename = "token")]
        Token { token: String },
    }

    redacted_auth_debug!(NodeIdentityAuth, Insecure, JwtHS256 { .. }, Token { .. });

    /// Required native metadata listener and its explicit resource limits.
    #[derive(Debug, Clone, Serialize, Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct NativeCacheConfig {
        pub public_addr: SocketAddr,
        pub bind_address: Option<SocketAddr>,
        /// Explicit forwarded/listener alternatives; omission discovers local interfaces.
        pub advertised_routes: Option<Vec<SocketAddr>>,
        /// Independently provisioned durable index storage; not charged to the CAS quota.
        pub index_directory: PathBuf,
        #[serde(default = "super::default_native_idle_timeout_secs")]
        pub idle_timeout_secs: u64,
        /// Per-class bound for admissions, actions, required and advisory deliveries.
        pub max_sessions: usize,
        pub max_result_bytes: u64,
        pub max_result_blobs: usize,
        pub max_tree_bytes: u64,
        pub max_tree_blobs: usize,
        pub http_threads: usize,
        pub max_metadata_bytes: usize,
        /// Administratively trusted persistent replica recipients. Worker
        /// advertisements alone never authorize receiving another peer's data.
        #[serde(default)]
        pub replica_receivers: std::collections::BTreeSet<sccache_peer_identity::PeerId>,
        /// Persistent action receipts; independent of request and session memory.
        #[serde(default = "default_result_catalog_bytes")]
        pub result_catalog_bytes: u64,
    }

    const fn default_result_catalog_bytes() -> u64 {
        512 * 1024 * 1024
    }

    impl NativeCacheConfig {
        /// Validate configuration before binding the listener.
        ///
        /// # Errors
        /// Returns an error for a relative path or unusable resource bounds.
        pub fn session_limits(&self) -> Result<crate::build_runtime::SessionLimits> {
            super::explicit_routes(self.public_addr, self.advertised_routes.as_deref())?;
            if !self.index_directory.is_absolute() {
                bail!("native metadata directory must be absolute");
            }
            if self.http_threads == 0 || self.max_metadata_bytes == 0 {
                bail!("native metadata service requires nonzero HTTP threads and metadata limit");
            }
            if self.result_catalog_bytes == 0 {
                bail!("native result catalog budget must be positive");
            }
            let limits = crate::build_runtime::SessionLimits {
                idle_timeout: std::time::Duration::from_secs(self.idle_timeout_secs),
                max_sessions: self.max_sessions,
                max_result_bytes: self.max_result_bytes,
                max_result_blobs: self.max_result_blobs,
                max_tree_bytes: self.max_tree_bytes,
                max_tree_blobs: self.max_tree_blobs,
                max_manifest_cache_bytes: self.max_metadata_bytes,
                peer_discovery_timeout: sccache_timing::timeouts()
                    .scheduler_peer_discovery()
                    .min(std::time::Duration::from_secs(self.idle_timeout_secs)),
            };
            limits.validate()?;
            Ok(limits)
        }
    }

    #[derive(Debug, Serialize, Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct DashboardConfig {
        pub bind_address: SocketAddr,
        pub metrics_url: Option<String>,
        pub metrics_ingress_host: Option<String>,
        pub traces_url: Option<String>,
    }

    #[derive(Debug, Serialize, Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Config {
        #[serde(default)]
        pub timeouts: Option<sccache_timing::Timeouts>,
        pub cluster_directory: PathBuf,
        pub dashboard: Option<DashboardConfig>,
        pub public_addr: SocketAddr,
        pub node_token_auth: Option<NodeTokenAuth>,
        pub node_identity_auth: NodeIdentityAuth,
        #[serde(default)]
        pub maintenance_drain_file: Option<PathBuf>,
        pub native_cache: NativeCacheConfig,
        pub cas_codec: Option<PathBuf>,
        pub traces: Option<crate::latency_trace::TraceConfig>,
    }

    /// Load and validate scheduler configuration.
    ///
    /// # Errors
    /// Returns an error for unreadable, malformed or incompatible configuration.
    pub fn from_path(conf_path: &Path) -> Result<Option<Config>> {
        let config: Option<Config> = super::try_read_config_file(conf_path)
            .context("Failed to load scheduler config file")?;
        if let Some(config) = &config {
            validate(config)?;
        }
        Ok(config)
    }

    fn validate(config: &Config) -> Result<()> {
        super::validate_timeouts(config.timeouts.as_ref())?;
        if config
            .maintenance_drain_file
            .as_deref()
            .is_some_and(|path| !path.is_absolute())
        {
            bail!("scheduler maintenance_drain_file must be absolute");
        }
        if let Some(dashboard) = &config.dashboard {
            if !cfg!(feature = "scheduler-dashboard") {
                bail!("dashboard requires the scheduler-dashboard build feature");
            }
            if !dashboard.bind_address.ip().is_loopback() {
                bail!("dashboard requires a loopback bind address");
            }
            if dashboard.bind_address == config.public_addr
                || config.native_cache.public_addr == dashboard.bind_address
            {
                bail!("dashboard requires a separate listener address");
            }
        }
        let native = &config.native_cache;
        native.session_limits()?;
        if native.public_addr == config.public_addr {
            bail!("native metadata listener must have a separate address");
        }
        Ok(())
    }

    /// Prepare a scheduler configuration for the current schema.
    ///
    /// The release transaction, not the scheduler, handles retired admission
    /// settings. Return no replacement when the existing file is already valid.
    ///
    /// # Errors
    /// Rejects missing files, malformed settings and unknown current fields.
    pub fn migrate(path: &Path) -> Result<Option<String>> {
        super::migrate_peer_config(
            path,
            &[&["job_slack"], &["dashboard", "assets"], &["client_auth"]],
            &[("server_auth", "node_identity_auth")],
            validate,
            |_, _| Ok(()),
        )
    }

    #[cfg(test)]
    pub(crate) mod tests {
        use super::*;

        pub const BASE: &str = r#"
public_addr = "127.0.0.1:10600"
cluster_directory = "/tmp/test-cluster"
[node_token_auth]
type = "DANGEROUSLY_INSECURE"
[node_identity_auth]
type = "DANGEROUSLY_INSECURE"
[native_cache]
public_addr = "127.0.0.1:10602"
index_directory = "/tmp/test-scheduler-index"
idle_timeout_secs = 120
max_sessions = 128
max_result_bytes = 1073741824
max_result_blobs = 1024
max_tree_bytes = 21474836480
max_tree_blobs = 200000
http_threads = 16
max_metadata_bytes = 67108864
"#;

        #[test]
        fn scheduler_accepts_only_current_admission_schema() -> Result<()> {
            let dir = tempfile::tempdir()?;
            let path = dir.path().join("scheduler.toml");
            std::fs::write(&path, BASE)?;
            assert!(from_path(&path)?.is_some());
            assert!(migrate(&path)?.is_none());
            let legacy = format!("{BASE}\n[job_slack]\nstatic_jobs = 0\npercent = 200.0\n");
            std::fs::write(&path, &legacy)?;
            assert!(from_path(&path).is_err());
            let replacement = migrate(&path)?.context("missing migration")?;
            assert_eq!(std::fs::read_to_string(&path)?, legacy);
            std::fs::write(&path, &replacement)?;
            assert!(from_path(&path)?.is_some());
            assert!(migrate(&path)?.is_none());
            let expected: toml::Table = toml::from_str(BASE)?;
            assert_eq!(toml::from_str::<toml::Table>(&replacement)?, expected);
            std::fs::write(&path, format!("unknown_field = true\n{legacy}"))?;
            assert!(migrate(&path).is_err());
            std::fs::write(
                &path,
                format!("maintenance_drain_file = \"relative\"\n{legacy}"),
            )?;
            assert!(migrate(&path).is_err());
            Ok(())
        }

        #[test]
        fn unified_enrollment_migration_does_not_promote_old_submission_tokens() -> Result<()> {
            let directory = tempfile::tempdir()?;
            let path = directory.path().join("scheduler.toml");
            let legacy = BASE
                .replace("[node_token_auth]", "[client_auth]")
                .replace("[node_identity_auth]", "[server_auth]");
            std::fs::write(&path, &legacy)?;
            assert!(from_path(&path).is_err());
            let replacement = migrate(&path)?.context("missing enrollment migration")?;
            assert_eq!(std::fs::read_to_string(&path)?, legacy);
            std::fs::write(&path, replacement)?;
            let config = from_path(&path)?.context("missing scheduler")?;
            assert!(config.node_token_auth.is_none());
            assert!(matches!(
                config.node_identity_auth,
                NodeIdentityAuth::Insecure
            ));
            assert!(migrate(&path)?.is_none());
            Ok(())
        }

        #[test]
        fn durable_catalog_budget_is_independent_of_session_metadata() -> Result<()> {
            let config: Config = toml::from_str(BASE)?;
            assert_eq!(config.native_cache.result_catalog_bytes, 512 * 1024 * 1024);
            let custom: Config =
                toml::from_str(&format!("{BASE}result_catalog_bytes = 1048576\n"))?;
            assert_eq!(custom.native_cache.result_catalog_bytes, 1024 * 1024);
            assert_eq!(
                custom
                    .native_cache
                    .session_limits()?
                    .max_manifest_cache_bytes,
                config
                    .native_cache
                    .session_limits()?
                    .max_manifest_cache_bytes
            );
            let invalid: Config = toml::from_str(&format!("{BASE}result_catalog_bytes = 0\n"))?;
            assert!(validate(&invalid).is_err());
            Ok(())
        }

        #[test]
        fn scheduler_requires_native_metadata_service() -> Result<()> {
            let dir = tempfile::tempdir()?;
            let path = dir.path().join("scheduler.toml");
            let (without_native, _) = BASE
                .split_once("[native_cache]")
                .context("missing metadata fixture")?;
            std::fs::write(&path, without_native)?;
            assert!(from_path(&path).is_err());
            assert!(migrate(&path).is_err());
            std::fs::write(&path, BASE.replace("127.0.0.1:10602", "127.0.0.1:10600"))?;
            assert!(from_path(&path).is_err());
            assert!(migrate(&path).is_err());
            std::fs::write(&path, BASE)?;
            assert!(from_path(&path)?.is_some());
            Ok(())
        }

        #[cfg(feature = "scheduler-dashboard")]
        #[test]
        fn fleet_scheduler_provisioning_matches_current_schema() -> Result<()> {
            let (control, _) = BASE
                .split_once("[native_cache]")
                .context("missing metadata fixture")?;
            let config: Config = toml::from_str(&format!(
                "{control}\n{}",
                include_str!("../contrib/codeandsolder/config/scheduler-native.toml")
            ))?;
            validate(&config)?;
            assert!(config.dashboard.is_some());
            Ok(())
        }

        #[cfg(feature = "scheduler-dashboard")]
        #[test]
        fn retired_asset_path_is_migrated_without_changing_dashboard_settings() -> Result<()> {
            let directory = tempfile::tempdir()?;
            let path = directory.path().join("scheduler.toml");
            let current = format!(
                "{BASE}\n[dashboard]\nbind_address = \"127.0.0.1:10604\"\nmetrics_url = \"http://127.0.0.1:8428\"\n"
            );
            let legacy = format!("{current}assets = \"/retired/dashboard/pkg\"\n");
            std::fs::write(&path, &legacy)?;
            assert!(from_path(&path).is_err());
            let replacement = migrate(&path)?.context("missing asset path migration")?;
            assert_eq!(std::fs::read_to_string(&path)?, legacy);
            assert_eq!(
                toml::from_str::<toml::Table>(&replacement)?,
                toml::from_str::<toml::Table>(&current)?
            );
            std::fs::write(&path, replacement)?;
            assert!(from_path(&path)?.is_some());
            assert!(migrate(&path)?.is_none());

            let path = directory.path().join("scheduler.json");
            let current = serde_json::to_value(toml::from_str::<Config>(&current)?)?;
            let mut legacy = current.clone();
            legacy["dashboard"]["assets"] = serde_json::json!("/retired/dashboard/pkg");
            std::fs::write(&path, serde_json::to_vec(&legacy)?)?;
            let replacement = migrate(&path)?.context("missing JSON asset path migration")?;
            assert_eq!(
                serde_json::from_str::<serde_json::Value>(&replacement)?,
                current
            );
            Ok(())
        }

        #[test]
        fn scheduler_migration_preserves_json_nulls_and_other_fields() -> Result<()> {
            let dir = tempfile::tempdir()?;
            let path = dir.path().join("scheduler.json");
            let mut original = serde_json::to_value(toml::from_str::<Config>(BASE)?)?;
            let fields = original
                .as_object_mut()
                .context("test fixture must be an object")?;
            assert_eq!(fields.get("dashboard"), Some(&serde_json::Value::Null));
            assert_eq!(
                fields.get("maintenance_drain_file"),
                Some(&serde_json::Value::Null)
            );
            assert!(
                fields
                    .insert(
                        "job_slack".to_owned(),
                        serde_json::json!({"static_jobs": 0, "percent": 200.0}),
                    )
                    .is_none()
            );
            std::fs::write(&path, serde_json::to_vec(&original)?)?;
            let replacement = migrate(&path)?.context("missing migration")?;
            assert!(
                original
                    .as_object_mut()
                    .context("test fixture must be an object")?
                    .remove("job_slack")
                    .is_some()
            );
            assert_eq!(
                serde_json::from_str::<serde_json::Value>(&replacement)?,
                original
            );
            std::fs::write(&path, replacement)?;
            assert!(from_path(&path)?.is_some());
            assert!(migrate(&path)?.is_none());
            Ok(())
        }
    }
}

#[cfg(feature = "dist-server")]
pub mod server {
    use super::HTTPUrl;
    use serde::{Deserialize, Serialize};
    use std::net::SocketAddr;
    use std::path::{Path, PathBuf};

    use crate::errors::{Context, Result, bail};

    #[derive(Serialize, Deserialize, PartialEq, Eq)]
    #[serde(tag = "type")]
    #[serde(deny_unknown_fields)]
    pub enum SchedulerAuth {
        #[serde(rename = "DANGEROUSLY_INSECURE")]
        Insecure,
        #[serde(rename = "jwt_token")]
        JwtToken { token: String },
        #[serde(rename = "token")]
        Token { token: String },
    }

    redacted_auth_debug!(SchedulerAuth, Insecure, JwtToken { .. }, Token { .. });

    const fn default_artifact_grace_secs() -> u64 {
        300
    }

    /// An authorized upstream for original package acquisition.
    #[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
    #[serde(deny_unknown_fields)]
    pub struct PackageUpstream {
        pub origin: url::Url,
        pub timeout_secs: u64,
    }

    /// Worker compiler threads and their subprocesses only. Shared node I/O,
    /// submission and scheduler control threads retain the service priority.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct ExecutionPriority {
        pub nice: u8,
        pub batch: bool,
        pub idle_io: bool,
    }

    impl ExecutionPriority {
        /// The managed fleet's background compiler priority.
        pub const BACKGROUND: Self = Self {
            nice: 10,
            batch: true,
            idle_io: true,
        };
    }

    /// Relative CPU and optional I/O weights of compiler subprocesses.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct CompilerCgroupWeights {
        pub cpu: u16,
        /// Omit when the kernel or storage policy has no I/O weight controller.
        pub io: Option<u16>,
    }

    impl CompilerCgroupWeights {
        pub const BACKGROUND: Self = Self {
            cpu: 10,
            io: Some(10),
        };
        pub const CPU_BACKGROUND: Self = Self { cpu: 10, io: None };
    }

    /// Compute capability of a native peer. A storage-only peer omits it.
    #[derive(Debug, Serialize, Deserialize, PartialEq, Eq)]
    #[serde(deny_unknown_fields)]
    pub struct NativeExecutionConfig {
        pub scratch: PathBuf,
        pub bubblewrap: PathBuf,
        #[serde(default = "super::default_native_renewal_interval_secs")]
        pub renewal_interval_secs: u64,
        #[serde(default = "super::default_native_execution_timeout_secs")]
        pub execution_timeout_secs: u64,
        pub max_result_bytes: u64,
        #[serde(default = "default_artifact_grace_secs")]
        pub artifact_grace_secs: u64,
        pub artifact_grace_bytes: Option<u64>,
        pub max_inflight_jobs: Option<std::num::NonZeroUsize>,
        pub priority: Option<ExecutionPriority>,
        pub compiler_cgroup: Option<CompilerCgroupWeights>,
    }

    /// Native peer store and optional compute capability.
    #[derive(Debug, Serialize, Deserialize, PartialEq, Eq)]
    #[serde(deny_unknown_fields)]
    pub struct NativeWorkerConfig {
        pub cache_url: HTTPUrl,
        pub directory: PathBuf,
        pub index_directory: PathBuf,
        pub space: crate::build_runtime::SpacePolicy,
        /// Maximum compiler concurrency; zero disables execution but not the node.
        /// Omission uses the detected logical CPU count when an execution contract exists.
        pub execution_cores: Option<usize>,
        pub execution: Option<NativeExecutionConfig>,
        #[serde(default = "super::default_native_request_timeout_secs")]
        pub request_timeout_secs: u64,
        pub max_metadata_bytes: u64,
        pub package_import: Option<crate::build_runtime::PackageImportLimits>,
        #[serde(default)]
        pub package_upstreams: std::collections::BTreeMap<String, PackageUpstream>,
        #[serde(default)]
        pub package_transfer: crate::build_runtime::PackageTransferCost,
        #[serde(default)]
        pub replication: crate::build_runtime::wire::ReplicaPolicy,
    }

    impl NativeWorkerConfig {
        /// The configured execution capacity is independent of other node services.
        #[must_use = "execution capacity controls whether the node runs jobs"]
        pub fn execution_cores(&self) -> usize {
            self.execution_cores.unwrap_or_else(|| {
                self.execution
                    .as_ref()
                    .map_or(0, |_| crate::util::num_cpus())
            })
        }

        /// Check the optional execution contract independently of store ownership.
        /// # Errors
        /// Returns an error when the peer has an invalid execution capability.
        pub fn validate_execution(&self) -> Result<()> {
            anyhow::ensure!(self.replication.valid(), "invalid replica retention policy");
            let cores = self.execution_cores();
            anyhow::ensure!(
                cores <= crate::dist::NativeQueueSnapshot::MAX_CAPACITY as usize
                    && (cores == 0 || self.execution.is_some()),
                "positive execution_cores requires a valid execution contract within the queue limit"
            );
            if let Some(execution) = &self.execution
                && (!execution.scratch.is_absolute()
                    || !execution.bubblewrap.is_absolute()
                    || execution.renewal_interval_secs == 0
                    || execution.execution_timeout_secs == 0
                    || execution.max_result_bytes == 0
                    || execution
                        .priority
                        .is_some_and(|priority| priority.nice > 19)
                    || execution.compiler_cgroup.is_some_and(|weights| {
                        !(1..=10_000).contains(&weights.cpu)
                            || weights.io.is_some_and(|io| !(1..=10_000).contains(&io))
                    }))
            {
                bail!("invalid native peer execution configuration");
            }
            Ok(())
        }
    }

    #[derive(Debug, Serialize, Deserialize, PartialEq, Eq)]
    #[serde(deny_unknown_fields)]
    pub struct Config {
        #[serde(default)]
        pub timeouts: Option<sccache_timing::Timeouts>,
        pub cluster: sccache_peer_identity::PeerConfig,
        pub public_addr: SocketAddr,
        pub bind_address: Option<SocketAddr>,
        /// Explicit forwarded/listener alternatives; omission discovers local interfaces.
        pub advertised_routes: Option<Vec<SocketAddr>>,
        pub scheduler_url: HTTPUrl,
        pub scheduler_auth: SchedulerAuth,
        pub native_worker: NativeWorkerConfig,
        pub cas_codec: Option<PathBuf>,
        pub traces: Option<crate::latency_trace::TraceConfig>,
    }

    impl Config {
        pub(super) fn validate_native_store(&self) -> Result<()> {
            super::validate_timeouts(self.timeouts.as_ref())?;
            super::explicit_routes(self.public_addr, self.advertised_routes.as_deref())?;
            let native = &self.native_worker;
            native.validate_execution()?;
            if !native.directory.is_absolute() || !native.index_directory.is_absolute() {
                bail!("native worker store and index directories must be absolute");
            }
            native.space.validate()
        }
    }

    /// Load worker configuration.
    ///
    /// # Errors
    /// Returns an error for unreadable or malformed configuration.
    pub fn from_path(conf_path: &Path) -> Result<Option<Config>> {
        let config: Option<Config> =
            super::try_read_config_file(conf_path).context("Failed to load server config file")?;
        if let Some(config) = &config {
            config.validate_native_store()?;
        }
        Ok(config)
    }

    /// Prepare a native worker configuration for the current schema.
    ///
    /// # Errors
    /// Rejects missing or invalid configurations and non-native legacy builders.
    pub fn migrate(path: &Path) -> Result<Option<String>> {
        super::migrate_peer_config(
            path,
            &[
                &["builder"],
                &["native_worker", "execution", "platform_contract"],
            ],
            &[],
            Config::validate_native_store,
            |fields, builder| {
                anyhow::ensure!(
                    if fields == ["builder"] {
                        builder == serde_json::json!({"type": "native"})
                    } else {
                        builder.is_string()
                    },
                    "only an existing native builder or retired platform contract can be migrated"
                );
                Ok(())
            },
        )
    }
}

#[test]
fn test_parse_size() {
    assert_eq!(None, parse_size(""));
    assert_eq!(None, parse_size("bogus value"));
    assert_eq!(Some(100), parse_size("100"));
    assert_eq!(Some(2048), parse_size("2K"));
    assert_eq!(Some(2048), parse_size("2k"));
    assert_eq!(Some(10 * 1024 * 1024), parse_size("10M"));
    assert_eq!(Some(TEN_GIGS), parse_size("10G"));
    assert_eq!(Some(1024 * TEN_GIGS), parse_size("10T"));
    assert_eq!(None, parse_size("18446744073709551615T"));
    assert_eq!(Some(u64::MAX), parse_size("18446744073709551615"));
    assert_eq!(None, parse_size("18446744073709551615K"));
    assert_eq!(None, parse_size("16777216T"));
}

#[test]
fn test_string_from_env_var() {
    let mut environment = Environment::default();
    let var_name = "TEST_SCCACHE_VAR";
    for value in [None, Some(""), Some("foo")] {
        match value {
            None => {
                environment.remove(var_name);
            }
            Some(value) => {
                environment.set(var_name, value);
            }
        }
        let result = string_from_env_var(&environment, var_name);
        {
            environment.remove(var_name);
        }

        let expected = match value {
            None | Some("") => None,
            Some(value) => Some(value.to_string()),
        };

        assert_eq!(result, expected);
    }
}

#[test]
fn config_basedirs_overrides() -> Result<()> {
    let (env_path, file_path, env_expected, file_expected) = if cfg!(windows) {
        (
            "C:/env/basedir",
            "C:/file/basedir",
            "c:/env/basedir/",
            "c:/file/basedir/",
        )
    } else {
        (
            "/env/basedir",
            "/file/basedir",
            "/env/basedir/",
            "/file/basedir/",
        )
    };
    for (env_dirs, file_dirs, expected) in [
        (
            Some(vec![env_path.to_owned()]),
            vec![file_path.to_owned()],
            vec![env_expected],
        ),
        (None, vec![file_path.to_owned()], vec![file_expected]),
        (Some(vec![]), vec![file_path.to_owned()], vec![]),
        (Some(vec![]), vec![], vec![]),
        (None, vec![], vec![]),
    ] {
        let env_conf = EnvConfig {
            basedirs: env_dirs,
            ..Default::default()
        };
        let file_conf = FileConfig {
            basedirs: file_dirs,
            ..Default::default()
        };
        let config = Config::from_env_and_file_configs(env_conf, file_conf)?;
        assert_eq!(
            config.basedirs,
            expected
                .into_iter()
                .map(|path| path.as_bytes().to_vec())
                .collect::<Vec<_>>()
        );
    }
    Ok(())
}

#[test]
#[cfg(not(target_os = "windows"))]
fn test_deserialize_basedirs() {
    // Test array of paths
    let toml = r#"
        basedirs = ["/home/user/project", "/home/user/workspace"]

        [dist]
    "#;

    let config: FileConfig = toml::from_str(toml).unwrap();
    assert_eq!(
        config.basedirs,
        vec![
            "/home/user/project".to_string(),
            "/home/user/workspace".to_string()
        ]
    );
}

#[test]
fn test_deserialize_basedirs_missing() {
    // Test no basedirs specified (should default to empty vec)
    let toml = r"
        [dist]
    ";

    let config: FileConfig = toml::from_str(toml).unwrap();
    assert_eq!(config.basedirs, [] as [std::string::String; 0]);
}

#[test]
#[cfg(not(target_os = "windows"))]
fn test_env_basedirs_single() {
    let mut environment = Environment::default();
    {
        environment.set("SCCACHE_BASEDIRS", "/home/user/project");
    }
    let config = config_from_environment(&environment).unwrap();
    {
        environment.remove("SCCACHE_BASEDIRS");
    }

    assert_eq!(
        config.basedirs.expect("SCCACHE_BASEDIRS is set"),
        vec!["/home/user/project".to_string()]
    );
}

#[test]
#[cfg(target_os = "windows")]
fn test_env_basedirs_single() {
    let mut environment = Environment::default();
    {
        environment.set("SCCACHE_BASEDIRS", "C:/home/user/project");
    }
    let config = config_from_environment(&environment).unwrap();
    {
        environment.remove("SCCACHE_BASEDIRS");
    }

    assert_eq!(
        config.basedirs.expect("SCCACHE_BASEDIRS is set"),
        vec!["C:/home/user/project".to_string()]
    );
}

#[test]
#[cfg(not(target_os = "windows"))]
fn test_env_basedirs_multiple() {
    let mut environment = Environment::default();
    {
        environment.set(
            "SCCACHE_BASEDIRS",
            "/home/user/project:/home/user/workspace",
        );
    }
    let config = config_from_environment(&environment).unwrap();
    {
        environment.remove("SCCACHE_BASEDIRS");
    }

    assert_eq!(
        config.basedirs.expect("SCCACHE_BASEDIRS is set"),
        vec![
            "/home/user/project".to_string(),
            "/home/user/workspace".to_string()
        ]
    );
}

#[test]
#[cfg(target_os = "windows")]
fn test_env_basedirs_multiple() {
    let mut environment = Environment::default();
    {
        environment.set(
            "SCCACHE_BASEDIRS",
            "C:/home/user/project;C:/home/user/workspace",
        );
    }
    let config = config_from_environment(&environment).unwrap();
    {
        environment.remove("SCCACHE_BASEDIRS");
    }

    assert_eq!(
        config.basedirs.expect("SCCACHE_BASEDIRS is set"),
        vec![
            "C:/home/user/project".to_string(),
            "C:/home/user/workspace".to_string()
        ]
    );
}

#[test]
fn test_env_basedirs_with_spaces() -> Result<()> {
    let mut environment = Environment::default();
    let (value, first, second) = if cfg!(windows) {
        (
            " C:/home/user/project ; C:/home/user/workspace ",
            " C:/home/user/project ",
            " C:/home/user/workspace ",
        )
    } else {
        (
            " /home/user/project : /home/user/workspace ",
            " /home/user/project ",
            " /home/user/workspace ",
        )
    };
    environment.set("SCCACHE_BASEDIRS", value);
    let env_conf = config_from_environment(&environment)?;
    assert_eq!(
        env_conf.basedirs.as_deref(),
        Some(&[first.to_owned(), second.to_owned()][..])
    );
    // Leading and trailing spaces are preserved; these are not absolute paths.
    assert!(Config::from_env_and_file_configs(env_conf, FileConfig::default()).is_err());
    Ok(())
}

#[test]
#[cfg(not(target_os = "windows"))]
fn test_env_basedirs_empty_entries() {
    let mut environment = Environment::default();
    // Test that empty entries are filtered out
    {
        environment.set(
            "SCCACHE_BASEDIRS",
            "/home/user/project::/home/user/workspace",
        );
    }
    let config = config_from_environment(&environment).unwrap();
    {
        environment.remove("SCCACHE_BASEDIRS");
    }

    assert_eq!(
        config.basedirs.expect("SCCACHE_BASEDIRS is set"),
        vec![
            "/home/user/project".to_string(),
            "/home/user/workspace".to_string()
        ]
    );
}

#[test]
#[cfg(target_os = "windows")]
fn test_env_basedirs_empty_entries() {
    let mut environment = Environment::default();
    // Test that empty entries are filtered out
    {
        environment.set(
            "SCCACHE_BASEDIRS",
            "c:/home/user/project;;c:/home/user/workspace",
        );
    }
    let config = config_from_environment(&environment).unwrap();
    {
        environment.remove("SCCACHE_BASEDIRS");
    }

    assert_eq!(
        config.basedirs.expect("SCCACHE_BASEDIRS is set"),
        vec![
            "c:/home/user/project".to_string(),
            "c:/home/user/workspace".to_string()
        ]
    );
}

#[test]
fn test_env_basedirs_not_set() {
    let mut environment = Environment::default();
    {
        environment.remove("SCCACHE_BASEDIRS");
    }
    let config = config_from_environment(&environment).unwrap();
    assert!(config.basedirs.is_none());
}

#[test]
fn rejects_retired_client_archive_configuration() {
    for field in [
        "cache_dir = \"/tmp/archive\"",
        "toolchain_cache_size = 100",
        "rewrite_includes_only = true",
        "toolchains = []",
        "[[dist.toolchains]]\ntype = \"no_dist\"\ncompiler_executable = \"/usr/bin/gcc\"",
    ] {
        assert!(
            toml::from_str::<FileConfig>(&format!("[dist]\n{field}")).is_err(),
            "{field}"
        );
    }
}

#[test]
fn rejects_retired_cache_configuration() {
    for name in [
        "disk",
        "s3",
        "redis",
        "gcs",
        "azure",
        "gha",
        "memcached",
        "webdav",
        "oss",
        "cos",
        "multilevel",
    ] {
        assert!(toml::from_str::<FileConfig>(&format!("[cache.{name}]")).is_err());
    }
    let mut environment = Environment::default();
    environment.set("SCCACHE_BUCKET", "retired");
    assert!(config_from_environment(&environment).is_err());
}

#[test]
fn full_toml_parse() {
    const CONFIG_STR: &str = r#"
server_startup_timeout_ms = 10000

[dist]
# where to find the scheduler
scheduler_url = "http://1.2.3.4:10600"

[dist.auth]
type = "token"
token = "secrettoken"


"#;

    let file_config: FileConfig = toml::from_str(CONFIG_STR).expect("Is valid toml.");
    assert_eq!(
        file_config,
        FileConfig {
            timeouts: None,
            dist: DistConfig {
                cluster: None,
                auth: DistAuth::Token {
                    token: "secrettoken".to_owned()
                },
                #[cfg(any(feature = "dist-client", feature = "dist-server"))]
                scheduler_url: Some(
                    parse_http_url("http://1.2.3.4:10600")
                        .map(|url| { HTTPUrl::from_url(url) })
                        .expect("Scheduler url must be valid url str")
                ),
                #[cfg(not(any(feature = "dist-client", feature = "dist-server")))]
                scheduler_url: Some("http://1.2.3.4:10600".to_owned()),
                native: None,
                native_installation_catalogs: Vec::new(),
                native_installation_mounts: Vec::new(),
                native_provenance_directory: None,
                cas_codec: None,
            },
            server_startup_timeout_ms: Some(10000),
            basedirs: vec![],
            client_side_mode: false,
            shared_daemon: None,
            compiler_aliases: crate::config::CompilerAliases::default(),
            compile_limits: crate::server::activity::CompileLimits::default(),
            connection_limits: crate::server::ConnectionLimits::default(),
            traces: None,
        }
    );
}

#[test]
#[cfg(feature = "dist-server")]
fn explicit_forwarded_route_configuration() -> Result<()> {
    let primary = "100.64.0.1:10501".parse()?;
    let forwarded = "[fd7a:115c:a1e0::1]:10502".parse()?;
    assert_eq!(explicit_routes(primary, None)?, None);
    let primary_only = explicit_routes(primary, Some(&[]))?.context("missing override")?;
    assert_eq!(primary_only.alternatives, []);
    let routes = explicit_routes(primary, Some(&[forwarded]))?.context("missing override")?;
    assert_eq!(routes.alternatives, [forwarded]);
    assert!(explicit_routes(primary, Some(&[forwarded, forwarded])).is_err());
    assert!(explicit_routes(primary, Some(&[primary])).is_err());
    assert!(explicit_routes(primary, Some(&["0.0.0.0:10501".parse()?])).is_err());
    assert!(explicit_routes(primary, Some(&["[fe80::1]:10501".parse()?])).is_err());
    let oversized = (1..=9)
        .map(|port| std::net::SocketAddr::from(([127, 0, 0, 1], port)))
        .collect::<Vec<_>>();
    assert!(explicit_routes(primary, Some(&oversized)).is_err());
    Ok(())
}

#[cfg(all(test, feature = "dist-server"))]
pub(crate) const WORKER_CONFIG_FIXTURE: &str = r#"
public_addr = "192.168.1.1:10501"
bind_address = "0.0.0.0:10501"
advertised_routes = ["[fd7a:115c:a1e0::1]:10502"]
scheduler_url = "https://192.168.1.1"
[cluster]
directory = "/tmp/worker-identity"
ca_certificate = "/tmp/ca.pem"
scheduler_id = "0101010101010101010101010101010101010101010101010101010101010101"
[scheduler_auth]
type = "jwt_token"
token = "test-token"
[native_worker]
cache_url = "https://192.168.1.1:10502"
directory = "/tmp/worker-store"
index_directory = "/tmp/worker-store"
request_timeout_secs = 120
max_metadata_bytes = 67108864
[native_worker.execution]
scratch = "/tmp/worker-scratch"
bubblewrap = "/usr/bin/bwrap"
renewal_interval_secs = 15
execution_timeout_secs = 600
max_result_bytes = 1073741824
[native_worker.space]
min_available_bytes = 536870912
target_available_bytes = 2147483648
max_resident_bytes = 4294967296
target_resident_bytes = 3221225472
max_evictions_per_pass = 32
gc_batch = 1024
"#;

#[test]
#[cfg(feature = "dist-server")]
fn server_toml_parse() {
    const CONFIG: &str = WORKER_CONFIG_FIXTURE;
    let config: server::Config = toml::from_str(CONFIG).unwrap();
    assert_eq!(config.public_addr, "192.168.1.1:10501".parse().unwrap());
    config.validate_native_store().unwrap();
    let mut storage_only: server::Config = toml::from_str(CONFIG).unwrap();
    storage_only.native_worker.execution = None;
    storage_only.validate_native_store().unwrap();
    let storage_only = toml::to_string(&storage_only).unwrap();
    assert!(!storage_only.contains("[native_worker.execution]"));
    assert!(toml::from_str::<server::Config>(&storage_only).is_ok());
    for retired in ["native", "overlay", "docker", "pot"] {
        assert!(
            toml::from_str::<server::Config>(&format!(
                "{CONFIG}\n[builder]\ntype = \"{retired}\"\n"
            ))
            .is_err()
        );
    }
    for field in [
        "cache_dir = \"/tmp/archive\"\n",
        "toolchain_cache_size = 100\n",
        "toolchain_archive_sources = []\n",
    ] {
        assert!(toml::from_str::<server::Config>(&format!("{field}{CONFIG}")).is_err());
    }
    assert!(
        toml::from_str::<server::Config>(CONFIG.split("[native_worker]").next().unwrap()).is_err()
    );
    for line in [
        "directory = \"/tmp/worker-store\"",
        "index_directory = \"/tmp/worker-store\"",
    ] {
        let missing = CONFIG
            .lines()
            .filter(|candidate| *candidate != line)
            .collect::<Vec<_>>()
            .join("\n");
        assert!(toml::from_str::<server::Config>(&missing).is_err());
    }
    assert!(
        toml::from_str::<server::Config>(CONFIG.split("[native_worker.space]").next().unwrap())
            .is_err()
    );
    let relative: server::Config =
        toml::from_str(&CONFIG.replace("/tmp/worker-store", "worker-store")).unwrap();
    assert!(relative.validate_native_store().is_err());
}

#[test]
#[cfg(feature = "dist-server")]
fn worker_config_migration_preserves_values_and_rejects_other_builders() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let expected: server::Config = toml::from_str(WORKER_CONFIG_FIXTURE)?;
    for extension in ["toml", "json"] {
        let path = dir.path().join(format!("worker.{extension}"));
        let legacy = |builder: serde_json::Value| -> Result<String> {
            if extension == "json" {
                let mut value = serde_json::to_value(&expected)?;
                value["builder"] = builder;
                value["native_worker"]["execution"]["platform_contract"] =
                    serde_json::json!("old-platform");
                Ok(serde_json::to_string(&value)?)
            } else {
                let input = WORKER_CONFIG_FIXTURE.replace(
                    "[native_worker.execution]",
                    "[native_worker.execution]\nplatform_contract = \"old-platform\"",
                );
                let mut table: toml::Table = toml::from_str(&input)?;
                assert!(
                    table
                        .insert("builder".into(), toml::Value::try_from(builder)?)
                        .is_none()
                );
                Ok(toml::to_string(&table)?)
            }
        };
        let original = legacy(serde_json::json!({"type":"native"}))?;
        std::fs::write(&path, &original)?;
        assert!(server::from_path(&path).is_err());
        let replacement = server::migrate(&path)?.context("missing worker migration")?;
        assert_eq!(std::fs::read_to_string(&path)?, original);
        std::fs::write(&path, replacement)?;
        assert_eq!(server::from_path(&path)?.as_ref(), Some(&expected));
        assert!(server::migrate(&path)?.is_none());
        for builder in [
            serde_json::json!("native"),
            serde_json::json!({"type":"overlay"}),
            serde_json::json!({"type":"native","unknown":true}),
            serde_json::json!({}),
        ] {
            std::fs::write(&path, legacy(builder)?)?;
            assert!(server::migrate(&path).is_err());
        }
    }
    Ok(())
}

#[test]
fn connection_limits_are_positive_and_explicit() -> Result<()> {
    for name in ["max_connections", "idle_request_timeout_secs"] {
        assert!(
            toml::from_str::<FileConfig>(&format!("[connection_limits]\n{name} = 0\n")).is_err()
        );
    }
    let file: FileConfig = toml::from_str(
        "[connection_limits]\nmax_connections = 512\nidle_request_timeout_secs = 45\n",
    )?;
    let config = Config::from_env_and_file_configs(EnvConfig::default(), file)?;
    assert_eq!(
        config
            .connection_limits
            .max_connections
            .map(std::num::NonZeroUsize::get),
        Some(512)
    );
    assert_eq!(config.connection_limits.idle_request_timeout_secs.get(), 45);
    Ok(())
}

#[test]
fn rejects_zero_compile_deadlines() -> Result<()> {
    for name in ["phase_timeout_secs", "execution_timeout_secs"] {
        let file: FileConfig = toml::from_str(&format!("[compile_limits]\n{name} = 0\n"))?;
        assert!(Config::from_env_and_file_configs(EnvConfig::default(), file).is_err());
    }
    let file: FileConfig = toml::from_str(
        "[compile_limits]\nphase_timeout_secs = 42\nexecution_timeout_secs = 3600\n",
    )?;
    let config = Config::from_env_and_file_configs(EnvConfig::default(), file)?;
    assert_eq!(config.compile_limits.phase_timeout_secs, 42);
    assert_eq!(config.compile_limits.execution_timeout_secs, 3600);
    Ok(())
}

// Integration tests: Config normalization + strip_basedirs usage

#[test]
#[cfg(not(target_os = "windows"))]
fn test_integration_config_normalizes_and_strips() {
    // Test that Config normalizes basedirs and strip_basedirs uses them correctly
    use crate::util::strip_basedirs;
    use std::borrow::Cow;

    let env_conf = EnvConfig::default();

    let file_conf = FileConfig {
        basedirs: vec!["/home/user/project".to_string()],
        ..Default::default()
    };

    let config = Config::from_env_and_file_configs(env_conf, file_conf).unwrap();

    // Verify config normalized the basedir with trailing slash
    assert_eq!(config.basedirs, vec![b"/home/user/project/"]);

    // Test that strip_basedirs uses the normalized basedir
    let input = b"# 1 \"/home/user/project/src/main.c\"\nint main() { return 0; }";
    let output = strip_basedirs(input, &config.basedirs);

    // Should strip the basedir
    let expected = b"# 1 \"src/main.c\"\nint main() { return 0; }";
    assert_eq!(&*output, expected);
    assert!(matches!(output, Cow::Owned(_)));
}

#[test]
fn test_integration_normalized_paths() -> Result<()> {
    use crate::util::strip_basedirs;
    type NormalizationCase<'a> = (&'a str, &'a [u8], &'a [u8], &'a [u8]);
    let cases: &[NormalizationCase<'_>] = if cfg!(windows) {
        &[
            (
                r"C:\Users\Test\Project",
                b"c:/users/test/project/",
                br#"# 1 "C:\Users\Test\Project\src\main.c""#,
                br#"# 1 "src\main.c""#,
            ),
            (
                r"C:\Users\test\project",
                b"c:/users/test/project/",
                br#"# 1 "C:/Users\test\project\src/main.c""#,
                br#"# 1 "src/main.c""#,
            ),
        ]
    } else {
        &[
            (
                "/home//user///project/",
                b"/home/user/project/",
                br#"# 1 "/home/user/project/src/main.c""#,
                br#"# 1 "src/main.c""#,
            ),
            (
                "/home/user/./project/../project",
                b"/home/user/project/",
                br#"# 1 "/home/user/project/src/main.c""#,
                br#"# 1 "src/main.c""#,
            ),
        ]
    };
    for &(path, normalized, input, expected) in cases {
        let file = FileConfig {
            basedirs: vec![path.to_owned()],
            ..Default::default()
        };
        let config = Config::from_env_and_file_configs(EnvConfig::default(), file)?;
        assert_eq!(config.basedirs, vec![normalized]);
        assert_eq!(&*strip_basedirs(input, &config.basedirs), expected);
    }
    Ok(())
}

#[test]
#[cfg(not(target_os = "windows"))]
fn test_integration_cow_borrowed_when_no_match() {
    // Test that strip_basedirs returns Cow::Borrowed when no stripping occurs
    use crate::util::strip_basedirs;
    use std::borrow::Cow;

    let env_conf = EnvConfig::default();

    let file_conf = FileConfig {
        basedirs: vec!["/home/user/project".to_string()],
        ..Default::default()
    };

    let config = Config::from_env_and_file_configs(env_conf, file_conf).unwrap();

    // Input doesn't contain the basedir
    let input = b"# 1 \"/other/path/main.c\"\nint main() { return 0; }";
    let output = strip_basedirs(input, &config.basedirs);

    // Should return borrowed reference (no allocation)
    assert!(matches!(output, Cow::Borrowed(_)));
    assert_eq!(&*output, input);
}

#[test]
#[cfg(not(target_os = "windows"))]
fn test_integration_cow_borrowed_when_empty_basedirs() {
    // Test that strip_basedirs returns Cow::Borrowed when basedirs is empty
    use crate::util::strip_basedirs;
    use std::borrow::Cow;

    let env_conf = EnvConfig::default();

    let file_conf = FileConfig::default();

    let config = Config::from_env_and_file_configs(env_conf, file_conf).unwrap();
    assert_eq!(config.basedirs, [] as [std::vec::Vec<u8>; 0]);

    let input = b"# 1 \"/home/user/project/src/main.c\"";
    let output = strip_basedirs(input, &config.basedirs);

    // Should return borrowed reference when basedirs is empty
    assert!(matches!(output, Cow::Borrowed(_)));
    assert_eq!(&*output, input);
}

#[test]
#[cfg(not(target_os = "windows"))]
fn test_integration_multiple_basedirs_longest_match() {
    // Test that strip_basedirs prefers longest match with normalized basedirs
    use crate::util::strip_basedirs;

    let env_conf = EnvConfig::default();

    let file_conf = FileConfig {
        basedirs: vec!["/home/user".to_string(), "/home/user/project".to_string()],
        ..Default::default()
    };

    let config = Config::from_env_and_file_configs(env_conf, file_conf).unwrap();

    // Both should be normalized with trailing slashes
    assert_eq!(config.basedirs.len(), 2);
    assert_eq!(config.basedirs[0], b"/home/user/");
    assert_eq!(config.basedirs[1], b"/home/user/project/");

    // Input matches both, but longest should win
    let input = b"# 1 \"/home/user/project/src/main.c\"";
    let output = strip_basedirs(input, &config.basedirs);

    // Should match the longest basedir (/home/user/project/)
    let expected = b"# 1 \"src/main.c\"";
    assert_eq!(&*output, expected);
}

#[test]
#[cfg(not(target_os = "windows"))]
fn test_integration_env_variable_to_strip() {
    use crate::util::strip_basedirs;
    // Test full flow: SCCACHE_BASEDIRS env var -> Config -> strip_basedirs
    let mut environment = Environment::default();

    {
        environment.set("SCCACHE_BASEDIRS", "/home/user/project:/tmp/build");
    }

    let env_conf = config_from_environment(&environment).unwrap();
    let file_conf = FileConfig::default();
    let config = Config::from_env_and_file_configs(env_conf, file_conf).unwrap();

    {
        environment.remove("SCCACHE_BASEDIRS");
    }

    // Should have two normalized basedirs
    assert_eq!(config.basedirs.len(), 2);
    assert_eq!(config.basedirs[0], b"/home/user/project/");
    assert_eq!(config.basedirs[1], b"/tmp/build/");

    // Test stripping with both
    let input1 = b"# 1 \"/home/user/project/src/main.c\"";
    let output1 = strip_basedirs(input1, &config.basedirs);
    assert_eq!(&*output1, b"# 1 \"src/main.c\"");

    let input2 = b"# 1 \"/tmp/build/obj/file.o\"";
    let output2 = strip_basedirs(input2, &config.basedirs);
    assert_eq!(&*output2, b"# 1 \"obj/file.o\"");
}

#[test]
#[cfg(all(
    feature = "dist-client",
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
fn native_compiler_config_is_validated() -> Result<()> {
    let input = r#"
[dist]
scheduler_url = "http://127.0.0.1:10500"

[dist.native]
endpoint = "http://127.0.0.1:10502"
request_timeout_secs = 120
build_timeout_secs = 600
renewal_interval_secs = 15
max_metadata_bytes = 67108864
max_result_bytes = 1073741824
"#;
    let make = |text: &str| -> Result<Config> {
        Config::from_env_and_file_configs(EnvConfig::default(), toml::from_str(text)?)
    };
    assert!(make(input)?.dist.native.is_some());
    assert!(
        make(&input.replace(
            "[dist.native]",
            "[dist.native]\nplatform_contract = \"retired\""
        ))
        .is_err()
    );
    assert!(
        make(&input.replace("renewal_interval_secs = 15", "renewal_interval_secs = 0")).is_err()
    );
    let implicit = input
        .replace("request_timeout_secs = 120\n", "")
        .replace("build_timeout_secs = 600\n", "")
        .replace("renewal_interval_secs = 15\n", "");
    let defaults = make(&implicit)?
        .dist
        .native
        .context("native configuration missing")?;
    assert_eq!(defaults.request_timeout_secs, 180);
    assert_eq!(defaults.build_timeout_secs, 3600);
    assert_eq!(defaults.renewal_interval_secs, 10);
    let explicit = make(input)?
        .dist
        .native
        .context("native configuration missing")?;
    assert_eq!(explicit.request_timeout_secs, 120);
    assert_eq!(explicit.build_timeout_secs, 600);
    assert_eq!(explicit.renewal_interval_secs, 15);

    assert!(make(&input.replace("scheduler_url = \"http://127.0.0.1:10500\"", "")).is_err());
    assert!(make(&format!("client_side_mode = true\n{input}"))?.client_side_mode);
    Ok(())
}

#[test]
#[cfg(all(feature = "dist-client", target_os = "linux"))]
fn provenance_configuration_is_explicit_and_caller_scoped() -> Result<()> {
    let make = |text: &str| -> Result<Config> {
        Config::from_env_and_file_configs(EnvConfig::default(), toml::from_str(text)?)
    };
    let caller =
        "client_side_mode = true\n[dist]\nnative_provenance_directory = \"/tmp/observation\"\n";
    assert_eq!(
        make(caller)?.dist.native_provenance_directory.as_deref(),
        Some(Path::new("/tmp/observation"))
    );
    assert!(make(&caller.replace("/tmp/observation", "relative")).is_err());
    assert!(make(&caller.replace("true", "false")).is_err());
    Ok(())
}

#[test]
fn auth_diagnostics_redact_credential_values() {
    let sentinel = "auth-sentinel".to_owned();
    let auth = DistAuth::Token {
        token: sentinel.clone(),
    };
    assert!(!format!("{auth:?}").contains(&sentinel));
    let cache = CachedDistConfig {
        auth_tokens: HashMap::from([(sentinel.clone(), sentinel.clone())]),
    };
    assert!(!format!("{cache:?}").contains(&sentinel));
    #[cfg(feature = "dist-server")]
    {
        let client = scheduler::NodeTokenAuth::Token {
            token: sentinel.clone(),
        };
        let server = scheduler::NodeIdentityAuth::JwtHS256 {
            secret_key: sentinel.clone(),
        };
        let scheduler = server::SchedulerAuth::JwtToken {
            token: sentinel.clone(),
        };
        assert!(!format!("{client:?} {server:?} {scheduler:?}").contains(&sentinel));
    }
}

#[cfg(all(test, feature = "dist-client"))]
mod credential_cache_tests {
    use super::*;

    #[test]
    fn auth_variants_roundtrip_and_reject_unknown_fields() -> Result<()> {
        for auth in [
            DistAuth::Token {
                token: "static".into(),
            },
            DistAuth::Oauth2Implicit {
                client_id: "id".into(),
                auth_url: "https://example.test/authorize".into(),
            },
            DistAuth::Oauth2CodeGrantPKCE {
                client_id: "id".into(),
                auth_url: "https://example.test/authorize".into(),
                token_url: "https://example.test/token".into(),
            },
        ] {
            let value = serde_json::to_value(&auth)?;
            assert_eq!(serde_json::from_value::<DistAuth>(value.clone())?, auth);
            let mut invalid = value;
            invalid["obsolete"] = serde_json::Value::Bool(true);
            assert!(serde_json::from_value::<DistAuth>(invalid).is_err());
        }
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn credential_cache_writers_share_the_resolved_name_without_replacing_aliases() -> Result<()> {
        use std::os::unix::fs::symlink;
        let dir = tempfile::tempdir()?;
        let real = CredentialCache {
            path: dir.path().join("actual.json"),
        };
        real.save_token("first", "a".into())?;
        let alias = CredentialCache {
            path: dir.path().join("alias"),
        };
        symlink("actual.json", &alias.path)?;
        std::thread::scope(|scope| -> Result<()> {
            let first = scope.spawn(|| real.save_token("second", "b".into()));
            let second = scope.spawn(|| alias.save_token("third", "c".into()));
            first
                .join()
                .map_err(|_| anyhow::anyhow!("first writer panicked"))??;
            second
                .join()
                .map_err(|_| anyhow::anyhow!("second writer panicked"))??;
            Ok(())
        })?;
        assert!(alias.path.is_symlink());
        for cache in [&real, &alias] {
            assert_eq!(cache.token("first")?, "a");
            assert_eq!(cache.token("second")?, "b");
            assert_eq!(cache.token("third")?, "c");
        }
        assert!(!dir.path().join("alias.lock").exists());
        fs::remove_file(&real.path)?;
        assert!(alias.save_token("fourth", "d".into()).is_err());
        assert!(alias.path.is_symlink());
        Ok(())
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn credential_lock_must_be_a_regular_file_not_an_alias() -> Result<()> {
        use std::os::unix::fs::symlink;
        let dir = tempfile::tempdir()?;
        let cache = CredentialCache {
            path: dir.path().join("cached-config"),
        };
        cache.save_token("first", "a".into())?;
        let lock = dir.path().join("cached-config.lock");
        let target = dir.path().join("unrelated");
        fs::remove_file(&lock)?;
        fs::write(&target, "unrelated")?;
        symlink(&target, &lock)?;
        assert!(cache.save_token("second", "b".into()).is_err());
        assert_eq!(fs::read_to_string(&target)?, "unrelated");
        fs::remove_file(&lock)?;
        anyhow::ensure!(
            std::process::Command::new("mkfifo")
                .arg(&lock)
                .status()?
                .success(),
            "create FIFO"
        );
        assert!(cache.save_token("second", "b".into()).is_err());
        assert_eq!(cache.token("first")?, "a");
        assert!(cache.token("second").is_err());
        fs::remove_file(lock)?;
        cache.save_token("second", "b".into())?;
        assert_eq!(cache.token("second")?, "b");
        Ok(())
    }

    #[test]
    fn credential_cache_reads_fresh_and_serializes_writers() -> Result<()> {
        let dir = tempfile::tempdir()?;
        for filename in ["cached-config", "cached-config.json"] {
            let cache = CredentialCache {
                path: dir.path().join(filename),
            };
            assert!(cache.token("first").is_err());
            assert!(!cache.path.exists());
            std::thread::scope(|scope| -> Result<()> {
                let first = scope.spawn(|| cache.save_token("first", "a".into()));
                let second = scope.spawn(|| cache.save_token("second", "b".into()));
                first
                    .join()
                    .map_err(|_| anyhow::anyhow!("first writer panicked"))??;
                second
                    .join()
                    .map_err(|_| anyhow::anyhow!("second writer panicked"))??;
                Ok(())
            })?;
            assert_eq!(cache.token("first")?, "a");
            assert_eq!(cache.token("second")?, "b");
            cache.save_token("first", "updated".into())?;
            assert_eq!(cache.token("first")?, "updated");
            assert_eq!(cache.token("second")?, "b");
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt as _;
                assert_eq!(fs::metadata(&cache.path)?.permissions().mode() & 0o077, 0);
            }
            fs::write(&cache.path, b"invalid configuration")?;
            assert!(cache.save_token("third", "c".into()).is_err());
            assert_eq!(fs::read(&cache.path)?, b"invalid configuration");
        }
        Ok(())
    }
}

#[test]
fn timeout_overrides_are_validated_and_preserved() -> Result<()> {
    let input = "[timeouts]\nipc_connect_ms = 25\ndaemon_idle_ms = 0\n";
    let parsed: FileConfig = toml::from_str(input)?;
    let config = Config::from_env_and_file_configs(EnvConfig::default(), parsed.clone())?;
    let policy = config.timeouts.context("missing timeout overrides")?;
    assert_eq!(policy.ipc_connect(), std::time::Duration::from_millis(25));
    assert!(policy.daemon_idle().is_zero());
    assert_eq!(
        policy.cluster_control(),
        sccache_timing::Timeouts::default().cluster_control()
    );
    assert_eq!(
        toml::from_str::<FileConfig>(&toml::to_string(&parsed)?)?,
        parsed
    );
    assert!(toml::from_str::<FileConfig>("[timeouts]\nipc_conect_ms = 10").is_err());
    let invalid = toml::from_str("[timeouts]\nipc_connect_ms = 0")?;
    assert!(Config::from_env_and_file_configs(EnvConfig::default(), invalid).is_err());
    Ok(())
}
