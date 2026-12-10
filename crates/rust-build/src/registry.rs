//! Registry identities are independent of their acquisition endpoints.
//! The lockfile identifies the source; a configured scheduler upstream
//! provides immutable, checksum-verified archives.
use crate::LockedPackage;
use anyhow::{Context, Result, bail, ensure};
use sccache_build::{PackageCompression, PackageIdentity, PackageOrigin};
use std::{
    collections::BTreeMap,
    fs,
    path::{Path, PathBuf},
};
use toml::{Table, Value};

pub const CRATES_IO: &str = "registry+https://github.com/rust-lang/crates.io-index";

/// Immutable registry projection identity, independent of logical package
/// source and acquisition route. The root is part of the archive contract.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct RegistryArchive {
    identity: PackageIdentity,
    stem: String,
}

impl RegistryArchive {
    #[must_use = "use the verified archive identity"]
    pub const fn identity(&self) -> PackageIdentity {
        self.identity
    }

    #[must_use = "use the exact archive root"]
    pub fn stem(&self) -> &str {
        &self.stem
    }

    /// Stable private projection destination; never uses a formatted Cargo
    /// package ID or depends on a registry alias or mirror name.
    #[must_use = "use the private projection path"]
    pub fn destination(&self, parent: &Path) -> PathBuf {
        let mut hash = blake3::Hasher::new();
        hash.update(b"sccache-registry-archive-v1\0");
        hash.update(&self.identity.sha256);
        hash.update(self.identity.compression.name().as_bytes());
        hash.update(b"\0");
        hash.update(self.stem.as_bytes());
        parent.join(hash.finalize().to_hex().as_str())
    }
}

/// Validated acquisition route for an immutable registry archive. Different
/// logical registries may publish the same bytes and share one projection.
#[derive(Debug)]
pub struct RegistryRequest {
    archive: RegistryArchive,
    origin: PackageOrigin,
}

impl RegistryRequest {
    pub(crate) fn new(package: &LockedPackage, registry: &Registry) -> Result<Self> {
        let source = package
            .source
            .as_deref()
            .context("missing registry source")?;
        ensure!(
            Registries::matches(registry, source),
            "registry source does not match acquisition route"
        );
        ensure!(valid_name(&package.name), "invalid registry package name");
        let checksum = package
            .checksum
            .as_deref()
            .context("registry lock has no checksum")?;
        let identity = PackageIdentity::from_sha256_hex(checksum, PackageCompression::Gzip)?;
        let version = package.version.to_string();
        let stem = format!("{}-{version}", package.name);
        let origin = registry.archive_origin(&package.name, &version, identity)?;
        Ok(Self {
            archive: RegistryArchive { identity, stem },
            origin,
        })
    }

    #[must_use = "use the immutable archive contract"]
    pub const fn archive(&self) -> &RegistryArchive {
        &self.archive
    }

    #[must_use = "use the validated upstream route"]
    pub const fn origin(&self) -> &PackageOrigin {
        &self.origin
    }
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct Registry {
    pub source: String,
    pub index: String,
    pub upstream: String,
    pub archive_template: String,
    pub offline_index: Option<PathBuf>,
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct Registries {
    entries: BTreeMap<String, Registry>,
    aliases: BTreeMap<String, String>,
}

fn valid_name(name: &str) -> bool {
    !name.is_empty()
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
}

pub fn prefix(name: &str) -> Result<String> {
    ensure!(valid_name(name), "invalid registry package name {name:?}");
    Ok(match name.len() {
        1 => "1".into(),
        2 => "2".into(),
        3 => format!("3/{}", &name[..1]),
        _ => format!("{}/{}", &name[..2], &name[2..4]),
    })
}

pub fn index_path(name: &str) -> Result<String> {
    let name = name.to_ascii_lowercase();
    Ok(format!("{}/{name}", prefix(&name)?))
}

/// Keep Cargo.lock source identifiers, not endpoint/mirror names.
pub fn registry_source(index: &str) -> Result<String> {
    let (kind, address) = index.strip_prefix("sparse+").map_or_else(
        || {
            (
                "registry+",
                index.strip_prefix("registry+").unwrap_or(index),
            )
        },
        |address| ("sparse+", address),
    );
    let address = url::Url::parse(address)?;
    ensure!(
        matches!(address.scheme(), "https" | "http" | "file" | "ssh" | "git")
            && address.username().is_empty()
            && address.password().is_none()
            && address.query().is_none()
            && address.fragment().is_none(),
        "invalid registry index URL"
    );
    if matches!(
        address.as_str().trim_end_matches('/'),
        "https://github.com/rust-lang/crates.io-index" | "https://index.crates.io"
    ) {
        return Ok(CRATES_IO.to_owned());
    }
    if kind == "sparse+" {
        ensure!(
            matches!(address.scheme(), "http" | "https" | "file"),
            "sparse index must be HTTP(S) or local"
        );
        ensure!(
            address.path().ends_with('/'),
            "sparse index URL must end in '/'"
        );
    }
    Ok(format!("{kind}{address}"))
}

impl Default for Registries {
    fn default() -> Self {
        let crates = Registry {
            source: CRATES_IO.into(),
            index: "sparse+https://index.crates.io/".into(),
            upstream: "crates".into(),
            archive_template: "crates/{crate}/{crate}-{version}.crate".into(),
            offline_index: None,
        };
        Self {
            entries: BTreeMap::from([(CRATES_IO.to_owned(), crates)]),
            aliases: BTreeMap::from([("crates-io".into(), CRATES_IO.into())]),
        }
    }
}

fn string<'a>(table: &'a Table, key: &str) -> Result<Option<&'a str>> {
    table
        .get(key)
        .map(|v| {
            v.as_str()
                .with_context(|| format!("{key} must be a string"))
        })
        .transpose()
}

impl Registries {
    /// Alternate registries use the ecosystem index identifier but explicitly
    /// name an allowed scheduler package repository and relative path template.
    /// No client-provided archive host is accepted by the scheduler.
    ///
    /// # Errors
    /// Invalid registry identity, configuration or acquisition path.
    pub fn from_settings(document: &Table) -> Result<Self> {
        let mut result = Self::default();
        if let Some(registries) = document.get("registries").and_then(Value::as_table) {
            for (name, value) in registries {
                ensure!(valid_name(name), "invalid registry name {name}");
                let values = value
                    .as_table()
                    .context("registry configuration must be a table")?;
                let Some(index) = string(values, "index")? else {
                    continue;
                };
                let source = registry_source(index)?;
                let existing = result.entries.get(&source);
                let upstream = string(values, "sccache-upstream")?
                    .map(str::to_owned)
                    .or_else(|| existing.map(|r| r.upstream.clone()))
                    .unwrap_or_else(|| name.clone());
                let archive_template = string(values, "sccache-archive-path")?
                    .map(str::to_owned)
                    .or_else(|| existing.map(|r| r.archive_template.clone()))
                    .unwrap_or_default();
                let offline_index = string(values, "sccache-index-cache")?.map(PathBuf::from);
                if let Some(path) = &offline_index {
                    ensure!(path.is_absolute(), "sccache-index-cache must be absolute");
                }
                let registry = Registry {
                    source: source.clone(),
                    index: index.to_owned(),
                    upstream,
                    archive_template,
                    offline_index,
                };
                result.aliases.insert(name.clone(), source.clone());
                result.entries.insert(source, registry);
            }
        }
        Ok(result)
    }

    /// Find a configured registry by alias or canonical source identity.
    ///
    /// # Errors
    /// Unknown or invalid registry identity.
    pub fn get(&self, name: Option<&str>) -> Result<&Registry> {
        let name = name.unwrap_or("crates-io");
        if let Some(source) = self.aliases.get(name) {
            return self
                .entries
                .get(source)
                .context("registry alias lacks source");
        }
        let source = registry_source(name)?;
        self.entries
            .get(&source)
            .with_context(|| format!("registry {name:?} is not configured"))
    }

    /// Test whether a locked source identifies the requested registry.
    #[must_use = "use the registry identity comparison"]
    pub fn matches(requested: &Registry, source: &str) -> bool {
        registry_source(source).is_ok_and(|source| source == requested.source)
    }
}

impl Registry {
    /// Expand the configured checksum-addressed archive path.
    ///
    /// # Errors
    /// Invalid package name, template or path component.
    fn archive_origin(
        &self,
        name: &str,
        version: &str,
        identity: PackageIdentity,
    ) -> Result<PackageOrigin> {
        ensure!(
            !self.archive_template.is_empty(),
            "registry {} needs sccache-archive-path",
            self.source
        );
        let checksum = std::cell::OnceCell::new();
        let lowerprefix = prefix(&name.to_ascii_lowercase())?;
        let prefix = prefix(name)?;
        let mut path = String::new();
        let mut rest = self.archive_template.as_str();
        while let Some((literal, placeholder)) = rest.split_once('{') {
            path.push_str(literal);
            let (field, tail) = placeholder
                .split_once('}')
                .context("unclosed registry archive placeholder")?;
            path.push_str(match field {
                "crate" => name,
                "version" => version,
                "prefix" => &prefix,
                "lowerprefix" => &lowerprefix,
                "sha256-checksum" => checksum.get_or_init(|| identity.checksum_hex()),
                _ => bail!("unknown registry archive placeholder {field:?}"),
            });
            rest = tail;
        }
        path.push_str(rest);
        let origin = PackageOrigin {
            upstream: self.upstream.clone(),
            path,
        };
        origin.validate()?;
        Ok(origin)
    }

    /// Resolve a package index URL for a sparse registry.
    ///
    /// # Errors
    /// Invalid URL or package name.
    pub fn sparse_url(&self, name: &str) -> Result<Option<String>> {
        let Some(index) = self.index.strip_prefix("sparse+") else {
            return Ok(None);
        };
        let mut index = url::Url::parse(index)?;
        index
            .path_segments_mut()
            .map_err(|()| anyhow::anyhow!("invalid sparse index URL"))?
            .pop_if_empty()
            .extend(index_path(name)?.split('/'));
        Ok(Some(index.to_string()))
    }

    /// Read the configured offline index entry.
    ///
    /// # Errors
    /// Invalid package name, missing registry configuration or filesystem failure.
    pub fn offline_entry(&self, import: Option<&Path>, name: &str) -> Result<Option<Vec<u8>>> {
        let relative = index_path(name)?;
        if let Some(root) = &self.offline_index {
            for path in [root.join(".cache").join(&relative), root.join(&relative)] {
                match crate::workspace_io::read_document(&path) {
                    Ok(bytes) => return Ok(Some(bytes)),
                    Err(error)
                        if matches!(
                            error.kind(),
                            std::io::ErrorKind::NotFound | std::io::ErrorKind::NotADirectory
                        ) => {}
                    Err(error) => {
                        return Err(error)
                            .with_context(|| format!("read registry index {}", path.display()));
                    }
                }
            }
            return Ok(None);
        }
        if self.source != CRATES_IO {
            bail!(
                "registry {} needs an explicit offline index cache",
                self.source
            );
        }
        let Some(import) = import else {
            return Ok(None);
        };
        let index = import.join("registry/index");
        if !index.is_dir() {
            return Ok(None);
        }
        let mut found = None;
        for entry in fs::read_dir(index)? {
            let entry = entry?;
            if !entry
                .file_name()
                .to_string_lossy()
                .starts_with("index.crates.io-")
            {
                continue;
            }
            let path = entry.path().join(".cache").join(&relative);
            match crate::workspace_io::read_document(&path) {
                Ok(bytes) => {
                    ensure!(
                        found.as_ref().is_none_or(|old| old == &bytes),
                        "conflicting offline crates.io indexes for {name}"
                    );
                    found = Some(bytes);
                }
                Err(error)
                    if matches!(
                        error.kind(),
                        std::io::ErrorKind::NotFound | std::io::ErrorKind::NotADirectory
                    ) => {}
                Err(error) => {
                    return Err(error)
                        .with_context(|| format!("read registry index {}", path.display()));
                }
            }
        }
        Ok(found)
    }
}

/// A missing sparse index object is different from a network failure.
#[derive(Debug)]
pub struct IndexNotFound;
impl std::fmt::Display for IndexNotFound {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("registry index entry not found")
    }
}
impl std::error::Error for IndexNotFound {}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn archive_template_validates_each_placeholder_and_expands_once() -> Result<()> {
        let registries = Registries::default();
        let mut registry = registries.get(None)?.clone();
        let identity = PackageIdentity {
            sha256: [0xab; 32],
            compression: PackageCompression::Gzip,
        };
        let checksum = identity.checksum_hex();
        registry.archive_template = "objects/{prefix}/{crate}/{version}/{sha256-checksum}".into();
        assert_eq!(
            registry.archive_origin("Crate", "1.2.3", identity)?.path,
            format!("objects/Cr/at/Crate/1.2.3/{checksum}")
        );
        assert!(
            registry
                .archive_origin("Crate", "{crate}", identity)
                .is_err()
        );
        registry.archive_template = "objects/{unknown}".into();
        assert!(registry.archive_origin("Crate", "1.2.3", identity).is_err());
        registry.archive_template = "objects/{crate".into();
        assert!(registry.archive_origin("Crate", "1.2.3", identity).is_err());
        Ok(())
    }

    #[test]
    fn registry_identity_is_not_the_scheduler_endpoint() -> Result<()> {
        let config: Table = toml::from_str(
            r#"
[registries.private]
index = "sparse+https://registry.example/index/"
sccache-upstream = "private-mirror"
sccache-archive-path = "objects/{lowerprefix}/{crate}/{version}/{sha256-checksum}.crate"
"#,
        )?;
        let registries = Registries::from_settings(&config)?;
        let registry = registries.get(Some("private"))?;
        assert_eq!(registry.source, "sparse+https://registry.example/index/");
        assert_eq!(registry.upstream, "private-mirror");
        assert_eq!(
            registry.sparse_url("My-Crate")?.as_deref(),
            Some("https://registry.example/index/my/-c/my-crate")
        );
        let identity = PackageIdentity {
            sha256: [0xab; 32],
            compression: PackageCompression::Gzip,
        };
        let checksum = identity.checksum_hex();
        assert_eq!(
            registry.archive_origin("My-Crate", "1.2.3", identity)?.path,
            format!("objects/my/-c/My-Crate/1.2.3/{checksum}.crate")
        );
        assert_eq!(
            registries
                .get(Some("sparse+https://index.crates.io/"))?
                .source,
            CRATES_IO
        );
        assert!(registry.archive_origin("../bad", "1", identity).is_err());
        assert!(!Registries::matches(registry, CRATES_IO));
        Ok(())
    }
}
