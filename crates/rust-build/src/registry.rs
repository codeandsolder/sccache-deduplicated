//! Registry identities are independent of their acquisition endpoints.
//! The lockfile identifies the source; a configured scheduler upstream
//! provides immutable, checksum-verified archives.
use anyhow::{Context, Result, bail, ensure};
use std::{
    collections::BTreeMap,
    fs,
    path::{Path, PathBuf},
};
use toml::{Table, Value};

pub const CRATES_IO: &str = "registry+https://github.com/rust-lang/crates.io-index";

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
    /// Invalid package name, checksum, template or path component.
    pub fn archive_path(&self, name: &str, version: &str, checksum: &str) -> Result<String> {
        ensure!(
            !self.archive_template.is_empty(),
            "registry {} needs sccache-archive-path",
            self.source
        );
        ensure!(
            checksum.len() == 64 && checksum.bytes().all(|b| b.is_ascii_hexdigit()),
            "invalid registry archive checksum"
        );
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
                "sha256-checksum" => checksum,
                _ => bail!("unknown registry archive placeholder {field:?}"),
            });
            rest = tail;
        }
        path.push_str(rest);
        ensure!(
            !path.is_empty()
                && path.split('/').all(|segment| !segment.is_empty()
                    && segment != "."
                    && segment != ".."
                    && segment.bytes().all(|b| b.is_ascii_alphanumeric()
                        || matches!(b, b'-' | b'_' | b'.' | b'+' | b'~' | b'@'))),
            "invalid registry archive relative path"
        );
        Ok(path)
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
                if path.is_file() {
                    return Ok(Some(fs::read(path)?));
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
            if path.is_file() {
                let bytes = fs::read(path)?;
                ensure!(
                    found.as_ref().is_none_or(|old| old == &bytes),
                    "conflicting offline crates.io indexes for {name}"
                );
                found = Some(bytes);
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
        let checksum = "ab".repeat(32);
        registry.archive_template = "objects/{prefix}/{crate}/{version}/{sha256-checksum}".into();
        assert_eq!(
            registry.archive_path("Crate", "1.2.3", &checksum)?,
            format!("objects/Cr/at/Crate/1.2.3/{checksum}")
        );
        assert!(
            registry
                .archive_path("Crate", "{crate}", &checksum)
                .is_err()
        );
        registry.archive_template = "objects/{unknown}".into();
        assert!(registry.archive_path("Crate", "1.2.3", &checksum).is_err());
        registry.archive_template = "objects/{crate".into();
        assert!(registry.archive_path("Crate", "1.2.3", &checksum).is_err());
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
        let checksum = "ab".repeat(32);
        assert_eq!(
            registry.archive_path("My-Crate", "1.2.3", &checksum)?,
            format!("objects/my/-c/My-Crate/1.2.3/{checksum}.crate")
        );
        assert_eq!(
            registries
                .get(Some("sparse+https://index.crates.io/"))?
                .source,
            CRATES_IO
        );
        assert!(registry.archive_path("../bad", "1", &checksum).is_err());
        assert!(!Registries::matches(registry, CRATES_IO));
        Ok(())
    }
}
