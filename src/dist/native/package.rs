//! Original package provisioning, trusted release checksums and restricted upstream locators.

use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
#[cfg(all(unix, feature = "native-store"))]
use {
    super::codec, crate::build_runtime::PackageSource, bincode::Options,
    serde::de::DeserializeOwned, std::fs::File,
};

use super::NativeCacheClient;
use crate::build_runtime::{InstallationManifest, PackageIdentity, PackageReceipt};

/// An original archive checksum and a relative path within a named,
/// administrator-configured repository. Never a caller-supplied download URL.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PackageLocator {
    pub identity: PackageIdentity,
    pub expected_size: Option<u64>,
    pub upstream: String,
    pub path: String,
}

impl PackageLocator {
    /// Derive an explicit Rust distribution locator from release metadata.
    /// The manifest URL supplies only the relative distribution path.
    /// # Errors
    /// Returns an error for an invalid distribution URL or path.
    pub fn from_rust_url(identity: PackageIdentity, url: &str) -> Result<Self> {
        let url = url::Url::parse(url)?;
        ensure!(
            matches!(url.scheme(), "https" | "http")
                && url.host_str().is_some()
                && url.username().is_empty()
                && url.password().is_none()
                && url.query().is_none()
                && url.fragment().is_none(),
            "invalid Rust package URL"
        );
        let path = url
            .path()
            .split_once("/dist/")
            .context("package URL outside Rust dist directory")?
            .1;
        let locator = Self {
            identity,
            expected_size: None,
            upstream: "rust".into(),
            path: format!("dist/{path}"),
        };
        locator.validate()?;
        Ok(locator)
    }

    /// Check the wire path independently of client-side URL parsing.
    /// Archive format is determined by the verified bytes and declared
    /// codec, not by a filename extension.
    /// # Errors
    /// Returns an error for invalid repository identifiers or paths.
    pub fn validate(&self) -> Result<()> {
        validate_upstream_name(&self.upstream)?;
        ensure!(
            self.path.len() <= 4096
                && self.path.split('/').all(|part| {
                    !part.is_empty()
                        && part != "."
                        && part != ".."
                        && part.bytes().all(|byte| {
                            byte.is_ascii_alphanumeric()
                                || matches!(byte, b'-' | b'_' | b'.' | b'+' | b'~' | b'@')
                        })
                }),
            "invalid original package relative path"
        );
        Ok(())
    }

    /// Resolve beneath the configured repository prefix without URL
    /// reference resolution, escapes, redirects or caller-controlled hosts.
    /// # Errors
    /// Returns an error for invalid base or locator.
    pub fn resolve(&self, base: &url::Url) -> Result<url::Url> {
        self.validate()?;
        validate_upstream_base(base)?;
        let mut url = base.clone();
        url.path_segments_mut()
            .map_err(|()| anyhow::anyhow!("upstream URL cannot hold path segments"))?
            .pop_if_empty()
            .extend(self.path.split('/'));
        ensure!(
            url.origin() == base.origin() && url.path().starts_with(base.path()),
            "package locator escaped repository prefix"
        );
        Ok(url)
    }
}

/// Validate an administrator-configured repository identifier.
/// # Errors
/// Returns an error for invalid names.
pub fn validate_upstream_name(name: &str) -> Result<()> {
    ensure!(
        !name.is_empty()
            && name.len() <= 64
            && name
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_')),
        "invalid package upstream name"
    );
    Ok(())
}

/// Validate a repository base URL, including its immutable path prefix.
/// # Errors
/// Returns an error for unsupported or ambiguous base URLs.
pub fn validate_upstream_base(url: &url::Url) -> Result<()> {
    ensure!(
        matches!(url.scheme(), "http" | "https")
            && url.host_str().is_some()
            && url.path().ends_with('/')
            && url.query().is_none()
            && url.fragment().is_none()
            && url.username().is_empty()
            && url.password().is_none(),
        "invalid original package upstream base URL"
    );
    Ok(())
}

/// Whether the scheduler already owned the verified package.
#[derive(Debug, Serialize, Deserialize)]
pub struct PackageAcquisition<T> {
    pub package: T,
    pub reused: bool,
}

impl NativeCacheClient {
    /// Resolve a verified package or let the scheduler download its original
    /// bytes from the configured Rust distribution origin.
    /// # Errors
    /// Returns an error for unavailable provisioning, invalid provenance or transport failure.
    pub async fn acquire_rust_package(
        &self,
        locator: &PackageLocator,
    ) -> Result<PackageAcquisition<InstallationManifest>> {
        locator.validate()?;
        let result: PackageAcquisition<InstallationManifest> = self
            .admission_control_async("rust_package_acquire", locator)
            .await?;
        validate_installation_manifest(locator.identity, &result.package)?;
        ensure!(
            locator
                .expected_size
                .is_none_or(|size| size == result.package.source.size),
            "incorrect original package length"
        );
        Ok(result)
    }

    /// Acquire a generic original archive from a configured repository.
    /// # Errors
    /// Returns an error for invalid provenance, unavailable package or transport failure.
    pub async fn acquire_package(
        &self,
        locator: &PackageLocator,
    ) -> Result<PackageAcquisition<PackageReceipt>> {
        locator.validate()?;
        let result: PackageAcquisition<PackageReceipt> = self
            .admission_control_async("package_acquire", locator)
            .await?;
        ensure!(
            result.package.source.identity == locator.identity
                && locator
                    .expected_size
                    .is_none_or(|size| size == result.package.source.size),
            "incorrect original package provenance"
        );
        Ok(result)
    }

    /// Resolve portable installation metadata from an already verified
    /// original package. No archive or installed files are uploaded.
    /// # Errors
    /// Returns an error for unavailable provisioning or invalid metadata.
    pub async fn lookup_rust_package(
        &self,
        identity: PackageIdentity,
    ) -> Result<Option<InstallationManifest>> {
        let manifest: Option<InstallationManifest> = self
            .admission_control_async("rust_package_lookup", &identity)
            .await?;
        if let Some(manifest) = &manifest {
            validate_installation_manifest(identity, manifest)?;
        }
        Ok(manifest)
    }

    /// Resolve an already indexed original archive, without re-uploading it.
    /// # Errors
    /// Returns an error for invalid provenance or transport failure.
    pub async fn lookup_package(
        &self,
        identity: PackageIdentity,
    ) -> Result<Option<PackageReceipt>> {
        let receipt: Option<PackageReceipt> = self
            .admission_control_async("package_lookup", &identity)
            .await?;
        if let Some(receipt) = receipt {
            ensure!(
                receipt.source.identity == identity,
                "incorrect original package provenance"
            );
        }
        Ok(receipt)
    }

    /// Upload the exact original archive for generic compressed transport.
    /// # Errors
    /// Returns an error on checksum, size, decoder or transport failure.
    #[cfg(all(unix, feature = "native-store"))]
    pub async fn import_package(
        &self,
        source: PackageSource,
        archive: File,
    ) -> Result<PackageReceipt> {
        let receipt: PackageReceipt = self
            .import_original("package_import", source, archive)
            .await?;
        ensure!(
            receipt.source == source,
            "incorrect original package provenance"
        );
        Ok(receipt)
    }

    /// Upload a Rust installer and resolve its component installation metadata.
    /// # Errors
    /// Returns an error on checksum, size, decoder or transport failure.
    #[cfg(all(unix, feature = "native-store"))]
    pub async fn import_rust_package(
        &self,
        source: PackageSource,
        archive: File,
    ) -> Result<InstallationManifest> {
        let manifest: InstallationManifest = self
            .import_original("rust_package_import", source, archive)
            .await?;
        validate_installation_manifest(source.identity, &manifest)?;
        ensure!(
            manifest.source == source,
            "incorrect original package length"
        );
        Ok(manifest)
    }

    #[cfg(all(unix, feature = "native-store"))]
    async fn import_original<R: DeserializeOwned>(
        &self,
        operation: &str,
        source: PackageSource,
        archive: File,
    ) -> Result<R> {
        let response = self
            .send_file_async(operation, &source, archive, Some(source.size))
            .await?;
        Ok(codec()
            .with_limit(self.metadata_limit)
            .deserialize(&response)?)
    }
}

fn validate_installation_manifest(
    identity: PackageIdentity,
    manifest: &InstallationManifest,
) -> Result<()> {
    ensure!(
        manifest.source.identity == identity,
        "incorrect original package provenance"
    );
    manifest.validate()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn package_path_cannot_escape_configured_distribution_origin() -> Result<()> {
        use crate::build_runtime::PackageCompression;
        let identity = PackageIdentity {
            sha256: [0; 32],
            compression: PackageCompression::Xz,
        };
        let locator = PackageLocator::from_rust_url(
            identity,
            "https://mirror.example/mirror/dist/2026-11-22/rustc-nightly.tar.xz",
        )?;
        assert_eq!(locator.upstream, "rust");
        assert_eq!(locator.path, "dist/2026-11-22/rustc-nightly.tar.xz");
        let base = url::Url::parse("https://configured.example/repository/")?;
        assert_eq!(
            locator.resolve(&base)?.as_str(),
            "https://configured.example/repository/dist/2026-11-22/rustc-nightly.tar.xz"
        );
        for path in [
            "//host/file.tar.xz",
            "/dist/file.tar.xz",
            "../file.tar.xz",
            "dist/%2e%2e/file.tar.xz",
            "dist/dir//file.tar.xz",
            "dist/dir\\file.tar.xz",
            "dist/dir/file.tar.xz?x",
            "https://host/file.tar.xz",
            "dist/./file.tar.xz",
        ] {
            assert!(
                PackageLocator {
                    identity,
                    expected_size: None,
                    upstream: "rust".into(),
                    path: path.into()
                }
                .resolve(&base)
                .is_err(),
                "{path}"
            );
        }
        let system = PackageLocator {
            identity,
            expected_size: None,
            upstream: "cachyos-v3".into(),
            path: "gcc-16.2.1+r23+gd564253eb6c8-3-x86_64_v3.pkg.tar.zst".into(),
        };
        assert_eq!(
            system.resolve(&base)?.as_str(),
            "https://configured.example/repository/gcc-16.2.1+r23+gd564253eb6c8-3-x86_64_v3.pkg.tar.zst"
        );
        assert!(
            PackageLocator {
                upstream: "../wrong".into(),
                ..system
            }
            .validate()
            .is_err()
        );
        assert!(validate_upstream_base(&url::Url::parse("https://host/repository")?).is_err());
        Ok(())
    }
}
