//! Original package provisioning, trusted release checksums and restricted upstream locators.

use super::{codec, decode_response_async, retry_busy};
use crate::build_runtime::PeerId;
use anyhow::{Context, Result, ensure};

use sccache_peer_identity::RouteSet;
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use std::collections::{BTreeMap, BTreeSet};
#[cfg(all(unix, feature = "native-store"))]
use std::fs::File;

use super::NativeCacheClient;
pub use crate::build_runtime::validate_upstream_name;
use crate::build_runtime::{
    InstallationManifest, PackageIdentity, PackageOrigin, PackageReceipt, PackageSource,
};

#[derive(Debug)]
pub(crate) struct PackageUpstreamUnavailable;

impl std::fmt::Display for PackageUpstreamUnavailable {
    fn fmt(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        out.write_str("package upstream not configured")
    }
}

impl std::error::Error for PackageUpstreamUnavailable {}

const PACKAGE_UPSTREAM_UNAVAILABLE: u16 = 421;

fn package_upstream_unavailable(error: &anyhow::Error) -> bool {
    error.is::<PackageUpstreamUnavailable>()
        || response_has_status(error, PACKAGE_UPSTREAM_UNAVAILABLE)
}

fn response_has_status(error: &anyhow::Error, status: u16) -> bool {
    error
        .downcast_ref::<wreq::Error>()
        .and_then(wreq::Error::status)
        .is_some_and(|actual| actual.as_u16() == status)
}

#[cfg(feature = "dist-server")]
pub(crate) fn validate_rust_manifest_path(path: &str) -> Result<()> {
    let relative = path
        .strip_prefix("dist/")
        .context("invalid Rust distribution path")?;
    let (date, file) = relative
        .rsplit_once('/')
        .map_or((None, relative), |(date, file)| (Some(date), file));
    let channel = file
        .strip_prefix("channel-rust-")
        .and_then(|name| name.strip_suffix(".toml"))
        .context("invalid Rust release manifest name")?;
    let named = matches!(channel, "stable" | "beta" | "nightly");
    if let Some(date) = date {
        let bytes = date.as_bytes();
        ensure!(
            named
                && bytes.len() == 10
                && bytes.iter().enumerate().all(|(i, b)| {
                    if matches!(i, 4 | 7) {
                        *b == b'-'
                    } else {
                        b.is_ascii_digit()
                    }
                }),
            "invalid dated Rust release manifest path"
        );
    } else {
        ensure!(
            named
                || ((2..=3).contains(&channel.split('.').count())
                    && channel
                        .split('.')
                        .all(|part| !part.is_empty() && part.bytes().all(|b| b.is_ascii_digit()))),
            "invalid Rust release manifest channel"
        );
    }
    Ok(())
}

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
        PackageOrigin::validate_parts(&self.upstream, &self.path)
    }

    /// The repository-relative location to persist after a verified fetch.
    #[must_use = "origin metadata enables direct verified reconstruction"]
    pub fn origin(&self) -> PackageOrigin {
        PackageOrigin {
            upstream: self.upstream.clone(),
            path: self.path.clone(),
        }
    }

    /// Resolve beneath the configured repository prefix without URL
    /// reference resolution, escapes, redirects or caller-controlled hosts.
    /// # Errors
    /// Returns an error for invalid base or locator.
    pub fn resolve(&self, base: &url::Url) -> Result<url::Url> {
        resolve_upstream_path(&self.upstream, &self.path, base)
    }
}

fn resolve_upstream_path(upstream: &str, path: &str, base: &url::Url) -> Result<url::Url> {
    PackageOrigin::validate_parts(upstream, path)?;
    validate_upstream_base(base)?;
    let mut url = base.clone();
    url.path_segments_mut()
        .map_err(|()| anyhow::anyhow!("upstream URL cannot hold path segments"))?
        .pop_if_empty()
        .extend(path.split('/'));
    ensure!(
        url.origin() == base.origin() && url.path().starts_with(base.path()),
        "package locator escaped repository prefix"
    );
    Ok(url)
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

#[cfg(any(
    feature = "dist-server",
    all(target_os = "linux", feature = "native-store")
))]
mod upstream;
#[cfg(any(
    feature = "dist-server",
    all(target_os = "linux", feature = "native-store")
))]
pub use upstream::{PackageUpstreams, ResolvedPackageOrigin};

/// Whether a worker already owned the verified package.
#[derive(Debug, Serialize, Deserialize)]
pub struct PackageAcquisition<T> {
    pub package: T,
    pub reused: bool,
}

type PackageWorker = (PeerId, RouteSet);

// Package views have identical semantics for local and network provisioning.
// Only the transport needs the RPC names or serialized metadata.
trait PackageView: DeserializeOwned + Send + 'static {
    const LOOKUP: &'static str;
    const ACQUIRE: &'static str;
    #[cfg(all(unix, feature = "native-store"))]
    const IMPORT: Option<&'static str>;

    fn source(&self) -> PackageSource;

    // Metadata-specific checks are independent of the transport that
    // produced this view. A receipt has no attached tree to validate.
    fn validate_metadata(&self) -> Result<()> {
        Ok(())
    }

    fn verify(&self, identity: PackageIdentity, expected_size: Option<u64>) -> Result<()> {
        self.source().verify(identity, expected_size)?;
        self.validate_metadata()
    }

    #[cfg(all(target_os = "linux", feature = "dist-client", feature = "dist-server"))]
    fn project(
        service: &crate::dist::http::PackageService,
        package: &crate::build_runtime::VerifiedPackage,
    ) -> Result<Self>;
}

impl PackageView for PackageReceipt {
    const LOOKUP: &'static str = "package_lookup";
    const ACQUIRE: &'static str = "package_acquire";
    #[cfg(all(unix, feature = "native-store"))]
    const IMPORT: Option<&'static str> = Some("package_import");

    fn source(&self) -> PackageSource {
        self.source
    }

    #[cfg(all(target_os = "linux", feature = "dist-client", feature = "dist-server"))]
    fn project(
        _service: &crate::dist::http::PackageService,
        package: &crate::build_runtime::VerifiedPackage,
    ) -> Result<Self> {
        Ok(package.receipt())
    }
}

impl PackageView for crate::build_runtime::RetainedPackage {
    const LOOKUP: &'static str = "package_tree_lookup";
    const ACQUIRE: &'static str = "package_tree_acquire";
    #[cfg(all(unix, feature = "native-store"))]
    const IMPORT: Option<&'static str> = None;

    fn source(&self) -> PackageSource {
        self.receipt.source
    }

    fn validate_metadata(&self) -> Result<()> {
        self.validate(self.receipt.source.identity)
    }

    #[cfg(all(target_os = "linux", feature = "dist-client", feature = "dist-server"))]
    fn project(
        _service: &crate::dist::http::PackageService,
        package: &crate::build_runtime::VerifiedPackage,
    ) -> Result<Self> {
        Ok(package.retained_package())
    }
}

impl PackageView for InstallationManifest {
    const LOOKUP: &'static str = "rust_package_lookup";
    const ACQUIRE: &'static str = "rust_package_acquire";
    #[cfg(all(unix, feature = "native-store"))]
    const IMPORT: Option<&'static str> = Some("rust_package_import");

    fn source(&self) -> PackageSource {
        self.source
    }

    fn validate_metadata(&self) -> Result<()> {
        self.validate()
    }

    #[cfg(all(target_os = "linux", feature = "dist-client", feature = "dist-server"))]
    fn project(
        service: &crate::dist::http::PackageService,
        package: &crate::build_runtime::VerifiedPackage,
    ) -> Result<Self> {
        service.rust_manifest(package)
    }
}

impl NativeCacheClient {
    #[cfg(all(target_os = "linux", feature = "dist-client", feature = "dist-server"))]
    pub(crate) fn rust_release_manifest(&self, path: &str) -> Result<Vec<u8>> {
        validate_rust_manifest_path(path)?;
        crate::http_client::io_runtime()?.block_on(async {
            let local = self.local_content.as_ref().map(super::LocalContent::peer);
            if let Some((worker, sender)) = self.local_worker(self.identity)? {
                match worker
                    .package(sender)?
                    .origin_access()
                    .0
                    .read_metadata("rust", path, 64 * 1024 * 1024)
                    .await
                {
                    Ok(bytes) => return Ok(bytes),
                    Err(error) if package_upstream_unavailable(&error) => (),
                    Err(error) => return Err(error),
                }
            }
            // A node with no Rust egress can still use an already enrolled
            // authority. The remote node independently enforces the same
            // manifest-only request and its own configured Rust origin.
            let order = crate::build_runtime::ContentId::of(path.as_bytes());
            for worker in self
                .package_workers(PackageIdentity {
                    sha256: order.0,
                    compression: crate::build_runtime::PackageCompression::Tar,
                })
                .await?
            {
                if Some(worker.0) == local {
                    continue;
                }
                match self
                    .package_control(&worker, "rust_release_manifest", &path)
                    .await
                {
                    Ok(bytes) => return Ok(bytes),
                    Err(error)
                        if package_upstream_unavailable(&error)
                            || response_has_status(&error, 404) =>
                    {
                        ()
                    }
                    Err(error) => return Err(error),
                }
            }
            Err(PackageUpstreamUnavailable.into())
        })
    }

    async fn package_workers(&self, identity: PackageIdentity) -> Result<Vec<PackageWorker>> {
        let workers: BTreeMap<PeerId, RouteSet> =
            self.admission_control_async("package_workers", &()).await?;
        let workers = crate::build_runtime::ranked_worker_routes(workers, &identity.sha256);
        ensure!(
            !workers.is_empty(),
            "no worker available for package provisioning"
        );
        Ok(workers)
    }

    async fn package_control<T: Serialize + Sync, R: DeserializeOwned + Send>(
        &self,
        worker: &PackageWorker,
        operation: &str,
        value: &T,
    ) -> Result<R> {
        use sccache_cluster_identity::Role;
        let (peer, routes) = worker;
        self.routes.prime(*peer, Role::Node, routes);
        let path = format!("/api/v1/distserver/{operation}");
        let bytes = bytes::Bytes::from(codec().with_limit(self.metadata_limit).encode(value)?);
        retry_busy(self.timeout, || async {
            let mut last = None;
            for address in self
                .routes
                .ordered_for_request(*peer, Role::Node, routes, None, &[], self.timeout)
                .await
            {
                let endpoint = self.routes.endpoint(*peer, Role::Node, address)?;
                let response = endpoint
                    .request(http::Method::POST, &path)?
                    .timeout(self.timeout)
                    .header(http::header::CONTENT_TYPE, "application/octet-stream")
                    .body(bytes.clone())
                    .send()
                    .await;
                match response {
                    Err(error) if error.is_connect() => {
                        self.routes.failed(*peer, Role::Node, address);
                        last = Some(error.into());
                    }
                    result => {
                        let result = async {
                            decode_response_async(result?.error_for_status()?, self.metadata_limit)
                                .await
                        }
                        .await;
                        if let Err(error) = &result
                            && let Some(error) = error.downcast_ref::<wreq::Error>()
                        {
                            self.routes
                                .note_http_failure(*peer, Role::Node, address, error);
                        }
                        return result;
                    }
                }
            }
            Err(last.unwrap_or_else(|| anyhow::anyhow!("package worker has no route")))
        })
        .await
    }

    #[cfg(all(target_os = "linux", feature = "dist-client", feature = "dist-server"))]
    async fn local_package_lookup<R: PackageView>(
        &self,
        worker: PeerId,
        identity: PackageIdentity,
    ) -> Result<Option<R>> {
        let (local, sender) = self.local_worker(worker)?.context("missing local worker")?;
        let service = local.package(sender)?;
        tokio::task::spawn_blocking(move || {
            service
                .lookup(identity)?
                .as_ref()
                .map(|package| R::project(&service, package))
                .transpose()
        })
        .await?
    }

    async fn find_original<R: PackageView>(
        &self,
        identity: PackageIdentity,
    ) -> Result<(Option<R>, Vec<PackageWorker>)> {
        // A verified local hit does not need scheduler roster discovery or
        // earlier remote probes. A cold import still uses the cluster roster
        // and rendezvous order, not an unconditional local preference.
        #[cfg(all(target_os = "linux", feature = "dist-client", feature = "dist-server"))]
        let local = self.local_content.as_ref().map(super::LocalContent::peer);
        #[cfg(not(all(target_os = "linux", feature = "dist-client", feature = "dist-server")))]
        let local: Option<PeerId> = None;
        let mut available = BTreeSet::new();
        let mut last = None;
        #[cfg(all(target_os = "linux", feature = "dist-client", feature = "dist-server"))]
        if let Some(peer) = local {
            match self.local_package_lookup::<R>(peer, identity).await {
                Ok(Some(value)) => return Ok((Some(value), Vec::new())),
                Ok(None) => {
                    available.insert(peer);
                }
                Err(error) => {
                    debug!("local package lookup unavailable: {error:#}");
                    last = Some(error);
                }
            }
        }
        let workers = self.package_workers(identity).await?;
        // Remote probes are independent; an unreachable owner cannot delay
        // every other lookup by a full request timeout. Keep a bounded fanout
        // and cancel outstanding queries as soon as a verified hit returns.
        let mut remaining = workers
            .iter()
            .filter(|(peer, _)| Some(*peer) != local)
            .cloned()
            .collect::<Vec<_>>()
            .into_iter();
        let mut pending = tokio::task::JoinSet::new();
        loop {
            while pending.len() < 4 {
                let Some(worker) = remaining.next() else {
                    break;
                };
                let client = self.clone();
                pending.spawn(async move {
                    (
                        worker.0,
                        client
                            .package_control::<_, Option<R>>(&worker, R::LOOKUP, &identity)
                            .await,
                    )
                });
            }
            let Some(result) = pending.join_next().await else {
                break;
            };
            let (peer, result) = result?;
            match result {
                Ok(Some(value)) => return Ok((Some(value), Vec::new())),
                Ok(None) => {
                    available.insert(peer);
                }
                Err(error) => {
                    debug!("package worker lookup unavailable: {error:#}");
                    last = Some(error);
                }
            }
        }
        let available: Vec<_> = workers
            .into_iter()
            .filter(|(peer, _)| available.contains(peer))
            .collect();
        if available.is_empty() {
            return Err(last.unwrap_or_else(|| anyhow::anyhow!("no package worker available")));
        }
        Ok((None, available))
    }

    async fn acquire_original<R: PackageView>(
        &self,
        locator: &PackageLocator,
    ) -> Result<PackageAcquisition<R>> {
        locator.validate()?;
        let (cached, available) = self.find_original(locator.identity).await?;
        let result: PackageAcquisition<R> = if let Some(package) = cached {
            PackageAcquisition {
                package,
                reused: true,
            }
        } else {
            self.acquire_from_available(&available, locator).await?
        };
        result
            .package
            .verify(locator.identity, locator.expected_size)?;
        Ok(result)
    }

    async fn acquire_from_available<R: PackageView>(
        &self,
        workers: &[PackageWorker],
        locator: &PackageLocator,
    ) -> Result<PackageAcquisition<R>> {
        for worker in workers {
            match self.acquire_from_worker(worker, locator).await {
                Err(error) if package_upstream_unavailable(&error) => (),
                result => return result,
            }
        }
        Err(PackageUpstreamUnavailable.into())
    }

    async fn acquire_from_worker<R: PackageView>(
        &self,
        worker: &PackageWorker,
        locator: &PackageLocator,
    ) -> Result<PackageAcquisition<R>> {
        #[cfg(all(target_os = "linux", feature = "dist-client", feature = "dist-server"))]
        if let Some((local, sender)) = self.local_worker(worker.0)? {
            let service = local.package(sender)?;
            return retry_busy(self.timeout, || async {
                let (package, reused) = service.acquire(locator.clone()).await?;
                let service = std::sync::Arc::clone(&service);
                let package =
                    tokio::task::spawn_blocking(move || R::project(&service, &package)).await??;
                Ok(PackageAcquisition { package, reused })
            })
            .await;
        }
        self.package_control(worker, R::ACQUIRE, locator).await
    }

    async fn lookup_original<R: PackageView>(
        &self,
        identity: PackageIdentity,
    ) -> Result<Option<R>> {
        let (package, _) = self.find_original::<R>(identity).await?;
        if let Some(package) = &package {
            package.verify(identity, None)?;
        }
        Ok(package)
    }

    /// Acquire verified package tree metadata from its worker owner.
    /// The caller must retain the tree before projecting it.
    /// # Errors
    /// Invalid provenance or acquisition failure.
    pub async fn acquire_package_tree(
        &self,
        locator: &PackageLocator,
    ) -> Result<crate::build_runtime::RetainedPackage> {
        let result: PackageAcquisition<crate::build_runtime::RetainedPackage> =
            self.acquire_original(locator).await?;
        Ok(result.package)
    }

    /// Look up verified package tree metadata without downloading an archive.
    /// # Errors
    /// Invalid provenance or transport failure.
    pub async fn lookup_package_tree(
        &self,
        identity: PackageIdentity,
    ) -> Result<Option<crate::build_runtime::RetainedPackage>> {
        self.lookup_original(identity).await
    }

    /// Resolve a verified package or let a worker download its original
    /// bytes from the configured Rust distribution origin.
    /// # Errors
    /// Returns an error for unavailable provisioning, invalid provenance or transport failure.
    pub async fn acquire_rust_package(
        &self,
        locator: &PackageLocator,
    ) -> Result<PackageAcquisition<InstallationManifest>> {
        self.acquire_original(locator).await
    }

    /// Acquire a generic original archive from a configured repository.
    /// # Errors
    /// Returns an error for invalid provenance, unavailable package or transport failure.
    pub async fn acquire_package(
        &self,
        locator: &PackageLocator,
    ) -> Result<PackageAcquisition<PackageReceipt>> {
        self.acquire_original(locator).await
    }

    /// Resolve portable installation metadata from an already verified
    /// original package. No archive or installed files are uploaded.
    /// # Errors
    /// Returns an error for unavailable provisioning or invalid metadata.
    pub async fn lookup_rust_package(
        &self,
        identity: PackageIdentity,
    ) -> Result<Option<InstallationManifest>> {
        self.lookup_original(identity).await
    }

    /// Resolve an already indexed original archive, without re-uploading it.
    /// # Errors
    /// Returns an error for invalid provenance or transport failure.
    pub async fn lookup_package(
        &self,
        identity: PackageIdentity,
    ) -> Result<Option<PackageReceipt>> {
        self.lookup_original(identity).await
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
        self.import_original(source, archive).await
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
        self.import_original(source, archive).await
    }

    #[cfg(all(unix, feature = "native-store"))]
    async fn import_original<R: PackageView>(
        &self,
        source: PackageSource,
        archive: File,
    ) -> Result<R> {
        let (cached, available) = self.find_original(source.identity).await?;
        let package: R = if let Some(package) = cached {
            package
        } else {
            let worker = available.first().context("no package worker available")?;
            self.import_from_worker(worker, source, archive).await?
        };
        package.verify(source.identity, Some(source.size))?;
        Ok(package)
    }

    #[cfg(all(unix, feature = "native-store"))]
    async fn import_from_worker<R: PackageView>(
        &self,
        worker: &PackageWorker,
        source: PackageSource,
        archive: File,
    ) -> Result<R> {
        let operation = R::IMPORT.context("unsupported package import view")?;
        #[cfg(all(target_os = "linux", feature = "dist-client", feature = "dist-server"))]
        if let Some((local, sender)) = self.local_worker(worker.0)? {
            let service = local.package(sender)?;
            let mut input = tokio::fs::File::from_std(archive);
            tokio::io::AsyncSeekExt::rewind(&mut input).await?;
            ensure!(
                input.metadata().await?.len() == source.size,
                "incorrect original package length"
            );
            let (package, _) = tokio::time::timeout(
                self.timeout,
                service.import_source(source, &mut input, None),
            )
            .await??;
            return tokio::task::spawn_blocking(move || R::project(&service, &package)).await?;
        }
        let path = format!("/api/v1/distserver/{operation}");
        let response = self
            .send_package_file((worker.0, &worker.1), &path, source, archive)
            .await?;
        Ok(sccache_binary_codec::decode(
            &response,
            self.metadata_limit,
        )?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(feature = "dist-server")]
    #[test]
    fn fleet_rust_metadata_path_is_manifest_only() {
        for path in [
            "dist/channel-rust-stable.toml",
            "dist/channel-rust-1.99.0.toml",
            "dist/2026-12-10/channel-rust-nightly.toml",
        ] {
            assert!(validate_rust_manifest_path(path).is_ok(), "{path}");
        }
        for path in [
            "https://example.com/dist/channel-rust-nightly.toml",
            "dist/../channel-rust-nightly.toml",
            "dist/2026-12-10/channel-rust-1.99.0.toml",
            "dist/channel-rust-nightly.toml.sha256",
            "dist/2026-12-10/clippy-nightly-x86_64-unknown-linux-gnu.tar.xz",
        ] {
            assert!(validate_rust_manifest_path(path).is_err(), "{path}");
        }
    }

    fn check_source(view: &impl PackageView, source: PackageSource) -> Result<()> {
        use crate::build_runtime::PackageCompression;
        view.verify(source.identity, None)?;
        view.verify(source.identity, Some(source.size))?;
        for identity in [
            PackageIdentity {
                sha256: [2; 32],
                ..source.identity
            },
            PackageIdentity {
                compression: PackageCompression::Tar,
                ..source.identity
            },
        ] {
            assert!(view.verify(identity, None).is_err());
        }
        assert!(view.verify(source.identity, Some(source.size + 1)).is_err());
        Ok(())
    }

    #[test]
    fn package_views_require_exact_provenance_and_valid_attached_metadata() -> Result<()> {
        use crate::build_runtime::{
            PackageCompression, RetainedPackage, TreeId, TreeManifest, TreeMetadata,
        };
        let source = PackageSource {
            identity: PackageIdentity {
                sha256: [1; 32],
                compression: PackageCompression::Gzip,
            },
            size: 12,
        };
        let tree = TreeManifest {
            root: TreeMetadata::COMPILER_DIRECTORY,
            entries: BTreeMap::new(),
        };
        let receipt = PackageReceipt {
            source,
            tree: tree.id()?,
        };
        let mut retained = RetainedPackage {
            receipt,
            manifest: tree.clone(),
        };
        let mut installation = InstallationManifest {
            source,
            package: receipt.tree,
            components: BTreeMap::from([("rustc".into(), tree)]),
        };
        check_source(&receipt, source)?;
        check_source(&retained, source)?;
        check_source(&installation, source)?;

        retained.receipt.tree = TreeId([0; 32]);
        assert!(retained.verify(source.identity, Some(source.size)).is_err());
        installation.components.clear();
        assert!(
            installation
                .verify(source.identity, Some(source.size))
                .is_err()
        );
        Ok(())
    }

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
