//! Peer-local repository resolution and bounded verified original acquisition.

use std::{
    collections::BTreeMap,
    sync::{Mutex, PoisonError},
    time::{Duration, Instant},
};

use anyhow::{Context, Result, ensure};
use futures::TryStreamExt;
use tokio_util::io::StreamReader;

use super::{PackageLocator, validate_upstream_base, validate_upstream_name};
use crate::build_runtime::{
    ArchiveLength, Direction, NetworkMeter, NetworkPath, OriginRouteCosts, PackageCatalog,
    PackageIdentity, PackageImport, PackageOffer, PackageOrigin, PackageRoute, PackageRouteCost,
    Peer, TreeId, VerifiedPackage,
};

use crate::dist::cluster_routes::{ConnectionPath, DownloadObservation, Transfer, interface};

struct Repository {
    base: url::Url,
    client: wreq::Client,
    observation: Mutex<DownloadObservation>,
}

/// Locally configured repositories; no peer can supply an arbitrary URL.
pub struct PackageUpstreams {
    repositories: BTreeMap<String, Repository>,
}

impl PackageUpstreams {
    /// Build a persistent HTTP connection pool per approved repository.
    /// # Errors
    /// Returns an error for invalid names, URLs, timeouts or client setup.
    pub fn new(
        repositories: impl IntoIterator<Item = (String, url::Url, Duration)>,
        max_idle: usize,
    ) -> Result<Self> {
        ensure!(max_idle > 0, "package upstream needs positive concurrency");
        let mut configured = BTreeMap::new();
        for (name, origin, timeout) in repositories {
            validate_upstream_name(&name)?;
            validate_upstream_base(&origin)?;
            ensure!(
                !timeout.is_zero(),
                "package upstream needs a nonzero timeout"
            );
            let client = crate::http_client::new_http_client_builder()
                .timeout(timeout)
                .connect_timeout(sccache_timing::timeouts().package_upstream_connect())
                .redirect(wreq::redirect::Policy::none())
                .pool_max_idle_per_host(max_idle)
                .no_proxy()
                .build()?;
            ensure!(
                configured
                    .insert(
                        name,
                        Repository {
                            base: origin,
                            client,
                            observation: Mutex::default()
                        }
                    )
                    .is_none(),
                "duplicate package upstream"
            );
        }
        Ok(Self {
            repositories: configured,
        })
    }

    /// Build one coherent set of locally reachable origin costs for a catalog.
    /// The caller supplies the initial estimate for unmeasured repositories;
    /// successful downloads replace it with fresh path and interface evidence.
    /// Failed or unconfigured origins can be omitted from this decision by
    /// the receiving peer without changing durable provenance.
    #[must_use = "receiver-local origin estimates drive archive selection"]
    pub fn estimates(&self, catalog: &PackageCatalog, prior: PackageRouteCost) -> OriginRouteCosts {
        let observations: BTreeMap<_, _> = self
            .repositories
            .iter()
            .map(|(name, repository)| {
                (
                    name.as_str(),
                    *repository
                        .observation
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner),
                )
            })
            .collect();
        let now = Instant::now();
        let interfaces = interface::snapshot();
        let mut costs = OriginRouteCosts::new();
        for (origin, package) in catalog.origins() {
            if let Some(duration) = observations
                .get(origin.upstream.as_str())
                .and_then(|sample| sample.completion(package.source.size, prior, &interfaces, now))
            {
                costs
                    .entry(package.source)
                    .or_default()
                    .insert(origin.clone(), duration);
            }
        }
        costs
    }

    #[cfg(all(target_os = "linux", feature = "dist-client", feature = "dist-server"))]
    pub(crate) async fn read_metadata(
        &self,
        upstream: &str,
        path: &str,
        limit: usize,
    ) -> Result<Vec<u8>> {
        let repository = self
            .repositories
            .get(upstream)
            .context("metadata upstream not configured")?;
        let url = super::resolve_upstream_path(upstream, path, &repository.base)?;
        let response = repository
            .client
            .get(url.as_str())
            .send()
            .await?
            .error_for_status()?;
        crate::http_client::read_bounded_bytes_async(response, limit).await
    }

    /// Resolve an upstream acquisition before reserving any storage.
    /// # Errors
    /// Returns an error for unknown or invalid locators.
    pub fn resolve(&self, locator: &PackageLocator) -> Result<ResolvedPackageOrigin<'_>> {
        let repository = self
            .repositories
            .get(&locator.upstream)
            .context("package upstream not configured")?;
        Ok(ResolvedPackageOrigin {
            origin: locator.origin(),
            identity: locator.identity,
            expected_size: locator.expected_size,
            expected_tree: None,
            url: locator.resolve(&repository.base)?,
            repository,
        })
    }

    /// Resolve an origin offer against this peer's own repository configuration.
    /// Its length and tree identity must be verified by the receiving store.
    /// # Errors
    /// Returns an error for a retained route or unavailable origin.
    pub fn resolve_offer(&self, offer: &PackageOffer) -> Result<ResolvedPackageOrigin<'_>> {
        let PackageRoute::Origin(origin) = &offer.route else {
            anyhow::bail!("package offer is not an origin route");
        };
        let locator = PackageLocator {
            identity: offer.package.source.identity,
            expected_size: Some(offer.package.source.size),
            upstream: origin.upstream.clone(),
            path: origin.path.clone(),
        };
        let mut resolved = self.resolve(&locator)?;
        resolved.expected_tree = Some(offer.package.tree);
        Ok(resolved)
    }
}

/// One approved origin acquisition, with a connection pool owned by this peer.
pub struct ResolvedPackageOrigin<'a> {
    origin: PackageOrigin,
    identity: PackageIdentity,
    expected_size: Option<u64>,
    expected_tree: Option<TreeId>,
    url: url::Url,
    repository: &'a Repository,
}

impl ResolvedPackageOrigin<'_> {
    /// Stream original bytes into an admitted package import. Provenance is
    /// committed only after checksum, length and optional tree verification.
    /// The caller owns the admission policy and chooses the archive route.
    /// # Errors
    /// Returns an error for HTTP, archive verification or storage failure.
    pub async fn receive<T: Send + 'static>(
        self,
        mut upload: Box<PackageImport<T>>,
        length: ArchiveLength,
        network: &NetworkMeter,
    ) -> Result<(VerifiedPackage, Instant)> {
        ensure!(
            self.expected_size
                .is_none_or(|size| length == ArchiveLength::Exact(size)),
            "package origin offer requires exact compressed length"
        );
        upload.set_origin(self.origin, self.identity, length)?;
        if let Some(tree) = self.expected_tree {
            upload.expect_tree(tree);
        }
        let started = Instant::now();
        let response = self
            .repository
            .client
            .get(self.url.as_str())
            .send()
            .await?
            .error_for_status()?;
        ensure!(
            response
                .content_length()
                .is_none_or(|size| length.accepts(size)),
            "upstream package length violates expectation"
        );
        let headers = Instant::now();
        let size = response.content_length().or(self.expected_size);
        let local = response
            .local_addr()
            .map(|address| address.ip().to_canonical());
        let path = local
            .zip(response.remote_addr())
            .map(|(local, remote)| NetworkPath::new(local, remote.ip()));
        let peer = path.map_or(Peer::Upstream, |path| Peer::Upstream.on_path(path));
        let meter = network.transfer(Direction::Receive, peer, size.unwrap_or(0), size);
        let reader = StreamReader::new(Box::pin(
            response.bytes_stream().map_err(std::io::Error::other),
        ));
        let mut input = interface::InterfaceTransfer::reader(
            reader,
            local,
            Transfer::DownloadWire(size.unwrap_or(0)),
            path,
        );
        let evidence = input.observer().evidence();
        let (package, downloaded) =
            crate::dist::native::ingress::receive_package(upload, &mut input, Some(meter), length)
                .await?;
        drop(input);
        // Only a verified archive with the expected normalized tree supplies
        // a successful rate sample. The decoder duration is not network time.
        let connection = ConnectionPath {
            local,
            reported: None,
            caller_path: path,
            quality: evidence.map_or(interface::Quality::Unknown, |evidence| evidence.quality()),
        };
        self.repository
            .observation
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .observe(
                connection,
                package.source().size,
                headers.duration_since(started),
                downloaded.duration_since(headers),
                downloaded,
            );
        Ok((package, downloaded))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::build_runtime::{PackageCompression, PackageSource, PackageTransportMetadata};

    #[test]
    fn receiver_resolves_only_approved_origin_offers() -> Result<()> {
        let base = url::Url::parse("https://mirror.example/repository/")?;
        let upstreams = PackageUpstreams::new([("rust".into(), base, Duration::from_secs(10))], 2)?;
        let identity = PackageIdentity {
            sha256: [1; 32],
            compression: PackageCompression::Xz,
        };
        let tree = TreeId([2; 32]);
        let mut offer = PackageOffer {
            package: PackageTransportMetadata {
                source: PackageSource {
                    identity,
                    size: 123,
                },
                tree,
                expanded_bytes: 456,
                entry_count: 7,
            },
            route: PackageRoute::Origin(PackageOrigin {
                upstream: "rust".into(),
                path: "dist/2026-11-26/rustc.tar.xz".into(),
            }),
        };
        let resolved = upstreams.resolve_offer(&offer)?;
        assert_eq!(
            resolved.url.as_str(),
            "https://mirror.example/repository/dist/2026-11-26/rustc.tar.xz"
        );
        assert_eq!(resolved.identity, identity);
        assert_eq!(resolved.expected_size, Some(123));
        assert_eq!(resolved.expected_tree, Some(tree));
        offer.route = PackageRoute::Origin(PackageOrigin {
            upstream: "unknown".into(),
            path: "dist/rustc.tar.xz".into(),
        });
        assert!(upstreams.resolve_offer(&offer).is_err());
        offer.route = PackageRoute::Origin(PackageOrigin {
            upstream: "rust".into(),
            path: "../rustc.tar.xz".into(),
        });
        assert!(upstreams.resolve_offer(&offer).is_err());
        Ok(())
    }
}
