//! Peer-local repository resolution and bounded verified original acquisition.

use std::{
    collections::BTreeMap,
    time::{Duration, Instant},
};

use anyhow::{Context, Result, ensure};
use futures::TryStreamExt;
use tokio_util::io::StreamReader;

use super::{PackageLocator, validate_upstream_base, validate_upstream_name};
use crate::build_runtime::{
    ArchiveLength, Direction, NetworkMeter, NetworkPath, PackageIdentity, PackageImport,
    PackageOffer, PackageOrigin, PackageRoute, Peer, TreeId, VerifiedPackage,
};

/// Locally configured repositories; no peer can supply an arbitrary URL.
pub struct PackageUpstreams {
    repositories: BTreeMap<String, (url::Url, wreq::Client)>,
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
                .connect_timeout(Duration::from_secs(10))
                .redirect(wreq::redirect::Policy::none())
                .pool_max_idle_per_host(max_idle)
                .no_proxy()
                .build()?;
            ensure!(
                configured.insert(name, (origin, client)).is_none(),
                "duplicate package upstream"
            );
        }
        Ok(Self {
            repositories: configured,
        })
    }

    /// Resolve an upstream acquisition before reserving any storage.
    /// # Errors
    /// Returns an error for unknown or invalid locators.
    pub fn resolve(&self, locator: &PackageLocator) -> Result<ResolvedPackageOrigin<'_>> {
        let (base, client) = self
            .repositories
            .get(&locator.upstream)
            .context("package upstream not configured")?;
        Ok(ResolvedPackageOrigin {
            origin: locator.origin(),
            identity: locator.identity,
            expected_size: locator.expected_size,
            expected_tree: None,
            url: locator.resolve(base)?,
            client,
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
    client: &'a wreq::Client,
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
        let response = self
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
        let size = response.content_length().or(self.expected_size);
        let peer = response
            .local_addr()
            .zip(response.remote_addr())
            .map_or(Peer::Upstream, |(local, remote)| {
                Peer::Upstream.on_path(NetworkPath::new(local.ip(), remote.ip()))
            });
        let meter = network.transfer(Direction::Receive, peer, size.unwrap_or(0), size);
        let mut input = StreamReader::new(Box::pin(
            response.bytes_stream().map_err(std::io::Error::other),
        ));
        crate::dist::native::ingress::receive_package(upload, &mut input, Some(meter), length).await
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
