//! Authenticated native control requests and scheduler route discovery.

use super::{NativeCacheClient, Role, codec, decode_response_async, retry_busy};
use crate::dist::{JobId, cluster_routes::Transfer};
use anyhow::{Context, Result, ensure};
use bincode::Options;
use sccache_peer_identity::RouteSet;
use serde::{Serialize, de::DeserializeOwned};
use std::{
    io,
    time::{Duration, Instant},
};

const DISCOVERY_RETRY_INTERVAL: Duration = Duration::from_secs(30);
const ADVERTISEMENT_LIFETIME: Duration = Duration::from_secs(90);

struct Advertisement {
    routes: RouteSet,
    received_at: Instant,
}

/// Retry throttling and the lifetime of the last verified advertisement are independent.
#[derive(Default)]
pub(super) struct RouteDiscoveryState {
    last_attempt: Option<Instant>,
    advertisement: Option<Advertisement>,
}

impl RouteDiscoveryState {
    fn refresh_due(&self, now: Instant) -> bool {
        self.last_attempt.is_none_or(|attempted| {
            now.saturating_duration_since(attempted) >= DISCOVERY_RETRY_INTERVAL
        })
    }

    fn usable_routes(&self, now: Instant) -> Option<&RouteSet> {
        self.advertisement
            .as_ref()
            .filter(|ad| now.saturating_duration_since(ad.received_at) < ADVERTISEMENT_LIFETIME)
            .map(|ad| &ad.routes)
    }

    fn finish(&mut self, now: Instant, routes: Option<RouteSet>) {
        self.last_attempt = Some(now);
        if let Some(routes) = routes {
            self.advertisement = Some(Advertisement {
                routes,
                received_at: now,
            });
        } else if self.usable_routes(now).is_none() {
            self.advertisement = None;
        }
    }
}

impl NativeCacheClient {
    fn cache_routes(&self) -> sccache_peer_identity::RouteSet {
        crate::http_client::io_runtime().map_or_else(
            |_| sccache_peer_identity::RouteSet::new(self.address, []),
            |runtime| runtime.block_on(self.cache_routes_async()),
        )
    }

    pub(super) async fn cache_routes_async(&self) -> sccache_peer_identity::RouteSet {
        use sccache_peer_identity::Role;
        #[derive(serde::Deserialize)]
        struct Reply {
            routes: RouteSet,
        }
        let fallback = || RouteSet::new(self.address, []);
        // No synchronous lock spans a network operation. Concurrent requests
        // use the last usable advertisement (or the configured endpoint)
        // instead of queueing behind one slow discovery RPC.
        let _discovery = {
            let Ok(cached) = self.candidates.lock() else {
                return fallback();
            };
            let now = Instant::now();
            // Check the state and claim refresh ownership in one critical
            // section. The nonblocking acquisition cannot deadlock with
            // completion, which takes the state lock while owning discovery.
            if !cached.refresh_due(now) {
                return cached.usable_routes(now).cloned().unwrap_or_else(fallback);
            }
            let Ok(discovery) = self.discovery.try_lock() else {
                return cached.usable_routes(now).cloned().unwrap_or_else(fallback);
            };
            discovery
        };
        let fetched = async {
            let (client, base) = self.routes.endpoint(
                self.peer.scheduler_id(),
                Role::Scheduler,
                crate::dist::cluster_routes::Route::unbound(self.peer.scheduler_address()),
            )?;
            let response = client
                .get(base.join("/api/v1/scheduler/native_routes")?.as_str())
                .header(http::header::ACCEPT, "application/octet-stream")
                .timeout(Duration::from_millis(500))
                .send()
                .await?
                .error_for_status()?;
            let reply: Reply = decode_response_async(response, 4096).await?;
            ensure!(reply.routes.valid(), "invalid scheduler routes");
            Ok::<_, anyhow::Error>(RouteSet::new(self.address, reply.routes.iter()))
        }
        .await;
        let fetched = match fetched {
            Ok(routes) => Some(routes),
            Err(error) => {
                debug!("Native cache path discovery unavailable: {error:#}");
                None
            }
        };
        let routes = if let Ok(mut cached) = self.candidates.lock() {
            let now = Instant::now();
            cached.finish(now, fetched);
            cached.usable_routes(now).cloned().unwrap_or_else(fallback)
        } else {
            fetched.unwrap_or_else(fallback)
        };
        self.routes
            .prime(self.peer.scheduler_id(), Role::Scheduler, &routes);
        routes
    }

    /// Report only fresh path measurements; heartbeat generation never
    /// performs network I/O or waits for route discovery.
    #[must_use = "the snapshot supplies current route costs"]
    pub fn path_rates(&self) -> crate::build_runtime::wire::CachePathRates {
        use sccache_peer_identity::Role;
        let cached = self.candidates.try_lock().ok();
        let fallback = RouteSet::new(self.address, []);
        let routes = cached
            .as_deref()
            .and_then(|cached| cached.usable_routes(Instant::now()))
            .unwrap_or(&fallback);
        let peer = self.peer.scheduler_id();
        let rates = crate::build_runtime::wire::CachePathRates {
            download: self
                .routes
                .best_rate(peer, Role::Scheduler, routes, Transfer::Download(0)),
            upload: self
                .routes
                .best_rate(peer, Role::Scheduler, routes, Transfer::Upload(0)),
        };
        drop(cached);
        rates
    }

    /// Fresh verified worker-to-receiver logical delivery rates, bounded
    /// for heartbeat transport. Never initiates network I/O.
    #[cfg(all(target_os = "linux", feature = "native-store"))]
    #[must_use = "the snapshot supplies peer delivery forecasts"]
    pub fn peer_download_rates(&self) -> Vec<crate::build_runtime::wire::PeerDownloadRate> {
        self.routes.peer_download_rates()
    }

    fn operation_path(&self, operation: &str) -> (String, Option<JobId>) {
        let (role, job) = match self.role {
            Role::Client => ("client", None),
            Role::Worker(job) => ("worker", Some(job)),
        };
        (format!("/api/v5/native/{role}/{operation}"), job)
    }

    pub(super) fn request_at(
        &self,
        operation: &str,
        address: crate::dist::cluster_routes::Route,
    ) -> Result<wreq::RequestBuilder> {
        let (path, job) = self.operation_path(operation);
        let client = self.routes.streaming_endpoint(
            self.peer.scheduler_id(),
            sccache_cluster_identity::Role::Scheduler,
            address,
        )?;
        let mut request = client
            .request(http::Method::POST, &path)?
            .timeout(self.timeout)
            .header(http::header::CONTENT_TYPE, "application/octet-stream");
        if let Some(job) = job {
            request = request.header("X-Sccache-Native-Job", job.to_string());
        }
        Ok(request)
    }

    pub(super) fn cache_endpoints(
        &self,
        transfer: Option<Transfer>,
    ) -> Vec<crate::dist::cluster_routes::Route> {
        self.order_cache_endpoints(&self.cache_routes(), transfer)
    }

    pub(super) fn order_cache_endpoints(
        &self,
        routes: &sccache_peer_identity::RouteSet,
        transfer: Option<Transfer>,
    ) -> Vec<crate::dist::cluster_routes::Route> {
        let peer = self.peer.scheduler_id();
        let role = sccache_cluster_identity::Role::Scheduler;
        self.routes.prime(peer, role, routes);
        transfer.map_or_else(
            || self.routes.ordered(peer, role, routes),
            |transfer| self.routes.ordered_transfer(peer, role, routes, transfer),
        )
    }

    pub(super) async fn send_to_cache_async(
        &self,
        operation: &str,
        body: bytes::Bytes,
        timeout: Duration,
        transfer: Option<Transfer>,
    ) -> Result<(wreq::Response, crate::dist::cluster_routes::Route)> {
        let start = Instant::now();
        let mut last_error = None;
        let routes = self.cache_routes_async().await;
        for address in self.order_cache_endpoints(&routes, transfer) {
            let remaining = timeout.checked_sub(start.elapsed()).ok_or_else(|| {
                io::Error::new(io::ErrorKind::TimedOut, "native request deadline expired")
            })?;
            let response = self
                .request_at(operation, address)?
                .timeout(remaining)
                .body(body.clone())
                .send()
                .await;
            match response {
                Err(error) if error.is_connect() => {
                    self.routes.failed(
                        self.peer.scheduler_id(),
                        sccache_cluster_identity::Role::Scheduler,
                        address,
                    );
                    last_error = Some(error);
                }
                result => return Ok((result?, address)),
            }
        }
        Err(last_error.context("native cache route unavailable")?.into())
    }

    pub(super) fn control<T: Serialize + Sync, R: DeserializeOwned>(
        &self,
        operation: &str,
        value: &T,
    ) -> Result<R> {
        self.control_with_timeout(operation, value, self.timeout)
    }

    pub(super) fn control_with_timeout<T: Serialize + Sync, R: DeserializeOwned>(
        &self,
        operation: &str,
        value: &T,
        timeout: Duration,
    ) -> Result<R> {
        crate::http_client::io_runtime()?
            .block_on(self.control_with_timeout_async(operation, value, timeout))
    }

    pub(super) async fn control_with_timeout_async<T: Serialize + Sync, R: DeserializeOwned>(
        &self,
        operation: &str,
        value: &T,
        timeout: Duration,
    ) -> Result<R> {
        self.control_with_metadata_async(operation, value, timeout, |_| Ok(()))
            .await
            .map(|(value, ())| value)
    }

    pub(super) async fn control_with_metadata_async<T, R, H>(
        &self,
        operation: &str,
        value: &T,
        timeout: Duration,
        metadata: impl FnOnce(&wreq::Response) -> Result<H>,
    ) -> Result<(R, H)>
    where
        T: Serialize + Sync,
        R: DeserializeOwned,
    {
        ensure!(
            !timeout.is_zero(),
            "native control request deadline expired"
        );
        let data = codec().with_limit(self.metadata_limit).serialize(value)?;
        let timeout = timeout.min(self.timeout);
        tokio::time::timeout(timeout, async {
            let (response, _) = self
                .send_to_cache_async(operation, data.into(), timeout, None)
                .await?;
            let response = response.error_for_status()?;
            let metadata = metadata(&response)?;
            Ok((
                decode_response_async(response, self.metadata_limit).await?,
                metadata,
            ))
        })
        .await
        .map_err(|_| {
            io::Error::new(
                io::ErrorKind::TimedOut,
                "native control request deadline expired",
            )
        })?
    }

    // A busy reply does not mutate admission; retry only explicitly rejected
    // package or transfer negotiations, never an uncertain completion.
    pub(super) fn admission_control<T: Serialize + Sync, R: DeserializeOwned + Send>(
        &self,
        operation: &str,
        value: &T,
    ) -> Result<R> {
        crate::http_client::io_runtime()?.block_on(self.admission_control_async(operation, value))
    }

    pub(super) async fn admission_control_async<T: Serialize + Sync, R: DeserializeOwned + Send>(
        &self,
        operation: &str,
        value: &T,
    ) -> Result<R> {
        let data = bytes::Bytes::from(codec().with_limit(self.metadata_limit).serialize(value)?);
        retry_busy(self.timeout, || async {
            let (response, _) = self
                .send_to_cache_async(operation, data.clone(), self.timeout, None)
                .await?;
            decode_response_async(response.error_for_status()?, self.metadata_limit).await
        })
        .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn advertisement() -> RouteSet {
        RouteSet::new(
            std::net::SocketAddr::from(([127, 0, 0, 1], 4226)),
            [std::net::SocketAddr::from(([10, 0, 0, 1], 4226))],
        )
    }

    #[test]
    fn failed_refresh_cannot_extend_advertisement_lifetime() {
        let start = Instant::now();
        let mut state = RouteDiscoveryState::default();
        let routes = advertisement();
        assert!(state.refresh_due(start));
        assert!(state.usable_routes(start).is_none());
        state.finish(start, Some(routes.clone()));
        let failed_at = start + Duration::from_secs(85);
        assert!(state.refresh_due(failed_at));
        state.finish(failed_at, None);
        assert_eq!(state.usable_routes(failed_at), Some(&routes));
        let expired_at = start + ADVERTISEMENT_LIFETIME;
        assert!(!state.refresh_due(expired_at));
        assert!(state.usable_routes(expired_at).is_none());
        let retry_at = failed_at + DISCOVERY_RETRY_INTERVAL;
        assert!(state.refresh_due(retry_at));
        state.finish(retry_at, None);
        assert!(state.advertisement.is_none());
    }

    #[test]
    fn successful_refresh_replaces_the_advertisement_and_resets_its_lifetime() {
        let start = Instant::now();
        let mut state = RouteDiscoveryState::default();
        let routes = advertisement();
        state.finish(start, None);
        assert!(!state.refresh_due(start));
        assert!(state.usable_routes(start).is_none());
        let refreshed_at = start + DISCOVERY_RETRY_INTERVAL;
        assert!(state.refresh_due(refreshed_at));
        state.finish(refreshed_at, Some(routes.clone()));
        assert!(!state.refresh_due(refreshed_at));
        assert_eq!(
            state.usable_routes(start + ADVERTISEMENT_LIFETIME),
            Some(&routes)
        );
        assert!(
            state
                .usable_routes(refreshed_at + ADVERTISEMENT_LIFETIME)
                .is_none()
        );
    }
}
