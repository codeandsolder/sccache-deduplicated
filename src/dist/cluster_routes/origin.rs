//! Verified downloads from configured external origins. Reuse the same
//! rate smoothing, freshness and interface congestion model as peer routes.

use super::{ConnectionPath, Rate, Transfer, interface, observed_body_rate, updated_rate};
use crate::build_runtime::PackageRouteCost;
use std::time::{Duration, Instant};

#[derive(Clone, Copy)]
struct Setup {
    connection: ConnectionPath,
    nanoseconds: u64,
    observed: Instant,
}

/// Latest successful path for one configured repository. Bounded by the
/// configuration, not by arbitrary package paths or observed CDN addresses.
#[derive(Clone, Copy, Default)]
pub(in crate::dist) struct DownloadObservation {
    setup: Option<Setup>,
    rate: Option<Rate>,
}

impl DownloadObservation {
    pub(in crate::dist) fn observe(
        &mut self,
        connection: ConnectionPath,
        bytes: u64,
        setup: Duration,
        body: Duration,
        now: Instant,
    ) {
        // A slow decoder finishing later must not replace a more recent
        // network observation from another concurrent download.
        if self.setup.is_some_and(|previous| previous.observed > now) {
            return;
        }
        let same_path = |previous: ConnectionPath| {
            (previous.local, previous.caller_path) == (connection.local, connection.caller_path)
        };
        let nanoseconds = u64::try_from(setup.as_nanos())
            .unwrap_or(u64::MAX)
            .min(60_000_000_000);
        let nanoseconds = self
            .setup
            .filter(|previous| {
                same_path(previous.connection)
                    && now.saturating_duration_since(previous.observed)
                        < sccache_timing::timeouts().route_rate_lifetime()
            })
            .map_or(nanoseconds, |previous| {
                (previous.nanoseconds + nanoseconds).div_ceil(2)
            });
        self.setup = Some(Setup {
            connection,
            nanoseconds,
            observed: now,
        });
        self.rate = self
            .rate
            .filter(|rate| rate.expires > now && rate.same_route(connection));
        if let Some(observed) = observed_body_rate(bytes, body) {
            self.rate = Some(updated_rate(self.rate, connection, observed, now));
        }
    }

    pub(in crate::dist) fn completion(
        self,
        bytes: u64,
        prior: PackageRouteCost,
        interfaces: &interface::Snapshot,
        now: Instant,
    ) -> Option<u128> {
        if !prior.valid() {
            return None;
        }
        let setup = self.setup.filter(|setup| {
            now.saturating_duration_since(setup.observed)
                < sccache_timing::timeouts().route_rate_lifetime()
        });
        let rate = self.rate.filter(|rate| rate.expires > now);
        let local = setup.and_then(|sample| sample.connection.local);
        let path = setup.and_then(|sample| sample.connection.caller_path);
        let nominal = (u128::from(bytes) * 1_000_000_000).div_ceil(u128::from(
            rate.map_or(prior.bytes_per_second, |rate| rate.bytes_per_second),
        ));
        let transfer = Transfer::DownloadWire(bytes);
        let clean_wire = rate
            .filter(|rate| rate.quality == interface::Quality::Clean)
            .map(|rate| rate.bytes_per_second);
        let loaded = interfaces.cost(local, transfer, clean_wire, nominal);
        Some(
            u128::from(setup.map_or(prior.request_nanoseconds, |setup| setup.nanoseconds))
                .saturating_add(interfaces.overlap_cost(path, transfer, bytes, loaded)),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::build_runtime::NetworkPath;
    use anyhow::Result;

    #[test]
    fn verified_origin_rate_uses_fresh_path_without_extending_clean_sample_with_busy_traffic()
    -> Result<()> {
        let now = Instant::now();
        let connection = ConnectionPath {
            reported: None,
            caller_path: Some(NetworkPath::new("192.0.2.2".parse()?, "192.0.2.1".parse()?)),
            local: Some("192.0.2.2".parse()?),
            quality: interface::Quality::Clean,
        };
        let prior = PackageRouteCost {
            bytes_per_second: 1 << 20,
            request_nanoseconds: 200_000_000,
        };
        let mut sample = DownloadObservation::default();
        let bytes = 16 << 20;
        let interfaces = interface::snapshot();
        assert_eq!(
            sample.completion(bytes, prior, &interfaces, now),
            prior.completion_nanoseconds(bytes)
        );
        sample.observe(
            connection,
            bytes,
            Duration::from_millis(100),
            Duration::from_secs(1),
            now,
        );
        assert_eq!(
            sample.completion(bytes, prior, &interfaces, now),
            Some(1_100_000_000)
        );
        let later = now + Duration::from_secs(1);
        sample.observe(
            ConnectionPath {
                quality: interface::Quality::Busy,
                ..connection
            },
            bytes,
            Duration::from_millis(100),
            Duration::from_secs(4),
            later,
        );
        assert_eq!(
            sample.completion(bytes, prior, &interfaces, later),
            Some(1_100_000_000)
        );
        assert_eq!(
            sample.completion(
                bytes,
                prior,
                &interfaces,
                now + sccache_timing::timeouts().route_rate_lifetime()
            ),
            Some(16_100_000_000)
        );
        let changed = ConnectionPath {
            caller_path: Some(NetworkPath::new(
                "192.0.2.2".parse()?,
                "198.51.100.1".parse()?,
            )),
            ..connection
        };
        sample.observe(
            changed,
            100,
            Duration::from_millis(50),
            Duration::from_millis(1),
            later,
        );
        assert_eq!(
            sample.completion(bytes, prior, &interfaces, later),
            Some(16_050_000_000)
        );
        // Ignore an observation that completed before the current one.
        sample.observe(
            connection,
            bytes,
            Duration::from_millis(100),
            Duration::from_secs(1),
            now,
        );
        assert_eq!(
            sample.completion(bytes, prior, &interfaces, later),
            Some(16_050_000_000)
        );
        Ok(())
    }
}
