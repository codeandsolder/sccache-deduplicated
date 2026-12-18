//! Distinguish logical input identities, actual wire traffic and decoder
//! service. This is a forecast; the worker negotiates and verifies delivery.

use sccache::build_runtime::{
    ContentId, DirectionSnapshot, PackageCatalog, PackageDeliveryLimits, PackageRouteEstimates,
    PackageTransferCost, Peer, transfer_seconds,
};
use sccache::dist::NativeInputBlobs;
use std::{collections::BTreeMap, time::Duration};

use super::duration;

pub(super) type DirectInputs = BTreeMap<ContentId, u64>;

#[derive(Clone, Copy)]
pub(super) struct DeliveryRates {
    pub raw: u64,
    pub archive: u64,
    pub wire_per_mille: u64,
    pub contention: f64,
    pub local: Option<u64>,
}

impl DeliveryRates {
    pub(super) fn new(
        network: &DirectionSnapshot,
        peer: Peer,
        cost: PackageTransferCost,
        current_wire_rate: Option<u64>,
    ) -> Self {
        let wire_per_mille = u64::try_from(network.wire_bytes(peer, 1000))
            .unwrap_or(1000)
            .max(1);
        Self {
            raw: current_wire_rate.map_or_else(
                || network.logical_rate(peer, cost.download_bytes_per_second),
                |rate| {
                    u64::try_from(u128::from(rate) * 1000 / u128::from(wire_per_mille))
                        .unwrap_or(u64::MAX)
                        .clamp(1, 1_000_000_000_000)
                },
            ),
            archive: current_wire_rate
                .unwrap_or_else(|| network.rate(peer, cost.archive_download_bytes_per_second)),
            wire_per_mille,
            contention: 1.0,
            local: None,
        }
    }
}

fn nanoseconds(value: u128) -> Duration {
    Duration::new(
        u64::try_from(value / 1_000_000_000).unwrap_or(u64::MAX),
        u32::try_from(value % 1_000_000_000).unwrap_or_default(),
    )
}

#[derive(Debug, Default, Clone, Copy)]
pub(super) struct InputTraffic {
    pub wire_bytes: u128,
    pub archive_bytes: u128,
    pub wire_time: Duration,
    pub direct_bytes: u128,
    pub direct_time: Duration,
    pub local_bytes: u128,
    pub local_time: Duration,
}

impl InputTraffic {
    pub(super) const fn extend(&mut self, other: Self) {
        self.wire_bytes = self.wire_bytes.saturating_add(other.wire_bytes);
        self.archive_bytes = self.archive_bytes.saturating_add(other.archive_bytes);
        self.wire_time = self.wire_time.saturating_add(other.wire_time);
        self.direct_bytes = self.direct_bytes.saturating_add(other.direct_bytes);
        self.direct_time = self.direct_time.saturating_add(other.direct_time);
        self.local_bytes = self.local_bytes.saturating_add(other.local_bytes);
        self.local_time = self.local_time.saturating_add(other.local_time);
    }

    pub(super) fn effective_rate(self) -> u64 {
        u64::try_from(
            self.wire_bytes.saturating_mul(1_000_000_000) / self.wire_time.as_nanos().max(1),
        )
        .unwrap_or(u64::MAX)
        .clamp(1, 1_000_000_000_000)
    }
}

#[derive(Clone, Copy)]
pub(super) struct Delivery {
    pub traffic: InputTraffic,
    pub processing: Duration,
}

impl Delivery {
    pub(super) fn raw(
        bytes: u128,
        requests: u64,
        cost: PackageTransferCost,
        rates: DeliveryRates,
    ) -> Self {
        let traffic = rates.local.map_or_else(
            || InputTraffic {
                wire_bytes: bytes
                    .saturating_mul(u128::from(rates.wire_per_mille))
                    .div_ceil(1000),
                wire_time: duration(transfer_seconds(bytes, rates.raw)),
                ..InputTraffic::default()
            },
            |rate| InputTraffic {
                local_bytes: bytes,
                local_time: duration(transfer_seconds(bytes, rate)),
                ..InputTraffic::default()
            },
        );
        Self {
            traffic,
            processing: Duration::from_nanos(
                requests
                    .div_ceil(u64::from(cost.raw_parallelism))
                    .saturating_mul(cost.raw_request_nanoseconds),
            ),
        }
    }

    /// Account for faster peer routes without copying the stage's missing-input
    /// map. Direct routes can be sparse or shared across several queued stages.
    pub(super) fn raw_with_peers(
        missing: &NativeInputBlobs,
        bytes: u128,
        cost: PackageTransferCost,
        rates: DeliveryRates,
        direct: Option<&DirectInputs>,
    ) -> Self {
        let requests = u64::try_from(missing.len()).unwrap_or(u64::MAX);
        let Some(direct) = direct else {
            return Self::raw(bytes, requests, cost, rates);
        };
        let mut traffic = InputTraffic::default();
        let mut route = |size: u64, rate: u64| {
            if rate > rates.raw {
                let bytes = u128::from(size);
                traffic.direct_bytes += bytes;
                traffic.direct_time = traffic
                    .direct_time
                    .saturating_add(duration(transfer_seconds(bytes, rate)));
            }
        };
        if direct.len() < missing.len() {
            for (id, &rate) in direct {
                if let Some(&size) = missing.get(id) {
                    route(size, rate);
                }
            }
        } else {
            for (id, &size) in missing {
                if let Some(&rate) = direct.get(id) {
                    route(size, rate);
                }
            }
        }
        // Peer delivery moves bytes off the origin, not requests off the worker.
        let mut delivery = Self::raw(bytes - traffic.direct_bytes, requests, cost, rates);
        delivery.traffic.extend(traffic);
        delivery
    }

    pub(super) fn with_packages(
        mut missing: NativeInputBlobs,
        catalog: &PackageCatalog,
        limits: PackageDeliveryLimits,
        cost: PackageTransferCost,
        rates: DeliveryRates,
        direct: Option<&DirectInputs>,
    ) -> Self {
        let cost = PackageTransferCost {
            download_bytes_per_second: rates.raw,
            archive_download_bytes_per_second: rates.archive,
            ..cost
        };
        let archives = catalog.select(
            &mut missing,
            limits,
            cost,
            PackageRouteEstimates::retained_only(cost.retained_route()),
        );
        // Package reconstruction precedes raw delivery on the actual worker.
        // Only the remaining exact identities can use the direct raw path.
        let bytes = missing.values().map(|&size| u128::from(size)).sum();
        let mut delivery = Self::raw_with_peers(&missing, bytes, cost, rates, direct);
        let mut processing = Duration::ZERO;
        let mut longest = Duration::ZERO;
        for archive in archives {
            let wire = u128::from(archive.package.source.size);
            delivery.traffic.extend(InputTraffic {
                archive_bytes: wire,
                direct_time: duration(transfer_seconds(wire, rates.archive)),
                ..InputTraffic::default()
            });
            let service = nanoseconds(
                cost.package_processing_nanoseconds(archive.package)
                    + u128::from(cost.raw_request_nanoseconds),
            );
            processing = processing.saturating_add(service);
            longest = longest.max(service);
        }
        // Original archive downloads share the link; expansion can run on
        // the worker's bounded decoder pool. The critical path is at least
        // the longest expansion and at least total work / parallelism.
        let parallelism = limits.parallelism.max(1);
        delivery.processing = delivery
            .processing
            .saturating_add(longest.max(processing / parallelism));
        delivery
    }
}
