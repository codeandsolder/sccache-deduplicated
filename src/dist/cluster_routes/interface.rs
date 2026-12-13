//! Host-wide traffic samples from actual task transfers. Interface counters
//! are observations, not capacity claims. No packets are generated here.
use super::Transfer;
use crate::build_runtime::{ObservedReader, ReadObserver};
use sccache_peer_identity::NetworkPath;
#[cfg(target_os = "linux")]
use std::time::Duration;
use std::{
    net::IpAddr,
    sync::{
        Arc,
        atomic::{AtomicU8, Ordering},
    },
};

/// Contamination classification for a real completed task body.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(in crate::dist) enum Quality {
    #[default]
    Unknown = 0,
    Clean = 1,
    Busy = 2,
}

#[derive(Clone, Default)]
pub(in crate::dist) struct Evidence(Arc<AtomicU8>);

impl Evidence {
    pub(in crate::dist) fn quality(&self) -> Quality {
        match self.0.load(Ordering::Relaxed) {
            1 => Quality::Clean,
            2 => Quality::Busy,
            _ => Quality::Unknown,
        }
    }
    #[cfg(target_os = "linux")]
    fn record(&self, quality: Quality) {
        self.0.store(quality as u8, Ordering::Relaxed);
    }
}

/// A device-bound socket pool must not outlive the identity of the
/// interface selected for its local source. Names can change and a deleted
/// device can be recreated with the same name but a new kernel index.
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub(in crate::dist) struct Binding {
    pub name: String,
    pub index: u32,
    // Returning to a previously used device is still a new binding after
    // an observed disappearance or reassignment.
    pub generation: u64,
}

#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "linux")]
pub(in crate::dist) use linux::{
    Activity, Snapshot, activity, binding, extend_bound_routes, report, snapshot,
};
#[cfg(all(target_os = "linux", feature = "dist-server"))]
pub(in crate::dist) use linux::{MeterSampler, advertised_addresses};

#[cfg(not(target_os = "linux"))]
pub(in crate::dist) struct Activity;
#[cfg(not(target_os = "linux"))]
impl Activity {
    pub(in crate::dist) const fn bytes(&mut self, _: u64) {}
    pub(in crate::dist) fn evidence(&self) -> Evidence {
        Evidence::default()
    }
}
#[cfg(not(target_os = "linux"))]
pub(in crate::dist) struct Snapshot;
#[cfg(not(target_os = "linux"))]
impl Snapshot {
    pub(in crate::dist) const fn cost(
        &self,
        _: Option<IpAddr>,
        _: Transfer,
        _: Option<u64>,
        predicted: u128,
    ) -> u128 {
        predicted
    }
    pub(in crate::dist) const fn overlap_cost(
        &self,
        _: Option<NetworkPath>,
        _: Transfer,
        _: u64,
        predicted: u128,
    ) -> u128 {
        predicted
    }
}
#[cfg(not(target_os = "linux"))]
pub(in crate::dist) const fn snapshot() -> Snapshot {
    Snapshot
}
#[cfg(not(target_os = "linux"))]
pub(in crate::dist) const fn activity(
    _: Option<IpAddr>,
    _: Transfer,
    _: Option<NetworkPath>,
) -> Option<Activity> {
    None
}

#[cfg(target_os = "linux")]
const SAMPLE_INTERVAL: Duration = Duration::from_millis(250);

#[cfg(not(target_os = "linux"))]
pub(in crate::dist) const fn extend_bound_routes(
    _: &sccache_peer_identity::RouteSet,
    _: &mut Vec<super::Route>,
) {
}
#[cfg(not(target_os = "linux"))]
pub(in crate::dist) fn binding(_: std::net::IpAddr) -> Option<Binding> {
    None
}

/// Account for actual body traffic, excluding small control frames.
pub(in crate::dist) struct InterfaceTransfer {
    activity: Option<Activity>,
}

impl InterfaceTransfer {
    pub(in crate::dist) fn evidence(&self) -> Option<Evidence> {
        self.activity.as_ref().map(Activity::evidence)
    }

    pub(in crate::dist) fn reader<R>(
        reader: R,
        local: Option<IpAddr>,
        transfer: Transfer,
        path: Option<NetworkPath>,
    ) -> ObservedReader<R, Self> {
        ObservedReader::new(
            reader,
            Self {
                activity: activity(local, transfer, path),
            },
        )
    }
}

impl ReadObserver for InterfaceTransfer {
    fn observed(&mut self, count: u64, eof: bool) {
        if let Some(activity) = &mut self.activity {
            activity.bytes(count);
        }
        if eof {
            self.activity.take();
        }
    }
}

#[cfg(not(target_os = "linux"))]
pub(in crate::dist) fn report() -> crate::build_runtime::wire::InterfaceReport {
    crate::build_runtime::wire::InterfaceReport::default()
}

#[cfg(all(feature = "dist-server", not(target_os = "linux")))]
#[derive(Default)]
pub(in crate::dist) struct MeterSampler;

#[cfg(all(feature = "dist-server", not(target_os = "linux")))]
impl MeterSampler {
    pub(in crate::dist) fn sample(
        &mut self,
    ) -> impl Fn(
        crate::build_runtime::Direction,
        &std::collections::BTreeMap<crate::build_runtime::Peer, u64>,
    ) -> bool {
        |_, _| true
    }
}
