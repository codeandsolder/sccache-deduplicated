//! Pure browser presentation logic, testable without a native UI runtime.
use crate::TimeRange;
pub(crate) mod chart;
pub(crate) mod native;
pub(crate) mod topology;

/// Independent invalidation domains for the native SSE projection. A job
/// update must not copy or rebuild the 900-sample history or cache analytics.
#[derive(Clone, Copy)]
pub(crate) enum Projection {
    Clock,
    Totals,
    History,
    Workers,
    Jobs,
    Topology,
    Telemetry,
    Error,
}

pub(crate) const PROJECTION_COUNT: usize = 8;

pub(crate) fn changed_projections(event: &crate::NativeEvent) -> [bool; PROJECTION_COUNT] {
    use crate::NativeEvent;
    match event {
        NativeEvent::Reset(_) => [true; PROJECTION_COUNT],
        NativeEvent::Patch(patch) => {
            let snapshot = patch.sampled_at.is_some();
            let changed =
                |upserts: usize, removals: usize| snapshot && (upserts != 0 || removals != 0);
            let mut slots = [false; PROJECTION_COUNT];
            slots[Projection::Clock as usize] = snapshot;
            slots[Projection::Totals as usize] = snapshot && patch.totals.is_some();
            slots[Projection::History as usize] = patch.sample.is_some();
            slots[Projection::Workers as usize] =
                changed(patch.workers.upsert.len(), patch.workers.remove.len());
            slots[Projection::Jobs as usize] =
                changed(patch.jobs.upsert.len(), patch.jobs.remove.len());
            slots[Projection::Topology as usize] =
                changed(patch.hosts.upsert.len(), patch.hosts.remove.len())
                    || changed(patch.links.upsert.len(), patch.links.remove.len());
            slots[Projection::Telemetry as usize] = patch.telemetry.is_some();
            slots[Projection::Error as usize] = true; // A successful patch also clears a previous error.
            slots
        }
    }
}

/// The initial metrics query can fan out across many panels, while later
/// updates are spaced by the selected sampling grid. A disabled backend is
/// intentionally silent after its reset and must not be marked stalled.
pub(crate) const fn metrics_watchdog(
    configured: bool,
    sampled: bool,
    connecting: bool,
    range: TimeRange,
) -> Option<std::time::Duration> {
    if !configured && !connecting {
        None
    } else {
        let delay = if sampled {
            range.step().saturating_add(120)
        } else {
            120
        };
        Some(std::time::Duration::from_secs(delay))
    }
}

// These values feed rounded human-readable labels and SVG coordinates, never
// admission or cache accounting. The integer authoritative value stays intact.
#[expect(
    clippy::cast_precision_loss,
    reason = "approximate display coordinates and labels"
)]
pub(crate) const fn display_count(value: u64) -> f64 {
    value as f64
}

pub(crate) fn timestamp(value: Option<u64>) -> String {
    value
        .and_then(|value| i64::try_from(value).ok())
        .and_then(|value| jiff::Timestamp::from_second(value).ok())
        .map_or_else(
            || "Not yet sampled".into(),
            |value| value.strftime("%Y-%m-%d %H:%M:%S UTC").to_string(),
        )
}

#[cfg(test)]
#[test]
fn timestamp_formats_utc_without_local_timezone() {
    assert_eq!(timestamp(Some(0)), "1970-01-01 00:00:00 UTC");
    assert_eq!(timestamp(Some(1_704_067_200)), "2024-01-01 00:00:00 UTC");
    assert_eq!(timestamp(None), "Not yet sampled");
    assert_eq!(timestamp(Some(u64::MAX)), "Not yet sampled");
}

#[cfg(test)]
#[test]
fn native_patch_invalidates_only_affected_projections() {
    let patch = crate::NativePatch {
        sampled_at: Some(1),
        jobs: crate::Rows {
            upsert: Vec::new(),
            remove: vec!["1".into()],
        },
        ..Default::default()
    };
    let changes = changed_projections(&crate::NativeEvent::Patch(Box::new(patch)));
    assert!(changes[Projection::Clock as usize]);
    assert!(changes[Projection::Jobs as usize]);
    assert!(changes[Projection::Error as usize]);
    assert!(!changes[Projection::History as usize]);
    assert!(!changes[Projection::Telemetry as usize]);
    assert!(!changes[Projection::Workers as usize]);
    assert!(
        changed_projections(&crate::NativeEvent::Reset(Box::default()))
            .into_iter()
            .all(|change| change)
    );
}
#[test]
fn metrics_watchdog_distinguishes_disabled_backend_from_stalled_samples() {
    use std::time::Duration;
    assert_eq!(
        metrics_watchdog(false, false, false, TimeRange::OneHour),
        None
    );
    assert_eq!(
        metrics_watchdog(false, false, true, TimeRange::OneHour),
        Some(Duration::from_secs(120))
    );
    assert_eq!(
        metrics_watchdog(true, true, false, TimeRange::OneHour),
        Some(Duration::from_secs(135))
    );
    assert_eq!(
        metrics_watchdog(true, true, false, TimeRange::SevenDays),
        Some(Duration::from_mins(32))
    );
}
