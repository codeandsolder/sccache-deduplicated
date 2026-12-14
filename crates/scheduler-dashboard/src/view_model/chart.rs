use super::display_count;
use crate::MetricSeries;
use std::{
    collections::{BTreeMap, BTreeSet},
    time::Duration,
};

pub(crate) const COLORS: [&str; 10] = [
    "#56b4e9", "#e69f00", "#009e73", "#cc79a7", "#f0e442", "#e76f51", "#88aaff", "#b2df8a",
    "#e78ac3", "#8dd3c7",
];

#[derive(Clone, Copy, PartialEq)]
pub(crate) struct Bounds {
    pub(crate) start: f64,
    pub(crate) end: f64,
    pub(crate) min: f64,
    pub(crate) max: f64,
}

pub(crate) fn bounds(
    series: &[MetricSeries],
    unit: &str,
    window: Option<(u64, u64)>,
) -> Option<Bounds> {
    let (start, end) = window.map_or((f64::INFINITY, f64::NEG_INFINITY), |(start, end)| {
        (display_count(start), display_count(end))
    });
    let mut bounds = Bounds {
        start,
        end,
        min: 0.0,
        max: 0.0,
    };
    for &(time, value) in series.iter().flat_map(|series| &series.points) {
        if !time.is_finite() {
            continue;
        }
        if window.is_some() {
            if time < bounds.start || time > bounds.end {
                continue;
            }
        } else {
            bounds.start = bounds.start.min(time);
            bounds.end = bounds.end.max(time);
        }
        if let Some(value) = value.filter(|value| value.is_finite()) {
            bounds.min = bounds.min.min(value);
            bounds.max = bounds.max.max(value);
        }
    }
    if !bounds.start.is_finite() || bounds.end < bounds.start {
        return None;
    }
    if unit == "percent" {
        bounds.max = bounds.max.max(100.0);
    }
    if bounds.max <= bounds.min {
        bounds.max = bounds.min + 1.0;
    }
    Some(bounds)
}

pub(crate) fn plot_path(points: &[(f64, Option<f64>)], bounds: Bounds, step: u64) -> String {
    use std::fmt::Write;
    let mut path = String::new();
    let mut previous = None;
    for &(time, value) in points {
        if let Some(value) = value.filter(|value| {
            value.is_finite() && time.is_finite() && time >= bounds.start && time <= bounds.end
        }) {
            let x =
                ((time - bounds.start) / (bounds.end - bounds.start).max(1.0)).mul_add(580.0, 10.0);
            let y = ((value - bounds.min) / (bounds.max - bounds.min)).mul_add(-140.0, 150.0);
            let command = if previous.is_some_and(|last| time - last <= display_count(step) * 1.5) {
                'L'
            } else {
                'M'
            };
            let _ = write!(path, "{command}{x:.2},{y:.2} ");
            // An isolated sample still draws a small dot with round line caps.
            if command == 'M' {
                let _ = write!(path, "l0.01,0 ");
            }
            previous = Some(time);
        } else {
            previous = None;
        }
    }
    path
}

pub(crate) fn axis_time(time: f64, range: f64) -> String {
    Duration::try_from_secs_f64(time)
        .ok()
        .and_then(|duration| {
            jiff::Timestamp::new(
                i64::try_from(duration.as_secs()).ok()?,
                i32::try_from(duration.subsec_nanos()).ok()?,
            )
            .ok()
        })
        .map_or_else(
            || "—".into(),
            |date| {
                date.strftime(if range >= 86400.0 {
                    "%m-%d %H:%M"
                } else {
                    "%H:%M:%S"
                })
                .to_string()
            },
        )
}

pub(crate) const PATTERNS: [(&str, &str); 5] = [
    ("none", "━"),
    ("6 3", "┄"),
    ("2 3", "┈"),
    ("8 3 2 3", "┅"),
    ("10 5", "╍"),
];

pub(crate) fn reconcile_styles(
    keys: &[String],
    previous: Option<BTreeMap<String, usize>>,
) -> (BTreeMap<String, usize>, bool) {
    let mut styles = previous.unwrap_or_default();
    let mut changed = styles.len() != keys.len();
    let before = styles.len();
    styles.retain(|key, _| keys.binary_search(key).is_ok());
    changed |= before != styles.len();
    let mut used = styles.values().copied().collect::<BTreeSet<_>>();
    for key in keys {
        if let std::collections::btree_map::Entry::Vacant(entry) = styles.entry(key.clone()) {
            let index = (0..COLORS.len() * PATTERNS.len())
                .find(|index| !used.contains(index))
                .unwrap_or_else(|| {
                    key.bytes().fold(0_usize, |hash, byte| {
                        hash.wrapping_mul(31).wrapping_add(usize::from(byte))
                    }) % (COLORS.len() * PATTERNS.len())
                });
            entry.insert(index);
            used.insert(index);
            changed = true;
        }
    }
    (styles, changed)
}

pub(crate) fn current_value(series: &MetricSeries, end: f64) -> Option<f64> {
    series
        .points
        .last()
        .filter(|(time, _)| time.total_cmp(&end).is_eq())
        .and_then(|(_, value)| *value)
}

/// Current values come from a single evaluation point. Retained values after
/// query failure remain explicitly stale; the version table is historical.
#[derive(Clone, PartialEq)]
pub(crate) struct MetricRow {
    pub(crate) key: String,
    pub(crate) label: String,
    pub(crate) time: f64,
    pub(crate) value: f64,
    pub(crate) stale: bool,
}

pub(crate) fn metric_rows(panel: &crate::MetricPanel, end: Option<u64>) -> Vec<MetricRow> {
    panel
        .series
        .iter()
        .filter_map(|series| {
            let (time, value) = series
                .points
                .iter()
                .rev()
                .find_map(|(time, value)| value.map(|value| (*time, value)))?;
            let stale = end.is_none_or(|end| !time.total_cmp(&display_count(end)).is_eq());
            if panel.kind != crate::PanelKind::Table && panel.error.is_none() && stale {
                return None;
            }
            Some(MetricRow {
                key: series.key.clone(),
                label: series.label.clone(),
                time,
                value,
                stale,
            })
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn chart_axis_uses_utc_and_handles_invalid_time() {
        assert_eq!(axis_time(0.0, 60.0), "00:00:00");
        assert_eq!(axis_time(86_401.5, 86_400.0), "01-02 00:00");
        assert_eq!(axis_time(f64::NAN, 60.0), "—");
        assert_eq!(axis_time(-1.0, 60.0), "—");
        assert_eq!(axis_time(f64::MAX, 60.0), "—");
    }

    #[test]
    fn percentage_axis_keeps_full_scale() {
        let series = [MetricSeries {
            key: "hit".into(),
            label: "Hit".into(),
            points: vec![(1.0, Some(12.0)), (2.0, Some(23.0))],
        }];
        assert!(
            bounds(&series, "percent", None)
                .is_some_and(|extent| (extent.max - 100.0).abs() < f64::EPSILON)
        );
        assert!(
            bounds(&series, "jobs", None)
                .is_some_and(|extent| (extent.max - 23.0).abs() < f64::EPSILON)
        );
    }

    #[test]
    fn selected_axis_and_missing_current_point_are_not_shifted() {
        let series = MetricSeries {
            key: "a".into(),
            label: "a".into(),
            points: vec![(20.0, Some(12.0))],
        };
        let extent = bounds(std::slice::from_ref(&series), "percent", Some((0, 60))).unwrap();
        assert!(extent.start.total_cmp(&0.0).is_eq());
        assert!(extent.end.total_cmp(&60.0).is_eq());
        assert!(current_value(&series, 60.0).is_none());
        let mut panel = crate::MetricPanel {
            key: 0,
            group: crate::MetricGroup::CacheHits,
            kind: crate::PanelKind::Stat,
            title: "rate".into(),
            unit: "percent".into(),
            series: vec![series],
            error: None,
        };
        assert!(metric_rows(&panel, Some(60)).is_empty());
        panel.error = Some("failed".into());
        let rows = metric_rows(&panel, Some(60));
        assert_eq!(rows.len(), 1);
        assert!(rows[0].stale);
        assert_eq!(rows[0].key, "a");
        assert_eq!(rows[0].label, "a");
        assert!(rows[0].time.total_cmp(&20.0).is_eq());
        assert!(rows[0].value.total_cmp(&12.0).is_eq());
    }

    #[test]
    fn chart_styles_survive_roster_changes_without_early_collisions() {
        let keys = (0..12).map(|key| format!("{key:02}")).collect::<Vec<_>>();
        let (first, _) = reconcile_styles(&keys, None);
        assert_eq!(first.values().collect::<BTreeSet<_>>().len(), keys.len());
        let mut updated = keys[1..].to_vec();
        updated.push("new".into());
        let (second, changed) = reconcile_styles(&updated, Some(first.clone()));
        assert!(changed);
        for key in &keys[1..] {
            assert_eq!(first[key], second[key]);
        }
        assert_eq!(
            second.values().collect::<BTreeSet<_>>().len(),
            updated.len()
        );
    }

    #[test]
    fn chart_does_not_bridge_missing_samples_or_time_gaps() {
        let bounds = Bounds {
            start: 0.0,
            end: 90.0,
            min: 0.0,
            max: 2.0,
        };
        let path = plot_path(
            &[
                (0.0, Some(1.0)),
                (30.0, None),
                (60.0, Some(2.0)),
                (90.0, Some(1.0)),
            ],
            bounds,
            30,
        );
        assert_eq!(path.matches('M').count(), 2);
        assert_eq!(path.matches('L').count(), 1);
        let path = plot_path(&[(0.0, Some(1.0)), (90.0, Some(1.0))], bounds, 30);
        assert_eq!(path.matches('M').count(), 2);
    }
}
