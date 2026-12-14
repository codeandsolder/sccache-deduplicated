use crate::HostRole;
use std::collections::BTreeMap;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Point {
    pub(crate) x: i32,
    pub(crate) y: i32,
}

#[derive(Clone, Default, PartialEq, Eq)]
pub(crate) struct Layout {
    pub(crate) points: BTreeMap<String, Point>,
    pub(crate) height: i32,
}

pub(crate) fn layout(hosts: &[(String, HostRole)]) -> Layout {
    let mut columns: [Vec<&str>; 3] = std::array::from_fn(|_| Vec::new());
    let mut nodes = Vec::new();
    for (id, role) in hosts {
        match role {
            HostRole::Node => nodes.push(id.as_str()),
            HostRole::Scheduler | HostRole::Upstream => columns[1].push(id),
        }
    }
    nodes.sort_unstable();
    for (index, id) in nodes.into_iter().enumerate() {
        columns[(index % 2) * 2].push(id);
    }
    let rows = columns.iter().map(Vec::len).max().unwrap_or(0);
    let height = i32::try_from(rows)
        .unwrap_or(i32::MAX / 72)
        .saturating_mul(72)
        .saturating_add(40)
        .max(260);
    let mut points = BTreeMap::new();
    for (column, ids) in columns.iter_mut().enumerate() {
        ids.sort_unstable();
        let count = i32::try_from(ids.len()).unwrap_or(i32::MAX / 72);
        for (row, id) in ids.iter().enumerate() {
            let y = (height - count.saturating_mul(72)) / 2
                + i32::try_from(row).unwrap_or(0).saturating_mul(72)
                + 36;
            points.insert(
                (*id).to_owned(),
                Point {
                    x: [158, 480, 802][column],
                    y,
                },
            );
        }
    }
    Layout { points, height }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn layout_is_stable_for_reordered_roster() {
        let mut roster = vec![
            ("b".into(), HostRole::Node),
            ("a".into(), HostRole::Node),
            ("s".into(), HostRole::Scheduler),
            ("c".into(), HostRole::Node),
        ];
        let original = layout(&roster);
        roster.reverse();
        assert_eq!(original.points, layout(&roster).points);
        assert_eq!(original.points.len(), 4);
        assert!(
            original
                .points
                .values()
                .all(|point| point.y > 0 && point.y < original.height)
        );
        assert_ne!(original.points["a"].x, original.points["b"].x);
    }
}
