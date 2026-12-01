//! Distinct-content distributions, not per-reference storage sums.
use super::{Stat, bytes, timestamp};
use crate::{Worker, styles};
use leptos::prelude::*;

#[component]
pub(super) fn CacheAnalytics(workers: Memo<Vec<Worker>>) -> impl IntoView {
    view! {
        <section id="cache-analytics">
            <h2>"Cache analytics"</h2>
            <FleetStorage workers=workers/>
            <p class=styles::muted>"Historical legacy L0/L1 distributions, per-tier capacity and shared managed-cache heat are below. Select an individual client to inspect distributions."</p>
        </section>
    }.into_any()
}

#[expect(
    clippy::cast_precision_loss,
    reason = "display-only ratio of exact integer counters"
)]
fn percent(part: u128, total: u128) -> f64 {
    if total == 0 {
        0.0
    } else {
        100.0 * part as f64 / total as f64
    }
}

#[expect(
    clippy::cast_precision_loss,
    reason = "display-only ratio of exact integer counters"
)]
fn ratio(numerator: u128, denominator: u128) -> String {
    if denominator == 0 {
        "—".into()
    } else {
        format!("{:.2}×", numerator as f64 / denominator as f64)
    }
}

fn share(part: u64, total: u64) -> String {
    if total == 0 {
        "—".into()
    } else {
        format!("{:.1}%", percent(part.into(), total.into()))
    }
}

#[component]
fn FleetStorage(workers: Memo<Vec<Worker>>) -> impl IntoView {
    let storage = Memo::new(move |_| {
        workers.with(|workers| {
            workers
                .iter()
                .filter_map(|worker| {
                    worker
                        .native
                        .as_ref()
                        .map(|native| (worker.name.clone(), native.cache_analytics.clone()))
                })
                .collect::<Vec<_>>()
        })
    });
    view! {
        <h3>"Worker native CAS storage"</h3>
        <p class=styles::muted>"Per-host local snapshots. Budget usage includes allocated live and pending-GC inodes; age columns count allocated live bytes. Replicated content is counted separately on each host; these rows cannot be summed to obtain globally unique content."</p>
        <div class=styles::tablewrap><table>
            <thead><tr><th>"Worker"</th><th>"Sample"</th><th>"Objects"</th><th>"Allocated / budget"</th><th>"Stored"</th><th>"Allocated"</th><th>"Dedup"</th><th>">7d"</th><th>">30d"</th><th>">90d"</th><th>"Unknown age"</th></tr></thead>
            <tbody>{move || storage.get().into_iter().map(|(name, analytics)| {
                match analytics {
                    Some(summary) => {
                        let sampled_at = timestamp(Some(summary.sampled_at));
                        match summary.total {
                            Some(total) => view!{
                                <tr>
                                    <td>{name}</td><td>{sampled_at}</td><td>{total.objects}</td>
                                    <td>{format!("{} / {}",summary.resident_allocated_bytes.map_or_else(||"—".into(),bytes),summary.maximum_bytes.map_or_else(||"—".into(),bytes))}</td>
                                    <td>{format!("{} ({})",if total.measured_objects == 0 && total.objects != 0 {"—".into()} else {bytes(total.stored_bytes)},share(total.measured_objects,total.objects))}</td>
                                    <td>{if total.measured_objects == 0 && total.objects != 0 {"—".into()} else {bytes(total.allocated_bytes)}}</td>
                                    <td>{ratio(summary.referenced_bytes,total.logical_bytes.into())}</td>
                                    <td>{bytes(summary.older_than_seven_days)}</td><td>{bytes(summary.older_than_thirty_days)}</td><td>{bytes(summary.older_than_ninety_days)}</td><td>{bytes(summary.unknown_age_bytes)}</td>
                                </tr>
                            }.into_any(),
                            None => view!{<tr><td>{name}</td><td>{sampled_at}</td><td colspan="9">"Snapshot failed"</td></tr>}.into_any(),
                        }
                    }
                    None => view!{<tr><td>{name}</td><td colspan="10">"Waiting for snapshot"</td></tr>}.into_any(),
                }
            }).collect_view()}</tbody>
        </table></div>
    }.into_any()
}
