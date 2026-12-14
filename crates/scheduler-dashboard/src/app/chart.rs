//! Dependency-light SVG history charts with gap-aware paths and readable units.
use crate::view_model::chart::{
    COLORS, MetricRow, PATTERNS, axis_time, bounds, current_value, metric_rows, plot_path,
    reconcile_styles,
};
use crate::{MetricSeries, styles};
use leptos::prelude::*;

fn value_label(value: f64, unit: &str) -> String {
    match unit {
        "bytes" if value >= 0.0 => {
            let mut scaled = value;
            for unit in ["B", "KiB", "MiB", "GiB", "TiB", "PiB"] {
                if scaled < 1024.0 || unit == "PiB" {
                    return format!("{scaled:.1} {unit}");
                }
                scaled /= 1024.0;
            }
            format!("{value:.0} B")
        }
        "percent" => format!("{value:.1}%"),
        "s" if value.abs() < 0.001 && value != 0.0 => format!("{:.1} µs", value * 1e6),
        "s" if value.abs() < 1.0 && value != 0.0 => format!("{:.1} ms", value * 1e3),
        "s" => format!("{value:.2} s"),
        "bool" => {
            if value == 0.0 {
                "Off".into()
            } else {
                "On".into()
            }
        }
        "ops" | "reqps" => format!("{value:.2}/s"),
        "short" | "" | "jobs" => {
            if value.abs() >= 1e6 {
                format!("{:.2} M", value / 1e6)
            } else if value.abs() >= 1e3 {
                format!("{:.2} k", value / 1e3)
            } else if value.fract() == 0.0 {
                format!("{value:.0}")
            } else {
                format!("{value:.2}")
            }
        }
        _ => format!("{value:.2} {unit}"),
    }
}

#[component]
pub(super) fn HistoryChart(
    series: Memo<Vec<MetricSeries>>,
    unit: Memo<String>,
    step: Signal<u64>,
    window: Signal<Option<(u64, u64)>>,
) -> impl IntoView {
    let indexed = super::keyed_index(series, |series| &series.key);
    let keys = super::index_keys(indexed);
    let palette =
        Memo::new_owning(move |previous| keys.with(|keys| reconcile_styles(keys, previous)));
    let extent = Memo::new(move |_| {
        series.with(|series| unit.with(|unit| bounds(series, unit, window.get())))
    });
    let observed = Memo::new(move |_| {
        series.with(|series| {
            series
                .iter()
                .any(|series| series.points.iter().any(|(_, value)| value.is_some()))
        })
    });
    let axis = move |maximum: bool| {
        extent.with(|extent| {
            extent.map_or_else(
                || "—".into(),
                |extent| {
                    unit.with(|unit| {
                        value_label(if maximum { extent.max } else { extent.min }, unit)
                    })
                },
            )
        })
    };
    let time = move |end: bool| {
        extent.with(|extent| {
            extent.map_or_else(
                || "—".into(),
                |extent| {
                    axis_time(
                        if end { extent.end } else { extent.start },
                        extent.end - extent.start,
                    )
                },
            )
        })
    };
    view! {
        <div class=styles::axis><span>{move || axis(true)}</span><span>{move || extent.with(|extent| extent.map_or_else(|| "UTC".into(), |extent| format!("{:.0} min · UTC",(extent.end-extent.start)/60.0)))}</span></div>
        <svg class=styles::chart viewBox="0 0 600 160" role="img" aria-label="Metric history" preserveAspectRatio="none">
            <path d="M10,10 H590 M10,80 H590 M10,150 H590" stroke="currentColor" opacity="0.2" fill="none"/>
            <For each=move || keys.get() key=Clone::clone children=move |key| {
                let style = Memo::new({let key=key.clone(); move |_| palette.with(|styles| styles.get(&key).copied().unwrap_or_default())});
                let row = Memo::new(move |_| indexed.with(|series| series.get(&key).cloned()));
                view!{
                    <path d=move || extent.with(|extent| row.with(|row| match (extent,row) { (Some(extent),Some(row)) => plot_path(&row.points,*extent,step.get()), _ => String::new() }))
                        stroke=move || COLORS[style.get()%COLORS.len()] stroke-dasharray=move || PATTERNS[(style.get()/COLORS.len())%PATTERNS.len()].0 stroke-width="1.5" stroke-linecap="round" vector-effect="non-scaling-stroke" fill="none">
                        <title>{move || row.with(|row| row.as_ref().map_or_else(String::new,|row| row.label.clone()))}</title>
                    </path>
                }
            }/>
        </svg>
        <div class=styles::axis><span>{move || axis(false)}</span><span>{move || time(false)}</span><span>{move || time(true)}</span></div>
        <div class=styles::legend>
            <p class=styles::muted hidden=move || observed.get()>"No samples"</p>
            <For each=move || keys.get() key=Clone::clone children=move |key| {
                let style = Memo::new({let key=key.clone(); move |_| palette.with(|styles| styles.get(&key).copied().unwrap_or_default())});
                let row=Memo::new(move |_| indexed.with(|series| series.get(&key).cloned()));
                view!{<div><span style:color=move || COLORS[style.get()%COLORS.len()]>{move || PATTERNS[(style.get()/COLORS.len())%PATTERNS.len()].1}</span>{move || row.with(|row| row.as_ref().map_or_else(String::new,|row| row.label.clone()))}<b>{move || row.with(|row| extent.with(|extent| extent.and_then(|extent| current_value(row.as_ref()?,extent.end)))).map_or_else(|| "—".into(),|value| unit.with(|unit| value_label(value,unit)))}</b></div>}
            }/>
        </div>
    }.into_any()
}

#[component]
pub(super) fn MetricCard(
    panel: Memo<Option<crate::MetricPanel>>,
    step: Signal<u64>,
    sampled_at: Memo<Option<u64>>,
    window: Signal<Option<(u64, u64)>>,
) -> impl IntoView {
    let kind = Memo::new(move |_| panel.with(|panel| panel.as_ref().map(|panel| panel.kind)));
    let unit = Memo::new(move |_| {
        panel.with(|panel| {
            panel
                .as_ref()
                .map_or_else(String::new, |panel| panel.unit.clone())
        })
    });
    let series = Memo::new(move |_| {
        panel.with(|panel| {
            panel
                .as_ref()
                .map_or_else(Vec::new, |panel| panel.series.clone())
        })
    });
    let error = Memo::new(move |_| {
        panel.with(|panel| panel.as_ref().and_then(|panel| panel.error.clone()))
    });
    view! {
        <article>
            <h3>{move || panel.with(|panel| panel.as_ref().map_or_else(String::new,|panel| panel.title.clone()))}</h3>
            {move || error.get().map(|error| view!{<p class=styles::warning>{error}</p>})}
            {move || if kind.get()==Some(crate::PanelKind::Timeseries) {
                view!{<HistoryChart series=series unit=unit step=step window=window/>}.into_any()
            } else {
                kind.get().map(|kind| view!{<PanelContent panel=panel kind=kind unit=unit sampled_at=sampled_at/>}).into_any()
            }}
        </article>
    }.into_any()
}

#[component]
fn PanelContent(
    panel: Memo<Option<crate::MetricPanel>>,
    kind: crate::PanelKind,
    unit: Memo<String>,
    sampled_at: Memo<Option<u64>>,
) -> impl IntoView {
    use crate::PanelKind;
    let rows = Memo::new(move |_| {
        panel.with(|panel| {
            panel
                .as_ref()
                .map_or_else(Vec::new, |panel| metric_rows(panel, sampled_at.get()))
        })
    });
    let indexed = super::keyed_index(rows, |row| &row.key);
    let keys = super::index_keys(indexed);
    let maximum = Memo::new(move |_| {
        rows.with(|rows| rows.iter().map(|row| row.value).fold(1.0_f64, f64::max))
    });
    let children = move |key| {
        let row = Memo::new(move |_| indexed.with(|rows| rows.get(&key).cloned()));
        view! { <MetricValueRow row=row kind=kind unit=unit maximum=maximum/> }
    };
    view! {
        <p class=styles::muted hidden=move || !rows.with(Vec::is_empty)>"No samples"</p>
        {match kind {
            PanelKind::Stat => view! { <div class=styles::metricstats><For each=move || keys.get() key=Clone::clone children=children/></div> }.into_any(),
            PanelKind::Bargauge => view! { <div class=styles::gauges><For each=move || keys.get() key=Clone::clone children=children/></div> }.into_any(),
            PanelKind::Table => view! { <div class=styles::tablewrap><table><thead><tr><th>"Client / version"</th><th>"Last observed (UTC)"</th></tr></thead><tbody><For each=move || keys.get() key=Clone::clone children=children/></tbody></table></div> }.into_any(),
            PanelKind::Timeseries => ().into_any(),
        }}
    }.into_any()
}

#[component]
fn MetricValueRow(
    row: Memo<Option<MetricRow>>,
    kind: crate::PanelKind,
    unit: Memo<String>,
    maximum: Memo<f64>,
) -> impl IntoView {
    use crate::PanelKind;
    let label = move || {
        row.with(|row| {
            row.as_ref()
                .map_or_else(String::new, |row| row.label.clone())
        })
    };
    let value = move || {
        row.with(|row| {
            row.as_ref().map_or_else(
                || "—".into(),
                |row| unit.with(|unit| value_label(row.value, unit)),
            )
        })
    };
    let time = move || {
        row.with(|row| {
            row.as_ref()
                .map_or_else(|| "—".into(), |row| axis_time(row.time, 86_400.0))
        })
    };
    let stale = move || row.with(|row| row.as_ref().is_some_and(|row| row.stale));
    match kind {
        PanelKind::Stat => view! {
            <div class=styles::metricstat><small>{label}</small><strong>{value}</strong><small class=styles::warning hidden=move || !stale()>"Last observed "{time}" UTC"</small></div>
        }.into_any(),
        PanelKind::Bargauge => view! {
            <div><div class=styles::subhead><span>{label}</span><b>{value}</b></div>
                <meter min="0" max=move || maximum.get() prop:value=move || row.with(|row|row.as_ref().map_or(0.0,|row|row.value.max(0.0)))/>
                <small class=styles::warning hidden=move || !stale()>"Last observed "{time}" UTC"</small>
            </div>
        }.into_any(),
        PanelKind::Table => view! { <tr><td>{label}</td><td class=move || if stale(){styles::warning}else{styles::muted}>{time}</td></tr> }.into_any(),
        PanelKind::Timeseries => ().into_any(),
    }
}
