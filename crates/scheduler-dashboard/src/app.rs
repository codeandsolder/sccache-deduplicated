#![expect(
    clippy::empty_enums,
    reason = "Leptos component macros generate uninhabited prop-state enums"
)]
use leptos::prelude::*;

use crate::{
    DashboardData, MetricGroup, MetricsData, MetricsView, TimeRange, styles,
    view_model::{
        PROJECTION_COUNT, Projection, changed_projections, display_count, metrics_watchdog,
        timestamp,
    },
};

mod analytics;
mod chart;
mod native;
mod sse;
mod topology;
mod traces;

fn keyed_index<T: Clone + PartialEq + Send + Sync + 'static>(
    rows: Memo<Vec<T>>,
    key: fn(&T) -> &String,
) -> Memo<std::collections::BTreeMap<String, T>> {
    Memo::new(move |_| {
        rows.with(|rows| {
            rows.iter()
                .map(|row| (key(row).clone(), row.clone()))
                .collect()
        })
    })
}

fn index_keys<T: Clone + PartialEq + Send + Sync + 'static>(
    index: Memo<std::collections::BTreeMap<String, T>>,
) -> Memo<Vec<String>> {
    Memo::new(move |_| index.with(|rows| rows.keys().cloned().collect()))
}

/// Read the in-place SSE state without cloning the
/// complete snapshot. Only the changed projection's revision invalidates it.
#[derive(Clone, Copy)]
struct DashboardSource {
    live: RwSignal<Option<DashboardData>>,
    epochs: RwSignal<[u64; PROJECTION_COUNT]>,
}

impl DashboardSource {
    fn project<T: PartialEq + Send + Sync + 'static>(
        self,
        projection: Projection,
        read: impl Fn(Option<&DashboardData>) -> T + Send + Sync + 'static,
    ) -> Memo<T> {
        let version = Memo::new(move |_| self.epochs.with(|epochs| epochs[projection as usize]));
        Memo::new(move |_| {
            let _ = version.get();
            self.live.with_untracked(|live| read(live.as_ref()))
        })
    }

    fn apply(self, event: crate::NativeEvent) -> bool {
        let changes = changed_projections(&event);
        let valid = self.live.update_untracked(|data| {
            if let Some(current) = data {
                return crate::apply_event(current, event);
            }
            if !matches!(&event, crate::NativeEvent::Reset(_)) {
                return false;
            }
            let mut current = DashboardData::default();
            if !crate::apply_event(&mut current, event) {
                return false;
            }
            *data = Some(current);
            true
        });
        if valid {
            self.epochs.update(|epochs| {
                for (epoch, changed) in epochs.iter_mut().zip(changes) {
                    if changed {
                        *epoch = epoch.wrapping_add(1);
                    }
                }
            });
        }
        valid
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ConnectionStatus {
    Connecting,
    Connected,
    Reconnecting,
    Stalled,
    ProtocolError,
    Unavailable,
}

impl ConnectionStatus {
    const fn label(self) -> &'static str {
        match self {
            Self::Connecting => "Connecting",
            Self::Connected => "Live",
            Self::Reconnecting => "Disconnected — reconnecting",
            Self::Stalled => "No recent samples",
            Self::ProtocolError => "Resynchronizing",
            Self::Unavailable => "Connection unavailable",
        }
    }
}

#[component]
fn ConnectionIndicator(status: RwSignal<ConnectionStatus>, retry: RwSignal<u64>) -> impl IntoView {
    view! {
        <div class=styles::subhead>
            <span role="status" class=move || if status.get() == ConnectionStatus::Connected { styles::healthy } else { styles::warning }>
                {move || status.get().label()}
            </span>
            <button on:click=move |_| retry.update(|value| *value = value.wrapping_add(1))>"Reconnect"</button>
        </div>
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Tab {
    Overview,
    Workers,
    Jobs,
    Cas,
    CacheHits,
    CacheAnalytics,
    Topology,
    Network,
    Fleet,
    Traces,
}

impl Tab {
    const ALL: [(Self, &'static str); 10] = [
        (Self::Overview, "Overview"),
        (Self::Workers, "Workers"),
        (Self::Jobs, "Jobs"),
        (Self::Cas, "CAS"),
        (Self::CacheHits, "Cache hits"),
        (Self::CacheAnalytics, "Cache storage"),
        (Self::Topology, "Topology"),
        (Self::Network, "Network"),
        (Self::Fleet, "Fleet metrics"),
        (Self::Traces, "Traces"),
    ];

    const fn metric_group(self) -> Option<MetricGroup> {
        match self {
            Self::CacheHits => Some(MetricGroup::CacheHits),
            Self::Fleet => Some(MetricGroup::Fleet),
            _ => None,
        }
    }
}

#[component]
pub fn App() -> impl IntoView {
    // The first SSE reset supplies the snapshot. No duplicate initial request.
    let data = DashboardSource {
        live: RwSignal::new(None),
        epochs: RwSignal::new([0; PROJECTION_COUNT]),
    };
    let status = RwSignal::new(ConnectionStatus::Connecting);
    let retry = RwSignal::new(0_u64);
    let tab = RwSignal::new(Tab::Overview);
    Effect::new(move |_| {
        let _ = retry.get();
        sse::connect::<crate::NativeEvent>(
            "/api/events",
            status,
            retry,
            || Some(std::time::Duration::from_secs(10)),
            move |event| data.apply(event),
        );
    });
    view! {
        <header class=styles::top>
            <div><small>"SCCACHE / DISTRIBUTED BUILD"</small><h1>"Scheduler status"</h1></div>
            <nav aria-label="Dashboard views">
                {Tab::ALL.into_iter().map(|(item, label)| view! {
                    <button class=styles::tab aria-pressed=move || (tab.get() == item).to_string()
                        on:click=move |_| tab.set(item)>{label}</button>
                }).collect_view()}
            </nav>
        </header>
        <main>
            <ConnectionIndicator status=status retry=retry/>
            <native::NativeStatus data=data tab=tab/>
            <FleetMetrics tab=tab/>
        </main>
    }
    .into_any()
}

#[component]
fn FleetMetrics(tab: RwSignal<Tab>) -> impl IntoView {
    let view = RwSignal::new(MetricsView::default());
    let data = RwSignal::new(MetricsData::default());
    let clients = RwSignal::new(Vec::<String>::new());
    let status = RwSignal::new(ConnectionStatus::Connecting);
    let retry = RwSignal::new(0_u64);
    let group = Memo::new(move |_| tab.get().metric_group());
    Effect::new(move |_| {
        let Some(group) = group.get() else {
            status.set(ConnectionStatus::Connecting);
            return;
        };
        let selected = MetricsView {
            group,
            ..view.get()
        };
        let _ = retry.get();
        data.set(MetricsData {
            view: selected.clone(),
            ..Default::default()
        });
        let Ok(query) = serde_urlencoded::to_string(&selected) else {
            status.set(ConnectionStatus::Unavailable);
            return;
        };
        let range = selected.range;
        sse::connect::<crate::MetricsEvent>(
            &format!("/api/metrics/events?{query}"),
            status,
            retry,
            move || {
                data.with_untracked(|data| {
                    metrics_watchdog(
                        data.configured,
                        data.sampled_at.is_some(),
                        status.get_untracked() == ConnectionStatus::Connecting,
                        range,
                    )
                })
            },
            move |event| {
                if matches!(&event, crate::MetricsEvent::Reset(reset) if reset.view != selected) {
                    return false;
                }
                let mut valid = false;
                let mut discovered = None;
                data.update(|data| {
                    valid = crate::apply_metrics_event(data, event);
                    if valid && data.sampled_at.is_some() && data.error.is_none() {
                        discovered = Some(data.clients.clone());
                    }
                });
                if let Some(discovered) = discovered {
                    clients.set(discovered);
                }
                valid
            },
        );
    });
    let client_options = Memo::new(move |_| {
        let mut available = clients.get();
        let selected = view.with(|view| view.client.clone());
        if !selected.is_empty() && !available.contains(&selected) {
            available.push(selected);
        }
        available.sort_unstable();
        available.dedup();
        available
    });
    let panels = Memo::new(move |_| {
        data.with(|data| {
            data.panels
                .iter()
                .filter(|panel| Some(panel.group) == group.get())
                .map(|panel| panel.key)
                .collect::<Vec<_>>()
        })
    });
    let panel_data = Memo::new(move |_| {
        data.with(|data| {
            data.panels
                .iter()
                .map(|panel| (panel.key, panel.clone()))
                .collect::<std::collections::BTreeMap<_, _>>()
        })
    });
    let step = Signal::derive(move || data.with(|data| data.view.range.step()));
    let sampled_at = Memo::new(move |_| data.with(|data| data.sampled_at));
    let window = Signal::derive(move || {
        data.with(|data| {
            data.sampled_at
                .map(|end| (end.saturating_sub(data.view.range.seconds()), end))
        })
    });
    view! {
        <Show when=move || group.get().is_some()>
        <section id="metrics">
            <h2>{move || match group.get() { Some(MetricGroup::CacheHits) => "Completed cache results", _ => "Fleet telemetry" }}</h2>
            <p class=styles::muted hidden=move || tab.get() != Tab::CacheHits>
                "Hit rate = hits / (hits + misses), for completed native actions. Forced refreshes, read errors and timeouts may also be counted as misses by the client; event counters are not disjoint from completed outcomes. Window counts are counter increases (extrapolated at scrape boundaries). No traffic or unavailable telemetry is not a 0% hit rate."
            </p>
            <ConnectionIndicator status=status retry=retry/>
            <div class=styles::controls>
                <label>"Range"
                    <select prop:value=move || view.with(|view| view.range.value()) on:change=move |event| {
                        let value = event_target_value(&event);
                        if let Some(range) = TimeRange::ALL.into_iter().find(|range| range.value() == value) {
                            view.update(|view| view.range = range);
                        }
                    }>
                        {TimeRange::ALL.into_iter().map(|range| view!{<option value=range.value()>{range.label()}</option>}).collect_view()}
                    </select>
                </label>
                <label>"Client"
                    <select prop:value=move || view.with(|view| view.client.clone()) on:change=move |event| view.update(|view| view.client = event_target_value(&event))>
                        <option value="">"All clients"</option>
                        <For each=move || client_options.get() key=Clone::clone children=move |client| { let value = client.clone(); view!{<option value=value>{move || if clients.with(|clients| clients.contains(&client)) {client.clone()} else {format!("{client} (not observed in range)")}}</option>} }/>
                    </select>
                </label>
                <span class=styles::muted>{move || format!("{} s resolution · missing samples are not zero",view.with(|view| view.range.step()))}</span>
            </div>
            <p class=styles::muted>{move || timestamp(data.with(|data| data.sampled_at))}</p>
            {move || data.with(|data| data.error.clone()).map(|error| view!{<p class=styles::warning>{error}</p>})}
            {move || data.with(|data| if !data.configured && status.get() == ConnectionStatus::Connected { Some("Fleet data source not configured; native status remains available.") } else if data.sampled_at.is_none() { Some("Waiting for telemetry…") } else { None }).map(|message| view!{<p class=styles::muted>{message}</p>})}
            <div class=styles::panels>
                <For each=move || panels.get() key=|key| *key children=move |key| {
                    let panel = Memo::new(move |_| panel_data.with(|panels| panels.get(&key).cloned()));
                    view! { <chart::MetricCard panel=panel step=step sampled_at=sampled_at window=window/> }
                }/>
            </div>
        </section>
        </Show>
    }.into_any()
}

fn bytes(value: u64) -> String {
    let mut scaled = display_count(value);
    for unit in ["B", "KiB", "MiB", "GiB", "TiB", "PiB"] {
        if scaled < 1024.0 || unit == "PiB" {
            return format!("{scaled:.1} {unit}");
        }
        scaled /= 1024.0;
    }
    value.to_string()
}

fn rate(value: u64) -> String {
    format!("{}/s", bytes(value))
}
fn age(value: f64) -> String {
    format!("{value:.1} s")
}
fn age_since(sampled_at: Option<u64>, then_ms: u64) -> String {
    sampled_at.map_or_else(
        || "—".into(),
        |now| {
            age(
                std::time::Duration::from_millis(now.saturating_mul(1000).saturating_sub(then_ms))
                    .as_secs_f64(),
            )
        },
    )
}
#[component]
fn Stat(label: &'static str, value: String) -> impl IntoView {
    view! { <div class=styles::stat><small>{label}</small><strong>{value}</strong></div> }
}
