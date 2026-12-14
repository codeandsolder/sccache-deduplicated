use leptos::prelude::*;

use crate::{
    styles,
    traces::{
        NativeActionTrace, PhaseBreakdown, SpanKind, TraceDetail, TraceOverview, TraceSearch,
        TraceSpan, phase_breakdowns,
    },
};

#[expect(
    clippy::future_not_send,
    reason = "browser fetch promises run in Leptos LocalResource on the JavaScript event loop"
)]
async fn post_json<T: serde::de::DeserializeOwned>(
    path: &str,
    value: &(impl serde::Serialize + Sync),
) -> Result<T, String> {
    let response = gloo_net::http::Request::post(path)
        .json(value)
        .map_err(|error| error.to_string())?
        .send()
        .await
        .map_err(|error| error.to_string())?;
    if !response.ok() {
        let status = response.status();
        let body = response.text().await.map_err(|error| error.to_string())?;
        return Err(format!("HTTP {status}: {body}"));
    }
    response.json().await.map_err(|error| error.to_string())
}

fn ms(ns: u64) -> String {
    format!("{}.{:03} ms", ns / 1_000_000, ns % 1_000_000 / 1_000)
}

fn revision_label(revision: &str) -> String {
    if revision
        .get(..40)
        .is_some_and(|sha| sha.bytes().all(|byte| byte.is_ascii_hexdigit()))
    {
        let base = &revision[..12];
        let suffix = &revision[40..];
        if let Some(digest) = suffix.strip_prefix("-dirty-") {
            return format!(
                "{base}-dirty-{}",
                digest.chars().take(12).collect::<String>()
            );
        }
        format!("{base}{suffix}")
    } else {
        revision.to_owned()
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum TraceView {
    Completed,
    Clients,
    Jobs,
    Phases,
    Detail,
}

impl TraceView {
    const ALL: [Self; 5] = [
        Self::Completed,
        Self::Clients,
        Self::Jobs,
        Self::Phases,
        Self::Detail,
    ];

    const fn label(self) -> &'static str {
        match self {
            Self::Completed => "Completed requests",
            Self::Clients => "Active requests",
            Self::Jobs => "Active jobs",
            Self::Phases => "Phase latency",
            Self::Detail => "Request detail",
        }
    }
}

#[derive(Clone, Copy)]
struct TraceNavigation {
    view: RwSignal<TraceView>,
    previous: RwSignal<TraceView>,
    selected: RwSignal<String>,
    lookup: RwSignal<String>,
}

impl TraceNavigation {
    fn open(self, id: String) {
        let current = self.view.get_untracked();
        if current != TraceView::Detail {
            self.previous.set(current);
        }
        self.lookup.set(id.clone());
        self.selected.set(id);
        self.view.set(TraceView::Detail);
    }

    fn select(self, view: TraceView) {
        if view == TraceView::Detail {
            let current = self.view.get_untracked();
            if current != TraceView::Detail {
                self.previous.set(current);
            }
        }
        self.view.set(view);
    }
}

fn native_action_details(action: NativeActionTrace, error: bool) -> impl IntoView {
    view! {
        <div class="trace-native-action" style="overflow-wrap:anywhere">
            <strong>{action.stage}</strong>" · "{action.mode}" · "{action.outcome}
            " · "{if error { "failed" } else { "success" }}
            {(!action.worker.is_empty()).then(|| view!{
                " · worker "<span title=action.worker_id>{action.worker}</span>
            })}
            <div><code>{action.key}</code></div>
        </div>
    }
}

fn span_row(
    span: TraceSpan,
    start: u64,
    extent: u64,
    navigation: TraceNavigation,
) -> impl IntoView {
    let offset = span.start_ns.saturating_sub(start);
    let x = u128::from(offset) * 100_000 / u128::from(extent);
    let width = u128::from(span.duration_ns) * 100_000 / u128::from(extent);
    let fill = if span.error {
        "#e36c60"
    } else {
        match span.service.as_str() {
            "sccache-client" => "#60a5fa",
            "sccache-scheduler" => "#a78bfa",
            _ => "#34d399",
        }
    };
    let title = format!(
        "{} · {} · {} · offset {} · revision {}",
        span.host,
        span.name,
        ms(span.duration_ns),
        ms(offset),
        span.revision
    );
    let kind = match span.kind {
        SpanKind::Phase => "Phase",
        SpanKind::Interval => "Overlapping interval",
        SpanKind::Other => "Operation",
    };
    view! {
        <tr>
            <td>{span.host}" / "{span.name}
                {span.native_action.map(|action| native_action_details(action, span.error))}
                {span.producer.map(|id| view!{<a href="#trace-detail" on:click=move |ev| {ev.prevent_default(); navigation.open(id.clone());}>"Producer"</a>})}
            </td>
            <td>{kind}</td>
            <td>{ms(span.duration_ns)}</td>
            <td style="width:45%;min-width:160px">
                <svg viewBox="0 0 100000 8" preserveAspectRatio="none" style="width:100%;height:20px">
                    <title>{title}</title>
                    <rect x=x.to_string() y="0" width=width.max(1).to_string() height="8" fill=fill/>
                </svg>
            </td>
        </tr>
    }
}

fn attribution_row(name: String, elapsed_ns: u64, total_ns: u64) -> impl IntoView {
    let permille = u128::from(elapsed_ns) * 1000 / u128::from(total_ns.max(1));
    let share = format!("{}.{:01}%", permille / 10, permille % 10);
    view! {
        <tr><td>{name}</td><td>{ms(elapsed_ns)}</td><td>{share}</td>
            <td><meter min="0" max=total_ns.max(1).to_string() value=elapsed_ns.to_string() style="width:100%"/></td>
        </tr>
    }
}

fn breakdown_view(part: PhaseBreakdown) -> impl IntoView {
    let total = part.elapsed_ns;
    view! {
        <article class="trace-breakdown">
            <h4>{part.host}" / "{part.operation}" · "{ms(total)}</h4>
            {part.clipped.then(|| view!{<p class=styles::warning>"Phase timestamps extend outside the parent operation. Accounting is clipped to its measured interval."</p>})}
            <table><thead><tr><th>"Phase"</th><th>"Exclusive elapsed"</th><th>"Share"</th><th>"Time share"</th></tr></thead>
                <tbody>
                    {part.phases.into_iter().map(|phase| attribution_row(phase.name, phase.elapsed_ns, total)).collect_view()}
                    { (part.ambiguous_ns != 0).then(|| attribution_row("Ambiguous overlap".into(), part.ambiguous_ns, total)) }
                    { (part.unobserved_ns != 0).then(|| attribution_row("Unobserved".into(), part.unobserved_ns, total)) }
                </tbody>
            </table>
        </article>
    }
}

#[component]
fn Timeline(detail: TraceDetail, navigation: TraceNavigation) -> impl IntoView {
    let start = detail
        .spans
        .iter()
        .map(|span| span.start_ns)
        .min()
        .unwrap_or_default();
    let end = detail
        .spans
        .iter()
        .map(|span| span.start_ns.saturating_add(span.duration_ns))
        .max()
        .unwrap_or(start);
    let extent = end.saturating_sub(start).max(1);
    let root = detail
        .spans
        .iter()
        .find(|span| span.parent.is_empty() && span.name == "compile");
    let root_duration = root.map_or_else(
        || "Root not visible".to_owned(),
        |span| ms(span.duration_ns),
    );
    let skew = root.is_some_and(|span| {
        start < span.start_ns || end > span.start_ns.saturating_add(span.duration_ns)
    });
    let breakdowns = phase_breakdowns(&detail);
    view! {
        <article>
            <h3>"Request "{detail.id}</h3>
            <p>"Client elapsed: "{root_duration}" · observed envelope: "{ms(extent)}</p>
            {detail.request.map(|request| view!{
                <p>{request.host}" · "{request.compiler}" / "{request.output}" · "{request.outcome}" · worker "<span title=request.worker_id>{request.worker}</span></p>
                <p>{request.compiler_version}" · "{request.compiler_host}" → "{request.compiler_target}</p>
                <p>"Revision: "<code>{request.revision}</code>" · Action key: "<code>{request.action}</code></p>
            })}
            {detail.failure.map(|failure| view!{
                <h3>"Failure details"</h3>
                <p>{failure.exit_code.map(|code| format!("Exit code: {code}"))}
                    {failure.signal.map(|signal| format!(" Signal: {signal}"))}</p>
                {(!failure.diagnostic.is_empty()).then(|| view!{
                    <pre style="white-space:pre-wrap;overflow-wrap:anywhere">{failure.diagnostic}</pre>
                })}
                {(!failure.abort_reason.is_empty()).then(|| view!{
                    <p>"Request aborted"</p>
                    <pre style="white-space:pre-wrap;overflow-wrap:anywhere">{failure.abort_reason}</pre>
                })}
            })}
            { (detail.omitted_intervals != 0).then(|| view!{<p class=styles::warning>{detail.omitted_intervals}" recorded intervals omitted by the instrumenter."</p>}) }
            <h3>"Latency attribution"</h3>
            <p class=styles::muted>"Each client or worker operation has its own wall-time partition. Overlapping diagnostic spans and remote clocks are not added to it."</p>
            {breakdowns.into_iter().map(breakdown_view).collect_view()}
            <h3>"Span timeline"</h3>
            <p class=styles::muted>"Blue: client · purple: scheduler · green: worker · red: error. Spans overlap; do not sum their durations."</p>
            {detail.truncated.then(|| view!{<p class=styles::warning>"Span limit reached."</p>})}
            {skew.then(|| view!{<p class=styles::warning>"Spans extend outside the client interval: clock skew or asynchronous completion."</p>})}
            <table class="trace-waterfall"><thead><tr><th>"Host / phase"</th><th>"Kind"</th><th>"Elapsed"</th><th>"Timeline"</th></tr></thead>
                <tbody>{detail.spans.into_iter().map(|span| span_row(span,start,extent,navigation)).collect_view()}</tbody>
            </table>
        </article>
    }
}

#[component]
fn LiveRequests(data: super::DashboardSource, navigation: TraceNavigation) -> impl IntoView {
    let report = data.project(super::Projection::Telemetry, |data| {
        data.and_then(|data| data.telemetry.as_ref())
            .and_then(|telemetry| telemetry.live_traces.clone())
    });
    let rows = Memo::new(move |_| {
        report.with(|report| {
            report.as_ref().map_or_default(|report| {
                report
                    .rows
                    .iter()
                    .cloned()
                    .map(|row| (row.request.trace.hex_id(), row))
                    .collect::<std::collections::BTreeMap<_, _>>()
            })
        })
    });
    let keys = Memo::new(move |_| rows.with(|rows| rows.keys().cloned().collect::<Vec<_>>()));
    view! {
        <h3>"Active client requests"</h3>
        <p class=styles::muted>{move || report.with(|report| report.as_ref().map_or_else(|| "No live observation available".into(), |report| format!("{} reported active; {} displayed. Snapshots expire after 10 s.",report.active,report.rows.len())))}</p>
        <table><thead><tr><th>"Host"</th><th>"Compiler / output"</th><th>"Phase"</th><th>"Phase elapsed"</th><th>"Request elapsed"</th><th>"Worker"</th><th>"Sample age"</th><th>"Trace"</th></tr></thead>
            <tbody><For each=move || keys.get() key=Clone::clone children=move |id| {
                let key=id.clone();
                let row=Memo::new(move |_| rows.with(|rows| rows.get(&key).cloned()));
                view! {<tr>
                    <td>{move || row.with(|row| row.as_ref().map(|row|row.instance.clone()))}</td>
                    <td title=move || row.with(|row| row.as_ref().map(|row|format!("{} / {}",row.request.compiler,row.request.output)))>{move || row.with(|row| row.as_ref().map(|row|format!("{} / {}",row.request.compiler,row.request.output)))}</td>
                    <td>{move || row.with(|row| row.as_ref().map(|row|row.request.phase.clone()))}</td>
                    <td>{move || row.with(|row| row.as_ref().map(|row|format!("{} ms",row.request.phase_age_ms)))}</td>
                    <td>{move || row.with(|row| row.as_ref().map(|row|format!("{} ms",row.request.elapsed_ms)))}</td>
                    <td>{move || row.with(|row| row.as_ref().map(|row|row.request.worker.clone()))}</td>
                    <td>{move || row.with(|row| row.as_ref().map(|row|format!("{} ms",row.observation_age_ms)))}</td>
                    <td><a href="#trace-detail" on:click=move |ev| {ev.prevent_default(); navigation.open(id.clone());}>"Inspect"</a>
                        {move || row.with(|row| row.as_ref().and_then(|row|row.request.producer)).map(|producer| {
                            let id=producer.hex_id();
                            view!{<a href="#trace-detail" on:click=move |ev| {ev.prevent_default(); navigation.open(id.clone());}>"Producer"</a>}
                        })}
                    </td>
                </tr>}
            }/></tbody>
        </table>
    }.into_any()
}

#[component]
fn LiveJobs(data: super::DashboardSource, navigation: TraceNavigation) -> impl IntoView {
    let jobs = data.project(super::Projection::Jobs, |data| {
        data.and_then(|data| data.snapshot.as_ref())
            .map_or_else(Vec::new, |snapshot| snapshot.jobs.clone())
    });
    let job_rows = super::keyed_index(jobs, |job| &job.id);
    let job_keys = super::index_keys(job_rows);
    view! {
            <h3>"Active distributed jobs"</h3>
            <p class=styles::muted>"Live scheduler state; worker jobs may outlive the client request. Completed spans become available in trace storage."</p>
            <table><thead><tr><th>"Job"</th><th>"Worker"</th><th>"Phase"</th><th>"Phase elapsed"</th><th>"Trace"</th></tr></thead>
                <tbody><For each=move || job_keys.get() key=Clone::clone children=move |id| {
                    let key=id.clone();
                    let row=Memo::new(move |_| job_rows.with(|rows| rows.get(&key).cloned()));
                    view!{<tr><td>{id}</td>
                        <td>{move || row.with(|job| job.as_ref().map(|job| job.worker.clone()))}</td>
                        <td>{move || row.with(|job| job.as_ref().map(|job| job.native_phase.map_or_else(|| job.state.clone(), |phase| format!("{phase:?}"))))}</td>
                        <td>{move || row.with(|job| job.as_ref().and_then(|job| job.native_phase_observed_ns).map_or_else(|| "—".into(), ms))}</td>
                        <td>{move || row.with(|job| job.as_ref().and_then(|job| job.trace_id.clone())).map(|id| view!{<a href="#trace-detail" on:click=move |ev| {ev.prevent_default(); navigation.open(id.clone());}>"Inspect"</a>})}</td>
                    </tr>}
                }/></tbody>
            </table>
    }.into_any()
}

#[component]
fn TraceSearchControls(
    filters: RwSignal<TraceSearch>,
    applied: RwSignal<TraceSearch>,
    revision: RwSignal<u64>,
    navigation: TraceNavigation,
) -> impl IntoView {
    view! {
            <div hidden=move || !matches!(navigation.view.get(), TraceView::Completed | TraceView::Phases)>
            <div class=styles::controls>
                <label>"Range"<select on:change=move |ev| filters.update(|f| f.lookback_secs = event_target_value(&ev).parse().unwrap_or(3600))>
                    <option value="300">"5 minutes"</option><option value="3600" selected=true>"1 hour"</option><option value="86400">"1 day"</option><option value="604800">"7 days"</option>
                </select></label>
                <label>"Host"<input on:input=move |ev| filters.update(|f| f.host=event_target_value(&ev))/></label>
                <label>"Revision (full SHA)"<input on:input=move |ev| filters.update(|f| f.revision=event_target_value(&ev))/></label>
                <label>"Compiler"<input on:input=move |ev| filters.update(|f| f.compiler=event_target_value(&ev))/></label>
                <label>"Compiler version"<input on:input=move |ev| filters.update(|f| f.compiler_version=event_target_value(&ev))/></label>
                <label>"Target"<input on:input=move |ev| filters.update(|f| f.compiler_target=event_target_value(&ev))/></label>
                <label>"Worker"<input on:input=move |ev| filters.update(|f| f.worker=event_target_value(&ev))/></label>
                <label>"Output"<input on:input=move |ev| filters.update(|f| f.output=event_target_value(&ev))/></label>
                <label>"Outcome"<input on:input=move |ev| filters.update(|f| f.outcome=event_target_value(&ev))/></label>
                <label>"Order"<select on:change=move |ev| filters.update(|f| f.slowest=event_target_value(&ev)=="slow")><option value="slow">"Slowest"</option><option value="recent">"Recent"</option></select></label>
                <button on:click=move |_| { applied.set(filters.get()); revision.update(|n| *n=n.wrapping_add(1)); }>"Search / refresh"</button>
            </div>
            </div>
    }.into_any()
}

#[component]
pub(super) fn TracePanel(data: super::DashboardSource) -> impl IntoView {
    let filters = RwSignal::new(TraceSearch::default());
    let applied = RwSignal::new(TraceSearch::default());
    let revision = RwSignal::new(0_u64);
    let navigation = TraceNavigation {
        view: RwSignal::new(TraceView::Completed),
        previous: RwSignal::new(TraceView::Completed),
        selected: RwSignal::new(String::new()),
        lookup: RwSignal::new(String::new()),
    };
    let detail_revision = RwSignal::new(0_u64);
    let overview = LocalResource::new(move || {
        let query = applied.get();
        let _ = revision.get();
        async move { post_json::<TraceOverview>("/api/trace_search", &query).await }
    });
    let detail = LocalResource::new(move || {
        let id = navigation.selected.get();
        let _ = detail_revision.get();
        async move {
            if id.is_empty() {
                Ok(None)
            } else {
                post_json::<TraceDetail>("/api/trace_detail", &id)
                    .await
                    .map(Some)
            }
        }
    });
    view! {
        <section id="traces">
            <h2>"Request traces"</h2>
            <div class=styles::trace_tabs role="group" aria-label="Trace views">
                {TraceView::ALL.into_iter().map(|tab| view! {
                    <button class=styles::tab aria-pressed=move || (navigation.view.get() == tab).to_string()
                        on:click=move |_| navigation.select(tab)>{tab.label()}</button>
                }).collect_view()}
            </div>
            <TraceSearchControls filters=filters applied=applied revision=revision navigation=navigation/>
            <div class=styles::controls><label>"Trace ID"<input prop:value=move || navigation.lookup.get() on:input=move |ev| navigation.lookup.set(event_target_value(&ev))/></label>
                <button on:click=move |_| navigation.open(navigation.lookup.get_untracked())>"Open"</button>
                <button hidden=move || navigation.view.get() != TraceView::Detail on:click=move |_| navigation.select(navigation.previous.get_untracked())>"Back to list"</button>
                <button hidden=move || navigation.view.get() != TraceView::Detail on:click=move |_| detail_revision.update(|n| *n=n.wrapping_add(1))>"Refresh detail"</button>
            </div>
            <div class=styles::trace_pane id="trace-active-requests" hidden=move || navigation.view.get() != TraceView::Clients>
                <LiveRequests data=data navigation=navigation/>
            </div>
            <div class=styles::trace_pane id="trace-active-jobs" hidden=move || navigation.view.get() != TraceView::Jobs>
                <LiveJobs data=data navigation=navigation/>
            </div>
            {view!{<div id="trace-detail" class=styles::trace_pane hidden=move || navigation.view.get() != TraceView::Detail>
            <Suspense fallback=|| view!{<p>"Loading timeline…"</p>}>
                {move || detail.get().map(|result| match result {
                    Ok(Some(detail)) => view!{<Timeline detail=detail navigation=navigation/>}.into_any(),
                    Ok(None) => view!{<p class=styles::muted>"Select a request or open a trace ID."</p>}.into_any(),
                    Err(error) => view!{<p class=styles::warning>{error}</p>}.into_any(),
                })}
            </Suspense>
            </div>}.into_any()}
            <Suspense fallback=move || view!{<p hidden=move || !matches!(navigation.view.get(), TraceView::Completed | TraceView::Phases)>"Loading traces…"</p>}>
                {move || overview.get().map(|result| match result {
                    Err(error) => view!{<p hidden=move || !matches!(navigation.view.get(), TraceView::Completed | TraceView::Phases) class=styles::warning>{error}</p>}.into_any(),
                    Ok(data) => view!{
                        <div id="trace-completed" class=styles::trace_pane hidden=move || navigation.view.get() != TraceView::Completed>
                        <p class=styles::muted>"At most 100 completed requests. New spans may take a few seconds to appear."</p>
                        {data.trace_error.map(|error| view!{<p class=styles::warning>{error}</p>})}
                        <table><thead><tr><th>"Host"</th><th>"Revision"</th><th>"Compiler"</th><th>"Output"</th><th>"Outcome"</th><th>"Elapsed"</th><th>"Worker"</th><th>"Trace"</th></tr></thead>
                            <tbody>{data.traces.into_iter().map(|row| {
                                let id=row.id.clone();
                                let output_title=row.output.clone();
                                let worker_title=row.worker_id.clone();
                                let compiler_title=format!("{} · {} → {}",row.compiler_version,row.compiler_host,row.compiler_target);
                                view!{<tr><td>{row.host}</td><td title=row.revision.clone()>{revision_label(&row.revision)}</td><td title=compiler_title>{row.compiler}<small>{row.compiler_version}</small><small>{row.compiler_target}</small></td><td title=output_title>{row.output}</td><td>{row.outcome}</td><td>{ms(row.duration_ns)}</td><td title=worker_title>{row.worker}</td>
                                    <td><a href="#trace-detail" on:click=move |ev| {ev.prevent_default(); navigation.open(id.clone());}>"Inspect"</a></td></tr>}
                            }).collect_view()}</tbody>
                        </table>
                        </div>
                        <div id="trace-phases" class=styles::trace_pane hidden=move || navigation.view.get() != TraceView::Phases>
                        <h3>"Fleet-wide phase latency"</h3>
                        <p class=styles::muted>"Grouped by phase, service, host and version over the selected range. Other filters apply only to the request list. Percentiles are histogram estimates; counts and cumulative elapsed time use deduplicated observations."</p>
                        {data.phase_error.map(|error| view!{<p class=styles::warning>{error}</p>})}
                        <table><thead><tr><th>"Service"</th><th>"Host"</th><th>"Revision"</th><th>"Phase"</th><th>"Count"</th><th>"p50 ≈ ms"</th><th>"p95 ≈ ms"</th><th>"p99 ≈ ms"</th><th>"Total s"</th></tr></thead>
                            <tbody>{data.phases.into_iter().map(|row| view!{
                                <tr><td>{row.service}</td><td>{row.host}</td><td title=row.version.clone()>{revision_label(&row.version)}</td><td>{row.phase}</td><td>{row.count}</td>
                                <td>{format!("{:.3}",row.p50_ns/1e6)}</td><td>{format!("{:.3}",row.p95_ns/1e6)}</td><td>{format!("{:.3}",row.p99_ns/1e6)}</td><td>{format!("{:.3}",row.total_ns/1e9)}</td></tr>
                            }).collect_view()}</tbody>
                        </table>
                        </div>
                    }.into_any(),
                })}
            </Suspense>

        </section>
    }
}
