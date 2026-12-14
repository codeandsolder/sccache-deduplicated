//! Scheduler-local HTTP listener, independent sampler and SSE broadcast.
use std::{
    net::{SocketAddr, TcpListener},
    path::Path,
    sync::Arc,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use anyhow::{Context, Result, ensure};
use axum::{
    Json, Router,
    extract::{Path as AxumPath, Query},
    http::{StatusCode, header},
    response::{
        Html, IntoResponse,
        sse::{KeepAlive, Sse},
    },
    routing::{get, post},
};
use tower_http::set_header::SetResponseHeaderLayer;

use crate::{
    DashboardData, MetricsView, NativeEvent, NativeTelemetry, Sample, Snapshot, apply_event,
    make_patch,
};

fn telemetry_source(url: &str) -> Result<(url::Url, wreq::Client)> {
    let mut base = url::Url::parse(url)?;
    ensure!(
        matches!(base.scheme(), "http" | "https")
            && base.host().is_some()
            && base.username().is_empty()
            && base.password().is_none()
            && base.query().is_none()
            && base.fragment().is_none(),
        "telemetry URL must be an HTTP(S) base URL without credentials or query"
    );
    if !base.path().ends_with('/') {
        base.set_path(&format!("{}/", base.path()));
    }
    let client = wreq::Client::builder()
        .timeout(sccache_timing::timeouts().dashboard_request())
        .redirect(wreq::redirect::Policy::none())
        .no_proxy()
        .build()?;
    Ok((base, client))
}

mod assets;
pub use assets::Assets as DashboardAssets;
mod broadcast;
mod metrics;
pub(crate) mod traces;

/// A nonblocking snapshot was skipped because scheduler state was busy.
#[derive(Debug)]
pub struct SnapshotBusy;

impl std::fmt::Display for SnapshotBusy {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("scheduler snapshot busy")
    }
}

impl std::error::Error for SnapshotBusy {}

#[derive(Clone)]
pub(crate) struct DashboardState {
    feed: Arc<broadcast::Feed<DashboardData>>,
}

impl Default for DashboardState {
    fn default() -> Self {
        Self {
            feed: Arc::new(broadcast::Feed::new(DashboardData::default(), 32)),
        }
    }
}

impl DashboardState {
    #[cfg(test)]
    pub(crate) fn snapshot(&self) -> DashboardData {
        self.feed.inspect(Clone::clone)
    }

    fn publish(
        &self,
        result: Result<Snapshot>,
        history: bool,
        telemetry: Option<NativeTelemetry>,
        timestamp: u64,
    ) -> Result<()> {
        self.feed.publish(|state| {
            let sample = history.then(|| Sample {
                admission: telemetry.as_ref().and_then(|value| value.admission),
                unix_secs: timestamp,
                totals: result.as_ref().ok().map(|snapshot| snapshot.totals.clone()),
            });
            let mut patch = match result {
                Ok(snapshot) => {
                    if !history
                        && state.snapshot.as_ref() == Some(&snapshot)
                        && state.error.is_none()
                        && telemetry.is_none()
                    {
                        return Ok(None);
                    }
                    make_patch(state, Some(&snapshot), Some(timestamp), sample, None)
                }
                Err(error) if error.is::<SnapshotBusy>() => {
                    if !history && telemetry.is_none() {
                        return Ok(None);
                    }
                    // Retain the last real sample and record the actual gap.
                    // A single missed observation is normal; persistent
                    // contention is visible without inventing a failure.
                    let message = state.error.clone().or_else(|| {
                        state
                            .history
                            .last()
                            .filter(|last| last.totals.is_none())
                            .map(|_| {
                                "Scheduler snapshot busy; showing last successful sample".into()
                            })
                    });
                    make_patch(state, None, None, sample, message)
                }
                Err(error) => {
                    // A change wake-up is an optional low-latency projection.
                    // Avoid flickering a warning on momentary lock contention.
                    if !history && telemetry.is_none() {
                        return Ok(None);
                    }
                    let message = "Scheduler snapshot unavailable; showing last successful sample";
                    if state.error.as_deref() != Some(message) {
                        log::warn!("dashboard sample failed: {error:#}");
                    }
                    make_patch(state, None, None, sample, Some(message.into()))
                }
            };
            if let Some(mut telemetry) = telemetry {
                telemetry.sampled_at = timestamp;
                patch.telemetry = Some(telemetry);
            }
            let event = NativeEvent::Patch(Box::new(patch));
            let payload: Arc<str> = serde_json::to_string(&event)?.into();
            ensure!(
                apply_event(state, event),
                "internal dashboard revision mismatch"
            );
            Ok(Some(payload))
        })
    }
}

pub(super) fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

/// Clock used for demand-driven historical metric sampling. A manually
/// advanced clock exercises the same query grid and refresh policy without
/// requiring wall-clock delays in deterministic integrations.
#[derive(Clone, Default)]
pub enum MetricsClock {
    #[default]
    Realtime,
    Manual(tokio::sync::watch::Receiver<u64>),
}

impl MetricsClock {
    fn now(&self) -> u64 {
        match self {
            Self::Realtime => now(),
            Self::Manual(clock) => *clock.borrow(),
        }
    }

    async fn wait_until(&self, deadline: u64) {
        match self {
            Self::Realtime => {
                tokio::time::sleep(Duration::from_secs(deadline.saturating_sub(now()))).await;
            }
            Self::Manual(clock) => {
                let mut clock = clock.clone();
                if clock.wait_for(|time| *time >= deadline).await.is_err() {
                    // A stopped external clock must not spin the refresh loop.
                    std::future::pending::<()>().await;
                }
            }
        }
    }
}

#[derive(Clone)]
pub struct TelemetrySources<'a> {
    pub metrics_url: Option<&'a str>,
    pub metrics_ingress_host: Option<&'a str>,
    pub traces_url: Option<&'a str>,
    pub metrics_clock: MetricsClock,
}

/// Verify the exact files and embedded WASM identity before packaging or startup.
///
/// # Errors
/// Returns an error for an invalid manifest, corrupt assets or a generation
/// that does not match the compiled scheduler or optional source checkout.
pub fn verify_assets(directory: Option<&Path>, source: Option<&Path>) -> Result<DashboardAssets> {
    if let Some(source) = source {
        ensure!(
            crate::fingerprint::generation(source)? == crate::GENERATION,
            "compiled dashboard does not match the source checkout"
        );
    }
    directory.map_or_else(
        DashboardAssets::from_executable,
        DashboardAssets::from_directory,
    )
}

/// Bind only a loopback listener and serve an already verified immutable generation.
///
/// # Errors
/// Returns an error on invalid configuration, missing assets or bind failure.
pub fn spawn(
    address: SocketAddr,
    assets: DashboardAssets,
    sources: TelemetrySources<'_>,
    snapshot: impl Fn() -> Result<Snapshot> + Send + 'static,
    telemetry: impl Fn() -> Option<NativeTelemetry> + Send + 'static,
    wake: std::sync::mpsc::Receiver<()>,
) -> Result<SocketAddr> {
    ensure!(
        address.ip().is_loopback(),
        "dashboard listener must be loopback"
    );
    let metrics = metrics::MetricsService::new(
        sources.metrics_url,
        sources.metrics_ingress_host,
        sources.metrics_clock,
    )?;
    let traces = traces::TraceService::new(sources.traces_url)?;
    let listener = TcpListener::bind(address).context("bind scheduler dashboard")?;
    let address = listener.local_addr()?;
    listener.set_nonblocking(true)?;
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    let state = DashboardState::default();
    let status_state = state.clone();
    std::thread::Builder::new()
        .name("scheduler-dashboard-sampler".into())
        .spawn(move || {
            sample_loop(&status_state, snapshot, telemetry, &wake);
        })?;
    let router = router(state, metrics, traces, assets);
    std::thread::Builder::new()
        .name("scheduler-dashboard-http".into())
        .spawn(move || {
            runtime.block_on(async move {
                let result = async {
                    let listener = tokio::net::TcpListener::from_std(listener)?;
                    axum::serve(listener, router).await
                }
                .await;
                if let Err(error) = result {
                    log::error!("scheduler dashboard listener failed: {error}");
                }
            });
        })?;
    log::info!("Scheduler status dashboard listening on http://{address}");
    Ok(address)
}

fn sample_loop(
    state: &DashboardState,
    snapshot: impl Fn() -> Result<Snapshot>,
    telemetry: impl Fn() -> Option<NativeTelemetry>,
    wake: &std::sync::mpsc::Receiver<()>,
) {
    use std::time::Instant;
    const HISTORY_INTERVAL: Duration = Duration::from_secs(2);
    const MIN_CHANGE_INTERVAL: Duration = Duration::from_millis(100);
    let mut next_history = Instant::now();
    loop {
        let instant = Instant::now();
        let history = instant >= next_history;
        if history {
            next_history = instant + HISTORY_INTERVAL;
        }
        let timestamp = now();
        if let Err(error) = state.publish(
            snapshot(),
            history,
            if history { telemetry() } else { None },
            timestamp,
        ) {
            log::error!("dashboard publish failed: {error:#}");
        }
        let next_change = Instant::now() + MIN_CHANGE_INTERVAL;
        match wake.recv_timeout(next_history.saturating_duration_since(Instant::now())) {
            Ok(()) => {
                // Keep periodic history even while nobody is watching, but
                // avoid taking scheduler locks for every mutation in that case.
                let deadline = if state.feed.has_subscribers() {
                    next_change.min(next_history)
                } else {
                    next_history
                };
                std::thread::sleep(deadline.saturating_duration_since(Instant::now()));
                if wake.try_recv() == Err(std::sync::mpsc::TryRecvError::Disconnected) {
                    return;
                }
            }
            Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {}
            Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => return,
        }
    }
}

fn browser_shell() -> String {
    let assets = format!("/pkg/{}", crate::GENERATION);
    format!(
        r#"<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>sccache | Scheduler status</title>
<link rel="stylesheet" href="{assets}/sccache-dashboard.css">
<script type="module">import init, {{ mount }} from "{assets}/sccache-dashboard.js"; await init(); mount();</script>
</head><body><noscript>Scheduler status requires JavaScript to load the Rust/WASM dashboard.</noscript></body></html>"#
    )
}

fn trace_error(error: &anyhow::Error) -> (StatusCode, String) {
    (StatusCode::BAD_REQUEST, error.to_string())
}

fn router(
    state: DashboardState,
    metrics: metrics::MetricsService,
    traces: traces::TraceService,
    assets: assets::Assets,
) -> Router {
    let detail_service = traces.clone();
    Router::new()
        .route("/", get(|| async { Html(browser_shell()) }))
        .route(
            "/api/trace_search",
            post(move |Json(search): Json<crate::traces::TraceSearch>| {
                let traces = traces.clone();
                async move {
                    traces
                        .search(search)
                        .await
                        .map(Json)
                        .map_err(|error| trace_error(&error))
                }
            }),
        )
        .route(
            "/api/trace_detail",
            post(move |Json(id): Json<String>| {
                let traces = detail_service.clone();
                async move {
                    traces
                        .detail(id)
                        .await
                        .map(Json)
                        .map_err(|error| trace_error(&error))
                }
            }),
        )
        .route(
            "/api/events",
            get(move || {
                let state = state.clone();
                async move {
                    Sse::new(broadcast::events(state.feed, ())).keep_alive(KeepAlive::default())
                }
            }),
        )
        .route(
            "/api/metrics/events",
            get(move |Query(view): Query<MetricsView>| {
                let metrics = metrics.clone();
                async move { metrics.events(view).into_response() }
            }),
        )
        .route(
            &format!("/pkg/{}/{{*asset}}", crate::GENERATION),
            get(move |AxumPath(name): AxumPath<String>| {
                let assets = assets.clone();
                async move { assets.response(&name) }
            }),
        )
        .layer(SetResponseHeaderLayer::overriding(
            header::CACHE_CONTROL,
            header::HeaderValue::from_static("no-store"),
        ))
        .layer(SetResponseHeaderLayer::overriding(
            header::X_CONTENT_TYPE_OPTIONS,
            header::HeaderValue::from_static("nosniff"),
        ))
        .layer(SetResponseHeaderLayer::overriding(
            header::X_FRAME_OPTIONS,
            header::HeaderValue::from_static("DENY"),
        ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::HISTORY_CAPACITY;

    #[test]
    fn failed_samples_preserve_last_good_data_and_history_is_bounded() -> Result<()> {
        let state = DashboardState::default();
        for index in 0..=HISTORY_CAPACITY {
            state.publish(
                Ok(Snapshot::default()),
                true,
                None,
                u64::try_from(index)? * 2,
            )?;
        }
        state.publish(
            Err(anyhow::anyhow!("failure")),
            true,
            None,
            u64::try_from(HISTORY_CAPACITY)? * 2 + 2,
        )?;
        let status = state.snapshot();
        assert_eq!(status.history.len(), HISTORY_CAPACITY);
        assert!(status.snapshot.is_some());
        assert!(status.error.is_some());
        assert!(
            status
                .history
                .last()
                .is_some_and(|sample| sample.totals.is_none())
        );
        Ok(())
    }

    #[test]
    fn busy_snapshots_preserve_history_and_recover() -> Result<()> {
        let state = DashboardState::default();
        state.publish(Ok(Snapshot::default()), true, None, 10)?;
        state.publish(Err(SnapshotBusy.into()), true, None, 12)?;
        let busy = state.snapshot();
        assert_eq!(busy.sampled_at, Some(10));
        assert!(busy.snapshot.is_some());
        assert!(busy.error.is_none());
        assert!(
            busy.history
                .last()
                .is_some_and(|sample| sample.totals.is_none())
        );
        state.publish(Err(SnapshotBusy.into()), true, None, 14)?;
        assert!(state.snapshot().error.is_some());
        state.publish(Ok(Snapshot::default()), true, None, 16)?;
        let recovered = state.snapshot();
        assert_eq!(recovered.sampled_at, Some(16));
        assert!(recovered.error.is_none());
        assert!(
            recovered
                .history
                .last()
                .is_some_and(|sample| sample.totals.is_some())
        );
        Ok(())
    }

    #[test]
    fn transport_samples_are_independent() -> Result<()> {
        let state = DashboardState::default();
        state.publish(
            Ok(Snapshot::default()),
            true,
            Some(NativeTelemetry::default()),
            10,
        )?;
        let previous = state.snapshot();
        state.publish(Ok(Snapshot::default()), false, None, 11)?;
        assert_eq!(state.snapshot(), previous);
        state.publish(
            Err(anyhow::anyhow!("scheduler failed")),
            true,
            Some(NativeTelemetry {
                admission: Some(crate::AdmissionStats {
                    hits: 17,
                    ..Default::default()
                }),
                ..Default::default()
            }),
            12,
        )?;
        let snapshot = state.snapshot();
        assert!(snapshot.error.is_some());
        assert_eq!(snapshot.history.len(), 2);
        let sample = snapshot.history.last().context("missing sample")?;
        assert!(sample.totals.is_none());
        assert_eq!(sample.admission.map(|counts| counts.hits), Some(17));
        let telemetry = snapshot.telemetry.context("telemetry missing")?;
        assert_eq!(telemetry.sampled_at, 12);
        Ok(())
    }

    #[tokio::test]
    async fn subscription_reset_has_no_gap_and_lag_is_resynchronizable() -> Result<()> {
        let state = DashboardState::default();
        state.publish(Ok(Snapshot::default()), true, None, 1)?;
        let (reset, mut rx) = state.feed.subscribe()?;
        let mut client = DashboardData::default();
        assert!(apply_event(&mut client, serde_json::from_str(&reset)?));
        state.publish(Ok(Snapshot::default()), true, None, 2)?;
        let event = rx.recv().await?;
        assert!(apply_event(&mut client, serde_json::from_str(&event)?));
        assert_eq!(client, state.snapshot());
        for timestamp in 3..43 {
            state.publish(Ok(Snapshot::default()), true, None, timestamp)?;
        }
        assert!(matches!(
            rx.recv().await,
            Err(tokio::sync::broadcast::error::RecvError::Lagged(_))
        ));
        let (reset, _) = state.feed.subscribe()?;
        assert!(apply_event(&mut client, serde_json::from_str(&reset)?));
        assert_eq!(client, state.snapshot());
        Ok(())
    }

    #[tokio::test]
    async fn change_notification_does_not_grow_history() -> Result<()> {
        let state = DashboardState::default();
        state.publish(Ok(Snapshot::default()), true, None, 1)?;
        let (reset, mut rx) = state.feed.subscribe()?;
        let mut client = DashboardData::default();
        assert!(apply_event(&mut client, serde_json::from_str(&reset)?));
        let mut snapshot = Snapshot::default();
        snapshot.totals.workers = 2;
        state.publish(Ok(snapshot), false, None, 2)?;
        let event = rx.recv().await?;
        assert!(apply_event(&mut client, serde_json::from_str(&event)?));
        assert_eq!(client.history.len(), 1);
        assert_eq!(
            client
                .snapshot
                .as_ref()
                .map(|snapshot| snapshot.totals.workers),
            Some(2)
        );
        assert_eq!(client, state.snapshot());
        Ok(())
    }

    async fn first_event(response: wreq::Response) -> Result<NativeEvent> {
        use futures::StreamExt as _;
        let mut buffer = Vec::new();
        let mut body = std::pin::pin!(response.bytes_stream());
        loop {
            let chunk = body
                .next()
                .await
                .context("event stream ended before data")??;
            buffer.extend_from_slice(&chunk);
            if let Some(end) = buffer.windows(2).position(|pair| pair == b"\n\n") {
                let message = std::str::from_utf8(&buffer[..end])?;
                let data = message
                    .lines()
                    .find_map(|line| line.strip_prefix("data: "))
                    .context("event data missing")?;
                return Ok(serde_json::from_str(data)?);
            }
        }
    }

    #[tokio::test]
    async fn http_stream_reconnects_with_current_snapshot() -> Result<()> {
        let state = DashboardState::default();
        state.publish(Ok(Snapshot::default()), true, None, 1)?;
        let metrics = metrics::MetricsService::new(None, None, MetricsClock::Realtime)?;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let base = format!("http://{}", listener.local_addr()?);
        let router = router(
            state.clone(),
            metrics,
            traces::TraceService::new(None)?,
            assets::Assets::default(),
        );
        let server = tokio::spawn(async move { axum::serve(listener, router).await });
        let client = wreq::Client::builder()
            .no_proxy()
            .timeout(sccache_timing::timeouts().dashboard_status_request())
            .build()?;
        let response = client
            .get(format!("{base}/api/events"))
            .send()
            .await?
            .error_for_status()?;
        assert_eq!(
            response.headers()[header::CONTENT_TYPE],
            "text/event-stream"
        );
        let mut snapshot = DashboardData::default();
        assert!(apply_event(&mut snapshot, first_event(response).await?));
        assert_eq!(snapshot, state.snapshot());
        let mut changed = Snapshot::default();
        changed.totals.workers = 7;
        state.publish(Ok(changed), false, None, 2)?;
        let response = client
            .get(format!("{base}/api/events"))
            .send()
            .await?
            .error_for_status()?;
        assert!(apply_event(&mut snapshot, first_event(response).await?));
        assert_eq!(snapshot, state.snapshot());
        assert_eq!(
            snapshot
                .snapshot
                .as_ref()
                .map(|snapshot| snapshot.totals.workers),
            Some(7)
        );
        let html = client
            .get(&base)
            .send()
            .await?
            .error_for_status()?
            .text()
            .await?;
        assert!(html.contains("Scheduler status"));
        assert!(html.contains("sccache-dashboard.css"));
        assert!(html.contains(&format!("/pkg/{}/sccache-dashboard.js", crate::GENERATION)));
        assert!(!html.contains("/api/snapshot"));
        assert!(!html.contains("id=\"jobs\""));
        assert!(!html.contains("id=\"topology\""));
        assert!(!html.contains("id=\"metrics\""));
        let response = client
            .post(format!("{base}/api/trace_search"))
            .json(&crate::traces::TraceSearch::default())
            .send()
            .await?;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        assert!(
            response
                .text()
                .await?
                .contains("trace storage not configured")
        );
        let response = client
            .post(format!("{base}/api/trace_detail"))
            .json("invalid")
            .send()
            .await?;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        assert!(response.text().await?.contains("invalid trace ID"));
        let response = client.post(format!("{base}/api/snapshot")).send().await?;
        assert_eq!(response.status(), StatusCode::NOT_FOUND);
        server.abort();
        Ok(())
    }
}
