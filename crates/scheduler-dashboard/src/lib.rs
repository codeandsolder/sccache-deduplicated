//! Scheduler-local Leptos SSR and WASM hydration application.
use serde::{Deserialize, Serialize};

#[cfg(any(feature = "ssr", feature = "hydrate"))]
mod app;
#[cfg(feature = "ssr")]
pub mod server;
#[cfg(any(feature = "ssr", feature = "hydrate"))]
mod styles;
pub mod traces;

/// Content-derived compatibility identity, independent of host architecture.
pub const GENERATION: &str = include_str!(concat!(env!("OUT_DIR"), "/dashboard-generation"));

#[cfg(feature = "ssr")]
mod fingerprint;

/// Keep the generation marker in the actual optimized WASM data, not in an
/// unrelated sidecar. The native asset loader checks this embedded marker.
#[cfg(all(feature = "hydrate", target_arch = "wasm32"))]
#[wasm_bindgen::prelude::wasm_bindgen]
#[must_use = "the embedded identity is consumed by generation verification"]
pub fn dashboard_generation() -> String {
    GENERATION.to_owned()
}

#[cfg(all(feature = "hydrate", target_arch = "wasm32"))]
#[wasm_bindgen::prelude::wasm_bindgen]
pub fn hydrate() {
    leptos::mount::hydrate_body(app::App);
}

#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
pub struct Totals {
    pub workers: usize,
    pub cpu_capacity: f64,
    pub assigned: usize,
    pub assigning: usize,
    pub compiler_active: usize,
    pub compiler_demand: usize,
    pub max_jobs: usize,
    pub available: usize,
    pub allocated_ids: usize,
    pub draining: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Worker {
    pub id: String,
    pub name: String,
    pub heartbeat_at_ms: u64,
    pub last_error_at_ms: Option<u64>,
    pub cpu_capacity: f64,
    pub assigned: usize,
    pub assigning: usize,
    pub compiler_demand: usize,
    pub max_jobs: usize,
    pub available: usize,
    pub native_available: Option<usize>,
    pub native: Option<NativeWorker>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NativeWorker {
    pub cache_analytics: Option<sccache_build::analytics::CacheSiteSummary>,
    pub reservations: usize,
    pub capacity: u32,
    pub compiler_active: u32,
    pub compiler_slots: u32,
    pub staging_slots: u32,
    pub publication_slots: u32,
    pub phases: Vec<(String, usize)>,
    pub remaining_input_bytes: u64,
    pub timing_revision: u64,
    pub execution_ns: u64,
    pub input_bytes_per_second: u64,
    pub output_bytes_per_second: u64,
    pub output_observations: u64,
    pub residency_reported: bool,
}

/// Bounded display metadata projected from an admitted execution declaration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JobDescription {
    pub executable: String,
    pub subject: Option<String>,
    pub target: Option<String>,
    pub requester: Option<String>,
    pub input_bytes: u64,
    pub input_blobs: usize,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Job {
    pub trace_id: Option<String>,
    pub id: String,
    pub description: Option<JobDescription>,
    pub worker: String,
    pub worker_id: String,
    pub state: String,
    pub native_phase: Option<String>,
    pub native_phase_observed_ns: Option<u64>,
    pub assigned_at_ms: Option<u64>,
    pub state_since_ms: Option<u64>,
    pub remaining_input_bytes: Option<u64>,
    pub remaining_input_blobs: Option<u64>,
    pub predicted_completion_secs: Option<f64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetworkPeer {
    pub peer: String,
    pub direction: String,
    pub observed_bytes_per_second: u64,
    pub isolated_bytes_per_second: u64,
    pub wire_per_mille: u64,
    pub remaining_bytes: u64,
    pub body_bytes: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetworkGroup {
    pub direction: String,
    pub peers: String,
    pub bytes_per_second: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConcurrentGroup {
    pub direction: String,
    pub rates: Vec<(String, u64)>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Cache {
    pub actions: u64,
    pub results: u64,
    pub trees: u64,
    pub blobs: u64,
    pub logical_bytes: u64,
    pub allocated_bytes: u64,
    pub pending_gc_blobs: u64,
    pub pending_gc_bytes: u64,
    pub pending_gc_allocated_bytes: u64,
}

/// Stable authenticated member identities, with independently observed addresses.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HostRole {
    Scheduler,
    Worker,
    Client,
    Upstream,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostInterface {
    pub index: u32,
    pub addresses: Vec<String>,
    pub nominal_bytes_per_second: Option<u64>,
    pub tx_bytes_per_second: u64,
    pub rx_bytes_per_second: u64,
    pub external_tx_bytes_per_second: u64,
    pub external_rx_bytes_per_second: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetworkHost {
    pub id: String,
    pub name: String,
    pub role: HostRole,
    pub status: String,
    pub addresses: Vec<String>,
    pub interfaces: Vec<HostInterface>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RouteEvidence {
    Advertised,
    Measured,
    Transferring,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetworkLink {
    pub id: String,
    pub source: String,
    pub target: String,
    pub source_address: Option<String>,
    pub target_address: Option<String>,
    pub evidence: RouteEvidence,
    pub wire_bytes_per_second: Option<u64>,
    pub logical_bytes_per_second: Option<u64>,
    pub remaining_bytes: Option<u64>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetworkGraph {
    pub hosts: Vec<NetworkHost>,
    pub links: Vec<NetworkLink>,
}

#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
pub struct Snapshot {
    pub totals: Totals,
    pub workers: Vec<Worker>,
    pub jobs: Vec<Job>,
    pub topology: NetworkGraph,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct CacheSpace {
    pub available: u64,
    pub reserved: Option<u64>,
    pub forecast: Option<u64>,
    pub staged: Option<u64>,
    pub min_available: Option<u64>,
    pub target_available: Option<u64>,
    pub max_resident: Option<u64>,
    pub target_resident: Option<u64>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct TicketCounts {
    pub registered: usize,
    pub action: usize,
    pub tree: usize,
    pub pending: usize,
    pub publishing: usize,
    pub ready: usize,
    pub failed: usize,
    pub expired: usize,
    pub busy: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ManifestCache {
    pub entries: usize,
    pub bytes: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResultCatalogStatus {
    pub entries: u64,
    pub metadata_bytes: u64,
    pub allocated_bytes: u64,
    pub metadata_limit: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct NativeService {
    pub max_sessions: usize,
    pub max_uploads: usize,
    pub active_uploads: usize,
    pub manifest_budget_bytes: usize,
    pub tickets: Option<TicketCounts>,
    pub manifests: Option<ManifestCache>,
}

pub use sccache_build::analytics::CacheAnalyticsSample as AnalyticsObservation;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdmissionCounts {
    pub hits: u64,
    pub misses: u64,
    pub refreshes: u64,
    pub in_flight: u64,
    pub missing_inputs: u64,
    pub busy: u64,
    pub errors: u64,
}

impl AdmissionCounts {
    #[must_use = "Counter deltas are unavailable if any counter regressed."]
    pub fn since(self, baseline: Self) -> Option<Self> {
        Some(Self {
            hits: self.hits.checked_sub(baseline.hits)?,
            misses: self.misses.checked_sub(baseline.misses)?,
            refreshes: self.refreshes.checked_sub(baseline.refreshes)?,
            in_flight: self.in_flight.checked_sub(baseline.in_flight)?,
            missing_inputs: self.missing_inputs.checked_sub(baseline.missing_inputs)?,
            busy: self.busy.checked_sub(baseline.busy)?,
            errors: self.errors.checked_sub(baseline.errors)?,
        })
    }
}

/// Independent, periodically collected CAS and network observations.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct NativeTelemetry {
    pub live_traces: Option<sccache_build::wire::LiveTraceSnapshot>,
    pub cache_sampled_at: Option<u64>,
    pub admission: Option<AdmissionCounts>,
    pub duplicate_misses: Option<sccache_build::analytics::DuplicateMisses>,
    pub result_catalog: Option<ResultCatalogStatus>,
    pub analytics: Option<AnalyticsObservation>,
    pub sampled_at: u64,
    pub cache: Option<Cache>,
    pub cache_error: Option<String>,
    pub space: Option<CacheSpace>,
    pub space_error: Option<String>,
    pub service: Option<NativeService>,
    pub service_error: Option<String>,
    pub network: Vec<NetworkPeer>,
    pub shared_capacity: Vec<NetworkGroup>,
    pub independent_capacity: Vec<ConcurrentGroup>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Sample {
    pub admission: Option<AdmissionCounts>,
    pub unix_secs: u64,
    pub totals: Option<Totals>,
}

#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
pub struct DashboardData {
    pub revision: u64,
    pub sampled_at: Option<u64>,
    pub snapshot: Option<Snapshot>,
    pub telemetry: Option<NativeTelemetry>,
    pub history: Vec<Sample>,
    pub error: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct MetricSeries {
    pub key: String,
    pub label: String,
    pub points: Vec<(f64, Option<f64>)>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum PanelKind {
    Stat,
    Timeseries,
    Bargauge,
    Table,
}

/// Server-selected query category. Only the active tab's panels are queried.
#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum MetricGroup {
    #[default]
    Fleet,
    CacheHits,
    CacheStorage,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct MetricPanel {
    pub key: usize,
    pub group: MetricGroup,
    pub kind: PanelKind,
    pub title: String,
    pub unit: String,
    pub series: Vec<MetricSeries>,
    pub error: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
pub struct MetricsData {
    pub revision: u64,
    pub error: Option<String>,
    pub view: MetricsView,
    pub clients: Vec<String>,
    pub configured: bool,
    pub sampled_at: Option<u64>,
    pub panels: Vec<MetricPanel>,
}

pub const HISTORY_CAPACITY: usize = 900;

#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum TimeRange {
    FifteenMinutes,
    #[default]
    OneHour,
    SixHours,
    OneDay,
    SevenDays,
}

impl TimeRange {
    pub const ALL: [Self; 5] = [
        Self::FifteenMinutes,
        Self::OneHour,
        Self::SixHours,
        Self::OneDay,
        Self::SevenDays,
    ];

    #[must_use = "the range determines the historical query interval"]
    pub const fn seconds(self) -> u64 {
        match self {
            Self::FifteenMinutes => 900,
            Self::OneHour => 3600,
            Self::SixHours => 21600,
            Self::OneDay => 86400,
            Self::SevenDays => 604_800,
        }
    }

    #[must_use = "the resolution determines the sampling grid"]
    pub const fn step(self) -> u64 {
        match self {
            Self::FifteenMinutes => 5,
            Self::OneHour => 15,
            Self::SixHours => 60,
            Self::OneDay => 300,
            Self::SevenDays => 1800,
        }
    }

    #[must_use = "the value identifies a selected range"]
    pub const fn value(self) -> &'static str {
        match self {
            Self::FifteenMinutes => "fifteen_minutes",
            Self::OneHour => "one_hour",
            Self::SixHours => "six_hours",
            Self::OneDay => "one_day",
            Self::SevenDays => "seven_days",
        }
    }

    #[must_use = "the label describes the selected range"]
    pub const fn label(self) -> &'static str {
        match self {
            Self::FifteenMinutes => "15 minutes",
            Self::OneHour => "1 hour",
            Self::SixHours => "6 hours",
            Self::OneDay => "24 hours",
            Self::SevenDays => "7 days",
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct MetricsView {
    pub group: MetricGroup,
    pub range: TimeRange,
    /// Exact instance label, not a regular expression or arbitrary query.
    pub client: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum NativeEvent {
    Reset(Box<DashboardData>),
    Patch(Box<NativePatch>),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Rows<T> {
    pub upsert: Vec<T>,
    pub remove: Vec<String>,
}

impl<T> Default for Rows<T> {
    fn default() -> Self {
        Self {
            upsert: Vec::new(),
            remove: Vec::new(),
        }
    }
}

/// A patch always belongs to exactly one previous revision. Reset messages
/// replace the whole state after connecting or falling behind the broadcast.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct NativePatch {
    pub sampled_at: Option<u64>,
    pub revision: u64,
    pub sample: Option<Sample>,
    pub error: Option<String>,
    pub totals: Option<Totals>,
    pub workers: Rows<Worker>,
    pub jobs: Rows<Job>,
    pub hosts: Rows<NetworkHost>,
    pub links: Rows<NetworkLink>,
    pub telemetry: Option<NativeTelemetry>,
}

mod protocol;
pub use protocol::{apply_event, apply_metrics_event, make_metrics_patch, make_patch};

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum MetricsEvent {
    Reset(MetricsData),
    Patch(MetricsPatch),
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct MetricsPatch {
    pub revision: u64,
    pub sampled_at: Option<u64>,
    pub error: Option<String>,
    pub clients: Option<Vec<String>>,
    pub panels: Vec<PanelPatch>,
    pub removed: Vec<usize>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum PanelPatch {
    Replace(MetricPanel),
    Update {
        key: usize,
        error: Option<String>,
        series: Vec<SeriesPatch>,
        removed: Vec<String>,
    },
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum SeriesPatch {
    Replace(MetricSeries),
    Update {
        key: String,
        upsert: Vec<(f64, Option<f64>)>,
        remove: Vec<f64>,
    },
}
