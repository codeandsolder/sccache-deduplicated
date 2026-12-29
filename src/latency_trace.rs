//! Request latency instrumentation and bounded OTLP export. Trace identities
//! are deliberately independent of the action/cache identity.

use serde::{Deserialize, Serialize};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TraceConfig {
    pub endpoint: String,
    pub instance: String,
    pub spool_directory: std::path::PathBuf,
    pub max_spool_bytes: u64,
}

pub use crate::build_runtime::wire::TraceContext;

fn child_context(parent: TraceContext) -> TraceContext {
    let mut span_id: [u8; 8] = rand::random();
    if span_id == [0; 8] {
        span_id[0] = 1;
    }
    TraceContext { span_id, ..parent }
}

#[must_use = "the timestamp is used to align host-local monotonic durations"]
pub fn unix_nanos() -> u64 {
    nanos(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default(),
    )
}

#[must_use = "the duration is represented in OTLP nanoseconds"]
pub fn nanos(duration: Duration) -> u64 {
    u64::try_from(duration.as_nanos()).unwrap_or(u64::MAX)
}

#[derive(Clone, Debug)]
pub struct LatencySpan {
    pub context: TraceContext,
    pub parent: Option<TraceContext>,
    pub links: Vec<TraceContext>,
    pub service: &'static str,
    pub name: &'static str,
    pub start: u64,
    pub end: u64,
    pub attributes: Vec<(&'static str, String)>,
    pub error: bool,
}

impl LatencySpan {
    /// An independent service observation, not attached to a client trace.
    #[must_use = "the returned span must be submitted to the exporter"]
    pub fn standalone(service: &'static str, name: &'static str, start: u64, end: u64) -> Self {
        Self {
            context: TraceContext::request(&format!(
                "{service}-{name}-{start}-{}",
                rand::random::<u128>()
            )),
            parent: None,
            links: Vec::new(),
            service,
            name,
            start,
            end: end.max(start),
            attributes: Vec::new(),
            error: false,
        }
    }

    #[must_use = "the returned span must be submitted to the exporter"]
    pub fn child(
        parent: TraceContext,
        service: &'static str,
        name: &'static str,
        start: u64,
        end: u64,
    ) -> Self {
        Self {
            context: child_context(parent),
            parent: Some(parent),
            links: Vec::new(),
            service,
            name,
            start,
            end: end.max(start),
            attributes: Vec::new(),
            error: false,
        }
    }
    /// A mutually exclusive phase of its host-local parent operation.
    #[must_use = "submit the phase with its parent"]
    pub fn phase(
        parent: TraceContext,
        service: &'static str,
        name: &'static str,
        start: u64,
        end: u64,
    ) -> Self {
        let mut span = Self::child(parent, service, name, start, end);
        span.attributes.push(("sccache.span_kind", "phase".into()));
        span
    }
}

/// A host-local duration uses the monotonic clock even when NTP adjusts UTC.
pub struct SpanGuard {
    context: TraceContext,
    parent: TraceContext,
    service: &'static str,
    name: &'static str,
    start: u64,
    clock: std::time::Instant,
    attributes: Vec<(&'static str, String)>,
    error: bool,
}

impl SpanGuard {
    #[must_use = "keep the guard alive for the operation being measured"]
    pub fn new(parent: TraceContext, service: &'static str, name: &'static str) -> Self {
        Self {
            context: child_context(parent),
            parent,
            service,
            name,
            start: unix_nanos(),
            clock: std::time::Instant::now(),
            attributes: Vec::new(),
            error: true,
        }
    }

    #[must_use = "propagate this span as the parent of downstream operations"]
    pub const fn context(&self) -> TraceContext {
        self.context
    }

    pub fn attribute(&mut self, key: &'static str, value: String) {
        self.attributes.push((key, value));
    }

    pub const fn succeed(&mut self) {
        self.error = false;
    }

    #[cfg(all(test, target_os = "linux", feature = "native-store"))]
    pub(crate) fn test_state(&self) -> (bool, &[(&'static str, String)]) {
        (self.error, &self.attributes)
    }
}

impl Drop for SpanGuard {
    fn drop(&mut self) {
        submit(vec![LatencySpan {
            context: self.context,
            parent: Some(self.parent),
            links: Vec::new(),
            service: self.service,
            name: self.name,
            start: self.start,
            end: self.start.saturating_add(nanos(self.clock.elapsed())),
            attributes: std::mem::take(&mut self.attributes),
            error: self.error,
        }]);
    }
}

/// Configure trace export once per daemon process.
/// # Errors
/// Invalid endpoints or failure to initialize the export thread.
pub fn configure(config: Option<&TraceConfig>) -> anyhow::Result<()> {
    let Some(config) = config else { return Ok(()) };
    #[cfg(feature = "trace-export")]
    {
        export::configure(config)
    }
    #[cfg(not(feature = "trace-export"))]
    {
        let _ = config;
        anyhow::bail!("trace export requires the trace-export feature")
    }
}

#[must_use = "skip export work when tracing has not been configured"]
pub fn enabled() -> bool {
    #[cfg(feature = "trace-export")]
    {
        export::enabled()
    }
    #[cfg(not(feature = "trace-export"))]
    {
        false
    }
}

/// Persist queued traces before a graceful client daemon shutdown.
pub fn flush() {
    #[cfg(feature = "trace-export")]
    export::flush();
}

pub fn submit(spans: Vec<LatencySpan>) {
    #[cfg(feature = "trace-export")]
    export::submit(spans);
    #[cfg(not(feature = "trace-export"))]
    drop(spans);
}

#[cfg(all(target_os = "linux", feature = "dist-client"))]
pub(crate) fn instance() -> Option<&'static str> {
    #[cfg(feature = "trace-export")]
    {
        export::instance()
    }
    #[cfg(not(feature = "trace-export"))]
    {
        None
    }
}

#[cfg(feature = "trace-export")]
mod export;
#[cfg(feature = "trace-export")]
mod spool;

const MAX_PREPARATION_DETAILS: usize = 64;

struct PreparationDetail {
    name: &'static str,
    tree: Option<[u8; 32]>,
    start: u64,
}

/// Records successive worker phases, including queue and publication waits.
/// The owned guard crosses queue handoffs; no thread-local scope is required.
pub struct PhaseTrace {
    root: LatencySpan,
    clock: std::time::Instant,
    phase: &'static str,
    phase_start: u64,
    spans: Vec<LatencySpan>,
    preparation: Option<PreparationDetail>,
    preparation_spans: Vec<LatencySpan>,
    omitted_preparation_spans: u64,
}

impl PhaseTrace {
    #[must_use = "retain across all worker queue handoffs"]
    pub fn new(
        parent: TraceContext,
        service: &'static str,
        name: &'static str,
        first_phase: &'static str,
        attributes: Vec<(&'static str, String)>,
    ) -> Self {
        let start = unix_nanos();
        let mut root = LatencySpan::child(parent, service, name, start, start);
        root.attributes = attributes;
        root.error = true;
        Self {
            root,
            clock: std::time::Instant::now(),
            phase: first_phase,
            phase_start: start,
            spans: Vec::new(),
            preparation: None,
            preparation_spans: Vec::new(),
            omitted_preparation_spans: 0,
        }
    }

    /// Parent for bounded detail spans within this worker job, independent of action identity.
    #[must_use = "use as the parent of nested worker measurements"]
    pub const fn context(&self) -> TraceContext {
        self.root.context
    }

    fn timestamp(&self) -> u64 {
        self.root.start.saturating_add(nanos(self.clock.elapsed()))
    }

    fn close_phase(&mut self, now: u64) {
        self.spans.push(LatencySpan::phase(
            self.root.context,
            self.root.service,
            self.phase,
            self.phase_start,
            now,
        ));
    }

    fn close_preparation_detail(&mut self, now: u64) {
        let Some(detail) = self.preparation.take() else {
            return;
        };
        let mut span = LatencySpan::child(
            self.root.context,
            self.root.service,
            detail.name,
            detail.start,
            now,
        );
        span.attributes
            .push(("sccache.span_kind", "interval".into()));
        if let Some(tree) = detail.tree {
            span.attributes.push((
                "sccache.input_tree",
                blake3::Hash::from_bytes(tree).to_hex().to_string(),
            ));
        }
        if self.preparation_spans.len() < MAX_PREPARATION_DETAILS {
            self.preparation_spans.push(span);
        } else if let Some(last) = self.preparation_spans.last_mut() {
            // Keep the first stages and the latest interval at the bound,
            // so a late cancellation can still identify its blocked operation.
            *last = span;
            self.omitted_preparation_spans = self.omitted_preparation_spans.saturating_add(1);
        }
    }

    /// Attribute preparation without changing the enclosing phase or
    /// queue accounting. Tree identities are trace attributes, not metric labels.
    pub fn preparation_detail(&mut self, name: &'static str, tree: Option<[u8; 32]>) {
        let now = self.timestamp();
        self.close_preparation_detail(now);
        self.preparation = Some(PreparationDetail {
            name,
            tree,
            start: now,
        });
    }

    pub fn phase(&mut self, phase: &'static str) {
        if self.phase != phase {
            let now = self.timestamp();
            self.close_preparation_detail(now);
            self.close_phase(now);
            self.phase = phase;
            self.phase_start = now;
        }
    }

    pub fn finish(mut self, failed: bool, outcome: &'static str) {
        self.root.error = failed;
        self.root
            .attributes
            .push(("sccache.outcome", outcome.to_owned()));
    }
}

impl Drop for PhaseTrace {
    fn drop(&mut self) {
        let now = self.timestamp();
        self.close_preparation_detail(now);
        self.close_phase(now);
        self.root.end = now;
        if self.omitted_preparation_spans != 0 {
            self.root.attributes.push((
                "sccache.omitted_preparation_intervals",
                self.omitted_preparation_spans.to_string(),
            ));
        }
        self.spans.append(&mut self.preparation_spans);
        self.spans.push(self.root.clone());
        submit(std::mem::take(&mut self.spans));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn worker_preparation_intervals_preserve_coarse_phase_and_latest_identity() {
        let mut trace = PhaseTrace::new(
            TraceContext::request("worker-preparation"),
            "sccache-worker",
            "worker_job",
            "prepare_sandbox",
            Vec::new(),
        );
        trace.preparation_detail("sandbox_view_wait", Some([1; 32]));
        trace.preparation_detail("sandbox_view_construct", Some([1; 32]));
        for _ in 2..MAX_PREPARATION_DETAILS {
            trace.preparation_detail("sandbox_writable_region", Some([2; 32]));
        }
        trace.preparation_detail("sandbox_view_wait", Some([3; 32]));
        trace.preparation_detail("sandbox_view_reuse", Some([3; 32]));
        assert_eq!(trace.phase, "prepare_sandbox");
        assert!(trace.spans.is_empty());
        trace.phase("compiler_process");
        assert_eq!(trace.spans.len(), 1);
        assert_eq!(trace.spans[0].name, "prepare_sandbox");
        assert_eq!(trace.preparation_spans.len(), MAX_PREPARATION_DETAILS);
        assert_eq!(trace.omitted_preparation_spans, 2);
        let last = trace
            .preparation_spans
            .last()
            .expect("latest interval retained");
        assert_eq!(last.name, "sandbox_view_reuse");
        assert!(
            last.attributes
                .iter()
                .any(|(key, value)| *key == "sccache.input_tree"
                    && *value == blake3::Hash::from_bytes([3; 32]).to_hex().to_string())
        );
        assert!(trace.preparation.is_none());
    }

    #[test]
    fn trace_identity_is_independent_of_cache_identity() {
        let first = TraceContext::request("request1");
        let second = TraceContext::request("request2");
        assert_ne!(first.trace_id, second.trace_id);
        assert!(first.valid());
        assert_eq!(first, TraceContext::request("request1"));
        let child = child_context(first);
        assert_eq!(first.trace_id, child.trace_id);
        assert_ne!(first.span_id, child.span_id);
    }
}
