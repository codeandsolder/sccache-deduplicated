//! Observable compile-request lifetimes. Heartbeats prove transport liveness;
//! only actual phase transitions reset the phase deadline.

use crate::{
    latency_trace::{LatencySpan, TraceContext, nanos, unix_nanos},
    protocol::{
        Compile, CompileFinished, CompileIdentity, NativeBuildSource, NativeCompileReport,
        NativeStage,
    },
};
use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeMap,
    future::Future,
    path::Path,
    sync::{
        Arc, Mutex, MutexGuard,
        atomic::{AtomicU64, Ordering},
    },
    time::Duration,
};

use tokio::time::Instant;
use tokio_util::sync::CancellationToken;

/// Separate budgets for preparation/publication and potentially long execution.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct CompileLimits {
    pub phase_timeout_secs: u64,
    pub execution_timeout_secs: u64,
}

impl Default for CompileLimits {
    fn default() -> Self {
        Self {
            phase_timeout_secs: 900,
            execution_timeout_secs: 3600,
        }
    }
}

impl CompileLimits {
    /// # Errors
    /// Returns an error for a zero phase deadline.
    pub fn validate(self) -> anyhow::Result<()> {
        anyhow::ensure!(
            self.phase_timeout_secs > 0 && self.execution_timeout_secs > 0,
            "compile request deadlines must be positive"
        );
        Ok(())
    }

    pub(super) const fn budget(self, phase: Phase) -> Duration {
        Duration::from_secs(match phase {
            Phase::HashInputs
            | Phase::RunDistributed
            | Phase::CompilerQuery
            | Phase::WaitForProducer
            | Phase::ExecutorAdmission => self.execution_timeout_secs,
            _ => self.phase_timeout_secs,
        })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Phase {
    DetectCompiler,
    ParseArguments,
    ResolveDistribution,
    HashInputs,
    CacheLookup,
    WaitForProducer,
    RestoreOutputs,
    PlanCompile,
    IdentifyToolchain,
    AllocateWorker,
    UploadToolchain,
    StageInputs,
    RunDistributed,
    CompilerQuery,
    PublishOutputs,
    PackResult,
    RecordResult,
    WriteCache,
    SendReply,
    PreparationAdmission,
    CompilerReturn,
    // Parent daemon phases; do not infer them from a child compiler trace.
    ExecutorAdmission,
    ExecutorStartup,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CompileOwner {
    Daemon,
    Namespace,
}

const MAX_TRACE_INTERVALS: usize = 128;

impl Phase {
    const fn trace_name(self) -> &'static str {
        match self {
            Self::DetectCompiler => "detect_compiler",
            Self::ParseArguments => "parse_arguments",
            Self::ResolveDistribution => "resolve_distribution",
            Self::HashInputs => "hash_inputs",
            Self::CacheLookup => "cache_lookup",
            Self::WaitForProducer => "wait_for_producer",
            Self::RestoreOutputs => "restore_outputs",
            Self::PlanCompile => "plan_compile",
            Self::IdentifyToolchain => "identify_toolchain",
            Self::AllocateWorker => "allocate_worker",
            Self::UploadToolchain => "upload_toolchain",
            Self::StageInputs => "stage_inputs",
            Self::RunDistributed => "run_distributed",
            Self::CompilerQuery => "compiler_query",
            Self::PublishOutputs => "publish_outputs",
            Self::PackResult => "pack_result",
            Self::RecordResult => "record_result",
            Self::WriteCache => "write_cache",
            Self::SendReply => "send_reply",
            Self::PreparationAdmission => "preparation_admission",
            Self::CompilerReturn => "compiler_return",
            Self::ExecutorAdmission => "executor_admission",
            Self::ExecutorStartup => "executor_startup",
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TraceOutcome {
    Hit,
    Miss,
    Local,
    Worker,
    Uncacheable,
    Success,
    Failed,
    Cancelled,
    Abandoned,
}

impl TraceOutcome {
    const fn name(self) -> &'static str {
        match self {
            Self::Hit => "hit",
            Self::Miss => "miss",
            Self::Local => "local",
            Self::Worker => "worker",
            Self::Uncacheable => "uncacheable",
            Self::Success => "success",
            Self::Failed => "failed",
            Self::Cancelled => "cancelled",
            Self::Abandoned => "abandoned",
        }
    }

    const fn error(self) -> bool {
        matches!(self, Self::Failed | Self::Cancelled | Self::Abandoned)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
struct Transition {
    phase: Phase,
    producer: Option<TraceContext>,
    offset: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub(crate) enum IntervalKind {
    JobserverWait,
    CompilerChild,
    InputHashBatch,
    MappedInputCapture,
    RetainedAuthorization,
    ToolchainCapture,
    ResultLocalStage,
    ResultComparison,
    ResultDownload,
    ResultFinalize,
    ResultInstall,
    RustDependencyDiscovery,
    RustCompilerClosure,
    CargoMetadataDiscovery,
    CargoMetadataProjection,
    RustDiscoveryCompiler,
    RustOutputDiscovery,
    RustDiscoveryParse,
    CCompilerIdentity,
    CPreprocessor,
    CInlineAssemblyScan,
    CSourceAnalysis,
    NativeLoaderSearch,
    CToolchainInventory,
    ToolchainDigestCapture,
    InstalledToolchainMemo,
    InstalledToolchainValidation,
    InstalledToolchainInventory,
    CPreprocessingMemo,
    CPreprocessingMemoDecode,
    CPreprocessingMemoValidate,
    PlannedDepInfoDelivery,
    NativeActionClose,
}

impl IntervalKind {
    const fn name(self) -> &'static str {
        match self {
            Self::JobserverWait => "jobserver_wait",
            Self::CompilerChild => "compiler_child",
            Self::InputHashBatch => "input_hash_batch",
            Self::MappedInputCapture => "mapped_input_capture",
            Self::RetainedAuthorization => "retained_authorization",
            Self::ToolchainCapture => "toolchain_capture",
            Self::ResultLocalStage => "result_local_stage",
            Self::ResultComparison => "result_comparison",
            Self::ResultDownload => "result_download",
            Self::ResultFinalize => "result_finalize",
            Self::ResultInstall => "result_install",
            Self::PlannedDepInfoDelivery => "planned_dep_info_delivery",
            Self::NativeActionClose => "native_action_close",
            Self::RustDependencyDiscovery => "rust_dependency_discovery",
            Self::RustCompilerClosure => "rust_compiler_closure",
            Self::CargoMetadataDiscovery => "cargo_metadata_discovery",
            Self::CargoMetadataProjection => "cargo_metadata_projection",
            Self::RustDiscoveryCompiler => "rust_discovery_compiler",
            Self::RustOutputDiscovery => "rust_output_discovery",
            Self::RustDiscoveryParse => "rust_discovery_parse",
            Self::CCompilerIdentity => "c_compiler_identity",
            Self::CPreprocessor => "c_preprocessor",
            Self::CPreprocessingMemo => "c_preprocessing_memo",
            Self::CPreprocessingMemoDecode => "c_preprocessing_memo_decode",
            Self::CPreprocessingMemoValidate => "c_preprocessing_memo_validate",
            Self::CInlineAssemblyScan => "c_inline_assembly_scan",
            Self::CSourceAnalysis => "c_source_analysis",
            Self::NativeLoaderSearch => "native_loader_search",
            Self::CToolchainInventory => "c_toolchain_inventory",
            Self::ToolchainDigestCapture => "toolchain_digest_capture",
            Self::InstalledToolchainMemo => "installed_toolchain_memo",
            Self::InstalledToolchainValidation => "installed_toolchain_validation",
            Self::InstalledToolchainInventory => "installed_toolchain_inventory",
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
struct Interval {
    kind: IntervalKind,
    start: u64,
    end: u64,
}

/// Independent digests of the exact bytes fed to each key field. Retained
/// in executor observations because namespace children do not export OTLP.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
struct KeyEvidence {
    kind: String,
    digest: String,
    fields: Vec<(String, String)>,
    offset: u64,
}

impl KeyEvidence {
    fn valid(&self, elapsed: u64) -> bool {
        let digest =
            |value: &str| value.len() == 64 && value.bytes().all(|b| b.is_ascii_hexdigit());
        self.kind.len() <= 64
            && self.kind.is_ascii()
            && digest(&self.digest)
            && self.offset <= elapsed
            && self.fields.len() <= 512
            && self
                .fields
                .iter()
                .all(|(name, value)| name.len() <= 256 && name.is_ascii() && digest(value))
    }
}

const MAX_NATIVE_STAGES: usize = 8;
const MAX_KEY_EVIDENCE: usize = 8;
// Initial and verified execution identities may differ for each native stage.
const MAX_NATIVE_EVIDENCE: usize = MAX_NATIVE_STAGES * 2;
pub(crate) const NATIVE_ARGUMENT_EVIDENCE_KIND: &str = "native-command-arguments-v1";
pub(crate) const NATIVE_CLOSURE_EVIDENCE_KIND: &str = "native-runtime-closure-v1";

#[derive(Clone, Copy, PartialEq, Eq)]
enum EvidenceRole {
    Frontend,
    NativeAction,
    NativeArguments,
    NativeClosure,
}

impl EvidenceRole {
    const ALL: [Self; 4] = [
        Self::Frontend,
        Self::NativeAction,
        Self::NativeArguments,
        Self::NativeClosure,
    ];

    fn of(kind: &str) -> Self {
        match kind {
            NATIVE_ARGUMENT_EVIDENCE_KIND => Self::NativeArguments,
            NATIVE_CLOSURE_EVIDENCE_KIND => Self::NativeClosure,
            crate::build_runtime::EXECUTION_SCHEMA | crate::build_runtime::COMPILER_SCHEMA => {
                Self::NativeAction
            }
            _ => Self::Frontend,
        }
    }

    const fn limit(self) -> usize {
        match self {
            Self::Frontend => MAX_KEY_EVIDENCE,
            Self::NativeAction | Self::NativeArguments => MAX_NATIVE_EVIDENCE,
            // Only the approved final closure is emitted for a stage.
            Self::NativeClosure => MAX_NATIVE_STAGES,
        }
    }
}

const MAX_WORKER_NAMES: usize = 128;

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
struct CompilerDetails {
    version: String,
    host: String,
    target: String,
}

impl CompilerDetails {
    fn valid(&self) -> bool {
        [&self.version, &self.host, &self.target]
            .iter()
            .all(|value| value.len() <= 1024 && !value.contains('\0'))
    }

    fn append_attributes(&self, attributes: &mut Vec<(&'static str, String)>) {
        for (prefix, key) in [
            ("release: ", "sccache.compiler.release"),
            ("commit-hash: ", "sccache.compiler.commit"),
            ("LLVM version: ", "sccache.compiler.llvm"),
        ] {
            if let Some(value) = self
                .version
                .lines()
                .find_map(|line| line.strip_prefix(prefix))
            {
                attributes.push((key, value.to_owned()));
            }
        }
        let version = self.version.lines().next().unwrap_or_default();
        if !version.is_empty() {
            attributes.push(("sccache.compiler.version", version.to_owned()));
        }
        for (key, value) in [
            ("sccache.compiler.host", &self.host),
            ("sccache.compiler.target", &self.target),
        ] {
            if !value.is_empty() {
                attributes.push((key, value.clone()));
            }
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
struct StageEvidence {
    report: NativeCompileReport,
    end: u64,
}

impl StageEvidence {
    fn append_span(
        self,
        parent: TraceContext,
        origin: u64,
        start: u64,
        end: u64,
        spans: &mut Vec<LatencySpan>,
        worker_names: &BTreeMap<crate::build_runtime::PeerId, String>,
    ) {
        use crate::build_runtime::ActionMode;
        let report = self.report;
        let until = origin.saturating_add(self.end).clamp(start, end);
        let from = origin
            .saturating_add(self.end.saturating_sub(nanos(report.duration)))
            .clamp(start, until);
        let mut span = LatencySpan::child(parent, "sccache-client", "native_stage", from, until);
        let stage = match report.stage {
            NativeStage::Compile => "compile",
            NativeStage::Codegen => "codegen",
            NativeStage::Link => "link",
            NativeStage::Command => "command",
        };
        let mode = match report.mode {
            ActionMode::Reuse => "reuse",
            ActionMode::Refresh => "refresh",
        };
        let outcome = match report.source {
            NativeBuildSource::Hit => "hit",
            NativeBuildSource::Static => "static",
            NativeBuildSource::Worker(peer) => {
                span.attributes
                    .push(("sccache.worker_id", peer.to_string()));
                span.attributes.push((
                    "sccache.worker",
                    worker_names
                        .get(&peer)
                        .map_or("unknown", String::as_str)
                        .to_owned(),
                ));
                "worker"
            }
        };
        span.attributes.extend([
            ("sccache.span_kind", "interval".into()),
            (
                "sccache.action_key",
                blake3::Hash::from_bytes(report.key.0).to_hex().to_string(),
            ),
            ("sccache.stage", stage.into()),
            ("sccache.mode", mode.into()),
            ("sccache.outcome", outcome.into()),
        ]);
        span.error = !report.successful;
        spans.push(span);
    }
}

/// Complete, bounded history from the process that owns the compilation.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct TraceHistory {
    start: u64,
    elapsed: u64,
    transitions: Vec<Transition>,
    intervals: Vec<Interval>,
    omitted_transitions: u64,
    omitted_intervals: u64,
    outcome: Option<TraceOutcome>,
    action: Option<crate::build_runtime::ActionKey>,
    key_evidence: Vec<KeyEvidence>,
    native_stages: Vec<StageEvidence>,
    worker_names: BTreeMap<crate::build_runtime::PeerId, String>,
    compiler_details: Option<CompilerDetails>,
    compiler_libraries: Vec<(String, String)>,
}

impl TraceHistory {
    pub(crate) fn new() -> Self {
        Self {
            start: unix_nanos(),
            elapsed: 0,
            transitions: vec![Transition {
                phase: Phase::DetectCompiler,
                producer: None,
                offset: 0,
            }],
            intervals: Vec::new(),
            omitted_transitions: 0,
            omitted_intervals: 0,
            outcome: None,
            action: None,
            key_evidence: Vec::new(),
            native_stages: Vec::new(),
            worker_names: BTreeMap::new(),
            compiler_details: None,
            compiler_libraries: Vec::new(),
        }
    }

    fn transition(&mut self, phase: Phase, producer: Option<TraceContext>, offset: u64) {
        if self.transitions.len() < MAX_TRACE_INTERVALS {
            self.transitions.push(Transition {
                phase,
                producer,
                offset,
            });
        } else {
            self.omitted_transitions = self.omitted_transitions.saturating_add(1);
        }
    }

    fn interval(&mut self, kind: IntervalKind, start: u64, end: u64) {
        if self.intervals.len() < MAX_TRACE_INTERVALS {
            self.intervals.push(Interval { kind, start, end });
        } else {
            self.omitted_intervals = self.omitted_intervals.saturating_add(1);
        }
    }

    fn valid(&self) -> bool {
        self.transitions.len() <= MAX_TRACE_INTERVALS
            && self.intervals.len() <= MAX_TRACE_INTERVALS
            && self.worker_names.len() <= MAX_WORKER_NAMES
            && self
                .worker_names
                .values()
                .all(|name| crate::util::validate_worker_name(name).is_ok())
            && self
                .compiler_details
                .as_ref()
                .is_none_or(CompilerDetails::valid)
            && self.compiler_libraries.len() <= 128
            && self.compiler_libraries.iter().all(|(name, digest)| {
                name.len() <= 253
                    && !name.chars().any(char::is_control)
                    && digest.len() == 64
                    && digest.bytes().all(|b| b.is_ascii_hexdigit())
            })
            && self.native_stages.len() <= MAX_NATIVE_STAGES
            && self
                .native_stages
                .iter()
                .all(|stage| stage.end <= self.elapsed && nanos(stage.report.duration) <= stage.end)
            && self
                .native_stages
                .windows(2)
                .all(|pair| pair[0].end <= pair[1].end)
            && EvidenceRole::ALL.into_iter().all(|role| {
                self.key_evidence
                    .iter()
                    .filter(|e| EvidenceRole::of(&e.kind) == role)
                    .count()
                    <= role.limit()
            })
            && self
                .key_evidence
                .iter()
                .all(|evidence| evidence.valid(self.elapsed))
            && self
                .transitions
                .first()
                .is_some_and(|first| first.offset == 0)
            && self.transitions.iter().all(|transition| {
                transition.producer.is_none_or(|producer| {
                    transition.phase == Phase::WaitForProducer && producer.valid()
                })
            })
            && self
                .transitions
                .windows(2)
                .all(|pair| pair[0].offset <= pair[1].offset)
            && self
                .transitions
                .last()
                .is_some_and(|last| last.offset <= self.elapsed)
            && self
                .intervals
                .iter()
                .all(|interval| (interval.start..=self.elapsed).contains(&interval.end))
    }

    fn append_spans(
        &self,
        parent: TraceContext,
        start: u64,
        end: u64,
        spans: &mut Vec<LatencySpan>,
    ) {
        let boundary = self.start.saturating_add(self.elapsed).min(end);
        for (index, transition) in self.transitions.iter().enumerate() {
            let from = self
                .start
                .saturating_add(transition.offset)
                .clamp(start, end);
            let until = self
                .transitions
                .get(index + 1)
                .map_or(boundary, |next| self.start.saturating_add(next.offset))
                .clamp(from, end);
            // Once the history is truncated the final transition has an
            // unknown end; never attribute the omitted tail to that phase.
            if index + 1 == self.transitions.len() && self.omitted_transitions != 0 {
                break;
            }
            let mut span = LatencySpan::phase(
                parent,
                "sccache-client",
                transition.phase.trace_name(),
                from,
                until,
            );
            if let Some(producer) = transition.producer {
                span.links.push(producer);
                span.attributes
                    .push(("sccache.producer_trace_id", producer.hex_id()));
            }
            spans.push(span);
        }
        for interval in &self.intervals {
            let from = self.start.saturating_add(interval.start).clamp(start, end);
            let until = self.start.saturating_add(interval.end).clamp(from, end);
            let mut span =
                LatencySpan::child(parent, "sccache-client", interval.kind.name(), from, until);
            span.attributes
                .push(("sccache.span_kind", "interval".into()));
            spans.push(span);
        }
        for stage in &self.native_stages {
            stage.append_span(parent, self.start, start, end, spans, &self.worker_names);
            if let Some(details) = &self.compiler_details
                && let Some(span) = spans.last_mut()
            {
                details.append_attributes(&mut span.attributes);
            }
        }
        for evidence in &self.key_evidence {
            let at = self.start.saturating_add(evidence.offset).clamp(start, end);
            let mut span = LatencySpan::child(
                parent,
                "sccache-client",
                "cache_key_components",
                at.saturating_sub(1).max(start),
                at,
            );
            span.attributes
                .push(("sccache.key.kind", evidence.kind.clone()));
            span.attributes
                .push(("sccache.key.digest", evidence.digest.clone()));
            if let Some(details) = &self.compiler_details {
                details.append_attributes(&mut span.attributes);
            }
            if !self.compiler_libraries.is_empty()
                && let Ok(libraries) = serde_json::to_string(&self.compiler_libraries)
            {
                span.attributes
                    .push(("sccache.compiler.libraries", libraries));
            }
            if let Ok(fields) = serde_json::to_string(&evidence.fields) {
                span.attributes.push(("sccache.key.components", fields));
            }
            spans.push(span);
        }
    }
}

/// Snapshot of one request, using monotonic elapsed time instead of wall time.
/// No command arguments or environment variables are exposed.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CompileActivity {
    pub id: String,
    pub client_pid: u32,
    pub owner: CompileOwner,
    pub output: Option<String>,
    pub compiler: String,
    pub cwd: String,
    pub phase: Phase,
    pub phase_sequence: u64,
    /// Age of last caller observation (namespace requests only).
    pub observation_age_ms: Option<u64>,
    pub cancellation_requested: bool,
    pub elapsed_ms: u64,
    pub phase_age_ms: u64,
    pub waiting_for_jobserver: usize,
    pub compiler_children: usize,
    pub distributed_job: Option<u64>,
    pub worker: Option<String>,
    pub worker_id: Option<crate::build_runtime::PeerId>,
    pub trace: TraceHistory,
}

// Terminal data comes from the actual response delivered by the executor.
// Namespace-owned requests transfer only the bounded terminal evidence in
// their final observation, never the entire diagnostic stream.
const DIAGNOSTIC_LIMIT: usize = 4096;

fn diagnostic_excerpt(bytes: &[u8]) -> String {
    fn clean(bytes: &[u8]) -> String {
        String::from_utf8_lossy(&strip_ansi_escapes::strip(bytes))
            .chars()
            .filter(|c| !c.is_control() || matches!(c, '\n' | '\r' | '\t'))
            .collect()
    }
    const OMITTED: &str = "\n[diagnostic truncated]\n";
    // Bound processing as well as export size, including invalid UTF-8.
    if bytes.len() <= DIAGNOSTIC_LIMIT {
        let text = clean(bytes);
        if text.len() <= DIAGNOSTIC_LIMIT {
            return text;
        }
    }
    let half = (DIAGNOSTIC_LIMIT - OMITTED.len()) / 2;
    let first = clean(&bytes[..bytes.len().min(half)]);
    let last = clean(&bytes[bytes.len().saturating_sub(half)..]);
    format!(
        "{}{OMITTED}{}",
        &first[..first.floor_char_boundary(half.min(first.len()))],
        &last[last.ceil_char_boundary(last.len().saturating_sub(half))..],
    )
}

/// Bounded failure evidence sent once on the final observation frame.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TerminalEvidence {
    exit_code: Option<i32>,
    signal: Option<i32>,
    diagnostic: String,
    abort_reason: String,
}

impl TerminalEvidence {
    fn valid(&self) -> bool {
        [&self.diagnostic, &self.abort_reason].iter().all(|text| {
            text.len() <= DIAGNOSTIC_LIMIT
                && text
                    .chars()
                    .all(|c| !c.is_control() || matches!(c, '\n' | '\r' | '\t'))
        })
    }

    fn append_attributes(&self, attributes: &mut Vec<(&'static str, String)>) {
        if let Some(code) = self.exit_code {
            attributes.push(("sccache.exit_code", code.to_string()));
        }
        if let Some(signal) = self.signal {
            attributes.push(("sccache.signal", signal.to_string()));
        }
        for (key, value) in [
            ("sccache.diagnostic", &self.diagnostic),
            ("sccache.abort_reason", &self.abort_reason),
        ] {
            if !value.is_empty() {
                attributes.push((key, value.clone()));
            }
        }
    }
}

struct State {
    sequence: u64,
    observed: Option<Instant>,
    output: Option<String>,
    phase: Phase,
    producer: Option<TraceContext>,
    changed: Instant,
    waiting_for_jobserver: usize,
    compiler_children: usize,
    distributed_job: Option<u64>,
    worker: Option<String>,
    worker_id: Option<crate::build_runtime::PeerId>,
    history: TraceHistory,
    remote_history: Option<TraceHistory>,
    // A private executor has its own phase numbering, starting at zero.
    executor_sequence_base: Option<u64>,
    terminal: TerminalEvidence,
}

pub(crate) struct Activity {
    id: String,
    client_pid: u32,
    owner: CompileOwner,
    compiler: String,
    cwd: String,
    started: Instant,
    pub(super) cancellation: CancellationToken,
    state: Mutex<State>,
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

fn millis(duration: Duration) -> u64 {
    u64::try_from(duration.as_millis()).unwrap_or(u64::MAX)
}

impl Activity {
    pub(crate) fn new(id: String, identity: &CompileIdentity, owner: CompileOwner) -> Self {
        let now = Instant::now();
        Self {
            id,
            client_pid: identity.client_pid,
            owner,
            compiler: Path::new(&identity.exe)
                .file_name()
                .unwrap_or(identity.exe.as_os_str())
                .to_string_lossy()
                .into_owned(),
            cwd: identity.cwd.to_string_lossy().into_owned(),
            started: now,
            cancellation: CancellationToken::new(),
            state: Mutex::new(State {
                sequence: 0,
                observed: None,
                output: None,
                phase: Phase::DetectCompiler,
                producer: None,
                changed: now,
                waiting_for_jobserver: 0,
                compiler_children: 0,
                distributed_job: None,
                worker: None,
                worker_id: None,
                history: TraceHistory::new(),
                remote_history: None,
                executor_sequence_base: None,
                terminal: TerminalEvidence::default(),
            }),
        }
    }

    pub(super) fn phase(&self, phase: Phase) {
        self.phase_with_producer(phase, None);
    }

    fn phase_with_producer(&self, phase: Phase, producer: Option<TraceContext>) {
        let mut state = lock(&self.state);
        if state.phase != phase || state.producer != producer {
            state.phase = phase;
            state.producer = producer;
            state.sequence = state.sequence.saturating_add(1);
            state.changed = Instant::now();
            let offset = nanos(state.changed.duration_since(self.started));
            state.history.transition(phase, producer, offset);
        }
    }

    pub(crate) fn snapshot(&self) -> CompileActivity {
        let state = lock(&self.state);
        let now = Instant::now();
        let mut history = state
            .remote_history
            .clone()
            .unwrap_or_else(|| state.history.clone());
        if state.remote_history.is_none() {
            history.elapsed = nanos(now.duration_since(self.started));
        }
        CompileActivity {
            id: self.id.clone(),
            client_pid: self.client_pid,
            owner: self.owner,
            output: state.output.clone(),
            compiler: self.compiler.clone(),
            cwd: self.cwd.clone(),
            phase: state.phase,
            phase_sequence: state.sequence,
            observation_age_ms: state
                .observed
                .map(|received| millis(now.duration_since(received))),
            cancellation_requested: self.cancellation.is_cancelled(),
            elapsed_ms: millis(now.duration_since(self.started)),
            phase_age_ms: millis(now.duration_since(state.changed)),
            waiting_for_jobserver: state.waiting_for_jobserver,
            compiler_children: state.compiler_children,
            distributed_job: state.distributed_job,
            worker: state.worker.clone(),
            worker_id: state.worker_id,
            trace: history,
        }
    }

    // The caller supplies monotonic elapsed phase time, not an absolute
    // clock value. Repeated observations of a phase can never renew it.
    pub(super) fn observe(&self, sample: CompileActivity) -> Result<()> {
        ensure!(
            self.owner == CompileOwner::Namespace,
            "not a namespace activity"
        );
        self.apply_observation(sample)
    }

    pub(super) fn observe_finished(
        &self,
        sample: CompileActivity,
        terminal: TerminalEvidence,
    ) -> Result<()> {
        ensure!(
            terminal.valid()
                && (terminal == TerminalEvidence::default()
                    || sample.trace.outcome.is_some_and(TraceOutcome::error)),
            "invalid terminal observation"
        );
        self.observe(sample)?;
        lock(&self.state).terminal = terminal;
        Ok(())
    }

    pub(crate) fn terminal(&self) -> TerminalEvidence {
        lock(&self.state).terminal.clone()
    }

    pub(crate) fn failed(&self, reason: &str) {
        let mut state = lock(&self.state);
        state.history.outcome = Some(TraceOutcome::Failed);
        state.terminal.abort_reason = diagnostic_excerpt(reason.as_bytes());
    }

    // Only the private, daemon-spawned executor pipe calls this. The public
    // observation RPC remains restricted to namespace-owned compilation.
    #[cfg(any(target_os = "linux", test))]
    pub(super) fn observe_executor(&self, sample: CompileActivity) -> Result<()> {
        ensure!(self.owner == CompileOwner::Daemon, "not a daemon activity");
        self.apply_observation(sample)
    }

    fn apply_observation(&self, sample: CompileActivity) -> Result<()> {
        ensure!(
            sample.owner == self.owner
                && sample.id == self.id
                && sample.client_pid == self.client_pid
                && sample.compiler == self.compiler
                && sample.cwd == self.cwd,
            "compile observation identity mismatch"
        );
        ensure!(sample.trace.valid(), "invalid compile trace history");
        // Parent executor phases belong to the daemon, never to an
        // externally observed caller or the private compiler child.
        let parent_phase =
            |phase| matches!(phase, Phase::ExecutorAdmission | Phase::ExecutorStartup);
        ensure!(
            !parent_phase(sample.phase)
                && sample
                    .trace
                    .transitions
                    .iter()
                    .all(|transition| !parent_phase(transition.phase)),
            "unexpected parent executor phase in compile observation"
        );
        let now = Instant::now();
        let age = Duration::from_millis(sample.phase_age_ms).min(now.duration_since(self.started));
        let changed = now - age;
        let mut state = lock(&self.state);
        if let Some(previous) = &state.remote_history {
            ensure!(
                sample.trace.start == previous.start
                    && sample.trace.elapsed >= previous.elapsed
                    && sample.trace.transitions.starts_with(&previous.transitions)
                    && sample.trace.intervals.starts_with(&previous.intervals)
                    && previous.worker_names.iter().all(|(peer, name)| sample
                        .trace
                        .worker_names
                        .get(peer)
                        == Some(name))
                    && previous
                        .compiler_details
                        .as_ref()
                        .is_none_or(
                            |details| sample.trace.compiler_details.as_ref() == Some(details)
                        )
                    && (previous.compiler_libraries.is_empty()
                        || sample.trace.compiler_libraries == previous.compiler_libraries)
                    && sample
                        .trace
                        .native_stages
                        .starts_with(&previous.native_stages)
                    && sample
                        .trace
                        .key_evidence
                        .starts_with(&previous.key_evidence),
                "inconsistent remote trace history"
            );
        }
        // The daemon may already have published admission and startup phases.
        // Rebase the first authenticated executor observation once; preserve
        // monotonic child sequence validation on all following observations.
        let executor_sequence_base = if self.owner == CompileOwner::Daemon
            && state.phase == Phase::ExecutorStartup
            && state.remote_history.is_none()
        {
            Some(
                state
                    .sequence
                    .checked_add(1)
                    .context("executor phase sequence overflow")?,
            )
        } else {
            state.executor_sequence_base
        };
        let sequence = sample
            .phase_sequence
            .checked_add(executor_sequence_base.unwrap_or(0))
            .context("executor phase sequence overflow")?;
        match sequence.cmp(&state.sequence) {
            std::cmp::Ordering::Less => anyhow::bail!("out-of-order namespace compile observation"),
            std::cmp::Ordering::Equal => {
                ensure!(
                    sample.phase == state.phase,
                    "inconsistent namespace phase sequence"
                );
                state.changed = state.changed.min(changed);
            }
            std::cmp::Ordering::Greater => {
                state.sequence = sequence;
                state.phase = sample.phase;
                state.changed = changed;
            }
        }
        state.executor_sequence_base = executor_sequence_base;
        state.observed = Some(now);
        state.output = sample.output;
        state.waiting_for_jobserver = sample.waiting_for_jobserver;
        state.compiler_children = sample.compiler_children;
        state.distributed_job = sample.distributed_job;
        state.worker = sample.worker;
        state.worker_id = sample.worker_id;
        state.remote_history = Some(sample.trace);
        drop(state);
        Ok(())
    }

    pub(crate) fn outcome(&self, outcome: TraceOutcome) {
        lock(&self.state).history.outcome = Some(outcome);
    }

    pub(super) fn aborted(&self, reason: &str) {
        let mut state = lock(&self.state);
        state.history.outcome = Some(TraceOutcome::Abandoned);
        state.terminal.abort_reason = diagnostic_excerpt(reason.as_bytes());
    }

    pub(super) fn finished(&self, result: &CompileFinished) {
        self.finished_status(
            &result.native,
            result.retcode,
            result.signal,
            &result.stderr,
        );
    }

    fn finished_status(
        &self,
        native: &[NativeCompileReport],
        retcode: Option<i32>,
        signal: Option<i32>,
        stderr: &[u8],
    ) {
        let mut state = lock(&self.state);
        if let Some(report) = native.last() {
            state.history.action = Some(report.key);
            state.history.outcome = Some(
                if state.distributed_job.is_some()
                    || native
                        .iter()
                        .any(|report| matches!(report.source, NativeBuildSource::Worker(_)))
                {
                    TraceOutcome::Worker
                } else {
                    TraceOutcome::Hit
                },
            );
        }
        if retcode != Some(0) || signal.is_some() {
            state.history.outcome = Some(TraceOutcome::Failed);
            state.terminal.exit_code = retcode;
            state.terminal.signal = signal;
            state.terminal.diagnostic = diagnostic_excerpt(stderr);
        } else if state.history.outcome.is_none()
            && state
                .remote_history
                .as_ref()
                .and_then(|history| history.outcome)
                .is_none()
        {
            state.history.outcome = Some(TraceOutcome::Success);
        }
    }

    fn export(&self) {
        if !crate::latency_trace::enabled() {
            return;
        }
        let state = lock(&self.state);
        let mut history = state.history.clone();
        history.elapsed = nanos(self.started.elapsed());
        let context = TraceContext::request(&self.id);
        let start = history.start;
        let end = start.saturating_add(history.elapsed);
        let remote = state.remote_history.clone();
        let outcome = if self.cancellation.is_cancelled() {
            TraceOutcome::Cancelled
        } else {
            history
                .outcome
                .or_else(|| remote.as_ref().and_then(|history| history.outcome))
                .unwrap_or(TraceOutcome::Abandoned)
        };
        let mut attributes = vec![
            ("sccache.request_id", self.id.clone()),
            ("sccache.compiler", self.compiler.clone()),
            ("sccache.outcome", outcome.name().into()),
        ];
        state.terminal.append_attributes(&mut attributes);
        if let Some(details) = history.compiler_details.as_ref().or_else(|| {
            remote
                .as_ref()
                .and_then(|history| history.compiler_details.as_ref())
        }) {
            details.append_attributes(&mut attributes);
        }
        if let Some(output) = &state.output {
            attributes.push(("sccache.output", output.clone()));
        }
        if let Some(worker) = &state.worker {
            attributes.push(("sccache.worker", worker.clone()));
        }
        if let Some(worker_id) = state.worker_id {
            attributes.push(("sccache.worker_id", worker_id.to_string()));
        }
        if let Some(job) = state.distributed_job {
            attributes.push(("sccache.job_id", job.to_string()));
        }
        if let Some(action) = history
            .action
            .or_else(|| remote.as_ref().and_then(|history| history.action))
        {
            attributes.push((
                "sccache.action_key",
                blake3::Hash::from_bytes(action.0).to_hex().to_string(),
            ));
        }
        let output = state.output.clone();
        drop(state);
        let omitted = history
            .omitted_transitions
            .saturating_add(history.omitted_intervals)
            .saturating_add(remote.as_ref().map_or(0, |history| {
                history
                    .omitted_transitions
                    .saturating_add(history.omitted_intervals)
            }));
        if omitted != 0 {
            attributes.push(("sccache.omitted_intervals", omitted.to_string()));
        }
        let mut spans = vec![LatencySpan {
            context,
            parent: None,
            links: Vec::new(),
            service: "sccache-client",
            name: "compile",
            start,
            end,
            attributes,
            error: outcome.error(),
        }];
        append_request_spans(&history, remote.as_ref(), context, start, end, &mut spans);
        for span in spans.iter_mut().filter(|span| span.name == "native_stage") {
            span.attributes
                .push(("sccache.compiler", self.compiler.clone()));
            if let Some(output) = &output {
                span.attributes.push(("sccache.output", output.clone()));
            }
        }
        crate::latency_trace::submit(spans);
    }
}

fn append_request_spans(
    history: &TraceHistory,
    remote: Option<&TraceHistory>,
    context: TraceContext,
    start: u64,
    end: u64,
    spans: &mut Vec<LatencySpan>,
) {
    if let Some(remote) = remote {
        let child_start = remote.start.clamp(start, end);
        let child_end = remote
            .start
            .saturating_add(remote.elapsed)
            .clamp(child_start, end);
        let mut cursor = start;
        // The parent's only pre-child wait is executor admission, not
        // process startup or a physical compiler permit. Keep them separate.
        for interval in history
            .intervals
            .iter()
            .filter(|i| i.kind == IntervalKind::JobserverWait)
        {
            let from = history
                .start
                .saturating_add(interval.start)
                .clamp(cursor, child_start);
            let until = history
                .start
                .saturating_add(interval.end)
                .clamp(from, child_start);
            for (name, left, right) in [
                ("executor_startup", cursor, from),
                ("executor_admission", from, until),
            ] {
                if right > left {
                    spans.push(LatencySpan::phase(
                        context,
                        "sccache-client",
                        name,
                        left,
                        right,
                    ));
                }
            }
            cursor = until;
        }
        if child_start > cursor {
            spans.push(LatencySpan::phase(
                context,
                "sccache-client",
                "executor_startup",
                cursor,
                child_start,
            ));
        }
        remote.append_spans(context, child_start, child_end, spans);
        // Only local transitions after the child returns are real local
        // work. The initial local DetectCompiler phase is an observer.
        if let Some(transition) = history
            .transitions
            .iter()
            .find(|transition| start.saturating_add(transition.offset) >= child_end)
        {
            let after = start.saturating_add(transition.offset).min(end);
            if after > child_end {
                spans.push(LatencySpan::phase(
                    context,
                    "sccache-client",
                    "executor_return",
                    child_end,
                    after,
                ));
            }
            history.append_spans(context, after, end, spans);
            spans.retain(|span| span.parent.is_none() || span.end > span.start);
        } else if end > child_end {
            spans.push(LatencySpan::phase(
                context,
                "sccache-client",
                "executor_return",
                child_end,
                end,
            ));
        }
    } else {
        history.append_spans(context, start, end, spans);
    }
}

impl CompileActivity {
    pub(super) fn deadline_error(&self, limits: CompileLimits) -> Option<String> {
        let snapshot = self;
        if snapshot.cancellation_requested {
            Some(format!(
                "compile request {} cancellation requested during {:?}; outcome unknown",
                snapshot.id, snapshot.phase
            ))
        } else if snapshot.phase == Phase::ExecutorAdmission
            && Duration::from_millis(snapshot.elapsed_ms) >= limits.budget(snapshot.phase)
        {
            Some(format!(
                "compile request {} exceeded its ExecutorAdmission deadline after {} ms; outcome unknown",
                snapshot.id, snapshot.elapsed_ms
            ))
        } else if Duration::from_millis(snapshot.phase_age_ms) >= limits.budget(snapshot.phase) {
            Some(format!(
                "compile request {} exceeded its {:?} phase deadline after {} ms; outcome unknown",
                snapshot.id, snapshot.phase, snapshot.phase_age_ms
            ))
        } else {
            None
        }
    }
}

pub(super) struct Registry {
    generation: u64,
    next: AtomicU64,
    active: Mutex<BTreeMap<String, Arc<Activity>>>,
}

impl Default for Registry {
    fn default() -> Self {
        Self {
            generation: rand::random(),
            next: AtomicU64::default(),
            active: Mutex::default(),
        }
    }
}

impl Registry {
    pub(super) fn begin(&self, compile: &Compile) -> Registration<'_> {
        self.register(&CompileIdentity::from(compile), CompileOwner::Daemon)
    }

    pub(super) fn register(
        &self,
        identity: &CompileIdentity,
        owner: CompileOwner,
    ) -> Registration<'_> {
        let sequence = self.next.fetch_add(1, Ordering::Relaxed);
        let id = format!("{:016x}-{sequence:x}", self.generation);
        let activity = Arc::new(Activity::new(id.clone(), identity, owner));
        lock(&self.active).insert(id, Arc::clone(&activity));
        Registration {
            registry: self,
            activity,
        }
    }

    pub(super) fn cancel(&self, id: &str) -> bool {
        let activity = lock(&self.active).get(id).cloned();
        activity.is_some_and(|activity| {
            activity.cancellation.cancel();
            true
        })
    }

    #[cfg(all(target_os = "linux", feature = "dist-client"))]
    fn live_snapshot(&self, instance: &str) -> crate::build_runtime::wire::LiveTraceBatch {
        use crate::build_runtime::wire::{LiveTraceBatch, LiveTraceRequest, MAX_LIVE_TRACE_ROWS};
        fn bounded_label(value: &str) -> String {
            value
                .chars()
                .filter(|ch| !ch.is_control())
                .scan(0, |bytes, ch| {
                    *bytes += ch.len_utf8();
                    (*bytes <= 256).then_some(ch)
                })
                .collect()
        }
        let mut selected = lock(&self.active).values().cloned().collect::<Vec<_>>();
        let active = u64::try_from(selected.len()).unwrap_or(u64::MAX);
        selected.sort_unstable_by_key(|activity| activity.started);
        selected.truncate(MAX_LIVE_TRACE_ROWS);
        let requests = selected
            .iter()
            .map(|activity| {
                let state = lock(&activity.state);
                let now = Instant::now();
                let producer = state
                    .remote_history
                    .as_ref()
                    .and_then(|history| history.transitions.last())
                    .filter(|transition| transition.phase == state.phase)
                    .and_then(|transition| transition.producer)
                    .or(state.producer);
                LiveTraceRequest {
                    trace: TraceContext::request(&activity.id),
                    compiler: bounded_label(&activity.compiler),
                    output: bounded_label(state.output.as_deref().unwrap_or_default()),
                    phase: state.phase.trace_name().into(),
                    elapsed_ms: millis(now.duration_since(activity.started)),
                    phase_age_ms: millis(now.duration_since(state.changed)),
                    worker: bounded_label(state.worker.as_deref().unwrap_or_default()),
                    job: state.distributed_job,
                    producer,
                }
            })
            .collect();
        LiveTraceBatch {
            generation: self.generation,
            instance: instance.to_owned(),
            active,
            requests,
        }
    }

    #[cfg(all(target_os = "linux", feature = "dist-client"))]
    pub(super) async fn report_live(
        self: Arc<Self>,
        client: Arc<crate::compiler::NativeCompilerClient>,
        instance: &'static str,
    ) {
        let mut ticker = tokio::time::interval(Duration::from_secs(2));
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        let mut active = false;
        loop {
            ticker.tick().await;
            let report = self.live_snapshot(instance);
            if active || report.active != 0 {
                active = report.active != 0;
                if let Err(error) = client.report_live_traces(&report).await {
                    // Retry empty reports too, so completed work is removed promptly.
                    active = true;
                    log::debug!("live trace observation unavailable: {error:#}");
                }
            }
        }
    }

    pub(super) fn snapshots(&self) -> Vec<CompileActivity> {
        let active = lock(&self.active).values().cloned().collect::<Vec<_>>();
        active.iter().map(|activity| activity.snapshot()).collect()
    }
}

pub(super) struct Registration<'a> {
    registry: &'a Registry,
    pub(super) activity: Arc<Activity>,
}

impl Drop for Registration<'_> {
    fn drop(&mut self) {
        lock(&self.registry.active).remove(&self.activity.id);
        self.activity.export();
    }
}

tokio::task_local! {
    static CURRENT: Option<Arc<Activity>>;
}

/// Explicitly propagate telemetry context into spawned compiler tasks.
/// It affects observation only, never the compiler arguments or cache key.
pub(super) fn inherit<F: Future>(future: F) -> impl Future<Output = F::Output> {
    CURRENT.scope(CURRENT.try_with(Clone::clone).ok().flatten(), future)
}

pub(crate) fn scope<F: Future>(
    activity: &Arc<Activity>,
    future: F,
) -> impl Future<Output = F::Output> {
    CURRENT.scope(Some(Arc::clone(activity)), future)
}

pub(crate) fn current() -> Option<Arc<Activity>> {
    CURRENT.try_with(Clone::clone).ok().flatten()
}

#[cfg(all(target_os = "linux", feature = "dist-client"))]
pub(crate) fn inherit_blocking<F: FnOnce() -> R, R>(work: F) -> impl FnOnce() -> R {
    let activity = current();
    move || CURRENT.sync_scope(activity, work)
}

#[cfg(all(target_os = "linux", feature = "dist-client"))]
pub(crate) fn sync_scope<F: FnOnce() -> R, R>(activity: Option<Arc<Activity>>, work: F) -> R {
    CURRENT.sync_scope(activity, work)
}

#[must_use = "downstream spans require the active request context"]
pub fn trace_context() -> Option<TraceContext> {
    CURRENT
        .try_with(|current| {
            current
                .as_ref()
                .map(|activity| TraceContext::request(&activity.id))
        })
        .ok()
        .flatten()
}

pub(super) fn outcome(outcome: TraceOutcome) {
    let _ = CURRENT.try_with(|current| {
        if let Some(activity) = current {
            activity.outcome(outcome);
        }
    });
}

pub(crate) fn finished(result: &CompileFinished) {
    let _ = CURRENT.try_with(|current| {
        if let Some(activity) = current {
            activity.finished(result);
        }
    });
}

#[cfg(feature = "dist-client")]
pub fn wait_for_producer(producer: Option<TraceContext>) {
    let _ = CURRENT.try_with(|current| {
        if let Some(activity) = current {
            activity.phase_with_producer(Phase::WaitForProducer, producer);
        }
    });
}

/// Record compiler-reported metadata independently of semantic key bytes.
pub(crate) fn compiler_details(version: &str, host: &str, target: &str) {
    let details = CompilerDetails {
        version: version.into(),
        host: host.into(),
        target: target.into(),
    };
    if details.valid()
        && let Some(activity) = current()
    {
        lock(&activity.state).history.compiler_details = Some(details);
    }
}

/// File names and exact content IDs of the selected compiler implementation.
#[cfg(all(
    feature = "dist-client",
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
pub(crate) fn compiler_libraries(
    files: &[std::path::PathBuf],
    digests: &[crate::build_runtime::ContentId],
) {
    if let Some(activity) = current() {
        let libraries = files
            .iter()
            .zip(digests)
            .filter_map(|(path, digest)| {
                let name = path.file_name()?.to_str()?;
                (name.len() <= 253 && !name.chars().any(char::is_control))
                    .then(|| (name.to_owned(), digest.to_hex()))
            })
            .take(128)
            .collect();
        lock(&activity.state).history.compiler_libraries = libraries;
    }
}

pub(super) fn worker_name(peer: crate::build_runtime::PeerId) -> String {
    current()
        .and_then(|activity| {
            let state = lock(&activity.state);
            state
                .history
                .worker_names
                .get(&peer)
                .or_else(|| {
                    state
                        .remote_history
                        .as_ref()
                        .and_then(|history| history.worker_names.get(&peer))
                })
                .cloned()
        })
        .unwrap_or_else(|| "unknown".into())
}

/// Record independently comparable input digests, not the original values.
/// The bounded observation travels back to the daemon with the request trace.
pub(crate) fn key_evidence(kind: &str, digest: &str, fields: Vec<(impl Into<String>, String)>) {
    let _ = CURRENT.try_with(|current| {
        if let Some(activity) = current {
            let mut state = lock(&activity.state);
            let offset = nanos(activity.started.elapsed());
            let role = EvidenceRole::of(kind);
            if state
                .history
                .key_evidence
                .iter()
                .filter(|e| EvidenceRole::of(&e.kind) == role)
                .count()
                < role.limit()
            {
                let evidence = KeyEvidence {
                    kind: kind.into(),
                    digest: digest.into(),
                    fields: fields
                        .into_iter()
                        .map(|(name, value)| (name.into(), value))
                        .collect(),
                    offset,
                };
                if evidence.valid(offset)
                    && (role == EvidenceRole::Frontend
                        || !state.history.key_evidence.iter().any(|e| {
                            e.kind == evidence.kind
                                && e.digest == evidence.digest
                                && e.fields == evidence.fields
                        }))
                {
                    state.history.key_evidence.push(evidence);
                }
            }
        }
    });
}

#[cfg(all(target_os = "linux", feature = "dist-client"))]
pub(crate) fn record_action_fingerprint(
    spec: &crate::build_runtime::ExecutionSpec,
) -> Result<(
    crate::build_runtime::ActionFingerprint,
    crate::build_runtime::ActionKey,
)> {
    let fingerprint = spec.action_request()?.action_fingerprint()?;
    let key = fingerprint.key()?;
    observe_action_fingerprint(&fingerprint, key);
    Ok((fingerprint, key))
}

#[cfg(all(target_os = "linux", feature = "dist-client"))]
pub(crate) fn observe_action_fingerprint(
    fingerprint: &crate::build_runtime::ActionFingerprint,
    key: crate::build_runtime::ActionKey,
) {
    key_evidence(
        &fingerprint.schema,
        blake3::Hash::from_bytes(key.0).to_hex().as_ref(),
        fingerprint
            .components
            .iter()
            .map(|(name, digest)| (name.as_str(), digest.to_hex()))
            .collect(),
    );
}

/// Retain the completed stage in the executor's bounded observation history,
/// including successful stages of a request that later fails.
#[cfg(all(target_os = "linux", feature = "dist-client"))]
#[must_use = "retain the recorded stage in the compiler result"]
pub(crate) fn native_stage(report: NativeCompileReport) -> NativeCompileReport {
    let _ = CURRENT.try_with(|current| {
        if let Some(activity) = current {
            let mut state = lock(&activity.state);
            let end = nanos(activity.started.elapsed());
            if state.history.native_stages.len() < MAX_NATIVE_STAGES
                && nanos(report.duration) <= end
            {
                state
                    .history
                    .native_stages
                    .push(StageEvidence { report, end });
            }
        }
    });
    report
}

pub fn phase(phase: Phase) {
    let _ = CURRENT.try_with(|current| {
        if let Some(activity) = current {
            activity.phase(phase);
        }
    });
}

pub(super) fn output(name: String) {
    let _ = CURRENT.try_with(|current| {
        if let Some(activity) = current {
            lock(&activity.state).output = Some(name);
        }
    });
}

/// A diagnostic subinterval of the current request. It does not change the
/// phase deadline or count as a compiler child, and may overlap other work.
#[cfg(all(target_os = "linux", feature = "dist-client"))]
pub(crate) struct TraceInterval {
    activity: Option<Arc<Activity>>,
    kind: IntervalKind,
    since: Instant,
}

#[cfg(all(target_os = "linux", feature = "dist-client"))]
impl TraceInterval {
    pub(crate) fn new(kind: IntervalKind) -> Self {
        Self {
            activity: current(),
            kind,
            since: Instant::now(),
        }
    }
}

#[cfg(all(target_os = "linux", feature = "dist-client"))]
impl Drop for TraceInterval {
    fn drop(&mut self) {
        if let Some(activity) = &self.activity {
            lock(&activity.state).history.interval(
                self.kind,
                nanos(self.since.duration_since(activity.started)),
                nanos(activity.started.elapsed()),
            );
        }
    }
}

/// An actual child lifecycle; it can overlap other children during hashing.
pub struct ChildActivity {
    activity: Option<Arc<Activity>>,
    running: bool,
    since: Instant,
}

impl ChildActivity {
    pub fn waiting() -> Self {
        let activity = CURRENT.try_with(Clone::clone).ok().flatten();
        if let Some(activity) = &activity {
            lock(&activity.state).waiting_for_jobserver += 1;
        }
        Self {
            activity,
            running: false,
            since: Instant::now(),
        }
    }

    pub fn started(&mut self) {
        if !self.running {
            if let Some(activity) = &self.activity {
                let mut state = lock(&activity.state);
                state.waiting_for_jobserver -= 1;
                state.compiler_children += 1;
                let now = Instant::now();
                state.history.interval(
                    IntervalKind::JobserverWait,
                    nanos(self.since.duration_since(activity.started)),
                    nanos(now.duration_since(activity.started)),
                );
                drop(state);
                self.since = now;
            }
            self.running = true;
        }
    }
}

impl Drop for ChildActivity {
    fn drop(&mut self) {
        if let Some(activity) = &self.activity {
            let mut state = lock(&activity.state);
            let kind = if self.running {
                IntervalKind::CompilerChild
            } else {
                IntervalKind::JobserverWait
            };
            state.history.interval(
                kind,
                nanos(self.since.duration_since(activity.started)),
                nanos(activity.started.elapsed()),
            );
            if self.running {
                state.compiler_children -= 1;
            } else {
                state.waiting_for_jobserver -= 1;
            }
        }
    }
}

#[cfg(feature = "dist-client")]
pub fn job(id: u64, peer: crate::build_runtime::PeerId, worker_name: Option<String>) {
    let _ = CURRENT.try_with(|current| {
        if let Some(activity) = current {
            let mut state = lock(&activity.state);
            state.distributed_job = Some(id);
            state.worker_id = Some(peer);
            let name = worker_name.filter(|name| crate::util::validate_worker_name(name).is_ok());
            if let Some(name) = name.as_ref()
                && state.history.worker_names.len() < MAX_WORKER_NAMES
            {
                state
                    .history
                    .worker_names
                    .entry(peer)
                    .or_insert_with(|| name.clone());
            }
            state.worker = Some(name.unwrap_or_else(|| "unknown".into()));
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn diagnostic_excerpts_preserve_ends_and_bound_binary_output() {
        assert_eq!(diagnostic_excerpt(b"\x1b[31merror\x1b[0m\x00\n"), "error\n");
        let mut bytes = b"first error\n".to_vec();
        bytes.extend(std::iter::repeat_n(0xff, 8192));
        bytes.extend_from_slice(b"\nlast error");
        let text = diagnostic_excerpt(&bytes);
        assert!(text.len() <= DIAGNOSTIC_LIMIT);
        assert!(text.starts_with("first error"));
        assert!(text.ends_with("last error"));
        assert!(text.contains("[diagnostic truncated]"));
    }

    #[test]
    fn final_namespace_observation_preserves_bounded_failure() -> Result<()> {
        let identity = CompileIdentity {
            client_pid: 7,
            exe: "cc".into(),
            cwd: "/build".into(),
        };
        let caller = Activity::new("terminal".into(), &identity, CompileOwner::Namespace);
        let daemon = Activity::new("terminal".into(), &identity, CompileOwner::Namespace);
        daemon.observe(caller.snapshot())?;
        caller.finished(&CompileFinished {
            retcode: Some(7),
            stderr: b"\x1b[31mfailed\x1b[0m\n".to_vec(),
            ..Default::default()
        });
        let mut invalid = caller.terminal();
        invalid.diagnostic = "x".repeat(DIAGNOSTIC_LIMIT + 1);
        assert!(daemon.observe_finished(caller.snapshot(), invalid).is_err());
        assert_eq!(daemon.terminal(), TerminalEvidence::default());
        daemon.observe_finished(caller.snapshot(), caller.terminal())?;
        let mut attributes = Vec::new();
        daemon.terminal().append_attributes(&mut attributes);
        assert!(attributes.contains(&("sccache.exit_code", "7".into())));
        assert!(attributes.contains(&("sccache.diagnostic", "failed\n".into())));
        Ok(())
    }

    #[cfg(feature = "dist-client")]
    #[tokio::test]
    async fn cached_result_after_worker_assignment_is_not_a_pure_hit() {
        use crate::build_runtime::{ActionKey, ActionMode, PeerId};
        let identity = CompileIdentity {
            client_pid: 7,
            exe: "rustc".into(),
            cwd: "/build".into(),
        };
        let activity = Arc::new(Activity::new(
            "retry".into(),
            &identity,
            CompileOwner::Daemon,
        ));
        let cached = NativeCompileReport {
            key: ActionKey([1; 32]),
            mode: ActionMode::Reuse,
            source: NativeBuildSource::Hit,
            stage: NativeStage::Link,
            successful: true,
            duration: Duration::ZERO,
        };
        activity.finished_status(&[cached], Some(0), None, &[]);
        assert_eq!(activity.snapshot().trace.outcome, Some(TraceOutcome::Hit));
        scope(&activity, async {
            job(1, PeerId::from_digest([3; 32]), Some("acer".into()));
        })
        .await;
        activity.finished_status(&[cached], Some(0), None, &[]);
        assert_eq!(
            activity.snapshot().trace.outcome,
            Some(TraceOutcome::Worker)
        );
    }

    #[tokio::test(start_paused = true)]
    async fn waiting_spans_link_the_actual_producer_across_retries() {
        let identity = CompileIdentity {
            client_pid: 7,
            exe: "rustc".into(),
            cwd: "/build".into(),
        };
        let activity = Activity::new("waiting".into(), &identity, CompileOwner::Namespace);
        let first = TraceContext::request("producer-1");
        let second = TraceContext::request("producer-2");
        activity.phase(Phase::CacheLookup);
        activity.phase_with_producer(Phase::WaitForProducer, Some(first));
        tokio::time::advance(Duration::from_secs(2)).await;
        activity.phase_with_producer(Phase::WaitForProducer, Some(first));
        tokio::time::advance(Duration::from_secs(3)).await;
        activity.phase_with_producer(Phase::WaitForProducer, Some(second));
        tokio::time::advance(Duration::from_secs(7)).await;
        activity.phase(Phase::RestoreOutputs);
        let history = activity.snapshot().trace;
        let mut spans = Vec::new();
        let start = history.start;
        history.append_spans(
            TraceContext::request("waiting"),
            start,
            start + history.elapsed,
            &mut spans,
        );
        let waiting = spans
            .iter()
            .filter(|span| span.name == "wait_for_producer")
            .collect::<Vec<_>>();
        assert_eq!(waiting.len(), 2);
        assert_eq!(waiting[0].links, vec![first]);
        assert_eq!(waiting[0].end - waiting[0].start, 5_000_000_000);
        assert_eq!(waiting[1].links, vec![second]);
        assert_eq!(waiting[1].end - waiting[1].start, 7_000_000_000);
    }

    #[cfg(all(target_os = "linux", feature = "dist-client"))]
    #[tokio::test(start_paused = true)]
    async fn split_stage_evidence_preserves_each_action_and_outcome() -> Result<()> {
        use crate::build_runtime::{ActionKey, ActionMode, PeerId};
        let identity = CompileIdentity {
            client_pid: 42,
            exe: "/usr/bin/rustc".into(),
            cwd: "/build".into(),
        };
        let parent = Activity::new("stage-audit".into(), &identity, CompileOwner::Daemon);
        let child = Arc::new(Activity::new(
            parent.snapshot().id,
            &identity,
            CompileOwner::Daemon,
        ));
        let codegen = NativeCompileReport {
            key: ActionKey([1; 32]),
            mode: ActionMode::Reuse,
            source: NativeBuildSource::Worker(PeerId::from_digest([3; 32])),
            stage: NativeStage::Codegen,
            successful: true,
            duration: Duration::from_secs(2),
        };
        let link = NativeCompileReport {
            key: ActionKey([2; 32]),
            mode: ActionMode::Reuse,
            source: NativeBuildSource::Hit,
            stage: NativeStage::Link,
            successful: true,
            duration: Duration::from_secs(1),
        };
        scope(&child, async {
            tokio::time::advance(Duration::from_secs(2)).await;
            job(1, PeerId::from_digest([3; 32]), Some("acer".into()));
            assert_eq!(native_stage(codegen), codegen);
            assert_eq!(worker_name(PeerId::from_digest([3; 32])), "acer");
            job(2, PeerId::from_digest([4; 32]), Some("asus".into()));
            parent.observe_executor(child.snapshot())?;
            tokio::time::advance(Duration::from_secs(4)).await;
            assert_eq!(native_stage(link), link);
            Ok::<_, anyhow::Error>(())
        })
        .await?;
        parent.observe_executor(child.snapshot())?;
        let history = parent.snapshot().trace;
        let mut spans = Vec::new();
        history.append_spans(
            TraceContext::request("stage-audit"),
            history.start,
            history.start + history.elapsed,
            &mut spans,
        );
        let stages = spans
            .iter()
            .filter(|span| span.name == "native_stage")
            .collect::<Vec<_>>();
        assert_eq!(stages.len(), 2);
        assert!(
            stages[0]
                .attributes
                .contains(&("sccache.worker", "acer".into()))
        );
        assert!(stages[0].attributes.contains(&(
            "sccache.worker_id",
            PeerId::from_digest([3; 32]).to_string()
        )));
        assert!(
            !stages[1]
                .attributes
                .iter()
                .any(|(key, _)| *key == "sccache.worker")
        );
        for (span, report, outcome) in [(stages[0], codegen, "worker"), (stages[1], link, "hit")] {
            assert_eq!(span.end - span.start, nanos(report.duration));
            assert!(span.attributes.contains(&(
                "sccache.action_key",
                blake3::Hash::from_bytes(report.key.0).to_hex().to_string()
            )));
            assert!(
                span.attributes
                    .contains(&("sccache.outcome", outcome.into()))
            );
        }
        assert!(
            stages[0]
                .attributes
                .contains(&("sccache.stage", "codegen".into()))
        );
        assert!(
            stages[1]
                .attributes
                .contains(&("sccache.stage", "link".into()))
        );
        let mut invalid = child.snapshot();
        invalid.trace.native_stages.remove(0);
        assert!(parent.observe_executor(invalid).is_err());
        Ok(())
    }

    #[tokio::test]
    async fn native_evidence_roles_have_independent_budgets_and_survive_observation() -> Result<()>
    {
        let identity = CompileIdentity {
            client_pid: 42,
            exe: "/usr/bin/cc".into(),
            cwd: "/build".into(),
        };
        let parent = Activity::new(
            "native-argument-audit".into(),
            &identity,
            CompileOwner::Daemon,
        );
        let child = Arc::new(Activity::new(
            parent.snapshot().id,
            &identity,
            CompileOwner::Daemon,
        ));
        let digest = |i: usize| blake3::hash(&i.to_le_bytes()).to_hex().to_string();
        scope(&child, async {
            for i in 0..MAX_KEY_EVIDENCE {
                key_evidence("frontend", &digest(i), vec![("field", digest(i))]);
            }
            for i in 0..MAX_NATIVE_EVIDENCE {
                let schema = if i % 2 == 0 {
                    crate::build_runtime::EXECUTION_SCHEMA
                } else {
                    crate::build_runtime::COMPILER_SCHEMA
                };
                // Repeated verification of an action must not exhaust either budget.
                for _ in 0..2 {
                    key_evidence(schema, &digest(i), vec![("root/tree", digest(i))]);
                    key_evidence(
                        NATIVE_ARGUMENT_EVIDENCE_KIND,
                        &digest(i),
                        vec![("command/arguments", digest(i))],
                    );
                }
            }
            for i in 0..=MAX_NATIVE_STAGES {
                for _ in 0..2 {
                    key_evidence(
                        NATIVE_CLOSURE_EVIDENCE_KIND,
                        &digest(i),
                        vec![("closure/digest", digest(i))],
                    );
                }
            }
            key_evidence("frontend", &digest(100), vec![("field", digest(100))]);
            key_evidence(
                crate::build_runtime::COMPILER_SCHEMA,
                &digest(100),
                vec![("root/tree", digest(100))],
            );
            key_evidence(
                NATIVE_ARGUMENT_EVIDENCE_KIND,
                &digest(100),
                vec![("command/arguments", digest(100))],
            );
        })
        .await;
        parent.observe_executor(child.snapshot())?;
        let history = parent.snapshot().trace;
        assert_eq!(
            history.key_evidence.len(),
            MAX_KEY_EVIDENCE + 2 * MAX_NATIVE_EVIDENCE + MAX_NATIVE_STAGES
        );
        let mut spans = Vec::new();
        history.append_spans(
            TraceContext::request("native-argument-audit"),
            history.start,
            history.start + history.elapsed,
            &mut spans,
        );
        for (role, component) in [
            (EvidenceRole::NativeAction, "root/tree"),
            (EvidenceRole::NativeArguments, "command/arguments"),
            (EvidenceRole::NativeClosure, "closure/digest"),
        ] {
            let native = spans
                .iter()
                .filter(|span| {
                    span.attributes.iter().any(|(name, kind)| {
                        *name == "sccache.key.kind" && EvidenceRole::of(kind) == role
                    })
                })
                .collect::<Vec<_>>();
            assert_eq!(native.len(), role.limit());
            for (i, span) in native.iter().enumerate() {
                assert!(span.attributes.contains(&("sccache.key.digest", digest(i))));
                let fields = &span
                    .attributes
                    .iter()
                    .find(|(name, _)| *name == "sccache.key.components")
                    .unwrap()
                    .1;
                assert_eq!(
                    serde_json::from_str::<Vec<(String, String)>>(fields)?,
                    vec![(component.into(), digest(i))]
                );
            }
        }
        Ok(())
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn key_audit_preserves_digest_and_reaches_daemon() -> Result<()> {
        let identity = CompileIdentity {
            client_pid: 42,
            exe: "/usr/bin/cc".into(),
            cwd: "/build".into(),
        };
        let parent = Activity::new("key-audit".into(), &identity, CompileOwner::Daemon);
        let child = Arc::new(Activity::new(
            parent.snapshot().id,
            &identity,
            CompileOwner::Daemon,
        ));
        let hash = |bytes: &[u8]| blake3::hash(bytes).to_hex().to_string();
        let key = scope(&child, async {
            compiler_details("rustc 1.102.0-nightly (abc 2026-12-02)\ncommit-hash: abc\nrelease: 1.102.0-nightly\nLLVM version: 23.1.6", "x86_64-unknown-linux-gnu", "aarch64-unknown-linux-gnu");
            let mut digest = crate::util::CompilerKeyHasher::audited("test-key");
            digest.audit_field("first");
            digest.update(b"one");
            digest.audit_field("second");
            digest.update(b"two");
            digest.finish()
        })
        .await;
        assert_eq!(key, crate::build_runtime::ContentId::of(b"onetwo"));
        parent.observe_executor(child.snapshot())?;
        let history = parent.snapshot().trace;
        let evidence = &history.key_evidence[0];
        assert_eq!(evidence.digest, hash(b"onetwo"));
        assert_eq!(evidence.kind, "test-key-canonical-hex-v1");
        assert_eq!(
            evidence.fields,
            vec![
                ("first".into(), hash(b"one")),
                ("second".into(), hash(b"two"))
            ]
        );
        let mut spans = Vec::new();
        history.append_spans(
            TraceContext::request("key-audit"),
            history.start,
            history.start + history.elapsed,
            &mut spans,
        );
        let span = spans
            .iter()
            .find(|span| span.name == "cache_key_components")
            .unwrap();
        assert!(
            span.attributes
                .contains(&("sccache.compiler.commit", "abc".into()))
        );
        assert!(
            span.attributes
                .contains(&("sccache.compiler.release", "1.102.0-nightly".into()))
        );
        assert!(
            span.attributes
                .contains(&("sccache.compiler.host", "x86_64-unknown-linux-gnu".into()))
        );
        assert!(span.attributes.contains(&(
            "sccache.compiler.target",
            "aarch64-unknown-linux-gnu".into()
        )));
        Ok(())
    }

    #[cfg(target_os = "linux")]
    #[tokio::test(start_paused = true)]
    async fn executor_observations_preserve_daemon_deadlines() -> Result<()> {
        let identity = CompileIdentity {
            client_pid: 42,
            exe: "/usr/bin/rustc".into(),
            cwd: "/build".into(),
        };
        let registry = Registry::default();
        let registration = registry.register(&identity, CompileOwner::Daemon);
        let parent = &registration.activity;
        let child = Activity::new(parent.snapshot().id, &identity, CompileOwner::Daemon);
        let limits = CompileLimits {
            phase_timeout_secs: 10,
            execution_timeout_secs: 30,
        };
        child.phase(Phase::PlanCompile);
        tokio::time::advance(Duration::from_secs(6)).await;
        parent.observe_executor(child.snapshot())?;
        assert_eq!(parent.snapshot().phase_age_ms, 6000);
        assert!(parent.observe(child.snapshot()).is_err());
        let mut invalid = child.snapshot();
        invalid.client_pid += 1;
        assert!(parent.observe_executor(invalid).is_err());
        tokio::time::advance(Duration::from_secs(5)).await;
        let mut stale = child.snapshot();
        stale.phase_age_ms = 0;
        parent.observe_executor(stale)?;
        assert!(parent.snapshot().deadline_error(limits).is_some());
        child.phase(Phase::RunDistributed);
        parent.observe_executor(child.snapshot())?;
        assert!(parent.snapshot().deadline_error(limits).is_none());
        assert_eq!(parent.snapshot().owner, CompileOwner::Daemon);
        Ok(())
    }

    #[cfg(all(target_os = "linux", feature = "dist-client"))]
    #[tokio::test]
    async fn preparation_intervals_preserve_phase_and_reach_observer() -> Result<()> {
        let identity = CompileIdentity {
            client_pid: 42,
            exe: "/usr/bin/rustc".into(),
            cwd: "/build".into(),
        };
        let activity = Arc::new(Activity::new(
            "interval".into(),
            &identity,
            CompileOwner::Daemon,
        ));
        activity.phase(Phase::HashInputs);
        scope(&activity, async {
            let hash = TraceInterval::new(IntervalKind::InputHashBatch);
            tokio::task::spawn_blocking(inherit_blocking(|| {
                let _auth = TraceInterval::new(IntervalKind::RetainedAuthorization);
            }))
            .await?;
            drop(hash);
            Ok::<_, anyhow::Error>(())
        })
        .await?;
        let snapshot = activity.snapshot();
        assert_eq!(snapshot.phase, Phase::HashInputs);
        assert_eq!(snapshot.compiler_children, 0);
        assert!(snapshot.trace.valid());
        assert_eq!(
            snapshot
                .trace
                .intervals
                .iter()
                .map(|interval| interval.kind)
                .collect::<Vec<_>>(),
            [
                IntervalKind::RetainedAuthorization,
                IntervalKind::InputHashBatch
            ]
        );
        Ok(())
    }

    #[cfg(all(target_os = "linux", feature = "dist-client"))]
    #[tokio::test]
    async fn native_blocking_assignment_reaches_parent_observer() -> Result<()> {
        let identity = CompileIdentity {
            client_pid: 42,
            exe: "/usr/bin/rustc".into(),
            cwd: "/build".into(),
        };
        let parent = Activity::new("native".into(), &identity, CompileOwner::Daemon);
        let child = Arc::new(Activity::new(
            parent.snapshot().id,
            &identity,
            CompileOwner::Daemon,
        ));
        scope(&child, async {
            tokio::task::spawn_blocking(inherit_blocking(|| {
                phase(Phase::AllocateWorker);
                job(
                    123,
                    crate::build_runtime::PeerId::from_digest([3; 32]),
                    Some("worker-a".into()),
                );
                phase(Phase::StageInputs);
            }))
            .await
        })
        .await?;
        parent.observe_executor(child.snapshot())?;
        let snapshot = parent.snapshot();
        assert_eq!(snapshot.phase, Phase::StageInputs);
        assert_eq!(snapshot.distributed_job, Some(123));
        assert_eq!(snapshot.worker.as_deref(), Some("worker-a"));
        assert_eq!(
            snapshot.worker_id,
            Some(crate::build_runtime::PeerId::from_digest([3; 32]))
        );
        Ok(())
    }

    #[tokio::test(start_paused = true)]
    async fn caller_observation_cannot_renew_same_phase_and_preserves_transition_age() -> Result<()>
    {
        let identity = CompileIdentity {
            client_pid: 17,
            exe: "/usr/bin/rustc".into(),
            cwd: "/build".into(),
        };
        let registry = Registry::default();
        let registration = registry.register(&identity, CompileOwner::Namespace);
        let daemon = &registration.activity;
        let caller = Activity::new(daemon.snapshot().id, &identity, CompileOwner::Namespace);
        let limits = CompileLimits {
            phase_timeout_secs: 10,
            execution_timeout_secs: 30,
        };
        tokio::time::advance(Duration::from_secs(5)).await;
        daemon.observe(caller.snapshot())?;
        assert_eq!(daemon.snapshot().phase_age_ms, 5000);
        tokio::time::advance(Duration::from_secs(6)).await;
        let mut stale = caller.snapshot();
        stale.phase_age_ms = 0;
        daemon.observe(stale)?;
        assert_eq!(daemon.snapshot().phase_age_ms, 11000);
        assert!(daemon.snapshot().deadline_error(limits).is_some());

        // A caller may leave and reenter the same named phase between
        // observations. Its real sequence/age, not the receipt time, wins.
        caller.phase(Phase::HashInputs);
        caller.phase(Phase::DetectCompiler);
        tokio::time::advance(Duration::from_secs(3)).await;
        daemon.observe(caller.snapshot())?;
        let snapshot = daemon.snapshot();
        assert_eq!(snapshot.phase_sequence, 2);
        assert_eq!(
            snapshot
                .trace
                .transitions
                .iter()
                .map(|transition| transition.phase)
                .collect::<Vec<_>>(),
            vec![
                Phase::DetectCompiler,
                Phase::HashInputs,
                Phase::DetectCompiler
            ]
        );
        assert_eq!(snapshot.trace.transitions[1].offset, 11_000_000_000);
        assert_eq!(snapshot.phase_age_ms, 3000);
        assert_eq!(snapshot.observation_age_ms, Some(0));
        assert!(snapshot.deadline_error(limits).is_none());
        let mut invalid = caller.snapshot();
        invalid.phase_sequence = 1;
        assert!(daemon.observe(invalid).is_err());
        assert!(registry.cancel(&snapshot.id));
        assert!(daemon.snapshot().deadline_error(limits).is_some());
        Ok(())
    }

    #[tokio::test(start_paused = true)]
    async fn phase_context_survives_spawn_and_registration_lifecycle() -> anyhow::Result<()> {
        let registry = Registry::default();
        let request = Compile {
            planned: None,
            client_pid: std::process::id(),
            exe: "/usr/bin/rustc".into(),
            cwd: "/build".into(),
            args: vec!["private argument".into()],
            env_vars: vec![("PRIVATE".into(), "secret".into())],
        };
        let first = registry.begin(&request);
        let second = registry.begin(&request);
        assert_ne!(first.activity.id, second.activity.id);
        scope(&first.activity, async {
            phase(Phase::HashInputs);
            tokio::spawn(inherit(async { phase(Phase::CacheLookup) })).await
        })
        .await?;
        assert_eq!(first.activity.snapshot().phase, Phase::CacheLookup);
        assert_eq!(second.activity.snapshot().phase, Phase::DetectCompiler);
        scope(&first.activity, async {
            let mut child = ChildActivity::waiting();
            assert_eq!(first.activity.snapshot().waiting_for_jobserver, 1);
            child.started();
            assert_eq!(first.activity.snapshot().waiting_for_jobserver, 0);
            assert_eq!(first.activity.snapshot().compiler_children, 1);
            drop(child);
            assert_eq!(first.activity.snapshot().compiler_children, 0);
        })
        .await;
        let before = first.activity.snapshot();
        tokio::time::advance(Duration::from_secs(3)).await;
        scope(&first.activity, async { phase(Phase::CacheLookup) }).await;
        let after = first.activity.snapshot();
        assert_eq!(after.phase_sequence, before.phase_sequence);
        assert_eq!(after.phase_age_ms, before.phase_age_ms + 3000);
        assert_eq!(after.trace.transitions, before.trace.transitions);
        assert!(registry.cancel(&after.id));
        assert!(first.activity.snapshot().cancellation_requested);
        assert!(!second.activity.snapshot().cancellation_requested);
        let json = serde_json::to_string(&registry.snapshots())?;
        assert!(!json.contains("private argument") && !json.contains("secret"));
        drop(first);
        assert_eq!(registry.snapshots(), [second.activity.snapshot()]);
        assert!(!registry.cancel(&after.id));
        drop(second);
        assert_eq!(
            registry.snapshots(),
            [] as [crate::server::activity::CompileActivity; 0]
        );
        Ok(())
    }
}

#[cfg(all(test, target_os = "linux"))]
mod executor_admission_tests {
    use super::*;

    #[tokio::test(start_paused = true)]
    async fn executor_admission_remaps_child_sequence_and_preserves_deadlines() -> Result<()> {
        let identity = CompileIdentity {
            client_pid: 123,
            exe: "/usr/bin/rustc".into(),
            cwd: "/build".into(),
        };
        let parent = Activity::new("admission".into(), &identity, CompileOwner::Daemon);
        let limits = CompileLimits {
            phase_timeout_secs: 10,
            execution_timeout_secs: 60,
        };
        tokio::time::advance(Duration::from_secs(8)).await;
        parent.phase(Phase::ExecutorAdmission);
        tokio::time::advance(Duration::from_secs(20)).await;
        assert!(parent.snapshot().deadline_error(limits).is_none());
        parent.phase(Phase::ExecutorStartup);
        assert!(parent.snapshot().deadline_error(limits).is_none());
        let child = Activity::new(parent.id.clone(), &identity, CompileOwner::Daemon);
        tokio::time::advance(Duration::from_secs(6)).await;
        parent.observe_executor(child.snapshot())?;
        let initial = parent.snapshot();
        assert_eq!(initial.phase, Phase::DetectCompiler);
        assert_eq!(initial.phase_age_ms, 6000);
        // New parent sequence never makes a genuine first child sample stale.
        assert_eq!(initial.phase_sequence, 3);
        tokio::time::advance(Duration::from_secs(5)).await;
        let mut heartbeat = child.snapshot();
        heartbeat.phase_age_ms = 0;
        parent.observe_executor(heartbeat)?;
        assert!(parent.snapshot().deadline_error(limits).is_some());
        child.phase(Phase::RunDistributed);
        parent.observe_executor(child.snapshot())?;
        let advanced = parent.snapshot();
        assert_eq!(advanced.phase_sequence, initial.phase_sequence + 1);
        assert_eq!(advanced.phase, Phase::RunDistributed);
        assert!(advanced.deadline_error(limits).is_none());
        let mut spoofed = child.snapshot();
        spoofed.phase = Phase::ExecutorAdmission;
        assert!(parent.observe_executor(spoofed).is_err());
        let mut stale = child.snapshot();
        stale.phase_sequence = 0;
        assert!(parent.observe_executor(stale).is_err());
        Ok(())
    }

    #[tokio::test(start_paused = true)]
    async fn executor_admission_budget_is_anchored_to_acceptance() {
        let identity = CompileIdentity {
            client_pid: 123,
            exe: "/usr/bin/rustc".into(),
            cwd: "/build".into(),
        };
        let activity = Activity::new("queued".into(), &identity, CompileOwner::Daemon);
        let limits = CompileLimits {
            phase_timeout_secs: 10,
            execution_timeout_secs: 60,
        };
        tokio::time::advance(Duration::from_secs(8)).await;
        activity.phase(Phase::ExecutorAdmission);
        tokio::time::advance(Duration::from_secs(51)).await;
        assert!(activity.snapshot().deadline_error(limits).is_none());
        activity.phase(Phase::ExecutorAdmission); // heartbeat cannot refresh queue age
        tokio::time::advance(Duration::from_secs(1)).await;
        assert!(activity.snapshot().deadline_error(limits).is_some());
        assert_eq!(activity.snapshot().phase_age_ms, 52_000);
    }
}

#[cfg(test)]
#[test]
fn parent_executor_spans_preserve_abandoned_queue_and_do_not_double_count() {
    // Use fixed timestamps independently of Tokio's paused monotonic clock.
    let context = TraceContext::request("admission-trace");
    let mut parent = TraceHistory::new();
    parent.start = 100;
    parent.elapsed = 1000;
    parent.transition(Phase::ExecutorAdmission, None, 0);
    parent.interval(IntervalKind::JobserverWait, 0, 1000);
    let mut abandoned = Vec::new();
    append_request_spans(&parent, None, context, 100, 1100, &mut abandoned);
    let duration = |spans: &[LatencySpan], name: &str| {
        spans
            .iter()
            .filter(|span| span.name == name)
            .map(|span| span.end - span.start)
            .sum::<u64>()
    };
    assert_eq!(duration(&abandoned, "executor_admission"), 1000);
    assert_eq!(duration(&abandoned, "detect_compiler"), 0);

    parent.transition(Phase::ExecutorStartup, None, 1000);
    parent.elapsed = 2000;
    let mut child = TraceHistory::new();
    child.start = 1200;
    child.elapsed = 800;
    let mut success = Vec::new();
    append_request_spans(&parent, Some(&child), context, 100, 2100, &mut success);
    assert_eq!(duration(&success, "executor_admission"), 1000);
    assert_eq!(duration(&success, "executor_startup"), 100);
    assert_eq!(duration(&success, "detect_compiler"), 800);
    assert_eq!(duration(&success, "executor_return"), 100);
}
