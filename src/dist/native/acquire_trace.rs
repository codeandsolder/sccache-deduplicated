//! Fixed-cardinality breakdown of the existing worker acquisition interval.
//! Only a traced cold job owns counters or reads this breakdown's clock.
use std::{
    sync::atomic::{AtomicU64, Ordering},
    time::Instant,
};

use crate::latency_trace::{self, SpanGuard, TraceContext};

#[derive(Clone, Copy)]
pub(super) enum Part {
    Flight,
    Manifest,
    Reserve,
    Packages,
    Plan,
    Raw,
    Publish,
    Finish,
}

const PART_KEYS: [&str; 8] = [
    "sccache.input.flight_and_other_ns",
    "sccache.input.open_manifest_ns",
    "sccache.input.reserve_blobs_ns",
    "sccache.input.packages_refresh_ns",
    "sccache.input.raw_plan_ns",
    "sccache.input.raw_acquire_ack_ns",
    "sccache.input.publish_ns",
    "sccache.input.renewal_finish_ns",
];

#[derive(Default)]
pub(super) struct RawCounts {
    backfills: AtomicU64,
    rediscoveries: AtomicU64,
}

impl RawCounts {
    pub(super) fn backfill(&self) {
        self.backfills.fetch_add(1, Ordering::Relaxed);
    }

    pub(super) fn rediscover(&self) {
        self.rediscoveries.fetch_add(1, Ordering::Relaxed);
    }
}

struct Breakdown {
    active: Part,
    since: Instant,
    ns: [u64; PART_KEYS.len()],
    trees_fetched: u64,
    catalog_calls: u64,
    raw_candidates: u64,
    raw: RawCounts,
}

impl Breakdown {
    fn new(now: Instant) -> Self {
        Self {
            active: Part::Flight,
            since: now,
            ns: [0; PART_KEYS.len()],
            trees_fetched: 0,
            catalog_calls: 0,
            raw_candidates: 0,
            raw: RawCounts::default(),
        }
    }

    fn mark(&mut self, next: Part, now: Instant) {
        let n = &mut self.ns[self.active as usize];
        *n = n.saturating_add(latency_trace::nanos(now.duration_since(self.since)));
        self.since = now;
        self.active = next;
    }

    fn emit(&mut self, now: Instant, mut put: impl FnMut(&'static str, u64)) {
        self.mark(Part::Flight, now);
        for (key, value) in PART_KEYS.into_iter().zip(self.ns) {
            put(key, value);
        }
        for (key, value) in [
            ("sccache.input.trees_fetched", self.trees_fetched),
            ("sccache.input.catalog_calls", self.catalog_calls),
            ("sccache.input.raw_candidates", self.raw_candidates),
            (
                "sccache.input.backfill_waits",
                self.raw.backfills.load(Ordering::Relaxed),
            ),
            (
                "sccache.input.rediscoveries",
                self.raw.rediscoveries.load(Ordering::Relaxed),
            ),
        ] {
            put(key, value);
        }
    }
}

/// A single callback can submit progress, while raw blob futures only share counters.
pub(super) type Progress<'a> = dyn FnMut(&crate::build_runtime::TreeLease) + Send + 'a;

pub(super) struct AcquireTrace {
    span: Option<SpanGuard>,
    breakdown: Option<Box<Breakdown>>,
}

impl AcquireTrace {
    pub(super) fn new(parent: Option<TraceContext>, cold: bool) -> Self {
        let span = parent.map(|parent| {
            let mut s = SpanGuard::new(parent, "sccache-worker", "input_tree_acquire");
            s.attribute("sccache.span_kind", "interval".into());
            s
        });
        Self {
            breakdown: (span.is_some() && cold && latency_trace::enabled())
                .then(|| Box::new(Breakdown::new(Instant::now()))),
            span,
        }
    }

    pub(super) fn part(&mut self, next: Part) {
        if let Some(b) = &mut self.breakdown {
            b.mark(next, Instant::now());
        }
    }

    pub(super) fn fetch(&mut self) {
        if let Some(b) = &mut self.breakdown {
            b.trees_fetched += 1;
            b.mark(Part::Manifest, Instant::now());
        }
    }

    pub(super) fn catalog(&mut self) {
        if let Some(b) = &mut self.breakdown {
            b.catalog_calls += 1;
        }
    }

    pub(super) fn candidates(&mut self, n: usize) {
        if let Some(b) = &mut self.breakdown {
            b.raw_candidates = b.raw_candidates.saturating_add(n as u64);
        }
    }

    pub(super) fn raw(&self) -> Option<&RawCounts> {
        self.breakdown.as_ref().map(|b| &b.raw)
    }

    // Taking the guard also lets the finalizer inspect partial measurements on early return.
    fn finish(&mut self) -> Option<SpanGuard> {
        let mut s = self.span.take()?;
        if let Some(b) = self.breakdown.as_mut() {
            b.emit(Instant::now(), |k, v| s.attribute(k, v.to_string()));
        }
        Some(s)
    }

    pub(super) const fn succeed(&mut self) {
        if let Some(s) = &mut self.span {
            s.succeed();
        }
    }
}

// Also emit the active phase and completed counts on error/cancellation.
// SpanGuard defaults to an error, cleared only after all tree leases are held.
impl Drop for AcquireTrace {
    fn drop(&mut self) {
        drop(self.finish());
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{collections::BTreeMap, time::Duration};

    #[test]
    fn cold_buckets_include_last_partial_phase_and_coalesce_repeated_trees() {
        let start = Instant::now();
        let at = |ns| start + Duration::from_nanos(ns);
        let mut b = Breakdown::new(start);
        b.mark(Part::Manifest, at(2));
        b.mark(Part::Raw, at(4));
        b.mark(Part::Manifest, at(7));
        b.raw.backfill();
        b.raw.rediscover();
        b.raw.rediscover();
        let mut fields = BTreeMap::new();
        b.emit(at(12), |k, v| assert!(fields.insert(k, v).is_none()));
        assert_eq!(fields.len(), PART_KEYS.len() + 5);
        assert_eq!(fields["sccache.input.flight_and_other_ns"], 2);
        assert_eq!(fields["sccache.input.open_manifest_ns"], 7);
        assert_eq!(fields["sccache.input.raw_acquire_ack_ns"], 3);
        assert_eq!(PART_KEYS.iter().map(|k| fields[k]).sum::<u64>(), 12);
        assert_eq!(fields["sccache.input.backfill_waits"], 1);
        assert_eq!(fields["sccache.input.rediscoveries"], 2);
        assert_eq!(fields["sccache.input.catalog_calls"], 0);
    }

    #[test]
    fn acquired_or_interrupted_reports_one_interval_with_attempt_counts() {
        for success in [true, false] {
            let parent = TraceContext::request("interrupted or acquired fixture");
            let mut t = AcquireTrace::new(Some(parent), true);
            // A deterministic collector without starting an exporter in the test process.
            t.breakdown = Some(Box::new(Breakdown::new(Instant::now())));
            t.fetch();
            t.catalog();
            t.candidates(2);
            t.candidates(1);
            if success {
                t.succeed();
            }
            let s = t.finish().expect("existing parent interval");
            let (error, fields) = s.test_state();
            assert_eq!(error, !success);
            assert!(
                fields
                    .iter()
                    .any(|(k, v)| *k == "sccache.input.catalog_calls" && v == "1")
            );
            assert!(
                fields
                    .iter()
                    .any(|(k, v)| *k == "sccache.input.raw_candidates" && v == "3")
            );
            assert!(
                fields
                    .iter()
                    .any(|(k, v)| *k == "sccache.input.trees_fetched" && v == "1")
            );
            assert!(t.finish().is_none());
        }
    }

    #[test]
    fn untraced_or_warm_job_has_no_breakdown() {
        for (parent, cold) in [(None, true), (Some(TraceContext::request("warm")), false)] {
            let mut t = AcquireTrace::new(parent, cold);
            t.fetch();
            t.part(Part::Raw);
            t.catalog();
            t.candidates(3);
            assert!(t.raw().is_none());
        }
    }
}
