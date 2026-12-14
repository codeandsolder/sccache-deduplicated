//! One bounded statistics ingestion path for compiler events and executor deltas.
use super::{PerLanguageCount, ServerStats};
use crate::compiler::{CCompilerKind, CompilerKind, Language};
use anyhow::{Result, ensure};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::OnceLock;

const OTHER: &str = "other";
const MAX_PEERS: usize = 128;

#[derive(Default)]
pub(super) struct StatsAccumulator {
    pub(super) current: ServerStats,
    pub(super) lifetime: ServerStats,
}

/// Normalize finite labels and sort peer observations before acquiring the
/// daemon stats mutex. A large private-executor frame cannot grow retained
/// statistics or make arbitrary label validation part of the hot lock.
pub(super) struct StatsDelta {
    stats: ServerStats,
    peers: Vec<(String, usize)>,
    peer_total: u128,
}

impl StatsDelta {
    pub(super) fn new(mut stats: ServerStats) -> Self {
        for counts in [
            &mut stats.cache_hits,
            &mut stats.cache_misses,
            &mut stats.cache_errors,
        ] {
            counts.normalize();
        }
        normalize(&mut stats.not_cached, reason, usize::saturating_add);
        normalize(
            &mut stats.not_cached_crate_types,
            crate_type,
            usize::saturating_add,
        );
        let mut peers = BTreeMap::<String, usize>::new();
        for (key, value) in std::mem::take(&mut stats.dist_compiles) {
            if value == 0 {
                continue;
            }
            let count = peers.entry(canonical_peer(&key)).or_default();
            *count = count.saturating_add(value);
        }
        let peer_total = peers.values().map(|&value| value as u128).sum();
        Self {
            stats,
            peers: peers.into_iter().collect(),
            peer_total,
        }
    }
}

impl StatsAccumulator {
    pub(super) fn apply(&mut self, delta: &StatsDelta) {
        self.merge_peers(delta);
        self.current.add_delta(&delta.stats);
        self.lifetime.add_delta(&delta.stats);
    }

    fn merge_peers(&mut self, delta: &StatsDelta) {
        if delta.peer_total == 0 {
            return;
        }
        let mut overflow = delta.peer_total;
        let mut capacity = MAX_PEERS;
        // Already admitted peers always retain their own counters, even
        // when they occur after thousands of new IDs in the incoming batch.
        for (peer, previous) in &mut self.lifetime.dist_compiles {
            if peer == OTHER {
                continue;
            }
            capacity = capacity.saturating_sub(1);
            if let Ok(index) = delta.peers.binary_search_by(|(key, _)| key.cmp(peer)) {
                let count = delta.peers[index].1;
                *previous = previous.saturating_add(count);
                add_count(
                    &mut self.current.dist_compiles,
                    peer,
                    count,
                    usize::saturating_add,
                );
                overflow -= count as u128;
            }
        }
        // Sorted input admits a deterministic first set. The scan visits
        // at most MAX_PEERS known and MAX_PEERS new IDs, plus the overflow
        // label. The remaining aggregate was computed outside the lock.
        for (peer, count) in &delta.peers {
            if capacity == 0 {
                break;
            }
            if peer == OTHER || self.lifetime.dist_compiles.contains_key(peer) {
                continue;
            }
            self.lifetime.dist_compiles.insert(peer.clone(), *count);
            self.current.dist_compiles.insert(peer.clone(), *count);
            capacity -= 1;
            overflow -= *count as u128;
        }
        if overflow != 0 {
            let count = usize::try_from(overflow).unwrap_or(usize::MAX);
            add_count(
                &mut self.lifetime.dist_compiles,
                OTHER,
                count,
                usize::saturating_add,
            );
            add_count(
                &mut self.current.dist_compiles,
                OTHER,
                count,
                usize::saturating_add,
            );
        }
    }
}

pub(super) fn add_count<V: Copy>(
    map: &mut HashMap<String, V>,
    key: &str,
    count: V,
    add: impl Fn(V, V) -> V,
) {
    if let Some(value) = map.get_mut(key) {
        *value = add(*value, count);
    } else {
        map.insert(key.to_owned(), count);
    }
}

fn normalize<V: Copy>(
    map: &mut HashMap<String, V>,
    category: impl Fn(&str) -> &str,
    add: impl Fn(V, V) -> V,
) {
    let incoming = std::mem::take(map);
    for (key, value) in incoming {
        add_count(map, category(&key), value, &add);
    }
}

// Parser reasons are static diagnostic strings; private executor deltas
// are not. Group arbitrary option spellings rather than exporting them.
pub(super) fn reason(value: &str) -> &str {
    match value {
        "crate-type"
        | "argument parse"
        | "unsupported compiler option"
        | "compilation flag was not representable"
        | "compilation flag missing"
        | "stdin unsupported by compiler"
        | "unknown module output format"
        | "dependency target flag was not representable"
        | "multiple input files"
        | "no input file"
        | "missing input"
        | "unknown source language"
        | "input path has no file name"
        | "invalid input file"
        | "missing compiler input"
        | "missing compiler output"
        | "output to nul"
        | "shared pdb"
        | "profile-use"
        | "extra-filename"
        | "incremental"
        | "explicit Rust link stage"
        | "missing output_dir"
        | "missing crate_name"
        | "missing emit"
        | "unsupported --emit"
        | "invalid native Clippy metadata input"
        | "native Clippy driver and metadata operand must be selected together"
        | "unexpected Rust argument variant"
        | "unexpected GCC argument variant"
        | "unexpected MSVC argument variant"
        | "unexpected -Xclang argument variant"
        | "unexpected clang-cl argument variant"
        | "unexpected positional compiler argument"
        | "Can't handle complex arguments through clang"
        | "Can't handle Raw arguments with -Xclang"
        | "Can't handle UnknownFlag arguments with -Xclang"
        | "multiple architectures require exact driver execution" => value,
        _ if value.starts_with(['-', '/', '@']) => "unsupported compiler option",
        _ => OTHER,
    }
}

pub(super) fn crate_type(value: &str) -> &str {
    match value {
        "bin"
        | "lib"
        | "rlib"
        | "dylib"
        | "cdylib"
        | "staticlib"
        | "proc-macro"
        | "test harness"
        | "No crate-type passed"
        | "multiple"
        | "invalid" => value,
        _ if value.contains(',') => "multiple",
        _ => "invalid",
    }
}

fn canonical_peer(value: &str) -> String {
    if crate::util::validate_worker_name(value).is_ok() {
        value.to_owned()
    } else {
        OTHER.to_owned()
    }
}

pub(super) fn record_peer(map: &mut HashMap<String, usize>, peer: &str, count: usize) {
    add_count(map, peer, count, usize::saturating_add);
}

#[derive(Default)]
struct LanguageLabels {
    coarse: HashSet<String>,
    advanced: HashSet<String>,
}

fn language_labels() -> &'static LanguageLabels {
    static LABELS: OnceLock<LanguageLabels> = OnceLock::new();
    LABELS.get_or_init(|| {
        let mut labels = LanguageLabels::default();
        for lang in Language::ALL {
            labels.coarse.insert(CompilerKind::lang_kind(lang));
            labels
                .advanced
                .insert(CompilerKind::Rust.lang_comp_kind(lang));
            for kind in CCompilerKind::ALL {
                labels
                    .advanced
                    .insert(CompilerKind::C(kind).lang_comp_kind(lang));
            }
        }
        labels
    })
}

impl PerLanguageCount {
    fn normalize(&mut self) {
        let labels = language_labels();
        normalize(
            &mut self.counts,
            |key| {
                if labels.coarse.contains(key) {
                    key
                } else {
                    OTHER
                }
            },
            u64::saturating_add,
        );
        normalize(
            &mut self.adv_counts,
            |key| {
                if labels.advanced.contains(key) {
                    key
                } else {
                    OTHER
                }
            },
            u64::saturating_add,
        );
    }

    fn add_delta(&mut self, rhs: &Self) {
        for (target, source) in [
            (&mut self.counts, &rhs.counts),
            (&mut self.adv_counts, &rhs.adv_counts),
        ] {
            for (key, &value) in source {
                add_count(target, key, value, u64::saturating_add);
            }
        }
    }

    fn validate_delta(&self) -> Result<()> {
        let sum = |map: &HashMap<String, u64>| map.values().copied().fold(0, u64::saturating_add);
        ensure!(
            sum(&self.counts) == sum(&self.adv_counts),
            "executor language counter totals disagree"
        );
        Ok(())
    }
}

impl ServerStats {
    pub(super) fn validate_delta(&self) -> Result<()> {
        self.static_probes.validate_delta()?;
        self.cache_hits.validate_delta()?;
        self.cache_misses.validate_delta()?;
        self.cache_errors.validate_delta()?;
        let total =
            |map: &HashMap<String, usize>| map.values().copied().fold(0, usize::saturating_add);
        ensure!(
            total(&self.not_cached)
                == usize::try_from(self.requests_not_cacheable).unwrap_or(usize::MAX),
            "executor rejection counter totals disagree"
        );
        ensure!(
            total(&self.not_cached_crate_types)
                == self.not_cached.get("crate-type").copied().unwrap_or(0),
            "executor crate-type counter totals disagree"
        );
        Ok(())
    }

    fn add_delta(&mut self, rhs: &Self) {
        self.compile_requests = self.compile_requests.saturating_add(rhs.compile_requests);
        self.requests_unsupported_compiler = self
            .requests_unsupported_compiler
            .saturating_add(rhs.requests_unsupported_compiler);
        self.requests_not_compile = self
            .requests_not_compile
            .saturating_add(rhs.requests_not_compile);
        self.requests_not_cacheable = self
            .requests_not_cacheable
            .saturating_add(rhs.requests_not_cacheable);
        self.requests_executed = self.requests_executed.saturating_add(rhs.requests_executed);
        self.cache_timeouts = self.cache_timeouts.saturating_add(rhs.cache_timeouts);
        self.cache_read_errors = self.cache_read_errors.saturating_add(rhs.cache_read_errors);
        self.non_cacheable_compilations = self
            .non_cacheable_compilations
            .saturating_add(rhs.non_cacheable_compilations);
        self.forced_recaches = self.forced_recaches.saturating_add(rhs.forced_recaches);
        self.cache_write_errors = self
            .cache_write_errors
            .saturating_add(rhs.cache_write_errors);
        self.cache_writes = self.cache_writes.saturating_add(rhs.cache_writes);
        self.cache_write_duration = self
            .cache_write_duration
            .saturating_add(rhs.cache_write_duration);
        self.cache_read_hit_duration = self
            .cache_read_hit_duration
            .saturating_add(rhs.cache_read_hit_duration);
        self.compilations = self.compilations.saturating_add(rhs.compilations);
        self.compiler_write_duration = self
            .compiler_write_duration
            .saturating_add(rhs.compiler_write_duration);
        self.compile_fails = self.compile_fails.saturating_add(rhs.compile_fails);
        self.dist_errors = self.dist_errors.saturating_add(rhs.dist_errors);
        self.cache_errors.add_delta(&rhs.cache_errors);
        self.static_probes.add_delta(&rhs.static_probes);
        self.cache_hits.add_delta(&rhs.cache_hits);
        self.cache_misses.add_delta(&rhs.cache_misses);
        for (target, source) in [
            (&mut self.not_cached, &rhs.not_cached),
            (
                &mut self.not_cached_crate_types,
                &rhs.not_cached_crate_types,
            ),
        ] {
            for (key, &value) in source {
                add_count(target, key, value, usize::saturating_add);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    fn apply(state: &mut StatsAccumulator, delta: ServerStats) {
        state.apply(&StatsDelta::new(delta));
    }

    #[test]
    fn arbitrary_executor_labels_collapse_into_bounded_categories() -> Result<()> {
        let mut state = StatsAccumulator::default();
        for index in 0..512_u64 {
            let mut delta = ServerStats::default();
            let raw = format!("untrusted-{index}");
            delta.requests_not_cacheable = 2;
            delta.not_cached.insert("crate-type".into(), 1);
            delta.not_cached.insert(raw.clone(), 1);
            delta.not_cached_crate_types.insert(raw.clone(), 1);
            delta.cache_hits.counts.insert(raw.clone(), 2);
            delta.cache_hits.adv_counts.insert(raw, 2);
            delta.dist_compiles.insert(format!("{index:064x}"), 1);
            delta.validate_delta()?;
            apply(&mut state, delta);
            if index == 255 {
                state.current = ServerStats::default();
            }
        }
        let lifetime = &state.lifetime;
        assert_eq!(lifetime.requests_not_cacheable, 1024);
        assert_eq!(lifetime.not_cached.len(), 2);
        assert_eq!(lifetime.not_cached.get(OTHER), Some(&512));
        assert_eq!(
            lifetime.not_cached_crate_types,
            HashMap::from([("invalid".into(), 512)])
        );
        assert_eq!(lifetime.cache_hits.all(), 1024);
        assert_eq!(lifetime.cache_hits.counts.len(), 1);
        assert_eq!(lifetime.cache_hits.adv_counts.len(), 1);
        assert_eq!(lifetime.dist_compiles.len(), MAX_PEERS + 1);
        assert_eq!(lifetime.dist_compiles.values().sum::<usize>(), 512);
        assert_eq!(lifetime.dist_compiles.get(OTHER), Some(&(512 - MAX_PEERS)));
        assert_eq!(
            state.current.dist_compiles,
            HashMap::from([(OTHER.into(), 256)])
        );
        Ok(())
    }

    #[test]
    fn large_peer_batch_preserves_previously_admitted_late_identity() {
        let mut state = StatsAccumulator::default();
        let known = "worker-z".to_owned();
        let mut first = ServerStats::default();
        for index in 0..256_u64 {
            first.dist_compiles.insert(format!("{index:064x}"), 0);
        }
        record_peer(&mut first.dist_compiles, &known, 1);
        apply(&mut state, first);
        assert_eq!(state.lifetime.dist_compiles.len(), 1);
        state.current = ServerStats::default();
        let mut delta = ServerStats::default();
        for index in 0..8192_u64 {
            delta.dist_compiles.insert(format!("{index:064x}"), 1);
        }
        delta.dist_compiles.insert(known.clone(), 7);
        delta.dist_compiles.insert("invalid worker!".into(), 3);
        delta.dist_compiles.insert("invalid peer".into(), 5);
        apply(&mut state, delta);
        assert_eq!(state.current.dist_compiles.len(), MAX_PEERS + 1);
        assert_eq!(state.current.dist_compiles.get(&known), Some(&7));
        assert_eq!(state.lifetime.dist_compiles.get(&known), Some(&8));
        assert_eq!(state.current.dist_compiles.values().sum::<usize>(), 8207);
        assert_eq!(
            state.current.dist_compiles.get(OTHER),
            Some(&(8192 - (MAX_PEERS - 1) + 8))
        );
    }

    #[test]
    fn executor_deltas_are_validated_and_totals_saturate_without_overflow() -> Result<()> {
        let mut state = StatsAccumulator::default();
        let invalid = ServerStats {
            requests_not_cacheable: 1,
            ..ServerStats::default()
        };
        assert!(invalid.validate_delta().is_err());
        let mut delta = ServerStats {
            compile_requests: u64::MAX,
            cache_write_duration: Duration::MAX,
            ..ServerStats::default()
        };
        delta.cache_hits.counts.insert("Rust".into(), u64::MAX);
        delta.cache_hits.adv_counts.insert("rust".into(), u64::MAX);
        delta
            .cache_misses
            .counts
            .insert("Rust".into(), u64::MAX / 2);
        delta
            .cache_misses
            .adv_counts
            .insert("rust".into(), u64::MAX / 2);
        delta.validate_delta()?;
        apply(&mut state, delta);
        assert_rust_hit_rate(&state.lifetime, "66.67 %");
        let mut next = ServerStats {
            compile_requests: 1,
            cache_write_duration: Duration::from_nanos(1),
            ..ServerStats::default()
        };
        next.cache_hits
            .increment(&CompilerKind::Rust, Language::Rust);
        next.cache_misses.counts.insert("Rust".into(), u64::MAX);
        next.cache_misses.adv_counts.insert("rust".into(), u64::MAX);
        next.validate_delta()?;
        apply(&mut state, next);
        assert_eq!(state.current.compile_requests, u64::MAX);
        assert_eq!(state.lifetime.compile_requests, u64::MAX);
        assert_eq!(state.lifetime.cache_write_duration, Duration::MAX);
        assert_eq!(state.lifetime.cache_hits.all(), u64::MAX);
        assert_eq!(state.lifetime.cache_misses.all(), u64::MAX);
        assert_rust_hit_rate(&state.current, "50.00 %");
        assert_rust_hit_rate(&state.lifetime, "50.00 %");
        state.current = ServerStats::default();
        let mut miss = ServerStats::default();
        miss.cache_misses
            .increment(&CompilerKind::Rust, Language::Rust);
        apply(&mut state, miss);
        assert_rust_hit_rate(&state.current, "0.00 %");
        assert_rust_hit_rate(&state.lifetime, "50.00 %");
        Ok(())
    }

    fn assert_rust_hit_rate(stats: &ServerStats, expected: &str) {
        for (advanced, language) in [(false, "Rust"), (true, "rust")] {
            let rows = stats.stats_rows(advanced);
            let rates = rows
                .iter()
                .filter(|(label, _, _)| label.starts_with("Cache hits rate"))
                .map(|(label, value, _)| (label.as_str(), value.as_str()))
                .collect::<BTreeMap<_, _>>();
            let label = format!("Cache hits rate ({language})");
            assert_eq!(
                rates,
                BTreeMap::from([("Cache hits rate", expected), (label.as_str(), expected)])
            );
        }
    }

    #[test]
    fn rejection_categories_preserve_known_types_and_bound_invalid_combinations() {
        let mut delta = ServerStats::default();
        for index in 0..1024 {
            delta.record_not_cacheable("crate-type", Some(&format!("unknown-{index}")));
            delta.record_not_cacheable("crate-type", Some(&format!("bin,unknown-{index}")));
        }
        delta.record_not_cacheable("crate-type", Some("proc-macro"));
        assert_eq!(delta.not_cached_crate_types.len(), 3);
        assert_eq!(delta.not_cached_crate_types.get("invalid"), Some(&1024));
        assert_eq!(delta.not_cached_crate_types.get("multiple"), Some(&1024));
        assert_eq!(delta.not_cached_crate_types.get("proc-macro"), Some(&1));
    }
}
