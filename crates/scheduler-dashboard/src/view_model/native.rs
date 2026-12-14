use super::display_count;
use crate::{AdmissionStats, Job, MetricSeries, Sample};
use sccache_build::wire::NativeJobPhase;

pub(crate) fn admission_window(
    history: &[Sample],
    now: u64,
    current: AdmissionStats,
    seconds: u64,
) -> Option<(u64, AdmissionStats)> {
    let start = now.checked_sub(seconds)?;
    let baseline = history
        .iter()
        .rev()
        .find(|sample| sample.unix_secs <= start && sample.admission.is_some())?;
    let elapsed = now.checked_sub(baseline.unix_secs)?;
    // A long gap is not a measurement of the requested rolling window.
    if elapsed > seconds + 10 {
        return None;
    }
    Some((elapsed, current.since(baseline.admission?)?))
}

fn hit_rate_value(counts: AdmissionStats) -> Option<f64> {
    let total = display_count(counts.hits) + display_count(counts.misses);
    (total > 0.0).then(|| 100.0 * display_count(counts.hits) / total)
}

pub(crate) fn hit_rate(counts: AdmissionStats) -> String {
    hit_rate_value(counts).map_or_else(|| "—".into(), |rate| format!("{rate:.1}%"))
}

pub(crate) fn admission_history(history: &[Sample]) -> Vec<MetricSeries> {
    [(60, "1-minute hit rate"), (300, "5-minute hit rate")]
        .into_iter()
        .map(|(window, label)| {
            let points = history
                .iter()
                .enumerate()
                .map(|(index, sample)| {
                    let ratio = sample
                        .admission
                        .and_then(|counts| {
                            admission_window(&history[..index], sample.unix_secs, counts, window)
                        })
                        .and_then(|(_, counts)| hit_rate_value(counts));
                    (display_count(sample.unix_secs), ratio)
                })
                .collect();
            MetricSeries {
                key: label.into(),
                label: label.into(),
                points,
            }
        })
        .collect()
}

pub(crate) const fn worker_role(compiler_slots: u32) -> &'static str {
    if compiler_slots != 0 {
        "CAS execution"
    } else {
        "Storage only"
    }
}

pub(crate) const fn phase_label(phase: NativeJobPhase) -> &'static str {
    match phase {
        NativeJobPhase::Assigned => "Assigned",
        NativeJobPhase::Queued => "Queued",
        NativeJobPhase::Staging => "Staging inputs",
        NativeJobPhase::Ready => "Ready to compile",
        NativeJobPhase::Executing => "Compiling",
        NativeJobPhase::AwaitingPublication => "Waiting to publish",
        NativeJobPhase::Publishing => "Publishing outputs",
        NativeJobPhase::Terminal => "Finished",
    }
}

#[derive(Clone, Copy, Default, PartialEq, Eq)]
pub(crate) enum JobSort {
    #[default]
    Oldest,
    Newest,
    InputBacklog,
    Worker,
    Phase,
}

impl JobSort {
    pub(crate) const ALL: [(Self, &'static str, &'static str); 5] = [
        (Self::Oldest, "oldest", "Oldest first"),
        (Self::Newest, "newest", "Newest first"),
        (Self::InputBacklog, "input", "Largest input backlog"),
        (Self::Worker, "worker", "Worker"),
        (Self::Phase, "phase", "Execution phase"),
    ];

    pub(crate) fn value(self) -> &'static str {
        Self::ALL
            .iter()
            .find(|(sort, _, _)| *sort == self)
            .map_or("oldest", |(_, value, _)| *value)
    }

    pub(crate) fn from_value(value: &str) -> Self {
        Self::ALL
            .iter()
            .find(|(_, key, _)| *key == value)
            .map_or(Self::Oldest, |(sort, _, _)| *sort)
    }

    fn compare(self, a: &Job, b: &Job) -> std::cmp::Ordering {
        let age = || known_order(a.assigned_at_ms, b.assigned_at_ms, false);
        let order = match self {
            Self::Oldest => age(),
            Self::Newest => known_order(a.assigned_at_ms, b.assigned_at_ms, true),
            Self::InputBacklog => {
                known_order(a.remaining_input_bytes, b.remaining_input_bytes, true)
            }
            Self::Worker => a.worker.cmp(&b.worker).then_with(age),
            Self::Phase => phase_rank(a)
                .cmp(&phase_rank(b))
                .then_with(|| job_phase(a).cmp(job_phase(b)))
                .then_with(age),
        };
        order.then_with(|| a.id.cmp(&b.id))
    }
}

fn known_order(a: Option<u64>, b: Option<u64>, descending: bool) -> std::cmp::Ordering {
    match (a, b) {
        (Some(a), Some(b)) => {
            if descending {
                b.cmp(&a)
            } else {
                a.cmp(&b)
            }
        }
        (Some(_), None) => std::cmp::Ordering::Less,
        (None, Some(_)) => std::cmp::Ordering::Greater,
        (None, None) => std::cmp::Ordering::Equal,
    }
}

fn phase_rank(job: &Job) -> (bool, Option<NativeJobPhase>) {
    let phase = job.native_phase.or(match job.state.as_str() {
        "Assigning" | "pending" => Some(NativeJobPhase::Assigned),
        "ready" => Some(NativeJobPhase::Ready),
        "started" => Some(NativeJobPhase::Executing),
        "complete" => Some(NativeJobPhase::Terminal),
        _ => None,
    });
    (phase.is_none(), phase)
}

pub(crate) const fn job_phase(job: &Job) -> &str {
    match job.native_phase {
        Some(phase) => phase_label(phase),
        None => job.state.as_str(),
    }
}

fn job_matches(job: &Job, terms: &[&str]) -> bool {
    if terms.is_empty() {
        return true;
    }
    // All terms must match, across any combination of fields.
    let mut fields = vec![
        job.id.as_str(),
        job.worker.as_str(),
        job.worker_id.as_str(),
        job.state.as_str(),
        job_phase(job),
    ];
    let raw_phase = job.native_phase.map(|phase| format!("{phase:?}"));
    if let Some(phase) = raw_phase.as_deref() {
        fields.push(phase);
    }
    if let Some(description) = &job.description {
        fields.extend([
            description.executable.as_str(),
            description.subject.as_deref().unwrap_or_default(),
            description.target.as_deref().unwrap_or_default(),
            description.requester.as_deref().unwrap_or_default(),
        ]);
    }
    let text = fields.join(" ").to_lowercase();
    terms.iter().all(|&term| text.contains(term))
}

pub(crate) fn matching_jobs(jobs: &[Job], query: &str, phase: &str, sort: JobSort) -> Vec<String> {
    let query = query.to_lowercase();
    let terms = query.split_whitespace().collect::<Vec<_>>();
    let mut matching: Vec<_> = jobs
        .iter()
        .filter(|job| (phase.is_empty() || job_phase(job) == phase) && job_matches(job, &terms))
        .collect();
    matching.sort_unstable_by(|a, b| sort.compare(a, b));
    matching.into_iter().map(|job| job.id.clone()).collect()
}

pub(crate) fn input_coverage(job: &Job) -> Option<f64> {
    if job.native_phase == Some(NativeJobPhase::Terminal) {
        return None;
    }
    let total = job.description.as_ref()?.input_bytes;
    let remaining = job.remaining_input_bytes?;
    if total == 0 || remaining > total {
        return None;
    }
    Some(100.0 * display_count(total - remaining) / display_count(total))
}

#[cfg(test)]
mod admission_tests {
    use super::*;
    use crate::Totals;
    #[test]
    fn rolling_window_requires_coverage_and_monotonic_counters() {
        let counts = AdmissionStats {
            hits: 9,
            misses: 1,
            ..Default::default()
        };
        let history = [Sample {
            unix_secs: 99,
            totals: Some(Totals::default()),
            admission: Some(AdmissionStats {
                hits: 4,
                ..Default::default()
            }),
        }];
        let (elapsed, delta) = admission_window(&history, 400, counts, 300).unwrap();
        assert_eq!(elapsed, 301);
        assert_eq!(delta.hits, 5);
        assert_eq!(delta.misses, 1);
        assert_eq!(hit_rate(delta), "83.3%");
        assert!(admission_window(&history, 400, counts, 900).is_none());
        assert!(admission_window(&history, 420, counts, 300).is_none());
        assert!(admission_window(&history, 400, AdmissionStats::default(), 300).is_none());
        assert_eq!(hit_rate(AdmissionStats::default()), "—");
    }

    #[test]
    fn history_uses_deltas_and_keeps_idle_gaps() {
        let sample = |unix_secs, hits, misses| Sample {
            unix_secs,
            totals: Some(Totals::default()),
            admission: Some(AdmissionStats {
                hits,
                misses,
                ..Default::default()
            }),
        };
        let history = [
            sample(0, 0, 0),
            sample(60, 3, 1),
            sample(120, 3, 1),
            sample(300, 8, 2),
        ];
        let series = admission_history(&history);
        assert!(series[0].points[0].1.is_none());
        assert!(
            series[0].points[1]
                .1
                .is_some_and(|rate| (rate - 75.0).abs() < f64::EPSILON)
        );
        assert!(series[0].points[2].1.is_none());
        assert!(
            series[1].points[3]
                .1
                .is_some_and(|rate| (rate - 80.0).abs() < f64::EPSILON)
        );
    }

    #[test]
    fn worker_label_distinguishes_storage_from_compute() {
        assert_eq!(worker_role(8), "CAS execution");
        assert_eq!(worker_role(0), "Storage only");
    }
}

#[cfg(test)]
mod job_tests {
    use super::*;
    #[test]
    fn sort_controls_roundtrip() {
        for (sort, key, _) in JobSort::ALL {
            assert_eq!(sort.value(), key);
            assert!(JobSort::from_value(key) == sort);
        }
        assert!(JobSort::from_value("invalid") == JobSort::Oldest);
    }

    fn job(id: &str, name: &str, phase: NativeJobPhase, remaining: u64) -> Job {
        Job {
            trace_id: None,
            id: id.into(),
            worker: "acer".into(),
            worker_id: "worker-id".into(),
            state: "started".into(),
            description: Some(crate::JobDescription {
                executable: "rustc".into(),
                subject: Some(name.into()),
                target: Some("x86_64".into()),
                requester: Some("client-id".into()),
                input_bytes: 100,
                input_blobs: 5,
            }),
            native_phase: Some(phase),
            native_phase_observed_ns: None,
            assigned_at_ms: Some(0),
            state_since_ms: None,
            remaining_input_bytes: Some(remaining),
            remaining_input_blobs: None,
            predicted_completion_secs: None,
        }
    }
    #[test]
    fn phase_sort_orders_native_progress_and_scheduler_only_jobs() {
        let mut pending = job("pending", "serde", NativeJobPhase::Assigned, 0);
        pending.native_phase = None;
        pending.state = "pending".into();
        let mut unknown = pending.clone();
        unknown.id = "unknown".into();
        unknown.state = "Missing scheduler state".into();
        let mut ready = pending.clone();
        ready.id = "ready".into();
        ready.state = "ready".into();
        let jobs = [
            job("publish", "serde", NativeJobPhase::Publishing, 0),
            unknown,
            ready,
            job("execute", "serde", NativeJobPhase::Executing, 0),
            pending,
            job("staging", "serde", NativeJobPhase::Staging, 10),
        ];
        assert_eq!(
            matching_jobs(&jobs, "", "", JobSort::Phase),
            [
                "pending", "staging", "ready", "execute", "publish", "unknown"
            ]
        );
    }

    #[test]
    fn search_combines_fields_and_sort_preserves_unknowns() {
        let jobs = [
            job("1", "serde", NativeJobPhase::Staging, 10),
            job("2", "syn", NativeJobPhase::Executing, 0),
            job("3", "serde", NativeJobPhase::Staging, 40),
        ];
        assert_eq!(
            matching_jobs(
                &jobs,
                "RUSTC serde acer",
                "Staging inputs",
                JobSort::InputBacklog
            ),
            ["3", "1"]
        );
        assert_eq!(
            matching_jobs(&jobs, "syn compiling", "", JobSort::Newest),
            ["2"]
        );
        assert_eq!(
            matching_jobs(&jobs, "syn serde", "", JobSort::Oldest),
            [] as [std::string::String; 0]
        );
        assert!(
            input_coverage(&jobs[0]).is_some_and(|coverage| (coverage - 90.0).abs() < f64::EPSILON)
        );
        assert_eq!(
            input_coverage(&job("4", "serde", NativeJobPhase::Staging, 101)),
            None
        );
        assert_eq!(
            input_coverage(&job("4", "serde", NativeJobPhase::Terminal, 0)),
            None
        );
        let mut unknown = job("4", "serde", NativeJobPhase::Staging, 0);
        unknown.assigned_at_ms = None;
        unknown.remaining_input_bytes = None;
        assert_eq!(
            matching_jobs(&[unknown.clone(), jobs[0].clone()], "", "", JobSort::Oldest),
            ["1", "4"]
        );
        assert_eq!(
            matching_jobs(&[unknown, jobs[0].clone()], "", "", JobSort::Newest),
            ["1", "4"]
        );
    }
}
