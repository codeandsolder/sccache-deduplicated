//! Independent, expiring phase-service estimates. Publication measures local
//! CAS service; commit measures scheduler-observed post-negotiation latency.
use super::MAX_AGE;
use sccache::build_runtime::wire::ActionObservation;
use std::time::{Duration, Instant};

#[derive(Debug, Clone, Copy)]
pub(super) struct TimedMean {
    pub value: u64,
    pub seen: Instant,
}

#[derive(Clone, Default)]
pub(super) struct OverheadHistory {
    pub staging: Option<TimedMean>,
    pub publication: Option<TimedMean>,
    pub commit: Option<TimedMean>,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct PhaseCost {
    #[serde(rename = "staging_nanoseconds")]
    pub staging: u64,
    #[serde(rename = "publication_nanoseconds")]
    pub publication: u64,
    #[serde(rename = "commit_nanoseconds")]
    pub commit: u64,
}

fn update(slot: &mut Option<TimedMean>, sample: Option<u64>, now: Instant) {
    let Some(value) = sample.filter(|&value| value <= 60_000_000_000) else {
        return;
    };
    let value = slot
        .filter(|old| now.saturating_duration_since(old.seen) < MAX_AGE)
        .map_or(value, |old| super::smooth(old.value, value));
    *slot = Some(TimedMean { value, seen: now });
}

impl OverheadHistory {
    pub(super) fn observe(&mut self, observation: ActionObservation, now: Instant) {
        update(&mut self.staging, observation.warm_staging_nanoseconds, now);
        update(
            &mut self.publication,
            observation.publication_setup_nanoseconds,
            now,
        );
    }

    pub(super) fn observe_commit(&mut self, elapsed: Duration, now: Instant) {
        update(
            &mut self.commit,
            u64::try_from(elapsed.as_nanos()).ok(),
            now,
        );
    }

    pub(super) fn estimate(&self, now: Instant) -> PhaseCost {
        let current = |sample: Option<TimedMean>| {
            sample
                .filter(|sample| now.saturating_duration_since(sample.seen) < MAX_AGE)
                .map_or(0, |sample| sample.value)
        };
        PhaseCost {
            staging: current(self.staging),
            publication: current(self.publication),
            commit: current(self.commit),
        }
    }
}

impl PhaseCost {
    pub(super) const fn valid(self) -> bool {
        self.staging <= 60_000_000_000
            && self.publication <= 60_000_000_000
            && self.commit <= 60_000_000_000
    }

    pub const fn staging(self) -> Duration {
        Duration::from_nanos(self.staging)
    }

    pub const fn publication(self) -> Duration {
        Duration::from_nanos(self.publication)
    }

    pub const fn commit(self) -> Duration {
        Duration::from_nanos(self.commit)
    }

    pub const fn publication_slot(self) -> Duration {
        self.publication().saturating_add(self.commit())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn native_overhead_only_updates_present_samples_and_expires_independently() {
        let now = Instant::now();
        let mut history = OverheadHistory::default();
        let first = ActionObservation {
            warm_staging_nanoseconds: Some(10_000_000),
            worker_timing: None,
            publication_setup_nanoseconds: Some(20_000_000),
            execution_nanoseconds: 50_000_000,
        };
        history.observe(first, now);
        history.observe_commit(Duration::from_millis(8), now);
        let later = now + Duration::from_secs(60);
        history.observe(
            ActionObservation {
                warm_staging_nanoseconds: None,
                publication_setup_nanoseconds: Some(40_000_000),
                ..first
            },
            later,
        );
        let estimate = history.estimate(later);
        assert_eq!(estimate.staging, 10_000_000);
        assert_eq!(estimate.commit, 8_000_000);
        assert!((20_000_001..40_000_000).contains(&estimate.publication));
        assert_eq!(
            history.estimate(now + MAX_AGE),
            PhaseCost {
                staging: 0,
                publication: estimate.publication,
                commit: 0,
            }
        );
        assert_eq!(history.estimate(later + MAX_AGE), PhaseCost::default());
    }
}
