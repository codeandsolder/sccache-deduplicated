//! Authenticated lifecycle events establish monotonic phase lower bounds.
//! A heartbeat captured before an event must not undo it.

use sccache::{
    build_runtime::wire::NativeJobPhase,
    dist::{JobId, NativeJobProgress, NativeQueueSnapshot},
};
use std::time::Instant;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Milestone {
    phase: NativeJobPhase,
    reached: Instant,
}

impl Milestone {
    pub(crate) const fn reached(phase: NativeJobPhase, now: Instant) -> Self {
        Self {
            phase,
            reached: now,
        }
    }

    pub(crate) fn advance(slot: &mut Option<Self>, phase: NativeJobPhase, now: Instant) {
        if slot.is_none_or(|previous| phase > previous.phase) {
            *slot = Some(Self::reached(phase, now));
        }
    }

    pub(crate) fn apply_progress(self, progress: &mut NativeJobProgress, now: Instant) -> bool {
        if progress.phase >= self.phase {
            return false;
        }
        let was_executing = progress.phase == NativeJobPhase::Executing;
        *progress = self.progress(now);
        was_executing
    }

    fn progress(self, now: Instant) -> NativeJobProgress {
        NativeJobProgress {
            phase: self.phase,
            phase_nanoseconds: u64::try_from(
                now.saturating_duration_since(self.reached).as_nanos(),
            )
            .unwrap_or(u64::MAX),
            remaining_input_bytes: 0,
            remaining_input_blobs: 0,
        }
    }

    pub(crate) fn apply(self, queue: &mut NativeQueueSnapshot, id: JobId, now: Instant) -> bool {
        if let Some(progress) = queue.jobs.get_mut(&id) {
            if progress.phase >= self.phase {
                return false;
            }
            if self.apply_progress(progress, now) {
                queue.compiler_active = queue.compiler_active.saturating_sub(1);
            }
        } else {
            queue.jobs.insert(id, self.progress(now));
        }
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[test]
    fn native_milestones_override_delayed_heartbeat_without_rewinding() {
        let now = Instant::now();
        let id = JobId(42);
        let mut state = None;
        Milestone::advance(&mut state, NativeJobPhase::Ready, now);
        let mut queue = crate::peer::scheduler_tests::fixture_compute_placement().queue;
        state.unwrap().apply(&mut queue, id, now);
        assert_eq!(queue.jobs[&id].phase, NativeJobPhase::Ready);
        queue.jobs.get_mut(&id).unwrap().phase = NativeJobPhase::Executing;
        queue.compiler_active = 1;
        state.unwrap().apply(&mut queue, id, now);
        assert_eq!(queue.jobs[&id].phase, NativeJobPhase::Executing);
        Milestone::advance(&mut state, NativeJobPhase::Publishing, now);
        Milestone::advance(
            &mut state,
            NativeJobPhase::Ready,
            now + Duration::from_secs(1),
        );
        state
            .unwrap()
            .apply(&mut queue, id, now + Duration::from_secs(2));
        assert_eq!(queue.jobs[&id].phase, NativeJobPhase::Publishing);
        assert_eq!(queue.jobs[&id].phase_nanoseconds, 2_000_000_000);
        assert_eq!(queue.compiler_active, 0);
        assert_eq!(queue.compiler_demand(std::iter::once(id)), 0);
        assert!(queue.valid());
    }
}
