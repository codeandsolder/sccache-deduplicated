//! Worker-owned phase evidence and scheduler-overlaid milestones are separate:
//! incremental telemetry validates the raw inventory without scanning it, and
//! headroom reflects the effective queue plus unobserved reservations.
use sccache::{
    build_runtime::wire::NativeJobPhase as Phase,
    dist::{JobId, NativeQueueDelta, NativeQueueSnapshot},
};
use std::collections::HashMap;

#[derive(Clone, Default)]
pub(super) struct Observation {
    phases: HashMap<JobId, Phase>,
    raw_active: usize,
    raw_compiler_active: u32,
    active: usize,
    unobserved: usize,
    overridden_executing: u32,
}

fn occupied(phase: Option<Phase>) -> usize {
    usize::from(phase.is_some_and(|phase| phase != Phase::Terminal))
}

fn overridden(raw: Option<Phase>, effective: Option<Phase>) -> u32 {
    u32::from(
        raw == Some(Phase::Executing) && effective.is_some_and(|phase| phase > Phase::Executing),
    )
}

impl Observation {
    pub(super) fn from_report(queue: &NativeQueueSnapshot) -> Self {
        let phases: HashMap<_, _> = queue
            .jobs
            .iter()
            .map(|(&id, progress)| (id, progress.phase))
            .collect();
        let raw_active = phases
            .values()
            .filter(|&&phase| phase != Phase::Terminal)
            .count();
        Self {
            phases,
            raw_active,
            raw_compiler_active: queue.compiler_active,
            active: raw_active,
            ..Self::default()
        }
    }

    pub(super) fn recount(
        &mut self,
        queue: &mut NativeQueueSnapshot,
        assignments: impl Iterator<Item = JobId>,
    ) {
        self.active = queue
            .jobs
            .values()
            .filter(|progress| progress.phase != Phase::Terminal)
            .count();
        self.unobserved = assignments
            .filter(|id| !queue.jobs.contains_key(id))
            .count();
        self.overridden_executing = self
            .phases
            .iter()
            .map(|(id, &phase)| {
                overridden(
                    Some(phase),
                    queue.jobs.get(id).map(|progress| progress.phase),
                )
            })
            .sum();
        self.refresh_compiler_active(queue);
    }

    pub(super) fn raw_phase(&self, id: JobId) -> Option<Phase> {
        self.phases.get(&id).copied()
    }

    pub(super) fn valid_delta(&self, delta: &NativeQueueDelta) -> bool {
        if !delta.header.jobs.is_empty()
            || !delta.header.valid()
            || delta.changed.len().saturating_add(delta.removed.len())
                > NativeQueueSnapshot::MAX_CAPACITY as usize
        {
            return false;
        }
        let mut count = self.phases.len();
        let mut active = self.raw_active;
        for &id in &delta.removed {
            if delta.changed.contains_key(&id) {
                return false;
            }
            if let Some(phase) = self.raw_phase(id) {
                count -= 1;
                active -= occupied(Some(phase));
            }
        }
        for (&id, progress) in &delta.changed {
            if progress.phase.inputs_ready()
                && (progress.remaining_input_bytes != 0 || progress.remaining_input_blobs != 0)
            {
                return false;
            }
            let previous = self.raw_phase(id);
            if previous.is_none() {
                count += 1;
            }
            active = active - occupied(previous) + occupied(Some(progress.phase));
        }
        count <= NativeQueueSnapshot::MAX_CAPACITY as usize
            && active <= delta.header.capacity as usize
            && (delta.header.capacity != 0 || count == 0)
    }

    pub(super) fn replace(
        &mut self,
        id: JobId,
        previous: Option<Phase>,
        effective: Option<Phase>,
        raw: Option<Phase>,
        assigned: bool,
    ) {
        let previous_raw = self.raw_phase(id);
        if raw != previous_raw {
            if let Some(raw) = raw {
                self.phases.insert(id, raw);
            } else {
                self.phases.remove(&id);
            }
            self.raw_active = self.raw_active - occupied(previous_raw) + occupied(raw);
        }
        self.active = self.active.saturating_sub(occupied(previous)) + occupied(effective);
        self.overridden_executing = self
            .overridden_executing
            .saturating_sub(overridden(previous_raw, previous))
            + overridden(raw, effective);
        if assigned {
            self.unobserved = self
                .unobserved
                .saturating_sub(usize::from(previous.is_none()))
                + usize::from(effective.is_none());
        }
    }

    pub(super) const fn replace_header(&mut self, header: &NativeQueueSnapshot) {
        self.raw_compiler_active = header.compiler_active;
    }

    pub(super) const fn refresh_compiler_active(&self, queue: &mut NativeQueueSnapshot) {
        queue.compiler_active = self
            .raw_compiler_active
            .saturating_sub(self.overridden_executing);
    }

    pub(super) fn reserve(&mut self, observed: bool) {
        self.unobserved += usize::from(!observed);
    }

    pub(super) fn remove_assignment(&mut self, observed: bool) {
        self.unobserved = self.unobserved.saturating_sub(usize::from(!observed));
    }

    pub(super) fn headroom(&self, queue: &NativeQueueSnapshot) -> usize {
        (queue.capacity as usize)
            .saturating_sub(self.active)
            .min(queue.receipt_credits as usize)
            .saturating_sub(self.unobserved)
    }
}
