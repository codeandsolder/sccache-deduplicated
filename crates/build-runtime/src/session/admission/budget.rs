//! Bound partial admission metadata without charging a shared immutable allocation per ticket.
use super::{AdmissionPolicy, InputManifest, Negotiation, OwnerCompilePermit};
use crate::{ContentId, TreeId, wire::ActionRequest};
use anyhow::{Context, Result, ensure};
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, PoisonError};

#[derive(Default)]
pub(in crate::session) struct NegotiationBudget(Mutex<Usage>);

#[derive(Default)]
struct Usage {
    used: usize,
    // Address identity, never just TreeId: eviction can create a second live allocation.
    // Every indexed address remains pinned by at least one NegotiationCharge::pins.
    allocations: BTreeMap<usize, Allocation>,
}

struct Allocation {
    users: usize,
    bytes: usize,
}

impl NegotiationBudget {
    #[cfg(test)]
    pub(in crate::session) fn used(&self) -> usize {
        self.0.lock().unwrap_or_else(PoisonError::into_inner).used
    }
}

pub(super) struct NegotiationCharge {
    budget: Arc<NegotiationBudget>,
    private: usize,
    pins: Vec<Arc<InputManifest>>,
}

impl NegotiationCharge {
    pub(super) const fn new(budget: Arc<NegotiationBudget>) -> Self {
        Self {
            budget,
            private: 0,
            pins: Vec::new(),
        }
    }

    pub(super) fn retain(
        &mut self,
        request: &ActionRequest,
        policy: &AdmissionPolicy,
        inputs: &BTreeMap<TreeId, Arc<InputManifest>>,
        added: &[TreeId],
        limit: usize,
    ) -> Result<()> {
        if self.private != 0 && added.is_empty() {
            return Ok(());
        }
        // collect_action_inputs reports each newly inserted verified TreeId once.
        // Arc identity cannot repeat across distinct IDs. Replays produce no additions.
        let mut private = if self.private == 0 {
            request_bytes(request, policy)?
        } else {
            0
        };
        let mut pending = Vec::with_capacity(added.len());
        for id in added {
            let input = inputs.get(id).context("newly collected manifest missing")?;
            // Map entry in this ticket and growable pin-vector slot.
            private = private.saturating_add(
                4 * size_of::<(TreeId, Arc<InputManifest>)>() + 2 * size_of::<Arc<InputManifest>>(),
            );
            pending.push((
                Arc::as_ptr(input).addr(),
                input,
                super::input_manifest_bytes(input)?,
            ));
        }
        let mut state = self
            .budget
            .0
            .lock()
            .map_err(|_| anyhow::anyhow!("native negotiation budget poisoned"))?;
        let new_bytes = pending
            .iter()
            .filter(|(key, _, _)| !state.allocations.contains_key(key))
            .try_fold(0usize, |sum, (_, _, bytes)| {
                sum.checked_add(Self::allocation_bytes(*bytes))
            })
            .context("native input negotiation metadata size overflow")?;
        let used = state.used;
        let next = used
            .checked_add(private)
            .and_then(|v| v.checked_add(new_bytes));
        ensure!(
            next.is_some_and(|v| v <= limit),
            "native input negotiation metadata budget exceeded (used={used}, additional_private={private}, additional_unique={new_bytes}, limit={limit})"
        );
        // No fallible state change before admission succeeds. For every registered key
        // the ticket owns a strong reference until its Drop has updated the index.
        for (key, input, bytes) in pending {
            let a = state.allocations.entry(key).or_insert_with(|| Allocation {
                users: 0,
                bytes: Self::allocation_bytes(bytes),
            });
            a.users += 1;
            self.pins.push(Arc::clone(input));
        }
        state.used = used + private + new_bytes;
        drop(state);
        self.private += private;
        Ok(())
    }

    const fn allocation_bytes(body: usize) -> usize {
        body.saturating_add(4 * size_of::<(usize, Allocation)>())
    }
}

impl Drop for NegotiationCharge {
    fn drop(&mut self) {
        // Immediate promotions never retained negotiation metadata.
        if self.private == 0 {
            return;
        }
        let mut state = self.budget.0.lock().unwrap_or_else(PoisonError::into_inner);
        state.used -= self.private;
        for input in &self.pins {
            let key = Arc::as_ptr(input).addr();
            if let std::collections::btree_map::Entry::Occupied(mut entry) =
                state.allocations.entry(key)
            {
                entry.get_mut().users -= 1;
                if entry.get().users == 0 {
                    let bytes = entry.remove().bytes;
                    state.used -= bytes;
                }
            } else {
                debug_assert!(false, "live negotiation allocation is not registered");
            }
        }
        drop(state);
        // Pins are released only after the lock is dropped.
    }
}

fn request_bytes(request: &ActionRequest, policy: &AdmissionPolicy) -> Result<usize> {
    // Charge the owned request, policy and the permit's copy of the
    // fingerprint, including allocation overhead for their collections.
    let fingerprint_entries = request.fingerprint.components.len().saturating_add(
        request
            .result_fingerprint
            .as_ref()
            .map_or(0, |f| f.components.len()),
    );
    let nodes = fingerprint_entries
        .saturating_mul(4 * size_of::<(String, ContentId)>())
        .saturating_add(
            request
                .input_trees
                .len()
                .saturating_mul(2 * size_of::<TreeId>()),
        )
        .saturating_add(
            request
                .root
                .recipe
                .layers
                .len()
                .saturating_mul(2 * size_of::<crate::recipe::TreeLayer>()),
        )
        .saturating_add(
            request
                .root
                .recipe
                .hardlinks
                .len()
                .saturating_mul(2 * size_of::<(crate::TreePath, crate::TreePath)>()),
        )
        .saturating_add(
            request
                .required_outputs
                .len()
                .saturating_add(request.optional_outputs.len())
                .saturating_mul(2 * size_of::<(String, crate::OutputKind)>()),
        )
        .saturating_add(
            request
                .early_outputs
                .len()
                .saturating_mul(2 * size_of::<String>()),
        );
    Ok(
        usize::try_from(sccache_binary_codec::encoding().encoded_size(&(request, policy))?)?
            .saturating_mul(2)
            .saturating_add(nodes)
            .saturating_add(size_of::<Negotiation>())
            .saturating_add(size_of::<OwnerCompilePermit>()),
    )
}
