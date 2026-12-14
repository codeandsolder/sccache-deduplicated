//! An admission reservation has a caller-known ticket before any expensive
//! owner lookup or single-flight acquisition. Only its active claim may
//! publish the final session; cancellation or expiry destroys that claim's
//! authority even if a blocking preparation job is still unwinding.

use super::{
    AdmissionDecision, AdmissionOwnerEvidence, AdmissionReason, InputManifest, Kind,
    NativeLeaseRejected, NativeServiceBusy, NativeSessions, PendingAction, Phase, PlacementInputs,
    Ready, ResolvedInputs, SharedSession, input_manifest_bytes,
};
use crate::{
    ActionKey, ContentId, OwnerAdmission, OwnerCompilePermit, TreeId, TreeManifest,
    wire::{
        ActionRequest, AdmissionPolicy, NativeAdmission, Publisher, RecomputeConstraint,
        RecomputeReserveReply, RecomputeReserveRequest, Ticket,
    },
};
use anyhow::{Result, bail, ensure};
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::{Duration, Instant},
};
use tokio::sync::{OwnedSemaphorePermit, Semaphore, oneshot};

/// The admission slot, rather than an execution slot, owns incomplete
/// manifest negotiation. The deadline is absolute from the first request
/// for metadata, including while a continuation is being validated.
#[derive(Default)]
pub(super) struct AdmissionState {
    attempt: Option<oneshot::Sender<()>>,
    negotiation: Option<Box<Negotiation>>,
    deadline: Option<Instant>,
    replay_absences: BTreeMap<ActionKey, crate::store::AbsenceWitness>,
}

impl AdmissionState {
    pub(super) const fn active(&self) -> bool {
        self.attempt.is_some()
    }

    pub(super) const fn negotiating(&self) -> bool {
        self.deadline.is_some()
    }
}

/// Separate bounded accounting for live negotiations, independent of idle
/// cache eviction. Charge each retained reference conservatively even when
/// several admissions share the same immutable manifest.
struct NegotiationCharge {
    total: Arc<AtomicUsize>,
    bytes: usize,
}

impl NegotiationCharge {
    fn resize(&mut self, bytes: usize, limit: usize) -> Result<()> {
        let additional = bytes.saturating_sub(self.bytes);
        ensure!(
            self.total
                .try_update(Ordering::AcqRel, Ordering::Acquire, |used| {
                    used.checked_add(additional).filter(|&next| next <= limit)
                })
                .is_ok(),
            "native input negotiation metadata budget exceeded"
        );
        self.bytes += additional;
        Ok(())
    }
}

impl Drop for NegotiationCharge {
    fn drop(&mut self) {
        self.total.fetch_sub(self.bytes, Ordering::AcqRel);
    }
}

struct PartialInputs {
    inputs: BTreeMap<TreeId, Arc<InputManifest>>,
    charge: NegotiationCharge,
}

struct Negotiation {
    request: ActionRequest,
    policy: AdmissionPolicy,
    permit: Box<OwnerCompilePermit>,
    owner: Option<AdmissionOwnerEvidence>,
    partial: PartialInputs,
}

struct Claim {
    session: SharedSession,
    ticket: Ticket,
    idle_timeout: Duration,
    session_slots: Arc<Semaphore>,
    negotiation_timeout: Duration,
    negotiation_deadline: Option<Instant>,
}

// Keep cancellation and ownership in one value: dropping the awaiting
// operation releases the claim, even when its reply is never observed.
struct AdmissionAttempt {
    claim: Claim,
    cancelled: oneshot::Receiver<()>,
    negotiation: Option<Box<Negotiation>>,
}

impl AdmissionAttempt {
    async fn run<T>(
        self,
        operation: impl AsyncFnOnce(&Claim, Option<Box<Negotiation>>) -> Result<T>,
    ) -> Result<T> {
        let Self {
            claim,
            cancelled,
            negotiation,
        } = self;
        let operation = Box::pin(operation(&claim, negotiation));
        tokio::select! {
            biased;
            _ = cancelled => Err(NativeLeaseRejected::Expired.into()),
            result = async {
                if let Some(deadline) = claim.negotiation_deadline {
                    tokio::time::timeout_at(deadline.into(), operation)
                        .await
                        .map_err(|_| NativeLeaseRejected::Expired)?
                } else {
                    operation.await
                }
            } => result,
        }
    }
}

impl Claim {
    fn ensure_active(state: &super::Session) -> Result<()> {
        ensure!(
            matches!(&state.phase, Phase::Admitting(admission) if admission.active())
                && state.expires > Instant::now(),
            NativeLeaseRejected::Expired
        );
        Ok(())
    }

    fn publish(
        &self,
        phase: Phase,
        hit_action: Option<ActionKey>,
        recompute_identity: Option<ContentId>,
    ) -> Result<()> {
        {
            let state = NativeSessions::lock(&self.session)?;
            Self::ensure_active(&state)?;
        }
        let capacity = Arc::clone(&self.session_slots)
            .try_acquire_owned()
            .map_err(|_| NativeServiceBusy)?;
        self.publish_with_capacity(phase, hit_action, recompute_identity, capacity)
    }

    fn publish_with_capacity(
        &self,
        phase: Phase,
        hit_action: Option<ActionKey>,
        recompute_identity: Option<ContentId>,
        capacity: OwnedSemaphorePermit,
    ) -> Result<()> {
        let mut state = NativeSessions::lock(&self.session)?;
        Self::ensure_active(&state)?;
        state.capacity = Some(capacity);
        state.hit_action = hit_action;
        state.recompute_identity = recompute_identity;
        state.expires = Instant::now() + self.idle_timeout;
        state.admission_wait = None;
        state.phase = phase;
        state.changes.send_replace(());
        drop(state);
        Ok(())
    }

    fn retain_negotiation(&self, negotiation: Box<Negotiation>) -> Result<()> {
        let mut state = NativeSessions::lock(&self.session)?;
        Self::ensure_active(&state)?;
        let Phase::Admitting(admission) = &mut state.phase else {
            unreachable!("active claim requires admission");
        };
        let deadline = *admission
            .deadline
            .get_or_insert_with(|| Instant::now() + self.negotiation_timeout);
        admission.negotiation = Some(negotiation);
        state.expires = deadline;
        drop(state);
        Ok(())
    }

    fn negotiation_elapsed(&self) -> Option<Duration> {
        self.negotiation_deadline
            .and_then(|deadline| deadline.checked_sub(self.negotiation_timeout))
            .map(|started| started.elapsed())
    }

    fn replay_absence(&self, key: ActionKey) -> Result<Option<crate::store::AbsenceWitness>> {
        let mut state = NativeSessions::lock(&self.session)?;
        Self::ensure_active(&state)?;
        let Phase::Admitting(admission) = &mut state.phase else {
            unreachable!("active claim requires admission");
        };
        let witness = admission.replay_absences.remove(&key);
        drop(state);
        Ok(witness)
    }

    fn retain_replay_absence(
        &self,
        key: ActionKey,
        witness: crate::store::AbsenceWitness,
    ) -> Result<()> {
        const MAX_REPLAY_ABSENCES: usize = 256;
        let mut state = NativeSessions::lock(&self.session)?;
        Self::ensure_active(&state)?;
        let Phase::Admitting(admission) = &mut state.phase else {
            unreachable!("active claim requires admission");
        };
        // Reservation-scoped memory, independently bounded from metadata
        // negotiation. Dropping a witness only causes another real lookup.
        if admission.replay_absences.len() >= MAX_REPLAY_ABSENCES {
            admission
                .replay_absences
                .retain(|_, witness| witness.current());
            if admission.replay_absences.len() >= MAX_REPLAY_ABSENCES {
                admission.replay_absences.pop_first();
            }
        }
        admission.replay_absences.insert(key, witness);
        drop(state);
        Ok(())
    }

    fn observe(&self, observation: crate::FlightObservation) -> Result<()> {
        let mut state = NativeSessions::lock(&self.session)?;
        Self::ensure_active(&state)?;
        state.admission_wait = Some(observation);
        drop(state);
        Ok(())
    }

    fn observation(&self) -> Result<crate::FlightObservation> {
        let state = NativeSessions::lock(&self.session)?;
        let observation = state
            .admission_wait
            .clone()
            .ok_or(NativeLeaseRejected::Expired);
        drop(state);
        Ok(observation?)
    }
}

impl Drop for Claim {
    fn drop(&mut self) {
        if let Ok(mut state) = self.session.lock()
            && let Phase::Admitting(admission) = &mut state.phase
        {
            admission.attempt.take();
            if admission.negotiating() && admission.negotiation.is_none() {
                // A continuation failed or its connection dropped before it
                // could publish. Its local permit is released by RAII; do not
                // allow this ticket to start a new producer generation.
                state.expires = Instant::now();
                state.capacity.take();
                state.phase = Phase::Failed;
                state.changes.send_replace(());
            } else if state.admission_wait.is_some() {
                state.expires = Instant::now() + self.idle_timeout;
            }
        }
    }
}

impl NativeSessions {
    /// Reserve a bounded, initially inert admission ticket for this peer.
    /// No compile permit, worker lease or result lookup is started.
    /// # Errors
    /// The session capacity is exhausted or its state is unavailable.
    pub fn open_admission(&self, owner: crate::PeerId) -> Result<Ticket> {
        self.reap()?;
        self.register(
            Kind::Action,
            Publisher::Client,
            Phase::Admitting(AdmissionState::default()),
            None,
            Some(owner),
        )
    }

    /// Cancel an admission by its already known, authenticated ticket.
    /// Unknown tickets are already released; a late admission cannot recreate one.
    /// # Errors
    /// The ticket belongs to another peer, publication has begun, or state is unavailable.
    pub fn cancel_admission(&self, ticket: Ticket, owner: crate::PeerId) -> Result<()> {
        self.release_admission(ticket, owner, false).map(|_| ())
    }

    /// Release a reservation whose reliable open reply was abandoned. Once
    /// a legitimate caller starts using the ticket, lost acknowledgements
    /// must never revoke its application ownership.
    /// # Errors
    /// A different owner supplied this ticket or session state is unavailable.
    pub fn abandon_admission(&self, ticket: Ticket, owner: crate::PeerId) -> Result<bool> {
        self.release_admission(ticket, owner, true)
    }

    /// Revoke a retained input negotiation when the authenticated continuation
    /// cannot even be converted into a valid action declaration.
    ///
    /// An invalid duplicate must not revoke a concurrently active attempt or
    /// an already promoted session.
    /// # Errors
    /// The ticket belongs to another peer or its state is unavailable.
    pub fn reject_input_negotiation(&self, ticket: Ticket, owner: crate::PeerId) -> Result<()> {
        match self.close_checked(ticket, |state| {
            ensure!(
                state.admission_owner == Some(owner),
                NativeLeaseRejected::Unauthorized
            );
            Ok(matches!(&state.phase, Phase::Admitting(admission)
                if admission.negotiating() && !admission.active()))
        }) {
            Ok(_) => Ok(()),
            Err(error)
                if error.is::<NativeLeaseRejected>()
                    && error.downcast_ref::<NativeLeaseRejected>()
                        == Some(&NativeLeaseRejected::Expired) =>
            {
                Ok(())
            }
            Err(error) => Err(error),
        }
    }

    fn release_admission(
        &self,
        ticket: Ticket,
        owner: crate::PeerId,
        only_unclaimed: bool,
    ) -> Result<bool> {
        match self.close_checked(ticket, |state| {
            ensure!(
                state.admission_owner == Some(owner),
                NativeLeaseRejected::Unauthorized
            );
            Ok(!only_unclaimed
                || !state.claimed
                    && matches!(&state.phase, Phase::Admitting(admission) if !admission.active()))
        }) {
            Err(error)
                if error.downcast_ref::<NativeLeaseRejected>()
                    == Some(&NativeLeaseRejected::Expired) =>
            {
                Ok(false)
            }
            result => result,
        }
    }

    fn claim_admission(
        &self,
        ticket: Ticket,
        owner: crate::PeerId,
        generation: Option<Ticket>,
    ) -> Result<AdmissionAttempt> {
        let session = self.get(ticket)?;
        let (sender, cancelled) = oneshot::channel();
        let (negotiation, deadline) = {
            let mut state = Self::lock(&session)?;
            ensure!(
                state.admission_owner == Some(owner),
                NativeLeaseRejected::Unauthorized
            );
            ensure!(state.expires > Instant::now(), NativeLeaseRejected::Expired);
            if let Some(generation) = generation {
                ensure!(
                    state
                        .admission_wait
                        .as_ref()
                        .is_some_and(|observation| observation.generation == generation),
                    "admission producer generation differs"
                );
            }
            let Phase::Admitting(admission) = &mut state.phase else {
                bail!("native admission ticket already used");
            };
            ensure!(!admission.active(), NativeServiceBusy);
            admission.attempt = Some(sender);
            let deadline = admission.deadline;
            let negotiation = admission.negotiation.take();
            state.claimed = true;
            if generation.is_none() {
                state.admission_wait = None;
            }
            state.expires = deadline.unwrap_or_else(|| self.deadline());
            (negotiation, deadline)
        };
        Ok(AdmissionAttempt {
            claim: Claim {
                session,
                ticket,
                idle_timeout: self.limits.idle_timeout,
                session_slots: Arc::clone(&self.session_slots),
                negotiation_timeout: self
                    .limits
                    .idle_timeout
                    .min(sccache_timing::timeouts().scheduler_admission_idle()),
                negotiation_deadline: deadline,
            },
            cancelled,
            negotiation,
        })
    }

    /// Admit an action using the caller's existing reservation. Nonterminal
    /// input/producer replies leave the reservation available for another attempt.
    /// # Errors
    /// Invalid or expired reservation, invalid inputs or storage failure.
    pub async fn admit(
        self: &Arc<Self>,
        ticket: Ticket,
        owner: crate::PeerId,
        trace: Option<crate::wire::TraceContext>,
        request: ActionRequest,
        policy: AdmissionPolicy,
        declared: BTreeMap<TreeId, TreeManifest>,
    ) -> Result<AdmissionDecision> {
        let result = self
            .claim_admission(ticket, owner, None)?
            .run(async |claim, negotiation| {
                self.admit_inner(claim, negotiation, trace, request, policy, declared)
                    .await
            })
            .await;
        self.admission_counters
            .record(result.as_ref().map(AdmissionDecision::reason));
        result
    }

    /// Wait for the exact producer recorded by this authenticated admission.
    /// The connection owns the bounded admission slot while waiting; loss of
    /// that connection releases the claim, leaving only the ordinary idle
    /// lease for resubscription. This does not keep the producer alive.
    /// # Errors
    /// Expired, mismatched, busy or unauthorized admission.
    pub async fn wait_admission(
        &self,
        owner: crate::PeerId,
        watch: crate::wire::AdmissionWatch,
    ) -> Result<()> {
        self.claim_admission(watch.ticket, owner, Some(watch.generation))?
            .run(async |claim, _| {
                claim.observation()?.released().await;
                Ok(())
            })
            .await
    }

    #[expect(
        clippy::too_many_lines,
        reason = "one admission transaction owns result lookup, lease publication and compiler negotiation"
    )]
    async fn admit_inner(
        self: &Arc<Self>,
        claim: &Claim,
        negotiation: Option<Box<Negotiation>>,
        trace: Option<crate::wire::TraceContext>,
        request: ActionRequest,
        policy: AdmissionPolicy,
        declared: BTreeMap<TreeId, TreeManifest>,
    ) -> Result<AdmissionDecision> {
        if let Some(negotiation) = negotiation {
            ensure!(
                negotiation.request == request && negotiation.policy == policy,
                "native input negotiation changed request or policy"
            );
            return self.finish_compile(claim, *negotiation, declared).await;
        }
        let fingerprint = request.action_fingerprint()?;
        let key = fingerprint.key()?;
        let discovers = request.discovers_dependencies();
        ensure!(
            discovers || policy.rejected_discoveries.is_empty(),
            "resolved admission cannot exclude discovery receipts"
        );
        let admission = if policy.lookup_only {
            ensure!(
                !discovers && policy.mode == crate::ActionMode::Reuse && declared.is_empty(),
                "lookup-only admission requires a resolved reuse request without input declarations"
            );
            match self
                .results
                .probe_exact(key, claim.replay_absence(key)?)
                .await?
            {
                crate::owner_results::ExactProbe::Available(admission) => admission,
                crate::owner_results::ExactProbe::Missing {
                    owner,
                    absence,
                    repeated,
                } => {
                    if let Some(witness) = absence {
                        claim.retain_replay_absence(key, witness)?;
                    }
                    let owner = owner.map(|(previous, evidence)| {
                        AdmissionOwnerEvidence::Unavailable { previous, evidence }
                    });
                    return Ok(AdmissionDecision {
                        action: key,
                        reply: NativeAdmission::LookupMiss,
                        reason: if repeated {
                            AdmissionReason::RepeatedLookupMiss
                        } else {
                            AdmissionReason::LookupMiss
                        },
                        owner,
                        negotiation_elapsed: None,
                    });
                }
            }
        } else {
            self.results
                .admit_selected(
                    trace,
                    fingerprint,
                    policy.mode,
                    discovers.then_some(&policy.rejected_discoveries),
                )
                .await?
        };
        let (reply, reason, owner) = match admission {
            OwnerAdmission::InFlight(observation) => {
                let reply = NativeAdmission::InFlight {
                    generation: observation.generation,
                    producer: observation.trace,
                };
                claim.observe(observation)?;
                (reply, AdmissionReason::InFlight, None)
            }
            OwnerAdmission::Hit(lease) => {
                // Owner discovery already verified the full immutable
                // manifest and its closure. Only the request's contract and
                // session resource limits remain to be checked here.
                ensure!(!discovers, "unresolved request returned exact result");
                request.validate_output_contract(lease.manifest())?;
                let logical_bytes = self.validate_result_limits(&lease.verified_manifest())?;
                ensure!(lease.valid(), NativeLeaseRejected::Expired);
                let owner = AdmissionOwnerEvidence::Hit {
                    result: lease.id(),
                    worker: lease.worker(),
                    logical_bytes,
                    blobs: lease.blobs().len(),
                };
                let manifest = lease.manifest().clone();
                claim.publish(
                    Phase::Ready(Ready::Result(Arc::new(lease))),
                    Some(key),
                    None,
                )?;
                (
                    NativeAdmission::Hit {
                        ticket: claim.ticket,
                        manifest,
                    },
                    AdmissionReason::Hit,
                    Some(owner),
                )
            }
            OwnerAdmission::Discovery { generation, bytes } => {
                ensure!(
                    discovers && policy.mode == crate::ActionMode::Reuse && declared.is_empty(),
                    "unexpected discovery metadata admission"
                );
                (
                    NativeAdmission::Discovery { generation, bytes },
                    AdmissionReason::Discovery,
                    None,
                )
            }
            OwnerAdmission::Compile(mut permit) => {
                let owner = permit.take_owner_miss().map(|(previous, evidence)| {
                    AdmissionOwnerEvidence::Unavailable { previous, evidence }
                });
                return self
                    .finish_compile(
                        claim,
                        Negotiation {
                            request,
                            policy,
                            permit,
                            owner,
                            partial: PartialInputs {
                                inputs: BTreeMap::new(),
                                charge: NegotiationCharge {
                                    total: Arc::clone(&self.negotiation_bytes),
                                    bytes: 0,
                                },
                            },
                        },
                        declared,
                    )
                    .await;
            }
        };
        Ok(AdmissionDecision {
            action: key,
            reply,
            reason,
            owner,
            negotiation_elapsed: None,
        })
    }

    async fn finish_compile(
        self: &Arc<Self>,
        claim: &Claim,
        negotiation: Negotiation,
        declared: BTreeMap<TreeId, TreeManifest>,
    ) -> Result<AdmissionDecision> {
        let Negotiation {
            request,
            policy,
            permit,
            owner,
            partial,
        } = negotiation;
        let key = permit.key();
        let reason = AdmissionReason::Compile(permit.reason());
        let sessions = Arc::clone(self);
        let continuation = claim.negotiation_deadline.is_some();
        // Keep the exclusive permit in the cancellable async operation,
        // never in a blocking job that may outlive its admission claim.
        let prepared = tokio::task::spawn_blocking(move || {
            let mut partial = partial;
            let mut added = Vec::new();
            let missing =
                sessions.collect_action_inputs(&request, declared, &mut partial.inputs, |id| {
                    added.push(id);
                })?;
            if missing.is_empty() {
                let inputs =
                    sessions.validate_action_inputs(&request, partial.inputs, false, |_| Ok(()))?;
                let mut charge = partial.charge;
                let capacity = match Arc::clone(&sessions.session_slots).try_acquire_owned() {
                    Ok(capacity) => Some(capacity),
                    Err(_) if continuation => {
                        // Waiting for promotion must also be bounded when
                        // the final manifest is large. Complete actions
                        // that can promote immediately need no idle budget.
                        charge.resize(
                            negotiation_bytes(&request, &policy, &inputs, &added, charge.bytes)?,
                            sessions.limits.max_manifest_cache_bytes,
                        )?;
                        None
                    }
                    Err(_) => return Err(NativeServiceBusy.into()),
                };
                Ok((request, policy, Ok((inputs, charge, capacity))))
            } else {
                partial.charge.resize(
                    negotiation_bytes(
                        &request,
                        &policy,
                        &partial.inputs,
                        &added,
                        partial.charge.bytes,
                    )?,
                    sessions.limits.max_manifest_cache_bytes,
                )?;
                Ok::<_, anyhow::Error>((request, policy, Err((partial, missing))))
            }
        })
        .await??;
        let (request, policy, resolution) = prepared;
        let (reply, reason) = match resolution {
            Ok((inputs, charge, reserved_capacity)) => {
                claim.publish_with_capacity(
                    pending_action(request, inputs, *permit, None, None),
                    None,
                    None,
                    match reserved_capacity {
                        Some(capacity) => capacity,
                        None => Arc::clone(&claim.session_slots).acquire_owned().await?,
                    },
                )?;
                drop(charge);
                (
                    NativeAdmission::Compile {
                        ticket: claim.ticket,
                    },
                    reason,
                )
            }
            Err((partial, trees)) => {
                claim.retain_negotiation(Box::new(Negotiation {
                    request,
                    policy,
                    permit,
                    owner,
                    partial,
                }))?;
                (
                    NativeAdmission::MissingInputs { trees },
                    AdmissionReason::MissingInputs,
                )
            }
        };
        Ok(AdmissionDecision {
            action: key,
            reply,
            reason,
            owner,
            negotiation_elapsed: claim.negotiation_elapsed(),
        })
    }

    // Replay belongs to the exact child reservation, not the original hit.
    fn recompute_replay(
        &self,
        ticket: Ticket,
        owner: crate::PeerId,
        identity: ContentId,
    ) -> Result<bool> {
        let session = self.get(ticket)?;
        let mut state = Self::lock(&session)?;
        ensure!(
            state.admission_owner == Some(owner),
            NativeLeaseRejected::Unauthorized
        );
        if matches!(state.phase, Phase::Admitting(_)) {
            return Ok(false);
        }
        ensure!(
            state.recompute_identity == Some(identity),
            "native admission replay differs"
        );
        ensure!(
            !matches!(state.phase, Phase::Failed),
            NativeLeaseRejected::Expired
        );
        self.touch(&mut state)?;
        drop(state);
        Ok(true)
    }

    /// Reserve the exact quoted alternate on an already known child ticket.
    /// The original hit remains independent and available to the caller.
    /// # Errors
    /// Invalid or expired reservation, changed comparison or storage failure.
    pub async fn reserve_recompute(
        self: &Arc<Self>,
        ticket: Ticket,
        reservation: RecomputeReserveRequest,
        requester: crate::PeerId,
    ) -> Result<RecomputeReserveReply> {
        let identity = ContentId(crate::identity::typed_digest(
            b"sccache-recompute-reservation-v1\0",
            &(requester, &reservation),
        )?);
        if self.recompute_replay(ticket, requester, identity)? {
            return Ok(RecomputeReserveReply::Reserved(ticket));
        }
        ensure!(
            ticket != reservation.hit,
            "alternate must own a distinct ticket"
        );
        self.claim_admission(ticket, requester, None)?
            .run(async |claim, negotiation| {
                ensure!(
                    negotiation.is_none(),
                    "native input negotiation cannot be used for recomputation"
                );
                self.reserve_recompute_inner(claim, reservation, requester, identity)
                    .await
            })
            .await
    }

    async fn reserve_recompute_inner(
        self: &Arc<Self>,
        claim: &Claim,
        reservation: RecomputeReserveRequest,
        requester: crate::PeerId,
        identity: ContentId,
    ) -> Result<RecomputeReserveReply> {
        let started = Instant::now();
        let RecomputeReserveRequest {
            hit,
            token,
            quote,
            max_cost,
            trace,
        } = reservation;
        ensure!(
            trace.is_none_or(crate::wire::TraceContext::valid),
            "invalid recomputation trace context"
        );
        let session = self.get(hit)?;
        let stored = {
            let mut state = Self::lock(&session)?;
            ensure!(
                state.admission_owner == Some(requester),
                NativeLeaseRejected::Unauthorized
            );
            self.authorize_reader(&mut state, Publisher::Client)?;
            ensure!(
                matches!(state.phase, Phase::Ready(Ready::Result(_))),
                NativeLeaseRejected::Expired
            );
            if quote.cost >= max_cost {
                return Ok(RecomputeReserveReply::Unavailable);
            }
            // One comparison can create at most one child. Exact replays
            // of a published child are handled by recompute_replay above.
            let Some(stored) = state.recompute_quote.take_if(|stored| {
                stored.token == token && stored.quote == quote && stored.expires > Instant::now()
            }) else {
                return Ok(RecomputeReserveReply::Unavailable);
            };
            drop(state);
            stored
        };
        let quote_expires = stored.expires;
        let prepared = *stored.prepared;
        let request = prepared.request;
        let selection = prepared.selection;
        let Some(permit) = self
            .results
            .reserve_recompute(
                trace,
                request.action_fingerprint()?,
                quote.witness,
                quote.worker,
            )
            .await?
        else {
            return Ok(RecomputeReserveReply::Unavailable);
        };
        // Keep the original hit live until the child commits. No map lock is
        // held while locking either session; the child is a distinct ticket.
        let mut state = Self::lock(&session)?;
        self.authorize_reader(&mut state, Publisher::Client)?;
        ensure!(
            matches!(state.phase, Phase::Ready(Ready::Result(_))),
            NativeLeaseRejected::Expired
        );
        let Some(deadline) = started.checked_add(max_cost).filter(|deadline| {
            let now = Instant::now();
            *deadline > now && quote_expires > now
        }) else {
            return Ok(RecomputeReserveReply::Unavailable);
        };
        let constraint = RecomputeConstraint {
            worker: quote.worker,
            requester,
            profile: selection.profile,
            deadline,
            remote_fraction: prepared.remote_fraction,
        };
        claim.publish(
            pending_action(
                request,
                prepared.inputs,
                permit,
                Some(constraint),
                Some(prepared.placement),
            ),
            None,
            Some(identity),
        )?;
        drop(state);
        Ok(RecomputeReserveReply::Reserved(claim.ticket))
    }
}

fn negotiation_bytes(
    request: &ActionRequest,
    policy: &AdmissionPolicy,
    inputs: &BTreeMap<TreeId, Arc<InputManifest>>,
    added: &[TreeId],
    existing: usize,
) -> Result<usize> {
    let metadata = if existing == 0 {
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
            )
            .saturating_add(
                policy
                    .rejected_discoveries
                    .len()
                    .saturating_mul(2 * size_of::<u64>()),
            )
            .saturating_add(request.late_link.as_ref().map_or(0, |link| {
                link.relay_arguments
                    .len()
                    .saturating_mul(2 * size_of::<Vec<u8>>())
            }));
        usize::try_from(sccache_binary_codec::encoding().encoded_size(&(request, policy))?)?
            .saturating_mul(2)
            .saturating_add(nodes)
            .saturating_add(size_of::<Negotiation>())
            .saturating_add(size_of::<OwnerCompilePermit>())
    } else {
        existing
    };
    // Already retained immutable manifests have been charged in an earlier
    // round. Replays neither reserialize them nor consume additional budget.
    added.iter().try_fold(metadata, |sum, id| {
        let input = inputs
            .get(id)
            .ok_or_else(|| anyhow::anyhow!("newly collected manifest missing"))?;
        Ok(sum
            .saturating_add(input_manifest_bytes(input)?)
            .saturating_add(4 * size_of::<(TreeId, Arc<InputManifest>)>()))
    })
}

fn pending_action(
    request: ActionRequest,
    inputs: ResolvedInputs,
    permit: OwnerCompilePermit,
    recompute: Option<RecomputeConstraint>,
    prepared_placement: Option<Arc<PlacementInputs>>,
) -> Phase {
    Phase::Pending(Box::new(PendingAction {
        dependency: request
            .discovers_dependencies()
            .then(|| super::dependency::DependencyState::new(&request)),
        recompute,
        request,
        permit,
        inputs,
        prepared_placement,
        inputs_staged: false,
        demands: None,
        unavailable: BTreeSet::new(),
        result: None,
        early: super::early::EarlyPublications::default(),
    }))
}
