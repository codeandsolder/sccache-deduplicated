//! An admission reservation has a caller-known ticket before any expensive
//! owner lookup or single-flight acquisition. Only its active claim may
//! publish the final session; cancellation or expiry destroys that claim's
//! authority even if a blocking preparation job is still unwinding.

use super::{
    AdmissionDecision, AdmissionOwnerEvidence, AdmissionReason, Kind, NativeLeaseRejected,
    NativeServiceBusy, NativeSessions, PendingAction, Phase, PlacementInputs, Ready,
    ResolvedInputs, SharedSession,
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
    sync::Arc,
    time::{Duration, Instant},
};
use tokio::sync::{Semaphore, oneshot};

struct Claim {
    session: SharedSession,
    ticket: Ticket,
    idle_timeout: Duration,
    session_slots: Arc<Semaphore>,
}

// Keep cancellation and ownership in one value: dropping the awaiting
// operation releases the claim, even when its reply is never observed.
struct AdmissionAttempt {
    claim: Claim,
    cancelled: oneshot::Receiver<()>,
}

impl AdmissionAttempt {
    async fn run<T>(self, operation: impl AsyncFnOnce(&Claim) -> Result<T>) -> Result<T> {
        let Self { claim, cancelled } = self;
        tokio::select! {
            biased;
            _ = cancelled => Err(NativeLeaseRejected::Expired.into()),
            result = Box::pin(operation(&claim)) => result,
        }
    }
}

impl Claim {
    fn ensure_active(state: &super::Session) -> Result<()> {
        ensure!(
            matches!(state.phase, Phase::Admitting(Some(_))) && state.expires > Instant::now(),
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
        let mut state = NativeSessions::lock(&self.session)?;
        Self::ensure_active(&state)?;
        // Admission waiters must not exhaust the slots needed by an admitted
        // producer and its transfers. Promote atomically, retaining the
        // reservation if active capacity is temporarily unavailable.
        let capacity = Arc::clone(&self.session_slots)
            .try_acquire_owned()
            .map_err(|_| NativeServiceBusy)?;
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
            && let Phase::Admitting(attempt) = &mut state.phase
        {
            attempt.take();
            if state.admission_wait.is_some() {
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
            Phase::Admitting(None),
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
                || !state.admission_claimed && matches!(state.phase, Phase::Admitting(None)))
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
        {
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
            let Phase::Admitting(attempt) = &mut state.phase else {
                bail!("native admission ticket already used");
            };
            ensure!(attempt.is_none(), NativeServiceBusy);
            *attempt = Some(sender);
            state.admission_claimed = true;
            if generation.is_none() {
                state.admission_wait = None;
            }
            state.expires = self.deadline();
        }
        Ok(AdmissionAttempt {
            claim: Claim {
                session,
                ticket,
                idle_timeout: self.limits.idle_timeout,
                session_slots: Arc::clone(&self.session_slots),
            },
            cancelled,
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
            .run(async |claim| {
                self.admit_inner(claim, trace, request, policy, declared)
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
            .run(async |claim| {
                claim.observation()?.released().await;
                Ok(())
            })
            .await
    }

    async fn admit_inner(
        self: &Arc<Self>,
        claim: &Claim,
        trace: Option<crate::wire::TraceContext>,
        request: ActionRequest,
        policy: AdmissionPolicy,
        declared: BTreeMap<TreeId, TreeManifest>,
    ) -> Result<AdmissionDecision> {
        let fingerprint = request.action_fingerprint()?;
        let key = fingerprint.key()?;
        let discovers = request.discovers_dependencies();
        ensure!(
            discovers || policy.rejected_discoveries.is_empty(),
            "resolved admission cannot exclude discovery receipts"
        );
        let (admission, discovery_generation) = self
            .results
            .admit_selected(
                trace,
                fingerprint,
                policy.mode,
                discovers.then_some(&policy.rejected_discoveries),
            )
            .await?;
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
                if request.discovers_dependencies() {
                    crate::wire::DependencyDiscovery::reference(lease.manifest())?;
                } else {
                    request.validate_output_contract(lease.manifest())?;
                }
                let logical_bytes = self.validate_result_limits(lease.manifest(), lease.blobs())?;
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
                        discovery_generation,
                    },
                    AdmissionReason::Hit,
                    Some(owner),
                )
            }
            OwnerAdmission::Compile(mut permit) => {
                let owner = permit.take_owner_miss().map(|(previous, evidence)| {
                    AdmissionOwnerEvidence::Unavailable { previous, evidence }
                });
                let sessions = Arc::clone(self);
                let reason = AdmissionReason::Compile(permit.reason());
                let prepared = tokio::task::spawn_blocking(move || {
                    let resolution = sessions.resolve_action_inputs(&request, declared)?;
                    match resolution {
                        Ok(inputs) => Ok::<_, anyhow::Error>(Ok(pending_action(
                            request, inputs, *permit, None, None,
                        ))),
                        Err(trees) => Ok(Err(trees)),
                    }
                })
                .await??;
                match prepared {
                    Ok(pending) => {
                        claim.publish(pending, None, None)?;
                        (
                            NativeAdmission::Compile {
                                ticket: claim.ticket,
                            },
                            reason,
                            owner,
                        )
                    }
                    Err(trees) => (
                        NativeAdmission::MissingInputs { trees },
                        AdmissionReason::MissingInputs,
                        owner,
                    ),
                }
            }
        };
        Ok(AdmissionDecision {
            action: key,
            reply,
            reason,
            owner,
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
            .run(async |claim| {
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
        let Some(deadline) = started
            .checked_add(max_cost)
            .filter(|deadline| {
                let now = Instant::now();
                *deadline > now && quote_expires > now
            })
        else {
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
                Some(PlacementInputs {
                    blobs: prepared.blobs,
                    trees: prepared.trees,
                }),
            ),
            None,
            Some(identity),
        )?;
        drop(state);
        Ok(RecomputeReserveReply::Reserved(claim.ticket))
    }
}

fn pending_action(
    request: ActionRequest,
    inputs: ResolvedInputs,
    permit: OwnerCompilePermit,
    recompute: Option<RecomputeConstraint>,
    prepared_placement: Option<PlacementInputs>,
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
        demands: BTreeMap::new(),
        unavailable: BTreeSet::new(),
        origin: Arc::new(()),
        result: None,
        early: super::early::EarlyPublications::default(),
    }))
}
