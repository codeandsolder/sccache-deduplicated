# Retained recomputation quote capabilities

A successful recomputation quote now returns a scheduler-owned, single-use
token. The reservation sends the original hit ticket, token, exact quote
and remaining cost bound instead of the full execution declaration and
input manifests. The obsolete reservation-side missing-input response is
removed. The scheduler retains verified immutable preparation on the hit
and moves it to the admitted child.

Drain active jobs and transition the scheduler, workers and clients
together. Quotes and child reservations are process-local capabilities;
they cannot survive a restart or protocol transition. Rollback likewise
requires a coordinated fleet transition. Persistent CAS and result
catalog data and action identities are unchanged; no storage migration
is necessary.

Schema-change: bc73dabb39e35398ef80537d005af643c212e5eba62332b52133535485028b44
