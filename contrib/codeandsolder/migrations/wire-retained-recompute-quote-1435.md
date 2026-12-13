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

The combined native-session integration also includes action-owned delivery
reservations (see wire-action-tree-delivery-1457.md), bounded admission
negotiation, and retained placement preparation. Both incompatible request
contracts use the same coordinated protocol 36 to 37 transition. The new
in-process state is not persisted; package discovery memoizes the existing
encoded blob sequence, and shared assignment blob ownership leaves its
serialized value unchanged. Scheduler and dashboard use the new session
telemetry fields in the same deployment. The complete combined source
inventory is classified here.

Schema-change: ce6bfe7e791661177430cbb0cbe8cdf173c41b216feb47fec4a260f449f76122
