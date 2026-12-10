# Peer-scoped reliable unary RPC (wire 25)

Native admission and retention reservation creation/retirement, action and tree
lease renewal, worker state changes, action failure/close, input receipts and
scheduler incarnation observation use
the authenticated mesh's reliable exchange protocol. The envelope contains
receiver-issued replay-session identity, lane, monotonically increasing
sequence, and bounded, explicit acceptance/cancellation dispositions. The
sender advances its replay window only after disposition confirmation.
Resource-creating replies own rollback guards until accepted; cancellation
and receiver expiry release only unclaimed reservations, even if a blocking
open finishes after the caller cancelled. Physical reconnect does not
authorize a new logical mutation. Old HTTP reservation methods and raw lifecycle
registrations are removed.

Affected components: all distributed clients, workers and schedulers.
Coordinate a drained fleet transition to the new wire protocol, using the
release coordinator's allocated deployment generation. Do not mix wire-24
and wire-25 nodes. The persistent CAS/catalog epoch is unchanged. Rollback
requires a new coordinated transition, not unilateral downgrade of an active
member. Unacknowledged in-memory exchange state cannot survive receiver restart;
a lost session is explicit and must not automatically replay a mutation.

Schema-change: 0da72c28bc285fc034bff0c7b8bf6016b6779fe653ee8c07a11185b36f463b9e
