# Peer-scoped reliable unary RPC (wire 24)

Native admission and retention reservation creation/retirement, action and tree
lease renewal, worker state changes and scheduler incarnation observation use
the authenticated mesh's reliable exchange protocol. The envelope contains
receiver-issued replay-session identity, lane, monotonically increasing
sequence, and bounded acknowledgements. Physical reconnect does not authorize
a new logical mutation. Old HTTP reservation methods and raw lifecycle
registrations are removed.

Affected components: all distributed clients, workers and schedulers.
Coordinate a drained fleet transition to the new wire protocol, using the
release coordinator's allocated deployment generation. Do not mix wire-23
and wire-24 nodes. The persistent CAS/catalog epoch is unchanged. Rollback
requires a new coordinated transition, not unilateral downgrade of an active
member. Unacknowledged in-memory exchange state cannot survive receiver restart;
a lost session is explicit and must not automatically replay a mutation.

Schema-change: 84d10f2d80e0becd26ac7434730feef3c63c1edf57734fb0e9a35b47df060252
