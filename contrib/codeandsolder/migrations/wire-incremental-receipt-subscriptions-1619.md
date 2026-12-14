# Incremental receipt ownership subscriptions (wire 51)

Workers open one connection-owned receipt subscription per owner, send
membership deltas, and read retained release events. Exact job and ticket
observers survive unrelated membership changes; closing the connection
cancels the subscription, not receipt ownership. The worker reconstructs
its current membership after reconnection. The old batch-watch body is
incompatible.

Coordinate a drained scheduler, worker and client fleet transition. No
persistent CAS, result identity or catalog migration is required. Rollback
requires a coordinated transition to the previous wire identity.

Schema-change: c0fa6c8ebc874dddf7af744f0ed5ef86bc657e17611ac8bbc575a2cb3fe3914f
