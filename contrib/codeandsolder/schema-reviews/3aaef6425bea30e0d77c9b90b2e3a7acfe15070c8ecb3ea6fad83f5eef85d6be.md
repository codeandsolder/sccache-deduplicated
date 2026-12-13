Schema-change: 3aaef6425bea30e0d77c9b90b2e3a7acfe15070c8ecb3ea6fad83f5eef85d6be

Reason: PendingAction, NativeSessions, the former backfill types and the new backfill registry, flight, claim and readiness indexes are scheduler-local transient ownership and notification state. The inventory also includes the unchanged admission Claim declaration by name. No serialized input demand, offer, action lifecycle, result or tree manifest, persistent catalog, CAS format, or key identity changes. No migration is required.
