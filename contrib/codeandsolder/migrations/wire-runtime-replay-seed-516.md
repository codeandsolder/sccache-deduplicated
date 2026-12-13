# Compact approved runtime replay seed

The dependency approval now carries the selected replay seed separately
from the actual immutable execution root. Scheduler and worker retain
the same discovery coordinates without requiring a second compiler run
to prune speculative inputs.

Drain active compilation and dependency sessions, then update scheduler,
workers, clients and namespace participants together (wire 47, namespace 44).
Rollback requires the same coordinated drain. Existing discovery receipts
and result identities retain their encoding; no storage or result-catalog
migration.

Schema-change: 2a267c618b67be387edc9f6482dd6e720a45eb987d7e8e24d4b3e437a148347b
