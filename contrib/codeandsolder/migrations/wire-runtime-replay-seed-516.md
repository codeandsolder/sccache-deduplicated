# Compact approved runtime replay seed

The dependency approval now carries the selected replay seed separately
from the actual immutable execution root. Scheduler and worker retain
the same discovery coordinates without requiring a second compiler run
to prune speculative inputs.

Drain active compilation and dependency sessions, then update scheduler,
workers, clients and namespace participants together (wire 47, namespace 44).
Rollback requires the same coordinated drain. Existing discovery receipts retain their encoding. Observed result keys use
the new sparse closure digest domain; old results cannot be mistaken for
new keys. No additional storage or result-catalog migration.

Schema-change: 49c5c5cddf56ea0c71ce68d0dcff6864ecdf6d31ad15343820d41b407dd77578
