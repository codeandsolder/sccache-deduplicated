# Observed runtime bootstrap preflight

The dependency request previously used only for retained incremental state
now accepts an optional incremental proof. All observed worker actions
establish bootstrap inputs before their first execution; a cold preflight
cannot authorize incremental restore. The dependency continuation enum
encoding changes. The final receipt and result-key identity contract do not.

Drain active compilation and dependency sessions, then update the scheduler,
workers, clients and namespace participants together (wire 34, namespace 32).
Rollback requires the same coordinated drain. Physical CAS epoch 18 and
result epoch 1 remain unchanged; no storage or result-catalog migration.

Schema-change: e49473bc63e786a771f667f72e64247a40e18046f9ee1ce0c773c774537ad12f
