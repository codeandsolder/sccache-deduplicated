# Separate concurrent wire changes

The initial-staging watch and stock-rustc incremental changes independently
advanced protocol 43 to 44. Their sequential main-branch merges left two
different serialization contracts carrying wire identity 44.

Assign the combined contract wire 45. Drain active actions and transition
scheduler, workers and clients together; do not interoperate with either
wire 44 contract. No further schema, namespace, result or CAS change.
