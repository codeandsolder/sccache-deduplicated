# Explicit execution-only environment inputs

ExecutionSpec declares environment names whose values are execution metadata,
not cache identity. Native GCC/Clang source replay uses this for SOURCE_DATE_EPOCH.
The real command environment is still transmitted and used for execution.

Drain unfinished actions and transition scheduler, workers and clients together.
Rollback likewise requires a coordinated fleet transition. Persistent CAS and
catalog formats are unchanged; clock-independent actions receive distinct keys.

Schema-change: 351d221852d9e31945d791177eacff6c362001515e9c7de1736af2eaa11f6592
