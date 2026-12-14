# Mutation-driven worker queue reports (wire 52)

Worker queue updates carry a revision baseline, authoritative capacity fields,
changed progress and explicit removals. The scheduler validates and applies
only the affected entries; the reply names only reported reservations it no
longer owns. Full registration and periodic reconciliation reports establish
a fresh baseline. A revision gap, reconnect or bounded journal overflow
requires a full sample. Raw reported phases remain separate from authenticated
scheduler milestones, and unchanged phases retain their observation origins.

The previous queue patch and reply representations are incompatible. Drain
and transition the scheduler, workers and clients together; rollback also
requires a coordinated transition. Persistent CAS and result identity are
unchanged.
