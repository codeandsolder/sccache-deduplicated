# Scheduler receipt catalog v2 (#1454)

The metadata-only scheduler catalog changes its local receipt row layout.
Worker receipt encoding, CAS/index epochs, result identity and the wire
protocol do not change. The scheduler exclusively opens its redb database
and atomically rewrites v1 receipts into v2 (generation, result digest and
producer header plus canonical manifest), preserving generation, discovery
indexes and duplicate counters, recomputing charge and applying the bound.

Use the current fleet updater and a coordinated transition, including when
wire identity is unchanged. Before activation, the stopped scheduler's
catalog preimage is captured durably with its ownership and permissions.
An abort restores the preimage (including absence) only after the reverse
STOP barrier, before starting the predecessor. No legacy runtime lookup or
mixed-version catalog access. Independent worker content remains intact.
The process-local verified metadata LRU and CLI directory dispatch are not
serialized. A standalone rollback outside the fleet updater requires a
consistent stopped-scheduler preimage.

Schema-change: 84b598efbe3fbb07051b181da2ffa5cd418f35f5304d4b9cf5d34c902137df1a
