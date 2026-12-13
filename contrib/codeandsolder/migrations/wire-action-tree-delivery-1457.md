# Action-scoped tree delivery reservations

Required input trees and optional incremental seeds use authenticated,
reliable, parent-owned delivery reservations. Manifest opens take an existing
child ticket instead of allocating it. A new exact close operation retires
the child even during seed discovery. The reservation and lifecycle wire
enums and tree-open HTTP request schema are incompatible with previous peers.

Drain unfinished actions and transition scheduler, workers and clients
together. Rollback likewise requires a coordinated fleet transition.
Persistent CAS, result identity, catalog data and cache epoch are unchanged.
