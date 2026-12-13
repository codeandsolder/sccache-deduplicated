# Explicit tree offer reservations

Explicit input tree publication first obtains a sender-bound ticket through
authenticated reliable reservation control. The metadata HTTP tree offer now
takes that ticket and the manifest. Unclaimed reliable replies roll back the
reservation; cancellation retires only that ticket, including worker ingress
and its pins. The reservation enum and HTTP request are incompatible with
previous peers.

Drain unfinished actions and transition scheduler, workers and clients
together. Rollback likewise requires a coordinated fleet transition.
Persistent CAS, result identity, catalog data and cache epoch are unchanged.
