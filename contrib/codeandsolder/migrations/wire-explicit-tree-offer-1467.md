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

Schema-change: 07851444f4bf6bff278108d40948d0be7e37a6e2feed575b92259e5142194292
