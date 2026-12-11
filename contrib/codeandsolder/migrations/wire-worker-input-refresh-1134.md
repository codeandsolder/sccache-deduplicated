# Worker input reservation refresh

The scheduler now observes an existing worker ingress reservation through
a distinct Refresh request instead of issuing Offer again. Retired
reservations must not be recreated by observation. The request enum gains
a new variant and peers need the same lease-expiry semantics.

Affected components: native scheduler, workers and clients. Quiesce the
fleet and drain active requests, then use the coordinated fleet update to
replace all participants together. Do not mix protocol 23 and 24. Persistent
CAS and catalog data are unchanged. Rollback requires a coordinated,
quiesced replacement of all participants with protocol 23; in-flight
reservations must not be preserved across the transition.

Schema-change: c25be322448eb47610292a39babf7c1b635966b65c38e0c8bb01742a8272d50b
