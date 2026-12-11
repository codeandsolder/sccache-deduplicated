# Bounded Postcard persistent metadata (cache 18)

Persistent CAS manifests, catalog metadata, file attestations, identity
records and typed digest domains change representation. Cache epoch 17
metadata cannot be read as epoch 18. Before activating the new fleet, drain
and stop all participants, preserve a consistent backup of the old cache and
catalog, and provision empty epoch-18 stores. Do not mix epochs or relabel
old stores. Restore the backed-up stores only as part of a coordinated
rollback to the previous binaries. The wire-only rollout transaction cannot
perform this storage transition.
