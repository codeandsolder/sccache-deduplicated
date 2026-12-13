# Worker-incarnation job capabilities

Job capabilities now identify the worker process in the signed JWT header.
An authenticated replacement worker reports obsolete allocations as gone;
same-incarnation invalid credentials remain authorization errors. All
scheduler, worker and client binaries must transition together. Existing
jobs cannot survive the transition, but persistent CAS and result catalog
data are unchanged. Rollback also requires a coordinated fleet transition.
