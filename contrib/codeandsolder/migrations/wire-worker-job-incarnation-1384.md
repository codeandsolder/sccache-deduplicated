# Worker-incarnation job capabilities

Job capabilities now identify the worker process in the signed JWT header.
An authenticated replacement worker reports obsolete allocations as gone;
same-incarnation invalid credentials remain authorization errors. All
scheduler, worker and client binaries must transition together. Existing
jobs cannot survive the transition, but persistent CAS and result catalog
data are unchanged. Rollback also requires a coordinated fleet transition.

Schema-change: 2e9aa66cceef98ecaa6a52d2c597b3744c91652700416b7ef960f1e931420085
