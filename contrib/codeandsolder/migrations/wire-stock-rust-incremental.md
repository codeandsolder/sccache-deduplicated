# Stock rustc incremental execution

Remove the Rust source-provenance companion and its source observation protocol. Stock rustc owns invalidation of its declared inputs; the observed-session guard covers runtime-only dependencies. Exact result identity remains separate from the retained incremental session.

Drain in-flight jobs and compiler sessions, then coordinate scheduler, workers, clients and namespace participants to wire 44 and namespace protocol 42. Do not mix versions. Once the fleet has transitioned, installed `sccache-rustc-provenance-v3` binaries are unused and can be removed. Rollback requires the previous coordinated deployment and its matching companion installation.

The observed runtime receipt and incremental session domains change; static incremental identities, independent immutable CAS content, cache epoch and global result epoch remain unchanged.

Schema-change: 6e3f15a3a303a4db1c8a31affe45b1295368be62a328d830af24c331c26b2e87
