# Compiler-owned incremental work products

The worker restores and retains ordinary rustc incremental directories from the CAS under the compiler compatibility identity. The runtime proof file, retained receipt replay, seed authorization and cold-retry protocol are removed. Rustc owns its incremental dependency invalidation. Incremental executions use declared inputs, not runtime discovery. The v6 incremental disambiguator intentionally excludes old proof-bearing snapshots without a compatibility shim.

Drain and update scheduler, workers and clients together to distributed wire 54 (namespace protocol remains 49). Rollback requires a coordinated deployment. No global CAS or result epoch change is required by removal of advisory incremental proof metadata.

Schema-change: a8d47562530ee19b83a546ce21a424e6b1cdaae0618b19ab567b6df0ab13879d
