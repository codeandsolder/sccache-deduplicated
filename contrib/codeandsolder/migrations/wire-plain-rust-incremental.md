# Compiler-owned incremental work products

The worker restores and retains ordinary rustc incremental directories from the CAS under the compiler compatibility identity. The runtime proof file, retained receipt replay, seed authorization and cold-retry protocol are removed. Rustc owns its incremental dependency invalidation. Incremental executions use declared inputs, not runtime discovery. The v9 incremental disambiguator intentionally excludes old proof-bearing snapshots without a compatibility shim.

Drain and update scheduler, workers and clients together to distributed wire 55 (namespace protocol 51, inherited from managed compiler fact discovery). Rollback requires a coordinated deployment. The trace interval vocabulary includes separate Rust output discovery. No global CAS or result epoch change is required by removal of advisory incremental proof metadata.

Schema-change: a8d47562530ee19b83a546ce21a424e6b1cdaae0618b19ab567b6df0ab13879d

Schema-change: 572dcf72d85de6020c058357b44c77cd7d8e3fe13795820e0eb3b55358e20b0a

Schema-change: 49b4f13c01edc4fbe295d7999357a9772b3f6acc00bed37e15bd957509feb6bb
