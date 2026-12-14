# Scheduler-owned dependency replay metadata

Protocol 49 returns a distinct Discovery admission reply containing the validated replay bytes and catalog generation. The scheduler no longer authorizes a worker result-body lease for discovery. Worker publication retains only the actual final result; the scheduler stores replay metadata under the existing bounded result catalog and retires obsolete discovery-only worker pointers at catalog open. Exact result receipts and physical CAS representations are unchanged.

Drain active compilation and update scheduler, clients and workers together. Existing exact results remain in the catalog; previously pointer-only discovery groups are rebuilt when first observed.

Schema-change: f72aa584b63228ccae97e292e0b9a4cac9b2bd9627b961fe00a3511c0c4c2b0b

The scheduler also shares unfinished exact result-owner searches. Their in-memory synchronization introduces no additional wire or persistent representation change.

Schema-change: 4197d661781f01b6884178b83fc719e3e5e2bf4ce728b91401b919971a8265ad
