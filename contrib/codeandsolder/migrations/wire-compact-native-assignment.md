# Compact native worker assignments

Native assignments carry distinct input totals instead of duplicating every
blob identity and size in the required immutable trees. The execution spec
continues to identify the exact required trees. Workers pin complete resident
trees and resolve cold trees through existing manifest and content delivery.

Reconstructed exact replay candidates also use explicit lookup-only admission. A miss returns without input negotiation or a compiler reservation.

Drain active compilation and dependency sessions, then update scheduler, clients and
workers together to distributed protocol 48. Rollback requires the same
coordinated drain. Clients should be updated with the fleet bundle. No change
to execution identity, persistent CAS layout or result keys.

Schema-change: 93c9877fc105c151e1e290f490cb4eebf8574f9f7b42a517a88319cf62dcdad1

Schema-change: 4a661ac770eee43b85c5b14fcd06cb0fda9e6ab5a1c616c1df5d9462749b5e46
