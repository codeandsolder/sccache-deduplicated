# Compact native worker assignments

Native assignments carry distinct input totals instead of duplicating every
blob identity and size in the required immutable trees. The execution spec
continues to identify the exact required trees. Workers pin complete resident
trees and resolve cold trees through existing manifest and content delivery.

Drain active compilation and dependency sessions, then update scheduler and
workers together to distributed protocol 48. Rollback requires the same
coordinated drain. Clients should be updated with the fleet bundle. No change
to execution identity, persistent CAS layout or result keys.

Schema-change: fa3ddd855fa87a8b98da17085826e842f6571f644b81cc9fff1f7b4f5a0f51ee
