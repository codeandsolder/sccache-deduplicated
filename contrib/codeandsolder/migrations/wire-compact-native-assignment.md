# Compact native worker assignments

Native assignments carry distinct input totals instead of duplicating every
blob identity and size in the required immutable trees. The execution spec
continues to identify the exact required trees. Workers pin complete resident
trees and resolve cold trees through existing manifest and content delivery.

Drain active compilation and dependency sessions, then update scheduler and
workers together to distributed protocol 48. Rollback requires the same
coordinated drain. Clients should be updated with the fleet bundle. No change
to execution identity, persistent CAS layout or result keys.

Schema-change: f1758547d0901457ba1a51cc656a060814d94b4d0b58b3cbc52f2b1b89ba5794
