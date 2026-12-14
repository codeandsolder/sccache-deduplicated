# Compact native worker assignments

Native assignments carry distinct input totals instead of duplicating every
blob identity and size in the required immutable trees. The execution spec
continues to identify the exact required trees. Workers pin complete resident
trees and resolve cold trees through existing manifest and content delivery.

Drain active compilation and dependency sessions, then update scheduler and
workers together to distributed protocol 48. Rollback requires the same
coordinated drain. Clients should be updated with the fleet bundle. No change
to execution identity, persistent CAS layout or result keys.

Schema-change: cc393c6f76130d18889853d7cee73e57ca98dc7b062ad9d1c17f9164b2977835
