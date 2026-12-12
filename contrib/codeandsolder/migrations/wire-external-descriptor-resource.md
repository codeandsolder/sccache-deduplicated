# External regular-file descriptor resources

Runtime pathname receipts distinguish kernel descriptor aliases to regular
execution resources outside the mounted root from ordinary admitted paths.
The worker verifies the actual descriptor inode and compares it with the
readlink spelling resolved inside the root before classifying a resource.
This supports declared unmounted stdin without importing host CAS names.

Drain and coordinate all participants when adopting wire 31 and namespace
protocol 30; rollback likewise requires a coordinated drain. The receipt and
logical-filesystem action identities are versioned. CAS encoding and cache
epoch 18 remain unchanged.

Schema-change: 5064d083ff00227b7a2fbcd0473296ec57539b5447e0f27c3a92929a051ee3c2
