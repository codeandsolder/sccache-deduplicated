# Fresh native cache for terminal outcomes (cache 19)

The result manifest and its digest change. Discard all epoch-18 worker CAS content, trees, packages, incremental seeds, and scheduler receipts instead of rewriting their metadata. The independent physical store codec revision also advances, so an unmanaged index cannot accidentally interpret old records.

Use a coordinated stop/start with empty storage roots on every cache-bearing participant. The fleet cache-transition helper retains predecessor directories until the transaction commits; after successful activation and validation, remove those retired roots to reclaim their storage. No old cache content is imported, and rollback to the old binaries would require empty epoch-18 stores or retained predecessor roots.

Schema-change: 531724bbba8fd77b7d67a34cb0989c8258fb536c2ef6c3bdfab33db3f9cd6b72
