# Rust linker-selected output contracts

Live linker resolution now carries origin-approved named file outputs as
well as the immutable input root. The scheduler, worker and client use the
same exact output declaration for retries, artifact validation and replay.
All participants must transition together. Existing discovery results use
a superseded discovery identity; they must not be used to approve the new
contract. Persistent CAS and result catalog encoding are unchanged.

Drain active actions and update the fleet together to wire 34 and namespace
32; rollback requires the same coordinated drain.

Schema-change: f248f808df804c48eaea2fd18dfc161bab6d09be2c85ead5c59b726749ca58a4
