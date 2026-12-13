# Rust linker-selected output contracts

Live linker resolution now carries origin-approved named file outputs as
well as the immutable input root. The scheduler, worker and client use the
same exact output declaration for retries, artifact validation and replay.
All participants must transition together. Existing discovery results use
a superseded discovery identity; they must not be used to approve the new
contract. Persistent CAS and result catalog encoding are unchanged.

Drain active actions and update the fleet together to wire 35 and namespace
33; rollback requires the same coordinated drain.

Schema-change: ca0e5ab7ab175e00135ed6656c97eb5c1e59518079a06527f0cf9e33288124ac
