# Rust linker-selected output contracts

Live linker resolution now carries origin-approved named file outputs as
well as the immutable input root. The scheduler, worker and client use the
same exact output declaration for retries, artifact validation and replay.
All participants must transition together. Existing discovery results use
a superseded discovery identity; they must not be used to approve the new
contract. Persistent CAS and result catalog encoding are unchanged.

