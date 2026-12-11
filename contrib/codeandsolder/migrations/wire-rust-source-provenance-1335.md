# Compiler source-access provenance

ExecutionSpec carries explicit source-driver authority, and RuntimeObservation
lookup records carry compiler source-access roles and descriptor metadata
observations. This changes the serialized
action declaration and runtime dependency/early-artifact receipt shape.

Drain in-flight actions, compiler sessions and continuations, then update the
scheduler, workers, clients and namespace IPC participants together to wire
protocol 30 / namespace protocol 29. Do not mix versions. Rollback likewise
requires draining and coordinated restoration of the previous release.

Observed discovery and result keys include a runtime receipt format component.
Observed incremental disambiguators include the new proof format and driver
identity. Consequently old discovery records and incremental proofs cannot be
selected by the new binary; old CAS objects remain valid and are reclaimed by
normal retention. Static incremental identity and CAS/catalog encoding remain
unchanged. The external root projection and external guard have separate hash domains.
Full action evidence continues to bind the current source bytes. Only
qualified completed compiler receipts use the projected guard. No cache epoch change is required.

Schema-change: caeda5cc01d83927e1ecc325a4688429547921a1ab2aa7db404adc5a9ee15cd0
