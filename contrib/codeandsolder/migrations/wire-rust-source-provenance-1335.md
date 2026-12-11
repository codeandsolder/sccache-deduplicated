# Compiler source-access provenance

ExecutionSpec carries explicit source-driver authority, and RuntimeObservation
lookup records carry compiler source-access roles. This changes the serialized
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
unchanged. No cache epoch change is required.

Schema-change: e0db12f9fb58450efaa4d8d872766fcede8d0a758e7e93586ff23d4bc11f9bb9
