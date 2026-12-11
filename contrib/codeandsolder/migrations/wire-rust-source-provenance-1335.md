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

Schema-change: 0f5b98c92e52497d37d7f9f928ab0f43601aef70647ceb116f92a994088bc6a2
