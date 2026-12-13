# Rust source installation startup provenance

RuntimeObservation carries authenticated compiler startup boundaries and
lookup roles for optional source-installation probes. The receipt shape and
companion ABI change. Drain in-flight jobs and compiler sessions, then
coordinate scheduler, worker and client updates to wire protocol 40 and
namespace protocol 36. Rebuild installed provenance companions from the
matching pinned toolchain for source-access ABI v3 as part of the rollout;
do not replace stock rustc. Rollback requires the corresponding previous
binary and companion together.

The observed action receipt identity and incremental proof disambiguator
are versioned, so prior receipts cannot be selected by the new contract.
Immutable CAS trees and blobs remain valid; no cache epoch change is needed.
