# Rust source installation startup provenance

RuntimeObservation carries authenticated compiler startup boundaries and
lookup roles for optional source-installation probes. The receipt shape and
companion ABI change. Drain in-flight jobs and compiler sessions, then
coordinate scheduler, worker and client updates to wire protocol 41 and
namespace protocol 37. Rebuild installed provenance companions from the
matching pinned toolchain for source-access ABI v3 before the rollout, under
the exact ABI-qualified name `sccache-rustc-provenance-v3`. Do not replace
stock rustc or the old driver during preparation. Remove the superseded
companion after the rollout; rollback requires the previous binary and
its corresponding companion.

The observed action receipt identity and incremental proof disambiguator
are versioned, so prior receipts cannot be selected by the new contract.
Immutable CAS trees and blobs remain valid; no cache epoch change is needed.

Schema-change: 875202728737e234ffee15254a7b93a50009df5ceaaeb2526126fa3303f343f6
