# Remove linker continuation and discovery receipts

Drain and update scheduler, workers and clients together to distributed wire 58
and namespace protocol 54. All linker inputs and outputs are declared before
admission. The worker runs the original command, without a relay, late input
handoff, discovery admission or second result publication. Retired replay
metadata is removed transactionally when the scheduler catalog opens. Existing
ordinary result fingerprints, CAS encoding, and result receipts remain valid;
neither cache epoch nor result epoch changes. No compatibility decoder is kept.

Schema-change: 73eeb7571ddf97c91ce6aa3a665a5060f29713064f0f57c4aa17948fe11343c3
