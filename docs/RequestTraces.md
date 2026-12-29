# Request latency traces

Request traces measure elapsed latency, not CPU utilization. A compile request
has a unique trace identity independent of its cache action key. The daemon
records monotonic phase transitions and jobserver/child intervals. Namespace
executors report their bounded history on completion as well as on heartbeats.
The native scheduler and worker propagate the same trace context across
assignment, staging, compiler queue, sandbox preparation, compiler process, output capture and publication. Coalesced waiters link to the current producer via OTLP span links. Result recovery without a compiler owner is reported as an unlinked wait.

## Configuration

Use the following settings in the client daemon, scheduler and standalone
worker TOML configuration files, substituting the actual host identity:

```toml
[traces]
endpoint = "http://100.73.74.69:10428/insert/opentelemetry/v1/traces"
instance = "cachyasus"
# Unique private directory for this daemon (not its CAS).
spool_directory = "/var/lib/sccache/trace-spool/client"
max_spool_bytes = 134217728 # 128 MiB
```

Each worker has its own exporter, including a worker on the scheduler host.
To enable queries in the existing
scheduler dashboard, set its existing dashboard table's `traces_url`:

```toml
[dashboard]
traces_url = "http://127.0.0.1:10428"
```

Other dashboard settings remain as before. No additional HTTP collector is
required. The endpoint accepts OTLP protobuf, not arbitrary request logs.
The compiler path submits to a bounded, nonblocking memory queue (256
submissions, 16 MiB estimated allocation budget). A dedicated writer batches
for up to 100 ms and persists checksummed, immutable OTLP records with
atomic publication and fsync. A separate transport thread retries unavailable
or ambiguous delivery with exponential backoff from 250 ms to 30 s. A record
is removed only after successful delivery or explicit permanent rejection.
The spool has one owner and retains the original FIFO across restart. Up to
4096 records and the configured byte budget are retained; when full, new
submissions are dropped with warning counts rather than evicting accepted
records. A reduced budget prevents new writes until existing records drain.
There is no synchronous compiler-path disk or network I/O; abrupt process
termination can still lose the not-yet-persisted memory queue. Graceful client
shutdown waits up to five seconds for disk persistence, not remote delivery.

Set a distinct absolute private (0700) spool directory for each standalone
daemon, writable by its service account, outside cache eviction. On Unix both file and directory are synced;
filesystem policy must honor fsync for power-loss durability. Windows flushes
the record file before publication. No separate cache or additional collector
is used. Transport retries preserve exact protobuf bytes, including trace/span
IDs and the originating build revision. OTLP is at-least-once, so the dashboard
deduplicates before sorting, limits and phase aggregates. Permanent rejection
and partial acceptance are reported without retransmitting accepted spans. Compiler arguments, environments and working directories
are not exported. Compiler/output labels and action IDs are exported; restrict
the receiver and dashboard to the trusted fleet.

The deployment on Asus uses VictoriaTraces 0.13.0 with
`-retentionPeriod=7d -retention.maxDiskSpaceUsageBytes=5GiB
-storage.minFreeDiskSpaceBytes=1GiB -memory.allowedBytes=256MiB`.
Disk retention removes older daily partitions; the independent 10 GiB ZFS
dataset quota provides a hard upper bound. The service listens only on
loopback and the private Tailscale address.

Retained-blob retrievals taking at least 100 milliseconds and failed
retrievals emit independent `retained_blob_delivery` spans. They carry the exact
content identity, logical bytes, owner lookup, route attempts, header/body
latency, decoder queue and CPU time, local bytes, retry delay and shared-read
wait/reuse attribution. These are daemon-side observations, not additive
phases of a specific compiler request: a single verified delivery can serve
multiple concurrently authorized builds. The lower trace threshold captures
serial per-blob latency that accumulates into long discovery stalls; daemon
warnings remain limited to failures and retrievals of at least two seconds.
Both ordinary and retained delivery spans identify the requested content via
`sccache.content.id` and report the number of peer responses
with server timing and cumulative request-body, blocking-queue, and handler
durations (including authorization and opening content), measured on the
serving host. Compare these with client header latency only when every
attempt returned a timing sample. Missing or malformed optional telemetry
never changes delivery success; no synchronized host clocks are needed.

## Dashboard

Traces opens on Completed requests by default, filtering recent or slow
requests by exact host/revision/compiler/output/outcome. Active requests,
Active jobs, Phase latency, and Request detail have separate bounded scroll
views, so live row insertions and removals cannot reposition completed history
or the selected request. Inspect a request or paste its trace ID to open
Request detail; Back to list retains the prior view and its filters. Refresh
detail is independent of Search / refresh.
The timeline aligns spans by wall-clock start times and uses monotonic duration
measurements within each host. Cross-host clock disagreement can make spans
appear outside the root; the UI flags that instead of changing measurements.
Overlapping spans are not additive. The detail view shows the request's
exact source revision, action key and outcome. Native-stage intervals also
show their own action key, stage (including declared commands), reuse/refresh
mode, hit/worker outcome, success/failure, and worker identity when supplied.
These are per-action records, not inferred from the enclosing request.
Ranked latency attribution
partitions each client request and each worker job independently from
explicit host-local phase spans. Repeated overlapping spans for the same
phase count once; conflicting phases are reported as ambiguous overlap;
unrecorded gaps and instrumenter omissions remain visible. Parallel
diagnostic intervals and other hosts are excluded from this accounting.
A producer link opens its separate trace. The browser regression exercises
live row identity, layout and focus across live row count changes, trace selection, producer navigation and revision search. The fleet table reports histogram-based estimates of p50/p95/p99 and
cumulative elapsed time by phase, service, host and exact source revision.
Searches freeze the requested time range and split it into disjoint windows
of at most 100,000 raw spans before replay deduplication. The dashboard merges
bucket counts across windows rather than averaging local percentiles.
Percentiles are conservative bucket upper bounds, clamped to the observed
minimum and maximum. Counts and cumulative elapsed time use deduplicated
observations. Queries are bounded to 128 nonempty windows, 512 count probes,
2,048 phase groups and 30 seconds; an exhausted budget reports an error
rather than publishing a partial aggregate. Request and aggregate failures
are reported separately. As ingestion is concurrent, a search is not a
transactional snapshot of the database.
The binary embeds the full Git SHA at build time (including commit-expanded
Git archives); dirty compilation inputs (including all product crates and native Cargo planner sources)
carry a `-dirty-<SHA256>` fingerprint independently of the dashboard asset generation, archives with
no provenance report `unknown`. Both binary `--version` and OTLP
`service.version` identify the executing build, independently of deployment
metadata. `sccache.package_version` retains the package version.
Publishers verify the embedded revision against the release SHA. Live native client requests and distributed jobs come from the scheduler, not
VictoriaTraces ingestion. Active clients send a compact snapshot every two
seconds through the existing authenticated native service. Snapshots expire
after ten seconds and empty reports clear prior observations. The reporter
selects at most 256 requests and the scheduler retains at most 128 reporters,
displaying up to 2048 longest requests while reporting the total. Non-native
clients can still inspect live requests locally via `sccache --active-compiles`.

## Rollout

The trace-aware request and assignment envelopes change distributed protocol
and namespace IPC versions. Upgrade the scheduler, workers and clients
together under the new release epoch. This is not a cache-key or storage-format
change. Do not mix the trace-aware binaries with the previous protocol.

The database can be installed before the coordinated rollout. No synthetic
benchmark records should be imported into production.

### Worker sandbox preparation intervals

Worker `prepare_sandbox` remains the exclusive preparation phase. Bounded
parallel diagnostic intervals identify input closure, recipe composition,
incremental seed, response lowering, writable layout, immutable view policy,
flight wait, construction or reuse, retention, private writable regions,
binding and output preparation. View intervals carry the exact admitted tree
identity in `sccache.input_tree` (never a filesystem path or metric label).
A wait followed by construction distinguishes a producer from a reused view;
a terminal wait with no following view event remains a wait. Retention covers
the bounded view cache's retirement work, including possible FUSE teardown.
At most 64 intervals per worker job are exported; the first intervals and the
latest interval survive truncation, recorded by
`sccache.omitted_preparation_intervals` on the worker root.

### C/C++ preparation intervals

The `c_preprocessor` and `c_preprocessor_tokenless` intervals denote actual
frontend query launches. A warm preprocessing observation hit can have neither.
The `c_preprocessing_memo`, `c_preprocessing_memo_decode` and
`c_preprocessing_memo_validate` intervals describe memo access, decoding, and
validation of observed filesystem input identities and lookup results. No
projected preprocessing query or independent source tree qualification is
performed. Compare the enclosing `hash_inputs` phase for wall-clock preparation,
and process CPU accounting for CPU cost rather than summing overlapping elapsed
spans.

### C/C++ option evidence

The `c-input-details-v4` key-evidence span shares the C frontend key digest.
In addition to ordered argument and auxiliary-input digests, `option/` fields
identify the actual option families and hash their ordered operands and
occurrences. An inserted flag does not shift every subsequent family. Compare
both positional and option-family evidence to distinguish value changes from
inter-family ordering changes. Values and positional operands remain digests;
large roles use the same bounded digest partitions as other input evidence.
The diagnostic consumes the canonical key bytes and does not change the key.

### Realized native command evidence

`native-command-arguments-v1` is a `cache_key_components` span whose
`sccache.key.digest` is the native **action key**, not the frontend digest.
Join it with the native-stage action key and duplicate-publication pair.
`command/arguments` is the exact ordered argument digest used by the execution
contract; `argument/` fields identify positions, `token/` fields identify
argument-byte digests and their multiplicities, and GNU C/C++ driver plans
also report `option/` families using the frontend's existing argument parser
on the realized command bytes. Compare token multiplicities to separate
reordering from added/removed operands, then compare option-family digests to
locate changes despite shifted positions. All roles are independently bounded
and use deterministic digest partitions above 128 entries. No raw operands
are exported. Initial and resolved execution identities are recorded when
available, with identical audit records deduplicated. Native action fingerprints
and command arguments each have their own bounded initial/final stage budget,
so frontend evidence cannot displace either one. The audit never changes cache
identity, invocation semantics, or the execution decision.

### Approved native runtime closure evidence

For observed compiler actions, the final `native-runtime-closure-v1`
span shares the **verified action key** of the completed native stage
(and not the provisional admission key). It is recorded only for the
approved origin plan, including revalidated historical hits, not rejected
replays, incomplete attempts, or early artifact proofs. The span reports
the exact full closure digest, root metadata, negative lookup witnesses,
mount layout, ordered live-link context identity, and per-role digests
of the projected entries. Entry labels hash the logical path bytes;
content, metadata-only, topology and membership roles remain separate.
The execution-context components explain the otherwise opaque
`native/runtime-context` digest on a semantic result fingerprint.
Sparse roles keep independent bounded partitions; every record contributes
to a role digest. All values are hashes, not raw paths or operands.

For paired near misses, first join each side by its completed action key,
then compare the action fingerprint and closure evidence. A missing
final span is unavailable evidence, never equality. Differences in
requested output contracts, selected bytes or crate metadata remain
significant; equal code sections alone cannot authorize cache reuse.
These diagnostic fields do not change the closure encoding or key.

### Rust dependency evidence

The `rust-input-details-v4` key-evidence span shares the Rust frontend key
digest. It separates selected source records, extern-name bindings and
observed environment values after the same canonicalization used for the
actual key. Field names identify logical names by BLAKE3, not raw paths or
values. Each role has at most 128 fields; larger sets are partitioned into
stable digest buckets so no input is silently dropped. This diagnostic
does not read extra files or change the action key. A different metadata
digest or environment observation cannot be discarded simply because two
Clippy invocations emitted identical zero-length artifact markers.
