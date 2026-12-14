# Native scheduler cache

The native runtime in `crates/build-runtime` is the compiler execution and
result storage contract. The scheduler owns action receipts, placement and
lease metadata; workers own content-addressed payloads. Compilers execute
remotely in an isolated runtime, and verified results are delivered from
their owners. There is no alternate compilation or artifact-cache backend.

### Logical filesystem metadata

Native normalized execution exposes logical inode and device identities for admitted input and generated objects, independent of the worker backing filesystem. Bind mount IDs describe the admitted namespace, not host mount IDs. In this execution mode optional per-file physical overlays are suppressed to preserve actual mount-crossing semantics.

Successful `statfs` and `fstatfs` calls on those logical objects expose a consistent filesystem type, 4096-byte blocks, virtual capacity of 1 TiB and 2^32 inode slots, and a filesystem ID derived from the same logical backing group as stat's device ID. The capacity is a deterministic compiler-facing value, not a reservation or guarantee of available disk space. Kernel-enforced read-only, no-execute, nodev and nosuid restrictions remain visible; physical allocation and mount tuning are not compiler inputs. Failed syscalls retain their actual kernel error. Kernel-owned resources such as procfs and inherited external descriptors retain their separate behavior.

Admitted tree ownership is established by the fixed sandbox UID/GID; modes, link counts and explicit access/modification timestamp updates retain their kernel semantics. Logical change time is the canonical compiler timestamp, because physical ctime cannot be materialized portably. Birth time and filesystem-specific statx extensions (direct I/O alignment, subvolume and atomic write capabilities) are not supported by the logical filesystem. Mount-root status remains visible. Implicit access/modification time updates of writable files still use the execution clock; this is a separate clock contract, not part of backing filesystem identity.

### Rust incremental work products

Stock rustc owns incremental dependency invalidation. An exact result is
keyed by current compilation inputs, independently of the retained native
incremental session. Compatible sessions survive ordinary source and extern
revision changes. Runtime-discovered inputs outside the compiler declaration
remain a separate invalidation boundary, and historical runtime observations
are used only to account for inputs omitted from a warm execution.

## Content identity and lookup contract

The native store uses a **BLAKE3-256 content identity** over the exact bytes of
each logical blob. This identity is independent of read chunk boundaries,
file paths, permissions, output names, execution actions and storage encoding.
Compression or decompression never changes the identity of the decoded bytes;
an original compressed package is a separate blob whose contents are its
compressed source bytes. Tree manifests carry content identities and file
metadata separately.

The scheduler indexes **semantic action keys to result identities**, and
result manifests then identify their output blobs. Identical bytes are stored
once even when independently produced by different actions or used in
multiple trees. Leases and reverse references prevent eviction while any
result or tree still needs the blob. Ingest computes the digest while staging
each new byte stream; receivers independently verify advertised digests and
lengths before publication, including across worker/client trust boundaries.

Physical CAS names include the indexed representation: compressed objects
use the digest filename and original raw objects use the digest filename
with a `.raw` suffix. Readers open only the representation selected by their
index snapshot. A repair can switch representation without making a stale
snapshot interpret the replacement as its former encoding. The replacement
inode and its directory are synchronized before committing the new index
entry. Aborted publications reclaim uncommitted replacements; startup
recovers interrupted commits by removing unselected representations and
reconstructing allocation accounting from the selected files.

Existing stores move indexed raw objects to their representation-specific
names once under exclusive startup ownership. The durable format marker is
committed after directory synchronization; an interrupted migration resumes
without clearing the cache. Migration verifies raw payloads and encoded
objects whose physical and logical lengths coincide, so pre-existing
cross-encoding false hits are discarded individually. Older binaries cannot
reopen the new path layout.

### Resident content verification

A resident CAS inode must be a regular, owner-controlled, nonwritable file.
Newly observed inode versions are verified against the logical BLAKE3 identity,
including raw archives, uncompressed container chunks and compressed chunks.
The opened descriptor is checked before and after verification; a mismatch is
a normal missing-content observation that permits verified replacement. Real
filesystem, resource and index failures remain errors.

Successful mature-version observations are reused by a bounded, per-store
memo and a durable verification index. The observation identifies the exact
inode, timestamps, size, mode, owner, link count, logical identity and physical
encoding. Concurrent misses for one identity share a verification slot;
unrelated identities do not wait for its digest. The index is checkpointed
in bounded batches during maintenance, on large cold scans, and on orderly
shutdown, not by a synchronous write on every cache hit. GC removes durable
observations with the corresponding content. A hardlink or replacement that
changes the inode version requires another verification.

The shared three-second metadata race window also applies to resident
objects: a fresh observation is checked for its current open only and is
never retained as an attestation that can age into a hit. Unattested objects
and newly changed versions incur a full logical hash; ordinary mature hits
do not decompress or rehash payloads solely for verification. The local
storage contract still assumes reliable inode change reporting, quiescent
owner-controlled immutable inodes during consumption and filesystem data
integrity (for example, ZFS block checksums). The metadata certificate is
not protection against a privileged concurrent writer or silent changes
that bypass filesystem integrity and metadata reporting.

BLAKE3-256 is the existing identity format, not a configurable algorithm.
The considered XXH3-128 and GxHash-128 alternatives hash warm memory faster,
but bulk hash throughput is not the observed import bottleneck, and their use
would change the content-verification contract. GxHash's incremental API
also produces different identities for different write chunk boundaries.
Do not shrink or replace the stored hash without an explicit format
revision and measured end-to-end benefit.

### Digest representation

Compiler frontend inputs, archive identities, toolchain digests and semantic
result identities carry raw 32-byte BLAKE3 digests. Native actions consume
the typed semantic identity directly, not a second hash of its text.
Hexadecimal is standard lowercase and used only when presenting evidence.
Rust extern identity variants distinguish selected content, pathless lookup
and unselected operands; optional archive identities are explicitly tagged.
Package checksums retain their separate SHA-256 representation.

The compiler semantic schema is deliberately incompatible with the former
text-digest grammar (C 21, Rust 29). No old-key lookup or alternate encoding
is supported. A coordinated rollout is necessary for consistent action
identity; raw CAS blob identity and representation are unchanged.

## Persistent cache, result identity, and rollout epochs

Three independent release identities govern durable state:

- `cache_epoch` describes physical CAS and persistent index compatibility.
  A different value (including a downgrade), or unmarked physical store,
  clears the entire cache index in a durable transaction under the exclusive
  store lock. Startup completes orphan blob removal before accepting requests.
- `result_epoch` describes action/result lookup compatibility. A change retires
  scheduler receipts, worker result aliases and manifests, evicted receipts,
  and duplicate-result statistics. The worker releases exactly the retired
  result roots through the existing CAS reverse-reference accounting. Input
  trees, toolchain/package indexes, incremental seed trees and all blobs still
  owned by those roots survive. Blobs owned only by retired results are removed
  by normal startup recovery. The result epoch and reference removal commit in
  the same database transaction. A restart in the same epoch retains new
  results. There is no old-key lookup. When adopting the first versioned epoch,
  previously unversioned receipts cannot be classified reliably, so all of them
  are retired, even if some were recently produced with the new key scheme.
- The deployment rollout epoch gates coordinated activation. Advance the
  result epoch and add an immutable `host-result-*` migration declaration
  when changing the global result identity contract. Global fingerprint schema
  and key domain declarations in `release-protocol.env` are compiled into
  the identity implementation; CI rejects declaration changes without an epoch
  advance. An epoch change requires the same all-origin stop and start barrier as wire changes. A same-wire transition
  is sufficient when the wire identity and physical cache epoch are unchanged.
  Physical cache replacement requires its own separate approval.

Interrupted cleanup resumes on the next open. The root binding is retained;
an index associated with a different content directory is rejected rather
than cleared. The independent metadata encoding revision is checked even when
an unmanaged store is opened or a caller supplies its own cache epoch. Offline
index audits refuse incompatible metadata encoding without modifying the index.
For historical analysis, retain a consistent offline snapshot before the first
start of a new epoch. An aborted release can lose obsolete result mappings, but
not still-referenced immutable content.

Typed metadata uses postcard's compact, little-endian/varint Serde format.
The shared codec checks exact frame size, bounds collection traversal,
decoded storage estimates and nesting, rejects trailing data and supports
incremental reader/writer I/O. Typed BLAKE3 identities include a codec domain
separator. Raw content digests are unchanged. The fixed 73-byte CAS upload
and 44-byte original-package headers are separate explicit little-endian
formats; archive or blob bytes follow without being encoded as metadata.

## Action and storage contract

A client describes quiescent files directly, or a store imports verified
upstream packages and composes a tree. Tree
manifests preserve byte paths, executable modes, timestamps, symbolic links
and hardlink topology. Source capture uses descriptor-relative no-follow
traversal and before/after stat checks. Subsequent hardlink aliases must
match the first captured inode version. These checks are not a substitute
for a filesystem snapshot if the source can change during capture.

An `ExecutionSpec` declares an immutable root, immutable tree mounts, exact
command bytes and environment, a platform contract, and named required or
optional output paths. The scheduler derives the action fingerprint from
this declaration and the worker verifies the same specification before
execution. There is no translation from an old compiler cache key.

Metadata-only source digest reuse is restricted to mature file versions:
rapid same-size rewrites can leave both ctime and mtime unchanged within one
filesystem clock tick (reproduced on Acer ZFS). Fresh files are hashed rather
than retained in the digest memo or installation attestation catalog. Original
package verification and tree capture still hash exact bytes. The catalog
identity is versioned so previously attested fresh files are never silently
trusted after this policy change.

The client prepares manifests directly from mapped source files and generated
bytes without a local CAS. File metadata is checked before and after hashing
and again when a missing blob is opened; the receiving worker verifies its
exact digest and length. Sources must remain quiescent across the operation.
Admission precedes upload: a cache hit does not require input trees to still
exist, and a miss requests only unknown constituent manifests. Admission
validates the complete immutable input identities without requiring the
scheduler to hold their payloads. The scheduler retains the admitted manifests
for the action and uses a bounded manifest cache across actions.
The submitting client keeps its input provider available until the action
finishes; it uploads bytes only in response to an explicit content demand.

Assignments include the exact input blob identities and lengths. The worker
pins resident input content at assignment, including partial trees, and
acquires only missing content before taking a compiler slot. Receivers select
authorized sources: likely resident peers, verified package offers and
authorized upstream packages, or an active submitting client. Residency
hints are advisory. Peer blob capabilities are scoped to the recipient and
exact content identity; the scheduler coordinates authorization and leases,
not payload relays. Client-originated bytes go directly to the owning worker.
The worker verifies and pins the complete input closure before execution.

All incoming bytes are length- and digest-verified before publication.
Individual verified acquisitions survive failures of other blobs and remain
pinned during staging. Indexed trees with missing payloads are repaired;
incomplete streams cannot publish content. Prepared origins retain alternate
verified file locators for identical bytes and prefer immutable generated
bytes. An origin that cannot reopen a source can decline the demand rather
than substitute different bytes. Receiver-directed acquisition and result
ownership are described in [Receiver-directed content transfer](#receiver-directed-content-transfer)
and [Worker-owned result leases and metadata catalog](#worker-owned-result-leases-and-metadata-catalog).

Rust input fingerprinting and mapped-tree capture share a bounded descriptor
observation memo owned by one compiler invocation. The same mature inode
version can reuse its observed content digest without reopening the bytes.
Fresh or changed versions are read and verified again, including same-size
writes in the filesystem timestamp race window. This memo is dropped before
distributed execution, never shared across compile requests, and does not
replace independent retained-reference authorization or installed-toolchain
digest catalogs. The existing quiescent-input contract still applies.

Completed native actions emit bounded `native_stage` intervals, including
the action key, compile/codegen/link/command stage, reuse or refresh mode,
hit or worker outcome, producer and status. Completed stages remain attached
to their request across namespace replanning or later failure. Query these intervals for per-action
cache statistics: a request root reports its final action key but is classified
as worker-executed if any stage ran. Root request hit rates and action hit rates
therefore have different denominators. Scheduler `native_admission` spans
identify the action and actual decision: hit, missing receipt, unavailable
owner, refresh, in flight, missing input manifests, busy or error. Missing
input retries are not counted as compiler misses. Stage intervals can overlap the request's
exclusive phase timeline and must not be added to it.

Result delivery emits bounded child spans for source planning and slow,
large, or failed blob deliveries (at most 32 per result). Attributes
separate global consumer admission, route header and body time across
attempts, empty route passes, cooldown skips, failed headers and bodies,
unavailable replies, owner discovery, retry sleep, publication waiting, successful decoder queue
and thread CPU time, logical and verified wire bytes, and the successful
peer/route and last failed header route. A ranked candidate is rechecked
against the shared route failure cooldown immediately before delivery, so
concurrent transfers do not blindly retry known failed paths. Body wall time includes local verification and I/O; decoder
CPU time is a subset, not an additive phase. These diagnostics do not
alter the action identity or source negotiation policy.

Sequential CAS receive and incremental ingestion keep one lazily initialized
Zstandard decoder and reuse bounded frame buffers. Raw frames borrow their
stored bytes, and compressed frames decode into the exact declared plaintext
slice. Content digest, canonical chunk boundaries and end-of-stream checks
are unchanged. The cas_decode_probe example measures verified decoding of
a supplied corpus independently of network and filesystem delivery.

Existing local result candidates and verified result aliases use independent
copy-on-write file clones when the destination filesystem supports them.
Local candidates are verified after cloning the private snapshot, not by
hashing the mutable original before cloning. Unsupported cloning uses the
existing verified copy path. Aliases never share a mutable inode, and
publication remains conditional on complete verified staging.

The private namespace executor hands already-open regular file descriptors
to the daemon on a per-executor ancillary channel. File-backed origin
uploads can read the original descriptor directly; generated bytes and
leased readers still use the bounded stream. Result downloads target the
actual private staging descriptors rather than a daemon temporary file
followed by another payload transfer and verification pass. The daemon
never reopens a caller path; descriptor batches are correlated with the
control request, bounded, and checked for access mode, file type and length.
Content verification remains mandatory before result acknowledgment or
origin publication. The executor publishes outputs only after the
transaction completes. Ordinary namespace clients without a private
descriptor channel use the verified stream transport. An SCM_RIGHTS
transfer does not grant another UID access to a private FUSE mount:
Linux can reject even fstat or ftruncate on a passed file. The executor
classifies the pinned inode by filesystem type before each transfer.
FUSE input bytes are read by the executor and FUSE destinations are
written there using the bounded, digest-verified stream. Ordinary files
in mixed result batches still use direct descriptors. No mount access
policy is relaxed and the daemon never reopens a caller pathname.

Successful results publish only to the executing worker's CAS. The scheduler
stores the exact authoritative result manifest, last confirmed owner and
duplicate-result statistics in a separate durable, FIFO-bounded metadata
catalog. Receipts do not pin any content. Receipt replacement and duplicate
counters commit in the same transaction.

On reuse admission, the scheduler acquires a live, exact result lease from
the last confirmed owner or another live worker. It never restores result
payloads into its own CAS. A missing complete closure is a cache miss; the
exclusive action permit authorizes remote compilation. During refresh, readers
may acquire the previous complete result until the new receipt commits.
Input and package payloads also remain on peers. The scheduler retains
only bounded manifests, references, receipts, and lease state.
Verified tree metadata and its exact content closure are shared across local
owner probes, ingress offers, input admission, placement and delivery. A
receiving worker verifies the decoded manifest independently.

Workers compose the recipe directly in memory from the leased constituent
manifests, including their selected subtrees and logical destinations.
The combined root is neither uploaded nor published to either CAS index.
Conflicting file entries are rejected, directory metadata normalization
is explicit in the recipe. The native action identity (schema
`native-linux-bwrap-v5`) hashes the composed root manifest rather than the
recipe fingerprint or constituent tree IDs. Mount identities remain bound to
their exact destination paths. Read-only CAS inode identities are derived
from their logical paths, with hardlink members sharing the target's inode.
Unrelated admitted entries do not renumber existing files. This is a new
observable filesystem contract, not a change to stored CAS content. The scheduler independently composes and
verifies the declared root digest before admitting a miss, applies tree
limits to the composed root, and binds the exact delivery recipe to the
ticket. The worker also verifies the resolved root before execution.
Equivalent layer orderings or flattened trees therefore reuse a cached
result without publishing a new tree, but a different file or metadata
entry requires a different action. The old experimental action schema is
not reused. A hit has a result delivery ticket; an in-flight action
can be observed by retrying admission; a miss reserves a compilation.
Scheduling a miss selects a worker whose advertised platform contract
matches and accounts for capacity in the same pool as ordinary jobs.
Repeating scheduling for the same pending ticket replays the allocation.

Native control recovery classifies typed failure provenance before interpreting
nested HTTP statuses or I/O errors. Local source and destination failures,
authoritative lease rejection, rejected content and protocol conflicts do not
become transport retries. Only explicit busy admission replies may replay a
non-idempotent admission; idempotent control requests may also recover
interrupted transport and explicit transient HTTP statuses (408, 429, 502,
503, 504). In particular, 500, 501 and 505 are not blanket retryable failures.
An expired input offer requires a different authoritative reservation;
temporary transport failures can retry the same live offer under its deadline.

On every worker, generated artifacts and expanded inputs are retained as
independently compressed level-1 Zstd frames with raw-frame bypass. The
backing filesystem does not select the CAS encoding. Original package
archives retain their exact bytes; existing raw indexed content remains
readable through the per-blob encoding. Immutable trees use a cached
read-only FUSE view with separate writable output scratch. Hardlinks
crossing output regions require one private materialized tree preserving
inode identity. Bubblewrap binds immutable views
read-only except for declared output parents and private `/tmp`. The command and its output
paths need not be rewritten into a special `/out` directory. Every output
parent and mount destination must be a real declared directory; an output
cannot replace an input entry, mount root, or namespace device/proc path.
Output parents can contain input files; modifications affect only the
per-execution private view. Multiple mounts of the same tree never share
a mutable view. The root declares `/tmp`, `/dev` and `/proc` directories.
Outputs and diagnostics are captured via descriptors rooted in the correct
backing view, rejecting symlink traversal, hashed and published durably in
the executing peer’s CAS. The scheduler verifies the producing peer’s exact
result lease and commits a metadata receipt. Clients fetch the selected
outputs directly from authorized owners. Successful worker HTTPS responses contain no output bytes.
Failed processes return diagnostics and exit status without committing a
successful action.

Each worker owns one resident native runtime within its existing CAS instance.
Assignment, admission and execution share verified indexed tree leases;
warm input lookup does not reread the manifest or rescan its blobs while
the lease is alive. Assignment reserves only blobs not covered by complete
resident tree leases, avoiding redundant per-blob index and filesystem probes. Composed recipes memoize their verified identity and
retain constituent leases. A bounded LRU of 16 immutable filesystem views
preserves the filesystem backing across actions, while weak per-identity
memo entries do not independently pin storage. Eviction retires idle views
of the requested tree, including views composed from that tree. Concurrent
preparations of one identity share construction; unrelated identities do
not serialize filesystem work under a global cache mutex.

Each action still launches a fresh Bubblewrap namespace and allocates only
its required private writable scratch. There is no separate runtime cache,
Docker daemon, or mutable sandbox state shared between compiler jobs.
Linux pidfd readiness detects child exit immediately;
a bounded 50 ms interval is retained for lease renewal and cancellation
checks, not for detecting normal completion. Execution phase diagnostics
report preparation, child process wall time (including namespace startup),
and capture separately.

The platform contract is an administrator-supplied compatibility declaration,
not automatic hardware attestation. Equal contracts must imply compatible
observable hardware, kernel, sandbox and execution behavior; the compiler
frontend must only admit cacheable actions. Generic actions retain explicitly
declared metadata and are not given an automatically deterministic clock.

Native compiler actions instead use a reproducible compilation contract:
source, generated and toolchain input snapshots have deterministic timestamps
and canonical permissions (0644 for non-executable files, 0755 for executable
files). Worker compiler umask is 0022. Native C driver environments use the C
locale, UTC and private temporary storage. For native GCC/Clang source replay,
the key query uses a fixed epoch and canonical source metadata (including
anonymous stdin). Compiler builtins and user macro definitions are not
redefined. SOURCE_DATE_EPOCH is an execution-only environment input. A miss runs the compiler with the
caller's actual epoch (or the real clock if absent); a hit returns the prior
artifact regardless of elapsed time. Driver-only actions retain their
deterministic default epoch. Rust compiler environments normalize the epoch unless the source observes
its original value through env!/option_env!. Driver response files are expanded
before constructing the execution action, rather than keyed by their incidental
filename or quoting. Extension-loading arguments retain the environment needed
by arbitrary extension code, rather than treating every tool-selection or
forwarding argument as an extension. Ordinary GCC and Clang drivers omit
build-system tool selectors (`AS`, `LD`, `AR`, `NM`, `RANLIB`) from their
execution environment and cache identity; actual tool search and selection
remain inputs, as does `MAKE` for GCC LTO. For ordinary GCC and Clang source actions,
implicit macro values (`-DNAME`) use their canonical explicit spelling
(`-DNAME=1`) in both the key and the worker command, including compiler-recorded
command-line metadata and verbose diagnostics. Separated macro operands are
canonicalized too, including function-like and extended names. Recording does
not prevent independent object output relocation. Linker diagnostic traces,
statistics and map displays may report the logical worker namespace.

For standalone and preprocessed assembly, target switches are reduced only
when the actual compiler driver selects the same assembler executable, full
stage arguments. Diagnostic wording is not a qualification criterion. The original source preprocessing and
its output remain unchanged, so target-defined macros still affect identity.
Verified driver queries use the existing probe memo rather than a second cache.

Equivalent optimization/debug options use canonical frontend arguments.
The default diagnostic option-name display is implicit; repeated explicit
display switches collapse to their last effective setting. Warning severity
and enabled diagnostic categories remain part of the compilation. Clang
command and DWARF recording use logical paths in the metadata supplied to its
frontend; preprocessed assembly line markers are normalized in the actual
worker input as well as its identity. Diagnostic path spelling and informational reports are incidental output,
not grounds for cache-key fragmentation, projection rejection or replay.
Cached diagnostics may contain canonical paths or the original producer's
locations. Compiler exit status, actual input selection and output delivery
remain authoritative.
Named tool lookups omit unrelated frontend/diagnostic arguments and build
orchestration environment, and ELF loader list queries use their loader
inputs instead of arbitrary environment. Both execute the reduced command,
not just a reduced key, and retain witnesses for selected and missing files.

The synthetic epoch applies to source-key discovery and its projected query,
not to compilation. Opaque Rust procedural macros can observe caller metadata
during discovery; that remains a separate concern.
Compiler randomness and other arbitrary extension behavior are not yet
universally normalized.

## Configuration

Native compilation is the only supported execution contract. The scheduler
requires a native metadata listener; compute and storage peers own all CAS
payloads. All distributed RPCs and the dedicated metadata listener use native mutual TLS with the
scheduler-owned cluster CA (see [Distributed.md](Distributed.md)). Bootstrap
authorization enrolls a persistent public-key identity. Job and exact-content
capabilities still scope operations. Configured reliable endpoints are retained
as fallbacks; authenticated alternate interface addresses are probed and
selected automatically.

Required scheduler metadata configuration (illustrative resource limits;
add to the scheduler control configuration in [Distributed.md](Distributed.md)):

```toml
[native_cache]
public_addr = "127.0.0.1:10502"
index_directory = "/var/lib/sccache-native-index/scheduler"
idle_timeout_secs = 300
max_sessions = 128
max_result_bytes = 1073741824
max_result_blobs = 1024
max_tree_bytes = 21474836480
max_tree_blobs = 200000
http_threads = 256
max_metadata_bytes = 67108864
result_catalog_bytes = 536870912

```

The scheduler's `max_sessions` bounds each of four independent ticket pools:
admission reservations, admitted actions (including cache hits), required input
delivery, and advisory incremental delivery (including discovery). Each assigned
action may own one required and one advisory delivery at a time; required trees
are staged serially, and opening the next retires the previous ticket even if
its asynchronous close was lost. Finishing staging retires the required ticket;
failure, cancellation, expiry, worker loss, or result publication retires both.
Advisory saturation is a cold compile, not a required input staging failure.
The worker reserves its authenticated delivery capability through the reliable
reservation service before opening metadata. Repeated metadata opens replay
the same ticket and selected seed (including an absent seed); abandoned
reservation replies roll back unclaimed tickets. The worker's cleanup guard
owns the known child throughout transfer. Parent retirement releases both
delivery slots without invalidating independently acquired local CAS leases.
The total registered ticket bound is four times `max_sessions`; separate ingress
and metadata budgets remain in force.

The scheduler's `result_catalog_bytes` bounds persistent receipt metadata
(default 512 MiB). It is independent of `max_metadata_bytes`, which bounds
RPC metadata and the session manifest cache. Increasing catalog retention
does not increase per-request or session limits. The database's physical
allocation includes indexes and storage overhead beyond this logical budget.

Linux native-only worker configuration example (use the reachable scheduler
cache address, not necessarily the example loopback address). Native workers
own the CAS directly; the removed builder selector and archive cache
configuration are rejected.
Workers require Bubblewrap with `--json-status-fd` support. A launch or
namespace failure is a distinct infrastructure failure, with its bounded
diagnostic delivered to the caller; compiler exit failures remain ordinary
failed compilation results.

```toml
[native_worker]
cache_url = "https://127.0.0.1:10502"
directory = "/var/lib/sccache-native/worker"
index_directory = "/var/lib/sccache-native-index/worker"
request_timeout_secs = 180
max_metadata_bytes = 67108864
# Omit to use detected CPUs; set zero to disable compiler execution.
execution_cores = 8

[native_worker.execution]
scratch = "/var/lib/sccache-native/scratch"
bubblewrap = "/usr/bin/bwrap"
platform_contract = "site-defined-linux-execution-contract-v1"
renewal_interval_secs = 10
execution_timeout_secs = 2700
max_result_bytes = 1073741824

[native_worker.space]
min_available_bytes = 536870912
target_available_bytes = 2147483648
max_resident_bytes = 4294967296
target_resident_bytes = 3221225472
max_evictions_per_pass = 32
gc_batch = 1024
```

A node with `execution_cores = 0` retains submission, membership, CAS and
package services while contributing no execution capacity. It may omit the
entire `[native_worker.execution]` table; an explicitly positive core count
requires that contract. A unified node config places these settings under
`[worker.native_worker]`.
Package import and authorized upstreams are independent of execution capability.
It advertises its CAS residency and
serves authenticated content requests, but starts no staging, compiler or
publication pool and contributes zero compute capacity. It does not need
Bubblewrap or an execution scratch directory. A newly empty storage peer
requires content placement before it can serve objects.

The native store uses one transactional index, lease/GC implementation, and
usage-aware eviction policy on every storage peer. The advertised Bloom
filter is derived from committed live-membership deltas; owner aliases,
allocation settlement and usage checkpoints do not rebuild it. Local
four-bit counters with exact overflow handling permit deletion without false
negatives from collisions. Immutable heartbeat bitmaps are reused until
their bits change; the filter is reconstructed only on resize, initial
observation, or a bounded journal reset. The wire representation is unchanged.

Periodic cache-distribution reports use the same in-memory ownership groups
and committed mutation journal as eviction. Stored lengths come from staged
inode metadata on publication (or one metadata observation when recovering
an existing graph), and physical allocations come from the authoritative
allocation ledger. Static size counts and foreground/delivery demand
timestamp cohorts are updated only for changed content. The report combines
root access counts, alias counts and age distributions per ownership group,
without rewalking durable reverse references or acquiring the pin mutex for
each blob. Actual ages are derived from absolute observation timestamps when
sampled, so idle content ages without background per-object expiry work.
Explicit integrity/recovery checks remain separate.

Healthy-space retention compaction also uses the shared graph: only changed
ownership groups and affected tree classifications update the candidate set.
A canonical single-blob retention tree is eligible only when another direct
durable tree still owns its content; package-only archive references, active
and retired incremental heads, and result roots do not qualify. Unchanged
inventory requires no repeated blob scan, and the next maintenance pass can
process new coverage or a released pin without a periodic sweep delay.
Candidates are bounded and rotated across passes; direct ownership and pins
are revalidated under the mutation claim before the zero-byte retirement.

The shared graph projects authoritative usage onto access count, last-use
time, heat, regeneration cost and current-generation membership. It does
not duplicate successful-execution/first-observation witnesses or full
generation identities. Per-blob physical measurement stores the encoded
length and two state flags, not another generation number. Cold usage
snapshots use packed projected records instead of cloning the authoritative
B-tree. A root with one ownership group stores its group inline; heavily
shared roots retain an ordered tree. The 64-bit per-blob graph-value budget
is 144 bytes, excluding hash-table keys/capacity and group/root aggregates. The
optional resident watermarks count allocated blocks (st_blocks × 512) of distinct
live and pending-GC inodes, not logical content lengths. For a quota-managed dataset,
filesystem free-space watermarks additionally account for metadata, temporary files,
scratch, shared extents and snapshots. Unknown incoming allocations reserve a
conservative raw-byte forecast against filesystem headroom only. After content verification and sealing the inode allocation charge replaces
that forecast. For filesystems with immediate accounting this is the measured
st_blocks; Linux ZFS instead uses a provisional encoded-extent charge until
a natural transaction group completion confirms the measurement. ZFS
maintenance observes the pool's readable txgs kstat, batches publication
identities and remeasures at most 4096 completed members per pass. Repair
and GC share mutation exclusion with reconciliation. Restart waits once for
pre-existing transactions before rebuilding the ledger. ZFS requires enabled
transaction history and access to /proc/spl/kstat/zfs/<pool>/txgs. Neither
per-blob nor maintenance pool sync is forced. sync=disabled still deliberately
weakens durability. Provisional charges can temporarily overestimate small
files until reconciliation. Provisional admission refusal does not record
eviction demand until the staged allocation is confirmed. Group transfers
retain sealed files and retry after transaction completion; standalone
staging waits on the pressure path only. Resident-only eviction on ZFS
uses confirmed resident allocation and excludes unpublished reservations;
physical free-space reclamation remains independent. The immediate-allocation
unit contracts use an actual non-ZFS temporary filesystem when the host's
normal temporary directory is ZFS. The simulated TXG tests independently
exercise the deferred ledger and pressure semantics. On a writable ZFS
working directory, run `cargo test --locked -p sccache-build --lib real_zfs_ -- --ignored --nocapture --test-threads=1`
to verify natural settlement, group admission without retransmission, and
restart recovery; no pool sync or policy changes are required.
Verified staging occupies filesystem blocks already, so it is not subtracted
from free space a second time. Complete publication groups reserve their measured or provisional
allocation against resident capacity; incomplete transfers do not hold
resident reservations. A compressed object can therefore fit even when its
logical size exceeds the resident budget. The dashboard shows forecasts,
verified staging, and admitted resident reservations separately. Worker replicas are persistent and reuse the same verified blobs and
package trees, fetching missing inputs only.

Opportunistic result retention is opt-in. Set `native_worker.replication.ephemeral`
on short-lived compute peers and `native_worker.replication.max_replica_bytes`
on persistent recipients (a positive logical closure-size bound). The scheduler
must explicitly allow the recipient identity in `native_cache.replica_receivers`.
The receiver verifies and retains a complete closure through the ordinary CAS
without publishing a fabricated action receipt. It charges only missing bytes
against its measured route costs and declines copies exceeding the cost of one
observed execution or its existing resource budgets. No result body passes
through the scheduler. Retention uses ordinary eviction utility and remains
recoverable through exact owner discovery after the producing peer disappears.
 Access frequency and recency are
buffered and checkpointed at most once per minute during maintenance,
plus on orderly shutdown, without write I/O on cache hits. Staged files
hold admission reservations through publication; their releases are applied
atomically without taking the admission lock, preventing lock-order cycles
with concurrent eviction and index publication. Result and tree negotiation reserves the complete missing write forecast before
receiving any blobs. Resident admission is atomic after the whole closure has
been verified; a busy commit retains the staging files and returns retryable
HTTP 503 without consuming the ticket. An impossible measured closure is
rejected without publishing or evicting other resident content. Impossible single reservations are rejected
without eviction. Admission never performs eviction or GC. Background maintenance replenishes
headroom proactively to the retention target (4 GiB below the hard limit
in the fleet), and observes larger rejected reservations as demand for
additional headroom. New reservations and writable execution pressure wake an
idle maintenance pass. While bounded passes are making progress, their delay
falls continuously from one second to 50 ms as the soft-to-hard buffer fills;
if all reclaimable roots are pinned or reclamation is stalled, the regular
one-second observation avoids repeated scans. Admission remains separate from
reclamation, and compiler input leases are released before output publication.

Under cache pressure, maintenance initializes an in-memory ownership-group
index from the durable reverse references and allocation ledger. Committed
ownership, allocation, usage and pin changes update only affected groups and
their ranked candidates. Subsequent passes do not rescan unchanged content.
A bounded change journal permits rebuilding the derived index after overflow.
The planner ranks sets of immutable roots by expected reuse cost per
reclaimable allocated byte and stops once it covers the current deficit. All aliases of a result share a root; package archives are attributed
to their owning expanded tree. A shared blob contributes its allocation once,
only if every owning root is selected. Active result/tree leases or content
pins exclude that allocation. Complete owner sets that fit the bounded batch
commit together, after live lease revalidation. Larger sets can make bounded
partial progress without reporting fractional allocation as reclaimed.
Explicit single-action eviction still removes only the requested alias.

The rank combines root reuse and blob demand. Local foreground admission
and successful authorized source opens are independently observed; the
stronger content score is used rather than summing overlapping signals.
Recent access intensity decays with a six-hour half-life. Result roots use
observed preparation, execution and capture time, smoothed across
regenerations. Unmeasured roots and blob demand use a transfer-cost estimate
(5 ms setup plus approximately 100 MiB/s). Heat and regeneration estimates
are checkpointed as advisory local observations without changing action or
content identities. The denominator uses physical allocation rather than
logical length. Snapshots and block clones may retain filesystem blocks:
only post-GC statvfs establishes free space. A healthy pass also performs a
bounded, opportunistic sweep of synthetic singleton retention roots. It can
remove such a root only when another non-incremental tree still owns the
content; an action result alone is insufficient because result identity
changes can retire it. Package-associated, incremental and leased singleton
roots are preserved. Compaction is metadata-only, requires no foreground
publication wait, and never schedules a payload for deletion.

Foreground staging records distinct admitted content IDs, separate from tree
lookups, publication, speculative replication and integrity checks. These are
demand observations, not proof every input byte was read by a compiler.
Authorized source opens also observe the actual served content ID, regardless
of which immutable root owns the blob. A projected archive read credits its
physical original, not the virtual projected digest. Availability and recipe
discovery probes do not count.
The delivery population may include replica pulls and abandoned or retried
transfers; it is not a successful compiler-use or transfer-completion count.
The retained-reused cohort is the distinct union of local and delivery demand.
Demand age and frequency survive restart and pending-GC resurrection, but
are removed when the content is collected. A persistent activation generation
marks result identity transitions (including rollback) and the first tracking
installation independently of wall time. Worker foreground and successful
execution demand is queued in observation order, with bounded admission
and retained leases. Each batch traverses shared immutable input trees
once and merges per-action membership before updating distinct-content
counters. Usage checkpoints, maintenance and distribution samples flush
the preceding observations; orderly store shutdown drains the queue. Content admission generation allows
the sampler to distinguish currently retained old bytes from newly admitted
bytes; collected and later re-admitted IDs enter the new cohort.

When trace collection is enabled, workers export:
- `native_input_resolution`: distinct requested objects and logical bytes,
  and the portion not yet covered by complete pinned resident trees when
  staging begins, with action key and result epoch. This is an upper bound
  on the actual missing content: partially resident cold trees are resolved
  through their own validated manifests, without sending a redundant
  flattened blob declaration with every assignment. Per-tree acquisition
  still measures exact missing content before transfer.
- `native_cas_retention`: existing periodic cache sample, including unique
  live allocation, shared allocation, effective root references, demand
  activation generation, old retained allocation, separate local-input and
  source-delivery cohorts (including unknown demand), and the distinct union
  of old retained allocation observed by either population in this generation.
- `native_cas_reclamation`: one maintenance observation when work or pressure
  occurred or a healthy pass took at least 100 ms, with planned roots/groups and unique predicted allocation,
  committed root/batch counts (including bounded partial-owner batches), invalidated-plan status, compacted singleton roots,
  monotonic phase timings (preparation, planning, root retirement, garbage
  collection, compaction, and total), collected blob counts and
  allocation removed after successful unlink/sync, failed collection attempts,
  and predicted allocation with observed input/delivery demand, including its
  distinct union and current-generation union (not proof of future reuse),
  and post-pass resident/available bytes. Predictions are advisory, not
  observed deletion; ledger allocation removed is not physical pool free space.
  Existing `native_tree_evicted` and `native_result_evicted` spans describe
  individual committed pressure evictions.

Native workers advertise an advisory Bloom summary of the live content index
(12 bits per blob, at most 1 MiB, refreshed every 15 seconds). This includes
produced artifacts and partial overlap between different immutable trees.
An oversized inventory is reported as unknown rather than saturated.
The scheduler uses the union of verified action input blobs and outstanding
worker reservations to estimate missing bytes. The heartbeat also carries
measured transfer throughput, request overhead and execution duration.
Native placement minimizes estimated completion time among eligible healthy
workers, with queue waiting and input staging overlapping; platform and
capacity constraints remain mandatory. Actual retrieval still verifies every
input. Update scheduler, worker and client binaries together after protocol changes.

Native blob downloads forward the existing indexed compressed representation
without recompression. Raw indexed blobs are framed for remote transfer;
original package archives retain their exact bytes. Ingress validates
decoded length and BLAKE3 identity while storing the receiver's selected physical representation.
The current frame size is 256 KiB and encoder level is 1. Filesystem
compression is independently configured. GPU execution, adaptive compression,
and decoded-view optimization are separate follow-up work.

### Native canary trace and budget replay

Only when the `native_cas_replay` log target is at **trace** level,
a worker emits structured JSON events for every resolved execution input tree:
`tree_access` with its immutable tree ID, verified unique blob IDs/lengths,
and a local-tree-hit flag; `tree_transfer` with the raw logical missing
content bytes after any original-package reconstruction. The latter describes
**decoded content** downloaded, not Zstd HTTP bytes. These events omit paths,
environment, source text and credentials. When trace logging is disabled,
workers do not enumerate blobs or serialize JSON for this instrumentation.

On an **isolated, coordinated native canary**, opt into the existing
`sccache --peer server --log-filter warn,native_cas_replay=trace` logging mode
for a **short** window (with the normal worker configuration argument).
The explicit filter targets only the CAS replay trace; the default journal
logging remains unchanged when no filter is supplied. Extract the two native events from the canary journal
into a working directory, then compare candidate logical budgets:

```sh
journalctl -u sccache-dist-worker --since '30 minutes ago' -o cat |
  rg '"kind":"(tree_access|tree_transfer)"' > /home/jan/build/sccache-native-cache-retention-20261123/native-trace.jsonl

cargo +nightly-2026-11-22 run --locked -p sccache-build   --example cache_budget_replay -- 1073741824 2147483648 4294967296 8589934592   < /home/jan/build/sccache-native-cache-retention-20261123/native-trace.jsonl
```

The replay is an **offline deduplicated LRU baseline**, not a claim to
implement the production frequency/recency and shared-owner reclamation ranking
exactly. For each budget it reports tree-hit rate, logical missing-content
bytes, evictions and peak unique resident bytes. It counts a shared content ID
once across all retained trees, handles trees too large to admit, and uses a
75%-of-maximum hysteresis target. The same run separately prints the
**actual** canary tree-hit count and raw logical download bytes for comparison.
Empty/non-native log lines are ignored; malformed matching event records are
rejected. Run representative cold and warm sequences with their real ordering;
counterfactual results do not include ZFS block compression, original-package
decode CPU, cache admission stalls, concurrent pinning or external snapshots.

The worker advertises the BLAKE3 digest of the exact platform contract.
Clients use the same digest in `ExecutionSpec.platform`. The configured renewal interval is a maximum cadence. Every successful
renewal returns the scheduler's actual idle lease lifetime; the client
renews no later than one third of that lifetime. Each guard owns one lease.
A delayed request or missed cadence is not a lease expiry: temporary
transport failures and service overload are retried with bounded request
timeouts and backoff. Only a definitive scheduler rejection (lost/expired
lease or invalid ownership) terminates the lease. Other authenticated
operations can extend a lease, so a client-side elapsed timer cannot prove
expiration. If confirmed validity becomes uncertain, diagnostics report
the transport failure while attempts continue; the ordinary build/action
deadlines still apply. A restarted scheduler rejects old in-memory leases
with HTTP 410, requiring a new build session.

The worker selects its local physical encoding independently of transport.
On ZFS it stores ordinary files and relies on filesystem-native compression,
ARC, and block cloning where supported. Other filesystems retain indexed
compressed blobs. The CAS and execution scratch may reside on separate
filesystems; provision FUSE support on each worker. Transport uses Zstd
level 1 with independent 256 KiB frames and raw-frame bypass. Original
package archives retain exact bytes. An existing indexed object retains its
physical encoding; new writes and repairs use the store's selected encoding.
Logical content IDs and the wire protocol are unchanged.

Execution views open ordinary CAS files directly. Encoded cold objects are
decoded once on demand into a shared bounded anonymous backing file per
logical blob; different virtual trees and open handles reuse this backing.
The same verified spool implementation serves Cargo intermediates and
registry projections (those caches remain build-scoped). Worker decoded
scratch is bounded by available space, the configured resident ceiling
when present, and descriptor limits. Idle scratch is reclaimed before
CAS eviction; if all scratch capacity is pinned, encoded range reads
remain available without reserving more scratch. Immutable FUSE mounts
negotiate kernel backing-file passthrough when the kernel supports it and
the daemon already holds CAP_SYS_ADMIN, retaining the registered backing
ID until the final handle is released. Other mounts serve positional
reads from the same ordinary backing. Immutable directory entries include
attributes when READDIRPLUS is negotiated and missing paths are cached
for the lifetime of the metadata TTL. Indexed presence and physical
transfer access validate the fixed header and inode attestation without
building a frame index; logical decode or new verification loads the
layout when needed.

Unknown-length staging grows its reservation in bounded batches (128 KiB to
4 MiB of optional headroom), capped by the current unclaimed space above the
target watermark. Each growth obtains both capacity and free space from one
filesystem observation; fixed-length reservations stay exact. Decoded scratch
eviction selects oldest idle victims in one ordered pass, checks the real
filesystem after a batch, and never evicts pinned readers. Retrieval-flight
registry cleanup is amortized across new keys. Existing open FUSE backing descriptors and completed decoded spools are reused before opening the durable CAS pathname.

The application currently bounds sessions, transfer sizes and concurrent
uploads. Store admission uses allocatable filesystem bytes (statvfs), not
logical blob lengths, so compressed and block-cloned ZFS content is not
mistaken for physical allocation. Below the configured low watermark it
reclaims pending garbage and evicts unpinned action/tree roots using
persistent reuse statistics and uniquely reclaimable-content estimates in
bounded passes, rechecking actual free space rather than assuming deleted
logical lengths were reclaimed. Active writers reserve a
per-file physical extent forecast (the raw payload length, or a 32-byte header and 8 bytes per 256 KiB frame plus the raw payload upper bound for compressed storage, rounded to the filesystem-reported allocation quantum) until staged bytes are synced. Original archives use raw extent forecasts. Empty files have a nonzero prospective allocation.
Ingress rejects expanding compressed frames; this matches the canonical
writer's raw bypass contract. Actual resident allocation is measured from st_blocks after sealing and,
where required, confirmed filesystem transaction completion, not from the
prospective extent forecast. The
forecast may overestimate small files on ZFS; filesystem metadata, COW,
replication and unrelated writers remain outside this extent estimate.
Recency is in-memory and unknown roots after restart rank oldest.
The external dataset quota remains the hard limit; snapshots, open files,
clone extents, delayed accounting and other writers can prevent reclaim.
A single worker execution deadline covers preparation, process execution and
result capture. Lease cancellation is checked during tree preparation,
shared preparation waits, bounded file reads and output capture. Partial
materializations and staged results are discarded on failure. These are
cooperative checkpoints, not interruption of an individual filesystem or
codec operation. Compiler preparation, process polling and capture check
the managed filesystem's physical low watermark periodically and before
returning a result, including executions that do not retain output locally. This is a pressure guard, not a hard per-job quota:
bursts and unrelated writers can still exhaust the content dataset. If
scratch uses a separate filesystem, provision its capacity independently.

**Keep the transactional index in its own capacity domain.** Set
`index_directory` outside the content/scratch dataset (a separate ZFS dataset
with reserved headroom is recommended). Provision it with the same service
owner and verify that the CAS quota does not include that directory.
Each worker owns its own store and index even when running on the scheduler
host. A failed redb transaction can latch `PreviousIo` even after
the filesystem becomes writable. The scheduler and standalone worker exit
with failure on this latched state so their supervisor reopens and repairs
the index; restart-on-failure and control-group cleanup must be enabled.

For an existing store, stop its owning service, create the
new owner-controlled index directory, and move only `index.redb` using the
`contrib/codeandsolder/fleet/relocate-native-index` offline relocation helper. Keep the content root unchanged. Fleet activation refuses to install new binaries until this migration is complete. If rolling back to a release using the original in-store index, relocate the index back with the owner stopped before starting that release. Then set
`index_directory` in the same service configuration and start the new
binary. The content-root directory lock and persisted index binding prevent
two indices from collecting the same CAS or an index from attaching to a
different root. The opener rejects a missing external index for an existing
content root and rejects a leftover old index, rather than starting an empty
cache. On startup the worker also removes abandoned private scratch views.
Per-job hard scratch quotas and fleet-level capacity policy remain outstanding. The native store is not an additional
production sccache cache tier.

### Ordinary compiler client

On a supported Linux client built with the distributed-client feature,
select native mode in the normal sccache configuration:

```toml
[dist]
scheduler_url = "https://127.0.0.1:10500"

[dist.auth]
type = "token"
token = "<scheduler client token>"

[dist.cluster]
directory = "/home/user/.local/state/sccache-cluster"
ca_certificate = "/etc/sccache/cluster-ca.pem"
scheduler_id = "<64-digit scheduler peer ID>"

[dist.native]
endpoint = "https://127.0.0.1:10502"
platform_contract = "site-defined-linux-execution-contract-v1"
request_timeout_secs = 180
build_timeout_secs = 3600
renewal_interval_secs = 10
max_metadata_bytes = 67108864
max_result_bytes = 1073741824
```

The contract must match an eligible worker. The compiler frontend performs
cacheability analysis and source discovery. Cacheable supported commands produce an
exact native execution specification. Dependency files remain locally
generated; the worker's private Rust dep-info emission is retained where
needed for identical rlib metadata.

Unavailable native execution, unsupported custom toolchains, non-cacheable
commands and force-no-cache requests fail rather than executing locally.
For eligible native actions, forced recache reserves a fresh compilation of
the same action key and replaces its result only upon successful publication.
Normal readers may keep using the prior result during refresh; existing
delivery leases protect the old content even after replacement. Failed
or cancelled refreshes leave the previous publication intact, subject to
ordinary eviction. Cache-policy variables are consumed at compile-request
ingress, not included in the compiler environment or action identity.
Decomposed subcommands inherit the invocation's policy.
In client-side mode, the caller needs only
`client_side_mode = true` and access to the existing managed daemon's socket.
The daemon supplies the platform and resource policy in its namespace
handshake; endpoint URLs, authentication and job capabilities remain private.
The native action transaction runs in the daemon, requesting manifests and
missing blobs over a connection-owned bounded byte stream. A blob request is
authorized against the caller's prepared manifest even when the scheduler
already knows that manifest; a source availability reply precedes its bytes.
The caller alone discovers sources and installs outputs. The daemon verifies worker result
streams, the caller independently verifies them, and final completion
precedes publication. No client or daemon archive staging is required.
The stream has bounded queues, frame limits and an absolute deadline;
all channel and actor-join waits observe the action cancellation token.
Disconnect releases or expires the native action pins.

## Toolchain discovery and mapped trees

The Linux C and Rust toolchain packagers discover dependencies and paths.
Native mapping
hashes selected files without staging, normalizes toolchain modes
and timestamps, and rebases both symlink names and targets when a logical
sysroot mapping is applied. No archive or intermediate materialized root is
created. Mappings also support generated file bytes and explicit directories.
Rust compiler discovery and mapped toolchain preparation share a bounded,
process-local digest memo for installed toolchain files. Inventory discovery still runs on each preparation.
A matching device, inode, mode, link count, size, mtime and ctime allow
a toolchain digest to be reused without reading file contents. Concurrent
preparations of the same path share a slot. The memo retains no bytes,
does not survive daemon restart, and is not used for project sources.
The caller must keep sources stable during capture; per-file stat checks
detect changes but are not a filesystem snapshot. This API is available when
the distributed client enables the mapping feature, even without a local store.

### Compiler inputs

C and Rust use one input discovery plan for logical paths, traversal
directories and physical symlink topology. Native capture consumes the
preprocessed C bytes directly and retains complete Rust dependency
artifacts rather than generating another, metadata-only variant of each
rlib. The native input and toolchain trees use the same explicit directory
normalization. Locally prepared trees retain their verified immutable
identity, so composing the execution root does not rehash each constituent.
Link preparation appends additional layers to the existing composition
instead of rebuilding all preceding layers. The final root is validated
and hashed once, including cross-layer content lengths and hardlinks.
The worker still independently verifies the delivered input closure and
composed root.

For ordinary preprocessed C and C++ actions, the package owns its executable
search path. The client resolves helpers using the requested driver and its
arguments, captures the selected ELF dependency closures, and verifies a
reconstructed library search contract without the host's loader cache.
Changing Cargo output directories or irrelevant PATH/LD_LIBRARY_PATH entries
does not change that contract. Actual changes in selected helpers or shared
libraries remain inputs. Opaque compiler extensions retain exact execution
identity; arbitrary loader injection is not automatically distributed.

Compiler probe results are shared across caller directories when the
observed operations do not depend on the launch directory. The witness
still validates the selected and absent filesystem candidates, executable
images and consumer directory accessibility. Relative lookups, directory
queries and unmodeled kernel interfaces retain directory-specific scope;
these probes use separate memo slots rather than evicting each other.
Ordinary native C/C++ source queries can retain a complete physical
preprocessing observation, including the compiler's stream, diagnostics
and declared dependency writes. Large observations occupy the existing
managed CAS under ordinary evictable retention roots; the bounded probe
index stores scoped references, not a second preprocessor cache.
An unchanged query revalidates the executable, loader, positive and
negative filesystem observations, directory and symlink identities,
invocation environment and captured content tree before replay. Mature
captured content identities may seed only that validated invocation's
file-digest memo, never a general project-source path cache.
The exact qualified projected tree and command are separately checked
before omitting a projected preprocessing launch. Incomplete or stale
observations require a new compiler query; opaque extensions and composite
AST reader/producer queries do not reuse an ordinary source certificate.
Caller-owned Linux preparation can retain the same observations through
the ordinary daemon's authenticated Unix descriptor channel; a shared
daemon's private executors use the same scoped broker. TCP connections
do not establish this filesystem credential scope.

A relative C source retains its actual build-relative geometry, independent
of an incidental enclosing Git repository. Native Rust preparation may
capture external literal dependencies without abandoning independent
canonical workspace, output and toolchain coordinates.

GCC named-module actions use the native driver contract rather than a
single-object preprocessing key. A syntax-only AST reader captures the
actual loaded CMI closure, including mapper files and transitive imports.
GCC's extended Make rules identify the compiler-selected CMI destinations;
the original worker invocation owns object, CMI, Make dependency and
structured dependency output delivery. Builtin and static file mappers
are supported; external mapper services require a separate replayable
protocol contract. Relative source and module coordinates may share the
qualified source namespace only when both the ordinary source filename
proof and the restricted AST reader reproduce their respective observations.
Literal serialized source coordinates retain physical execution identity.
Compiler-selected CMI files carry an explicit parent-creation contract:
exact execution preserves observed directory topology and permits GCC to
create missing parents inside the worker's writable ancestor. Projected
execution uses stable repository directories selected from the observed
preprocessing and module dependency graph. The caller
does not create directories during discovery or result verification.
Publication creates missing parents only after all selected bytes have
been verified, without replacing the repository or unrelated modules.
For multiple module-enabled frontends in one driver, the module dependency
scan selects CMI destinations without requiring a previous frontend's CMI
to exist on the caller. The complete original driver executes remotely in
its exact coordinates, and the ordered runtime receipt establishes actual
AST reads, including earlier outputs created within the action. Generated
file destinations hide stale caller outputs during mutation planning, but
an actual observation of a not-yet-produced file exposes its prior caller
state as a dependency. The previous bytes are supplied only for such
observations, not for incidental unlink/rename preconditions.

GCC driver links include the selected LTO wrapper and its deferred LTRANS
compiler and assembler runtime when the linker can claim IR inputs, including
ordinary and thin archives or IR generated in a compound compiler action.
The actual driver search context determines these helpers and their ELF
dependencies. Parallel LTRANS also retains its selected make and recipe
runtime. Ordinary ELF inputs can prove the deferred compilation stage inactive
without reading entire archive members.

The dashboard's Cache hits tab includes durable counters of successful new-key
reuse-mode publications whose artifacts match another known action, and the
subset whose complete results (including diagnostics) match. Existing live
manifests and retained eviction receipts are comparison data, not retroactively
counted misses. Same-key retries, recovery, and explicit refreshes do not count.
The comparison index follows retention and does not pin payloads. Identical
outputs alone are evidence of redundant work, not permission to alias
semantically different compiler requests.

## Validation

The runtime crate has focused tests for identity, import, tree capture,
reference accounting, publication, session leases and isolated execution.
The native HTTP tests exercise actual wire transfers and a Bubblewrap
execution with a captured shell root and a separate mounted source tree.
The scheduler unit test checks platform matching and shared capacity.
A subprocess integration test uses real assembler dependency discovery, direct CAS transfer, the scheduler, HTTPS job status and a native-only Bubblewrap worker; it compares object bytes against local assembly and verifies cache reuse and failed-action handling.
Real GCC and Rust compiler-plan tests compare native sandbox outputs
byte-for-byte against direct compiler invocations, including local dep-info
generation. A subprocess integration additionally runs real GCC and Rust through an
in-process sccache IPC service, real scheduler and native worker, both
directly and through a networkless Bubblewrap caller whose source files
differ from the daemon's files at the same paths. All four misses must
execute remotely, all four repeated calls must hit, and artifacts must
match the direct compiler byte-for-byte. The service never creates either
legacy cache. Production deployment, multi-host benchmarking and hard
scratch quotas remain separate integration work.

### Native directory results

The execution declaration assigns every named output a kind: regular file,
complete directory tree, or generated-only tree. The output kind is part of
the action key and checked against the result manifest. Directory outputs
reuse the same portable tree metadata and content references as input trees;
a worker-owned result lease retains all referenced blobs. No result
archives or client-side persistent CAS are needed.

A generated-only output may occupy an existing logical input directory,
as required by Rust's codegen stage. The worker records the immutable
private view's input topology and inode metadata before execution, without
rehashing the already verified input blobs. After execution it verifies the
existing regular files are unchanged and the original input topology and
permissions are retained. Only newly generated entries and their required
parent directories are returned, with canonical compiler timestamps and modes.
Capture validates the immutable baseline before normalization. Equivalent
regenerated codegen outputs therefore have identical result and downstream
tree identities. Exact complete-tree output retains its actual metadata.
Final compiler artifact delivery uses a fresh caller-visible mtime for Cargo
freshness; that delivery timestamp never becomes a compiler identity. A modification or deletion of an immutable
input, or a generated hardlink to an input inode, is rejected. Actions
intending to transform the input directory instead declare a complete tree.

Both worker capture and client delivery account for logical file bytes
independently of content deduplication. All staged directory contents are
validated and materialized before publication at a previously absent
destination. Rust linking is a dependent native action, not a local replay. Codegen's
result is retained on its worker and used as a recipe layer in the
link action. Its owned files can be consumed or replaced by the link
stage; all external inputs are still immutable. The worker constructs
the filesystem with Bubblewrap from verified CAS content. There is no
requirement that the worker has the same installed linker or libraries.
The final generated tree, rather than the intermediate codegen tree,
is delivered to the caller. Each stage has its own action key and
cache/worker statistics.

The compiler client requires a native scheduler; an unavailable worker,
unsupported compile or failed remote command returns an error. Only
explicit compiler information queries and input discovery are executed
in the caller namespace.

### Inspecting key relevance

The scheduler's index records component names and digests, not the original
environment values. Inspect a closed native index (or a consistent offline
snapshot supported by redb) without opening a writable store:

```sh
sccache --peer native-audit --index /path/to/index.redb
sccache --peer native-audit --index /path/to/index.redb \
  --schema native-linux-bwrap-v5 --without environment/CARGO_SOME_SETTING
```

Repeat `--without` to evaluate a group jointly. The report counts pairs of
distinct actions whose remaining components coincide. Compiler actions
compare produced artifacts and output metadata, ignoring diagnostic streams;
explicit command actions compare complete result manifests. The inventory reports
schema and component coverage. The comparison does not ignore components in
actual admission, change the cache, or justify discarding a component on its
own: inputs that have never varied provide no evidence. The exact stored
result identity still includes its diagnostics. The audit deliberately
uses a read-only offline index rather than adding an expensive enumeration
endpoint to the scheduler's compilation listener.

### Previewing physical CAS reclamation

The same read-only audit can evaluate a bounded pressure pass on a closed
index or a consistent offline snapshot:

```sh
sccache --peer native-audit --index /path/to/index.redb --reclaim-roots 128
```

The preview uses the production shared-owner planner and recorded inode
allocations. It reports the live and pending allocation, the number of
persisted observations, and the predicted uniquely reclaimable allocation
for the selected root budget, including the predicted discarded allocation
with recorded input demand, source delivery demand, their distinct union and
current-generation demand. A missing demand-observation table is
reported as null, not as evidence of no use. The preview has no access to
live pins or uncheckpointed observations; it is an unpinned snapshot
prediction, not a command to evict, nor a guarantee of filesystem space
returned. It does not open a writable store or touch CAS payloads.

### Provisioning original Rust distribution packages

An exclusive offline store can be preseeded with original Rust installer v3
archives without running their install scripts or constructing toolchain tarballs:

```sh
sccache --peer native-import-rust --store /path/to/peer-store \
  --archive rustc-nightly-x86_64-unknown-linux-gnu.tar.xz \
  --sha256 CHECKSUM_FROM_RELEASE_MANIFEST --size COMPRESSED_BYTE_LENGTH \
  --compression xz
```

The upstream SHA-256 and codec identify the original archive; its compressed
length is checked separately. Component manifests
select installed paths; the command emits the verified package and normalized
installation tree IDs as JSON. The component trees reuse the original file
blobs, and can be placed as layers in a root recipe. Repeating the command
without `--archive` uses an already indexed original package. The offline command requires exclusive access to the store. Both offline and
online provisioning use a verified-package lease through component projection.
Preseeded content is also available to ordinary mapped-tree upload negotiation. A release name alone does not attest an installed local sysroot;
regular compiler discovery still hashes its observed installed contents.


### Live original-package provisioning

Enable original-package imports explicitly in a storage peer configuration.
Limits are owned by that peer, not supplied by build clients:

```toml
[native_worker.package_import]
retain_original = true
max_concurrent_imports = 2
max_archive_bytes = 1073741824
max_entries = 100000
max_expanded_bytes = 8589934592
max_tar_bytes = 9663676416
max_metadata_bytes = 67108864
decoder_memory_bytes = 536870912
decoder_timeout_secs = 600
```

With a client configuration specifying the native cache endpoint and
token authentication, provision the same archive while the scheduler runs:

```sh
sccache --peer native-provision-rust --client-config /path/to/client.toml \
  --archive rustc-nightly-x86_64-unknown-linux-gnu.tar.xz \
  --sha256 CHECKSUM_FROM_RELEASE_MANIFEST --size COMPRESSED_BYTE_LENGTH \
  --compression xz --manifest-output rustc.manifest
```

The CLI first performs an authenticated lookup by upstream SHA-256 and codec, without an upstream length query.
On a hit it needs no archive; on a miss it streams the original bytes.
The owner verifies the compressed size and SHA-256 before decoding.
Per-package import reservations share global upload admission. The explicit
concurrency limit bounds simultaneous archive imports and decoder processes. Compressed input,
expanded file contents, decoded tar bytes (including padding), member count,
and path metadata are bounded separately. A memory-limited subprocess
decodes packages with a wall-clock deadline, streaming length-delimited
entries and raw file bytes into the owner. No generated toolchain archive or complete decoded tar is persisted.
With `retain_original` enabled, the verified upstream archive is preserved
as a separate content-addressed transport blob in addition to its decoded
files. The archive reference shares the lifecycle of the package root and
is accounted for and reclaimed by ordinary reference-aware eviction.
The same content, component and package identities are used whether
imported offline or live.

The decoder subprocess is a resource-isolation boundary, not a separate
security principal. Use the authenticated native listener and a trusted
release checksum. The decoder deadline starts after compressed-input
verification; transport timeouts are controlled by the client and the
HTTP transport.

### Generic system and tool archives

Storage peers can also retain verified original tar archives without Rust
installer component metadata. For example, after verifying a distro package
against the package manager's trusted release checksum or signature:

```sh
sccache --peer native-provision-package --client-config /path/to/client.toml \
  --sha256 "$trusted_sha256" --size "$archive_size" --compression zstd \
  --archive /path/to/gcc-<version>-<arch>.pkg.tar.zst
```

The command outputs the original source identity, normalized archive tree
ID, and whether it reused an existing entry. Omit the archive for a warm
lookup with the same checksum, codec and length. Tar, gzip, XZ and Zstandard
share the same bounded decoder and archive index. Zstandard accepts
concatenated frames and has a 128 MiB maximum decompression window, in
addition to the service decoder's address-space and time limits. The
generic archive metadata is transport provenance, not a declaration of an
installed root. No package scripts execute. Exact discovered compiler files
and their installed metadata still determine the build semantics; matching
content IDs can be covered wherever those files are mounted. Archive
members must satisfy the build tree representation (regular files,
directories and links; no set-ID modes or device nodes).

### Installed system package discovery (pacman)

Provision releases from the files actually selected by a compiler or
toolchain closure, using the package manager's installed ownership and
synchronized repository SHA-256 metadata:

```sh
sccache --peer native-sync-system --client-config /path/to/client.toml \
  --path /usr/bin/gcc --path /usr/bin/as --path /usr/include/stdio.h \
  --jobs 2
```

For each distinct owner, the command checks its installed version against
the selected repository release and reads the release's SHA-256, repository
name and original archive filename. It reuses existing verified packages,
imports exact cached originals from /var/cache/pacman/pkg when present,
otherwise requests direct acquisition from a named upstream. Repository
names must match the configured scheduler prefixes. A custom cache path
can be provided with `--cache-dir`. It reports unowned paths and release
version mismatches explicitly rather than fabricating package provenance.
This does not replace the compiler's actual source discovery or hash
validation: locally modified files remain distinct semantic inputs. The
command is opt-in and is intended for provisioning the toolchain closure,
not automatically importing the entire installed operating system.

### Compressed original delivery to workers

Enable original-package reconstruction on workers with explicit decoder
and transfer limits. For example:

```toml
[native_worker.package_import]
retain_original = false
max_concurrent_imports = 2
max_archive_bytes = 1073741824
max_entries = 100000
max_expanded_bytes = 8589934592
max_tar_bytes = 9663676416
max_metadata_bytes = 67108864
decoder_memory_bytes = 536870912
decoder_timeout_secs = 600
```

The optional worker `[native_worker.package_transfer]` table controls
the initial transfer-cost estimate. The default models a 128 MiB/s raw
download path, a 2 ms raw-blob request overhead and four parallel raw
downloads per worker, full-package Zstandard expansion at 64 MiB/s, XZ at
24 MiB/s, Gzip at 128 MiB/s and uncompressed tar at 512 MiB/s,
plus 20 microseconds per archive entry and 75 ms of fixed work.
These are **starting estimates, not measured universal rates**. The worker
smooths raw download+staging throughput, small-file request overhead,
and successful full-package reconstruction throughput across jobs to adjust its future choices. Large verified transfers update throughput, while small-file samples update
request overhead. Original archive throughput is tracked separately from
logical blob goodput; actual archive transfer time is subtracted from its
measured reconstruction time before updating the codec's decode rate. Override initial values for the network and hardware:

```toml
[native_worker.package_transfer]
download_bytes_per_second = 20971520
archive_download_bytes_per_second = 20971520
raw_request_nanoseconds = 2000000
raw_parallelism = 64
decode_tar_bytes_per_second = 536870912
decode_gzip_bytes_per_second = 134217728
decode_xz_bytes_per_second = 25165824
decode_zstd_bytes_per_second = 67108864
per_entry_nanoseconds = 20000
startup_nanoseconds = 75000000
```

When a worker needs new content, the scheduler consults a reverse index
from missing content IDs to retained original packages. It greedily selects
up to eight originals only when the worker's estimated download-time
saving exceeds the cost of decoding *every* file in that archive,
indexing its entries and starting the decoder. Fast connections can
therefore use direct file delivery even when an archive is smaller. Previously selected overlapping
content is counted only once. Each selected package remains pinned by the
authorized tree-delivery session. The worker verifies the original SHA-256
and size before isolated decoding, verifies the reconstructed package tree,
and renegotiates the exact missing content. Files not present in the
original (custom, generated, modified or host libraries) still follow the
ordinary verified blob protocol. Failed archive reconstruction falls
back to verified raw content. Independent selected originals download and decode concurrently, bounded by
`max_concurrent_imports`. Concurrent worker jobs share per-package
import reservations and the same global import limit. The worker retains decoded content but discards
the compressed input after import, so subsequent builds can use any of
its files without another download.

This is a transport optimization: package provenance, codec, and whether
the original was retained do not alter the composed filesystem or action
identity. A full original may contain more files than a specific build
uses. Enable retained originals only for packages intended to be shared
with all workers on this authenticated private fleet. Retention adds the
compressed original's physical storage expense on the provisioning peer; it
is optional and governs new ingestion. An archive-delivery lease pins package
provenance and the original independently of expanded-file availability.
Missing or corrupt expanded files make package lookup a repairable miss,
but do not prevent delivery of a verified original. Missing or corrupt
originals are omitted from retained routes while verified upstream origins
remain eligible. A retaining lookup requires both the expanded tree and the
original; a non-retaining lookup requires only the expanded tree. Re-import
repairs any previously retained original without duplicating package
references or discarding provenance. Recreate earlier draft stores
because the package index layout has changed.

### Direct upstream acquisition

To let a storage or compute peer acquire original archives without client uploads, configure
named repositories with their allowed URL prefix and request deadline:

```toml
[native_worker.package_upstreams.rust]
origin = "https://static.rust-lang.org/"
timeout_secs = 180

[native_worker.package_upstreams.distro]
origin = "https://mirror.example.org/repository/"
timeout_secs = 180
```

Generic archives use a named repository and a relative path from trusted
package metadata (the mirror above is illustrative):

```sh
sccache --peer native-provision-package --client-config /path/to/client.toml \
  --sha256 "$trusted_sha256" --compression zstd \
  --upstream distro --path "core/gcc-<version>-<arch>.pkg.tar.zst"
```

An optional --size provides an exact compressed-length expectation. The
server resolves independently validated path segments beneath the configured
prefix, disables redirects, and does not forward client authorization upstream. Concurrent acquisitions of the same checksum and codec share one reservation;
independent packages may progress within configured concurrency limits. Warm
lookups do not wait for unrelated downloads. Clients retry busy replies
within their configured request deadline.
The provisioning peer streams compressed content into staging, enforces its archive
byte limit even without Content-Length, verifies the release SHA-256, and
decodes into the existing CAS. Verified hits do not contact the origin.

### Automatic Rustup provisioning

Rustup uses the repository named rust and paths beneath dist/. On each
Rustup installation host, run:

```sh
sccache --peer native-sync-rust --root /path/to/installed/sysroot \
  --client-config /path/to/client.toml \
  --output /path/to/installation.catalog \
  --recipe-output /path/to/installation.recipe --jobs 2
```

This reads the installed Rustup component inventory and channel manifest
(v1 config, v2 release metadata), not a guessed toolchain version. By default
it selects every installed component with declared bin/lib payload, matching
the current compiler toolchain discovery scope; installed cross-target
standard libraries and target-independent components are included. Use
`--full` to include documentation and other non-build components. Component
names and target variants are resolved against the original installer
metadata. Conflicting component trees or changed installation inventory
abort publication.

The portable recipe contains exact package provenance and selected
component trees, validates composition, and can be used for offline
reattestation:

```sh
sccache --peer native-attest-installation --root /path/to/installed/sysroot \
  --recipe /path/to/installation.recipe --output /path/to/installation.catalog
```

On the same kernel boot, reattestation reuses a previous matching catalog
entry only when the expected upstream digest and the currently opened
file's version agree and that version is already mature at verification
admission; stale or immature records are rehashed. The catalog and recipe
are each written atomically. These files can be retained across compiler
processes, but the recipe does not pin the scheduler's contents indefinitely.
The normal compiler still discovers and hashes the actual local input
closure, including custom and modified tools; the catalog avoids repeated
reads, and package content eliminates duplicate uploads.

The draft native package index and portable installation manifest have
changed format to store the verified archive length separately from the
upstream identity. Recreate earlier experimental native stores; there is
no production-store migration or compatibility path.

### Verified installation catalogs

Export portable component metadata while importing a verified archive:

```sh
sccache --peer native-import-rust --store /path/to/peer-store \
  --archive rustc-nightly-x86_64-unknown-linux-gnu.tar.xz \
  --sha256 CHECKSUM_FROM_RELEASE_MANIFEST --size COMPRESSED_BYTE_LENGTH \
  --compression xz --manifest-output rustc.manifest
```

On the installation host, verify the manifests against its actual local
sysroot, including all needed installed components:

```sh
sccache --peer native-attest-installation --root /path/to/installed/sysroot \
  --manifest rustc.manifest --manifest rust-std.manifest \
  --manifest rustfmt.manifest --output /path/to/installation.catalog
```

For administrator-approved local installations, including custom compiler
companions that are not upstream Rustup package members, attest the actual
installed bytes instead. This captures only explicitly selected regular files
and directories, without following nested symlinks or acquiring packages;
it does not assert upstream provenance or place content in the CAS.
Refreshing the same catalog reuses mature matching file versions from
the current boot, hashes changed mature files, and drops omitted or
immature files:

```sh
sccache --peer native-attest-installation --root /path/to/installed/sysroot \
  --local-path bin --local-path lib --output /path/to/installation.catalog
```

Generate the catalog as the trusted installation administrator, using a
quiescent installation and a root-owned output directory for shared mode.
This mode is mutually exclusive with package manifests and recipes.

Configure the local client (or the shared daemon) with the catalog:

```toml
[dist]
native_installation_catalogs = ["/path/to/installation.catalog"]
```

In shared mode the supervisor resolves configured catalogs in its own
filesystem view, accepting only regular files in root-owned directories
without group/world write permissions. The supervisor observes configured catalogs on the first shared descriptor
miss of each request, decoding only when the file generation changes. Atomic
replacement, appearance and removal take effect for subsequent requests
without restarting the daemon. A request retains its immutable snapshot;
ordinary scoped memo hits do not observe catalogs. The private
executor does not open catalog paths from its caller-controlled namespace.
The supervisor checks the pinned descriptor's originally observed mature
version against the matching catalog path label; it never opens a
requester-supplied path. Verified attestation hits work across distinct
runtime namespaces and do not occupy the scoped memo. Unattested files
continue to use the ordinary credential-isolated content hash.
The shared supervisor additionally retains a bounded metadata-only digest memo
across credential-isolated executors. The key is the authenticated UID, GID,
supplementary groups and mount/root/PID namespace identity plus the actual
opened file's mature version. Installed-file discovery and mapped capture
submit bounded batches of up to 64 pinned descriptors and raw pathname
labels, preserving individual stat versions and original input order.
Warm batches require one lookup exchange; misses require one additional
batched publication. Local resolution takes place under the caller's
credentials; publication revalidates the descriptor and version.
A conflicting digest disables reuse for that version. Public clients
cannot use this private memo channel.
Only files whose bytes verified against the expected BLAKE3 digest and whose
current stat version matches the attestation and is mature reuse that digest.
Maturity must also have been established before hashing, not afterward.
The catalog is scoped to the current Linux boot; reattest after reboot or
installation changes. Catalog format v3 rejects older attestations because
their digest acquisition could have crossed the maturity boundary. Missing, stale, changed and uncovered files use ordinary content
hashing. Treat the catalog as trusted local installation metadata and store
it in root-owned, non-writable directories for shared mode. The command
publishes it atomically. The compiler still selects exact libraries, executable paths, symlinks,
target files and host dependencies. Rust installation inventory memos reuse
the verified common host library tree and independently selected cross-target
trees across actions in the same authenticated namespace. They validate
directory membership, symlinks, negative selection lookups and mature local
file versions before reuse, avoiding repeated file enumeration, hashing
and descriptor transport on a hit. The ordinary bounded inline memo handles
small inventories; larger observations use the same scoped CAS-backed
artifact transport as compiler preprocessing proofs. Eviction invalidates
the memo, not the action. Common, target-specific and invocation-specific
trees retain independent CAS identities through execution-root composition.
Runtime loader selection and explicitly
declared inputs remain invocation-specific. A read-only bind or a matching
installation catalog does not establish immutable installation provenance.
No action identity or sandbox tree identity changes solely because a catalog
is present. Preseeding the scheduler with original package bytes lets the
same content-addressed tree negotiation avoid uploads of already-known
files. The catalog alone does not place a package in the scheduler.

### Worker execution and protected artifact residency

The native dispatcher owns independent bounded staging, compiler and
publication pools. Compiler capacity is shared with legacy execution, derived
from available logical CPUs; a full ready queue waits with cancellation
rather than failing a build. All admitted jobs may progress through staging and publication independently;
waiting for a tree, storage or another producer consumes no extra admission
slot. Resource-specific transfer semaphores and store admission bound the actual work.
The optional native execution setting `max_inflight_jobs` (default four times
compiler width) bounds reservations across assignments, staging, ready jobs,
execution and publication. Terminal receipts retain diagnostics and replay identity
under an independent bounded budget; they do not consume execution slots.

Already cached input trees and partial resident blobs are pinned when the
assignment is accepted. Assignment protocol v5 enqueues the job immediately
and acknowledges it without waiting for staging, authorization or execution.
The staging pool verifies its immutable execution declaration against the
scheduler's delegated session before reporting Started or acquiring missing
inputs. This verification waits for the scheduler to finish allocation and
delegate the publisher; a rejected or cancelled allocation cannot start
compilation. The prepared job owns its verified input leases and lease renewal through
the ready queue and execution. Input pins are released after output capture,
before remote publication; captured descriptors and the lease remain owned
until completion or cancellation. Successful
and failed compiler outcomes leave the compiler pool before publication or
remote cleanup.

Native run protocol v5 returns short, idempotent, observational status replies
(queued, staging, ready, executing, awaiting publication or publishing).
Observation never initiates a job. A terminal result is replayable until the
client acknowledges it or the scheduler confirms that the exact action ticket
no longer belongs to the allocation. A failed action still owns its diagnostic
receipt; neither failure, publication, worker completion nor a broken transport
is evidence of release. The receipt budget is independent of execution capacity;
replay identity remains until action ownership and scheduler completion are both
reconciled. The native
session retains the original allocation and exact declaration digest even
after successful or failed execution, so a lost schedule response can be
retried without assigning another job. The scheduler's verified result
remains authoritative if the worker's terminal reply is unavailable.
Revisioned queue reports distinguish active dispatched jobs from actual occupied
compiler slots. Queue changes wake the scheduler independently of the slower
placement telemetry samples. Reconciliation signals cancellation of abandoned active
jobs without prematurely releasing their reservation. The scheduler includes
the input blobs of outstanding assignments in the transfer backlog before
those transfers complete (counting shared content once).
Concurrent acquisitions of an identical missing tree share one transfer and
its verified lease. If the producer fails or is cancelled, a waiting consumer
may retry using its own authorized action; other consumers remain independent.
The staging deadline and lease cancellation apply to producers as well as
followers, including advisory source discovery. An abandoned producer
releases its known scheduler tree ticket independently of the staging deadline.
Worker authorization (30 seconds by default), input pinning, tree acquisition
and the input-ready acknowledgement share one 15-minute staging deadline;
retries do not reset it. These caps are independent of compiler execution. Cleanup
of a known worker assignment is also independent of cancellation.

Every successful native result is first durably published in the executing
worker's CAS. Captured bytes are verified and synced, the complete closure
is admitted against allocated resident capacity atomically, and independently
published duplicates are pinned instead of charged twice. Transient
resident pressure is retryable without recompiling or re-encoding outputs.
Local sealing, resident admission, durable CAS publication and scheduler
commit use the same publication deadline (five minutes by default) and observe
lease cancellation.
An already queued durable CAS transaction retains its own resources until
completion, even when the action stops waiting.
An impossible closure or a worker storage failure is an infrastructure
failure, not permission to publish from unowned scratch bytes. Failed
compiler processes still return their diagnostics without publishing a result.

The resulting worker lease protects every output through scheduler
publication; transfers read the committed CAS files and use their actual
physical encodings. The optional grace tier extends this lease after
publication, by default for 300 seconds. The native execution settings
`artifact_grace_secs` and `artifact_grace_bytes` control that additional lifetime
and a separate allocated-byte budget. The default budget is the larger of twice
the maximum result size and 25% of the worker resident budget, capped by that
budget. Shared output content is charged only once. A full grace tier declines
the additional lease immediately; existing grace leases retain their full
lifetime. Expiry releases the lease, not the content itself.

After worker publication, result negotiation and commit exchange metadata
only. A commit must acquire the producing worker's exact result closure
before its action receipt can become authoritative. Client delivery uses
recipient-scoped worker blob capabilities; no scheduler result upload or
payload fallback exists.

### Observed dependency closure and early Rust metadata

Observed compiler actions execute in an admitted immutable namespace and
record successful and failed path operations, directory enumeration, executed
images, and mutations. The origin resolves those observations against the
caller namespace and can extend or refine the root for a new attempt.
Only a verified complete receipt authorizes a result-cache entry. A successfully
replayed discovery receipt whose exact result is missing can seed cold
execution: the origin revalidates the closure at preflight, retaining the
original provisional admission identity. The seed does not authorize
incremental work products or predicted linker output roles. The new actual
attempt must still produce a complete verified receipt. A changed or invalid
seed falls back to the ordinary loader bootstrap and runtime discovery.

Executable selection pins the actual inode and interpreter chain before
the kernel can close an executable descriptor or replace the process image.
At the successful exec stop the observer checks the installed inode against
the pinned selection. The origin binds the executable bytes and every
interpreter through the same namespace replay used for other runtime
inputs. Procfs descriptor and executable links refer to previously
observed inode tokens, including anonymous, renamed and unlinked files;
their diagnostic pathname text cannot select a replacement inode.
The tokens are attempt-local and never enter the persistent action key.
A failed executable selection retains negative interpreter dependencies;
a script made inaccessible by a close-on-exec descriptor retains the
actual selected script without inventing a missing interpreter.

When a normalized Rust invocation emits a declared metadata artifact, the
worker may stage and pin its exact bytes before code generation completes.
For an observed action, the worker submits the completed observation prefix
and the exact artifact receipt to the origin. Approval does not modify the
active root or authorize the full action. A missing dependency, insufficient
prefix budget, or incomplete proof defers delivery until the final result.
The scheduler accepts early publication only for the approved name, blob and
mode; the dependent build retains the corresponding worker-owned content.
The origin continues processing dependency requests while observing early
artifact notifications.

The final runtime receipt must extend the submitted observation prefixes
and the final successful result must agree with any already delivered
artifact. Prefix evidence has a separate bounded metadata budget and is
not part of the persisted complete dependency receipt. Early delivery
changes execution scheduling, not cache identity or graph publication order.

### Worker-owned result leases and metadata catalog

The scheduler's receipt retention prefers cold entries among the oldest 256
receipts, using a bounded in-memory index of the 16,384 most recently hit
actions. Only a verified live owner lease records a hit; metadata lookups,
failed owner discovery and stale receipt generations cannot protect entries.
When all candidates are hot, the least recently hit candidate is evicted.
The just-published receipt is excluded. No hit-path database writes or result
generation changes are needed, and the durable byte budget remains unchanged.
After restart, insertion order applies until new live hits rebuild the index.


The scheduler-authenticated `/codec/postcard-v1/api/v1/distserver/owner_lease` control endpoint acquires exact result manifests. First acquisition creates a scheduler-generated group and pins the exact closure in one RPC; unavailable content does not leave an empty group. Subsequent acquisition adds results to the same group, renewal covers the whole group, and release is idempotent. Acquisition validates ResultId and pins every physically available declared blob before replying. Content need not retain the original action alias; refresh or eviction does not invalidate acquired pins. An absent blob returns Unavailable. A restart invalidates outstanding worker tickets.

Each group retains compact blob pin sets, exact object identities and an indexed expiry. Verified packages retain only their indexed root pins, not decoded package manifests. The worker request timeout sets the lease lifetime; conservative fixed group/object and distinct-blob charges bound retained metadata growth. Renewals do not traverse the result or blob closure. Expiry and release free the pins for ordinary garbage collection. Peer transfers still require exact recipient-specific blob capabilities.

The scheduler-side `RemoteOwnerGroup` maintains a conservative send-time lease deadline, renews live groups and releases their pins on final reference drop. Explicit expiry invalidates the group; an ambiguous network failure cannot extend the confirmed deadline. Multiple results can share the same remote group. `OwnerResults` uses a standalone metadata-only Redb catalog, not a NativeStore, for durable action-to-result receipts and global identical-output counters. A new successful publication obtains the assigned producer's exact worker lease before committing its receipt. A reuse request probes the previous producer first and hedges to all other live workers with bounded concurrency. Only an acquired lease establishes a hit; loss of every exact owner yields a remote compile miss. The last confirmed producer is a location hint, conditionally updated without replacing a newer result. The catalog reports allocated index bytes separately from its bounded receipt metadata charge; it has no blob or tree tables. Receipt replacement and duplicate counters share one transaction.

The HTTP result-session path uses this metadata service for admission, commit,
replay and source authorization. Build retention acquires one independent
remote group per participating worker before releasing the action lease.
The scheduler retains a bounded manifest and blob-reference map, not payloads.
A lost remote lease is an explicit delivery error. New admissions can discover
alternate exact owners. Input and package payloads also remain on peers.
Receivers discover verified package offers and choose between exact peer archives,
authorized upstream archives and individual CAS blobs. The scheduler authorizes
selected owners and retains only metadata and lease state.

### Measured worker placement

The worker sends its latest exponentially smoothed transfer and execution
estimates in each heartbeat. Large raw downloads measure effective logical
bytes per second including verification/staging and negotiated decompression;
small requests estimate setup latency. Original archives measure transfer
separately from their subsequent package decoder. Successful sandbox
executions update the occupied-slot duration without including queue waits or
input transfers. These estimates are checkpointed atomically to
`worker-timing.json` under the worker CAS directory when changed, at most once
per minute. Restart uses a validated checkpoint no older than 24 hours, scoped
to the cache endpoint and platform; a new route starts from configuration.

Heartbeat protocol v4 includes the dispatcher reservation limit, staging,
compiler and publication widths, occupied shared compiler slots, and a
bounded job-ID map of phase, phase age and remaining unverified input bytes
and blob count. Initial remaining counts come from the assignment's exact
partial-residency pin; verified raw batches and completed trees remove their blobs once,
even when trees overlap. Full input closures are known from scheduler
reservations and can override a stale Bloom inventory. Terminal responses
and scheduler reservations not yet observed both consume admission headroom,
but publication-only work is excluded from compiler admission. Legacy jobs
share compiler capacity without consuming the native reservation limit.

Placement forecasts separate staging, compiler and publication timelines.
Staging considers occupied staging slots, aggregate directional bandwidth,
unique future input availability and request overhead. Shared pending content
is charged once; consumers wait for its predicted availability. Verified
progress limits residual input work. Warm candidates bypass unrelated wire
work if a staging slot is available. Ready jobs use predicted compiler release
times, including elapsed service for already executing work. Publication-only
jobs and terminal replies do not occupy compiler slots; forecast publication
pool availability affects output-transfer start time. Candidate outputs then
use the existing directional shared-link simulation. Legacy archive selection
remains capacity-weighted, without charging its jobs to native publication.

All predictions are advisory; they never authorize bytes or change action
identity. The aggregate input-delivery timeline is approximate rather than
a per-stream packet simulation. Partial progress reports counts rather than
exact blob deltas. Placement uses raw delivery costs and mean worker service
times; package-specific placement and per-action output/compute estimates
remain separate improvements.

### Immediate producer-output residency

The native cache protocol v5 records recently published worker outputs without
waiting for the periodic residency heartbeat. After successful local CAS
publication, the worker knows its actual grace-lease deadline. The existing
authenticated result negotiation establishes a scheduler-local monotonic time
anchor before the response is sent. The worker measures the remaining local
grace time when that response arrives, and includes that duration in the
existing result commit request. Consequently the scheduler's predicted expiry
is conservative even without synchronized host clocks, and a long upload
does not extend the original grace lease. No additional transfer or RPC is
introduced.

Only a successfully committed, verified result for a currently assigned native
job contributes exact digest/length hints. Each worker incarnation has an
independent bounded index (8192 distinct blobs, at most 30 minutes of retained
hint lifetime). Shared output IDs retain the longest unexpired deadline;
repeated commits do not slide their expiry. Worker replacement discards all
previous hints. Expiration or metadata pressure merely removes a prediction,
not the worker's data. The real worker grace and consumer input leases govern
eviction.

Placement, pending input forecasting, transfer exploration and peer backfill
use the same exact recent-output evidence in addition to the Bloom inventory.
Exact retained outputs are preferred to probabilistic inventory matches when
choosing peer sources. Every transfer still uses the ordinary content
verification and assignment pinning mechanisms. As soon as a consumer's
manifest names a just-produced blob, the scheduler can exploit the producer's
retained copy; unknown future hashes still require explicit producer/output
dependencies from a build graph.


Verified acquisition and publication events also refresh a separate bounded
recent-input index (65,536 unique digests per worker, 20-second expiry).
The existing authenticated inputs_staged notification marks the active
reservation ready immediately, before the next heartbeat. Monotonic phase
lower bounds prevent delayed heartbeats from undoing verified staging or
publication transitions. Active verified closures are exact placement and
peer-source evidence. The input closure was pinned and verified for that action, but its leases
can be released after publication. These short-lived positive hints bridge
the 15-second Bloom refresh interval; they do not claim grace retention.
The real assignment pinning and exact content validation still apply.
Peer recovery prefers grace-retained outputs, then recently acquired inputs,
then Bloom matches. Worker replacement discards all residency evidence.

### Measured command-family costs and placement traces

Successful verified result commits carry the worker's measured compiler-slot
service time and the actual bytes, requests and elapsed time of its negotiated
output uploads. This does not require any extra RPC or synthetic transfer.
Only the first valid observation for the assigned job trains the scheduler.
The worker's overall timing estimate remains the cold-start prior.

Each worker address and platform maintains up to 4096 command-family records, expiring
after 24 hours without observations. Families are hashed from platform,
canonical executable, working directory and argument shape; Rust metadata and
extra-filename hashes and dependency artifact paths are normalized while
dependency names, features, target, crate name, emit mode and optimization
flags remain distinct. This is an advisory cost key, never a cache identity.
Samples are smoothed with a quarter-weight moving average; one through four
observations progressively replace the host-wide prior. The scheduler keeps at most 32 such histories and checkpoints them atomically
every 60 seconds when observations change, in action-costs.bin under its native
cache directory (16 MiB maximum). The checkpoint is scoped to the cache listener,
worker address and platform; expired samples and mismatched or invalid checkpoints
are discarded. Residency and reservations are not persisted in this history.

Unseen or sparsely observed command families can use measurements from other
workers with the same platform. Peer execution times are adjusted by the median
service-time ratio of at least two other common command families, each observed
at least twice on both workers. A calibrated peer prior receives three quarters
of the weight; uncalibrated peers receive only one quarter. Peer output traffic
provides a half-weight prior because negotiated uploads also depend on scheduler
CAS state. Local observations progressively replace these priors. The host-wide
mean is not treated as a hardware speed ratio.

Candidate estimates use the learned service duration and negotiated output
traffic. Each admitted native reservation carries its own predicted cost
through the staging, compiler and publication forecasts, rather than applying
a candidate's cost to unrelated queued work. Unseen commands use the host
prior. Upload size here means negotiated missing payload. Separately, the scheduler
records the peak verified unique logical result size for each fresh command
family across compatible workers. The assignment's peak estimate remains advisory, not a reservation or
admission gate. Actual captured bytes drive CAS admission and the optional
grace tier charges only the unique union of committed content. Existing grace
leases never expire early; new content that does not fit is delivered to the
scheduler without a grace claim. The persistent history format is version 6.

The opt-in `native_placement_replay` trace target logs JSON assignment records
with job ID, hashed command family, selected worker, all eligible workers'
predicted completion and contention-penalized scores, and healthy candidates.
Assignment records also include the selected worker's contemporaneous host-wide
prior. Verified completion records contain the predicted publication timestamp,
predicted client completion, scheduler assignment-to-commit elapsed time,
predicted cost, actual execution time, total result bytes and negotiated
upload measurements. The replay report compares publication against actual
publication, not against client completion, and uses stable worker public-key
identities. A successful remote receiver piggybacks a delivery receipt on its
existing result-lease close. The scheduler validates the original authenticated
requester, committed manifest bounds, and one receipt per allocation. It logs
elapsed scheduler-monotonic time from allocation start to receipt (including
allocation overhead, delivery and the close RPC), staging time, and unique
logical content bytes split by successful direct or scheduler source. The
selected unique result closure includes diagnostics; its difference from
received unique bytes measures local reuse, and its difference from the full
manifest measures omitted outputs. Source plans are restricted to the selected
closure in both direct and namespace clients. The allocation carries the selected output names,
and the receipt is validated against their exact committed unique closure.
The scheduler learns the selected and remotely delivered fractions of full
result size per authenticated receiver, command family, and selection.
Four observations replace the full-result prior; recent reuse estimates
expire after one hour and are checkpointed with the service history.
Only the client-side forecast is scaled; publication remains independent.
The overlap with missing scheduler content is estimated proportionally. Local
installation after the broker's Done frame is outside this measurement. The
replay separately evaluates end-to-end delivery forecasts using these receipts;
missing receipts are not interpreted as zero-duration delivery. Join by job ID within
the scheduler epoch. This supports evaluating prediction error and selection
behavior on genuine compilation workloads. Counterfactual worker timings
are forecasts, not measured speedups; a full causal trace replay requires
additional queue and residency state. Evaluate the matched actual observations
with:

```sh
cargo run --locked -p sccache-build --example placement_trace_report < placement-trace.jsonl
```

Assignment traces include the predicted input-ready and publication-slot
arrival times. Completion traces carry actual first authenticated input-staged
and result-negotiation arrival times relative to assignment. These scheduler
clock observations include control overhead, queueing and local CAS work;
result negotiation occurs after the worker has staged its result locally.
The phase error is a forecast residual, not a pure decoder or network rate.

Successful worker observations also report warm staging service (including
authorization, input pinning and staged notification, but only if every tree
was immediately resident) and local
publication setup (result verification, retention and negotiation, excluding
newly written local result blobs). The scheduler maintains independently expiring
worker-local quarter-weight EWMAs, persisted in action-cost checkpoint v3.
Every action pays the warm preparation baseline even if it adds no network
bytes. Publication setup consumes a publication slot and delays upload arrival
in the shared-link forecast, without consuming a compiler slot. These
observations are never transferred to different workers as machine-speed
priors. Native service protocol v5 carries the two optional samples.

Successful worker commits carry a coherent, revisioned timing snapshot
from the same tracker used by live transfer and package negotiation.
The scheduler adopts it immediately after verification; a delayed
heartbeat or out-of-order completion cannot overwrite a newer revision.
The worker's process nonce scopes the revision, and restored timing
checkpoints initialize the new incarnation at revision zero. All
successful observed compilers update the host prior immediately,
rather than leaving new command families shrunk toward the stale
initial one-second estimate until the next heartbeat. No separate
telemetry request or synthetic payload is required.

The JSON report includes unmatched counts, per-worker and overall timing
errors for completion, input readiness and result negotiation (signed bias, MAE, median and p90 absolute error, weighted absolute
percentage error), learned versus host-prior execution/upload prediction
errors and the predicted score gap to the best eligible candidate. Unmatched
assignments are not counted as compiler failures or as zero-duration jobs.

### Package-aware input staging forecasts

The scheduler queries the verified original-package reverse content index
once per admitted action. The bounded advisory catalog retains at most
256 candidates and 262,144 coverage references, plus the covered digest
memberships in the actual admitted input-tree order. It does not reserve or
transfer any originals. Excessively large or unavailable catalogs fall back
to the raw-blob forecast. Each queued assignment retains its catalog for
future staging forecasts.

Heartbeat protocol v4 advertises the worker's reconstruction limits.
Placement and real package negotiation share the same positive-savings
greedy archive selector. For each new input closure the forecast removes
resident and previously scheduled digests, chooses covering archives per
input tree, and counts uncovered raw payload only once. It never subtracts
raw transfers needed by an earlier tree merely because a later archive
contains the same content. Each selected archive contributes its full
compressed wire size and complete decoder/entry/startup service, even
when only a subset of its files is needed. Worker decoder parallelism
bounds the expansion service approximation. Partial progress without
exact remaining identities uses the raw remainder instead.

The shared-link model uses encoded raw bytes plus actual compressed archive
bytes, not uncompressed expansion bytes. Trace records distinguish
missing_input_union_bytes, input_wire_bytes and archive_bytes. All wire
transfers remain real workload demands; optional placement exploration
is skipped for archive-bearing forecasts until exact package-aware
extra-traffic proofs are available. Actual reconstruction still validates
limits, content and availability and may fall back to raw delivery.
Catalogs and forecasts are advisory; no change to content identity.

### Directional shared-network estimation

### Receiver-directed content transfer

The scheduler authorizes content delivery, but it does not need to relay all
payloads. Workers and clients negotiate bounded batches of exact digest/length
pairs against their live input-tree or committed-result lease. The scheduler
reports whether each blob is already present and advertises likely resident
workers, their current authenticated routes, and short-lived source capabilities
bound to the receiving principal and exact content. The same worker CAS
endpoint serves scheduler input recovery, worker-to-worker inputs, and client result
delivery. Bloom-filter residency is advisory; an opened immutable descriptor
and successful content verification are what establish a usable source.

Worker heartbeats additionally carry up to 32 recent verified logical
peer-download service rates, keyed by source principal and actual endpoint
pair. Only a complete verified peer acquisition supplies this sample.
Scheduler forecasts intersect these measurements with source residency and
the exact remaining input union. Package reconstruction is forecast first,
then direct raw transfers and receiver-originated input uploads are accounted
separately. Shared-link contention is attributed to the actual data path,
not to a scheduler payload relay. Per-worker aggregate staging remains serialized in the
forecast; cross-worker direct-link contention is not yet inferred globally.

Placement forecasts full unique logical result size, worker-local durable
publication time, and scheduler metadata commit latency independently. The
authenticated client supplies fresh receiver-side peer delivery rates; an
unknown route uses an explicit conservative direct-delivery prior rather
than an invented scheduler relay. The completion estimate overlaps direct
result delivery with metadata commit. The scheduler carries control and metadata traffic, not bulk CAS bodies.
Learned histories survive scheduler restarts.

The worker-owned tree ingress service provides scheduler-only control and
sender-bound direct uploads. The scheduler declares a tree and authorized
principal, and the worker reserves the missing write forecast. Received blobs
are verified and staged at that worker. Publication admits only the actual
incremental allocated blocks, accounts for concurrent deduplication, and
pins the durable tree until explicit release or expiration. Explicit tree offers now use this service exclusively: the scheduler selects
a verified warm owner or a deterministic reachable cold worker, and the
client uploads directly to that worker. Scheduler metadata records a manifest
only after worker commit succeeds. Lazy backfill and original-package
acquisition use peer-owned ingress and receiver-selected sources. The
scheduler retains authorization, lease and catalog metadata only.

Input backfill uses receiver/content single flights and an event-driven
per-action index of ready, owned and blocked demands. A claim transition
updates only the participating actions and signals their existing session
watch; origin waits subscribe once and use the exact next relevant expiry.
A claimed input takes precedence over a new ready demand, and expiration,
declined sources, worker receipt or action teardown release the corresponding
ownership without rescanning unrelated demands. The scheduler retains only
active demand metadata and never holds its backfill lock across worker RPCs.

Backfill observation refreshes an existing worker reservation and reports its
currently missing stages; it never creates an absent reservation. An expired
worker ticket is replaced under a new identity, and delayed commits or renewals
for the old ticket cannot mutate the replacement. Interrupted transfers may
resume against a still-live offer, while a definitive expiry requires a new
offer before reopening source bytes. Generic operation conflicts and deterministic
local I/O failures are terminal, not evidence that an offer is stale. An origin
re-observes the missing-stage set after an uncertain acknowledgement and skips
already staged bytes. Retry backoff persists across replacements until an actual
stage or demand advances, within the original action deadline.

### Multi-interface measurement and route selection

The transport tests reachability using authenticated lightweight probes;
bandwidth exploration uses ordinary required CAS bodies, never a synthetic
bulk payload. On Linux each directly reachable destination can have several
source-bound transport candidates, with separate pooled connections per
source address and destination. Explicit on-link candidates bind both the
source address and interface; the unbound kernel-policy route remains the
fallback for routed, VPN, unavailable and unsupported paths. Advertisements
prioritize interface coverage before additional addresses; hot-plugged
interfaces enter bounded probing without waiting for a full route refresh.

Local RX/TX counters come from the complete interface, not just sccache.
Bulk body accounting distinguishes managed bytes from estimated external
traffic and tracks concurrent streams; completed real transfers are classified
as clean, busy or unknown using endpoint counter deltas and overlap
generations. Slow busy/unknown samples do not erase or indefinitely extend
a recent clean rate. Contemporaneous total load and active reservations
influence actual path costs. Only known physical full-duplex Ethernet links
supply nominal line capacity; wireless and virtual interfaces are not
assumed independent physical resources. Socket-local addresses are used for
receiver measurements where exposed by the transport; unbound uploads use
a prior actual upload source as an advisory hint, and a changed source
invalidates its classification.

Worker heartbeat and client allocation include bounded per-interface
total/external RX/TX service and address inventory. Verified peer downloads
also report encoded/logical size ratio. Placement caps measured wire rates
at available known Ethernet endpoint capacity, translates direct logical
service using its encoded ratio, and accounts for the combined wire
demand when concurrent scheduler publication and direct client delivery
share the worker's same known sender interface. Separate interface addresses
on one device are grouped. Distinct devices are not proof of independent
end-to-end paths; shared router, switch and Wi-Fi airtime constraints beyond
the endpoint are learned from synchronized real body windows at an
endpoint. A directed path is indexed by its local and remote IP pair plus
send/receive direction. The learner observes aligned local-monotonic windows,
requires isolated baselines for both paths and three consistent uncontaminated
overlap windows, and reports bounded effective aggregate service for that
exact pair. It expires evidence after ten minutes and invalidates a
contradicted ceiling. Local route scoring uses it only when the matching
competing flow is active; the scheduler uses matching measured direct-path capacity constraints. The
observation is effective transport service, not a proof of physical topology.
Unbound outgoing uploads without a known actual source are not used for
overlap learning. No extra bulk traffic is generated. The scheduler's existing directional
meter also compares its aggregate body deltas by local interface against
independently aligned total interface counter deltas. Contaminated windows
cannot establish isolated service, shared ceilings or independence. Fresh
scheduler interface capacity and learned same-direction path constraints
are injected into the placement simulator for both active and predicted
candidate routes, for input delivery. Both endpoints cap scheduler-path service when known wired headroom is available.

The receiver compares authenticated route latency and directional effective
goodput. Results have worker sources only; input sources may also include
authorized active origins or upstream packages. Worker-side tree acquisition
verifies and pins all required content before compilation. A failed peer
attempt can try another authorized source without relaying payloads through
the scheduler. Receivers stage and verify each attempted payload before
publication; partial, corrupt or expired responses cannot contaminate a
subsequent delivery. Loopback candidates are advertised only when bound and
authenticated just like all other routes.

Result publication negotiates only the manifest and commits only after
the worker-owned closure is pinned and the scheduler receipt is durable.
Clients can stage requested blobs directly from the producer after validated
manifest negotiation; no successful result is exposed before commit, and
the namespace broker withholds its final Done frame until confirmation.
Cache hits and build-retained results also use authenticated worker sources.
Selective output materialization is orthogonal to source selection; receivers
request only selected content. The scheduler never serves result payloads.

The native cache listener meters encoded HTTP payload bytes before delivery
to the transport or after reception from it; logical lengths are tracked
separately. Authenticated worker and client principals, their actual IP endpoint pairs,
and upstream package routes have separate counters in each direction. A dedicated
250 ms sampler aggregates overlapping streams without a global lock in
the body read path. Long observations include transport backpressure and
may also reflect endpoint processing or storage limitations: these are
effective service-rate estimates, not physical interface line rates.

Sustained per-path observations provide lower bounds on available bandwidth.
A group becomes a shared effective constraint after at least three aligned
windows in which all members remain active, every member runs below its
previous sustained rate, and the group total remains near a plateau.
Unsaturated or nonoverlapping windows do not establish a ceiling. A higher
subsequent observed group total invalidates the constraint. Peer and group
evidence expires after 30 minutes; the scheduler atomically checkpoints
fresh measurements to `network-path-timing.json` each minute, scoped to the native
listener address. Active requests and their remaining bytes are not restored
after restart. The directional capacity model attributes sustained
transfer observations to the actual scheduler/member IP endpoint pair (excluding
ephemeral ports), not just the member identity. Shared and independent capacity
cohorts therefore remain specific to the measured routes. Worker heartbeats
carry the current measured download/upload path and rate; existing demand on
other paths stays on those paths in forecasts. An unknown path is not assigned
a historical contention ceiling from a different route.

Native placement converts predicted missing logical bytes to encoded demand
using measured per-path compression ratios and uses sustained aggregate
goodput in addition to the worker's per-request estimates. Outstanding
worker input closures are deduplicated before estimating demand; currently
active client downloads participate in the same model. Progressive max-min
sharing allocates bandwidth across overlapping shared-resource constraints
and reallocates capacity when a peer finishes. Placement includes the
marginal completion delay imposed on other peers, not only the selected job's
estimated finish time.

Worker result publication now reports zero scheduler upload bytes and requests.
The scheduler learns logical result sizes from committed manifests separately
from transport observations. Input transfers and direct result delivery retain
separate directional measurements.

### Workload-only network calibration

There is no synthetic probe protocol, speculative probe payload, idle poll,
or calibration-only download. All observations come from authenticated
ordinary CAS traffic. Aligned directional body samples are taken every
250 ms. Per-peer isolated throughput is recorded separately from aggregate
effective goodput; three sustained concurrent windows are needed to infer
contention or demonstrate no observed contention at the measured rates.
Concurrent-only observations cannot establish isolated capacity. Successful
no-contention observations can also answer subset questions at the same or
lower measured rates. Higher isolated rates or conflicting shared-resource
observations invalidate the relevant evidence. Fresh isolated and concurrent
evidence persists in the normal network timing checkpoint.

The scheduler first predicts the normal fastest compatible placement. If
that placement naturally provides a useful unresolved overlap, it is used
unchanged. Otherwise it may choose another already admissible worker to
learn an unanswered directional concurrency relationship, subject to:

- The existing transfer and the new required transfer are predicted to
  overlap for at least 1.25 seconds. Every involved peer has a recent
  isolated baseline. Exploration applies to required input transfers.
- The alternative must require a subset of the baseline's additional input
  content IDs and no additional predicted encoded input bytes. These are
  advisory estimates, not promises about
  future Bloom-filter misses or transfer outcomes.
- The alternative must have a predicted total completion time within both
  1% and 20 ms of the normal best placement. No job or transfer waits for an
  experiment, and known shared constraints still affect the ETA.
- An intentionally explored directional cohort has a one-minute cooldown;
  unanswered questions may be revisited later only if useful work offers an
  opportunity.

Workers also start the largest already-required missing blobs first within
a tree staging batch, retaining the existing bounded request concurrency
and content verification. This reduces straggler transfers and provides
longer useful measurement windows. No extra files are fetched for it.

The only learning action is a choice among real placements, or a reordering
of real input fetches. If there is no useful opportunity, the system simply
uses the fastest predicted placement. New jobs can always proceed normally.

### Build-scoped Cargo intermediate retention

On Linux, the managed Cargo launcher can use `sccache --cargo-final -- <cargo arguments>`.
It invokes stock rustup-selected Cargo, with a private per-invocation build directory
mounted through FUSE (requires access to `/dev/fuse` and `fusermount3`).
Compile-only commands install durable final outputs in the selected Cargo
target directory. Executing built-in commands use a separate invocation-owned
final target; see the ownership contract below.
The exclusive top-level managed runtime explicitly invokes
`sccache --cargo-primary -- <cargo arguments>`. Its private /tmp contains
the fixed FUSE lease path
`/tmp/sccache-cargo/lease-primary/intermediates/primary`. Cargo's own
command-line build-directory configuration selects this actual path,
including literal OUT_DIR uses; the compiler fingerprint does not discard
or rewrite them. Recursive stock Cargo and external Cargo subcommands
inherit the workspace-hashed `nested/{workspace-path-hash}` template
inside that lease, including invocations through the absolute $CARGO binary.
Independent nested launchers that do not inherit a build-directory
selection use unique scratch leases rather than claiming the primary slot.
No container-wide Cargo configuration forces unrelated builds into that
slot. Different runtime sessions own disjoint mount namespaces and backing
directories. An explicit `CARGO_BUILD_BUILD_DIR` is a caller-owned publication
root: the launcher resolves the effective directory through Cargo and scopes
materialized build outputs beneath
`.sccache-retained/<final-target-path-hash>/<workspace-path-hash>/current`.
The two hashes use the exact absolute publication and workspace coordinates.
The outer command selects this stable directory via CLI; raw recursive Cargo
inherits a separate `current/nested/{workspace-path-hash}` tree with its own
Cargo build lock. Placing this tree inside the generation lets full Cargo
cleanup reclaim nested outputs together with primary outputs. A mutating
clean recovers an interrupted generation under its scope lock before
delegating the actual selection to Cargo; dry-run leaves generation state
unchanged.
Each compiling invocation obtains exclusive scope and descendant ownership,
rotates any previous materialized generation aside, and builds in a fresh
tree at the identical absolute coordinate. After completion, the superseded
tree is reclaimed; a failed invocation restores its preceding intermediate
tree, not the independently caller-owned final aliases. No previous Cargo
mtime fingerprints can suppress a new compiler or build-script action.
Compiler CAS reuse, including unchanged generated source, is independent of
the scope hash. Explicit CLI build-directory overrides retain Cargo's
precedence and relative configuration-file origin. `sccache --cargo-all`
retains materialized outputs under the same fresh-publication policy.
Arbitrary external subcommands inherit an explicitly selected root template
and remain responsible for their own additional output configuration.

Final target aliases are caller-owned mutable publication paths, not runtime
inputs. For `cargo run`, `cargo test`, `cargo bench`, fresh Nextest run/bench, and
Nextest archive creation, the managed launcher selects a private final target
and keeps it alive until all execution descendants exit. The exclusive
runtime uses a stable private final path even with caller-retained
intermediates, preserving literal CARGO_BIN_EXE paths across sessions.
Cargo itself still
selects and invokes the configured runner; application/test arguments are
unchanged. This prevents a different workspace from replacing a final
executable while the runner is waiting to open it. Execution leases own the complete intermediate transaction, including test
binaries, generated files and build-script outputs, and reclaim it with the
private final target. Exclusive managed runtimes use the same actual
primary build directory for both compile-only and executing invocations,
including their recursive Cargo template. Each invocation still owns its
own private /tmp, so there is no need to introduce a workspace hash or
a second execution-only build-script coordinate for its top-level Cargo.
This preserves literal OUT_DIR and generated source paths across command
types and relocated workspaces. Even two exclusive runtimes with equal
literal paths must not share those mutable execution inputs. Stable runtime
paths permit compiler CAS reuse without sharing mutable execution fingerprints. The caller must not
concurrently mutate or clean the same retained workspace transaction.
`build`, `test --no-run`, `bench --no-run`, and compile-only Nextest
commands retain publication semantics. Test harness paths reported by
`--no-run` and Nextest list are durable even without an explicit retained
root: the launcher uses the scoped configured build/target directory rather
than a temporary lease. These intentionally exported inputs belong to the
caller; use distinct publication targets for concurrently used inventories.
Nextest archive creation publishes only the archive from a private transaction.

For fresh Nextest runs, benchmarks, listings and archives, the runtime
profile uses Nextest's own forwarded Cargo unit graph. Discovery does not
execute tests or build scripts, and archive discovery queries the equivalent
list operation without creating an archive. Nextest owns build scope and
rerun selection; the same package inventory and immutable runtime
requirement collector used by ordinary Cargo consumes that graph.
Prebuilt Nextest runs use the caller's explicit runtime declarations.
Nextest runs from prebuilt metadata or archives retain their explicitly supplied inputs. For durable or hardware-qualified execution outside the invocation,
use an explicit destination bundle. Raw recursive stock Cargo and arbitrary
external runners own their own target selection; do not share their mutable
publication paths. A caller-selected final publication directory is also
the scope of `cargo clean`; do not share it when independent cleanup is
required.

Stock Cargo's experimental checksum mode does not cover same-mtime changes
to build-script file inputs. Managed compilation therefore starts a fresh
intermediate transaction rather than modifying Cargo's private fingerprints
or selecting the checksum-dependent rustc action identity. This includes
explicit durable publication roots. Unchanged actions may be submitted again
but use the content-addressed compiler cache. Within a transaction, raw
recursive stock Cargo retains its own upstream freshness semantics; arbitrary
external subcommands and prebuilt inputs remain caller-owned. Independent
consumers of exported executables must use independent publication targets,
including for cleanup and subsequent builds.

Hardware-dependent execution is an explicit separate phase. The managed site
`cargo --destination-artifacts NEW_DIRECTORY build|test ...` materializes
the complete native output trees in an invocation-owned destination at
their original absolute paths, records graph-owned executable outputs and runtime
file identities, and does not execute them in the image. The
`sccache --native-destination-exec` runner executes an identified artifact
natively on the destination host only after explicit host/device admission.
This preserves integration-test child and generated-output paths without
exposing destination hardware or system libraries to compilation. See
[the runtime guide](../contrib/codeandsolder/runtime/README.md#explicit-destination-host-execution).

The scheduler coordinates exact worker-owned result leases in a build-wide
retention group, independent of individual compilation tickets. The launcher holds the lease
through the managed local daemon connection and its inherited scratch lock.
The owning connection can remain silent for the entire build; it is
exempt from request-idle expiration and keeps the daemon alive while other
connections read, authorize, or publish references. Independent builds
release only their own leases.
Scratch creation and reclamation serialize on the private parent directory;
a separate launcher-owned lock protects the root while the launcher waits
for all inherited descendant descriptors to close. Commands are consumed by
the lease-aware spawn operation, so a deferred child hook cannot outlive its
owned descriptor.
Only immutable content references and caller-scoped tokens are exposed to the
mount; the daemon retains remote credentials. A reference is installed on a
private staging inode only after the result is committed and retained.
The compiler's input manifest uses the same content ID as a materialized input,
so a resident artifact does not need to pass through the launcher or compiler
client. Locally executed build scripts, linkers, proc macros, and other readers
receive verified bytes on data open, before a compiler can fault a remote
read through an mmap. Identity-only descriptor probes do not open file data.
Mutable operations detach from the immutable content, preserving hardlinks
and ordinary file metadata; truncation need not read the old bytes. Multiple
local reads share one verified private anonymous spool per content identity.
Cold retrieval is dispatched separately from local inode operations. Network
waits do not hold inode mutation locks; content is revalidated against the
current reference before the operation completes. Local metadata, ordinary
files and already verified data remain accessible while content workers wait.
Cold aliases of the same immutable identity wait outside the blocking pool,
leaving worker capacity for independent content. The flight remains owned by
the actual retrieval until verification completes, even if its initiating
request is cancelled. Remote admission is bounded before queueing blocking
jobs, so queued transfers cannot consume the worker reserved for completion
of already retrieved content. Reference publication has independent bounded
authorization capacity; a saturated cold-read lane cannot delay publication
of an already retained artifact.
The daemon coalesces verified exact-content retrievals across independently
authorized retention sessions, including overlapping IPC readers. The shared
backing descriptor is held only by live transfers and consumers, not by an
idle secondary client CAS.
Data handles (including kernel-retained mmap handles) and in-progress retrieval
pin the spool; idle spools can be evicted in least-recently-used order.
The mount budgets uncompressed allocation charges (rounded to filesystem
fragments, with inode overhead), checks current available space and pending
reservations, and limits spool descriptors to a quarter of the inherited soft
descriptor limit, up to 4096. Its initial byte budget is half the available
scratch space, leaving room for mutable build outputs. A request exceeding the
budget, or competing with only pinned spools, fails before downloading bytes.
Spools and namespace data remain build-scoped, not a persistent cache.

An expired or unavailable lease fails the affected operation rather than
exposing an empty placeholder or inventing a new content identity. Scratch
reclamation respects inherited process ownership. The full Cargo graph and
cross-user/namespace acceptance tests must pass before promoting this mode
to the managed fleet.

### Optional shared CAS encoder

The native CAS encoder can use a process-wide measured CPU/GPU dispatcher.
It is disabled unless the administrator supplies an absolute profile file path.
Set `cas_codec = "/absolute/path/cas-codec.toml"` in the scheduler or worker
configuration, or under `[dist]` in the client daemon configuration. A build
with `gpu-cas` enables the optional dynamically loaded CUDA/nvCOMP backend;
a CPU-only profile works with `native-store`.

The profile specifies `cpu_workers`, `queue_frames`, `read_ahead_frames`,
and `cpu` (an array of tables containing `frames`, `frame_bytes` and
`service_us`). CPU samples have one frame and must cover 262144 bytes.
Use measured service times rather than assuming a GPU throughput from its model.

For CUDA, add the absolute trusted `nvcomp_library` path and one `[[gpu]]`
table per physical device. Each table specifies `ordinal`, `arenas`,
`frame_capacity`, `frame_bytes`, `host_bytes`, `device_bytes`,
`completion` (event or query), `exclusive` (an array of measured samples)
and optional `shared` (arrays of samples for two, three, etc. simultaneous
arenas). Uncalibrated overlap is forbidden. Missing GPU support at runtime
falls back to the configured CPU workers.

The profile does not change CAS identity, framing, raw bypass or receiver
validation. It enables bounded asynchronous file read-ahead for framed raw
uploads/downloads and bounded synchronous encoding for artifact capture and
staging. Credits cover admitted input and unconsumed results. Blocking readers
can encode directly on CPU if shared credits are unavailable, without waiting
for a remote consumer. Existing compressed file forwarding is unchanged;
untrusted compressed input, raw network ingress, and the synchronous IPC
frame reader retain their existing CPU path.

The `sccache-build` example `cas_codec_probe` compares two JSON profiles
of the same schema using actual files and canonical frame validation.
Run it with CPU profile, mixed profile, input directory (files ending in
.bin), producer count, round count, and stream or stage mode. It is not a
network replay; verify the exact deployment workload before enabling a
profile in production.

For traced new-key publications that match an existing catalog receipt, the scheduler emits a `native_duplicate_publication` span. It records the new action and result, output class (payload, zero-byte artifacts or no artifacts), producer, and representative prior action/producer for matching output and exact-result identities. The prior receipt's generation is compared against the admission watermark. A match published before admission is a candidate for investigating avoidable recompilation, not proof of reusable inputs or current worker residency. A representative published later does not rule out an earlier matching receipt. Refreshes and same-key repetitions do not generate new-key duplicate evidence. Evidence is derived in the publication transaction, exported only after commit, and can be joined to the original request's execution stages by trace ID.

### Effective C target selection

Redundant direct target selectors are removed from both the semantic key and
worker arguments when the compiler selects the same effective stages. GCC
assembly compares the selected assembler command; Clang source compilation
compares the complete driver-selected compilation and caller preprocessing
commands, excluding diagnostic text. Driver-generated command-recording metadata
is regenerated from the reduced invocation. Reuse the witnessed driver query
memo; never assume a host's default ISA or equate different feature tests just
because an empty translation unit produced the same artifact.

## Explicit reproducible command actions

On a Linux client connected to the managed native daemon, run
`sccache --native-action path/to/action.json`. Shared daemons dispatch this
request through their credential-isolated executor: the requester owns input
capture and output/receipt delivery, and only the daemon's private broker
holds scheduler credentials. The public socket does not expose the privileged
native transfer or observation RPCs. This is an exact action, not a
compiler-semantic fingerprint or an automatic shell cache. For example:

```json
{
  "reproducible": true,
  "platform_contract": "your-configured-native-platform",
  "executable": "/usr/bin/sh",
  "arguments": ["/src/generate.sh"],
  "cwd": "/src",
  "environment": {"LC_ALL": "C", "PATH": "/usr/bin"},
  "umask": 18,
  "mounts": {
    "/usr": {"source": "toolchain/usr"},
    "/lib": {"source": "toolchain/lib"},
    "/lib64": {"source": "toolchain/lib64"},
    "/src": {"source": "source", "timestamps": "normalize"}
  },
  "directories": ["/out"],
  "scratch": ["/scratch"],
  "stdin": null,
  "outputs": {
    "generated": {"path": "/out/generated", "destination": "generated", "kind": "Tree", "required": true}
  },
  "receipt": "receipt.json"
}
```

Include the interpreter and every dependency, including dynamic loader and
libraries, in the declared input directories; the example mount layout is
illustrative and must match the selected toolchain. All physical paths are
relative to the manifest's parent unless absolute. The logical mount paths,
tree contents, permissions, timestamps, symlinks, environment, executable,
arguments, cwd, stdin, umask, platform and output contract identify the action.
Each mount normalizes modification timestamps by default, including directory
and symlink timestamps, in the actual worker tree. Independently created
checkouts with the same contents, topology and permissions can share results.
Specify `"timestamps": "preserve"` for mounts whose original modification
times are semantic inputs. Permission bits remain exact in both modes. Output paths and the receipt
destination are delivery coordinates, not action inputs. Create destination
parents first; tree outputs and receipts require absent destination paths.
A verified successful result produces a receipt with action and result digest
and cache-hit status. Failed commands return their exit status and diagnostics
without a success receipt. No host environment is implicitly inherited.

Use ordinary CI commands for external mutation, hardware access, live network,
uncontrolled time or randomness, and any undeclared dependencies. The explicit
reproducibility declaration is the caller's semantic contract; sandbox isolation
alone does not make arbitrary scripts deterministic. Acquire remote immutable
assets by verifying their expected content digest before capturing inputs.
The platform string must match the managed native configuration. No fallback
daemon or local execution is attempted. Input snapshot preparation is part of
the observed request, including failures before worker admission; it uses the
ordinary preparation cancellation path and mapped input capture timing.

### Live managed installation generations

A read-only bind of an ordinary Rustup directory does not prove that the
underlying files cannot be modified elsewhere. A unified node can instead
expose an administrator-selected installation recipe directly from the
worker's CAS:

```toml
[[dist.native_installation_mounts]]
root = "/opt/sccache/toolchains/example"
recipe = "/etc/sccache/installations/example.recipe"
```

The mountpoint must already exist, be empty, canonical, and have root-owned
non-group/world-writable ancestors. The recipe is root-owned and contains
normalized public component metadata. Import its exact component trees into
the **local worker store** before starting the node (for example via
`native-import-rust` while that store is offline). A remotely provisioned
recipe alone does not ensure the local node owns every tree. Startup fails
if a configured generation cannot be leased or mounted. The node retains
the constituent CAS leases for the lifetime of the read-only FUSE mount;
use a root with an explicit release identity rather than changing the
contents behind a running mount. The installation must be visible to the
compiler's mount namespace. Select its compiler by that root, e.g. in a managed container:

```sh
sccache-runtime --host-toolchain --bind /opt/sccache/toolchains/example -- \
  native-rust --toolchain-root /opt/sccache/toolchains/example build --locked
```

The underlying FUSE mount is intrinsically read-only even through a bind.

Compiler roles and release metadata are part of the portable installation
recipe. Rustup provisioning obtains the Rust compiler release and host from
the selected channel/package metadata. The daemon obtains the declared role
and executable CAS identity from the admitted mount, not from compiler
version, sysroot, vendor preprocessing or proxy queries. The mount also
exposes the small immutable `.sccache-compilers` table to the native Rust
planner. Native Clippy companions must declare the matching Rust release and
metadata capability explicitly; a stock Clippy driver is not a native
companion.

For other managed toolchains, acquire the exact original package archives
into the local worker store, then compose an installation from a release
specification while that store is offline:

```sh
sccache --peer native-compose-installation --store /path/to/worker-store \
  --specification /path/to/toolchain.json --output /path/to/toolchain.recipe
```

The JSON specification selects exact archive identities, optional
archive-relative payload roots, explicit exclusions, and installation-relative
driver paths. For example (substitute the real trusted package checksums):

```json
{
  "release": "gcc-16.2.1",
  "packages": {
    "gcc": {
      "sha256": "<64 hexadecimal characters>",
      "compression": "zstd",
      "exclude": [".PKGINFO", ".BUILDINFO", ".MTREE", ".INSTALL"]
    }
  },
  "compilers": {
    "usr/bin/gcc": {"gcc": {"version": "16.2.1", "cxx": false}},
    "usr/bin/g++": {"gcc": {"version": "16.2.1", "cxx": true}}
  }
}
```

Add the actual required runtime and cross-toolchain packages to the
specification; package selection is not a dependency resolver. Archives
whose payload lives beneath a release directory may specify `source`.
The compose command prints the complete installation generation's BLAKE3
tree ID after publishing it in the local CAS. The compiler role table is
part of this tree, so changing a role changes the generation even when its
executable bytes are identical. Daemon mounts retain that same indexed tree;
the existing immutable generation broker serves its complete manifest as
well as the smaller selected library trees.

Automatic native compilation uses the environment for the exact OCI image
selected by the runtime launcher. The existing profile broker automatically
registers the configured base and each approved derived image under
`/etc/sccache/runtime-environments/<image-digest>`. The launcher exposes its
registration read-only at `/run/sccache-environment`; the shared daemon
imports the image's static compiler filesystem directly into CAS on first
use, publishes its compiler role table, and records the resulting tree ID.
Subsequent builds and daemon restarts reuse the resident tree.
The daemon publishes the resolved compiler identities and indexed blob
closure once per admitted generation. Compiler selection reads only the
role table; an executor needing the full tree reuses its sealed indexed
metadata and a single immutable content provider instead of revalidating,
rehashing, or building a provider vector for every installed file. If it has
been evicted, the same image is imported again. No manual registration,
second cache daemon, full exported tar file or compiler invocation per
compilation is needed. Mutable project data and session account/host
configuration are not part of this image generation.

At image admission, the broker partitions independent immutable directory
subtrees into reusable CAS components. The execution root contains the
residual namespace and dynamic project inputs; unaffected components are
mounted directly by tree identity. Directory cuts never split hardlink
classes, and launcher-owned mutable paths remain in the residual namespace.
A component intersecting a relocated caller input or a writable region is
composed at its original path instead. The full generation still determines
compiler identity, while mounted components bind their actual execution
geometry. Components with fewer than 128 descendants remain in the root to
avoid excessive small mounts.


Runtime result identity binds the complete environment generation once and
projects only observed names not already covered by that generation.
Directory observations inside immutable image directories use the admitted
membership rather than enumerating the caller installed files again.
Launcher-injected account files, site wrappers and project bind directories
remain ordinary runtime inputs.

A declared native action can specify `"environment_root": "/path/to/managed-mount"`
to use this tree as its read-only sandbox root layer. Its usual project
mounts, explicit output and scratch directories, and stdin remain separate
action inputs. The base selection path is not a cache input: the actual
immutable tree is. The caller does not capture or hash its installed files.
The mount must have been provisioned and admitted by the managed daemon.
Automatic compiler actions also use the selected fixed environment.

Payload projection uses the already verified file blobs and preserves
hardlinks; it does not execute package installation scripts. Driver
declarations support Rust/Clippy, GCC/G++, Clang/Clang++, Clang-CL/MSVC, CUDA
driver/frontend/optimizer/assembler, NVHPC and embedded compiler roles.
Aliases with different invocation grammars require their own role entries.
A managed compiler not declared by the installation is an error, not a
request to probe an arbitrary compiler. Mutable unregistered installations
are not immutable toolchain generations; they remain on the existing external
compiler path. The recipe format has changed; regenerate existing recipes
with the matching provisioning binary.


The compiler obtains a proof only by transferring the actual root
descriptor over the authenticated local memo channel. An unrelated FUSE
root, an ordinary directory, or a root obscured by a nested mount is not
admitted as this immutable generation. The supervisor precomputes the
canonical ordinary-file projections of each selectable library component
once for the mount's lifetime. Root admission transfers the compact directory
index and component summaries, not the full installed inventory. Deep file
metadata is resolved in batches against that same admitted generation; unusual
directory selections request only the necessary descendants. Sealed component
manifests supply their exact CAS tree identities; the caller selects only the
required host, cross-target and
extension layers, and imports their metadata without reconstructing a
mapped file inventory. Literal compiler roots relocate those same metadata
projections. Link-sensitive entries preserve actual caller inode
provenance and symlink/external target resolution. CAS blob and projected
tree access is restricted to the admitted generation on the same connection.
Explicit operands and runtime loader dependencies are discovered for the
actual invocation. Custom and mutable installations use versioned inventory
witnesses rather than this proof.

### Runtime replay inputs

A successfully reconciled observed execution retains its admitted filesystem
through publication. The origin derives a compact replay seed from the
observed content, metadata, directory topology and required linker inputs.
Discarding unconsumed speculative inputs from that seed does not require
executing the compiler again. Missing inputs or changes to the execution
namespace that affect the current attempt still require reconciliation.
