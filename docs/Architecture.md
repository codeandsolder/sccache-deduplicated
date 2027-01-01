# Native compilation architecture

The scheduler owns the action receipt catalog, placement and lease metadata.
Every node owns one cluster identity and a content-addressed store for input
and result payloads. Submission and execution are operations of the same
node, with execution concurrency configured independently (including zero).
Compiler jobs never fall back to local compilation. Client discovery may run
compiler metadata queries and preprocessors; actual compilation and linking
are scheduled worker actions in an isolated runtime.
A shebang compiler launcher may be lowered into a typed C object action
only after a guarded run of the original invocation reaches a terminal exec. Captured launcher stdout and stderr are delivered
separately from cached compiler output and do not prevent lowering. The selected compiler never executes locally in that run. Its actual
argv, environment and cwd feed the ordinary C parser; the installed executable
digest must agree with the immutable toolchain. Launchers whose effects or
invocation cannot be represented retain the exact managed driver contract.
Explicit preprocessing queries retain the caller's original arguments, stdin,
working directory, diagnostics, and dependency sidecars. GCC/Clang
preprocessor forwarding is admitted for dependency options only, not
arbitrary frontend rewrites or plugin loading.

The daemon holds cluster credentials and provides a bounded IPC broker for
namespace clients. Local IPC frames have a fixed 8 MiB payload limit in both
directions, including startup and private executor messages. A shared multi-UID daemon authenticates Unix peers and
runs input discovery under their credentials and filesystem view, retaining
scheduler authority in the daemon. The trusted executor receives its namespace,
root, stdin and private broker descriptors after exec over a bounded ancillary
message on a private socket. It drops privileges before decoding compiler
requests; the socket is then replaced with the requester's original stdin.
No fixed descriptor remapping is needed during process creation, so the daemon
can use the ordinary lightweight spawn path when no publication-writer close
hook is required. A failed IPC session terminates the job.
Compiler stdout, stderr and abort diagnostics are transmitted in bounded binary
chunks with a separate terminal result at both IPC boundaries. The root-owned
executor broker applies the configured native result byte budget to the
aggregate; crossing an individual frame limit is not a compilation failure.
Incomplete or malformed streams cannot authorize a duplicate local compile.
A read on an established native action stream can wait across worker queueing and
execution. It sends ordinary IPC heartbeats, but is bounded by the remaining
native action deadline rather than a fresh control-request timeout.

The action identity describes the command and its verified input closure.
Workers obtain immutable CAS inputs, execute the action, and publish verified
output manifests. The scheduler commits the receipt only after acquiring a
lease on the verified worker-owned closure. A cache hit acquires an exact
owner lease and restores the recorded outputs directly from a worker without
executing the action. Rust native linking runs as part of the original compiler invocation, with native
linker inputs and companion outputs declared before admission. Compiler inputs and the selected toolchain are
declared before launch; an incomplete declaration must be fixed in preparation,
not by discarding a compiler result and executing it again. Dependency and
toolchain metadata are not alternate result caches.

```mermaid
flowchart LR
    C[Client discovery] --> A[Native action]
    A --> S[Scheduler metadata]
    S -->|Hit: exact owner lease| O[Worker CAS]
    O -->|Verified payloads| M[Materialize outputs]
    S -->|Miss: assignment| W[Isolated worker]
    W -->|Durable publication| O
    O -->|Manifest and lease| S
```

See [native CAS](NativeCache.md), [distributed quickstart](DistributedQuickstart.md)
and [configuration](Configuration.md).
