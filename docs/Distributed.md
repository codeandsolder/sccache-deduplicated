# Distributed sccache

Background:

 - You should read about JSON Web Tokens - https://jwt.io/.
   - HS256 in short: you can sign a piece of (typically unencrypted)
     data with a key. Verification involves signing the data again
     with the same key and comparing the result. As a result, if you
     want two parties to verify each others messages, the key must be
     shared beforehand.
 - Secure token's referenced below should be generated with a CSPRNG
   (your OS random number generator should suffice).
   For example, on Linux this is accessible with: `openssl rand -hex 64`.
 - When relying on random number generators (for generating keys or
   tokens), be aware that a lack of entropy is possible in cloud or
   virtualized environments in some scenarios.

## Managed release native portability

The managed Linux x86-64-v2 release includes distributed worker TLS support.
BoringSSL is statically linked through btls-fast, independent of the host's
libssl/libcrypto SONAME. The immutable release validator rejects external
OpenSSL dependencies and requires GLIBC no newer than 2.39; the release
metadata records `tls_backend=boringssl-static`. The older published protocol-v2
canary e266a04e demonstrated why both checks matter: it passed GLIBC
verification but required OpenSSL 4 on an OpenSSL 3 worker host.

## Native CPU is the requesting host, not the worker

For a compilation with `native` CPU or tuning settings, the requesting
machine's **compiler-visible CPU profile** defines the output, even if the
distributed scheduler chooses a different worker. Do not substitute the
worker's CPU, and do not silently replace `native` with the oldest CPU in the
fleet. Build artifacts intended for multiple machines should use an explicit,
separately selected portable target, such as `x86-64-v2`.

Rust `-C target-cpu=native` is resolved by the initiating rustc into an
explicit baseline CPU and feature selection before dispatch, preserving masked
CPU features in virtual machines; `-Z tune-cpu=native` uses the initiating
host's tuning model. Native CPU identity also enters the Rust cache key.
Where native resolution is unproven, the compilation is rejected.

For GCC and Clang, the initiating compiler's `-###` frontend expansion is
used to resolve the **complete final CPU target state**, including named CPU
options, ISA feature masks and tuning options interleaved with `native`.
The compiler-specific target flags are shipped explicitly in the distributed
compile command, without an unresolved `native`. The native-specific cache
supplement hashes the initiating compiler's **complete observed frontend invocation**, including
its compilation directory: debug information can depend on that path even
when the preprocessed source is identical. The driver probe uses the actual
source language (including C++/Objective-C++) and requesting working directory
to preserve frontend options and relative driver paths.
Clang's cc1 target-feature settings are forwarded after the normal options to
preserve precedence of explicit `-mno-*` flags; GCC receives its observed
`-m*` options and cache-size parameters. If the
compiler cannot resolve or expose its native frontend settings, sccache
rejects the request rather than executing it locally or storing an unproven
result in the cache.
The worker's own detection must never decide codegen for the initiator's
`native` request. Sandboxed `/proc/cpuinfo` spoofing is not used: CPUID
and other hardware probes would disagree.

For deliberate builds targeting another machine, use the explicit destination
CPU profile exporter in `tools/cpu-target-profile`; this is distinct from
the implicit `native` CPU at the compilation request's origin.

## Execution and communication

Distributed compilation uses worker-owned content stores and a metadata-only
scheduler.
The Linux client declares immutable inputs and executable identity, the
scheduler selects a compatible Linux worker, and the worker executes the
declared task in a bubblewrap namespace. Code generation and linking are
separately scheduled and cacheable. There is no local compilation or
archive execution fallback.

See [NativeCache.md](NativeCache.md) for the action, storage, transport,
provisioning and placement contracts. The scheduler's control plane retains
worker route discovery, status, job state updates and native allocation.
Worker state updates advertise native execution capacity. Protocol 22 includes
an authenticated duplex WebSocket control plane at `/api/v1/cluster/mesh`.
The scheduler publishes revisioned endpoint advertisements, owned by the
node's complete authenticated connection set. Losing one interface does not
withdraw an advertisement while another path is live. Advertisements are
hints, not reachability evidence.
Linux link, address and route notifications trigger immediate candidate and
advertisement refresh; bounded rescans are used only when notifications are
unavailable. Every node attempts direct connections across eligible address pairs.
Mutual TLS authenticates
both members and the handshake binds both observed socket perspectives.
Concurrent connections for the same peer/interface pair converge by a stable
rank. Challenge/response heartbeats measure round-trip time and detect broken
links; transport cancellation releases remote waiting calls. The scheduler
collects revisioned link observations from each peer, and marks a pair verified
only when the connection identity and socket perspectives agree at both ends.
An unreachable worker is ineligible for new assignments; its existing leases
are not cancelled merely by losing a route. Queue changes publish revisioned
deltas immediately (with short coalescing), independently of sampled CPU,
storage and network statistics. Reconnects or a missing baseline cause a full
snapshot, and old worker incarnations and stale revisions cannot overwrite
newer queue state. Revocation subscriptions carry authoritative registry
changes over independent scheduler paths and fail closed only when all
authenticated revocation subscriptions are lost. Permanent tombstones are
shared across all paths. Scheduler incarnation and compute registration
changes likewise use a cancellable mesh subscription, not periodic HTTP
requests. Incremental retirement announcements ride worker reports, with
reconciliation outside the scheduling state lock.
Control messages up to 16 MiB use bounded 64 KiB fragments; the heartbeat
lane is independent of data fragments. The client
resubscribes to the exact producer incarnation, current job phase, publication state or input demand after
reconnection, without issuing recurring status requests. Worker delegation
authorization waits for the exact allocation to commit, using a cancellable
subscription bound to the immutable execution declaration. Action, build retention,
remote tree and input-claim renewals reuse the mesh, including worker-owned
retention and ingress renewal/release calls; explicit expiry/ownership
rejections are distinct from uncertain transport or busy replies. Worker job-state
updates use this same multiplexed transport. Bulk CAS and large diagnostic
payloads remain on the existing bounded HTTP data plane; persistent peer
connectivity does not by itself prove bulk transfer throughput. Execution
credits are independent of terminal receipt storage and scheduler completion
reporting. Terminal receipts are retained until acknowledged by the consumer
or released by the scheduler's exact action-ticket ownership watch. Each owner
uses one connection-owned subscription with incremental membership and retained
release events; unrelated changes do not restart existing observers. A transport
error is not proof of release. Single-flight admission watches the exact
producer generation through an authenticated reservation; reconnecting or
canceling a waiter never transfers ownership of its producer. Each link has
1,024 ordinary RPC credits and 64 independent short lifecycle RPC credits
(4 KiB request/reply limit). Registration, not the remote caller, determines
receiver capacity class. Cancellation transfers the existing RPC credit to
its FIFO cancel frame until written, so a burst of cancellations neither
overruns the queue nor closes an unrelated lifecycle path. Every node accepts inbound authenticated mesh connections regardless of
its configured execution core count.
Coordinate protocol-
incompatible upgrades across the scheduler, workers and clients; the current
wire protocol and independent persistent cache identity are recorded in
[release-protocol.env](../contrib/codeandsolder/release-protocol.env).
Source migration declarations accumulate independently of deployment. The
coordinator allocates a single next rollout epoch against the verified
installed fleet receipts when the accumulated requirements are deployed.

There are three axes of security in this setup:

1. Can the scheduler trust the servers?
2. Is the client permitted to submit and run jobs?
3. Can third parties see and/or modify traffic?

### Server Trust

If a server is malicious, they can return malicious compilation output to a user.
To protect against this, servers must be authenticated to the scheduler. You have three
means for doing this, and the scheduler and all servers must use the same mechanism.

Once a server has registered itself using the selected authentication, the scheduler
will trust the enrolled public-key identity and authenticate each candidate route before use.

#### JWT HS256 (preferred)

This method creates an enrollment token bound to the worker public-key identity.
The worker must prove possession of the corresponding private key during enrollment.

You *must* keep the secret key safe.

*To use it*:

Create a scheduler key with `sccache --peer auth generate-jwt-hs256-key` (which will
use your OS random number generator) and put it in your scheduler config file as
follows:

```
node_identity_auth = { type = "jwt_hs256", secret_key = "YOUR_KEY_HERE" }
```

First initialize the persistent worker key on the worker, as its service account. Then generate an enrollment token for its reported public-key ID:

```
sccache --peer auth generate-jwt-hs256-server-token \
    --secret-key YOUR_KEY_HERE \
    --server "$WORKER_ID"
```

*or:*

```
sccache --peer auth generate-jwt-hs256-server-token \
    --config /path/to/scheduler-config.toml \
    --server "$WORKER_ID"
```

This will output a token (you can examine it with https://jwt.io if you're
curious) that you should add to your server config file as follows:

```
scheduler_auth = { type = "jwt_token", token = "YOUR_TOKEN_HERE" }
```

Done!

#### Token

This method simply shares a token between the scheduler and all servers. A token
leak from anywhere allows any attacker to participate as a server.

*To use it*:

Choose a 'secure token' you can share between your scheduler and all servers. The token must be a valid HTTP header value.

Put the following in your scheduler config file:

```
node_identity_auth = { type = "token", token = "YOUR_TOKEN_HERE" }
```

Put the following in your server config file:

```
scheduler_auth = { type = "token", token = "YOUR_TOKEN_HERE" }
```

Done!

#### Insecure (bad idea)

*This route is not recommended*

This method uses a hardcoded token that effectively disables authentication and
provides no security at all.

*To use it*:

Put the following in your scheduler config file:

```
node_identity_auth = { type = "DANGEROUSLY_INSECURE" }
```

Put the following in your server config file:

```
scheduler_auth = { type = "DANGEROUSLY_INSECURE" }
```

Done!

### Client Trust

If a client is malicious, they can cause a DoS of distributed sccache servers or
explore ways to escape the build sandbox. To protect against this, clients must
be authenticated.

Each client will use an authentication token for the initial job allocation request
to the scheduler. A successful allocation will return a job token that is used
to authorise requests to the appropriate server for that specific job.

This job token is a JWT HS256 token of the job id, signed with a server key.
The key for each server is randomly generated on server startup and given to
the scheduler during registration. This means that the server can verify users
without either a) adding client authentication to every server or b) needing
secret transfer between scheduler and server on every job allocation.

#### OAuth2

This is a group of similar methods for achieving the same thing - the client
retrieves a token from an OAuth2 service, and then submits it to the scheduler
which has a few different options for performing validation on that token.

*To use it*:

Put one of the following settings in your scheduler config file to determine how
the scheduler will validate tokens from the client:

```
# Use the known settings for Mozilla OAuth2 token validation
node_token_auth = { type = "mozilla" }

# Will forward the valid JWT token onto another URL in the `Bearer` header, with a
# success response indicating the token is valid. Optional `cache_secs` how long
# to cache successful authentication for.
node_token_auth = { type = "proxy_token", url = "...", cache_secs = 60 }
```

Additionally, each client should set up an OAuth2 configuration in the with one of
the following settings (as appropriate for your OAuth service):

```
# Use the known settings for Mozilla OAuth2 authentication
auth = { type = "mozilla" }

# Use the Authorization Code with PKCE flow. This requires a client id,
# an initial authorize URL (which may have parameters like 'audience' depending
# on your service) and the URL for retrieving a token after the browser flow.
auth = { type = "oauth2_code_grant_pkce", client_id = "...", auth_url = "...", token_url = "..." }

# Use the Implicit flow (typically not recommended due to security issues). This requires
# a client id and an authorize URL (which may have parameters like 'audience' depending
# on your service).
auth = { type = "oauth2_implicit", client_id = "...", auth_url = "..." }
```

The client should then run `sccache --dist-auth` and follow the instructions to retrieve
a token. This will be automatically cached locally for the token expiry period (manual
revalidation will be necessary after expiry).

#### Token

This method simply shares a token between the scheduler and all clients. A token
leak from anywhere allows any attacker to participate as a client.

*To use it*:

Choose a 'secure token' you can share between your scheduler and all clients. The token must be a valid HTTP header value.

Put the following in your scheduler config file:

```
node_token_auth = { type = "token", token = "YOUR_TOKEN_HERE" }
```

Put the following in your client config file:

```
auth = { type = "token", token = "YOUR_TOKEN_HERE" }
```

Done!

#### Insecure (bad idea)

*This route is not recommended*

This method uses a hardcoded token that effectively disables authentication and
provides no security at all.

*To use it*:

Put the following in your scheduler config file:

```
node_token_auth = { type = "DANGEROUSLY_INSECURE" }
```

Remove any `auth =` setting under the `[dist]` heading in your client config file
(it will default to this insecure mode).

Done!

### Eavesdropping and Tampering Protection

If third parties can see traffic to the servers, source code can be leaked. If third
parties can modify traffic to and from the servers or the scheduler, they can cause
the client to receive malicious compiled objects.

Protocol 22 uses native mutual TLS for scheduler RPCs and all node services. The scheduler acts as the local CA. Bootstrap tokens authorize
initial enrollment and recovery of expired leaves only; subsequent requests
authenticate the node-bound leaf. A still-valid persisted identity does not
require a bootstrap token. Existing clusters refuse to start without their
durable enrollment registry; restore it from a consistent backup rather than
creating an empty registry under an established CA.
Each peer's persistent P-256 public-key SHA-256 digest is its identity, not its
address or current leaf. Leaves renew with the same key, and TLS contexts reload
without stopping in-flight transfers. Job and exact-content capabilities still
authorize individual operations.

Initialize the scheduler directory as the scheduler service account:

```sh
sccache --peer cluster-init --directory /var/lib/sccache-cluster/scheduler
```

Distribute only its generated `ca.pem` and the printed scheduler peer ID using
an independently authenticated provisioning channel. Never distribute the CA
private key. Each managed node uses one absolute identity directory and the
provisioned CA and scheduler ID. The same key and leaf authorize both submission
and execution, including nodes configured with zero execution cores. For key-bound worker JWT enrollment, create the
worker identity with `sccache --peer cluster-id --directory /var/lib/sccache-cluster/worker`
before generating the JWT.

The configured scheduler URL and worker public address are reliable fallback
endpoints. Workers advertise interface candidates in authenticated heartbeats.
Native CAS similarly advertises its listener interfaces. Candidates are
validated by mTLS and ranked by measured request latency; unreachable or stale
candidates fall back to the configured route. There is no mDNS dependency.
Explicit bind addresses restrict the listener; by default non-loopback workers
and native cache listeners bind the configured address family on all interfaces.

For a worker or native metadata listener behind NAT, a TCP forwarder, or an
externally hosted VPN endpoint, set `advertised_routes` to the exact alternate
socket addresses clients can reach (at the top level of the worker config or
within `[native_cache]` for the scheduler). For example:

```toml
public_addr = "100.64.0.1:10501"
advertised_routes = ["[fd7a:115c:a1e0::1]:10501"]
```

This replaces automatic local-interface discovery, retains `public_addr` as
the primary route, and does not change listener binding. Omit the field for
automatic discovery; an empty list advertises only the primary. At most eight
distinct alternate unicast endpoints are allowed. Each external endpoint must
forward to the same authenticated service; mTLS peer validation is unchanged.


For offline administration, `sccache --peer cluster-revoke --directory /var/lib/sccache-cluster/scheduler --peer PEER_ID`
requires the scheduler to be stopped (exclusive registry lock). The scheduler
rejects revoked peers and distributes permanent revocations over a mesh
subscription. Nodes reject new peer requests when every revocation subscription is lost,
without interrupting authorized transfers already in progress.
`sccache --peer cluster-status --client-config /path/to/client.toml` provides
authenticated JSON status for token-configured clients.

### Coordinated upgrade from split enrollment

Protocol 22 introduced unified enrollment identities and leaf formats; protocol 26 changes the registry encoding to bounded Postcard metadata. The offline registry migration supports both earlier registry formats. For a managed
fleet, install the matching release updater on every host and use the explicit
coordinated protocol transition. It reads enrollment directories using the
candidate's validated configuration, captures the registry and leaves after
the STOP barrier, migrates the registry, and retires old leaves before starting
the candidate. An abort restores the exact pre-cutover registry, leaf and config
bytes before starting any old-generation peer. Existing public keys and CAS
ownership are preserved. For an unmanaged deployment, perform the following
equivalent operations with all old services stopped and a consistent backup:

- Run `--peer cluster-migrate-registry --directory <scheduler cluster directory>`
  with the scheduler stopped. It retains existing worker public-key identities
  (and thus CAS owner identity), retains all revocations, and permanently
  retires separate submission keys. It is idempotent and takes the exclusive
  registry lock.
- Generate replacement configurations with `--peer migrate-scheduler-config
  --config <old scheduler configuration>` and `--peer migrate-node-config
  --config <old node configuration>`, then install the validated replacements
  with their existing file permissions. These commands print a replacement
  only when required. The scheduler migration retains its former worker
  enrollment policy and removes the former submission-token policy; grant
  a new optional node-token policy explicitly if needed.
- Keep each node's former worker identity directory and its `key.pem`.
  Move the former role-bound `leaf.der` into the offline cutover backup.
  The node will enroll the same key with the new node certificate on startup
  against the upgraded scheduler, using its existing key-bound bootstrap
  authorization. Do not copy the former submission leaf or key into the node.
- Start the upgraded scheduler, then the nodes, and verify registration,
  reachability and configured capacity before reopening admission. Rollback
  must restore the matching pre-cutover registry/configuration/leaf set.

A host without a prior worker needs a normal node configuration and identity,
including a local CAS, listener and `execution_cores = 0`. There is no separate
client-only membership or legacy wire compatibility. Native submission
must be hosted by `--peer node`; `--start-server` does not independently
enroll a submission daemon.

Use matching fleet releases for incompatible transport upgrades. The scheduler
requires the metadata listener; dashboard-enabled releases also require
the matching WASM/JS/CSS assets when a dashboard is configured. The managed
release transaction validates candidate configuration and can roll it back with
the previous binary. Historical migration tooling under `fleet/` targets
specific older deployments, not current configuration templates.

## Configuration

Use the `--config` argument to pass the path to its configuration file to the `sccache --peer` subcommands.


### scheduler.toml

```toml
# The scheduler terminates TLS directly on this reliable endpoint.
public_addr = "127.0.0.1:10600"
cluster_directory = "/var/lib/sccache-cluster/scheduler"

# Optional maintenance request. Keeps heartbeats and admitted build work
# running until a quiescent admission fence can be established.
maintenance_drain_file = "/run/sccache-scheduler-maintenance-drain"

[node_token_auth]
type = "token"
token = "my client token"

[node_identity_auth]
type = "jwt_hs256"
secret_key = "my secret key"

[native_cache]
public_addr = "127.0.0.1:10602"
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


#### Admission policy

The scheduler derives the reservation limit from each worker's advertised
native dispatcher capacity, not its CPU count. Admission also considers live
reservations, worker health, and staging/placement estimates. Compiler slots
are a separate limit; reservations can include actions still staging inputs.

Status reports `max_jobs` (the sum of advertised reservation capacities) and
`available_jobs` (the sum of eligible worker headroom, or zero while draining).
Existing reservations are not cancelled simply because a worker reduces its
advertised capacity. Available slots need not equal the fleet limit minus
aggregate in-progress jobs.

Placement shares immutable generations of worker queues, input closures,
residency hints and learned costs. Phase ages are derived from observation
timestamps when read. Transfer and pipeline forecasts run concurrently,
without holding the live worker registry or cost history locks. Pending
allocations queue by compatible platform and address-space requirements;
only available capacity grants bounded forecast work. A separate bounded lane
handles optional recomputation quotes. Workers journal changed reservation IDs
and send sparse progress/credit updates; the scheduler maintains raw phase
and effective occupancy counters, preserving unrelated phase origins. Queue
replies reconcile only explicitly unowned changed jobs. Full heartbeat samples
repair registration and ownership state after reconnect or revision gaps,
and periodically reconcile all assignments. Before
reserving a job, the scheduler rechecks the selected worker's incarnation,
health, platform and current headroom, as well as maintenance and any
recomputation deadline. Source and replica ranking likewise use advisory
snapshots and recheck the selected peer before returning a capability or
destination.

Optional recomputation of a live cache hit retains the verified input
preparation on that hit, for at most the scheduler placement freshness
window (and never longer than the session idle lifetime). A quote is
authenticated to its requester, original hit, exact declaration and output
selection, receipt generation, and predicted worker. A newer quote replaces
the previous one; acceptance consumes it on a distinct admission ticket.
Only an exact replay of that child's reservation is idempotent. Reservation
checks the current receipt and single-flight availability, and assignment
reprices the alternate against current worker and network state. Expired,
superseded, or unavailable quotes leave the original result retrieval intact.

#### Maintenance drain

If `maintenance_drain_file` is configured, creating that file requests a
quiescent maintenance barrier. The scheduler continues existing native work,
including subsequent actions, retention renewals and package/tree delivery,
until all registered native action/admission tickets, build retention groups,
tree offers, admitted native requests, and assigned jobs are gone. It then
atomically fences native RPC admission; new native requests receive HTTP 503,
while worker heartbeats and control-plane status remain available. Removing
the marker releases the fence on the next native request or status query.

Use `sccache --peer cluster-status --client-config PATH --maintenance` or
`sccache --peer node-status --config PATH --maintenance` to inspect the
requested/frozen/ready flags and the resource counts. The authenticated
`GET /api/v1/scheduler/maintenance_status` returns the same state;
`GET /api/v1/scheduler/drain_status` returns `1` only when the fence is ready,
not merely when requested. A broken marker path cannot certify readiness.
Do not infer quiescence from an empty compiler queue: idle build owners can
still need retained results. The fence is a scheduler-side prerequisite,
not a complete rollout transaction: a fleet coordinator must first stop new
top-level build admission at every managed origin while allowing admitted
descendants to finish, and must account for local/worker-only operations.
Without that origin-side admission barrier, new builds can delay quiescence
or encounter a frozen scheduler. A maintenance timeout must defer the update,
not stop active services.

The drain file path must be absolute. The scheduler only checks for its existence; a privileged service manager or deployment tool should create and remove it.

#### [node_token_auth]

The optional `[node_token_auth]` section grants full node enrollment authority.
Omit it when the key-bound node identity policy is sufficient. It supports:
```toml
# OAuth2
[node_token_auth]
type = "mozilla"

node_token_auth = { type = "proxy_token", url = "...", cache_secs = 60 }

# JWT
[node_token_auth]
type = "jwt_validate"
audience = "audience"
issuer = "issuer"
jwks_url = "..."

# Token
[node_token_auth]
type = "token"
token = "preshared token"

# None
[node_token_auth]
type = "DANGEROUSLY_INSECURE"
```


#### [node_identity_auth]

The required `[node_identity_auth]` section can be one of:
```toml
[node_identity_auth]
type = "jwt_hs256"
secret_key = "my secret key"

[node_identity_auth]
type = "token"
token = "preshared token"

[node_identity_auth]
type = "DANGEROUSLY_INSECURE"
```

### server.toml

Use the native worker configuration in [NativeCache.md](NativeCache.md#configuration),
with the cluster identity, public address, scheduler URL and scheduler
authentication specified here. The only supported builder is native.
Archive cache directories, archive sources and extracted-toolchain
cache settings are rejected.

#### [scheduler_auth]

The `[scheduler_auth]` section can be can be one of:
```toml
[scheduler_auth]
type = "jwt_token"
token = "my server's token"

[scheduler_auth]
type = "token"
token = "preshared token"

[scheduler_auth]
type = "DANGEROUSLY_INSECURE"
```


## Building distributed binaries

Use the repository's pinned release workflow or the native fleet build
configuration described in [contrib/codeandsolder/README.md](../contrib/codeandsolder/README.md).
The unified binary supports client and peer subcommands. Compute peers require
Linux and Bubblewrap; the historical standalone archive-builder images are not
supported.

## Managed combined submission and worker node

Linux nodes with both roles run the foreground
`sccache --peer node --config /etc/sccache/node.toml` service. The scheduler
remains independent. Each managed node has one enrolled identity for
submission, execution, CAS and mesh; zero execution cores disables only
execution. The offline migration retains the existing worker key, CAS and
index and retires the former independent submission identity. Co-resident
operations use in-process sender-bound tree ingress, exact-grant CAS reads,
package acquisition and token-authorized job subscriptions and acknowledgement.
Remote peers retain the authenticated network protocol. Local CAS service
is priced independently of network links using verified read and newly staged
write throughput, with a 128 MiB/s prior when no measurement exists. Replayed
uploads do not count as new service.
The primary service reactor drives both listeners, outbound networking and
worker dispatch. Shutdown stops listeners, waits for admitted HTTP operations,
revokes local content admission, and drains worker dispatch and maintenance
before destroying the reactor. Compute-only services (including `sccache --peer server`) use the same
supervisor, reactor, readiness and signal-driven shutdown. Submission-only
daemon processes also share their listener and outbound networking reactor.
Compiler execution and specialized disk and trace executors remain separate
from this asynchronous service pool.

Compose a root-readable node configuration from the deployed role files.
The command validates both roles and preserves their storage paths and keys.
Conflicting trace configurations require an explicit `--traces-from
submission` or `--traces-from worker` selection. Do not write the composed
file into a world-readable location.

The compiler execution policy is configured within the worker portion:

```toml
[worker.native_worker.execution.priority]
nice = 10
batch = true
idle_io = true

[worker.native_worker.execution.compiler_cgroup]
cpu = 10
io = 10
```

Compiler pool threads and their subprocesses inherit the configured scheduling
attributes; the async submission and transport threads remain at normal
priority. The optional compiler cgroup confines subprocesses to a sibling
resource domain using systemd `Delegate=cpu io` and
`DelegateSubgroup=sccache-daemon`. Omit the `io` weight and use
`Delegate=cpu` for CPU-only isolation. On kernels offering both generic
`io.weight` and BFQ's `io.bfq.weight`, the requested relative weight
is set on both; effective I/O enforcement depends on the active block
scheduler or cost model. A requested I/O weight is never silently ignored.
The weights are relative to the daemon subgroup under the shared service,
not identical to the former separate top-level worker slice. The service
fails startup if the requested controllers, weight interfaces or permissions
are missing.
For `Type=notify` units the node sends READY only after the submission
listener is prepared and its worker receives an accepted scheduler report.

For managed worker+submission hosts, follow the
[one-time activation procedure](Releasing.md#combined-node-activation)
instead of starting the node alongside the existing daemons.

## Local scheduler status dashboard

The dashboard opens on Overview. The remaining tabs are Workers, Jobs, CAS,
Cache hits, Cache storage, Topology, Network and Fleet metrics. Only the active tab is rendered, with filters, pagination and topology selection
kept outside its view lifetime. Updates retain keyed table cells and fixed column
widths instead of rebuilding rows. The optional fleet metrics stream disconnects
when leaving its tabs, avoiding inactive query and rendering load. Native SSE
updates invalidate only their affected projections; job updates do not clone
history or cache telemetry. Overview tiles and keyed chart paths update in place.
Percentage charts retain a 0–100% baseline; series colors remain stable as
other series appear or disappear.

### Live network topology

The dashboard's **Topology** view projects authenticated scheduler, worker,
client, and observed upstream identities. Enrolled but idle or revoked
identities remain visible, while candidate routes, verified measured routes,
and active scheduler transfers have distinct evidence states. The selectable
host detail exposes all reported interface addresses, nominal wired capacity,
and total/external RX and TX rates. Directional path rows distinguish encoded
wire service from verified logical peer delivery. Several addresses belonging
to one authenticated member do not create several host nodes. A managed node
uses one authenticated identity across all its services. The graph is a logical directed transport graph, not a physical
traceroute reconstruction.

Host and link upserts/removals share the native revisioned SSE stream with
workers and jobs; reconnect resets reconstruct the complete topology. The
WASM graph has deterministic keyed SVG nodes and edges, so traffic changes
do not recreate the layout. No browser polling or graph-specific HTTP endpoint
is used. The dashboard remains scheduler-local and read-only.

The optional `scheduler-dashboard` feature adds a read-only Axum listener
inside the scheduler process. The UI follows rust-web-fullstack: Leptos 0.8
browser-only WASM rendering, typed JSON HTTP endpoints, scoped Stylance styles and
Server-Sent Events. The native scheduler serves a static generation-bound bootstrap and has no Leptos dependency. All release roles
use the same dashboard-capable executable. The distributed wire protocol is unchanged.

Build the native executable and browser assets independently from the same
revision and join them after both builds complete:

```sh
rustup target add wasm32-unknown-unknown
scripts/install-scheduler-dashboard-tools.sh target/dashboard-tools
scripts/build-scheduler-dashboard.sh release target/dashboard-tools/wasm-bindgen target/dashboard-tools/stylance
cargo build --locked --release --no-default-features --features dist-client,dist-server,direct-metrics,scheduler-dashboard,btls-source-build --bin sccache
scripts/package-scheduler-dashboard.sh target/release/sccache target/scheduler-dashboard/pkg target/sccache
```

The native binary and WASM independently contain the same source identity;
JS and CSS are stamped with it. Packaging validates the entire asset manifest
and attaches the files as a non-loadable ELF section, without another native
link. The installed executable needs no external asset directory. Validate it:

```sh
sccache --peer verify-dashboard
sccache --peer verify-dashboard --manifest
```

Add `--source /path/to/checkout` to validate the source inputs as well.
At startup the scheduler opens its own executing ELF, verifies every embedded
asset and serves an immutable generation under generation-specific URLs.
The worker and client do not load these resources. Configure the listener:

```toml
[dashboard]
bind_address = "127.0.0.1:10604"
# Optional Prometheus-compatible data source, e.g. Liberta:
# metrics_url = "http://127.0.0.1:8428"
# Exact Certifex virtual host for the ingress panels:
# metrics_ingress_host = "sccache.example.org"
```

The dashboard is read-only and loopback-only. Access it locally or through an
SSH port forward. Do not publish it through an unauthenticated reverse proxy.
A configured dashboard fails startup for missing assets, invalid addresses or
invalid metrics URLs. Builds without the feature reject dashboard configuration.

### Live scheduler data

`GET /api/events` supplies the initial full reset followed by ordered deltas. There is no separate snapshot request. Worker and job rows are keyed by
identity; unchanged rows are not retransmitted just to update their age.
Scheduler mutations wake the sampler while a native SSE client is connected,
coalesced to at most ten projections per second. Without viewers only the
two-second periodic sample runs. The dashboard never waits for the scheduler's
jobs, servers or recent-client locks; a contended intermediate observation is
skipped. A failed periodic scheduler observation leaves a gap in its activity
series but does not discard independently sampled CAS/admission telemetry.
History retains up to 900 samples and resets on scheduler restart or a
backward wall-clock step. Stale CAS counters retain their own last-successful
timestamp. Reconnection and broadcast lag both
produce a fresh reset; revision gaps cannot be silently ignored.

The UI includes worker heartbeat age, capacity, errors, reservations and
native phases, job state, input backlog and assignment-time predictions,
CAS logical accounting, garbage collection and directional network estimates, including shared bottleneck and observed
concurrent-capacity groups. CAS/network samples have their own cadence and
are not recomputed in response to scheduler mutations.
All scheduler-owned reservations, including assignment RPCs in flight, are
available through a searchable, paginated table. Native admission headroom is shown directly, once per worker.
The worker label distinguishes CAS execution from storage-only peers based on advertised compiler slots,
not instantaneous CPU load or the compiler's target architecture. Native job rows include the executable basename,
Rust crate name or declared output basename, explicit target when present,
requester identity and total/remaining input bytes and blob counts. The Jobs
tab supports multi-term search, a phase filter, sorting by age, input backlog,
worker or phase, and a declared-input availability bar (not network transfer
progress). Unknown ages and backlog sizes are sorted after known values. The dashboard
does not retain full command lines, environment variables or authorization data.
No thousand-job truncation. Expired workers are excluded without
mutating scheduling state. logical CAS bytes are not physical filesystem usage; measured transport
goodput is not physical link capacity.

### Cache hit statistics

The Cache hits tab includes native scheduler admissions independently of the
fleet metrics backend. Counts are available since scheduler start and for
observed rolling one-, five- and fifteen-minute windows. One- and five-minute
native hit-rate histories are charted directly from the scheduler samples. The admission hit rate is
hits divided by hits plus reuse-mode compile admissions. Forced refreshes,
in-flight requests, missing-input responses, busy responses and errors are
reported separately rather than counted as cache misses. Admissions are not
completed compilations or guarantees of successful result delivery.
An idle denominator or unavailable window is displayed as unavailable.

Fleet metrics separately report completed client cache outcomes over the selected
range and rolling windows, broken down by client and compiler/language, plus
legacy tier operations, bypasses and errors. The two sources are not summed.
Counter increases account for restarts; absent samples remain absent.

### Fleet history

If configured, Liberta supplies the existing Grafana dashboard plus cache-tier analytics (50 query
panels total: 20 cache-result, 10 cache-storage and 20 fleet panels).
Only the selected category is queried and transmitted; the category is part
of the shared metrics-feed key. Select an exact client or all clients and a range from 15 minutes
to seven days. Requests use fixed server-side PromQL templates; user labels
are escaped as literal regular expressions. Linux host-wide panels include monitored Linux hosts rather than claiming all
are workers. Ingress panels require an explicit Certifex virtual host. Range-dependent resolution is 5–1800 seconds;
rates span at least five minutes.

`GET /api/metrics/events` has one shared producer for each selected view.
At most eight active distinct views and four concurrent queries globally
bound backend load. Inactive views stop querying. Normal queries refresh the trailing five minutes or four buckets, whichever
is longer; a full reconciliation runs every ten minutes or four buckets,
whichever is longer. Failed panels retain previous samples inside the range
and retry a full range at the next grid. Rolling changes and corrections are
delivered as point-level patches. Stat, time-series, distribution gauge and
version table presentation are preserved. Both streams expose errors and resynchronize
after connection loss. Native telemetry works independently of Liberta.
Liberta's existing retention and data producers are unchanged.

### Native service and CAS pressure

The dashboard reports ticket populations (including unobserved/contended tickets),
upload slots, manifest-cache usage and result-recovery queue occupancy. Session
telemetry never renews leases or takes service slots. A contended session or
resource is explicitly unavailable in that sample; observations do not wait
behind long-running I/O or trigger eviction. The CAS view shows physical free
space separately from allocated resident bytes, staging reservations and
allocated budget watermarks. Logical content lengths are diagnostic only. Headroom estimates exclude prospective
reclamation and are advisory, not admission guarantees.

### Cache analytics

The scheduler and each native worker run a separate five-minute sampler.
The scheduler GUI reports the distribution of distinct live CAS blobs by size,
last root touch and cumulative root touches. Shared content is counted once in
storage; touches are attributed to each distinct referencing action or tree.
Publications are touches, so the curve is not a request-hit rate. Unknown
usage is distinct from zero. Cumulative reuse percentiles give bucket bounds
rather than pretending to know the ordering within a bucket.

Logical/reference, stored-file and allocated-block sizes are distinct.
Measured ratios use measured bytes only; allocated blocks do not establish
exclusive space consumption on ZFS (snapshots, clones and compression).
Eviction distributions use root reuse utility divided by independently
reclaimable bytes; pinned and shared content cannot be reclaimed by a single
root. The read-only scan is best effort for concurrent filesystem changes and
does not invoke eviction. Per-worker summaries accompany existing heartbeats;
do not sum replicated host content to infer cluster-wide uniqueness.

Daemon statistics use one ingestion path for local compile outcomes and
private executor deltas. CLI `--zero-stats` and executor drain reset only the
current snapshot; direct metrics retain monotonic process-lifetime counters.
Counters and accumulated durations saturate at their representation limits.
Compiler rejection and crate-type details are classified into finite labels;
the optional diagnostic log retains the original invocation detail. Unknown
language labels collapse to `other`. The first 128 canonical peer identities
are retained for the daemon lifetime; subsequent identities and invalid peer
labels aggregate into `other`, including across CLI resets. All counts
remain represented up to saturation. Inconsistent executor label totals are
rejected before mutation. Scheduler status is refreshed at the metrics
heartbeat; a disconnected status clears capacity gauges and fleet maximum
panels select connected clients only. If a process stops emitting entirely,
the metrics backend's usual stale-series handling applies.

The existing direct metrics publisher also samples physical Tokio reactors at
the configured interval (normally 2.5 seconds), including a lazily initialized
shared HTTP I/O reactor only once it exists. `sccache_tokio_workers`,
`sccache_tokio_alive_tasks`, `sccache_tokio_global_queue_depth`, and
`sccache_tokio_worker_busy_seconds_total` have a fixed `runtime` role label.
The busy counter sums worker busy time, so `rate(...[1m]) / workers` estimates
reactor utilization rather than process CPU utilization. Global queue depth is
only Tokio's injection queue, not its local worker queues or blocking pool.
Alive tasks may be parked; they are not all runnable. A combined submission /
worker node registers its physical reactor once as `node`; separate scheduler
control and native cache reactors have distinct roles. Scheduler and
worker-only processes use the same opt-in metrics settings as submission.

`sccache_admission_permits{service,class,state}` reports capacity and
occupied permits in each of the four independent HTTP listener lanes and in
the shared submission executor and preparation lanes. Admission occupancy
is not a Tokio queue; HTTP lanes reject new admission at capacity while
submission lanes wait for a permit.
When the shared CAS codec is configured, `sccache_codec_frame_credits{state}`
reports capacity and occupancy of the real read-ahead / processing / delivery
window, `sccache_codec_dispatcher_frames` reports currently admitted dispatcher
frames (including in-flight work), and
`sccache_codec_read_ahead_limit_frames` reports the per-stream window limit.
No sampling occurs on request hot paths, no per-job labels are introduced,
and reactor sizes and admission limits are unchanged by this telemetry.

With direct metrics enabled, the client samples each legacy cache tier every
five minutes independently of compilation. Disk reports indexed serialized
objects and LRU modification times; persistent hit frequency is not available.
Managed S3 reports serialized object sizes, metadata age, decayed milli-hit heat,
and the age adjusted by eviction policy. One shared lease limits namespace
scans to a 30-minute cadence; a failed refresh retains the prior timestamped
report. Its two internal analytics metadata objects are excluded from pruning.
The fleet metrics UI exposes capacity for all clients, and bounded histogram
and percentile panels for the selected client. Shared remote tiers can repeat
across clients. Managed-heat percentiles are heat proxies, not observed hits.

### Portable release package

The release publishes a single `sccache-linux-x86_64-v2` ELF together with
`build.txt` and `SHA256SUMS`. It supports client, worker, scheduler and native
administration roles, including the verified embedded dashboard generation.
A host-native build tunes that same feature set to the local CPU. The updater
checks the embedded generation before activation; no dashboard sidecar or
asset-selection symlink is required. Rollout epoch 20 removes the old
`dashboard.assets` setting through an explicit configuration migration;
wire protocol and persistent CAS epoch are unchanged by this packaging change.

Receipt ownership subscriptions acknowledge registration on the exact authenticated
mesh connection, retain observers until the owning open RPC ends, and replay
ordered bounded release batches until exact removals arrive. The worker's
coalesced membership journal is bounded independently of disconnection time;
overflow resubscribes from its authoritative live membership.
