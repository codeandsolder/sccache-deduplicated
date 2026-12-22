# Resident managed build runtime

The runtime is an immutable local OCI image, shared by build sessions on a
host. There is no permanently running container, second sccache daemon or
compiler cache. Only one small container is launched for a whole build, not
for each compiler invocation. The host's existing shared daemon joins the
authenticated caller's mount and PID namespaces. Its native CAS, compiler
identity, worker scheduling and result delivery are unchanged.

Use one system image per architecture and stable non-Rust toolchain
generation. Rust releases and components are acquired separately through
the shared CAS, with a lease covering native planning and execution. There is
no embedded Rustup installation or per-Rust-release OCI image.

## Build and distribute

The base starts with a pinned Debian 13 bootstrap, then installs the
selected stable upstream toolchains using the signed December 2026
archive snapshots in `stable.sources` and `stable.preferences`.
The base includes GCC 16.2.0, LLVM/Clang/LLD/libc++ 23.1.7, binutils 2.47,
glibc 2.44, and the matching GCC runtime and standard library.
The full dependency closure, including common tools, is selected from
these fixed snapshots and checked against the committed
`stable-packages.amd64.lock`. The image contains both the base lock and its
complete installed package inventory. Change the bootstrap, snapshots and
version preferences deliberately for upgrades, run `resolve-generation-lock`
once on the provisioning host, review the complete lock diff, then build
and distribute the exact new image. Renovate must not independently advance
the bootstrap. Derived runtime
profiles use those same snapshots and cannot change any installed base
package; they can only add dependencies.

```sh
contrib/codeandsolder/runtime/build-image local/sccache-runtime:stable
```

To provision explicitly qualified compiler-free C probe contexts, build the
`compiler-probe-parser` tool using the ordinary managed compiler cache,
then add profiles to the exact completed runtime image:

```sh
contrib/codeandsolder/runtime/add-probe-profiles \
    "local/sccache-runtime:$channel" \
    /path/to/managed/compiler-probe-parser \
    contrib/codeandsolder/runtime/probe-contexts.json \
    "local/sccache-runtime:$channel-probes"
```

The capture executes compiler metadata queries only, once for each listed
option context; it does not compile capability test programs. The output
image is separately content-addressed. Only explicit quiet C requests that
match an installed profile can receive static objects; other requests use
the existing native compiler cache.

Copy the exact image to other hosts using an authenticated registry or
`docker image save --platform linux/amd64` and `docker image load`.
Compare the resulting full platform image ID before using it. Do not use
floating tags to launch builds. Every project uses the same system image.

On each host (administrator):

```sh
install -m 0755 contrib/codeandsolder/runtime/run /usr/local/bin/sccache-runtime
docker image inspect --format '{{.Id}}' local/sccache-runtime:stable \
    > /etc/sccache/runtime-image
chmod 0644 /etc/sccache/runtime-image
```

The runner accepts an explicit `--image sha256:...` as the first option
for testing a different local image. A missing configured base is recovered automatically from the existing
profile authority, as are missing approved derived images. This initial implementation is for Linux rootful Docker and the
existing shared Unix-socket daemon. A remapped user namespace is not
supported.

## Interrupted private scratch

The launcher pins its new private session directory for the lifetime of the
host process tree. A detached process sleeps on that inode lock. Normal exit
still removes the session in the foreground: the waiter sees the original
directory is gone and exits. No directory walk, process census, Docker query
or cleanup timer is added to compiler requests or cache hits.

If the launcher and attempt process groups are killed, the last inherited
lock closes. Only then can that session's waiter inspect its pinned root.
It retains a submitted attempt without an authoritative container ID, an
unavailable or changed engine, a live container, destination evidence, an active
owner/descendant lock, another visible open-file holder or any nested mount.
It never kills a container or detaches a mount. Reclamation uses a private
mount namespace on the original scratch filesystem; lack of namespace or
`lsof` support means retain rather than guess. The host checks see the
owning user's processes and the managed engine, not arbitrary privileged
processes in unrelated namespaces. An incomplete destination is never
published or deleted by recovery.

A reboot or whole-cgroup kill can take the waiter with it. For one
**explicitly identified** versioned session at least 24 hours old, use the
same user and `TMPDIR` as its creator:

```sh
sccache-runtime --check-session sccache-runtime.ABCD1234
sccache-runtime --recover-session sccache-runtime.ABCD1234
```

The first command is read-only. Only the second removes a qualifying root;
both fail closed on ambiguous state. A legacy directory without the owner
marker is ineligible. There is intentionally no glob, global sweep or cache
purge. For a live container the automatic waiter waits at most 30 seconds;
after a stop it allows up to two more seconds for auto-removal. A retained
session can be inspected later by exact name.

## Run

From the repository to build:

```sh
sccache-runtime --host-toolchain -- native-rust build --locked
sccache-runtime --host-toolchain -- native-rust test --locked
sccache-runtime -- sccache /usr/bin/clang -c source.c -o source.o
```

The native Rust frontend is the managed Rust entrypoint:

```sh
sccache-runtime --host-toolchain --leased-intermediates -- native-rust build --locked
sccache-runtime --host-toolchain --leased-intermediates -- native-rust test --locked
```

This mode resolves the dependency and action graph without launching Cargo,
uses worker-owned verified registry source leases, and sends compiler
actions through the managed executor. Its host-side runtime-package
discovery uses the same native resolver and writes a private, versioned
resolution directory. Its topology marker is published only after the
preflight has captured the graph. The same private session retains fetched
Git object databases and binds the directory read-only into the runtime.
Execution reprojects checksum-verified registry sources and pinned Git
checkouts into its own lease, without refetching objects already captured
by preflight. Recursive submodule gitlinks use the same pinned object
provider and retain their original resolved repository origins. Imported
Git objects are also copied into the handoff so execution does not rely
on the import cache remaining present. This directory is deleted with
the runtime session, not a second persistent package cache. It reuses the resolved unit graph
only when the lockfile, compiler cfg, dependency semantics and mutable
workspace observations still match. No global Cargo package-cache lock
is required. No stock Cargo launcher participates in runtime discovery or execution.
The runtime explicitly selects the native primary lease, so generated inputs
and observable `OUT_DIR` use a stable absolute path in its private `/tmp`.
Independent nested native invocations still allocate unique leases.

Use `--offline` to remove container networking (the host daemon still
has its normal authenticated scheduler connection). `--report-actions`
emits the existing verified native action reports for diagnostics.
`--bind DIR` repeats for additional workspace directories or path
dependencies, at their original absolute paths. The working repository
and existing Cargo home are bound at their original paths; the root
filesystem is read-only. Protected system/toolchain paths cannot be
shadowed with writable project binds. The host's installed managed client,
wrappers and daemon socket directory are mounted read-only. No host
compiler libraries are imported. The process uses the caller's real
UID/GID, supplementary groups and umask; a minimal per-session NSS account
mapping supports FUSE. Temporary session scratch resides on the host's
existing temporary filesystem and is reclaimed on exit.

`--leased-intermediates` supplies the FUSE device and SYS_ADMIN capability
bounding set for the image's setuid fusermount3 helper. It also selects the
namespace-capable Docker policy (`seccomp=unconfined` and
`systempaths=unconfined`), allowing real native workers to create their own
user/PID/mount namespaces, pivot_root and fresh procfs. The native Rust
frontend selects the same policy automatically. The managed build still
runs as the caller UID in a read-only image, with no Docker socket. This
policy is for trusted managed builds only; ordinary sessions without leased
intermediates retain Docker's default restrictions.
The exclusive primary native frontend keeps its intermediate and final
execution coordinates stable within an independently owned private /tmp.
Nested native invocations use separate leases and resolve their own target
selection. A compiler-internal inherited target root is not a public
publication directory. Compile-only builds publish durable final artifacts;
run and executing test commands retain private runtime inputs until the
last descendant exits. Use an explicit destination bundle for execution
outside the lease that needs retained generated data or dynamic libraries.
Concurrent runtimes own separate physical mounts and do not share
intermediate trees. Do not concurrently mutate an explicitly exported
target while another process consumes its artifacts.

The rootful build runtime is intended for trusted build work, not as a
security boundary for untrusted code. It does not expose the Docker socket
inside the container.

The managed Rust frontend uses the common runtime by default, mounting
the original installed Rustup toolchain read-only. Native system packages
and the compiler execution environment are supplied by the immutable
image. CUDA, unusual cross-compilers and arbitrary host-only toolchains
are not silently injected; additional system packages belong in an immutable package profile, not
in the common base or host library mounts.

The checked-in `toolchains/cuda-13.5.1-compiler.packages` and
`toolchains/cuda-13.5.1-sdk.packages` select the CUDA 13.5 Update 1 compiler
closure or development SDK respectively, using exact NVIDIA archive SHA-256
identities. Include the relevant manifest lines in the project's
`.sccache-runtime-packages` (the SDK already includes the compiler closure).
Resolve the profile on the authority, not separately on workers:

```sh
contrib/codeandsolder/runtime/sccache-runtime-profile provision \
    sha256:BASE_IMAGE_ID /etc/sccache/runtime-profiles \
    contrib/codeandsolder/runtime/toolchains/cuda-13.5.1-compiler.packages
```

Use the selected installation's driver, e.g.
`/usr/local/cuda/bin/nvcc`. Toolchain identity comes from the immutable
profile and package metadata, not a per-invocation compiler version query.

## Native worker integration tests

The leased-intermediate runtime supports nested worker namespaces. Run the
actual integration test normally through the managed Rust frontend:

```sh
cargo test --locked -p sccache --no-default-features --features dist-tests,btls-source-build \
    --test native_dist -- native_action_result_contracts --ignored --exact
```

This runs compilation and the fixture's isolated scheduler, worker and CAS
inside the same immutable runtime. No host namespace-policy change or
compiler-daemon replacement is required. Do not use the outer container as
an isolation boundary for untrusted code; native workers still enforce their
own Bubblewrap execution contract. Hosts must support unprivileged user
namespaces and the installed FUSE helper. The runtime requires a Docker
engine supporting both security options; a launch failure must not silently
fall back to an incompatible policy.

## Acceptance

Run the exact image from the same absent output directory on two hosts:

```sh
contrib/codeandsolder/runtime/test-runtime sha256:FULL_IMAGE_ID /home/jan/benchmarks/runtime-acceptance
```

The test uses the real managed daemon, compiles C, C++ and a Rust library,
records exact native action reports and artifact SHA256s, and exercises
a leased native graph with a proc macro, C build script, linked debug and release
binaries, unit test and Clippy. The image build and fleet preparation both
run `verify-image` on the exact resident digest to exercise the dependency
tracer as an unprivileged user without host library mounts. A successful
image inspection alone is not an acceptance test. CI builds the base recipe
and verifies this contract. For fleet promotion, run the real managed
acceptance on the candidate digest before updating runtime-image; after
import, verify the digest and tracer contract on each receiving host. The second host must report matching keys and hits for the three
plain compiler actions, and matching artifact hashes. Build outputs are
removed after the test; sources, reports and logs are retained. The CLI
regression `test-run` does not require Docker or managed services.

## Default managed Cargo execution

Install the runtime runner, its immutable image ID and the managed
`cargo-wrapper` on each build-submitting host. Every top-level managed
Cargo invocation uses this runtime, with the original Rustup selection.
Nested Cargo invocations recognize the mounted runtime marker and use
the existing lease launcher directly. A missing runtime is a provisioning
error, not a reason to fall back to host-native compilation.

The build data mounts cover the caller's home and the managed CI tree
`/srv/ci`, preserving campaign Rustup aliases, sibling worktrees, path
dependencies and external Cargo targets in those trees. Additional
data roots can be explicitly bound when using the runtime runner.
The selected Rustup home is read-only. The image's system PATH precedes
project and CI helper directories; host system libraries are not imported.


## Project-native package provisioning

Declare concrete Debian binary package names in `.sccache-runtime-packages`
at the repository root (or standalone project directory outside Git), one
name per line. Comments and whitespace are ignored and order/duplicates do
not change the request identity. For example:

```text
# PDF rasterization and test commands
poppler-utils
ripgrep
```

The managed Rust frontend selects the repository containing an explicit
`--manifest-path` or the current project directory. A non-Rust command can
select its declaration with `--project-dir DIR`.

The native resolver and planner select the active package closure, including
path and Git dependencies, build dependencies and selected test dependencies.
Runtime package discovery reads that graph without running build scripts.
Only active packages contribute declarations; the same resolution snapshot
and locked/offline/frozen policy govern execution. A non-Rust command uses
the explicit project declaration.

A package can also declare native dependencies directly in Cargo.toml:

```toml
[package.metadata.sccache-runtime]
packages = ["libfontconfig-dev"]
```

Repository-level declarations apply when any crate from that repository
is active; package-level declarations apply only when that crate is
active. Reviewed third-party mappings cover packages that cannot publish
our metadata (initially yeslogic-fontconfig-sys 6.x, including dlopen).
The canonical union rejects conflicting pinned package declarations.

Caller-selected tools, such as a cross-target runner, need not be package
dependencies. Declare immutable runtime requirements and the runner in
the project's ordinary `.cargo/config.toml`:

```toml
[sccache-runtime]
packages = ["qemu-user"]

[target.aarch64-unknown-linux-musl]
runner = ["/usr/bin/qemu-aarch64"]
```

Use the toolchain/linker appropriate for the target. The native frontend
executes the configured runner with the actual invocation-owned executable,
original arguments and package working directory. Host system libraries
are not imported; declare the package providing the runner or bind a project
executable with its runtime dependencies declared.

Nested native builds may use any subset of the enclosing immutable
request. A missing package is reported explicitly, rather than installing
packages during a build or silently using host libraries. Missing/empty
declarations use the shared base. Nonempty requests select a verified
resident image or synchronously request it through the socket-activated
profile broker. The broker resolves the exact package closure before the
container starts. No running build mutates its runtime.

Each canonical request is identified by SHA-256, independently of repository
name and checkout path. The catalog layout is
`/etc/sccache/runtime-profiles/<base-image-id-without-sha256-prefix>/<request-digest>`;
each regular file contains one full immutable image ID. Equal package sets
share one image; all profiles share OCI base layers. The base ID is part of
the lookup, so a new base cannot silently inherit a profile resolved for an
old base. The runner checks the actual local image ID and request/base labels.
An explicit `--image` is a test override, but still must match a nonempty
project declaration. The native compiler action identity remains based on
actual compiler, toolchain, library and input bytes, not the profile ID.

The authoritative host resolves a package set once, using the base's signed
repositories and digest-pinned external archives where declared. A per-key
lock deduplicates concurrent resolution without serializing unrelated sets.
Existing mappings are verified rather than resolved again. On a client miss
the broker requests the authoritative image ID over authenticated SSH, then
imports the exact image if not already resident, verifies ancestry and labels,
and atomically registers it. Client-side per-key locks deduplicate imports.
Already resident profiles work offline, even if the authority is down.
There is no independent client-side package resolution or host fallback.

Administrators install the broker socket/service, profile helper, reviewed
Dockerfile and runtime launcher together. The root-owned
`/etc/sccache/runtime-profile-authority` contains `local` on exactly one
authoritative host and `ssh` on other clients. Client
`/etc/sccache/runtime-profile-ssh.conf` configures the fixed host alias
`sccache-runtime-authority`, using a dedicated key and pinned known-hosts
file. The corresponding authorized key is restricted to the forced command
`/usr/local/libexec/sccache-runtime-profile-service ssh` with forwarding,
PTY, agent forwarding and user RC disabled. Do not configure unrestricted
root SSH for the broker. The authority accepts only `resolve` and `export`
operations on the configured base digest and a bounded manifest via stdin.

The immutable image itself is the resolved lock. No base package removal,
downgrade or upgrade is permitted in a derived profile. The complete
installed inventory is recorded in `packages.txt`. A new base or explicit coordinated
catalog rotation is required to re-resolve an existing set. The current
transport streams a zstd-compressed Docker image archive, not a local
rebuild; Docker deduplicates shared layers on disk.

For initial host installation, run the reviewed `install-profile-broker`
as root after setting the authority and restricted SSH configuration. It
installs the broker before switching the launcher and does not restart the
compiler daemon. Subsequent project builds require no privileged commands.

For prewarming, administrators may run `sccache-runtime-profile provision`
on the authority, never on a client. Normal Cargo invocations require no
per-project provisioning commands.

Registration verifies actual image ancestry and both labels, atomically
creates a new catalog record, and refuses to replace an existing record with
a different image. Repeated registration of the same image is idempotent.
Catalog directories are administrator-managed and readable by build users.
The coordinated release transaction stages, installs and rolls back
the runner, profile helper, broker and Dockerfile together. This needs neither a daemon restart
nor another compiler cache. Site-specific tools unavailable in the distribution may be supplied as a
reviewed Debian package with its exact digest and HTTPS download URL:

```text
codeandsolder-ngspice47 sha256:d8673acd463eb147370d53f78612526adb5d77e2991c4492115997928c24e31d https://github.com/codeandsolder/ngspice/releases/download/ci-ngspice47-debian13-x86_64-r1/codeandsolder-ngspice47_47-1_amd64.deb
```

For a target sysroot whose ordinary cross packages lag the stable native
release, a pinned foreign Debian package may declare a conversion:

```text
libc6-arm64-cross sha256:ARCHIVE_SHA256 https://example.invalid/libc6_arm64.deb cross:arm64
```

The requested package name must equal the source package name followed by
the declared architecture and `-cross`. The source archive digest, URL,
and conversion architecture all participate in the profile request key.
Provisioning checks the source package metadata, converts it with the
base snapshot's pinned `dpkg-cross` in a disposable build stage, verifies
the converted name, architecture and version, and installs the resulting
cross package alongside its dependency closure. Foreign native packages
and the converter are not installed into the final runtime. Use the
complete target-specific manifests under `toolchains/` rather than mixing
unrelated target sysroots into the common base. The converted packages
are build sysroots, not complete target runtime filesystems: native
package helper executables and runtime-only modules may be omitted by
the Debian cross converter.

Qualify a provisioned cross profile with
`verify-cross-profile IMAGE_ID TARGET_TRIPLET`. It validates the exact
base and installed inventory, target library ELF architecture and ABI,
compiler version, target headers, and GCC/Clang sysroot selection.
This checks provisioning without executing a target program. Managed
cross compilation and cache reuse are separate end-to-end acceptance.
The converted manifest syntax is for the immutable runtime provisioner,
not direct APT installation on a hosted runner.

The full declaration (name, digest, URL, optional conversion) enters the request identity. Reject
multiple different declarations of one name. The provisioner fetches the
archive over HTTPS and verifies SHA-256; the image build independently
verifies the digest, package name and installed version, then resolves the
archive and all ordinary packages together with APT. The archive is mounted
only during image construction and not copied into a permanent image layer.
Managed builds still select only the approved image, never fetch or install
packages themselves. Hosted native CI may install the same digest-pinned
archive in its disposable runner. This does not import host `/usr` or require
repository-specific installation scripts in managed builds.

Use `test-profile` and `test-profile-service` for Docker-free catalog, concurrency, socket and import regression. For real
acceptance, run the declared tools in the immutable profile with
`--offline`, then run normal managed Cargo tests on each host using the
registered profile.

The native-primary and native-execution scripts qualify stable generated paths, nested builds, configured runners and isolated execution ownership:

```sh
contrib/codeandsolder/runtime/test-native-execution sha256:FULL_IMAGE_ID /home/jan/benchmarks/runtime-native-execution
contrib/codeandsolder/runtime/test-native-fix sha256:FULL_IMAGE_ID /home/jan/benchmarks/runtime-native-fix
contrib/codeandsolder/runtime/test-native-primary sha256:FULL_IMAGE_ID /home/jan/benchmarks/runtime-native-primary
```

The native-primary acceptance verifies all compiler and linker actions hit
on repeated and relocated generated-source builds, concurrent sessions
remain isolated, and equal-size source/build-script input changes with
restored timestamps still produce the new result.

For source-fixing commands, dependency discovery projects Cargo's fix intent
onto a read-only check graph; the actual fix proxy remains responsible for
applying suggestions. Its primary-unit compiler calls use the managed
workspace wrapper, and nested wrappers collapse to one managed action.
The real-runtime fix acceptance checks source edits and primary-unit action
receipts for both Rust and Clippy.

### Explicit destination-host execution

Ordinary managed native Rust runs and tests execute in the immutable image with
private device and temporary-file namespaces. Use this mode for software
validation. A host GPU, accelerator, serial device or other native runtime
dependency is not implicitly made available to compilation.

For hardware-dependent execution, explicitly retain one build in a new,
caller-owned directory outside the runtime's private `/tmp`:

```sh
cargo --destination-artifacts "$HOME/build/my-project-native" build --locked --example gpu_probe
sccache --native-destination-list "$HOME/build/my-project-native"
sccache --native-destination-exec "$HOME/build/my-project-native" 0     --require-device /dev/dri/renderD128 -- output.png
```

For integration tests, use `cargo --destination-artifacts DIR test --locked
--test gpu_smoke --no-run`, list the artifacts, select the test harness index,
and pass libtest arguments after the runner's `--` separator. Native
execution inherits the destination host's environment, system libraries and
devices. The runner reports the required device's kernel identity and checks
access; an application which can select a software adapter must still assert
its actual selected adapter. Use `--host` explicitly when no specific device
is required. The default working directory is the selected package directory; `--cwd DIR` overrides
it. The selected executable replaces the runner process, preserving its
arguments, streams, signals and exit status.

The destination directory deliberately retains the native build and
target trees, including generated data and executables referenced through
absolute `OUT_DIR` and `CARGO_BIN_EXE_*` paths. It does not import host system
libraries or devices into the managed build. The manifest identifies the
runtime image/profile, selected Rust toolchain, executable artifacts, and
BLAKE3 content identities of retained executables, dynamic libraries and
generated output data. Changing identified files or moving the directory
invalidates execution. Do not treat caller-supplied host files or system
libraries as immutable build outputs. Delete the explicitly owned directory
when it is no longer needed. Failed or restarted builds do not publish partial
bundles; ordinary native builds retain the existing leased-intermediate behavior.

Real acceptance on a GPU host and a host without render devices:

```sh
contrib/codeandsolder/runtime/test-destination sha256:FULL_IMAGE_ID /home/jan/build/destination-gpu-acceptance /dev/dri/renderD128 RENOIR
contrib/codeandsolder/runtime/test-destination sha256:FULL_IMAGE_ID /home/jan/build/destination-software-acceptance
```

The acceptance fixture removes its build trees and keeps only evidence logs.
