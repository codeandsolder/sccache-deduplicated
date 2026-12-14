use crate::compiler::ColorMode;
use crate::server::{DistInfo, ServerInfo, ServerStats};
use serde::{Deserialize, Serialize};
use std::ffi::OsString;

/// A client request.
#[derive(Serialize, Deserialize, Debug)]
pub enum Request {
    /// Zero the server's statistics.
    ZeroStats,
    /// Get server statistics.
    GetStats,
    /// Get dist status.
    DistStatus,
    /// Shut the server down gracefully.
    Shutdown,
    /// Execute a compile or fetch a cached compilation result.
    Compile(Compile),

    // --- Namespace RPCs (client-side mode) ---
    /// One-shot handshake: client requests execution policy from the daemon.
    NamespaceHandshake,
    /// Transfer an opaque blob without sharing filesystem paths.
    Transfer(TransferRequest),
    /// Merge per-invocation stats into the daemon's running totals.
    RecordStats(Box<ServerStats>),
    /// List active daemon-owned compile requests without accessing cache storage.
    ActiveCompiles,
    /// Request cancellation of one active daemon-owned compile.
    CancelCompile(String),
    /// Open a dedicated observation connection for a caller-owned compile.
    ObserveCompile(CompileIdentity),
    /// Report caller-monotonic phase ages on that connection.
    ObservePhase(Box<crate::server::activity::CompileActivity>),
    /// A chunk of the currently requested compiler stdin.
    CompileStdinChunk(CompileStdinChunk),
    /// End of the currently requested compiler stdin stream.
    CompileStdinEnd,
    /// Final caller-owned observation, including bounded terminal evidence.
    ObserveFinished(
        Box<crate::server::activity::CompileActivity>,
        crate::server::activity::TerminalEvidence,
    ),
    /// Execute a declared command using the authenticated caller's filesystem.
    DeclaredAction(DeclaredAction),
    /// First request on a dedicated authenticated Unix compiler memo channel.
    /// The ordinary framing ends after the readiness response.
    CompilerMemo { namespace_protocol: u32 },
    /// One-shot authenticated Unix descriptor retrieval.
    RetainedDescriptor(TransferRequest),
}

/// A server response.
#[derive(Serialize, Deserialize, Debug)]
pub enum Response {
    /// Response for `Request::Compile`.
    Compile(CompileResponse),
    /// Response for `Request::ZeroStats`.
    ZeroStats,
    /// Response for `Request::GetStats`, containing server statistics.
    Stats(Box<ServerInfo>),
    /// Response for `Request::DistStatus`, containing client info.
    DistStatus(DistInfo),
    /// Response for `Request::Shutdown`, containing server statistics.
    ShuttingDown(Box<ServerInfo>),
    /// Second response for `Request::Compile`, containing the results of the compilation.
    CompileFinished(CompileFinished),

    // --- Namespace RPC responses (client-side mode) ---
    /// Response for `Request::NamespaceHandshake`.
    NamespaceHandshake(NamespaceHandshakeInfo),
    /// Response for a namespace-safe transfer request.
    Transfer(Result<TransferReply, String>),
    /// Response for `Request::RecordStats`.
    RecordStats,
    /// Liveness notification, carrying the actual phase and age.
    CompileProgress(Box<crate::server::activity::CompileActivity>),
    /// Terminal failure; no automatic duplicate compilation is permitted.
    CompileAborted,
    /// Active daemon-owned compiler requests.
    ActiveCompiles(Vec<crate::server::activity::CompileActivity>),
    CompileCancellationRequested(bool),
    /// Liveness for a pending non-compile RPC.
    Heartbeat,
    /// The connection-owned operation was abandoned; the session is invalid.
    RequestAborted(String),
    /// The daemon registered a caller-owned compile with this ID.
    CompileObserved(String),
    ObservationAccepted,
    /// The compiler input chunk was received.
    CompileStdinAck,
    /// A bounded portion of a compiler result or an abort diagnostic.
    CompileOutput(CompileOutputChunk),
    /// An ordinary daemon supports caller-owned native action preparation.
    DeclaredActionClient,
    CompilerMemoReady,
    CompilerMemoUnavailable,
}

/// Maximum application payload in a transfer frame. The framing envelope
/// stays well below the default 8 MiB IPC frame limit.
pub const TRANSFER_CHUNK_BYTES: usize = 1024 * 1024;
pub const NAMESPACE_PROTOCOL_VERSION: u32 = 53;
/// Bound authorization work and metadata per local IPC frame.
#[cfg(all(feature = "dist-client", target_os = "linux"))]
pub const MAX_INTERMEDIATE_AUTHORIZATION_BLOBS: usize = 256;

/// A compiler source chunk. Never include the source contents in RPC logs.
#[derive(Serialize, Deserialize)]
pub struct CompileStdinChunk(#[serde(with = "serde_bytes")] pub Vec<u8>);

impl std::fmt::Debug for CompileStdinChunk {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_tuple("CompileStdinChunk")
            .field(&self.0.len())
            .finish()
    }
}

mod owned_bytes {
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(
        bytes: &bytes::Bytes,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        serializer.serialize_bytes(bytes)
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<bytes::Bytes, D::Error> {
        serde_bytes::ByteBuf::deserialize(deserializer).map(|bytes| bytes.into_vec().into())
    }
}

#[derive(Serialize, Deserialize)]
pub enum TransferRequest {
    // Native action stream: only a connection that completed the native
    // handshake can start one. No scheduler tickets or credentials cross IPC.
    NativeStart,
    NativeRead,
    NativeWrite(#[serde(with = "owned_bytes")] bytes::Bytes),
    NativeEnd,
    IntermediateOpen,
    IntermediateAuthorize {
        session: crate::build_runtime::wire::Ticket,
        blobs: Vec<crate::build_runtime::BlobRef>,
    },
    IntermediateRead {
        session: crate::build_runtime::wire::Ticket,
        blob: crate::build_runtime::BlobRef,
    },
    IntermediateChunk,
    IntermediatePackage {
        session: crate::build_runtime::wire::Ticket,
        identity: crate::build_runtime::PackageIdentity,
        upstream: String,
        path: String,
        offline: bool,
    },
    Abort,
    IntermediatePackageReceipt {
        session: crate::build_runtime::wire::Ticket,
        receipt: crate::build_runtime::PackageReceipt,
    },
    IntermediateProjectArchives {
        session: crate::build_runtime::wire::Ticket,
        originals: Vec<crate::build_runtime::BlobRef>,
    },
    #[cfg(all(target_os = "linux", feature = "dist-client"))]
    RustToolchain {
        request: crate::rust_toolchain::ReleaseRequest,
        offline: bool,
    },
}

#[derive(Serialize, Deserialize)]
pub enum TransferReply {
    ReadStarted(Option<u64>),
    Chunk(#[serde(with = "owned_bytes")] bytes::Bytes),
    Ack,
    IntermediateOpened(crate::build_runtime::wire::Ticket),
    IntermediateProjected(Vec<crate::build_runtime::OwnerProjection>),
    #[cfg(all(target_os = "linux", feature = "dist-client"))]
    RustToolchainRoot(std::path::PathBuf),
}

impl TransferRequest {
    pub(crate) const fn is_intermediate(&self) -> bool {
        #[cfg(all(target_os = "linux", feature = "dist-client"))]
        if matches!(self, Self::RustToolchain { .. }) {
            return true;
        }
        matches!(
            self,
            Self::IntermediateOpen
                | Self::IntermediateAuthorize { .. }
                | Self::IntermediateRead { .. }
                | Self::IntermediateChunk
                | Self::IntermediatePackage { .. }
                | Self::IntermediatePackageReceipt { .. }
                | Self::IntermediateProjectArchives { .. }
        )
    }
}

// Transfer frames can carry complete object data; don't dump payload bytes
// or metadata such as filenames into diagnostics.
impl std::fmt::Debug for TransferRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let name = match self {
            Self::NativeStart => "NativeStart",
            Self::NativeRead => "NativeRead",
            Self::NativeWrite(_) => "NativeWrite",
            Self::NativeEnd => "NativeEnd",
            Self::IntermediateOpen => "IntermediateOpen",
            Self::IntermediateAuthorize { .. } => "IntermediateAuthorize",
            Self::IntermediateRead { .. } => "IntermediateRead",
            Self::IntermediateChunk => "IntermediateChunk",
            Self::IntermediatePackage { .. } => "IntermediatePackage",
            Self::IntermediatePackageReceipt { .. } => "IntermediatePackageReceipt",
            Self::Abort => "Abort",
            Self::IntermediateProjectArchives { .. } => "IntermediateProjectArchives",
            #[cfg(all(target_os = "linux", feature = "dist-client"))]
            Self::RustToolchain { .. } => "RustToolchain",
        };
        f.write_str(name)
    }
}

impl std::fmt::Debug for TransferReply {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::ReadStarted(len) => f.debug_tuple("ReadStarted").field(len).finish(),
            Self::Chunk(bytes) => f.debug_tuple("Chunk").field(&bytes.len()).finish(),
            Self::Ack => f.write_str("Ack"),
            Self::IntermediateOpened(_) => f.write_str("IntermediateOpened"),
            Self::IntermediateProjected(_) => f.write_str("IntermediateProjected"),
            #[cfg(all(target_os = "linux", feature = "dist-client"))]
            Self::RustToolchainRoot(_) => f.write_str("RustToolchainRoot"),
        }
    }
}

/// Possible responses from the server for a `Compile` request.
#[derive(Serialize, Deserialize, Debug)]
pub enum CompileResponse {
    /// The compilation was started.
    CompileStarted,
    /// A verified non-compilation compiler query.
    CompilerQuery,
    /// A compilation cannot be executed under the remote action contract.
    RejectedCompilation(String),
    /// The compiler was not supported.
    UnsupportedCompiler(OsString),
    /// Ordinary daemon requests the typed compiler source from the client.
    StdinRequired(u32),
}

/// A successful native action, reported only after verified output delivery.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct NativeCompileReport {
    pub key: crate::build_runtime::ActionKey,
    pub mode: crate::build_runtime::ActionMode,
    pub source: NativeBuildSource,
    pub stage: NativeStage,
    pub successful: bool,
    pub duration: std::time::Duration,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum NativeStage {
    Compile,
    Codegen,
    Link,
    Command,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum NativeBuildSource {
    Hit,
    Worker(crate::build_runtime::PeerId),
}

/// Information about a finished scheduler-owned compiler request.
#[derive(Serialize, Deserialize, Debug, Default)]
pub struct CompileFinished {
    /// The return code of the compile process, if available.
    pub retcode: Option<i32>,
    /// The signal that terminated the compile process, if available.
    pub signal: Option<i32>,
    /// The compiler's stdout.
    pub stdout: Vec<u8>,
    /// The compiler's stderr.
    pub stderr: Vec<u8>,
    /// The state of any compiler options passed to control color output.
    pub color_mode: ColorMode,
    /// Native actions and outcomes, in dependency order.
    pub native: Vec<NativeCompileReport>,
}

/// A binary-safe fragment of a compiler result. Terminal status is sent
/// separately, so a partially received result is never a successful compile.
#[derive(Serialize, Deserialize)]
pub enum CompileOutputChunk {
    Stdout(#[serde(with = "serde_bytes")] Vec<u8>),
    Stderr(#[serde(with = "serde_bytes")] Vec<u8>),
    Abort(#[serde(with = "serde_bytes")] Vec<u8>),
}

impl std::fmt::Debug for CompileOutputChunk {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let (name, bytes) = match self {
            Self::Stdout(bytes) => ("Stdout", bytes),
            Self::Stderr(bytes) => ("Stderr", bytes),
            Self::Abort(bytes) => ("Abort", bytes),
        };
        f.debug_tuple(name).field(&bytes.len()).finish()
    }
}

impl CompileOutputChunk {
    pub(crate) fn abort_chunks(reason: &str, size: usize) -> impl Iterator<Item = Self> + '_ {
        reason
            .as_bytes()
            .chunks(size)
            .map(|part| Self::Abort(part.to_vec()))
    }
}

impl CompileFinished {
    pub(crate) fn output_chunks(
        &self,
        size: usize,
    ) -> impl Iterator<Item = CompileOutputChunk> + '_ {
        self.stdout
            .chunks(size)
            .map(|part| CompileOutputChunk::Stdout(part.to_vec()))
            .chain(
                self.stderr
                    .chunks(size)
                    .map(|part| CompileOutputChunk::Stderr(part.to_vec())),
            )
    }

    pub(crate) fn without_output(mut self) -> Self {
        self.stdout = Vec::new();
        self.stderr = Vec::new();
        self
    }
}

#[derive(Default)]
pub struct CompileOutput {
    stdout: Vec<u8>,
    stderr: Vec<u8>,
    abort: Vec<u8>,
}

impl CompileOutput {
    pub(crate) const fn is_empty(&self) -> bool {
        self.stdout.is_empty() && self.stderr.is_empty() && self.abort.is_empty()
    }

    pub(crate) fn push(&mut self, chunk: CompileOutputChunk, limit: u64) -> anyhow::Result<()> {
        let received =
            self.stdout.len() as u64 + self.stderr.len() as u64 + self.abort.len() as u64;
        let (destination, bytes) = match chunk {
            CompileOutputChunk::Stdout(bytes) => {
                anyhow::ensure!(self.abort.is_empty(), "compiler output after abort");
                (&mut self.stdout, bytes)
            }
            CompileOutputChunk::Stderr(bytes) => {
                anyhow::ensure!(self.abort.is_empty(), "compiler output after abort");
                (&mut self.stderr, bytes)
            }
            CompileOutputChunk::Abort(bytes) => {
                anyhow::ensure!(
                    self.stdout.is_empty() && self.stderr.is_empty(),
                    "abort mixed with compiler output"
                );
                (&mut self.abort, bytes)
            }
        };
        anyhow::ensure!(
            !bytes.is_empty() && bytes.len() <= TRANSFER_CHUNK_BYTES,
            "invalid compiler output chunk"
        );
        anyhow::ensure!(
            received
                .checked_add(bytes.len() as u64)
                .is_some_and(|total| total <= limit),
            "compiler output exceeds result byte budget"
        );
        destination.try_reserve(bytes.len())?;
        destination.extend_from_slice(&bytes);
        Ok(())
    }

    pub(crate) fn finish(self, mut result: CompileFinished) -> anyhow::Result<CompileFinished> {
        anyhow::ensure!(self.abort.is_empty(), "abort followed by successful result");
        anyhow::ensure!(
            result.stdout.is_empty() && result.stderr.is_empty(),
            "unframed compiler output"
        );
        result.stdout = self.stdout;
        result.stderr = self.stderr;
        Ok(result)
    }

    pub(crate) fn abort(self) -> anyhow::Result<String> {
        anyhow::ensure!(
            self.stdout.is_empty() && self.stderr.is_empty(),
            "abort mixed with compiler output"
        );
        Ok(String::from_utf8(self.abort)?)
    }
}

#[test]
fn compiler_output_rejects_malformed_streams() -> anyhow::Result<()> {
    let mut output = CompileOutput::default();
    assert!(
        output
            .push(CompileOutputChunk::Stdout(Vec::new()), u64::MAX)
            .is_err()
    );
    assert!(
        output
            .push(
                CompileOutputChunk::Stderr(vec![0; TRANSFER_CHUNK_BYTES + 1]),
                u64::MAX
            )
            .is_err()
    );
    output.push(CompileOutputChunk::Stdout(vec![1]), 2)?;
    assert!(output.push(CompileOutputChunk::Abort(vec![2]), 2).is_err());
    assert!(
        output
            .push(CompileOutputChunk::Stderr(vec![3, 4]), 2)
            .is_err()
    );
    assert!(
        output
            .finish(CompileFinished {
                stdout: vec![1],
                ..Default::default()
            })
            .is_err()
    );

    let mut output = CompileOutput::default();
    output.push(CompileOutputChunk::Abort(vec![0xff]), 1)?;
    assert!(
        output
            .push(CompileOutputChunk::Stderr(vec![1]), u64::MAX)
            .is_err()
    );
    assert!(output.abort().is_err());
    Ok(())
}

/// The contents of a compile request from a client.
#[derive(Clone, Serialize, Deserialize)]
pub struct Compile {
    /// Caller PID for correlating a request with local build processes.
    pub client_pid: u32,
    /// The full path to the compiler executable.
    pub exe: OsString,
    /// The current working directory in which to execute the compile.
    pub cwd: OsString,
    /// The commandline arguments passed to the compiler.
    pub args: Vec<OsString>,
    /// The environment variables present when the compiler was executed, as (var, val).
    pub env_vars: Vec<(OsString, OsString)>,
    /// Typed native frontend declaration; absent for external compiler callers.
    pub planned: Option<Box<crate::build_runtime::CompilerPlanRequest>>,
}

impl std::fmt::Debug for Compile {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Compile")
            .field("client_pid", &self.client_pid)
            .field("exe", &self.exe)
            .field("cwd", &self.cwd)
            .field("argument_count", &self.args.len())
            .field("environment_count", &self.env_vars.len())
            .field("planned", &self.planned.is_some())
            .finish()
    }
}

/// Compiler identity for observation only. Arguments and environment are
/// never sent to the daemon merely to observe a caller-owned compile.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CompileIdentity {
    pub client_pid: u32,
    pub exe: OsString,
    pub cwd: OsString,
}

impl From<&Compile> for CompileIdentity {
    fn from(value: &Compile) -> Self {
        Self {
            client_pid: value.client_pid,
            exe: value.exe.clone(),
            cwd: value.cwd.clone(),
        }
    }
}

/// A declared command request; the manifest is opened only as the caller.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DeclaredAction {
    pub manifest: std::path::PathBuf,
    pub identity: CompileIdentity,
}

/// Session metadata returned by the daemon on `NamespaceHandshake`.
#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct NamespaceHandshakeInfo {
    pub namespace_protocol: u32,
    pub scheduler_endpoint: String,
    pub basedirs: Vec<Vec<u8>>,
    pub transfer_chunk_bytes: usize,
    pub native: Option<NativeNamespacePolicy>,
    pub compiler_memos: bool,
}

/// Public execution limits and platform identity for a namespace caller.
/// Endpoints, authentication and worker allocation capabilities are private
/// to the daemon.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct NativeNamespacePolicy {
    pub platform: crate::build_runtime::ContentId,
    pub build_timeout_secs: u64,
    pub renewal_interval_secs: u64,
    pub max_metadata_bytes: u64,
    pub max_result_bytes: u64,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compile_debug_redacts_arguments_and_environment_without_changing_wire() -> anyhow::Result<()>
    {
        let compile = Compile {
            planned: None,
            client_pid: 123,
            exe: "rustc".into(),
            cwd: "/build".into(),
            args: vec!["argument-sentinel".into()],
            env_vars: vec![("variable-sentinel".into(), "value-sentinel".into())],
        };
        let request = Request::Compile(compile.clone());
        let diagnostic = format!("{request:?}");
        assert!(!diagnostic.contains("sentinel"));
        assert!(diagnostic.contains("argument_count: 1"));
        assert!(diagnostic.contains("environment_count: 1"));
        let Request::Compile(decoded) = crate::ipc::decode(&crate::ipc::encode(&request)?)? else {
            anyhow::bail!("unexpected request");
        };
        assert_eq!(decoded.args, compile.args);
        assert_eq!(decoded.env_vars, compile.env_vars);
        Ok(())
    }

    #[test]
    fn planned_compiler_request_survives_ipc_without_a_manifest() -> anyhow::Result<()> {
        use crate::build_runtime::{BuildPath, CargoMetadataInputs, CompilerPlanRequest};
        use std::collections::BTreeSet;
        let path = |bytes: &[u8]| BuildPath::new(bytes.to_vec());
        let plan = CompilerPlanRequest {
            source: path(b"/source")?,
            registry: None,
            environment_inputs: BTreeSet::new(),
            source_exclusions: BTreeSet::new(),
            cargo_metadata: Some(CargoMetadataInputs {
                cargo_home: path(b"/cargo")?,
                files: BTreeSet::from([path(b"/source/Cargo.toml")?]),
                directories: BTreeSet::from([path(b"/cargo/registry")?]),
            }),
            artifacts: BTreeSet::from([path(b"/target/dependency.rmeta")?]),
            artifact_directories: BTreeSet::from([path(b"/target")?]),
            generated: Some(path(b"/generated")?),
            dep_info: Some(path(b"/target/app.d")?),
            outputs: BTreeSet::from([path(b"/target/app.rlib")?]),
            early_outputs: BTreeSet::new(),
        };
        plan.validate(&path(b"/source")?)?;
        let request = Request::Compile(Compile {
            client_pid: 123,
            exe: "/toolchain/bin/rustc".into(),
            cwd: "/source".into(),
            args: vec!["lib.rs".into()],
            env_vars: Vec::new(),
            planned: Some(Box::new(plan.clone())),
        });
        let bytes = crate::ipc::encode(&request)?;
        assert!(bytes.len() < 1024);
        let Request::Compile(decoded) = crate::ipc::decode(&bytes)? else {
            anyhow::bail!("unexpected request");
        };
        assert_eq!(decoded.planned.as_deref(), Some(&plan));
        Ok(())
    }

    #[test]
    fn bulk_transfer_frames_roundtrip_full_chunk() -> anyhow::Result<()> {
        let payload = (0..TRANSFER_CHUNK_BYTES)
            .map(|index| index.to_le_bytes()[0])
            .collect::<Vec<_>>();
        {
            let request = TransferRequest::NativeWrite(payload.clone().into());
            let bytes = crate::ipc::encode(&Request::Transfer(request))?;
            assert!(bytes.len() <= payload.len() + 32);
            match crate::ipc::decode(&bytes)? {
                Request::Transfer(TransferRequest::NativeWrite(decoded)) => {
                    assert_eq!(decoded, payload);
                }
                _ => anyhow::bail!("unexpected decoded transfer request"),
            }
        }
        let bytes = crate::ipc::encode(&Response::Transfer(Ok(TransferReply::Chunk(
            payload.clone().into(),
        ))))?;
        assert!(bytes.len() <= payload.len() + 32);
        let Response::Transfer(Ok(TransferReply::Chunk(decoded))) = crate::ipc::decode(&bytes)?
        else {
            anyhow::bail!("unexpected decoded transfer response");
        };
        assert_eq!(decoded, payload);
        Ok(())
    }
}
