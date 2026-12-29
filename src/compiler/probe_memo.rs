//! Cache observations of explicit compiler queries, never constructed
//! compiler/proxy objects. Filesystem-dependent queries validate their lookup
//! witness; synthetic queries of an identified compiler reuse host-local results.
use crate::build_runtime::ContentId;
use crate::build_runtime::{DiscoveryMode, QueryControl, discovery::ProbeWitness};
use crate::server::shared::{
    digests::MemoTransport,
    probe_artifact::{self, ArtifactUpdate, Offer},
    probe_store::{MAX_ENTRY_BYTES, ProbeStore, Update},
};
use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet},
    ffi::OsString,
    os::unix::process::ExitStatusExt,
    path::{Path, PathBuf},
    process::{Command, Output},
    sync::Arc,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
struct ProbeKey([u8; 32]);

/// The two ways a compiler probe consumes synthetic source. Both participate
/// in identity, but the file operand and standard input are not equivalent.
pub(super) enum ProbeInput {
    SourceFile(Vec<u8>),
    Stdin(Vec<u8>),
}

/// Only the actual probe operands participate in identity. The private
/// source has a fixed basename and content; its random scratch root is not
/// an operand of the compiler-identification contract.
pub(super) struct Invocation {
    executable: PathBuf,
    argv0: Option<OsString>,
    cwd: PathBuf,
    environment: BTreeMap<OsString, OsString>,
    arguments: Vec<OsString>,
    input: Option<ProbeInput>,
    capture_only: bool,
    interval: Option<crate::server::activity::IntervalKind>,
}

impl Invocation {
    pub(super) fn new(
        executable: &Path,
        cwd: &Path,
        environment: &[(OsString, OsString)],
        arguments: Vec<OsString>,
        input: Option<ProbeInput>,
    ) -> Self {
        Self::from_environment(
            executable,
            cwd,
            environment.iter().cloned().collect(),
            arguments,
            input,
        )
    }

    pub(super) fn from_environment(
        executable: &Path,
        cwd: &Path,
        environment: BTreeMap<OsString, OsString>,
        arguments: Vec<OsString>,
        input: Option<ProbeInput>,
    ) -> Self {
        Self {
            executable: executable.to_owned(),
            argv0: super::invocation_argv0(executable.as_os_str()),
            cwd: cwd.to_owned(),
            environment,
            arguments,
            input,
            capture_only: false,
            interval: None,
        }
    }

    /// Explicitly opaque queries must execute, even when their inputs match.
    pub(super) const fn capture_only(mut self, capture_only: bool) -> Self {
        self.capture_only = capture_only;
        self
    }

    fn key(&self) -> ProbeKey {
        self.scoped_key(true)
    }

    fn shared_key(&self) -> ProbeKey {
        self.scoped_key(false)
    }

    fn scoped_key(&self, include_cwd: bool) -> ProbeKey {
        fn field(hash: &mut blake3::Hasher, bytes: &[u8]) {
            hash.update(&(bytes.len() as u64).to_le_bytes());
            hash.update(bytes);
        }
        let mut hash = blake3::Hasher::new_derive_key("sccache physical compiler probe v7");
        hash.update(&[u8::from(include_cwd)]);
        field(&mut hash, self.executable.as_os_str().as_encoded_bytes());
        if let Some(argv0) = &self.argv0 {
            hash.update(&[1]);
            field(&mut hash, argv0.as_encoded_bytes());
        } else {
            hash.update(&[0]);
        }
        if include_cwd {
            field(&mut hash, self.cwd.as_os_str().as_encoded_bytes());
        }
        hash.update(&(self.arguments.len() as u64).to_le_bytes());
        for argument in &self.arguments {
            field(&mut hash, argument.as_encoded_bytes());
        }
        hash.update(&(self.environment.len() as u64).to_le_bytes());
        // The entire *effective probe* environment is part of the command
        // contract. A wrapper or host compiler may read arbitrary variables.
        // Store only its digest in the retained index, not its values.
        for (name, value) in &self.environment {
            field(&mut hash, name.as_encoded_bytes());
            field(&mut hash, value.as_encoded_bytes());
        }
        match &self.input {
            Some(ProbeInput::SourceFile(source)) => {
                hash.update(&[1]);
                field(&mut hash, source);
            }
            Some(ProbeInput::Stdin(source)) => {
                hash.update(&[2]);
                field(&mut hash, source);
            }
            None => {
                hash.update(&[0]);
            }
        }
        ProbeKey(*hash.finalize().as_bytes())
    }

    fn witnessable(&self) -> bool {
        // Explicit dynamic-loader extensions can observe arbitrary process
        // state or perform effects outside a filesystem lookup witness.
        // Keep this decision at the shared memo boundary, not in each
        // compiler, linker and loader caller.
        self.executable.is_absolute()
            && !self.environment.iter().any(|(name, value)| {
                matches!(name.to_str(), Some("LD_PRELOAD" | "LD_AUDIT")) && !value.is_empty()
            })
            && crate::build_runtime::executable::script_interpreter(&self.executable)
                .is_ok_and(|script| script.is_none())
    }

    fn execute(
        &self,
        mode: DiscoveryMode,
        control: &QueryControl<'_>,
    ) -> Result<(Output, Option<ProbeWitness>)> {
        control.check()?;
        let private = tempfile::Builder::new()
            .prefix("sccache-probe-")
            .tempdir()?;
        let mut command = Command::new(&self.executable);
        if let Some(argv0) = &self.argv0 {
            use std::os::unix::process::CommandExt as _;
            command.arg0(argv0);
        }
        command
            .current_dir(&self.cwd)
            .env_clear()
            .envs(&self.environment)
            .args(&self.arguments);
        let stdin = match &self.input {
            Some(ProbeInput::SourceFile(source)) => {
                let path = private.path().join("testfile.c");
                fs_err::write(&path, source)?;
                command.arg(path);
                None
            }
            Some(ProbeInput::Stdin(source)) => Some(source.as_slice()),
            None => None,
        };
        let _interval = self
            .interval
            .map(crate::server::activity::TraceInterval::new);
        trace!("compiler query execution");
        let (output, observed) = crate::build_runtime::discovery::query(
            command,
            private.path(),
            &BTreeSet::new(),
            stdin,
            mode,
            control,
        )?;
        Ok((output, observed.probe_witness))
    }
}

/// Compiler probe output and its byte-exact lookup evidence.
/// The shared supervisor only retains encoded bytes. The executor checks
/// their bounds and witnesses before using anything in the record.
#[derive(Serialize, Deserialize)]
struct CapturedOutput {
    status: i32,
    #[serde(with = "serde_bytes")]
    stdout: Vec<u8>,
    #[serde(with = "serde_bytes")]
    stderr: Vec<u8>,
}

impl CapturedOutput {
    fn new(output: &Output) -> Self {
        Self {
            status: output.status.into_raw(),
            stdout: output.stdout.clone(),
            stderr: output.stderr.clone(),
        }
    }
    const fn output_size(&self) -> usize {
        self.stdout.len().saturating_add(self.stderr.len())
    }

    fn output(self) -> Output {
        Output {
            status: std::process::ExitStatus::from_raw(self.status),
            stdout: self.stdout,
            stderr: self.stderr,
        }
    }
}

#[derive(Serialize, Deserialize)]
struct Entry {
    output: CapturedOutput,
    witness: ProbeWitness,
}

#[derive(Serialize, Deserialize)]
enum Record {
    Observed(Box<Entry>),
    Immutable(CapturedOutput),
    External([u8; 32]),
}

enum RecordUpdate {
    Keep,
    Discard,
    Publish(Box<Record>),
}

impl Record {
    fn decode(bytes: &[u8]) -> Option<Self> {
        if bytes.len() > MAX_ENTRY_BYTES {
            return None;
        }
        crate::ipc::decode(bytes).ok()
    }

    fn publication(
        output: &Output,
        witness: Option<ProbeWitness>,
        control: &QueryControl<'_>,
    ) -> Result<RecordUpdate> {
        if output.status.code().is_none() {
            return Ok(RecordUpdate::Discard);
        }
        let record = match witness {
            Some(witness) if witness.validate(control)? => Self::Observed(Box::new(Entry {
                output: CapturedOutput::new(output),
                witness,
            })),
            _ => return Ok(RecordUpdate::Discard),
        };
        Ok(RecordUpdate::Publish(Box::new(record)))
    }
}

enum Backend {
    Local(Arc<ProbeStore>),
    Shared(MemoTransport),
}

/// Both daemon-local and shared-executor probes use the same bounded
/// transaction contract. A private executor never accesses other callers'
/// records, and every hit is validated under its own credentials.
type SelectedEnvironment = Option<Arc<crate::server::shared::installations::ManagedEnvironment>>;

pub struct ProbeMemo {
    backend: Backend,
    environment: std::sync::Mutex<Option<SelectedEnvironment>>,
    #[cfg(test)]
    hits: std::sync::atomic::AtomicUsize,
}

/// A planner owns one admitted installation and one authenticated memo
/// connection for all cfg fixed points and filename signatures.
pub struct PlannerQueries {
    memo: ProbeMemo,
    executable: PathBuf,
    targets: BTreeSet<String>,
    release: crate::build_runtime::TreeId,
}

impl std::fmt::Debug for PlannerQueries {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("PlannerQueries")
            .field("executable", &self.executable)
            .finish_non_exhaustive()
    }
}

impl PlannerQueries {
    pub fn new(memo: ProbeMemo, root: &Path) -> Result<Self> {
        use crate::server::shared::installations::VerifiedRoot;
        let root = root.canonicalize()?;
        let executable = root.join("bin/rustc");
        let file = std::fs::File::open(&root)?;
        let proof = memo
            .installation(&file)?
            .context("planner compiler root is not admitted")?;
        let verified = VerifiedRoot::new(root, file, proof)?;
        let root_id = verified.proof.index.tree;
        let targets = verified.proof.index.targets;
        Ok(Self {
            memo,
            executable,
            targets,
            release: root_id,
        })
    }
}

impl sccache_rust_build::settings::CompilerQueries for PlannerQueries {
    fn query(&self, command: &mut Command) -> Result<Output> {
        let executable = Path::new(command.get_program());
        ensure!(
            executable == self.executable,
            "planner query changed compiler"
        );
        let cwd = command
            .get_current_dir()
            .context("planner query missing working directory")?;
        let arguments = command.get_args().map(OsString::from).collect::<Vec<_>>();
        let mut environment = command
            .get_envs()
            .filter_map(|(name, value)| value.map(|value| (name.to_owned(), value.to_owned())))
            .collect::<BTreeMap<_, _>>();
        let clean_loader = !environment.iter().any(|(name, value)| {
            !value.is_empty()
                && (name.as_encoded_bytes().starts_with(b"LD_")
                    || matches!(
                        name.to_str(),
                        Some(
                            "GLIBC_TUNABLES"
                                | "DYLD_LIBRARY_PATH"
                                | "DYLD_FALLBACK_LIBRARY_PATH"
                                | "RUST_TARGET_PATH"
                        )
                    ))
        });
        let closed = clean_loader && super::rust::closed_planner_query(&arguments, &self.targets);
        if closed {
            // These source-free queries execute the absolute installed rustc,
            // not a linker or a wrapper. Only the bootstrap policy can
            // affect the accepted language/compiler options.
            environment.retain(|name, _| name == "RUSTC_BOOTSTRAP");
        }
        if closed && !super::rust::planner_query_uses_native_cpu(&arguments) {
            // Read-through uses the existing global compiler result cache;
            // the host memo avoids IPC on subsequent planner invocations.
            let key = sccache_binary_codec::encoding().digest(
                b"rust-planner-global-read-through-v1",
                &(self.release, &arguments, &environment),
            )?;
            let (output, _) = self.memo.host_facts().memo_immutable_value(
                key,
                false,
                || {
                    crate::commands::capture_planner_query(
                        executable,
                        cwd,
                        &arguments,
                        environment.into_iter().collect(),
                    )
                    .map(|output| CapturedOutput::new(&output))
                },
                |output| {
                    std::process::ExitStatus::from_raw(output.status)
                        .code()
                        .is_some()
                },
            )?;
            return Ok(output.output());
        }
        let invocation = Invocation::from_environment(
            executable,
            cwd,
            environment,
            arguments,
            Some(ProbeInput::Stdin(Vec::new())),
        );
        if closed {
            self.memo
                .host_facts()
                .run_immutable(&invocation, ContentId(self.release.0))
        } else {
            self.memo.run_sync(&invocation)
        }
    }
}

impl Default for ProbeMemo {
    fn default() -> Self {
        Self {
            backend: Backend::Local(Arc::default()),
            environment: std::sync::Mutex::new(None),
            #[cfg(test)]
            hits: std::sync::atomic::AtomicUsize::new(0),
        }
    }
}

impl ProbeMemo {
    #[cfg(feature = "dist-server")]
    pub(crate) const fn local_with_store(store: Arc<ProbeStore>) -> Self {
        Self {
            backend: Backend::Local(store),
            environment: std::sync::Mutex::new(None),
            #[cfg(test)]
            hits: std::sync::atomic::AtomicUsize::new(0),
        }
    }

    pub(super) fn installation(
        &self,
        root: &std::fs::File,
    ) -> Result<Option<crate::server::shared::installations::Proof>> {
        match &self.backend {
            Backend::Local(memo) => memo.installation(root),
            Backend::Shared(transport) => transport.installation(root),
        }
    }

    pub(super) fn managed_environment(
        &self,
    ) -> Result<Option<Arc<crate::server::shared::installations::ManagedEnvironment>>> {
        use crate::server::shared::installations::{ENVIRONMENT_ROOT, ManagedEnvironment};
        let mut selected = self
            .environment
            .lock()
            .map_err(|_| anyhow::anyhow!("managed environment lock poisoned"))?;
        if let Some(environment) = selected.as_ref() {
            return Ok(environment.clone());
        }
        let environment = ManagedEnvironment::select(Path::new(ENVIRONMENT_ROOT), |root| {
            self.installation(root)
        })?
        .map(Arc::new);
        *selected = Some(environment.clone());
        drop(selected);
        Ok(environment)
    }

    /// Reuse the same bounded memo across executors belonging to this host
    /// account. Use only for closed queries of admitted immutable tools.
    pub(super) fn host_facts(&self) -> Self {
        let backend = match &self.backend {
            Backend::Local(store) => Backend::Local(Arc::clone(store)),
            Backend::Shared(transport) => Backend::Shared(transport.host_facts()),
        };
        Self {
            backend,
            environment: std::sync::Mutex::new(None),
            #[cfg(test)]
            hits: std::sync::atomic::AtomicUsize::new(0),
        }
    }

    /// The immutable base and the compiler's installed generation identify
    /// the loader and release, without walking or hashing runtime libraries.
    pub(super) fn managed_fact_identity(&self, executable: &Path) -> Result<Option<ContentId>> {
        use crate::build_runtime::TreeEntry;
        use crate::server::shared::installations::VerifiedRoot;
        let Some(base) = self.managed_environment()? else {
            return Ok(None);
        };
        if let Some(compiler) = base.compiler(executable)? {
            return Ok(Some(ContentId(sccache_binary_codec::encoding().digest(
                b"managed-compiler-fact-v1",
                &(base.id(), compiler.digest),
            )?)));
        }
        let Some(parent) = executable.parent() else {
            return Ok(None);
        };
        if rustix::fs::statfs(parent)?.f_type != libc::FUSE_SUPER_MAGIC {
            return Ok(None);
        }
        let physical = executable.canonicalize()?;
        let parent = parent.canonicalize()?;
        for root in parent.ancestors() {
            let file = std::fs::File::open(root)?;
            if rustix::fs::fstatfs(&file)?.f_type != libc::FUSE_SUPER_MAGIC {
                break;
            }
            let Some(release) = self.installation(&file)? else {
                continue;
            };
            let verified = VerifiedRoot::new(root.to_owned(), file, release)?;
            let relative = physical.strip_prefix(root)?;
            let entry = verified.entry(relative.as_os_str().as_encoded_bytes())?;
            let entry = match entry {
                Some(TreeEntry::Hardlink(target)) => verified.entry(target.as_bytes())?,
                entry => entry,
            };
            let Some(TreeEntry::File { blob, .. }) = entry else {
                return Ok(None);
            };
            return Ok(Some(ContentId(sccache_binary_codec::encoding().digest(
                b"managed-compiler-fact-v1",
                &(base.id(), verified.proof.index.tree, blob.id),
            )?)));
        }
        Ok(None)
    }

    pub(super) fn artifact<T>(
        &self,
        key: [u8; 32],
        work: impl FnOnce(
            crate::server::shared::probe_artifact::Offer,
        ) -> Result<(T, crate::server::shared::probe_artifact::ArtifactUpdate)>,
    ) -> Result<T> {
        match &self.backend {
            Backend::Local(memo) => {
                crate::server::shared::probe_artifact::transact(memo, key, work)
            }
            Backend::Shared(transport) => transport.artifact(key, work),
        }
    }

    pub(crate) const fn shared(transport: MemoTransport) -> Self {
        Self {
            backend: Backend::Shared(transport),
            environment: std::sync::Mutex::new(None),
            #[cfg(test)]
            hits: std::sync::atomic::AtomicUsize::new(0),
        }
    }

    pub(super) async fn run(
        self: &Arc<Self>,
        invocation: Invocation,
        pool: &tokio::runtime::Handle,
    ) -> Result<Output> {
        let memo = Arc::clone(self);
        super::preparation::blocking(pool, move || memo.run_sync(&invocation)).await?
    }

    /// Synchronous queries already running under an admitted blocking
    /// preparation use exactly the same verified transaction as detection.
    pub(super) fn run_sync(&self, invocation: &Invocation) -> Result<Output> {
        self.run_sync_observed(invocation).map(|(output, _)| output)
    }

    /// The caller can distinguish a witnessed replay from an actual execution.
    pub(super) fn run_sync_observed(&self, invocation: &Invocation) -> Result<(Output, bool)> {
        super::preparation::with_discovery_control(|control| {
            self.run_controlled(invocation, control)
        })
    }

    fn run_controlled(
        &self,
        invocation: &Invocation,
        control: &QueryControl<'_>,
    ) -> Result<(Output, bool)> {
        control.check()?;
        // An initial PATH search occurs before the tracer attaches.
        // Opaque scripts may also reenter the managed daemon. Explicitly opaque
        // queries are not retained and cannot hold a reusable query slot.
        if invocation.capture_only || !invocation.witnessable() {
            return invocation
                .execute(DiscoveryMode::CaptureOnly, control)
                .map(|(output, _)| (output, false));
        }
        // A shared slot retains the first observed result. If it is scoped
        // to another directory, use an independent per-directory slot. Do
        // not replace the first observation or serialize unrelated queries.
        let observe = |candidate| {
            let (output, update) = Self::query_record(invocation, candidate, control)?;
            Ok(((output, matches!(update, RecordUpdate::Keep)), update))
        };
        let key = invocation.shared_key();
        let result = self.transact_record(key, control, |candidate| {
            if let Some(Record::Observed(entry)) = &candidate
                && !entry.witness.applies_to(&invocation.cwd)
            {
                return Ok((None, RecordUpdate::Keep));
            }
            observe(candidate).map(|(output, update)| (Some(output), update))
        })?;
        control.check()?;
        if let Some(output) = result {
            return Ok(output);
        }
        let output = self.transact_record(invocation.key(), control, observe)?;
        control.check()?;
        Ok(output)
    }

    /// One actual compiler observation on cold. Retain only successful clean
    /// output under the authenticated caller scope, complete command (including
    /// cwd, stdin, env and logical sysroot) and positively identified runtime.
    pub(super) fn run_inspection(
        &self,
        invocation: &Invocation,
        identity: ContentId,
        current: impl FnOnce() -> bool,
    ) -> Result<(Output, bool)> {
        let key = sccache_binary_codec::encoding().digest(
            b"authenticated-cargo-inspection-complete-output-v1",
            &(identity, invocation.key().0),
        )?;
        let (output, hit) = self.memo_immutable_value(
            key,
            false,
            || {
                super::preparation::with_discovery_control(|control| {
                    let (output, _) = invocation.execute(DiscoveryMode::CaptureOnly, control)?;
                    Ok(CapturedOutput::new(&output))
                })
            },
            |out| out.status == 0 && out.stderr.is_empty() && current(),
        )?;
        Ok((output.output(), hit))
    }

    /// Synthetic queries depend on the identified compiler, explicit query
    /// operands and stable host capabilities, not the crate's filesystem.
    /// The supervisor memo is host-local and is reset when it restarts.
    pub(super) fn run_immutable(
        &self,
        invocation: &Invocation,
        identity: ContentId,
    ) -> Result<Output> {
        let mut hash = blake3::Hasher::new_derive_key("sccache immutable compiler query v2");
        hash.update(identity.as_bytes());
        hash.update(&invocation.shared_key().0);
        let key = ProbeKey(*hash.finalize().as_bytes());
        super::preparation::with_discovery_control(|control| {
            control.check()?;
            self.transact_record(key, control, |candidate| {
                if let Some(Record::Immutable(output)) = candidate {
                    ensure!(
                        output.output_size() as u64 <= control.output_limit,
                        "compiler discovery output exceeded its budget"
                    );
                    control.check()?;
                    #[cfg(test)]
                    self.hits.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    trace!("immutable compiler query memo hit");
                    return Ok((output.output(), RecordUpdate::Keep));
                }
                let (output, _) = invocation.execute(DiscoveryMode::CaptureOnly, control)?;
                control.check()?;
                let update = if output.status.code().is_some() {
                    RecordUpdate::Publish(Box::new(Record::Immutable(CapturedOutput::new(&output))))
                } else {
                    RecordUpdate::Discard
                };
                Ok((output, update))
            })
        })
    }

    #[cfg(test)]
    pub(super) fn hits(&self) -> usize {
        self.hits.load(std::sync::atomic::Ordering::Relaxed)
    }

    fn transact<T>(
        &self,
        key: ProbeKey,
        work: impl FnOnce(Option<&[u8]>) -> Result<(T, Update)>,
    ) -> Result<T> {
        match &self.backend {
            Backend::Local(store) => {
                store.transact(ContentId::of(b"local compiler probes"), key.0, work)
            }
            Backend::Shared(transport) => transport.probe(key.0, work),
        }
    }

    /// Small observations remain inline. Large ones use the existing CAS
    /// under a unique publication key, so a failed publication or eviction
    /// cannot accidentally select an older observation.
    fn transact_record<T>(
        &self,
        key: ProbeKey,
        control: &QueryControl<'_>,
        work: impl FnOnce(Option<Record>) -> Result<(T, RecordUpdate)>,
    ) -> Result<T> {
        self.transact(key, |candidate| {
            let candidate = match candidate.and_then(Record::decode) {
                Some(Record::External(key)) => self.artifact(key, |offer| {
                    let Offer::Retained(Some(artifact)) = offer else {
                        return Ok((None, ArtifactUpdate::Discard));
                    };
                    match artifact.decode::<Record>(&mut || control.check()) {
                        Ok(record) => Ok((Some(record), ArtifactUpdate::Keep)),
                        Err(error) => {
                            control.check()?;
                            debug!("could not decode retained compiler query: {error:#}");
                            Ok((None, ArtifactUpdate::Discard))
                        }
                    }
                })?,
                other => other,
            };
            let (result, update) = work(candidate)?;
            let update = match update {
                RecordUpdate::Keep => Update::Keep,
                RecordUpdate::Discard => Update::Discard,
                RecordUpdate::Publish(record) => {
                    let publish = if matches!(&*record, Record::Immutable(_)) {
                        Update::PublishImmutable
                    } else {
                        Update::Publish
                    };
                    if let Ok(bytes) = crate::ipc::encode_bounded(&record, MAX_ENTRY_BYTES) {
                        publish(bytes)
                    } else {
                        let external = rand::random();
                        let retained = self.artifact(external, |offer| {
                            if matches!(offer, Offer::Unavailable) {
                                return Ok((false, ArtifactUpdate::Discard));
                            }
                            match probe_artifact::encode(&record) {
                                Ok(file) => Ok((true, ArtifactUpdate::Publish(file))),
                                Err(error) => {
                                    debug!("could not encode compiler query: {error:#}");
                                    Ok((false, ArtifactUpdate::Discard))
                                }
                            }
                        })?;
                        if retained {
                            publish(crate::ipc::encode(&Record::External(external))?)
                        } else {
                            Update::Discard
                        }
                    }
                }
            };
            Ok((result, update))
        })
    }

    /// Retain a typed, already identified compiler fact. Small values use
    /// inline metadata, large values use the same scoped CAS as observations.
    /// The caller supplies the complete input identity; no second compiler
    /// run or filesystem witness is needed.
    pub(super) fn memo_value<T: Serialize + serde::de::DeserializeOwned>(
        &self,
        key: [u8; 32],
        compute: impl FnOnce() -> Result<T>,
    ) -> Result<T> {
        self.memo_immutable_value(key, false, compute, |_| true)
            .map(|(value, _)| value)
    }

    /// Reuse a bounded index of content-addressed facts in one broker
    /// transaction. The index's name is just a locality hint: consumers
    /// always look up facts by their actual content identity.
    pub(super) fn memo_content_index<T: Default + Serialize + serde::de::DeserializeOwned, R>(
        &self,
        key: [u8; 32],
        work: impl FnOnce(&mut T) -> Result<R>,
    ) -> Result<R> {
        self.transact(ProbeKey(key), |previous| {
            let mut index = previous
                .and_then(|bytes| crate::ipc::decode::<T>(bytes).ok())
                .unwrap_or_default();
            let result = work(&mut index)?;
            let update = match crate::ipc::encode_bounded(&index, MAX_ENTRY_BYTES) {
                Ok(bytes) if previous == Some(bytes.as_slice()) => Update::Keep,
                Ok(bytes) => Update::PublishImmutable(bytes),
                Err(_) => Update::Discard,
            };
            Ok((result, update))
        })
    }

    /// Read through the client-local memo to an immutable fact producer.
    /// A returned boolean distinguishes a local hit from the producer's result.
    /// A refresh replaces the retained answer; interrupted executions are not
    /// facts. Neither an immutable answer nor its CAS reference ages with the
    /// mutable filesystem metadata clock.
    pub(super) fn memo_immutable_value<T: Serialize + serde::de::DeserializeOwned>(
        &self,
        key: [u8; 32],
        refresh: bool,
        compute: impl FnOnce() -> Result<T>,
        retain: impl FnOnce(&T) -> bool,
    ) -> Result<(T, bool)> {
        self.transact(ProbeKey(key), |previous| {
            if !refresh {
                match previous.and_then(|bytes| crate::ipc::decode::<Option<T>>(bytes).ok()) {
                    Some(Some(value)) => {
                        #[cfg(test)]
                        self.hits.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                        return Ok(((value, true), Update::Keep));
                    }
                    Some(None) => {
                        return self.artifact(key, |offer| {
                            let available = matches!(&offer, Offer::Retained(_));
                            if let Offer::Retained(Some(artifact)) = offer
                                && let Ok(value) =
                                    artifact.decode::<T>(&mut super::preparation::checkpoint)
                            {
                                #[cfg(test)]
                                self.hits.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                                return Ok((((value, true), Update::Keep), ArtifactUpdate::Keep));
                            }
                            let value = compute()?;
                            // A missing artifact must not pin a stale marker or
                            // force a newly small result back into the CAS.
                            let (inline, publication) = if !retain(&value) {
                                (Update::Discard, ArtifactUpdate::Discard)
                            } else if let Ok(bytes) =
                                crate::ipc::encode_bounded(&Some(&value), MAX_ENTRY_BYTES)
                            {
                                (Update::PublishImmutable(bytes), ArtifactUpdate::Discard)
                            } else if available && let Ok(file) = probe_artifact::encode(&value) {
                                (Update::Keep, ArtifactUpdate::Publish(file))
                            } else {
                                (Update::Discard, ArtifactUpdate::Discard)
                            };
                            Ok((((value, false), inline), publication))
                        });
                    }
                    None => {}
                }
            }
            let value = compute()?;
            if !retain(&value) {
                return Ok(((value, false), Update::Discard));
            }
            let update = match crate::ipc::encode_bounded(&Some(&value), MAX_ENTRY_BYTES) {
                Ok(bytes) => Update::PublishImmutable(bytes),
                _ => self.artifact(key, |offer| {
                    let update = if matches!(offer, Offer::Unavailable) {
                        (Update::Discard, ArtifactUpdate::Discard)
                    } else if let Ok(file) = probe_artifact::encode(&value) {
                        (
                            Update::PublishImmutable(crate::ipc::encode(&None::<T>)?),
                            ArtifactUpdate::Publish(file),
                        )
                    } else {
                        (Update::Discard, ArtifactUpdate::Discard)
                    };
                    Ok(update)
                })?,
            };
            Ok(((value, false), update))
        })
    }

    /// Reuse the same bounded, caller-scoped store for installed tree
    /// observations. Keys are independently domain-separated by the caller.
    pub(super) fn installed_tree<T>(
        &self,
        key: [u8; 32],
        work: impl FnOnce(Option<&[u8]>) -> Result<(T, Update)>,
    ) -> Result<T> {
        self.transact(ProbeKey(key), work)
    }

    #[cfg(test)]
    fn query(invocation: &Invocation, candidate: Option<&[u8]>) -> Result<(Output, Update)> {
        super::preparation::with_discovery_control(|control| {
            let (output, update) =
                Self::query_record(invocation, candidate.and_then(Record::decode), control)?;
            let update = match update {
                RecordUpdate::Keep => Update::Keep,
                RecordUpdate::Discard => Update::Discard,
                RecordUpdate::Publish(record) => Update::Publish(crate::ipc::encode(&record)?),
            };
            Ok((output, update))
        })
    }

    fn query_record(
        invocation: &Invocation,
        candidate: Option<Record>,
        control: &QueryControl<'_>,
    ) -> Result<(Output, RecordUpdate)> {
        control.check()?;
        match candidate {
            Some(Record::Observed(previous))
                if previous.witness.validate_in(&invocation.cwd, control)? =>
            {
                control.check()?;
                ensure!(
                    previous.output.output_size() as u64 <= control.output_limit,
                    "compiler discovery output exceeded its budget"
                );
                trace!("verified compiler probe memo hit");
                return Ok((previous.output.output(), RecordUpdate::Keep));
            }
            _ => {}
        }
        let (output, witness) = invocation.execute(DiscoveryMode::Witness, control)?;
        let update = Record::publication(&output, witness, control)?;
        control.check()?;
        Ok((output, update))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use anyhow::Result;
    use std::time::Duration;

    #[test]
    fn inspection_fact_retention_requires_same_closure_and_clean_terminal_output() -> Result<()> {
        let cwd = tempfile::tempdir()?;
        let memo = ProbeMemo::default();
        let invocation = |text: &str| {
            Invocation::new(
                Path::new("/usr/bin/printf"),
                cwd.path(),
                &[],
                vec!["%s".into(), text.into()],
                None,
            )
        };
        let id = ContentId::of(b"first loader");
        let bad = Invocation::new(
            Path::new("/usr/bin/printf"),
            cwd.path(),
            &[],
            vec!["%".into()],
            None,
        );
        for _ in 0..2 {
            let (out, hit) = memo.run_inspection(&bad, id, || true)?;
            assert!(!hit && !out.status.success() && !out.stderr.is_empty());
        }
        let (first, hit) = memo.run_inspection(&invocation("one"), id, || false)?;
        assert!(!hit && first.stdout == b"one");
        assert!(!memo.run_inspection(&invocation("one"), id, || true)?.1);
        assert!(memo.run_inspection(&invocation("one"), id, || true)?.1);
        assert!(!memo.run_inspection(&invocation("two"), id, || true)?.1);
        assert!(
            !memo
                .run_inspection(&invocation("one"), ContentId::of(b"other loader"), || true)?
                .1
        );
        Ok(())
    }

    #[test]
    #[ignore = "requires Linux ptrace, GCC and its ELF loader"]
    fn mature_compiler_probe_contracts() -> Result<()> {
        use anyhow::Context as _;
        use std::os::unix::fs::symlink;
        let root = tempfile::tempdir()?;
        let local = root.path().join("local");
        let shared = root.path().join("shared");
        let selection = root.path().join("selection");
        let loader = root.path().join("loader");
        for dir in [&local, &shared] {
            fs_err::create_dir_all(dir.join("include"))?;
        }
        let a = selection.join("a");
        let b = selection.join("b");
        fs_err::create_dir_all(&a)?;
        fs_err::create_dir_all(&b)?;
        fs_err::write(a.join("selected.h"), b"FIRST_DIRECTORY\n")?;
        fs_err::write(b.join("selected.h"), b"SECOND_DIRECTORY\n")?;
        symlink(&a, selection.join("cwd"))?;
        fs_err::create_dir_all(loader.join("preferred"))?;
        let descriptors = root.path().join("descriptors");
        prepare_descriptor_probe(&descriptors)?;
        // Mature all independent probe input trees together. Each probe still
        // uses its own store, backend, source directories and observations.
        std::thread::sleep(Duration::from_secs(4));
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?;
        runtime
            .block_on(verify_reuse(&local, false))
            .context("local probe reuse")?;
        runtime
            .block_on(verify_reuse(&shared, true))
            .context("shared probe reuse")?;
        reselected_working_directory_invalidates_probe(&selection)
            .context("working-directory reselection")?;
        loader_probe_reuses_exact_selection_and_invalidates_absent_candidate(&loader)
            .context("loader selection")?;
        descriptor_name_probe(&descriptors).context("descriptor names")?;
        cross_directory_probe_reuse(&loader, &selection).context("cross-directory reuse")?;
        Ok(())
    }

    fn prepare_descriptor_probe(root: &Path) -> Result<()> {
        use std::os::unix::fs::symlink;
        for name in ["a", "b"] {
            fs_err::create_dir_all(root.join(name))?;
        }
        fs_err::write(root.join("a/input"), b"same inode")?;
        fs_err::hard_link(root.join("a/input"), root.join("b/input"))?;
        symlink(root.join("a"), root.join("selected"))?;
        let source = root.join("probe.c");
        fs_err::write(
            &source,
            br#"
#include <fcntl.h>
#include <stdio.h>
#include <unistd.h>
int main(int argc, char **argv) {
    int fd = argc > 1 ? open(argv[1], O_RDONLY) : STDOUT_FILENO;
    if (fd < 0) return 1;
    char link[64], name[4096];
    if (snprintf(link, sizeof link, "/proc/self/fd/%d", fd) < 0) return 2;
    ssize_t n = readlink(link, name, sizeof name);
    if (n < 0) return 3;
    return write(STDOUT_FILENO, name, (size_t)n) == n ? 0 : 4;
}
"#,
        )?;
        ensure!(
            Command::new("/usr/bin/gcc")
                .arg(&source)
                .arg("-o")
                .arg(root.join("probe"))
                .status()?
                .success(),
            "compile descriptor query"
        );
        Ok(())
    }

    fn descriptor_name_probe(root: &Path) -> Result<()> {
        use std::os::unix::fs::symlink;
        let executable = root.join("probe");
        let selected = root.join("selected");
        let query = || {
            Invocation::new(
                &executable,
                root,
                &[],
                vec![selected.join("input").into_os_string()],
                None,
            )
        };
        let (first, update) = ProbeMemo::query(&query(), None)?;
        assert!(first.status.success());
        assert_eq!(
            first.stdout,
            root.join("a/input").as_os_str().as_encoded_bytes()
        );
        let Update::Publish(bytes) = update else {
            anyhow::bail!("descriptor query did not publish");
        };
        assert!(matches!(Record::decode(&bytes), Some(Record::Observed(_))));
        let (hit, update) = ProbeMemo::query(&query(), Some(&bytes))?;
        assert_eq!(hit.stdout, first.stdout);
        assert!(matches!(update, Update::Keep));
        // Both hard links still have the same stat and lstat identities.
        // The returned kernel path, however, depends on the selected parent.
        fs_err::remove_file(&selected)?;
        symlink(root.join("b"), &selected)?;
        let (changed, _) = ProbeMemo::query(&query(), Some(&bytes))?;
        assert!(changed.status.success());
        assert_eq!(
            changed.stdout,
            root.join("b/input").as_os_str().as_encoded_bytes()
        );
        let (inherited, update) = ProbeMemo::query(
            &Invocation::new(&executable, root, &[], Vec::new(), None),
            None,
        )?;
        assert!(inherited.status.success());
        assert!(inherited.stdout.starts_with(b"pipe:["));
        assert!(matches!(update, Update::Discard));
        Ok(())
    }

    async fn verify_reuse(root: &Path, shared: bool) -> Result<()> {
        let include = root.join("include");
        let environment = [
            ("PATH".into(), "/usr/bin:/bin".into()),
            ("LC_ALL".into(), "C".into()),
        ];
        let query = || {
            Invocation::new(
            Path::new("/usr/bin/gcc"), root, &environment,
            vec!["-E".into(), "-I".into(), include.clone().into_os_string()],
            Some(ProbeInput::SourceFile(b"#if __has_include(\"optional.h\")\n#include \"optional.h\"\n#else\nMISSING_HEADER\n#endif\n".to_vec())),
        )
        };
        let store = Arc::new(ProbeStore::default());
        let scope = ContentId::of(b"compiler probe integration caller");
        let mut brokers = Vec::new();
        let local = Arc::new(ProbeMemo::default());
        let mut open = || -> Result<Arc<ProbeMemo>> {
            if shared {
                let (transport, broker) =
                    crate::server::shared::digests::test_transport(scope, Arc::clone(&store))?;
                brokers.push(broker);
                Ok(Arc::new(ProbeMemo::shared(transport)))
            } else {
                Ok(Arc::clone(&local))
            }
        };
        let first_memo = open()?;
        let second_memo = open()?;
        let pool = tokio::runtime::Handle::current();
        let started = std::time::Instant::now();
        let (first, second) = tokio::join!(
            first_memo.run(query(), &pool),
            second_memo.run(query(), &pool)
        );
        let cold = started.elapsed();
        let first = first?;
        let second = second?;
        assert!(first.status.success());
        assert!(String::from_utf8_lossy(&first.stdout).contains("MISSING_HEADER"));
        // GCC emits the randomly allocated source path. Equality proves
        // that both callers obtained the same physical probe result.
        assert_eq!(first.stdout, second.stdout);
        drop(first_memo);
        drop(second_memo);
        let memo = open()?;
        let started = std::time::Instant::now();
        let warm = memo.run(query(), &pool).await?;
        let warm_elapsed = started.elapsed();
        assert_eq!(warm.stdout, first.stdout);
        // The private source pathname is allocated afresh on each physical
        // execution, so retaining it proves a real warm hit. A caller with a
        // smaller output budget must fail without evicting that observation.
        let control = QueryControl {
            deadline: std::time::Instant::now() + Duration::from_secs(10),
            output_limit: u64::try_from(warm.stdout.len() + warm.stderr.len())? - 1,
            cancelled: &|| false,
        };
        let error = memo
            .run_controlled(&query(), &control)
            .err()
            .ok_or_else(|| anyhow::anyhow!("warm probe exceeded its output budget"))?;
        assert!(error.to_string().contains("output exceeded its budget"));
        assert_eq!(memo.run(query(), &pool).await?.stdout, first.stdout);
        eprintln!("shared={shared}: concurrent cold pair {cold:?}, warm hit {warm_elapsed:?}");
        let negative = || {
            Invocation::new(
                Path::new("/usr/bin/gcc"),
                root,
                &environment,
                vec!["-E".into(), "-I".into(), include.clone().into_os_string()],
                Some(ProbeInput::SourceFile(
                    b"#include \"optional.h\"\n".to_vec(),
                )),
            )
        };
        let failed = memo.run(negative(), &pool).await?;
        assert!(!failed.status.success());
        let repeated = memo.run(negative(), &pool).await?;
        assert_eq!(repeated.status, failed.status);
        assert_eq!(repeated.stderr, failed.stderr);
        fs_err::write(include.join("optional.h"), b"FOUND_HEADER\n")?;
        let changed = memo.run(query(), &pool).await?;
        assert!(changed.status.success());
        let output = String::from_utf8_lossy(&changed.stdout);
        assert!(output.contains("FOUND_HEADER"));
        assert!(!output.contains("MISSING_HEADER"));
        let recovered = memo.run(negative(), &pool).await?;
        assert!(recovered.status.success());
        assert!(String::from_utf8_lossy(&recovered.stdout).contains("FOUND_HEADER"));
        drop(memo);
        for broker in brokers {
            broker
                .join()
                .map_err(|_| anyhow::anyhow!("memo broker panicked"))??;
        }
        Ok(())
    }

    fn reselected_working_directory_invalidates_probe(root: &Path) -> Result<()> {
        use std::os::unix::fs::symlink;
        let b = root.join("b");
        let cwd = root.join("cwd");
        let environment = [
            ("PATH".into(), "/usr/bin:/bin".into()),
            ("LC_ALL".into(), "C".into()),
        ];
        let invocation = || {
            Invocation::new(
                Path::new("/usr/bin/gcc"),
                &cwd,
                &environment,
                vec!["-E".into(), "-I.".into()],
                Some(ProbeInput::SourceFile(
                    b"#include \"selected.h\"\n".to_vec(),
                )),
            )
        };
        let (first, update) = ProbeMemo::query(&invocation(), None)?;
        assert!(first.status.success());
        assert!(String::from_utf8_lossy(&first.stdout).contains("FIRST_DIRECTORY"));
        let Update::Publish(bytes) = update else {
            anyhow::bail!("initial directory probe was not retained");
        };
        assert!(matches!(Record::decode(&bytes), Some(Record::Observed(_))));
        let (hit, update) = ProbeMemo::query(&invocation(), Some(&bytes))?;
        assert_eq!(hit.stdout, first.stdout);
        assert!(matches!(update, Update::Keep));
        fs_err::remove_file(&cwd)?;
        symlink(&b, &cwd)?;
        let (changed, _) = ProbeMemo::query(&invocation(), Some(&bytes))?;
        assert!(changed.status.success());
        assert!(String::from_utf8_lossy(&changed.stdout).contains("SECOND_DIRECTORY"));
        assert_ne!(changed.stdout, first.stdout);
        Ok(())
    }

    #[test]
    fn nonreusable_probe_does_not_publish_an_execution_policy() -> Result<()> {
        let output = Output {
            status: std::process::ExitStatus::from_raw(0),
            stdout: b"not a reusable result".to_vec(),
            stderr: Vec::new(),
        };
        assert!(matches!(
            super::super::preparation::with_discovery_control(|control| Record::publication(
                &output, None, control
            ))?,
            RecordUpdate::Discard
        ));
        let failed = Output {
            status: std::process::ExitStatus::from_raw(1 << 8),
            ..output
        };
        assert!(matches!(
            super::super::preparation::with_discovery_control(|control| Record::publication(
                &failed, None, control
            ))?,
            RecordUpdate::Discard
        ));
        Ok(())
    }

    fn loader_probe_reuses_exact_selection_and_invalidates_absent_candidate(
        root: &Path,
    ) -> Result<()> {
        use super::super::dynamic_dependencies::{ElfLoader, parse_selection};
        use std::os::unix::{ffi::OsStrExt, fs::symlink};
        let preferred = root.join("preferred");
        let executable = Path::new("/usr/bin/gcc");
        let interpreter = ElfLoader::open(executable.to_owned(), root)?
            .interpreter
            .ok_or_else(|| anyhow::anyhow!("GCC has no ELF interpreter"))?;
        let query = |checkout: &str| {
            let environment = BTreeMap::from([
                ("LD_LIBRARY_PATH".into(), preferred.as_os_str().to_owned()),
                ("CARGO_MANIFEST_DIR".into(), checkout.into()),
            ]);
            Invocation::from_environment(
                &interpreter,
                root,
                super::super::dynamic_dependencies::loader_probe_environment(&environment),
                vec!["--list".into(), executable.as_os_str().to_owned()],
                None,
            )
        };
        assert_eq!(query("/first").key(), query("/second").key());
        let (first, update) = ProbeMemo::query(&query("/first"), None)?;
        ensure!(
            first.status.success(),
            "initial loader query: {}",
            String::from_utf8_lossy(&first.stderr)
        );
        let Update::Publish(bytes) = update else {
            anyhow::bail!("loader probe did not publish");
        };
        ensure!(
            matches!(Record::decode(&bytes), Some(Record::Observed(_))),
            "loader query did not retain a complete witness"
        );
        let expected = parse_selection(&first.stdout, root)?;
        let (hit, update) = ProbeMemo::query(&query("/second"), Some(&bytes))?;
        assert!(matches!(update, Update::Keep));
        assert_eq!(parse_selection(&hit.stdout, root)?, expected);
        let name = b"libc.so.6".as_slice();
        let original = expected
            .get(name)
            .ok_or_else(|| anyhow::anyhow!("GCC loader did not select libc"))?;
        let candidate = preferred.join(std::ffi::OsStr::from_bytes(name));
        symlink(original, &candidate)?;
        let (changed, _) = ProbeMemo::query(&query("/first"), Some(&bytes))?;
        assert!(changed.status.success());
        assert_eq!(
            parse_selection(&changed.stdout, root)?.get(name),
            Some(&candidate)
        );
        fs_err::remove_file(candidate)?;
        let (restored, _) = ProbeMemo::query(&query("/first"), Some(&bytes))?;
        assert_eq!(parse_selection(&restored.stdout, root)?, expected);
        Ok(())
    }

    fn cross_directory_probe_reuse(loader: &Path, selection: &Path) -> Result<()> {
        use super::super::dynamic_dependencies::ElfLoader;
        let executable = Path::new("/usr/bin/gcc");
        let interpreter = ElfLoader::open(executable.to_owned(), loader)?
            .interpreter
            .ok_or_else(|| anyhow::anyhow!("GCC has no ELF interpreter"))?;
        let first = tempfile::tempdir_in(loader)?;
        let second = tempfile::tempdir_in(loader)?;
        let environment = [
            ("LC_ALL".into(), "C".into()),
            ("PATH".into(), "/usr/bin:/bin".into()),
        ];
        let query = |cwd: &Path| {
            Invocation::new(
                &interpreter,
                cwd,
                &environment,
                vec!["--list".into(), executable.as_os_str().to_owned()],
                None,
            )
        };
        let memo = ProbeMemo::default();
        let original = memo.run_sync(&query(first.path()))?;
        assert!(original.status.success());
        // The loader prints ASLR-dependent addresses. Byte equality across
        // launches in different directories demonstrates result reuse.
        first.close()?;
        let hit = memo.run_sync(&query(second.path()))?;
        assert_eq!(hit.stdout, original.stdout);
        assert_eq!(hit.stderr, original.stderr);
        assert!(
            memo.run_sync(&query(&second.path().join("missing")))
                .is_err()
        );

        let preprocess = |cwd: &Path| {
            Invocation::new(
                executable,
                cwd,
                &environment,
                vec!["-E".into(), "-I.".into()],
                Some(ProbeInput::SourceFile(
                    b"#include \"selected.h\"\n".to_vec(),
                )),
            )
        };
        let a = selection.join("a");
        let b = selection.join("b");
        let first = memo.run_sync(&preprocess(&a))?;
        let second = memo.run_sync(&preprocess(&b))?;
        assert!(first.status.success() && second.status.success());
        assert!(String::from_utf8_lossy(&first.stdout).contains("FIRST_DIRECTORY"));
        assert!(String::from_utf8_lossy(&second.stdout).contains("SECOND_DIRECTORY"));
        // The private source filename in preprocessor output varies per
        // execution, so both directory-specific results must be retained.
        assert_eq!(memo.run_sync(&preprocess(&a))?.stdout, first.stdout);
        assert_eq!(memo.run_sync(&preprocess(&b))?.stdout, second.stdout);
        Ok(())
    }

    #[test]
    #[ignore = "manual timing on installed ELF loaders"]
    fn benchmark_verified_loader_queries() -> Result<()> {
        use super::super::dynamic_dependencies::{ElfLoader, loader_prefix, parse_selection};
        use std::time::Instant;

        let root = tempfile::tempdir()?;
        let driver = PathBuf::from("/usr/bin/g++");
        let frontend = Command::new(&driver)
            .arg("-print-prog-name=cc1plus")
            .output()?;
        ensure!(frontend.status.success(), "GCC frontend selection failed");
        let frontend = PathBuf::from(String::from_utf8(frontend.stdout)?.trim());
        let environment = [("LC_ALL".into(), "C".into())];
        for executable in [driver, frontend, PathBuf::from("/usr/bin/as")] {
            let interpreter = ElfLoader::open(executable.clone(), root.path())?
                .interpreter
                .ok_or_else(|| anyhow::anyhow!("compiler helper has no interpreter"))?;
            for host_cache in [true, false] {
                let mut arguments = loader_prefix(&interpreter, host_cache);
                arguments.extend(["--list".into(), executable.as_os_str().to_owned()]);
                let query = || {
                    Invocation::new(
                        &interpreter,
                        root.path(),
                        &environment,
                        arguments.clone(),
                        None,
                    )
                };
                let start = Instant::now();
                let (first, update) = ProbeMemo::query(&query(), None)?;
                let cold = start.elapsed();
                ensure!(first.status.success(), "loader query failed");
                let Update::Publish(bytes) = update else {
                    anyhow::bail!("loader probe did not publish");
                };
                ensure!(
                    matches!(Record::decode(&bytes), Some(Record::Observed(_))),
                    "loader query not reusable: {}",
                    executable.display()
                );
                let expected = parse_selection(&first.stdout, root.path())?;
                let mut capture = Vec::new();
                let mut memo = Vec::new();
                for _ in 0..16 {
                    let start = Instant::now();
                    let (fresh, _) =
                        super::super::preparation::with_discovery_control(|control| {
                            query().execute(DiscoveryMode::CaptureOnly, control)
                        })?;
                    capture.push(start.elapsed());
                    let start = Instant::now();
                    let (hit, update) = ProbeMemo::query(&query(), Some(&bytes))?;
                    memo.push(start.elapsed());
                    assert!(fresh.status.success());
                    assert!(matches!(update, Update::Keep));
                    assert_eq!(parse_selection(&fresh.stdout, root.path())?, expected);
                    assert_eq!(parse_selection(&hit.stdout, root.path())?, expected);
                }
                capture.sort_unstable();
                memo.sort_unstable();
                eprintln!(
                    "{} host_cache={host_cache} witness={cold:?} fresh={:?} verified={:?} record={}B",
                    executable.display(),
                    capture[8],
                    memo[8],
                    bytes.len()
                );
            }
        }
        Ok(())
    }

    #[test]
    #[ignore = "manual timing on installed GCC, Clang and Rust toolchain"]
    fn benchmark_probe_modes() -> Result<()> {
        use std::time::Instant;

        let directory = tempfile::tempdir()?;
        let root = directory.path();
        let rustc = Command::new("rustup").args(["which", "rustc"]).output()?;
        ensure!(rustc.status.success(), "rustup could not locate rustc");
        let rustc = PathBuf::from(String::from_utf8(rustc.stdout)?.trim());
        let environment = [
            ("PATH".into(), "/usr/bin:/bin".into()),
            ("LC_ALL".into(), "C".into()),
        ];
        for (executable, args, source) in [
            (
                PathBuf::from("/usr/bin/gcc"),
                vec!["-E".into()],
                Some(b"PROBE __VERSION__".to_vec()),
            ),
            (
                PathBuf::from("/usr/bin/clang"),
                vec!["-E".into()],
                Some(b"PROBE __VERSION__".to_vec()),
            ),
            (rustc.clone(), vec!["-vV".into()], None),
            (rustc, vec!["--print=sysroot".into()], None),
        ] {
            let query = || {
                Invocation::new(
                    &executable,
                    root,
                    &environment,
                    args.clone(),
                    source.clone().map(ProbeInput::SourceFile),
                )
            };
            let mut timings = Vec::new();
            for mode in [DiscoveryMode::CaptureOnly, DiscoveryMode::Witness] {
                let mut elapsed = Vec::new();
                let mut reusable = 0;
                for _ in 0..7 {
                    let started = Instant::now();
                    let (output, witness) =
                        super::super::preparation::with_discovery_control(|control| {
                            query().execute(mode, control)
                        })?;
                    ensure!(
                        output.status.success(),
                        "probe failed: {}",
                        String::from_utf8_lossy(&output.stderr)
                    );
                    if let Some(witness) = witness {
                        reusable += usize::from(super::super::preparation::with_discovery_control(
                            |control| witness.validate(control),
                        )?);
                    }
                    elapsed.push(started.elapsed());
                }
                elapsed.sort_unstable();
                timings.push((mode, elapsed[elapsed.len() / 2], reusable));
            }
            eprintln!("{} {args:?}: {timings:?}", executable.display());
        }
        Ok(())
    }

    #[test]
    fn evicted_large_probe_can_be_replaced_by_an_inline_answer() -> Result<()> {
        use anyhow::Context as _;
        use std::io::Read as _;
        let directory = tempfile::tempdir()?;
        let store = crate::build_runtime::NativeStore::open(directory.path())?;
        let probes = Arc::new(ProbeStore::with_store(Some(store)));
        let memo = ProbeMemo {
            backend: Backend::Local(Arc::clone(&probes)),
            ..ProbeMemo::default()
        };
        let key = [42; 32];
        let large = serde_bytes::ByteBuf::from(vec![37; 2 * MAX_ENTRY_BYTES]);
        let (first, hit) = memo.memo_immutable_value(key, false, || Ok(large.clone()), |_| true)?;
        assert_eq!(first, large);
        assert!(!hit);
        let mut bytes = Vec::new();
        probe_artifact::encode(&large)?.read_to_end(&mut bytes)?;
        let blob = crate::build_runtime::BlobRef {
            id: ContentId::of(&bytes),
            size: bytes.len() as u64,
        };
        probes
            .artifact_store()
            .context("missing probe artifact store")?
            .evict_tree(crate::build_runtime::NativeStore::blob_retention_manifest(blob)?.id()?)?;
        let small = serde_bytes::ByteBuf::from(b"replacement".to_vec());
        let (second, hit) =
            memo.memo_immutable_value(key, false, || Ok(small.clone()), |_| true)?;
        assert_eq!(second, small);
        assert!(!hit);
        let (third, hit) = memo.memo_immutable_value::<serde_bytes::ByteBuf>(
            key,
            false,
            || anyhow::bail!("inline replacement was not retained"),
            |_| true,
        )?;
        assert_eq!(third, small);
        assert!(hit);
        Ok(())
    }

    #[test]
    fn large_negative_immutable_query_is_reused() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let store = crate::build_runtime::NativeStore::open(directory.path())?;
        let probes = Arc::new(ProbeStore::with_store(Some(store)));
        let scope = ContentId::of(b"large immutable query test");
        let identity = ContentId::of(b"fixed query executable");
        let data = vec![b'x'; 2 * MAX_ENTRY_BYTES];
        let query = || {
            Invocation::new(
                Path::new("/bin/sh"),
                directory.path(),
                &[],
                vec![
                    "-c".into(),
                    "/bin/cat \"$1\"; printf '%s' \"$1\" >&2; exit 1".into(),
                    "probe".into(),
                ],
                Some(ProbeInput::SourceFile(data.clone())),
            )
        };
        let mut first = None;
        for _ in 0..2 {
            let (transport, broker) =
                crate::server::shared::digests::test_transport(scope, Arc::clone(&probes))?;
            let memo = ProbeMemo::shared(transport);
            let output = memo.run_immutable(&query(), identity)?;
            assert_eq!(output.status.code(), Some(1));
            assert_eq!(output.stdout, data);
            // The temporary source name differs on every physical execution.
            if let Some(stderr) = &first {
                assert_eq!(&output.stderr, stderr);
            } else {
                first = Some(output.stderr);
            }
            drop(memo);
            broker
                .join()
                .map_err(|_| anyhow::anyhow!("memo broker panicked"))??;
        }
        Ok(())
    }

    #[test]
    fn stdin_probe_uses_exact_input_and_capture_only_queries_execute() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let memo = ProbeMemo::default();
        for bytes in [b"first".as_slice(), b"second".as_slice()] {
            let input = Invocation::new(
                Path::new("/usr/bin/cat"),
                directory.path(),
                &[],
                Vec::new(),
                Some(ProbeInput::Stdin(bytes.to_vec())),
            )
            .capture_only(true);
            assert_eq!(memo.run_sync(&input)?.stdout, bytes);
            let file = Invocation::new(
                Path::new("/usr/bin/cat"),
                directory.path(),
                &[],
                Vec::new(),
                Some(ProbeInput::SourceFile(bytes.to_vec())),
            );
            assert_ne!(input.key(), file.key());
        }
        Ok(())
    }

    #[test]
    fn exact_effective_context_and_private_source_identity() {
        let executable = Path::new("/usr/bin/gcc");
        let cwd = Path::new("/project");
        let env = [
            ("PATH".into(), "/usr/bin".into()),
            ("CC".into(), "gcc".into()),
        ];
        let query = |cwd: &Path, env: &[(OsString, OsString)], args: &[&str], source: &[u8]| {
            Invocation::new(
                executable,
                cwd,
                env,
                args.iter().map(OsString::from).collect(),
                Some(ProbeInput::SourceFile(source.to_vec())),
            )
            .key()
        };
        let key = query(cwd, &env, &["-ccbin=/host/a", "-E"], b"source");
        assert_eq!(
            key,
            query(
                cwd,
                &[env[1].clone(), env[0].clone()],
                &["-ccbin=/host/a", "-E"],
                b"source"
            )
        );
        assert_ne!(key, query(cwd, &env, &["-ccbin=/host/b", "-E"], b"source"));
        assert_ne!(
            key,
            query(
                Path::new("/another"),
                &env,
                &["-ccbin=/host/a", "-E"],
                b"source"
            )
        );
        assert_ne!(key, query(cwd, &env, &["-ccbin=/host/a", "-E"], b"changed"));
        let wrapper_a = query(cwd, &env, &["/toolchains/a/bin/rustc", "-vV"], b"");
        let wrapper_b = query(cwd, &env, &["/toolchains/b/bin/rustc", "-vV"], b"");
        assert_ne!(wrapper_a, wrapper_b);
        let changed_env = [("PATH".into(), "/another/bin".into()), env[1].clone()];
        assert_ne!(
            key,
            query(cwd, &changed_env, &["-ccbin=/host/a", "-E"], b"source")
        );
    }
}
