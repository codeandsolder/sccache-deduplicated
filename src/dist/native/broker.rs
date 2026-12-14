//! One scoped native action over the caller's existing daemon connection.
//! The daemon owns the scheduler transaction. The caller owns input discovery
//! and all filesystem output installation. The stream carries no credentials,
//! scheduler tickets, worker capabilities, or daemon filesystem paths.

use std::{
    collections::{BTreeMap, BTreeSet},
    io::{BufWriter, Read, Write},
    path::PathBuf,
    sync::Arc,
    time::Duration,
};

use anyhow::{Context, Result, bail, ensure};

#[cfg(test)]
use sccache_build::process_spawn::ProtectedFile;
use serde::{Deserialize, Serialize, de::DeserializeOwned};

use crate::{
    build_runtime::{
        ActionMode, BlobRef, ContentId, ExecutionSpec, PreparedTree, ResultManifest, TreeId,
        TreeManifest,
        wire::{EarlyArtifactReceipt, LinkOutputs, NativeRunResult, Ticket},
    },
    client::{SharedConnection, connection_task},
    protocol::{NativeNamespacePolicy, TransferReply, TransferRequest},
    server::activity::{IntervalKind, TraceInterval},
};

use super::{
    NativeBuildPolicy, NativeBuildResult, NativeBuildSource, NativeCacheClient,
    client::{
        BlobDownload, EarlyGroups, InputBlob, InputProvider, LocalInputs, NativeProgress, Outcome,
        PreparedResult, StagedResult, failed_output, prepare_result, valid_result_batch,
        validate_manifest, verify_destinations,
    },
    codec, copy_verified,
    result_target::ResultTarget,
};

mod descriptors;
mod pipe;
pub use descriptors::NativeDescriptors;
pub use pipe::{DaemonStream, NativeExchange};

#[derive(Serialize, Deserialize)]
enum Event {
    DependencyDemand(Box<crate::build_runtime::wire::DependencyDemand>),
    Progress(NativeProgress),
    EarlyArtifact(EarlyArtifactReceipt),
    NeedTree(TreeId),
    NeedBlob {
        tree: TreeId,
        blob: BlobRef,
    },
    Ready {
        source: NativeBuildSource,
        manifest: ResultManifest,
    },
    Failed {
        source: NativeBuildSource,
        failure: NativeRunResult,
    },
    DeliveryAccepted,
    DescriptorsReady(u64),
    Done,
}

#[derive(Serialize, Deserialize)]
enum InputSource {
    Unavailable,
    Stream,
    Descriptor(u64),
}

#[derive(Serialize, Deserialize)]
enum ResultRequest {
    Compare(BTreeMap<ContentId, u64>),
    Blobs {
        requested: Vec<BlobRef>,
        descriptors: Option<u64>,
    },
    Finish,
}

fn send<T: Serialize>(stream: &mut impl Write, value: &T, limit: u64) -> Result<()> {
    let mut bytes = vec![0; 8];
    codec().with_limit(limit).encode_append(&mut bytes, value)?;
    let length = u64::try_from(bytes.len() - 8)?;
    bytes[..8].copy_from_slice(&length.to_le_bytes());
    stream.write_all(&bytes)?;
    stream.flush()?;
    Ok(())
}

fn receive<T: DeserializeOwned>(stream: &mut impl Read, limit: u64) -> Result<T> {
    let mut length = [0; 8];
    stream.read_exact(&mut length)?;
    let length = u64::from_le_bytes(length);
    ensure!(
        length <= limit,
        "native namespace message exceeds configured limit"
    );
    let mut bytes = Vec::new();
    bytes.try_reserve_exact(usize::try_from(length)?)?;
    stream.take(length).read_to_end(&mut bytes)?;
    ensure!(
        u64::try_from(bytes.len())? == length,
        "truncated native namespace message"
    );
    Ok(sccache_binary_codec::decode(&bytes, limit)?)
}

impl NativeNamespacePolicy {
    pub const fn build_policy(&self, mode: ActionMode) -> NativeBuildPolicy {
        NativeBuildPolicy {
            mode,
            timeout: Duration::from_secs(self.build_timeout_secs),
            renewal_interval: Duration::from_secs(self.renewal_interval_secs),
            max_result_bytes: self.max_result_bytes,
            delivery_umask: None,
            relocate_split_dwarf: false,
            gcov_delivery: None,
        }
    }

    fn event_limit(&self) -> Result<u64> {
        self.max_metadata_bytes
            .checked_add(self.max_result_bytes)
            .context("native namespace event limit overflow")
    }
}

struct RemoteInputs<'a> {
    stream: &'a mut DaemonStream,
    limit: u64,
    trace: Option<crate::latency_trace::TraceContext>,
    early: EarlyGroups,
    link_outputs: LinkOutputs,
}

impl InputProvider for RemoteInputs<'_> {
    fn resolve_dependency(
        &mut self,
        demand: &crate::build_runtime::wire::DependencyDemand,
    ) -> Result<crate::build_runtime::wire::DependencyResolution> {
        send(
            self.stream,
            &Event::DependencyDemand(Box::new(demand.clone())),
            self.limit,
        )?;
        let resolution: crate::build_runtime::wire::DependencyResolution =
            receive(self.stream, self.limit)?;
        self.link_outputs.clone_from(&resolution.outputs);
        Ok(resolution)
    }

    fn reset_dependencies(&mut self) {
        self.link_outputs.clear();
    }

    fn link_outputs(&self) -> Option<&LinkOutputs> {
        Some(&self.link_outputs)
    }

    fn trace_context(&self) -> Option<crate::latency_trace::TraceContext> {
        self.trace
    }

    fn progress(&mut self, progress: NativeProgress) -> Result<()> {
        send(self.stream, &Event::Progress(progress), self.limit)
    }

    fn early_groups(&self) -> EarlyGroups {
        self.early.clone()
    }

    fn early_artifact(&mut self, receipt: EarlyArtifactReceipt) -> Result<()> {
        send(self.stream, &Event::EarlyArtifact(receipt), self.limit)
    }

    fn manifest(&mut self, tree: TreeId) -> Result<TreeManifest> {
        send(self.stream, &Event::NeedTree(tree), self.limit)?;
        receive(self.stream, self.limit)
    }

    fn open_blob(&mut self, tree: TreeId, blob: BlobRef) -> Result<Option<InputBlob>> {
        send(self.stream, &Event::NeedBlob { tree, blob }, self.limit)?;
        match receive(self.stream, self.limit)? {
            InputSource::Unavailable => Ok(None),
            InputSource::Stream => Ok(Some(InputBlob::new(
                Box::new(self.stream.blob_reader(blob.size)),
                blob.size,
                true,
            ))),
            InputSource::Descriptor(token) => {
                let descriptors = self
                    .stream
                    .descriptors()
                    .context("private descriptor channel unavailable")?;
                let file = descriptors.receive_input(token, blob)?;
                Ok(Some(InputBlob::new(Box::new(file), blob.size, false)))
            }
        }
    }
}

/// Complete one action in the daemon. Only declared input trees/blobs are
/// requested. The caller reads verified outputs through the active result pin.
pub fn serve_action(
    client: &NativeCacheClient,
    policy: &NativeNamespacePolicy,
    mut stream: DaemonStream,
    registry: &super::result_session::Registry,
    uid: u32,
) -> Result<()> {
    let client = client.clone().for_action(stream.action());
    serve_inner(&client, policy, &mut stream, registry, uid)
        .map_err(|error| client.recover_error(error))
}

#[derive(Serialize, Deserialize)]
struct ActionOffer<S> {
    trace: Option<crate::latency_trace::TraceContext>,
    spec: S,
    mode: ActionMode,
    selected: BTreeSet<String>,
    retained: BTreeSet<Ticket>,
    early: BTreeMap<String, Ticket>,
}

fn validate_offer(
    policy: &NativeNamespacePolicy,
    spec: &ExecutionSpec,
    trace: Option<crate::latency_trace::TraceContext>,
    selected: &BTreeSet<String>,
    early: &BTreeMap<String, Ticket>,
) -> Result<()> {
    ensure!(
        trace.is_none_or(crate::latency_trace::TraceContext::valid),
        "invalid namespace trace context"
    );
    ensure!(
        selected.iter().all(|name| spec.outputs.contains_key(name)),
        "undeclared selected result output"
    );
    ensure!(
        spec.platform == policy.platform,
        "native namespace platform mismatch"
    );
    ensure!(
        early
            .keys()
            .all(|name| spec.early_outputs.contains(name) && !selected.contains(name)),
        "invalid early intermediate request"
    );
    Ok(())
}

#[expect(
    clippy::too_many_lines,
    reason = "one connection owns the result delivery protocol and its state transitions"
)]
fn serve_inner(
    client: &NativeCacheClient,
    policy: &NativeNamespacePolicy,
    stream: &mut DaemonStream,
    registry: &super::result_session::Registry,
    uid: u32,
) -> Result<()> {
    let ActionOffer {
        trace,
        spec,
        mode,
        selected,
        retained,
        early,
    }: ActionOffer<ExecutionSpec> = receive(stream, policy.max_metadata_bytes)?;
    validate_offer(policy, &spec, trace, &selected, &early)?;
    let retained = super::result_session::resolve_groups(retained, Some((registry, uid)))?;
    let early = super::result_session::early_groups(early, &retained)?;
    let build_policy = policy.build_policy(mode);
    let mut inputs = RemoteInputs {
        stream,
        limit: policy.max_metadata_bytes,
        trace,
        early,
        link_outputs: BTreeMap::new(),
    };
    let mut outcome = client.acquire_action(&spec, &mut inputs, &build_policy, &selected)?;
    loop {
        match outcome {
            Outcome::Failed { source, failure } => {
                send(
                    inputs.stream,
                    &Event::Failed { source, failure },
                    policy.event_limit()?,
                )?;
                return Ok(());
            }
            Outcome::Ready {
                source,
                mut delivery,
                manifest,
            } => {
                let effective_spec = inputs.effective_spec(&spec)?;
                let mut selected = selected.clone();
                selected.extend(inputs.link_outputs.keys().cloned());
                let blobs = validate_manifest(
                    &effective_spec,
                    &manifest,
                    policy.max_result_bytes,
                    Some(&selected),
                )?;
                let renewal = delivery.renewal(build_policy.renewal_interval)?;
                send(
                    inputs.stream,
                    &Event::Ready {
                        source,
                        manifest: manifest.clone(),
                    },
                    policy.max_metadata_bytes,
                )?;
                if source == NativeBuildSource::Hit {
                    let missing = match receive(inputs.stream, policy.max_metadata_bytes)? {
                        ResultRequest::Compare(missing) => missing,
                        // The caller can decline the semantic receipt before
                        // requesting bytes or publishing retention groups.
                        ResultRequest::Finish => {
                            drop(renewal);
                            drop(delivery);
                            send(inputs.stream, &Event::Done, policy.max_metadata_bytes)?;
                            return Ok(());
                        }
                        ResultRequest::Blobs { .. } => {
                            bail!("expected native result comparison before delivery")
                        }
                    };
                    ensure!(
                        missing.iter().all(|(id, size)| blobs.get(id) == Some(size)),
                        "invalid missing result closure"
                    );
                    if manifest.success()
                        && !spec.discovers_dependencies()
                        && let Some(replacement) = delivery.consider_recompute(
                            &spec,
                            missing,
                            &mut inputs,
                            &build_policy,
                        )?
                    {
                        drop(renewal);
                        outcome = replacement;
                        continue;
                    }
                    send(
                        inputs.stream,
                        &Event::DeliveryAccepted,
                        policy.max_metadata_bytes,
                    )?;
                }
                renewal.finish()?;
                let stream = &mut *inputs.stream;
                delivery.with_download(build_policy.renewal_interval, &blobs, |download| {
                    serve_result_bytes(stream, policy.max_metadata_bytes, &blobs, download)
                })?;
                // Closing a connection-owned result lease is independent of local
                // file installation. Send completion only after all transfers and
                // their validation have finished.
                if manifest.success() {
                    for group in retained.values() {
                        delivery.retain(group, &manifest, build_policy.renewal_interval)?;
                    }
                }
                drop(delivery);
                send(stream, &Event::Done, policy.max_metadata_bytes)?;
                return Ok(());
            }
        }
    }
}

fn serve_result_bytes(
    stream: &mut DaemonStream,
    limit: u64,
    blobs: &BTreeMap<ContentId, u64>,
    download: &mut BlobDownload<'_>,
) -> Result<()> {
    loop {
        match receive(stream, limit)? {
            ResultRequest::Finish => break,
            ResultRequest::Compare(_) => {
                bail!("unexpected repeated result comparison")
            }
            ResultRequest::Blobs {
                requested,
                descriptors,
            } => {
                ensure!(
                    valid_result_batch(&requested),
                    "invalid native result request batch"
                );
                ensure!(
                    requested
                        .iter()
                        .all(|blob| blobs.get(&blob.id) == Some(&blob.size)),
                    "undeclared native result blob"
                );
                if let Some(token) = descriptors {
                    let channel = stream
                        .descriptors()
                        .context("private result descriptor transport unavailable")?;
                    let mut files = channel.receive(token, requested)?;
                    // Each decoder writes and verifies the actual private file
                    // that the caller will install. No temporary relay file,
                    // payload IPC, or second byte-copy/hash is necessary.
                    download(&mut files)?;
                    for (blob, file) in &files {
                        ensure!(
                            file.len()? == blob.size,
                            "invalid verified result descriptor length"
                        );
                    }
                    drop(files);
                    send(stream, &Event::DescriptorsReady(token), limit)?;
                } else {
                    // Private userspace mounts must be written by their
                    // owner, even if a descriptor channel is available.
                    // The ordinary bounded, verified stream is also their
                    // result transport.
                    let mut files = requested
                        .into_iter()
                        .map(|blob| Ok((blob, ResultTarget::buffered(blob)?)))
                        .collect::<Result<Vec<_>>>()?;
                    download(&mut files)?;
                    let mut writer = BufWriter::with_capacity(stream.chunk_bytes(), &mut *stream);
                    for (_, file) in files {
                        file.write_to(&mut writer)?;
                    }
                    writer.flush()?;
                }
            }
        }
    }
    Ok(())
}

pub struct ActionSubmission {
    pub(crate) dependency_resolver: Option<super::client::OriginDependencyResolver>,
    pub spec: ExecutionSpec,
    pub mode: ActionMode,
    pub inputs: Vec<PreparedTree>,
    pub destinations: BTreeMap<String, PathBuf>,
    pub retained: BTreeSet<crate::build_runtime::wire::Ticket>,
    pub native_descriptors: Option<Arc<NativeDescriptors>>,
    pub relocate_split_dwarf: bool,
    pub(crate) gcov_delivery:
        Option<Arc<crate::compiler::artifact_relocation::gcov::CoverageDelivery>>,
}

pub async fn run_action(
    connection: SharedConnection,
    chunk_bytes: usize,
    policy: NativeNamespacePolicy,
    submission: ActionSubmission,
) -> Result<NativeBuildResult> {
    let ActionSubmission {
        dependency_resolver,
        spec,
        mode,
        inputs,
        destinations,
        retained,
        native_descriptors,
        relocate_split_dwarf,
        gcov_delivery,
    } = submission;
    let mut build_policy = policy.build_policy(mode);
    build_policy.relocate_split_dwarf = relocate_split_dwarf;
    build_policy.gcov_delivery = gcov_delivery;
    ensure!(
        spec.platform == policy.platform,
        "native namespace platform mismatch"
    );
    let activity = crate::server::activity::current();
    let action = super::action::ActionControl::new(std::time::Duration::from_secs(
        policy.build_timeout_secs,
    ))?;
    let cancellation = action.cancellation().clone().drop_guard();
    let result = connection_task(connection, move |connection| {
        crate::server::activity::sync_scope(activity, || {
            let mut inputs =
                LocalInputs::new(&spec, &inputs)?.with_dependency_resolver(dependency_resolver);
            let destinations = verify_destinations(&spec, &destinations)?;
            ensure!(
                matches!(
                    connection.transfer(TransferRequest::NativeStart)?,
                    TransferReply::Ack
                ),
                "unexpected native stream start response"
            );
            let result = run_inner(
                &mut pipe::CallerStream::new(connection, chunk_bytes, native_descriptors, action),
                &policy,
                &spec,
                &build_policy,
                &mut inputs,
                &destinations,
                retained,
            );
            let completed = result.is_ok();
            let request = if completed {
                TransferRequest::NativeEnd
            } else {
                TransferRequest::Abort
            };
            let close = connection.transfer(request);
            if completed {
                ensure!(
                    matches!(close?, TransferReply::Ack),
                    "unexpected native stream end response"
                );
            }
            result
        })
    })
    .await;
    drop(cancellation);
    result
}

fn send_offer(
    stream: &mut pipe::CallerStream<'_>,
    spec: &ExecutionSpec,
    mode: ActionMode,
    destinations: &super::intermediate::Destinations,
    mut retained: BTreeSet<Ticket>,
    limit: u64,
) -> Result<()> {
    let selected = destinations.eager.keys().cloned().collect::<BTreeSet<_>>();
    retained.extend(destinations.sessions());
    send(
        stream,
        &ActionOffer {
            trace: crate::server::activity::trace_context(),
            spec,
            mode,
            selected,
            retained,
            early: destinations.early_sessions(spec),
        },
        limit,
    )
}

fn run_inner(
    stream: &mut pipe::CallerStream<'_>,
    policy: &NativeNamespacePolicy,
    spec: &ExecutionSpec,
    build_policy: &NativeBuildPolicy,
    inputs: &mut LocalInputs<'_>,
    destinations: &BTreeMap<String, PathBuf>,
    retained: BTreeSet<crate::build_runtime::wire::Ticket>,
) -> Result<NativeBuildResult> {
    let limit = policy.max_metadata_bytes;
    let initial_destinations = destinations;
    let destinations = super::intermediate::Destinations::new(
        spec,
        destinations.clone(),
        build_policy.artifact_delivery(),
    )?;
    let delivery_umask = crate::util::current_umask();
    send_offer(
        stream,
        spec,
        build_policy.mode,
        &destinations,
        retained,
        limit,
    )?;
    let mut buffer = vec![0; stream.chunk_bytes()];
    let event_limit = policy.event_limit()?;
    let mut next = None;
    let early = EarlyInstall {
        requested: &spec.early_outputs,
        destinations: &destinations,
        umask: delivery_umask,
        max_result_bytes: policy.max_result_bytes,
    };
    loop {
        stream.action().check()?;
        let event = match next.take() {
            Some(event) => event,
            None => receive_result_event(stream, inputs, &mut buffer, limit, event_limit, &early)?,
        };
        match event {
            Event::Ready { source, manifest } => {
                crate::server::activity::phase(crate::server::activity::Phase::RestoreOutputs);
                let effective_spec = inputs.effective_spec(spec)?;
                let late_destinations = inputs.final_destinations(
                    &effective_spec,
                    initial_destinations,
                    &destinations,
                )?;
                let final_destinations = late_destinations.as_ref().unwrap_or(&destinations);
                let (prepared, _) = prepare_result(
                    &effective_spec,
                    &manifest,
                    &final_destinations.eager,
                    inputs,
                    policy.max_result_bytes,
                    delivery_umask,
                    build_policy.artifact_delivery(),
                )?;
                if source == NativeBuildSource::Hit {
                    let _interval = TraceInterval::new(IntervalKind::ResultComparison);
                    send(stream, &ResultRequest::Compare(prepared.missing()), limit)?;
                    match receive_result_event(
                        stream,
                        inputs,
                        &mut buffer,
                        limit,
                        event_limit,
                        &early,
                    )? {
                        Event::DeliveryAccepted => {}
                        replacement @ (Event::Ready {
                            source: NativeBuildSource::Worker(_),
                            ..
                        }
                        | Event::Failed { .. }) => {
                            drop(prepared);
                            next = Some(replacement);
                            continue;
                        }
                        _ => bail!("unexpected result comparison decision"),
                    }
                }
                let output = finish_result(
                    stream,
                    prepared,
                    limit,
                    final_destinations,
                    &manifest,
                    delivery_umask,
                )?;
                return Ok(NativeBuildResult {
                    source,
                    output,
                    manifest: manifest.success().then_some(manifest),
                });
            }
            Event::Failed { source, failure } => {
                return Ok(NativeBuildResult {
                    source,
                    output: failed_output(failure)?,
                    manifest: None,
                });
            }
            _ => bail!("unexpected native action completion"),
        }
    }
}

fn finish_result(
    stream: &mut pipe::CallerStream<'_>,
    prepared: PreparedResult<'_>,
    limit: u64,
    destinations: &super::intermediate::Destinations,
    manifest: &ResultManifest,
    delivery_umask: Option<u32>,
) -> Result<std::process::Output> {
    let staged = download_result_bytes(stream, prepared, limit)?;
    {
        let _interval = TraceInterval::new(IntervalKind::ResultFinalize);
        ensure!(
            matches!(receive(stream, limit)?, Event::Done),
            "unexpected native result completion"
        );
    }
    let _interval = TraceInterval::new(IntervalKind::ResultInstall);
    staged.install_action(stream.action(), destinations, manifest, delivery_umask)
}

fn download_result_bytes(
    stream: &mut pipe::CallerStream<'_>,
    prepared: PreparedResult<'_>,
    limit: u64,
) -> Result<StagedResult> {
    let staged = prepared.download(|files| {
        // Preserve the result plan's order, while keeping direct transfer
        // for ordinary files in a mixed FUSE/ordinary batch. Classify
        // before any request is sent, since descriptor tokens and payload
        // frames cannot be retried after consumption.
        let direct = files
            .iter()
            .map(|(_, file)| {
                if stream.descriptors().is_some() {
                    file.as_file()
                        .map_or(Ok(false), |file| descriptors::can_transfer(file))
                } else {
                    Ok(false)
                }
            })
            .collect::<Result<Vec<_>>>()?;
        let mut start = 0;
        while start < files.len() {
            let mode = direct[start];
            let end = start
                + direct[start..]
                    .iter()
                    .take_while(|&&value| value == mode)
                    .count();
            download_result_run(stream, &mut files[start..end], mode, limit)?;
            start = end;
        }
        Ok(())
    })?;
    send(stream, &ResultRequest::Finish, limit)?;
    Ok(staged)
}

fn download_result_run(
    stream: &mut pipe::CallerStream<'_>,
    files: &mut [(BlobRef, ResultTarget)],
    direct: bool,
    limit: u64,
) -> Result<()> {
    let requested = files.iter().map(|(blob, _)| *blob).collect::<Vec<_>>();
    let descriptors = if direct {
        Some(
            stream
                .descriptors()
                .context("missing result descriptor channel")?
                .send(files)?,
        )
    } else {
        None
    };
    send(
        stream,
        &ResultRequest::Blobs {
            requested,
            descriptors,
        },
        limit,
    )?;
    if let Some(token) = descriptors {
        ensure!(
            matches!(receive(stream, limit)?, Event::DescriptorsReady(actual) if actual == token),
            "unexpected native result descriptor completion"
        );
        for (blob, file) in files {
            ensure!(
                file.len()? == blob.size,
                "invalid staged result descriptor length"
            );
        }
    } else {
        // Ordered exact-length frames, independently verified at the caller.
        for (blob, destination) in files {
            copy_verified(stream.take(blob.size), *blob, destination)?;
        }
    }
    Ok(())
}

/// Drain input and progress messages until a result transition is reached.
struct EarlyInstall<'a> {
    requested: &'a BTreeSet<String>,
    destinations: &'a super::intermediate::Destinations,
    umask: Option<u32>,
    max_result_bytes: u64,
}

fn receive_result_event(
    stream: &mut pipe::CallerStream<'_>,
    inputs: &mut LocalInputs<'_>,
    buffer: &mut [u8],
    limit: u64,
    event_limit: u64,
    early: &EarlyInstall<'_>,
) -> Result<Event> {
    loop {
        match receive(stream, event_limit)? {
            Event::Progress(progress) => progress.apply(),
            Event::DependencyDemand(demand) => {
                let resolution = inputs.resolve_dependency(&demand)?;
                send(stream, &resolution, limit)?;
            }
            Event::EarlyArtifact(receipt) => {
                ensure!(
                    receipt.blob.size <= early.max_result_bytes,
                    "early output exceeds result size limit"
                );
                early.destinations.install_early(
                    early.requested,
                    receipt,
                    early.umask,
                    stream.action(),
                )?;
            }
            Event::NeedTree(id) => {
                let manifest = inputs.tree(id)?.manifest();
                send(stream, manifest, limit)?;
            }
            Event::NeedBlob { tree, blob } => {
                let Some(source) = inputs.open_source(tree, blob)? else {
                    send(stream, &InputSource::Unavailable, limit)?;
                    continue;
                };
                if let crate::build_runtime::OpenedBlob::File(file) = &source
                    && let Some(descriptors) = stream.descriptors()
                    && descriptors::can_transfer(file)?
                {
                    let token = descriptors.send_input(file)?;
                    send(stream, &InputSource::Descriptor(token), limit)?;
                    continue;
                }
                let mut reader = source.into_reader();
                send(stream, &InputSource::Stream, limit)?;
                let mut remaining = blob.size;
                while remaining > 0 {
                    let count = usize::try_from(remaining.min(u64::try_from(buffer.len())?))?;
                    reader.read_exact(&mut buffer[..count])?;
                    stream.write_all(&buffer[..count])?;
                    remaining -= u64::try_from(count)?;
                }
            }
            event => return Ok(event),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{fs, io::Seek, os::unix::net::UnixDatagram};

    async fn request(
        exchange: &mut NativeExchange,
        value: &(impl Serialize + Sync),
        limit: u64,
    ) -> Result<()> {
        let mut encoded = Vec::new();
        send(&mut encoded, value, limit)?;
        for chunk in encoded.chunks(64) {
            exchange.write(chunk.to_vec()).await?;
        }
        Ok(())
    }

    #[tokio::test]
    async fn file_input_does_not_require_payload_frames() -> Result<()> {
        let (caller, daemon) = UnixDatagram::pair()?;
        let caller = NativeDescriptors::new(caller);
        let temp = tempfile::NamedTempFile::new()?;
        let payload = vec![0x31; 2 * 1024 * 1024];
        fs::write(temp.path(), &payload)?;
        let file = fs::File::open(temp.path())?;
        let blob = BlobRef {
            id: ContentId::of(&payload),
            size: u64::try_from(payload.len())?,
        };
        let tree = TreeId([0; 32]);
        let limit = 4096;
        let mut exchange = NativeExchange::start(
            256,
            Duration::from_secs(5),
            Some(Arc::new(NativeDescriptors::new(daemon))),
            move |mut stream| {
                let mut inputs = RemoteInputs {
                    stream: &mut stream,
                    limit,
                    trace: None,
                    early: BTreeMap::new(),
                    link_outputs: BTreeMap::new(),
                };
                let source = inputs.open_blob(tree, blob)?.context("missing input")?;
                let mut received = Vec::new();
                copy_verified(source, blob, &mut received)?;
                assert_eq!(received, payload);
                send(&mut stream, &Event::Done, limit)
            },
        )?;
        let message = exchange.read().await?;
        assert!(
            matches!(receive(&mut message.as_slice(), limit)?, Event::NeedBlob { tree: actual, blob: requested } if actual == tree && requested == blob)
        );
        let token = caller.send_input(&file)?;
        request(&mut exchange, &InputSource::Descriptor(token), limit).await?;
        let message = exchange.read().await?;
        assert!(matches!(
            receive(&mut message.as_slice(), limit)?,
            Event::Done
        ));
        exchange.finish().await?;
        Ok(())
    }

    #[tokio::test]
    async fn private_descriptor_channel_accepts_caller_streamed_inputs_and_results() -> Result<()> {
        let (caller, daemon) = UnixDatagram::pair()?;
        let caller = NativeDescriptors::new(caller);
        let input = b"private mount input";
        let result = b"private mount output";
        let normal = b"ordinary output";
        let blob = |data: &[u8]| BlobRef {
            id: ContentId::of(data),
            size: data.len() as u64,
        };
        let source = blob(input);
        let streamed = blob(result);
        let direct = blob(normal);
        let tree = TreeId([0; 32]);
        let limit = 4096;
        let mut exchange = NativeExchange::start(
            256,
            Duration::from_secs(5),
            Some(Arc::new(NativeDescriptors::new(daemon))),
            move |mut stream| {
                let mut inputs = RemoteInputs {
                    stream: &mut stream,
                    limit,
                    trace: None,
                    early: BTreeMap::new(),
                    link_outputs: BTreeMap::new(),
                };
                let source_reader = inputs.open_blob(tree, source)?.context("missing input")?;
                let mut received = Vec::new();
                copy_verified(source_reader, source, &mut received)?;
                assert_eq!(received, input);
                let declared =
                    BTreeMap::from([(streamed.id, streamed.size), (direct.id, direct.size)]);
                serve_result_bytes(&mut stream, limit, &declared, &mut |files| {
                    for (blob, file) in files {
                        let data = if *blob == streamed {
                            result.as_slice()
                        } else {
                            normal.as_slice()
                        };
                        copy_verified(data, *blob, file)?;
                    }
                    Ok(())
                })
            },
        )?;
        let message = exchange.read().await?;
        assert!(
            matches!(receive(&mut message.as_slice(), limit)?, Event::NeedBlob { tree: actual, blob: requested } if actual == tree && requested == source)
        );
        request(&mut exchange, &InputSource::Stream, limit).await?;
        exchange.write(input.to_vec()).await?;
        let mut direct_file = ProtectedFile::open(tempfile::tempfile)?;
        let token = caller.send(&[(direct, ResultTarget::from_file(direct_file.try_clone()?))])?;
        request(
            &mut exchange,
            &ResultRequest::Blobs {
                requested: vec![direct],
                descriptors: Some(token),
            },
            limit,
        )
        .await?;
        let response = exchange.read().await?;
        assert!(
            matches!(receive(&mut response.as_slice(), limit)?, Event::DescriptorsReady(actual) if actual == token)
        );
        request(
            &mut exchange,
            &ResultRequest::Blobs {
                requested: vec![streamed],
                descriptors: None,
            },
            limit,
        )
        .await?;
        assert_eq!(exchange.read().await?, result);
        request(&mut exchange, &ResultRequest::Finish, limit).await?;
        exchange.finish().await?;
        direct_file.rewind()?;
        let mut received = Vec::new();
        direct_file.read_to_end(&mut received)?;
        assert_eq!(received, normal);
        Ok(())
    }

    #[tokio::test]
    async fn descriptor_delivery_uses_only_metadata_on_the_control_stream() -> Result<()> {
        let (caller, daemon) = UnixDatagram::pair()?;
        let caller = NativeDescriptors::new(caller);
        let payload = vec![0xa5; 2 * 1024 * 1024];
        let blob = BlobRef {
            id: ContentId::of(&payload),
            size: u64::try_from(payload.len())?,
        };
        let files = [(blob, ResultTarget::temporary()?)];
        let token = caller.send(&files)?;
        let declared = BTreeMap::from([(blob.id, blob.size)]);
        let expected = payload.clone();
        let limit = 4096;
        let mut exchange = NativeExchange::start(
            64,
            Duration::from_secs(5),
            Some(Arc::new(NativeDescriptors::new(daemon))),
            move |mut stream| {
                serve_result_bytes(&mut stream, limit, &declared, &mut |files| {
                    for (actual, target) in files {
                        assert_eq!(*actual, blob);
                        copy_verified(payload.as_slice(), *actual, target)?;
                    }
                    Ok(())
                })
            },
        )?;
        request(
            &mut exchange,
            &ResultRequest::Blobs {
                requested: vec![blob],
                descriptors: Some(token),
            },
            limit,
        )
        .await?;
        let reply = exchange.read().await?;
        assert!(
            matches!(receive(&mut reply.as_slice(), limit)?, Event::DescriptorsReady(actual) if actual == token)
        );
        request(&mut exchange, &ResultRequest::Finish, limit).await?;
        exchange.finish().await?;
        let [(_, file)] = files;
        assert_eq!(file.into_bytes()?, expected);
        Ok(())
    }

    #[tokio::test]
    async fn descriptor_delivery_never_acknowledges_undeclared_or_corrupt_content() -> Result<()> {
        for corrupt in [false, true] {
            let (caller, daemon) = UnixDatagram::pair()?;
            let caller = NativeDescriptors::new(caller);
            let blob = BlobRef {
                id: ContentId::of(b"good"),
                size: 4,
            };
            let output = tempfile::NamedTempFile::new()?;
            let token = caller.send(&[(
                blob,
                ResultTarget::from_file(ProtectedFile::open(|| output.reopen())?),
            )])?;
            let declared = if corrupt {
                BTreeMap::from([(blob.id, blob.size)])
            } else {
                BTreeMap::new()
            };
            let limit = 4096;
            let mut exchange = NativeExchange::start(
                64,
                Duration::from_secs(5),
                Some(Arc::new(NativeDescriptors::new(daemon))),
                move |mut stream| {
                    serve_result_bytes(&mut stream, limit, &declared, &mut |files| {
                        assert!(corrupt, "undeclared result reached download");
                        for (blob, target) in files {
                            copy_verified(b"evil".as_slice(), *blob, target)?;
                        }
                        Ok(())
                    })
                },
            )?;
            request(
                &mut exchange,
                &ResultRequest::Blobs {
                    requested: vec![blob],
                    descriptors: Some(token),
                },
                limit,
            )
            .await?;
            assert!(exchange.read().await.is_err());
            // The error may leave partial private staging, but never a
            // successful acknowledgment or a published destination.
            if !corrupt {
                assert_eq!(fs::read(output.path())?, [] as [u8; 0]);
            }
        }
        Ok(())
    }
}
