//! Connection-owned blob transport. Paths returned by a daemon are never
//! meaningful in a caller's potentially different filesystem namespace.
#[cfg(all(feature = "dist-client", target_os = "linux"))]
use crate::errors::Context;
use crate::errors::{Result, bail};
use crate::protocol::{Request, TransferReply, TransferRequest};
use anyhow::ensure;
use std::time::Duration;

use super::{ConnectionRole, NativeClient};

#[cfg(all(feature = "dist-client", target_os = "linux"))]
use std::sync::Arc;

pub(super) struct TransferSession {
    chunk_bytes: usize,
    #[cfg(all(feature = "dist-client", target_os = "linux"))]
    native: Option<NativeTransfer>,
}

impl TransferSession {
    pub(super) fn new(chunk_bytes: usize, client: &NativeClient, role: &ConnectionRole) -> Self {
        let _ = (client, role);
        Self {
            chunk_bytes,
            #[cfg(all(feature = "dist-client", target_os = "linux"))]
            native: client
                .native()
                .map(|native| NativeTransfer::new(Arc::clone(native), role, client)),
        }
    }

    pub(super) const fn chunk_bytes(&self) -> usize {
        self.chunk_bytes
    }

    pub(super) fn control_budget(&self, request: &Request, ordinary: Duration) -> Duration {
        // A live namespace read can wait for a queued compiler, not just for metadata.
        #[cfg(all(feature = "dist-client", target_os = "linux"))]
        if matches!(request, Request::Transfer(TransferRequest::NativeRead))
            && let Some(exchange) = self
                .native
                .as_ref()
                .and_then(|native| native.native_exchange.as_ref())
        {
            return exchange.remaining();
        }
        let _ = request;
        ordinary
    }

    /// The opening connection is the lifetime handle for an entire build,
    /// not an idle RPC client. Other connections use its retained objects.
    pub(super) fn owns_intermediate(&self) -> bool {
        #[cfg(all(feature = "dist-client", target_os = "linux"))]
        {
            self.native.as_ref().is_some_and(NativeTransfer::owns_lease)
        }
        #[cfg(not(all(feature = "dist-client", target_os = "linux")))]
        {
            false
        }
    }

    /// The public daemon may serve authenticated intermediate requests without
    /// a namespace handshake; only native action streams require this opt-in.
    pub(super) fn handshake(&mut self) -> Option<crate::protocol::NativeNamespacePolicy> {
        #[cfg(all(feature = "dist-client", target_os = "linux"))]
        {
            self.native.as_mut().map(|native| {
                native.handshaken = true;
                native.client.namespace_policy().clone()
            })
        }
        #[cfg(not(all(feature = "dist-client", target_os = "linux")))]
        {
            None
        }
    }

    #[cfg(all(feature = "dist-client", target_os = "linux"))]
    pub(super) async fn retained_descriptor(
        &mut self,
        request: TransferRequest,
    ) -> Result<Option<std::fs::File>> {
        let native = self
            .native
            .as_mut()
            .context("native scheduler configuration required")?;
        Ok(native.open_retained(request).await?.map(|(file, _)| file))
    }

    pub(super) async fn handle(&mut self, request: TransferRequest) -> Result<TransferReply> {
        ensure!(
            self.chunk_bytes > 0,
            "IPC frame limit is too small for namespace transfers"
        );
        #[cfg(all(feature = "dist-client", target_os = "linux"))]
        {
            let native = self
                .native
                .as_mut()
                .context("native scheduler configuration required")?;
            if request.is_intermediate() {
                return native.handle_intermediate(request, self.chunk_bytes).await;
            }
            let reply = native.handle_action(request, self.chunk_bytes).await;
            if reply.is_err() {
                native.abort();
            }
            reply
        }
        #[cfg(not(all(feature = "dist-client", target_os = "linux")))]
        {
            let _ = request;
            bail!("native scheduler configuration required")
        }
    }
}

/// Resources bound to one authenticated connection and one native client.
/// The client is configured at connection setup, not by an individual RPC.
#[cfg(all(feature = "dist-client", target_os = "linux"))]
struct NativeTransfer {
    client: Arc<crate::compiler::NativeCompilerClient>,
    uid: u32,
    handshaken: bool,
    native_exchange: Option<crate::dist::native::broker::NativeExchange>,
    native_descriptors: Option<Arc<crate::dist::native::broker::NativeDescriptors>>,
    // The opening connection owns the lease even when other connections read it.
    intermediate: Option<Arc<crate::dist::native::result_session::NativeResultSession>>,
    intermediate_read: Option<IntermediateRead>,
    #[cfg(feature = "dist-server")]
    broker: Option<Arc<super::shared::digests::Broker>>,
    #[cfg(feature = "dist-server")]
    rust_toolchain: Option<super::shared::installations::rust::RustMountLease>,
}

#[cfg(all(feature = "dist-client", target_os = "linux"))]
struct IntermediateRead {
    file: tokio::fs::File,
    remaining: u64,
    // Preserve the shared verified inode through the entire IPC stream.
    // Package manifests use the same chunk transport without a retained pin.
    _verified: Option<Arc<sccache_build::process_spawn::ProtectedFile>>,
}

#[cfg(all(feature = "dist-client", target_os = "linux"))]
impl IntermediateRead {
    fn new(
        file: std::fs::File,
        remaining: u64,
        verified: Option<Arc<sccache_build::process_spawn::ProtectedFile>>,
    ) -> Self {
        Self {
            file: tokio::fs::File::from_std(file),
            remaining,
            _verified: verified,
        }
    }
}

#[cfg(all(feature = "dist-client", target_os = "linux"))]
impl NativeTransfer {
    fn new(
        client: Arc<crate::compiler::NativeCompilerClient>,
        role: &ConnectionRole,
        node: &NativeClient,
    ) -> Self {
        let _ = node;
        let (uid, native_descriptors) = match role {
            ConnectionRole::SharedPublic { peer, .. } => (peer.uid(), None),
            ConnectionRole::PrivateExecutor {
                uid,
                native_descriptors,
            } => (*uid, Some(Arc::clone(native_descriptors))),
            ConnectionRole::Ordinary => {
                // SAFETY: geteuid only queries process credentials.
                (unsafe { libc::geteuid() }, None)
            }
        };
        Self {
            client,
            uid,
            handshaken: false,
            native_exchange: None,
            native_descriptors,
            intermediate: None,
            intermediate_read: None,
            #[cfg(feature = "dist-server")]
            broker: node.memo_broker.clone(),
            #[cfg(feature = "dist-server")]
            rust_toolchain: None,
        }
    }

    async fn open_retained(
        &self,
        request: TransferRequest,
    ) -> Result<
        Option<(
            std::fs::File,
            Option<Arc<sccache_build::process_spawn::ProtectedFile>>,
        )>,
    > {
        let uid = self.uid;
        match request {
            TransferRequest::IntermediateRead { session, blob } => {
                let group = self.client.intermediate(uid, session)?;
                let file = Box::pin(group.read_async(blob)).await?;
                let (file, verified) = file.into_parts();
                Ok(Some((file, Some(verified))))
            }
            TransferRequest::IntermediatePackage {
                session,
                identity,
                upstream,
                path,
                offline,
            } => {
                let group = self.client.intermediate(uid, session)?;
                let file = tokio::task::spawn_blocking(move || {
                    let Some(package) = group.retain_package(identity, upstream, path, offline)?
                    else {
                        return Ok::<_, anyhow::Error>(None);
                    };
                    Ok(Some(package.open_metadata()?))
                })
                .await??;
                Ok(file.map(|file| (file, None)))
            }
            TransferRequest::IntermediatePackageReceipt { session, receipt } => {
                let group = self.client.intermediate(uid, session)?;
                let package = group.retained_package(receipt)?;
                Ok(Some((package.open_metadata()?, None)))
            }
            _ => bail!("invalid retained descriptor request"),
        }
    }

    const fn owns_lease(&self) -> bool {
        #[cfg(feature = "dist-server")]
        if self.rust_toolchain.is_some() {
            return true;
        }
        self.intermediate.is_some()
    }

    #[cfg(feature = "dist-server")]
    async fn acquire_rust_toolchain(
        &mut self,
        request: crate::rust_toolchain::ReleaseRequest,
        offline: bool,
    ) -> Result<TransferReply> {
        ensure!(
            self.rust_toolchain.is_none(),
            "Rust installation already selected on this connection"
        );
        let broker = self
            .broker
            .clone()
            .context("managed toolchain broker unavailable")?;
        let client = Arc::clone(&self.client);
        let lease = tokio::task::spawn_blocking(move || {
            broker.acquire_rust_toolchain(&client, &request, offline)
        })
        .await??;
        let root = lease.root().to_owned();
        self.rust_toolchain = Some(lease);
        Ok(TransferReply::RustToolchainRoot(root))
    }

    async fn handle_intermediate(
        &mut self,
        request: TransferRequest,
        chunk_bytes: usize,
    ) -> Result<TransferReply> {
        use tokio::io::AsyncReadExt;
        let uid = self.uid;
        match request {
            #[cfg(feature = "dist-server")]
            TransferRequest::RustToolchain { request, offline } => {
                self.acquire_rust_toolchain(request, offline).await
            }
            TransferRequest::IntermediateOpen => {
                ensure!(
                    self.intermediate.is_none(),
                    "intermediate session already open"
                );
                let client = Arc::clone(&self.client);
                let (token, session) =
                    tokio::task::spawn_blocking(move || client.open_intermediate(uid)).await??;
                self.intermediate = Some(session);
                Ok(TransferReply::IntermediateOpened(token))
            }
            TransferRequest::IntermediateAuthorize { session, blobs } => {
                self.client.intermediate(uid, session)?.authorize(&blobs)?;
                Ok(TransferReply::Ack)
            }
            TransferRequest::IntermediateProjectArchives { session, originals } => {
                let group = self.client.intermediate(uid, session)?;
                let outcomes =
                    tokio::task::spawn_blocking(move || group.project_archives(&originals))
                        .await??;
                Ok(TransferReply::IntermediateProjected(outcomes))
            }
            request @ (TransferRequest::IntermediateRead { .. }
            | TransferRequest::IntermediatePackage { .. }
            | TransferRequest::IntermediatePackageReceipt { .. }) => {
                ensure!(
                    self.intermediate_read.is_none(),
                    "intermediate read already active"
                );
                let Some((file, verified)) = self.open_retained(request).await? else {
                    return Ok(TransferReply::ReadStarted(None));
                };
                let size = file.metadata()?.len();
                if size != 0 {
                    self.intermediate_read = Some(IntermediateRead::new(file, size, verified));
                }
                Ok(TransferReply::ReadStarted(Some(size)))
            }
            TransferRequest::IntermediateChunk => {
                let reader = self
                    .intermediate_read
                    .as_mut()
                    .context("no intermediate read active")?;
                let size = usize::try_from(reader.remaining.min(chunk_bytes as u64))?;
                ensure!(size != 0, "invalid intermediate chunk limit");
                let mut bytes = vec![0; size];
                reader.file.read_exact(&mut bytes).await?;
                reader.remaining -= size as u64;
                if reader.remaining == 0 {
                    self.intermediate_read = None;
                }
                Ok(TransferReply::Chunk(bytes.into()))
            }
            _ => bail!("invalid intermediate request"),
        }
    }

    async fn handle_action(
        &mut self,
        request: TransferRequest,
        chunk_bytes: usize,
    ) -> Result<TransferReply> {
        use crate::dist::native::broker::NativeExchange;
        use std::time::Duration;

        ensure!(self.handshaken, "native namespace handshake required");
        match request {
            TransferRequest::NativeStart => {
                ensure!(
                    self.native_exchange.is_none(),
                    "native action already active"
                );
                let client = Arc::clone(&self.client);
                let timeout = Duration::from_secs(client.namespace_policy().build_timeout_secs);
                let uid = self.uid;
                self.native_exchange = Some(NativeExchange::start(
                    chunk_bytes,
                    timeout,
                    self.native_descriptors.clone(),
                    move |stream| client.serve_namespace(stream, uid),
                )?);
                Ok(TransferReply::Ack)
            }
            TransferRequest::NativeWrite(bytes) => {
                self.native_exchange
                    .as_mut()
                    .context("no native action active")?
                    .write(bytes)
                    .await?;
                Ok(TransferReply::Ack)
            }
            TransferRequest::NativeRead => Ok(TransferReply::Chunk(
                self.native_exchange
                    .as_mut()
                    .context("no native action active")?
                    .read()
                    .await?,
            )),
            TransferRequest::NativeEnd => {
                self.native_exchange
                    .take()
                    .context("no native action active")?
                    .finish()
                    .await?;
                Ok(TransferReply::Ack)
            }
            TransferRequest::Abort => {
                self.abort();
                Ok(TransferReply::Ack)
            }
            _ => bail!("invalid native namespace transfer"),
        }
    }

    fn abort(&mut self) {
        self.native_exchange = None;
        self.intermediate_read = None;
    }
}

#[cfg(all(test, feature = "dist-client", target_os = "linux"))]
mod tests {
    use super::*;
    use crate::build_runtime::wire::Ticket;
    use crate::config::{Config, HTTPUrl, NativeClientConfig};

    fn configured_client() -> Result<NativeClient> {
        let endpoint = HTTPUrl::from_url(url::Url::parse("http://127.0.0.1:1/")?);
        let config = Config::default();
        Ok(NativeClient::from_native(
            crate::compiler::NativeCompilerClient::new(
                NativeClientConfig {
                    endpoint,
                    platform_contract: "transfer-test".into(),
                    request_timeout_secs: 1,
                    build_timeout_secs: 60,
                    renewal_interval_secs: 1,
                    scheduler_recovery_state: None,
                    max_metadata_bytes: 64 * 1024 * 1024,
                    max_result_bytes: 64 * 1024 * 1024,
                },
                None,
                &[],
                config.compiler_aliases,
            ),
        ))
    }

    #[tokio::test(start_paused = true)]
    async fn active_native_read_keeps_heartbeating_past_control_deadline() -> Result<()> {
        use crate::dist::native::broker::NativeExchange;
        use crate::mock_command::ProcessCommandCreator;
        use crate::protocol::Response;
        use crate::server::{Frame, SccacheService};
        use futures::{SinkExt as _, StreamExt as _};
        use std::io::Write as _;

        let client = configured_client()?;
        let mut transfers = TransferSession::new(1024, &client, &ConnectionRole::Ordinary);
        let heartbeat = sccache_timing::timeouts().ipc_heartbeat();
        let ordinary = heartbeat + heartbeat / 2;
        let request = Request::Transfer(TransferRequest::NativeRead);
        assert_eq!(transfers.control_budget(&request, ordinary), ordinary);
        assert!(transfers.handshake().is_some());
        assert_eq!(transfers.control_budget(&request, ordinary), ordinary);

        let (release, blocked) = std::sync::mpsc::channel();
        transfers
            .native
            .as_mut()
            .context("missing native fixture")?
            .native_exchange = Some(NativeExchange::start(
            1024,
            heartbeat * 12,
            None,
            move |mut stream| {
                blocked.recv_timeout(Duration::from_secs(5))?;
                stream.write_all(b"done")?;
                Ok(())
            },
        )?);
        assert_eq!(
            transfers.control_budget(&Request::GetStats, ordinary),
            ordinary
        );
        let budget = transfers.control_budget(&request, ordinary);
        let (tx, mut rx) = futures::channel::mpsc::unbounded();
        let mut sink = tx.sink_err_into::<anyhow::Error>();
        let read = SccacheService::<ProcessCommandCreator>::monitor_control(
            &mut sink,
            transfers.handle(TransferRequest::NativeRead),
            budget,
        );
        let complete = async {
            for _ in 0..2 {
                tokio::time::advance(heartbeat).await;
                assert!(matches!(
                    rx.next().await,
                    Some(Frame::Message {
                        message: Response::Heartbeat
                    })
                ));
            }
            release.send(())?;
            Ok::<_, anyhow::Error>(())
        };
        let (reply, completed) = tokio::join!(read, complete);
        completed?;
        assert!(matches!(reply?, TransferReply::Chunk(bytes) if bytes.as_ref() == b"done"));
        Ok(())
    }

    #[tokio::test]
    async fn handshake_required_for_action_but_not_for_intermediate_authorization() -> Result<()> {
        let client = configured_client()?;
        let mut transfers = TransferSession::new(1024, &client, &ConnectionRole::Ordinary);
        let error = transfers
            .handle(TransferRequest::NativeStart)
            .await
            .expect_err("action without handshake");
        assert!(
            error
                .to_string()
                .contains("native namespace handshake required")
        );
        let error = transfers
            .handle(TransferRequest::IntermediateAuthorize {
                session: Ticket([0; 32]),
                blobs: Vec::new(),
            })
            .await
            .expect_err("unknown retention token");
        // Reaches the actual daemon registry without a handshake or network access.
        assert!(error.to_string().contains("unknown intermediate session"));
        assert!(transfers.handshake().is_some());
        let error = transfers
            .handle(TransferRequest::NativeRead)
            .await
            .expect_err("no started action");
        assert!(error.to_string().contains("no native action active"));
        assert!(matches!(
            transfers.handle(TransferRequest::Abort).await?,
            TransferReply::Ack
        ));
        Ok(())
    }

    #[tokio::test]
    async fn intermediate_chunks_obey_connection_frame_limit_without_handshake() -> Result<()> {
        use std::io::{Seek, Write};
        let client = configured_client()?;
        let mut transfers = TransferSession::new(2, &client, &ConnectionRole::Ordinary);
        let mut file = tempfile::tempfile()?;
        file.write_all(b"abc")?;
        file.rewind()?;
        transfers
            .native
            .as_mut()
            .context("missing native fixture")?
            .intermediate_read = Some(IntermediateRead::new(file, 3, None));
        for expected in [b"ab".as_slice(), b"c".as_slice()] {
            let TransferReply::Chunk(bytes) =
                transfers.handle(TransferRequest::IntermediateChunk).await?
            else {
                bail!("unexpected chunk response")
            };
            assert_eq!(bytes, expected);
        }
        let error = transfers
            .handle(TransferRequest::IntermediateChunk)
            .await
            .expect_err("exhausted read");
        assert!(error.to_string().contains("no intermediate read active"));
        let mut no_capacity = TransferSession::new(0, &client, &ConnectionRole::Ordinary);
        let error = no_capacity
            .handle(TransferRequest::IntermediateOpen)
            .await
            .expect_err("zero frame capacity");
        assert!(error.to_string().contains("IPC frame limit is too small"));
        Ok(())
    }
}
