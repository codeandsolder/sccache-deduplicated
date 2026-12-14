//! Connection-owned blob transport. Paths returned by a daemon are never
//! meaningful in a caller's potentially different filesystem namespace.
#[cfg(all(feature = "dist-client", target_os = "linux"))]
use crate::errors::Context;
use crate::errors::{Result, bail};
use crate::protocol::{TransferReply, TransferRequest};
use anyhow::ensure;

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
                .map(|client| NativeTransfer::new(Arc::clone(client), role)),
        }
    }

    pub(super) const fn chunk_bytes(&self) -> usize {
        self.chunk_bytes
    }

    /// The opening connection is the lifetime handle for an entire build,
    /// not an idle RPC client. Other connections use its retained objects.
    pub(super) fn owns_intermediate(&self) -> bool {
        #[cfg(all(feature = "dist-client", target_os = "linux"))]
        {
            self.native
                .as_ref()
                .is_some_and(|native| native.intermediate.is_some())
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
    fn new(client: Arc<crate::compiler::NativeCompilerClient>, role: &ConnectionRole) -> Self {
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
        }
    }

    #[expect(
        clippy::too_many_lines,
        reason = "keep the intermediate transfer state machine and its ownership transitions together"
    )]
    async fn handle_intermediate(
        &mut self,
        request: TransferRequest,
        chunk_bytes: usize,
    ) -> Result<TransferReply> {
        use tokio::io::AsyncReadExt;
        let uid = self.uid;
        match request {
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
            TransferRequest::IntermediateRead { session, blob } => {
                ensure!(
                    self.intermediate_read.is_none(),
                    "intermediate read already active"
                );
                let group = self.client.intermediate(uid, session)?;
                // Retrieval already drives asynchronous owner lookup and peer I/O.
                // Do not occupy a blocking worker while that same runtime needs
                // its blocking pool to verify the retained bytes.
                let file = Box::pin(group.read_async(blob)).await?;
                if blob.size != 0 {
                    let (file, verified) = file.into_parts();
                    self.intermediate_read =
                        Some(IntermediateRead::new(file, blob.size, Some(verified)));
                }
                Ok(TransferReply::ReadStarted(Some(blob.size)))
            }
            TransferRequest::IntermediatePackage {
                session,
                identity,
                upstream,
                path,
                offline,
            } => {
                use std::io::Seek;
                ensure!(
                    self.intermediate_read.is_none(),
                    "intermediate read already active"
                );
                let group = self.client.intermediate(uid, session)?;
                let file = tokio::task::spawn_blocking(move || {
                    let Some(package) = group.retain_package(identity, upstream, path, offline)?
                    else {
                        return Ok::<_, anyhow::Error>(None);
                    };
                    let mut file = tempfile::tempfile()?;
                    sccache_binary_codec::encoding().encode_into(&mut file, package.as_ref())?;
                    file.rewind()?;
                    Ok(Some(file))
                })
                .await??;
                let Some(file) = file else {
                    return Ok(TransferReply::ReadStarted(None));
                };
                let size = file.metadata()?.len();
                if size != 0 {
                    self.intermediate_read = Some(IntermediateRead::new(file, size, None));
                }
                Ok(TransferReply::ReadStarted(Some(size)))
            }
            TransferRequest::IntermediatePackageReceipt { session, receipt } => {
                use std::io::Seek;
                ensure!(
                    self.intermediate_read.is_none(),
                    "intermediate read already active"
                );
                let group = self.client.intermediate(uid, session)?;
                let package = group.retained_package(receipt)?;
                let file = tokio::task::spawn_blocking(move || {
                    let mut file = tempfile::tempfile()?;
                    sccache_binary_codec::encoding().encode_into(&mut file, package.as_ref())?;
                    file.rewind()?;
                    Ok::<_, anyhow::Error>(file)
                })
                .await??;
                let size = file.metadata()?.len();
                ensure!(size > 0, "empty retained package metadata");
                self.intermediate_read = Some(IntermediateRead::new(file, size, None));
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
                Ok(TransferReply::Chunk(bytes))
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
