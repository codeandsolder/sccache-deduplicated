// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

use super::CompilationSession;
use crate::client::{ServerConnection, SharedConnection, connection_task};
use crate::errors::{Result, bail};
use crate::protocol::{
    NAMESPACE_PROTOCOL_VERSION, NamespaceHandshakeInfo, Request, Response, TRANSFER_CHUNK_BYTES,
};
use anyhow::ensure;
use std::sync::Arc;
use tokio::sync::Mutex;
use tokio_util::sync::CancellationToken;

/// Native session metadata and broker connection for namespace discovery.
///
/// `ServerConnection` is synchronous and non-`Clone`, so it lives behind a
/// `Mutex` and every RPC dispatches via `tokio::task::spawn_blocking`.  The
/// lock is held for a complete transfer transaction; cancellation closes
/// the underlying socket to release a blocked transaction.
pub struct IpcSession {
    conn: SharedConnection,
    handshake: NamespaceHandshakeInfo,
    closed: CancellationToken,
}

impl IpcSession {
    /// Connect to the daemon and perform the `NamespaceHandshake` RPC.
    ///
    /// # Errors
    ///
    /// Returns an error if the handshake request fails or the daemon returns an unexpected response.
    pub async fn connect(conn: ServerConnection) -> Result<Self> {
        let closed = conn.session_health();
        let conn = Arc::new(Mutex::new(conn));
        let resp = connection_task(Arc::clone(&conn), |conn| {
            conn.request(Request::NamespaceHandshake)
        })
        .await?;
        let handshake = match resp {
            Response::NamespaceHandshake(info) => info,
            other => bail!("IpcSession: unexpected handshake response: {other:?}"),
        };
        ensure!(
            handshake.namespace_protocol == NAMESPACE_PROTOCOL_VERSION,
            "incompatible daemon namespace protocol"
        );
        ensure!(
            handshake.transfer_chunk_bytes > 0
                && handshake.transfer_chunk_bytes <= TRANSFER_CHUNK_BYTES,
            "invalid daemon chunk size"
        );
        Ok(Self {
            conn,
            handshake,
            closed,
        })
    }

    /// Return a clone of the underlying connection handle so callers can send
    /// additional RPCs (e.g., `RecordStats`) after the session is no longer
    /// needed.
    #[must_use = "the returned handle gives access to the existing IPC connection"]
    pub fn conn(&self) -> SharedConnection {
        Arc::clone(&self.conn)
    }

    #[cfg(all(feature = "dist-client", target_os = "linux"))]
    pub(crate) async fn compiler_memos(
        &self,
    ) -> Option<crate::server::shared::digests::MemoTransport> {
        if !self.handshake.compiler_memos {
            return None;
        }
        match tokio::task::spawn_blocking(|| {
            crate::server::shared::digests::MemoTransport::connect(&crate::commands::get_addr())
        })
        .await
        {
            Ok(Ok(memo)) => memo,
            Ok(Err(error)) => {
                debug!("caller-owned compiler memo unavailable: {error:#}");
                None
            }
            Err(error) => {
                debug!("caller-owned compiler memo task failed: {error}");
                None
            }
        }
    }

    #[cfg(all(feature = "dist-client", target_os = "linux"))]
    pub(crate) fn native_client(
        &self,
        catalogs: &[std::path::PathBuf],
        provenance_directory: Option<std::path::PathBuf>,
        aliases: crate::config::CompilerAliases,
        memos: Option<crate::server::shared::digests::MemoTransport>,
        preparation: Option<crate::jobserver::remote::RemoteClient>,
        native_descriptors: Option<Arc<crate::dist::native::broker::NativeDescriptors>>,
    ) -> crate::server::NativeClient {
        use crate::server::NativeClient;
        self.handshake
            .native
            .as_ref()
            .map_or_else(NativeClient::default, |policy| {
                let client = crate::compiler::NativeCompilerClient::from_namespace(
                    self.conn(),
                    self.handshake.transfer_chunk_bytes,
                    policy.clone(),
                    catalogs,
                    memos
                        .as_ref()
                        .map(crate::server::shared::digests::MemoTransport::digest_provider),
                    aliases,
                )
                .with_preparation_budget(preparation)
                .with_native_descriptors(native_descriptors)
                .with_provenance_directory(provenance_directory);
                #[cfg(all(
                    target_env = "gnu",
                    any(target_arch = "x86_64", target_arch = "aarch64")
                ))]
                let client = if let Some(memos) = memos {
                    client.with_compiler_probes(Arc::new(
                        crate::compiler::probe_memo::ProbeMemo::shared(memos),
                    ))
                } else {
                    client
                };
                NativeClient::from_native(client)
            })
    }

    #[cfg(all(feature = "dist-client", target_os = "linux"))]
    pub(crate) fn native_policy(&self) -> Result<&crate::protocol::NativeNamespacePolicy> {
        self.handshake
            .native
            .as_ref()
            .ok_or_else(|| anyhow::anyhow!("native scheduler configuration required"))
    }

    #[cfg(all(feature = "dist-client", target_os = "linux"))]
    pub(crate) async fn run_declared_action(
        &self,
        submission: crate::dist::native::broker::ActionSubmission,
    ) -> Result<crate::dist::native::NativeBuildResult> {
        let policy = self.native_policy()?.clone();
        crate::dist::native::broker::run_action(
            self.conn(),
            self.handshake.transfer_chunk_bytes,
            policy,
            submission,
        )
        .await
    }

    pub(crate) fn into_session(self) -> Arc<CompilationSession> {
        CompilationSession::new(
            self.handshake.scheduler_endpoint,
            self.handshake.basedirs,
            self.closed,
        )
    }
}
