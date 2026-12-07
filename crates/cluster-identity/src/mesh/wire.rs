//! Bounded binary control messages, separate from the bulk CAS transport.
use crate::{NetworkPath, PeerId, Role};
use anyhow::{Context, Result, ensure};
use bincode::Options;
use bytes::Bytes;
use futures::{Sink, SinkExt as _, Stream, StreamExt as _};
use serde::{Deserialize, Serialize, de::DeserializeOwned};

pub(crate) const PROTOCOL: &str = "sccache-mesh-v1";
pub(crate) const PATH: &str = "/api/v1/cluster/mesh";
pub(crate) const MAX_FRAME: usize = 256 * 1024;
pub(super) const MAX_BODY: usize = MAX_FRAME - 4096;

#[derive(Clone, Copy, Serialize, Deserialize)]
pub(super) struct Hello {
    pub peer: PeerId,
    pub role: Role,
    pub path: NetworkPath,
    pub peer_path: NetworkPath,
    pub nonce: [u8; 16],
}

#[derive(Debug, Serialize, Deserialize)]
pub(super) enum Fault {
    Busy,
    Rejected(String),
}

pub(super) type Reply = std::result::Result<Vec<u8>, Fault>;

#[derive(Serialize, Deserialize)]
pub(super) enum Frame {
    Call { id: u64, method: u16, body: Vec<u8> },
    Reply { id: u64, reply: Reply },
    Cancel(u64),
    Ping(u64),
    Pong(u64),
}

fn codec() -> impl Options {
    bincode::DefaultOptions::new()
        .with_fixint_encoding()
        .with_limit(MAX_FRAME as u64)
        .reject_trailing_bytes()
}

pub(super) trait WireMessage {
    fn binary(bytes: Bytes) -> Self;
    fn into_binary(self) -> Result<Option<Bytes>>;
}

impl WireMessage for wreq::ws::message::Message {
    fn binary(bytes: Bytes) -> Self {
        Self::Binary(bytes)
    }
    fn into_binary(self) -> Result<Option<Bytes>> {
        match self {
            Self::Binary(bytes) => Ok(Some(bytes)),
            Self::Ping(_) | Self::Pong(_) => Ok(None),
            _ => anyhow::bail!("unexpected WebSocket message"),
        }
    }
}

impl WireMessage for tokio_tungstenite::tungstenite::Message {
    fn binary(bytes: Bytes) -> Self {
        Self::Binary(bytes)
    }
    fn into_binary(self) -> Result<Option<Bytes>> {
        match self {
            Self::Binary(bytes) => Ok(Some(bytes)),
            Self::Ping(_) | Self::Pong(_) => Ok(None),
            _ => anyhow::bail!("unexpected WebSocket message"),
        }
    }
}

pub(super) async fn read<T, S, M, E>(socket: &mut S) -> Result<T>
where
    T: DeserializeOwned,
    S: Stream<Item = std::result::Result<M, E>> + Unpin,
    M: WireMessage,
    E: std::error::Error + Send + Sync + 'static,
{
    loop {
        let message = socket.next().await.context("mesh connection closed")??;
        if let Some(bytes) = message.into_binary()? {
            ensure!(bytes.len() <= MAX_FRAME, "mesh frame exceeds limit");
            return Ok(codec().deserialize(&bytes)?);
        }
    }
}

pub(super) async fn write<T, S, M, E>(socket: &mut S, value: &T) -> Result<()>
where
    T: Serialize,
    S: Sink<M, Error = E> + Unpin,
    M: WireMessage,
    E: std::error::Error + Send + Sync + 'static,
{
    let bytes = codec().serialize(value)?;
    socket.send(M::binary(Bytes::from(bytes))).await?;
    Ok(())
}
