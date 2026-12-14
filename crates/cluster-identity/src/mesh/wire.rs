//! Bounded binary control messages, separate from the bulk CAS transport.
use crate::{NetworkPath, PeerId, Role};
use anyhow::{Context, Result, ensure};
use bytes::Bytes;
use futures::{Sink, SinkExt as _, Stream, StreamExt as _};
use serde::{Deserialize, Serialize, de::DeserializeOwned};

pub const PROTOCOL: &str = "sccache-mesh-postcard-v2";
pub const PATH: &str = "/api/v1/cluster/mesh";
pub const MAX_FRAME: usize = 256 * 1024;
pub(super) const MAX_BODY: usize = MAX_FRAME - 4096;
pub const MAX_MESSAGE: usize = 16 * 1024 * 1024;
pub(super) const CHUNK: usize = 64 * 1024;

#[derive(Clone, Copy, Serialize, Deserialize)]
pub(super) struct Hello {
    pub peer: PeerId,
    pub role: Role,
    pub path: NetworkPath,
    pub peer_path: NetworkPath,
    pub nonce: [u8; 16],
    pub incarnation: [u8; 16],
}

#[derive(Debug, Serialize, Deserialize)]
pub(super) enum Fault {
    Busy,
    Rejected(String),
}

pub(super) type Reply = std::result::Result<Vec<u8>, Fault>;

// Keep successful nested payloads opaque and use a bulk byte read/write.
mod reply_bytes {
    use super::{Fault, Reply};
    use serde::{Deserialize, Deserializer, Serialize, Serializer};
    use serde_bytes::{ByteBuf, Bytes};

    pub(super) fn serialize<S: Serializer>(
        value: &Reply,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        value
            .as_ref()
            .map(|bytes| Bytes::new(bytes))
            .serialize(serializer)
    }

    pub(super) fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<Reply, D::Error> {
        Ok(Result::<ByteBuf, Fault>::deserialize(deserializer)?.map(ByteBuf::into_vec))
    }
}

#[derive(Clone, Copy, Serialize, Deserialize)]
pub(super) enum FragmentKind {
    Call(u16),
    Reply,
}
impl FragmentKind {
    pub const fn reply(self) -> bool {
        matches!(self, Self::Reply)
    }
}

#[derive(Serialize, Deserialize)]
pub(super) enum Frame {
    Call {
        id: u64,
        method: u16,
        #[serde(with = "serde_bytes")]
        body: Vec<u8>,
    },
    Reply {
        id: u64,
        #[serde(with = "reply_bytes")]
        reply: Reply,
    },
    Cancel(u64),
    Ping(u64),
    Pong(u64),
    Start {
        id: u64,
        kind: FragmentKind,
        length: u32,
    },
    Part {
        id: u64,
        reply: bool,
        #[serde(with = "serde_bytes")]
        bytes: Vec<u8>,
    },
}

const fn codec() -> sccache_binary_codec::Codec {
    sccache_binary_codec::encoding().with_limit(MAX_FRAME as u64)
}

/// Encode a bounded application message before fragmenting it.
/// # Errors
/// Serialization failed or the message exceeds the mesh budget.
pub fn encode<T: Serialize>(value: &T) -> Result<Vec<u8>> {
    Ok(sccache_binary_codec::encoding()
        .with_limit(MAX_MESSAGE as u64)
        .encode(value)?)
}

/// Decode exactly one application message within its actual received budget.
/// # Errors
/// Invalid, oversized, truncated or trailing data.
pub fn decode<T: DeserializeOwned>(bytes: &[u8]) -> Result<T> {
    Ok(sccache_binary_codec::decode(bytes, MAX_MESSAGE as u64)?)
}

pub trait WireMessage {
    fn binary(bytes: Bytes) -> Self;
    fn into_binary(self) -> Result<Option<Bytes>>;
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
            return Ok(codec().decode(&bytes)?);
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
    let bytes = codec().encode(value)?;
    socket.send(M::binary(Bytes::from(bytes))).await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn opaque_payloads_use_bounded_bulk_frames() -> Result<()> {
        let payload = vec![0xa5; MAX_BODY];
        let call = Frame::Call {
            id: 1,
            method: 7,
            body: payload.clone(),
        };
        let reply = Frame::Reply {
            id: 1,
            reply: Ok(payload.clone()),
        };
        for frame in [call, reply] {
            let bytes = codec().encode(&frame)?;
            assert!(bytes.len() <= MAX_FRAME);
            match codec().decode::<Frame>(&bytes)? {
                Frame::Call {
                    id: 1,
                    method: 7,
                    body,
                }
                | Frame::Reply {
                    id: 1,
                    reply: Ok(body),
                } => assert_eq!(body, payload),
                _ => anyhow::bail!("unexpected frame"),
            }
            assert!(codec().decode::<Frame>(&bytes[..bytes.len() - 1]).is_err());
        }
        let bad = Frame::Call {
            id: 1,
            method: 7,
            body: vec![0; MAX_FRAME],
        };
        assert!(codec().encode(&bad).is_err());
        Ok(())
    }

    #[test]
    fn application_decode_rejects_trailing_or_truncated_payloads() -> Result<()> {
        let mut bytes = encode(&vec![1_u32, 2, 3])?;
        assert_eq!(decode::<Vec<u32>>(&bytes)?, [1, 2, 3]);
        bytes.push(0);
        assert!(decode::<Vec<u32>>(&bytes).is_err());
        bytes.truncate(bytes.len() - 2);
        assert!(decode::<Vec<u32>>(&bytes).is_err());
        assert!(decode::<Vec<u8>>(&u64::MAX.to_le_bytes()).is_err());
        Ok(())
    }
}
