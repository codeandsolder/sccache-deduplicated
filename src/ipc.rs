//! One bounded, native metadata contract for local IPC, including the
//! private executor connection and startup notification.
use anyhow::{Context, Result, ensure};

use serde::{Serialize, de::DeserializeOwned};

pub const MAX_FRAME_BYTES: usize = 8 * 1024 * 1024;
// New progress phases are serialized enum variants. Reject mixed local
// client/daemon generations before accepting compiler work.
const FRAME_TAG: &[u8] = b"SCIPCPC2";
const PAYLOAD_LIMIT: u64 = (MAX_FRAME_BYTES - FRAME_TAG.len()) as u64;

use sccache_binary_codec::encoding as codec;

pub fn allocate_body(header: [u8; 4]) -> Result<Vec<u8>> {
    let len = usize::try_from(u32::from_be_bytes(header))?;
    ensure!(
        len <= MAX_FRAME_BYTES,
        "IPC frame length {len} exceeds {MAX_FRAME_BYTES} bytes"
    );
    let mut body = Vec::new();
    body.try_reserve_exact(len).context("allocate IPC frame")?;
    body.resize(len, 0);
    Ok(body)
}

pub fn decode<T: DeserializeOwned>(body: &[u8]) -> Result<T> {
    ensure!(
        body.len() <= MAX_FRAME_BYTES,
        "IPC frame exceeds {MAX_FRAME_BYTES} bytes"
    );
    let payload = body
        .strip_prefix(FRAME_TAG)
        .context("incompatible IPC metadata format")?;
    Ok(sccache_binary_codec::decode(payload, PAYLOAD_LIMIT)?)
}

pub fn encode<T: Serialize>(value: &T) -> Result<Vec<u8>> {
    encode_bounded(value, MAX_FRAME_BYTES)
}

/// Encode once under the consumer's actual inline byte budget.
pub fn encode_bounded<T: Serialize>(value: &T, limit: usize) -> Result<Vec<u8>> {
    let mut body = FRAME_TAG.to_vec();
    let payload_limit = limit
        .min(MAX_FRAME_BYTES)
        .checked_sub(FRAME_TAG.len())
        .context("IPC budget is smaller than the format tag")?;
    codec()
        .with_limit(payload_limit as u64)
        .encode_append(&mut body, value)?;
    Ok(body)
}

pub fn frame<T: Serialize>(value: &T) -> Result<Vec<u8>> {
    let mut bytes = vec![0; 4];
    bytes.extend_from_slice(FRAME_TAG);
    // The payload and format tag fit within the declared frame limit.
    codec()
        .with_limit(PAYLOAD_LIMIT)
        .encode_append(&mut bytes, value)?;
    let len = u32::try_from(bytes.len() - 4)?;
    bytes[..4].copy_from_slice(&len.to_be_bytes());
    Ok(bytes)
}

#[cfg(target_os = "linux")]
pub fn read_sync<T: DeserializeOwned>(input: &mut impl std::io::Read) -> Result<T> {
    let mut header = [0; 4];
    input.read_exact(&mut header)?;
    let mut body = allocate_body(header)?;
    input.read_exact(&mut body)?;
    decode(&body)
}

pub async fn read_async<T: DeserializeOwned>(
    input: &mut (impl tokio::io::AsyncRead + Unpin),
) -> Result<T> {
    use tokio::io::AsyncReadExt;
    let mut header = [0; 4];
    input.read_exact(&mut header).await?;
    let mut body = allocate_body(header)?;
    input.read_exact(&mut body).await?;
    decode(&body)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_bytes::ByteBuf;

    #[test]
    fn exact_boundary_and_strict_decoding() -> Result<()> {
        let value = ByteBuf::from(vec![42; MAX_FRAME_BYTES - FRAME_TAG.len() - 4]);
        let body = encode(&value)?;
        assert_eq!(body.len(), MAX_FRAME_BYTES);
        assert_eq!(decode::<ByteBuf>(&body)?, value);
        let framed = frame(&value)?;
        assert_eq!(&framed[..4], &u32::try_from(MAX_FRAME_BYTES)?.to_be_bytes());
        assert_eq!(&framed[4..], &body);
        let too_large = ByteBuf::from(vec![42; MAX_FRAME_BYTES - FRAME_TAG.len() - 3]);
        assert!(encode(&too_large).is_err());
        assert!(frame(&too_large).is_err());
        assert!(allocate_body(u32::MAX.to_be_bytes()).is_err());
        assert_eq!(
            allocate_body(u32::try_from(MAX_FRAME_BYTES)?.to_be_bytes())?.len(),
            MAX_FRAME_BYTES
        );
        let mut encoded = encode(&42u32)?;
        assert_eq!(decode::<u32>(&encoded)?, 42);
        assert!(decode::<u32>(&42_u32.to_le_bytes()).is_err());
        let mut wrong_generation = encoded.clone();
        wrong_generation[FRAME_TAG.len() - 1] = b'1'; // PC1 client must fail before acceptance.
        assert!(decode::<u32>(&wrong_generation).is_err());
        encoded.push(0);
        assert!(decode::<u32>(&encoded).is_err());
        assert!(decode::<u32>(&encoded[..0]).is_err());
        Ok(())
    }

    #[tokio::test]
    async fn oversized_async_header_rejected_without_body() -> Result<()> {
        let header = u32::MAX.to_be_bytes();
        let mut input = header.as_slice();
        let err = read_async::<u32>(&mut input)
            .await
            .expect_err("oversized frame");
        assert!(err.to_string().contains("exceeds"));
        Ok(())
    }
}
