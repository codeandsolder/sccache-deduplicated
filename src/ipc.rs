//! One bounded, fixed-width bincode contract for local IPC, including the
//! private executor connection and startup notification.
use anyhow::{Context, Result, ensure};
use bincode::Options;
use serde::{Serialize, de::DeserializeOwned};

pub(crate) const MAX_FRAME_BYTES: usize = 8 * 1024 * 1024;

fn codec() -> impl Options {
    bincode::DefaultOptions::new()
        .with_fixint_encoding()
        .reject_trailing_bytes()
}

pub(crate) fn allocate_body(header: [u8; 4]) -> Result<Vec<u8>> {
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

pub(crate) fn decode<T: DeserializeOwned>(body: &[u8]) -> Result<T> {
    ensure!(
        body.len() <= MAX_FRAME_BYTES,
        "IPC frame exceeds {MAX_FRAME_BYTES} bytes"
    );
    Ok(codec().deserialize(body)?)
}

pub(crate) fn encode<T: Serialize>(value: &T) -> Result<Vec<u8>> {
    Ok(codec()
        .with_limit(MAX_FRAME_BYTES as u64)
        .serialize(value)?)
}

pub(crate) fn frame<T: Serialize>(value: &T) -> Result<Vec<u8>> {
    let mut bytes = vec![0; 4];
    // The limit checks encoded size before serializing into the buffer.
    codec()
        .with_limit(MAX_FRAME_BYTES as u64)
        .serialize_into(&mut bytes, value)?;
    let len = u32::try_from(bytes.len() - 4)?;
    bytes[..4].copy_from_slice(&len.to_be_bytes());
    Ok(bytes)
}

#[cfg(target_os = "linux")]
pub(crate) fn read_sync<T: DeserializeOwned>(input: &mut impl std::io::Read) -> Result<T> {
    let mut header = [0; 4];
    input.read_exact(&mut header)?;
    let mut body = allocate_body(header)?;
    input.read_exact(&mut body)?;
    decode(&body)
}

pub(crate) async fn read_async<T: DeserializeOwned>(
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
        let value = ByteBuf::from(vec![42; MAX_FRAME_BYTES - 8]);
        let body = encode(&value)?;
        assert_eq!(body.len(), MAX_FRAME_BYTES);
        assert_eq!(decode::<ByteBuf>(&body)?, value);
        let framed = frame(&value)?;
        assert_eq!(&framed[..4], &u32::try_from(MAX_FRAME_BYTES)?.to_be_bytes());
        assert_eq!(&framed[4..], &body);
        let too_large = ByteBuf::from(vec![42; MAX_FRAME_BYTES - 7]);
        assert!(encode(&too_large).is_err());
        assert!(frame(&too_large).is_err());
        assert!(allocate_body(u32::MAX.to_be_bytes()).is_err());
        assert_eq!(
            allocate_body(u32::try_from(MAX_FRAME_BYTES)?.to_be_bytes())?.len(),
            MAX_FRAME_BYTES
        );
        let mut encoded = encode(&42u32)?;
        encoded.push(0);
        assert!(decode::<u32>(&encoded).is_err());
        assert!(decode::<u32>(&encoded[..3]).is_err());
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
