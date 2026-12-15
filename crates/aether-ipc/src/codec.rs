//! Framed binary codec for IPC (`docs/IPC_PROTOCOL.md` §2).
//!
//! Wire format:
//! ```text
//! [length: u32 big-endian][version: u8][postcard payload]
//!   length = 1 + payload.len()
//! ```
//!
//! Bounds (`1 <= length <= MAX_FRAME_LEN`) are checked BEFORE allocating any
//! payload buffer; `version == PROTOCOL_VERSION` is checked BEFORE decoding.

use serde::{Serialize, de::DeserializeOwned};
use thiserror::Error;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use crate::{FRAME_HEADER_LEN, MAX_FRAME_LEN, PROTOCOL_VERSION};

/// Errors returned by IPC frame encoding and decoding.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum IpcCodecError {
    #[error("invalid frame length {length} (must be 1..={MAX_FRAME_LEN})")]
    InvalidLength { length: u32 },

    #[error("IPC protocol version mismatch: found {found}, expected {expected}")]
    VersionMismatch { found: u8, expected: u8 },

    #[error("truncated frame: got {actual} bytes, expected {expected}")]
    TruncatedFrame { actual: usize, expected: usize },

    #[error("trailing bytes in frame payload: {count}")]
    TrailingBytes { count: usize },

    #[error("postcard encode failed: {0}")]
    EncodeFailed(String),

    #[error("postcard decode failed: {0}")]
    DecodeFailed(String),

    #[error("peer closed IPC stream cleanly (EOF)")]
    Eof,

    #[error("IPC I/O error: {0}")]
    Io(String),
}

/// Encodes a frame with [`PROTOCOL_VERSION`] into `[u32 BE length][u8 version][postcard]`.
pub fn encode_frame<T: Serialize>(value: &T) -> Result<Vec<u8>, IpcCodecError> {
    encode_frame_with_version(value, PROTOCOL_VERSION)
}

/// Encodes a frame with an explicit version byte (useful for protocol-mismatch tests).
pub fn encode_frame_with_version<T: Serialize>(
    value: &T,
    version: u8,
) -> Result<Vec<u8>, IpcCodecError> {
    let payload =
        postcard::to_allocvec(value).map_err(|e| IpcCodecError::EncodeFailed(e.to_string()))?;
    let body_len_usize = 1usize
        .checked_add(payload.len())
        .ok_or(IpcCodecError::InvalidLength { length: u32::MAX })?;
    let body_len = u32::try_from(body_len_usize)
        .map_err(|_| IpcCodecError::InvalidLength { length: u32::MAX })?;
    if body_len == 0 || body_len > MAX_FRAME_LEN {
        return Err(IpcCodecError::InvalidLength { length: body_len });
    }

    let mut out = Vec::with_capacity(4 + body_len_usize);
    out.extend_from_slice(&body_len.to_be_bytes());
    out.push(version);
    out.extend_from_slice(&payload);
    Ok(out)
}

/// Decodes a single frame from the start of `bytes`, returning `(value, bytes_consumed)`.
///
/// Enforces `1 <= length <= MAX_FRAME_LEN` and `version == PROTOCOL_VERSION`
/// before attempting postcard deserialization. Never panics.
pub fn decode_frame_from_slice<T: DeserializeOwned>(
    bytes: &[u8],
) -> Result<(T, usize), IpcCodecError> {
    let Some(len_slice) = bytes.get(0..4) else {
        return Err(IpcCodecError::TruncatedFrame {
            actual: bytes.len(),
            expected: FRAME_HEADER_LEN,
        });
    };
    let mut len_arr = [0u8; 4];
    len_arr.copy_from_slice(len_slice);
    let length = u32::from_be_bytes(len_arr);
    if length == 0 || length > MAX_FRAME_LEN {
        return Err(IpcCodecError::InvalidLength { length });
    }

    let Some(&version) = bytes.get(4) else {
        return Err(IpcCodecError::TruncatedFrame {
            actual: bytes.len(),
            expected: FRAME_HEADER_LEN,
        });
    };
    if version != PROTOCOL_VERSION {
        return Err(IpcCodecError::VersionMismatch {
            found: version,
            expected: PROTOCOL_VERSION,
        });
    }

    let total_len = 4usize
        .checked_add(length as usize)
        .ok_or(IpcCodecError::InvalidLength { length })?;
    let Some(payload) = bytes.get(FRAME_HEADER_LEN..total_len) else {
        return Err(IpcCodecError::TruncatedFrame {
            actual: bytes.len(),
            expected: total_len,
        });
    };

    let (decoded, remaining) = postcard::take_from_bytes::<T>(payload)
        .map_err(|e| IpcCodecError::DecodeFailed(e.to_string()))?;
    if !remaining.is_empty() {
        return Err(IpcCodecError::TrailingBytes {
            count: remaining.len(),
        });
    }
    Ok((decoded, total_len))
}

/// Reads and decodes a single frame from an async byte stream.
///
/// Checks `1 <= length <= MAX_FRAME_LEN` and `version == PROTOCOL_VERSION`
/// BEFORE allocating the payload buffer.
pub async fn read_frame<R, T>(reader: &mut R) -> Result<T, IpcCodecError>
where
    R: AsyncRead + Unpin,
    T: DeserializeOwned,
{
    let mut len_buf = [0u8; 4];
    match reader.read_exact(&mut len_buf).await {
        Ok(_) => {}
        Err(err) if err.kind() == std::io::ErrorKind::UnexpectedEof => {
            return Err(IpcCodecError::Eof);
        }
        Err(err) => return Err(IpcCodecError::Io(err.to_string())),
    }

    let length = u32::from_be_bytes(len_buf);
    if length == 0 || length > MAX_FRAME_LEN {
        return Err(IpcCodecError::InvalidLength { length });
    }

    let mut ver_buf = [0u8; 1];
    reader
        .read_exact(&mut ver_buf)
        .await
        .map_err(|e| IpcCodecError::Io(e.to_string()))?;
    let [version] = ver_buf;
    if version != PROTOCOL_VERSION {
        return Err(IpcCodecError::VersionMismatch {
            found: version,
            expected: PROTOCOL_VERSION,
        });
    }

    let payload_len = (length as usize).saturating_sub(1);
    let mut payload = vec![0u8; payload_len];
    reader
        .read_exact(&mut payload)
        .await
        .map_err(|e| IpcCodecError::Io(e.to_string()))?;

    let (decoded, remaining) = postcard::take_from_bytes::<T>(&payload)
        .map_err(|e| IpcCodecError::DecodeFailed(e.to_string()))?;
    if !remaining.is_empty() {
        return Err(IpcCodecError::TrailingBytes {
            count: remaining.len(),
        });
    }
    Ok(decoded)
}

/// Encodes and writes a single frame to an async byte stream, flushing afterward.
pub async fn write_frame<W, T>(writer: &mut W, value: &T) -> Result<(), IpcCodecError>
where
    W: AsyncWrite + Unpin,
    T: Serialize,
{
    let bytes = encode_frame(value)?;
    writer
        .write_all(&bytes)
        .await
        .map_err(|e| IpcCodecError::Io(e.to_string()))?;
    writer
        .flush()
        .await
        .map_err(|e| IpcCodecError::Io(e.to_string()))?;
    Ok(())
}
