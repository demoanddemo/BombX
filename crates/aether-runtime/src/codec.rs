//! Binary framing and `postcard` codec for `runtime.bin` and `selection.bin`.
//!
//! Wire layout (little-endian fixed header followed by postcard payload):
//! - bytes `0..4` : 4-byte ASCII magic (`ARTB` for runtime, `ASEL` for selection)
//! - bytes `4..6` : `SCHEMA_VERSION` (`u16` LE)
//! - bytes `6..14`: `generation` (`u64` LE)
//! - bytes `14..` : `postcard`-encoded payload whose `generation` MUST equal the header

use serde::{Serialize, de::DeserializeOwned};
use thiserror::Error;

use crate::{
    FUSE_ENDPOINTS_MAGIC, MAGIC, MIN_READ_SCHEMA_VERSION, SCHEMA_VERSION, SELECTION_MAGIC,
    fuse::FuseEndpointsState, model::RuntimeProfile, model::RuntimeProfileV3,
    model::RuntimeProfileV4, model::RuntimeProfileV5, model::SelectionState,
};

/// Fixed binary header size in bytes: `MAGIC (4) + SCHEMA_VERSION (2) + generation (8)`.
pub const HEADER_LEN: usize = 4 + 2 + 8;

/// Decoded fixed header of a `runtime.bin` or `selection.bin` blob.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BinaryHeader {
    pub magic: [u8; 4],
    pub schema_version: u16,
    pub generation: u64,
}

/// Errors returned by `aether-runtime` encoding and decoding routines.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum RuntimeError {
    #[error("truncated header: got {actual} bytes, expected at least {expected}")]
    TruncatedHeader { actual: usize, expected: usize },

    #[error("invalid magic: expected {expected:?}, found {found:?}")]
    InvalidMagic { expected: [u8; 4], found: [u8; 4] },

    #[error("unsupported schema version: found {found}, expected {expected}")]
    UnsupportedSchemaVersion { found: u16, expected: u16 },

    #[error("generation mismatch: header has {header}, payload has {payload}")]
    GenerationMismatch { header: u64, payload: u64 },

    #[error("trailing bytes after payload: {count} unexpected byte(s)")]
    TrailingBytes { count: usize },

    #[error("postcard encode failed: {0}")]
    EncodeFailed(String),

    #[error("postcard decode failed: {0}")]
    DecodeFailed(String),
}

/// Inspects and validates the fixed 14-byte header of a `runtime.bin` slice
/// without deserializing the full payload.
pub fn peek_runtime_header(bytes: &[u8]) -> Result<BinaryHeader, RuntimeError> {
    parse_header(bytes, MAGIC)
}

/// Inspects and validates the fixed 14-byte header of a `selection.bin` slice.
pub fn peek_selection_header(bytes: &[u8]) -> Result<BinaryHeader, RuntimeError> {
    parse_header(bytes, SELECTION_MAGIC)
}

/// Encodes a [`RuntimeProfile`] into the `runtime.bin` binary format.
pub fn encode_runtime_profile(profile: &RuntimeProfile) -> Result<Vec<u8>, RuntimeError> {
    encode_with_header(MAGIC, profile.generation, profile)
}

/// Decodes and validates a [`RuntimeProfile`] from a `runtime.bin` byte slice.
///
/// Rejects truncated headers, wrong magic, wrong schema version, trailing bytes,
/// corrupt postcard payloads, and header/payload generation mismatches. Never panics.
pub fn decode_runtime_profile(bytes: &[u8]) -> Result<RuntimeProfile, RuntimeError> {
    let header = parse_header(bytes, MAGIC)?;
    let (header, profile): (BinaryHeader, RuntimeProfile) = match header.schema_version {
        3 => {
            let (h, old): (BinaryHeader, RuntimeProfileV3) = decode_with_header(bytes, MAGIC)?;
            (h, old.into())
        }
        4 => {
            let (h, old): (BinaryHeader, RuntimeProfileV4) = decode_with_header(bytes, MAGIC)?;
            (h, old.into())
        }
        5 => {
            let (h, old): (BinaryHeader, RuntimeProfileV5) = decode_with_header(bytes, MAGIC)?;
            (h, old.into())
        }
        _ => decode_with_header(bytes, MAGIC)?,
    };
    if header.generation != profile.generation {
        return Err(RuntimeError::GenerationMismatch {
            header: header.generation,
            payload: profile.generation,
        });
    }
    Ok(profile)
}

/// Encodes a [`SelectionState`] into the `selection.bin` binary format.
pub fn encode_selection_state(state: &SelectionState) -> Result<Vec<u8>, RuntimeError> {
    encode_with_header(SELECTION_MAGIC, state.generation, state)
}

/// Decodes and validates a [`SelectionState`] from a `selection.bin` byte slice.
pub fn decode_selection_state(bytes: &[u8]) -> Result<SelectionState, RuntimeError> {
    let (header, state): (BinaryHeader, SelectionState) =
        decode_with_header(bytes, SELECTION_MAGIC)?;
    if header.generation != state.generation {
        return Err(RuntimeError::GenerationMismatch {
            header: header.generation,
            payload: state.generation,
        });
    }
    Ok(state)
}

/// Encodes a [`FuseEndpointsState`] into `state/fuse_endpoints.bin` (ADR-0027).
pub fn encode_fuse_endpoints(state: &FuseEndpointsState) -> Result<Vec<u8>, RuntimeError> {
    encode_with_header(FUSE_ENDPOINTS_MAGIC, state.generation, state)
}

/// Decodes and validates a [`FuseEndpointsState`] from `state/fuse_endpoints.bin`.
pub fn decode_fuse_endpoints(bytes: &[u8]) -> Result<FuseEndpointsState, RuntimeError> {
    let (header, state): (BinaryHeader, FuseEndpointsState) =
        decode_with_header(bytes, FUSE_ENDPOINTS_MAGIC)?;
    if header.generation != state.generation {
        return Err(RuntimeError::GenerationMismatch {
            header: header.generation,
            payload: state.generation,
        });
    }
    Ok(state)
}

fn parse_header(bytes: &[u8], expected_magic: [u8; 4]) -> Result<BinaryHeader, RuntimeError> {
    let Some(header_bytes) = bytes.get(..HEADER_LEN) else {
        return Err(RuntimeError::TruncatedHeader {
            actual: bytes.len(),
            expected: HEADER_LEN,
        });
    };

    let Some(magic_slice) = header_bytes.get(0..4) else {
        return Err(RuntimeError::TruncatedHeader {
            actual: bytes.len(),
            expected: HEADER_LEN,
        });
    };
    let mut magic = [0u8; 4];
    magic.copy_from_slice(magic_slice);
    if magic != expected_magic {
        return Err(RuntimeError::InvalidMagic {
            expected: expected_magic,
            found: magic,
        });
    }

    let Some(ver_slice) = header_bytes.get(4..6) else {
        return Err(RuntimeError::TruncatedHeader {
            actual: bytes.len(),
            expected: HEADER_LEN,
        });
    };
    let mut ver_bytes = [0u8; 2];
    ver_bytes.copy_from_slice(ver_slice);
    let schema_version = u16::from_le_bytes(ver_bytes);
    // `selection.bin` has not changed shape since v3; `runtime.bin` v3 / v4
    // are decoded through `RuntimeProfileV3` / `RuntimeProfileV4`
    // (ADR-0019, ADR-0024).
    if !(MIN_READ_SCHEMA_VERSION..=SCHEMA_VERSION).contains(&schema_version) {
        return Err(RuntimeError::UnsupportedSchemaVersion {
            found: schema_version,
            expected: SCHEMA_VERSION,
        });
    }

    let Some(gen_slice) = header_bytes.get(6..14) else {
        return Err(RuntimeError::TruncatedHeader {
            actual: bytes.len(),
            expected: HEADER_LEN,
        });
    };
    let mut gen_bytes = [0u8; 8];
    gen_bytes.copy_from_slice(gen_slice);
    let generation = u64::from_le_bytes(gen_bytes);

    Ok(BinaryHeader {
        magic,
        schema_version,
        generation,
    })
}

fn encode_with_header<T: Serialize>(
    magic: [u8; 4],
    generation: u64,
    value: &T,
) -> Result<Vec<u8>, RuntimeError> {
    let payload =
        postcard::to_allocvec(value).map_err(|err| RuntimeError::EncodeFailed(err.to_string()))?;
    let mut out = Vec::with_capacity(HEADER_LEN.saturating_add(payload.len()));
    out.extend_from_slice(&magic);
    out.extend_from_slice(&SCHEMA_VERSION.to_le_bytes());
    out.extend_from_slice(&generation.to_le_bytes());
    out.extend_from_slice(&payload);
    Ok(out)
}

fn decode_with_header<T: DeserializeOwned>(
    bytes: &[u8],
    expected_magic: [u8; 4],
) -> Result<(BinaryHeader, T), RuntimeError> {
    let header = parse_header(bytes, expected_magic)?;
    let Some(payload) = bytes.get(HEADER_LEN..) else {
        return Err(RuntimeError::TruncatedHeader {
            actual: bytes.len(),
            expected: HEADER_LEN,
        });
    };
    let (decoded, remaining) = postcard::take_from_bytes::<T>(payload)
        .map_err(|err| RuntimeError::DecodeFailed(err.to_string()))?;
    if !remaining.is_empty() {
        return Err(RuntimeError::TrailingBytes {
            count: remaining.len(),
        });
    }
    Ok((header, decoded))
}
