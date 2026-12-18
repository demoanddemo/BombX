//! `runtime.bin` schema (see `docs/SPEC.md` §5.1 and ADR-0004).
//!
//! This crate exists so that `aether-engine` (data plane) can decode
//! `runtime.bin` without depending on `aether-ir`, which carries the YAML /
//! JSON subscription parsers. It MUST stay types-only: no parsers, no I/O
//! beyond decoding a byte slice, no SQLite.

#![forbid(unsafe_code)]
#![deny(clippy::indexing_slicing)]

pub mod codec;
pub mod fuse;
pub mod http;
pub mod model;
pub mod network_history;

/// File magic for `runtime.bin`.
pub const MAGIC: [u8; 4] = *b"ARTB";

/// File magic for `state/selection.bin`.
pub const SELECTION_MAGIC: [u8; 4] = *b"ASEL";

/// File magic for `state/fuse_endpoints.bin` (ADR-0027).
pub const FUSE_ENDPOINTS_MAGIC: [u8; 4] = *b"AFEP";

/// Bump on any breaking change to the encoded schema.
/// v3 (ADR-0017): `RuntimeGroup.smart`.
/// v4 (ADR-0019): `RuntimeProfile.network_policies`; a v3 file still decodes,
/// with no policies.
/// v5 (ADR-0024): `RuntimeProfile.http` (MITM / rewrite / script entries);
/// v3 and v4 files still decode, with `http: None`.
/// v6 (ADR-0027): `RuntimeProfile.fuse` (Fuse device mesh config);
/// v3, v4, and v5 files still decode, with `fuse: None`.
pub const SCHEMA_VERSION: u16 = 6;

/// Oldest schema the decoders still read.
pub const MIN_READ_SCHEMA_VERSION: u16 = 3;

pub use codec::{
    BinaryHeader, HEADER_LEN, RuntimeError, decode_fuse_endpoints, decode_runtime_profile,
    decode_selection_state, encode_fuse_endpoints, encode_runtime_profile, encode_selection_state,
    peek_runtime_header, peek_selection_header,
};
pub use fuse::{
    FuseEndpointsState, FusePeerEndpoints, FusePeerRuntime, FuseRole, FuseRuntimeConfig,
};
pub use http::{
    GenFileDir, HttpAction, HttpEngineConfig, HttpHeaderOp, HttpMapBody, HttpMapLocal,
    HttpMitmConfig, HttpPhase, HttpRegexReplace, HttpRejectKind, HttpRule, HttpScript,
    HttpScriptKind, HttpScriptOrigin, gen_file_rel_path, is_sha256_hex,
};
pub use model::{
    BuiltInTarget, GroupMember, GroupStrategy, NetworkMatch, NetworkMode, ProtocolConfig,
    ProtocolKind, RealityConfig, RuntimeDnsConfig, RuntimeDnsPolicy, RuntimeGroup,
    RuntimeHostEntry, RuntimeNetworkPolicy, RuntimeNode, RuntimeNodeWeight, RuntimeProfile,
    RuntimeSiteGroup, RuntimeSmartConfig, RuntimeSmartPin, SelectionState, SiteScope, TlsConfig,
    TransportConfig,
};
