//! Hysteria2 QUIC outbound: Brutal/BBR congestion control, Salamander UDP
//! obfuscation, HTTP/3 `/auth`, TCP streams, and UDP datagrams (ADR-0009, M2d).

pub mod brutal;
pub mod protocol;
pub mod salamander;

pub use brutal::{BrutalConfig, BrutalController, build_congestion_factory};
pub use protocol::{
    HY2_AUTH_SUCCESS_STATUS, HY2_TCP_REQUEST_TYPE, Hy2UdpPacket, Hysteria2Outbound,
    Hysteria2UdpSocket, build_h3_auth_request_frame, build_h3_auth_response_frame,
    decode_hy2_udp_datagram, decode_varint, encode_hy2_tcp_request, encode_hy2_udp_datagram,
    encode_varint, parse_h3_auth_status_ok, parse_hop_ports, read_varint_async,
};
pub use salamander::{
    SALAMANDER_SALT_LEN, SalamanderUdpSocket, salamander_deobfuscate, salamander_key,
    salamander_obfuscate, salamander_obfuscate_with_salt,
};
