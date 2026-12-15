//! Hysteria2 Salamander UDP obfuscation codec & `quinn::AsyncUdpSocket` wrapper (M2d T1).
//!
//! Wire format (official Hysteria2 Salamander):
//! `[salt: 8 random bytes][payload XOR repeat(BLAKE2b-256(password || salt))]`

use std::fmt;
use std::io::{self, IoSliceMut};
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use blake2::{Blake2b, Digest, digest::consts::U32};
use quinn::udp::{RecvMeta, Transmit};
use quinn::{AsyncUdpSocket, UdpPoller};
use tokio::net::UdpSocket;

use crate::EngineError;

type Blake2b256 = Blake2b<U32>;

pub const SALAMANDER_SALT_LEN: usize = 8;

/// Computes the 32-byte Salamander XOR keystream from `password` and 8-byte `salt`.
#[must_use]
pub fn salamander_key(password: &[u8], salt: &[u8; SALAMANDER_SALT_LEN]) -> [u8; 32] {
    let mut hasher = Blake2b256::new();
    hasher.update(password);
    hasher.update(salt);
    let digest = hasher.finalize();
    let mut key = [0u8; 32];
    key.copy_from_slice(&digest);
    key
}

/// Obfuscates `payload` with a fresh random 8-byte salt.
pub fn salamander_obfuscate(password: &[u8], payload: &[u8]) -> Result<Vec<u8>, EngineError> {
    let mut salt = [0u8; SALAMANDER_SALT_LEN];
    getrandom::getrandom(&mut salt)
        .map_err(|e| EngineError::OutboundFailed(format!("getrandom failed: {e}")))?;
    Ok(salamander_obfuscate_with_salt(password, &salt, payload))
}

/// Obfuscates `payload` using a caller-supplied 8-byte salt.
#[must_use]
pub fn salamander_obfuscate_with_salt(
    password: &[u8],
    salt: &[u8; SALAMANDER_SALT_LEN],
    payload: &[u8],
) -> Vec<u8> {
    let key = salamander_key(password, salt);
    let mut out = Vec::with_capacity(SALAMANDER_SALT_LEN + payload.len());
    out.extend_from_slice(salt);
    for (i, &b) in payload.iter().enumerate() {
        out.push(b ^ key[i % 32]);
    }
    out
}

/// Deobfuscates a Salamander UDP packet in place or into a new buffer.
pub fn salamander_deobfuscate(password: &[u8], packet: &[u8]) -> Result<Vec<u8>, EngineError> {
    if packet.len() <= SALAMANDER_SALT_LEN {
        return Err(EngineError::OutboundFailed(
            "Salamander packet shorter than 8-byte salt".into(),
        ));
    }
    let mut salt = [0u8; SALAMANDER_SALT_LEN];
    salt.copy_from_slice(&packet[..SALAMANDER_SALT_LEN]);
    let key = salamander_key(password, &salt);
    let body = &packet[SALAMANDER_SALT_LEN..];
    let mut out = Vec::with_capacity(body.len());
    for (i, &b) in body.iter().enumerate() {
        out.push(b ^ key[i % 32]);
    }
    Ok(out)
}

/// `quinn::AsyncUdpSocket` wrapper that transparently applies Salamander obfuscation
/// to every outgoing and incoming QUIC datagram.
pub struct SalamanderUdpSocket {
    socket: Arc<UdpSocket>,
    password: Vec<u8>,
}

impl fmt::Debug for SalamanderUdpSocket {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SalamanderUdpSocket")
            .field("local_addr", &self.socket.local_addr().ok())
            .finish_non_exhaustive()
    }
}

impl SalamanderUdpSocket {
    #[must_use]
    pub fn new(socket: UdpSocket, password: String) -> Self {
        Self {
            socket: Arc::new(socket),
            password: password.into_bytes(),
        }
    }
}

struct TokioUdpPoller {
    socket: Arc<UdpSocket>,
}

impl fmt::Debug for TokioUdpPoller {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TokioUdpPoller").finish_non_exhaustive()
    }
}

impl UdpPoller for TokioUdpPoller {
    fn poll_writable(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.socket.poll_send_ready(cx)
    }
}

impl AsyncUdpSocket for SalamanderUdpSocket {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        Box::pin(TokioUdpPoller {
            socket: Arc::clone(&self.socket),
        })
    }

    fn try_send(&self, transmit: &Transmit<'_>) -> io::Result<()> {
        let obfs = salamander_obfuscate(&self.password, transmit.contents)
            .map_err(|e| io::Error::other(e.to_string()))?;
        self.socket.try_send_to(&obfs, transmit.destination)?;
        Ok(())
    }

    fn poll_recv(
        &self,
        cx: &mut Context<'_>,
        bufs: &mut [IoSliceMut<'_>],
        meta: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        let Some(first_buf) = bufs.first_mut() else {
            return Poll::Ready(Ok(0));
        };
        let Some(first_meta) = meta.first_mut() else {
            return Poll::Ready(Ok(0));
        };

        let mut raw = [0u8; 2048];
        let mut rbuf = tokio::io::ReadBuf::new(&mut raw);
        match self.socket.poll_recv_from(cx, &mut rbuf) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
            Poll::Ready(Ok(peer)) => {
                let filled = rbuf.filled();
                match salamander_deobfuscate(&self.password, filled) {
                    Ok(plain) => {
                        let copy_len = plain.len().min(first_buf.len());
                        first_buf[..copy_len].copy_from_slice(&plain[..copy_len]);
                        *first_meta = RecvMeta {
                            addr: peer,
                            len: copy_len,
                            stride: copy_len,
                            ecn: None,
                            dst_ip: None,
                        };
                        Poll::Ready(Ok(1))
                    }
                    Err(_) => {
                        // Drop malformed/unauthenticated UDP noise and re-poll.
                        cx.waker().wake_by_ref();
                        Poll::Pending
                    }
                }
            }
        }
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.socket.local_addr()
    }

    fn max_transmit_segments(&self) -> usize {
        // Each Salamander packet uses a distinct 8-byte salt.
        1
    }
}
