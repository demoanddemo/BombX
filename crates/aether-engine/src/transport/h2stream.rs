//! Byte-stream adapter over one HTTP/2 request stream, shared by the gRPC
//! (gun) and H2 transports (M4.7 T3 / T4).
//!
//! Writes go out as DATA frames, respecting HTTP/2 flow control; reads come
//! from the response body once the response headers arrive (status must be
//! 200). With [`Framing::Gun`] each chunk is wrapped as a gRPC message whose
//! protobuf body is field 1 (`bytes`), the `Hunk` of Xray / sing-box gun.

use std::io;
use std::pin::Pin;
use std::task::{Context, Poll, ready};

use bytes::{Buf, Bytes, BytesMut};
use h2::client::ResponseFuture;
use h2::{RecvStream, SendStream};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use super::h2pool::StreamLease;

/// Largest gRPC message accepted from the server.
const MAX_GUN_MESSAGE: usize = 4 * 1024 * 1024;
/// Largest payload put into one outgoing chunk / gRPC message.
const MAX_TX_CHUNK: usize = 16 * 1024;
/// gun framing bytes around a payload of at most `MAX_TX_CHUNK`: 5-byte gRPC
/// prefix + protobuf tag + varint length (<= 3 bytes).
const GUN_OVERHEAD: usize = 9;

/// Body framing on the HTTP/2 stream.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Framing {
    /// Raw bytes (V2Ray `http` / Clash `h2` transport).
    Raw,
    /// gRPC gun `Hunk` messages.
    Gun,
}

/// `AsyncRead + AsyncWrite` over an HTTP/2 request stream.
pub struct H2BodyStream {
    framing: Framing,
    send: SendStream<Bytes>,
    response: Option<ResponseFuture>,
    recv: Option<RecvStream>,
    /// Raw received bytes not yet decoded (gun).
    rx_raw: BytesMut,
    /// Decoded payload ready for the reader.
    rx_out: Bytes,
    rx_eof: bool,
    shutdown_sent: bool,
    _lease: Option<StreamLease>,
}

fn io_err(what: &str, e: impl std::fmt::Display) -> io::Error {
    io::Error::other(format!("h2 stream {what}: {e}"))
}

impl H2BodyStream {
    #[must_use]
    pub fn new(
        framing: Framing,
        send: SendStream<Bytes>,
        response: ResponseFuture,
        lease: Option<StreamLease>,
    ) -> Self {
        Self {
            framing,
            send,
            response: Some(response),
            recv: None,
            rx_raw: BytesMut::new(),
            rx_out: Bytes::new(),
            rx_eof: false,
            shutdown_sent: false,
            _lease: lease,
        }
    }

    /// Waits for send capacity (HTTP/2 flow control); returns the bytes
    /// that may be sent now.
    fn poll_send_capacity(&mut self, cx: &mut Context<'_>, want: usize) -> Poll<io::Result<usize>> {
        self.send.reserve_capacity(want);
        loop {
            match ready!(self.send.poll_capacity(cx)) {
                Some(Ok(0)) => {}
                Some(Ok(n)) => return Poll::Ready(Ok(n)),
                Some(Err(e)) => return Poll::Ready(Err(io_err("send", e))),
                None => return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into())),
            }
        }
    }

    /// Decodes complete gun messages from `rx_raw` into `rx_out`.
    fn decode_gun(&mut self) -> io::Result<()> {
        let mut out = BytesMut::new();
        while let Some(header) = self.rx_raw.get(..5) {
            let compressed = header.first().copied().unwrap_or(0);
            let len = header
                .get(1..5)
                .and_then(|b| <[u8; 4]>::try_from(b).ok())
                .map_or(0, u32::from_be_bytes) as usize;
            if compressed != 0 {
                return Err(io_err("gun", "compressed gRPC message"));
            }
            if len > MAX_GUN_MESSAGE {
                return Err(io_err("gun", "message too large"));
            }
            if self.rx_raw.len() < 5 + len {
                break;
            }
            self.rx_raw.advance(5);
            let msg = self.rx_raw.split_to(len).freeze();
            decode_hunk(&msg, &mut out)?;
        }
        if !out.is_empty() {
            self.rx_out = out.freeze();
        }
        Ok(())
    }
}

/// Appends every field-1 `bytes` value of a protobuf message to `out`.
fn decode_hunk(msg: &[u8], out: &mut BytesMut) -> io::Result<()> {
    let mut rest = msg;
    while !rest.is_empty() {
        let (key, n) = read_varint(rest)?;
        rest = rest.get(n..).unwrap_or_default();
        let field = key >> 3;
        match key & 7 {
            2 => {
                let (len, n) = read_varint(rest)?;
                let len = usize::try_from(len).map_err(|_| io_err("gun", "bad length"))?;
                let data = rest
                    .get(n..n + len)
                    .ok_or_else(|| io_err("gun", "truncated field"))?;
                if field == 1 {
                    out.extend_from_slice(data);
                }
                rest = rest.get(n + len..).unwrap_or_default();
            }
            0 => {
                let (_, n) = read_varint(rest)?;
                rest = rest.get(n..).unwrap_or_default();
            }
            _ => return Err(io_err("gun", "unexpected protobuf wire type")),
        }
    }
    Ok(())
}

fn read_varint(b: &[u8]) -> io::Result<(u64, usize)> {
    let mut v = 0u64;
    for (i, byte) in b.iter().take(10).enumerate() {
        v |= u64::from(byte & 0x7f) << (7 * i);
        if byte & 0x80 == 0 {
            return Ok((v, i + 1));
        }
    }
    Err(io_err("gun", "bad varint"))
}

fn put_varint(out: &mut BytesMut, mut v: u64) {
    while v >= 0x80 {
        out.extend_from_slice(&[(v as u8) | 0x80]);
        v >>= 7;
    }
    out.extend_from_slice(&[v as u8]);
}

/// Encodes `payload` as one gun `Hunk` gRPC message.
#[must_use]
pub fn encode_gun(payload: &[u8]) -> Bytes {
    let mut proto = BytesMut::with_capacity(payload.len() + 6);
    proto.extend_from_slice(&[0x0A]);
    put_varint(&mut proto, payload.len() as u64);
    proto.extend_from_slice(payload);
    let mut out = BytesMut::with_capacity(proto.len() + 5);
    out.extend_from_slice(&[0]);
    out.extend_from_slice(&(proto.len() as u32).to_be_bytes());
    out.extend_from_slice(&proto);
    out.freeze()
}

impl AsyncRead for H2BodyStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = &mut *self;
        loop {
            if !this.rx_out.is_empty() {
                let n = this.rx_out.len().min(buf.remaining());
                buf.put_slice(this.rx_out.get(..n).unwrap_or_default());
                this.rx_out.advance(n);
                return Poll::Ready(Ok(()));
            }
            if this.rx_eof {
                return Poll::Ready(Ok(()));
            }
            if let Some(fut) = this.response.as_mut() {
                let resp = ready!(Pin::new(fut).poll(cx)).map_err(|e| io_err("response", e))?;
                this.response = None;
                if resp.status() != http::StatusCode::OK {
                    return Poll::Ready(Err(io_err("response", resp.status())));
                }
                this.recv = Some(resp.into_body());
            }
            let Some(recv) = this.recv.as_mut() else {
                return Poll::Ready(Err(io_err("recv", "no body")));
            };
            match ready!(recv.poll_data(cx)) {
                Some(Ok(chunk)) => {
                    let _ = recv.flow_control().release_capacity(chunk.len());
                    match this.framing {
                        Framing::Raw => this.rx_out = chunk,
                        Framing::Gun => {
                            this.rx_raw.extend_from_slice(&chunk);
                            this.decode_gun()?;
                        }
                    }
                }
                Some(Err(e)) => return Poll::Ready(Err(io_err("recv", e))),
                None => {
                    if !this.rx_raw.is_empty() {
                        return Poll::Ready(Err(io_err("gun", "truncated message at end")));
                    }
                    this.rx_eof = true;
                }
            }
        }
    }
}

use std::future::Future;

impl AsyncWrite for H2BodyStream {
    /// Sends at most what the peer's flow-control window allows (true
    /// backpressure: nothing is queued inside this adapter, so a write never
    /// needs a later flush to make progress).
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = &mut *self;
        if data.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let want = data.len().min(MAX_TX_CHUNK);
        let wire_want = match this.framing {
            Framing::Raw => want,
            Framing::Gun => want + GUN_OVERHEAD,
        };
        let cap = ready!(this.poll_send_capacity(cx, wire_want))?;
        // For gun the message header (<= GUN_OVERHEAD bytes) may exceed the
        // granted capacity by a few bytes; `h2` buffers that remainder.
        let n = match this.framing {
            Framing::Raw => want.min(cap),
            Framing::Gun => want.min(cap.saturating_sub(GUN_OVERHEAD).max(1)),
        };
        let chunk = data.get(..n).unwrap_or_default();
        let frame = match this.framing {
            Framing::Raw => Bytes::copy_from_slice(chunk),
            Framing::Gun => encode_gun(chunk),
        };
        this.send
            .send_data(frame, false)
            .map_err(|e| io_err("send", e))?;
        Poll::Ready(Ok(n))
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        // Data is handed to the HTTP/2 connection task on write.
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = &mut *self;
        if !this.shutdown_sent {
            this.shutdown_sent = true;
            this.send
                .send_data(Bytes::new(), true)
                .map_err(|e| io_err("shutdown", e))?;
        }
        Poll::Ready(Ok(()))
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;

    #[test]
    fn gun_roundtrip_and_known_bytes() {
        let enc = encode_gun(b"hi");
        // 0 | len=4 | 0x0A 0x02 'h' 'i'
        assert_eq!(&enc[..], &[0, 0, 0, 0, 4, 0x0A, 2, b'h', b'i']);
        let big = vec![7u8; 300];
        let enc = encode_gun(&big);
        // varint(300) = 0xAC 0x02
        assert_eq!(&enc[5..8], &[0x0A, 0xAC, 0x02]);
        let mut out = BytesMut::new();
        decode_hunk(&enc[5..], &mut out).unwrap();
        assert_eq!(&out[..], &big[..]);
    }

    #[test]
    fn hunk_skips_unknown_fields_and_rejects_garbage() {
        // field 2 varint, then field 1 bytes, then field 3 bytes
        let msg = [0x10, 0x05, 0x0A, 0x01, b'z', 0x1A, 0x01, b'q'];
        let mut out = BytesMut::new();
        decode_hunk(&msg, &mut out).unwrap();
        assert_eq!(&out[..], b"z");
        assert!(decode_hunk(&[0x0A, 0x05, 1], &mut BytesMut::new()).is_err());
        assert!(decode_hunk(&[0x0D, 0, 0, 0, 0], &mut BytesMut::new()).is_err());
        assert!(read_varint(&[0xFF; 11]).is_err());
    }
}
