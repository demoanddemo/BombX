//! Lightweight RFC 6455 WebSocket client transport over any [`BoxedStream`].
//!
//! Zero external HTTP/WebSocket crates; supports custom `Host`, extra headers,
//! client-to-server frame masking (RFC 6455 §5.3), and cancel-safe `AsyncRead`.

use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};

use crate::EngineError;
use crate::outbound::BoxedStream;
use crate::ss2022::fill_random;

const MAX_WS_FRAME_PAYLOAD: usize = 4 * 1024 * 1024;

/// Bidirectional RFC 6455 WebSocket byte stream (`AsyncRead + AsyncWrite`).
pub struct WsStream {
    inner: BoxedStream,
    rx_raw: Vec<u8>,
    rx_raw_pos: usize,
    rx_plain: Vec<u8>,
    rx_plain_pos: usize,
    rx_eof: bool,
    tx_wire: Vec<u8>,
    tx_wire_pos: usize,
}

impl WsStream {
    /// Performs the RFC 6455 HTTP/1.1 `Upgrade: websocket` client handshake.
    pub async fn connect(
        mut inner: BoxedStream,
        host: &str,
        path: &str,
        extra_headers: &[(String, String)],
    ) -> Result<Self, EngineError> {
        let mut key_bytes = [0u8; 16];
        fill_random(&mut key_bytes)?;
        let ws_key = encode_base64(&key_bytes);

        let clean_path = if path.is_empty() { "/" } else { path };
        let mut req = format!(
            "GET {clean_path} HTTP/1.1\r\n\
             Host: {host}\r\n\
             Upgrade: websocket\r\n\
             Connection: Upgrade\r\n\
             Sec-WebSocket-Key: {ws_key}\r\n\
             Sec-WebSocket-Version: 13\r\n"
        );
        for (k, v) in extra_headers {
            if !k.eq_ignore_ascii_case("host") {
                req.push_str(&format!("{k}: {v}\r\n"));
            }
        }
        req.push_str("\r\n");

        inner.write_all(req.as_bytes()).await?;
        inner.flush().await?;

        // Read until `\r\n\r\n`.
        let mut hdr_buf = Vec::with_capacity(512);
        let mut chunk = [0u8; 256];
        let header_end = loop {
            let n = inner.read(&mut chunk).await?;
            if n == 0 {
                return Err(EngineError::OutboundFailed(
                    "WebSocket server closed before 101 response".into(),
                ));
            }
            hdr_buf.extend_from_slice(&chunk[..n]);
            if let Some(pos) = hdr_buf.windows(4).position(|w| w == b"\r\n\r\n") {
                break pos;
            }
            if hdr_buf.len() > 16 * 1024 {
                return Err(EngineError::OutboundFailed(
                    "WebSocket upgrade response headers too large".into(),
                ));
            }
        };

        let head_str = std::str::from_utf8(&hdr_buf[..header_end])
            .map_err(|_| EngineError::OutboundFailed("non-UTF8 WebSocket response".into()))?;
        let status_line = head_str.lines().next().unwrap_or("");
        if !status_line.contains(" 101 ") {
            return Err(EngineError::OutboundFailed(format!(
                "WebSocket upgrade rejected: {status_line}"
            )));
        }

        let leftover = hdr_buf[header_end + 4..].to_vec();
        Ok(Self {
            inner,
            rx_raw: leftover,
            rx_raw_pos: 0,
            rx_plain: Vec::new(),
            rx_plain_pos: 0,
            rx_eof: false,
            tx_wire: Vec::new(),
            tx_wire_pos: 0,
        })
    }

    /// Tries to parse one complete WebSocket frame from `self.rx_raw[self.rx_raw_pos..]`.
    fn try_decode_next_frame(&mut self) -> io::Result<bool> {
        let avail = &self.rx_raw[self.rx_raw_pos..];
        if avail.len() < 2 {
            return Ok(false);
        }
        let b0 = avail[0];
        let b1 = avail[1];
        let opcode = b0 & 0x0F;
        let masked = (b1 & 0x80) != 0;
        let len7 = b1 & 0x7F;

        let (payload_len, mut offset) = if len7 < 126 {
            (usize::from(len7), 2usize)
        } else if len7 == 126 {
            if avail.len() < 4 {
                return Ok(false);
            }
            (
                usize::from(u16::from_be_bytes([avail[2], avail[3]])),
                4usize,
            )
        } else {
            if avail.len() < 10 {
                return Ok(false);
            }
            let len64 = u64::from_be_bytes(
                avail[2..10]
                    .try_into()
                    .map_err(|_| io::Error::other("bad ws len64"))?,
            );
            let len_usize =
                usize::try_from(len64).map_err(|_| io::Error::other("ws frame too large"))?;
            (len_usize, 10usize)
        };

        if payload_len > MAX_WS_FRAME_PAYLOAD {
            return Err(io::Error::other("WebSocket frame exceeds max payload"));
        }

        let mask_key = if masked {
            if avail.len() < offset + 4 {
                return Ok(false);
            }
            let k = [
                avail[offset],
                avail[offset + 1],
                avail[offset + 2],
                avail[offset + 3],
            ];
            offset += 4;
            Some(k)
        } else {
            None
        };

        if avail.len() < offset + payload_len {
            return Ok(false);
        }

        let mut payload = avail[offset..offset + payload_len].to_vec();
        if let Some(k) = mask_key {
            for (i, byte) in payload.iter_mut().enumerate() {
                *byte ^= k[i & 3];
            }
        }
        self.rx_raw_pos += offset + payload_len;
        if self.rx_raw_pos == self.rx_raw.len() {
            self.rx_raw.clear();
            self.rx_raw_pos = 0;
        }

        match opcode {
            0x0..=0x2 => {
                // Continuation / Text / Binary data frame
                self.rx_plain = payload;
                self.rx_plain_pos = 0;
            }
            0x8 => {
                // Close frame
                self.rx_eof = true;
            }
            0x9 | 0xA => {
                // Ping / Pong: ignore payload and continue reading data frames
            }
            _ => {}
        }
        Ok(true)
    }

    /// Encodes `data` as a masked RFC 6455 Binary (`0x82`) frame into `self.tx_wire`.
    fn stage_binary_frame(&mut self, data: &[u8]) -> io::Result<()> {
        let mut mask = [0u8; 4];
        fill_random(&mut mask).map_err(|e| io::Error::other(e.to_string()))?;

        self.tx_wire.clear();
        self.tx_wire_pos = 0;
        self.tx_wire.push(0x82); // FIN=1, opcode=Binary(2)

        if data.len() < 126 {
            self.tx_wire.push(0x80 | (data.len() as u8));
        } else if data.len() <= usize::from(u16::MAX) {
            self.tx_wire.push(0x80 | 126);
            self.tx_wire
                .extend_from_slice(&(data.len() as u16).to_be_bytes());
        } else {
            self.tx_wire.push(0x80 | 127);
            self.tx_wire
                .extend_from_slice(&(data.len() as u64).to_be_bytes());
        }
        self.tx_wire.extend_from_slice(&mask);
        for (i, &b) in data.iter().enumerate() {
            self.tx_wire.push(b ^ mask[i & 3]);
        }
        Ok(())
    }
}

impl AsyncRead for WsStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        loop {
            if this.rx_plain_pos < this.rx_plain.len() {
                let avail = &this.rx_plain[this.rx_plain_pos..];
                let n = avail.len().min(buf.remaining());
                buf.put_slice(&avail[..n]);
                this.rx_plain_pos += n;
                return Poll::Ready(Ok(()));
            }
            if this.rx_eof {
                return Poll::Ready(Ok(()));
            }

            if this.try_decode_next_frame()? {
                continue;
            }

            // Compact rx_raw if needed before reading more bytes from inner.
            if this.rx_raw_pos >= 4096 {
                this.rx_raw.drain(..this.rx_raw_pos);
                this.rx_raw_pos = 0;
            }

            let mut tmp = [0u8; 4096];
            let mut rb = ReadBuf::new(&mut tmp);
            match Pin::new(&mut this.inner).poll_read(cx, &mut rb) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(())) => {
                    let filled = rb.filled();
                    if filled.is_empty() {
                        this.rx_eof = true;
                        return Poll::Ready(Ok(()));
                    }
                    this.rx_raw.extend_from_slice(filled);
                }
            }
        }
    }
}

impl AsyncWrite for WsStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }

        while this.tx_wire_pos < this.tx_wire.len() {
            match Pin::new(&mut this.inner).poll_write(cx, &this.tx_wire[this.tx_wire_pos..]) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "ws write zero",
                    )));
                }
                Poll::Ready(Ok(n)) => this.tx_wire_pos += n,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
            }
        }

        let take = buf.len().min(32 * 1024);
        this.stage_binary_frame(&buf[..take])?;

        while this.tx_wire_pos < this.tx_wire.len() {
            match Pin::new(&mut this.inner).poll_write(cx, &this.tx_wire[this.tx_wire_pos..]) {
                Poll::Pending => break,
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "ws write zero",
                    )));
                }
                Poll::Ready(Ok(n)) => this.tx_wire_pos += n,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
            }
        }
        Poll::Ready(Ok(take))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        while this.tx_wire_pos < this.tx_wire.len() {
            match Pin::new(&mut this.inner).poll_write(cx, &this.tx_wire[this.tx_wire_pos..]) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "ws flush write zero",
                    )));
                }
                Poll::Ready(Ok(n)) => this.tx_wire_pos += n,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
            }
        }
        Pin::new(&mut this.inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if Pin::new(&mut *this).poll_flush(cx).is_pending() {
            return Poll::Pending;
        }
        Pin::new(&mut this.inner).poll_shutdown(cx)
    }
}

fn encode_base64(data: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
    for chunk in data.chunks(3) {
        let b0 = u32::from(chunk[0]);
        let b1 = u32::from(chunk.get(1).copied().unwrap_or(0));
        let b2 = u32::from(chunk.get(2).copied().unwrap_or(0));
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[((n >> 18) & 63) as usize] as char);
        out.push(TABLE[((n >> 12) & 63) as usize] as char);
        out.push(if chunk.len() > 1 {
            TABLE[((n >> 6) & 63) as usize] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            TABLE[(n & 63) as usize] as char
        } else {
            '='
        });
    }
    out
}
