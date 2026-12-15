//! XTLS-Vision (`xtls-rprx-vision`) padding & direct-splice stream state machine (M2c T3).
//!
//! Wire format of each Vision padding block:
//! `[uuid (16B, first block only)][command: u8][content_len: u16 BE][padding_len: u16 BE][content][padding]`
//! - `0x00` (`COMMAND_PADDING_CONTINUE`): more padded blocks follow
//! - `0x01` (`COMMAND_PADDING_END`): stop padding, keep using outer TLS
//! - `0x02` (`COMMAND_PADDING_DIRECT`): stop padding AND switch underlying REALITY
//!   stream to raw TCP direct splice (zero double-encryption for inner TLS 1.3).

use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use crate::outbound::BoxedStream;
use crate::transport::reality::RealityStream;

pub const COMMAND_PADDING_CONTINUE: u8 = 0x00;
pub const COMMAND_PADDING_END: u8 = 0x01;
pub const COMMAND_PADDING_DIRECT: u8 = 0x02;

/// Stream abstraction allowing XTLS-Vision to toggle raw TCP passthrough on
/// [`RealityStream`] while also supporting standard [`BoxedStream`] transports.
pub trait VisionInnerStream: AsyncRead + AsyncWrite + Send + Unpin {
    fn enable_direct_read(&mut self) {}
    fn enable_direct_write(&mut self) {}
    fn is_direct_read(&self) -> bool {
        false
    }
    fn is_direct_write(&self) -> bool {
        false
    }
}

impl VisionInnerStream for RealityStream {
    fn enable_direct_read(&mut self) {
        self.set_direct_read();
    }

    fn enable_direct_write(&mut self) {
        self.set_direct_write();
    }

    fn is_direct_read(&self) -> bool {
        RealityStream::is_direct_read(self)
    }

    fn is_direct_write(&self) -> bool {
        RealityStream::is_direct_write(self)
    }
}

impl VisionInnerStream for BoxedStream {}

enum RxState {
    /// Reading the 2-byte VLESS response header `[ver][addons_len]`.
    VlessHead { buf: [u8; 2], pos: usize },
    /// Skipping `addons_len` bytes of VLESS response addons.
    VlessAddons { remaining: usize },
    /// Reading the 16-byte Vision UUID prefix on the very first padded block.
    VisionUuid { buf: [u8; 16], pos: usize },
    /// Reading `[cmd (1B)][content_len (2B)][padding_len (2B)]`.
    VisionBlockHead { buf: [u8; 5], pos: usize },
    /// Reading `content_len` payload bytes, followed by `padding_len` padding bytes.
    VisionBlockBody {
        cmd: u8,
        content_remaining: usize,
        padding_remaining: usize,
    },
    /// Discarding `padding_remaining` random padding bytes.
    VisionBlockPad { cmd: u8, padding_remaining: usize },
    /// Passthrough (either outer TLS after `END`, or raw TCP after `DIRECT`).
    Passthrough,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TxMode {
    Padding,
    Passthrough,
}

/// Cancel-safe XTLS-Vision stream wrapping a [`VisionInnerStream`].
pub struct VisionStream<S: VisionInnerStream> {
    inner: S,
    uuid: [u8; 16],
    rx_state: RxState,
    tx_mode: TxMode,
    tx_first_block: bool,
    seen_inner_tls: bool,
    tx_buf: Vec<u8>,
    tx_pos: usize,
    pending_direct_write: bool,
}

impl<S: VisionInnerStream> VisionStream<S> {
    pub fn new(inner: S, uuid: [u8; 16]) -> Self {
        Self {
            inner,
            uuid,
            rx_state: RxState::VlessHead {
                buf: [0u8; 2],
                pos: 0,
            },
            tx_mode: TxMode::Padding,
            tx_first_block: true,
            seen_inner_tls: false,
            tx_buf: Vec::new(),
            tx_pos: 0,
            pending_direct_write: false,
        }
    }

    /// Exposes the underlying stream (e.g. for inspecting direct-splice state in tests).
    #[must_use]
    pub fn inner(&self) -> &S {
        &self.inner
    }
}

/// Encodes a single XTLS-Vision padding block.
#[must_use]
pub fn encode_vision_block(
    uuid: Option<&[u8; 16]>,
    command: u8,
    content: &[u8],
    padding_len: u16,
) -> Vec<u8> {
    let content_len = content.len().min(u16::MAX as usize) as u16;
    let pad_len = usize::from(padding_len);
    let mut out = Vec::with_capacity(16 + 5 + usize::from(content_len) + pad_len);
    if let Some(u) = uuid {
        out.extend_from_slice(u);
    }
    out.push(command);
    out.extend_from_slice(&content_len.to_be_bytes());
    out.extend_from_slice(&padding_len.to_be_bytes());
    out.extend_from_slice(&content[..usize::from(content_len)]);
    if pad_len > 0 {
        let start = out.len();
        out.resize(start + pad_len, 0);
        let _ = getrandom::getrandom(&mut out[start..]);
    }
    out
}

fn is_tls_handshake_record(buf: &[u8]) -> bool {
    buf.len() >= 3 && buf[0] == 0x16 && buf[1] == 0x03 && (0x01..=0x03).contains(&buf[2])
}

fn is_tls_app_data_record(buf: &[u8]) -> bool {
    buf.len() >= 3 && buf[0] == 0x17 && buf[1] == 0x03 && buf[2] == 0x03
}

fn is_tls_ccs_record(buf: &[u8]) -> bool {
    buf.len() >= 3 && buf[0] == 0x14 && buf[1] == 0x03 && buf[2] == 0x03
}

fn random_padding_len(content_len: usize) -> u16 {
    let mut r = [0u8; 2];
    let _ = getrandom::getrandom(&mut r);
    let base = u16::from_be_bytes(r) % 128;
    if content_len < 900 { 64 + base } else { base }
}

impl<S: VisionInnerStream> AsyncRead for VisionStream<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        loop {
            match &mut this.rx_state {
                RxState::Passthrough => {
                    return Pin::new(&mut this.inner).poll_read(cx, buf);
                }
                RxState::VlessHead { buf: hdr, pos } => {
                    while *pos < 2 {
                        let mut rbuf = ReadBuf::new(&mut hdr[*pos..]);
                        match Pin::new(&mut this.inner).poll_read(cx, &mut rbuf) {
                            Poll::Pending => return Poll::Pending,
                            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                            Poll::Ready(Ok(())) => {
                                let n = rbuf.filled().len();
                                if n == 0 {
                                    return Poll::Ready(Err(io::Error::new(
                                        io::ErrorKind::UnexpectedEof,
                                        "EOF before VLESS response header",
                                    )));
                                }
                                *pos += n;
                            }
                        }
                    }
                    if hdr[0] != 0x00 {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            format!("unexpected VLESS response version {}", hdr[0]),
                        )));
                    }
                    let addons_len = usize::from(hdr[1]);
                    this.rx_state = if addons_len > 0 {
                        RxState::VlessAddons {
                            remaining: addons_len,
                        }
                    } else {
                        RxState::VisionUuid {
                            buf: [0u8; 16],
                            pos: 0,
                        }
                    };
                }
                RxState::VlessAddons { remaining } => {
                    let mut scratch = [0u8; 64];
                    while *remaining > 0 {
                        let to_read = (*remaining).min(scratch.len());
                        let mut rbuf = ReadBuf::new(&mut scratch[..to_read]);
                        match Pin::new(&mut this.inner).poll_read(cx, &mut rbuf) {
                            Poll::Pending => return Poll::Pending,
                            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                            Poll::Ready(Ok(())) => {
                                let n = rbuf.filled().len();
                                if n == 0 {
                                    return Poll::Ready(Err(io::Error::new(
                                        io::ErrorKind::UnexpectedEof,
                                        "EOF in VLESS addons",
                                    )));
                                }
                                *remaining -= n;
                            }
                        }
                    }
                    this.rx_state = RxState::VisionUuid {
                        buf: [0u8; 16],
                        pos: 0,
                    };
                }
                RxState::VisionUuid { buf: ubuf, pos } => {
                    while *pos < 16 {
                        let mut rbuf = ReadBuf::new(&mut ubuf[*pos..]);
                        match Pin::new(&mut this.inner).poll_read(cx, &mut rbuf) {
                            Poll::Pending => return Poll::Pending,
                            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                            Poll::Ready(Ok(())) => {
                                let n = rbuf.filled().len();
                                if n == 0 {
                                    if *pos == 0 {
                                        return Poll::Ready(Ok(()));
                                    }
                                    return Poll::Ready(Err(io::Error::new(
                                        io::ErrorKind::UnexpectedEof,
                                        "EOF reading Vision UUID",
                                    )));
                                }
                                *pos += n;
                            }
                        }
                    }
                    if *ubuf != this.uuid {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "XTLS-Vision UUID mismatch",
                        )));
                    }
                    this.rx_state = RxState::VisionBlockHead {
                        buf: [0u8; 5],
                        pos: 0,
                    };
                }
                RxState::VisionBlockHead { buf: hbuf, pos } => {
                    while *pos < 5 {
                        let mut rbuf = ReadBuf::new(&mut hbuf[*pos..]);
                        match Pin::new(&mut this.inner).poll_read(cx, &mut rbuf) {
                            Poll::Pending => return Poll::Pending,
                            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                            Poll::Ready(Ok(())) => {
                                let n = rbuf.filled().len();
                                if n == 0 {
                                    if *pos == 0 {
                                        return Poll::Ready(Ok(()));
                                    }
                                    return Poll::Ready(Err(io::Error::new(
                                        io::ErrorKind::UnexpectedEof,
                                        "EOF reading Vision block header",
                                    )));
                                }
                                *pos += n;
                            }
                        }
                    }
                    let cmd = hbuf[0];
                    let content_len = usize::from(u16::from_be_bytes([hbuf[1], hbuf[2]]));
                    let padding_len = usize::from(u16::from_be_bytes([hbuf[3], hbuf[4]]));
                    this.rx_state = if content_len > 0 {
                        RxState::VisionBlockBody {
                            cmd,
                            content_remaining: content_len,
                            padding_remaining: padding_len,
                        }
                    } else {
                        RxState::VisionBlockPad {
                            cmd,
                            padding_remaining: padding_len,
                        }
                    };
                }
                RxState::VisionBlockBody {
                    cmd,
                    content_remaining,
                    padding_remaining,
                } => {
                    let max_read = (*content_remaining).min(buf.remaining());
                    if max_read == 0 {
                        return Poll::Ready(Ok(()));
                    }
                    let before = buf.filled().len();
                    let mut limited = buf.take(max_read);
                    match Pin::new(&mut this.inner).poll_read(cx, &mut limited) {
                        Poll::Pending => return Poll::Pending,
                        Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                        Poll::Ready(Ok(())) => {
                            let n = limited.filled().len();
                            if n == 0 {
                                return Poll::Ready(Err(io::Error::new(
                                    io::ErrorKind::UnexpectedEof,
                                    "EOF in Vision block content",
                                )));
                            }
                            let new_len = before + n;
                            // Advance the outer ReadBuf by `n`.
                            buf.advance(n);
                            debug_assert_eq!(buf.filled().len(), new_len);
                            *content_remaining -= n;
                            if *content_remaining == 0 {
                                let c = *cmd;
                                let p = *padding_remaining;
                                this.rx_state = RxState::VisionBlockPad {
                                    cmd: c,
                                    padding_remaining: p,
                                };
                            }
                            return Poll::Ready(Ok(()));
                        }
                    }
                }
                RxState::VisionBlockPad {
                    cmd,
                    padding_remaining,
                } => {
                    let mut scratch = [0u8; 256];
                    while *padding_remaining > 0 {
                        let to_read = (*padding_remaining).min(scratch.len());
                        let mut rbuf = ReadBuf::new(&mut scratch[..to_read]);
                        match Pin::new(&mut this.inner).poll_read(cx, &mut rbuf) {
                            Poll::Pending => return Poll::Pending,
                            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                            Poll::Ready(Ok(())) => {
                                let n = rbuf.filled().len();
                                if n == 0 {
                                    return Poll::Ready(Err(io::Error::new(
                                        io::ErrorKind::UnexpectedEof,
                                        "EOF skipping Vision padding",
                                    )));
                                }
                                *padding_remaining -= n;
                            }
                        }
                    }
                    match *cmd {
                        COMMAND_PADDING_CONTINUE => {
                            this.rx_state = RxState::VisionBlockHead {
                                buf: [0u8; 5],
                                pos: 0,
                            };
                        }
                        COMMAND_PADDING_END => {
                            this.rx_state = RxState::Passthrough;
                        }
                        COMMAND_PADDING_DIRECT => {
                            this.inner.enable_direct_read();
                            this.rx_state = RxState::Passthrough;
                        }
                        other => {
                            return Poll::Ready(Err(io::Error::new(
                                io::ErrorKind::InvalidData,
                                format!("unknown XTLS-Vision command 0x{other:02x}"),
                            )));
                        }
                    }
                }
            }
        }
    }
}

impl<S: VisionInnerStream> AsyncWrite for VisionStream<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        while this.tx_pos < this.tx_buf.len() {
            match Pin::new(&mut this.inner).poll_write(cx, &this.tx_buf[this.tx_pos..]) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "write zero on Vision block",
                    )));
                }
                Poll::Ready(Ok(n)) => this.tx_pos += n,
            }
        }
        this.tx_buf.clear();
        this.tx_pos = 0;
        if this.pending_direct_write {
            this.pending_direct_write = false;
            this.inner.enable_direct_write();
        }

        if this.tx_mode == TxMode::Passthrough {
            return Pin::new(&mut this.inner).poll_write(cx, buf);
        }
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }

        let take = buf.len().min(u16::MAX as usize);
        let chunk = &buf[..take];

        let cmd = if is_tls_handshake_record(chunk) || is_tls_ccs_record(chunk) {
            this.seen_inner_tls = true;
            COMMAND_PADDING_CONTINUE
        } else if this.seen_inner_tls && is_tls_app_data_record(chunk) {
            this.tx_mode = TxMode::Passthrough;
            this.pending_direct_write = true;
            COMMAND_PADDING_DIRECT
        } else {
            // Non-TLS inner payload: end Vision padding and remain on outer TLS.
            this.tx_mode = TxMode::Passthrough;
            COMMAND_PADDING_END
        };

        let uuid_opt = if this.tx_first_block {
            this.tx_first_block = false;
            Some(&this.uuid)
        } else {
            None
        };
        let pad_len = random_padding_len(chunk.len());
        this.tx_buf = encode_vision_block(uuid_opt, cmd, chunk, pad_len);
        this.tx_pos = 0;

        while this.tx_pos < this.tx_buf.len() {
            match Pin::new(&mut this.inner).poll_write(cx, &this.tx_buf[this.tx_pos..]) {
                Poll::Pending => return Poll::Ready(Ok(take)),
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "write zero on Vision block",
                    )));
                }
                Poll::Ready(Ok(n)) => this.tx_pos += n,
            }
        }
        this.tx_buf.clear();
        this.tx_pos = 0;
        if this.pending_direct_write {
            this.pending_direct_write = false;
            this.inner.enable_direct_write();
        }
        Poll::Ready(Ok(take))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        while this.tx_pos < this.tx_buf.len() {
            match Pin::new(&mut this.inner).poll_write(cx, &this.tx_buf[this.tx_pos..]) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "write zero flushing Vision block",
                    )));
                }
                Poll::Ready(Ok(n)) => this.tx_pos += n,
            }
        }
        this.tx_buf.clear();
        this.tx_pos = 0;
        if this.pending_direct_write {
            this.pending_direct_write = false;
            this.inner.enable_direct_write();
        }
        Pin::new(&mut this.inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        Pin::new(&mut this.inner).poll_shutdown(cx)
    }
}
