//! SIP022 Shadowsocks AEAD-2022 TCP stream and [`Outbound`] implementation.

use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};

use async_trait::async_trait;
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::TcpStream;

use crate::EngineError;
use crate::outbound::{BoxedStream, Outbound, TargetAddr, UdpOutboundSocket};
use crate::ss2022::{
    AEAD_TAG_LEN, HEADER_TYPE_CLIENT, HEADER_TYPE_SERVER, MAX_CHUNK_LEN, MAX_TIMESTAMP_DIFF_SECS,
    Ss2022Cipher, Ss2022UdpSocket, aead_decrypt, aead_encrypt, decode_psk, derive_session_subkey,
    encode_socks5_addr, fill_random, increment_nonce, unix_timestamp_secs,
};

/// Shadowsocks AEAD-2022 outbound configuration implementing [`Outbound`].
#[derive(Debug, Clone)]
pub struct Ss2022Outbound {
    pub id: String,
    pub server: TargetAddr,
    pub cipher: Ss2022Cipher,
    pub psk: Vec<u8>,
    pub detour: Option<String>,
}

impl Ss2022Outbound {
    pub fn new(
        id: String,
        server: TargetAddr,
        method: &str,
        password_b64: &str,
        detour: Option<String>,
    ) -> Result<Self, EngineError> {
        let cipher = Ss2022Cipher::from_method(method)?;
        let psk = decode_psk(cipher, password_b64)?;
        Ok(Self {
            id,
            server,
            cipher,
            psk,
            detour,
        })
    }
}

#[async_trait]
impl Outbound for Ss2022Outbound {
    fn id(&self) -> &str {
        &self.id
    }

    fn detour_id(&self) -> Option<&str> {
        self.detour.as_deref()
    }

    fn server_addr(&self) -> Option<TargetAddr> {
        Some(self.server.clone())
    }

    async fn dial_tcp(
        &self,
        target: &TargetAddr,
        via: Option<BoxedStream>,
    ) -> Result<BoxedStream, EngineError> {
        let underlying: BoxedStream = match via {
            Some(stream) => stream,
            None => {
                let tcp = match &self.server {
                    TargetAddr::Ip(sa) => TcpStream::connect(sa).await?,
                    TargetAddr::Domain(host, port) => {
                        TcpStream::connect((host.as_str(), *port)).await?
                    }
                };
                let _ = tcp.set_nodelay(true);
                Box::new(tcp)
            }
        };

        let ss_stream =
            Ss2022Stream::connect(underlying, self.cipher, self.psk.clone(), target).await?;
        Ok(Box::new(ss_stream))
    }

    async fn dial_udp(
        &self,
        _target: &TargetAddr,
    ) -> Result<Box<dyn UdpOutboundSocket>, EngineError> {
        let sock =
            Ss2022UdpSocket::connect(self.server.clone(), self.cipher, self.psk.clone()).await?;
        Ok(Box::new(sock))
    }
}

enum RxState {
    ReadingServerHeader {
        buf: Vec<u8>,
        pos: usize,
    },
    ReadingInitPayload {
        buf: Vec<u8>,
        pos: usize,
    },
    ReadingChunkLen {
        buf: [u8; 2 + AEAD_TAG_LEN],
        pos: usize,
    },
    ReadingChunkBody {
        buf: Vec<u8>,
        pos: usize,
    },
    Eof,
}

/// Encrypted bidirectional SIP022 TCP stream (`AsyncRead + AsyncWrite`).
pub struct Ss2022Stream {
    inner: BoxedStream,
    cipher: Ss2022Cipher,
    psk: Vec<u8>,
    client_salt: Vec<u8>,
    tx_subkey: Vec<u8>,
    tx_nonce: [u8; 12],
    rx_subkey: Option<Vec<u8>>,
    rx_nonce: [u8; 12],
    rx_state: RxState,
    /// Plaintext buffered from decrypted server chunks.
    rx_plain: Vec<u8>,
    rx_plain_pos: usize,
    /// Raw encrypted bytes staged for async writing.
    tx_wire: Vec<u8>,
    tx_wire_pos: usize,
}

impl Ss2022Stream {
    /// Performs the SIP022 client TCP handshake (sends salt + fixed header + variable header).
    pub async fn connect(
        mut inner: BoxedStream,
        cipher: Ss2022Cipher,
        psk: Vec<u8>,
        target: &TargetAddr,
    ) -> Result<Self, EngineError> {
        let mut client_salt = vec![0u8; cipher.salt_len()];
        fill_random(&mut client_salt)?;
        let tx_subkey = derive_session_subkey(cipher, &psk, &client_salt);
        let mut tx_nonce = [0u8; 12];

        // Variable header: [SOCKS5 addr][padding_len: u16 BE][padding]
        let mut var_header = Vec::with_capacity(64);
        encode_socks5_addr(target, &mut var_header)?;
        let padding_len: u16 = 16;
        var_header.extend_from_slice(&padding_len.to_be_bytes());
        let pad_start = var_header.len();
        var_header.resize(pad_start + usize::from(padding_len), 0);
        if let Some(pad_slice) = var_header.get_mut(pad_start..) {
            fill_random(pad_slice)?;
        }

        let var_len = u16::try_from(var_header.len())
            .map_err(|_| EngineError::OutboundFailed("variable header too large".into()))?;

        // Fixed header (11 bytes): [type=0][timestamp: u64 BE][var_len: u16 BE]
        let mut fixed_header = Vec::with_capacity(11);
        fixed_header.push(HEADER_TYPE_CLIENT);
        fixed_header.extend_from_slice(&unix_timestamp_secs().to_be_bytes());
        fixed_header.extend_from_slice(&var_len.to_be_bytes());

        let enc_fixed = aead_encrypt(cipher, &tx_subkey, &tx_nonce, &fixed_header)?;
        increment_nonce(&mut tx_nonce);
        let enc_var = aead_encrypt(cipher, &tx_subkey, &tx_nonce, &var_header)?;
        increment_nonce(&mut tx_nonce);

        let mut handshake = Vec::with_capacity(client_salt.len() + enc_fixed.len() + enc_var.len());
        handshake.extend_from_slice(&client_salt);
        handshake.extend_from_slice(&enc_fixed);
        handshake.extend_from_slice(&enc_var);
        inner.write_all(&handshake).await?;
        inner.flush().await?;

        let server_hdr_total = cipher.salt_len() + (1 + 8 + cipher.salt_len() + 2) + AEAD_TAG_LEN;
        Ok(Self {
            inner,
            cipher,
            psk,
            client_salt,
            tx_subkey,
            tx_nonce,
            rx_subkey: None,
            rx_nonce: [0u8; 12],
            rx_state: RxState::ReadingServerHeader {
                buf: vec![0u8; server_hdr_total],
                pos: 0,
            },
            rx_plain: Vec::new(),
            rx_plain_pos: 0,
            tx_wire: Vec::new(),
            tx_wire_pos: 0,
        })
    }

    fn poll_fill(
        inner: &mut BoxedStream,
        cx: &mut Context<'_>,
        buf: &mut [u8],
        pos: &mut usize,
        allow_clean_eof_at_zero: bool,
    ) -> Poll<io::Result<bool>> {
        while *pos < buf.len() {
            let mut rb = ReadBuf::new(&mut buf[*pos..]);
            match Pin::new(&mut *inner).poll_read(cx, &mut rb) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(())) => {
                    let n = rb.filled().len();
                    if n == 0 {
                        if *pos == 0 && allow_clean_eof_at_zero {
                            return Poll::Ready(Ok(false));
                        }
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::UnexpectedEof,
                            "ss2022 unexpected EOF",
                        )));
                    }
                    *pos += n;
                }
            }
        }
        Poll::Ready(Ok(true))
    }

    fn encrypt_chunk_into_tx(&mut self, data: &[u8]) -> Result<usize, EngineError> {
        let take = data.len().min(MAX_CHUNK_LEN);
        let chunk = &data[..take];
        let len_u16 = u16::try_from(take)
            .map_err(|_| EngineError::OutboundFailed("chunk len overflow".into()))?;
        let enc_len = aead_encrypt(
            self.cipher,
            &self.tx_subkey,
            &self.tx_nonce,
            &len_u16.to_be_bytes(),
        )?;
        increment_nonce(&mut self.tx_nonce);
        let enc_payload = aead_encrypt(self.cipher, &self.tx_subkey, &self.tx_nonce, chunk)?;
        increment_nonce(&mut self.tx_nonce);

        self.tx_wire.clear();
        self.tx_wire.extend_from_slice(&enc_len);
        self.tx_wire.extend_from_slice(&enc_payload);
        self.tx_wire_pos = 0;
        Ok(take)
    }
}

impl AsyncRead for Ss2022Stream {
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

            match &mut this.rx_state {
                RxState::Eof => return Poll::Ready(Ok(())),
                RxState::ReadingServerHeader { buf: hbuf, pos } => {
                    match Self::poll_fill(&mut this.inner, cx, hbuf, pos, false) {
                        Poll::Pending => return Poll::Pending,
                        Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                        Poll::Ready(Ok(_)) => {
                            let salt_len = this.cipher.salt_len();
                            let server_salt = &hbuf[..salt_len];
                            let enc_fixed = &hbuf[salt_len..];
                            let subkey = derive_session_subkey(this.cipher, &this.psk, server_salt);
                            let fixed =
                                aead_decrypt(this.cipher, &subkey, &this.rx_nonce, enc_fixed)
                                    .map_err(|e| io::Error::other(e.to_string()))?;
                            increment_nonce(&mut this.rx_nonce);

                            if fixed.first().copied() != Some(HEADER_TYPE_SERVER) {
                                return Poll::Ready(Err(io::Error::other(
                                    "invalid SS-2022 server header type",
                                )));
                            }
                            let ts = u64::from_be_bytes(
                                fixed[1..9]
                                    .try_into()
                                    .map_err(|_| io::Error::other("bad server ts"))?,
                            );
                            if unix_timestamp_secs().abs_diff(ts) > MAX_TIMESTAMP_DIFF_SECS {
                                return Poll::Ready(Err(io::Error::other(
                                    "SS-2022 server timestamp out of window",
                                )));
                            }
                            if &fixed[9..9 + salt_len] != this.client_salt.as_slice() {
                                return Poll::Ready(Err(io::Error::other(
                                    "SS-2022 server echoed wrong client salt",
                                )));
                            }
                            let init_len = usize::from(u16::from_be_bytes([
                                fixed[9 + salt_len],
                                fixed[10 + salt_len],
                            ]));
                            this.rx_subkey = Some(subkey);
                            this.rx_state = if init_len > 0 {
                                RxState::ReadingInitPayload {
                                    buf: vec![0u8; init_len + AEAD_TAG_LEN],
                                    pos: 0,
                                }
                            } else {
                                RxState::ReadingChunkLen {
                                    buf: [0u8; 2 + AEAD_TAG_LEN],
                                    pos: 0,
                                }
                            };
                        }
                    }
                }
                RxState::ReadingInitPayload { buf: ibuf, pos } => {
                    match Self::poll_fill(&mut this.inner, cx, ibuf, pos, false) {
                        Poll::Pending => return Poll::Pending,
                        Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                        Poll::Ready(Ok(_)) => {
                            let Some(ref key) = this.rx_subkey else {
                                return Poll::Ready(Err(io::Error::other("missing rx subkey")));
                            };
                            let plain = aead_decrypt(this.cipher, key, &this.rx_nonce, ibuf)
                                .map_err(|e| io::Error::other(e.to_string()))?;
                            increment_nonce(&mut this.rx_nonce);
                            this.rx_plain = plain;
                            this.rx_plain_pos = 0;
                            this.rx_state = RxState::ReadingChunkLen {
                                buf: [0u8; 2 + AEAD_TAG_LEN],
                                pos: 0,
                            };
                        }
                    }
                }
                RxState::ReadingChunkLen { buf: lbuf, pos } => {
                    match Self::poll_fill(&mut this.inner, cx, lbuf, pos, true) {
                        Poll::Pending => return Poll::Pending,
                        Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                        Poll::Ready(Ok(false)) => {
                            this.rx_state = RxState::Eof;
                            return Poll::Ready(Ok(()));
                        }
                        Poll::Ready(Ok(true)) => {
                            let Some(ref key) = this.rx_subkey else {
                                return Poll::Ready(Err(io::Error::other("missing rx subkey")));
                            };
                            let len_b = aead_decrypt(this.cipher, key, &this.rx_nonce, lbuf)
                                .map_err(|e| io::Error::other(e.to_string()))?;
                            increment_nonce(&mut this.rx_nonce);
                            let clen = usize::from(u16::from_be_bytes([len_b[0], len_b[1]]));
                            if clen == 0 {
                                this.rx_state = RxState::Eof;
                                return Poll::Ready(Ok(()));
                            }
                            this.rx_state = RxState::ReadingChunkBody {
                                buf: vec![0u8; clen + AEAD_TAG_LEN],
                                pos: 0,
                            };
                        }
                    }
                }
                RxState::ReadingChunkBody { buf: bbuf, pos } => {
                    match Self::poll_fill(&mut this.inner, cx, bbuf, pos, false) {
                        Poll::Pending => return Poll::Pending,
                        Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                        Poll::Ready(Ok(_)) => {
                            let Some(ref key) = this.rx_subkey else {
                                return Poll::Ready(Err(io::Error::other("missing rx subkey")));
                            };
                            let plain = aead_decrypt(this.cipher, key, &this.rx_nonce, bbuf)
                                .map_err(|e| io::Error::other(e.to_string()))?;
                            increment_nonce(&mut this.rx_nonce);
                            this.rx_plain = plain;
                            this.rx_plain_pos = 0;
                            this.rx_state = RxState::ReadingChunkLen {
                                buf: [0u8; 2 + AEAD_TAG_LEN],
                                pos: 0,
                            };
                        }
                    }
                }
            }
        }
    }
}

impl AsyncWrite for Ss2022Stream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }

        // Flush any previously staged encrypted chunk first.
        while this.tx_wire_pos < this.tx_wire.len() {
            match Pin::new(&mut this.inner).poll_write(cx, &this.tx_wire[this.tx_wire_pos..]) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "ss2022 underlying write zero",
                    )));
                }
                Poll::Ready(Ok(n)) => this.tx_wire_pos += n,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
            }
        }

        let consumed = this
            .encrypt_chunk_into_tx(buf)
            .map_err(|e| io::Error::other(e.to_string()))?;

        // Best-effort immediate write of the newly encrypted wire chunk.
        while this.tx_wire_pos < this.tx_wire.len() {
            match Pin::new(&mut this.inner).poll_write(cx, &this.tx_wire[this.tx_wire_pos..]) {
                Poll::Pending => break,
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "ss2022 underlying write zero",
                    )));
                }
                Poll::Ready(Ok(n)) => this.tx_wire_pos += n,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
            }
        }

        Poll::Ready(Ok(consumed))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        while this.tx_wire_pos < this.tx_wire.len() {
            match Pin::new(&mut this.inner).poll_write(cx, &this.tx_wire[this.tx_wire_pos..]) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "ss2022 flush write zero",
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
