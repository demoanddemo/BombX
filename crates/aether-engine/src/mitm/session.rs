//! One possibly-decrypted connection (ADR-0022).
//!
//! [`MitmOutbound`] wraps the outbound the rules chose. Its `dial_tcp` dials
//! that outbound right away (so dial errors, smart-group retries and the
//! decision record behave as before) and hands the caller one end of an
//! in-memory pipe. A task on the other end reads the ClientHello and either
//! replays it to the upstream unchanged (pass-through) or terminates TLS with
//! a leaf certificate, opens TLS to the upstream and relays the plaintext.

use std::pin::Pin;
use std::sync::{Arc, OnceLock};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use aether_runtime::TlsConfig;
use async_trait::async_trait;
use rustls::pki_types::ServerName;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, DuplexStream, ReadBuf};
use tokio_rustls::{TlsAcceptor, TlsConnector};

use super::clienthello::{self, Peek};
use super::{MitmPolicy, MitmReason, MitmRuntime};
use crate::outbound::{BoxedStream, Outbound, TargetAddr, UdpOutboundSocket};
use crate::{EngineError, limits};

/// Outbound wrapper that may decrypt the connection; see the module docs.
pub struct MitmOutbound {
    rt: Arc<MitmRuntime>,
    policy: Arc<MitmPolicy>,
    inner: Arc<dyn Outbound>,
    host_hint: Option<String>,
    port: u16,
}

impl MitmOutbound {
    pub(crate) fn new(
        rt: Arc<MitmRuntime>,
        policy: Arc<MitmPolicy>,
        inner: Arc<dyn Outbound>,
        host_hint: Option<String>,
        port: u16,
    ) -> Self {
        Self {
            rt,
            policy,
            inner,
            host_hint,
            port,
        }
    }
}

#[async_trait]
impl Outbound for MitmOutbound {
    fn id(&self) -> &str {
        self.inner.id()
    }
    fn detour_id(&self) -> Option<&str> {
        self.inner.detour_id()
    }
    fn server_addr(&self) -> Option<TargetAddr> {
        self.inner.server_addr()
    }
    fn is_smart_group(&self) -> bool {
        self.inner.is_smart_group()
    }
    fn smart_trace(&self) -> Option<crate::smart::measure::SmartTrace> {
        self.inner.smart_trace()
    }
    fn route_detail(&self) -> Option<(Vec<String>, Option<u32>)> {
        self.inner.route_detail()
    }
    fn resolve_trace(&self) -> Option<(aether_ipc::IpcResolveTrace, bool)> {
        self.inner.resolve_trace()
    }

    async fn dial_tcp(
        &self,
        target: &TargetAddr,
        via: Option<BoxedStream>,
    ) -> Result<BoxedStream, EngineError> {
        let upstream = self.inner.dial_tcp(target, via).await?;
        let (caller_end, our_end) = tokio::io::duplex(limits::MITM_PIPE_BUFFER);
        let session = Session {
            rt: Arc::clone(&self.rt),
            policy: Arc::clone(&self.policy),
            host_hint: self.host_hint.clone(),
            port: self.port,
        };
        tokio::spawn(session.run(our_end, upstream));
        Ok(Box::new(caller_end))
    }

    async fn dial_udp(
        &self,
        target: &TargetAddr,
    ) -> Result<Box<dyn UdpOutboundSocket>, EngineError> {
        self.inner.dial_udp(target).await
    }
}

struct Session {
    rt: Arc<MitmRuntime>,
    policy: Arc<MitmPolicy>,
    host_hint: Option<String>,
    port: u16,
}

impl Session {
    async fn run(self, mut client: DuplexStream, mut upstream: BoxedStream) {
        let timeout = Duration::from_millis(limits::MITM_HANDSHAKE_TIMEOUT_MS);
        let mut first = Vec::with_capacity(2048);
        let peeked = match tokio::time::timeout(timeout, read_hello(&mut client, &mut first)).await
        {
            Ok(Ok(p)) => p,
            // Closed before saying anything, timed out, or an I/O error.
            _ => return,
        };
        let info = match peeked {
            Peek::Hello(info) => Some(info),
            Peek::NotTls | Peek::Incomplete => None,
        };
        let host = info
            .as_ref()
            .and_then(|i| i.sni.clone())
            .or_else(|| self.host_hint.clone());
        let reason = match (&info, &host) {
            (Some(info), Some(host)) => match self.rt.decide(&self.policy, host, self.port) {
                MitmReason::Decrypted if !info.accepts_http1() => {
                    self.rt.note_h2_only(host);
                    MitmReason::H2Only
                }
                r => r,
            },
            _ => MitmReason::NotTls,
        };
        match (reason, host) {
            (MitmReason::Decrypted, Some(host)) => {
                self.decrypt(host, first, client, upstream).await;
            }
            _ => {
                if upstream.write_all(&first).await.is_ok() {
                    let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
                }
            }
        }
    }

    async fn decrypt(
        &self,
        host: String,
        first: Vec<u8>,
        client: DuplexStream,
        upstream: BoxedStream,
    ) {
        let timeout = Duration::from_millis(limits::MITM_HANDSHAKE_TIMEOUT_MS);
        let Some(issuer) = self.rt.issuer() else {
            return; // CA removed meanwhile: close rather than leak a half-read hello
        };
        let Ok(server_cfg) = issuer.server_config(&host) else {
            return;
        };
        let accept = TlsAcceptor::from(server_cfg).accept(Prefixed::new(first, client));
        let mut client_tls = match tokio::time::timeout(timeout, accept).await {
            Ok(Ok(s)) => s,
            _ => {
                // Alert (`bad_certificate` / `unknown_ca`) or the client gave up.
                self.rt.note_client_reject(&host);
                return;
            }
        };
        let handshake_done = Instant::now();

        let Ok(client_cfg) = upstream_config(self.policy.skip_server_cert_verify) else {
            return;
        };
        let Ok(name) = ServerName::try_from(host.clone()) else {
            return;
        };
        let connect = TlsConnector::from(client_cfg).connect(name, upstream);
        let mut upstream_tls = match tokio::time::timeout(timeout, connect).await {
            Ok(Ok(s)) => s,
            _ => {
                // Upstream unreachable or its certificate failed verification:
                // never fall back to an unverified connection.
                let _ = client_tls.shutdown().await;
                return;
            }
        };

        match relay_decrypted(&mut client_tls, &mut upstream_tls).await {
            Some((0, _))
                if handshake_done.elapsed()
                    < Duration::from_millis(limits::MITM_PIN_QUICK_CLOSE_MS) =>
            {
                // Closed right after the handshake without a request: how a
                // pinning app built on the system TLS stack gives up.
                self.rt.note_client_reject(&host);
            }
            Some((sent, _)) if sent > 0 => self.rt.note_client_accepted(&host),
            _ => {}
        }
    }
}

/// Relays plaintext between the decrypted client and the upstream. Returns
/// bytes client → upstream and upstream → client. The HTTP/1.1 engine (T5)
/// takes over here.
async fn relay_decrypted<C, U>(client: &mut C, upstream: &mut U) -> Option<(u64, u64)>
where
    C: AsyncRead + AsyncWrite + Unpin,
    U: AsyncRead + AsyncWrite + Unpin,
{
    tokio::io::copy_bidirectional(client, upstream).await.ok()
}

/// Reads until the ClientHello is complete, the bytes turn out not to be TLS,
/// or [`limits::MITM_CLIENT_HELLO_MAX`] is reached. Everything read is left
/// in `buf` for replay.
async fn read_hello(client: &mut DuplexStream, buf: &mut Vec<u8>) -> std::io::Result<Peek> {
    let mut chunk = [0u8; 4096];
    loop {
        let n = client.read(&mut chunk).await?;
        if n == 0 {
            if buf.is_empty() {
                return Err(std::io::ErrorKind::UnexpectedEof.into());
            }
            return Ok(Peek::NotTls);
        }
        buf.extend_from_slice(chunk.get(..n).unwrap_or_default());
        match clienthello::peek(buf) {
            Peek::Incomplete if buf.len() < limits::MITM_CLIENT_HELLO_MAX => {}
            Peek::Incomplete => return Ok(Peek::NotTls),
            done => return Ok(done),
        }
    }
}

/// Upstream TLS settings: system-independent `webpki-roots`, or no
/// verification when the configuration says `skip-server-cert-verify`.
fn upstream_config(skip_verify: bool) -> Result<Arc<rustls::ClientConfig>, EngineError> {
    static VERIFY: OnceLock<Arc<rustls::ClientConfig>> = OnceLock::new();
    static SKIP: OnceLock<Arc<rustls::ClientConfig>> = OnceLock::new();
    let slot = if skip_verify { &SKIP } else { &VERIFY };
    if let Some(cfg) = slot.get() {
        return Ok(Arc::clone(cfg));
    }
    let cfg = crate::transport::tls::build_tls_client_config(&TlsConfig {
        alpn: vec!["http/1.1".to_string()],
        insecure: skip_verify,
        ..TlsConfig::default()
    })?;
    Ok(Arc::clone(slot.get_or_init(|| cfg)))
}

/// A stream that first yields bytes already read from it.
struct Prefixed<S> {
    prefix: Vec<u8>,
    pos: usize,
    inner: S,
}

impl<S> Prefixed<S> {
    fn new(prefix: Vec<u8>, inner: S) -> Self {
        Self {
            prefix,
            pos: 0,
            inner,
        }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for Prefixed<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let this = &mut *self;
        if let Some(rest) = this.prefix.get(this.pos..)
            && !rest.is_empty()
        {
            let n = rest.len().min(buf.remaining());
            buf.put_slice(rest.get(..n).unwrap_or_default());
            this.pos += n;
            if this.pos >= this.prefix.len() {
                this.prefix = Vec::new();
                this.pos = 0;
            }
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut this.inner).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for Prefixed<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}
