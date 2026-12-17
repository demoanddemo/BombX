//! Shared HTTP/2 client connections for the gRPC (gun) and H2 transports
//! (ADR-0013, M4.7 T2).
//!
//! Connections are keyed by node + TLS parameters. A new stream goes to the
//! least-loaded live connection below [`PoolConfig::max_streams`]; when all
//! are full and fewer than [`PoolConfig::max_conns`] exist, another one is
//! dialled. A dead connection fails only its own streams; the next stream
//! dials a fresh one. Idle connections close after [`PoolConfig::idle`].
//! Connections reached through a `via` detour are never pooled (the caller
//! uses [`handshake_unpooled`]).

use std::collections::HashMap;
use std::future::Future;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use bytes::Bytes;
use h2::SendStream;
use h2::client::{ResponseFuture, SendRequest};
use http::Request;

use crate::EngineError;
use crate::limits;
use crate::outbound::BoxedStream;

/// Tunables; [`PoolConfig::default`] takes them from [`limits`].
#[derive(Debug, Clone, Copy)]
pub struct PoolConfig {
    pub max_streams: usize,
    pub max_conns: usize,
    pub idle: Duration,
    /// How often an idle connection is checked.
    pub idle_check: Duration,
}

impl Default for PoolConfig {
    fn default() -> Self {
        Self {
            max_streams: limits::H2_MAX_CONCURRENT_STREAMS,
            max_conns: limits::H2_MAX_CONNS_PER_NODE,
            idle: Duration::from_secs(limits::H2_IDLE_CLOSE_SECS),
            idle_check: Duration::from_secs(5),
        }
    }
}

struct PooledConn {
    send: SendRequest<Bytes>,
    active: AtomicUsize,
    closed: Arc<AtomicBool>,
}

/// Keeps a stream's slot on its connection; dropping it frees the slot.
pub struct StreamLease {
    conn: Arc<PooledConn>,
}

impl Drop for StreamLease {
    fn drop(&mut self) {
        self.conn.active.fetch_sub(1, Ordering::AcqRel);
    }
}

/// A freshly opened request stream.
pub struct OpenedStream {
    pub send: SendStream<Bytes>,
    pub response: ResponseFuture,
    pub lease: StreamLease,
}

/// Pool of HTTP/2 client connections.
pub struct H2Pool {
    cfg: PoolConfig,
    conns: Mutex<HashMap<String, Vec<Arc<PooledConn>>>>,
}

impl Default for H2Pool {
    fn default() -> Self {
        Self::new(PoolConfig::default())
    }
}

fn h2_err(what: &str, e: impl std::fmt::Display) -> EngineError {
    EngineError::OutboundFailed(format!("h2 {what}: {e}"))
}

impl H2Pool {
    #[must_use]
    pub fn new(cfg: PoolConfig) -> Self {
        Self {
            cfg,
            conns: Mutex::new(HashMap::new()),
        }
    }

    /// Process-wide pool used by the transports.
    pub fn global() -> &'static H2Pool {
        static POOL: OnceLock<H2Pool> = OnceLock::new();
        POOL.get_or_init(H2Pool::default)
    }

    /// Live connections and open streams for `key` (diagnostics, tests).
    #[must_use]
    pub fn stats(&self, key: &str) -> (usize, usize) {
        let Ok(map) = self.conns.lock() else {
            return (0, 0);
        };
        map.get(key).map_or((0, 0), |v| {
            let live: Vec<_> = v
                .iter()
                .filter(|c| !c.closed.load(Ordering::Acquire))
                .collect();
            (
                live.len(),
                live.iter().map(|c| c.active.load(Ordering::Acquire)).sum(),
            )
        })
    }

    /// Drops every connection with no open stream (network change, S7):
    /// they were opened on the old network. Busy ones finish on their own.
    pub fn close_idle(&self) {
        let Ok(mut map) = self.conns.lock() else {
            return;
        };
        for list in map.values_mut() {
            list.retain(|c| {
                let idle = c.active.load(Ordering::Acquire) == 0;
                if idle {
                    c.closed.store(true, Ordering::Release);
                }
                !idle && !c.closed.load(Ordering::Acquire)
            });
        }
        map.retain(|_, l| !l.is_empty());
    }

    /// Picks (or makes room for) a connection; `None` means "dial a new one".
    fn pick(&self, key: &str) -> Option<Arc<PooledConn>> {
        let mut map = self.conns.lock().ok()?;
        let list = map.entry(key.to_string()).or_default();
        list.retain(|c| !c.closed.load(Ordering::Acquire));
        let best = list
            .iter()
            .min_by_key(|c| c.active.load(Ordering::Acquire))
            .cloned();
        match best {
            Some(c) if c.active.load(Ordering::Acquire) < self.cfg.max_streams => Some(c),
            // All full: dial while under the connection cap, else share the
            // least-loaded one (the server's stream limit then applies).
            Some(c) if list.len() >= self.cfg.max_conns => Some(c),
            _ => None,
        }
    }

    /// Opens a request stream on a pooled connection for `key`, dialling
    /// with `dial` when needed. A failure on a reused connection marks it
    /// dead and retries once on a fresh connection.
    pub async fn open<F, Fut>(
        &self,
        key: &str,
        dial: F,
        request: Request<()>,
    ) -> Result<OpenedStream, EngineError>
    where
        F: Fn() -> Fut,
        Fut: Future<Output = Result<BoxedStream, EngineError>>,
    {
        let mut request = Some(request);
        for attempt in 0..2 {
            let (conn, reused) = match self.pick(key) {
                Some(c) if attempt == 0 => (c, true),
                _ => {
                    let io = dial().await?;
                    let conn = self.handshake(io).await?;
                    if let Ok(mut map) = self.conns.lock() {
                        map.entry(key.to_string())
                            .or_default()
                            .push(Arc::clone(&conn));
                    }
                    (conn, false)
                }
            };
            conn.active.fetch_add(1, Ordering::AcqRel);
            let lease = StreamLease {
                conn: Arc::clone(&conn),
            };
            let req = match request.take() {
                Some(r) => r,
                None => return Err(h2_err("request", "missing")),
            };
            match send_on(&conn.send, clone_request(&req)).await {
                Ok((response, send)) => {
                    return Ok(OpenedStream {
                        send,
                        response,
                        lease,
                    });
                }
                // The reused connection died under us: retire it and retry
                // once on a fresh connection.
                Err(_) if reused => {
                    conn.closed.store(true, Ordering::Release);
                    drop(lease);
                    request = Some(req);
                }
                Err(e) => return Err(e),
            }
        }
        Err(h2_err("open", "no usable connection"))
    }

    async fn handshake(&self, io: BoxedStream) -> Result<Arc<PooledConn>, EngineError> {
        let (send, conn) = tokio::time::timeout(
            Duration::from_millis(limits::H2_CONNECT_TIMEOUT_MS),
            builder().handshake::<_, Bytes>(io),
        )
        .await
        .map_err(|_| h2_err("handshake", "timed out"))?
        .map_err(|e| h2_err("handshake", e))?;
        let pooled = Arc::new(PooledConn {
            send,
            active: AtomicUsize::new(0),
            closed: Arc::new(AtomicBool::new(false)),
        });
        let watch = Arc::clone(&pooled);
        let cfg = self.cfg;
        tokio::spawn(async move {
            tokio::pin!(conn);
            let mut idle_since: Option<Instant> = None;
            loop {
                tokio::select! {
                    _ = &mut conn => break,
                    () = tokio::time::sleep(cfg.idle_check) => {
                        if watch.active.load(Ordering::Acquire) == 0 {
                            let since = *idle_since.get_or_insert_with(Instant::now);
                            if since.elapsed() >= cfg.idle {
                                break;
                            }
                        } else {
                            idle_since = None;
                        }
                    }
                }
            }
            // Dropping `conn` closes the socket; streams still open fail.
            watch.closed.store(true, Ordering::Release);
        });
        Ok(pooled)
    }
}

fn builder() -> h2::client::Builder {
    let mut b = h2::client::Builder::new();
    b.initial_window_size(limits::H2_STREAM_WINDOW)
        .initial_connection_window_size(limits::H2_CONN_WINDOW)
        .max_frame_size(limits::H2_MAX_FRAME)
        .max_send_buffer_size(limits::H2_MAX_SEND_BUFFER)
        .enable_push(false);
    b
}

/// One-off HTTP/2 connection (for a `via` detour); the connection task ends
/// when the stream and its handle are dropped.
pub async fn handshake_unpooled(
    io: BoxedStream,
    request: Request<()>,
) -> Result<(ResponseFuture, SendStream<Bytes>), EngineError> {
    let (send, conn) = builder()
        .handshake::<_, Bytes>(io)
        .await
        .map_err(|e| h2_err("handshake", e))?;
    tokio::spawn(async move {
        let _ = conn.await;
    });
    send_on(&send, request).await
}

async fn send_on(
    send: &SendRequest<Bytes>,
    request: Request<()>,
) -> Result<(ResponseFuture, SendStream<Bytes>), EngineError> {
    let mut ready = send.clone().ready().await.map_err(|e| h2_err("ready", e))?;
    ready
        .send_request(request, false)
        .map_err(|e| h2_err("send_request", e))
}

fn clone_request(req: &Request<()>) -> Request<()> {
    let mut out = Request::new(());
    *out.method_mut() = req.method().clone();
    *out.uri_mut() = req.uri().clone();
    *out.version_mut() = req.version();
    *out.headers_mut() = req.headers().clone();
    out
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicUsize;

    /// In-process h2 server on a duplex pipe: answers 200 and echoes the
    /// body. Dropping the returned future drops the connection (and pipe).
    async fn serve(io: tokio::io::DuplexStream, accepted: Arc<AtomicUsize>) {
        let Ok(mut conn) = h2::server::handshake(io).await else {
            return;
        };
        while let Some(Ok((req, mut respond))) = conn.accept().await {
            accepted.fetch_add(1, Ordering::SeqCst);
            tokio::spawn(async move {
                let mut body = req.into_body();
                let Ok(mut tx) = respond.send_response(http::Response::new(()), false) else {
                    return;
                };
                while let Some(Ok(chunk)) = body.data().await {
                    let _ = body.flow_control().release_capacity(chunk.len());
                    if tx.send_data(chunk, false).is_err() {
                        return;
                    }
                }
                let _ = tx.send_data(Bytes::new(), true);
            });
        }
    }

    type DialFut = std::pin::Pin<Box<dyn Future<Output = Result<BoxedStream, EngineError>> + Send>>;

    struct Harness {
        dials: Arc<AtomicUsize>,
        streams: Arc<AtomicUsize>,
        kills: Arc<Mutex<Vec<tokio::sync::oneshot::Sender<()>>>>,
    }

    impl Harness {
        fn new() -> Self {
            Self {
                dials: Arc::new(AtomicUsize::new(0)),
                streams: Arc::new(AtomicUsize::new(0)),
                kills: Arc::new(Mutex::new(Vec::new())),
            }
        }

        /// Dial closure; every dial gets its own server, killable later.
        fn dial(&self) -> impl Fn() -> DialFut + use<> {
            let (dials, streams, kills) = (
                Arc::clone(&self.dials),
                Arc::clone(&self.streams),
                Arc::clone(&self.kills),
            );
            move || {
                let (dials, streams, kills) =
                    (Arc::clone(&dials), Arc::clone(&streams), Arc::clone(&kills));
                Box::pin(async move {
                    dials.fetch_add(1, Ordering::SeqCst);
                    let (client, server) = tokio::io::duplex(256 * 1024);
                    let (kill_tx, kill_rx) = tokio::sync::oneshot::channel::<()>();
                    kills.lock().unwrap().push(kill_tx);
                    tokio::spawn(async move {
                        tokio::select! {
                            () = serve(server, streams) => {}
                            _ = kill_rx => {}
                        }
                    });
                    Ok(Box::new(client) as BoxedStream)
                })
            }
        }
    }

    fn req() -> Request<()> {
        Request::post("https://node.example/svc/Tun")
            .body(())
            .unwrap()
    }

    async fn roundtrip(s: OpenedStream, payload: &'static [u8]) -> StreamLease {
        let OpenedStream {
            mut send,
            response,
            lease,
        } = s;
        send.send_data(Bytes::from_static(payload), false).unwrap();
        let resp = response.await.unwrap();
        let mut body = resp.into_body();
        let got = body.data().await.unwrap().unwrap();
        assert_eq!(&got[..], payload);
        lease
    }

    fn small() -> PoolConfig {
        PoolConfig {
            max_streams: 2,
            max_conns: 2,
            idle: Duration::from_millis(200),
            idle_check: Duration::from_millis(20),
        }
    }

    #[tokio::test]
    async fn streams_share_one_connection_until_full() {
        let pool = H2Pool::new(small());
        let h = Harness::new();
        let dial = h.dial();
        let a = roundtrip(pool.open("n1", &dial, req()).await.unwrap(), b"a").await;
        let b = roundtrip(pool.open("n1", &dial, req()).await.unwrap(), b"b").await;
        assert_eq!(
            h.dials.load(Ordering::SeqCst),
            1,
            "two streams, one connection"
        );
        assert_eq!(pool.stats("n1"), (1, 2));
        // Third stream: first connection is full -> a second connection.
        let c = roundtrip(pool.open("n1", &dial, req()).await.unwrap(), b"c").await;
        assert_eq!(h.dials.load(Ordering::SeqCst), 2);
        // At the connection cap, streams share the least-loaded connection.
        let d = roundtrip(pool.open("n1", &dial, req()).await.unwrap(), b"d").await;
        let e = roundtrip(pool.open("n1", &dial, req()).await.unwrap(), b"e").await;
        assert_eq!(h.dials.load(Ordering::SeqCst), 2);
        assert_eq!(pool.stats("n1"), (2, 5));
        // Another key never shares.
        let f = roundtrip(pool.open("n2", &dial, req()).await.unwrap(), b"f").await;
        assert_eq!(h.dials.load(Ordering::SeqCst), 3);
        drop((a, b, c, d, e, f));
        assert_eq!(pool.stats("n1").1, 0, "leases released");
        assert_eq!(h.streams.load(Ordering::SeqCst), 6);
    }

    #[tokio::test]
    async fn dead_connection_is_replaced_for_new_streams() {
        let pool = H2Pool::new(small());
        let h = Harness::new();
        let dial = h.dial();
        let a = roundtrip(pool.open("n", &dial, req()).await.unwrap(), b"x").await;
        drop(a);
        // Kill the server behind the first connection.
        for k in h.kills.lock().unwrap().drain(..) {
            let _ = k.send(());
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
        let b = roundtrip(pool.open("n", &dial, req()).await.unwrap(), b"y").await;
        assert_eq!(h.dials.load(Ordering::SeqCst), 2, "rebuilt after failure");
        drop(b);
    }

    #[tokio::test]
    async fn idle_connection_closes() {
        let pool = H2Pool::new(small());
        let h = Harness::new();
        let dial = h.dial();
        let a = roundtrip(pool.open("n", &dial, req()).await.unwrap(), b"x").await;
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert_eq!(pool.stats("n").0, 1, "busy connection stays open");
        drop(a);
        tokio::time::sleep(Duration::from_millis(400)).await;
        assert_eq!(pool.stats("n").0, 0, "idle connection closed");
        let _b = roundtrip(pool.open("n", &dial, req()).await.unwrap(), b"z").await;
        assert_eq!(h.dials.load(Ordering::SeqCst), 2);
    }
}
