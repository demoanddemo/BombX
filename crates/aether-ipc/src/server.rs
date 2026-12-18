//! Async IPC server with bounded, drop-oldest telemetry queues (`docs/IPC_PROTOCOL.md` §2–§4).

use std::collections::{HashMap, VecDeque};
use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::{Notify, mpsc};

use crate::{
    ClientFrame, IpcCodecError, IpcErrorCode, IpcEvent, IpcRequest, IpcResponse, PROTOCOL_VERSION,
    SNAPSHOT_LIMIT_MAX, ServerFrame, TELEMETRY_QUEUE_FRAMES, encode_frame, read_frame,
};

/// Boxed future returned by [`IpcHandler::handle`].
pub type HandlerFuture<'a> =
    Pin<Box<dyn Future<Output = Result<IpcResponse, (IpcErrorCode, String)>> + Send + 'a>>;

/// Application-level request handler implemented by the data-plane engine.
pub trait IpcHandler: Send + Sync + 'static {
    fn handle(&self, req: IpcRequest) -> HandlerFuture<'_>;
}

/// Bounded per-subscriber telemetry queue (`TELEMETRY_QUEUE_FRAMES`).
///
/// Pushing is synchronous and non-blocking: when full, the oldest telemetry
/// frame is dropped so the data-plane forwarding path is NEVER stalled.
#[derive(Debug)]
pub struct TelemetryQueue {
    cap: usize,
    inner: Mutex<VecDeque<IpcEvent>>,
    notify: Notify,
    dropped: AtomicU64,
}

impl TelemetryQueue {
    /// Creates a queue with capacity [`TELEMETRY_QUEUE_FRAMES`].
    #[must_use]
    pub fn new() -> Self {
        Self::with_capacity(TELEMETRY_QUEUE_FRAMES)
    }

    #[must_use]
    pub fn with_capacity(cap: usize) -> Self {
        let cap = cap.max(1);
        Self {
            cap,
            inner: Mutex::new(VecDeque::with_capacity(cap)),
            notify: Notify::new(),
            dropped: AtomicU64::new(0),
        }
    }

    /// Non-blocking push; drops the oldest event when full.
    pub fn push(&self, event: IpcEvent) {
        if let Ok(mut guard) = self.inner.lock() {
            if guard.len() >= self.cap {
                let _ = guard.pop_front();
                self.dropped.fetch_add(1, Ordering::Relaxed);
            }
            guard.push_back(event);
        }
        self.notify.notify_one();
    }

    /// Pops the next queued event, waiting asynchronously if empty.
    pub async fn recv(&self) -> IpcEvent {
        loop {
            let notified = self.notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if let Ok(mut guard) = self.inner.lock()
                && let Some(ev) = guard.pop_front()
            {
                return ev;
            }
            notified.await;
        }
    }

    /// Current number of queued telemetry frames (always `<= TELEMETRY_QUEUE_FRAMES`).
    #[must_use]
    pub fn len(&self) -> usize {
        self.inner.lock().map_or(0, |g| g.len())
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Total number of oldest telemetry frames dropped due to slow consumption.
    #[must_use]
    pub fn dropped_count(&self) -> u64 {
        self.dropped.load(Ordering::Relaxed)
    }
}

impl Default for TelemetryQueue {
    fn default() -> Self {
        Self::new()
    }
}

/// Manages active foreground telemetry subscribers (zero work when count == 0).
#[derive(Debug, Default)]
pub struct TelemetryHub {
    next_id: AtomicU64,
    subscribers: Mutex<HashMap<u64, Arc<TelemetryQueue>>>,
}

impl TelemetryHub {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Registers a new telemetry subscriber and returns `(subscriber_id, queue)`.
    pub fn subscribe(&self) -> (u64, Arc<TelemetryQueue>) {
        let id = self.next_id.fetch_add(1, Ordering::Relaxed) + 1;
        let queue = Arc::new(TelemetryQueue::new());
        if let Ok(mut guard) = self.subscribers.lock() {
            guard.insert(id, Arc::clone(&queue));
        }
        (id, queue)
    }

    /// Removes a telemetry subscriber (called on `UnsubscribeTelemetry` or EOF).
    pub fn unsubscribe(&self, id: u64) {
        if let Ok(mut guard) = self.subscribers.lock() {
            guard.remove(&id);
        }
    }

    /// Active subscriber count. Data plane skips serialization when 0 (IPC_PROTOCOL §4.2).
    #[must_use]
    pub fn subscriber_count(&self) -> usize {
        self.subscribers.lock().map_or(0, |g| g.len())
    }

    /// Non-blocking broadcast to all active subscribers.
    pub fn publish(&self, event: IpcEvent) {
        let queues: Vec<Arc<TelemetryQueue>> = self
            .subscribers
            .lock()
            .map(|g| g.values().cloned().collect())
            .unwrap_or_default();
        for q in queues {
            q.push(event.clone());
        }
    }
}

/// Writes one server frame. A frame too large to encode does not close the
/// connection: a `Response` becomes an `Error` frame for the same request id
/// (`Internal`, "response too large"), an `Event` is dropped like any other
/// droppable telemetry (`docs/IPC_PROTOCOL.md` §2, §4.3).
async fn write_server_frame<W>(writer: &mut W, frame: &ServerFrame) -> Result<(), IpcCodecError>
where
    W: AsyncWrite + Unpin,
{
    use tokio::io::AsyncWriteExt;
    let bytes = match encode_frame(frame) {
        Ok(bytes) => bytes,
        Err(IpcCodecError::InvalidLength { .. } | IpcCodecError::EncodeFailed(_)) => match frame {
            ServerFrame::Response { id, .. } => encode_frame(&ServerFrame::Error {
                id: Some(*id),
                code: IpcErrorCode::Internal,
                message: "response too large for one IPC frame".to_string(),
            })?,
            ServerFrame::Event { .. } => return Ok(()),
            ServerFrame::Error { .. } => {
                return Err(IpcCodecError::EncodeFailed(
                    "error frame too large".to_string(),
                ));
            }
        },
        Err(e) => return Err(e),
    };
    writer
        .write_all(&bytes)
        .await
        .map_err(|e| IpcCodecError::Io(e.to_string()))?;
    writer
        .flush()
        .await
        .map_err(|e| IpcCodecError::Io(e.to_string()))
}

/// Serves a single IPC byte stream according to `docs/IPC_PROTOCOL.md` §2–§4.
pub async fn serve_stream<S, H>(stream: S, handler: Arc<H>, hub: Arc<TelemetryHub>)
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    H: IpcHandler,
{
    let (mut reader, mut writer) = tokio::io::split(stream);
    // Response/Error frames are NEVER dropped (IPC_PROTOCOL §4.3).
    let (resp_tx, mut resp_rx) = mpsc::unbounded_channel::<ServerFrame>();
    let (sub_ctrl_tx, mut sub_ctrl_rx) = mpsc::unbounded_channel::<Option<Arc<TelemetryQueue>>>();

    let writer_task = tokio::spawn(async move {
        use tokio::io::AsyncWriteExt;
        let mut active_queue: Option<Arc<TelemetryQueue>> = None;
        loop {
            if let Some(ref q) = active_queue {
                tokio::select! {
                    biased;
                    maybe_frame = resp_rx.recv() => {
                        match maybe_frame {
                            Some(frame) => {
                                if write_server_frame(&mut writer, &frame).await.is_err() {
                                    break;
                                }
                            }
                            None => break,
                        }
                    }
                    maybe_sub = sub_ctrl_rx.recv() => {
                        match maybe_sub {
                            Some(new_q) => active_queue = new_q,
                            None => break,
                        }
                    }
                    ev = q.recv() => {
                        let frame = ServerFrame::Event { event: ev };
                        if write_server_frame(&mut writer, &frame).await.is_err() {
                            break;
                        }
                    }
                }
            } else {
                tokio::select! {
                    biased;
                    maybe_frame = resp_rx.recv() => {
                        match maybe_frame {
                            Some(frame) => {
                                if write_server_frame(&mut writer, &frame).await.is_err() {
                                    break;
                                }
                            }
                            None => break,
                        }
                    }
                    maybe_sub = sub_ctrl_rx.recv() => {
                        match maybe_sub {
                            Some(new_q) => active_queue = new_q,
                            None => break,
                        }
                    }
                }
            }
        }
        let _ = writer.shutdown().await;
    });

    let mut sub_id: Option<u64> = None;

    loop {
        match read_frame::<_, ClientFrame>(&mut reader).await {
            Ok(ClientFrame::Request { id, body }) => match body {
                IpcRequest::SubscribeTelemetry {
                    include_connections: _,
                    snapshot_limit,
                } => {
                    if snapshot_limit > SNAPSHOT_LIMIT_MAX {
                        let _ = resp_tx.send(ServerFrame::Error {
                            id: Some(id),
                            code: IpcErrorCode::BadRequest,
                            message: format!(
                                "snapshot_limit {snapshot_limit} exceeds max {SNAPSHOT_LIMIT_MAX}"
                            ),
                        });
                        continue;
                    }
                    if let Some(old_id) = sub_id.take() {
                        hub.unsubscribe(old_id);
                    }
                    let (new_id, queue) = hub.subscribe();
                    sub_id = Some(new_id);
                    let _ = sub_ctrl_tx.send(Some(queue));
                    let _ = resp_tx.send(ServerFrame::Response {
                        id,
                        body: IpcResponse::Ack,
                    });
                }
                IpcRequest::UnsubscribeTelemetry => {
                    if let Some(old_id) = sub_id.take() {
                        hub.unsubscribe(old_id);
                    }
                    let _ = sub_ctrl_tx.send(None);
                    let _ = resp_tx.send(ServerFrame::Response {
                        id,
                        body: IpcResponse::Ack,
                    });
                }
                other => {
                    let reply = match handler.handle(other).await {
                        Ok(resp) => ServerFrame::Response { id, body: resp },
                        Err((code, message)) => ServerFrame::Error {
                            id: Some(id),
                            code,
                            message,
                        },
                    };
                    if resp_tx.send(reply).is_err() {
                        break;
                    }
                }
            },
            Err(IpcCodecError::VersionMismatch { found, expected }) => {
                // IPC_PROTOCOL §2: reply with server's own version and close connection.
                let _ = resp_tx.send(ServerFrame::Error {
                    id: None,
                    code: IpcErrorCode::VersionMismatch,
                    message: format!(
                        "protocol version mismatch: client={found}, server={expected} (v{PROTOCOL_VERSION})"
                    ),
                });
                break;
            }
            Err(IpcCodecError::InvalidLength { .. })
            | Err(IpcCodecError::Eof)
            | Err(IpcCodecError::Io(_))
            | Err(IpcCodecError::TruncatedFrame { .. })
            | Err(IpcCodecError::TrailingBytes { .. })
            | Err(IpcCodecError::DecodeFailed(_))
            | Err(IpcCodecError::EncodeFailed(_)) => {
                // IPC_PROTOCOL §2: close connection immediately without error frame.
                break;
            }
        }
    }

    if let Some(id) = sub_id.take() {
        hub.unsubscribe(id);
    }
    drop(sub_ctrl_tx);
    drop(resp_tx);
    let _ = writer_task.await;
}

/// Runs the platform IPC listener until `shutdown` fires.
///
/// - Unix: UDS at `endpoint` with mode `0600` (`IPC_PROTOCOL.md §1`).
/// - Windows: Named Pipe at `endpoint` (e.g. `\\.\pipe\aether-ipc`).
pub async fn run_server<H>(
    endpoint: String,
    handler: Arc<H>,
    hub: Arc<TelemetryHub>,
    mut shutdown: tokio::sync::oneshot::Receiver<()>,
) -> Result<(), IpcCodecError>
where
    H: IpcHandler,
{
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        use tokio::net::UnixListener;

        let path = std::path::Path::new(&endpoint);
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            std::fs::create_dir_all(parent).map_err(|e| IpcCodecError::Io(e.to_string()))?;
        }
        if path.exists() {
            let _ = std::fs::remove_file(path);
        }
        let listener = UnixListener::bind(path).map_err(|e| IpcCodecError::Io(e.to_string()))?;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))
            .map_err(|e| IpcCodecError::Io(e.to_string()))?;

        loop {
            tokio::select! {
                _ = &mut shutdown => break,
                accepted = listener.accept() => {
                    match accepted {
                        Ok((stream, _)) => {
                            let h = Arc::clone(&handler);
                            let tb = Arc::clone(&hub);
                            tokio::spawn(async move {
                                serve_stream(stream, h, tb).await;
                            });
                        }
                        Err(_) => break,
                    }
                }
            }
        }
        let _ = std::fs::remove_file(path);
        Ok(())
    }

    #[cfg(windows)]
    {
        use tokio::net::windows::named_pipe::ServerOptions;

        let mut server = ServerOptions::new()
            .first_pipe_instance(true)
            .create(&endpoint)
            .map_err(|e| IpcCodecError::Io(e.to_string()))?;

        loop {
            tokio::select! {
                _ = &mut shutdown => break,
                connected = server.connect() => {
                    match connected {
                        Ok(()) => {
                            let connected_pipe = server;
                            let h = Arc::clone(&handler);
                            let tb = Arc::clone(&hub);
                            tokio::spawn(async move {
                                serve_stream(connected_pipe, h, tb).await;
                            });
                            server = ServerOptions::new()
                                .create(&endpoint)
                                .map_err(|e| IpcCodecError::Io(e.to_string()))?;
                        }
                        Err(_) => break,
                    }
                }
            }
        }
        Ok(())
    }
}
