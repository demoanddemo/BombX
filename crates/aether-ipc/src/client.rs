//! Async IPC client with request-id multiplexing and telemetry event stream
//! (`docs/IPC_PROTOCOL.md` §2–§3).

use std::collections::HashMap;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use thiserror::Error;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::{mpsc, oneshot};

use crate::{
    ClientFrame, IpcCodecError, IpcErrorCode, IpcEvent, IpcRequest, IpcResponse, ServerFrame,
    TELEMETRY_QUEUE_FRAMES, read_frame, write_frame,
};

/// Errors returned by [`IpcClient`].
#[derive(Debug, Error, PartialEq, Eq)]
pub enum IpcClientError {
    #[error("IPC protocol version mismatch: server={found}, client={expected}")]
    ProtocolMismatch { found: u8, expected: u8 },

    #[error("remote IPC error [{code:?}]: {message}")]
    Remote { code: IpcErrorCode, message: String },

    #[error("IPC connection closed")]
    Disconnected,

    #[error("IPC request timed out")]
    Timeout,

    #[error("IPC codec error: {0}")]
    Codec(#[from] IpcCodecError),

    #[error("IPC I/O error: {0}")]
    Io(String),
}

type PendingMap = HashMap<u32, oneshot::Sender<Result<IpcResponse, IpcClientError>>>;

/// Multiplexed async IPC client.
pub struct IpcClient {
    next_id: AtomicU32,
    write_tx: mpsc::UnboundedSender<ClientFrame>,
    pending: Arc<Mutex<PendingMap>>,
    events_rx: Mutex<Option<mpsc::Receiver<IpcEvent>>>,
}

impl IpcClient {
    /// Connects to the platform IPC endpoint (Unix UDS or Windows Named Pipe).
    pub async fn connect(endpoint: &str) -> Result<Self, IpcClientError> {
        #[cfg(unix)]
        {
            let stream = tokio::net::UnixStream::connect(endpoint)
                .await
                .map_err(|e| IpcClientError::Io(e.to_string()))?;
            Ok(Self::from_stream(stream))
        }
        #[cfg(windows)]
        {
            use tokio::net::windows::named_pipe::ClientOptions;

            let stream = ClientOptions::new()
                .open(endpoint)
                .map_err(|e| IpcClientError::Io(e.to_string()))?;
            Ok(Self::from_stream(stream))
        }
    }

    /// Wraps any async byte stream (useful for tests with `tokio::io::duplex`).
    pub fn from_stream<S>(stream: S) -> Self
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let (mut reader, mut writer) = tokio::io::split(stream);
        let (write_tx, mut write_rx) = mpsc::unbounded_channel::<ClientFrame>();
        let (event_tx, event_rx) = mpsc::channel::<IpcEvent>(TELEMETRY_QUEUE_FRAMES);
        let pending: Arc<Mutex<PendingMap>> = Arc::new(Mutex::new(HashMap::new()));

        tokio::spawn(async move {
            use tokio::io::AsyncWriteExt;
            while let Some(frame) = write_rx.recv().await {
                if write_frame(&mut writer, &frame).await.is_err() {
                    break;
                }
            }
            let _ = writer.shutdown().await;
        });

        let pending_reader = Arc::clone(&pending);
        tokio::spawn(async move {
            let terminal_err = loop {
                match read_frame::<_, ServerFrame>(&mut reader).await {
                    Ok(ServerFrame::Response { id, body }) => {
                        let tx = pending_reader
                            .lock()
                            .ok()
                            .and_then(|mut map| map.remove(&id));
                        if let Some(tx) = tx {
                            let _ = tx.send(Ok(body));
                        }
                    }
                    Ok(ServerFrame::Error { id, code, message }) => {
                        if let Some(req_id) = id {
                            let tx = pending_reader
                                .lock()
                                .ok()
                                .and_then(|mut map| map.remove(&req_id));
                            if let Some(tx) = tx {
                                let _ = tx.send(Err(IpcClientError::Remote { code, message }));
                            }
                        } else if code == IpcErrorCode::VersionMismatch {
                            break IpcClientError::Remote { code, message };
                        }
                    }
                    Ok(ServerFrame::Event { event }) => {
                        // Drop if client is not draining events to avoid stalling response demux.
                        let _ = event_tx.try_send(event);
                    }
                    Err(IpcCodecError::VersionMismatch { found, expected }) => {
                        break IpcClientError::ProtocolMismatch { found, expected };
                    }
                    Err(_) => {
                        break IpcClientError::Disconnected;
                    }
                }
            };

            if let Ok(mut map) = pending_reader.lock() {
                for (_, tx) in map.drain() {
                    let err = match &terminal_err {
                        IpcClientError::ProtocolMismatch { found, expected } => {
                            IpcClientError::ProtocolMismatch {
                                found: *found,
                                expected: *expected,
                            }
                        }
                        IpcClientError::Remote { code, message } => IpcClientError::Remote {
                            code: *code,
                            message: message.clone(),
                        },
                        _ => IpcClientError::Disconnected,
                    };
                    let _ = tx.send(Err(err));
                }
            }
        });

        Self {
            next_id: AtomicU32::new(1),
            write_tx,
            pending,
            events_rx: Mutex::new(Some(event_rx)),
        }
    }

    /// Sends a request and awaits the correlated response (with timeout).
    pub async fn request(
        &self,
        body: IpcRequest,
        timeout: Duration,
    ) -> Result<IpcResponse, IpcClientError> {
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let (tx, rx) = oneshot::channel();
        if let Ok(mut map) = self.pending.lock() {
            map.insert(id, tx);
        }
        if self
            .write_tx
            .send(ClientFrame::Request { id, body })
            .is_err()
        {
            if let Ok(mut map) = self.pending.lock() {
                map.remove(&id);
            }
            return Err(IpcClientError::Disconnected);
        }

        match tokio::time::timeout(timeout, rx).await {
            Ok(Ok(res)) => res,
            Ok(Err(_)) => Err(IpcClientError::Disconnected),
            Err(_) => {
                if let Ok(mut map) = self.pending.lock() {
                    map.remove(&id);
                }
                Err(IpcClientError::Timeout)
            }
        }
    }

    /// Takes the telemetry event receiver (at most one per IPC connection).
    pub fn take_event_receiver(&self) -> Option<mpsc::Receiver<IpcEvent>> {
        self.events_rx.lock().ok().and_then(|mut g| g.take())
    }
}
