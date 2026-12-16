//! V2Ray / Xray / sing-box `httpupgrade` transport (M4.7 T1).
//!
//! An HTTP/1.1 `GET` with `Connection: Upgrade` and `Upgrade: websocket`;
//! after a `101 Switching Protocols` reply the connection carries raw bytes
//! (no WebSocket framing). Bytes the server sent right after the reply
//! header are kept and returned first.

use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};

use crate::EngineError;
use crate::outbound::BoxedStream;

/// Largest accepted response header block.
const MAX_RESPONSE_HEADER: usize = 16 * 1024;

/// Performs the upgrade handshake and returns the raw stream.
pub async fn connect_httpupgrade(
    mut inner: BoxedStream,
    host: &str,
    path: &str,
    extra_headers: &[(String, String)],
) -> Result<PrefixedStream, EngineError> {
    let clean_path = if path.is_empty() {
        "/".to_string()
    } else if path.starts_with('/') {
        path.to_string()
    } else {
        format!("/{path}")
    };
    // A `Host` in the extra headers overrides the default one.
    let host_hdr = extra_headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("host"))
        .map_or(host, |(_, v)| v.as_str());
    let mut req = format!(
        "GET {clean_path} HTTP/1.1\r\nHost: {host_hdr}\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n"
    );
    for (k, v) in extra_headers {
        if !k.eq_ignore_ascii_case("host")
            && !k.eq_ignore_ascii_case("connection")
            && !k.eq_ignore_ascii_case("upgrade")
        {
            req.push_str(&format!("{k}: {v}\r\n"));
        }
    }
    req.push_str("\r\n");
    inner.write_all(req.as_bytes()).await?;
    inner.flush().await?;

    let mut buf = Vec::with_capacity(512);
    let mut chunk = [0u8; 512];
    let header_end = loop {
        let n = inner.read(&mut chunk).await?;
        if n == 0 {
            return Err(EngineError::OutboundFailed(
                "httpupgrade: server closed before 101 response".into(),
            ));
        }
        buf.extend_from_slice(chunk.get(..n).unwrap_or_default());
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos;
        }
        if buf.len() > MAX_RESPONSE_HEADER {
            return Err(EngineError::OutboundFailed(
                "httpupgrade: response header too large".into(),
            ));
        }
    };
    let head = std::str::from_utf8(buf.get(..header_end).unwrap_or_default())
        .map_err(|_| EngineError::OutboundFailed("httpupgrade: non-UTF-8 response".into()))?;
    let mut lines = head.split("\r\n");
    let status = lines.next().unwrap_or("");
    let code = status.split_whitespace().nth(1).unwrap_or("");
    if code != "101" {
        return Err(EngineError::OutboundFailed(format!(
            "httpupgrade: upgrade rejected: {status}"
        )));
    }
    let upgrade_ok = lines.any(|l| {
        l.split_once(':').is_some_and(|(k, v)| {
            k.trim().eq_ignore_ascii_case("upgrade") && v.trim().eq_ignore_ascii_case("websocket")
        })
    });
    if !upgrade_ok {
        return Err(EngineError::OutboundFailed(
            "httpupgrade: 101 response without 'Upgrade: websocket'".into(),
        ));
    }
    let leftover = buf.get(header_end + 4..).unwrap_or_default().to_vec();
    Ok(PrefixedStream::new(inner, leftover))
}

/// A stream that first yields `prefix`, then reads from `inner`.
pub struct PrefixedStream {
    inner: BoxedStream,
    prefix: Vec<u8>,
    pos: usize,
}

impl PrefixedStream {
    #[must_use]
    pub fn new(inner: BoxedStream, prefix: Vec<u8>) -> Self {
        Self {
            inner,
            prefix,
            pos: 0,
        }
    }
}

impl AsyncRead for PrefixedStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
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

impl AsyncWrite for PrefixedStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, data)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}
