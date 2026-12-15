//! XTLS-Vision (`xtls-rprx-vision`) loopback tests:
//! 1. Inner TLS 1.3 handshake + AppData triggers `COMMAND_PADDING_DIRECT` (0x02)
//!    and switches both read & write halves to direct raw passthrough.
//! 2. Non-TLS inner payload sends `COMMAND_PADDING_END` (0x01) and stays on outer stream.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use aether_engine::outbound::TargetAddr;
use aether_engine::vless::vision::{
    COMMAND_PADDING_CONTINUE, COMMAND_PADDING_DIRECT, COMMAND_PADDING_END, VisionInnerStream,
    VisionStream, encode_vision_block,
};
use aether_engine::vless::{encode_vless_request_header_with_flow, parse_uuid_bytes};
use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, DuplexStream, ReadBuf};

struct TrackedSpliceStream {
    inner: DuplexStream,
    direct_read: bool,
    direct_write: bool,
}

impl TrackedSpliceStream {
    fn new(inner: DuplexStream) -> Self {
        Self {
            inner,
            direct_read: false,
            direct_write: false,
        }
    }
}

impl AsyncRead for TrackedSpliceStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl AsyncWrite for TrackedSpliceStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

impl VisionInnerStream for TrackedSpliceStream {
    fn enable_direct_read(&mut self) {
        self.direct_read = true;
    }
    fn enable_direct_write(&mut self) {
        self.direct_write = true;
    }
    fn is_direct_read(&self) -> bool {
        self.direct_read
    }
    fn is_direct_write(&self) -> bool {
        self.direct_write
    }
}

async fn read_vision_block(
    sock: &mut DuplexStream,
    expect_uuid: Option<&[u8; 16]>,
) -> (u8, Vec<u8>) {
    if let Some(u) = expect_uuid {
        let mut got = [0u8; 16];
        sock.read_exact(&mut got).await.unwrap();
        assert_eq!(&got, u);
    }
    let mut hdr = [0u8; 5];
    sock.read_exact(&mut hdr).await.unwrap();
    let cmd = hdr[0];
    let clen = usize::from(u16::from_be_bytes([hdr[1], hdr[2]]));
    let plen = usize::from(u16::from_be_bytes([hdr[3], hdr[4]]));
    let mut content = vec![0u8; clen];
    sock.read_exact(&mut content).await.unwrap();
    let mut pad = vec![0u8; plen];
    sock.read_exact(&mut pad).await.unwrap();
    (cmd, content)
}

#[tokio::test]
async fn vision_switches_to_direct_splice_on_inner_tls13() {
    let uuid = parse_uuid_bytes("12345678-1234-5678-9abc-def012345678").unwrap();
    let hdr = encode_vless_request_header_with_flow(
        &uuid,
        0x01,
        &TargetAddr::Domain("example.com".into(), 443),
        Some("xtls-rprx-vision"),
    )
    .unwrap();
    // Verify addons protobuf carries `xtls-rprx-vision`.
    assert_eq!(hdr[17], 18); // 0x0a + 16 + "xtls-rprx-vision"
    assert_eq!(&hdr[18..20], &[0x0a, 16]);
    assert_eq!(&hdr[20..36], b"xtls-rprx-vision");

    let (client_io, mut server_io) = tokio::io::duplex(8192);
    let mut client = VisionStream::new(TrackedSpliceStream::new(client_io), uuid);

    let server_task = tokio::spawn(async move {
        // Send VLESS response header [0x00, 0x00].
        server_io.write_all(&[0x00, 0x00]).await.unwrap();

        // 1. Expect inner TLS ClientHello block with CONTINUE + UUID.
        let (cmd1, c1) = read_vision_block(&mut server_io, Some(&uuid)).await;
        assert_eq!(cmd1, COMMAND_PADDING_CONTINUE);
        assert_eq!(&c1[..3], &[0x16, 0x03, 0x01]);

        // Reply with ServerHello block (CONTINUE + UUID).
        let sh_block = encode_vision_block(
            Some(&uuid),
            COMMAND_PADDING_CONTINUE,
            &[0x16, 0x03, 0x03, 0x00, 0x02, 0x02, 0x00],
            32,
        );
        server_io.write_all(&sh_block).await.unwrap();

        // 2. Expect inner TLS AppData block with DIRECT (0x02).
        let (cmd2, c2) = read_vision_block(&mut server_io, None).await;
        assert_eq!(cmd2, COMMAND_PADDING_DIRECT);
        assert_eq!(&c2[..3], &[0x17, 0x03, 0x03]);

        // Reply with DIRECT block.
        let dir_block = encode_vision_block(None, COMMAND_PADDING_DIRECT, b"inner-appdata", 16);
        server_io.write_all(&dir_block).await.unwrap();
        server_io.flush().await.unwrap();

        // 3. Subsequent bytes are raw direct-spliced (no Vision block headers!).
        let mut raw = [0u8; 12];
        server_io.read_exact(&mut raw).await.unwrap();
        assert_eq!(&raw, b"spliced-data");
        server_io.write_all(b"spliced-back").await.unwrap();
        server_io.flush().await.unwrap();
    });

    // Write inner TLS 1.3 ClientHello.
    client
        .write_all(&[0x16, 0x03, 0x01, 0x00, 0x02, 0x01, 0x00])
        .await
        .unwrap();
    client.flush().await.unwrap();
    assert!(!client.inner().is_direct_write());

    // Read inner ServerHello.
    let mut sh_buf = [0u8; 7];
    client.read_exact(&mut sh_buf).await.unwrap();
    assert_eq!(&sh_buf[..3], &[0x16, 0x03, 0x03]);
    assert!(!client.inner().is_direct_read());

    // Write inner TLS 1.3 AppData -> triggers direct_write!
    client
        .write_all(&[0x17, 0x03, 0x03, 0x00, 0x04, 1, 2, 3, 4])
        .await
        .unwrap();
    client.flush().await.unwrap();
    assert!(
        client.inner().is_direct_write(),
        "write half must switch to direct splice"
    );

    // Read DIRECT block + raw spliced reply.
    let mut app_buf = [0u8; 13];
    client.read_exact(&mut app_buf).await.unwrap();
    assert_eq!(&app_buf, b"inner-appdata");

    // Write raw spliced bytes and read raw spliced reply (which also drives pad completion -> direct_read).
    client.write_all(b"spliced-data").await.unwrap();
    client.flush().await.unwrap();
    let mut raw_reply = [0u8; 12];
    client.read_exact(&mut raw_reply).await.unwrap();
    assert_eq!(&raw_reply, b"spliced-back");
    assert!(
        client.inner().is_direct_read(),
        "read half must switch to direct splice"
    );

    server_task.await.unwrap();
}

#[tokio::test]
async fn vision_falls_back_to_padding_end_for_non_tls_traffic() {
    let uuid = parse_uuid_bytes("abcdef01-2345-6789-abcd-ef0123456789").unwrap();
    let (client_io, mut server_io) = tokio::io::duplex(4096);
    let mut client = VisionStream::new(TrackedSpliceStream::new(client_io), uuid);

    let server_task = tokio::spawn(async move {
        server_io.write_all(&[0x00, 0x00]).await.unwrap();
        let (cmd, payload) = read_vision_block(&mut server_io, Some(&uuid)).await;
        assert_eq!(cmd, COMMAND_PADDING_END);
        assert_eq!(&payload, b"GET / HTTP/1.1\r\n");

        let reply = encode_vision_block(Some(&uuid), COMMAND_PADDING_END, b"HTTP/1.1 200 OK", 8);
        server_io.write_all(&reply).await.unwrap();
        server_io.flush().await.unwrap();
    });

    client.write_all(b"GET / HTTP/1.1\r\n").await.unwrap();
    client.flush().await.unwrap();
    assert!(
        !client.inner().is_direct_write(),
        "non-TLS traffic must NOT trigger direct splice"
    );

    let mut resp = [0u8; 15];
    client.read_exact(&mut resp).await.unwrap();
    assert_eq!(&resp, b"HTTP/1.1 200 OK");
    assert!(!client.inner().is_direct_read());

    server_task.await.unwrap();
}
