#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

//! Linux netns + local `ssserver` HTTP end-to-end integration test (M2a gate).
//! Marked `#[ignore]` so it only runs in Linux root environments with `ssserver`
//! installed (invoked by `docs/plans/M2a/gate_proposal.sh`).

use aether_engine::outbound::{Outbound, TargetAddr};
use aether_engine::ss2022::Ss2022Outbound;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

#[tokio::test]
#[ignore = "requires Linux root + ssserver binary in PATH"]
async fn linux_netns_ss2022_http_through_ssserver() {
    // Local HTTP target returning 200 OK.
    let http_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let http_addr = http_listener.local_addr().unwrap();
    let http_task = tokio::spawn(async move {
        if let Ok((mut s, _)) = http_listener.accept().await {
            let mut req = [0u8; 256];
            let _ = s.read(&mut req).await;
            let _ = s
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nOK")
                .await;
        }
    });

    let psk = "AAAAAAAAAAAAAAAAAAAAAA==";
    let ss_port = 18388u16;
    let mut child = std::process::Command::new("ssserver")
        .args([
            "-s",
            &format!("127.0.0.1:{ss_port}"),
            "-m",
            "2022-blake3-aes-128-gcm",
            "-k",
            psk,
        ])
        .spawn()
        .expect("spawn ssserver");

    tokio::time::sleep(std::time::Duration::from_millis(300)).await;

    let outbound = Ss2022Outbound::new(
        "ss-e2e".into(),
        TargetAddr::Ip(format!("127.0.0.1:{ss_port}").parse().unwrap()),
        "2022-blake3-aes-128-gcm",
        psk,
        None,
    )
    .unwrap();

    let mut stream = outbound
        .dial_tcp(&TargetAddr::Ip(http_addr), None)
        .await
        .expect("dial via ssserver");
    stream
        .write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    stream.flush().await.unwrap();

    let mut resp = Vec::new();
    stream.read_to_end(&mut resp).await.unwrap();
    let text = String::from_utf8_lossy(&resp);
    assert!(
        text.contains("200 OK") && text.ends_with("OK"),
        "got: {text}"
    );

    let _ = child.kill();
    let _ = child.wait();
    http_task.await.unwrap();
}
