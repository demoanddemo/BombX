//! M4.16 T14: the signed Fuse signaling record carries this device's own public
//! endpoints, taken from the data plane over IPC v1.7 `GetFuseSelfEndpoints`
//! when the shell passes none (ADR-0027 amendment, Q55).
#![cfg(feature = "control-plane")]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use aether_facade::ControlPlaneFacade;
use aether_facade::fuse_store::decode_signaling_record;
use aether_ipc::server::{HandlerFuture, IpcHandler, TelemetryHub, run_server};
use aether_ipc::{IpcErrorCode, IpcRequest, IpcResponse};

struct MockDataPlane;

impl IpcHandler for MockDataPlane {
    fn handle(&self, req: IpcRequest) -> HandlerFuture<'_> {
        Box::pin(async move {
            match req {
                IpcRequest::GetFuseSelfEndpoints => Ok(IpcResponse::FuseSelfEndpoints {
                    endpoints: vec![
                        "203.0.113.9:40001".into(),
                        "[2001:db8::7]:40002".into(),
                        // Already a LAN endpoint: not repeated as WAN.
                        "192.168.1.5:51821".into(),
                        "not-an-endpoint".into(),
                        "203.0.113.9:40001".into(),
                    ],
                }),
                _ => Err((IpcErrorCode::Internal, "unexpected".to_string())),
            }
        })
    }
}

fn base_dir(tag: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let base = std::env::temp_dir().join(format!(
        "aether-m416-wan-{tag}-{}-{nanos}",
        std::process::id()
    ));
    std::fs::create_dir_all(&base).unwrap();
    base
}

fn facade_at(base: &std::path::Path, endpoint: &str) -> ControlPlaneFacade {
    ControlPlaneFacade::init(
        base.join("data").to_string_lossy().to_string(),
        base.join("shared").to_string_lossy().to_string(),
        endpoint.to_string(),
    )
    .unwrap()
}

/// One test: the memory key store is process-wide.
#[test]
fn signaling_record_wan_endpoints_come_from_the_data_plane() {
    let base = base_dir("srv");
    let endpoint = base.join("ipc.sock").to_string_lossy().to_string();
    let ep = endpoint.clone();
    let (tx, rx) = tokio::sync::oneshot::channel::<()>();
    std::thread::spawn(move || {
        let _keep = tx;
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async move {
            let _ = run_server(
                ep,
                Arc::new(MockDataPlane),
                Arc::new(TelemetryHub::new()),
                rx,
            )
            .await;
        });
    });
    for _ in 0..50 {
        if std::path::Path::new(&endpoint).exists() {
            break;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    let facade = facade_at(&base, &endpoint);
    let lan = vec!["192.168.1.5:51821".to_string()];

    // 1. Shell passes no WAN endpoints: the data plane's public endpoints fill them.
    let json = facade
        .export_fuse_signaling_record(lan.clone(), vec![])
        .unwrap();
    let rec = decode_signaling_record(&json).unwrap();
    assert_eq!(rec.lan_endpoints, lan);
    assert_eq!(
        rec.wan_endpoints,
        vec![
            "203.0.113.9:40001".to_string(),
            "[2001:db8::7]:40002".to_string()
        ]
    );

    // 2. Explicit WAN endpoints are kept as given.
    let json = facade
        .export_fuse_signaling_record(lan.clone(), vec!["198.51.100.1:1234".into()])
        .unwrap();
    let rec = decode_signaling_record(&json).unwrap();
    assert_eq!(rec.wan_endpoints, vec!["198.51.100.1:1234".to_string()]);

    // 3. No data plane running (tunnel off): still exports, just without WAN.
    let other = base_dir("nosrv");
    let facade2 = facade_at(&other, &other.join("ipc.sock").to_string_lossy());
    let json = facade2.export_fuse_signaling_record(lan, vec![]).unwrap();
    let rec = decode_signaling_record(&json).unwrap();
    assert!(rec.wan_endpoints.is_empty());

    let _ = std::fs::remove_dir_all(&base);
    let _ = std::fs::remove_dir_all(&other);
}
