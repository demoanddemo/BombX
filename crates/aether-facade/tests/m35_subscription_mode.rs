//! M3.5 Phase A integration tests:
//! - Remote HTTP subscription fetch + `Subscription-Userinfo` parsing + refresh + delete
//! - Persistence across `ControlPlaneFacade::init` restarts
//! - `RoutingMode` (Rule / Global / Direct) switching & persistence
//! - Manual single-node URI addition (`add_manual_node`)
//! - Concurrent batch TCP latency probe (`probe_all_nodes`)
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#![cfg(feature = "control-plane")]

use std::io::{Read, Write};
use std::net::TcpListener;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use aether_facade::{ControlPlaneFacade, RoutingMode};

fn unique_temp_dir(tag: &str) -> std::path::PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("aether-m35-{tag}-{}-{nanos}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn m35_subscription_url_refresh_mode_manual_node_and_probe() {
    let base = unique_temp_dir("full");
    let data_dir = base.join("data");
    let shared_dir = base.join("shared");
    let ipc_ep = base.join("ipc.sock");

    // Local TCP listener that acts as a reachable proxy endpoint for probe_all_nodes.
    let probe_target = TcpListener::bind("127.0.0.1:0").unwrap();
    let probe_port = probe_target.local_addr().unwrap().port();
    let _probe_accept = std::thread::spawn(move || {
        for stream in probe_target.incoming() {
            if stream.is_err() {
                break;
            }
        }
    });

    // Local HTTP subscription server serving two revisions (initial + refresh).
    let http_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let http_port = http_listener.local_addr().unwrap().port();
    let hit_count = Arc::new(AtomicUsize::new(0));
    let hit_count_srv = Arc::clone(&hit_count);

    let _http_srv = std::thread::spawn(move || {
        for stream in http_listener.incoming() {
            let Ok(mut sock) = stream else { break };
            let mut req_buf = [0u8; 2048];
            let _ = sock.read(&mut req_buf);
            let n = hit_count_srv.fetch_add(1, Ordering::SeqCst);

            let (body, userinfo) = if n == 0 {
                (
                    format!(
                        "trojan://pass1@127.0.0.1:{probe_port}?sni=example.com#LocalReachable\n"
                    ),
                    "upload=1048576; download=2097152; total=10737418240; expire=1900000000",
                )
            } else {
                (
                    format!(
                        "trojan://pass1@127.0.0.1:{probe_port}?sni=example.com#LocalReachable\n\
                         trojan://pass2@127.0.0.1:1?sni=dead.example#Unreachable\n"
                    ),
                    "upload=2097152; download=4194304; total=10737418240; expire=1900000000",
                )
            };

            let resp = format!(
                "HTTP/1.1 200 OK\r\n\
                 Content-Type: text/plain; charset=utf-8\r\n\
                 Content-Disposition: attachment; filename=\"TestSub.txt\"\r\n\
                 Subscription-Userinfo: {userinfo}\r\n\
                 Content-Length: {}\r\n\
                 Connection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = sock.write_all(resp.as_bytes());
            let _ = sock.flush();
        }
    });

    let sub_url = format!("http://127.0.0.1:{http_port}/sub?token=abc");

    let facade = ControlPlaneFacade::init(
        data_dir.to_string_lossy().to_string(),
        shared_dir.to_string_lossy().to_string(),
        ipc_ep.to_string_lossy().to_string(),
    )
    .unwrap();

    // 1. Add subscription URL and verify Subscription-Userinfo parsing.
    let sub = facade
        .add_subscription_url(sub_url.clone(), Some("My Provider".into()), None)
        .unwrap();
    assert_eq!(sub.name, "My Provider");
    assert_eq!(sub.source_url.as_deref(), Some(sub_url.as_str()));
    assert_eq!(sub.node_count, 1);
    assert_eq!(sub.upload_bytes, Some(1_048_576));
    assert_eq!(sub.download_bytes, Some(2_097_152));
    assert_eq!(sub.total_bytes, Some(10_737_418_240));
    assert_eq!(sub.expire_unix, Some(1_900_000_000));
    assert_eq!(facade.list_subscriptions().unwrap().len(), 1);

    // 2. Refresh subscription -> picks up 2nd revision and updated traffic stats.
    let refreshed = facade.refresh_subscription(sub.profile_id.clone()).unwrap();
    assert_eq!(refreshed.profile_id, sub.profile_id);
    assert_eq!(refreshed.node_count, 2);
    assert_eq!(refreshed.upload_bytes, Some(2_097_152));
    assert_eq!(refreshed.download_bytes, Some(4_194_304));

    // 3. Batch probe all nodes -> reachable node gets RTT, dead port gets None.
    let probed = facade.probe_all_nodes().unwrap();
    assert_eq!(probed.len(), 2);
    let reachable = probed.iter().find(|n| n.name == "LocalReachable").unwrap();
    assert!(reachable.rtt_ms.is_some());
    assert!(reachable.health_score > 0);
    let unreachable = probed.iter().find(|n| n.name == "Unreachable").unwrap();
    assert!(unreachable.rtt_ms.is_none());

    // 4. RoutingMode switch & persistence.
    assert_eq!(facade.get_routing_mode().unwrap(), RoutingMode::Rule);
    facade.set_routing_mode(RoutingMode::Global).unwrap();
    assert_eq!(facade.get_routing_mode().unwrap(), RoutingMode::Global);
    facade.set_routing_mode(RoutingMode::Direct).unwrap();
    assert_eq!(facade.get_routing_mode().unwrap(), RoutingMode::Direct);

    // 5. Add a manual node URI.
    let manual = facade
        .add_manual_node(format!(
            "trojan://manualpw@127.0.0.1:{probe_port}?sni=manual.example#ManualNode"
        ))
        .unwrap();
    assert_eq!(manual.name, "ManualNode");
    assert_eq!(facade.list_nodes(None).unwrap().len(), 3);

    // 6. Re-initialize facade from disk -> subscriptions, nodes, and routing_mode survive restart!
    drop(facade);
    let reopened = ControlPlaneFacade::init(
        data_dir.to_string_lossy().to_string(),
        shared_dir.to_string_lossy().to_string(),
        ipc_ep.to_string_lossy().to_string(),
    )
    .unwrap();
    assert_eq!(reopened.get_routing_mode().unwrap(), RoutingMode::Direct);
    assert_eq!(reopened.list_subscriptions().unwrap().len(), 1);
    assert_eq!(reopened.list_nodes(None).unwrap().len(), 3);

    // Regression: publishing again after app restart MUST advance generation past existing
    // `shared/gen-*` directories instead of failing with ENOTEMPTY (iOS os error 66).
    reopened.set_routing_mode(RoutingMode::Rule).unwrap();
    let gen_after_restart = std::fs::read_to_string(shared_dir.join("current")).unwrap();
    let gen_num: u64 = gen_after_restart
        .trim()
        .strip_prefix("gen-")
        .unwrap()
        .parse()
        .unwrap();
    assert!(
        gen_num >= 6,
        "expected generation >= 6 after restart, got {gen_num}"
    );

    // 7. Delete subscription.
    reopened.delete_subscription(sub.profile_id).unwrap();
    assert!(reopened.list_subscriptions().unwrap().is_empty());

    let _ = std::fs::remove_dir_all(&base);
}
