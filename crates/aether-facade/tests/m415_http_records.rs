//! M4.15 T6: HTTP request records, MITM status and the decision-chain MITM
//! step, read by the control plane over IPC v1.5 from a mock data plane.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#![cfg(feature = "control-plane")]

use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use aether_facade::{ControlPlaneFacade, ErrorCode, TraceStage};
use aether_ipc::server::{HandlerFuture, IpcHandler, TelemetryHub, run_server};
use aether_ipc::{
    IpcConnectionSummary, IpcConnectionTrace, IpcHostSource, IpcHttpRecord, IpcMitmBypass,
    IpcMitmReason, IpcMitmStatus, IpcMitmTrace, IpcRequest, IpcResponse, IpcRouteKind,
    IpcScriptExec,
};

static NEXT_DIR: AtomicUsize = AtomicUsize::new(0);

const CLASH: &str = r#"
proxies:
  - name: JP-1
    type: trojan
    server: 127.0.0.1
    port: 443
    password: secret
proxy-groups:
  - name: Proxy
    type: select
    proxies: [JP-1, DIRECT]
rules:
  - DOMAIN-SUFFIX,example.com,Proxy
  - MATCH,DIRECT
"#;

#[derive(Default)]
struct Mock {
    records: Mutex<Vec<IpcHttpRecord>>,
    traces: Mutex<Vec<IpcConnectionTrace>>,
    /// `limit` of every `GetHttpRecords`, and the host of every `ClearMitmBypass`.
    limits: Mutex<Vec<u16>>,
    cleared: Mutex<Vec<Option<String>>>,
}

struct MockDataPlane(Arc<Mock>);

impl IpcHandler for MockDataPlane {
    fn handle(&self, req: IpcRequest) -> HandlerFuture<'_> {
        let m = Arc::clone(&self.0);
        Box::pin(async move {
            match req {
                IpcRequest::GetHttpRecords { limit } => {
                    m.limits.lock().unwrap().push(limit);
                    let all = m.records.lock().unwrap().clone();
                    let skip = all.len().saturating_sub(usize::from(limit));
                    Ok(IpcResponse::HttpRecords {
                        records: all.into_iter().skip(skip).collect(),
                    })
                }
                IpcRequest::GetMitmStatus => Ok(IpcResponse::MitmStatus {
                    status: IpcMitmStatus {
                        ca_loaded: true,
                        active_hosts: 7,
                        bypass: vec![IpcMitmBypass {
                            host: "pinned.example".to_string(),
                            until_ms: 1_700_003_600_000,
                            reason: "client refused the certificate".to_string(),
                        }],
                        leaf_cache_len: 3,
                    },
                }),
                IpcRequest::ClearMitmBypass { host } => {
                    m.cleared.lock().unwrap().push(host);
                    Ok(IpcResponse::Ack)
                }
                IpcRequest::GetConnectionTrace { conn_id } => Ok(IpcResponse::ConnectionTrace {
                    trace: m
                        .traces
                        .lock()
                        .unwrap()
                        .iter()
                        .find(|t| t.summary.conn_id == conn_id)
                        .cloned()
                        .map(Box::new),
                }),
                IpcRequest::ReloadRuntime { generation } => {
                    Ok(IpcResponse::ReloadDone { generation })
                }
                IpcRequest::Ping { seq } => Ok(IpcResponse::Pong { seq }),
                _ => Ok(IpcResponse::Ack),
            }
        })
    }
}

struct Env {
    facade: ControlPlaneFacade,
    mock: Arc<Mock>,
    generation: u64,
}

fn base_dir() -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let base = std::env::temp_dir().join(format!(
        "aether-m415-rec-{}-{nanos}-{}",
        std::process::id(),
        NEXT_DIR.fetch_add(1, Ordering::Relaxed)
    ));
    std::fs::create_dir_all(&base).unwrap();
    base
}

fn setup() -> Env {
    let base = base_dir();
    let endpoint = base.join("ipc.sock").to_string_lossy().to_string();
    let mock = Arc::new(Mock::default());
    let handler = Arc::new(MockDataPlane(Arc::clone(&mock)));
    let ep = endpoint.clone();
    let (_tx, rx) = tokio::sync::oneshot::channel::<()>();
    std::thread::spawn(move || {
        let _keep = _tx;
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async move {
            let _ = run_server(ep, handler, Arc::new(TelemetryHub::new()), rx).await;
        });
    });
    for _ in 0..50 {
        if std::path::Path::new(&endpoint).exists() {
            break;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    let facade = ControlPlaneFacade::init(
        base.join("data").to_string_lossy().to_string(),
        base.join("shared").to_string_lossy().to_string(),
        endpoint,
    )
    .unwrap();
    let rep = facade.import_subscription(CLASH.to_string(), None).unwrap();
    let generation = facade
        .compile_and_activate(rep.profile_id)
        .unwrap()
        .generation;
    Env {
        facade,
        mock,
        generation,
    }
}

fn record(conn_id: u64, url: &str) -> IpcHttpRecord {
    IpcHttpRecord {
        conn_id,
        started_at_ms: 1_700_000_000_000 + conn_id,
        method: "GET".to_string(),
        url: url.to_string(),
        status: Some(200),
        rewrites: vec!["配置文件 #1".to_string()],
        scripts: vec![IpcScriptExec {
            script_name: "去广告".to_string(),
            phase: "response".to_string(),
            elapsed_ms: 12,
            outcome: "error".to_string(),
            error: Some("TypeError: x is undefined".to_string()),
        }],
        decrypted: true,
    }
}

fn trace(env: &Env, conn_id: u64, mitm: Option<IpcMitmTrace>) -> IpcConnectionTrace {
    IpcConnectionTrace {
        generation: env.generation,
        summary: IpcConnectionSummary {
            conn_id,
            started_at_ms: 1_700_000_000_000,
            host: "api.example.com".to_string(),
            dst_ip: Some("198.18.0.9".to_string()),
            dst_port: 443,
            is_udp: false,
            dns_ms: 0,
            handshake_ms: 30,
            rule_priority: Some(0),
            outbound_chain: vec!["Proxy".to_string(), "JP-1".to_string()],
            upload_bytes: 10,
            download_bytes: 20,
            is_active: false,
            error_reason: None,
        },
        host_source: IpcHostSource::FakeIpReverse,
        route_kind: IpcRouteKind::Rules,
        resolve: None,
        fallback_used: false,
        smart: None,
        mitm,
    }
}

fn mitm(reason: IpcMitmReason) -> Option<IpcMitmTrace> {
    Some(IpcMitmTrace {
        decrypted: reason == IpcMitmReason::Decrypted,
        reason,
        host: "api.example.com".to_string(),
    })
}

#[test]
fn http_records_are_mapped_and_limited() {
    let env = setup();
    {
        let mut r = env.mock.records.lock().unwrap();
        r.push(record(1, "https://api.example.com/a?token=***"));
        r.push(record(2, "https://api.example.com/b"));
        r.push(record(3, "http://plain.example.com/c"));
    }
    let got = env.facade.http_records(2).unwrap();
    assert_eq!(got.len(), 2);
    assert_eq!(got[0].conn_id, 2);
    assert_eq!(got[1].url, "http://plain.example.com/c");
    let r = &got[0];
    assert_eq!(r.method, "GET");
    assert_eq!(r.status, Some(200));
    assert_eq!(r.rewrites, vec!["配置文件 #1".to_string()]);
    assert!(r.decrypted);
    assert_eq!(r.scripts.len(), 1);
    assert_eq!(r.scripts[0].script_name, "去广告");
    assert_eq!(r.scripts[0].phase, "response");
    assert_eq!(r.scripts[0].elapsed_ms, 12);
    assert_eq!(r.scripts[0].outcome, "error");
    assert_eq!(
        r.scripts[0].error.as_deref(),
        Some("TypeError: x is undefined")
    );

    // A limit above the protocol maximum is capped before it is sent.
    let all = env.facade.http_records(u16::MAX).unwrap();
    assert_eq!(all.len(), 3);
    assert_eq!(
        *env.mock.limits.lock().unwrap(),
        vec![2, aether_ipc::SNAPSHOT_LIMIT_MAX]
    );
}

#[test]
fn mitm_status_is_mapped() {
    let env = setup();
    let s = env.facade.mitm_status().unwrap();
    assert!(s.ca_loaded);
    assert_eq!(s.active_hosts, 7);
    assert_eq!(s.leaf_cache_len, 3);
    assert_eq!(s.bypass.len(), 1);
    assert_eq!(s.bypass[0].host, "pinned.example");
    assert_eq!(s.bypass[0].until_ms, 1_700_003_600_000);
    assert_eq!(s.bypass[0].reason, "client refused the certificate");
}

#[test]
fn clear_mitm_bypass_sends_one_host_or_all() {
    let env = setup();
    env.facade
        .clear_mitm_bypass(Some(" Pinned.Example. ".to_string()))
        .unwrap();
    env.facade.clear_mitm_bypass(None).unwrap();
    let err = env
        .facade
        .clear_mitm_bypass(Some("  ".to_string()))
        .unwrap_err();
    assert_eq!(err.code, ErrorCode::InvalidArgument);
    assert_eq!(
        *env.mock.cleared.lock().unwrap(),
        vec![Some("pinned.example".to_string()), None]
    );
}

#[test]
fn the_decision_chain_shows_the_mitm_verdict_after_the_node() {
    let env = setup();
    let cases = [
        (IpcMitmReason::Decrypted, "已解密"),
        (IpcMitmReason::NotListed, "不在列表"),
        (IpcMitmReason::Excluded, "排除项"),
        (IpcMitmReason::NoCa, "没有 CA"),
        (IpcMitmReason::Bypassed, "证书固定暂时放行"),
        (IpcMitmReason::H2Only, "只支持 HTTP/2"),
        (IpcMitmReason::MemoryPressure, "内存紧张"),
        (IpcMitmReason::UpstreamCertInvalid, "服务器证书没通过校验"),
        (IpcMitmReason::PlainHttp, "明文 HTTP 经过改写"),
    ];
    for (i, (reason, title)) in cases.iter().enumerate() {
        let id = 100 + i as u64;
        let t = trace(&env, id, mitm(*reason));
        env.mock.traces.lock().unwrap().push(t);
        let chain = env.facade.get_connection_trace(id).unwrap();
        let stages: Vec<TraceStage> = chain.steps.iter().map(|s| s.stage).collect();
        let node = stages.iter().position(|s| *s == TraceStage::Node).unwrap();
        let m = stages.iter().position(|s| *s == TraceStage::Mitm).unwrap();
        assert_eq!(m, node + 1, "{reason:?}: MITM step right after the node");
        assert_eq!(stages.iter().filter(|s| **s == TraceStage::Mitm).count(), 1);
        let step = &chain.steps[m];
        assert!(
            step.title.contains(title),
            "{reason:?}: {} should contain {title}",
            step.title
        );
        assert!(!step.detail.is_empty());
    }
    let bypassed = env.facade.get_connection_trace(104).unwrap();
    let step = bypassed
        .steps
        .iter()
        .find(|s| s.stage == TraceStage::Mitm)
        .unwrap();
    assert!(step.detail.contains("1 小时"), "{}", step.detail);
    let cert = env.facade.get_connection_trace(107).unwrap();
    let step = cert
        .steps
        .iter()
        .find(|s| s.stage == TraceStage::Mitm)
        .unwrap();
    assert!(step.detail.contains("连接已关闭"), "{}", step.detail);
}

#[test]
fn a_connection_without_a_mitm_verdict_has_no_mitm_step() {
    let env = setup();
    let t = trace(&env, 9, None);
    env.mock.traces.lock().unwrap().push(t);
    let chain = env.facade.get_connection_trace(9).unwrap();
    assert!(chain.steps.iter().all(|s| s.stage != TraceStage::Mitm));
}

#[test]
fn reads_fail_with_a_clear_message_when_the_tunnel_is_not_running() {
    let base = base_dir();
    let facade = ControlPlaneFacade::init(
        base.join("data").to_string_lossy().to_string(),
        base.join("shared").to_string_lossy().to_string(),
        base.join("missing.sock").to_string_lossy().to_string(),
    )
    .unwrap();
    for err in [
        facade.http_records(10).unwrap_err(),
        facade.mitm_status().unwrap_err(),
        facade.clear_mitm_bypass(None).unwrap_err(),
    ] {
        assert_eq!(err.code, ErrorCode::IpcDisconnected);
        assert!(
            err.message.contains("tunnel is not running"),
            "{}",
            err.message
        );
    }
}
