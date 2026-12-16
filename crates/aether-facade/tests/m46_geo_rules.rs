//! M4.6 T2: user-supplied GEO databases (Q1 (a)) expand GEOIP / GEOSITE /
//! IP-ASN rules at compile time; nothing is bundled.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#![cfg(feature = "control-plane")]

/// macOS clocks have µs resolution: parallel tests can share `nanos`.
static NEXT_DIR: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

#[path = "../../aether-ir/tests/support/geo_builder.rs"]
mod geo_builder;

use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, TcpListener};
use std::time::{SystemTime, UNIX_EPOCH};

use aether_facade::{CompileWarningCode, ControlPlaneFacade, GeoDataSources};
use aether_rules::{Action, MatchDecision, RuleMatcher};
use geo_builder::{MmdbBuilder, geosite_dat};

fn unique_temp_dir(tag: &str) -> std::path::PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "aether-m46-{tag}-{}-{nanos}-{}",
        std::process::id(),
        NEXT_DIR.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
    ));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

/// Serves `files` (path -> body) for `requests` sequential requests.
fn serve(files: Vec<(&'static str, Vec<u8>)>, requests: usize) -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for _ in 0..requests {
            let Ok((mut sock, _)) = listener.accept() else {
                return;
            };
            let mut buf = [0u8; 2048];
            let n = sock.read(&mut buf).unwrap_or(0);
            let req = String::from_utf8_lossy(&buf[..n]);
            let path = req.split_whitespace().nth(1).unwrap_or("/").to_string();
            match files.iter().find(|(p, _)| *p == path) {
                Some((_, body)) => {
                    let head = format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        body.len()
                    );
                    let _ = sock.write_all(head.as_bytes());
                    let _ = sock.write_all(body);
                }
                None => {
                    let _ = sock.write_all(
                        b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                    );
                }
            }
            let _ = sock.flush();
        }
    });
    port
}

fn load_matcher(shared_dir: &std::path::Path) -> RuleMatcher {
    let current = std::fs::read_to_string(shared_dir.join("current")).unwrap();
    RuleMatcher::from_file(shared_dir.join(current.trim()).join("rules.arule"), None).unwrap()
}

fn decide(m: &RuleMatcher, host: Option<&str>, ip: Option<IpAddr>) -> Action {
    match m.decide(host, ip) {
        MatchDecision::Decided(h) | MatchDecision::NeedResolve(h) => h.action,
    }
}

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
    proxies:
      - JP-1
rules:
  - GEOSITE,google,Proxy
  - IP-ASN,13335,REJECT,no-resolve
  - GEOIP,CN,DIRECT,no-resolve
  - MATCH,Proxy
"#;

fn geo_unavailable(warnings: &[aether_facade::CompileWarning]) -> usize {
    warnings
        .iter()
        .filter(|w| w.code == CompileWarningCode::GeoDataUnavailable)
        .count()
}

#[test]
fn geo_sources_download_and_expand_rules() {
    let base = unique_temp_dir("geo");
    let data_dir = base.join("data");
    let shared_dir = base.join("shared");
    let facade = ControlPlaneFacade::init(
        data_dir.to_string_lossy().to_string(),
        shared_dir.to_string_lossy().to_string(),
        base.join("ipc.sock").to_string_lossy().to_string(),
    )
    .unwrap();

    // Nothing configured and nothing bundled: every GEO rule warns.
    let empty = facade.get_geo_data_status().unwrap();
    assert!(!empty.geoip.present && !empty.geosite.present && !empty.asn.present);
    assert!(empty.geoip.url.is_empty());

    let rep = facade.import_subscription(CLASH.to_string(), None).unwrap();
    let before = facade.compile_and_activate(rep.profile_id.clone()).unwrap();
    assert_eq!(geo_unavailable(&before.warnings), 3);

    // Build tiny databases and serve them locally.
    let mut country = MmdbBuilder::new(6, 28);
    let cn = country.add_country("CN");
    country.insert("1.0.1.0/24", cn);
    country.insert("240e::/20", cn);
    let mut asn = MmdbBuilder::new(4, 24);
    let cf = asn.add_asn(13335);
    asn.insert("104.16.0.0/13", cf);
    let site = geosite_dat(&[("google", &[(2, "google.com", &[]), (3, "youtube.com", &[])])]);
    let port = serve(
        vec![
            ("/Country.mmdb", country.build()),
            ("/geosite.dat", site),
            ("/GeoLite2-ASN.mmdb", asn.build()),
        ],
        3,
    );

    // Only http(s) URLs are accepted.
    assert!(
        facade
            .set_geo_data_sources(GeoDataSources {
                geoip_url: "ftp://example.com/x.mmdb".into(),
                ..Default::default()
            })
            .is_err()
    );
    facade
        .set_geo_data_sources(GeoDataSources {
            geoip_url: format!("http://127.0.0.1:{port}/Country.mmdb"),
            geosite_url: format!("http://127.0.0.1:{port}/geosite.dat"),
            asn_url: format!("http://127.0.0.1:{port}/GeoLite2-ASN.mmdb"),
        })
        .unwrap();
    let st = facade.refresh_geo_data().unwrap();
    for f in [&st.geoip, &st.geosite, &st.asn] {
        assert!(f.present, "{} missing: {:?}", f.kind, f.last_error);
        assert!(f.last_error.is_none());
        assert!(f.updated_at_ms > 0);
    }
    assert_eq!(st.geoip.format, "mmdb");
    assert_eq!(st.geosite.format, "geosite.dat");
    assert_eq!(st.asn.format, "mmdb");
    // Files live in the control-plane data dir, never in the shared (tunnel) dir.
    assert!(data_dir.join("geo").join("geoip.db").exists());
    assert!(!shared_dir.join("geo").exists());

    let after = facade.compile_and_activate(rep.profile_id).unwrap();
    assert_eq!(geo_unavailable(&after.warnings), 0, "{:?}", after.warnings);

    let m = load_matcher(&shared_dir);
    let ip = |a, b, c, d| Some(IpAddr::V4(Ipv4Addr::new(a, b, c, d)));
    assert_eq!(decide(&m, None, ip(1, 0, 1, 9)), Action::Direct);
    assert_eq!(
        decide(&m, None, Some("240e:1::1".parse().unwrap())),
        Action::Direct
    );
    assert_eq!(decide(&m, None, ip(104, 18, 0, 1)), Action::Reject);
    assert_eq!(
        decide(&m, Some("mail.google.com"), None),
        Action::ProxyGroup(0)
    );
    assert_eq!(decide(&m, Some("youtube.com"), None), Action::ProxyGroup(0));
    assert_eq!(decide(&m, None, ip(9, 9, 9, 9)), Action::ProxyGroup(0));
}

#[test]
fn failed_download_keeps_previous_file_and_records_error() {
    let base = unique_temp_dir("geo-fail");
    let facade = ControlPlaneFacade::init(
        base.join("data").to_string_lossy().to_string(),
        base.join("shared").to_string_lossy().to_string(),
        base.join("ipc.sock").to_string_lossy().to_string(),
    )
    .unwrap();

    let mut country = MmdbBuilder::new(4, 24);
    let cn = country.add_country("CN");
    country.insert("1.0.1.0/24", cn);
    let port = serve(
        vec![
            ("/ok.mmdb", country.build()),
            ("/bad.mmdb", b"<html>not a database</html>".to_vec()),
        ],
        2,
    );

    facade
        .set_geo_data_sources(GeoDataSources {
            geoip_url: format!("http://127.0.0.1:{port}/ok.mmdb"),
            ..Default::default()
        })
        .unwrap();
    let ok = facade.refresh_geo_data().unwrap();
    assert!(ok.geoip.present);
    let size = ok.geoip.size_bytes;

    facade
        .set_geo_data_sources(GeoDataSources {
            geoip_url: format!("http://127.0.0.1:{port}/bad.mmdb"),
            ..Default::default()
        })
        .unwrap();
    let bad = facade.refresh_geo_data().unwrap();
    assert!(bad.geoip.present, "previous file must be kept");
    assert_eq!(bad.geoip.size_bytes, size);
    assert_eq!(bad.geoip.format, "mmdb");
    assert!(bad.geoip.last_error.is_some());
    assert!(!bad.geosite.present && bad.geosite.last_error.is_none());
}
