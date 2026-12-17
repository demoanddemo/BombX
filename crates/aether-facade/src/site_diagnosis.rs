//! "Why is this site slow or not opening": one page that combines the rule
//! simulator, the smart routing choice, DNS and a real connection test, and
//! ends in a one-line verdict (polish list P1-7).
//!
//! The connection test runs from the app process, so with the tunnel on it
//! goes through the tunnel exactly like the user's own traffic.

use std::net::{IpAddr, SocketAddr};
use std::time::{Duration, Instant};

use rustls::pki_types::ServerName;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

use crate::{AetherError, ErrorCode, RuleSimulationReport, SiteDiagnosis};

const STEP_TIMEOUT: Duration = Duration::from_secs(7);
/// First byte slower than this reads as "slow".
const SLOW_TTFB_MS: u32 = 2000;
const DEFAULT_FAKE_IP_RANGE: &str = "198.18.0.0/15";

/// Measured connection phases; `failed_at` names the phase that failed.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Probe {
    pub ips: Vec<String>,
    pub dns_ms: Option<u32>,
    pub connect_ms: Option<u32>,
    pub tls_ms: Option<u32>,
    pub ttfb_ms: Option<u32>,
    pub http_status: Option<u16>,
    pub failed_at: Option<&'static str>,
    pub error: Option<String>,
}

fn ms(since: Instant) -> u32 {
    u32::try_from(since.elapsed().as_millis())
        .unwrap_or(u32::MAX)
        .max(1)
}

/// Whether `ip` lies in the IPv4 CIDR `range` (empty = the default range).
#[must_use]
pub fn in_fake_range(ip: &str, range: &str) -> bool {
    let range = if range.trim().is_empty() {
        DEFAULT_FAKE_IP_RANGE
    } else {
        range.trim()
    };
    let (Some((net, bits)), Ok(IpAddr::V4(ip))) = (range.split_once('/'), ip.parse::<IpAddr>())
    else {
        return false;
    };
    let (Ok(net), Ok(bits)) = (net.parse::<std::net::Ipv4Addr>(), bits.parse::<u32>()) else {
        return false;
    };
    if bits > 32 {
        return false;
    }
    let mask = if bits == 0 {
        0
    } else {
        u32::MAX << (32 - bits)
    };
    (u32::from(ip) & mask) == (u32::from(net) & mask)
}

/// Resolves, connects, completes TLS and reads the first response byte of
/// `GET /` on `host:port` (TLS when `port == 443`).
pub async fn probe(host: &str, port: u16) -> Probe {
    let mut p = Probe::default();
    let t = Instant::now();
    let addrs: Vec<SocketAddr> =
        match tokio::time::timeout(STEP_TIMEOUT, tokio::net::lookup_host((host, port))).await {
            Ok(Ok(a)) => a.collect(),
            Ok(Err(e)) => {
                p.failed_at = Some("dns");
                p.error = Some(e.to_string());
                return p;
            }
            Err(_) => {
                p.failed_at = Some("dns");
                p.error = Some("超时".to_string());
                return p;
            }
        };
    p.dns_ms = Some(ms(t));
    p.ips = addrs.iter().map(|a| a.ip().to_string()).collect();
    let Some(addr) = addrs.first().copied() else {
        p.failed_at = Some("dns");
        p.error = Some("没有解析出地址".to_string());
        return p;
    };

    let t = Instant::now();
    let tcp = match tokio::time::timeout(STEP_TIMEOUT, TcpStream::connect(addr)).await {
        Ok(Ok(s)) => s,
        Ok(Err(e)) => {
            p.failed_at = Some("connect");
            p.error = Some(e.to_string());
            return p;
        }
        Err(_) => {
            p.failed_at = Some("connect");
            p.error = Some("7 秒内没有连上".to_string());
            return p;
        }
    };
    p.connect_ms = Some(ms(t));
    let req = format!(
        "GET / HTTP/1.1\r\nHost: {host}\r\nUser-Agent: Mozilla/5.0 (iPhone; CPU iPhone OS 18_0 like Mac OS X) AppleWebKit/605.1.15\r\nAccept: */*\r\nAccept-Encoding: identity\r\nConnection: close\r\n\r\n"
    );

    if port == 443 {
        let connector = match crate::unlock_check::build_tls_connector() {
            Ok(c) => c,
            Err(e) => {
                p.failed_at = Some("tls");
                p.error = Some(e);
                return p;
            }
        };
        let Ok(name) = ServerName::try_from(host.to_string()) else {
            p.failed_at = Some("tls");
            p.error = Some("域名无效".to_string());
            return p;
        };
        let t = Instant::now();
        let mut tls = match tokio::time::timeout(STEP_TIMEOUT, connector.connect(name, tcp)).await {
            Ok(Ok(s)) => s,
            Ok(Err(e)) => {
                p.failed_at = Some("tls");
                p.error = Some(e.to_string());
                return p;
            }
            Err(_) => {
                p.failed_at = Some("tls");
                p.error = Some("7 秒内没有完成 TLS 握手".to_string());
                return p;
            }
        };
        p.tls_ms = Some(ms(t));
        first_byte(&mut tls, &req, &mut p).await;
    } else {
        let mut tcp = tcp;
        first_byte(&mut tcp, &req, &mut p).await;
    }
    p
}

async fn first_byte<S: AsyncReadExt + AsyncWriteExt + Unpin>(s: &mut S, req: &str, p: &mut Probe) {
    let t = Instant::now();
    if let Err(e) = s.write_all(req.as_bytes()).await {
        p.failed_at = Some("request");
        p.error = Some(e.to_string());
        return;
    }
    let mut buf = [0u8; 512];
    let mut head = Vec::new();
    loop {
        match tokio::time::timeout(STEP_TIMEOUT, s.read(&mut buf)).await {
            Ok(Ok(0)) => break,
            Ok(Ok(n)) => {
                if p.ttfb_ms.is_none() {
                    p.ttfb_ms = Some(ms(t));
                }
                head.extend_from_slice(buf.get(..n).unwrap_or_default());
                if head.contains(&b'\n') || head.len() > 256 {
                    break;
                }
            }
            Ok(Err(e)) => {
                p.error = Some(e.to_string());
                break;
            }
            Err(_) => {
                p.error = Some("7 秒内没有收到响应".to_string());
                break;
            }
        }
    }
    if p.ttfb_ms.is_none() {
        p.failed_at = Some("response");
        return;
    }
    p.http_status = std::str::from_utf8(&head)
        .ok()
        .and_then(|t| t.split_whitespace().nth(1))
        .and_then(|c| c.parse().ok());
}

/// Splits `https://host:port/path` / `host` into host and port (443 unless
/// `http://` or an explicit port).
#[must_use]
pub fn host_port(input: &str) -> (String, u16) {
    let raw = input.trim();
    let lower = raw.to_ascii_lowercase();
    let default_port = if lower.starts_with("http://") {
        80
    } else {
        443
    };
    let rest = lower
        .strip_prefix("https://")
        .or_else(|| lower.strip_prefix("http://"))
        .unwrap_or(&lower);
    let hp = rest.split(['/', '?', '#']).next().unwrap_or(rest);
    match hp.rsplit_once(':') {
        Some((h, p)) if !h.contains(':') => (
            h.trim_matches('.').to_string(),
            p.parse().unwrap_or(default_port),
        ),
        _ => (hp.trim_matches('.').to_string(), default_port),
    }
}

/// Inputs gathered from the control plane before the network test.
pub struct Context {
    pub host: String,
    pub port: u16,
    pub sim: Option<RuleSimulationReport>,
    pub tunnel_on: bool,
    pub smart_choice: Option<(String, String)>,
    pub fake_ip_range: String,
}

/// Runs the test and writes the verdict.
pub fn run(ctx: Context) -> Result<SiteDiagnosis, AetherError> {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| AetherError::new(ErrorCode::InternalError, e.to_string(), true))?;
    let rejected = ctx
        .sim
        .as_ref()
        .is_some_and(|s| s.final_action.to_ascii_uppercase().starts_with("REJECT"));
    let p = if rejected {
        Probe::default()
    } else {
        rt.block_on(probe(&ctx.host, ctx.port))
    };
    Ok(build(&ctx, &p, rejected))
}

/// Builds the report and verdict from the gathered facts (pure; tested).
#[must_use]
pub fn build(ctx: &Context, p: &Probe, rejected: bool) -> SiteDiagnosis {
    let fake_ip = p.ips.iter().any(|ip| in_fake_range(ip, &ctx.fake_ip_range));
    let (rule, action, node) = ctx.sim.as_ref().map_or_else(
        || (String::new(), String::new(), String::new()),
        |s| {
            (
                s.matched_rule.clone(),
                s.final_action.clone(),
                s.resolved_node.clone(),
            )
        },
    );
    let direct = action.eq_ignore_ascii_case("DIRECT") || node == "直连";
    let via = match (&ctx.smart_choice, direct) {
        (_, true) => "直连".to_string(),
        (Some((_, n)), false) => n.clone(),
        (None, false) if !node.is_empty() => node.clone(),
        _ => action.clone(),
    };
    let route_reason = match &ctx.smart_choice {
        Some((group, n)) if !direct => format!("智能组「{group}」为这个站点记住的节点是 {n}"),
        _ if direct => "规则让它直连，不经过节点".to_string(),
        _ if !node.is_empty() => format!("规则指向 {action}，当前选中的节点是 {node}"),
        _ => String::new(),
    };

    let (ok, verdict) = if rejected {
        (
            false,
            format!("被规则「{rule}」拦截了。如果这不是你想要的，改这条规则或添加更靠前的规则。"),
        )
    } else if !ctx.tunnel_on {
        verdict_without_tunnel(p)
    } else {
        verdict_with_tunnel(p, direct, &via)
    };

    let mut lines = vec![
        format!("目标：{}:{}", ctx.host, ctx.port),
        format!(
            "隧道：{}",
            if ctx.tunnel_on {
                "已连接"
            } else {
                "未连接"
            }
        ),
    ];
    if !rule.is_empty() {
        lines.push(format!("规则：{rule} → {action}"));
    }
    if !route_reason.is_empty() {
        lines.push(format!("节点：{via}（{route_reason}）"));
    }
    if !p.ips.is_empty() {
        lines.push(format!(
            "DNS：{}{}",
            p.ips.join(", "),
            match (fake_ip, ctx.tunnel_on) {
                (true, true) => "（Fake-IP，由隧道代为解析）",
                (true, false) => "（Fake-IP 段地址，隧道没开，多半来自上游路由器）",
                _ => "",
            }
        ));
    }
    let fmt = |v: Option<u32>| v.map_or_else(|| "-".to_string(), |v| format!("{v} ms"));
    lines.push(format!(
        "连接 {} · TLS {} · 首字节 {}{}",
        fmt(p.connect_ms),
        fmt(p.tls_ms),
        fmt(p.ttfb_ms),
        p.http_status
            .map(|c| format!(" · HTTP {c}"))
            .unwrap_or_default()
    ));
    if let Some(e) = &p.error {
        lines.push(format!("错误：{e}"));
    }
    lines.push(format!("结论：{verdict}"));

    SiteDiagnosis {
        host: ctx.host.clone(),
        port: ctx.port,
        tunnel_connected: ctx.tunnel_on,
        matched_rule: rule,
        action,
        node: via,
        route_reason,
        resolved_ips: p.ips.clone(),
        fake_ip,
        dns_ms: p.dns_ms,
        connect_ms: p.connect_ms,
        tls_ms: p.tls_ms,
        ttfb_ms: p.ttfb_ms,
        http_status: p.http_status,
        failed_at: p.failed_at.map(str::to_string),
        error: p.error.clone(),
        ok,
        verdict,
        report_text: lines.join("\n"),
    }
}

fn verdict_without_tunnel(p: &Probe) -> (bool, String) {
    match p.failed_at {
        None => (
            true,
            "隧道没开，这是本机网络直接访问的结果：能打开。开启隧道后再测一次，可以看出走规则后的表现。"
                .to_string(),
        ),
        Some(_) => (
            false,
            "隧道没开，本机网络直接访问失败。开启隧道后再测一次，看是否需要走代理。".to_string(),
        ),
    }
}

fn verdict_with_tunnel(p: &Probe, direct: bool, via: &str) -> (bool, String) {
    let path = if direct {
        "直连".to_string()
    } else {
        format!("节点 {via}")
    };
    match p.failed_at {
        Some("dns") => (
            false,
            "域名解析失败。检查域名是否拼错，或在设置里换一个 DNS 服务器。".to_string(),
        ),
        Some("connect") if direct => (
            false,
            "直连连不上。这个网站可能在当前网络被屏蔽，可以加一条规则让它走代理。".to_string(),
        ),
        Some("connect") => (
            false,
            format!("经{path}连不上，问题多半在节点。在智能选路页给这个站点换个节点或先测速。"),
        ),
        Some("tls") => (
            false,
            format!("TCP 连上了，但经{path}的 TLS 握手失败，常见于线路被干扰或节点协议参数不对。"),
        ),
        Some(_) => (
            false,
            format!(
                "连上了，但经{path}发出请求后网站没有响应，可能是网站本身故障，也可能是节点限流。"
            ),
        ),
        None => match p.http_status {
            Some(code) if code >= 500 => (
                false,
                format!("经{path}能连上，但网站返回 HTTP {code}，问题在网站本身。"),
            ),
            Some(403 | 451) => (
                false,
                format!(
                    "经{path}能连上，但网站拒绝了这个出口（HTTP 403/451），多半是地区限制，换个地区的节点试试。"
                ),
            ),
            _ if p.ttfb_ms.unwrap_or(0) > SLOW_TTFB_MS => (
                true,
                format!(
                    "能打开，但慢：首字节 {} ms。连接本身正常，慢在{path}或网站，可以给这个站点换个节点比较。",
                    p.ttfb_ms.unwrap_or(0)
                ),
            ),
            _ => (true, format!("正常：经{path}能打开，没发现问题。")),
        },
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    fn ctx(action: &str, node: &str, tunnel_on: bool) -> Context {
        Context {
            host: "example.com".into(),
            port: 443,
            sim: Some(RuleSimulationReport {
                host: "example.com".into(),
                port: 443,
                matched_rule: "FINAL".into(),
                matched_source: String::new(),
                final_action: action.into(),
                resolved_node: node.into(),
                evaluated_count: 1,
                matched_index: Some(0),
                skipped_sample: Vec::new(),
            }),
            tunnel_on,
            smart_choice: None,
            fake_ip_range: String::new(),
        }
    }

    #[test]
    fn host_port_parsing() {
        assert_eq!(host_port("claude.ai"), ("claude.ai".into(), 443));
        assert_eq!(
            host_port("https://www.x.com/home?a=1"),
            ("www.x.com".into(), 443)
        );
        assert_eq!(host_port("http://a.b:8080/x"), ("a.b".into(), 8080));
        assert_eq!(host_port("http://a.b"), ("a.b".into(), 80));
    }

    #[test]
    fn fake_ip_range_check() {
        assert!(in_fake_range("198.18.3.4", ""));
        assert!(in_fake_range("198.19.255.1", "198.18.0.0/15"));
        assert!(!in_fake_range("8.8.8.8", ""));
        assert!(in_fake_range("10.1.2.3", "10.0.0.0/8"));
        assert!(!in_fake_range("::1", ""));
    }

    #[test]
    fn verdicts() {
        let failed = |phase| Probe {
            failed_at: Some(phase),
            ..Probe::default()
        };
        let d = build(&ctx("PROXY", "香港 01", true), &failed("connect"), false);
        assert!(!d.ok && d.verdict.contains("问题多半在节点") && d.node == "香港 01");
        let d = build(&ctx("DIRECT", "直连", true), &failed("connect"), false);
        assert!(d.verdict.contains("直连连不上"));
        let d = build(&ctx("REJECT", "", true), &Probe::default(), true);
        assert!(d.verdict.contains("拦截"));
        let ok = Probe {
            ips: vec!["198.18.0.9".into()],
            connect_ms: Some(30),
            tls_ms: Some(60),
            ttfb_ms: Some(2500),
            http_status: Some(200),
            ..Probe::default()
        };
        let d = build(&ctx("PROXY", "日本", true), &ok, false);
        assert!(d.ok && d.fake_ip && d.verdict.contains("慢"));
        let geo = Probe {
            http_status: Some(403),
            ttfb_ms: Some(100),
            ..ok.clone()
        };
        assert!(
            build(&ctx("PROXY", "日本", true), &geo, false)
                .verdict
                .contains("地区限制")
        );
        let mut c = ctx("PROXY", "日本", true);
        c.smart_choice = Some(("自动".into(), "新加坡".into()));
        let d = build(&c, &ok, false);
        assert_eq!(d.node, "新加坡");
        assert!(d.report_text.contains("智能组「自动」"));
        let d = build(&ctx("PROXY", "日本", false), &ok, false);
        assert!(d.verdict.contains("隧道没开"));
    }
}
