//! The outbound of a smart group (S2, S3, S4): picks nodes with
//! [`SmartCore::select`], dials them in order within the retry budget,
//! measures connect time, time to first byte and transfer size, and replays
//! a connection on the next node when the remote closed before its first
//! byte and the buffered client bytes are safe to resend.

use std::collections::VecDeque;
use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::Mutex;
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf};

use super::core::{Candidate, SelectReason};
use super::retry::{FailPhase, replayable};
use super::runtime::SmartRuntime;
use super::stats::Sample;
use crate::error::EngineError;
use crate::limits;
use crate::outbound::{BoxedStream, Outbound, TargetAddr, UdpOutboundSocket};

/// What the smart group decided for one connection (decision record, S8).
#[derive(Debug, Clone, PartialEq)]
pub struct SmartTrace {
    pub group: String,
    pub site: String,
    pub reason: SelectReason,
    pub candidates: Vec<Candidate>,
    /// Node that carried the connection (`None` = all attempts failed).
    pub chosen: Option<String>,
    /// Failed attempts in order: node and phase.
    pub retries: Vec<(String, FailPhase)>,
}

/// Outbound of one smart group.
pub struct SmartGroupOutbound {
    group_id: String,
    /// Display chain up to and including this group.
    chain_prefix: Vec<String>,
    detail: Mutex<Option<(Vec<String>, Option<u32>)>>,
    trace: std::sync::Arc<Mutex<Option<SmartTrace>>>,
}

impl SmartGroupOutbound {
    #[must_use]
    pub fn new(group_id: String, chain_prefix: Vec<String>) -> Self {
        Self {
            group_id,
            chain_prefix,
            detail: Mutex::new(None),
            trace: std::sync::Arc::new(Mutex::new(None)),
        }
    }

    /// The selection trace after a dial.
    #[must_use]
    pub fn trace(&self) -> Option<SmartTrace> {
        self.trace.lock().ok().and_then(|t| t.clone())
    }

    fn fail(rt: &SmartRuntime, group: &str, site: &str, node: &str, phase: FailPhase) {
        let now = rt.now_ms();
        rt.with_core(|c| c.record_failure(Some(group), site, node, phase, None, now));
    }
}

type Redial = Pin<Box<dyn Future<Output = Result<(BoxedStream, String, u32), EngineError>> + Send>>;

/// Stream of a smart connection; measures and replays (see module docs).
pub struct SmartStream {
    inner: BoxedStream,
    group: String,
    site: String,
    target: TargetAddr,
    node: String,
    connect_ms: u32,
    remaining: VecDeque<(String, u64)>,
    first_write_at: Option<Instant>,
    first_byte_at: Option<Instant>,
    replay: Vec<u8>,
    overflowed: bool,
    bytes_down: u64,
    redial: Option<Redial>,
    trace: std::sync::Arc<Mutex<Option<SmartTrace>>>,
}

impl SmartStream {
    fn rt() -> &'static SmartRuntime {
        SmartRuntime::global()
    }

    fn on_first_byte(&mut self) {
        let now = Instant::now();
        self.first_byte_at = Some(now);
        let ttfb = self
            .first_write_at
            .map(|t| u32::try_from(now.duration_since(t).as_millis()).unwrap_or(u32::MAX));
        let rt = Self::rt();
        let at = rt.now_ms();
        let sample = Sample {
            connect_ms: Some(self.connect_ms),
            ttfb_ms: ttfb,
            ok: true,
            ..Sample::default()
        };
        rt.with_core(|c| c.record_success(Some(&self.group), &self.site, &self.node, sample, at));
        self.replay = Vec::new();
    }

    fn record_fail(&self, phase: FailPhase) {
        SmartGroupOutbound::fail(Self::rt(), &self.group, &self.site, &self.node, phase);
        if let Ok(mut t) = self.trace.lock()
            && let Some(t) = t.as_mut()
        {
            t.retries.push((self.node.clone(), phase));
            t.chosen = None;
        }
    }

    /// Remote closed or failed before its first byte: start a replay on the
    /// next node when allowed. Returns whether a replay was started.
    fn try_replay(&mut self) -> bool {
        self.record_fail(FailPhase::BeforeFirstByte);
        if self.remaining.is_empty()
            || !replayable(FailPhase::BeforeFirstByte, &self.replay, self.overflowed)
        {
            return false;
        }
        let nodes: Vec<(String, u64)> = self.remaining.drain(..).collect();
        let target = self.target.clone();
        let data = std::mem::take(&mut self.replay);
        let group = self.group.clone();
        let site = self.site.clone();
        let trace = std::sync::Arc::clone(&self.trace);
        self.redial = Some(Box::pin(async move {
            let rt = SmartRuntime::global();
            let mut last = EngineError::OutboundFailed("no node left to retry".into());
            for (node, timeout_ms) in nodes {
                let Some(ob) = rt.outbound(&node) else {
                    continue;
                };
                let start = Instant::now();
                let res = tokio::time::timeout(
                    Duration::from_millis(timeout_ms),
                    ob.dial_tcp(&target, None),
                )
                .await;
                match res {
                    Ok(Ok(mut s)) => {
                        let connect =
                            u32::try_from(start.elapsed().as_millis()).unwrap_or(u32::MAX);
                        if !data.is_empty() && s.write_all(&data).await.is_err() {
                            SmartGroupOutbound::fail(
                                rt,
                                &group,
                                &site,
                                &node,
                                FailPhase::BeforeFirstByte,
                            );
                            continue;
                        }
                        if let Ok(mut t) = trace.lock()
                            && let Some(t) = t.as_mut()
                        {
                            t.chosen = Some(node.clone());
                        }
                        return Ok((s, node, connect));
                    }
                    Ok(Err(e)) => {
                        SmartGroupOutbound::fail(rt, &group, &site, &node, FailPhase::Handshake);
                        push_retry(&trace, &node, FailPhase::Handshake);
                        last = e;
                    }
                    Err(_) => {
                        SmartGroupOutbound::fail(rt, &group, &site, &node, FailPhase::Connect);
                        push_retry(&trace, &node, FailPhase::Connect);
                        last = EngineError::OutboundFailed("dial timed out".into());
                    }
                }
            }
            Err(last)
        }));
        true
    }

    /// Drives a pending replay. `Ready(Ok)` = no replay pending (any more).
    fn poll_redial(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let Some(fut) = self.redial.as_mut() else {
            return Poll::Ready(Ok(()));
        };
        match fut.as_mut().poll(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Ok((s, node, connect))) => {
                self.inner = s;
                self.node = node;
                self.connect_ms = connect;
                self.redial = None;
                Poll::Ready(Ok(()))
            }
            Poll::Ready(Err(e)) => {
                self.redial = None;
                Poll::Ready(Err(io::Error::other(e.to_string())))
            }
        }
    }
}

fn push_retry(trace: &Mutex<Option<SmartTrace>>, node: &str, phase: FailPhase) {
    if let Ok(mut t) = trace.lock()
        && let Some(t) = t.as_mut()
    {
        t.retries.push((node.to_string(), phase));
    }
}

impl AsyncRead for SmartStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = &mut *self;
        loop {
            match this.poll_redial(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(())) => {}
            }
            let before = buf.filled().len();
            match Pin::new(&mut this.inner).poll_read(cx, buf) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Ok(())) => {
                    let n = buf.filled().len() - before;
                    if n > 0 {
                        if this.first_byte_at.is_none() {
                            this.on_first_byte();
                        }
                        this.bytes_down += n as u64;
                        return Poll::Ready(Ok(()));
                    }
                    // EOF before any byte: maybe replay.
                    if this.first_byte_at.is_none() && this.try_replay() {
                        continue;
                    }
                    return Poll::Ready(Ok(()));
                }
                Poll::Ready(Err(e)) => {
                    if this.first_byte_at.is_none() {
                        if this.try_replay() {
                            continue;
                        }
                    } else {
                        this.record_fail(FailPhase::AfterFirstByte);
                    }
                    return Poll::Ready(Err(e));
                }
            }
        }
    }
}

impl AsyncWrite for SmartStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = &mut *self;
        match this.poll_redial(cx) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
            Poll::Ready(Ok(())) => {}
        }
        let r = Pin::new(&mut this.inner).poll_write(cx, data);
        if let Poll::Ready(Ok(n)) = &r
            && this.first_byte_at.is_none()
        {
            if this.first_write_at.is_none() {
                this.first_write_at = Some(Instant::now());
            }
            if !this.overflowed {
                if this.replay.len() + n <= limits::SMART_REPLAY_BUFFER_BYTES {
                    this.replay.extend_from_slice(&data[..*n]);
                } else {
                    this.overflowed = true;
                    this.replay = Vec::new();
                }
            }
        }
        r
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = &mut *self;
        match this.poll_redial(cx) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
            Poll::Ready(Ok(())) => {}
        }
        Pin::new(&mut this.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = &mut *self;
        match this.poll_redial(cx) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
            Poll::Ready(Ok(())) => {}
        }
        Pin::new(&mut this.inner).poll_shutdown(cx)
    }
}

impl Drop for SmartStream {
    fn drop(&mut self) {
        if let Some(t) = self.first_byte_at
            && self.bytes_down > 0
        {
            let ms = u32::try_from(t.elapsed().as_millis()).unwrap_or(u32::MAX);
            let rt = Self::rt();
            let now = rt.now_ms();
            let (site, node, bytes) = (self.site.clone(), self.node.clone(), self.bytes_down);
            rt.with_core(|c| c.record_transfer(&site, &node, bytes, ms, now));
        }
    }
}

#[async_trait]
impl Outbound for SmartGroupOutbound {
    fn id(&self) -> &str {
        &self.group_id
    }

    fn is_smart_group(&self) -> bool {
        true
    }

    fn smart_trace(&self) -> Option<SmartTrace> {
        self.trace()
    }

    fn route_detail(&self) -> Option<(Vec<String>, Option<u32>)> {
        self.detail.lock().ok().and_then(|g| g.clone())
    }

    async fn dial_tcp(
        &self,
        target: &TargetAddr,
        via: Option<BoxedStream>,
    ) -> Result<BoxedStream, EngineError> {
        let rt = SmartRuntime::global();
        let host = match target {
            TargetAddr::Domain(h, _) => Some(h.as_str()),
            TargetAddr::Ip(_) => None,
        };
        let now = rt.now_ms();
        let sel = rt
            .with_core(|c| c.select(&self.group_id, host, now))
            .flatten()
            .ok_or_else(|| {
                EngineError::OutboundFailed(format!("smart group {} has no nodes", self.group_id))
            })?;
        rt.note_traffic();
        if let Ok(mut t) = self.trace.lock() {
            *t = Some(SmartTrace {
                group: self.group_id.clone(),
                site: sel.site.clone(),
                reason: sel.reason,
                candidates: sel.candidates.clone(),
                chosen: None,
                retries: Vec::new(),
            });
        }
        let mut via = via;
        let mut last = EngineError::OutboundFailed("no usable node".into());
        for (i, node) in sel.order.iter().enumerate() {
            let Some(ob) = rt.outbound(node) else {
                continue;
            };
            let timeout_ms = sel
                .timeouts_ms
                .get(i)
                .copied()
                .unwrap_or(limits::SMART_CONNECT_TIMEOUT_MAX_MS);
            let start = Instant::now();
            match tokio::time::timeout(
                Duration::from_millis(timeout_ms),
                ob.dial_tcp(target, via.take()),
            )
            .await
            {
                Ok(Ok(s)) => {
                    let connect_ms = u32::try_from(start.elapsed().as_millis()).unwrap_or(u32::MAX);
                    let mut chain = self.chain_prefix.clone();
                    chain.push(rt.node_name(node));
                    if let Ok(mut d) = self.detail.lock() {
                        *d = Some((chain, None));
                    }
                    if let Ok(mut t) = self.trace.lock()
                        && let Some(t) = t.as_mut()
                    {
                        t.chosen = Some(node.clone());
                    }
                    let remaining = sel
                        .order
                        .iter()
                        .zip(sel.timeouts_ms.iter())
                        .skip(i + 1)
                        .map(|(n, t)| (n.clone(), *t))
                        .collect();
                    return Ok(Box::new(SmartStream {
                        inner: s,
                        group: self.group_id.clone(),
                        site: sel.site.clone(),
                        target: target.clone(),
                        node: node.clone(),
                        connect_ms,
                        remaining,
                        first_write_at: None,
                        first_byte_at: None,
                        replay: Vec::new(),
                        overflowed: false,
                        bytes_down: 0,
                        redial: None,
                        trace: std::sync::Arc::clone(&self.trace),
                    }));
                }
                Ok(Err(e)) => {
                    Self::fail(rt, &self.group_id, &sel.site, node, FailPhase::Handshake);
                    push_retry(&self.trace, node, FailPhase::Handshake);
                    last = e;
                }
                Err(_) => {
                    Self::fail(rt, &self.group_id, &sel.site, node, FailPhase::Connect);
                    push_retry(&self.trace, node, FailPhase::Connect);
                    last = EngineError::OutboundFailed("dial timed out".into());
                }
            }
        }
        Err(last)
    }

    async fn dial_udp(
        &self,
        target: &TargetAddr,
    ) -> Result<Box<dyn UdpOutboundSocket>, EngineError> {
        // UDP has no first byte to wait for; take the current best node and
        // fall through to the next ones only when the dial itself fails.
        let rt = SmartRuntime::global();
        let host = match target {
            TargetAddr::Domain(h, _) => Some(h.as_str()),
            TargetAddr::Ip(_) => None,
        };
        let now = rt.now_ms();
        let sel = rt
            .with_core(|c| c.select(&self.group_id, host, now))
            .flatten()
            .ok_or_else(|| {
                EngineError::OutboundFailed(format!("smart group {} has no nodes", self.group_id))
            })?;
        let mut last = EngineError::OutboundFailed("no usable node".into());
        for node in &sel.order {
            let Some(ob) = rt.outbound(node) else {
                continue;
            };
            match ob.dial_udp(target).await {
                Ok(s) => return Ok(s),
                Err(e) => {
                    Self::fail(rt, &self.group_id, &sel.site, node, FailPhase::Handshake);
                    last = e;
                }
            }
        }
        Err(last)
    }
}

impl SmartTrace {
    /// Wire form for the decision log (IPC v1.4).
    #[must_use]
    pub fn to_ipc(&self) -> aether_ipc::IpcSmartTrace {
        use aether_ipc::{IpcFailPhase, IpcSmartCandidate, IpcSmartReason, IpcSmartRetry};
        let reason = match self.reason {
            SelectReason::Best => IpcSmartReason::Best,
            SelectReason::Pinned => IpcSmartReason::Pinned,
            SelectReason::Failover => IpcSmartReason::Failover,
            SelectReason::OnlyAvailable => IpcSmartReason::OnlyAvailable,
            SelectReason::AllDeadFallback => IpcSmartReason::AllDeadFallback,
            SelectReason::Explore => IpcSmartReason::Explore,
        };
        let phase = |p: FailPhase| match p {
            FailPhase::Connect => IpcFailPhase::Connect,
            FailPhase::Handshake => IpcFailPhase::Handshake,
            FailPhase::BeforeFirstByte => IpcFailPhase::BeforeFirstByte,
            FailPhase::AfterFirstByte => IpcFailPhase::AfterFirstByte,
            FailPhase::UdpNoReply => IpcFailPhase::UdpNoReply,
        };
        #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
        let to_ms = |v: f64| {
            if v.is_finite() {
                v.clamp(0.0, f64::from(u32::MAX - 1)) as u32
            } else {
                u32::MAX
            }
        };
        aether_ipc::IpcSmartTrace {
            group_id: self.group.clone(),
            site_key: self.site.clone(),
            reason,
            candidates: self
                .candidates
                .iter()
                .take(limits::SMART_TRACE_CANDIDATES)
                .map(|c| IpcSmartCandidate {
                    node_id: c.node.clone(),
                    cost: to_ms(c.cost),
                    latency_ms: c.latency_ms.map_or(u32::MAX, to_ms),
                    #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
                    success_permille: (c.success_rate.clamp(0.0, 1.0) * 1000.0).round() as u16,
                    samples: c.samples,
                    health: c.health.as_str().to_string(),
                })
                .collect(),
            chosen_node: self.chosen.clone(),
            retries: self
                .retries
                .iter()
                .map(|(n, p)| IpcSmartRetry {
                    node_id: n.clone(),
                    phase: phase(*p),
                })
                .collect(),
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use std::collections::HashMap;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicU32, Ordering};

    use tokio::io::{AsyncReadExt, AsyncWriteExt, duplex};

    use super::*;
    use crate::outbound::OutboundRegistry;
    use crate::smart::core::SmartConfig;
    use crate::smart::testkit::CLIENT_HELLO;

    /// How a mock node behaves on each dial.
    #[derive(Clone, Copy)]
    enum Mode {
        /// Dial error (handshake refused).
        Refuse,
        /// Dial never completes.
        Hang,
        /// Connects, reads the request, closes without a byte.
        CloseBeforeFirstByte,
        /// Connects, answers `OK`, then fails the stream.
        ResetAfterFirstByte,
        /// Echoes `OK:` + what it read.
        Serve,
    }

    struct Mock {
        id: String,
        mode: Mode,
        dials: AtomicU32,
    }

    #[async_trait]
    impl Outbound for Mock {
        fn id(&self) -> &str {
            &self.id
        }

        async fn dial_tcp(
            &self,
            t: &TargetAddr,
            _via: Option<BoxedStream>,
        ) -> Result<BoxedStream, EngineError> {
            // Background probes go to port 80; count user dials only.
            if t.port() == 443 {
                self.dials.fetch_add(1, Ordering::SeqCst);
            }
            match self.mode {
                Mode::Refuse => Err(EngineError::OutboundFailed("refused".into())),
                Mode::Hang => std::future::pending().await,
                mode => {
                    let (client, mut server) = duplex(64 * 1024);
                    tokio::spawn(async move {
                        let mut buf = vec![0u8; 4096];
                        let n = server.read(&mut buf).await.unwrap_or(0);
                        match mode {
                            Mode::CloseBeforeFirstByte => {}
                            Mode::ResetAfterFirstByte => {
                                let _ = server.write_all(b"OK").await;
                                tokio::time::sleep(Duration::from_millis(5)).await;
                            }
                            _ => {
                                let mut out = b"OK:".to_vec();
                                out.extend_from_slice(&buf[..n]);
                                let _ = server.write_all(&out).await;
                            }
                        }
                    });
                    Ok(Box::new(client))
                }
            }
        }

        async fn dial_udp(
            &self,
            _t: &TargetAddr,
        ) -> Result<Box<dyn UdpOutboundSocket>, EngineError> {
            Err(EngineError::OutboundFailed("no udp".into()))
        }
    }

    /// The runtime is process-wide: tests take turns.
    static SERIAL: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

    fn install(group: &str, nodes: &[(&str, Mode)]) -> Vec<Arc<Mock>> {
        let mut reg = OutboundRegistry::new();
        let mut map = HashMap::new();
        let mocks: Vec<Arc<Mock>> = nodes
            .iter()
            .map(|(id, mode)| {
                Arc::new(Mock {
                    id: (*id).to_string(),
                    mode: *mode,
                    dials: AtomicU32::new(0),
                })
            })
            .collect();
        for m in &mocks {
            reg.register(Arc::clone(m) as Arc<dyn Outbound>);
            map.insert(m.id.clone(), ("127.0.0.1".to_string(), 1, m.id.clone()));
        }
        let members = nodes.iter().map(|(id, _)| (*id).to_string()).collect();
        SmartRuntime::global().install_raw(
            u64::MAX,
            Arc::new(reg),
            map,
            vec![(group.to_string(), members, SmartConfig::default())],
        );
        mocks
    }

    fn target(host: &str) -> TargetAddr {
        TargetAddr::Domain(host.to_string(), 443)
    }

    fn site_stat(node: &str, site: &str) -> Option<crate::smart::stats::Stat> {
        let rt = SmartRuntime::global();
        let now = rt.now_ms();
        rt.with_core(|c| c.stats().get(node, site, now)).flatten()
    }

    #[tokio::test]
    async fn success_records_connect_and_first_byte() {
        let _g = SERIAL.lock().await;
        install("g-ok", &[("ok-a", Mode::Serve)]);
        let ob = SmartGroupOutbound::new("g-ok".into(), vec!["G".into()]);
        let mut s = ob.dial_tcp(&target("ok.example.com"), None).await.unwrap();
        s.write_all(b"ping").await.unwrap();
        let mut buf = [0u8; 16];
        let n = s.read(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], b"OK:ping");
        let st = site_stat("ok-a", "example.com").expect("site stat");
        assert_eq!(st.samples, 1);
        assert!(st.success_rate() > 0.6);
        let t = ob.trace().unwrap();
        assert_eq!(t.chosen.as_deref(), Some("ok-a"));
        assert_eq!(
            ob.route_detail().unwrap().0,
            vec!["G".to_string(), "ok-a".to_string()]
        );
    }

    #[tokio::test]
    async fn handshake_failure_moves_to_next_node() {
        let _g = SERIAL.lock().await;
        let mocks = install(
            "g-hs",
            &[("hs-bad", Mode::Refuse), ("hs-good", Mode::Serve)],
        );
        // Make the refusing node look best so it is tried first.
        let rt = SmartRuntime::global();
        let now = rt.now_ms();
        rt.with_core(|c| {
            for _ in 0..20 {
                c.record_success(
                    Some("g-hs"),
                    "hs.example",
                    "hs-bad",
                    Sample {
                        connect_ms: Some(10),
                        ttfb_ms: Some(10),
                        ok: true,
                        ..Sample::default()
                    },
                    now,
                );
            }
        });
        let ob = SmartGroupOutbound::new("g-hs".into(), vec![]);
        let mut s = ob.dial_tcp(&target("www.hs.example"), None).await.unwrap();
        s.write_all(b"x").await.unwrap();
        let mut buf = [0u8; 8];
        let _ = s.read(&mut buf).await.unwrap();
        let t = ob.trace().unwrap();
        assert_eq!(
            t.retries,
            vec![("hs-bad".to_string(), FailPhase::Handshake)]
        );
        assert_eq!(t.chosen.as_deref(), Some("hs-good"));
        assert_eq!(mocks[0].dials.load(Ordering::SeqCst), 1);
        assert!(site_stat("hs-bad", "hs.example").unwrap().fail > 0.0);
    }

    #[tokio::test(start_paused = true)]
    async fn connect_timeout_is_classified_and_retried() {
        let _g = SERIAL.lock().await;
        install("g-to", &[("to-hang", Mode::Hang), ("to-good", Mode::Serve)]);
        let rt = SmartRuntime::global();
        let now = rt.now_ms();
        rt.with_core(|c| {
            for _ in 0..20 {
                c.record_success(
                    Some("g-to"),
                    "to.example",
                    "to-hang",
                    Sample {
                        connect_ms: Some(10),
                        ttfb_ms: Some(10),
                        ok: true,
                        ..Sample::default()
                    },
                    now,
                );
            }
        });
        let ob = SmartGroupOutbound::new("g-to".into(), vec![]);
        let _s = ob.dial_tcp(&target("to.example"), None).await.unwrap();
        let t = ob.trace().unwrap();
        assert_eq!(t.retries, vec![("to-hang".to_string(), FailPhase::Connect)]);
        assert_eq!(t.chosen.as_deref(), Some("to-good"));
    }

    #[tokio::test]
    async fn close_before_first_byte_replays_client_hello() {
        let _g = SERIAL.lock().await;
        let mocks = install(
            "g-rp",
            &[
                ("rp-close", Mode::CloseBeforeFirstByte),
                ("rp-good", Mode::Serve),
            ],
        );
        let rt = SmartRuntime::global();
        let now = rt.now_ms();
        rt.with_core(|c| {
            for _ in 0..20 {
                c.record_success(
                    Some("g-rp"),
                    "rp.example",
                    "rp-close",
                    Sample {
                        connect_ms: Some(10),
                        ttfb_ms: Some(10),
                        ok: true,
                        ..Sample::default()
                    },
                    now,
                );
            }
        });
        let ob = SmartGroupOutbound::new("g-rp".into(), vec![]);
        let mut s = ob.dial_tcp(&target("rp.example"), None).await.unwrap();
        s.write_all(&CLIENT_HELLO).await.unwrap();
        let mut got = Vec::new();
        s.read_to_end(&mut got).await.unwrap();
        let mut want = b"OK:".to_vec();
        want.extend_from_slice(&CLIENT_HELLO);
        assert_eq!(got, want, "the second node got the replayed ClientHello");
        assert_eq!(mocks[1].dials.load(Ordering::SeqCst), 1);
        let t = ob.trace().unwrap();
        assert_eq!(
            t.retries,
            vec![("rp-close".to_string(), FailPhase::BeforeFirstByte)]
        );
        assert_eq!(t.chosen.as_deref(), Some("rp-good"));
    }

    #[tokio::test]
    async fn non_idempotent_request_is_not_replayed() {
        let _g = SERIAL.lock().await;
        let mocks = install(
            "g-np",
            &[
                ("np-close", Mode::CloseBeforeFirstByte),
                ("np-good", Mode::Serve),
            ],
        );
        let rt = SmartRuntime::global();
        let now = rt.now_ms();
        rt.with_core(|c| {
            for _ in 0..20 {
                c.record_success(
                    Some("g-np"),
                    "np.example",
                    "np-close",
                    Sample {
                        connect_ms: Some(10),
                        ttfb_ms: Some(10),
                        ok: true,
                        ..Sample::default()
                    },
                    now,
                );
            }
        });
        let ob = SmartGroupOutbound::new("g-np".into(), vec![]);
        let mut s = ob.dial_tcp(&target("np.example"), None).await.unwrap();
        s.write_all(b"POST /pay HTTP/1.1\r\nHost: np.example\r\n\r\n")
            .await
            .unwrap();
        let mut got = Vec::new();
        s.read_to_end(&mut got).await.unwrap();
        assert!(got.is_empty(), "the POST was not sent again");
        assert_eq!(mocks[1].dials.load(Ordering::SeqCst), 0);
        assert!(site_stat("np-close", "np.example").unwrap().fail > 0.0);
    }

    #[tokio::test]
    async fn failure_after_first_byte_is_recorded_not_retried() {
        let _g = SERIAL.lock().await;
        let mocks = install("g-af", &[("af-reset", Mode::ResetAfterFirstByte)]);
        let ob = SmartGroupOutbound::new("g-af".into(), vec![]);
        let mut s = ob.dial_tcp(&target("af.example"), None).await.unwrap();
        s.write_all(b"GET / HTTP/1.1\r\n\r\n").await.unwrap();
        let mut got = Vec::new();
        s.read_to_end(&mut got).await.unwrap();
        assert_eq!(got, b"OK");
        assert_eq!(mocks[0].dials.load(Ordering::SeqCst), 1);
        let st = site_stat("af-reset", "af.example").unwrap();
        assert_eq!(st.samples, 1, "first byte counted as one success");
    }

    #[tokio::test]
    async fn ipc_status_and_node_stats_reflect_the_core() {
        let _g = SERIAL.lock().await;
        install("g-ipc", &[("ipc-a", Mode::Serve), ("ipc-b", Mode::Serve)]);
        let ob = SmartGroupOutbound::new("g-ipc".into(), vec![]);
        let mut s = ob.dial_tcp(&target("www.ipc.example"), None).await.unwrap();
        s.write_all(b"x").await.unwrap();
        let mut buf = [0u8; 8];
        let _ = s.read(&mut buf).await.unwrap();
        let chosen = ob.trace().unwrap().chosen.unwrap();

        let rt = SmartRuntime::global();
        let resp = rt
            .handle_ipc(&aether_ipc::IpcRequest::GetSmartStatus {
                group_id: Some("g-ipc".into()),
            })
            .await
            .unwrap();
        let aether_ipc::IpcResponse::SmartStatus { groups } = resp else {
            panic!("{resp:?}")
        };
        assert_eq!(groups.len(), 1);
        assert_eq!(groups[0].nodes.len(), 2);
        assert!(
            groups[0]
                .choices
                .iter()
                .any(|c| c.site_key == "ipc.example" && c.node_id == chosen)
        );

        let resp = rt
            .handle_ipc(&aether_ipc::IpcRequest::GetNodeStats {
                node_id: chosen.clone(),
                site: Some("ipc.example".into()),
            })
            .await
            .unwrap();
        let aether_ipc::IpcResponse::NodeStats { stats: Some(st) } = resp else {
            panic!("{resp:?}")
        };
        assert_eq!(st.samples, 1);
        assert_ne!(st.connect_ms, u32::MAX);
        let unknown = rt
            .handle_ipc(&aether_ipc::IpcRequest::GetNodeStats {
                node_id: "nope".into(),
                site: None,
            })
            .await;
        assert_eq!(
            unknown,
            Some(aether_ipc::IpcResponse::NodeStats { stats: None })
        );
        assert!(
            rt.handle_ipc(&aether_ipc::IpcRequest::Ping { seq: 1 })
                .await
                .is_none()
        );
    }

    #[test]
    fn trace_converts_to_wire_form() {
        let t = SmartTrace {
            group: "g".into(),
            site: "example.com".into(),
            reason: SelectReason::Failover,
            candidates: vec![Candidate {
                node: "a".into(),
                cost: f64::INFINITY,
                health: crate::smart::Health::Dead,
                samples: 3,
                latency_ms: None,
                success_rate: 0.25,
            }],
            chosen: Some("b".into()),
            retries: vec![("a".into(), FailPhase::Handshake)],
        };
        let w = t.to_ipc();
        assert_eq!(w.reason, aether_ipc::IpcSmartReason::Failover);
        assert_eq!(w.candidates[0].cost, u32::MAX);
        assert_eq!(w.candidates[0].latency_ms, u32::MAX);
        assert_eq!(w.candidates[0].success_permille, 250);
        assert_eq!(w.candidates[0].health, "dead");
        assert_eq!(w.retries[0].phase, aether_ipc::IpcFailPhase::Handshake);
    }
}
