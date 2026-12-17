//! Two-stage rule decision (ARULE_FORMAT §4.2).
//!
//! The first stage (`RuleMatcher::decide`) runs inline on the packet loop with
//! only the host and the initially known IP. When it returns `NeedResolve`, a
//! resolving `IP-CIDR` / `GEOIP` rule could still beat the current best hit, so
//! the host must be resolved and `decide_after_resolve` consulted. That step is
//! async (DNS), so it is deferred into the per-connection dial via
//! [`ResolveThenRouteOutbound`] instead of blocking the pump.

use std::future::Future;
use std::net::IpAddr;
use std::sync::{Arc, Mutex};

use aether_rules::{MatchDecision, MatchHit, MatchInput, Network, RuleMatcher};
use async_trait::async_trait;

use crate::EngineError;
use crate::generation::LoadedGeneration;
use crate::limits;
use crate::outbound::{BoxedStream, Outbound, TargetAddr, UdpOutboundSocket};

/// Connection facts beyond host / IP that complex rules can test
/// (`DST-PORT`, `NETWORK`, `USER-AGENT`; ARULE_FORMAT §4.1). A field left
/// `None` is unknown, and a leaf on an unknown field does not match.
/// `PROCESS-NAME` is never known inside the iOS tunnel.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ConnMeta {
    pub dst_port: Option<u16>,
    pub network: Option<Network>,
    /// Only for plaintext HTTP seen by the local HTTP inbound.
    pub user_agent: Option<String>,
}

impl ConnMeta {
    #[must_use]
    pub fn new(dst_port: u16, network: Network) -> Self {
        Self {
            dst_port: Some(dst_port),
            network: Some(network),
            user_agent: None,
        }
    }

    /// The matcher input for this connection.
    #[must_use]
    pub fn input<'a>(&'a self, host: Option<&'a str>, dst_ip: Option<IpAddr>) -> MatchInput<'a> {
        MatchInput {
            host,
            dst_ip,
            dst_port: self.dst_port,
            network: self.network,
            process: None,
            user_agent: self.user_agent.as_deref(),
        }
    }
}

/// Runs the full ARULE_FORMAT §4.2 algorithm: first stage, then (only on
/// `NeedResolve`) `resolve(host)` followed by `decide_after_resolve`.
///
/// `resolve` is never called when the first stage is already decisive. A
/// failed resolution (`None`) keeps the first-stage result.
pub async fn decide_with_resolve<F, Fut>(
    matcher: &RuleMatcher,
    host: Option<&str>,
    dst_ip: Option<IpAddr>,
    resolve: F,
) -> MatchHit
where
    F: FnOnce(String) -> Fut,
    Fut: Future<Output = Option<IpAddr>>,
{
    decide_with_resolve_meta(matcher, host, dst_ip, &ConnMeta::default(), resolve).await
}

/// [`decide_with_resolve`] with port / network / User-Agent (M4.6 T6).
pub async fn decide_with_resolve_meta<F, Fut>(
    matcher: &RuleMatcher,
    host: Option<&str>,
    dst_ip: Option<IpAddr>,
    meta: &ConnMeta,
    resolve: F,
) -> MatchHit
where
    F: FnOnce(String) -> Fut,
    Fut: Future<Output = Option<IpAddr>>,
{
    let input = meta.input(host, dst_ip);
    match matcher.decide_input(&input) {
        MatchDecision::Decided(hit) => hit,
        MatchDecision::NeedResolve(best) => {
            let resolved = match host {
                Some(h) => resolve(h.to_string()).await,
                None => None,
            };
            matcher.decide_after_resolve_input(&input, best, resolved)
        }
    }
}

/// Resolves `host` for rule matching through the data plane's direct DNS path
/// (never `mDNSResponder`, never a Fake-IP), bounded by
/// [`limits::RULE_RESOLVE_TIMEOUT_MS`].
pub async fn resolve_for_rules(host: String) -> Option<IpAddr> {
    let timeout = std::time::Duration::from_millis(limits::RULE_RESOLVE_TIMEOUT_MS);
    match tokio::time::timeout(timeout, crate::outbound::resolve_domain_direct(&host)).await {
        Ok(Ok(ip)) => Some(ip),
        _ => None,
    }
}

/// Outbound chosen for a final [`MatchHit`].
pub struct RoutedOutbound {
    pub outbound: Arc<dyn Outbound>,
    /// Display chain (groups and node) for telemetry.
    pub chain: Vec<String>,
    /// Optional transparent failover target and its telemetry label.
    pub fallback: Option<(Arc<dyn Outbound>, String)>,
}

/// Maps a final hit to an outbound; `None` means the hit rejects the connection.
pub type HitRouter = Box<dyn Fn(MatchHit) -> Option<RoutedOutbound> + Send + Sync>;

/// Async resolver used by [`ResolveThenRouteOutbound`] (injectable for tests).
pub type RuleResolver = Arc<
    dyn Fn(String) -> std::pin::Pin<Box<dyn Future<Output = Option<IpAddr>> + Send>> + Send + Sync,
>;

/// Default [`RuleResolver`] backed by [`resolve_for_rules`].
#[must_use]
pub fn default_rule_resolver() -> RuleResolver {
    Arc::new(|host| Box::pin(resolve_for_rules(host)))
}

/// Lazy outbound for a connection whose first-stage decision was `NeedResolve`.
///
/// On dial it resolves the host, finishes the rule decision, then delegates to
/// the routed outbound (with the same one-shot failover the pump uses). A
/// rejecting final hit fails the dial, which closes the flow.
pub struct ResolveThenRouteOutbound {
    loaded: Arc<LoadedGeneration>,
    host: String,
    best: MatchHit,
    router: HitRouter,
    resolver: RuleResolver,
    meta: ConnMeta,
    detail: Mutex<Option<(Vec<String>, Option<u32>)>>,
    trace: Mutex<Option<(aether_ipc::IpcResolveTrace, bool)>>,
    smart: Mutex<Option<crate::smart::measure::SmartTrace>>,
}

impl ResolveThenRouteOutbound {
    #[must_use]
    pub fn new(
        loaded: Arc<LoadedGeneration>,
        host: String,
        best: MatchHit,
        router: HitRouter,
        resolver: RuleResolver,
    ) -> Self {
        Self {
            loaded,
            host,
            best,
            router,
            resolver,
            meta: ConnMeta::default(),
            detail: Mutex::new(None),
            trace: Mutex::new(None),
            smart: Mutex::new(None),
        }
    }

    /// Sets the port / network / User-Agent the first stage saw, so the
    /// second stage evaluates complex rules with the same facts.
    #[must_use]
    pub fn with_meta(mut self, meta: ConnMeta) -> Self {
        self.meta = meta;
        self
    }

    async fn finalize(&self) -> Result<(MatchHit, RoutedOutbound), EngineError> {
        let started = std::time::Instant::now();
        let resolved = (self.resolver)(self.host.clone()).await;
        if let Ok(mut guard) = self.trace.lock() {
            *guard = Some((
                aether_ipc::IpcResolveTrace {
                    candidate_priority: (self.best.priority != aether_rules::format::NO_PRIORITY)
                        .then_some(self.best.priority),
                    resolved_ip: resolved.map(|ip| ip.to_string()),
                    resolve_ms: u32::try_from(started.elapsed().as_millis()).unwrap_or(u32::MAX),
                    error: resolved
                        .is_none()
                        .then(|| "no address (timeout or resolver error)".to_string()),
                },
                false,
            ));
        }
        // Same input the first stage saw (host, no IP: Fake-IP / domain flows).
        let input = self.meta.input(Some(&self.host), None);
        let hit = self
            .loaded
            .matcher
            .decide_after_resolve_input(&input, self.best, resolved);
        let routed = (self.router)(hit);
        let chain = match &routed {
            Some(r) => r.chain.clone(),
            None => vec!["REJECT".to_string()],
        };
        if let Ok(mut guard) = self.detail.lock() {
            *guard = Some((chain, Some(hit.priority)));
        }
        match routed {
            Some(r) => Ok((hit, r)),
            None => Err(EngineError::OutboundFailed(
                "rejected by rule after resolve".to_string(),
            )),
        }
    }

    fn record_chain(&self, chain: Vec<String>, priority: u32) {
        if let Ok(mut guard) = self.detail.lock() {
            *guard = Some((chain, Some(priority)));
        }
        if let Ok(mut guard) = self.trace.lock()
            && let Some((_, fallback_used)) = guard.as_mut()
        {
            *fallback_used = true;
        }
    }
}

#[async_trait]
impl Outbound for ResolveThenRouteOutbound {
    fn id(&self) -> &str {
        "RULE-RESOLVE"
    }

    fn route_detail(&self) -> Option<(Vec<String>, Option<u32>)> {
        self.detail.lock().ok().and_then(|g| g.clone())
    }

    fn resolve_trace(&self) -> Option<(aether_ipc::IpcResolveTrace, bool)> {
        self.trace.lock().ok().and_then(|g| g.clone())
    }

    fn smart_trace(&self) -> Option<crate::smart::measure::SmartTrace> {
        self.smart.lock().ok().and_then(|g| g.clone())
    }

    async fn dial_tcp(
        &self,
        target: &TargetAddr,
        via: Option<BoxedStream>,
    ) -> Result<BoxedStream, EngineError> {
        let (hit, routed) = self.finalize().await?;
        let primary = routed.outbound.dial_tcp(target, via).await;
        if primary.is_ok() {
            // A smart group only knows its node after dialling.
            if routed.outbound.is_smart_group() {
                if let Some((chain, _)) = routed.outbound.route_detail()
                    && let Ok(mut guard) = self.detail.lock()
                {
                    *guard = Some((chain, Some(hit.priority)));
                }
                if let Ok(mut g) = self.smart.lock() {
                    *g = routed.outbound.smart_trace();
                }
            }
            return primary;
        }
        if let Some((fb, label)) = routed.fallback {
            let timeout = std::time::Duration::from_millis(limits::RULE_FALLBACK_DIAL_TIMEOUT_MS);
            if let Ok(Ok(stream)) = tokio::time::timeout(timeout, fb.dial_tcp(target, None)).await {
                let mut chain = routed.chain;
                chain.push(label);
                self.record_chain(chain, hit.priority);
                return Ok(stream);
            }
        }
        primary
    }

    async fn dial_udp(
        &self,
        target: &TargetAddr,
    ) -> Result<Box<dyn UdpOutboundSocket>, EngineError> {
        let (_, routed) = self.finalize().await?;
        routed.outbound.dial_udp(target).await
    }
}
