//! Plaintext HTTP on TUN port 80 (and SOCKS / `CONNECT` to port 80) when the
//! generation has HTTP rules or MITM on (ADR-0022 §1, amended 2026-12-18).
//!
//! [`PlainHttpOutbound`] wraps the routed outbound like the MITM wrapper
//! does: it dials right away and hands the caller one end of an in-memory
//! pipe; the engine reads the other end and relays the bytes unchanged when
//! they are not HTTP.

use std::sync::Arc;

use async_trait::async_trait;

use super::engine::{EngineConfig, HttpDialer, Mode, serve};
use super::{HttpRules, RuleChain};
use crate::outbound::{BoxedStream, Outbound, TargetAddr, UdpOutboundSocket};
use crate::{EngineError, limits};

/// Dials every upstream through one routed outbound.
pub struct InnerDialer(pub Arc<dyn Outbound>);

#[async_trait]
impl HttpDialer for InnerDialer {
    async fn dial(
        &self,
        target: &TargetAddr,
        _user_agent: Option<&str>,
    ) -> Result<BoxedStream, EngineError> {
        self.0.dial_tcp(target, None).await
    }
}

/// Outbound wrapper that runs plaintext HTTP through the engine.
pub struct PlainHttpOutbound {
    rules: Arc<HttpRules>,
    inner: Arc<dyn Outbound>,
    host_hint: Option<String>,
    conn_id: Option<u64>,
}

impl PlainHttpOutbound {
    #[must_use]
    pub fn new(rules: Arc<HttpRules>, inner: Arc<dyn Outbound>, host_hint: Option<String>) -> Self {
        Self {
            rules,
            inner,
            host_hint,
            conn_id: None,
        }
    }

    /// Writes request records under `conn_id` (the decision-log id).
    #[must_use]
    pub fn traced(mut self, conn_id: Option<u64>) -> Self {
        self.conn_id = conn_id;
        self
    }
}

#[async_trait]
impl Outbound for PlainHttpOutbound {
    fn id(&self) -> &str {
        self.inner.id()
    }
    fn detour_id(&self) -> Option<&str> {
        self.inner.detour_id()
    }
    fn server_addr(&self) -> Option<TargetAddr> {
        self.inner.server_addr()
    }
    fn is_smart_group(&self) -> bool {
        self.inner.is_smart_group()
    }
    fn smart_trace(&self) -> Option<crate::smart::measure::SmartTrace> {
        self.inner.smart_trace()
    }
    fn route_detail(&self) -> Option<(Vec<String>, Option<u32>)> {
        self.inner.route_detail()
    }
    fn resolve_trace(&self) -> Option<(aether_ipc::IpcResolveTrace, bool)> {
        self.inner.resolve_trace()
    }

    async fn dial_tcp(
        &self,
        target: &TargetAddr,
        via: Option<BoxedStream>,
    ) -> Result<BoxedStream, EngineError> {
        let upstream = self.inner.dial_tcp(target, via).await?;
        let (caller_end, our_end) = tokio::io::duplex(limits::MITM_PIPE_BUFFER);
        let cfg = EngineConfig {
            rules: RuleChain(vec![Arc::clone(&self.rules)]),
            mode: Mode::Origin {
                tls: false,
                host: self.host_hint.clone(),
                target: target.clone(),
            },
            skip_verify: false,
            conn_id: self.conn_id,
        };
        let dialer: Arc<dyn HttpDialer> = Arc::new(InnerDialer(Arc::clone(&self.inner)));
        tokio::spawn(async move {
            serve(our_end, Vec::new(), cfg, dialer, Some(upstream)).await;
        });
        Ok(Box::new(caller_end))
    }

    async fn dial_udp(
        &self,
        target: &TargetAddr,
    ) -> Result<Box<dyn UdpOutboundSocket>, EngineError> {
        self.inner.dial_udp(target).await
    }
}
