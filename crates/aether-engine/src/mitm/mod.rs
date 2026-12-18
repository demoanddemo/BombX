//! HTTPS MITM in the data plane (ADR-0022, M4.15 T4).
//!
//! Placement: after routing. A connection the rules sent to an outbound is
//! decrypted only when every one of these holds:
//! - the generation's MITM switch is on and the host (SNI, else the Fake-IP
//!   domain) is in its list and not excluded;
//! - the CA is loaded (the facade reads it from the Keychain);
//! - the host is not temporarily bypassed (certificate pinning, Q41);
//! - memory pressure is not `Critical`;
//! - the client accepts HTTP/1.1 (h2-only clients pass through, Q40).
//!
//! Decrypted requests go through the HTTP/1.1 engine ([`crate::http`]).
//!
//! Everything else keeps the existing path. QUIC: the TUN pump drops every
//! UDP/443 datagram already, so clients of listed hosts fall back to TCP
//! (ADR-0022 §2) without a per-host check here.

pub mod clienthello;
pub mod hosts;
mod leaf;
mod session;

use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicU8, Ordering};
use std::sync::{Arc, Mutex, OnceLock, RwLock};
use std::time::{SystemTime, UNIX_EPOCH};

use aether_ipc::PressureLevel;

pub use hosts::{HostMatch, MitmPolicy};
pub use session::MitmOutbound;

use crate::generation::{GenerationStore, LoadedGeneration};
use crate::http::HttpRules;
use crate::http::plain::PlainHttpOutbound;
use crate::outbound::Outbound;
use crate::{EngineError, limits};

/// Why a connection was or was not decrypted (decision record, IPC v1.5 T6).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MitmReason {
    Decrypted,
    NotListed,
    Excluded,
    NoCa,
    Bypassed,
    H2Only,
    MemoryPressure,
    /// Not a TLS ClientHello, or no host name to issue a certificate for.
    NotTls,
}

impl MitmReason {
    /// The decision-record reason; `None` for [`Self::NotTls`], which is not
    /// recorded (there is no host to show).
    #[must_use]
    pub fn to_ipc(self) -> Option<aether_ipc::IpcMitmReason> {
        use aether_ipc::IpcMitmReason as R;
        Some(match self {
            Self::Decrypted => R::Decrypted,
            Self::NotListed => R::NotListed,
            Self::Excluded => R::Excluded,
            Self::NoCa => R::NoCa,
            Self::Bypassed => R::Bypassed,
            Self::H2Only => R::H2Only,
            Self::MemoryPressure => R::MemoryPressure,
            Self::NotTls => return None,
        })
    }
}

/// Writes the MITM part of the decision record of `conn_id` (IPC v1.5).
pub(crate) fn record_trace(conn_id: Option<u64>, reason: aether_ipc::IpcMitmReason, host: &str) {
    let Some(conn_id) = conn_id else {
        return;
    };
    crate::trace::DecisionLog::global().set_mitm(
        conn_id,
        aether_ipc::IpcMitmTrace {
            decrypted: reason == aether_ipc::IpcMitmReason::Decrypted,
            reason,
            host: host.to_string(),
        },
    );
}

/// A host the client refused our certificate for (Q41).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MitmBypassEntry {
    pub host: String,
    pub until_ms: u64,
    pub reason: String,
}

#[derive(Default)]
struct HostState {
    bypass: HashMap<String, MitmBypassEntry>,
    /// Refusals per host: count and time of the first one.
    rejects: HashMap<String, (u8, u64)>,
    /// Hosts already logged as h2-only this run.
    h2_logged: HashSet<String>,
}

/// MITM state of one tunnel run: the CA, the leaf cache, bypasses.
pub struct MitmRuntime {
    issuer: RwLock<Option<Arc<leaf::LeafIssuer>>>,
    pressure: AtomicU8,
    hosts: Mutex<HostState>,
    policy_cache: Mutex<Option<(u64, Option<Arc<MitmPolicy>>)>>,
}

impl std::fmt::Debug for MitmRuntime {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MitmRuntime")
            .field("ca_loaded", &self.ca_loaded())
            .finish_non_exhaustive()
    }
}

impl Default for MitmRuntime {
    fn default() -> Self {
        Self::new()
    }
}

pub(crate) fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}

const PRESSURE_NORMAL: u8 = 0;
const PRESSURE_WARNING: u8 = 1;
const PRESSURE_CRITICAL: u8 = 2;

impl MitmRuntime {
    #[must_use]
    pub fn new() -> Self {
        Self {
            issuer: RwLock::new(None),
            pressure: AtomicU8::new(PRESSURE_NORMAL),
            hosts: Mutex::new(HostState::default()),
            policy_cache: Mutex::new(None),
        }
    }

    /// The tunnel's instance (TUN pump and local inbound).
    pub fn global() -> Arc<Self> {
        static GLOBAL: OnceLock<Arc<MitmRuntime>> = OnceLock::new();
        Arc::clone(GLOBAL.get_or_init(|| Arc::new(Self::new())))
    }

    /// Loads the CA read from the Keychain. The key bytes are parsed into a
    /// signer and not kept; the caller should drop its copy.
    pub fn set_ca(&self, cert_der: &[u8], key_pkcs8: &[u8]) -> Result<(), EngineError> {
        let issuer = leaf::LeafIssuer::new(cert_der, key_pkcs8)?;
        if let Ok(mut slot) = self.issuer.write() {
            *slot = Some(Arc::new(issuer));
        }
        Ok(())
    }

    /// Forgets the CA: new connections are no longer decrypted.
    pub fn clear_ca(&self) {
        if let Ok(mut slot) = self.issuer.write() {
            *slot = None;
        }
    }

    #[must_use]
    pub fn ca_loaded(&self) -> bool {
        self.issuer.read().is_ok_and(|s| s.is_some())
    }

    fn issuer(&self) -> Option<Arc<leaf::LeafIssuer>> {
        self.issuer.read().ok().and_then(|s| s.clone())
    }

    /// `Warning` / `Critical` empty the leaf cache; `Critical` also stops
    /// decrypting new connections (ADR-0010, Q36).
    pub fn set_pressure(&self, level: PressureLevel) {
        let v = match level {
            PressureLevel::Normal => PRESSURE_NORMAL,
            PressureLevel::Warning => PRESSURE_WARNING,
            PressureLevel::Critical => PRESSURE_CRITICAL,
        };
        self.pressure.store(v, Ordering::Relaxed);
        if v != PRESSURE_NORMAL
            && let Some(issuer) = self.issuer()
        {
            issuer.clear_cache();
        }
    }

    /// The compiled MITM settings of `loaded`, `None` when MITM is off there.
    #[must_use]
    pub fn policy_for(&self, loaded: &LoadedGeneration) -> Option<Arc<MitmPolicy>> {
        if let Ok(cache) = self.policy_cache.lock()
            && let Some((generation, policy)) = cache.as_ref()
            && *generation == loaded.generation
        {
            return policy.clone();
        }
        let policy = loaded
            .profile
            .http
            .as_ref()
            .map(|h| MitmPolicy::from_config(&h.mitm))
            .filter(|p| p.enabled)
            .map(Arc::new);
        if let Ok(mut cache) = self.policy_cache.lock() {
            *cache = Some((loaded.generation, policy.clone()));
        }
        policy
    }

    /// The verdict for `host:port` before the client's ALPN is known.
    #[must_use]
    pub fn decide(&self, policy: &MitmPolicy, host: &str, port: u16) -> MitmReason {
        match policy.lookup(host, port) {
            HostMatch::NotListed => return MitmReason::NotListed,
            HostMatch::Excluded => return MitmReason::Excluded,
            HostMatch::Included => {}
        }
        if !self.ca_loaded() {
            return MitmReason::NoCa;
        }
        if self.is_bypassed(host) {
            return MitmReason::Bypassed;
        }
        if self.pressure.load(Ordering::Relaxed) >= PRESSURE_CRITICAL {
            return MitmReason::MemoryPressure;
        }
        MitmReason::Decrypted
    }

    /// `Critical` memory pressure: no new decryption, no body buffering.
    #[must_use]
    pub fn pressure_critical(&self) -> bool {
        self.pressure.load(Ordering::Relaxed) >= PRESSURE_CRITICAL
    }

    /// `Warning` memory pressure or worse: no script runs (plan §2.4).
    #[must_use]
    pub fn pressure_warning(&self) -> bool {
        self.pressure.load(Ordering::Relaxed) >= PRESSURE_WARNING
    }

    /// Wraps the routed outbound when this connection may be decrypted.
    /// `host` is the Fake-IP / CONNECT / SOCKS domain; `None` for a bare IP,
    /// whose SNI is then looked at. Returns `inner` unchanged otherwise, so
    /// connections that cannot be decrypted keep the direct relay.
    pub fn wrap(
        self: &Arc<Self>,
        policy: Option<Arc<MitmPolicy>>,
        inner: Arc<dyn Outbound>,
        host: Option<&str>,
        port: u16,
    ) -> Arc<dyn Outbound> {
        self.wrap_with(policy, None, inner, host, port)
    }

    /// [`Self::wrap`] with the HTTP rules decrypted requests go through.
    /// Port 80 is handed to the plaintext HTTP engine when there are rules
    /// or MITM is on (ADR-0022 §1, amended 2026-12-18).
    pub fn wrap_with(
        self: &Arc<Self>,
        policy: Option<Arc<MitmPolicy>>,
        rules: Option<Arc<HttpRules>>,
        inner: Arc<dyn Outbound>,
        host: Option<&str>,
        port: u16,
    ) -> Arc<dyn Outbound> {
        self.wrap_inner(policy, rules, inner, host, port, None)
    }

    /// [`Self::wrap_with`] that also writes the MITM part of the decision
    /// record of `conn_id` (IPC v1.5): here when the verdict is known from
    /// the host, otherwise in the session once the ClientHello is read.
    /// Only for destinations the HTTP configuration covers.
    pub fn wrap_with_trace(
        self: &Arc<Self>,
        policy: Option<Arc<MitmPolicy>>,
        rules: Option<Arc<HttpRules>>,
        inner: Arc<dyn Outbound>,
        host: Option<&str>,
        port: u16,
        conn_id: Option<u64>,
    ) -> Arc<dyn Outbound> {
        self.wrap_inner(policy, rules, inner, host, port, conn_id)
    }

    fn wrap_inner(
        self: &Arc<Self>,
        policy: Option<Arc<MitmPolicy>>,
        rules: Option<Arc<HttpRules>>,
        inner: Arc<dyn Outbound>,
        host: Option<&str>,
        port: u16,
        conn_id: Option<u64>,
    ) -> Arc<dyn Outbound> {
        use aether_ipc::IpcMitmReason as R;
        if port == 80 {
            // Plain HTTP enters the engine when there are rules to apply, or
            // when MITM is on so its requests show in the request list
            // (owner's phone check F2); otherwise the direct relay.
            let mitm_on = policy.as_ref().is_some_and(|p| p.enabled);
            let rules = match rules.filter(|r| !r.is_empty()) {
                Some(r) => r,
                None if mitm_on => Arc::new(HttpRules::default()),
                None => return inner,
            };
            let shown = host.unwrap_or_default();
            if self.pressure_critical() {
                record_trace(conn_id, R::MemoryPressure, shown);
                return inner;
            }
            record_trace(conn_id, R::PlainHttp, shown);
            return Arc::new(
                PlainHttpOutbound::new(rules, inner, host.map(str::to_string)).traced(conn_id),
            );
        }
        let Some(policy) = policy.filter(|p| p.enabled) else {
            return inner;
        };
        if let Some(h) = host {
            let reason = self.decide(&policy, h, port);
            if reason != MitmReason::Decrypted {
                // Ports the list does not cover are not HTTP traffic we
                // would ever decrypt: no MITM segment for them.
                if policy.covers_port(port)
                    && let Some(r) = reason.to_ipc()
                {
                    record_trace(conn_id, r, h);
                }
                return inner;
            }
        } else if !policy.covers_port(port)
            || !self.ca_loaded()
            || self.pressure.load(Ordering::Relaxed) >= PRESSURE_CRITICAL
        {
            // No host to show yet; the SNI is never read on this path.
            return inner;
        }
        Arc::new(
            MitmOutbound::new(
                Arc::clone(self),
                policy,
                rules.unwrap_or_default(),
                inner,
                host.map(str::to_string),
                port,
            )
            .traced(conn_id),
        )
    }

    /// [`Self::wrap_with`] with the policy and rules of the generation now in use.
    pub fn wrap_current(
        self: &Arc<Self>,
        generations: &GenerationStore,
        inner: Arc<dyn Outbound>,
        host: Option<&str>,
        port: u16,
    ) -> Arc<dyn Outbound> {
        let loaded = generations.current();
        let policy = loaded.as_ref().and_then(|g| self.policy_for(g));
        let rules = loaded.as_ref().and_then(crate::http::rules_for);
        self.wrap_with(policy, rules, inner, host, port)
    }

    /// [`Self::wrap_current`] that also writes the decision record of
    /// `conn_id`; see [`Self::wrap_with_trace`].
    pub fn wrap_current_traced(
        self: &Arc<Self>,
        generations: &GenerationStore,
        inner: Arc<dyn Outbound>,
        host: Option<&str>,
        port: u16,
        conn_id: Option<u64>,
    ) -> Arc<dyn Outbound> {
        let loaded = generations.current();
        let policy = loaded.as_ref().and_then(|g| self.policy_for(g));
        let rules = loaded.as_ref().and_then(crate::http::rules_for);
        self.wrap_inner(policy, rules, inner, host, port, conn_id)
    }

    /// Host entries of the MITM list now in use (0 when MITM is off).
    #[must_use]
    pub fn active_host_count(&self, generations: &GenerationStore) -> u32 {
        generations
            .current()
            .as_ref()
            .and_then(|g| self.policy_for(g))
            .map_or(0, |p| u32::try_from(p.host_count()).unwrap_or(u32::MAX))
    }

    /// Leaf certificates in the cache now.
    #[must_use]
    pub fn leaf_cache_len(&self) -> usize {
        self.issuer().map_or(0, |i| i.cached())
    }

    fn is_bypassed(&self, host: &str) -> bool {
        let host = host.to_ascii_lowercase();
        let host = host.as_str();
        let now = now_ms();
        let Ok(mut st) = self.hosts.lock() else {
            return false;
        };
        match st.bypass.get(host) {
            Some(e) if e.until_ms > now => true,
            Some(_) => {
                st.bypass.remove(host);
                false
            }
            None => false,
        }
    }

    /// The client refused our certificate (alert during the handshake, or
    /// closed right after it without sending anything). The second refusal
    /// within [`limits::MITM_PIN_WINDOW_SECS`] bypasses the host for
    /// [`limits::MITM_BYPASS_SECS`] (Q41).
    pub(crate) fn note_client_reject(&self, host: &str) {
        let host = host.to_ascii_lowercase();
        let host = host.as_str();
        let now = now_ms();
        let Ok(mut st) = self.hosts.lock() else {
            return;
        };
        let window = limits::MITM_PIN_WINDOW_SECS * 1000;
        let entry = st.rejects.entry(host.to_string()).or_insert((0, now));
        if now.saturating_sub(entry.1) > window {
            *entry = (0, now);
        }
        entry.0 = entry.0.saturating_add(1);
        if entry.0 < limits::MITM_PIN_REJECTS {
            if st.rejects.len() > limits::MITM_MAX_TRACKED_HOSTS {
                st.rejects
                    .retain(|_, (_, first)| now.saturating_sub(*first) <= window);
            }
            return;
        }
        st.rejects.remove(host);
        st.bypass.retain(|_, e| e.until_ms > now);
        if st.bypass.len() >= limits::MITM_MAX_TRACKED_HOSTS {
            return;
        }
        st.bypass.insert(
            host.to_string(),
            MitmBypassEntry {
                host: host.to_string(),
                until_ms: now + limits::MITM_BYPASS_SECS * 1000,
                reason: "客户端不接受解密证书（可能做了证书固定）".to_string(),
            },
        );
        drop(st);
        crate::logfile::event(
            crate::logfile::Level::Warn,
            &format!("MITM：{host} 连续拒绝解密证书，暂停解密 1 小时"),
        );
    }

    /// A decrypted connection carried data: forget earlier refusals.
    pub(crate) fn note_client_accepted(&self, host: &str) {
        if let Ok(mut st) = self.hosts.lock() {
            st.rejects.remove(&host.to_ascii_lowercase());
        }
    }

    /// Logs the first h2-only connection to a listed host (Q40).
    pub(crate) fn note_h2_only(&self, host: &str) {
        let first = self.hosts.lock().is_ok_and(|mut st| {
            st.h2_logged.len() < limits::MITM_MAX_TRACKED_HOSTS
                && st.h2_logged.insert(host.to_string())
        });
        if first {
            crate::logfile::event(
                crate::logfile::Level::Info,
                &format!("MITM：{host} 只接受 HTTP/2，未解密、直接转发"),
            );
        }
    }

    /// Hosts currently bypassed, soonest expiry first.
    #[must_use]
    pub fn bypass_entries(&self) -> Vec<MitmBypassEntry> {
        let now = now_ms();
        let mut out: Vec<_> = self
            .hosts
            .lock()
            .map(|st| {
                st.bypass
                    .values()
                    .filter(|e| e.until_ms > now)
                    .cloned()
                    .collect()
            })
            .unwrap_or_default();
        out.sort_by(|a, b| a.until_ms.cmp(&b.until_ms).then(a.host.cmp(&b.host)));
        out
    }

    /// Ends one host's bypass, or all of them with `None`.
    pub fn clear_bypass(&self, host: Option<&str>) {
        if let Ok(mut st) = self.hosts.lock() {
            match host {
                Some(h) => {
                    st.bypass.remove(&h.to_ascii_lowercase());
                }
                None => st.bypass.clear(),
            }
        }
    }

    #[cfg(test)]
    fn cached_leaves(&self) -> usize {
        self.issuer().map_or(0, |i| i.cached())
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]

    use super::*;
    use aether_runtime::HttpMitmConfig;

    fn test_ca() -> (Vec<u8>, Vec<u8>) {
        let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let mut params = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
        params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        params.key_usages = vec![
            rcgen::KeyUsagePurpose::KeyCertSign,
            rcgen::KeyUsagePurpose::DigitalSignature,
        ];
        let cert = params.self_signed(&key).unwrap();
        (cert.der().to_vec(), key.serialize_der())
    }

    fn policy() -> MitmPolicy {
        MitmPolicy::from_config(&HttpMitmConfig {
            enabled: true,
            hostnames: vec!["*.example.com".into(), "-no.example.com".into()],
            skip_server_cert_verify: false,
        })
    }

    #[test]
    fn verdicts_follow_list_ca_bypass_and_pressure() {
        let rt = MitmRuntime::new();
        let p = policy();
        assert_eq!(rt.decide(&p, "a.example.com", 443), MitmReason::NoCa);
        let (cert, key) = test_ca();
        rt.set_ca(&cert, &key).unwrap();
        assert_eq!(rt.decide(&p, "a.example.com", 443), MitmReason::Decrypted);
        assert_eq!(rt.decide(&p, "no.example.com", 443), MitmReason::Excluded);
        assert_eq!(rt.decide(&p, "other.org", 443), MitmReason::NotListed);

        rt.note_client_reject("a.example.com");
        assert_eq!(rt.decide(&p, "a.example.com", 443), MitmReason::Decrypted);
        rt.note_client_reject("a.example.com");
        assert_eq!(rt.decide(&p, "a.example.com", 443), MitmReason::Bypassed);
        let list = rt.bypass_entries();
        assert_eq!(list.len(), 1);
        assert!(list[0].until_ms > now_ms() + 3_500_000);
        rt.clear_bypass(Some("A.example.com"));
        assert_eq!(rt.decide(&p, "a.example.com", 443), MitmReason::Decrypted);

        rt.note_client_reject("b.example.com");
        rt.note_client_accepted("b.example.com");
        rt.note_client_reject("b.example.com");
        assert_eq!(rt.decide(&p, "b.example.com", 443), MitmReason::Decrypted);

        rt.set_pressure(PressureLevel::Critical);
        assert_eq!(
            rt.decide(&p, "a.example.com", 443),
            MitmReason::MemoryPressure
        );
        rt.set_pressure(PressureLevel::Normal);
        rt.clear_ca();
        assert_eq!(rt.decide(&p, "a.example.com", 443), MitmReason::NoCa);
    }

    #[test]
    fn leaf_cache_is_bounded_and_cleared_under_pressure() {
        let rt = MitmRuntime::new();
        let (cert, key) = test_ca();
        rt.set_ca(&cert, &key).unwrap();
        let issuer = rt.issuer().unwrap();
        for i in 0..(limits::MITM_LEAF_CACHE + 10) {
            issuer.certified_key(&format!("h{i}.example.com")).unwrap();
        }
        assert_eq!(rt.cached_leaves(), limits::MITM_LEAF_CACHE);
        rt.set_pressure(PressureLevel::Warning);
        assert_eq!(rt.cached_leaves(), 0);
    }

    #[test]
    fn bad_ca_material_is_refused() {
        let rt = MitmRuntime::new();
        let (cert, _) = test_ca();
        let (_, other_key) = test_ca();
        assert!(rt.set_ca(&cert, b"not a key").is_err());
        assert!(rt.set_ca(b"not a cert", &other_key).is_err());
        assert!(rt.set_ca(&cert, &other_key).is_err());
        assert!(!rt.ca_loaded());
    }
}
