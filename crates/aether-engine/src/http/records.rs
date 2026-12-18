//! Request records for IPC `GetHttpRecords` and the MITM part of
//! `GetMitmStatus` / `ClearMitmBypass` (IPC v1.5, M4.15 T6).
//!
//! A bounded, process-wide ring of [`IpcHttpRecord`]: metadata only (method,
//! redacted URL, status, rule labels), never a body, a cookie or an
//! authorization header. Nothing is allocated until the first record, so a
//! tunnel without HTTP rules pays nothing (IPC_PROTOCOL §4.1).

use std::collections::VecDeque;
use std::sync::{Mutex, OnceLock};

use aether_ipc::{IpcHttpRecord, IpcMitmBypass, IpcMitmStatus, IpcRequest, IpcResponse};

use crate::limits;
use crate::mitm::MitmRuntime;

/// Bounded log of requests through the HTTP engine.
#[derive(Debug)]
pub struct HttpRecordLog {
    cap: usize,
    inner: Mutex<VecDeque<IpcHttpRecord>>,
}

impl HttpRecordLog {
    #[must_use]
    pub fn with_capacity(cap: usize) -> Self {
        Self {
            cap: cap.max(1),
            // Grows on first use: no allocation without HTTP traffic.
            inner: Mutex::new(VecDeque::new()),
        }
    }

    /// The log the engine writes and the IPC handler reads.
    pub fn global() -> &'static HttpRecordLog {
        static LOG: OnceLock<HttpRecordLog> = OnceLock::new();
        LOG.get_or_init(|| HttpRecordLog::with_capacity(limits::HTTP_RECORD_CAPACITY))
    }

    /// Adds a record, dropping the oldest when full. URL and labels are cut
    /// to their limits here, so every writer gets the same bounds.
    pub fn push(&self, mut rec: IpcHttpRecord) {
        rec.url = redact_url(&rec.url);
        rec.rewrites.truncate(limits::HTTP_RECORD_REWRITES_MAX);
        rec.scripts.truncate(limits::HTTP_RECORD_SCRIPTS_MAX);
        let Ok(mut guard) = self.inner.lock() else {
            return;
        };
        while guard.len() >= self.cap {
            let _ = guard.pop_front();
        }
        guard.push_back(rec);
    }

    /// Up to `min(limit, capacity)` most recent records, oldest first, and
    /// no more than fit in `limits::HTTP_RECORD_RESPONSE_BYTES_MAX` encoded.
    #[must_use]
    pub fn recent(&self, limit: u16) -> Vec<IpcHttpRecord> {
        let max_items = usize::from(limit).min(self.cap);
        let Ok(guard) = self.inner.lock() else {
            return Vec::new();
        };
        let mut picked: Vec<IpcHttpRecord> = Vec::with_capacity(max_items.min(guard.len()));
        let mut bytes = 0usize;
        for rec in guard.iter().rev().take(max_items) {
            let size = encoded_size(rec);
            if bytes.saturating_add(size) > limits::HTTP_RECORD_RESPONSE_BYTES_MAX {
                break;
            }
            bytes = bytes.saturating_add(size);
            picked.push(rec.clone());
        }
        picked.reverse();
        picked
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.inner.lock().map_or(0, |g| g.len())
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Drops every record.
    pub fn clear(&self) {
        if let Ok(mut guard) = self.inner.lock() {
            guard.clear();
        }
    }
}

/// Query keys whose values are credentials (matched as substrings of the
/// lower-cased key).
const SECRET_QUERY_KEYS: &[&str] = &[
    "token",
    "auth",
    "key",
    "secret",
    "pass",
    "pwd",
    "sig",
    "session",
    "sid",
    "cookie",
    "ticket",
    "credential",
    "code",
];

/// Postcard size of one record; one that cannot be encoded counts as
/// endless and is never sent.
fn encoded_size(rec: &IpcHttpRecord) -> usize {
    postcard::serialize_with_flavor::<_, postcard::ser_flavors::Size, usize>(
        rec,
        postcard::ser_flavors::Size::default(),
    )
    .unwrap_or(usize::MAX)
}

/// The URL as a record keeps it: user-info dropped, credential-looking query
/// values replaced by `***`, cut to [`limits::HTTP_RECORD_URL_MAX`] bytes.
#[must_use]
pub fn redact_url(url: &str) -> String {
    // User-info: `scheme://user:pass@host/...`.
    let mut out = String::with_capacity(url.len().min(limits::HTTP_RECORD_URL_MAX + 8));
    let (scheme, rest) = match url.find("://") {
        Some(i) => url.split_at(i + 3),
        None => ("", url),
    };
    out.push_str(scheme);
    let auth_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let (authority, tail) = rest.split_at(auth_end);
    out.push_str(authority.rsplit_once('@').map_or(authority, |(_, h)| h));

    let (path_query, fragment) = match tail.find('#') {
        Some(i) => tail.split_at(i),
        None => (tail, ""),
    };
    match path_query.split_once('?') {
        Some((path, query)) => {
            out.push_str(path);
            out.push('?');
            let mut first = true;
            for pair in query.split('&') {
                if !first {
                    out.push('&');
                }
                first = false;
                match pair.split_once('=') {
                    Some((k, v)) => {
                        let lower = k.to_ascii_lowercase();
                        out.push_str(k);
                        out.push('=');
                        if !v.is_empty() && SECRET_QUERY_KEYS.iter().any(|s| lower.contains(s)) {
                            out.push_str("***");
                        } else {
                            out.push_str(v);
                        }
                    }
                    None => out.push_str(pair),
                }
            }
        }
        None => out.push_str(path_query),
    }
    // A fragment can carry tokens too (OAuth implicit flow): keep only `#`.
    if !fragment.is_empty() {
        out.push('#');
    }
    cut(out, limits::HTTP_RECORD_URL_MAX)
}

fn cut(mut s: String, max: usize) -> String {
    if s.len() <= max {
        return s;
    }
    let mut end = max.saturating_sub('…'.len_utf8());
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    s.truncate(end);
    s.push('…');
    s
}

/// Current MITM state for `GetMitmStatus`. `active_hosts` is the number of
/// host entries in the generation now in use (0 when MITM is off there).
#[must_use]
pub fn mitm_status(rt: &MitmRuntime, active_hosts: u32) -> IpcMitmStatus {
    IpcMitmStatus {
        ca_loaded: rt.ca_loaded(),
        active_hosts,
        bypass: rt
            .bypass_entries()
            .into_iter()
            .map(|e| IpcMitmBypass {
                host: e.host,
                until_ms: e.until_ms,
                reason: e.reason,
            })
            .collect(),
        leaf_cache_len: u32::try_from(rt.leaf_cache_len()).unwrap_or(u32::MAX),
    }
}

/// Answers the v1.5 HTTP / MITM requests; `None` for any other request.
/// `active_hosts` is only read for `GetMitmStatus`.
#[must_use]
pub fn handle_ipc(req: &IpcRequest, active_hosts: impl FnOnce() -> u32) -> Option<IpcResponse> {
    match req {
        IpcRequest::GetHttpRecords { limit } => Some(IpcResponse::HttpRecords {
            records: HttpRecordLog::global().recent(*limit),
        }),
        IpcRequest::GetMitmStatus => Some(IpcResponse::MitmStatus {
            status: mitm_status(&MitmRuntime::global(), active_hosts()),
        }),
        IpcRequest::ClearMitmBypass { host } => {
            MitmRuntime::global().clear_bypass(host.as_deref());
            Some(IpcResponse::Ack)
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]
    use super::*;

    fn rec(n: u64) -> IpcHttpRecord {
        IpcHttpRecord {
            conn_id: n,
            started_at_ms: n,
            method: "GET".into(),
            url: format!("http://h/{n}"),
            status: Some(200),
            rewrites: vec![],
            scripts: vec![],
            decrypted: false,
        }
    }

    #[test]
    fn ring_drops_the_oldest_and_returns_oldest_first() {
        let log = HttpRecordLog::with_capacity(3);
        assert!(log.is_empty());
        for n in 1..=5 {
            log.push(rec(n));
        }
        let ids: Vec<u64> = log.recent(10).iter().map(|r| r.conn_id).collect();
        assert_eq!(ids, vec![3, 4, 5]);
        let ids: Vec<u64> = log.recent(2).iter().map(|r| r.conn_id).collect();
        assert_eq!(ids, vec![4, 5]);
        log.clear();
        assert!(log.is_empty());
    }

    #[test]
    fn urls_lose_credentials_and_are_cut() {
        assert_eq!(
            redact_url("https://u:p@a.example.com/x?id=1&access_token=abc&Sig=z&q=#frag"),
            "https://a.example.com/x?id=1&access_token=***&Sig=***&q=#"
        );
        assert_eq!(redact_url("http://h/p?flag"), "http://h/p?flag");
        let long = format!("http://h/{}", "é".repeat(600));
        let r = redact_url(&long);
        assert!(r.len() <= limits::HTTP_RECORD_URL_MAX);
        assert!(r.ends_with('…'));
    }

    #[test]
    fn labels_are_capped() {
        let log = HttpRecordLog::with_capacity(2);
        let mut r = rec(1);
        r.rewrites = (0..40).map(|i| i.to_string()).collect();
        log.push(r);
        assert_eq!(
            log.recent(1).first().unwrap().rewrites.len(),
            limits::HTTP_RECORD_REWRITES_MAX
        );
    }
}
