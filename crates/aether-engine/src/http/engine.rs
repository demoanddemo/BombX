//! The per-connection request loop.

use std::io::Read as _;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use aether_ipc::{IpcHttpRecord, IpcScriptExec};
use aether_runtime::{HttpPhase, HttpRejectKind};
use aether_script::{ScriptAction, ScriptKind, ScriptRequest, ScriptResponse, SyntheticResponse};
use async_trait::async_trait;
use regex_lite::Regex;
use rustls::pki_types::ServerName;
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt};
use tokio::sync::Semaphore;
use tokio_rustls::TlsConnector;

use super::message::{
    BodyReader, BodyWriter, Conn, Framing, Headers, RequestHead, ResponseHead, copy_body,
    read_body_limited,
};
use super::{CompiledScript, MapBody, RuleAction, RuleChain, upstream_tls_config};
use crate::outbound::{BoxedStream, TargetAddr};
use crate::scripting::{self, Outcome, ScriptRuntime};
use crate::{EngineError, limits};

/// Opens upstream connections for the engine (plain TCP; the engine adds
/// TLS itself where the URL is `https`).
#[async_trait]
pub trait HttpDialer: Send + Sync {
    async fn dial(
        &self,
        target: &TargetAddr,
        user_agent: Option<&str>,
    ) -> Result<BoxedStream, EngineError>;
}

/// Where requests come from.
#[derive(Debug, Clone)]
pub enum Mode {
    /// A client talking to a forward proxy: absolute-form targets, each
    /// request may go to another host.
    Proxy,
    /// A client talking to the origin itself (decrypted HTTPS, TUN port 80).
    Origin {
        tls: bool,
        /// SNI / Fake-IP domain, used when a request has no `Host`.
        host: Option<String>,
        /// Where the connection was going.
        target: TargetAddr,
    },
}

/// Settings of one engine session.
#[derive(Debug, Clone)]
pub struct EngineConfig {
    pub rules: RuleChain,
    pub mode: Mode,
    /// `skip-server-cert-verify` for TLS the engine opens itself.
    pub skip_verify: bool,
    /// Decision-log id the request records carry (IPC v1.5); `None` = a
    /// fresh id is taken on the first record (local proxy).
    pub conn_id: Option<u64>,
}

/// What happened on a session.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SessionStats {
    /// The client sent at least one byte.
    pub client_spoke: bool,
    /// HTTP requests read.
    pub requests: u64,
    /// The bytes were not HTTP and were relayed unchanged.
    pub raw: bool,
}

/// `(target, tls)` of an upstream connection.
type UpKey = (TargetAddr, bool);

struct Upstream {
    key: UpKey,
    conn: Conn<BoxedStream>,
}

static BODY_PERMITS: Semaphore = Semaphore::const_new(limits::HTTP_BODY_BUFFERS);

fn body_buffering_allowed() -> bool {
    !crate::mitm::MitmRuntime::global().pressure_critical()
}

/// Serves HTTP/1.1 on `client` until either side closes. `prefix` holds
/// bytes already read from `client`; `initial` is an open upstream for the
/// [`Mode::Origin`] target (already TLS when `tls`).
pub async fn serve<C>(
    client: C,
    prefix: Vec<u8>,
    cfg: EngineConfig,
    dialer: Arc<dyn HttpDialer>,
    initial: Option<BoxedStream>,
) -> SessionStats
where
    C: AsyncRead + AsyncWrite + Unpin + Send,
{
    let mut stats = SessionStats {
        client_spoke: !prefix.is_empty(),
        ..SessionStats::default()
    };
    let mut session = Session {
        cfg,
        dialer,
        client: Conn::new(client, prefix),
        up: None,
        rec: None,
    };
    if let (Mode::Origin { tls, target, .. }, Some(stream)) = (&session.cfg.mode, initial) {
        session.up = Some(Upstream {
            key: (target.clone(), *tls),
            conn: Conn::new(stream, Vec::new()),
        });
    }
    let _ = session.run(&mut stats).await;
    stats
}

struct Session<C> {
    cfg: EngineConfig,
    dialer: Arc<dyn HttpDialer>,
    client: Conn<C>,
    up: Option<Upstream>,
    /// The request being handled, for `GetHttpRecords`; `None` between
    /// requests.
    rec: Option<IpcHttpRecord>,
}

/// One request after URL and header rules.
struct Prepared {
    head: RequestHead,
    url: String,
    key: UpKey,
    framing: Framing,
    keep_alive: bool,
}

enum Next {
    Continue,
    Close,
}

impl<C: AsyncRead + AsyncWrite + Unpin + Send> Session<C> {
    async fn run(&mut self, stats: &mut SessionStats) -> std::io::Result<()> {
        let idle = Duration::from_secs(limits::HTTP_IDLE_TIMEOUT_SECS);
        match tokio::time::timeout(idle, self.client.looks_like_http()).await {
            Ok(Ok(Some(true))) => stats.client_spoke = true,
            Ok(Ok(Some(false))) => {
                stats.client_spoke = true;
                stats.raw = true;
                return self.relay_raw().await;
            }
            _ => return Ok(()),
        }
        loop {
            let head = match tokio::time::timeout(idle, self.client.read_head()).await {
                Ok(Ok(Some(h))) => h,
                _ => return Ok(()),
            };
            stats.requests += 1;
            let Some(req) = RequestHead::parse(&head) else {
                return self.local(400, "Bad Request", &[], b"", false).await;
            };
            match self.handle(req).await? {
                Next::Continue => {}
                Next::Close => return Ok(()),
            }
        }
    }

    /// Not HTTP: hand the bytes to the origin unchanged.
    async fn relay_raw(&mut self) -> std::io::Result<()> {
        let key = match &self.cfg.mode {
            Mode::Origin { tls, target, .. } => (target.clone(), *tls),
            Mode::Proxy => return Ok(()),
        };
        let host = self.origin_host();
        if self.connect(&key, &host, None).await.is_err() {
            return Ok(());
        }
        let Some(up) = self.up.as_mut() else {
            return Ok(());
        };
        let pending = self.client.take_buffered();
        up.conn.io.write_all(&pending).await?;
        let back = up.conn.take_buffered();
        self.client.io.write_all(&back).await?;
        tokio::io::copy_bidirectional(&mut self.client.io, &mut up.conn.io).await?;
        Ok(())
    }

    fn origin_host(&self) -> String {
        match &self.cfg.mode {
            Mode::Origin { host, target, .. } => host.clone().unwrap_or_else(|| match target {
                TargetAddr::Domain(d, _) => d.clone(),
                TargetAddr::Ip(sa) => sa.ip().to_string(),
            }),
            Mode::Proxy => String::new(),
        }
    }

    /// Writes a locally generated response.
    async fn local(
        &mut self,
        status: u16,
        reason: &str,
        headers: &[(String, String)],
        body: &[u8],
        keep_alive: bool,
    ) -> std::io::Result<()> {
        self.note_status(status);
        let mut h = Headers::default();
        for (k, v) in headers {
            if !k.eq_ignore_ascii_case("content-length")
                && !k.eq_ignore_ascii_case("transfer-encoding")
                && !k.eq_ignore_ascii_case("connection")
            {
                h.append(k, v);
            }
        }
        h.append("Content-Length", &body.len().to_string());
        if !keep_alive {
            h.append("Connection", "close");
        }
        let head = ResponseHead {
            minor: 1,
            status,
            reason: reason.to_string(),
            headers: h,
        };
        self.client.io.write_all(&head.to_bytes()).await?;
        self.client.io.write_all(body).await?;
        self.client.io.flush().await
    }

    /// Handles one request and records it (IPC v1.5).
    async fn handle(&mut self, req: RequestHead) -> std::io::Result<Next> {
        let next = self.handle_inner(req).await;
        self.finish_record();
        next
    }

    /// Starts the record of the request now being handled.
    /// Every request the engine handles is recorded, with or without rules
    /// (owner's phone check F2): decrypted HTTPS and plain HTTP alike.
    fn begin_record(&mut self, method: &str, url: &str) {
        let conn_id = *self
            .cfg
            .conn_id
            .get_or_insert_with(|| crate::trace::DecisionLog::global().next_conn_id());
        self.rec = Some(IpcHttpRecord {
            conn_id,
            started_at_ms: crate::mitm::now_ms(),
            method: method.to_string(),
            url: url.to_string(),
            status: None,
            rewrites: Vec::new(),
            scripts: Vec::new(),
            decrypted: matches!(self.cfg.mode, Mode::Origin { tls: true, .. }),
        });
    }

    fn note_rules<'a>(&mut self, sources: impl IntoIterator<Item = &'a str>) {
        if let Some(rec) = self.rec.as_mut() {
            rec.rewrites.extend(sources.into_iter().map(str::to_string));
        }
    }

    fn note_scripts(&mut self, execs: Vec<IpcScriptExec>) {
        if let Some(rec) = self.rec.as_mut() {
            rec.scripts.extend(execs);
        }
    }

    /// Runs the request scripts in order. `Some` when one answered the
    /// request itself; every failure leaves the request as it was.
    async fn request_scripts(
        &mut self,
        p: &mut Prepared,
        scripts: &[CompiledScript],
        has_body: bool,
        whole: &mut Option<Vec<u8>>,
        changed: &mut bool,
    ) -> Option<SyntheticResponse> {
        let runtime = ScriptRuntime::global();
        let mut execs = Vec::new();
        let mut answer = None;
        for script in scripts {
            let body = if !script.requires_body || !has_body {
                None
            } else {
                match whole.as_ref() {
                    Some(b) if b.len() <= script.max_size => Some(b.clone()),
                    _ => {
                        execs.push(scripting::skipped(
                            &script.source.name,
                            "request",
                            Outcome::SkippedBody,
                        ));
                        continue;
                    }
                }
            };
            let request = ScriptRequest {
                method: p.head.method.clone(),
                url: p.url.clone(),
                headers: p.head.headers.0.clone(),
                body,
            };
            let (mut exec, out) = runtime
                .run_http(&script.source, ScriptKind::Request, request, None)
                .await;
            match out.map(|o| o.action) {
                Some(ScriptAction::Request(change)) => {
                    if let Some(method) = change.method {
                        let method = method.trim().to_ascii_uppercase();
                        if is_method_token(&method) {
                            p.head.method = method;
                        }
                    }
                    if let Some(headers) = change.headers {
                        replace_headers(&mut p.head.headers, headers);
                    }
                    if let Some(url) = change.url
                        && url != p.url
                        && !self.retarget(p, &url)
                    {
                        exec.error =
                            Some("unusable url from script; kept the original".to_string());
                    }
                    if let Some(new) = change.body {
                        if whole.is_some() || !has_body {
                            *whole = Some(new);
                            *changed = true;
                        } else {
                            exec.error = Some("body not held; kept the original".to_string());
                        }
                    }
                    execs.push(exec);
                }
                Some(ScriptAction::Respond(r)) => {
                    execs.push(exec);
                    answer = Some(r);
                    break;
                }
                Some(ScriptAction::Response(r)) => {
                    // A response object from a request script answers it.
                    execs.push(exec);
                    answer = Some(SyntheticResponse {
                        status: r.status.unwrap_or(200),
                        headers: r.headers.unwrap_or_default(),
                        body: r.body.unwrap_or_default(),
                    });
                    break;
                }
                Some(ScriptAction::Pass) | None => execs.push(exec),
            }
        }
        self.note_scripts(execs);
        answer
    }

    /// Runs the response scripts in order on `resp` and its decoded `body`.
    async fn response_scripts(
        &mut self,
        resp: &mut ResponseHead,
        scripts: &[CompiledScript],
        request: ScriptRequest,
        has_body: bool,
        body: &mut Option<Vec<u8>>,
        changed: &mut bool,
    ) {
        let runtime = ScriptRuntime::global();
        let mut execs = Vec::new();
        for script in scripts {
            let resp_body = if !script.requires_body || !has_body {
                None
            } else {
                match body.as_ref() {
                    Some(b) if b.len() <= script.max_size => Some(b.clone()),
                    _ => {
                        execs.push(scripting::skipped(
                            &script.source.name,
                            "response",
                            Outcome::SkippedBody,
                        ));
                        continue;
                    }
                }
            };
            let response = ScriptResponse {
                status: resp.status,
                headers: resp.headers.0.clone(),
                body: resp_body,
            };
            let (mut exec, out) = runtime
                .run_http(
                    &script.source,
                    ScriptKind::Response,
                    request.clone(),
                    Some(response),
                )
                .await;
            if let Some(ScriptAction::Response(change)) = out.map(|o| o.action) {
                if let Some(status) = change.status
                    && (200..600).contains(&status)
                {
                    resp.status = status;
                    resp.reason = reason_phrase(status).to_string();
                }
                if let Some(headers) = change.headers {
                    replace_headers(&mut resp.headers, headers);
                }
                if let Some(new) = change.body {
                    if body.is_some() {
                        *body = Some(new);
                        *changed = true;
                    } else {
                        exec.error = Some("body not held; kept the original".to_string());
                    }
                }
            }
            execs.push(exec);
        }
        self.note_scripts(execs);
    }

    fn note_status(&mut self, status: u16) {
        if let Some(rec) = self.rec.as_mut() {
            rec.status = Some(status);
        }
    }

    fn finish_record(&mut self) {
        if let Some(rec) = self.rec.take() {
            super::records::HttpRecordLog::global().push(rec);
        }
    }

    async fn handle_inner(&mut self, req: RequestHead) -> std::io::Result<Next> {
        if req.method.eq_ignore_ascii_case("CONNECT") {
            self.local(405, "Method Not Allowed", &[], b"", false)
                .await?;
            return Ok(Next::Close);
        }
        let Some(framing) = req.framing() else {
            self.local(400, "Bad Request", &[], b"", false).await?;
            return Ok(Next::Close);
        };
        let Some(mut p) = self.prepare(req, framing) else {
            self.local(400, "Bad Request", &[], b"", false).await?;
            return Ok(Next::Close);
        };
        self.begin_record(&p.head.method, &p.url);

        // URL-class rule: first match only.
        if let Some(rule) = self.cfg.rules.url_rule(&p.url) {
            let source = rule.source.clone();
            let action = rule.action.clone();
            let re = rule.re.clone();
            self.note_rules([source.as_str()]);
            match action {
                RuleAction::Reject(kind) => {
                    if kind != HttpRejectKind::RejectDrop {
                        let (status, reason, ctype, body) = reject_response(kind);
                        let headers: Vec<(String, String)> = ctype
                            .map(|c| vec![("Content-Type".to_string(), c.to_string())])
                            .unwrap_or_default();
                        self.local(status, reason, &headers, body, false).await?;
                    }
                    return Ok(Next::Close);
                }
                RuleAction::Redirect { status, location } => {
                    let loc = re.replace(&p.url, location.as_str()).into_owned();
                    let headers = vec![("Location".to_string(), loc)];
                    self.local(status, reason_phrase(status), &headers, b"", false)
                        .await?;
                    return Ok(Next::Close);
                }
                RuleAction::MapLocal {
                    status,
                    headers,
                    body,
                } => {
                    if let Some(bytes) = map_body(&body).await {
                        let mut sink = tokio::io::sink();
                        copy_body(&mut self.client, &mut sink, p.framing).await?;
                        let keep = p.keep_alive;
                        self.local(status, reason_phrase(status), &headers, &bytes, keep)
                            .await?;
                        return Ok(if keep { Next::Continue } else { Next::Close });
                    }
                    // File gone: answer from the server instead.
                }
                RuleAction::UrlRewrite { url } => {
                    let new_url = re.replace(&p.url, url.as_str()).into_owned();
                    if !self.retarget(&mut p, &new_url) {
                        self.local(400, "Bad Request", &[], b"", false).await?;
                        return Ok(Next::Close);
                    }
                }
                RuleAction::Header { .. } | RuleAction::Body { .. } => {}
            }
        }

        let rules = self.cfg.rules.clone();
        let mut applied = Vec::new();
        for (edit, source) in rules.header_rules(&p.url, HttpPhase::Request) {
            edit.apply(&mut p.head.headers);
            applied.push(source);
        }
        self.note_rules(applied);

        let has_body = !matches!(p.framing, Framing::None);
        if p.head.headers.has_token("expect", "100-continue") {
            p.head.headers.remove("expect");
            if has_body {
                self.client
                    .io
                    .write_all(b"HTTP/1.1 100 Continue\r\n\r\n")
                    .await?;
                self.client.io.flush().await?;
            }
        }

        // Request scripts (M4.15 T11): skipped as a whole under memory pressure.
        let mut req_scripts = rules.scripts_for(&p.url, HttpPhase::Request);
        if !req_scripts.is_empty() && ScriptRuntime::scripts_paused() {
            let execs = req_scripts
                .drain(..)
                .map(|s| scripting::skipped(&s.source.name, "request", Outcome::SkippedPressure))
                .collect();
            self.note_scripts(execs);
        }
        let plain_body = has_body && p.head.headers.get("content-encoding").is_none();
        let script_body = plain_body && req_scripts.iter().any(|s| s.requires_body);

        // Request body, held only when a rule or a script wants it.
        let req_bodies = if plain_body {
            self.cfg.rules.body_replacements(&p.url, HttpPhase::Request)
        } else {
            Vec::new()
        };
        let mut req_reader = BodyReader::new(p.framing);
        // `whole`: the complete body (after body rules); `partial`: what was
        // read of a body past the limit.
        let mut whole: Option<Vec<u8>> = None;
        let mut partial: Option<Vec<u8>> = None;
        let mut body_changed = false;
        let _req_permit = if (req_bodies.is_empty() && !script_body) || !body_buffering_allowed() {
            None
        } else if let Ok(permit) = BODY_PERMITS.try_acquire() {
            let r = read_body_limited(
                &mut self.client,
                &mut req_reader,
                limits::HTTP_BODY_BUFFER_MAX,
            )
            .await?;
            match r {
                Ok(body) => match replace_text(&body, &req_bodies) {
                    Some(new) => {
                        let sources = rules.body_sources(&p.url, HttpPhase::Request);
                        self.note_rules(sources);
                        body_changed = true;
                        whole = Some(new);
                    }
                    None => whole = Some(body),
                },
                Err(read) => partial = Some(read),
            }
            Some(permit)
        } else {
            None
        };

        if !req_scripts.is_empty() {
            let answer = self
                .request_scripts(
                    &mut p,
                    &req_scripts,
                    has_body,
                    &mut whole,
                    &mut body_changed,
                )
                .await;
            if let Some(answer) = answer {
                // A script answered: the request goes no further. The body
                // must be read to the end to keep the connection.
                let mut keep = p.keep_alive && partial.is_none();
                if keep && whole.is_none() && has_body {
                    let mut sink = tokio::io::sink();
                    if copy_body(&mut self.client, &mut sink, p.framing)
                        .await
                        .is_err()
                    {
                        keep = false;
                    }
                }
                self.local(
                    answer.status,
                    reason_phrase(answer.status),
                    &answer.headers,
                    &answer.body,
                    keep,
                )
                .await?;
                return Ok(if keep { Next::Continue } else { Next::Close });
            }
        }

        let held: Option<Result<Vec<u8>, Vec<u8>>> = match (whole, partial) {
            (Some(body), _) if body_changed => {
                p.head.headers.remove("transfer-encoding");
                p.head
                    .headers
                    .set("Content-Length", &body.len().to_string());
                p.framing = if body.is_empty() {
                    Framing::None
                } else {
                    Framing::Length(body.len() as u64)
                };
                req_reader = BodyReader::new(Framing::None);
                Some(Ok(body))
            }
            (Some(body), _) => Some(Err(body)),
            (None, Some(read)) => Some(Err(read)),
            (None, None) => None,
        };

        let resp_bodies = self
            .cfg
            .rules
            .body_replacements(&p.url, HttpPhase::Response);
        let resp_scripts = rules.scripts_for(&p.url, HttpPhase::Response);
        if !resp_bodies.is_empty() || resp_scripts.iter().any(|s| s.requires_body) {
            restrict_accept_encoding(&mut p.head.headers);
        }
        let script_request = (!resp_scripts.is_empty()).then(|| ScriptRequest {
            method: p.head.method.clone(),
            url: p.url.clone(),
            headers: p.head.headers.0.clone(),
            body: None,
        });

        let host = url_host(&p.url).unwrap_or_default();
        let ua = p.head.headers.get("user-agent").map(str::to_string);
        let head_bytes = p.head.to_bytes();
        let method = p.head.method.clone();
        let framing = p.framing;
        if let Err(refused) = self.connect(&p.key, &host, ua.as_deref()).await {
            let (status, reason) = if refused {
                (403, "Forbidden")
            } else {
                (502, "Bad Gateway")
            };
            self.local(status, reason, &[], b"", false).await?;
            return Ok(Next::Close);
        }
        let Some(mut up) = self.up.take() else {
            return Ok(Next::Close);
        };
        let sent = async {
            up.conn.io.write_all(&head_bytes).await?;
            match held {
                // Rewritten: already framed by Content-Length.
                Some(Ok(body)) => up.conn.io.write_all(&body).await?,
                // Unchanged or too large: original framing, then the rest.
                Some(Err(partial)) => {
                    let mut w = BodyWriter::new(framing);
                    w.write(&mut up.conn.io, &partial).await?;
                    while let Some(piece) = req_reader.next(&mut self.client).await? {
                        w.write(&mut up.conn.io, &piece).await?;
                    }
                    w.finish(&mut up.conn.io).await?;
                }
                None => copy_body(&mut self.client, &mut up.conn.io, framing).await?,
            }
            up.conn.io.flush().await
        }
        .await;
        if sent.is_err() {
            self.local(502, "Bad Gateway", &[], b"", false).await?;
            return Ok(Next::Close);
        }
        self.up = Some(up);
        self.respond(
            &p.url,
            &method,
            p.keep_alive,
            resp_bodies,
            resp_scripts,
            script_request,
        )
        .await
    }

    /// Reads the response (and any 1xx before it) and sends it on.
    async fn respond(
        &mut self,
        url: &str,
        method: &str,
        client_keep_alive: bool,
        bodies: Vec<(Regex, String)>,
        scripts: Vec<CompiledScript>,
        script_request: Option<ScriptRequest>,
    ) -> std::io::Result<Next> {
        let idle = Duration::from_secs(limits::HTTP_IDLE_TIMEOUT_SECS);
        let Some(mut up) = self.up.take() else {
            return Ok(Next::Close);
        };
        let resp = loop {
            let head = match tokio::time::timeout(idle, up.conn.read_head()).await {
                Ok(Ok(Some(h))) => h,
                _ => {
                    self.local(502, "Bad Gateway", &[], b"", false).await?;
                    return Ok(Next::Close);
                }
            };
            let Some(resp) = ResponseHead::parse(&head) else {
                self.local(502, "Bad Gateway", &[], b"", false).await?;
                return Ok(Next::Close);
            };
            if resp.status == 101 {
                // Upgrade (WebSocket): from here on bytes pass unchanged.
                self.note_status(101);
                self.finish_record();
                self.client.io.write_all(&resp.to_bytes()).await?;
                let pending = self.client.take_buffered();
                up.conn.io.write_all(&pending).await?;
                let back = up.conn.take_buffered();
                self.client.io.write_all(&back).await?;
                let _ = tokio::io::copy_bidirectional(&mut self.client.io, &mut up.conn.io).await;
                return Ok(Next::Close);
            }
            if (100..200).contains(&resp.status) {
                self.client.io.write_all(&resp.to_bytes()).await?;
                continue;
            }
            break resp;
        };
        let Some(framing) = resp.framing(method) else {
            self.local(502, "Bad Gateway", &[], b"", false).await?;
            return Ok(Next::Close);
        };
        let mut resp = resp;
        self.note_status(resp.status);
        let rules = self.cfg.rules.clone();
        let mut applied = Vec::new();
        for (edit, source) in rules.header_rules(url, HttpPhase::Response) {
            edit.apply(&mut resp.headers);
            applied.push(source);
        }
        self.note_rules(applied);
        let keep = client_keep_alive && resp.keep_alive() && framing != Framing::Close;

        let mut scripts = scripts;
        if !scripts.is_empty() && ScriptRuntime::scripts_paused() {
            let execs = scripts
                .drain(..)
                .map(|s| scripting::skipped(&s.source.name, "response", Outcome::SkippedPressure))
                .collect();
            self.note_scripts(execs);
        }
        let has_body = framing != Framing::None;
        let script_body = has_body && scripts.iter().any(|s| s.requires_body);
        let want_body = (!bodies.is_empty() || script_body) && has_body && body_buffering_allowed();
        let permit = if want_body {
            BODY_PERMITS.try_acquire().ok()
        } else {
            None
        };
        let coding = Coding::of(&resp.headers);
        if want_body && coding.is_none() {
            note_unsupported_coding(&resp.headers);
        }
        let mut reader = BodyReader::new(framing);
        // `raw`: the complete body as it came; `partial`: what was read of a
        // body past the limit; `body`: the decoded body rules and scripts see.
        let mut raw: Option<Vec<u8>> = None;
        let mut partial: Option<Vec<u8>> = None;
        let mut body: Option<Vec<u8>> = None;
        let mut changed = false;
        if let (Some(_), Some(coding)) = (&permit, coding) {
            match read_body_limited(&mut up.conn, &mut reader, limits::HTTP_BODY_BUFFER_MAX).await?
            {
                Ok(bytes) => {
                    body = coding.decode(&bytes);
                    raw = Some(bytes);
                }
                Err(read) => partial = Some(read),
            }
        }
        if let Some(new) = body.as_deref().and_then(|b| replace_text(b, &bodies)) {
            let sources = rules.body_sources(url, HttpPhase::Response);
            self.note_rules(sources);
            body = Some(new);
            changed = true;
        }
        if !scripts.is_empty()
            && let Some(request) = script_request
        {
            self.response_scripts(
                &mut resp,
                &scripts,
                request,
                has_body,
                &mut body,
                &mut changed,
            )
            .await;
        }
        drop(permit);

        match (raw, partial) {
            (Some(_), _) if changed => {
                let new = body.unwrap_or_default();
                resp.headers.remove("transfer-encoding");
                resp.headers.remove("content-encoding");
                resp.headers.set("Content-Length", &new.len().to_string());
                self.client.io.write_all(&resp.to_bytes()).await?;
                self.client.io.write_all(&new).await?;
            }
            (Some(bytes), _) | (None, Some(bytes)) => {
                self.client.io.write_all(&resp.to_bytes()).await?;
                let mut w = BodyWriter::new(framing);
                w.write(&mut self.client.io, &bytes).await?;
                while let Some(piece) = reader.next(&mut up.conn).await? {
                    w.write(&mut self.client.io, &piece).await?;
                }
                w.finish(&mut self.client.io).await?;
            }
            (None, None) => {
                self.client.io.write_all(&resp.to_bytes()).await?;
                copy_body(&mut up.conn, &mut self.client.io, framing).await?;
            }
        }
        self.client.io.flush().await?;
        if keep {
            self.up = Some(up);
            Ok(Next::Continue)
        } else {
            Ok(Next::Close)
        }
    }

    /// Builds the URL and the upstream of a request.
    fn prepare(&self, mut head: RequestHead, framing: Framing) -> Option<Prepared> {
        let keep_alive = head.keep_alive();
        let (scheme, default_key) = match &self.cfg.mode {
            Mode::Proxy => ("http", None),
            Mode::Origin { tls, target, .. } => (
                if *tls { "https" } else { "http" },
                Some((target.clone(), *tls)),
            ),
        };
        let (authority, path) = if let Some(rest) = strip_scheme(&head.target, "http://") {
            split_authority(rest)
        } else if strip_scheme(&head.target, "https://").is_some() {
            return None;
        } else if head.target.starts_with('/') || head.target == "*" {
            let host = head
                .headers
                .get("host")
                .map(str::to_string)
                .filter(|h| !h.is_empty())
                .or_else(|| default_key.as_ref().map(|_| self.origin_host()))?;
            (host, head.target.clone())
        } else {
            return None;
        };
        if authority.is_empty() {
            return None;
        }
        let url = format!("{scheme}://{authority}{path}");
        let key = match default_key {
            Some(k) => k,
            None => (parse_authority(&authority, 80)?, false),
        };
        if matches!(self.cfg.mode, Mode::Proxy) {
            head.headers.remove("proxy-connection");
            if head.headers.get("host").is_none() {
                head.headers.append("Host", &authority);
            }
        }
        head.target = path;
        Some(Prepared {
            head,
            url,
            key,
            framing,
            keep_alive,
        })
    }

    /// Points `p` at `new_url` (URL rewrite). `false` when it is unusable.
    fn retarget(&self, p: &mut Prepared, new_url: &str) -> bool {
        let (tls, rest) = if let Some(r) = strip_scheme(new_url, "http://") {
            (false, r)
        } else if let Some(r) = strip_scheme(new_url, "https://") {
            (true, r)
        } else {
            return false;
        };
        let (authority, path) = split_authority(rest);
        let Some(target) = parse_authority(&authority, if tls { 443 } else { 80 }) else {
            return false;
        };
        let old_authority = url_authority(&p.url).unwrap_or_default();
        if !authority.eq_ignore_ascii_case(&old_authority) {
            p.head.headers.set("Host", &authority);
            // Same host keeps the routed connection; another host is dialled.
            p.key = (target, tls);
        } else if tls != p.key.1 {
            p.key = (target, tls);
        }
        p.head.target = path;
        p.url = new_url.to_string();
        true
    }

    /// Makes `self.up` the upstream for `key`, reusing the open one when it
    /// matches. `Err(true)` when the rules refused it (the dialer returns
    /// `PermissionDenied`), `Err(false)` when it could not be opened.
    async fn connect(
        &mut self,
        key: &UpKey,
        sni: &str,
        user_agent: Option<&str>,
    ) -> Result<(), bool> {
        if self.up.as_ref().is_some_and(|u| &u.key != key) {
            self.up = None;
        }
        if self.up.is_none() {
            let timeout = Duration::from_millis(limits::HTTP_DIAL_TIMEOUT_MS);
            let dial = async {
                let raw = match self.dialer.dial(&key.0, user_agent).await {
                    Ok(s) => s,
                    Err(EngineError::Io(e)) if e.kind() == std::io::ErrorKind::PermissionDenied => {
                        return Err(true);
                    }
                    Err(_) => return Err(false),
                };
                if !key.1 {
                    return Ok(raw);
                }
                let cfg = upstream_tls_config(self.cfg.skip_verify).map_err(|_| false)?;
                let name = ServerName::try_from(sni.to_string()).map_err(|_| false)?;
                let tls = TlsConnector::from(cfg)
                    .connect(name, raw)
                    .await
                    .map_err(|_| false)?;
                Ok(Box::new(tls) as BoxedStream)
            };
            let stream = tokio::time::timeout(timeout, dial)
                .await
                .map_err(|_| false)??;
            self.up = Some(Upstream {
                key: key.clone(),
                conn: Conn::new(stream, Vec::new()),
            });
        }
        Ok(())
    }
}

pub(crate) fn strip_scheme<'a>(s: &'a str, scheme: &str) -> Option<&'a str> {
    let head = s.get(..scheme.len())?;
    head.eq_ignore_ascii_case(scheme)
        .then(|| s.get(scheme.len()..))
        .flatten()
}

/// `host[:port]/path?q` → (`host[:port]`, `/path?q`).
pub(crate) fn split_authority(rest: &str) -> (String, String) {
    match rest.find(['/', '?']) {
        Some(i) => {
            let (a, p) = rest.split_at(i);
            let p = if p.starts_with('?') {
                format!("/{p}")
            } else {
                p.to_string()
            };
            (a.to_string(), p)
        }
        None => (rest.to_string(), "/".to_string()),
    }
}

pub(crate) fn url_authority(url: &str) -> Option<String> {
    let rest = strip_scheme(url, "http://").or_else(|| strip_scheme(url, "https://"))?;
    Some(split_authority(rest).0)
}

/// Host of a URL, without port or brackets (the SNI for TLS).
pub(crate) fn url_host(url: &str) -> Option<String> {
    let authority = url_authority(url)?;
    let authority = authority
        .rsplit_once('@')
        .map_or(authority.as_str(), |(_, h)| h);
    if let Some(v6) = authority.strip_prefix('[') {
        return v6.split_once(']').map(|(h, _)| h.to_string());
    }
    Some(
        authority
            .rsplit_once(':')
            .map_or(authority, |(h, _)| h)
            .to_string(),
    )
}

/// `host[:port]` → target, `default_port` when none is given.
pub(crate) fn parse_authority(authority: &str, default_port: u16) -> Option<TargetAddr> {
    let authority = authority.rsplit_once('@').map_or(authority, |(_, h)| h);
    if let Ok(sa) = authority.parse::<std::net::SocketAddr>() {
        return Some(TargetAddr::Ip(sa));
    }
    let (host, port) = if let Some(v6) = authority.strip_prefix('[') {
        let (h, rest) = v6.split_once(']')?;
        let port = match rest.strip_prefix(':') {
            Some(p) => p.parse().ok()?,
            None => default_port,
        };
        (h, port)
    } else {
        match authority.rsplit_once(':') {
            Some((h, p)) => (h, p.parse().ok()?),
            None => (authority, default_port),
        }
    };
    if host.is_empty() {
        return None;
    }
    if let Ok(ip) = host.parse::<std::net::IpAddr>() {
        return Some(TargetAddr::Ip(std::net::SocketAddr::new(ip, port)));
    }
    Some(TargetAddr::Domain(host.to_ascii_lowercase(), port))
}

fn reject_response(
    kind: HttpRejectKind,
) -> (u16, &'static str, Option<&'static str>, &'static [u8]) {
    match kind {
        HttpRejectKind::Reject | HttpRejectKind::RejectDrop => (404, "Not Found", None, b""),
        HttpRejectKind::Reject200 => (200, "OK", None, b""),
        HttpRejectKind::RejectImg => (200, "OK", Some("image/gif"), super::TRANSPARENT_GIF_1X1),
        HttpRejectKind::RejectDict => (200, "OK", Some("application/json"), b"{}"),
        HttpRejectKind::RejectArray => (200, "OK", Some("application/json"), b"[]"),
        HttpRejectKind::RejectVideo => (200, "OK", Some("video/mp4"), b""),
    }
}

/// Replaces `headers` with what a script returned, keeping the framing
/// headers the engine owns.
fn replace_headers(headers: &mut Headers, new: Vec<(String, String)>) {
    const OWNED: [&str; 4] = [
        "content-length",
        "transfer-encoding",
        "content-encoding",
        "connection",
    ];
    let kept: Vec<(String, String)> = headers
        .0
        .iter()
        .filter(|(k, _)| OWNED.iter().any(|o| k.eq_ignore_ascii_case(o)))
        .cloned()
        .collect();
    headers.0 = new
        .into_iter()
        .filter(|(k, v)| {
            !OWNED.iter().any(|o| k.eq_ignore_ascii_case(o))
                && !k.is_empty()
                && k.bytes().all(|b| b.is_ascii_graphic() && b != b':')
                && !v.bytes().any(|b| b == b'\r' || b == b'\n')
        })
        .collect();
    headers.0.extend(kept);
}

fn is_method_token(s: &str) -> bool {
    !s.is_empty() && s.len() <= 32 && s.bytes().all(|b| b.is_ascii_uppercase() || b == b'-')
}

fn reason_phrase(status: u16) -> &'static str {
    match status {
        200 => "OK",
        201 => "Created",
        204 => "No Content",
        301 => "Moved Permanently",
        302 => "Found",
        303 => "See Other",
        304 => "Not Modified",
        307 => "Temporary Redirect",
        308 => "Permanent Redirect",
        400 => "Bad Request",
        403 => "Forbidden",
        404 => "Not Found",
        500 => "Internal Server Error",
        502 => "Bad Gateway",
        503 => "Service Unavailable",
        _ => "",
    }
}

async fn map_body(body: &MapBody) -> Option<Vec<u8>> {
    match body {
        MapBody::Bytes(b) => Some(b.to_vec()),
        MapBody::File(path) => {
            let path = path.clone();
            tokio::task::spawn_blocking(move || {
                let file = std::fs::File::open(path).ok()?;
                let mut out = Vec::new();
                file.take(limits::HTTP_MAP_LOCAL_MAX + 1)
                    .read_to_end(&mut out)
                    .ok()?;
                (out.len() as u64 <= limits::HTTP_MAP_LOCAL_MAX).then_some(out)
            })
            .await
            .ok()
            .flatten()
        }
    }
}

/// Keeps only codings the engine can undo (Q44), so whatever the server
/// picks is one the client accepted too.
fn restrict_accept_encoding(headers: &mut Headers) {
    let Some(value) = headers.get("accept-encoding").map(str::to_string) else {
        return;
    };
    let kept: Vec<&str> = value
        .split(',')
        .map(|t| t.trim())
        .filter(|t| {
            let name = t.split(';').next().unwrap_or("").trim();
            ["gzip", "x-gzip", "deflate", "identity"]
                .iter()
                .any(|c| name.eq_ignore_ascii_case(c))
        })
        .collect();
    if kept.is_empty() {
        headers.set("Accept-Encoding", "identity");
    } else {
        headers.set("Accept-Encoding", &kept.join(", "));
    }
}

/// Body coding the engine can decode.
#[derive(Debug, Clone, Copy)]
pub(crate) enum Coding {
    Identity,
    Gzip,
    Deflate,
}

impl Coding {
    pub(crate) fn of(headers: &Headers) -> Option<Self> {
        let Some(v) = headers.get("content-encoding") else {
            return Some(Self::Identity);
        };
        let codings: Vec<&str> = v
            .split(',')
            .map(str::trim)
            .filter(|t| !t.is_empty())
            .collect();
        match codings.as_slice() {
            [] => Some(Self::Identity),
            [one] if one.eq_ignore_ascii_case("identity") => Some(Self::Identity),
            [one] if one.eq_ignore_ascii_case("gzip") || one.eq_ignore_ascii_case("x-gzip") => {
                Some(Self::Gzip)
            }
            [one] if one.eq_ignore_ascii_case("deflate") => Some(Self::Deflate),
            _ => None,
        }
    }

    /// Decoded body, `None` when it is corrupt or decodes past the limit.
    pub(crate) fn decode(self, raw: &[u8]) -> Option<Vec<u8>> {
        let limit = limits::HTTP_BODY_BUFFER_MAX as u64;
        let read = |r: &mut dyn std::io::Read| -> Option<Vec<u8>> {
            let mut out = Vec::new();
            r.take(limit + 1).read_to_end(&mut out).ok()?;
            (out.len() as u64 <= limit).then_some(out)
        };
        match self {
            Self::Identity => Some(raw.to_vec()),
            Self::Gzip => read(&mut flate2::read::MultiGzDecoder::new(raw)),
            // `deflate` is meant to be zlib; some servers send raw deflate.
            Self::Deflate => read(&mut flate2::read::ZlibDecoder::new(raw))
                .or_else(|| read(&mut flate2::read::DeflateDecoder::new(raw))),
        }
    }
}

fn note_unsupported_coding(headers: &Headers) {
    static LOGGED: AtomicBool = AtomicBool::new(false);
    if !LOGGED.swap(true, Ordering::Relaxed) {
        let coding = headers.get("content-encoding").unwrap_or("").to_string();
        crate::logfile::event(
            crate::logfile::Level::Info,
            &format!(
                "HTTP 改写：响应用了 {coding} 压缩，暂不支持，body 未改写（只支持 gzip / deflate）"
            ),
        );
    }
}

/// Applies `replacements` to a UTF-8 body; `None` when it is not UTF-8 or
/// nothing changed.
fn replace_text(body: &[u8], replacements: &[(Regex, String)]) -> Option<Vec<u8>> {
    let text = std::str::from_utf8(body).ok()?;
    let mut out = text.to_string();
    for (re, rep) in replacements {
        let next = re.replace_all(&out, rep.as_str());
        if let std::borrow::Cow::Owned(s) = next {
            out = s;
        }
    }
    (out != text).then(|| out.into_bytes())
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;

    #[test]
    fn authorities_and_urls() {
        assert_eq!(
            parse_authority("Example.test:8080", 80),
            Some(TargetAddr::Domain("example.test".into(), 8080))
        );
        assert_eq!(
            parse_authority("[::1]", 80),
            Some(TargetAddr::Ip("[::1]:80".parse().unwrap()))
        );
        assert_eq!(parse_authority("a:b", 80), None);
        assert_eq!(url_host("https://u@[::1]:8443/x").as_deref(), Some("::1"));
        assert_eq!(url_host("http://a.test:81?q").as_deref(), Some("a.test"));
        assert_eq!(
            split_authority("a.test?x=1"),
            ("a.test".to_string(), "/?x=1".to_string())
        );
        assert_eq!(strip_scheme("HTTP://a", "http://"), Some("a"));
    }

    #[test]
    fn accept_encoding_keeps_decodable_codings() {
        let mut h = Headers::from_block("Accept-Encoding: br, gzip;q=1.0, zstd, deflate");
        restrict_accept_encoding(&mut h);
        assert_eq!(h.get("accept-encoding"), Some("gzip;q=1.0, deflate"));
        let mut h = Headers::from_block("Accept-Encoding: br");
        restrict_accept_encoding(&mut h);
        assert_eq!(h.get("accept-encoding"), Some("identity"));
        let mut h = Headers::default();
        restrict_accept_encoding(&mut h);
        assert!(h.get("accept-encoding").is_none());
    }

    #[test]
    fn codings_decode_within_the_limit() {
        use std::io::Write as _;
        let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
        gz.write_all(b"hello").unwrap();
        let gz = gz.finish().unwrap();
        assert_eq!(Coding::Gzip.decode(&gz).unwrap(), b"hello");
        let mut raw = flate2::write::DeflateEncoder::new(Vec::new(), flate2::Compression::fast());
        raw.write_all(b"raw").unwrap();
        assert_eq!(
            Coding::Deflate.decode(&raw.finish().unwrap()).unwrap(),
            b"raw"
        );
        assert!(Coding::Gzip.decode(b"not gzip").is_none());
        let bomb = vec![0u8; limits::HTTP_BODY_BUFFER_MAX + 1];
        let mut z = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::best());
        z.write_all(&bomb).unwrap();
        assert!(Coding::Deflate.decode(&z.finish().unwrap()).is_none());
        let h = Headers::from_block("Content-Encoding: br");
        assert!(Coding::of(&h).is_none());
        let h = Headers::from_block("Content-Encoding: gzip, br");
        assert!(Coding::of(&h).is_none());
    }

    #[test]
    fn replacements_apply_in_order() {
        let reps = vec![
            (Regex::new("a").unwrap(), "b".to_string()),
            (Regex::new("bb").unwrap(), "$0!".to_string()),
        ];
        assert_eq!(replace_text(b"ab", &reps).unwrap(), b"bb!");
        assert!(replace_text(b"zz", &reps).is_none());
        assert!(replace_text(&[0xff], &reps).is_none());
    }
}
