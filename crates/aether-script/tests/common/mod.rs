//! Test host: a scripted network, an in-memory store, a recording notifier.
#![allow(dead_code, clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::sync::{Arc, Mutex};
use std::time::Duration;

use aether_script::{
    FetchRequest, FetchResponse, MemoryStore, ScriptAction, ScriptEngine, ScriptFlavor, ScriptHost,
    ScriptInput, ScriptKind, ScriptNetwork, ScriptNotification, ScriptNotifier, ScriptOutput,
    ScriptRequest, ScriptResponse, ScriptStore,
};

/// Answers by URL; records every request.
#[derive(Default)]
pub struct FakeNet {
    pub seen: Mutex<Vec<FetchRequest>>,
    pub routes: Mutex<Vec<(String, Result<FetchResponse, String>)>>,
    pub delay: Mutex<Duration>,
}

impl FakeNet {
    pub fn route(&self, url: &str, resp: Result<FetchResponse, String>) {
        self.routes.lock().unwrap().push((url.to_owned(), resp));
    }
    pub fn ok(&self, url: &str, status: u16, headers: &[(&str, &str)], body: &[u8]) {
        self.route(
            url,
            Ok(FetchResponse {
                status,
                headers: headers
                    .iter()
                    .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
                    .collect(),
                body: body.to_vec(),
            }),
        );
    }
    pub fn seen(&self) -> Vec<FetchRequest> {
        self.seen.lock().unwrap().clone()
    }
}

impl ScriptNetwork for FakeNet {
    fn fetch(&self, req: FetchRequest) -> Result<FetchResponse, String> {
        self.seen.lock().unwrap().push(req.clone());
        let delay = *self.delay.lock().unwrap();
        if !delay.is_zero() {
            std::thread::sleep(delay.min(req.timeout));
        }
        let routes = self.routes.lock().unwrap();
        routes
            .iter()
            .find(|(u, _)| *u == req.url)
            .map(|(_, r)| r.clone())
            .unwrap_or_else(|| Err(format!("no route for {}", req.url)))
    }
}

#[derive(Default)]
pub struct Notes(pub Mutex<Vec<(String, ScriptNotification)>>);

impl ScriptNotifier for Notes {
    fn notify(&self, script: &str, n: ScriptNotification) {
        self.0.lock().unwrap().push((script.to_owned(), n));
    }
}

pub struct Rig {
    pub net: Arc<FakeNet>,
    pub store: Arc<MemoryStore>,
    pub notes: Arc<Notes>,
    pub engine: ScriptEngine,
}

pub fn rig() -> Rig {
    rig_with(aether_script::EngineConfig::default())
}

pub fn rig_with(config: aether_script::EngineConfig) -> Rig {
    let net = Arc::new(FakeNet::default());
    let store = Arc::new(MemoryStore::default());
    let notes = Arc::new(Notes::default());
    let host = ScriptHost {
        network: net.clone(),
        store: store.clone() as Arc<dyn ScriptStore>,
        notifier: notes.clone(),
    };
    Rig {
        net,
        store,
        notes,
        engine: ScriptEngine::with_config(host, config),
    }
}

pub fn hdrs(h: &[(&str, &str)]) -> Vec<(String, String)> {
    h.iter()
        .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
        .collect()
}

pub fn request(url: &str, body: Option<&[u8]>) -> ScriptRequest {
    ScriptRequest {
        method: if body.is_some() { "POST" } else { "GET" }.to_owned(),
        url: url.to_owned(),
        headers: hdrs(&[("Host", "api.example.com"), ("User-Agent", "App/1.0")]),
        body: body.map(<[u8]>::to_vec),
    }
}

pub fn response(status: u16, body: Option<&[u8]>) -> ScriptResponse {
    ScriptResponse {
        status,
        headers: hdrs(&[("Content-Type", "application/json")]),
        body: body.map(<[u8]>::to_vec),
    }
}

pub fn req_input(flavor: ScriptFlavor, src: &str, body: Option<&[u8]>) -> ScriptInput {
    ScriptInput {
        name: "test-script".to_owned(),
        source: src.to_owned(),
        flavor,
        kind: ScriptKind::Request,
        argument: None,
        request: Some(request("https://api.example.com/v1/feed?x=1", body)),
        response: None,
        binary_body: false,
        timeout_ms: None,
    }
}

pub fn resp_input(flavor: ScriptFlavor, src: &str, body: Option<&[u8]>) -> ScriptInput {
    ScriptInput {
        kind: ScriptKind::Response,
        response: Some(response(200, body)),
        ..req_input(flavor, src, None)
    }
}

pub fn cron_input(flavor: ScriptFlavor, src: &str) -> ScriptInput {
    ScriptInput {
        name: "test-script".to_owned(),
        ..ScriptInput::cron("test-script", src, flavor)
    }
}

/// Runs and returns the output, failing the test on an error.
pub fn ok(rig: &Rig, input: ScriptInput) -> ScriptOutput {
    match rig.engine.run(input) {
        Ok(o) => o,
        Err(e) => panic!("script failed: {e}"),
    }
}

/// Body of a `Respond` / `Request` / `Response` action as UTF-8.
pub fn body_text(action: &ScriptAction) -> String {
    let b = match action {
        ScriptAction::Respond(r) => Some(r.body.clone()),
        ScriptAction::Request(r) => r.body.clone(),
        ScriptAction::Response(r) => r.body.clone(),
        ScriptAction::Pass => None,
    };
    String::from_utf8(b.expect("action has a body")).unwrap()
}

/// Runs a cron script that reports through `$done({response:{body}})`-free
/// channel: the first log line.
pub fn first_log(out: &ScriptOutput) -> String {
    out.logs.first().cloned().unwrap_or_default()
}
