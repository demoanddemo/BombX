//! M4.15 T2 (ADR-0024): a schema 5 generation is accepted only when every
//! script / Map Local file its HTTP section references is present with the
//! right SHA-256; otherwise the previous generation keeps serving.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::path::Path;

use aether_engine::{EngineError, GenerationStore};
use aether_rules::{CompileOptions, SourceRule, compile_rules};
use aether_runtime::{
    HttpAction, HttpEngineConfig, HttpMapBody, HttpMapLocal, HttpRule, HttpScript, HttpScriptKind,
    HttpScriptOrigin, RuntimeDnsConfig, RuntimeProfile, encode_runtime_profile,
};
use sha2::{Digest, Sha256};

const JS: &[u8] = b"$done({ body: 'fixture' })";
const DATA: &[u8] = b"{\"fixture\":true}";

fn hex(bytes: &[u8]) -> String {
    Sha256::digest(bytes)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

fn http() -> HttpEngineConfig {
    HttpEngineConfig {
        rules: vec![HttpRule {
            pattern: r"^https://api\.example\.com/".into(),
            action: HttpAction::MapLocal(HttpMapLocal {
                body: HttpMapBody::File { sha256: hex(DATA) },
                status: 200,
                headers: Vec::new(),
            }),
            source: "fixture".into(),
        }],
        scripts: vec![HttpScript {
            name: "fixture".into(),
            kind: HttpScriptKind::HttpResponse,
            pattern: Some(r"^https://api\.example\.com/".into()),
            sha256: hex(JS),
            requires_body: true,
            binary_body_mode: false,
            max_size: 65_536,
            timeout_ms: 1000,
            argument: None,
            origin: HttpScriptOrigin::QuantumultX,
            cron: None,
        }],
        ..HttpEngineConfig::default()
    }
}

/// Writes `gen-<N>/` with `runtime.bin` + `rules.arule` and the given extra
/// files (relative path, content), then points `current` at it.
fn write_generation(
    shared: &Path,
    generation: u64,
    http: Option<HttpEngineConfig>,
    files: &[(String, &[u8])],
) {
    let name = format!("gen-{generation:06}");
    let dir = shared.join(&name);
    std::fs::create_dir_all(&dir).unwrap();
    let profile = RuntimeProfile {
        generation,
        profile_id: "p".into(),
        nodes: Vec::new(),
        groups: Vec::new(),
        default_group_id: None,
        dns: RuntimeDnsConfig::default(),
        network_policies: Vec::new(),
        http,
        fuse: None,
    };
    std::fs::write(
        dir.join("runtime.bin"),
        encode_runtime_profile(&profile).unwrap(),
    )
    .unwrap();
    let compiled = compile_rules(
        &[SourceRule::Final {
            target: "DIRECT".into(),
        }],
        &CompileOptions {
            generation,
            ..Default::default()
        },
    )
    .unwrap();
    std::fs::write(dir.join("rules.arule"), compiled.bytes).unwrap();
    for (rel, body) in files {
        let p = dir.join(rel);
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(p, body).unwrap();
    }
    std::fs::write(shared.join("current"), format!("{name}\n")).unwrap();
}

#[test]
fn referenced_files_gate_the_reload() {
    let shared = std::env::temp_dir().join(format!(
        "aether_engine_m415_genfiles_{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&shared);
    std::fs::create_dir_all(&shared).unwrap();
    let store = GenerationStore::new();

    // No HTTP section: loads as before.
    write_generation(&shared, 1, None, &[]);
    assert_eq!(store.reload(&shared, Some(1)).unwrap(), 1);
    assert!(store.current().unwrap().profile.http.is_none());

    let script = format!("scripts/{}.js", hex(JS));
    let data = format!("http/{}", hex(DATA));

    // Script missing: refused, generation 1 keeps serving.
    write_generation(&shared, 2, Some(http()), &[(data.clone(), DATA)]);
    let err = store.reload(&shared, Some(2)).unwrap_err();
    assert!(matches!(err, EngineError::GenerationFile(_)), "{err}");
    assert_eq!(store.current().unwrap().generation, 1);

    // Map Local data tampered: refused.
    write_generation(
        &shared,
        3,
        Some(http()),
        &[(script.clone(), JS), (data.clone(), b"{\"fixture\":false}")],
    );
    assert!(matches!(
        store.reload(&shared, Some(3)),
        Err(EngineError::GenerationFile(_))
    ));
    assert_eq!(store.current().unwrap().generation, 1);

    // Everything present: accepted with its HTTP section.
    write_generation(&shared, 4, Some(http()), &[(script, JS), (data, DATA)]);
    assert_eq!(store.reload(&shared, Some(4)).unwrap(), 4);
    assert_eq!(store.current().unwrap().profile.http, Some(http()));

    let _ = std::fs::remove_dir_all(&shared);
}
