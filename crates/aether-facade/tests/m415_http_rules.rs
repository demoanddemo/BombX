//! M4.15 T7: MITM settings, user HTTP rules (CRUD, order, validation), the
//! rule tester, compiling into `runtime.bin`, and the M4.5 rewrite rule
//! migration behind the old `*_rewrite_rule` interfaces.
#![cfg(feature = "control-plane")]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use aether_facade::{
    ControlPlaneFacade, ErrorCode, HttpHeaderField, HttpHeaderOpKind, HttpRejectVariant,
    HttpRuleKind, HttpRulePhase, HttpRuleView, HttpTestInput, MitmSettings,
};
use aether_runtime::{
    HttpAction, HttpHeaderOp, HttpMapBody, HttpPhase, HttpRejectKind, RuntimeProfile,
};

static NEXT_DIR: AtomicUsize = AtomicUsize::new(0);

fn fixture(rel: &str) -> String {
    let p = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../test-fixtures/subscriptions")
        .join(rel);
    std::fs::read_to_string(p).unwrap()
}

struct Env {
    base: PathBuf,
    shared: PathBuf,
}

impl Env {
    fn new() -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let base = std::env::temp_dir().join(format!(
            "aether-m415-hr-{}-{nanos}-{}",
            std::process::id(),
            NEXT_DIR.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir_all(base.join("data")).unwrap();
        let shared = base.join("shared");
        Self { base, shared }
    }

    fn facade(&self) -> ControlPlaneFacade {
        ControlPlaneFacade::init(
            self.base.join("data").to_string_lossy().to_string(),
            self.shared.to_string_lossy().to_string(),
            self.base.join("ipc.sock").to_string_lossy().to_string(),
        )
        .unwrap()
    }
}

impl Drop for Env {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.base);
    }
}

fn runtime_of(shared: &Path) -> RuntimeProfile {
    let current = std::fs::read_to_string(shared.join("current")).unwrap();
    let bytes = std::fs::read(shared.join(current.trim()).join("runtime.bin")).unwrap();
    aether_runtime::decode_runtime_profile(&bytes).unwrap()
}

fn rule(kind: HttpRuleKind, pattern: &str) -> HttpRuleView {
    HttpRuleView {
        kind,
        pattern: pattern.into(),
        enabled: true,
        ..HttpRuleView::default()
    }
}

fn header(phase: HttpRulePhase, op: HttpHeaderOpKind, name: &str, value: &str) -> HttpRuleView {
    HttpRuleView {
        phase,
        header_op: op,
        header_name: name.into(),
        value: value.into(),
        ..rule(HttpRuleKind::Header, "^https://api\\.example\\.com/")
    }
}

fn input(url: &str) -> HttpTestInput {
    HttpTestInput {
        url: url.into(),
        ..HttpTestInput::default()
    }
}

fn field(name: &str, value: &str) -> HttpHeaderField {
    HttpHeaderField {
        name: name.into(),
        value: value.into(),
    }
}

fn names(fields: &[HttpHeaderField]) -> Vec<String> {
    fields
        .iter()
        .map(|f| format!("{}: {}", f.name, f.value))
        .collect()
}

#[test]
fn mitm_settings_default_off_and_are_cleaned() {
    let env = Env::new();
    let f = env.facade();
    assert_eq!(f.get_mitm_settings().unwrap(), MitmSettings::default());

    let saved = f
        .set_mitm_settings(MitmSettings {
            enabled: true,
            hostnames: vec![
                "*.Example.com, -pay.example.com".into(),
                "api.example.com:8443".into(),
                "*.example.com".into(),
            ],
            skip_server_cert_verify: true,
        })
        .unwrap();
    assert_eq!(
        saved.hostnames,
        vec!["*.example.com", "-pay.example.com", "api.example.com:8443"]
    );
    assert_eq!(f.get_mitm_settings().unwrap(), saved);
    drop(f);
    // Kept across restarts.
    assert_eq!(env.facade().get_mitm_settings().unwrap(), saved);

    let err = env
        .facade()
        .set_mitm_settings(MitmSettings {
            enabled: true,
            hostnames: vec!["https://bad/path".into()],
            skip_server_cert_verify: false,
        })
        .unwrap_err();
    assert_eq!(err.code, ErrorCode::InvalidArgument);
}

#[test]
fn rules_crud_order_and_validation() {
    let env = Env::new();
    let f = env.facade();
    assert!(f.list_http_rules().unwrap().is_empty());

    let a = f
        .save_http_rule(HttpRuleView {
            reject: HttpRejectVariant::RejectDict,
            ..rule(HttpRuleKind::Reject, "^https://ads\\.example\\.com/")
        })
        .unwrap();
    let b = f
        .save_http_rule(HttpRuleView {
            value: "https://new.example.com/$1".into(),
            ..rule(HttpRuleKind::Redirect, "^https://old\\.example\\.com/(.*)")
        })
        .unwrap();
    let c = f
        .save_http_rule(header(
            HttpRulePhase::Request,
            HttpHeaderOpKind::Add,
            "X-Test",
            "1",
        ))
        .unwrap();
    let list = f.list_http_rules().unwrap();
    assert_eq!(
        list.iter().map(|r| r.id.as_str()).collect::<Vec<_>>(),
        vec![a.as_str(), b.as_str(), c.as_str()]
    );
    assert!(list.iter().all(|r| r.origin == "用户规则"));
    // A redirect saved without a status is a 302.
    assert_eq!(list[1].status, 302);

    f.move_http_rule(c.clone(), 0).unwrap();
    f.move_http_rule(a.clone(), 99).unwrap();
    let ids: Vec<String> = f
        .list_http_rules()
        .unwrap()
        .into_iter()
        .map(|r| r.id)
        .collect();
    assert_eq!(ids, vec![c.clone(), b.clone(), a.clone()]);

    // Update keeps the place in the list.
    let mut edit = f.list_http_rules().unwrap()[1].clone();
    edit.value = "https://other.example.com/$1".into();
    edit.enabled = false;
    assert_eq!(f.save_http_rule(edit).unwrap(), b);
    let again = f.list_http_rules().unwrap();
    assert_eq!(again[1].id, b);
    assert!(!again[1].enabled);
    assert_eq!(again[1].value, "https://other.example.com/$1");

    f.delete_http_rule(b.clone()).unwrap();
    assert_eq!(f.list_http_rules().unwrap().len(), 2);
    assert_eq!(
        f.delete_http_rule(b).unwrap_err().code,
        ErrorCode::InvalidArgument
    );

    for bad in [
        rule(HttpRuleKind::Reject, ""),
        rule(HttpRuleKind::Reject, "(?=look)"),
        rule(HttpRuleKind::Reject, "(a)\\1"),
        rule(HttpRuleKind::Redirect, "^http://a/"),
        HttpRuleView {
            status: 301,
            value: "https://b/".into(),
            ..rule(HttpRuleKind::Redirect, "^http://a/")
        },
        header(
            HttpRulePhase::Request,
            HttpHeaderOpKind::Add,
            "Bad Name",
            "v",
        ),
        header(HttpRulePhase::Request, HttpHeaderOpKind::Add, "X", "a\r\nb"),
        HttpRuleView {
            regex: "(".into(),
            ..rule(HttpRuleKind::Body, "^http://a/")
        },
        HttpRuleView {
            id: "missing".into(),
            ..rule(HttpRuleKind::Reject, "^http://a/")
        },
    ] {
        assert_eq!(
            f.save_http_rule(bad.clone()).unwrap_err().code,
            ErrorCode::InvalidArgument,
            "{bad:?}"
        );
    }
    drop(f);
    assert_eq!(env.facade().list_http_rules().unwrap().len(), 2);
}

#[test]
fn rules_and_mitm_compile_into_runtime() {
    let env = Env::new();
    let f = env.facade();
    let rep = f
        .import_subscription(fixture("uri/valid_plain.txt"), None)
        .unwrap();
    f.compile_and_activate(rep.profile_id).unwrap();
    assert!(runtime_of(&env.shared).http.is_none());

    f.save_http_rule(HttpRuleView {
        reject: HttpRejectVariant::RejectImg,
        ..rule(HttpRuleKind::Reject, "^https://ads\\.example\\.com/")
    })
    .unwrap();
    f.save_http_rule(header(
        HttpRulePhase::Response,
        HttpHeaderOpKind::Set,
        "Cache-Control",
        "no-store",
    ))
    .unwrap();
    f.save_http_rule(HttpRuleView {
        value: "{\"ok\":true}".into(),
        content_type: "application/json".into(),
        ..rule(HttpRuleKind::MapLocal, "^https://api\\.example\\.com/mock")
    })
    .unwrap();
    let off = f
        .save_http_rule(HttpRuleView {
            enabled: false,
            ..rule(HttpRuleKind::Reject, "^https://off\\.example\\.com/")
        })
        .unwrap();
    assert!(!off.is_empty());

    // Each save recompiles the active profile.
    let http = runtime_of(&env.shared).http.unwrap();
    assert!(!http.mitm.enabled);
    let actions: Vec<&HttpAction> = http.rules.iter().map(|r| &r.action).collect();
    assert_eq!(actions.len(), 4, "{actions:?}");
    assert_eq!(*actions[0], HttpAction::Reject(HttpRejectKind::RejectImg));
    // `Set` is delete + add.
    assert_eq!(
        *actions[1],
        HttpAction::Header {
            phase: HttpPhase::Response,
            op: HttpHeaderOp::Del {
                name: "Cache-Control".into()
            }
        }
    );
    assert_eq!(
        *actions[2],
        HttpAction::Header {
            phase: HttpPhase::Response,
            op: HttpHeaderOp::Add {
                name: "Cache-Control".into(),
                value: "no-store".into()
            }
        }
    );
    let HttpAction::MapLocal(ml) = actions[3] else {
        panic!("{:?}", actions[3]);
    };
    assert_eq!(ml.status, 200);
    assert_eq!(ml.body, HttpMapBody::Inline(b"{\"ok\":true}".to_vec()));
    assert_eq!(
        ml.headers,
        vec![("Content-Type".to_string(), "application/json".to_string())]
    );
    assert_eq!(http.rules[0].source, "用户规则 #1");
    assert_eq!(http.rules[3].source, "用户规则 #3");

    f.set_mitm_settings(MitmSettings {
        enabled: true,
        hostnames: vec!["*.example.com".into(), "-pay.example.com".into()],
        skip_server_cert_verify: false,
    })
    .unwrap();
    let http = runtime_of(&env.shared).http.unwrap();
    assert!(http.mitm.enabled);
    assert_eq!(
        http.mitm.hostnames,
        vec!["*.example.com", "-pay.example.com"]
    );

    // Only exclusions: nothing to decrypt.
    f.set_mitm_settings(MitmSettings {
        enabled: true,
        hostnames: vec!["-pay.example.com".into()],
        skip_server_cert_verify: false,
    })
    .unwrap();
    assert!(!runtime_of(&env.shared).http.unwrap().mitm.enabled);

    // No rules and MITM off: no HTTP section at all.
    f.set_mitm_settings(MitmSettings::default()).unwrap();
    for r in f.list_http_rules().unwrap() {
        f.delete_http_rule(r.id).unwrap();
    }
    assert!(runtime_of(&env.shared).http.is_none());
}

#[test]
fn tester_follows_engine_order() {
    let env = Env::new();
    let f = env.facade();
    f.save_http_rule(HttpRuleView {
        value: "https://api.example.com/v2/$1".into(),
        ..rule(
            HttpRuleKind::UrlRewrite,
            "^https://api\\.example\\.com/v1/(.*)",
        )
    })
    .unwrap();
    // Never reached: URL-class rules are first-match.
    f.save_http_rule(rule(
        HttpRuleKind::Reject,
        "^https://api\\.example\\.com/v1/",
    ))
    .unwrap();
    f.save_http_rule(header(
        HttpRulePhase::Request,
        HttpHeaderOpKind::Delete,
        "Cookie",
        "",
    ))
    .unwrap();
    f.save_http_rule(header(
        HttpRulePhase::Request,
        HttpHeaderOpKind::Replace,
        "User-Agent",
        "Test/1",
    ))
    .unwrap();
    f.save_http_rule(HttpRuleView {
        regex: "\\d+".into(),
        value: "#".into(),
        ..header(
            HttpRulePhase::Request,
            HttpHeaderOpKind::ReplaceRegex,
            "X-Id",
            "",
        )
    })
    .unwrap();
    f.save_http_rule(HttpRuleView {
        phase: HttpRulePhase::Response,
        regex: "\"vip\":false".into(),
        value: "\"vip\":true".into(),
        ..rule(HttpRuleKind::Body, "^https://api\\.example\\.com/v2/")
    })
    .unwrap();
    // Matches only the old URL: must not run after the rewrite.
    f.save_http_rule(header(
        HttpRulePhase::Request,
        HttpHeaderOpKind::Add,
        "X-Old",
        "1",
    ))
    .unwrap();
    let mut last = f.list_http_rules().unwrap().pop().unwrap();
    last.pattern = "/v1/".into();
    f.save_http_rule(last).unwrap();

    let res = f
        .test_http_rules(HttpTestInput {
            headers: vec![
                field("Cookie", "a=1"),
                field("User-Agent", "Real"),
                field("X-Id", "a12b3"),
            ],
            response_headers: vec![field("Content-Type", "application/json")],
            response_body: Some("{\"vip\":false,\"n\":1}".into()),
            ..input("https://api.example.com/v1/user?id=7")
        })
        .unwrap();
    assert!(res.local_response.is_none());
    assert_eq!(res.final_url, "https://api.example.com/v2/user?id=7");
    assert_eq!(
        names(&res.request_headers),
        vec!["User-Agent: Test/1", "X-Id: a#b#"]
    );
    assert_eq!(res.response_body.as_deref(), Some("{\"vip\":true,\"n\":1}"));
    let kinds: Vec<HttpRuleKind> = res.steps.iter().map(|s| s.kind).collect();
    assert_eq!(
        kinds,
        vec![
            HttpRuleKind::UrlRewrite,
            HttpRuleKind::Header,
            HttpRuleKind::Header,
            HttpRuleKind::Header,
            HttpRuleKind::Body,
        ]
    );
    assert!(res.steps[4].effect.contains('1'), "{:?}", res.steps[4]);
    assert!(res.skipped.is_empty());

    // A local answer stops everything else.
    f.save_http_rule(HttpRuleView {
        reject: HttpRejectVariant::RejectDict,
        ..rule(HttpRuleKind::Reject, "^https://ads\\.example\\.com/")
    })
    .unwrap();
    let res = f
        .test_http_rules(input("https://ads.example.com/a.js"))
        .unwrap();
    let local = res.local_response.unwrap();
    assert_eq!(local.status, 200);
    assert_eq!(local.body, "{}");
    assert_eq!(
        names(&local.headers),
        vec!["Content-Type: application/json"]
    );
    assert_eq!(res.steps.len(), 1);

    // Redirect templates use the URL regex's groups.
    f.save_http_rule(HttpRuleView {
        status: 307,
        value: "https://new.example.com/$1".into(),
        ..rule(HttpRuleKind::Redirect, "^http://old\\.example\\.com/(.*)$")
    })
    .unwrap();
    let res = f
        .test_http_rules(input("http://old.example.com/a/b"))
        .unwrap();
    let local = res.local_response.unwrap();
    assert_eq!(local.status, 307);
    assert_eq!(
        names(&local.headers),
        vec!["Location: https://new.example.com/a/b"]
    );

    // No match at all.
    let res = f
        .test_http_rules(input("https://elsewhere.example.org/"))
        .unwrap();
    assert!(res.steps.is_empty());
    assert!(res.local_response.is_none());

    assert_eq!(
        f.test_http_rules(input("ftp://x/")).unwrap_err().code,
        ErrorCode::InvalidArgument
    );
}

#[test]
fn reject_drop_closes_without_answer() {
    let env = Env::new();
    let f = env.facade();
    f.save_http_rule(HttpRuleView {
        reject: HttpRejectVariant::RejectDrop,
        ..rule(HttpRuleKind::Reject, "^https://t\\.example\\.com/")
    })
    .unwrap();
    let local = f
        .test_http_rules(input("https://t.example.com/p"))
        .unwrap()
        .local_response
        .unwrap();
    assert!(local.closed);
}

#[test]
fn m45_rules_are_migrated_and_old_interfaces_still_work() {
    let env = Env::new();
    {
        let store =
            aether_storage::Storage::open(env.base.join("data").join("control.sqlite")).unwrap();
        for (id, pattern, action, repl) in [
            ("rw-1-1", "http://ads.example.com/*", "reject-dict", None),
            (
                "rw-1-2",
                "http://old.example.com/*",
                "302",
                Some("https://new.example.com/"),
            ),
            (
                "rw-1-3",
                "http://api.example.com/*",
                "header-replace",
                Some("User-Agent: Test/1"),
            ),
        ] {
            store
                .insert_rewrite_rule(&aether_storage::StoredRewriteRule {
                    id: id.into(),
                    pattern: pattern.into(),
                    action: action.into(),
                    replacement: repl.map(Into::into),
                    enabled: true,
                })
                .unwrap();
        }
    }
    let f = env.facade();

    // The old view shows the rules as written.
    let old = f.list_rewrite_rules().unwrap();
    assert_eq!(old.len(), 3);
    assert_eq!(old[0].pattern, "http://ads.example.com/*");
    assert_eq!(
        old[1].replacement.as_deref(),
        Some("https://new.example.com/")
    );

    // The new view has them as regex rules.
    let new = f.list_http_rules().unwrap();
    assert_eq!(new.len(), 3);
    assert!(new.iter().all(|r| r.origin == "旧改写规则"));
    assert_eq!(new[0].pattern, "(?i)^http://ads\\.example\\.com/.*$");
    assert_eq!(new[0].reject, HttpRejectVariant::RejectDict);
    assert_eq!(new[1].kind, HttpRuleKind::Redirect);
    assert_eq!(new[1].status, 302);
    assert_eq!(new[2].header_op, HttpHeaderOpKind::Set);
    assert_eq!(new[2].header_name, "User-Agent");

    // Nothing left in the old table, and a restart does not duplicate.
    let store =
        aether_storage::Storage::open(env.base.join("data").join("control.sqlite")).unwrap();
    assert!(store.list_rewrite_rules().unwrap().is_empty());
    drop(store);
    drop(f);
    let f = env.facade();
    assert_eq!(f.list_http_rules().unwrap().len(), 3);

    // Both testers agree, case-insensitive like M4.5.
    let res = f
        .test_rewrite_url("HTTP://ADS.EXAMPLE.COM/x".into())
        .unwrap();
    assert!(res.matched);
    assert_eq!(res.rule_id.as_deref(), Some("rw-1-1"));
    let res = f
        .test_http_rules(input("HTTP://ADS.EXAMPLE.COM/x"))
        .unwrap();
    assert_eq!(res.local_response.unwrap().body, "{}");
    assert_eq!(res.steps[0].origin, "旧改写规则");

    // Old add goes through the new store and still feeds inbound.conf.
    let id = f
        .add_rewrite_rule("http://t.example.com/*".into(), "reject-200".into(), None)
        .unwrap();
    assert_eq!(f.list_http_rules().unwrap().len(), 4);
    let conf = std::fs::read_to_string(env.shared.join("state").join("inbound.conf")).unwrap();
    assert!(conf.contains(&format!("rewrite={id}\thttp://t.example.com/*\treject-200")));

    // Editing a migrated rule makes it a user rule; it leaves the old list.
    let mut r = f.list_http_rules().unwrap()[0].clone();
    r.reject = HttpRejectVariant::RejectArray;
    f.save_http_rule(r).unwrap();
    assert_eq!(f.list_http_rules().unwrap()[0].origin, "用户规则");
    assert_eq!(f.list_rewrite_rules().unwrap().len(), 3);
    // Switching one off keeps it a migrated rule.
    let mut r = f.list_http_rules().unwrap()[1].clone();
    r.enabled = false;
    f.save_http_rule(r).unwrap();
    let old = f.list_rewrite_rules().unwrap();
    assert_eq!(old.len(), 3);
    assert!(!old[0].enabled);

    f.delete_rewrite_rule(id).unwrap();
    assert_eq!(f.list_http_rules().unwrap().len(), 3);
    // The old delete only reaches migrated rules.
    let user_id = f.list_http_rules().unwrap()[0].id.clone();
    assert_eq!(
        f.delete_rewrite_rule(user_id).unwrap_err().code,
        ErrorCode::InvalidArgument
    );
}

#[test]
fn restoring_a_version_brings_rules_back() {
    let env = Env::new();
    let f = env.facade();
    let rep = f
        .import_subscription(fixture("uri/valid_plain.txt"), None)
        .unwrap();
    f.compile_and_activate(rep.profile_id).unwrap();
    f.save_http_rule(rule(HttpRuleKind::Reject, "^https://a\\.example\\.com/"))
        .unwrap();
    f.set_mitm_settings(MitmSettings {
        enabled: true,
        hostnames: vec!["a.example.com".into()],
        skip_server_cert_verify: false,
    })
    .unwrap();
    // Rule edits merge into one version; the import made the one before.
    let versions = f.list_config_versions().unwrap();
    let with_rule = versions[0].id.clone();
    let without = versions[1].id.clone();

    f.restore_config_version(without).unwrap();
    assert!(f.list_http_rules().unwrap().is_empty());
    assert!(!f.get_mitm_settings().unwrap().enabled);
    assert!(runtime_of(&env.shared).http.is_none());

    f.restore_config_version(with_rule).unwrap();
    assert_eq!(f.list_http_rules().unwrap().len(), 1);
    assert!(f.get_mitm_settings().unwrap().enabled);
    let http = runtime_of(&env.shared).http.unwrap();
    assert_eq!(http.rules.len(), 1);
    assert!(http.mitm.enabled);
}
