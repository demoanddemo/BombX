//! `Env.js`-style environment detection (Q39 (a)): the same cross-app script,
//! run under each identity, must take the branch for that app and work end to
//! end through it. The helper below is written for this test in the style of
//! the common community `Env` class, not copied from it.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use aether_script::ScriptFlavor;
use common::*;

const ENV: &str = r#"
function Env(name) {
  this.name = name;
  this.isNode = () => typeof module !== 'undefined' && !!module.exports;
  this.isQuanX = () => typeof $task !== 'undefined';
  this.isSurge = () => typeof $environment !== 'undefined' && !!$environment['surge-version'];
  this.isLoon = () => typeof $loon !== 'undefined';
  this.isStash = () => typeof $environment !== 'undefined' && !!$environment['stash-version'];
  this.isShadowrocket = () => typeof $rocket !== 'undefined';
  this.app = () => this.isNode() ? 'Node' : this.isQuanX() ? 'QuanX' : this.isLoon() ? 'Loon'
      : this.isStash() ? 'Stash' : this.isShadowrocket() ? 'Shadowrocket' : this.isSurge() ? 'Surge' : 'unknown';
  this.getdata = (k) => this.isQuanX() ? $prefs.valueForKey(k) : $persistentStore.read(k);
  this.setdata = (v, k) => this.isQuanX() ? $prefs.setValueForKey(v, k) : $persistentStore.write(v, k);
  this.msg = (t, s, b) => this.isQuanX() ? $notify(t, s, b) : $notification.post(t, s, b);
  this.get = (opts, cb) => {
    if (this.isQuanX()) {
      $task.fetch(opts).then((r) => cb(null, { status: r.statusCode, headers: r.headers }, r.body), (e) => cb(e.error));
    } else {
      $httpClient.get(opts, cb);
    }
  };
  this.done = (v) => $done(v);
}
const $ = new Env('probe');
$.setdata('seen', 'flag');
$.get({ url: 'https://probe.example/ip' }, (err, resp, body) => {
  $.msg($.name, $.app(), body);
  console.log($.app(), $.getdata('flag'), resp.status, body);
  $.done();
});
"#;

#[test]
fn each_identity_takes_its_own_branch() {
    for (flavor, app) in [
        (ScriptFlavor::Surge, "Surge"),
        (ScriptFlavor::QuantumultX, "QuanX"),
        (ScriptFlavor::Loon, "Loon"),
    ] {
        let r = rig();
        r.net.ok("https://probe.example/ip", 200, &[], b"1.2.3.4");
        let out = ok(&r, cron_input(flavor, ENV));
        assert_eq!(
            first_log(&out),
            format!("{app} seen 200 1.2.3.4"),
            "{flavor:?}"
        );
        assert_eq!(r.notes.0.lock().unwrap()[0].1.subtitle, app);
    }
}

#[test]
fn no_node_or_browser_globals() {
    let r = rig();
    let src = r#"
        console.log([typeof module, typeof exports, typeof require, typeof process, typeof window,
                     typeof document, typeof fetch, typeof XMLHttpRequest, typeof print, typeof std, typeof os].join(','));
        $done();
    "#;
    let out = ok(&r, cron_input(ScriptFlavor::Surge, src));
    assert_eq!(
        first_log(&out),
        "undefined,undefined,undefined,undefined,undefined,undefined,undefined,undefined,undefined,undefined,undefined"
    );
}
