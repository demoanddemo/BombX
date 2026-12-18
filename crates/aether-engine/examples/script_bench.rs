//! M4.15 T12: memory benchmark for typical scripts (JSON rewrite, binary body,
//! cron HTTP fetch + store), 1,000 runs each.
//!
//! `cargo run --release -p aether-engine --example script_bench -- --max-heap-mib 6`
//!
//! Reports Rust live/peak heap delta (counting allocator) and process RSS
//! before/after/delta, and exits 1 if any script fails or if the Rust heap
//! peak exceeds `--max-heap-mib`.

use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Instant;

use aether_script::{
    EngineConfig, FetchRequest, FetchResponse, MemoryStore, NoNotifier, ScriptAction, ScriptEngine,
    ScriptFlavor, ScriptHost, ScriptInput, ScriptKind, ScriptNetwork, ScriptRequest,
    ScriptResponse,
};

struct Counting;
static LIVE: AtomicUsize = AtomicUsize::new(0);
static PEAK: AtomicUsize = AtomicUsize::new(0);

fn record_peak(now: usize) {
    let mut prev = PEAK.load(Ordering::Relaxed);
    while now > prev {
        match PEAK.compare_exchange_weak(prev, now, Ordering::Relaxed, Ordering::Relaxed) {
            Ok(_) => break,
            Err(cur) => prev = cur,
        }
    }
}

// SAFETY: forwards every call to the system allocator unchanged and only
// tracks live / peak byte counters on the side.
#[allow(unsafe_code)]
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let now = LIVE.fetch_add(layout.size(), Ordering::Relaxed) + layout.size();
        record_peak(now);
        // SAFETY: same contract as the caller's.
        unsafe { System.alloc(layout) }
    }
    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        LIVE.fetch_sub(layout.size(), Ordering::Relaxed);
        // SAFETY: same contract as the caller's.
        unsafe { System.dealloc(ptr, layout) }
    }
    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        let old = layout.size();
        if new_size >= old {
            let diff = new_size - old;
            let now = LIVE.fetch_add(diff, Ordering::Relaxed) + diff;
            record_peak(now);
        } else {
            LIVE.fetch_sub(old - new_size, Ordering::Relaxed);
        }
        // SAFETY: same contract as the caller's.
        unsafe { System.realloc(ptr, layout, new_size) }
    }
}

#[global_allocator]
static GLOBAL: Counting = Counting;

struct BenchNetwork;

impl ScriptNetwork for BenchNetwork {
    fn fetch(&self, _req: FetchRequest) -> Result<FetchResponse, String> {
        Ok(FetchResponse {
            status: 200,
            headers: vec![("content-type".into(), "application/json".into())],
            body: br#"{"ok":true,"checked":1,"items":["a","b","c"]}"#.to_vec(),
        })
    }
}

fn arg(name: &str, default: f64) -> f64 {
    let args: Vec<String> = std::env::args().collect();
    args.iter()
        .position(|a| a == name)
        .and_then(|i| args.get(i + 1))
        .and_then(|v| v.parse().ok())
        .unwrap_or(default)
}

/// Reads current process RSS in KiB without extra crates or unsafe code.
fn current_rss_kib() -> Option<u64> {
    #[cfg(target_os = "linux")]
    {
        if let Ok(statm) = std::fs::read_to_string("/proc/self/statm") {
            let pages: u64 = statm.split_whitespace().nth(1)?.parse().ok()?;
            return Some(pages * 4);
        }
    }
    let pid = std::process::id().to_string();
    let out = std::process::Command::new("ps")
        .args(["-o", "rss=", "-p", &pid])
        .output()
        .ok()?;
    std::str::from_utf8(&out.stdout).ok()?.trim().parse().ok()
}

fn sample_json_body() -> Vec<u8> {
    let mut items = Vec::with_capacity(40);
    for i in 0..40 {
        let is_ad = i % 4 == 0;
        items.push(format!(
            r#"{{"id":{i},"title":"Item number {i} for benchmark payload","ad":{is_ad},"tags":["news","feed","tech"],"score":{score}}}"#,
            score = i * 3
        ));
    }
    format!(r#"{{"code":0,"items":[{}]}}"#, items.join(",")).into_bytes()
}

fn sample_binary_body() -> Vec<u8> {
    let mut data = vec![0x55u8; 16 * 1024];
    if let Some(head) = data.get_mut(..4) {
        head.copy_from_slice(&[0xDE, 0xAD, 0xBE, 0xEF]);
    }
    data
}

#[allow(
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss,
    clippy::cast_precision_loss
)]
fn main() {
    let max_heap_mib = arg("--max-heap-mib", 6.0);
    let iters = arg("--iters", 1000.0) as usize;

    let max_heap_bytes = (max_heap_mib * 1024.0 * 1024.0) as usize;
    let host = ScriptHost {
        network: Arc::new(BenchNetwork),
        store: Arc::new(MemoryStore::default()),
        notifier: Arc::new(NoNotifier),
    };
    let config = EngineConfig {
        heap_limit_bytes: max_heap_bytes,
        ..EngineConfig::default()
    };
    let engine = ScriptEngine::with_config(host, config);

    // Warm up runtime + worker thread once before snapshotting baselines.
    let _ = engine.run(ScriptInput::cron(
        "warmup",
        "$done({});",
        ScriptFlavor::Surge,
    ));

    let rss_before_kib = current_rss_kib().unwrap_or(0);
    let live_before = LIVE.load(Ordering::Relaxed);
    PEAK.store(live_before, Ordering::Relaxed);

    // 1. JSON rewrite (1000 runs)
    let json_body = sample_json_body();
    let json_script = r#"
        const obj = JSON.parse($response.body);
        obj.items = obj.items.filter(x => !x.ad);
        $done({ body: JSON.stringify(obj) });
    "#;
    let t0 = Instant::now();
    for _ in 0..iters {
        let input = ScriptInput {
            name: "bench-json".into(),
            kind: ScriptKind::Response,
            flavor: ScriptFlavor::Surge,
            source: json_script.into(),
            argument: None,
            timeout_ms: None,
            binary_body: false,
            request: Some(ScriptRequest {
                url: "https://api.example.test/feed".into(),
                method: "GET".into(),
                headers: Vec::new(),
                body: None,
            }),
            response: Some(ScriptResponse {
                status: 200,
                headers: vec![("content-type".into(), "application/json".into())],
                body: Some(json_body.clone()),
            }),
        };
        let out = match engine.run(input) {
            Ok(o) => o,
            Err(e) => {
                eprintln!("FAIL: json rewrite error: {e}");
                std::process::exit(1);
            }
        };
        match out.action {
            ScriptAction::Response(chg) => {
                let Some(b) = chg.body else {
                    eprintln!("FAIL: json rewrite returned no body");
                    std::process::exit(1);
                };
                if b.len() >= json_body.len() {
                    eprintln!("FAIL: json rewrite did not strip ads");
                    std::process::exit(1);
                }
            }
            other => {
                eprintln!("FAIL: unexpected json action: {other:?}");
                std::process::exit(1);
            }
        }
    }
    let json_ms = t0.elapsed().as_secs_f64() * 1000.0;

    // 2. Binary body rewrite (1000 runs)
    let bin_body = sample_binary_body();
    let bin_script = r#"
        const b = $response.body;
        b[0] = 0xCA; b[1] = 0xFE; b[2] = 0xBA; b[3] = 0xBE;
        $done({ body: b });
    "#;
    let t1 = Instant::now();
    for _ in 0..iters {
        let input = ScriptInput {
            name: "bench-bin".into(),
            kind: ScriptKind::Response,
            flavor: ScriptFlavor::Surge,
            source: bin_script.into(),
            argument: None,
            timeout_ms: None,
            binary_body: true,
            request: Some(ScriptRequest {
                url: "https://cdn.example.test/chunk.bin".into(),
                method: "GET".into(),
                headers: Vec::new(),
                body: None,
            }),
            response: Some(ScriptResponse {
                status: 200,
                headers: vec![("content-type".into(), "application/octet-stream".into())],
                body: Some(bin_body.clone()),
            }),
        };
        let out = match engine.run(input) {
            Ok(o) => o,
            Err(e) => {
                eprintln!("FAIL: binary body error: {e}");
                std::process::exit(1);
            }
        };
        match out.action {
            ScriptAction::Response(chg) => {
                let Some(b) = chg.body else {
                    eprintln!("FAIL: binary rewrite returned no body");
                    std::process::exit(1);
                };
                if b.get(..4) != Some(&[0xCA, 0xFE, 0xBA, 0xBE][..]) {
                    eprintln!("FAIL: binary rewrite header mismatch");
                    std::process::exit(1);
                }
            }
            other => {
                eprintln!("FAIL: unexpected binary action: {other:?}");
                std::process::exit(1);
            }
        }
    }
    let bin_ms = t1.elapsed().as_secs_f64() * 1000.0;

    // 3. Cron fetch + persistentStore (1000 runs)
    let cron_script = r#"
        $httpClient.get("https://api.example.test/checkin", function(err, resp, data) {
            if (!err && resp && resp.status === 200) {
                const prev = parseInt($persistentStore.read("count") || "0", 10);
                $persistentStore.write(String(prev + 1), "count");
            }
            $done({});
        });
    "#;
    let t2 = Instant::now();
    for _ in 0..iters {
        let input = ScriptInput::cron("bench-cron", cron_script, ScriptFlavor::Surge);
        if let Err(e) = engine.run(input) {
            eprintln!("FAIL: cron fetch error: {e}");
            std::process::exit(1);
        }
    }
    let cron_ms = t2.elapsed().as_secs_f64() * 1000.0;

    let peak_delta = PEAK.load(Ordering::Relaxed).saturating_sub(live_before);
    let live_after = LIVE.load(Ordering::Relaxed).saturating_sub(live_before);
    let rss_after_kib = current_rss_kib().unwrap_or(0);
    let rss_delta_kib = rss_after_kib.saturating_sub(rss_before_kib);

    engine.shutdown();

    let peak_mib = peak_delta as f64 / (1024.0 * 1024.0);
    let live_mib = live_after as f64 / (1024.0 * 1024.0);
    let rss_before_mib = rss_before_kib as f64 / 1024.0;
    let rss_after_mib = rss_after_kib as f64 / 1024.0;
    let rss_delta_mib = rss_delta_kib as f64 / 1024.0;

    println!(
        "script bench ({iters} runs x 3): json={:.1}ms ({:.2}ms/run), binary={:.1}ms ({:.2}ms/run), cron={:.1}ms ({:.2}ms/run)",
        json_ms,
        json_ms / iters as f64,
        bin_ms,
        bin_ms / iters as f64,
        cron_ms,
        cron_ms / iters as f64,
    );
    println!(
        "memory: rust_heap_peak={peak_mib:.2} MiB, rust_heap_live={live_mib:.2} MiB (limit {max_heap_mib:.2} MiB), rss={rss_before_mib:.2}->{rss_after_mib:.2} MiB (delta {rss_delta_mib:+.2} MiB)"
    );

    if peak_mib > max_heap_mib {
        eprintln!("FAIL: rust heap peak {peak_mib:.2} MiB > {max_heap_mib:.2} MiB");
        std::process::exit(1);
    }
}
