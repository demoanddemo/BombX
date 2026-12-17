//! A8: memory of the smart-routing stats table at its design size
//! (2,000 sites x 20 nodes), measured with a counting allocator.
//!
//! `cargo run --release -p aether-engine --example smart_stats_bench -- --sites 2000 --nodes 20 --max-mib 4`
//! Exits 1 when the live heap exceeds `--max-mib`.

use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicUsize, Ordering};

use aether_engine::smart::StatsTable;
use aether_engine::smart::stats::Sample;

struct Counting;
static LIVE: AtomicUsize = AtomicUsize::new(0);

// SAFETY: forwards every call to the system allocator unchanged and only
// keeps a byte counter on the side.
#[allow(unsafe_code)]
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        LIVE.fetch_add(layout.size(), Ordering::Relaxed);
        // SAFETY: same contract as the caller's.
        unsafe { System.alloc(layout) }
    }
    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        LIVE.fetch_sub(layout.size(), Ordering::Relaxed);
        // SAFETY: same contract as the caller's.
        unsafe { System.dealloc(ptr, layout) }
    }
    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        LIVE.fetch_sub(layout.size(), Ordering::Relaxed);
        LIVE.fetch_add(new_size, Ordering::Relaxed);
        // SAFETY: same contract as the caller's.
        unsafe { System.realloc(ptr, layout, new_size) }
    }
}

#[global_allocator]
static GLOBAL: Counting = Counting;

fn arg(name: &str, default: f64) -> f64 {
    let args: Vec<String> = std::env::args().collect();
    args.iter()
        .position(|a| a == name)
        .and_then(|i| args.get(i + 1))
        .and_then(|v| v.parse().ok())
        .unwrap_or(default)
}

#[allow(
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss,
    clippy::cast_precision_loss
)]
fn main() {
    let sites = arg("--sites", 2000.0) as usize;
    let nodes = arg("--nodes", 20.0) as usize;
    let max_mib = arg("--max-mib", 4.0);
    let before = LIVE.load(Ordering::Relaxed);
    let mut t = StatsTable::new();
    let mut now = 1_000_000u64;
    for s in 0..sites {
        let site = format!("site-number-{s}.example.com");
        for n in 0..nodes {
            let node = format!("node-{n}-hk-iplc-0{n}");
            t.record(
                &node,
                &site,
                Sample {
                    connect_ms: Some(80),
                    ttfb_ms: Some(120),
                    ok: true,
                    bytes: 300_000,
                    transfer_ms: 400,
                },
                false,
                now,
            );
            now += 1;
        }
    }
    let live = LIVE.load(Ordering::Relaxed) - before;
    let mib = live as f64 / (1024.0 * 1024.0);
    let encoded = t.encode(now).len();
    println!(
        "smart stats: {} site entries, live heap {:.2} MiB (limit {max_mib} MiB), persisted {:.2} MiB",
        t.site_entry_count(),
        mib,
        encoded as f64 / (1024.0 * 1024.0)
    );
    if mib > max_mib {
        eprintln!("FAIL: stats table {mib:.2} MiB > {max_mib} MiB");
        std::process::exit(1);
    }
}
