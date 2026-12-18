//! The limits that mirror `budgets.toml` (Q36) must keep the same values.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use aether_script::limits;

fn budget(key: &str) -> u64 {
    let text = include_str!("../../../budgets.toml");
    for line in text.lines() {
        let line = line.split('#').next().unwrap_or("").trim();
        if let Some((k, v)) = line.split_once('=') {
            if k.trim() == key {
                return v.trim().parse().unwrap();
            }
        }
    }
    panic!("{key} missing from budgets.toml");
}

#[test]
fn limits_match_budgets() {
    assert_eq!(
        limits::HEAP_LIMIT_BYTES as u64,
        budget("ios_script_heap_mib_max") * 1024 * 1024
    );
    assert_eq!(
        u64::from(limits::TIMEOUT_MS_MAX),
        budget("script_timeout_ms_max")
    );
    assert_eq!(
        limits::BODY_MAX_BYTES as u64,
        budget("http_body_buffer_kib_max") * 1024
    );
}
