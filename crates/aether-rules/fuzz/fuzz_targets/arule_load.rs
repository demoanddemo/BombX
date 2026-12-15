#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(matcher) = aether_rules::RuleMatcher::from_bytes(data.to_vec(), None) {
        let _ = matcher.decide(Some("www.example.com"), None);
    }
});
