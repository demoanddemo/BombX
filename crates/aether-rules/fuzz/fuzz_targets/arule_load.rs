#![no_main]

use aether_rules::{MatchDecision, MatchInput, Network};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(matcher) = aether_rules::RuleMatcher::from_bytes(data.to_vec(), None) {
        let _ = matcher.decide(Some("www.example.com"), None);
        // v2: exercise COMPLEX evaluation with every input field set.
        let input = MatchInput {
            host: Some("ad1.example.com"),
            dst_ip: None,
            dst_port: Some(443),
            network: Some(Network::Udp),
            process: Some("Telegram"),
            user_agent: Some("curl/8.4.0"),
        };
        if let MatchDecision::NeedResolve(best) = matcher.decide_input(&input) {
            let _ = matcher.decide_after_resolve_input(&input, best, "10.0.0.1".parse().ok());
            let _ = matcher.decide_after_resolve_input(&input, best, None);
        }
    }
});
