//! DNS wire codec, Fake-IP bidirectional LRU pool, bypass policies, and DoH/DoT resolver.

pub mod fake_ip;
pub mod policy;
pub mod resolver;
pub mod wire;

pub use fake_ip::{FakeIpPool, is_fake_ip};
pub use policy::{is_bypass_ip, is_captive_portal_domain, should_block_ipv6_packet};
pub use resolver::{DnsEngine, DnsHandleOutcome, DnsUpstream, exchange_dns, parse_http_dns_body};
pub use wire::{
    DnsQuestion, QCLASS_IN, QTYPE_A, QTYPE_AAAA, QTYPE_CNAME, build_a_response,
    build_aaaa_response, build_empty_noerror_response, build_query, extract_answer_ips,
    parse_question,
};
