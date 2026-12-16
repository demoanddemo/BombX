//! Benchmark harness for `rules.arule` (`scripts/gates/m1.sh`).
//!
//! Usage:
//!   cargo run --release -p aether-rules --all-features --example arule_bench -- \
//!     --rules 100000 [--complex 500] --json target/gates/arule_bench.json
//!
//! `--complex N` puts N `COMPLEX` rules (40% `DOMAIN-REGEX`, the rest
//! `AND(DOMAIN-SUFFIX, DST-PORT)`, none matching the queries) in front of the
//! workload, so every lookup scans all of them (worst case, ADR-0012).

#[cfg(all(feature = "compiler", feature = "mmap-reader"))]
mod bench_impl {
    use std::hint::black_box;
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
    use std::path::PathBuf;
    use std::time::Instant;

    use aether_rules::{
        CompileOptions, MatchInput, Network, RuleExpr, RuleMatcher, SourceRule, compile_rules,
    };

    pub fn run() -> Result<(), String> {
        let mut rule_count: usize = 100_000;
        let mut json_out: Option<PathBuf> = None;
        let mut complex_count: usize = 0;

        let mut args = std::env::args().skip(1);
        while let Some(arg) = args.next() {
            match arg.as_str() {
                "--rules" => {
                    let val = args
                        .next()
                        .ok_or_else(|| "--rules requires a value".to_string())?;
                    rule_count = val
                        .parse::<usize>()
                        .map_err(|e| format!("invalid --rules '{val}': {e}"))?;
                }
                "--complex" => {
                    let val = args
                        .next()
                        .ok_or_else(|| "--complex requires a value".to_string())?;
                    complex_count = val
                        .parse::<usize>()
                        .map_err(|e| format!("invalid --complex '{val}': {e}"))?;
                }
                "--json" => {
                    let val = args
                        .next()
                        .ok_or_else(|| "--json requires a path".to_string())?;
                    json_out = Some(PathBuf::from(val));
                }
                other => {
                    return Err(format!("unknown argument: {other}"));
                }
            }
        }

        let mut rules = generate_complex(complex_count);
        rules.extend(generate_workload(rule_count));
        let opts = CompileOptions {
            generation: 1,
            groups: vec!["Proxy".to_string(), "Media".to_string()],
            ..Default::default()
        };

        let t_compile = Instant::now();
        let compiled =
            compile_rules(&rules, &opts).map_err(|e| format!("compile_rules failed: {e}"))?;
        let compile_ms = t_compile.elapsed().as_millis() as u64;
        let arule_bytes = compiled.bytes.len();

        let tmp_path = std::env::temp_dir().join(format!(
            "aether_arule_bench_{}_{}.arule",
            std::process::id(),
            rule_count
        ));
        std::fs::write(&tmp_path, &compiled.bytes)
            .map_err(|e| format!("failed writing temp arule file: {e}"))?;
        drop(compiled);

        let dirty_before = read_private_dirty_bytes();
        let matcher = RuleMatcher::from_file(&tmp_path, Some(1))
            .map_err(|e| format!("RuleMatcher::from_file failed: {e}"))?;

        // Build deterministic query mix (exact hit, suffix hit, miss, IPv4 hit, IPv6 hit).
        let queries: Vec<(Option<String>, Option<IpAddr>)> = vec![
            (Some("exact-0.bench.example".to_string()), None),
            (Some("sub.suf-100.bench.example".to_string()), None),
            (Some("miss.unmatched.invalid".to_string()), None),
            (
                Some("sub.suf-5000.bench.example".to_string()),
                Some(IpAddr::V4(Ipv4Addr::new(10, 1, 2, 3))),
            ),
            (None, Some(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 7)))),
            (
                None,
                Some(IpAddr::V6(Ipv6Addr::new(0x2001, 0x0db8, 0, 1, 0, 0, 0, 1))),
            ),
        ];

        // Warm up caches.
        for _ in 0..2000 {
            for (h, ip) in &queries {
                let _ = black_box(matcher.decide_input(&input(h.as_deref(), *ip)));
            }
        }

        // Measure in batches of 64 lookups to avoid coarse timer quantization.
        const BATCH: usize = 64;
        const SAMPLES: usize = 2000;
        let mut per_lookup_ns: Vec<f64> = Vec::with_capacity(SAMPLES);
        let qlen = queries.len();

        for s in 0..SAMPLES {
            let start = Instant::now();
            for b in 0..BATCH {
                let idx = (s * BATCH + b) % qlen;
                if let Some((h, ip)) = queries.get(idx) {
                    let _ = black_box(matcher.decide_input(&input(h.as_deref(), *ip)));
                }
            }
            let elapsed_ns = start.elapsed().as_nanos() as f64;
            per_lookup_ns.push(elapsed_ns / (BATCH as f64));
        }

        let dirty_after = read_private_dirty_bytes();
        let dirty_rss_delta_bytes = dirty_after.saturating_sub(dirty_before);

        drop(matcher);
        let _ = std::fs::remove_file(&tmp_path);

        per_lookup_ns.sort_by(|a, b| a.total_cmp(b));
        let p50_ns = percentile(&per_lookup_ns, 0.50);
        let p99_ns = percentile(&per_lookup_ns, 0.99);

        let report = format!(
            "{{\n  \"rules\": {rule_count},\n  \"complex_rules\": {complex_count},\n  \"arule_bytes\": {arule_bytes},\n  \"compile_ms\": {compile_ms},\n  \"p50_ns\": {p50_ns:.1},\n  \"p99_ns\": {p99_ns:.1},\n  \"dirty_rss_delta_bytes\": {dirty_rss_delta_bytes}\n}}\n"
        );

        if let Some(path) = json_out {
            if let Some(parent) = path.parent()
                && !parent.as_os_str().is_empty()
            {
                std::fs::create_dir_all(parent)
                    .map_err(|e| format!("failed creating parent dir: {e}"))?;
            }
            std::fs::write(&path, &report)
                .map_err(|e| format!("failed writing json report: {e}"))?;
        }
        print!("{report}");
        Ok(())
    }

    fn input(host: Option<&str>, ip: Option<IpAddr>) -> MatchInput<'_> {
        MatchInput {
            host,
            dst_ip: ip,
            dst_port: Some(443),
            network: Some(Network::Tcp),
            ..Default::default()
        }
    }

    fn generate_complex(n: usize) -> Vec<SourceRule> {
        (0..n)
            .map(|i| {
                let expr = if i % 5 < 2 {
                    RuleExpr::DomainRegex(format!(r"^cx{i}-[a-z]+\.regex\.invalid$"))
                } else {
                    RuleExpr::And(vec![
                        RuleExpr::DomainSuffix(format!("cx{i}.complex.invalid")),
                        RuleExpr::DstPort(vec![(443, 443), (8443, 8443)]),
                    ])
                };
                SourceRule::Complex {
                    expr,
                    target: "Proxy".to_string(),
                }
            })
            .collect()
    }

    fn percentile(sorted: &[f64], q: f64) -> f64 {
        if sorted.is_empty() {
            return 0.0;
        }
        let idx = ((sorted.len() as f64 - 1.0) * q).round() as usize;
        sorted
            .get(idx.min(sorted.len().saturating_sub(1)))
            .copied()
            .unwrap_or(0.0)
    }

    fn generate_workload(n: usize) -> Vec<SourceRule> {
        let mut rules = Vec::with_capacity(n.saturating_add(1));
        let kw_cap = n.min(16);
        let exact_count = n / 5;
        let ip_count = n / 10;
        let suffix_count = n.saturating_sub(exact_count + ip_count + kw_cap);

        for i in 0..exact_count {
            let target = if i % 3 == 0 { "DIRECT" } else { "Proxy" };
            rules.push(SourceRule::DomainExact {
                domain: format!("exact-{i}.bench.example"),
                target: target.to_string(),
            });
        }
        for i in 0..suffix_count {
            let target = if i % 2 == 0 { "Proxy" } else { "Media" };
            rules.push(SourceRule::DomainSuffix {
                suffix: format!("suf-{i}.bench.example"),
                target: target.to_string(),
            });
        }
        for i in 0..kw_cap {
            rules.push(SourceRule::DomainKeyword {
                keyword: format!("kw-tracker-{i}"),
                target: "REJECT".to_string(),
            });
        }
        for i in 0..ip_count {
            if i % 4 == 0 {
                let b = (i / 256) % 256;
                let c = i % 256;
                rules.push(SourceRule::IpCidr {
                    cidr: format!("2001:db8:{b:x}:{c:x}::/64"),
                    target: "Proxy".to_string(),
                    no_resolve: true,
                });
            } else {
                let a = 10 + (i / 65536) % 100;
                let b = (i / 256) % 256;
                let c = i % 256;
                rules.push(SourceRule::IpCidr {
                    cidr: format!("{a}.{b}.{c}.0/24"),
                    target: if i % 2 == 0 { "DIRECT" } else { "Proxy" }.to_string(),
                    no_resolve: true,
                });
            }
        }
        rules.push(SourceRule::Final {
            target: "Proxy".to_string(),
        });
        rules
    }

    fn read_private_dirty_bytes() -> u64 {
        #[cfg(target_os = "linux")]
        {
            if let Ok(text) = std::fs::read_to_string("/proc/self/smaps_rollup") {
                for line in text.lines() {
                    if let Some(rest) = line.strip_prefix("Private_Dirty:") {
                        let kb = rest
                            .split_whitespace()
                            .next()
                            .and_then(|v| v.parse::<u64>().ok())
                            .unwrap_or(0);
                        return kb.saturating_mul(1024);
                    }
                }
            }
            0
        }
        #[cfg(not(target_os = "linux"))]
        {
            0
        }
    }
}

fn main() {
    #[cfg(all(feature = "compiler", feature = "mmap-reader"))]
    {
        if let Err(err) = bench_impl::run() {
            eprintln!("arule_bench error: {err}");
            std::process::exit(1);
        }
    }
    #[cfg(not(all(feature = "compiler", feature = "mmap-reader")))]
    {
        eprintln!("arule_bench requires --all-features (compiler + mmap-reader)");
        std::process::exit(1);
    }
}
