//! `rules.arule` v2 compiler (control plane, feature `compiler`).
//!
//! Strictly implements `docs/ARULE_FORMAT.md` §2–§3, §5–§6:
//! - Deterministic byte-for-byte output for identical inputs and `generation`.
//! - Priority-aware `O(N log N)` sweep-line IPv4/IPv6 interval splitting.
//! - FST construction for reversed exact (`E`) and suffix (`S`) domain keys.
//! - Full BLAKE3 checksum over the entire blob (bytes `64..96` zeroed).

use std::cmp::Reverse;
use std::collections::{BTreeMap, BinaryHeap, HashMap};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use crate::format::{
    COMPLEX_ENTRY_SIZE, COMPLEX_FLAG_RESOLVING_IP, COMPLEX_MAX_PROGRAM_LEN, COMPLEX_MAX_REGEX,
    COMPLEX_MAX_REGEX_LEN, COMPLEX_MAX_RULES, COMPLEX_MAX_STACK, FORMAT_VERSION, FST_KEY_EXACT,
    FST_KEY_SUFFIX, HEADER_SIZE, MAGIC, NO_PRIORITY, SECTION_ALIGN, SECTION_COUNT_V2, SectionKind,
    offset, op,
};
use crate::types::{
    Action, AruleError, AruleHeader, CompileWarning, CompileWarningCode, GeoSiteEntry, Network,
    REVERSED_KEY_BUF_LEN, RuleExpr, SectionSlot, SourceRule, write_reversed_domain_key,
};

/// Optional external expansion tables and metadata for [`compile_rules`].
#[derive(Debug, Clone, Default)]
pub struct CompileOptions {
    pub generation: u64,
    /// Ordered policy group names; group at index `i` maps to `Action::ProxyGroup(i as u32)`.
    pub groups: Vec<String>,
    /// Optional `RULE-SET` expansions (name -> rules).
    pub rule_sets: HashMap<String, Vec<SourceRule>>,
    /// Optional `GEOIP` expansions (uppercase country code -> CIDR strings).
    pub geoip: HashMap<String, Vec<String>>,
    /// Optional `GEOSITE` expansions (lowercase site code -> entries).
    pub geosite: HashMap<String, Vec<GeoSiteEntry>>,
    /// Optional `IP-ASN` expansions (AS number -> CIDR strings).
    pub asn: HashMap<u32, Vec<String>>,
}

/// Result of compiling an ordered rule list into `rules.arule` v1 bytes.
#[derive(Debug, Clone)]
pub struct CompileOutput {
    pub bytes: Vec<u8>,
    pub header: AruleHeader,
    pub warnings: Vec<CompileWarning>,
}

#[derive(Debug, Clone, Copy)]
struct RawV4Interval {
    start: u32,
    end: u32,
    priority: u32,
    action_id: u32,
}

#[derive(Debug, Clone, Copy)]
struct RawV6Interval {
    start: u128,
    end: u128,
    priority: u32,
    action_id: u32,
}

#[derive(Debug, Clone)]
struct KeywordEntry {
    keyword_lower: Vec<u8>,
    priority: u32,
    action_id: u32,
}

#[derive(Debug, Clone)]
struct ComplexEntry {
    priority: u32,
    action_id: u32,
    program: Vec<u8>,
    flags: u32,
}

struct ActionTable {
    actions: Vec<Action>,
    index: HashMap<Action, u32>,
}

impl ActionTable {
    fn new() -> Self {
        let mut t = Self {
            actions: Vec::new(),
            index: HashMap::new(),
        };
        // DIRECT MUST exist in ACTIONS (ARULE_FORMAT §3.5), always at id 0.
        t.intern(Action::Direct);
        t
    }

    fn intern(&mut self, action: Action) -> u32 {
        if let Some(&id) = self.index.get(&action) {
            return id;
        }
        let id = self.actions.len() as u32;
        self.actions.push(action);
        self.index.insert(action, id);
        id
    }
}

/// Compiles an ordered list of [`SourceRule`]s into a `rules.arule` v1 binary blob.
pub fn compile_rules(
    rules: &[SourceRule],
    opts: &CompileOptions,
) -> Result<CompileOutput, AruleError> {
    let group_index: HashMap<&str, u32> = opts
        .groups
        .iter()
        .enumerate()
        .map(|(i, name)| (name.as_str(), i as u32))
        .collect();

    let mut action_table = ActionTable::new();
    let mut warnings: Vec<CompileWarning> = Vec::new();

    // FST keys -> (priority, action_id), deduplicated by minimum priority.
    let mut fst_entries: BTreeMap<Vec<u8>, (u32, u32)> = BTreeMap::new();
    let mut keywords: Vec<KeywordEntry> = Vec::new();
    let mut ipv4_raw: Vec<RawV4Interval> = Vec::new();
    let mut ipv6_raw: Vec<RawV6Interval> = Vec::new();
    let mut complex: Vec<ComplexEntry> = Vec::new();
    let mut regex_count = 0usize;

    let mut final_priority: u32 = NO_PRIORITY;
    let mut final_action_id: u32 = 0; // DIRECT
    let mut first_resolving_ip_priority: u32 = NO_PRIORITY;
    let mut saw_final = false;

    for (idx, rule) in rules.iter().enumerate() {
        let priority = u32::try_from(idx)
            .map_err(|_| AruleError::CompileFailed("rule count exceeds u32::MAX".to_string()))?;

        if saw_final {
            warnings.push(CompileWarning {
                rule_index: priority,
                code: CompileWarningCode::DeadRuleAfterMatch,
                detail: "rule appears after MATCH/FINAL and can never fire".to_string(),
            });
            continue;
        }

        let mut ctx = CollectCtx {
            group_index: &group_index,
            action_table: &mut action_table,
            fst_entries: &mut fst_entries,
            keywords: &mut keywords,
            ipv4_raw: &mut ipv4_raw,
            ipv6_raw: &mut ipv6_raw,
            complex: &mut complex,
            regex_count: &mut regex_count,
            first_resolving_ip_priority: &mut first_resolving_ip_priority,
            warnings: &mut warnings,
            opts,
        };

        if let SourceRule::Final { target } = rule {
            if let Some(action_id) = ctx.resolve_target(priority, target) {
                final_priority = priority;
                final_action_id = action_id;
                saw_final = true;
            }
            continue;
        }

        ctx.collect_rule(priority, rule, 0);
    }

    // 1. DOMAIN_FST
    let mut fst_builder = fst::MapBuilder::memory();
    for (key, &(priority, action_id)) in &fst_entries {
        let val = (u64::from(priority) << 32) | u64::from(action_id);
        fst_builder
            .insert(key, val)
            .map_err(|e| AruleError::CompileFailed(format!("fst insert failed: {e}")))?;
    }
    let fst_bytes = fst_builder
        .into_inner()
        .map_err(|e| AruleError::CompileFailed(format!("fst finish failed: {e}")))?;
    let fst_entry_count = u32::try_from(fst_entries.len())
        .map_err(|_| AruleError::CompileFailed("fst entry count overflow".to_string()))?;

    // 2. KEYWORDS (already in ascending priority order)
    let kw_bytes = encode_keywords_section(&keywords)?;
    let kw_entry_count = u32::try_from(keywords.len())
        .map_err(|_| AruleError::CompileFailed("keyword count overflow".to_string()))?;

    // 3 & 4. IPV4_ALL / IPV4_POST_RESOLVE
    let ipv4_all = split_ipv4_intervals(&ipv4_raw);
    let ipv4_post_raw: Vec<RawV4Interval> = if first_resolving_ip_priority == NO_PRIORITY {
        Vec::new()
    } else {
        ipv4_raw
            .iter()
            .copied()
            .filter(|r| r.priority >= first_resolving_ip_priority)
            .collect()
    };
    let ipv4_post = split_ipv4_intervals(&ipv4_post_raw);

    let ipv4_all_bytes = encode_ipv4_section(&ipv4_all);
    let ipv4_post_bytes = encode_ipv4_section(&ipv4_post);

    // 5 & 6. IPV6_ALL / IPV6_POST_RESOLVE
    let ipv6_all = split_ipv6_intervals(&ipv6_raw);
    let ipv6_post_raw: Vec<RawV6Interval> = if first_resolving_ip_priority == NO_PRIORITY {
        Vec::new()
    } else {
        ipv6_raw
            .iter()
            .copied()
            .filter(|r| r.priority >= first_resolving_ip_priority)
            .collect()
    };
    let ipv6_post = split_ipv6_intervals(&ipv6_post_raw);

    let ipv6_all_bytes = encode_ipv6_section(&ipv6_all);
    let ipv6_post_bytes = encode_ipv6_section(&ipv6_post);

    // 7. ACTIONS
    let actions_bytes = encode_actions_section(&action_table.actions);
    let action_count = u32::try_from(action_table.actions.len())
        .map_err(|_| AruleError::CompileFailed("action count overflow".to_string()))?;

    // 8. COMPLEX (collected in rule order, so already sorted by priority)
    let complex_bytes = encode_complex_section(&complex)?;
    let complex_count = u32::try_from(complex.len())
        .map_err(|_| AruleError::CompileFailed("complex rule count overflow".to_string()))?;

    // Assemble file with 16-byte aligned sections.
    let mut buf = vec![0u8; HEADER_SIZE];

    let section_payloads: [(SectionKind, u32, &[u8]); 8] = [
        (SectionKind::DomainFst, fst_entry_count, &fst_bytes),
        (SectionKind::Keywords, kw_entry_count, &kw_bytes),
        (SectionKind::Ipv4All, ipv4_all.len() as u32, &ipv4_all_bytes),
        (
            SectionKind::Ipv4PostResolve,
            ipv4_post.len() as u32,
            &ipv4_post_bytes,
        ),
        (SectionKind::Ipv6All, ipv6_all.len() as u32, &ipv6_all_bytes),
        (
            SectionKind::Ipv6PostResolve,
            ipv6_post.len() as u32,
            &ipv6_post_bytes,
        ),
        (SectionKind::Actions, action_count, &actions_bytes),
        (SectionKind::Complex, complex_count, &complex_bytes),
    ];

    let mut slots = [SectionSlot {
        kind: SectionKind::DomainFst,
        entry_count: 0,
        offset: 0,
        length: 0,
    }; 8];

    for (slot_idx, &(kind, entry_count, payload)) in section_payloads.iter().enumerate() {
        let pad = (SECTION_ALIGN - (buf.len() % SECTION_ALIGN)) % SECTION_ALIGN;
        buf.resize(buf.len() + pad, 0);

        let sec_offset = u32::try_from(buf.len())
            .map_err(|_| AruleError::CompileFailed("arule file exceeds 4 GiB".to_string()))?;
        let sec_len = u32::try_from(payload.len())
            .map_err(|_| AruleError::CompileFailed("section exceeds 4 GiB".to_string()))?;

        buf.extend_from_slice(payload);

        if let Some(slot) = slots.get_mut(slot_idx) {
            *slot = SectionSlot {
                kind,
                entry_count,
                offset: sec_offset,
                length: sec_len,
            };
        }
    }

    let file_size = buf.len() as u64;
    let rule_count = rules.len() as u32;

    // Write 256-byte header (bytes 64..96 remain zero for checksum computation).
    write_slice(&mut buf, offset::MAGIC, &MAGIC)?;
    write_slice(
        &mut buf,
        offset::FORMAT_VERSION,
        &FORMAT_VERSION.to_le_bytes(),
    )?;
    write_slice(
        &mut buf,
        offset::HEADER_SIZE,
        &(HEADER_SIZE as u16).to_le_bytes(),
    )?;
    write_slice(&mut buf, offset::FILE_SIZE, &file_size.to_le_bytes())?;
    write_slice(&mut buf, offset::GENERATION, &opts.generation.to_le_bytes())?;
    write_slice(&mut buf, offset::RULE_COUNT, &rule_count.to_le_bytes())?;
    write_slice(&mut buf, offset::ACTION_COUNT, &action_count.to_le_bytes())?;
    write_slice(
        &mut buf,
        offset::FINAL_PRIORITY,
        &final_priority.to_le_bytes(),
    )?;
    write_slice(
        &mut buf,
        offset::FINAL_ACTION_ID,
        &final_action_id.to_le_bytes(),
    )?;
    write_slice(
        &mut buf,
        offset::FIRST_RESOLVING_IP_PRIORITY,
        &first_resolving_ip_priority.to_le_bytes(),
    )?;
    write_slice(
        &mut buf,
        offset::SECTION_COUNT,
        &SECTION_COUNT_V2.to_le_bytes(),
    )?;

    for (i, slot) in slots.iter().enumerate() {
        let base = offset::SECTION_TABLE + i * 16;
        write_slice(&mut buf, base, &(slot.kind as u32).to_le_bytes())?;
        write_slice(&mut buf, base + 4, &slot.entry_count.to_le_bytes())?;
        write_slice(&mut buf, base + 8, &slot.offset.to_le_bytes())?;
        write_slice(&mut buf, base + 12, &slot.length.to_le_bytes())?;
    }

    // Compute BLAKE3 checksum with bytes 64..96 zeroed, then store it at 64..96.
    let hash = blake3::hash(&buf);
    let checksum = *hash.as_bytes();
    write_slice(&mut buf, offset::CHECKSUM, &checksum)?;

    let header = AruleHeader {
        file_size,
        generation: opts.generation,
        rule_count,
        action_count,
        final_priority,
        final_action_id,
        first_resolving_ip_priority,
        section_count: SECTION_COUNT_V2,
        checksum,
        sections: slots,
    };

    Ok(CompileOutput {
        bytes: buf,
        header,
        warnings,
    })
}

struct CollectCtx<'a> {
    group_index: &'a HashMap<&'a str, u32>,
    action_table: &'a mut ActionTable,
    fst_entries: &'a mut BTreeMap<Vec<u8>, (u32, u32)>,
    keywords: &'a mut Vec<KeywordEntry>,
    ipv4_raw: &'a mut Vec<RawV4Interval>,
    ipv6_raw: &'a mut Vec<RawV6Interval>,
    complex: &'a mut Vec<ComplexEntry>,
    regex_count: &'a mut usize,
    first_resolving_ip_priority: &'a mut u32,
    warnings: &'a mut Vec<CompileWarning>,
    opts: &'a CompileOptions,
}

impl<'a> CollectCtx<'a> {
    fn resolve_target(&mut self, rule_index: u32, target: &str) -> Option<u32> {
        let trimmed = target.trim();
        let upper = trimmed.to_ascii_uppercase();
        let action = match upper.as_str() {
            "DIRECT" => Action::Direct,
            "REJECT" | "BLOCK" => Action::Reject,
            "REJECT-DROP" => Action::RejectDrop,
            _ => {
                if let Some(&gidx) = self.group_index.get(trimmed) {
                    Action::ProxyGroup(gidx)
                } else if let Some((_, &gidx)) = self
                    .group_index
                    .iter()
                    .find(|(name, _)| name.eq_ignore_ascii_case(trimmed))
                {
                    Action::ProxyGroup(gidx)
                } else if upper == "PROXY" && !self.opts.groups.is_empty() {
                    // Shadowrocket `.conf` rules use `PROXY` as the built-in primary proxy target.
                    Action::ProxyGroup(0)
                } else {
                    self.warnings.push(CompileWarning {
                        rule_index,
                        code: CompileWarningCode::UnknownTarget,
                        detail: format!("target '{trimmed}' does not exist"),
                    });
                    return None;
                }
            }
        };
        Some(self.action_table.intern(action))
    }

    fn insert_fst_key(&mut self, domain: &str, prefix: u8, priority: u32, action_id: u32) {
        let mut buf = [0u8; REVERSED_KEY_BUF_LEN];
        let Some(len) = write_reversed_domain_key(domain, prefix, &mut buf) else {
            return;
        };
        let Some(slice) = buf.get(..len) else {
            return;
        };
        let key = slice.to_vec();
        self.fst_entries
            .entry(key)
            .and_modify(|existing| {
                if priority < existing.0 {
                    *existing = (priority, action_id);
                }
            })
            .or_insert((priority, action_id));
    }

    fn insert_cidr(&mut self, cidr: &str, priority: u32, action_id: u32, no_resolve: bool) {
        let Some((ip, prefix)) = parse_cidr(cidr) else {
            return;
        };
        if !no_resolve && priority < *self.first_resolving_ip_priority {
            *self.first_resolving_ip_priority = priority;
        }
        match ip {
            IpAddr::V4(v4) => {
                let (start, end) = ipv4_cidr_range(v4, prefix);
                self.ipv4_raw.push(RawV4Interval {
                    start,
                    end,
                    priority,
                    action_id,
                });
            }
            IpAddr::V6(v6) => {
                let (start, end) = ipv6_cidr_range(v6, prefix);
                self.ipv6_raw.push(RawV6Interval {
                    start,
                    end,
                    priority,
                    action_id,
                });
            }
        }
    }

    fn collect_rule(&mut self, priority: u32, rule: &SourceRule, depth: u8) {
        match rule {
            SourceRule::DomainExact { domain, target } => {
                if let Some(action_id) = self.resolve_target(priority, target) {
                    self.insert_fst_key(domain, FST_KEY_EXACT, priority, action_id);
                }
            }
            SourceRule::DomainSuffix { suffix, target } => {
                if let Some(action_id) = self.resolve_target(priority, target) {
                    self.insert_fst_key(suffix, FST_KEY_SUFFIX, priority, action_id);
                }
            }
            SourceRule::DomainKeyword { keyword, target } => {
                if let Some(action_id) = self.resolve_target(priority, target) {
                    let kw = keyword.trim().to_ascii_lowercase();
                    if !kw.is_empty() {
                        self.keywords.push(KeywordEntry {
                            keyword_lower: kw.into_bytes(),
                            priority,
                            action_id,
                        });
                    }
                }
            }
            SourceRule::IpCidr {
                cidr,
                target,
                no_resolve,
            } => {
                if let Some(action_id) = self.resolve_target(priority, target) {
                    self.insert_cidr(cidr, priority, action_id, *no_resolve);
                }
            }
            SourceRule::GeoIp {
                code,
                target,
                no_resolve,
            } => {
                let Some(action_id) = self.resolve_target(priority, target) else {
                    return;
                };
                let key = code.trim().to_ascii_uppercase();
                let Some(cidrs) = self.opts.geoip.get(&key).filter(|c| !c.is_empty()) else {
                    self.warnings.push(CompileWarning {
                        rule_index: priority,
                        code: CompileWarningCode::GeoDataUnavailable,
                        detail: format!("GEOIP data unavailable for '{key}'"),
                    });
                    return;
                };
                for cidr in cidrs {
                    self.insert_cidr(cidr, priority, action_id, *no_resolve);
                }
            }
            SourceRule::IpAsn {
                asn,
                target,
                no_resolve,
            } => {
                let Some(action_id) = self.resolve_target(priority, target) else {
                    return;
                };
                let Some(cidrs) = self.opts.asn.get(asn).filter(|c| !c.is_empty()) else {
                    self.warnings.push(CompileWarning {
                        rule_index: priority,
                        code: CompileWarningCode::GeoDataUnavailable,
                        detail: format!("ASN data unavailable for 'AS{asn}'"),
                    });
                    return;
                };
                for cidr in cidrs {
                    self.insert_cidr(cidr, priority, action_id, *no_resolve);
                }
            }
            SourceRule::GeoSite { code, target } => {
                let Some(action_id) = self.resolve_target(priority, target) else {
                    return;
                };
                let key = code.trim().to_ascii_lowercase();
                let Some(entries) = self.opts.geosite.get(&key).filter(|e| !e.is_empty()) else {
                    self.warnings.push(CompileWarning {
                        rule_index: priority,
                        code: CompileWarningCode::GeoDataUnavailable,
                        detail: format!("GEOSITE data unavailable for '{key}'"),
                    });
                    return;
                };
                for entry in entries {
                    match entry {
                        GeoSiteEntry::Full(d) => {
                            self.insert_fst_key(d, FST_KEY_EXACT, priority, action_id);
                        }
                        GeoSiteEntry::Domain(s) => {
                            self.insert_fst_key(s, FST_KEY_SUFFIX, priority, action_id);
                        }
                        GeoSiteEntry::Keyword(k) => {
                            let kw = k.trim().to_ascii_lowercase();
                            if !kw.is_empty() {
                                self.keywords.push(KeywordEntry {
                                    keyword_lower: kw.into_bytes(),
                                    priority,
                                    action_id,
                                });
                            }
                        }
                        GeoSiteEntry::Regexp(pat) => {
                            self.warnings.push(CompileWarning {
                                rule_index: priority,
                                code: CompileWarningCode::UnsupportedMatcher,
                                detail: format!("geosite regexp matcher skipped: '{pat}'"),
                            });
                        }
                    }
                }
            }
            SourceRule::RuleSet { name, target } => {
                if self.resolve_target(priority, target).is_none() {
                    return;
                }
                if depth >= 4 {
                    self.warnings.push(CompileWarning {
                        rule_index: priority,
                        code: CompileWarningCode::EmptyRuleSet,
                        detail: format!("RULE-SET '{name}' exceeded nesting depth"),
                    });
                    return;
                }
                let Some(sub_rules) = self.opts.rule_sets.get(name).filter(|r| !r.is_empty())
                else {
                    self.warnings.push(CompileWarning {
                        rule_index: priority,
                        code: CompileWarningCode::EmptyRuleSet,
                        detail: format!("RULE-SET '{name}' resolved to zero entries"),
                    });
                    return;
                };
                for sub in sub_rules {
                    // Override sub-rule target with the RULE-SET's target.
                    let rewritten = match sub {
                        SourceRule::DomainExact { domain, .. } => SourceRule::DomainExact {
                            domain: domain.clone(),
                            target: target.clone(),
                        },
                        SourceRule::DomainSuffix { suffix, .. } => SourceRule::DomainSuffix {
                            suffix: suffix.clone(),
                            target: target.clone(),
                        },
                        SourceRule::DomainKeyword { keyword, .. } => SourceRule::DomainKeyword {
                            keyword: keyword.clone(),
                            target: target.clone(),
                        },
                        SourceRule::IpCidr {
                            cidr, no_resolve, ..
                        } => SourceRule::IpCidr {
                            cidr: cidr.clone(),
                            target: target.clone(),
                            no_resolve: *no_resolve,
                        },
                        SourceRule::Complex { expr, .. } => SourceRule::Complex {
                            expr: expr.clone(),
                            target: target.clone(),
                        },
                        other => other.clone(),
                    };
                    self.collect_rule(priority, &rewritten, depth + 1);
                }
            }
            SourceRule::Complex { expr, target } => {
                let Some(action_id) = self.resolve_target(priority, target) else {
                    return;
                };
                self.collect_complex(priority, action_id, expr);
            }
            SourceRule::Final { .. } => {}
            SourceRule::Unsupported { raw } => {
                self.warnings.push(CompileWarning {
                    rule_index: priority,
                    code: CompileWarningCode::UnsupportedRuleType,
                    detail: format!("unsupported rule type skipped: '{raw}'"),
                });
            }
        }
    }
}

impl CollectCtx<'_> {
    fn collect_complex(&mut self, priority: u32, action_id: u32, expr: &RuleExpr) {
        let skip = |this: &mut Self, why: String| {
            this.warnings.push(CompileWarning {
                rule_index: priority,
                code: CompileWarningCode::UnsupportedMatcher,
                detail: format!("complex rule skipped: {why}"),
            });
        };
        if self.complex.len() >= COMPLEX_MAX_RULES as usize {
            skip(self, "too many complex rules".to_string());
            return;
        }
        let mut enc = ProgramEncoder::default();
        if let Err(why) = enc.encode(expr) {
            skip(self, why);
            return;
        }
        if enc.program.len() > COMPLEX_MAX_PROGRAM_LEN {
            skip(self, "expression too long".to_string());
            return;
        }
        if *self.regex_count + enc.regexes > COMPLEX_MAX_REGEX {
            skip(self, "too many DOMAIN-REGEX leaves".to_string());
            return;
        }
        *self.regex_count += enc.regexes;
        let mut flags = 0u32;
        if enc.resolving {
            flags |= COMPLEX_FLAG_RESOLVING_IP;
            if priority < *self.first_resolving_ip_priority {
                *self.first_resolving_ip_priority = priority;
            }
        }
        self.complex.push(ComplexEntry {
            priority,
            action_id,
            program: enc.program,
            flags,
        });
        let already = self
            .warnings
            .iter()
            .any(|w| w.rule_index == priority && w.code == CompileWarningCode::ApproximateMatch);
        if !already && uses_unobservable_field(expr) {
            self.warnings.push(CompileWarning {
                rule_index: priority,
                code: CompileWarningCode::ApproximateMatch,
                detail: "PROCESS-NAME / USER-AGENT is unknown for most connections \
                         (iOS TUN, HTTPS); an unknown field does not match"
                    .to_string(),
            });
        }
    }
}

/// True when `expr` has a leaf whose field the data plane often cannot see.
fn uses_unobservable_field(expr: &RuleExpr) -> bool {
    match expr {
        RuleExpr::And(c) | RuleExpr::Or(c) => c.iter().any(uses_unobservable_field),
        RuleExpr::Not(e) => uses_unobservable_field(e),
        RuleExpr::ProcessName(_) | RuleExpr::UserAgent(_) => true,
        _ => false,
    }
}

/// Encodes a [`RuleExpr`] into the postfix program of ARULE_FORMAT §3.6.
#[derive(Default)]
struct ProgramEncoder {
    program: Vec<u8>,
    depth: usize,
    max_depth: usize,
    regexes: usize,
    resolving: bool,
}

impl ProgramEncoder {
    fn push_value(&mut self) -> Result<(), String> {
        self.depth += 1;
        self.max_depth = self.max_depth.max(self.depth);
        if self.max_depth > COMPLEX_MAX_STACK {
            return Err("expression nested too deeply".to_string());
        }
        Ok(())
    }

    fn string_leaf(&mut self, code: u8, value: &str) -> Result<(), String> {
        let len = u16::try_from(value.len()).map_err(|_| "value too long".to_string())?;
        if len == 0 {
            return Err("empty value".to_string());
        }
        self.program.push(code);
        self.program.extend_from_slice(&len.to_le_bytes());
        self.program.extend_from_slice(value.as_bytes());
        self.push_value()
    }

    fn encode(&mut self, expr: &RuleExpr) -> Result<(), String> {
        match expr {
            RuleExpr::And(children) | RuleExpr::Or(children) => {
                let code = if matches!(expr, RuleExpr::And(_)) {
                    op::AND
                } else {
                    op::OR
                };
                let mut iter = children.iter();
                let first = iter.next().ok_or_else(|| "empty AND/OR".to_string())?;
                self.encode(first)?;
                for child in iter {
                    self.encode(child)?;
                    self.program.push(code);
                    self.depth -= 1;
                }
                Ok(())
            }
            RuleExpr::Not(inner) => {
                self.encode(inner)?;
                self.program.push(op::NOT);
                Ok(())
            }
            RuleExpr::Domain(d) => self.string_leaf(op::DOMAIN, &normalize_domain(d)),
            RuleExpr::DomainSuffix(d) => self.string_leaf(
                op::DOMAIN_SUFFIX,
                normalize_domain(d).trim_start_matches('.'),
            ),
            RuleExpr::DomainKeyword(k) => {
                self.string_leaf(op::DOMAIN_KEYWORD, &k.trim().to_ascii_lowercase())
            }
            RuleExpr::DomainRegex(pat) => {
                if pat.len() > COMPLEX_MAX_REGEX_LEN {
                    return Err("DOMAIN-REGEX pattern too long".to_string());
                }
                regex_lite::Regex::new(pat)
                    .map_err(|_| format!("DOMAIN-REGEX does not compile: '{pat}'"))?;
                self.regexes += 1;
                self.string_leaf(op::DOMAIN_REGEX, pat)
            }
            RuleExpr::IpCidr { cidr, no_resolve } => {
                let (ip, prefix) =
                    parse_cidr(cidr).ok_or_else(|| format!("invalid CIDR '{cidr}'"))?;
                if !no_resolve {
                    self.resolving = true;
                }
                let flag = u8::from(*no_resolve);
                match ip {
                    IpAddr::V4(v4) => {
                        self.program.push(op::IP_CIDR4);
                        self.program.push(flag);
                        let (start, _) = ipv4_cidr_range(v4, prefix);
                        self.program.extend_from_slice(&start.to_be_bytes());
                    }
                    IpAddr::V6(v6) => {
                        self.program.push(op::IP_CIDR6);
                        self.program.push(flag);
                        let (start, _) = ipv6_cidr_range(v6, prefix);
                        self.program.extend_from_slice(&start.to_be_bytes());
                    }
                }
                self.program.push(prefix);
                self.push_value()
            }
            RuleExpr::DstPort(ranges) => {
                let n = u16::try_from(ranges.len()).map_err(|_| "too many ports".to_string())?;
                if n == 0 {
                    return Err("empty DST-PORT".to_string());
                }
                self.program.push(op::DST_PORT);
                self.program.extend_from_slice(&n.to_le_bytes());
                for &(lo, hi) in ranges {
                    if lo > hi {
                        return Err(format!("invalid port range {lo}-{hi}"));
                    }
                    self.program.extend_from_slice(&lo.to_le_bytes());
                    self.program.extend_from_slice(&hi.to_le_bytes());
                }
                self.push_value()
            }
            RuleExpr::Network(n) => {
                self.program.push(op::NETWORK);
                self.program.push(match n {
                    Network::Tcp => 1,
                    Network::Udp => 2,
                });
                self.push_value()
            }
            RuleExpr::ProcessName(p) => self.string_leaf(op::PROCESS_NAME, p.trim()),
            RuleExpr::UserAgent(ua) => self.string_leaf(op::USER_AGENT, ua.trim()),
        }
    }
}

fn normalize_domain(d: &str) -> String {
    d.trim().trim_end_matches('.').to_ascii_lowercase()
}

fn encode_complex_section(entries: &[ComplexEntry]) -> Result<Vec<u8>, AruleError> {
    let overflow = || AruleError::CompileFailed("complex section overflow".to_string());
    let table_len = entries
        .len()
        .checked_mul(COMPLEX_ENTRY_SIZE)
        .ok_or_else(overflow)?;
    let mut out = Vec::with_capacity(table_len);
    let mut prog_off = table_len;
    for e in entries {
        let off = u32::try_from(prog_off).map_err(|_| overflow())?;
        let len = u32::try_from(e.program.len()).map_err(|_| overflow())?;
        out.extend_from_slice(&e.priority.to_le_bytes());
        out.extend_from_slice(&e.action_id.to_le_bytes());
        out.extend_from_slice(&off.to_le_bytes());
        out.extend_from_slice(&len.to_le_bytes());
        out.extend_from_slice(&e.flags.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());
        prog_off = prog_off.checked_add(e.program.len()).ok_or_else(overflow)?;
    }
    for e in entries {
        out.extend_from_slice(&e.program);
    }
    Ok(out)
}

fn parse_cidr(cidr: &str) -> Option<(IpAddr, u8)> {
    let (ip_str, prefix_str) = cidr.trim().split_once('/')?;
    let ip: IpAddr = ip_str.trim().parse().ok()?;
    let prefix: u8 = prefix_str.trim().parse().ok()?;
    match ip {
        IpAddr::V4(_) if prefix <= 32 => Some((ip, prefix)),
        IpAddr::V6(_) if prefix <= 128 => Some((ip, prefix)),
        _ => None,
    }
}

fn ipv4_cidr_range(ip: Ipv4Addr, prefix: u8) -> (u32, u32) {
    let bits = u32::from(ip);
    let mask = if prefix == 0 {
        0u32
    } else {
        u32::MAX << (32 - prefix)
    };
    let start = bits & mask;
    let end = start | !mask;
    (start, end)
}

fn ipv6_cidr_range(ip: Ipv6Addr, prefix: u8) -> (u128, u128) {
    let bits = u128::from(ip);
    let mask = if prefix == 0 {
        0u128
    } else {
        u128::MAX << (128 - prefix)
    };
    let start = bits & mask;
    let end = start | !mask;
    (start, end)
}

/// Priority-aware `O(N log N)` sweep-line IPv4 interval splitting & merging.
fn split_ipv4_intervals(raw: &[RawV4Interval]) -> Vec<RawV4Interval> {
    if raw.is_empty() {
        return Vec::new();
    }

    // Half-open events over u64: `[start, end + 1)`.
    let mut events: Vec<(u64, bool, usize)> = Vec::with_capacity(raw.len() * 2);
    for (id, r) in raw.iter().enumerate() {
        events.push((u64::from(r.start), true, id));
        events.push((u64::from(r.end) + 1, false, id));
    }
    events.sort_unstable_by_key(|&(pos, _, _)| pos);

    let mut active = vec![false; raw.len()];
    let mut heap: BinaryHeap<Reverse<(u32, u32, usize)>> = BinaryHeap::new();
    let mut out: Vec<RawV4Interval> = Vec::new();

    let mut i = 0usize;
    while i < events.len() {
        let Some(&(pos, _, _)) = events.get(i) else {
            break;
        };
        while let Some(&(ev_pos, is_start, id)) = events.get(i) {
            if ev_pos != pos {
                break;
            }
            if let Some(slot) = active.get_mut(id) {
                *slot = is_start;
            }
            if is_start && let Some(r) = raw.get(id) {
                heap.push(Reverse((r.priority, r.action_id, id)));
            }
            i += 1;
        }

        while let Some(&Reverse((_, _, id))) = heap.peek() {
            if active.get(id).copied().unwrap_or(false) {
                break;
            }
            heap.pop();
        }

        let Some(&(next_pos, _, _)) = events.get(i) else {
            break;
        };
        if pos < next_pos
            && let Some(&Reverse((priority, action_id, _))) = heap.peek()
        {
            let seg_start = pos as u32;
            let seg_end = (next_pos - 1) as u32;
            if let Some(prev) = out.last_mut()
                && prev.priority == priority
                && prev.action_id == action_id
                && prev.end.checked_add(1) == Some(seg_start)
            {
                prev.end = seg_end;
            } else {
                out.push(RawV4Interval {
                    start: seg_start,
                    end: seg_end,
                    priority,
                    action_id,
                });
            }
        }
    }

    out
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum End128 {
    Val(u128),
    Inf,
}

impl End128 {
    fn from_inclusive_end(end: u128) -> Self {
        match end.checked_add(1) {
            Some(v) => Self::Val(v),
            None => Self::Inf,
        }
    }

    fn sub_one(self) -> u128 {
        match self {
            Self::Val(v) => v.saturating_sub(1),
            Self::Inf => u128::MAX,
        }
    }
}

/// Priority-aware `O(N log N)` sweep-line IPv6 interval splitting & merging.
fn split_ipv6_intervals(raw: &[RawV6Interval]) -> Vec<RawV6Interval> {
    if raw.is_empty() {
        return Vec::new();
    }

    let mut events: Vec<(End128, bool, usize)> = Vec::with_capacity(raw.len() * 2);
    for (id, r) in raw.iter().enumerate() {
        events.push((End128::Val(r.start), true, id));
        events.push((End128::from_inclusive_end(r.end), false, id));
    }
    events.sort_unstable_by_key(|&(pos, _, _)| pos);

    let mut active = vec![false; raw.len()];
    let mut heap: BinaryHeap<Reverse<(u32, u32, usize)>> = BinaryHeap::new();
    let mut out: Vec<RawV6Interval> = Vec::new();

    let mut i = 0usize;
    while i < events.len() {
        let Some(&(pos, _, _)) = events.get(i) else {
            break;
        };
        while let Some(&(ev_pos, is_start, id)) = events.get(i) {
            if ev_pos != pos {
                break;
            }
            if let Some(slot) = active.get_mut(id) {
                *slot = is_start;
            }
            if is_start && let Some(r) = raw.get(id) {
                heap.push(Reverse((r.priority, r.action_id, id)));
            }
            i += 1;
        }

        while let Some(&Reverse((_, _, id))) = heap.peek() {
            if active.get(id).copied().unwrap_or(false) {
                break;
            }
            heap.pop();
        }

        let Some(&(next_pos, _, _)) = events.get(i) else {
            break;
        };
        if pos < next_pos
            && let End128::Val(seg_start) = pos
            && let Some(&Reverse((priority, action_id, _))) = heap.peek()
        {
            let seg_end = next_pos.sub_one();
            if let Some(prev) = out.last_mut()
                && prev.priority == priority
                && prev.action_id == action_id
                && prev.end.checked_add(1) == Some(seg_start)
            {
                prev.end = seg_end;
            } else {
                out.push(RawV6Interval {
                    start: seg_start,
                    end: seg_end,
                    priority,
                    action_id,
                });
            }
        }
    }

    out
}

fn encode_keywords_section(entries: &[KeywordEntry]) -> Result<Vec<u8>, AruleError> {
    let table_len = entries
        .len()
        .checked_mul(crate::format::KEYWORD_ENTRY_SIZE)
        .ok_or_else(|| AruleError::CompileFailed("keyword table overflow".to_string()))?;
    let strings_len: usize = entries.iter().map(|e| e.keyword_lower.len()).sum();
    let mut out = Vec::with_capacity(table_len.saturating_add(strings_len));

    let mut str_offset = table_len;
    for e in entries {
        let off_u32 = u32::try_from(str_offset)
            .map_err(|_| AruleError::CompileFailed("keyword string offset overflow".to_string()))?;
        let len_u32 = u32::try_from(e.keyword_lower.len())
            .map_err(|_| AruleError::CompileFailed("keyword length overflow".to_string()))?;
        out.extend_from_slice(&off_u32.to_le_bytes());
        out.extend_from_slice(&len_u32.to_le_bytes());
        out.extend_from_slice(&e.priority.to_le_bytes());
        out.extend_from_slice(&e.action_id.to_le_bytes());
        str_offset = str_offset.saturating_add(e.keyword_lower.len());
    }
    for e in entries {
        out.extend_from_slice(&e.keyword_lower);
    }
    Ok(out)
}

fn encode_ipv4_section(entries: &[RawV4Interval]) -> Vec<u8> {
    let mut out = Vec::with_capacity(entries.len() * crate::format::IPV4_ENTRY_SIZE);
    for e in entries {
        out.extend_from_slice(&e.start.to_be_bytes());
        out.extend_from_slice(&e.end.to_be_bytes());
        out.extend_from_slice(&e.priority.to_le_bytes());
        out.extend_from_slice(&e.action_id.to_le_bytes());
    }
    out
}

fn encode_ipv6_section(entries: &[RawV6Interval]) -> Vec<u8> {
    let mut out = Vec::with_capacity(entries.len() * crate::format::IPV6_ENTRY_SIZE);
    for e in entries {
        out.extend_from_slice(&e.start.to_be_bytes());
        out.extend_from_slice(&e.end.to_be_bytes());
        out.extend_from_slice(&e.priority.to_le_bytes());
        out.extend_from_slice(&e.action_id.to_le_bytes());
    }
    out
}

fn encode_actions_section(actions: &[Action]) -> Vec<u8> {
    let mut out = Vec::with_capacity(actions.len() * crate::format::ACTION_ENTRY_SIZE);
    for &action in actions {
        let (kind, group_index) = action.to_raw();
        out.push(kind);
        out.extend_from_slice(&[0u8; 3]);
        out.extend_from_slice(&group_index.to_le_bytes());
    }
    out
}

fn write_slice(buf: &mut [u8], pos: usize, data: &[u8]) -> Result<(), AruleError> {
    let end = pos
        .checked_add(data.len())
        .ok_or_else(|| AruleError::CompileFailed("header write overflow".to_string()))?;
    let Some(dst) = buf.get_mut(pos..end) else {
        return Err(AruleError::CompileFailed(
            "header write out of bounds".to_string(),
        ));
    };
    dst.copy_from_slice(data);
    Ok(())
}
