//! Zero-copy, allocation-free `rules.arule` v1 / v2 reader and matcher (data
//! plane, feature `mmap-reader`).
//!
//! Strictly implements `docs/ARULE_FORMAT.md` §4 (matching semantics) and §7
//! (full upfront validation before trusting any offset).

use std::fs::File;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::Path;

use memmap2::Mmap;

use crate::format::{
    ACTION_ENTRY_SIZE, CHECKSUM_LEN, COMPLEX_ENTRY_SIZE, COMPLEX_FLAG_RESOLVING_IP,
    COMPLEX_FLAGS_KNOWN, COMPLEX_MAX_PROGRAM_LEN, COMPLEX_MAX_REGEX, COMPLEX_MAX_REGEX_LEN,
    COMPLEX_MAX_RULES, COMPLEX_MAX_STACK, FORMAT_VERSION, FORMAT_VERSION_V1, FST_KEY_EXACT,
    FST_KEY_SUFFIX, HEADER_SIZE, IPV4_ENTRY_SIZE, IPV6_ENTRY_SIZE, KEYWORD_ENTRY_SIZE, MAGIC,
    NO_PRIORITY, SECTION_ALIGN, SECTION_COUNT_V1, SECTION_COUNT_V2, SectionKind, offset, op,
};
use crate::types::{
    Action, AruleError, AruleHeader, MAX_DOMAIN_LEN, MatchDecision, MatchHit, MatchInput, Network,
    REVERSED_KEY_BUF_LEN, SectionSlot, host_contains_keyword_ci, user_agent_matches,
    write_reversed_domain_key,
};

enum Backing {
    Mmap(Mmap),
    Owned(Vec<u8>),
}

impl Backing {
    fn as_slice(&self) -> &[u8] {
        match self {
            Self::Mmap(m) => m,
            Self::Owned(v) => v,
        }
    }
}

/// Decoded IPv4 interval entry for inspection/testing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ipv4Entry {
    pub start: Ipv4Addr,
    pub end: Ipv4Addr,
    pub priority: u32,
    pub action_id: u32,
}

/// Decoded IPv6 interval entry for inspection/testing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ipv6Entry {
    pub start: Ipv6Addr,
    pub end: Ipv6Addr,
    pub priority: u32,
    pub action_id: u32,
}

type SectionRanges = [(usize, usize, u32); 8];

use crate::complex_index::{
    ComplexIndex, CxEntry, Guard, NEED_HOST, NEED_IP, NEED_NETWORK, NEED_PORT, NEED_PROCESS,
    NEED_USER_AGENT, Need, RegexLeaf, contains,
};

/// Most candidate lists one lookup merges (unguarded + exact + one per host
/// suffix). Hosts with more labels fall back to a full scan.
const MAX_CX_SOURCES: usize = 24;

/// Validated, zero-copy `rules.arule` v1 / v2 matcher.
pub struct RuleMatcher {
    backing: Backing,
    header: AruleHeader,
    /// Section byte ranges indexed by `SectionKind as usize - 1`.
    section_ranges: SectionRanges,
    cx: ComplexIndex,
}

impl RuleMatcher {
    /// Opens a published `rules.arule` file read-only via `mmap` and validates
    /// every invariant in `docs/ARULE_FORMAT.md` §7.
    pub fn from_file(
        path: impl AsRef<Path>,
        expected_generation: Option<u64>,
    ) -> Result<Self, AruleError> {
        let file = File::open(path.as_ref()).map_err(|e| AruleError::Io(e.to_string()))?;
        // SAFETY: Per SPEC §5.7, published `shared/gen-<N>/rules.arule` files are
        // written to a temp directory, fsynced, atomically renamed, and NEVER
        // modified or truncated in place while any generation references them.
        #[allow(unsafe_code)]
        let mmap = unsafe { Mmap::map(&file) }.map_err(|e| AruleError::Io(e.to_string()))?;
        Self::from_backing(Backing::Mmap(mmap), expected_generation)
    }

    /// Loads and validates a `rules.arule` v1 byte buffer (zero-copy view over
    /// the owned buffer; useful for tests, fuzzing, and benchmarks).
    pub fn from_bytes(
        bytes: Vec<u8>,
        expected_generation: Option<u64>,
    ) -> Result<Self, AruleError> {
        Self::from_backing(Backing::Owned(bytes), expected_generation)
    }

    fn from_backing(
        backing: Backing,
        expected_generation: Option<u64>,
    ) -> Result<Self, AruleError> {
        let bytes = backing.as_slice();
        let (header, section_ranges, cx) = validate_arule_bytes(bytes, expected_generation)?;
        Ok(Self {
            backing,
            header,
            section_ranges,
            cx,
        })
    }

    /// Returns the validated 256-byte file header.
    #[must_use]
    pub fn header(&self) -> &AruleHeader {
        &self.header
    }

    /// Looks up an [`Action`] by `action_id` from the `ACTIONS` section.
    #[must_use]
    pub fn action(&self, action_id: u32) -> Option<Action> {
        let (sec, count) = self.section(SectionKind::Actions);
        if action_id >= count {
            return None;
        }
        let base = (action_id as usize).checked_mul(ACTION_ENTRY_SIZE)?;
        let kind = *sec.get(base)?;
        let group_index = read_u32_le(sec, base + 4)?;
        Action::from_raw(kind, group_index).ok()
    }

    /// First-stage rule decision with host and IP only (`ARULE_FORMAT.md §4.2`).
    ///
    /// Same as [`Self::decide_input`] with every other [`MatchInput`] field unknown.
    #[must_use]
    pub fn decide(&self, host: Option<&str>, dst_ip: Option<IpAddr>) -> MatchDecision {
        self.decide_input(&MatchInput::host_ip(host, dst_ip))
    }

    /// First-stage rule decision (zero heap allocations, `ARULE_FORMAT.md §4.2`).
    #[must_use]
    pub fn decide_input(&self, input: &MatchInput<'_>) -> MatchDecision {
        let mut best = self.default_hit();

        if let Some(h) = input.host
            && let Some(hit) = self.domain_hit(h)
            && hit.priority < best.priority
        {
            best = hit;
        }

        if let Some(ip) = input.dst_ip {
            if let Some(hit) = self.ip_lookup_all(ip)
                && hit.priority < best.priority
            {
                best = hit;
            }
            if let Some(hit) = self.complex_hit(input, Some(ip), 0, best.priority) {
                best = hit;
            }
            return MatchDecision::Decided(best);
        }

        // Without an IP, COMPLEX rules at or after `p_r` are evaluated only
        // after resolution (they may test the resolved IP).
        let p_r = self.header.first_resolving_ip_priority;
        if let Some(hit) = self.complex_hit(input, None, 0, best.priority.min(p_r)) {
            best = hit;
        }
        if p_r == NO_PRIORITY || best.priority < p_r {
            MatchDecision::Decided(best)
        } else {
            MatchDecision::NeedResolve(best)
        }
    }

    /// Second-stage decision after DNS resolution, host and IP only.
    ///
    /// Same as [`Self::decide_after_resolve_input`] with an empty input, which
    /// is exact for any generation whose `COMPLEX` rules at or after `p_r` do
    /// not test the host, port, network, process or User-Agent. Callers that
    /// know more about the connection should use the `_input` form.
    #[must_use]
    pub fn decide_after_resolve(&self, best: MatchHit, resolved_ip: Option<IpAddr>) -> MatchHit {
        self.decide_after_resolve_input(&MatchInput::default(), best, resolved_ip)
    }

    /// Second-stage decision after DNS resolution (`ARULE_FORMAT.md §4.2`).
    ///
    /// `best` is the hit of a `NeedResolve`; `input` must be the same input
    /// the first stage saw. `resolved_ip == None` (resolution failed) still
    /// evaluates the deferred `COMPLEX` rules, with the IP unknown.
    #[must_use]
    pub fn decide_after_resolve_input(
        &self,
        input: &MatchInput<'_>,
        best: MatchHit,
        resolved_ip: Option<IpAddr>,
    ) -> MatchHit {
        let mut out = best;
        if let Some(ip) = resolved_ip
            && let Some(hit) = self.ip_lookup_post_resolve(ip)
            && hit.priority < out.priority
        {
            out = hit;
        }
        let p_r = self.header.first_resolving_ip_priority;
        if p_r != NO_PRIORITY
            && let Some(hit) = self.complex_hit(input, resolved_ip, p_r, out.priority)
        {
            out = hit;
        }
        out
    }

    /// Number of `COMPLEX` entries (0 for a v1 file).
    #[must_use]
    pub fn complex_rule_count(&self) -> u32 {
        self.section(SectionKind::Complex).1
    }

    /// Returns all entries in `IPV4_ALL` (for test/diagnostic inspection).
    #[must_use]
    pub fn ipv4_all_entries(&self) -> Vec<Ipv4Entry> {
        self.read_ipv4_entries(SectionKind::Ipv4All)
    }

    /// Returns all entries in `IPV4_POST_RESOLVE` (for test/diagnostic inspection).
    #[must_use]
    pub fn ipv4_post_resolve_entries(&self) -> Vec<Ipv4Entry> {
        self.read_ipv4_entries(SectionKind::Ipv4PostResolve)
    }

    /// Returns all entries in `IPV6_ALL` (for test/diagnostic inspection).
    #[must_use]
    pub fn ipv6_all_entries(&self) -> Vec<Ipv6Entry> {
        self.read_ipv6_entries(SectionKind::Ipv6All)
    }

    /// Returns all entries in `IPV6_POST_RESOLVE` (for test/diagnostic inspection).
    #[must_use]
    pub fn ipv6_post_resolve_entries(&self) -> Vec<Ipv6Entry> {
        self.read_ipv6_entries(SectionKind::Ipv6PostResolve)
    }

    fn default_hit(&self) -> MatchHit {
        let action_id = self.header.final_action_id;
        let action = self.action(action_id).unwrap_or(Action::Direct);
        MatchHit {
            priority: self.header.final_priority,
            action_id,
            action,
        }
    }

    fn make_hit(&self, priority: u32, action_id: u32) -> Option<MatchHit> {
        let action = self.action(action_id)?;
        Some(MatchHit {
            priority,
            action_id,
            action,
        })
    }

    fn section(&self, kind: SectionKind) -> (&[u8], u32) {
        let idx = (kind as usize).saturating_sub(1);
        let Some(&(start, len, count)) = self.section_ranges.get(idx) else {
            return (&[], 0);
        };
        let slice = self
            .backing
            .as_slice()
            .get(start..start.saturating_add(len))
            .unwrap_or(&[]);
        (slice, count)
    }

    /// Domain exact + suffix + keyword matching (zero heap allocation, §4.3).
    fn domain_hit(&self, host: &str) -> Option<MatchHit> {
        let mut best_prio = NO_PRIORITY;
        let mut best_action_id = 0u32;

        let (fst_bytes, _) = self.section(SectionKind::DomainFst);
        if let Ok(map) = fst::Map::new(fst_bytes) {
            let mut key_buf = [0u8; REVERSED_KEY_BUF_LEN];
            if let Some(total_len) = write_reversed_domain_key(host, FST_KEY_EXACT, &mut key_buf) {
                // 1. Exact domain lookup: `E + reversed`
                if let Some(exact_key) = key_buf.get(..total_len)
                    && let Some(val) = map.get(exact_key)
                {
                    let (p, a) = unpack_fst_val(val);
                    if p < best_prio {
                        best_prio = p;
                        best_action_id = a;
                    }
                }

                // 2. Suffix lookup: `S + label-boundary prefixes`
                if let Some(first) = key_buf.first_mut() {
                    *first = FST_KEY_SUFFIX;
                }
                let mut i = 1usize;
                while i < total_len {
                    if key_buf.get(i) == Some(&b'.')
                        && let Some(prefix_key) = key_buf.get(..i)
                        && let Some(val) = map.get(prefix_key)
                    {
                        let (p, a) = unpack_fst_val(val);
                        if p < best_prio {
                            best_prio = p;
                            best_action_id = a;
                        }
                    }
                    i += 1;
                }
                // Full domain as suffix (apex match: `example.com` matches `DOMAIN-SUFFIX,example.com`)
                if let Some(full_suffix_key) = key_buf.get(..total_len)
                    && let Some(val) = map.get(full_suffix_key)
                {
                    let (p, a) = unpack_fst_val(val);
                    if p < best_prio {
                        best_prio = p;
                        best_action_id = a;
                    }
                }
            }
        }

        // 3. Keywords (sorted by ascending priority: first match is best!)
        let (kw_bytes, kw_count) = self.section(SectionKind::Keywords);
        for idx in 0..(kw_count as usize) {
            let base = idx * KEYWORD_ENTRY_SIZE;
            let Some(prio) = read_u32_le(kw_bytes, base + 8) else {
                break;
            };
            // Since keywords are sorted by ascending priority, once prio >= best_prio we can stop.
            if prio >= best_prio {
                break;
            }
            let Some(str_off) = read_u32_le(kw_bytes, base) else {
                break;
            };
            let Some(str_len) = read_u32_le(kw_bytes, base + 4) else {
                break;
            };
            let Some(act_id) = read_u32_le(kw_bytes, base + 12) else {
                break;
            };
            let start = str_off as usize;
            let end = start.saturating_add(str_len as usize);
            if let Some(needle) = kw_bytes.get(start..end)
                && host_contains_keyword_ci(host, needle)
            {
                best_prio = prio;
                best_action_id = act_id;
                break;
            }
        }

        if best_prio == NO_PRIORITY {
            None
        } else {
            self.make_hit(best_prio, best_action_id)
        }
    }

    /// First `COMPLEX` entry with `lo <= priority < hi` whose program is true.
    ///
    /// Candidates come from the load-time index (§4.5); they are merged in
    /// entry order (= priority order), so the first true one is the best.
    fn complex_hit(
        &self,
        input: &MatchInput<'_>,
        ip: Option<IpAddr>,
        lo: u32,
        hi: u32,
    ) -> Option<MatchHit> {
        let cx = &self.cx;
        if cx.entries.is_empty() || lo >= hi {
            return None;
        }
        let mut have = 0u8;
        if input.host.is_some() {
            have |= NEED_HOST;
        }
        if ip.is_some() {
            have |= NEED_IP;
        }
        if input.dst_port.is_some() {
            have |= NEED_PORT;
        }
        if input.network.is_some() {
            have |= NEED_NETWORK;
        }
        if input.process.is_some() {
            have |= NEED_PROCESS;
        }
        if input.user_agent.is_some() {
            have |= NEED_USER_AGENT;
        }
        let (sec, _) = self.section(SectionKind::Complex);
        let visit = |idx: u32| -> Option<Option<MatchHit>> {
            // Some(None): keep going; None: stop (priority bound reached).
            let e = cx.entries.get(idx as usize)?;
            if e.priority >= hi {
                return None;
            }
            if e.priority < lo || e.need_mask & !have != 0 {
                return Some(None);
            }
            let prog = sec.get(e.prog_off..e.prog_off.saturating_add(e.prog_len))?;
            if self.eval_program(prog, e.prog_off, input, ip) {
                return Some(self.make_hit(e.priority, e.action_id));
            }
            Some(None)
        };

        // Candidate lists.
        let empty: &[u32] = &[];
        let mut sources: [&[u32]; MAX_CX_SOURCES] = [empty; MAX_CX_SOURCES];
        let mut n = 0usize;
        let mut full_scan = false;
        push_source(&mut sources, &mut n, &mut full_scan, &cx.unguarded);
        let mut hbuf = [0u8; MAX_DOMAIN_LEN];
        if let Some(h) = input.host {
            let hb = h.trim().trim_end_matches('.').as_bytes();
            match hbuf.get_mut(..hb.len()) {
                Some(dst) => {
                    dst.copy_from_slice(hb);
                    dst.make_ascii_lowercase();
                    let lower: &[u8] = dst;
                    if let Some(l) = cx.exact.get(lower) {
                        push_source(&mut sources, &mut n, &mut full_scan, l);
                    }
                    if let Some(l) = cx.suffix.get(lower) {
                        push_source(&mut sources, &mut n, &mut full_scan, l);
                    }
                    for (i, &b) in lower.iter().enumerate() {
                        if b == b'.'
                            && let Some(tail) = lower.get(i + 1..)
                            && let Some(l) = cx.suffix.get(tail)
                        {
                            push_source(&mut sources, &mut n, &mut full_scan, l);
                        }
                    }
                }
                None => full_scan = true,
            }
        }

        if full_scan {
            for idx in 0..cx.entries.len() as u32 {
                match visit(idx) {
                    Some(Some(hit)) => return Some(hit),
                    Some(None) => {}
                    None => return None,
                }
            }
            return None;
        }

        // k-way merge of the sorted lists by entry index.
        let mut cursors = [0usize; MAX_CX_SOURCES];
        loop {
            let mut best: Option<(usize, u32)> = None;
            for (k, list) in sources.iter().take(n).enumerate() {
                let c = cursors.get(k).copied().unwrap_or(usize::MAX);
                if let Some(&idx) = list.get(c)
                    && best.is_none_or(|(_, b)| idx < b)
                {
                    best = Some((k, idx));
                }
            }
            let (k, idx) = best?;
            if let Some(c) = cursors.get_mut(k) {
                *c += 1;
            }
            match visit(idx) {
                Some(Some(hit)) => return Some(hit),
                Some(None) => {}
                None => return None,
            }
        }
    }

    /// Evaluates a validated postfix program on a fixed-size stack.
    fn eval_program(
        &self,
        prog: &[u8],
        prog_off: usize,
        input: &MatchInput<'_>,
        ip: Option<IpAddr>,
    ) -> bool {
        let mut stack = [false; COMPLEX_MAX_STACK];
        let mut sp = 0usize;
        let mut pos = 0usize;
        let host = input.host.map(|h| h.trim().trim_end_matches('.'));
        while let Some(&code) = prog.get(pos) {
            let leaf_pos = pos;
            pos += 1;
            let value = match code {
                op::AND | op::OR => {
                    if sp < 2 {
                        return false;
                    }
                    let b = stack.get(sp - 1).copied().unwrap_or(false);
                    let a = stack.get(sp - 2).copied().unwrap_or(false);
                    sp -= 2;
                    if code == op::AND { a && b } else { a || b }
                }
                op::NOT => {
                    if sp < 1 {
                        return false;
                    }
                    sp -= 1;
                    !stack.get(sp).copied().unwrap_or(true)
                }
                op::DOMAIN
                | op::DOMAIN_SUFFIX
                | op::DOMAIN_KEYWORD
                | op::DOMAIN_REGEX
                | op::PROCESS_NAME
                | op::USER_AGENT => {
                    let Some((bytes, next)) = read_str(prog, pos) else {
                        return false;
                    };
                    pos = next;
                    match code {
                        op::DOMAIN => {
                            host.is_some_and(|h| h.as_bytes().eq_ignore_ascii_case(bytes))
                        }
                        op::DOMAIN_SUFFIX => host.is_some_and(|h| suffix_matches(h, bytes)),
                        op::DOMAIN_KEYWORD => {
                            host.is_some_and(|h| host_contains_keyword_ci(h, bytes))
                        }
                        op::DOMAIN_REGEX => {
                            host.is_some_and(|h| self.regex_matches(prog_off + leaf_pos, h))
                        }
                        op::PROCESS_NAME => input.process.is_some_and(|p| p.as_bytes() == bytes),
                        _ => input
                            .user_agent
                            .is_some_and(|ua| user_agent_matches(bytes, ua.as_bytes())),
                    }
                }
                op::IP_CIDR4 => {
                    let (Some(net), Some(&prefix)) =
                        (read_u32_be(prog, pos + 1), prog.get(pos + 5))
                    else {
                        return false;
                    };
                    pos += 6;
                    match ip {
                        Some(IpAddr::V4(a)) => {
                            let mask = if prefix == 0 {
                                0
                            } else {
                                u32::MAX << (32 - u32::from(prefix.min(32)))
                            };
                            (u32::from(a) & mask) == (net & mask)
                        }
                        _ => false,
                    }
                }
                op::IP_CIDR6 => {
                    let (Some(net), Some(&prefix)) =
                        (read_u128_be(prog, pos + 1), prog.get(pos + 17))
                    else {
                        return false;
                    };
                    pos += 18;
                    match ip {
                        Some(IpAddr::V6(a)) => {
                            let mask = if prefix == 0 {
                                0
                            } else {
                                u128::MAX << (128 - u32::from(prefix.min(128)))
                            };
                            (u128::from(a) & mask) == (net & mask)
                        }
                        _ => false,
                    }
                }
                op::DST_PORT => {
                    let Some(n) = read_u16_le(prog, pos) else {
                        return false;
                    };
                    pos += 2;
                    let mut hit = false;
                    for _ in 0..n {
                        let (Some(lo), Some(hi)) =
                            (read_u16_le(prog, pos), read_u16_le(prog, pos + 2))
                        else {
                            return false;
                        };
                        pos += 4;
                        if input.dst_port.is_some_and(|p| lo <= p && p <= hi) {
                            hit = true;
                        }
                    }
                    hit
                }
                op::NETWORK => {
                    let Some(&n) = prog.get(pos) else {
                        return false;
                    };
                    pos += 1;
                    let want = if n == 1 { Network::Tcp } else { Network::Udp };
                    input.network == Some(want)
                }
                _ => return false,
            };
            let Some(slot) = stack.get_mut(sp) else {
                return false;
            };
            *slot = value;
            sp += 1;
        }
        sp == 1 && stack.first().copied().unwrap_or(false)
    }

    /// Matches a regex leaf against the host, lowercased in a stack buffer,
    /// after a cheap required-literal check.
    fn regex_matches(&self, leaf_off: usize, host: &str) -> bool {
        let Some(leaf) = self.cx.regex(leaf_off) else {
            return false;
        };
        let bytes = host.as_bytes();
        let mut buf = [0u8; MAX_DOMAIN_LEN];
        let Some(dst) = buf.get_mut(..bytes.len()) else {
            return false;
        };
        dst.copy_from_slice(bytes);
        dst.make_ascii_lowercase();
        if let Some(lit) = &leaf.required_literal
            && !contains(dst, lit)
        {
            return false;
        }
        std::str::from_utf8(dst).is_ok_and(|s| leaf.regex.is_match(s))
    }

    fn ip_lookup_all(&self, ip: IpAddr) -> Option<MatchHit> {
        match ip {
            IpAddr::V4(v4) => self.lookup_ipv4(SectionKind::Ipv4All, v4),
            IpAddr::V6(v6) => self.lookup_ipv6(SectionKind::Ipv6All, v6),
        }
    }

    fn ip_lookup_post_resolve(&self, ip: IpAddr) -> Option<MatchHit> {
        match ip {
            IpAddr::V4(v4) => self.lookup_ipv4(SectionKind::Ipv4PostResolve, v4),
            IpAddr::V6(v6) => self.lookup_ipv6(SectionKind::Ipv6PostResolve, v6),
        }
    }

    fn lookup_ipv4(&self, kind: SectionKind, ip: Ipv4Addr) -> Option<MatchHit> {
        let (sec, count) = self.section(kind);
        let count = count as usize;
        if count == 0 {
            return None;
        }
        let target = u32::from(ip);
        let mut lo = 0usize;
        let mut hi = count;
        while lo < hi {
            let mid = lo + (hi - lo) / 2;
            let base = mid * IPV4_ENTRY_SIZE;
            let start = read_u32_be(sec, base)?;
            let end = read_u32_be(sec, base + 4)?;
            if target < start {
                hi = mid;
            } else if target > end {
                lo = mid + 1;
            } else {
                let prio = read_u32_le(sec, base + 8)?;
                let act_id = read_u32_le(sec, base + 12)?;
                return self.make_hit(prio, act_id);
            }
        }
        None
    }

    fn lookup_ipv6(&self, kind: SectionKind, ip: Ipv6Addr) -> Option<MatchHit> {
        let (sec, count) = self.section(kind);
        let count = count as usize;
        if count == 0 {
            return None;
        }
        let target = u128::from(ip);
        let mut lo = 0usize;
        let mut hi = count;
        while lo < hi {
            let mid = lo + (hi - lo) / 2;
            let base = mid * IPV6_ENTRY_SIZE;
            let start = read_u128_be(sec, base)?;
            let end = read_u128_be(sec, base + 16)?;
            if target < start {
                hi = mid;
            } else if target > end {
                lo = mid + 1;
            } else {
                let prio = read_u32_le(sec, base + 32)?;
                let act_id = read_u32_le(sec, base + 36)?;
                return self.make_hit(prio, act_id);
            }
        }
        None
    }

    fn read_ipv4_entries(&self, kind: SectionKind) -> Vec<Ipv4Entry> {
        let (sec, count) = self.section(kind);
        let mut out = Vec::with_capacity(count as usize);
        for i in 0..(count as usize) {
            let base = i * IPV4_ENTRY_SIZE;
            if let (Some(s), Some(e), Some(p), Some(a)) = (
                read_u32_be(sec, base),
                read_u32_be(sec, base + 4),
                read_u32_le(sec, base + 8),
                read_u32_le(sec, base + 12),
            ) {
                out.push(Ipv4Entry {
                    start: Ipv4Addr::from(s),
                    end: Ipv4Addr::from(e),
                    priority: p,
                    action_id: a,
                });
            }
        }
        out
    }

    fn read_ipv6_entries(&self, kind: SectionKind) -> Vec<Ipv6Entry> {
        let (sec, count) = self.section(kind);
        let mut out = Vec::with_capacity(count as usize);
        for i in 0..(count as usize) {
            let base = i * IPV6_ENTRY_SIZE;
            if let (Some(s), Some(e), Some(p), Some(a)) = (
                read_u128_be(sec, base),
                read_u128_be(sec, base + 16),
                read_u32_le(sec, base + 32),
                read_u32_le(sec, base + 36),
            ) {
                out.push(Ipv6Entry {
                    start: Ipv6Addr::from(s),
                    end: Ipv6Addr::from(e),
                    priority: p,
                    action_id: a,
                });
            }
        }
        out
    }
}

fn push_source<'a>(
    sources: &mut [&'a [u32]; MAX_CX_SOURCES],
    n: &mut usize,
    full_scan: &mut bool,
    list: &'a [u32],
) {
    if list.is_empty() {
        return;
    }
    match sources.get_mut(*n) {
        Some(slot) => {
            *slot = list;
            *n += 1;
        }
        None => *full_scan = true,
    }
}

/// `host` equals `suffix` or ends with `.` + `suffix` (ASCII case-insensitive).
fn suffix_matches(host: &str, suffix: &[u8]) -> bool {
    let h = host.as_bytes();
    if h.len() == suffix.len() {
        return h.eq_ignore_ascii_case(suffix);
    }
    if h.len() <= suffix.len() {
        return false;
    }
    let cut = h.len() - suffix.len();
    h.get(cut..)
        .is_some_and(|tail| tail.eq_ignore_ascii_case(suffix))
        && h.get(cut - 1) == Some(&b'.')
}

/// Reads a `u16` length-prefixed byte string; returns it and the next offset.
fn read_str(buf: &[u8], pos: usize) -> Option<(&[u8], usize)> {
    let len = usize::from(read_u16_le(buf, pos)?);
    let start = pos + 2;
    let end = start.checked_add(len)?;
    Some((buf.get(start..end)?, end))
}

fn unpack_fst_val(val: u64) -> (u32, u32) {
    ((val >> 32) as u32, (val & 0xFFFF_FFFF) as u32)
}

/// Full upfront validation per `docs/ARULE_FORMAT.md` §7.
fn validate_arule_bytes(
    bytes: &[u8],
    expected_generation: Option<u64>,
) -> Result<(AruleHeader, SectionRanges, ComplexIndex), AruleError> {
    // §7.1: file_size >= 256 and matches actual size
    if bytes.len() < HEADER_SIZE {
        return Err(AruleError::FileTooSmall {
            actual: bytes.len(),
            minimum: HEADER_SIZE,
        });
    }

    // §7.2: magic, format_version, header_size
    let magic = read_array::<4>(bytes, offset::MAGIC).ok_or(AruleError::FileTooSmall {
        actual: bytes.len(),
        minimum: HEADER_SIZE,
    })?;
    if magic != MAGIC {
        return Err(AruleError::InvalidMagic(magic));
    }

    let version = read_u16_le(bytes, offset::FORMAT_VERSION).ok_or(AruleError::FileTooSmall {
        actual: bytes.len(),
        minimum: HEADER_SIZE,
    })?;
    if version != FORMAT_VERSION && version != FORMAT_VERSION_V1 {
        return Err(AruleError::UnsupportedVersion(version));
    }

    let header_size = read_u16_le(bytes, offset::HEADER_SIZE).ok_or(AruleError::FileTooSmall {
        actual: bytes.len(),
        minimum: HEADER_SIZE,
    })?;
    if usize::from(header_size) != HEADER_SIZE {
        return Err(AruleError::InvalidHeaderSize(header_size));
    }

    let file_size = read_u64_le(bytes, offset::FILE_SIZE).ok_or(AruleError::FileTooSmall {
        actual: bytes.len(),
        minimum: HEADER_SIZE,
    })?;
    if file_size != bytes.len() as u64 {
        return Err(AruleError::FileSizeMismatch {
            header: file_size,
            actual: bytes.len(),
        });
    }

    let generation = read_u64_le(bytes, offset::GENERATION).ok_or(AruleError::FileTooSmall {
        actual: bytes.len(),
        minimum: HEADER_SIZE,
    })?;
    if let Some(exp) = expected_generation
        && generation != exp
    {
        return Err(AruleError::GenerationMismatch {
            expected: exp,
            found: generation,
        });
    }

    // §7.3: BLAKE3 checksum (with bytes 64..96 zeroed)
    let stored_checksum =
        read_array::<CHECKSUM_LEN>(bytes, offset::CHECKSUM).ok_or(AruleError::FileTooSmall {
            actual: bytes.len(),
            minimum: HEADER_SIZE,
        })?;
    let mut hasher = blake3::Hasher::new();
    let head_before = bytes.get(..offset::CHECKSUM).unwrap_or(&[]);
    let tail_after = bytes.get(offset::CHECKSUM + CHECKSUM_LEN..).unwrap_or(&[]);
    hasher.update(head_before);
    hasher.update(&[0u8; CHECKSUM_LEN]);
    hasher.update(tail_after);
    if hasher.finalize().as_bytes() != &stored_checksum {
        return Err(AruleError::ChecksumMismatch);
    }

    let rule_count = read_u32_le(bytes, offset::RULE_COUNT).unwrap_or(0);
    let action_count = read_u32_le(bytes, offset::ACTION_COUNT).unwrap_or(0);
    let final_priority = read_u32_le(bytes, offset::FINAL_PRIORITY).unwrap_or(NO_PRIORITY);
    let final_action_id = read_u32_le(bytes, offset::FINAL_ACTION_ID).unwrap_or(0);
    let first_resolving_ip_priority =
        read_u32_le(bytes, offset::FIRST_RESOLVING_IP_PRIORITY).unwrap_or(NO_PRIORITY);
    let section_count = read_u32_le(bytes, offset::SECTION_COUNT).unwrap_or(0);

    // §7.4: section_count matches the version (v1: 7, v2: 8); every kind of
    // that version appears once; bounds & non-overlapping
    let expected_sections = if version == FORMAT_VERSION_V1 {
        SECTION_COUNT_V1
    } else {
        SECTION_COUNT_V2
    };
    if section_count != expected_sections {
        return Err(AruleError::InvalidSectionCount(section_count));
    }

    let mut seen_kinds = [false; 8];
    let mut slots = [SectionSlot {
        kind: SectionKind::DomainFst,
        entry_count: 0,
        offset: 0,
        length: 0,
    }; 8];
    if let Some(last) = slots.last_mut() {
        last.kind = SectionKind::Complex;
    }
    let mut ranges = [(0usize, 0usize, 0u32); 8];
    let mut span_check: Vec<(usize, usize)> = Vec::with_capacity(8);

    for i in 0..(expected_sections as usize) {
        let base = offset::SECTION_TABLE + i * 16;
        let raw_kind = read_u32_le(bytes, base).unwrap_or(0);
        let kind = section_kind_from_u32(raw_kind)?;
        if kind == SectionKind::Complex && version == FORMAT_VERSION_V1 {
            return Err(AruleError::InvalidSectionKind(raw_kind));
        }
        let kind_idx = (kind as usize) - 1;
        if seen_kinds.get(kind_idx).copied().unwrap_or(true) {
            return Err(AruleError::DuplicateSectionKind(kind));
        }
        if let Some(flag) = seen_kinds.get_mut(kind_idx) {
            *flag = true;
        }

        let entry_count = read_u32_le(bytes, base + 4).unwrap_or(0);
        let sec_offset = read_u32_le(bytes, base + 8).unwrap_or(0);
        let sec_length = read_u32_le(bytes, base + 12).unwrap_or(0);

        let off_usize = sec_offset as usize;
        let len_usize = sec_length as usize;
        let end_usize =
            off_usize
                .checked_add(len_usize)
                .ok_or(AruleError::InvalidSectionBounds {
                    kind,
                    offset: sec_offset,
                    length: sec_length,
                })?;

        if off_usize < HEADER_SIZE || off_usize % SECTION_ALIGN != 0 || end_usize > bytes.len() {
            return Err(AruleError::InvalidSectionBounds {
                kind,
                offset: sec_offset,
                length: sec_length,
            });
        }

        // Fixed-size entry length check.
        let fixed_entry_size = match kind {
            SectionKind::Ipv4All | SectionKind::Ipv4PostResolve => Some(IPV4_ENTRY_SIZE),
            SectionKind::Ipv6All | SectionKind::Ipv6PostResolve => Some(IPV6_ENTRY_SIZE),
            SectionKind::Actions => Some(ACTION_ENTRY_SIZE),
            SectionKind::DomainFst | SectionKind::Keywords | SectionKind::Complex => None,
        };
        if let Some(esz) = fixed_entry_size {
            let expected_len = (entry_count as usize).checked_mul(esz);
            if expected_len != Some(len_usize) {
                return Err(AruleError::InvalidSectionLength {
                    kind,
                    length: sec_length,
                    entry_count,
                });
            }
        }

        if let Some(s) = slots.get_mut(i) {
            *s = SectionSlot {
                kind,
                entry_count,
                offset: sec_offset,
                length: sec_length,
            };
        }
        if let Some(r) = ranges.get_mut(kind_idx) {
            *r = (off_usize, len_usize, entry_count);
        }
        if len_usize > 0 {
            span_check.push((off_usize, end_usize));
        }
    }

    span_check.sort_unstable_by_key(|&(start, _)| start);
    for pair in span_check.windows(2) {
        if let (Some(&(_, prev_end)), Some(&(next_start, _))) = (pair.first(), pair.get(1))
            && prev_end > next_start
        {
            return Err(AruleError::OverlappingSections);
        }
    }

    // §7.7: Validate ACTIONS section and `final_action_id`
    let (act_off, act_len, act_entries) = range_for(&ranges, SectionKind::Actions);
    if act_entries != action_count || action_count == 0 {
        return Err(AruleError::InvalidActionTable(
            "action_count mismatch or empty action table".to_string(),
        ));
    }
    if final_action_id >= action_count {
        return Err(AruleError::InvalidActionId {
            action_id: final_action_id,
            action_count,
        });
    }
    let act_sec = bytes
        .get(act_off..act_off + act_len)
        .ok_or_else(|| AruleError::InvalidActionTable("out of bounds".to_string()))?;
    let mut has_direct = false;
    for i in 0..(action_count as usize) {
        let base = i * ACTION_ENTRY_SIZE;
        let kind = *act_sec
            .get(base)
            .ok_or_else(|| AruleError::InvalidActionTable("truncated".to_string()))?;
        let gidx = read_u32_le(act_sec, base + 4)
            .ok_or_else(|| AruleError::InvalidActionTable("truncated".to_string()))?;
        let action = Action::from_raw(kind, gidx)?;
        if action == Action::Direct {
            has_direct = true;
        }
    }
    if !has_direct {
        return Err(AruleError::InvalidActionTable(
            "DIRECT action missing from ACTIONS section".to_string(),
        ));
    }

    // Validate DOMAIN_FST section & every value's action_id
    let (fst_off, fst_len, fst_entries) = range_for(&ranges, SectionKind::DomainFst);
    let fst_sec = bytes
        .get(fst_off..fst_off + fst_len)
        .ok_or_else(|| AruleError::InvalidFst("out of bounds".to_string()))?;
    let map = fst::Map::new(fst_sec).map_err(|e| AruleError::InvalidFst(e.to_string()))?;
    if map.len() != fst_entries as usize {
        return Err(AruleError::InvalidFst(format!(
            "entry_count mismatch: header says {fst_entries}, fst has {}",
            map.len()
        )));
    }
    {
        use fst::Streamer;
        let mut stream = map.stream();
        while let Some((_, val)) = stream.next() {
            let (_, act_id) = unpack_fst_val(val);
            if act_id >= action_count {
                return Err(AruleError::InvalidActionId {
                    action_id: act_id,
                    action_count,
                });
            }
        }
    }

    // §7.5: Validate KEYWORDS section
    let (kw_off, kw_len, kw_entries) = range_for(&ranges, SectionKind::Keywords);
    let kw_sec = bytes
        .get(kw_off..kw_off + kw_len)
        .ok_or_else(|| AruleError::InvalidKeywordsSection("out of bounds".to_string()))?;
    let kw_table_bytes = (kw_entries as usize)
        .checked_mul(KEYWORD_ENTRY_SIZE)
        .ok_or_else(|| AruleError::InvalidKeywordsSection("table size overflow".to_string()))?;
    if kw_table_bytes > kw_sec.len() {
        return Err(AruleError::InvalidKeywordsSection(
            "keyword table exceeds section length".to_string(),
        ));
    }
    let mut prev_kw_prio = 0u32;
    for i in 0..(kw_entries as usize) {
        let base = i * KEYWORD_ENTRY_SIZE;
        let str_off = read_u32_le(kw_sec, base)
            .ok_or_else(|| AruleError::InvalidKeywordsSection("truncated".to_string()))?
            as usize;
        let str_len = read_u32_le(kw_sec, base + 4)
            .ok_or_else(|| AruleError::InvalidKeywordsSection("truncated".to_string()))?
            as usize;
        let prio = read_u32_le(kw_sec, base + 8)
            .ok_or_else(|| AruleError::InvalidKeywordsSection("truncated".to_string()))?;
        let act_id = read_u32_le(kw_sec, base + 12)
            .ok_or_else(|| AruleError::InvalidKeywordsSection("truncated".to_string()))?;

        let str_end = str_off
            .checked_add(str_len)
            .ok_or_else(|| AruleError::InvalidKeywordsSection("string overflow".to_string()))?;
        if str_off < kw_table_bytes || str_end > kw_sec.len() {
            return Err(AruleError::InvalidKeywordsSection(
                "keyword string out of section bounds".to_string(),
            ));
        }
        if i > 0 && prio < prev_kw_prio {
            return Err(AruleError::InvalidKeywordsSection(
                "keywords not sorted by ascending priority".to_string(),
            ));
        }
        prev_kw_prio = prio;
        if act_id >= action_count {
            return Err(AruleError::InvalidActionId {
                action_id: act_id,
                action_count,
            });
        }
    }

    // §7.6: Validate IPv4 & IPv6 sections
    for kind in [SectionKind::Ipv4All, SectionKind::Ipv4PostResolve] {
        let (off, len, count) = range_for(&ranges, kind);
        let sec = bytes
            .get(off..off + len)
            .ok_or_else(|| AruleError::InvalidIpSection("out of bounds".to_string()))?;
        validate_ipv4_section(sec, count as usize, action_count)?;
    }
    for kind in [SectionKind::Ipv6All, SectionKind::Ipv6PostResolve] {
        let (off, len, count) = range_for(&ranges, kind);
        let sec = bytes
            .get(off..off + len)
            .ok_or_else(|| AruleError::InvalidIpSection("out of bounds".to_string()))?;
        validate_ipv6_section(sec, count as usize, action_count)?;
    }

    // §7.8: COMPLEX section (v2)
    let (cx_off, cx_len, cx_entries) = range_for(&ranges, SectionKind::Complex);
    let cx_sec = bytes
        .get(cx_off..cx_off + cx_len)
        .ok_or_else(|| AruleError::InvalidComplexSection("out of bounds".to_string()))?;
    let cx = validate_complex_section(
        cx_sec,
        cx_entries,
        action_count,
        first_resolving_ip_priority,
    )?;

    let header = AruleHeader {
        file_size,
        generation,
        rule_count,
        action_count,
        final_priority,
        final_action_id,
        first_resolving_ip_priority,
        section_count,
        checksum: stored_checksum,
        sections: slots,
    };

    Ok((header, ranges, cx))
}

fn cx_err(msg: &str) -> AruleError {
    AruleError::InvalidComplexSection(msg.to_string())
}

/// ARULE_FORMAT §7.8: entry table, program bounds, program well-formedness,
/// flags and regex compilation. Returns the compiled regex leaves.
fn validate_complex_section(
    sec: &[u8],
    count: u32,
    action_count: u32,
    p_r: u32,
) -> Result<ComplexIndex, AruleError> {
    let mut cx = ComplexIndex::default();
    if count > COMPLEX_MAX_RULES {
        return Err(cx_err("too many entries"));
    }
    let table_bytes = (count as usize)
        .checked_mul(COMPLEX_ENTRY_SIZE)
        .ok_or_else(|| cx_err("table size overflow"))?;
    if table_bytes > sec.len() {
        return Err(cx_err("entry table exceeds section length"));
    }
    let mut prev_prio = 0u32;
    for i in 0..(count as usize) {
        let base = i * COMPLEX_ENTRY_SIZE;
        let field = |o: usize| read_u32_le(sec, base + o).ok_or_else(|| cx_err("truncated"));
        let prio = field(0)?;
        let action_id = field(4)?;
        let prog_off = field(8)? as usize;
        let prog_len = field(12)? as usize;
        let flags = field(16)?;
        let reserved = field(20)?;
        if i > 0 && prio < prev_prio {
            return Err(cx_err("entries not sorted by ascending priority"));
        }
        prev_prio = prio;
        if prio == NO_PRIORITY {
            return Err(cx_err("entry has no priority"));
        }
        if action_id >= action_count {
            return Err(AruleError::InvalidActionId {
                action_id,
                action_count,
            });
        }
        if reserved != 0 || flags & !COMPLEX_FLAGS_KNOWN != 0 {
            return Err(cx_err("reserved bits set"));
        }
        if prog_len == 0 || prog_len > COMPLEX_MAX_PROGRAM_LEN {
            return Err(cx_err("program length out of range"));
        }
        let prog_end = prog_off
            .checked_add(prog_len)
            .ok_or_else(|| cx_err("program overflow"))?;
        if prog_off < table_bytes || prog_end > sec.len() {
            return Err(cx_err("program out of section bounds"));
        }
        let prog = sec
            .get(prog_off..prog_end)
            .ok_or_else(|| cx_err("program out of bounds"))?;
        let (resolving, need) = validate_program(prog, prog_off, &mut cx.regexes)?;
        if resolving != (flags & COMPLEX_FLAG_RESOLVING_IP != 0) {
            return Err(cx_err("resolving-IP flag does not match the program"));
        }
        if resolving && (p_r == NO_PRIORITY || prio < p_r) {
            return Err(cx_err(
                "resolving entry precedes first_resolving_ip_priority",
            ));
        }
        cx.push(
            CxEntry {
                priority: prio,
                action_id,
                prog_off,
                prog_len,
                need_mask: need.mask,
            },
            need.guard,
        );
    }
    cx.regexes.sort_unstable_by_key(|r| r.offset);
    Ok(cx)
}

/// Checks one postfix program; returns whether it has a resolving IP leaf and
/// the necessary conditions used by the prefilter index (§4.5).
fn validate_program(
    prog: &[u8],
    prog_off: usize,
    regexes: &mut Vec<RegexLeaf>,
) -> Result<(bool, Need), AruleError> {
    let mut needs: Vec<Need> = Vec::with_capacity(4);
    let mut sp = 0usize;
    let mut pos = 0usize;
    let mut resolving = false;
    let truncated = || cx_err("truncated program");
    while let Some(&code) = prog.get(pos) {
        let leaf_pos = pos;
        pos += 1;
        match code {
            op::AND | op::OR => {
                let (Some(b), Some(a)) = (needs.pop(), needs.pop()) else {
                    return Err(cx_err("operator stack underflow"));
                };
                needs.push(if code == op::AND {
                    Need::and(a, b)
                } else {
                    Need::or(&a, &b)
                });
                sp -= 1;
                continue;
            }
            op::NOT => {
                if needs.pop().is_none() {
                    return Err(cx_err("operator stack underflow"));
                }
                needs.push(Need::default());
                continue;
            }
            op::DOMAIN
            | op::DOMAIN_SUFFIX
            | op::DOMAIN_KEYWORD
            | op::PROCESS_NAME
            | op::USER_AGENT
            | op::DOMAIN_REGEX => {
                let (bytes, next) = read_str(prog, pos).ok_or_else(truncated)?;
                pos = next;
                if bytes.is_empty() {
                    return Err(cx_err("empty string leaf"));
                }
                let lower = || bytes.to_ascii_lowercase();
                needs.push(match code {
                    op::DOMAIN => Need::leaf(NEED_HOST, Some(Guard::Exact(lower()))),
                    op::DOMAIN_SUFFIX => Need::leaf(NEED_HOST, Some(Guard::Suffix(lower()))),
                    op::DOMAIN_KEYWORD => Need::leaf(NEED_HOST, None),
                    op::PROCESS_NAME => Need::leaf(NEED_PROCESS, None),
                    op::USER_AGENT => Need::leaf(NEED_USER_AGENT, None),
                    _ => {
                        if bytes.len() > COMPLEX_MAX_REGEX_LEN || regexes.len() >= COMPLEX_MAX_REGEX
                        {
                            return Err(cx_err("regex limit exceeded"));
                        }
                        let pat =
                            std::str::from_utf8(bytes).map_err(|_| cx_err("regex is not UTF-8"))?;
                        let regex = regex_lite::Regex::new(pat)
                            .map_err(|_| cx_err("regex does not compile"))?;
                        let hints = crate::regex_hint::analyze(pat);
                        regexes.push(RegexLeaf {
                            offset: prog_off + leaf_pos,
                            regex,
                            required_literal: hints.required_literal.map(Vec::into_boxed_slice),
                        });
                        Need::leaf(NEED_HOST, hints.suffix_guard.map(Guard::Suffix))
                    }
                });
            }
            op::IP_CIDR4 | op::IP_CIDR6 => {
                let (addr_len, max_prefix) = if code == op::IP_CIDR4 {
                    (4, 32)
                } else {
                    (16, 128)
                };
                let flags = *prog.get(pos).ok_or_else(truncated)?;
                let prefix = *prog.get(pos + 1 + addr_len).ok_or_else(truncated)?;
                if flags & !1 != 0 || prefix > max_prefix {
                    return Err(cx_err("invalid IP leaf"));
                }
                if flags & 1 == 0 {
                    resolving = true;
                }
                needs.push(Need::leaf(NEED_IP, None));
                pos += 2 + addr_len;
            }
            op::DST_PORT => {
                let n = usize::from(read_u16_le(prog, pos).ok_or_else(truncated)?);
                if n == 0 {
                    return Err(cx_err("empty port leaf"));
                }
                pos += 2;
                for _ in 0..n {
                    let lo = read_u16_le(prog, pos).ok_or_else(truncated)?;
                    let hi = read_u16_le(prog, pos + 2).ok_or_else(truncated)?;
                    if lo > hi {
                        return Err(cx_err("port range lo > hi"));
                    }
                    pos += 4;
                }
                needs.push(Need::leaf(NEED_PORT, None));
            }
            op::NETWORK => {
                let n = *prog.get(pos).ok_or_else(truncated)?;
                if n != 1 && n != 2 {
                    return Err(cx_err("invalid network leaf"));
                }
                needs.push(Need::leaf(NEED_NETWORK, None));
                pos += 1;
            }
            _ => return Err(cx_err("unknown opcode")),
        }
        sp += 1;
        if sp > COMPLEX_MAX_STACK {
            return Err(cx_err("expression too deep"));
        }
    }
    if sp != 1 {
        return Err(cx_err("program does not reduce to one value"));
    }
    Ok((resolving, needs.pop().unwrap_or_default()))
}

fn validate_ipv4_section(sec: &[u8], count: usize, action_count: u32) -> Result<(), AruleError> {
    let mut prev_end: Option<u32> = None;
    for i in 0..count {
        let base = i * IPV4_ENTRY_SIZE;
        let start = read_u32_be(sec, base)
            .ok_or_else(|| AruleError::InvalidIpSection("truncated ipv4".to_string()))?;
        let end = read_u32_be(sec, base + 4)
            .ok_or_else(|| AruleError::InvalidIpSection("truncated ipv4".to_string()))?;
        let act_id = read_u32_le(sec, base + 12)
            .ok_or_else(|| AruleError::InvalidIpSection("truncated ipv4".to_string()))?;
        if start > end {
            return Err(AruleError::InvalidIpSection(
                "ipv4 interval start > end".to_string(),
            ));
        }
        if let Some(pe) = prev_end
            && start <= pe
        {
            return Err(AruleError::InvalidIpSection(
                "ipv4 intervals not strictly increasing / non-overlapping".to_string(),
            ));
        }
        if act_id >= action_count {
            return Err(AruleError::InvalidActionId {
                action_id: act_id,
                action_count,
            });
        }
        prev_end = Some(end);
    }
    Ok(())
}

fn validate_ipv6_section(sec: &[u8], count: usize, action_count: u32) -> Result<(), AruleError> {
    let mut prev_end: Option<u128> = None;
    for i in 0..count {
        let base = i * IPV6_ENTRY_SIZE;
        let start = read_u128_be(sec, base)
            .ok_or_else(|| AruleError::InvalidIpSection("truncated ipv6".to_string()))?;
        let end = read_u128_be(sec, base + 16)
            .ok_or_else(|| AruleError::InvalidIpSection("truncated ipv6".to_string()))?;
        let act_id = read_u32_le(sec, base + 36)
            .ok_or_else(|| AruleError::InvalidIpSection("truncated ipv6".to_string()))?;
        if start > end {
            return Err(AruleError::InvalidIpSection(
                "ipv6 interval start > end".to_string(),
            ));
        }
        if let Some(pe) = prev_end
            && start <= pe
        {
            return Err(AruleError::InvalidIpSection(
                "ipv6 intervals not strictly increasing / non-overlapping".to_string(),
            ));
        }
        if act_id >= action_count {
            return Err(AruleError::InvalidActionId {
                action_id: act_id,
                action_count,
            });
        }
        prev_end = Some(end);
    }
    Ok(())
}

fn range_for(ranges: &[(usize, usize, u32); 8], kind: SectionKind) -> (usize, usize, u32) {
    ranges
        .get((kind as usize).saturating_sub(1))
        .copied()
        .unwrap_or((0, 0, 0))
}

fn section_kind_from_u32(v: u32) -> Result<SectionKind, AruleError> {
    match v {
        1 => Ok(SectionKind::DomainFst),
        2 => Ok(SectionKind::Keywords),
        3 => Ok(SectionKind::Ipv4All),
        4 => Ok(SectionKind::Ipv4PostResolve),
        5 => Ok(SectionKind::Ipv6All),
        6 => Ok(SectionKind::Ipv6PostResolve),
        7 => Ok(SectionKind::Actions),
        8 => Ok(SectionKind::Complex),
        other => Err(AruleError::InvalidSectionKind(other)),
    }
}

fn read_array<const N: usize>(buf: &[u8], pos: usize) -> Option<[u8; N]> {
    let slice = buf.get(pos..pos.checked_add(N)?)?;
    let mut out = [0u8; N];
    out.copy_from_slice(slice);
    Some(out)
}

fn read_u16_le(buf: &[u8], pos: usize) -> Option<u16> {
    Some(u16::from_le_bytes(read_array::<2>(buf, pos)?))
}

fn read_u32_le(buf: &[u8], pos: usize) -> Option<u32> {
    Some(u32::from_le_bytes(read_array::<4>(buf, pos)?))
}

fn read_u32_be(buf: &[u8], pos: usize) -> Option<u32> {
    Some(u32::from_be_bytes(read_array::<4>(buf, pos)?))
}

fn read_u64_le(buf: &[u8], pos: usize) -> Option<u64> {
    Some(u64::from_le_bytes(read_array::<8>(buf, pos)?))
}

fn read_u128_be(buf: &[u8], pos: usize) -> Option<u128> {
    Some(u128::from_be_bytes(read_array::<16>(buf, pos)?))
}
