//! GEO database readers for control-plane rule expansion (ARULE_FORMAT §5, Q1).
//!
//! Supported inputs (all user-supplied, nothing is bundled):
//! - MaxMind DB (`.mmdb`): GeoLite2-Country / `Country.mmdb` style databases for
//!   `GEOIP`, GeoLite2-ASN style databases for `IP-ASN`.
//! - v2fly `geoip.dat` (protobuf `GeoIPList`) for `GEOIP`.
//! - v2fly `geosite.dat` (protobuf `GeoSiteList`) for `GEOSITE`.
//!
//! Only the codes referenced by rules are extracted, so memory stays
//! proportional to what is actually used. Every reader is bounds-checked and
//! returns `IrError::ParseFailed` on malformed input; nothing here panics.

use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use crate::model::IrError;

/// Which rule family a GEO file feeds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GeoKind {
    GeoIp,
    GeoSite,
    Asn,
}

/// Detected on-disk format of a GEO file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GeoFormat {
    Mmdb,
    V2flyGeoIp,
    V2flyGeoSite,
}

impl GeoFormat {
    /// Short, stable label for status displays.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Mmdb => "mmdb",
            Self::V2flyGeoIp => "geoip.dat",
            Self::V2flyGeoSite => "geosite.dat",
        }
    }
}

/// One domain matcher from a `geosite.dat` list.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GeoSiteDomain {
    Full(String),
    Suffix(String),
    Keyword(String),
    Regex(String),
}

const MMDB_MARKER: &[u8] = b"\xAB\xCD\xEFMaxMind.com";
const MAX_DECODE_DEPTH: u8 = 32;

fn geo_err(msg: impl std::fmt::Display) -> IrError {
    IrError::ParseFailed(format!("geo data: {msg}"))
}

/// Validates `data` for `kind` and reports its format.
pub fn inspect(data: &[u8], kind: GeoKind) -> Result<GeoFormat, IrError> {
    let is_mmdb = Mmdb::open(data).is_ok();
    match kind {
        GeoKind::Asn if is_mmdb => Ok(GeoFormat::Mmdb),
        GeoKind::Asn => Err(geo_err("ASN data must be a MaxMind DB (.mmdb)")),
        GeoKind::GeoIp if is_mmdb => Ok(GeoFormat::Mmdb),
        GeoKind::GeoIp => {
            first_dat_code(data)?;
            Ok(GeoFormat::V2flyGeoIp)
        }
        GeoKind::GeoSite if is_mmdb => Err(geo_err("GEOSITE data must be a v2fly geosite.dat")),
        GeoKind::GeoSite => {
            first_dat_code(data)?;
            Ok(GeoFormat::V2flyGeoSite)
        }
    }
}

/// Extracts CIDRs for the wanted (case-insensitive) country codes from a
/// MaxMind DB or a v2fly `geoip.dat`. Keys of the result are uppercase.
pub fn extract_geoip(
    data: &[u8],
    wanted: &HashSet<String>,
) -> Result<HashMap<String, Vec<String>>, IrError> {
    let wanted_upper: HashSet<String> = wanted
        .iter()
        .map(|c| c.trim().to_ascii_uppercase())
        .collect();
    if wanted_upper.is_empty() {
        return Ok(HashMap::new());
    }
    if let Ok(db) = Mmdb::open(data) {
        let mut out: HashMap<String, Vec<String>> = HashMap::new();
        let mut memo: HashMap<usize, Option<String>> = HashMap::new();
        db.walk(|cidr, data_off| {
            let code = match memo.get(&data_off) {
                Some(c) => c.clone(),
                None => {
                    let c = db.country_code(data_off);
                    memo.insert(data_off, c.clone());
                    c
                }
            };
            if let Some(code) = code
                && wanted_upper.contains(&code)
            {
                out.entry(code).or_default().push(cidr);
            }
        })?;
        return Ok(out);
    }
    extract_geoip_dat(data, &wanted_upper)
}

/// Looks up the uppercase ISO country code for a single IP address in a MaxMind
/// DB (`.mmdb`) or a v2fly `geoip.dat`. Returns `None` if not found or invalid.
#[must_use]
pub fn lookup_geoip(data: &[u8], ip: IpAddr) -> Option<String> {
    if let Ok(db) = Mmdb::open(data) {
        return db.lookup_country(ip);
    }
    lookup_geoip_dat(data, ip)
}

/// Extracts CIDRs for the wanted autonomous system numbers from a MaxMind ASN DB.
pub fn extract_asn(
    data: &[u8],
    wanted: &HashSet<u32>,
) -> Result<HashMap<u32, Vec<String>>, IrError> {
    if wanted.is_empty() {
        return Ok(HashMap::new());
    }
    let db = Mmdb::open(data)?;
    let mut out: HashMap<u32, Vec<String>> = HashMap::new();
    let mut memo: HashMap<usize, Option<u32>> = HashMap::new();
    db.walk(|cidr, data_off| {
        let asn = match memo.get(&data_off) {
            Some(a) => *a,
            None => {
                let a = db.asn(data_off);
                memo.insert(data_off, a);
                a
            }
        };
        if let Some(asn) = asn
            && wanted.contains(&asn)
        {
            out.entry(asn).or_default().push(cidr);
        }
    })?;
    Ok(out)
}

/// Extracts domain matchers for the wanted site codes from a v2fly
/// `geosite.dat`. A code may carry one attribute filter (`google@cn`). Keys of
/// the result are the wanted codes, lowercased.
pub fn extract_geosite(
    data: &[u8],
    wanted: &HashSet<String>,
) -> Result<HashMap<String, Vec<GeoSiteDomain>>, IrError> {
    // base code -> [(full wanted key, optional attribute)]
    let mut by_base: HashMap<String, Vec<(String, Option<String>)>> = HashMap::new();
    for w in wanted {
        let key = w.trim().to_ascii_lowercase();
        if key.is_empty() {
            continue;
        }
        let (base, attr) = match key.split_once('@') {
            Some((b, a)) => (b.to_string(), Some(a.to_string())),
            None => (key.clone(), None),
        };
        by_base.entry(base).or_default().push((key, attr));
    }
    let mut out: HashMap<String, Vec<GeoSiteDomain>> = HashMap::new();
    if by_base.is_empty() {
        return Ok(out);
    }

    let mut top = Pb::new(data);
    while let Some((field, val)) = top.next_field()? {
        let (1, PbVal::Bytes(site)) = (field, val) else {
            continue;
        };
        let Some(code) = dat_entry_code(site)? else {
            continue;
        };
        let Some(targets) = by_base.get(&code.to_ascii_lowercase()) else {
            continue;
        };
        let mut msg = Pb::new(site);
        while let Some((f, v)) = msg.next_field()? {
            let (2, PbVal::Bytes(domain)) = (f, v) else {
                continue;
            };
            let (matcher, attrs) = parse_geosite_domain(domain)?;
            let Some(matcher) = matcher else {
                continue;
            };
            for (key, attr) in targets {
                let keep = match attr {
                    None => true,
                    Some(a) => attrs.iter().any(|x| x.eq_ignore_ascii_case(a)),
                };
                if keep {
                    out.entry(key.clone()).or_default().push(matcher.clone());
                }
            }
        }
    }
    Ok(out)
}

fn parse_geosite_domain(buf: &[u8]) -> Result<(Option<GeoSiteDomain>, Vec<String>), IrError> {
    let mut kind = 0u64;
    let mut value: Option<String> = None;
    let mut attrs = Vec::new();
    let mut msg = Pb::new(buf);
    while let Some((f, v)) = msg.next_field()? {
        match (f, v) {
            (1, PbVal::Varint(t)) => kind = t,
            (2, PbVal::Bytes(b)) => value = Some(String::from_utf8_lossy(b).into_owned()),
            (3, PbVal::Bytes(attr)) => {
                let mut a = Pb::new(attr);
                while let Some((af, av)) = a.next_field()? {
                    if let (1, PbVal::Bytes(k)) = (af, av) {
                        attrs.push(String::from_utf8_lossy(k).into_owned());
                    }
                }
            }
            _ => {}
        }
    }
    let matcher = value.filter(|v| !v.is_empty()).and_then(|v| match kind {
        0 => Some(GeoSiteDomain::Keyword(v)),
        1 => Some(GeoSiteDomain::Regex(v)),
        2 => Some(GeoSiteDomain::Suffix(v)),
        3 => Some(GeoSiteDomain::Full(v)),
        _ => None,
    });
    Ok((matcher, attrs))
}

fn extract_geoip_dat(
    data: &[u8],
    wanted_upper: &HashSet<String>,
) -> Result<HashMap<String, Vec<String>>, IrError> {
    let mut out: HashMap<String, Vec<String>> = HashMap::new();
    let mut top = Pb::new(data);
    let mut saw_entry = false;
    while let Some((field, val)) = top.next_field()? {
        let (1, PbVal::Bytes(entry)) = (field, val) else {
            continue;
        };
        saw_entry = true;
        let Some(code) = dat_entry_code(entry)? else {
            continue;
        };
        let code = code.to_ascii_uppercase();
        if !wanted_upper.contains(&code) {
            continue;
        }
        let mut msg = Pb::new(entry);
        while let Some((f, v)) = msg.next_field()? {
            let (2, PbVal::Bytes(cidr)) = (f, v) else {
                continue;
            };
            if let Some(c) = parse_dat_cidr(cidr)? {
                out.entry(code.clone()).or_default().push(c);
            }
        }
    }
    if !saw_entry {
        return Err(geo_err("not a MaxMind DB or v2fly geoip.dat"));
    }
    Ok(out)
}

fn lookup_geoip_dat(data: &[u8], ip: IpAddr) -> Option<String> {
    let mut top = Pb::new(data);
    while let Ok(Some((field, val))) = top.next_field() {
        let (1, PbVal::Bytes(entry)) = (field, val) else {
            continue;
        };
        let Ok(Some(code)) = dat_entry_code(entry) else {
            continue;
        };
        let mut msg = Pb::new(entry);
        while let Ok(Some((f, v))) = msg.next_field() {
            let (2, PbVal::Bytes(cidr)) = (f, v) else {
                continue;
            };
            if dat_cidr_contains(cidr, ip) {
                return Some(code.to_ascii_uppercase());
            }
        }
    }
    None
}

fn dat_cidr_contains(buf: &[u8], target: IpAddr) -> bool {
    let mut ip_bytes: Option<&[u8]> = None;
    let mut prefix = 0u64;
    let mut msg = Pb::new(buf);
    while let Ok(Some((f, v))) = msg.next_field() {
        match (f, v) {
            (1, PbVal::Bytes(b)) => ip_bytes = Some(b),
            (2, PbVal::Varint(p)) => prefix = p,
            _ => {}
        }
    }
    let Some(bytes) = ip_bytes else {
        return false;
    };
    match (target, bytes.len()) {
        (IpAddr::V4(v4), 4) => {
            let Ok(arr) = <[u8; 4]>::try_from(bytes) else {
                return false;
            };
            if prefix > 32 {
                return false;
            }
            if prefix == 0 {
                return true;
            }
            let mask = u32::MAX << (32 - prefix as u32);
            (u32::from(v4) & mask) == (u32::from(Ipv4Addr::from(arr)) & mask)
        }
        (IpAddr::V6(v6), 16) => {
            let Ok(arr) = <[u8; 16]>::try_from(bytes) else {
                return false;
            };
            if prefix > 128 {
                return false;
            }
            if prefix == 0 {
                return true;
            }
            let mask = u128::MAX << (128 - prefix as u32);
            (u128::from(v6) & mask) == (u128::from(Ipv6Addr::from(arr)) & mask)
        }
        _ => false,
    }
}

fn parse_dat_cidr(buf: &[u8]) -> Result<Option<String>, IrError> {
    let mut ip: Option<&[u8]> = None;
    let mut prefix = 0u64;
    let mut msg = Pb::new(buf);
    while let Some((f, v)) = msg.next_field()? {
        match (f, v) {
            (1, PbVal::Bytes(b)) => ip = Some(b),
            (2, PbVal::Varint(p)) => prefix = p,
            _ => {}
        }
    }
    let Some(ip) = ip else {
        return Ok(None);
    };
    if let Ok(v4) = <[u8; 4]>::try_from(ip) {
        if prefix > 32 {
            return Ok(None);
        }
        return Ok(Some(format!("{}/{prefix}", Ipv4Addr::from(v4))));
    }
    if let Ok(v6) = <[u8; 16]>::try_from(ip) {
        if prefix > 128 {
            return Ok(None);
        }
        return Ok(Some(format!("{}/{prefix}", Ipv6Addr::from(v6))));
    }
    Ok(None)
}

/// Reads field 1 (`country_code` / site code) of a `GeoIP` / `GeoSite` message.
fn dat_entry_code(entry: &[u8]) -> Result<Option<String>, IrError> {
    let mut msg = Pb::new(entry);
    while let Some((f, v)) = msg.next_field()? {
        if let (1, PbVal::Bytes(b)) = (f, v) {
            return Ok(Some(String::from_utf8_lossy(b).into_owned()));
        }
    }
    Ok(None)
}

fn first_dat_code(data: &[u8]) -> Result<String, IrError> {
    let mut top = Pb::new(data);
    while let Some((field, val)) = top.next_field()? {
        if let (1, PbVal::Bytes(entry)) = (field, val)
            && let Some(code) = dat_entry_code(entry)?
            && !code.is_empty()
        {
            return Ok(code);
        }
    }
    Err(geo_err("no entries found (not a v2fly .dat file?)"))
}

// ---------------------------------------------------------------------------
// Minimal protobuf reader (varint + length-delimited; fixed32/64 skipped).
// ---------------------------------------------------------------------------

enum PbVal<'a> {
    Varint(u64),
    Bytes(&'a [u8]),
    Skipped,
}

struct Pb<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Pb<'a> {
    const fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    fn varint(&mut self) -> Result<u64, IrError> {
        let mut out = 0u64;
        for shift in (0..64).step_by(7) {
            let b = *self
                .buf
                .get(self.pos)
                .ok_or_else(|| geo_err("truncated varint"))?;
            self.pos += 1;
            out |= u64::from(b & 0x7F) << shift;
            if b & 0x80 == 0 {
                return Ok(out);
            }
        }
        Err(geo_err("varint too long"))
    }

    fn take(&mut self, n: usize) -> Result<&'a [u8], IrError> {
        let end = self
            .pos
            .checked_add(n)
            .ok_or_else(|| geo_err("length overflow"))?;
        let out = self
            .buf
            .get(self.pos..end)
            .ok_or_else(|| geo_err("truncated field"))?;
        self.pos = end;
        Ok(out)
    }

    fn next_field(&mut self) -> Result<Option<(u32, PbVal<'a>)>, IrError> {
        if self.pos >= self.buf.len() {
            return Ok(None);
        }
        let key = self.varint()?;
        let field = u32::try_from(key >> 3).map_err(|_| geo_err("field number too large"))?;
        let val = match key & 7 {
            0 => PbVal::Varint(self.varint()?),
            1 => {
                self.take(8)?;
                PbVal::Skipped
            }
            2 => {
                let len =
                    usize::try_from(self.varint()?).map_err(|_| geo_err("length too large"))?;
                PbVal::Bytes(self.take(len)?)
            }
            5 => {
                self.take(4)?;
                PbVal::Skipped
            }
            w => return Err(geo_err(format!("unsupported protobuf wire type {w}"))),
        };
        Ok(Some((field, val)))
    }
}

// ---------------------------------------------------------------------------
// Minimal MaxMind DB reader: search-tree walk + data-section decoder.
// ---------------------------------------------------------------------------

#[derive(Debug)]
enum MmVal {
    Str(String),
    Uint(u64),
    Map(Vec<(String, MmVal)>),
    Other,
}

impl MmVal {
    fn get(&self, key: &str) -> Option<&Self> {
        match self {
            Self::Map(pairs) => pairs.iter().find(|(k, _)| k == key).map(|(_, v)| v),
            _ => None,
        }
    }

    fn as_u64(&self) -> Option<u64> {
        match self {
            Self::Uint(v) => Some(*v),
            _ => None,
        }
    }

    fn as_str(&self) -> Option<&str> {
        match self {
            Self::Str(s) => Some(s.as_str()),
            _ => None,
        }
    }
}

struct Mmdb<'a> {
    tree: &'a [u8],
    data: &'a [u8],
    node_count: u32,
    record_size: usize,
    ip_bits: u8,
}

fn rfind(hay: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.len() > hay.len() {
        return None;
    }
    (0..=hay.len() - needle.len())
        .rev()
        .find(|&i| hay.get(i..i + needle.len()) == Some(needle))
}

fn be_uint(bytes: &[u8]) -> u64 {
    bytes.iter().fold(0u64, |acc, b| (acc << 8) | u64::from(*b))
}

impl<'a> Mmdb<'a> {
    fn open(buf: &'a [u8]) -> Result<Self, IrError> {
        let marker =
            rfind(buf, MMDB_MARKER).ok_or_else(|| geo_err("MaxMind metadata marker not found"))?;
        let meta_section = buf
            .get(marker + MMDB_MARKER.len()..)
            .ok_or_else(|| geo_err("truncated metadata"))?;
        let (meta, _) = mm_decode(meta_section, 0, 0)?;
        let field = |k: &str| {
            meta.get(k)
                .and_then(MmVal::as_u64)
                .ok_or_else(|| geo_err(format!("metadata missing '{k}'")))
        };
        let node_count =
            u32::try_from(field("node_count")?).map_err(|_| geo_err("node_count too large"))?;
        let record_size =
            usize::try_from(field("record_size")?).map_err(|_| geo_err("bad record_size"))?;
        let ip_bits = match field("ip_version")? {
            4 => 32u8,
            6 => 128u8,
            v => return Err(geo_err(format!("unsupported ip_version {v}"))),
        };
        if !matches!(record_size, 24 | 28 | 32) {
            return Err(geo_err(format!("unsupported record_size {record_size}")));
        }
        let tree_size = (record_size * 2 / 8)
            .checked_mul(node_count as usize)
            .ok_or_else(|| geo_err("search tree too large"))?;
        let data_start = tree_size
            .checked_add(16)
            .ok_or_else(|| geo_err("search tree too large"))?;
        let tree = buf
            .get(..tree_size)
            .ok_or_else(|| geo_err("truncated search tree"))?;
        let data = buf
            .get(data_start..marker)
            .ok_or_else(|| geo_err("truncated data section"))?;
        Ok(Self {
            tree,
            data,
            node_count,
            record_size,
            ip_bits,
        })
    }

    fn node(&self, idx: u32) -> Result<(u32, u32), IrError> {
        let width = self.record_size * 2 / 8;
        let off = (idx as usize)
            .checked_mul(width)
            .ok_or_else(|| geo_err("node offset overflow"))?;
        let b = self
            .tree
            .get(off..off + width)
            .ok_or_else(|| geo_err("node out of range"))?;
        let part = |r: std::ops::Range<usize>| b.get(r).map_or(0, be_uint);
        let (l, r) = match self.record_size {
            24 => (part(0..3), part(3..6)),
            28 => {
                let mid = u64::from(b.get(3).copied().unwrap_or(0));
                (
                    ((mid & 0xF0) << 20) | part(0..3),
                    ((mid & 0x0F) << 24) | part(4..7),
                )
            }
            _ => (part(0..4), part(4..8)),
        };
        // Records fit in 32 bits for every supported record size.
        Ok((
            u32::try_from(l).map_err(|_| geo_err("record overflow"))?,
            u32::try_from(r).map_err(|_| geo_err("record overflow"))?,
        ))
    }

    /// Node reached by following 96 zero bits (the IPv4 subtree of an IPv6 DB).
    fn ipv4_start(&self) -> Result<Option<u32>, IrError> {
        if self.ip_bits != 128 {
            return Ok(Some(0));
        }
        let mut node = 0u32;
        for _ in 0..96 {
            if node >= self.node_count {
                return Ok(None);
            }
            node = self.node(node)?.0;
        }
        Ok((node < self.node_count).then_some(node))
    }

    /// Calls `emit(cidr, data_offset)` for every network with data. IPv4
    /// networks of an IPv6 DB are reported in dotted form; aliases of the IPv4
    /// subtree (`::ffff:0:0/96`, `2002::/16`) are skipped.
    fn walk(&self, mut emit: impl FnMut(String, usize)) -> Result<(), IrError> {
        let v4_start = self.ipv4_start()?;
        let total = u32::from(self.ip_bits);
        let max_steps = (self.node_count as usize)
            .saturating_mul(4)
            .saturating_add(1024);
        let mut steps = 0usize;
        let mut stack: Vec<(u32, u32, u128)> = vec![(0, 0, 0)];
        while let Some((node, depth, prefix)) = stack.pop() {
            steps += 1;
            if steps > max_steps {
                return Err(geo_err(
                    "search tree walk exceeded node budget (malformed DB?)",
                ));
            }
            if self.ip_bits == 128 && Some(node) == v4_start && !(depth == 96 && prefix == 0) {
                continue;
            }
            let (left, right) = self.node(node)?;
            for (bit, rec) in [(0u128, left), (1u128, right)] {
                let d = depth + 1;
                let p = prefix | (bit << (total - d));
                if rec < self.node_count {
                    if d < total {
                        stack.push((rec, d, p));
                    }
                } else if rec > self.node_count {
                    let off = (rec - self.node_count) as usize;
                    let Some(data_off) = off.checked_sub(16) else {
                        continue;
                    };
                    emit(self.format_cidr(p, d), data_off);
                }
            }
        }
        Ok(())
    }

    fn format_cidr(&self, prefix: u128, depth: u32) -> String {
        if self.ip_bits == 32 {
            let ip = Ipv4Addr::from((prefix & 0xFFFF_FFFF) as u32);
            return format!("{ip}/{depth}");
        }
        if depth >= 96 && prefix >> 32 == 0 {
            let ip = Ipv4Addr::from((prefix & 0xFFFF_FFFF) as u32);
            return format!("{ip}/{}", depth - 96);
        }
        format!("{}/{depth}", Ipv6Addr::from(prefix))
    }

    fn record(&self, data_off: usize) -> Option<MmVal> {
        mm_decode(self.data, data_off, 0).ok().map(|(v, _)| v)
    }

    fn lookup_country(&self, ip: IpAddr) -> Option<String> {
        let (mut node, bits, total_bits): (u32, u128, u32) = match ip {
            IpAddr::V4(v4) => {
                let start = self.ipv4_start().ok()??;
                (start, u128::from(u32::from(v4)), 32)
            }
            IpAddr::V6(v6) => {
                if self.ip_bits != 128 {
                    return None;
                }
                (0, u128::from(v6), 128)
            }
        };
        for shift in (0..total_bits).rev() {
            if node >= self.node_count {
                break;
            }
            let (left, right) = self.node(node).ok()?;
            let bit = (bits >> shift) & 1;
            node = if bit == 0 { left } else { right };
        }
        if node <= self.node_count {
            return None;
        }
        let data_off = usize::try_from(node.checked_sub(self.node_count)?.checked_sub(16)?).ok()?;
        self.country_code(data_off)
    }

    fn country_code(&self, data_off: usize) -> Option<String> {
        let rec = self.record(data_off)?;
        // `sing-geoip` style databases store the bare code as a string.
        if let Some(s) = rec.as_str() {
            return Some(s.to_ascii_uppercase());
        }
        rec.get("country")
            .and_then(|c| c.get("iso_code"))
            .and_then(MmVal::as_str)
            .map(str::to_ascii_uppercase)
    }

    fn asn(&self, data_off: usize) -> Option<u32> {
        self.record(data_off)?
            .get("autonomous_system_number")
            .and_then(MmVal::as_u64)
            .and_then(|v| u32::try_from(v).ok())
    }
}

fn mm_byte(sec: &[u8], off: usize) -> Result<usize, IrError> {
    sec.get(off)
        .map(|b| usize::from(*b))
        .ok_or_else(|| geo_err("truncated data"))
}

fn mm_slice(sec: &[u8], off: usize, len: usize) -> Result<&[u8], IrError> {
    let end = off
        .checked_add(len)
        .ok_or_else(|| geo_err("data length overflow"))?;
    sec.get(off..end).ok_or_else(|| geo_err("truncated data"))
}

/// Decodes one MaxMind DB data value at `off`; returns it and the offset after it.
fn mm_decode(sec: &[u8], off: usize, depth: u8) -> Result<(MmVal, usize), IrError> {
    if depth > MAX_DECODE_DEPTH {
        return Err(geo_err("data nesting too deep"));
    }
    let ctrl = mm_byte(sec, off)?;
    let mut pos = off + 1;
    let mut kind = ctrl >> 5;

    if kind == 1 {
        let ss = (ctrl >> 3) & 3;
        let vvv = ctrl & 7;
        let (target, next) = match ss {
            0 => ((vvv << 8) | mm_byte(sec, pos)?, pos + 1),
            1 => (
                ((vvv << 16) | be_uint(mm_slice(sec, pos, 2)?) as usize) + 2048,
                pos + 2,
            ),
            2 => (
                ((vvv << 24) | be_uint(mm_slice(sec, pos, 3)?) as usize) + 526_336,
                pos + 3,
            ),
            _ => (be_uint(mm_slice(sec, pos, 4)?) as usize, pos + 4),
        };
        let (val, _) = mm_decode(sec, target, depth + 1)?;
        return Ok((val, next));
    }

    if kind == 0 {
        kind = 7 + mm_byte(sec, pos)?;
        pos += 1;
    }
    let mut size = ctrl & 0x1F;
    if size == 29 {
        size = 29 + mm_byte(sec, pos)?;
        pos += 1;
    } else if size == 30 {
        size = 285 + be_uint(mm_slice(sec, pos, 2)?) as usize;
        pos += 2;
    } else if size == 31 {
        size = 65_821 + be_uint(mm_slice(sec, pos, 3)?) as usize;
        pos += 3;
    }

    match kind {
        2 => {
            let s = String::from_utf8_lossy(mm_slice(sec, pos, size)?).into_owned();
            Ok((MmVal::Str(s), pos + size))
        }
        5 | 6 | 9 | 10 => {
            let bytes = mm_slice(sec, pos, size)?;
            let tail = bytes.get(bytes.len().saturating_sub(8)..).unwrap_or(bytes);
            Ok((MmVal::Uint(be_uint(tail)), pos + size))
        }
        3 => Ok((MmVal::Other, pos + 8)),
        15 => Ok((MmVal::Other, pos + 4)),
        4 | 8 => {
            mm_slice(sec, pos, size)?;
            Ok((MmVal::Other, pos + size))
        }
        7 => {
            let mut pairs = Vec::with_capacity(size.min(64));
            for _ in 0..size {
                let (k, next) = mm_decode(sec, pos, depth + 1)?;
                let (v, next) = mm_decode(sec, next, depth + 1)?;
                pos = next;
                if let MmVal::Str(k) = k {
                    pairs.push((k, v));
                }
            }
            Ok((MmVal::Map(pairs), pos))
        }
        11 => {
            for _ in 0..size {
                let (_, next) = mm_decode(sec, pos, depth + 1)?;
                pos = next;
            }
            Ok((MmVal::Other, pos))
        }
        14 => Ok((MmVal::Other, pos)),
        _ => Ok((MmVal::Other, pos)),
    }
}
