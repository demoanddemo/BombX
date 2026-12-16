//! Test-only builders for tiny MaxMind DB and v2fly `.dat` files (M4.6 T2).
//! Shared by `aether-ir/tests/geo.rs` and `aether-facade/tests/m46_geo_rules.rs`.
#![allow(
    dead_code,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing
)]

use std::net::IpAddr;

const MARKER: &[u8] = b"\xAB\xCD\xEFMaxMind.com";

#[derive(Clone, Copy)]
enum Rec {
    Empty,
    Node(usize),
    Data(usize),
}

pub struct MmdbBuilder {
    nodes: Vec<[Rec; 2]>,
    data: Vec<u8>,
    ip_version: u16,
    record_size: u16,
}

fn enc_str(out: &mut Vec<u8>, s: &str) {
    assert!(s.len() < 29);
    out.push((2 << 5) | s.len() as u8);
    out.extend_from_slice(s.as_bytes());
}

fn enc_map(out: &mut Vec<u8>, pairs: usize) {
    out.push((7 << 5) | pairs as u8);
}

fn enc_u16(out: &mut Vec<u8>, v: u16) {
    out.push((5 << 5) | 2);
    out.extend_from_slice(&v.to_be_bytes());
}

fn enc_u32(out: &mut Vec<u8>, v: u32) {
    out.push((6 << 5) | 4);
    out.extend_from_slice(&v.to_be_bytes());
}

impl MmdbBuilder {
    pub fn new(ip_version: u16, record_size: u16) -> Self {
        Self {
            nodes: vec![[Rec::Empty, Rec::Empty]],
            data: Vec::new(),
            ip_version,
            record_size,
        }
    }

    fn bits(&self) -> u32 {
        if self.ip_version == 4 { 32 } else { 128 }
    }

    /// `{"country": {"iso_code": iso}}`
    pub fn add_country(&mut self, iso: &str) -> usize {
        let off = self.data.len();
        enc_map(&mut self.data, 1);
        enc_str(&mut self.data, "country");
        enc_map(&mut self.data, 1);
        enc_str(&mut self.data, "iso_code");
        enc_str(&mut self.data, iso);
        off
    }

    /// `{"autonomous_system_number": asn, "autonomous_system_organization": org}`
    pub fn add_asn(&mut self, asn: u32) -> usize {
        let off = self.data.len();
        enc_map(&mut self.data, 2);
        enc_str(&mut self.data, "autonomous_system_number");
        enc_u32(&mut self.data, asn);
        enc_str(&mut self.data, "autonomous_system_org");
        enc_str(&mut self.data, "Example");
        off
    }

    /// `sing-geoip` style: the record is the bare code string.
    pub fn add_bare_string(&mut self, code: &str) -> usize {
        let off = self.data.len();
        enc_str(&mut self.data, code);
        off
    }

    fn path(&self, net: &str) -> (u128, u32) {
        let (ip, len) = net.split_once('/').unwrap();
        let len: u32 = len.parse().unwrap();
        match ip.parse::<IpAddr>().unwrap() {
            IpAddr::V4(v4) => {
                let v = u128::from(u32::from(v4));
                if self.ip_version == 4 {
                    (v << 96, len)
                } else {
                    (v, len + 96)
                }
            }
            IpAddr::V6(v6) => {
                assert_eq!(self.ip_version, 6);
                (u128::from(v6), len)
            }
        }
    }

    fn bit_at(prefix: u128, i: u32) -> usize {
        // Bit i counted from the most significant bit (prefixes are MSB-aligned).
        ((prefix >> (127 - i)) & 1) as usize
    }

    fn descend(&mut self, prefix: u128, len: u32) -> (usize, usize) {
        let mut node = 0usize;
        for i in 0..len - 1 {
            let bit = Self::bit_at(prefix, i);
            node = match self.nodes[node][bit] {
                Rec::Node(n) => n,
                _ => {
                    self.nodes.push([Rec::Empty, Rec::Empty]);
                    let n = self.nodes.len() - 1;
                    self.nodes[node][bit] = Rec::Node(n);
                    n
                }
            };
        }
        (node, Self::bit_at(prefix, len - 1))
    }

    pub fn insert(&mut self, net: &str, data_off: usize) {
        let (prefix, len) = self.path(net);
        let (node, bit) = self.descend(prefix, len);
        self.nodes[node][bit] = Rec::Data(data_off);
    }

    /// Points `net` (e.g. `::ffff:0:0/96`) at the IPv4 subtree like real DBs do.
    pub fn alias_ipv4(&mut self, net: &str) {
        let mut v4 = 0usize;
        for _ in 0..96 {
            v4 = match self.nodes[v4][0] {
                Rec::Node(n) => n,
                _ => panic!("insert an IPv4 network first"),
            };
        }
        let (prefix, len) = self.path(net);
        let (node, bit) = self.descend(prefix, len);
        self.nodes[node][bit] = Rec::Node(v4);
    }

    pub fn build(&self) -> Vec<u8> {
        let _ = self.bits();
        let n = self.nodes.len();
        let val = |r: Rec| -> u32 {
            match r {
                Rec::Empty => n as u32,
                Rec::Node(i) => i as u32,
                Rec::Data(off) => (n + 16 + off) as u32,
            }
        };
        let mut out = Vec::new();
        for [l, r] in &self.nodes {
            let (l, r) = (val(*l), val(*r));
            match self.record_size {
                24 => {
                    out.extend_from_slice(&l.to_be_bytes()[1..]);
                    out.extend_from_slice(&r.to_be_bytes()[1..]);
                }
                28 => {
                    out.extend_from_slice(&l.to_be_bytes()[1..]);
                    out.push((((l >> 24) & 0x0F) << 4) as u8 | ((r >> 24) & 0x0F) as u8);
                    out.extend_from_slice(&r.to_be_bytes()[1..]);
                }
                _ => {
                    out.extend_from_slice(&l.to_be_bytes());
                    out.extend_from_slice(&r.to_be_bytes());
                }
            }
        }
        out.extend_from_slice(&[0u8; 16]);
        out.extend_from_slice(&self.data);
        out.extend_from_slice(MARKER);
        enc_map(&mut out, 3);
        enc_str(&mut out, "node_count");
        enc_u32(&mut out, n as u32);
        enc_str(&mut out, "record_size");
        enc_u16(&mut out, self.record_size);
        enc_str(&mut out, "ip_version");
        enc_u16(&mut out, self.ip_version);
        out
    }
}

// --- protobuf (v2fly .dat) ---------------------------------------------------

fn varint(mut v: u64, out: &mut Vec<u8>) {
    loop {
        let b = (v & 0x7F) as u8;
        v >>= 7;
        if v == 0 {
            out.push(b);
            return;
        }
        out.push(b | 0x80);
    }
}

fn pb_bytes(field: u32, bytes: &[u8], out: &mut Vec<u8>) {
    varint(u64::from(field << 3 | 2), out);
    varint(bytes.len() as u64, out);
    out.extend_from_slice(bytes);
}

fn pb_varint(field: u32, v: u64, out: &mut Vec<u8>) {
    varint(u64::from(field << 3), out);
    varint(v, out);
}

/// `geoip.dat` with `(code, [cidr])` entries.
pub fn geoip_dat(entries: &[(&str, &[&str])]) -> Vec<u8> {
    let mut out = Vec::new();
    for (code, cidrs) in entries {
        let mut geo = Vec::new();
        pb_bytes(1, code.as_bytes(), &mut geo);
        for c in *cidrs {
            let (ip, len) = c.split_once('/').unwrap();
            let ip_bytes = match ip.parse::<IpAddr>().unwrap() {
                IpAddr::V4(v) => v.octets().to_vec(),
                IpAddr::V6(v) => v.octets().to_vec(),
            };
            let mut cidr = Vec::new();
            pb_bytes(1, &ip_bytes, &mut cidr);
            pb_varint(2, len.parse().unwrap(), &mut cidr);
            pb_bytes(2, &cidr, &mut geo);
        }
        pb_bytes(1, &geo, &mut out);
    }
    out
}

/// One `geosite.dat` domain: (type, value, attributes).
pub type SiteDomain<'a> = (u64, &'a str, &'a [&'a str]);

/// Domain type in `geosite.dat`: 0 keyword, 1 regex, 2 suffix, 3 full.
pub fn geosite_dat(entries: &[(&str, &[SiteDomain<'_>])]) -> Vec<u8> {
    let mut out = Vec::new();
    for (code, domains) in entries {
        let mut site = Vec::new();
        pb_bytes(1, code.as_bytes(), &mut site);
        for (kind, value, attrs) in *domains {
            let mut d = Vec::new();
            pb_varint(1, *kind, &mut d);
            pb_bytes(2, value.as_bytes(), &mut d);
            for a in *attrs {
                let mut attr = Vec::new();
                pb_bytes(1, a.as_bytes(), &mut attr);
                pb_varint(2, 1, &mut attr);
                pb_bytes(3, &attr, &mut d);
            }
            pb_bytes(2, &d, &mut site);
        }
        pb_bytes(1, &site, &mut out);
    }
    out
}
