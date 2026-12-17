//! Node x site statistics with time decay (spec "数据模型与算法", S1).
//!
//! Keys are `(node, site)`; site `"*"` ([`NODE_WIDE`]) holds the node-wide
//! figures. Node and site names are interned to `u32` so one entry costs a
//! few dozen bytes; the table holds at most `limits::SMART_MAX_SITE_ENTRIES`
//! site-level entries and evicts the least recently used.

use std::collections::HashMap;

use serde::{Deserialize, Serialize};

use super::site_key::NODE_WIDE;
use crate::limits;

/// Decay factor for `dt_ms` with the given half-life.
fn decay(dt_ms: u64, half_life_ms: u64) -> f32 {
    if dt_ms == 0 || half_life_ms == 0 {
        return 1.0;
    }
    #[allow(clippy::cast_precision_loss)]
    let x = dt_ms as f64 / half_life_ms as f64;
    #[allow(clippy::cast_possible_truncation)]
    {
        0.5f64.powf(x) as f32
    }
}

/// One node x site record.
#[derive(Debug, Clone, Copy, Default, PartialEq, Serialize, Deserialize)]
pub struct Stat {
    /// Connect time to the proxy server, ms (EWMA) and its variance.
    pub connect_ewma: f32,
    pub connect_var: f32,
    /// Request sent -> remote first byte, ms (EWMA).
    pub ttfb_ewma: f32,
    /// Decayed success / failure counts.
    pub succ: f32,
    pub fail: f32,
    /// Throughput of large flows, KB/s (EWMA); 0 = unknown.
    pub throughput_ewma: f32,
    /// Typical flow size in bytes (EWMA), used to spot download-heavy sites.
    pub flow_bytes_ewma: f32,
    /// Latency samples taken (connect or ttfb).
    pub samples: u32,
    /// Last change of the counts (decay reference) and last read or write.
    /// Seconds since the Unix epoch (u32 keeps an entry small, A8).
    pub(crate) last_update_s: u32,
    pub(crate) last_access_s: u32,
    /// Last latency sample (0 = never); the scheduler's staleness test.
    pub(crate) last_sample_s: u32,
}

#[allow(clippy::cast_possible_truncation)]
fn secs(ms: u64) -> u32 {
    (ms / 1000).min(u64::from(u32::MAX)) as u32
}

impl Stat {
    fn decay_to(&mut self, now_ms: u64, half_life_ms: u64) {
        let now_s = secs(now_ms);
        if now_s > self.last_update_s {
            let f = decay(u64::from(now_s - self.last_update_s) * 1000, half_life_ms);
            self.succ *= f;
            self.fail *= f;
            self.last_update_s = now_s;
        }
    }

    fn ewma(old: f32, new: f32, first: bool) -> f32 {
        if first {
            new
        } else {
            #[allow(clippy::cast_possible_truncation)]
            let a = limits::SMART_EWMA_ALPHA as f32;
            old + a * (new - old)
        }
    }

    fn add_connect(&mut self, ms: f32) {
        let first = self.connect_ewma == 0.0 && self.connect_var == 0.0;
        if first {
            self.connect_ewma = ms;
        } else {
            #[allow(clippy::cast_possible_truncation)]
            let a = limits::SMART_EWMA_ALPHA as f32;
            let diff = ms - self.connect_ewma;
            self.connect_ewma += a * diff;
            self.connect_var = (1.0 - a) * (self.connect_var + a * diff * diff);
        }
    }

    /// Last latency sample in ms since the epoch (0 = never).
    #[must_use]
    pub fn last_sample_ms(&self) -> u64 {
        u64::from(self.last_sample_s) * 1000
    }

    /// Latency estimate L = connect + ttfb, `None` without samples.
    #[must_use]
    pub fn latency_ms(&self) -> Option<f64> {
        (self.samples > 0).then(|| f64::from(self.connect_ewma) + f64::from(self.ttfb_ewma))
    }

    /// Laplace-smoothed success rate (S + 1) / (S + F + 2).
    #[must_use]
    pub fn success_rate(&self) -> f64 {
        (f64::from(self.succ) + 1.0) / (f64::from(self.succ) + f64::from(self.fail) + 2.0)
    }

    /// Rough p95 of the connect time: mean + 1.645 sd.
    #[must_use]
    pub fn connect_p95_ms(&self) -> Option<f64> {
        (self.samples > 0)
            .then(|| f64::from(self.connect_ewma) + 1.645 * f64::from(self.connect_var).sqrt())
    }
}

/// A completed measurement of one connection (S2).
#[derive(Debug, Clone, Copy, Default, PartialEq)]
pub struct Sample {
    pub connect_ms: Option<u32>,
    pub ttfb_ms: Option<u32>,
    pub ok: bool,
    /// Bytes received and how long the transfer took (for throughput).
    pub bytes: u64,
    pub transfer_ms: u32,
}

/// Interned key `(node, site)`.
type Key = (u32, u32);

/// Persisted form ([`StatsTable::encode`]).
#[derive(Serialize, Deserialize)]
struct Persisted {
    version: u32,
    saved_ms: u64,
    nodes: Vec<String>,
    sites: Vec<String>,
    entries: Vec<(u32, u32, Stat)>,
}

const PERSIST_VERSION: u32 = 1;
const MAGIC: &[u8; 4] = b"ASS1";

/// All smart-routing statistics of the tunnel.
#[derive(Debug, Default)]
pub struct StatsTable {
    node_ids: HashMap<String, u32>,
    node_names: Vec<String>,
    site_ids: HashMap<String, u32>,
    site_names: Vec<String>,
    entries: HashMap<Key, Stat>,
    site_level_count: usize,
}

impl StatsTable {
    #[must_use]
    pub fn new() -> Self {
        let mut t = Self::default();
        t.site_id(NODE_WIDE);
        t
    }

    fn node_id(&mut self, node: &str) -> u32 {
        if let Some(&id) = self.node_ids.get(node) {
            return id;
        }
        let id = u32::try_from(self.node_names.len()).unwrap_or(u32::MAX);
        self.node_names.push(node.to_string());
        self.node_ids.insert(node.to_string(), id);
        id
    }

    fn site_id(&mut self, site: &str) -> u32 {
        if let Some(&id) = self.site_ids.get(site) {
            return id;
        }
        let id = u32::try_from(self.site_names.len()).unwrap_or(u32::MAX);
        self.site_names.push(site.to_string());
        self.site_ids.insert(site.to_string(), id);
        id
    }

    fn wide_site() -> u32 {
        0
    }

    /// Site-level entries currently held.
    #[must_use]
    pub fn site_entry_count(&self) -> usize {
        self.site_level_count
    }

    /// Total entries (site-level + node-wide).
    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    fn half_life(site: u32) -> u64 {
        if site == Self::wide_site() {
            limits::SMART_NODE_HALF_LIFE_MS
        } else {
            limits::SMART_SITE_HALF_LIFE_MS
        }
    }

    fn entry(&mut self, node: u32, site: u32, now_ms: u64) -> &mut Stat {
        if !self.entries.contains_key(&(node, site)) {
            if site != Self::wide_site() {
                if self.site_level_count >= limits::SMART_MAX_SITE_ENTRIES {
                    self.evict_lru();
                }
                self.site_level_count += 1;
            }
            self.entries.insert(
                (node, site),
                Stat {
                    last_update_s: secs(now_ms),
                    last_access_s: secs(now_ms),
                    ..Stat::default()
                },
            );
        }
        let hl = Self::half_life(site);
        let e = self.entries.entry((node, site)).or_default();
        e.decay_to(now_ms, hl);
        e.last_access_s = secs(now_ms);
        e
    }

    /// Drops the least recently used 1/16 of the site-level entries.
    fn evict_lru(&mut self) {
        let wide = Self::wide_site();
        let mut ages: Vec<(u32, Key)> = self
            .entries
            .iter()
            .filter(|(k, _)| k.1 != wide)
            .map(|(k, v)| (v.last_access_s, *k))
            .collect();
        let drop_n = (ages.len() / 16).max(1);
        ages.select_nth_unstable_by_key(drop_n.saturating_sub(1), |a| a.0);
        for (_, k) in ages.into_iter().take(drop_n) {
            if self.entries.remove(&k).is_some() {
                self.site_level_count -= 1;
            }
        }
    }

    /// Records a measurement for `(node, site)` and node-wide.
    /// `node_wide_fail` = whether a failure also counts against the node.
    pub fn record(&mut self, node: &str, site: &str, s: Sample, node_wide_fail: bool, now_ms: u64) {
        let n = self.node_id(node);
        let site_i = self.site_id(site);
        let wide = Self::wide_site();
        let targets: &[u32] = if site_i == wide { &[0] } else { &[site_i, 0] };
        for &si in targets {
            let is_wide = si == wide;
            let e = self.entry(n, si, now_ms);
            if s.ok {
                e.succ += 1.0;
            } else if !is_wide || node_wide_fail || site_i == wide {
                e.fail += 1.0;
            }
            let mut sampled = false;
            if let Some(c) = s.connect_ms {
                #[allow(clippy::cast_precision_loss)]
                e.add_connect(c as f32);
                sampled = true;
            }
            if let Some(t) = s.ttfb_ms {
                #[allow(clippy::cast_precision_loss)]
                {
                    e.ttfb_ewma = Stat::ewma(e.ttfb_ewma, t as f32, e.samples == 0);
                }
                sampled = true;
            }
            if s.ok && s.bytes > 0 {
                #[allow(clippy::cast_precision_loss)]
                {
                    e.flow_bytes_ewma =
                        Stat::ewma(e.flow_bytes_ewma, s.bytes as f32, e.flow_bytes_ewma == 0.0);
                }
                if s.bytes >= limits::SMART_THROUGHPUT_MIN_BYTES && s.transfer_ms > 0 {
                    #[allow(clippy::cast_precision_loss)]
                    let kbps = (s.bytes as f32 / 1024.0) / (s.transfer_ms as f32 / 1000.0);
                    e.throughput_ewma =
                        Stat::ewma(e.throughput_ewma, kbps, e.throughput_ewma == 0.0);
                }
            }
            if sampled {
                e.samples = e.samples.saturating_add(1);
                e.last_sample_s = secs(now_ms);
            }
        }
    }

    /// Adds the size and throughput of a finished flow to `(node, site)` and
    /// node-wide, without counting another success.
    pub fn record_transfer(
        &mut self,
        node: &str,
        site: &str,
        bytes: u64,
        transfer_ms: u32,
        now_ms: u64,
    ) {
        if bytes == 0 {
            return;
        }
        let n = self.node_id(node);
        let site_i = self.site_id(site);
        let wide = Self::wide_site();
        let targets: &[u32] = if site_i == wide { &[0] } else { &[site_i, 0] };
        for &si in targets {
            let e = self.entry(n, si, now_ms);
            #[allow(clippy::cast_precision_loss)]
            {
                e.flow_bytes_ewma =
                    Stat::ewma(e.flow_bytes_ewma, bytes as f32, e.flow_bytes_ewma == 0.0);
            }
            if bytes >= limits::SMART_THROUGHPUT_MIN_BYTES && transfer_ms > 0 {
                #[allow(clippy::cast_precision_loss)]
                let kbps = (bytes as f32 / 1024.0) / (transfer_ms as f32 / 1000.0);
                e.throughput_ewma = Stat::ewma(e.throughput_ewma, kbps, e.throughput_ewma == 0.0);
            }
        }
    }

    /// Reads `(node, site)` decayed to `now_ms`; site `"*"` = node-wide.
    #[must_use]
    pub fn get(&self, node: &str, site: &str, now_ms: u64) -> Option<Stat> {
        let n = *self.node_ids.get(node)?;
        let s = *self.site_ids.get(site)?;
        let mut e = *self.entries.get(&(n, s))?;
        e.decay_to(now_ms, Self::half_life(s));
        Some(e)
    }

    /// Marks `(node, site)` as used now (for LRU) without changing it.
    pub fn touch(&mut self, node: &str, site: &str, now_ms: u64) {
        if let (Some(&n), Some(&s)) = (self.node_ids.get(node), self.site_ids.get(site))
            && let Some(e) = self.entries.get_mut(&(n, s))
        {
            e.last_access_s = secs(now_ms);
        }
    }

    /// Typical flow size of a site over all nodes (bytes), `None` if unknown.
    #[must_use]
    pub fn site_flow_bytes(&self, site: &str) -> Option<f64> {
        let s = *self.site_ids.get(site)?;
        let mut sum = 0.0;
        let mut n = 0.0;
        for ((_, si), e) in &self.entries {
            if *si == s && e.flow_bytes_ewma > 0.0 {
                sum += f64::from(e.flow_bytes_ewma);
                n += 1.0;
            }
        }
        (n > 0.0).then(|| sum / n)
    }

    /// After a network change: latency from the old network is no longer
    /// trusted. Keeps success history (site preferences) but cuts the
    /// latency sample weight so new samples dominate, and ages the samples
    /// so the scheduler treats them as stale.
    pub fn demote_latency(&mut self, now_ms: u64) {
        for e in self.entries.values_mut() {
            e.samples = e.samples.min(1);
            e.connect_var = e.connect_var.max(e.connect_ewma * e.connect_ewma);
            e.last_access_s = e.last_access_s.min(secs(now_ms));
        }
    }

    /// Serialises the table: magic, blake3 checksum (4 bytes), postcard body.
    #[must_use]
    pub fn encode(&self, now_ms: u64) -> Vec<u8> {
        let p = Persisted {
            version: PERSIST_VERSION,
            saved_ms: now_ms,
            nodes: self.node_names.clone(),
            sites: self.site_names.clone(),
            entries: self
                .entries
                .iter()
                .map(|((n, s), e)| (*n, *s, *e))
                .collect(),
        };
        let body = postcard::to_allocvec(&p).unwrap_or_default();
        let sum = blake3::hash(&body);
        let mut out = Vec::with_capacity(body.len() + 8);
        out.extend_from_slice(MAGIC);
        out.extend_from_slice(&sum.as_bytes()[..4]);
        out.extend_from_slice(&body);
        out
    }

    /// Parses [`encode`](Self::encode) output. Anything unreadable gives an
    /// empty table (stats are a cache). Counts decay by the time passed
    /// since saving the first time they are read.
    #[must_use]
    pub fn decode(bytes: &[u8]) -> Self {
        // `new()`, not `default()`: it interns the node-wide site as id 0.
        #[allow(clippy::unwrap_or_default)]
        Self::try_decode(bytes).unwrap_or_else(Self::new)
    }

    fn try_decode(bytes: &[u8]) -> Option<Self> {
        if bytes.len() < 8 || &bytes[..4] != MAGIC {
            return None;
        }
        let body = &bytes[8..];
        if blake3::hash(body).as_bytes()[..4] != bytes[4..8] {
            return None;
        }
        let p: Persisted = postcard::from_bytes(body).ok()?;
        if p.version != PERSIST_VERSION || p.sites.first().map(String::as_str) != Some(NODE_WIDE) {
            return None;
        }
        let mut t = Self::default();
        for name in p.nodes {
            t.node_id(&name);
        }
        for name in p.sites {
            t.site_id(&name);
        }
        let n_nodes = t.node_names.len();
        let n_sites = t.site_names.len();
        for (n, s, e) in p.entries {
            if (n as usize) < n_nodes && (s as usize) < n_sites {
                if s != Self::wide_site() {
                    if t.site_level_count >= limits::SMART_MAX_SITE_ENTRIES {
                        continue;
                    }
                    t.site_level_count += 1;
                }
                t.entries.insert((n, s), e);
            }
        }
        Some(t)
    }

    /// Rough heap use in bytes (for the A8 budget).
    #[must_use]
    pub fn approx_heap_bytes(&self) -> usize {
        let entry = std::mem::size_of::<(Key, Stat)>() + 8; // + hashbrown control/overhead
        let names = |v: &Vec<String>| -> usize {
            v.iter()
                .map(|s| s.capacity() * 2 + std::mem::size_of::<String>() * 2 + 12)
                .sum()
        };
        // Hash tables keep up to 1/8 slack.
        self.entries.capacity() * entry + names(&self.node_names) + names(&self.site_names)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::float_cmp)]
mod tests {
    use super::*;

    fn ok(c: u32, t: u32) -> Sample {
        Sample {
            connect_ms: Some(c),
            ttfb_ms: Some(t),
            ok: true,
            ..Sample::default()
        }
    }

    #[test]
    fn ewma_and_node_wide() {
        let mut t = StatsTable::new();
        t.record("a", "x.com", ok(100, 100), false, 0);
        t.record("a", "x.com", ok(200, 100), false, 0);
        let s = t.get("a", "x.com", 0).unwrap();
        assert!((s.connect_ewma - 120.0).abs() < 0.01);
        assert_eq!(s.samples, 2);
        assert_eq!(t.get("a", "*", 0).unwrap().samples, 2);
    }

    #[test]
    fn half_life_decay() {
        let mut t = StatsTable::new();
        t.record("a", "x.com", ok(1, 1), false, 0);
        let s = t
            .get("a", "x.com", limits::SMART_SITE_HALF_LIFE_MS)
            .unwrap();
        assert!((s.succ - 0.5).abs() < 1e-4);
        let w = t.get("a", "*", limits::SMART_NODE_HALF_LIFE_MS).unwrap();
        assert!((w.succ - 0.5).abs() < 1e-4);
    }

    #[test]
    fn site_failure_does_not_hit_node_unless_told() {
        let mut t = StatsTable::new();
        let f = Sample::default();
        t.record("a", "x.com", f, false, 0);
        assert_eq!(t.get("a", "*", 0).unwrap().fail, 0.0);
        t.record("a", "y.com", f, true, 0);
        assert_eq!(t.get("a", "*", 0).unwrap().fail, 1.0);
        assert_eq!(t.get("a", "x.com", 0).unwrap().fail, 1.0);
    }

    #[test]
    fn cap_evicts_lru() {
        let mut t = StatsTable::new();
        for i in 0..(limits::SMART_MAX_SITE_ENTRIES + 10) {
            t.record("a", &format!("s{i}.com"), ok(1, 1), false, i as u64);
        }
        assert!(t.site_entry_count() <= limits::SMART_MAX_SITE_ENTRIES);
        assert!(t.get("a", "s0.com", 0).is_none());
        assert!(
            t.get(
                "a",
                &format!("s{}.com", limits::SMART_MAX_SITE_ENTRIES + 9),
                0
            )
            .is_some()
        );
    }

    #[test]
    fn persist_roundtrip_and_decay_on_reload() {
        let mut t = StatsTable::new();
        t.record("a", "x.com", ok(50, 70), false, 1_000);
        let bytes = t.encode(1_000);
        let r = StatsTable::decode(&bytes);
        let s = r
            .get("a", "x.com", 1_000 + limits::SMART_SITE_HALF_LIFE_MS)
            .unwrap();
        assert!((s.succ - 0.5).abs() < 1e-4);
        assert!((s.connect_ewma - 50.0).abs() < 0.01);
        let mut bad = bytes.clone();
        let last = bad.len() - 1;
        bad[last] ^= 0xff;
        assert!(StatsTable::decode(&bad).is_empty());
        assert!(StatsTable::decode(b"junk").get("a", "x.com", 0).is_none());
    }

    #[test]
    fn throughput_only_for_large_flows() {
        let mut t = StatsTable::new();
        let mut s = ok(10, 10);
        s.bytes = 1000;
        s.transfer_ms = 10;
        t.record("a", "x.com", s, false, 0);
        assert_eq!(t.get("a", "x.com", 0).unwrap().throughput_ewma, 0.0);
        s.bytes = 1024 * 1024;
        s.transfer_ms = 1000;
        t.record("a", "x.com", s, false, 0);
        assert!((t.get("a", "x.com", 0).unwrap().throughput_ewma - 1024.0).abs() < 1.0);
    }
}
