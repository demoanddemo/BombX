//! User-supplied GEO databases (OPEN_QUESTIONS Q1 (a), M4.6 T2).
//!
//! Orchestration only: URLs live in SQLite settings, files are downloaded with
//! `sub_fetch`, validated and parsed by `aether_ir::geo`, written into the
//! control-plane-private `<data_dir>/geo/` (the tunnel never reads them), and
//! the codes referenced by rules are expanded into `CompileOptions` at compile
//! time. Nothing is bundled and nothing is downloaded unless the user asks.

use std::collections::{HashMap, HashSet};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use aether_ir::geo::{self, GeoKind, GeoSiteDomain};
use aether_rules::{GeoSiteEntry, SourceRule};
use aether_storage::Storage;

use crate::{AetherError, ErrorCode, GeoDataSources, GeoDataStatus, GeoFileStatus};

const KINDS: [GeoKind; 3] = [GeoKind::GeoIp, GeoKind::GeoSite, GeoKind::Asn];

const fn kind_key(kind: GeoKind) -> &'static str {
    match kind {
        GeoKind::GeoIp => "geoip",
        GeoKind::GeoSite => "geosite",
        GeoKind::Asn => "asn",
    }
}

const fn file_name(kind: GeoKind) -> &'static str {
    match kind {
        GeoKind::GeoIp => "geoip.db",
        GeoKind::GeoSite => "geosite.dat",
        GeoKind::Asn => "asn.mmdb",
    }
}

fn file_path(dir: &Path, kind: GeoKind) -> PathBuf {
    dir.join(file_name(kind))
}

fn storage_err(e: impl std::fmt::Display) -> AetherError {
    AetherError::new(ErrorCode::StorageError, e.to_string(), true)
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}

/// Per-code expansions already extracted from the current files. An empty
/// vector records "looked up, not present" so files are not rescanned.
#[derive(Debug, Default)]
pub struct GeoCache {
    geoip: HashMap<String, Vec<String>>,
    geosite: HashMap<String, Vec<GeoSiteEntry>>,
    asn: HashMap<u32, Vec<String>>,
}

impl GeoCache {
    pub fn clear(&mut self) {
        *self = Self::default();
    }
}

/// Expansion tables handed to the compiler.
#[derive(Debug, Default)]
pub struct GeoExpansions {
    pub geoip: HashMap<String, Vec<String>>,
    pub geosite: HashMap<String, Vec<GeoSiteEntry>>,
    pub asn: HashMap<u32, Vec<String>>,
}

pub fn get_sources(store: Option<&Storage>) -> Result<GeoDataSources, AetherError> {
    let Some(store) = store else {
        return Ok(GeoDataSources::default());
    };
    let read = |kind: GeoKind| -> Result<String, AetherError> {
        Ok(store
            .get_setting(&format!("geo_url_{}", kind_key(kind)))
            .map_err(storage_err)?
            .unwrap_or_default())
    };
    Ok(GeoDataSources {
        geoip_url: read(GeoKind::GeoIp)?,
        geosite_url: read(GeoKind::GeoSite)?,
        asn_url: read(GeoKind::Asn)?,
    })
}

fn url_for(sources: &GeoDataSources, kind: GeoKind) -> &str {
    match kind {
        GeoKind::GeoIp => &sources.geoip_url,
        GeoKind::GeoSite => &sources.geosite_url,
        GeoKind::Asn => &sources.asn_url,
    }
}

pub fn set_sources(store: Option<&Storage>, sources: &GeoDataSources) -> Result<(), AetherError> {
    for kind in KINDS {
        let url = url_for(sources, kind).trim();
        let lower = url.to_ascii_lowercase();
        if !url.is_empty() && !lower.starts_with("https://") && !lower.starts_with("http://") {
            return Err(AetherError::new(
                ErrorCode::InvalidArgument,
                format!("{} URL must start with http:// or https://", kind_key(kind)),
                false,
            ));
        }
    }
    let Some(store) = store else {
        return Ok(());
    };
    for kind in KINDS {
        store
            .set_setting(
                &format!("geo_url_{}", kind_key(kind)),
                url_for(sources, kind).trim(),
            )
            .map_err(storage_err)?;
    }
    Ok(())
}

fn file_status(
    store: Option<&Storage>,
    dir: Option<&Path>,
    sources: &GeoDataSources,
    kind: GeoKind,
) -> Result<GeoFileStatus, AetherError> {
    let key = kind_key(kind);
    let setting = |name: &str| -> Result<Option<String>, AetherError> {
        match store {
            Some(s) => s
                .get_setting(&format!("geo_{name}_{key}"))
                .map_err(storage_err),
            None => Ok(None),
        }
    };
    let mut st = GeoFileStatus {
        kind: key.to_string(),
        url: url_for(sources, kind).to_string(),
        updated_at_ms: setting("updated")?
            .and_then(|v| v.parse().ok())
            .unwrap_or(0),
        last_error: setting("error")?.filter(|e| !e.is_empty()),
        ..GeoFileStatus::default()
    };
    if let Some(dir) = dir
        && let Ok(bytes) = std::fs::read(file_path(dir, kind))
    {
        st.present = true;
        st.size_bytes = bytes.len() as u64;
        st.format = geo::inspect(&bytes, kind)
            .map(|f| f.label().to_string())
            .unwrap_or_default();
    }
    Ok(st)
}

pub fn status(store: Option<&Storage>, dir: Option<&Path>) -> Result<GeoDataStatus, AetherError> {
    let sources = get_sources(store)?;
    Ok(GeoDataStatus {
        geoip: file_status(store, dir, &sources, GeoKind::GeoIp)?,
        geosite: file_status(store, dir, &sources, GeoKind::GeoSite)?,
        asn: file_status(store, dir, &sources, GeoKind::Asn)?,
    })
}

fn write_atomic(dir: &Path, kind: GeoKind, bytes: &[u8]) -> Result<(), AetherError> {
    std::fs::create_dir_all(dir).map_err(storage_err)?;
    let dst = file_path(dir, kind);
    let tmp = dir.join(format!("{}.tmp", file_name(kind)));
    let mut f = std::fs::File::create(&tmp).map_err(storage_err)?;
    f.write_all(bytes).map_err(storage_err)?;
    f.sync_all().map_err(storage_err)?;
    std::fs::rename(&tmp, &dst).map_err(storage_err)?;
    Ok(())
}

fn download_one(url: &str, kind: GeoKind, dir: &Path) -> Result<(), String> {
    let bytes = crate::sub_fetch::fetch_url_bytes(url).map_err(|e| e.message)?;
    geo::inspect(&bytes, kind).map_err(|e| e.to_string())?;
    write_atomic(dir, kind, &bytes).map_err(|e| e.message)
}

/// Downloads every configured source; a failure keeps the previous file and is
/// recorded in that file's `last_error`.
pub fn refresh(
    store: Option<&Storage>,
    dir: Option<&Path>,
    cache: &mut GeoCache,
) -> Result<GeoDataStatus, AetherError> {
    let Some(dir) = dir else {
        return Err(AetherError::new(
            ErrorCode::InternalError,
            "GEO data directory unavailable",
            false,
        ));
    };
    let sources = get_sources(store)?;
    for kind in KINDS {
        let url = url_for(&sources, kind).trim();
        if url.is_empty() {
            continue;
        }
        let result = download_one(url, kind, dir);
        if let Some(store) = store {
            let key = kind_key(kind);
            match &result {
                Ok(()) => {
                    store
                        .set_setting(&format!("geo_updated_{key}"), &now_ms().to_string())
                        .map_err(storage_err)?;
                    store
                        .set_setting(&format!("geo_error_{key}"), "")
                        .map_err(storage_err)?;
                }
                Err(msg) => {
                    store
                        .set_setting(&format!("geo_error_{key}"), msg)
                        .map_err(storage_err)?;
                }
            }
        }
    }
    cache.clear();
    status(store, Some(dir))
}

/// Looks up ISO country codes for a batch of `(node_id, ip)` pairs against the
/// locally downloaded `geoip.db` (if present). Reads the file at most once.
#[must_use]
pub fn lookup_ips_countries(
    dir: Option<&Path>,
    targets: &[(String, std::net::IpAddr)],
) -> HashMap<String, String> {
    let mut out = HashMap::new();
    if targets.is_empty() {
        return out;
    }
    let Some(dir) = dir else {
        return out;
    };
    let Ok(bytes) = std::fs::read(file_path(dir, GeoKind::GeoIp)) else {
        return out;
    };
    for (id, ip) in targets {
        if let Some(code) = geo::lookup_geoip(&bytes, *ip)
            && code.len() == 2
            && code.bytes().all(|b| b.is_ascii_alphabetic())
        {
            out.insert(id.clone(), code);
        }
    }
    out
}

fn collect_wanted(
    rules: &[SourceRule],
    rule_sets: &HashMap<String, Vec<SourceRule>>,
    geoip: &mut HashSet<String>,
    geosite: &mut HashSet<String>,
    asn: &mut HashSet<u32>,
) {
    let all = rules.iter().chain(rule_sets.values().flatten());
    for r in all {
        match r {
            SourceRule::GeoIp { code, .. } => {
                geoip.insert(code.trim().to_ascii_uppercase());
            }
            SourceRule::GeoSite { code, .. } => {
                geosite.insert(code.trim().to_ascii_lowercase());
            }
            SourceRule::IpAsn { asn: n, .. } => {
                asn.insert(*n);
            }
            _ => {}
        }
    }
}

fn to_entry(d: GeoSiteDomain) -> GeoSiteEntry {
    match d {
        GeoSiteDomain::Full(v) => GeoSiteEntry::Full(v),
        GeoSiteDomain::Suffix(v) => GeoSiteEntry::Domain(v),
        GeoSiteDomain::Keyword(v) => GeoSiteEntry::Keyword(v),
        GeoSiteDomain::Regex(v) => GeoSiteEntry::Regexp(v),
    }
}

/// Builds the compiler's GEO tables for the codes referenced by `rules` (and
/// by cached rule sets). Missing or malformed files yield no entries, so the
/// compiler reports `GeoDataUnavailable` for those rules instead of failing.
pub fn expansions(
    dir: Option<&Path>,
    cache: &mut GeoCache,
    rules: &[SourceRule],
    rule_sets: &HashMap<String, Vec<SourceRule>>,
) -> GeoExpansions {
    let mut want_ip = HashSet::new();
    let mut want_site = HashSet::new();
    let mut want_asn = HashSet::new();
    collect_wanted(
        rules,
        rule_sets,
        &mut want_ip,
        &mut want_site,
        &mut want_asn,
    );

    if let Some(dir) = dir {
        let miss_ip: HashSet<String> = want_ip
            .iter()
            .filter(|c| !cache.geoip.contains_key(*c))
            .cloned()
            .collect();
        if !miss_ip.is_empty() {
            let found = std::fs::read(file_path(dir, GeoKind::GeoIp))
                .ok()
                .and_then(|b| geo::extract_geoip(&b, &miss_ip).ok())
                .unwrap_or_default();
            for code in miss_ip {
                let v = found.get(&code).cloned().unwrap_or_default();
                cache.geoip.insert(code, v);
            }
        }

        let miss_site: HashSet<String> = want_site
            .iter()
            .filter(|c| !cache.geosite.contains_key(*c))
            .cloned()
            .collect();
        if !miss_site.is_empty() {
            let mut found = std::fs::read(file_path(dir, GeoKind::GeoSite))
                .ok()
                .and_then(|b| geo::extract_geosite(&b, &miss_site).ok())
                .unwrap_or_default();
            for code in miss_site {
                let v = found
                    .remove(&code)
                    .unwrap_or_default()
                    .into_iter()
                    .map(to_entry)
                    .collect();
                cache.geosite.insert(code, v);
            }
        }

        let miss_asn: HashSet<u32> = want_asn
            .iter()
            .filter(|n| !cache.asn.contains_key(*n))
            .copied()
            .collect();
        if !miss_asn.is_empty() {
            let found = std::fs::read(file_path(dir, GeoKind::Asn))
                .ok()
                .and_then(|b| geo::extract_asn(&b, &miss_asn).ok())
                .unwrap_or_default();
            for n in miss_asn {
                let v = found.get(&n).cloned().unwrap_or_default();
                cache.asn.insert(n, v);
            }
        }
    }

    let pick_s = |m: &HashMap<String, Vec<String>>, want: &HashSet<String>| {
        want.iter()
            .filter_map(|k| {
                m.get(k)
                    .filter(|v| !v.is_empty())
                    .map(|v| (k.clone(), v.clone()))
            })
            .collect::<HashMap<_, _>>()
    };
    GeoExpansions {
        geoip: pick_s(&cache.geoip, &want_ip),
        geosite: want_site
            .iter()
            .filter_map(|k| {
                cache
                    .geosite
                    .get(k)
                    .filter(|v| !v.is_empty())
                    .map(|v| (k.clone(), v.clone()))
            })
            .collect(),
        asn: want_asn
            .iter()
            .filter_map(|n| {
                cache
                    .asn
                    .get(n)
                    .filter(|v| !v.is_empty())
                    .map(|v| (*n, v.clone()))
            })
            .collect(),
    }
}
