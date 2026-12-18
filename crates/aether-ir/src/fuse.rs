//! Fuse device-mesh naming, rule target normalization, and `*.fuse` domain
//! helpers (M4.16 T1, ADR-0027, Q47).
//!
//! - Rule target: `FUSE:<device>` (Surge `DEVICE:<device>` is accepted as an
//!   alias on import and normalized to `FUSE:<device>`).
//! - Internal domain suffix: `<device>.fuse` (Surge `.sgponte` is intentionally
//!   NOT accepted because the two mesh protocols do not interoperate).

/// Canonical prefix for Fuse rule targets (`FUSE:<device>`).
pub const FUSE_TARGET_PREFIX: &str = "FUSE:";

/// Surge Ponte alias accepted on import (`DEVICE:<device>` -> `FUSE:<device>`).
pub const SURGE_DEVICE_PREFIX: &str = "DEVICE:";

/// Internal domain suffix for Fuse devices (`<device>.fuse`).
pub const FUSE_DOMAIN_SUFFIX: &str = ".fuse";

/// Maximum byte length of a Fuse device name.
pub const MAX_DEVICE_NAME_LEN: usize = 63;

/// Normalizes a `FUSE:<device>` or Surge `DEVICE:<device>` rule target into
/// canonical `"FUSE:<device>"`. Returns `None` if `raw` does not start with
/// either prefix or if `<device>` is empty / too long.
#[must_use]
pub fn normalize_fuse_target(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    let rest = strip_ascii_prefix(trimmed, FUSE_TARGET_PREFIX)
        .or_else(|| strip_ascii_prefix(trimmed, SURGE_DEVICE_PREFIX))?;
    let device = rest.trim();
    if device.is_empty() || device.len() > MAX_DEVICE_NAME_LEN {
        return None;
    }
    Some(format!("{FUSE_TARGET_PREFIX}{device}"))
}

/// Extracts `<device>` from a canonical `"FUSE:<device>"` target.
#[must_use]
pub fn fuse_device_of_target(target: &str) -> Option<&str> {
    let rest = strip_ascii_prefix(target.trim(), FUSE_TARGET_PREFIX)?;
    let device = rest.trim();
    if device.is_empty() || device.len() > MAX_DEVICE_NAME_LEN {
        return None;
    }
    Some(device)
}

/// Formats a device name as a canonical `"FUSE:<device>"` rule target.
#[must_use]
pub fn format_fuse_target(device: &str) -> String {
    format!("{FUSE_TARGET_PREFIX}{}", device.trim())
}

/// Parses a `<device>.fuse` hostname (case-insensitive, optional trailing dot)
/// and returns the lower-cased `<device>` label.
///
/// Rejects empty labels, multi-label subdomains (`a.b.fuse`), and non-`.fuse`
/// suffixes (including `.sgponte`).
#[must_use]
pub fn parse_fuse_domain(host: &str) -> Option<String> {
    let trimmed = host.trim().trim_end_matches('.').to_ascii_lowercase();
    let label = trimmed.strip_suffix(FUSE_DOMAIN_SUFFIX)?;
    if label.is_empty()
        || label.len() > MAX_DEVICE_NAME_LEN
        || label.contains('.')
        || !label
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return None;
    }
    Some(label.to_string())
}

fn strip_ascii_prefix<'a>(s: &'a str, prefix: &str) -> Option<&'a str> {
    let head = s.get(..prefix.len())?;
    if head.eq_ignore_ascii_case(prefix) {
        s.get(prefix.len()..)
    } else {
        None
    }
}
