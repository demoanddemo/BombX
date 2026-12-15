//! Region tag extraction from node display names (SPEC §5.1).
//!
//! Priority:
//! 1. Regional indicator flag emoji pairs (e.g. `🇯🇵` -> `JP`, `🇺🇸` -> `US`).
//! 2. Keyword table matching Chinese/English region names or word-bounded ISO codes.

const REGIONAL_INDICATOR_START: u32 = 0x1F1E6;
const REGIONAL_INDICATOR_END: u32 = 0x1F1FF;

/// Extracts a 2-letter ISO-3166-1 alpha-2 region tag from a node display name.
#[must_use]
pub fn extract_region_tag(name: &str) -> Option<String> {
    if let Some(flag) = extract_flag_emoji(name) {
        return Some(flag);
    }

    // Check CJK / full English keywords first (case-insensitive for ASCII).
    let lower = name.to_ascii_lowercase();
    for &(code, keywords) in KEYWORD_TABLE {
        for &kw in keywords {
            if kw.is_ascii() {
                if contains_ascii_word(&lower, kw) {
                    return Some(code.to_string());
                }
            } else if name.contains(kw) {
                return Some(code.to_string());
            }
        }
    }

    None
}

fn extract_flag_emoji(s: &str) -> Option<String> {
    let mut prev_letter: Option<char> = None;
    for ch in s.chars() {
        let cp = ch as u32;
        if (REGIONAL_INDICATOR_START..=REGIONAL_INDICATOR_END).contains(&cp) {
            let offset = (cp - REGIONAL_INDICATOR_START) as u8;
            let letter = char::from(b'A' + offset);
            if let Some(first) = prev_letter {
                let mut out = String::with_capacity(2);
                out.push(first);
                out.push(letter);
                return Some(out);
            }
            prev_letter = Some(letter);
        } else {
            prev_letter = None;
        }
    }
    None
}

fn contains_ascii_word(haystack_lower: &str, needle_lower: &str) -> bool {
    let bytes = haystack_lower.as_bytes();
    let nlen = needle_lower.len();
    if nlen == 0 || nlen > bytes.len() {
        return false;
    }

    let mut start = 0usize;
    while let Some(rel) = haystack_lower
        .get(start..)
        .and_then(|s| s.find(needle_lower))
    {
        let pos = start + rel;
        let left_ok = pos == 0 || bytes.get(pos - 1).is_none_or(|b| !b.is_ascii_alphabetic());
        let right_pos = pos + nlen;
        let right_ok = right_pos >= bytes.len()
            || bytes
                .get(right_pos)
                .is_none_or(|b| !b.is_ascii_alphabetic());
        if left_ok && right_ok {
            return true;
        }
        start = pos + 1;
    }
    false
}

const KEYWORD_TABLE: &[(&str, &[&str])] = &[
    ("HK", &["香港", "hong kong", "hongkong", "hk"]),
    (
        "JP",
        &["日本", "东京", "大阪", "tokyo", "osaka", "japan", "jp"],
    ),
    ("SG", &["新加坡", "狮城", "singapore", "sg"]),
    ("TW", &["台湾", "台北", "taiwan", "taipei", "tw"]),
    (
        "US",
        &[
            "美国",
            "洛杉矶",
            "硅谷",
            "西雅图",
            "纽约",
            "united states",
            "america",
            "us",
        ],
    ),
    ("KR", &["韩国", "首尔", "korea", "seoul", "kr"]),
    ("DE", &["德国", "法兰克福", "germany", "frankfurt", "de"]),
    (
        "GB",
        &["英国", "伦敦", "united kingdom", "london", "uk", "gb"],
    ),
    ("FR", &["法国", "巴黎", "france", "paris", "fr"]),
    (
        "NL",
        &["荷兰", "阿姆斯特丹", "netherlands", "amsterdam", "nl"],
    ),
    ("CA", &["加拿大", "多伦多", "温哥华", "canada", "ca"]),
    ("AU", &["澳大利亚", "悉尼", "australia", "sydney", "au"]),
    ("RU", &["俄罗斯", "莫斯科", "russia", "moscow", "ru"]),
    ("IN", &["印度", "孟买", "india", "mumbai"]),
    ("TR", &["土耳其", "伊斯坦布尔", "turkey", "tr"]),
];
