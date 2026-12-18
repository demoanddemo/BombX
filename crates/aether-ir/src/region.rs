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

/// Checked in order, so a longer name comes before a shorter one it contains
/// (印度尼西亚 before 印度, 澳门 before 澳洲 is not an issue). ASCII words match
/// only on letter boundaries (`HK01` and `HK-1` match, `CHKX` does not).
/// Two-letter codes that are common English words (in, it, no, is, at, be,
/// id …) are left out to avoid false matches, and so is `gb`, which a
/// traffic line such as `剩余流量：100GB` would otherwise match.
const KEYWORD_TABLE: &[(&str, &[&str])] = &[
    ("HK", &["香港", "hong kong", "hongkong", "hkg", "hk"]),
    ("MO", &["澳门", "澳門", "macau", "macao", "mo"]),
    (
        "TW",
        &[
            "台湾", "台灣", "台北", "新北", "彰化", "taiwan", "taipei", "twn", "tw",
        ],
    ),
    (
        "JP",
        &[
            "日本", "东京", "東京", "大阪", "埼玉", "tokyo", "osaka", "japan", "jpn", "jp",
        ],
    ),
    ("SG", &["新加坡", "狮城", "獅城", "singapore", "sgp", "sg"]),
    (
        "KR",
        &[
            "韩国", "韓國", "首尔", "首爾", "春川", "korea", "seoul", "kor", "kr",
        ],
    ),
    (
        "US",
        &[
            "美国",
            "美國",
            "洛杉矶",
            "洛杉磯",
            "硅谷",
            "矽谷",
            "圣何塞",
            "西雅图",
            "纽约",
            "紐約",
            "芝加哥",
            "达拉斯",
            "凤凰城",
            "united states",
            "america",
            "los angeles",
            "san jose",
            "silicon valley",
            "seattle",
            "new york",
            "chicago",
            "dallas",
            "usa",
            "us",
        ],
    ),
    (
        "GB",
        &[
            "英国",
            "英國",
            "伦敦",
            "倫敦",
            "united kingdom",
            "britain",
            "london",
            "uk",
        ],
    ),
    (
        "DE",
        &[
            "德国",
            "德國",
            "法兰克福",
            "法蘭克福",
            "germany",
            "frankfurt",
            "deu",
            "de",
        ],
    ),
    ("FR", &["法国", "法國", "巴黎", "france", "paris", "fr"]),
    (
        "NL",
        &[
            "荷兰",
            "荷蘭",
            "阿姆斯特丹",
            "netherlands",
            "amsterdam",
            "nl",
        ],
    ),
    (
        "CA",
        &[
            "加拿大",
            "多伦多",
            "多倫多",
            "温哥华",
            "溫哥華",
            "canada",
            "toronto",
            "vancouver",
            "ca",
        ],
    ),
    (
        "AU",
        &[
            "澳大利亚",
            "澳大利亞",
            "澳洲",
            "悉尼",
            "墨尔本",
            "australia",
            "sydney",
            "melbourne",
            "au",
        ],
    ),
    ("NZ", &["新西兰", "紐西蘭", "new zealand", "nz"]),
    (
        "RU",
        &["俄罗斯", "俄羅斯", "莫斯科", "russia", "moscow", "ru"],
    ),
    (
        "ID",
        &["印度尼西亚", "印尼", "雅加达", "indonesia", "jakarta"],
    ),
    ("IN", &["印度", "孟买", "孟買", "india", "mumbai"]),
    ("TR", &["土耳其", "伊斯坦布尔", "turkey", "istanbul", "tr"]),
    (
        "MY",
        &[
            "马来西亚",
            "馬來西亞",
            "吉隆坡",
            "malaysia",
            "kuala lumpur",
            "my",
        ],
    ),
    ("TH", &["泰国", "泰國", "曼谷", "thailand", "bangkok", "th"]),
    (
        "VN",
        &["越南", "胡志明", "河内", "vietnam", "viet nam", "vn"],
    ),
    (
        "PH",
        &["菲律宾", "菲律賓", "马尼拉", "philippines", "manila", "ph"],
    ),
    ("KH", &["柬埔寨", "金边", "cambodia", "kh"]),
    (
        "AE",
        &[
            "阿联酋",
            "阿聯酋",
            "迪拜",
            "杜拜",
            "dubai",
            "emirates",
            "uae",
            "ae",
        ],
    ),
    ("SA", &["沙特", "saudi"]),
    ("IL", &["以色列", "israel", "il"]),
    ("IT", &["意大利", "義大利", "米兰", "italy", "milan"]),
    ("ES", &["西班牙", "马德里", "spain", "madrid"]),
    ("CH", &["瑞士", "苏黎世", "switzerland", "zurich", "ch"]),
    ("SE", &["瑞典", "斯德哥尔摩", "sweden", "stockholm", "se"]),
    ("FI", &["芬兰", "芬蘭", "finland", "helsinki", "fi"]),
    (
        "IE",
        &["爱尔兰", "愛爾蘭", "都柏林", "ireland", "dublin", "ie"],
    ),
    ("PL", &["波兰", "波蘭", "华沙", "poland", "warsaw", "pl"]),
    ("UA", &["乌克兰", "烏克蘭", "ukraine", "ua"]),
    ("BR", &["巴西", "圣保罗", "brazil", "sao paulo", "br"]),
    ("AR", &["阿根廷", "argentina", "ar"]),
    ("MX", &["墨西哥", "mexico", "mx"]),
    (
        "ZA",
        &["南非", "约翰内斯堡", "south africa", "johannesburg", "za"],
    ),
    ("EG", &["埃及", "egypt", "eg"]),
    ("NG", &["尼日利亚", "nigeria", "ng"]),
    ("KZ", &["哈萨克斯坦", "kazakhstan", "kz"]),
    ("PK", &["巴基斯坦", "pakistan", "pk"]),
    ("CN", &["中国大陆", "中國大陸", "china mainland"]),
];
