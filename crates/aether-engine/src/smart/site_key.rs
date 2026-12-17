//! Site keys: which "site" a connection belongs to for per-site memory.
//!
//! `Etld1` uses a small built-in list of multi-label public suffixes (ADR-0017
//! §4); unknown suffixes fall back to the last two labels. Built-in site
//! groups fold the many domains of one service into one key (Q17).

/// Granularity of the site key.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum SiteScope {
    /// Registrable domain (`api.github.com` -> `github.com`).
    #[default]
    Etld1,
    /// Full host name.
    Host,
    /// No per-site memory: everything uses node-wide figures.
    None,
}

/// Key used for node-wide figures and for `SiteScope::None`.
pub const NODE_WIDE: &str = "*";

/// Multi-label public suffixes. Kept short on purpose (no full PSL in the
/// tunnel); covers the suffixes that matter for routing decisions.
const MULTI_SUFFIXES: &[&str] = &[
    // Generic hosting suffixes where every subdomain is a different site.
    "github.io",
    "githubusercontent.com",
    "gitlab.io",
    "pages.dev",
    "workers.dev",
    "vercel.app",
    "netlify.app",
    "herokuapp.com",
    "appspot.com",
    "web.app",
    "firebaseapp.com",
    "azurewebsites.net",
    "cloudfront.net",
    "blogspot.com",
    "s3.amazonaws.com",
    "fly.dev",
    "onrender.com",
    "repl.co",
    "glitch.me",
    // Country second levels.
    "com.cn",
    "net.cn",
    "org.cn",
    "gov.cn",
    "edu.cn",
    "ac.cn",
    "com.hk",
    "net.hk",
    "org.hk",
    "edu.hk",
    "gov.hk",
    "idv.hk",
    "com.tw",
    "net.tw",
    "org.tw",
    "edu.tw",
    "gov.tw",
    "idv.tw",
    "com.sg",
    "net.sg",
    "org.sg",
    "edu.sg",
    "gov.sg",
    "co.jp",
    "ne.jp",
    "or.jp",
    "ac.jp",
    "go.jp",
    "ad.jp",
    "ed.jp",
    "gr.jp",
    "lg.jp",
    "co.kr",
    "ne.kr",
    "or.kr",
    "ac.kr",
    "go.kr",
    "re.kr",
    "co.uk",
    "org.uk",
    "me.uk",
    "ac.uk",
    "gov.uk",
    "ltd.uk",
    "plc.uk",
    "net.uk",
    "com.au",
    "net.au",
    "org.au",
    "edu.au",
    "gov.au",
    "id.au",
    "co.nz",
    "net.nz",
    "org.nz",
    "ac.nz",
    "govt.nz",
    "co.in",
    "net.in",
    "org.in",
    "ac.in",
    "gov.in",
    "edu.in",
    "com.br",
    "net.br",
    "org.br",
    "gov.br",
    "edu.br",
    "com.mx",
    "org.mx",
    "gob.mx",
    "edu.mx",
    "com.ar",
    "com.co",
    "com.pe",
    "com.ve",
    "com.uy",
    "com.ec",
    "co.za",
    "org.za",
    "gov.za",
    "ac.za",
    "com.tr",
    "org.tr",
    "gov.tr",
    "edu.tr",
    "com.ru",
    "org.ru",
    "net.ru",
    "com.ua",
    "org.ua",
    "net.ua",
    "co.id",
    "or.id",
    "ac.id",
    "go.id",
    "web.id",
    "com.my",
    "net.my",
    "org.my",
    "gov.my",
    "edu.my",
    "com.ph",
    "net.ph",
    "org.ph",
    "gov.ph",
    "edu.ph",
    "co.th",
    "in.th",
    "ac.th",
    "go.th",
    "or.th",
    "com.vn",
    "net.vn",
    "org.vn",
    "gov.vn",
    "edu.vn",
    "com.pk",
    "com.bd",
    "com.np",
    "com.lk",
    "com.sa",
    "com.eg",
    "com.ng",
    "co.ke",
    "co.il",
    "org.il",
    "ac.il",
    "com.pl",
    "net.pl",
    "org.pl",
    "co.at",
    "or.at",
    "com.es",
    "com.pt",
    "com.gr",
    "co.it",
    "com.mo",
    "net.mo",
    "org.mo",
];

/// Built-in site groups: domain suffix -> service key (provisional, Q17).
const SITE_GROUPS: &[(&str, &str)] = &[
    ("google.com", "google"),
    ("googleapis.com", "google"),
    ("gstatic.com", "google"),
    ("googleusercontent.com", "google"),
    ("ggpht.com", "google"),
    ("gvt1.com", "google"),
    ("youtube.com", "youtube"),
    ("googlevideo.com", "youtube"),
    ("ytimg.com", "youtube"),
    ("youtu.be", "youtube"),
    ("youtubei.googleapis.com", "youtube"),
    ("github.com", "github"),
    ("githubusercontent.com", "github"),
    ("githubassets.com", "github"),
    ("github.io", "github"),
    ("ghcr.io", "github"),
    ("apple.com", "apple"),
    ("icloud.com", "apple"),
    ("mzstatic.com", "apple"),
    ("apple-cloudkit.com", "apple"),
    ("cdn-apple.com", "apple"),
    ("microsoft.com", "microsoft"),
    ("live.com", "microsoft"),
    ("office.com", "microsoft"),
    ("msftconnecttest.com", "microsoft"),
    ("windows.net", "microsoft"),
    ("bing.com", "microsoft"),
    ("netflix.com", "netflix"),
    ("nflxvideo.net", "netflix"),
    ("nflximg.net", "netflix"),
    ("nflxext.com", "netflix"),
    ("nflxso.net", "netflix"),
    ("telegram.org", "telegram"),
    ("t.me", "telegram"),
    ("telegra.ph", "telegram"),
    ("telesco.pe", "telegram"),
    ("openai.com", "openai"),
    ("chatgpt.com", "openai"),
    ("oaistatic.com", "openai"),
    ("oaiusercontent.com", "openai"),
    ("anthropic.com", "anthropic"),
    ("claude.ai", "anthropic"),
    ("claudeusercontent.com", "anthropic"),
    ("twitter.com", "x"),
    ("x.com", "x"),
    ("twimg.com", "x"),
    ("t.co", "x"),
    ("facebook.com", "meta"),
    ("fbcdn.net", "meta"),
    ("instagram.com", "meta"),
    ("cdninstagram.com", "meta"),
    ("whatsapp.net", "meta"),
    ("whatsapp.com", "meta"),
    ("tiktok.com", "tiktok"),
    ("tiktokcdn.com", "tiktok"),
    ("tiktokv.com", "tiktok"),
    ("byteoversea.com", "tiktok"),
    ("spotify.com", "spotify"),
    ("scdn.co", "spotify"),
    ("spotifycdn.com", "spotify"),
    ("disneyplus.com", "disney"),
    ("disney-plus.net", "disney"),
    ("dssott.com", "disney"),
    ("bamgrid.com", "disney"),
    ("amazon.com", "amazon"),
    ("amazonaws.com", "amazon"),
    ("media-amazon.com", "amazon"),
    ("primevideo.com", "amazon"),
    ("discord.com", "discord"),
    ("discord.gg", "discord"),
    ("discordapp.com", "discord"),
    ("discordapp.net", "discord"),
    ("reddit.com", "reddit"),
    ("redd.it", "reddit"),
    ("redditmedia.com", "reddit"),
    ("redditstatic.com", "reddit"),
    ("wikipedia.org", "wikipedia"),
    ("wikimedia.org", "wikipedia"),
    ("steampowered.com", "steam"),
    ("steamcommunity.com", "steam"),
    ("steamstatic.com", "steam"),
    ("twitch.tv", "twitch"),
    ("ttvnw.net", "twitch"),
    ("jtvnw.net", "twitch"),
    ("gemini.google.com", "gemini"),
];

fn ends_with_label(host: &str, suffix: &str) -> bool {
    host == suffix
        || (host.len() > suffix.len()
            && host.ends_with(suffix)
            && host.as_bytes()[host.len() - suffix.len() - 1] == b'.')
}

/// Registrable domain of `host` (lower-case, no trailing dot).
#[must_use]
pub fn etld1(host: &str) -> String {
    let host = host.trim_end_matches('.').to_ascii_lowercase();
    if host.parse::<std::net::IpAddr>().is_ok() {
        return host;
    }
    let labels: Vec<&str> = host.split('.').filter(|l| !l.is_empty()).collect();
    if labels.len() <= 2 {
        return labels.join(".");
    }
    let suffix_labels = MULTI_SUFFIXES
        .iter()
        .filter(|s| ends_with_label(&host, s))
        .map(|s| s.split('.').count())
        .max()
        .unwrap_or(1);
    let keep = (suffix_labels + 1).min(labels.len());
    labels[labels.len() - keep..].join(".")
}

/// The built-in service group of `host`, if any (longest suffix wins).
#[must_use]
pub fn site_group(host: &str) -> Option<&'static str> {
    let host = host.trim_end_matches('.').to_ascii_lowercase();
    SITE_GROUPS
        .iter()
        .filter(|(s, _)| ends_with_label(&host, s))
        .max_by_key(|(s, _)| s.len())
        .map(|(_, g)| *g)
}

/// Site key of a connection. `extra_groups` are user site groups
/// `(domain suffix, group name)`, checked before the built-in ones.
#[must_use]
pub fn site_key(host: Option<&str>, scope: SiteScope, extra_groups: &[(String, String)]) -> String {
    let Some(host) = host.filter(|h| !h.is_empty()) else {
        return NODE_WIDE.to_string();
    };
    match scope {
        SiteScope::None => NODE_WIDE.to_string(),
        SiteScope::Host => host.trim_end_matches('.').to_ascii_lowercase(),
        SiteScope::Etld1 => {
            let lower = host.trim_end_matches('.').to_ascii_lowercase();
            if let Some((_, g)) = extra_groups
                .iter()
                .filter(|(s, _)| ends_with_label(&lower, s))
                .max_by_key(|(s, _)| s.len())
            {
                return format!("@{g}");
            }
            if let Some(g) = site_group(&lower) {
                return format!("@{g}");
            }
            etld1(&lower)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn etld1_basic() {
        assert_eq!(etld1("api.example.com"), "example.com");
        assert_eq!(etld1("a.b.c.example.co.uk"), "example.co.uk");
        assert_eq!(etld1("foo.github.io"), "foo.github.io");
        assert_eq!(etld1("www.baidu.com."), "baidu.com");
        assert_eq!(etld1("localhost"), "localhost");
        assert_eq!(etld1("1.2.3.4"), "1.2.3.4");
        assert_eq!(etld1("x.sina.com.cn"), "sina.com.cn");
    }

    #[test]
    fn groups_and_scopes() {
        assert_eq!(
            site_key(Some("r3---sn.googlevideo.com"), SiteScope::Etld1, &[]),
            "@youtube"
        );
        assert_eq!(
            site_key(Some("api.github.com"), SiteScope::Etld1, &[]),
            "@github"
        );
        assert_eq!(
            site_key(Some("gemini.google.com"), SiteScope::Etld1, &[]),
            "@gemini"
        );
        assert_eq!(
            site_key(Some("news.ycombinator.com"), SiteScope::Etld1, &[]),
            "ycombinator.com"
        );
        assert_eq!(
            site_key(Some("News.YCombinator.com"), SiteScope::Host, &[]),
            "news.ycombinator.com"
        );
        assert_eq!(site_key(Some("a.b"), SiteScope::None, &[]), NODE_WIDE);
        assert_eq!(site_key(None, SiteScope::Etld1, &[]), NODE_WIDE);
        let extra = vec![("corp.example".to_string(), "work".to_string())];
        assert_eq!(
            site_key(Some("git.corp.example"), SiteScope::Etld1, &extra),
            "@work"
        );
    }
}
