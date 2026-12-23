//! LinkLens analyzer core: pure std, offline, never fetches a link.
//! Mirrored 1:1 in JavaScript (`ui/analyzer.js`) for the web build.
//! Shared cases in `tests/cases.tsv` run against both implementations.
//!
//! A low score is NOT proof a link is safe: this only inspects the
//! visible text of the URL. It cannot know where a shortener leads or
//! what a page will do.

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Factor {
    pub code: &'static str,
    pub weight: u32,
    pub detail: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Parts {
    pub scheme: String,
    pub userinfo: String,
    pub subdomain: String,
    pub domain: String,
    pub tld: String,
    pub host: String,
    pub registrable: String,
    pub port: String,
    pub path: String,
    pub query: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Analysis {
    pub url: String,
    pub score: u32,
    pub level: &'static str,
    pub parts: Parts,
    pub factors: Vec<Factor>,
}

pub const FACTOR_CODES: &[&str] = &[
    "punycode",
    "mixed_script",
    "brand_in_subdomain",
    "brand_in_path",
    "brand_in_query",
    "brand_domain_unofficial",
    "brand_in_domain",
    "ip_host",
    "private_ip",
    "shortener",
    "userinfo",
    "userinfo_looks_like_domain",
    "unusual_port",
    "risky_tld",
    "tracking_params",
    "sensitive_params",
    "redirect_param",
    "typosquat",
    "lookalike",
    "many_subdomains",
    "many_hyphens",
    "long_url",
    "http",
    "odd_scheme",
    "bidi_control",
    "percent_encoding",
    "suspicious_words",
    "underscore_host",
    "invalid_host",
];

const BRANDS: &[(&str, &[&str])] = &[
    ("google", &["google.com"]),
    ("youtube", &["youtube.com", "youtu.be"]),
    ("gmail", &["gmail.com"]),
    (
        "microsoft",
        &[
            "microsoft.com",
            "microsoftonline.com",
            "live.com",
            "microsoft365.com",
        ],
    ),
    ("outlook", &["outlook.com"]),
    ("apple", &["apple.com"]),
    ("icloud", &["icloud.com"]),
    (
        "amazon",
        &["amazon.com", "amazon.co.uk", "amazon.de", "amazon.co.jp"],
    ),
    ("paypal", &["paypal.com"]),
    ("facebook", &["facebook.com", "fb.com"]),
    ("instagram", &["instagram.com"]),
    ("whatsapp", &["whatsapp.com", "wa.me"]),
    ("telegram", &["telegram.org", "t.me"]),
    ("twitter", &["twitter.com", "x.com"]),
    ("netflix", &["netflix.com"]),
    ("spotify", &["spotify.com"]),
    ("github", &["github.com"]),
    ("gitlab", &["gitlab.com"]),
    ("linkedin", &["linkedin.com"]),
    ("dropbox", &["dropbox.com"]),
    ("adobe", &["adobe.com"]),
    ("binance", &["binance.com"]),
    ("coinbase", &["coinbase.com"]),
    ("chase", &["chase.com"]),
    ("visa", &["visa.com"]),
    ("mastercard", &["mastercard.com"]),
    ("steam", &["steampowered.com", "steamcommunity.com"]),
    ("discord", &["discord.com", "discord.gg"]),
    ("zoom", &["zoom.us"]),
    ("yahoo", &["yahoo.com"]),
    ("samsung", &["samsung.com"]),
    ("digikala", &["digikala.com"]),
    ("aparat", &["aparat.com"]),
    ("snapp", &["snapp.ir"]),
    ("divar", &["divar.ir"]),
    ("wikipedia", &["wikipedia.org"]),
];

const SHORTENERS: &[&str] = &[
    "bit.ly",
    "tinyurl.com",
    "t.co",
    "goo.gl",
    "ow.ly",
    "is.gd",
    "v.gd",
    "buff.ly",
    "rb.gy",
    "cutt.ly",
    "shorturl.at",
    "rebrand.ly",
    "bl.ink",
    "s.id",
    "x.co",
    "dub.sh",
    "short.io",
    "trib.al",
    "lnkd.in",
    "dlvr.it",
    "ift.tt",
    "qr.ae",
    "soo.gd",
    "clck.ru",
    "u.to",
    "zaya.io",
    "b2n.ir",
    "yun.ir",
    "plink.ir",
];

const RISKY_TLDS: &[&str] = &[
    "zip", "mov", "top", "xyz", "click", "link", "country", "stream", "download", "loan", "men",
    "work", "party", "review", "science", "trade", "webcam", "gq", "cf", "tk", "ml", "ga", "buzz",
    "monster", "quest", "cyou", "sbs", "rest", "fit", "surf", "icu", "bond", "uno", "lol", "mom",
    "bar", "cam", "host", "site", "online", "fun", "vip",
];

const TWO_LEVEL_SUFFIXES: &[&str] = &[
    "co.uk", "org.uk", "ac.uk", "gov.uk", "com.au", "net.au", "org.au", "co.nz", "org.nz",
    "com.br", "com.mx", "co.jp", "co.kr", "co.in", "com.tr", "com.cn", "com.tw", "com.hk",
    "com.sg", "com.ar", "co.za", "com.pl", "com.co", "com.vn", "com.my", "com.ph", "com.pk",
    "com.eg", "com.ng", "co.id", "co.th", "co.il", "com.ua", "com.pe", "com.cl",
];

const TRUSTED_BRAND_TLDS: &[&str] = &[
    "com", "net", "org", "io", "co", "app", "dev", "me", "ir", "us", "uk", "de", "jp",
];

const SENSITIVE_PARAMS: &[&str] = &[
    "password",
    "passwd",
    "pwd",
    "token",
    "access_token",
    "refresh_token",
    "auth",
    "auth_token",
    "session",
    "sessionid",
    "otp",
    "secret",
    "api_key",
    "apikey",
    "api-key",
    "cvv",
    "private_key",
    "client_secret",
];

const TRACKING_PARAMS: &[&str] = &[
    "fbclid",
    "gclid",
    "dclid",
    "msclkid",
    "mc_cid",
    "mc_eid",
    "igshid",
    "_ga",
    "yclid",
    "twclid",
    "li_fat_id",
];

const REDIRECT_PARAMS: &[&str] = &[
    "redirect",
    "redirect_uri",
    "redirect_url",
    "url",
    "next",
    "return",
    "return_url",
    "continue",
    "dest",
    "destination",
    "goto",
    "target",
    "r",
];

const SUSPICIOUS_WORDS: &[&str] = &[
    "login",
    "signin",
    "verify",
    "verification",
    "secure",
    "security",
    "account",
    "accounts",
    "update",
    "confirm",
    "password",
    "wallet",
    "recover",
    "recovery",
    "unlock",
    "suspended",
    "alert",
    "support",
    "official",
    "billing",
    "payment",
    "banking",
    "auth",
    "credential",
    "validate",
    "activation",
    "free",
    "bonus",
    "prize",
    "gift",
];

fn script_of(ch: char) -> Option<&'static str> {
    let c = ch as u32;
    Some(match c {
        0x41..=0x5a | 0x61..=0x7a | 0xc0..=0x24f => "latin",
        0x400..=0x4ff => "cyrillic",
        0x370..=0x3ff => "greek",
        0x600..=0x6ff | 0xfb50..=0xfdff | 0xfe70..=0xfeff => "arabic",
        0x590..=0x5ff => "hebrew",
        0x530..=0x58f => "armenian",
        0x10a0..=0x10ff => "georgian",
        0x4e00..=0x9fff => "han",
        0x3040..=0x30ff => "kana",
        0xac00..=0xd7af => "hangul",
        0x900..=0x97f => "devanagari",
        _ => return None,
    })
}

fn confusable(ch: char) -> Option<char> {
    Some(match ch {
        'а' | 'α' => 'a',
        'е' => 'e',
        'о' | 'ο' => 'o',
        'р' | 'ρ' => 'p',
        'с' => 'c',
        'х' | 'χ' => 'x',
        'у' => 'y',
        'к' | 'κ' => 'k',
        'м' => 'm',
        'н' | 'һ' => 'h',
        'т' | 'τ' => 't',
        'в' => 'b',
        'і' | 'ι' => 'i',
        'ј' => 'j',
        'ѕ' => 's',
        'ԁ' => 'd',
        'ν' => 'v',
        'ω' => 'w',
        '0' => 'o',
        '1' | '|' => 'l',
        '3' => 'e',
        '5' | '$' => 's',
        '7' => 't',
        '8' => 'b',
        '@' => 'a',
        '!' => 'i',
        _ => return None,
    })
}

fn skeleton(s: &str) -> String {
    let mapped: String = s
        .to_lowercase()
        .chars()
        .map(|ch| confusable(ch).unwrap_or(ch))
        .collect();
    mapped
        .replace("rn", "m")
        .replace("vv", "w")
        .replace("cl", "d")
}

fn levenshtein(a: &str, b: &str) -> usize {
    let a: Vec<char> = a.chars().collect();
    let b: Vec<char> = b.chars().collect();
    let (m, n) = (a.len(), b.len());
    if m.abs_diff(n) > 2 {
        return 99;
    }
    let mut prev: Vec<usize> = (0..=n).collect();
    for i in 1..=m {
        let mut cur = vec![i];
        for j in 1..=n {
            cur.push(
                (prev[j] + 1)
                    .min(cur[j - 1] + 1)
                    .min(prev[j - 1] + usize::from(a[i - 1] != b[j - 1])),
            );
        }
        prev = cur;
    }
    prev[n]
}

fn is_ipv4(host: &str) -> bool {
    let parts: Vec<&str> = host.split('.').collect();
    parts.len() == 4
        && parts.iter().all(|p| {
            !p.is_empty()
                && p.len() <= 3
                && p.bytes().all(|b| b.is_ascii_digit())
                && p.parse::<u32>().map(|v| v <= 255).unwrap_or(false)
                && (p == &"0" || !p.starts_with('0') || p.len() == 1)
        })
}

fn is_private_ip(host: &str) -> bool {
    if (host == "::1"
        || host.starts_with("fe80:")
        || host.starts_with("fc")
        || host.starts_with("fd"))
        && host.contains(':')
    {
        return true;
    }
    let p: Vec<u32> = host
        .split('.')
        .map(|x| x.parse::<u32>().unwrap_or(999))
        .collect();
    if p.len() != 4 {
        return false;
    }
    p[0] == 10
        || p[0] == 127
        || (p[0] == 172 && (16..=31).contains(&p[1]))
        || (p[0] == 192 && p[1] == 168)
        || (p[0] == 169 && p[1] == 254)
        || p[0] == 0
}

fn tokens_of(s: &str) -> Vec<String> {
    s.to_lowercase()
        .split(|c: char| !c.is_ascii_alphanumeric())
        .filter(|t| !t.is_empty())
        .map(str::to_string)
        .collect()
}

fn decode_safe(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out: Vec<u8> = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            b'%' => {
                let hex = |b: u8| (b as char).to_digit(16);
                if i + 2 >= bytes.len() {
                    return s.to_string();
                }
                match (hex(bytes[i + 1]), hex(bytes[i + 2])) {
                    (Some(h), Some(l)) => {
                        out.push((h * 16 + l) as u8);
                        i += 3;
                    }
                    _ => return s.to_string(),
                }
            }
            b => {
                out.push(b);
                i += 1;
            }
        }
    }
    String::from_utf8(out).unwrap_or_else(|_| s.to_string())
}

struct Parsed {
    raw: String,
    scheme: String,
    opaque: bool,
    userinfo: String,
    host: String,
    port: String,
    path: String,
    query: String,
}

fn parse_url(raw_input: &str) -> Parsed {
    let raw = raw_input.trim().to_string();
    let mut rest = raw.clone();
    let mut scheme = String::new();

    // Scheme detection mirroring the JS regex ^([A-Za-z][A-Za-z0-9+.-]*):(\/\/)?
    let bytes = rest.as_bytes();
    if !bytes.is_empty() && bytes[0].is_ascii_alphabetic() {
        let mut i = 1;
        while i < bytes.len()
            && (bytes[i].is_ascii_alphanumeric() || matches!(bytes[i], b'+' | b'.' | b'-'))
        {
            i += 1;
        }
        if i < bytes.len() && bytes[i] == b':' {
            let before = rest[..i].to_string();
            let has_slashes = rest[i + 1..].starts_with("//");
            let match_len = if has_slashes { i + 3 } else { i + 1 };
            let after = &rest[match_len..];
            if has_slashes || !after.starts_with(|c: char| c.is_ascii_digit()) {
                let after_is_port = {
                    let digits: usize = after
                        .chars()
                        .take_while(|c| c.is_ascii_digit())
                        .map(char::len_utf8)
                        .sum();
                    digits > 0
                        && (digits == after.len()
                            || matches!(after[digits..].chars().next(), Some('/' | '?' | '#')))
                };
                if !(before.contains('.') && after_is_port) {
                    scheme = before.to_lowercase();
                    rest = rest[match_len..].to_string();
                    if !has_slashes && scheme != "http" && scheme != "https" {
                        return Parsed {
                            raw,
                            scheme,
                            opaque: true,
                            userinfo: String::new(),
                            host: String::new(),
                            port: String::new(),
                            path: rest,
                            query: String::new(),
                        };
                    }
                }
            }
        }
    }

    if let Some(hash) = rest.find('#') {
        rest.truncate(hash);
    }
    let mut query = String::new();
    if let Some(q) = rest.find('?') {
        query = rest[q + 1..].to_string();
        rest.truncate(q);
    }
    let (mut authority, path) = match rest.find('/') {
        Some(slash) => (rest[..slash].to_string(), rest[slash..].to_string()),
        None => (rest.clone(), String::new()),
    };
    let mut userinfo = String::new();
    if let Some(at) = authority.rfind('@') {
        userinfo = authority[..at].to_string();
        authority = authority[at + 1..].to_string();
    }
    let (mut host, mut port) = (authority.clone(), String::new());
    if authority.starts_with('[') {
        if let Some(close) = authority.find(']') {
            host = authority[1..close].to_string();
            if authority[close + 1..].starts_with(':') {
                port = authority[close + 2..].to_string();
            }
        }
    } else if let Some(colon) = authority.rfind(':') {
        let tail = &authority[colon + 1..];
        if tail.bytes().all(|b| b.is_ascii_digit()) {
            host = authority[..colon].to_string();
            port = tail.to_string();
        }
    }
    host = host.to_lowercase();
    if host.ends_with('.') {
        host.pop();
    }
    Parsed {
        raw,
        scheme,
        opaque: false,
        userinfo,
        host,
        port,
        path,
        query,
    }
}

struct HostParts {
    subdomain: String,
    domain: String,
    tld: String,
    registrable: String,
    labels: Vec<String>,
}

fn split_host(host: &str) -> HostParts {
    if host.is_empty() || host.contains(':') || is_ipv4(host) {
        return HostParts {
            subdomain: String::new(),
            domain: host.to_string(),
            tld: String::new(),
            registrable: host.to_string(),
            labels: if host.is_empty() {
                Vec::new()
            } else {
                vec![host.to_string()]
            },
        };
    }
    let labels: Vec<String> = host
        .split('.')
        .filter(|l| !l.is_empty())
        .map(str::to_string)
        .collect();
    if labels.len() == 1 {
        return HostParts {
            subdomain: String::new(),
            domain: labels[0].clone(),
            tld: String::new(),
            registrable: host.to_string(),
            labels,
        };
    }
    let last_two = labels[labels.len() - 2..].join(".");
    let suffix_len = if TWO_LEVEL_SUFFIXES.contains(&last_two.as_str()) && labels.len() >= 3 {
        2
    } else {
        1
    };
    let domain_idx = labels.len() - suffix_len - 1;
    HostParts {
        subdomain: labels[..domain_idx].join("."),
        domain: labels[domain_idx].clone(),
        tld: labels[domain_idx + 1..].join("."),
        registrable: labels[domain_idx..].join("."),
        labels,
    }
}

/// Analyze one URL. Never touches the network.
pub fn analyze_url(raw_input: &str) -> Analysis {
    let p = parse_url(raw_input);
    let mut factors: Vec<Factor> = Vec::new();
    let add = |code: &'static str, weight: u32, detail: &str, factors: &mut Vec<Factor>| {
        factors.push(Factor {
            code,
            weight,
            detail: detail.to_string(),
        });
    };
    let host_parts = split_host(&p.host);
    let is_ip = is_ipv4(&p.host) || p.host.contains(':');
    let trusted_host = BRANDS
        .iter()
        .any(|(_, domains)| domains.contains(&host_parts.registrable.as_str()));

    if p.scheme == "http" {
        add("http", 15, "http", &mut factors);
    } else if !p.scheme.is_empty() && p.scheme != "https" {
        let w = if p.scheme == "javascript" || p.scheme == "data" {
            50
        } else {
            35
        };
        add("odd_scheme", w, &p.scheme.clone(), &mut factors);
    }

    // Control / bidi / zero-width. ZWNJ (U+200C) is normal in Persian: not flagged.
    for ch in p.raw.chars() {
        let c = ch as u32;
        if c < 0x20
            || c == 0x7f
            || (0x202a..=0x202e).contains(&c)
            || (0x2066..=0x2069).contains(&c)
            || matches!(c, 0x200b | 0x200d | 0x2060 | 0xfeff | 0x061c)
        {
            add("bidi_control", 30, &format!("U+{c:04X}"), &mut factors);
            break;
        }
    }

    if !p.opaque {
        if p.host.is_empty() {
            add("invalid_host", 20, "", &mut factors);
        }
        if p.host.contains('_') {
            add("underscore_host", 10, &p.host.clone(), &mut factors);
        }
        if p.host.contains('%') {
            add("percent_encoding", 20, &p.host.clone(), &mut factors);
        }
        for label in &host_parts.labels {
            if label.starts_with("xn--") {
                add("punycode", 25, &label.clone(), &mut factors);
                break;
            }
        }
        for label in &host_parts.labels {
            let mut scripts: Vec<&str> = Vec::new();
            for ch in label.chars() {
                if let Some(s) = script_of(ch) {
                    if !scripts.contains(&s) {
                        scripts.push(s);
                    }
                }
            }
            if scripts.len() >= 2 {
                add("mixed_script", 25, &label.clone(), &mut factors);
                break;
            }
        }

        if is_ip {
            add("ip_host", 25, &p.host.clone(), &mut factors);
            if is_private_ip(&p.host) {
                add("private_ip", 10, &p.host.clone(), &mut factors);
            }
        }
        if SHORTENERS.contains(&host_parts.registrable.as_str()) {
            add(
                "shortener",
                20,
                &host_parts.registrable.clone(),
                &mut factors,
            );
        }
        if !p.userinfo.is_empty() {
            add("userinfo", 25, &p.userinfo.clone(), &mut factors);
            let ui = p.userinfo.to_lowercase();
            let ui_tokens = tokens_of(&ui);
            if ui.contains('.')
                || BRANDS
                    .iter()
                    .any(|(b, _)| ui_tokens.iter().any(|t| t == b) || ui.contains(b))
            {
                add(
                    "userinfo_looks_like_domain",
                    20,
                    &p.userinfo.clone(),
                    &mut factors,
                );
            }
        }
        if !p.port.is_empty() {
            let port_num: u32 = p.port.parse().unwrap_or(0);
            let is_default = (p.scheme == "https" && port_num == 443)
                || (p.scheme == "http" && port_num == 80)
                || (p.scheme.is_empty() && (port_num == 80 || port_num == 443));
            if !is_default {
                add("unusual_port", 15, &p.port.clone(), &mut factors);
            }
        }
        let last_label = host_parts.labels.last().cloned().unwrap_or_default();
        if !is_ip && RISKY_TLDS.contains(&last_label.as_str()) {
            add("risky_tld", 15, &last_label.clone(), &mut factors);
        }

        let sub_labels: Vec<&str> = if host_parts.subdomain.is_empty() {
            Vec::new()
        } else {
            host_parts
                .subdomain
                .split('.')
                .filter(|l| *l != "www")
                .collect()
        };
        if sub_labels.len() >= 3 {
            add(
                "many_subdomains",
                12,
                &host_parts.subdomain.clone(),
                &mut factors,
            );
        } else if sub_labels.len() == 2 {
            add(
                "many_subdomains",
                6,
                &host_parts.subdomain.clone(),
                &mut factors,
            );
        }
        let hyphens = if host_parts.domain.starts_with("xn--") {
            0
        } else {
            host_parts.domain.matches('-').count()
        };
        if hyphens >= 3 {
            add("many_hyphens", 10, &host_parts.domain.clone(), &mut factors);
        } else if hyphens == 2 {
            add("many_hyphens", 5, &host_parts.domain.clone(), &mut factors);
        }
        let raw_len = p.raw.chars().count();
        if raw_len > 150 {
            add("long_url", 10, &raw_len.to_string(), &mut factors);
        } else if raw_len > 100 {
            add("long_url", 5, &raw_len.to_string(), &mut factors);
        }

        if !trusted_host && !is_ip && !host_parts.domain.is_empty() {
            let domain = host_parts.domain.clone();
            let domain_tokens = tokens_of(&domain);
            let sub_tokens = tokens_of(&host_parts.subdomain);
            let path_tokens = tokens_of(&decode_safe(&p.path));
            let query_tokens = tokens_of(&decode_safe(&p.query));
            let mut brand_in_domain_done = false;
            for (brand, _) in BRANDS {
                if domain == *brand {
                    if !TRUSTED_BRAND_TLDS.contains(&last_label.as_str()) {
                        add("brand_domain_unofficial", 30, brand, &mut factors);
                        brand_in_domain_done = true;
                    }
                    break;
                }
                if domain_tokens.iter().any(|t| t == brand) {
                    add("brand_in_domain", 25, brand, &mut factors);
                    brand_in_domain_done = true;
                    break;
                }
            }
            if !brand_in_domain_done {
                let skel = skeleton(&domain);
                let mut best: Option<(&'static str, u32, &'static str)> = None;
                for (brand, _) in BRANDS {
                    if domain == *brand {
                        continue;
                    }
                    if skel == *brand {
                        best = Some(("lookalike", 35, brand));
                        break;
                    }
                    if brand.len() < 6
                        || domain.chars().next() != brand.chars().next()
                        || domain == format!("{brand}s")
                        || domain == format!("{brand}es")
                    {
                        continue;
                    }
                    let d = levenshtein(&domain, brand);
                    if d == 1 && best.map(|(_, w, _)| w < 35).unwrap_or(true) {
                        best = Some(("typosquat", 35, brand));
                    } else if d == 2 && brand.len() >= 8 && best.is_none() {
                        best = Some(("typosquat", 25, brand));
                    }
                }
                if let Some((code, w, brand)) = best {
                    add(code, w, brand, &mut factors);
                }
            }
            for (brand, _) in BRANDS {
                if sub_tokens.iter().any(|t| t == brand) {
                    add("brand_in_subdomain", 30, brand, &mut factors);
                    break;
                }
            }
            for (brand, _) in BRANDS {
                if path_tokens.iter().any(|t| t == brand) {
                    add("brand_in_path", 15, brand, &mut factors);
                    break;
                }
            }
            for (brand, _) in BRANDS {
                if query_tokens.iter().any(|t| t == brand) {
                    add("brand_in_query", 15, brand, &mut factors);
                    break;
                }
            }
            let found_word = sub_tokens
                .iter()
                .chain(domain_tokens.iter())
                .chain(path_tokens.iter())
                .find(|t| SUSPICIOUS_WORDS.contains(&t.as_str()))
                .cloned();
            if let Some(word) = found_word {
                add("suspicious_words", 8, &word, &mut factors);
            }
        }
    }

    if !p.query.is_empty() {
        let pairs: Vec<(String, String)> = p
            .query
            .split('&')
            .map(|kv| match kv.find('=') {
                Some(i) => (kv[..i].to_string(), kv[i + 1..].to_string()),
                None => (kv.to_string(), String::new()),
            })
            .collect();
        let keys: Vec<String> = pairs
            .iter()
            .map(|(k, _)| decode_safe(k).to_lowercase())
            .collect();
        if let Some(k) = keys.iter().find(|k| SENSITIVE_PARAMS.contains(&k.as_str())) {
            add("sensitive_params", 25, &k.clone(), &mut factors);
        }
        if let Some(k) = keys
            .iter()
            .find(|k| k.starts_with("utm_") || TRACKING_PARAMS.contains(&k.as_str()))
        {
            add("tracking_params", 5, &k.clone(), &mut factors);
        }
        for (k, v) in &pairs {
            let key = decode_safe(k).to_lowercase();
            if REDIRECT_PARAMS.contains(&key.as_str()) {
                let val = decode_safe(v).to_lowercase();
                if val.contains("http://") || val.contains("https://") || val.starts_with("//") {
                    add("redirect_param", 15, &key, &mut factors);
                    break;
                }
            }
        }
    }

    if !factors.iter().any(|f| f.code == "percent_encoding") {
        let hay = format!("{}?{}", p.path, p.query).to_lowercase();
        let double_encoded = hay.as_bytes().windows(5).any(|w| {
            w[0] == b'%'
                && w[1] == b'2'
                && w[2] == b'5'
                && (w[3] as char).is_ascii_hexdigit()
                && (w[4] as char).is_ascii_hexdigit()
        });
        if hay.contains("%00")
            || hay.contains("%0a")
            || hay.contains("%0d")
            || hay.contains("%2e%2e")
            || hay.contains("%5c")
            || double_encoded
        {
            add("percent_encoding", 15, "", &mut factors);
        }
    }

    factors.sort_by(|a, b| b.weight.cmp(&a.weight).then_with(|| a.code.cmp(b.code)));
    let score = factors.iter().map(|f| f.weight).sum::<u32>().min(100);
    let level = if score >= 60 {
        "critical"
    } else if score >= 35 {
        "high"
    } else if score >= 15 {
        "caution"
    } else {
        "low"
    };
    Analysis {
        url: p.raw.clone(),
        score,
        level,
        parts: Parts {
            scheme: p.scheme.clone(),
            userinfo: p.userinfo.clone(),
            subdomain: host_parts.subdomain.clone(),
            domain: host_parts.domain.clone(),
            tld: host_parts.tld.clone(),
            host: p.host.clone(),
            registrable: host_parts.registrable.clone(),
            port: p.port.clone(),
            path: p.path.clone(),
            query: p.query.clone(),
        },
        factors,
    }
}

fn looks_like_url(token: &str) -> bool {
    let lower = token.to_lowercase();
    if let Some(pos) = lower.find("://") {
        let scheme = &lower[..pos];
        if !scheme.is_empty()
            && scheme.chars().next().unwrap().is_ascii_alphabetic()
            && scheme
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '.' | '-'))
        {
            return true;
        }
    }
    for prefix in ["javascript:", "data:", "file:", "ftp:", "blob:"] {
        if lower.starts_with(prefix) {
            return true;
        }
    }
    if lower.starts_with("www.") {
        return true;
    }
    let host_part = token
        .split(['/', '?', '#'])
        .next()
        .unwrap_or("")
        .rsplit('@')
        .next()
        .unwrap_or("");
    // Strip a trailing :port, then surrounding [ ] (same order as the JS).
    let mut host = host_part.to_string();
    if let Some(colon) = host.rfind(':') {
        let tail = &host[colon + 1..];
        if !tail.is_empty() && tail.bytes().all(|b| b.is_ascii_digit()) {
            host.truncate(colon);
        }
    }
    if host.starts_with('[') {
        host.remove(0);
    }
    if host.ends_with(']') {
        host.pop();
    }
    if is_ipv4(&host) {
        return true;
    }
    if host.contains(':') {
        return host.chars().all(|c| c.is_ascii_hexdigit() || c == ':')
            && (host.contains("::") || host.split(':').count() > 2);
    }
    let labels: Vec<&str> = host.split('.').collect();
    if labels.len() < 2 {
        return false;
    }
    let tld = labels[labels.len() - 1];
    let tld_ok = (tld.len() >= 2 && tld.bytes().all(|b| b.is_ascii_alphabetic()))
        || (tld.to_lowercase().starts_with("xn--")
            && tld.len() > 4
            && tld[4..]
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-'))
        || tld.chars().any(|c| (c as u32) > 0x7f);
    if !tld_ok {
        return false;
    }
    labels.iter().all(|l| !l.is_empty())
}

/// Extract link-looking tokens from pasted text (max 100, de-duplicated).
/// Plain email addresses are not links; `google.com@evil.com` is kept,
/// because that shape is the userinfo trick.
pub fn extract_urls(text: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for token in
        text.split(|c: char| c.is_whitespace() || matches!(c, '<' | '>' | '"' | '\'' | '`'))
    {
        let token = token
            .trim_start_matches(['(', '[', '{'])
            .trim_end_matches([')', ']', '}', '.', ',', ';', ':', '!', '?']);
        if token.is_empty() || !looks_like_url(token) {
            continue;
        }
        if !token.contains("://") {
            let parts: Vec<&str> = token.split('@').collect();
            if parts.len() == 2 && !parts[0].contains('.') {
                continue;
            }
        }
        if out.iter().any(|u| u == token) {
            continue;
        }
        out.push(token.to_string());
        if out.len() >= 100 {
            break;
        }
    }
    out
}

pub fn analyze_text(text: &str) -> Vec<Analysis> {
    extract_urls(text).iter().map(|u| analyze_url(u)).collect()
}
