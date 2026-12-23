"use strict";
/* LinkLens analyzer — pure, offline, no network. Mirrored 1:1 in Rust
   (crates/analyzer). Shared cases: tests/cases.tsv run against both. */

const BRANDS = [
  ["google", ["google.com"]], ["youtube", ["youtube.com", "youtu.be"]],
  ["gmail", ["gmail.com"]], ["microsoft", ["microsoft.com", "microsoftonline.com", "live.com", "microsoft365.com"]],
  ["outlook", ["outlook.com"]],
  ["apple", ["apple.com"]], ["icloud", ["icloud.com"]],
  ["amazon", ["amazon.com", "amazon.co.uk", "amazon.de", "amazon.co.jp"]],
  ["paypal", ["paypal.com"]], ["facebook", ["facebook.com", "fb.com"]],
  ["instagram", ["instagram.com"]], ["whatsapp", ["whatsapp.com", "wa.me"]],
  ["telegram", ["telegram.org", "t.me"]], ["twitter", ["twitter.com", "x.com"]],
  ["netflix", ["netflix.com"]], ["spotify", ["spotify.com"]],
  ["github", ["github.com"]], ["gitlab", ["gitlab.com"]],
  ["linkedin", ["linkedin.com"]], ["dropbox", ["dropbox.com"]],
  ["adobe", ["adobe.com"]], ["binance", ["binance.com"]],
  ["coinbase", ["coinbase.com"]], ["chase", ["chase.com"]],
  ["visa", ["visa.com"]], ["mastercard", ["mastercard.com"]],
  ["steam", ["steampowered.com", "steamcommunity.com"]],
  ["discord", ["discord.com", "discord.gg"]], ["zoom", ["zoom.us"]],
  ["yahoo", ["yahoo.com"]],
  ["samsung", ["samsung.com"]], ["digikala", ["digikala.com"]],
  ["aparat", ["aparat.com"]], ["snapp", ["snapp.ir"]],
  ["divar", ["divar.ir"]], ["wikipedia", ["wikipedia.org"]],
];
const SHORTENERS = new Set(["bit.ly","tinyurl.com","t.co","goo.gl","ow.ly","is.gd","v.gd",
  "buff.ly","rb.gy","cutt.ly","shorturl.at","rebrand.ly","bl.ink","s.id","x.co","dub.sh",
  "short.io","trib.al","lnkd.in","dlvr.it","ift.tt","qr.ae","soo.gd","clck.ru","u.to",
  "zaya.io","b2n.ir","yun.ir","plink.ir"]);
const RISKY_TLDS = new Set(["zip","mov","top","xyz","click","link","country","stream",
  "download","loan","men","work","party","review","science","trade","webcam","gq","cf",
  "tk","ml","ga","buzz","monster","quest","cyou","sbs","rest","fit","surf","icu","bond",
  "uno","lol","mom","bar","cam","host","site","online","fun","vip"]);
const TWO_LEVEL_SUFFIXES = new Set(["co.uk","org.uk","ac.uk","gov.uk","com.au","net.au",
  "org.au","co.nz","org.nz","com.br","com.mx","co.jp","co.kr","co.in","com.tr","com.cn",
  "com.tw","com.hk","com.sg","com.ar","co.za","com.pl","com.co","com.vn","com.my",
  "com.ph","com.pk","com.eg","com.ng","co.id","co.th","co.il","com.ua","com.pe","com.cl"]);
const TRUSTED_BRAND_TLDS = new Set(["com","net","org","io","co","app","dev","me","ir","us","uk","de","jp"]);
const SENSITIVE_PARAMS = new Set(["password","passwd","pwd","token","access_token",
  "refresh_token","auth","auth_token","session","sessionid","otp","secret","api_key",
  "apikey","api-key","cvv","private_key","client_secret"]);
const TRACKING_PARAMS = new Set(["fbclid","gclid","dclid","msclkid","mc_cid","mc_eid",
  "igshid","_ga","yclid","twclid","li_fat_id"]);
const REDIRECT_PARAMS = new Set(["redirect","redirect_uri","redirect_url","url","next",
  "return","return_url","continue","dest","destination","goto","target","r"]);
const SUSPICIOUS_WORDS = new Set(["login","signin","verify","verification","secure",
  "security","account","accounts","update","confirm","password","wallet","recover",
  "recovery","unlock","suspended","alert","support","official","billing","payment",
  "banking","auth","credential","validate","activation","free","bonus","prize","gift"]);
const FACTOR_CODES = ["punycode","mixed_script","brand_in_subdomain","brand_in_path",
  "brand_in_query","brand_domain_unofficial","brand_in_domain","ip_host","private_ip",
  "shortener","userinfo","userinfo_looks_like_domain","unusual_port","risky_tld",
  "tracking_params","sensitive_params","redirect_param","typosquat","lookalike",
  "many_subdomains","many_hyphens","long_url","http","odd_scheme","bidi_control",
  "percent_encoding","suspicious_words","underscore_host","invalid_host"];

function scriptOf(ch) {
  const c = ch.codePointAt(0);
  if ((c >= 0x41 && c <= 0x5a) || (c >= 0x61 && c <= 0x7a) ||
      (c >= 0xc0 && c <= 0x24f)) return "latin";
  if (c >= 0x400 && c <= 0x4ff) return "cyrillic";
  if (c >= 0x370 && c <= 0x3ff) return "greek";
  if ((c >= 0x600 && c <= 0x6ff) || (c >= 0xfb50 && c <= 0xfdff) ||
      (c >= 0xfe70 && c <= 0xfeff)) return "arabic";
  if (c >= 0x590 && c <= 0x5ff) return "hebrew";
  if (c >= 0x530 && c <= 0x58f) return "armenian";
  if (c >= 0x10a0 && c <= 0x10ff) return "georgian";
  if (c >= 0x4e00 && c <= 0x9fff) return "han";
  if (c >= 0x3040 && c <= 0x30ff) return "kana";
  if (c >= 0xac00 && c <= 0xd7af) return "hangul";
  if (c >= 0x900 && c <= 0x97f) return "devanagari";
  return null;
}
const CONFUSABLES = {
  "а":"a","е":"e","о":"o","р":"p","с":"c","х":"x","у":"y","к":"k","м":"m","н":"h",
  "т":"t","в":"b","і":"i","ј":"j","ѕ":"s","һ":"h","ԁ":"d","ο":"o","α":"a","е":"e",
  "ρ":"p","τ":"t","ν":"v","κ":"k","ι":"i","χ":"x","ω":"w","0":"o","1":"l","3":"e",
  "5":"s","7":"t","8":"b","@":"a","$":"s","!":"i","|":"l",
};
function skeleton(s) {
  let out = "";
  for (const ch of s.toLowerCase()) out += CONFUSABLES[ch] || ch;
  return out.replace(/rn/g, "m").replace(/vv/g, "w").replace(/cl/g, "d");
}
function levenshtein(a, b) {
  const m = a.length, n = b.length;
  if (Math.abs(m - n) > 2) return 99;
  let prev = Array.from({length: n + 1}, (_, j) => j);
  for (let i = 1; i <= m; i++) {
    const cur = [i];
    for (let j = 1; j <= n; j++) {
      cur[j] = Math.min(prev[j] + 1, cur[j - 1] + 1,
        prev[j - 1] + (a[i - 1] === b[j - 1] ? 0 : 1));
    }
    prev = cur;
  }
  return prev[n];
}
function isIpv4(host) {
  const parts = host.split(".");
  if (parts.length !== 4) return false;
  return parts.every((p) => /^\d{1,3}$/.test(p) && Number(p) <= 255 &&
    (p === "0" || !p.startsWith("0") || p.length === 1));
}
function isPrivateIp(host) {
  if (host === "::1" || host.startsWith("fe80:") || host.startsWith("fc") ||
      host.startsWith("fd")) {
    if (host.includes(":")) return true;
  }
  const p = host.split(".").map(Number);
  if (p.length !== 4) return false;
  return p[0] === 10 || p[0] === 127 || (p[0] === 172 && p[1] >= 16 && p[1] <= 31) ||
    (p[0] === 192 && p[1] === 168) || (p[0] === 169 && p[1] === 254) || p[0] === 0;
}
function tokensOf(s) {
  return s.toLowerCase().split(/[^a-z0-9]+/).filter(Boolean);
}

function parseUrl(rawInput) {
  const raw = String(rawInput).trim();
  let rest = raw, scheme = "";
  const schemeMatch = rest.match(/^([A-Za-z][A-Za-z0-9+.-]*):(\/\/)?/);
  if (schemeMatch && (schemeMatch[2] || !/^\d/.test(rest.slice(schemeMatch[0].length)))) {
    // "example.com:8080/x" has no scheme: the part before ':' contains a dot
    // and what follows is a port — treat as host:port, not scheme.
    const before = schemeMatch[1];
    const after = rest.slice(schemeMatch[0].length);
    if (!(before.includes(".") && /^\d+([/?#]|$)/.test(after))) {
      scheme = before.toLowerCase();
      rest = rest.slice(schemeMatch[0].length);
      if (!schemeMatch[2] && scheme !== "http" && scheme !== "https") {
        // opaque scheme (javascript:, data:, mailto:) — no authority
        return {raw, scheme, opaque: rest, userinfo: "", host: "", port: "",
          path: rest, query: "", fragment: ""};
      }
    }
  }
  let fragment = "";
  const hash = rest.indexOf("#");
  if (hash >= 0) { fragment = rest.slice(hash + 1); rest = rest.slice(0, hash); }
  let query = "";
  const q = rest.indexOf("?");
  if (q >= 0) { query = rest.slice(q + 1); rest = rest.slice(0, q); }
  let authority = rest, path = "";
  const slash = rest.indexOf("/");
  if (slash >= 0) { authority = rest.slice(0, slash); path = rest.slice(slash); }
  let userinfo = "";
  const at = authority.lastIndexOf("@");
  if (at >= 0) { userinfo = authority.slice(0, at); authority = authority.slice(at + 1); }
  let host = authority, port = "";
  if (authority.startsWith("[")) {
    const close = authority.indexOf("]");
    if (close >= 0) {
      host = authority.slice(1, close);
      if (authority[close + 1] === ":") port = authority.slice(close + 2);
    }
  } else {
    const colon = authority.lastIndexOf(":");
    if (colon >= 0 && /^\d*$/.test(authority.slice(colon + 1))) {
      host = authority.slice(0, colon);
      port = authority.slice(colon + 1);
    }
  }
  host = host.toLowerCase().replace(/\.$/, "");
  return {raw, scheme, opaque: "", userinfo, host, port, path, query, fragment};
}

function splitHost(host) {
  if (!host || host.includes(":") || isIpv4(host)) {
    return {subdomain: "", domain: host, tld: "", registrable: host, labels: host ? [host] : []};
  }
  const labels = host.split(".").filter((l) => l.length > 0);
  if (labels.length === 1) {
    return {subdomain: "", domain: labels[0], tld: "", registrable: host, labels};
  }
  const lastTwo = labels.slice(-2).join(".");
  const suffixLen = TWO_LEVEL_SUFFIXES.has(lastTwo) && labels.length >= 3 ? 2 : 1;
  const domainIdx = labels.length - suffixLen - 1;
  return {
    subdomain: labels.slice(0, domainIdx).join("."),
    domain: labels[domainIdx],
    tld: labels.slice(domainIdx + 1).join("."),
    registrable: labels.slice(domainIdx).join("."),
    labels,
  };
}

function analyzeUrl(rawInput) {
  const p = parseUrl(rawInput);
  const factors = [];
  const add = (code, weight, detail) => factors.push({code, weight, detail: detail || ""});
  const hostParts = splitHost(p.host);
  const isIp = isIpv4(p.host) || p.host.includes(":");
  const officialBrand = BRANDS.find(([, domains]) => domains.includes(hostParts.registrable));
  const trustedHost = Boolean(officialBrand);

  // scheme
  if (p.scheme === "http") add("http", 15, "http");
  else if (p.scheme && p.scheme !== "https") {
    add("odd_scheme", (p.scheme === "javascript" || p.scheme === "data") ? 50 : 35, p.scheme);
  }

  // control / bidi / zero-width (ZWNJ U+200C is normal in Persian: not flagged)
  for (const ch of p.raw) {
    const c = ch.codePointAt(0);
    if (c < 0x20 || c === 0x7f || (c >= 0x202a && c <= 0x202e) ||
        (c >= 0x2066 && c <= 0x2069) || c === 0x200b || c === 0x200d ||
        c === 0x2060 || c === 0xfeff || c === 0x061c) {
      add("bidi_control", 30, "U+" + c.toString(16).toUpperCase().padStart(4, "0"));
      break;
    }
  }

  if (!p.opaque) {
    if (!p.host) add("invalid_host", 20, "");
    if (p.host.includes("_")) add("underscore_host", 10, p.host);
    if (p.host.includes("%")) add("percent_encoding", 20, p.host);

    // punycode + mixed script, per label
    for (const label of hostParts.labels) {
      if (label.startsWith("xn--")) { add("punycode", 25, label); break; }
    }
    for (const label of hostParts.labels) {
      const scripts = new Set();
      for (const ch of label) { const s = scriptOf(ch); if (s) scripts.add(s); }
      if (scripts.size >= 2) { add("mixed_script", 25, label); break; }
    }

    if (isIp) {
      add("ip_host", 25, p.host);
      if (isPrivateIp(p.host)) add("private_ip", 10, p.host);
    }
    if (SHORTENERS.has(hostParts.registrable)) add("shortener", 20, hostParts.registrable);

    if (p.userinfo) {
      add("userinfo", 25, p.userinfo);
      const ui = p.userinfo.toLowerCase();
      if (ui.includes(".") || BRANDS.some(([b]) => tokensOf(ui).includes(b) || ui.includes(b))) {
        add("userinfo_looks_like_domain", 20, p.userinfo);
      }
    }
    if (p.port) {
      const portNum = Number(p.port);
      const isDefault = (p.scheme === "https" && portNum === 443) ||
        (p.scheme === "http" && portNum === 80) || (!p.scheme && (portNum === 80 || portNum === 443));
      if (!isDefault) add("unusual_port", 15, p.port);
    }
    const lastLabel = hostParts.labels[hostParts.labels.length - 1] || "";
    if (!isIp && RISKY_TLDS.has(lastLabel)) add("risky_tld", 15, lastLabel);

    // subdomains / hyphens / length
    const subLabels = hostParts.subdomain ? hostParts.subdomain.split(".")
      .filter((l) => l !== "www") : [];
    if (subLabels.length >= 3) add("many_subdomains", 12, hostParts.subdomain);
    else if (subLabels.length === 2) add("many_subdomains", 6, hostParts.subdomain);
    const hyphens = hostParts.domain.startsWith("xn--") ? 0 :
      (hostParts.domain.match(/-/g) || []).length;
    if (hyphens >= 3) add("many_hyphens", 10, hostParts.domain);
    else if (hyphens === 2) add("many_hyphens", 5, hostParts.domain);
    const rawLen = [...p.raw].length;
    if (rawLen > 150) add("long_url", 10, String(rawLen));
    else if (rawLen > 100) add("long_url", 5, String(rawLen));

    // brand checks (skipped on the brand's own official domain)
    if (!trustedHost && !isIp && hostParts.domain) {
      const domain = hostParts.domain;
      const domainTokens = tokensOf(domain);
      const subTokens = tokensOf(hostParts.subdomain);
      const pathTokens = tokensOf(decodeSafe(p.path));
      const queryTokens = tokensOf(decodeSafe(p.query));
      let brandInDomainDone = false;
      for (const [brand] of BRANDS) {
        if (domain === brand) {
          if (!TRUSTED_BRAND_TLDS.has(lastLabel)) {
            add("brand_domain_unofficial", 30, brand); brandInDomainDone = true;
          }
          break;
        }
        if (domainTokens.includes(brand) && domain !== brand) {
          add("brand_in_domain", 25, brand); brandInDomainDone = true; break;
        }
      }
      if (!brandInDomainDone) {
        // typosquat / lookalike against brand names
        const skel = skeleton(domain);
        let best = null;
        for (const [brand] of BRANDS) {
          if (domain === brand) continue;
          if (skel === brand && domain !== brand) { best = {code: "lookalike", w: 35, brand}; break; }
          if (brand.length < 6 || domain[0] !== brand[0]) continue;
          if (domain === brand + "s" || domain === brand + "es") continue;
          const d = levenshtein(domain, brand);
          if (d === 1 && (!best || best.w < 35)) best = {code: "typosquat", w: 35, brand};
          else if (d === 2 && brand.length >= 8 && !best) best = {code: "typosquat", w: 25, brand};
        }
        if (best) add(best.code, best.w, best.brand);
      }
      for (const [brand] of BRANDS) {
        if (subTokens.includes(brand)) { add("brand_in_subdomain", 30, brand); break; }
      }
      for (const [brand] of BRANDS) {
        if (pathTokens.includes(brand)) { add("brand_in_path", 15, brand); break; }
      }
      for (const [brand] of BRANDS) {
        if (queryTokens.includes(brand)) { add("brand_in_query", 15, brand); break; }
      }
      const wordTokens = [...subTokens, ...domainTokens, ...pathTokens];
      const foundWord = wordTokens.find((t) => SUSPICIOUS_WORDS.has(t));
      if (foundWord) add("suspicious_words", 8, foundWord);
    }
  }

  // query parameters
  if (p.query) {
    const pairs = p.query.split("&").map((kv) => {
      const i = kv.indexOf("=");
      return i >= 0 ? [kv.slice(0, i), kv.slice(i + 1)] : [kv, ""];
    });
    const keys = pairs.map(([k]) => decodeSafe(k).toLowerCase());
    const sensitive = keys.find((k) => SENSITIVE_PARAMS.has(k));
    if (sensitive) add("sensitive_params", 25, sensitive);
    const tracking = keys.find((k) => k.startsWith("utm_") || TRACKING_PARAMS.has(k));
    if (tracking) add("tracking_params", 5, tracking);
    for (const [k, v] of pairs) {
      if (REDIRECT_PARAMS.has(decodeSafe(k).toLowerCase())) {
        const val = decodeSafe(v).toLowerCase();
        if (val.includes("http://") || val.includes("https://") || val.startsWith("//")) {
          add("redirect_param", 15, decodeSafe(k).toLowerCase());
          break;
        }
      }
    }
  }

  // suspicious percent-encoding (ordinary UTF-8 encoding, e.g. Persian, is fine)
  if (!factors.some((f) => f.code === "percent_encoding")) {
    const hay = (p.path + "?" + p.query).toLowerCase();
    if (/%00|%0a|%0d|%25[0-9a-f]{2}|%2e%2e|%5c/.test(hay)) {
      add("percent_encoding", 15, "");
    }
  }

  factors.sort((a, b) => b.weight - a.weight || (a.code < b.code ? -1 : 1));
  const score = Math.min(100, factors.reduce((s, f) => s + f.weight, 0));
  const level = score >= 60 ? "critical" : score >= 35 ? "high" :
    score >= 15 ? "caution" : "low";
  return {
    url: p.raw, score, level,
    parts: {
      scheme: p.scheme, userinfo: p.userinfo, subdomain: hostParts.subdomain,
      domain: hostParts.domain, tld: hostParts.tld, host: p.host,
      registrable: hostParts.registrable, port: p.port, path: p.path, query: p.query,
    },
    factors,
  };
}
function decodeSafe(s) {
  try { return decodeURIComponent(s.replace(/\+/g, " ")); } catch { return s; }
}

const URL_TOKEN_RE = /[^\s<>"'`]+/g;
function looksLikeUrl(token) {
  if (/^[A-Za-z][A-Za-z0-9+.-]*:\/\//.test(token)) return true;
  if (/^(javascript|data|file|ftp|blob):/i.test(token)) return true;
  if (/^www\./i.test(token)) return true;
  // bare domain or IP, optionally with port/path/query
  const hostPart = token.split(/[/?#]/)[0].split("@").pop();
  const host = hostPart.replace(/:\d+$/, "").replace(/^\[|\]$/g, "");
  if (isIpv4(host)) return true;
  if (host.includes(":")) return /^[0-9a-fA-F:]+$/.test(host) && host.includes("::") || host.split(":").length > 2;
  const labels = host.split(".");
  if (labels.length < 2) return false;
  const tld = labels[labels.length - 1];
  if (!/^([A-Za-z]{2,}|xn--[A-Za-z0-9-]+)$/.test(tld) &&
      !/[^\x00-\x7F]/.test(tld)) return false;
  return labels.every((l) => l.length > 0 && !/\s/.test(l));
}
function extractUrls(text) {
  const out = [];
  const seen = new Set();
  const tokens = String(text).match(URL_TOKEN_RE) || [];
  for (let token of tokens) {
    token = token.replace(/^[(\[{]+/, "").replace(/[)\]}.,;:!?]+$/, "");
    if (!token || !looksLikeUrl(token)) continue;
    // plain email address, not a link (but google.com@evil.com is a trick: keep)
    if (!token.includes("://") && /^[^@\s]+@[^@\s]+$/.test(token) &&
        !token.split("@")[0].includes(".")) continue;
    if (seen.has(token)) continue;
    seen.add(token);
    out.push(token);
    if (out.length >= 100) break;
  }
  return out;
}
function analyzeText(text) {
  return extractUrls(text).map(analyzeUrl);
}

const LinkLensAnalyzer = {analyzeUrl, analyzeText, extractUrls, parseUrl,
  FACTOR_CODES, BRANDS, SHORTENERS};
if (typeof module !== "undefined" && module.exports) module.exports = LinkLensAnalyzer;
if (typeof window !== "undefined") window.LinkLensAnalyzer = LinkLensAnalyzer;
