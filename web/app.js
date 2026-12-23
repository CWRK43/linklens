"use strict";
/* LinkLens UI. All user-supplied text is rendered with textContent only —
   a pasted link can never inject markup (no innerHTML anywhere). */

const STRINGS = {
  en: {
    tagline: "Offline suspicious-link analyzer — the link is never opened.",
    warning: "A low score is NOT proof a link is safe. LinkLens only reads the visible text of the link, fully offline; it cannot see where a shortener really leads or what a page will do. When in doubt, do not tap — go to the official site or app yourself.",
    inputLabel: "Paste a link, or a whole message containing links:",
    inputPh: "https://example.com/…  or paste the full SMS / message text",
    analyze: "Analyze", sample: "Try a sample", clear: "Clear",
    engineRust: "Engine: Rust core", engineJs: "Engine: built-in analyzer",
    noLinks: "No link found in that text.",
    found: "{n} link(s) analyzed.",
    results: "Results",
    exportJson: "Export JSON", exportText: "Export text",
    copyReport: "Copy report", printReport: "Print",
    copied: "Report copied.",
    exportNote: "Exports mask passwords and secret-like parameters.",
    score: "Risk score",
    level_low: "Low", level_caution: "Caution", level_high: "High", level_critical: "Critical",
    breakdown: "Link breakdown",
    part_scheme: "protocol", part_userinfo: "credentials trick (@)",
    part_subdomain: "subdomain", part_domain: "main domain", part_tld: "ending (TLD)",
    part_port: "port", part_path: "path", part_query: "query",
    realSite: "The real site is: {d}",
    noFactors: "No suspicious signs found in the visible text. That is not a guarantee — check the sender and the real domain above.",
    whatToDoTitle: "If a link looks suspicious, what should I do?",
    tip1: "Do not tap it, and do not enter any password, card number or one-time code on a page it opens.",
    tip2: "Go to the service yourself: type its known address, or open its official app. Never use the link in the message to “verify” or “unlock” an account.",
    tip3: "Check the real domain (shown above), letter by letter. Banks and big services do not use shorteners, IP addresses or look-alike spellings for login pages.",
    tip4: "If you already entered a password or code, change that password from the official site now, turn on two-step verification, and call your bank if card details were involved.",
    tip5: "Ask the sender through another channel whether they really sent it — accounts get hijacked and messages get faked.",
    historyTitle: "History (on this device only)",
    historyToggle: "Remember analyzed links on this device",
    historyNote: "Off by default, because links can contain private tokens. When on, only the site and path are stored (query and credentials are stripped), at most 50 entries, and you can delete them any time. Nothing ever leaves this device.",
    historyClear: "Delete all history", historyDelete: "Delete",
    historyEmpty: "No history yet.",
    footer: "LinkLens runs fully offline: no account, no telemetry, no network requests. The pasted link is never fetched.",
    factor_punycode: "Punycode domain ({d}): the real name is hidden in encoded form, a classic way to fake a famous site's letters.",
    factor_mixed_script: "Mixed alphabets in one name ({d}): letters from different scripts are combined, often to imitate a known brand (homograph trick).",
    factor_brand_in_subdomain: "The brand “{d}” appears only in the subdomain — anyone can put a famous name there; the real site is the main domain.",
    factor_brand_in_path: "The brand “{d}” appears in the path, not in the real domain.",
    factor_brand_in_query: "The brand “{d}” appears in the query text, not in the real domain.",
    factor_brand_domain_unofficial: "The name is “{d}” but the ending is not one the real brand uses — likely an impostor domain.",
    factor_brand_in_domain: "The domain contains the brand “{d}” plus extra words — the real brand does not need words like secure/login around its name.",
    factor_ip_host: "The address is a raw IP number ({d}) instead of a site name. Real services almost never send login links like this.",
    factor_private_ip: "That IP ({d}) belongs to a private/home network range, not the public internet.",
    factor_shortener: "Link shortener ({d}): the real destination is hidden, and LinkLens cannot know where it leads.",
    factor_userinfo: "There is text before an @ sign ({d}). Everything before @ is ignored by the browser — a classic trick to hide the real site.",
    factor_userinfo_looks_like_domain: "The part before @ looks like a real site or brand, but it is decoration; the browser goes to the part after @.",
    factor_unusual_port: "Unusual port ({d}): normal websites use the standard port; odd ports often mean a homemade server.",
    factor_risky_tld: "The ending “.{d}” is cheap and heavily abused for phishing.",
    factor_tracking_params: "Tracking parameter ({d}): the sender can tell exactly who tapped this link.",
    factor_sensitive_params: "Secret-like parameter ({d}) inside the link: anyone who sees this link may get the secret. Do not forward it.",
    factor_redirect_param: "The link carries a redirect parameter ({d}) pointing at another site — the visible domain is not the final stop.",
    factor_typosquat: "The domain is a near-misspelling of “{d}” — one or two letters changed, hoping you will not notice.",
    factor_lookalike: "Look-alike characters make this read as “{d}” (for example 0 for o, 1 for l, rn for m), but it is a different domain.",
    factor_many_subdomains: "Many subdomains ({d}) push the real domain far to the right, where it is easy to miss.",
    factor_many_hyphens: "Many hyphens in the domain ({d}) — a pattern of throwaway phishing domains.",
    factor_long_url: "Very long link ({d} characters): length is often used to bury the real domain or hide parameters.",
    factor_http: "Plain http, not https: the connection is not encrypted and can be tampered with.",
    factor_odd_scheme: "Unusual protocol “{d}:” — this is not a normal web link and can run or download things.",
    factor_bidi_control: "Hidden direction/control character ({d}) inside the link: it can make the displayed text read differently from the real address.",
    factor_percent_encoding: "Suspicious encoded characters: encoding is used to hide parts of the address from a human reader.",
    factor_suspicious_words: "Pressure word “{d}” in the address (login/verify/secure…): phishing pages love these words.",
    factor_underscore_host: "Underscore in the site name ({d}) is not valid in real domain names.",
    factor_invalid_host: "The link has no readable site name at all.",
  },
  fa: {
    tagline: "تحلیل‌گر آفلاین لینک مشکوک — لینک هرگز باز نمی‌شود.",
    warning: "امتیاز کم اثبات امن بودن لینک نیست. LinkLens فقط متن ظاهری لینک را کاملاً آفلاین می‌خواند؛ نمی‌داند کوتاه‌کننده واقعاً به کجا می‌رود یا صفحه چه خواهد کرد. اگر شک دارید نزنید — خودتان به سایت یا اپ رسمی بروید.",
    inputLabel: "یک لینک بچسبانید، یا کل پیام حاوی لینک‌ها را:",
    inputPh: "https://example.com/…  یا متن کامل پیامک/پیام را بچسبانید",
    analyze: "تحلیل کن", sample: "نمونه امتحان کن", clear: "پاک کن",
    engineRust: "موتور: هستهٔ Rust", engineJs: "موتور: تحلیل‌گر داخلی",
    noLinks: "در این متن لینکی پیدا نشد.",
    found: "{n} لینک تحلیل شد.",
    results: "نتیجه‌ها",
    exportJson: "خروجی JSON", exportText: "خروجی متن",
    copyReport: "کپی گزارش", printReport: "چاپ",
    copied: "گزارش کپی شد.",
    exportNote: "در خروجی‌ها رمزها و پارامترهای شبیه راز ماسک می‌شوند.",
    score: "امتیاز خطر",
    level_low: "کم", level_caution: "احتیاط", level_high: "زیاد", level_critical: "بحرانی",
    breakdown: "تجزیهٔ لینک",
    part_scheme: "پروتکل", part_userinfo: "فریب اعتبارنامه (@)",
    part_subdomain: "زیر دامنه", part_domain: "دامنهٔ اصلی", part_tld: "پسوند (TLD)",
    part_port: "پورت", part_path: "مسیر", part_query: "کوئری",
    realSite: "سایت واقعی این است: {d}",
    noFactors: "در متن ظاهری نشانهٔ مشکوکی پیدا نشد. این تضمین نیست — فرستنده و دامنهٔ واقعی بالا را بررسی کنید.",
    whatToDoTitle: "اگر لینکی مشکوک بود چه کار کنم؟",
    tip1: "رویش نزنید و در صفحه‌ای که باز می‌کند هیچ رمز، شمارهٔ کارت یا کد یک‌بارمصرفی وارد نکنید.",
    tip2: "خودتان سراغ سرویس بروید: نشانی شناخته‌شده‌اش را تایپ کنید یا اپ رسمی‌اش را باز کنید. برای «تأیید» یا «باز کردن قفل» حساب هرگز از لینک پیام استفاده نکنید.",
    tip3: "دامنهٔ واقعی (بالا نشان داده شده) را حرف‌به‌حرف بررسی کنید. بانک‌ها و سرویس‌های بزرگ برای صفحهٔ ورود از کوتاه‌کننده، IP یا املای شبیه استفاده نمی‌کنند.",
    tip4: "اگر رمز یا کد وارد کرده‌اید، همان حالا از سایت رسمی رمز را عوض کنید، تأیید دومرحله‌ای را روشن کنید و اگر اطلاعات کارت در میان بود به بانک زنگ بزنید.",
    tip5: "از فرستنده از راه دیگری بپرسید واقعاً خودش فرستاده یا نه — حساب‌ها هک و پیام‌ها جعل می‌شوند.",
    historyTitle: "تاریخچه (فقط روی همین دستگاه)",
    historyToggle: "لینک‌های تحلیل‌شده روی این دستگاه یادم بماند",
    historyNote: "پیش‌فرض خاموش است، چون لینک‌ها ممکن است توکن خصوصی داشته باشند. وقتی روشن باشد فقط سایت و مسیر ذخیره می‌شود (کوئری و اعتبارنامه حذف می‌شود)، حداکثر ۵۰ مورد، و هر وقت خواستید حذفشان کنید. هیچ‌چیز از این دستگاه بیرون نمی‌رود.",
    historyClear: "حذف همهٔ تاریخچه", historyDelete: "حذف",
    historyEmpty: "هنوز تاریخچه‌ای نیست.",
    footer: "LinkLens کاملاً آفلاین کار می‌کند: بدون حساب، بدون ردیابی، بدون هیچ درخواست شبکه. لینک چسبانده‌شده هرگز واکشی نمی‌شود.",
    factor_punycode: "دامنهٔ پانی‌کد ({d}): نام واقعی به‌صورت رمزگذاری‌شده پنهان است؛ روش کلاسیک جعل حروف سایت معروف.",
    factor_mixed_script: "الفباهای مختلط در یک نام ({d}): حروف چند خط با هم ترکیب شده‌اند، اغلب برای تقلید برند معروف (ترفند هم‌نویسه).",
    factor_brand_in_subdomain: "برند «{d}» فقط در زیر دامنه است — هر کسی می‌تواند نام معروف را آنجا بگذارد؛ سایت واقعی دامنهٔ اصلی است.",
    factor_brand_in_path: "برند «{d}» در مسیر است، نه در دامنهٔ واقعی.",
    factor_brand_in_query: "برند «{d}» در متن کوئری است، نه در دامنهٔ واقعی.",
    factor_brand_domain_unofficial: "نام «{d}» است اما پسوندش از پسوندهای برند واقعی نیست — احتمالاً دامنهٔ جعلی است.",
    factor_brand_in_domain: "دامنه برند «{d}» را با کلمه‌های اضافه دارد — برند واقعی دور نامش به کلمه‌هایی مثل secure/login نیاز ندارد.",
    factor_ip_host: "نشانی یک عدد IP خام است ({d}) نه نام سایت. سرویس‌های واقعی تقریباً هیچ‌وقت لینک ورود را این‌طور نمی‌فرستند.",
    factor_private_ip: "این IP ({d}) مال شبکهٔ خصوصی/خانگی است، نه اینترنت عمومی.",
    factor_shortener: "کوتاه‌کنندهٔ لینک ({d}): مقصد واقعی پنهان است و LinkLens نمی‌داند به کجا می‌رود.",
    factor_userinfo: "قبل از علامت @ متن هست ({d}). مرورگر هرچه قبل از @ باشد نادیده می‌گیرد — ترفند کلاسیک پنهان کردن سایت واقعی.",
    factor_userinfo_looks_like_domain: "بخش قبل از @ شبیه سایت یا برند واقعی است اما تزئینی است؛ مرورگر به بخش بعد از @ می‌رود.",
    factor_unusual_port: "پورت غیرمعمول ({d}): سایت‌های عادی از پورت استاندارد استفاده می‌کنند؛ پورت عجیب اغلب یعنی سرور دست‌ساز.",
    factor_risky_tld: "پسوند «.{d}» ارزان است و برای فیشینگ زیاد سوءاستفاده می‌شود.",
    factor_tracking_params: "پارامتر ردیابی ({d}): فرستنده دقیقاً می‌فهمد چه کسی روی لینک زده است.",
    factor_sensitive_params: "پارامتر شبیه راز ({d}) داخل لینک است: هر کس این لینک را ببیند ممکن است راز را بگیرد. بازنشرش نکنید.",
    factor_redirect_param: "لینک پارامتر تغییر مسیر ({d}) به سایت دیگری دارد — دامنهٔ ظاهری مقصد نهایی نیست.",
    factor_typosquat: "دامنه غلط‌نویسی نزدیک «{d}» است — یک یا دو حرف عوض شده به امید اینکه متوجه نشوید.",
    factor_lookalike: "نویسه‌های شبیه باعث می‌شوند این «{d}» خوانده شود (مثلاً 0 به‌جای o، 1 به‌جای l، rn به‌جای m) اما دامنهٔ دیگری است.",
    factor_many_subdomains: "زیر دامنه‌های زیاد ({d}) دامنهٔ واقعی را خیلی به راست می‌رانند تا دیده نشود.",
    factor_many_hyphens: "خط تیرهٔ زیاد در دامنه ({d}) — الگوی دامنه‌های یک‌بارمصرف فیشینگ.",
    factor_long_url: "لینک خیلی بلند است ({d} نویسه): بلندی اغلب برای دفن دامنهٔ واقعی یا پنهان کردن پارامترهاست.",
    factor_http: "http ساده است نه https: اتصال رمزگذاری نشده و قابل دست‌کاری است.",
    factor_odd_scheme: "پروتکل غیرمعمول «{d}:» — این لینک وب عادی نیست و می‌تواند چیزی اجرا یا دانلود کند.",
    factor_bidi_control: "نویسهٔ پنهان جهت‌نما/کنترلی ({d}) داخل لینک است: می‌تواند متن نمایشی را متفاوت از نشانی واقعی نشان دهد.",
    factor_percent_encoding: "نویسه‌های رمزگذاری‌شدهٔ مشکوک: رمزگذاری برای پنهان کردن بخش‌هایی از نشانی از چشم انسان به کار رفته است.",
    factor_suspicious_words: "کلمهٔ فشاری «{d}» در نشانی (login/verify/secure…): صفحه‌های فیشینگ عاشق این کلمه‌ها هستند.",
    factor_underscore_host: "خط زیرین در نام سایت ({d}) در دامنه‌های واقعی معتبر نیست.",
    factor_invalid_host: "لینک اصلاً نام سایت خوانایی ندارد.",
  },
};

const HISTORY_KEY = "linklens-history";
const HISTORY_ON_KEY = "linklens-history-on";
const LANG_KEY = "linklens-lang";
const SENSITIVE_KEYS = ["password","passwd","pwd","token","access_token","refresh_token",
  "auth","auth_token","session","sessionid","otp","secret","api_key","apikey","api-key",
  "cvv","private_key","client_secret"];

function maskUserinfo(userinfo) {
  if (!userinfo) return "";
  const i = userinfo.indexOf(":");
  return i >= 0 ? userinfo.slice(0, i) + ":•••" : userinfo;
}
function redactUrl(url) {
  let out = String(url).replace(/(:\/\/[^/@:]+):[^/@]*@/, "$1:•••@");
  for (const key of SENSITIVE_KEYS) {
    out = out.replace(new RegExp("([?&]" + key + "=)[^&#]*", "gi"), "$1•••");
  }
  return out;
}
function historyEntry(result, now) {
  const p = result.parts;
  const site = (p.scheme ? p.scheme + "://" : "") + p.host +
    (p.port ? ":" + p.port : "") + (p.path || "");
  return {url: site, score: result.score, level: result.level, ts: now};
}
function loadHistory(storage) {
  try {
    const raw = storage.getItem(HISTORY_KEY);
    const list = raw ? JSON.parse(raw) : [];
    return Array.isArray(list) ? list.filter((e) => e && typeof e.url === "string") : [];
  } catch { return []; }
}
function saveHistory(storage, list) {
  try { storage.setItem(HISTORY_KEY, JSON.stringify(list.slice(0, 50))); } catch { /* full/blocked */ }
}
function addToHistory(storage, results, now) {
  const list = loadHistory(storage);
  for (const r of results) list.unshift(historyEntry(r, now));
  const trimmed = list.slice(0, 50);
  saveHistory(storage, trimmed);
  return trimmed;
}
function buildTextReport(results, lang) {
  const t = STRINGS[lang] || STRINGS.en;
  const lines = ["LinkLens report", t.warning, ""];
  for (const r of results) {
    lines.push(redactUrl(r.url));
    lines.push(t.score + ": " + r.score + "/100 (" + (t["level_" + r.level] || r.level) + ")");
    lines.push(t.realSite.replace("{d}", r.parts.registrable || r.parts.host || "?"));
    if (!r.factors.length) lines.push("- " + t.noFactors);
    for (const f of r.factors) {
      const reason = (t["factor_" + f.code] || f.code)
        .replace("{d}", f.code.startsWith("userinfo") ? maskUserinfo(f.detail) : f.detail);
      lines.push("- +" + f.weight + " " + reason);
    }
    lines.push("");
  }
  return lines.join("\n");
}
function buildJsonReport(results) {
  return JSON.stringify(results.map((r) => ({
    url: redactUrl(r.url), score: r.score, level: r.level,
    parts: {...r.parts, userinfo: maskUserinfo(r.parts.userinfo),
      query: redactUrl("?" + r.parts.query).slice(1)},
    factors: r.factors.map((f) => ({code: f.code, weight: f.weight,
      detail: f.code.startsWith("userinfo") ? maskUserinfo(f.detail) : f.detail})),
  })), null, 2);
}

if (typeof module !== "undefined" && module.exports) {
  module.exports = {STRINGS, maskUserinfo, redactUrl, historyEntry, loadHistory,
    saveHistory, addToHistory, buildTextReport, buildJsonReport, HISTORY_KEY};
}

if (typeof document !== "undefined") {
  const analyzer = window.LinkLensAnalyzer;
  let lang = "en";
  try {
    const saved = localStorage.getItem(LANG_KEY);
    if (saved === "fa" || saved === "en") lang = saved;
    else if ((navigator.language || "").startsWith("fa")) lang = "fa";
  } catch { /* storage unavailable */ }
  let lastResults = [];
  const $ = (id) => document.getElementById(id);
  const t = (key) => (STRINGS[lang] && STRINGS[lang][key]) || STRINGS.en[key] || key;

  function applyLang() {
    document.documentElement.lang = lang;
    document.documentElement.dir = lang === "fa" ? "rtl" : "ltr";
    document.querySelectorAll("[data-i18n]").forEach((el) => {
      el.textContent = t(el.getAttribute("data-i18n"));
    });
    document.querySelectorAll("[data-i18n-ph]").forEach((el) => {
      el.setAttribute("placeholder", t(el.getAttribute("data-i18n-ph")));
    });
    $("lang-en").setAttribute("aria-pressed", String(lang === "en"));
    $("lang-fa").setAttribute("aria-pressed", String(lang === "fa"));
    try { localStorage.setItem(LANG_KEY, lang); } catch { /* ignore */ }
    renderResults();
    renderHistory();
  }

  function dangerParts(r) {
    const codes = new Set(r.factors.map((f) => f.code));
    return {
      scheme: codes.has("http") || codes.has("odd_scheme"),
      userinfo: codes.has("userinfo"),
      subdomain: codes.has("brand_in_subdomain") || codes.has("many_subdomains") ||
        r.parts.subdomain.includes("xn--"),
      domain: codes.has("punycode") || codes.has("mixed_script") || codes.has("ip_host") ||
        codes.has("brand_domain_unofficial") || codes.has("brand_in_domain") ||
        codes.has("typosquat") || codes.has("lookalike") || codes.has("shortener"),
      tld: codes.has("risky_tld"),
      port: codes.has("unusual_port"),
      path: codes.has("brand_in_path"),
      query: codes.has("brand_in_query") || codes.has("sensitive_params") ||
        codes.has("redirect_param"),
    };
  }

  function renderResults() {
    const wrap = $("results");
    wrap.replaceChildren();
    $("results-wrap").hidden = lastResults.length === 0;
    for (const r of lastResults) {
      const card = document.createElement("article");
      card.className = "card";
      const urlEl = document.createElement("p");
      urlEl.className = "url";
      urlEl.textContent = redactUrl(r.url);
      card.appendChild(urlEl);

      const row = document.createElement("div");
      row.className = "score-row";
      const num = document.createElement("span");
      num.className = "score-num level-" + r.level;
      num.textContent = String(r.score) + "/100";
      const bar = document.createElement("div");
      bar.className = "bar";
      bar.setAttribute("role", "img");
      bar.setAttribute("aria-label", t("score") + " " + r.score + "/100");
      const fill = document.createElement("div");
      fill.className = "bar-" + r.level;
      fill.style.width = r.score + "%";
      bar.appendChild(fill);
      const level = document.createElement("strong");
      level.className = "level-" + r.level;
      level.textContent = t("score") + ": " + t("level_" + r.level);
      row.append(num, bar, level);
      card.appendChild(row);

      const real = document.createElement("p");
      real.textContent = t("realSite").replace("{d}",
        r.parts.registrable || r.parts.host || "?");
      card.appendChild(real);

      const danger = dangerParts(r);
      const chips = document.createElement("div");
      chips.className = "chips";
      chips.setAttribute("aria-label", t("breakdown"));
      const shown = [
        ["scheme", r.parts.scheme], ["userinfo", maskUserinfo(r.parts.userinfo)],
        ["subdomain", r.parts.subdomain], ["domain", r.parts.domain],
        ["tld", r.parts.tld], ["port", r.parts.port],
        ["path", r.parts.path], ["query", redactUrl("?" + r.parts.query).slice(1)],
      ];
      for (const [name, value] of shown) {
        if (!value) continue;
        const chip = document.createElement("span");
        chip.className = "chip" + (danger[name] ? " danger" : "");
        const label = document.createElement("b");
        label.textContent = t("part_" + name);
        const val = document.createElement("span");
        val.textContent = value;
        chip.append(label, val);
        chips.appendChild(chip);
      }
      card.appendChild(chips);

      if (!r.factors.length) {
        const p = document.createElement("p");
        p.textContent = t("noFactors");
        card.appendChild(p);
      } else {
        const list = document.createElement("ul");
        list.className = "factors";
        for (const f of r.factors) {
          const li = document.createElement("li");
          const w = document.createElement("span");
          w.className = "weight";
          w.textContent = "+" + f.weight + " ";
          const reason = document.createElement("span");
          reason.textContent = t("factor_" + f.code).replace("{d}",
            f.code.startsWith("userinfo") ? maskUserinfo(f.detail) : f.detail);
          li.append(w, reason);
          list.appendChild(li);
        }
        card.appendChild(list);
      }
      wrap.appendChild(card);
    }
  }

  function historyOn() {
    try { return localStorage.getItem(HISTORY_ON_KEY) === "1"; } catch { return false; }
  }
  function renderHistory() {
    $("history-toggle").checked = historyOn();
    const list = loadHistory(localStorage);
    const wrap = $("history-list");
    wrap.replaceChildren();
    $("history-clear").hidden = list.length === 0;
    if (!list.length) {
      const p = document.createElement("p");
      p.className = "muted";
      p.textContent = t("historyEmpty");
      wrap.appendChild(p);
      return;
    }
    list.forEach((entry, idx) => {
      const row = document.createElement("div");
      row.className = "history-item";
      const url = document.createElement("span");
      url.className = "h-url";
      url.textContent = entry.url;
      const meta = document.createElement("span");
      meta.className = "level-" + entry.level;
      meta.textContent = entry.score + "/100 " + t("level_" + entry.level);
      const del = document.createElement("button");
      del.type = "button";
      del.textContent = t("historyDelete");
      del.addEventListener("click", () => {
        const current = loadHistory(localStorage);
        current.splice(idx, 1);
        saveHistory(localStorage, current);
        renderHistory();
      });
      row.append(url, meta, del);
      wrap.appendChild(row);
    });
  }

  async function analyze() {
    const text = $("input").value.slice(0, 100000);
    let results = null;
    const invoke = window.__TAURI__ && window.__TAURI__.core && window.__TAURI__.core.invoke;
    if (invoke) {
      try {
        results = await invoke("analyze", {text});
        $("engine").textContent = t("engineRust");
      } catch { results = null; }
    }
    if (!results) {
      results = analyzer.analyzeText(text);
      $("engine").textContent = t("engineJs");
    }
    lastResults = results;
    $("status").textContent = results.length
      ? t("found").replace("{n}", String(results.length)) : t("noLinks");
    renderResults();
    if (results.length && historyOn()) {
      addToHistory(localStorage, results, Date.now());
      renderHistory();
    }
  }

  function download(name, content, type) {
    const blob = new Blob([content], {type});
    const a = document.createElement("a");
    a.href = URL.createObjectURL(blob);
    a.download = name;
    document.body.appendChild(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(a.href), 1000);
  }

  $("analyze").addEventListener("click", analyze);
  $("input").addEventListener("keydown", (e) => {
    if ((e.ctrlKey || e.metaKey) && e.key === "Enter") analyze();
  });
  $("clear").addEventListener("click", () => {
    $("input").value = "";
    lastResults = [];
    $("status").textContent = "";
    renderResults();
  });
  $("sample").addEventListener("click", () => {
    $("input").value = "Your account is locked! Verify now: " +
      "https://paypal.secure-login.xyz/verify and real one https://www.paypal.com/";
    analyze();
  });
  $("lang-en").addEventListener("click", () => { lang = "en"; applyLang(); });
  $("lang-fa").addEventListener("click", () => { lang = "fa"; applyLang(); });
  $("export-json").addEventListener("click", () =>
    download("linklens-report.json", buildJsonReport(lastResults), "application/json"));
  $("export-text").addEventListener("click", () =>
    download("linklens-report.txt", buildTextReport(lastResults, lang), "text/plain"));
  $("copy-report").addEventListener("click", async () => {
    try {
      await navigator.clipboard.writeText(buildTextReport(lastResults, lang));
      $("status").textContent = t("copied");
    } catch { /* clipboard unavailable */ }
  });
  $("print").addEventListener("click", () => window.print());
  $("history-toggle").addEventListener("change", (e) => {
    try { localStorage.setItem(HISTORY_ON_KEY, e.target.checked ? "1" : "0"); }
    catch { /* ignore */ }
    renderHistory();
  });
  $("history-clear").addEventListener("click", () => {
    saveHistory(localStorage, []);
    renderHistory();
  });

  applyLang();

  // Web build only: register the offline service worker (absent in Tauri).
  if (!window.__TAURI__ && "serviceWorker" in navigator &&
      location.protocol.startsWith("http")) {
    navigator.serviceWorker.register("sw.js").catch(() => { /* not the web build */ });
  }
}
