"use strict";
const test = require("node:test");
const assert = require("node:assert");
const fs = require("node:fs");
const path = require("node:path");
const root = path.join(__dirname, "..");
const app = require("../ui/app.js");
const analyzer = require("../ui/analyzer.js");
const read = (...p) => fs.readFileSync(path.join(root, ...p), "utf8");

test("i18n parity: EN and FA have identical keys, none empty", () => {
  const en = Object.keys(app.STRINGS.en).sort();
  const fa = Object.keys(app.STRINGS.fa).sort();
  assert.deepStrictEqual(fa, en);
  for (const lang of ["en", "fa"])
    for (const [k, v] of Object.entries(app.STRINGS[lang]))
      assert.ok(typeof v === "string" && v.trim().length > 0, `${lang}.${k} empty`);
});

test("every analyzer factor has EN+FA explanation", () => {
  for (const code of analyzer.FACTOR_CODES) {
    assert.ok(app.STRINGS.en["factor_" + code], `en missing ${code}`);
    assert.ok(app.STRINGS.fa["factor_" + code], `fa missing ${code}`);
  }
});

test("every data-i18n key in index.html exists in both languages", () => {
  const html = read("ui", "index.html");
  const keys = [...html.matchAll(/data-i18n(?:-ph)?="([^"]+)"/g)].map((m) => m[1]);
  assert.ok(keys.length >= 20);
  for (const k of keys) {
    assert.ok(app.STRINGS.en[k], `en missing ${k}`);
    assert.ok(app.STRINGS.fa[k], `fa missing ${k}`);
  }
});

test("RTL: fa sets dir=rtl and lang, choice persisted", () => {
  const js = read("ui", "app.js");
  assert.match(js, /documentElement\.dir = lang === "fa" \? "rtl" : "ltr"/);
  assert.match(js, /documentElement\.lang = lang/);
  assert.match(js, /localStorage\.setItem\(LANG_KEY, lang\)/);
});

test("XSS: user text only via textContent, no innerHTML/eval/network in UI", () => {
  for (const file of [["ui", "app.js"], ["ui", "analyzer.js"],
                      ["web", "app.js"], ["web", "analyzer.js"]]) {
    const src = read(...file);
    assert.ok(!/\.innerHTML\s*[=+)]/.test(src), `${file} uses innerHTML`);
    assert.ok(!src.includes("insertAdjacentHTML"), `${file} insertAdjacentHTML`);
    assert.ok(!src.includes("document.write"), `${file} document.write`);
    assert.ok(!/\beval\s*\(/.test(src), `${file} eval`);
    assert.ok(!src.includes("XMLHttpRequest"), `${file} XHR`);
  }
  // The only fetch-like call allowed is the service worker fetching its own assets.
  assert.ok(!read("ui", "app.js").includes("fetch("));
  assert.ok(!read("ui", "analyzer.js").includes("fetch("));
  const sw = read("web", "sw.js");
  assert.match(sw, /url\.origin !== self\.location\.origin/);
});

test("history: default off, redacted, capped, deletable", () => {
  const js = read("ui", "app.js");
  assert.match(js, /HISTORY_ON_KEY\) === "1"/); // opt-in only
  const store = new Map();
  const storage = {
    getItem: (k) => (store.has(k) ? store.get(k) : null),
    setItem: (k, v) => store.set(k, v),
  };
  const results = analyzer.analyzeText(
    "https://user:secretpass@example.com/path?token=abc123 https://bit.ly/x");
  const list = app.addToHistory(storage, results, 123);
  assert.strictEqual(list.length, 2);
  const saved = store.get(app.HISTORY_KEY);
  assert.ok(!saved.includes("secretpass"), "password leaked into history");
  assert.ok(!saved.includes("abc123"), "token leaked into history");
  assert.ok(!saved.includes("token="), "query leaked into history");
  // Cap at 50.
  const many = Array.from({length: 60}, (_, i) =>
    analyzer.analyzeUrl(`https://example.com/${i}`));
  assert.strictEqual(app.addToHistory(storage, many, 1).length, 50);
  // Corrupt storage is tolerated.
  store.set(app.HISTORY_KEY, "{not json");
  assert.deepStrictEqual(app.loadHistory(storage), []);
});

test("exports mask passwords and secret parameters", () => {
  const results = analyzer.analyzeText(
    "https://user:secretpass@example.com/?token=abc123&x=1");
  for (const report of [app.buildTextReport(results, "en"),
                        app.buildTextReport(results, "fa"),
                        app.buildJsonReport(results)]) {
    assert.ok(!report.includes("secretpass"), "password in export");
    assert.ok(!report.includes("abc123"), "token in export");
  }
  const parsed = JSON.parse(app.buildJsonReport(results));
  assert.strictEqual(parsed[0].parts.userinfo, "user:•••");
  assert.match(app.buildTextReport(results, "fa"), /امتیاز خطر/);
});

test("web build mirrors ui and is installable offline", () => {
  for (const f of ["app.js", "analyzer.js", "styles.css"])
    assert.strictEqual(read("web", f), read("ui", f), `web/${f} drifted from ui/`);
  const webHtml = read("web", "index.html");
  assert.match(webHtml, /rel="manifest"/);
  // Same page as ui/ apart from the PWA head lines.
  const stripped = webHtml.split("\n")
    .filter((l) => !/manifest|theme-color|apple-touch-icon|rel="icon"|name="description"/.test(l))
    .join("\n");
  assert.strictEqual(stripped, read("ui", "index.html"));
  const manifest = JSON.parse(read("web", "manifest.webmanifest"));
  assert.strictEqual(manifest.display, "standalone");
  assert.ok(manifest.icons.some((i) => i.sizes === "512x512"));
  for (const icon of manifest.icons)
    assert.ok(fs.existsSync(path.join(root, "web", icon.src)), icon.src);
  const sw = read("web", "sw.js");
  for (const asset of ["index.html", "app.js", "analyzer.js", "styles.css"])
    assert.ok(sw.includes(asset), `sw missing ${asset}`);
});

test("tauri config: strict CSP, minimal capabilities, analyze-only", () => {
  const conf = JSON.parse(read("src-tauri", "tauri.conf.json"));
  assert.match(conf.app.security.csp, /default-src 'self'/);
  assert.match(conf.app.security.csp, /object-src 'none'/);
  assert.ok(!conf.app.security.csp.includes("https:"), "CSP allows remote");
  const caps = JSON.parse(read("src-tauri", "capabilities", "default.json"));
  assert.deepStrictEqual(caps.permissions, []);
  const lib = read("src-tauri", "src", "lib.rs");
  assert.strictEqual((lib.match(/#\[tauri::command\]/g) || []).length, 1);
  assert.match(lib, /fn analyze\(/);
});
