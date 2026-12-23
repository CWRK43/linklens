"use strict";
const test = require("node:test");
const assert = require("node:assert");
const fs = require("node:fs");
const path = require("node:path");
const A = require("../ui/analyzer.js");
const root = path.join(__dirname, "..");

test("shared cases.tsv (same fixture as the Rust core)", () => {
  const tsv = fs.readFileSync(path.join(root, "tests", "cases.tsv"), "utf8");
  let n = 0;
  for (const line of tsv.split("\n")) {
    if (!line.trim() || line.startsWith("#")) continue;
    n++;
    const [url, min, max, include, exclude] = line.split("\t");
    const r = A.analyzeUrl(url);
    const codes = r.factors.map((f) => f.code);
    assert.ok(r.score >= +min && r.score <= +max,
      `${url}: score ${r.score} not in ${min}..${max} (${codes})`);
    if (include !== "-") for (const c of include.split(","))
      assert.ok(codes.includes(c), `${url}: missing ${c}, got ${codes}`);
    if (exclude !== "-") for (const c of exclude.split(","))
      assert.ok(!codes.includes(c), `${url}: unexpected ${c}, got ${codes}`);
    for (const f of r.factors) assert.ok(A.FACTOR_CODES.includes(f.code));
    assert.strictEqual(r.score,
      Math.min(100, r.factors.reduce((s, f) => s + f.weight, 0)));
  }
  assert.ok(n >= 60, `fixture shrank: ${n}`);
});

test("extraction from pasted text", () => {
  assert.deepStrictEqual(
    A.extractUrls("check https://example.com/a, and www.google.com or mail " +
      "a@b.com end (https://bit.ly/x). trick google.com@evil.com done"),
    ["https://example.com/a", "www.google.com", "https://bit.ly/x",
     "google.com@evil.com"]);
  assert.deepStrictEqual(A.extractUrls("no links here"), []);
  assert.deepStrictEqual(A.extractUrls(""), []);
  const many = Array.from({length: 150}, (_, i) => `https://example.com/${i}`).join(" ");
  assert.strictEqual(A.extractUrls(many).length, 100);
});

test("parts breakdown", () => {
  const r = A.analyzeUrl("https://user@a.b.example.co.uk:8443/path?q=1");
  assert.deepStrictEqual(
    [r.parts.scheme, r.parts.userinfo, r.parts.subdomain, r.parts.domain,
     r.parts.tld, r.parts.registrable, r.parts.port, r.parts.path, r.parts.query],
    ["https", "user", "a.b", "example", "co.uk", "example.co.uk", "8443", "/path", "q=1"]);
});

test("hostile input does not throw", () => {
  for (const s of ["", "://", "https://", "https://[::1", "https://%zz/",
                   "https://exam ple.com/", "a:b:c:d",
                   "https://example.com:99999999999999999999/"]) {
    A.analyzeUrl(s);
    A.analyzeText(s);
  }
  assert.ok(A.analyzeUrl("https://example.com/" + "a".repeat(100000)).score <= 100);
});

test("web mirror analyzer is byte-identical to ui analyzer", () => {
  assert.strictEqual(fs.readFileSync(path.join(root, "web", "analyzer.js"), "utf8"),
    fs.readFileSync(path.join(root, "ui", "analyzer.js"), "utf8"));
});
