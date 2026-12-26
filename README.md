<div align="center">

# LinkLens

**Offline suspicious-link analyzer — phishing risk score with transparent reasons. The link is never opened.**

![Offline: 100% local](https://img.shields.io/badge/Offline-100%25_local-5ee0c0?style=flat-square&labelColor=0a0f1e) ![Languages: EN / FA](https://img.shields.io/badge/Languages-EN_%2F_FA-ffb454?style=flat-square&labelColor=0a0f1e) ![Built with: Rust + Tauri 2](https://img.shields.io/badge/Built_with-Rust_+_Tauri_2-ff7a59?style=flat-square&labelColor=0a0f1e) ![License: MIT](https://img.shields.io/badge/License-MIT-b9c4e8?style=flat-square&labelColor=0a0f1e) ![Telemetry: none](https://img.shields.io/badge/Telemetry-none-5ee0c0?style=flat-square&labelColor=0a0f1e)

[🌐 Web version](https://cwrk43.github.io/linklens/) · [⬇ Desktop releases](https://github.com/CWRK43/linklens/releases) · [🧰 All CWRK43 tools](https://cwrk43.github.io/) · [فارسی](README.fa.md)

</div>

---

Someone sent you a link and you are not sure about it? Paste it into LinkLens — or paste the whole message — and it breaks the link apart, shows the **real site** it leads to, and gives a risk score from 0 to 100 with every reason and its weight, in plain language.

> **A low score is NOT proof a link is safe.** LinkLens only reads the visible text of the link, fully offline. It never opens or fetches the link, so it cannot know where a shortener really leads or what a page will do. When in doubt, do not tap — go to the official site or app yourself.

## For everyone

1. Copy the suspicious link (do not tap it). You can paste a whole SMS or message; LinkLens finds every link inside.
2. Press **Analyze**. Red parts of the breakdown are the deceptive bits; the line "The real site is: …" is where the browser would actually go.
3. Read the reasons. Each one says what was found and how many points it added.
4. If it looks bad: do not enter any password or code, go to the service yourself through its official app or known address, and ask the sender through another channel.
5. You can export the report (JSON/text), copy it, or print it. Passwords and secret-like parameters are masked in exports.

## What it checks

Punycode (`xn--`) and mixed-script/homograph domains · brand names faked in subdomain, path or query · look-alike spellings (`paypa1`, `g00gle`, `rnicrosoft`) and near-misspellings (edit distance) · raw IP addresses (v4/v6, private ranges) · known shorteners · the `@` credentials trick · unusual ports · heavily-abused TLDs · tracking and secret-like query parameters · open-redirect parameters · many subdomains/hyphens · very long links · `http` or non-web protocols (`javascript:`, `data:`…) · hidden bidi/control characters · suspicious percent-encoding · pressure words (login/verify/secure…).

Healthy links stay quiet: the real brand domain and its official subdomains, Persian domains and percent-encoded Persian paths, and ordinary words that merely contain a brand (`pineapple.com`) are not flagged.

## Privacy and safety

- Fully offline: no account, no telemetry, no network requests. The pasted link is never fetched.
- History is **off by default** (links can contain private tokens). If you turn it on, only site + path are stored on your device, at most 50 entries, deletable any time.
- Pasted text is rendered as text only — a malicious link cannot inject markup into the app.
- Desktop build: Tauri 2 with a strict CSP, no plugins and empty capabilities; the single `analyze` command does pure local computation.
- Installers are unsigned, so Windows SmartScreen / macOS Gatekeeper may warn on first launch.

## Two builds, one logic

- **Desktop** (`src-tauri/` + `ui/`): Rust core in `crates/analyzer` (pure `std`, zero dependencies).
- **Web/PWA** (`web/`): same interface, installable and offline, with a JavaScript mirror of the analyzer.
- Both run the same shared test fixture (`tests/cases.tsv`, 67 cases) so the mirror cannot silently drift; a test also asserts `web/` files are byte-identical copies of `ui/`.

## Development

```sh
cargo test -p linklens-analyzer
cargo clippy -p linklens-analyzer --all-targets -- -D warnings
cargo fmt --check
node --test tests/analyzer.test.js tests/ui.test.js
node scripts/sync-web.mjs        # after editing ui/
python3 scripts/generate-icons.py
# desktop app (needs Tauri prerequisites for your OS):
cargo tauri dev --config src-tauri/tauri.conf.json
```

MIT licensed.
