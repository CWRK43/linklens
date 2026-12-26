// Copy the shared UI into web/ (the PWA build) and add PWA head tags.
// ui/ is the single source of truth; tests assert web/ copies are identical.
import {copyFileSync, readFileSync, writeFileSync} from "node:fs";
import {dirname, join} from "node:path";
import {fileURLToPath} from "node:url";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
for (const file of ["app.js", "analyzer.js", "styles.css"]) {
  copyFileSync(join(root, "ui", file), join(root, "web", file));
}
const pwaHead = [
  '<link rel="manifest" href="manifest.webmanifest">',
  '<meta http-equiv="Content-Security-Policy" content="default-src \'self\'; script-src \'self\'; style-src \'self\'; img-src \'self\' data: blob:; connect-src \'self\'; worker-src \'self\'; manifest-src \'self\'; object-src \'none\'; base-uri \'none\'; form-action \'none\'">',
  '<meta name="theme-color" content="#0a0f1e">',
  '<link rel="icon" href="icon-192.png" type="image/png">',
  '<link rel="apple-touch-icon" href="apple-touch-icon.png">',
  '<meta name="description" content="LinkLens — offline suspicious-link analyzer. Phishing risk score with transparent reasons. Bilingual EN/FA.">',
].join("\n");
const html = readFileSync(join(root, "ui", "index.html"), "utf8")
  .replace('<link rel="stylesheet" href="styles.css">',
    '<link rel="stylesheet" href="styles.css">\n' + pwaHead);
writeFileSync(join(root, "web", "index.html"), html);
console.log("web/ synced from ui/");
