// Dev-only helper: print the CSP hash for the inline theme script in
// frontend/index.html, so tauri.conf.json can allow exactly that script under
// `script-src 'self'` without enabling 'unsafe-inline'.
// Run with: node scripts/csp-hash.mjs
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";

// Optional first argument: a built index.html to hash instead of the source.
const target = process.argv[2]
  ? path.resolve(process.argv[2])
  : path.resolve(import.meta.dirname, "..", "index.html");
const html = fs.readFileSync(target, "utf8");

// The first <script> without attributes is the theme bootstrap.
const match = /<script>([\s\S]*?)<\/script>/.exec(html);
if (!match) {
  console.error("no inline script found in index.html");
  process.exit(1);
}

const digest = crypto.createHash("sha256").update(match[1], "utf8").digest("base64");
console.log(`'sha256-${digest}'`);
