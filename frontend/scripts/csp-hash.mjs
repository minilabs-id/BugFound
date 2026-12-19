// Dev-only helper: print the CSP hash for any inline bootstrap script in
// frontend/index.html so tauri.conf.json can allow exactly that script under
// `script-src 'self'` without enabling 'unsafe-inline'. The app currently has
// no inline script (dark-only, no pre-paint theme bootstrap); in that case the
// helper reports that no hash is needed.
// Run with: node scripts/csp-hash.mjs
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";

// Optional first argument: a built index.html to hash instead of the source.
const target = process.argv[2]
  ? path.resolve(process.argv[2])
  : path.resolve(import.meta.dirname, "..", "index.html");
const html = fs.readFileSync(target, "utf8");

// The first <script> without attributes would be an inline bootstrap.
const match = /<script>([\s\S]*?)<\/script>/.exec(html);
if (!match) {
  console.log("no inline script; script-src 'self' needs no hash");
  process.exit(0);
}

const digest = crypto.createHash("sha256").update(match[1], "utf8").digest("base64");
console.log(`'sha256-${digest}'`);
