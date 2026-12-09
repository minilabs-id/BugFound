// Dev-only check: every className token used by a component must exist in the
// stylesheet. Catches typos that tsc cannot see (a class is just a string).
// Run with: node scripts/check-classes.mjs
import fs from "node:fs";
import path from "node:path";

const root = path.resolve(import.meta.dirname, "..", "src");

function walk(dir) {
  return fs.readdirSync(dir, { withFileTypes: true }).flatMap((entry) => {
    const full = path.join(dir, entry.name);
    return entry.isDirectory() ? walk(full) : [full];
  });
}

const css = fs.readFileSync(path.join(root, "styles", "global.css"), "utf8");
const components = walk(root).filter((file) => file.endsWith(".tsx"));
const used = new Set();

for (const file of components) {
  const text = fs.readFileSync(file, "utf8");
  for (const match of text.matchAll(/className=(?:"([^"]*)"|\{`([^`]*)`\})/g)) {
    const raw = (match[1] ?? match[2] ?? "").replace(/\$\{[^}]*\}/g, " ");
    for (const token of raw.split(/\s+/).filter(Boolean)) used.add(token);
  }
}

// Semantic hooks that intentionally carry no styling of their own: they mark
// a state for tests and for future rules, so a stylesheet rule would be noise.
const SEMANTIC = new Set(["message-assistant", "streaming"]);

const missing = [...used].filter((token) => !SEMANTIC.has(token) && !css.includes(`.${token}`));
console.log(`classes used: ${used.size}`);
console.log(`missing in global.css: ${missing.length ? missing.join(", ") : "(none)"}`);
process.exitCode = missing.length ? 1 : 0;
