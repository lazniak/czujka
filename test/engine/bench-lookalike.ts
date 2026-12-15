// Manual measurement of the typosquatting hints (lookalike.ts) on real data. Not a test file. Read-only:
//   bun test/engine/bench-lookalike.ts <czujka.db> [folder ...] [--with-projects] [--list]
// The database is opened read-only (a live one is fine, WAL). Each folder is walked for lockfiles (never written, no
// project is registered); every package in them is a legitimate name by definition, so every hint on one is a false
// positive. Without --with-projects the index uses public data only (advisories and endoflife.date), the honest
// measure: with projects, names from registered repositories are known and never questioned. Also reports how many
// malicious package names of the local OSV data the hint alone would have caught (recall on real squats).

import { Database } from "bun:sqlite";
import { readdirSync, readFileSync, statSync } from "node:fs";
import { join, relative } from "node:path";
import type { Db } from "../../src/core/db.ts";
import { LookalikeIndex, LOOKALIKE_ECOSYSTEMS } from "../../src/engine/lookalike.ts";
import { findParser } from "../../src/scan/parsers/index.ts";

const argv = process.argv.slice(2);
const file = argv.find((a) => !a.startsWith("--"));
if (!file) {
  console.error("usage: bun test/engine/bench-lookalike.ts <czujka.db> [folder ...] [--with-projects] [--list]");
  process.exit(2);
}
const folders = argv.filter((a) => !a.startsWith("--") && a !== file);
const withProjects = argv.includes("--with-projects");
const list = argv.includes("--list");

const db = new Database(file, { readonly: true }) as unknown as Db;
const idx = new LookalikeIndex(db, { withProjects });
let t0 = performance.now();
let maxStep = 0;
while (idx.busy) {
  const s = performance.now();
  idx.runFor(25);
  maxStep = Math.max(maxStep, performance.now() - s);
}
const readMs = performance.now() - t0;
t0 = performance.now();
const st = idx.stats();
const buildMs = performance.now() - t0;
console.log(`index: read ${(readMs / 1000).toFixed(1)} s (longest step ${maxStep.toFixed(0)} ms), sets built in ${buildMs.toFixed(0)} ms; ${st.targets} well-known names, ${st.known} known; projects ${withProjects ? "on" : "off"}`);
for (const e of LOOKALIKE_ECOSYSTEMS) {
  const s = idx.setOf(e);
  if (s && s.size) console.log(`  ${e}: ${s.size} well-known, ${s.knownSize} known`);
}

// ---------------------------------------------------------------- recall on the malicious names of the local data

const mal = (db as unknown as Database)
  .query<{ ecosystem: string; name: string }, []>(
    "SELECT DISTINCT ecosystem, name FROM affected WHERE advisory_id GLOB 'MAL-*' AND ecosystem IN ('npm', 'PyPI', 'RubyGems', 'NuGet', 'crates.io', 'Go')",
  )
  .all();
const recall = new Map<string, { n: number; hit: number; rules: Record<string, number>; sample: string[] }>();
t0 = performance.now();
for (const r of mal) {
  let e = recall.get(r.ecosystem);
  if (!e) recall.set(r.ecosystem, (e = { n: 0, hit: 0, rules: {}, sample: [] }));
  e.n++;
  const h = idx.check(r.ecosystem, r.name);
  if (h) {
    e.hit++;
    e.rules[h.rule] = (e.rules[h.rule] ?? 0) + 1;
    if (e.sample.length < 8 && Math.random() < 0.01) e.sample.push(`${r.name} -> ${h.name} (${h.rule})`);
  }
}
const malMs = performance.now() - t0;
console.log(`\nmalicious names in local OSV data flagged by name alone (${mal.length} names, ${(malMs / mal.length).toFixed(3)} ms per name):`);
for (const [eco, e] of recall) console.log(`  ${eco}: ${e.hit} of ${e.n} (${((100 * e.hit) / e.n).toFixed(1)}%) ${JSON.stringify(e.rules)}${e.sample.length ? `\n    e.g. ${e.sample.join("; ")}` : ""}`);

// ---------------------------------------------------------------- false positives on real lockfiles

if (!folders.length) process.exit(0);
const SKIP = new Set(["node_modules", ".git", ".hg", ".svn", "target", "dist", "build", ".venv", "venv", "env", "__pycache__", "vendor", ".next", ".turbo", ".cache", "worktrees", ".gradle", "obj", "bin", "site-packages", "graphify-out", ".worktrees"]);
const LOCKS = /^(package-lock\.json|npm-shrinkwrap\.json|pnpm-lock\.yaml|yarn\.lock|bun\.lock|poetry\.lock|uv\.lock|pipfile\.lock|pdm\.lock|requirements[\w.-]*\.txt|cargo\.lock|go\.sum|composer\.lock|gemfile\.lock|packages\.lock\.json|pubspec\.lock|mix\.lock)$/i;
const names = new Map<string, { eco: string; name: string; files: Set<string> }>();
let files = 0;
function walk(root: string, dir: string, depth: number): void {
  if (depth > 7) return;
  let entries: string[];
  try {
    entries = readdirSync(dir);
  } catch {
    return;
  }
  for (const n of entries) {
    const p = join(dir, n);
    let s;
    try {
      s = statSync(p);
    } catch {
      continue;
    }
    if (s.isDirectory()) {
      if (!SKIP.has(n.toLowerCase())) walk(root, p, depth + 1);
      continue;
    }
    if (!LOCKS.test(n) || s.size > 30_000_000) continue;
    const rel = relative(root, p).replace(/\\/g, "/");
    const parser = findParser(rel);
    if (!parser) continue;
    try {
      const out = parser.parse(readFileSync(p, "utf8"), rel, {
        read: (r) => {
          try {
            return readFileSync(join(root, r), "utf8");
          } catch {
            return null;
          }
        },
      });
      files++;
      for (const c of out.components) {
        if (!LOOKALIKE_ECOSYSTEMS.includes(c.ecosystem)) continue;
        const k = `${c.ecosystem}\u0000${c.name}`;
        let e = names.get(k);
        if (!e) names.set(k, (e = { eco: c.ecosystem, name: c.name, files: new Set() }));
        e.files.add(rel);
      }
    } catch {
      // a file the parser rejects is skipped here
    }
  }
}
for (const f of folders) walk(f, f, 0);
let fired = 0;
let known = 0;
const byEco = new Map<string, { n: number; fired: number }>();
const hits: string[] = [];
t0 = performance.now();
for (const e of names.values()) {
  let b = byEco.get(e.eco);
  if (!b) byEco.set(e.eco, (b = { n: 0, fired: 0 }));
  b.n++;
  if (idx.setOf(e.eco)?.isKnown(e.name)) known++;
  const h = idx.check(e.eco, e.name);
  if (!h) continue;
  fired++;
  b.fired++;
  hits.push(`${e.eco} ${e.name} -> ${h.name} (${h.rule}${h.rule === "edit" ? ` ${h.distance}` : ""}) [${[...e.files][0]}]`);
}
const fpMs = performance.now() - t0;
console.log(`\nlockfiles: ${files} files, ${names.size} distinct packages (${known} known to the index), ${(fpMs / Math.max(1, names.size)).toFixed(3)} ms per name`);
console.log(`false positives: ${fired} of ${names.size} (${((100 * fired) / Math.max(1, names.size)).toFixed(2)}%)`);
for (const [eco, b] of byEco) console.log(`  ${eco}: ${b.fired} of ${b.n}`);
if (list || hits.length <= 60) for (const h of hits.sort()) console.log(`  ${h}`);
