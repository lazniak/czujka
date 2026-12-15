// Manual benchmark on a COPY of a real database (never the live one: it migrates and writes).
//   bun test/engine/bench-real.ts <copy.db> [--after] [--out result.json] [--no-matrix] [--no-integrity]
//   bun test/engine/bench-real.ts --compare before.json after.json      (markdown table for the docs)
// A database at schema 1 is measured with the 0.1 code paths ("before"; with --after it is migrated first): the engine falls back to the old queries
// and the old statistics / self-check queries run as in 0.1. Otherwise migration 2 runs, the search helpers are
// built (timed) and the new paths are measured ("after"). Each query runs twice (cold-ish, warm). Not a test file.

import { Database } from "bun:sqlite";
import { readFileSync, writeFileSync } from "node:fs";
import { Bus } from "../../src/core/bus.ts";
import { DEFAULT_SETTINGS } from "../../src/core/config.ts";
import type { AdvisorySearch, Core, Modules } from "../../src/core/contracts.ts";
import { migrate, schemaVersion, parseJson } from "../../src/core/db.ts";
import { createLogger } from "../../src/core/log.ts";
import { resolvePaths } from "../../src/core/paths.ts";
import { createEngine } from "../../src/engine/index.ts";
import { SearchIndex } from "../../src/engine/search.ts";
import { createScanner } from "../../src/scan/index.ts";
import { createRunner } from "../../src/platform/runner.ts";
import { CHECKS } from "../../src/selfcheck/checks.ts";
import { FakeFeeds, FakePlatform } from "./helpers.ts";
import { tmpdir } from "node:os";
import { join } from "node:path";

interface Row {
  name: string;
  ms1: number;
  ms2: number;
  note?: string;
}

const argv = process.argv.slice(2);
if (argv[0] === "--compare") {
  compare(argv[1]!, argv[2]!);
  process.exit(0);
}
const file = argv[0];
if (!file) {
  console.error("usage: bun test/engine/bench-real.ts <copy.db> [--after] [--out x.json] [--no-matrix] [--no-integrity]");
  process.exit(2);
}
const outFile = argv.includes("--out") ? argv[argv.indexOf("--out") + 1] : null;
const matrix = !argv.includes("--no-matrix");
const integrity = !argv.includes("--no-integrity");

const db = new Database(file, { create: false, readwrite: true });
db.run("PRAGMA busy_timeout = 5000");
db.run("PRAGMA journal_mode = WAL");
db.run("PRAGMA synchronous = NORMAL");
db.run("PRAGMA temp_store = MEMORY");
db.run("PRAGMA cache_size = -65536");
// "before": schema 1 measured with the old query paths (the engine falls back while the search helpers are absent);
// --after on a schema 1 copy runs migration 2 and the background build (timed) first.
const before = schemaVersion(db) < 2 && !argv.includes("--after");
if (before) {
  // the engine reads this column (migration 2); added alone so the 0.1 query paths can be measured
  const cols = db.query<{ name: string }, []>("PRAGMA table_info(project)").all().map((c) => c.name);
  if (!cols.includes("last_scan_warnings")) db.run("ALTER TABLE project ADD COLUMN last_scan_warnings TEXT NOT NULL DEFAULT '[]'");
}
const rows: Row[] = [];
const info: Record<string, unknown> = { file, mode: before ? "before (schema 1, 0.1 queries)" : "after (schema 2)", at: new Date().toISOString() };

if (!before) {
  const size0 = Bun.file(file).size;
  const t0 = performance.now();
  migrate(db);
  info.migrationMs = Math.round(performance.now() - t0);
  const si = new SearchIndex(db);
  let longest = 0;
  let steps = 0;
  const tb = performance.now();
  while (!si.ready) {
    const t = performance.now();
    si.step();
    longest = Math.max(longest, performance.now() - t);
    steps++;
  }
  if (steps) {
    info.buildMs = Math.round(performance.now() - tb);
    info.buildSteps = steps;
    info.buildLongestStepMs = Math.round(longest);
    db.run("PRAGMA wal_checkpoint(TRUNCATE)");
    info.sizeDeltaMb = Math.round(((Bun.file(file).size - size0) / 1048576) * 10) / 10;
  }
}

const bus = new Bus();
const core: Core = {
  db,
  bus,
  log: createLogger({ stderr: false, level: "error" }),
  paths: resolvePaths(join(tmpdir(), "czujka-bench")),
  setting: (k) => DEFAULT_SETTINGS[k] as never,
  now: () => Date.now(),
};
const feeds = new FakeFeeds();
for (const r of db.query<{ feed_id: string; last_success_at: number | null }, []>("SELECT feed_id, last_success_at FROM feed_state WHERE source_id = 'osv' AND last_success_at IS NOT NULL").all()) {
  feeds.okFeed(r.feed_id.slice(4), r.last_success_at!);
}
const scanner = createScanner(core);
const engine = createEngine(core, { feeds, scanner, platform: new FakePlatform() });

function time(name: string, fn: () => unknown, note?: string): unknown {
  let res: unknown;
  const t1 = performance.now();
  res = fn();
  const ms1 = performance.now() - t1;
  const t2 = performance.now();
  res = fn();
  const ms2 = performance.now() - t2;
  const n = note ?? (typeof res === "string" || typeof res === "number" ? `wynik ${res}` : undefined);
  rows.push({ name, ms1: Math.round(ms1), ms2: Math.round(ms2), note: n });
  console.log(`${String(Math.round(ms1)).padStart(7)} ${String(Math.round(ms2)).padStart(7)}  ${name}${n ? `  (${n})` : ""}`);
  return res;
}

const search = (name: string, q: AdvisorySearch) =>
  time(`search ${name}`, () => {
    const r = engine.searchAdvisories(q) as ReturnType<typeof engine.searchAdvisories> & Record<string, unknown>;
    const flags = ["totalCapped", "totalApprox", "rankApprox", "partial"].filter((k) => r[k]).join(",");
    return `${r.total}${flags ? ` ${flags}` : ""}`;
  });

console.log(`mode: ${info.mode}`);
for (const [k, v] of Object.entries(info)) if (k !== "mode") console.log(`  ${k}: ${v}`);
console.log("    1st     2nd  query");

// ---------------------------------------------------------------- the seven measurements from the task
search("ecosystem=npm severity=critical limit=20", { ecosystem: "npm", severity: ["critical"], limit: 20 });
search("sort=epss limit=20", { sort: "epss", limit: 20 });
search("malicious=true limit=20", { malicious: true, limit: 20 });
search("kev=true limit=20", { kev: true, limit: 20 });

if (before) {
  time("stats (first, no cache)", () => legacyStats(db), "0.1 queries");
} else {
  // a fresh engine has no result in memory: the first call answers from meta or starts the background job
  db.run("DELETE FROM meta WHERE key = 'stats.public'");
  const e2 = createEngine(core, { feeds, scanner, platform: new FakePlatform() });
  const t = performance.now();
  const first = e2.stats() as unknown as { pending?: boolean };
  const firstMs = performance.now() - t;
  // finish the background computation, measuring each step
  let longest = 0;
  let total = firstMs;
  for (let i = 0; i < 100; i++) {
    const t1 = performance.now();
    const s = e2.stats() as unknown as { pending?: boolean };
    const d = performance.now() - t1;
    total += d;
    longest = Math.max(longest, d);
    if (!s.pending) break;
    Bun.sleepSync(20);
  }
  rows.push({ name: "stats (first, no stored result)", ms1: Math.round(firstMs), ms2: Math.round(longest), note: `pending=${!!first.pending}; whole computation ${Math.round(total)} ms in steps` });
  console.log(`${String(Math.round(firstMs)).padStart(7)} ${String(Math.round(longest)).padStart(7)}  stats (first)  total ${Math.round(total)} ms`);
  time("stats (stored result)", () => e2.stats());
  e2.stop();
}

if (integrity) {
  if (before) {
    const t = performance.now();
    const r = db.query<{ integrity_check: string }, []>("PRAGMA integrity_check").all();
    db.query("PRAGMA foreign_key_check").all();
    const ms = Math.round(performance.now() - t);
    rows.push({ name: "selfcheck db.integrity", ms1: ms, ms2: ms, note: `in the daemon thread, result ${r[0]?.integrity_check}` });
    console.log(`${String(ms).padStart(7)}          selfcheck db.integrity (in process)`);
  } else {
    for (const quick of [false, true]) {
      if (quick) db.run("INSERT OR REPLACE INTO meta (key, value) VALUES ('selfcheck.integrity_full_at', ?)", [String(Date.now())]);
      else db.run("DELETE FROM meta WHERE key = 'selfcheck.integrity_full_at'");
      const lag = await loopLag(async () => runCheck("db.integrity"));
      rows.push({ name: `selfcheck db.integrity (${quick ? "quick_check" : "integrity_check"})`, ms1: lag.maxLag, ms2: lag.maxLag, note: `event loop blocked max ${lag.maxLag} ms; child process wall ${lag.wall} ms; ${JSON.stringify(lag.result)}` });
      console.log(`${String(lag.maxLag).padStart(7)}          db.integrity ${quick ? "quick" : "full"}: max loop lag, wall ${lag.wall} ms ${JSON.stringify(lag.result)}`);
    }
  }
}

if (before) {
  time("selfcheck canary.malicious", () => {
    const row = db
      .query<{ id: string; ecosystem: string; name: string; versions: string }, []>(
        "SELECT ad.id AS id, af.ecosystem AS ecosystem, af.name AS name, af.versions AS versions FROM affected af JOIN advisory ad ON ad.id = af.advisory_id WHERE ad.malicious = 1 AND ad.withdrawn IS NULL ORDER BY ad.modified DESC LIMIT 1",
      )
      .get();
    return row ? engine.checkPackages([{ ecosystem: row.ecosystem, name: row.name, version: parseJson<string[]>(row.versions, [])[0] ?? null }])[0]!.verdict : null;
  }, "0.1 query");
} else {
  const lag = await loopLag(async () => runCheck("canary.malicious"));
  const lag2 = await loopLag(async () => runCheck("canary.malicious"));
  rows.push({ name: "selfcheck canary.malicious", ms1: lag.wall, ms2: lag2.wall, note: JSON.stringify(lag.result) });
  console.log(`${String(lag.wall).padStart(7)} ${String(lag2.wall).padStart(7)}  selfcheck canary.malicious ${JSON.stringify(lag.result)}`);
}

// ---------------------------------------------------------------- explorer: defaults, sorts, text
search("default (no filters)", {});
search("offset=5000 limit=50", { offset: 5000, limit: 50 });
for (const sort of ["published", "modified", "severity", "epss"] as const) for (const order of ["asc", "desc"] as const) search(`sort=${sort} ${order}`, { sort, order, limit: 20 });
for (const q of ["injection", "code", "malicious", "deseriali*", "lodash", "CVE-2021-44228", "GHSA-jfh8-c2jp-5v3q", '"remote code execution"', "sql injection", "prototype pollution"]) {
  search(`q=${q}`, { q, limit: 20 });
}
search("q=code sort=published", { q: "code", sort: "published", limit: 20 });
search("q=code malicious=false", { q: "code", malicious: false, limit: 20 });
search("q=code ecosystem=Pub", { q: "code", ecosystem: "Pub", limit: 20 });
search("q=code severity=low sort=epss", { q: "code", severity: ["low"], sort: "epss", limit: 20 });
search("q=injection ecosystem=npm sort=severity", { q: "injection", ecosystem: "npm", sort: "severity", limit: 20 });
search("q=injection kev=true", { q: "injection", kev: true, limit: 20 });
search("package=lodash (no ecosystem)", { package: "lodash", limit: 20 });
search("ecosystem=npm package=lodash", { ecosystem: "npm", package: "lodash", limit: 20 });
search("affectsMe=true", { affectsMe: true, limit: 20 });

// ---------------------------------------------------------------- every filter alone and in pairs
if (matrix) {
  const F: Array<[string, AdvisorySearch]> = [
    ["eco=npm", { ecosystem: "npm" }],
    ["eco=Pub", { ecosystem: "Pub" }],
    ["sev=critical", { severity: ["critical"] }],
    ["sev=low", { severity: ["low"] }],
    ["kev", { kev: true }],
    ["!kev", { kev: false }],
    ["mal", { malicious: true }],
    ["!mal", { malicious: false }],
    ["epss>=0.5", { epssMin: 0.5 }],
    ["epss>=0", { epssMin: 0 }],
    ["cwe=79", { cwe: "79" }],
    ["src=GHSA", { source: "GHSA" }],
    ["src=PYSEC", { source: "PYSEC" }],
    ["pub>=2025-01-01", { publishedFrom: "2025-01-01" }],
    ["pub<=2018-01-01", { publishedTo: "2018-01-01" }],
    ["mod>=2026-11-01", { modifiedFrom: "2026-11-01" }],
    ["affectsMe", { affectsMe: true }],
  ];
  const sorts: AdvisorySearch[] = [{}, { sort: "published", order: "asc" }, { sort: "severity" }, { sort: "epss" }];
  for (const [n, f] of F) for (const s of sorts) search(`[${n}] sort=${s.sort ?? "default"}${s.order ? " " + s.order : ""}`, { ...f, ...s, limit: 20 });
  for (let i = 0; i < F.length; i++)
    for (let j = i + 1; j < F.length; j++) {
      const [a, fa] = F[i]!;
      const [b, fb] = F[j]!;
      search(`[${a} + ${b}]`, { ...fa, ...fb, limit: 20 });
      search(`[${a} + ${b}] sort=epss`, { ...fa, ...fb, sort: "epss", limit: 20 });
    }
}

// ---------------------------------------------------------------- the rest of the engine
time("overview", () => engine.overview());
const project = db.query<{ id: string }, []>("SELECT id FROM project ORDER BY created_at LIMIT 1").get();
time("listFindings default", () => engine.listFindings({}).total);
time("listFindings status=open priority=P1,P2 sort=due", () => engine.listFindings({ status: ["open"], priority: ["P1", "P2"], sort: "due" }).total);
time("listFindings q=lodash", () => engine.listFindings({ q: "lodash" }).total);
if (project) time("listFindings project + q=injection", () => engine.listFindings({ projectId: project.id, q: "injection" }).total);
const popular = db.query<{ name: string; n: number }, []>("SELECT name, count(*) AS n FROM affected WHERE ecosystem = 'npm' GROUP BY name ORDER BY n DESC LIMIT 1").get();
time("packageHistory npm lodash", () => engine.packageHistory("npm", "lodash").advisories.length);
if (popular) time(`packageHistory npm ${popular.name} (${popular.n} rows)`, () => engine.packageHistory("npm", popular.name).advisories.length);
time("getAdvisory CVE-2021-44228 (alias)", () => engine.getAdvisory("CVE-2021-44228")?.id);
time("getAdvisory GHSA-jfh8-c2jp-5v3q", () => engine.getAdvisory("GHSA-jfh8-c2jp-5v3q")?.id);
const pkgs = db
  .query<{ ecosystem: string; name: string }, []>("SELECT ecosystem, name FROM (SELECT DISTINCT ecosystem, name FROM affected WHERE ecosystem IN ('npm','PyPI','Maven','Go') LIMIT 5000) ORDER BY random() LIMIT 500")
  .all();
time("checkPackages 500", () => engine.checkPackages(pkgs.map((p) => ({ ...p, version: "1.0.0" }))).length);
// a project with 1000 stored components, re-matched against the whole database
const pid = "prj_benchrematch";
db.run("DELETE FROM project WHERE id = ?", [pid]);
db.run("INSERT INTO project (id, name, path, kind, created_at, updated_at, created_by, last_scan_at, last_scan_status) VALUES (?, 'bench', NULL, 'ecosystem', ?, ?, 'bench', ?, 'ok')", [pid, Date.now(), Date.now(), Date.now()]);
const comps = db.query<{ ecosystem: string; name: string }, []>("SELECT DISTINCT ecosystem, name FROM affected WHERE ecosystem IN ('npm','PyPI') LIMIT 1000").all();
const insC = db.query("INSERT OR IGNORE INTO component (project_id, ecosystem, name, version, source_file, first_seen, last_seen) VALUES (?, ?, ?, '1.0.0', 'bench.lock', 0, 0)");
for (const c of comps) insC.run(pid, c.ecosystem, c.name);
time("rematch project with 1000 components", () => engine.rematch(pid).newFindings);
if (!before) {
  // the daemon's path: a feed update schedules a rematch of every project in slices (plus the stats refresh)
  const rematches = () => db.query<{ n: number }, []>("SELECT count(*) AS n FROM event WHERE code = 'rematch.finished'").get()!.n;
  const n0 = rematches();
  engine.start();
  const lag = await loopLag(async () => {
    bus.emit("feed.finished", { feedId: "osv:npm", outcome: "updated", records: 0, added: 0, changed: 0, removed: 0, bytes: 0, durationMs: 0, touchedAdvisories: [], touchedTruncated: false });
    const until = Date.now() + 600_000;
    while (rematches() === n0 && Date.now() < until) await Bun.sleep(20);
  });
  engine.stop();
  rows.push({ name: "feed update: background rematch of all projects (max loop lag)", ms1: lag.maxLag, ms2: lag.maxLag, note: `wall ${lag.wall} ms` });
  console.log(`${String(lag.maxLag).padStart(7)}          feed update: background rematch of all projects, max loop lag, wall ${lag.wall} ms`);
}
db.run("DELETE FROM project WHERE id = ?", [pid]);
engine.stop();

if (outFile) writeFileSync(outFile, JSON.stringify({ info, rows }, null, 2));
db.close();

// ---------------------------------------------------------------- helpers

async function runCheck(id: string) {
  const modules = { core, feeds, engine, scanner } as unknown as Modules;
  const def = CHECKS.find((c) => c.id === id)!;
  return def.run({
    modules,
    server: () => null,
    token: () => null,
    runner: createRunner(),
    env: { os: process.platform === "win32" ? "win32" : "linux", vars: {} },
    compiled: false,
    execPath: process.execPath,
    interfaces: () => [],
    probe: async () => false,
    now: () => Date.now(),
    packageJson: {},
  });
}

/** Runs fn and samples the event loop every 5 ms: the largest gap is the longest block. */
async function loopLag(fn: () => Promise<unknown>): Promise<{ maxLag: number; wall: number; result: unknown }> {
  let last = performance.now();
  let maxLag = 0;
  const iv = setInterval(() => {
    const now = performance.now();
    maxLag = Math.max(maxLag, now - last - 5);
    last = now;
  }, 5);
  const t = performance.now();
  const p = fn();
  // a synchronous fn blocks before the first sample: count that too
  maxLag = Math.max(maxLag, performance.now() - t);
  const result = await p;
  const wall = performance.now() - t;
  clearInterval(iv);
  return { maxLag: Math.round(Math.max(0, maxLag)), wall: Math.round(wall), result };
}

/** The 0.1 statistics queries (engine/public.ts before migration 2), for the "before" column. */
function legacyStats(d: Database) {
  d.query("SELECT severity, count(*) AS n FROM advisory GROUP BY severity").all();
  d.query("SELECT source, count(*) AS n FROM advisory GROUP BY source ORDER BY n DESC").all();
  d.query("SELECT ecosystem, count(DISTINCT advisory_id) AS count FROM affected GROUP BY ecosystem ORDER BY count DESC").all();
  d.query("SELECT count(*) AS n FROM advisory WHERE malicious = 1").get();
  d.query("SELECT strftime('%Y-%m', published / 1000, 'unixepoch') AS month, count(*) AS count FROM advisory WHERE published >= ? GROUP BY month ORDER BY month").all(Date.now() - 730 * 86_400_000);
  d.query("SELECT count(*) AS n, sum(ransomware) AS r FROM kev").get();
  d.query("SELECT count(*) AS n, sum(score >= 0.5) AS a50, sum(score >= 0.1) AS a10 FROM epss").get();
  return true;
}

function compare(a: string, b: string) {
  const A = JSON.parse(readFileSync(a, "utf8")) as { info: Record<string, unknown>; rows: Row[] };
  const B = JSON.parse(readFileSync(b, "utf8")) as { info: Record<string, unknown>; rows: Row[] };
  const before = new Map(A.rows.map((r) => [r.name.replace(/ \(.*\)$/, ""), r]));
  console.log("| Zapytanie | Przed (ms, 1./2.) | Po (ms, 1./2.) | Uwagi po |");
  console.log("|---|---:|---:|---|");
  for (const r of B.rows) {
    const key = r.name.replace(/ \(.*\)$/, "");
    const x = before.get(key) ?? before.get(r.name);
    console.log(`| ${r.name} | ${x ? `${x.ms1} / ${x.ms2}` : "–"} | ${r.ms1} / ${r.ms2} | ${r.note ?? ""} |`);
  }
}
