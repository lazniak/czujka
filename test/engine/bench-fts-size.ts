// Size of the database before and after migration 6 (contentless full-text index, shortened MAL reports), on a
// synthetic dataset shaped like the live one. Not a test: `bun test/engine/bench-fts-size.ts [advisories]`.

import { Database } from "bun:sqlite";
import { mkdtempSync, rmSync, statSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { openDb } from "../../src/core/db.ts";
import { finishFtsMigration } from "../../src/core/schema.ts";
import { SearchIndex } from "../../src/engine/search.ts";
import { buildV4Db } from "./fts-fixture.ts";

const n = Number(process.argv[2] ?? 100_000);
const dir = mkdtempSync(join(tmpdir(), "czujka-ftsbench-"));
const file = join(dir, "czujka.db");
const mb = (b: number) => (b / 1048576).toFixed(1) + " MB";

function compact(path: string): { bytes: number; tables: Record<string, number> } {
  const out = join(dir, `compact-${Date.now()}.db`);
  const d = new Database(path);
  d.run(`VACUUM INTO '${out.replace(/'/g, "''")}'`);
  d.close();
  const c = new Database(out, { readonly: true });
  const tables: Record<string, number> = {};
  try {
    for (const r of c.query<{ name: string; b: number }, []>("SELECT name, sum(pgsize) AS b FROM dbstat GROUP BY name ORDER BY b DESC LIMIT 8").all()) tables[r.name] = r.b;
  } catch {
    // no dbstat in this build
  }
  c.close();
  const bytes = statSync(out).size;
  rmSync(out, { force: true });
  return { bytes, tables };
}

let t0 = performance.now();
buildV4Db(file, { advisories: n, legacy: Math.floor(n / 100) });
console.log(`built ${n} advisories at schema 5 in ${((performance.now() - t0) / 1000).toFixed(1)} s`);
const before = compact(file);

const db = openDb({ file });
const s = new SearchIndex(db);
while (!s.ready) s.step();
t0 = performance.now();
while (s.ftsStep());
const p = s.ftsProgress;
db.close();
// next start: the old table is dropped before anything listens
const db2 = new Database(file);
const dropMs = finishFtsMigration(db2);
db2.run("PRAGMA wal_checkpoint(TRUNCATE)");
const pages = db2.query<{ page_count: number }, []>("PRAGMA page_count").get()!.page_count;
const free = db2.query<{ freelist_count: number }, []>("PRAGMA freelist_count").get()!.freelist_count;
db2.close();
const after = compact(file);

console.log(`copy: ${p.rows} rows in ${p.steps} steps, ${(p.ms / 1000).toFixed(1)} s of work, longest step ${p.maxStepMs.toFixed(0)} ms, drop of the old table at the next start ${dropMs.toFixed(0)} ms`);
console.log(`file after migration: ${mb(pages * 4096)} (${mb(free * 4096)} free pages, reused by later imports; VACUUM returns them)`);
console.log(`compacted size before: ${mb(before.bytes)}, after: ${mb(after.bytes)} (${(100 - (after.bytes / before.bytes) * 100).toFixed(0)}% smaller)`);
console.log("largest objects before:", Object.fromEntries(Object.entries(before.tables).map(([k, v]) => [k, mb(v)])));
console.log("largest objects after: ", Object.fromEntries(Object.entries(after.tables).map(([k, v]) => [k, mb(v)])));
rmSync(dir, { recursive: true, force: true });
