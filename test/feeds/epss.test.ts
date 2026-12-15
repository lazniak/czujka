// EPSS import in slices: the event loop never blocks for long, readers never see a half import, and a failure in
// the middle keeps the previous table.

import { afterEach, beforeEach, expect, test } from "bun:test";
import type { FeedsModule } from "../../src/core/contracts.ts";
import { EPSS_CHUNK, EPSS_URL, readEpssScores, replaceEpss } from "../../src/feeds/epss.ts";
import { createFeeds } from "../../src/feeds/index.ts";
import { createOutbound } from "../../src/feeds/outbound.ts";
import { allHosts, hostsFor } from "../../src/feeds/sources.ts";
import { FakeNet, gz, makeCore } from "./helpers.ts";

let core: ReturnType<typeof makeCore>;
let net: FakeNet;
let feeds: FeedsModule;

beforeEach(() => {
  core = makeCore({}, "czujka.db");
  net = new FakeNet();
  feeds = createFeeds(core, { outbound: createOutbound({ db: core.db, hostsFor, allHosts, transport: net.transport }) });
});
afterEach(() => {
  feeds.stopScheduler();
  core.cleanup();
});

const N = 400_000;
const cve = (i: number) => `CVE-${2000 + (i % 26)}-${String(10_000 + i).padStart(6, "0")}`;

function csv(n: number, salt: number): string {
  const lines = ["#model_version:v2026.06.15,score_date:2026-12-01T12:00:22Z", "cve,epss,percentile"];
  for (let i = 0; i < n; i++) {
    const s = ((i * 7919 + salt) % 100_000) / 100_000;
    lines.push(`${cve(i)},${s.toFixed(5)},${s.toFixed(5)}`);
  }
  return lines.join("\n") + "\n";
}

/** Largest pause between two timer callbacks while `work` runs. */
async function maxLoopGap(work: () => Promise<unknown>): Promise<{ gap: number; total: number }> {
  let last = performance.now();
  let gap = 0;
  const t = setInterval(() => {
    const now = performance.now();
    gap = Math.max(gap, now - last);
    last = now;
  }, 1);
  const t0 = performance.now();
  try {
    await work();
  } finally {
    clearInterval(t);
  }
  const now = performance.now();
  gap = Math.max(gap, now - last);
  return { gap, total: now - t0 };
}

/** What one staging transaction costs on this machine right now (median of 5). */
/** Median time of one import-sized transaction, and of the WAL checkpoint that follows a few of them. */
function chunkBaseline(): { chunk: number; checkpoint: number } {
  const db = core.db;
  db.run("CREATE TABLE IF NOT EXISTS calib (cve_id TEXT PRIMARY KEY, score REAL NOT NULL, percentile REAL NOT NULL, date TEXT NOT NULL) WITHOUT ROWID");
  const ins = db.query("INSERT OR REPLACE INTO calib VALUES (?, ?, ?, ?)");
  const times: number[] = [];
  for (let k = 0; k < 5; k++) {
    const t0 = performance.now();
    db.transaction(() => {
      for (let i = 0; i < EPSS_CHUNK; i++) ins.run(cve(k * EPSS_CHUNK + i), 0.5, 0.5, "2026-12-01");
    }).immediate();
    times.push(performance.now() - t0);
  }
  // SQLite checkpoints the WAL after a commit that grows it past 1000 pages: every writer pays that pause, and on
  // a loaded machine it is the longest one. Measured here so the limit follows the machine, not the import.
  const c0 = performance.now();
  db.run("PRAGMA wal_checkpoint(PASSIVE)");
  const checkpoint = performance.now() - c0;
  db.run("DROP TABLE calib");
  return { chunk: times.sort((a, b) => a - b)[2]!, checkpoint };
}

test("EPSS: a 400k-row import never blocks the event loop for long and swaps atomically", async () => {
  net.set(EPSS_URL, { body: gz(csv(N, 1)), etag: '"a"' });
  const first = await feeds.update("epss");
  expect(first.outcome).toBe("updated");
  expect(first.records).toBe(N);
  const before = core.db.query<{ score: number }, [string]>("SELECT score FROM epss WHERE cve_id = ?").get(cve(123))!.score;

  // Readers in the middle of the import still see the whole previous table.
  // (cheap point reads only: a count(*) over 400k rows here would itself block the loop being measured)
  let seenMidway: { last: number; score: number } | null = null;
  core.bus.on("feed.progress", (p) => {
    if (p.feedId !== "epss" || p.phase !== "store" || !p.done || seenMidway || p.done >= N) return;
    seenMidway = {
      last: core.db.query<{ n: number }, [string]>("SELECT 1 AS n FROM epss WHERE cve_id = ?").get(cve(N - 1))?.n ?? 0,
      score: core.db.query<{ score: number }, [string]>("SELECT score FROM epss WHERE cve_id = ?").get(cve(123))!.score,
    };
  });

  net.set(EPSS_URL, { body: gz(csv(N, 50_000)), etag: '"b"' });
  const base = chunkBaseline();
  const { gap, total } = await maxLoopGap(() => feeds.update("epss"));
  const limit = Math.max(150, base.chunk * 8, base.checkpoint * 2);
  console.log(`EPSS 400k: total ${total.toFixed(0)} ms, max loop gap ${gap.toFixed(1)} ms, chunk baseline ${base.chunk.toFixed(1)} ms, checkpoint ${base.checkpoint.toFixed(1)} ms, limit ${limit.toFixed(0)} ms`);
  expect(gap).toBeLessThan(limit);
  // one blocking transaction for the whole file would be at least N / EPSS_CHUNK baselines long
  expect(gap).toBeLessThan((base.chunk * N) / EPSS_CHUNK / 4);
  expect(seenMidway).not.toBeNull();
  expect(seenMidway!).toEqual({ last: 1, score: before });
  const after = core.db.query<{ score: number }, [string]>("SELECT score FROM epss WHERE cve_id = ?").get(cve(123))!.score;
  expect(after).not.toBe(before);
  expect(core.db.query<{ n: number }, []>("SELECT count(*) AS n FROM epss").get()!.n).toBe(N);
  expect(core.db.query("SELECT name FROM sqlite_master WHERE name = 'epss_stage'").get()).toBeNull();
}, 120_000);

test("EPSS: a failure in the middle of the import leaves the previous data intact", async () => {
  const rows = (salt: number, n: number) => Array.from({ length: n }, (_, i) => ({ cveId: cve(i), score: ((i + salt) % 100) / 100, percentile: 0.5, date: "2026-12-01" }));
  await replaceEpss(core.db, rows(1, 30_000), new Map());
  const snapshot = core.db.query<{ cve_id: string; score: number }, []>("SELECT cve_id, score FROM epss ORDER BY cve_id").all();
  expect(snapshot.length).toBe(30_000);

  let chunks = 0;
  const old = await readEpssScores(core.db);
  await expect(
    replaceEpss(core.db, rows(7, 40_000), old, {
      chunk: 4_000,
      afterChunk: () => {
        if (++chunks === 3) throw new Error("disk full");
      },
    }),
  ).rejects.toThrow("disk full");
  expect(core.db.query<{ cve_id: string; score: number }, []>("SELECT cve_id, score FROM epss ORDER BY cve_id").all()).toEqual(snapshot);
  expect(core.db.query("SELECT name FROM sqlite_master WHERE name = 'epss_stage'").get()).toBeNull();

  // a cancel in the middle (shutdown) is the same: previous table, no staging table
  const ac = new AbortController();
  await expect(replaceEpss(core.db, rows(9, 40_000), await readEpssScores(core.db), { chunk: 4_000, signal: ac.signal, afterChunk: (d) => (d >= 8_000 ? ac.abort() : undefined) })).rejects.toThrow("feed.aborted");
  expect(core.db.query<{ cve_id: string; score: number }, []>("SELECT cve_id, score FROM epss ORDER BY cve_id").all()).toEqual(snapshot);

  // and a later import works (a leftover staging table from a crash is dropped first)
  core.db.run("CREATE TABLE epss_stage (x)");
  const r = await replaceEpss(core.db, rows(3, 10_000), await readEpssScores(core.db));
  expect(r.added).toBe(0);
  expect(core.db.query<{ n: number }, []>("SELECT count(*) AS n FROM epss").get()!.n).toBe(10_000);
  // the advisory triggers that read epss still work after the swap
  core.db.run("INSERT INTO advisory (id, feed_id, source) VALUES (?, 'x', 'cve')", [cve(5)]);
  expect(core.db.query<{ epss: number }, [string]>("SELECT epss FROM adv_search WHERE id = ?").get(cve(5))!.epss).toBe(0.08);
});
