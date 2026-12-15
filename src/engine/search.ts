// Search helpers (migration 2): adv_search, eco_bit, adv_cve. The migration only creates them; this module fills
// adv_search from an existing advisory table in small steps so the daemon never blocks for long, then maps the
// FTS rowids. Until it is ready the explorer uses the old (slow but correct) queries. Triggers keep the helpers in
// sync with every writer from the moment the migration ran. Details and numbers: docs/research/wydajnosc-zapytan.md.

import { shortenMalDetails } from "../core/advisory-text.ts";
import type { Db } from "../core/db.ts";
import { FTS_OLD } from "../core/schema.ts";

/** Work budget of one full-text copy step (migration 6); the event loop gets control back after it. */
const FTS_STEP_MS = 40;

// The fragments below must match migration 2 in src/core/schema.ts.
export const ECO_OVERFLOW_BIT = 62;
const ECO_OVERFLOW = "4611686018427387904"; // 1 << 62
const isCve = (x: string) => `(upper(${x}) GLOB 'CVE-[0-9][0-9][0-9][0-9]-[0-9]*' AND substr(${x}, 10) NOT GLOB '*[^0-9]*')`;
const ecosOf = (adv: string) =>
  `(SELECT coalesce(sum(DISTINCT coalesce(1 << b.bit, ${ECO_OVERFLOW})), 0) FROM affected a LEFT JOIN eco_bit b ON b.ecosystem = a.ecosystem WHERE a.advisory_id = ${adv})`;
const SEV = (x: string) => `CASE ${x} WHEN 'critical' THEN 4 WHEN 'high' THEN 3 WHEN 'medium' THEN 2 WHEN 'low' THEN 1 ELSE 0 END`;
export const SEV_RANK: Record<string, number> = { unknown: 0, low: 1, medium: 2, high: 3, critical: 4 };
export const SEV_NAMES = ["unknown", "low", "medium", "high", "critical"] as const;

export type SearchPhase = "fill" | "verify" | "repair" | "finish" | "ready";

/**
 * FTS rowid the OSV importer gives an advisory (src/feeds/osv-store.ts ftsRowid: 63-bit wyhash of the id).
 * Only a guess here: the verify phase checks it against advisory_fts and falls back to a scan when it differs.
 */
export function expectedFtsRowid(id: string): bigint {
  const h = BigInt.asUintN(63, BigInt(Bun.hash.wyhash(id, 0x637a756a6bn)));
  return h === 0n ? 1n : h;
}

/** Smallest SQLite integer, as text: the FTS rowid cursor never passes through a JS number (63-bit rowids). */
const MIN_ROWID = "-9223372036854775808";

export interface BuildProgress {
  phase: SearchPhase;
  steps: number;
  ms: number;
  rows: number;
}

export class SearchIndex {
  private phase: SearchPhase;
  private chunk = 2000;
  private epssChunk = 2000;
  private timer: ReturnType<typeof setTimeout> | null = null;
  private ecoCache: { at: number; bits: Map<string, number> } | null = null;
  /** Migration 6: "copy" while rows move from advisory_fts_old into the contentless advisory_fts. */
  private ftsPhase: "" | "copy";
  private ftsChunk = 200;
  readonly ftsProgress = { steps: 0, ms: 0, rows: 0, maxStepMs: 0 };
  readonly progress: BuildProgress;
  /** Called once when the index becomes ready (engine recomputes statistics). */
  onReady: (() => void) | null = null;

  constructor(private db: Db) {
    this.phase = this.readPhase();
    this.progress = { phase: this.phase, steps: 0, ms: 0, rows: 0 };
    this.ftsPhase = this.readFtsPhase();
  }

  private readFtsPhase(): "" | "copy" {
    try {
      const v = this.db.query<{ value: string }, [string]>("SELECT value FROM meta WHERE key = ?").get("fts.phase")?.value;
      if (v !== "copy") return "";
      // the old table must still be there (a manual drop ends the copy)
      return this.db.query("SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?").get(FTS_OLD) ? "copy" : "";
    } catch {
      return "";
    }
  }

  /**
   * The full-text table readers should query. While migration 6 copies rows, the old table (with the copied text)
   * is still complete for everything older than the migration; afterwards it is advisory_fts.
   */
  get ftsTable(): string {
    return this.ftsPhase === "copy" ? FTS_OLD : "advisory_fts";
  }

  /** True while migration 6 moves rows into the contentless full-text table. */
  get ftsMigrating(): boolean {
    return this.ftsPhase === "copy";
  }

  get ready(): boolean {
    return this.phase === "ready";
  }

  private readPhase(): SearchPhase {
    try {
      const v = this.db.query<{ value: string }, [string]>("SELECT value FROM meta WHERE key = ?").get("search.phase")?.value;
      return v === "verify" || v === "repair" || v === "finish" || v === "ready" ? v : "fill";
    } catch {
      return "ready"; // no meta table: nothing to build (should not happen after migration 2)
    }
  }

  private meta(key: string): string {
    return this.db.query<{ value: string }, [string]>("SELECT value FROM meta WHERE key = ?").get(key)?.value ?? "";
  }

  private setMeta(key: string, value: string): void {
    this.db.run("INSERT INTO meta (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value", [key, value]);
  }

  private setPhase(p: SearchPhase, cursor: string): void {
    this.setMeta("search.phase", p);
    this.setMeta("search.cursor", cursor);
    this.phase = p;
    this.progress.phase = p;
  }

  /** Ecosystem -> bit (cached for a few seconds; the table only grows). */
  ecoBits(): Map<string, number> {
    const now = Date.now();
    if (this.ecoCache && now - this.ecoCache.at < 5000) return this.ecoCache.bits;
    const bits = new Map(this.db.query<{ ecosystem: string; bit: number }, []>("SELECT ecosystem, bit FROM eco_bit").all().map((r) => [r.ecosystem, r.bit]));
    this.ecoCache = { at: now, bits };
    return bits;
  }

  /** One bounded unit of work. Returns false when there is nothing left to do. */
  step(): boolean {
    if (this.phase === "ready") return false;
    const t0 = performance.now();
    let rows = 0;
    this.db.transaction(() => {
      if (this.phase === "fill") rows = this.fillStep();
      else if (this.phase === "verify") rows = this.verifyStep();
      else if (this.phase === "repair") rows = this.repairStep();
      else this.finishStep();
    }).immediate();
    const ms = performance.now() - t0;
    this.progress.steps++;
    this.progress.ms += ms;
    this.progress.rows += rows;
    // keep each step around 40-80 ms
    if (rows > 0) {
      if (ms < 50 && this.chunk < 20_000) this.chunk = Math.ceil(this.chunk * 1.5);
      else if (ms > 120 && this.chunk > 100) this.chunk = Math.floor(this.chunk / 1.5);
    }
    const done = (this.phase as SearchPhase) === "ready";
    if (done) this.onReady?.();
    return !done;
  }

  /** Runs steps until done or the time budget is used up. */
  runFor(budgetMs: number): boolean {
    const end = performance.now() + budgetMs;
    while (this.phase !== "ready" && performance.now() < end) this.step();
    return this.ready;
  }

  /** True while background work is left (build, FTS migration, or an EPSS refresh). */
  get busy(): boolean {
    return this.phase !== "ready" || this.ftsPhase === "copy" || this.meta("search.epss_cursor") !== "";
  }

  /** Recompute adv_search.epss for every advisory with a CVE (after an EPSS update), in the background. */
  refreshEpss(): void {
    this.setMeta("search.epss_cursor", "0");
    this.startBackground();
  }

  /** One EPSS refresh step over a range of advisories that name a CVE. Returns false when done. */
  epssStep(): boolean {
    const cur = this.meta("search.epss_cursor");
    if (cur === "") return false;
    const t0 = performance.now();
    let more = true;
    this.db.transaction(() => {
      const r = this.db
        .query<{ m: number | null; n: number }, [number, number]>("SELECT max(rid) AS m, count(*) AS n FROM (SELECT DISTINCT rid FROM adv_cve WHERE rid > ? ORDER BY rid LIMIT ?)")
        .get(Number(cur) || 0, this.epssChunk);
      if (!r || r.m === null || r.n === 0) {
        this.setMeta("search.epss_cursor", "");
        more = false;
        return;
      }
      this.db.run(
        `UPDATE adv_search SET epss = x.m
         FROM (SELECT c.rid, (SELECT max(e.score) FROM adv_cve c2 JOIN epss e ON e.cve_id = c2.cve WHERE c2.rid = c.rid) AS m
               FROM (SELECT DISTINCT rid FROM adv_cve WHERE rid > ?1 AND rid <= ?2) c) AS x
         WHERE adv_search.rowid = x.rid AND adv_search.epss IS NOT x.m`,
        [Number(cur) || 0, r.m],
      );
      this.setMeta("search.epss_cursor", String(r.m));
    }).immediate();
    const ms = performance.now() - t0;
    if (ms < 40 && this.epssChunk < 20_000) this.epssChunk = Math.ceil(this.epssChunk * 1.5);
    else if (ms > 100 && this.epssChunk > 100) this.epssChunk = Math.floor(this.epssChunk / 1.5);
    return more;
  }

  /** Background work: one bounded step, then give the event loop back. */
  startBackground(): void {
    if (this.timer || !this.busy) return;
    const tick = () => {
      this.timer = null;
      let more = false;
      try {
        if (this.phase !== "ready") more = this.step() || this.busy;
        else if (this.ftsPhase === "copy") more = this.ftsStep() || this.busy;
        else more = this.epssStep();
      } catch {
        more = true; // busy (another writer): try again a bit later
      }
      if (more) {
        this.timer = setTimeout(tick, 15);
        (this.timer as { unref?: () => void }).unref?.();
      }
    };
    this.timer = setTimeout(tick, 0);
    (this.timer as { unref?: () => void }).unref?.();
  }

  /** Runs all pending background work now (tests, tools). */
  drain(): void {
    while (this.phase !== "ready") this.step();
    while (this.ftsStep());
    while (this.epssStep());
  }

  /**
   * One bounded step of migration 6: copies a slice of advisory_fts_old (in rowid order, same rowids, so the
   * adv_search.fts mapping stays valid in both tables) into the contentless advisory_fts. A row is skipped when its
   * advisory is gone or the importer has written it again since the migration (it is already in the new table).
   * Malicious-package reports are shortened on the way (advisory.details too). After the last slice the old table
   * is dropped. Returns false when there is nothing (left) to do.
   */
  ftsStep(): boolean {
    if (this.ftsPhase !== "copy") return false;
    const t0 = performance.now();
    let rows = 0;
    let seen = 0;
    let boxed = false;
    let finished = false;
    this.db.transaction(() => {
      const cursor = this.meta("fts.cursor") || MIN_ROWID;
      const slice = this.db
        .query<{ r: string; id: string | null; summary: string | null; details: string | null; packages: string | null; aliases: string | null }, [string, number]>(
          `SELECT CAST(rowid AS TEXT) AS r, id, summary, details, packages, aliases FROM ${FTS_OLD} WHERE rowid > CAST(? AS INTEGER) ORDER BY rowid LIMIT ?`,
        )
        .all(cursor, this.ftsChunk);
      if (slice.length === 0) {
        // Copy done. Dropping a table of hundreds of megabytes takes seconds, so it waits for the next start
        // (openDb, before anything listens): readers switch to advisory_fts now.
        this.setMeta("fts.phase", "drop");
        this.setMeta("fts.cursor", "");
        this.ftsPhase = "";
        finished = true;
        return;
      }
      const adv = this.db.query<{ details: string | null; map: string | null }, [string]>(
        "SELECT a.details, CAST(s.fts AS TEXT) AS map FROM advisory a LEFT JOIN adv_search s ON s.id = a.id WHERE a.id = ?",
      );
      const has = this.db.query<{ x: number }, [string]>("SELECT 1 AS x FROM advisory_fts WHERE rowid = CAST(? AS INTEGER)");
      const ins = this.db.query("INSERT INTO advisory_fts (rowid, id, summary, details, packages, aliases) VALUES (CAST(? AS INTEGER), ?, ?, ?, ?, ?)");
      const setDetails = this.db.query("UPDATE advisory SET details = ? WHERE id = ?");
      let last = cursor;
      for (const row of slice) {
        // Time box: shortening a MAL report rewrites the advisory row and its search triggers, so the cost per row
        // varies a lot. Half the budget, because the full-text index writes its new segment at commit.
        if (performance.now() - t0 > FTS_STEP_MS / 2) {
          boxed = true;
          break;
        }
        last = row.r;
        seen++;
        if (!row.id) continue;
        const a = adv.get(row.id);
        if (!a) continue; // the advisory is gone
        if (a.map !== null && a.map !== "0" && a.map !== row.r) continue; // rewritten under another rowid
        if (has.get(row.r)) continue; // rewritten by the importer since the migration
        let details = row.details;
        if (row.id.startsWith("MAL-")) {
          const short = shortenMalDetails(row.id, a.details);
          if (short !== a.details) setDetails.run(short, row.id);
          details = short;
        }
        ins.run(row.r, row.id, row.summary ?? "", details ?? "", row.packages ?? "", row.aliases ?? "");
        rows++;
      }
      this.setMeta("fts.cursor", last);
    }).immediate();
    const ms = performance.now() - t0;
    this.ftsProgress.steps++;
    this.ftsProgress.ms += ms;
    this.ftsProgress.rows += rows;
    if (!finished) {
      this.ftsProgress.maxStepMs = Math.max(this.ftsProgress.maxStepMs, ms);
      // rows per step follow the measured cost (commit included)
      if (ms > FTS_STEP_MS) this.ftsChunk = Math.max(20, Math.floor(seen * (FTS_STEP_MS / ms) * 0.8));
      else if (!boxed && ms < FTS_STEP_MS / 2) this.ftsChunk = Math.min(10_000, Math.ceil(this.ftsChunk * 1.25));
    }
    return !finished;
  }

  stopBackground(): void {
    if (this.timer) clearTimeout(this.timer);
    this.timer = null;
  }

  private fillStep(): number {
    const cursor = this.meta("search.cursor");
    if (cursor === "") this.seedEcoBits();
    const last = this.db
      .query<{ m: string | null; n: number }, [string, number]>("SELECT max(id) AS m, count(*) AS n FROM (SELECT id FROM advisory WHERE id > ? ORDER BY id LIMIT ?)")
      .get(cursor, this.chunk);
    if (!last || !last.m || last.n === 0) {
      this.setPhase("verify", "0");
      return 0;
    }
    const lo = cursor;
    const hi = last.m;
    // Row by row so the FTS rowid goes in with the insert (an UPDATE afterwards would touch every index twice).
    const ins = this.db.query(
      `INSERT INTO adv_search (id, fts, sev, cvss, published, modified, malicious, source, cwe, ecos)
       SELECT adv.id, ?2, ${SEV("adv.severity")}, adv.cvss_score, adv.published, adv.modified, adv.malicious, adv.source, nullif(adv.cwe, '[]'), ${ecosOf("adv.id")}
       FROM advisory adv WHERE adv.id = ?1
       ON CONFLICT(id) DO NOTHING`,
    );
    for (const r of this.db.query<{ id: string }, [string, string]>("SELECT id FROM advisory WHERE id > ? AND id <= ? ORDER BY id").all(lo, hi)) {
      ins.run(r.id, expectedFtsRowid(r.id));
    }
    this.db.run(
      `INSERT OR IGNORE INTO adv_cve (rid, cve)
       SELECT s.rowid, upper(s.id) FROM adv_search s WHERE s.id > ?1 AND s.id <= ?2 AND ${isCve("s.id")}
       UNION SELECT s.rowid, upper(al.alias) FROM alias al JOIN adv_search s ON s.id = al.advisory_id
         WHERE al.advisory_id > ?1 AND al.advisory_id <= ?2 AND al.kind != 'related' AND ${isCve("al.alias")}`,
      [lo, hi],
    );
    this.db.run(
      `UPDATE adv_search SET
         kev = EXISTS (SELECT 1 FROM adv_cve c JOIN kev k ON k.cve_id = c.cve WHERE c.rid = adv_search.rowid),
         epss = (SELECT max(e.score) FROM adv_cve c JOIN epss e ON e.cve_id = c.cve WHERE c.rid = adv_search.rowid)
       WHERE id > ?1 AND id <= ?2 AND EXISTS (SELECT 1 FROM adv_cve c WHERE c.rid = adv_search.rowid)`,
      [lo, hi],
    );
    this.setMeta("search.cursor", hi);
    return last.n;
  }

  private seedEcoBits(): void {
    const have = new Set(this.db.query<{ ecosystem: string }, []>("SELECT ecosystem FROM eco_bit").all().map((r) => r.ecosystem));
    let next = have.size;
    for (const r of this.db.query<{ ecosystem: string }, []>("SELECT DISTINCT ecosystem FROM affected ORDER BY ecosystem").all()) {
      if (have.has(r.ecosystem) || next >= ECO_OVERFLOW_BIT) continue;
      this.db.run("INSERT OR IGNORE INTO eco_bit (ecosystem, bit) VALUES (?, ?)", [r.ecosystem, next++]);
    }
    this.ecoCache = null;
  }

  /** Checks the expected FTS rowids (read only, unless a row does not match: then it goes back to NULL). */
  private verifyStep(): number {
    const cursor = Number(this.meta("search.cursor")) || 0;
    const r = this.db
      .query<{ m: number | null; n: number }, [number, number]>("SELECT max(rowid) AS m, count(*) AS n FROM (SELECT rowid FROM adv_search WHERE rowid > ? ORDER BY rowid LIMIT ?)")
      .get(cursor, this.chunk);
    if (!r || r.m === null || r.n === 0) {
      this.setPhase(this.hasUnmapped() ? "repair" : "finish", MIN_ROWID);
      return 0;
    }
    this.db.run(
      `UPDATE adv_search SET fts = NULL WHERE rowid > ?1 AND rowid <= ?2 AND fts > 0
         AND NOT EXISTS (SELECT 1 FROM ${this.ftsTable} f WHERE f.rowid = adv_search.fts AND f.id = adv_search.id)`,
      [cursor, r.m],
    );
    this.setMeta("search.cursor", String(r.m));
    return r.n;
  }

  /** Maps rows the verify phase could not (FTS rows written with another rowid scheme): walks advisory_fts once. */
  private repairStep(): number {
    const cursor = this.meta("search.cursor") || MIN_ROWID;
    const r = this.db
      .query<{ c: string | null; n: number }, [string, number]>(
        `SELECT CAST(max(r) AS TEXT) AS c, count(*) AS n FROM (SELECT rowid AS r FROM ${this.ftsTable} WHERE rowid > CAST(? AS INTEGER) ORDER BY rowid LIMIT ?)`,
      )
      .get(cursor, this.chunk);
    if (!r || !r.c || r.n === 0 || !this.hasUnmapped()) {
      this.setPhase("finish", "");
      return 0;
    }
    this.db.run(
      `UPDATE adv_search SET fts = f.rowid
       FROM (SELECT rowid, id FROM ${this.ftsTable} WHERE rowid > CAST(?1 AS INTEGER) AND rowid <= CAST(?2 AS INTEGER)) AS f
       WHERE adv_search.id = f.id AND adv_search.fts IS NULL`,
      [cursor, r.c],
    );
    this.setMeta("search.cursor", r.c);
    return r.n;
  }

  private finishStep(): void {
    // Rows still unmapped have no FTS row at all (0 = checked). Rows added later by raw SQL stay NULL and are
    // matched by id (slow path, only in tests and tools that bypass the importer).
    this.db.run("UPDATE adv_search SET fts = 0 WHERE fts IS NULL");
    this.db.run("PRAGMA analysis_limit = 1000");
    this.db.run("ANALYZE adv_search");
    this.db.run("ANALYZE adv_cve");
    this.setPhase("ready", "");
  }

  /** True when some rows have no FTS mapping (then FTS hits are also matched by id). Uses a partial index. */
  hasUnmapped(): boolean {
    return !!this.db.query<{ x: number }, []>("SELECT 1 AS x FROM adv_search WHERE fts IS NULL LIMIT 1").get();
  }
}
