// FIRST EPSS adapter: the daily CSV only (the API is not meant for bulk copies), full replace of table epss.
//
// The CSV has ~416k rows. Every step below works in slices and gives the event loop back between them, so the
// daemon keeps answering while the file is imported (no slice should take more than a few tens of milliseconds):
// gunzip runs off the main thread, parsing and reading the old scores go in slices, and the new rows are written
// into a staging table (epss_stage) in short transactions. Readers keep seeing the previous table until one short
// transaction swaps the staging table in (DROP + RENAME). A failure or cancel before the swap drops the staging
// table and leaves the previous data untouched.

import { gunzip } from "node:zlib";
import type { Db } from "../core/db.ts";
import type { EpssRow } from "../core/types.ts";
import { type AdapterResult, type FeedAdapter, type FeedDef, type FeedRun, FeedError, TouchSet, advisoriesForCves, type ShrinkStats, checkAbort, checkShrink, downloadToCache, readVerified, unchangedResult, yieldNow } from "./adapter.ts";

export const EPSS_URL = "https://epss.empiricalsecurity.com/epss_scores-current.csv.gz";
const MAX_CSV_BYTES = 256_000_000;
/** Priority thresholds of the engine (ARCHITEKTURA §5.4). Crossing one makes an advisory "touched". */
const THRESHOLDS = [0.1, 0.5];
const CVE_RE = /^CVE-\d{4}-\d{4,}$/;
/** Lines parsed between two yields. */
const PARSE_SLICE = 25_000;
/** Rows read (old scores) or written (staging) per transaction. */
export const EPSS_CHUNK = 5_000;
/** CVEs mapped to advisories between two yields. */
const TOUCH_SLICE = 2_000;
const STAGE = "epss_stage";

export function epssFeedDef(): FeedDef {
  return { id: "epss", sourceId: "epss", label: "FIRST EPSS", url: EPSS_URL, intervalMinutes: 720, defaultEnabled: true, auto: true, adapter: new EpssAdapter() };
}

export interface EpssParsed {
  rows: EpssRow[];
  invalid: number;
  modelVersion: string | null;
  date: string;
}

/** Incremental CSV parser: feed() handles at most `max` lines per call, so a caller can yield in between. */
class EpssParser {
  private start = 0;
  private headerSeen = false;
  readonly out: EpssParsed;

  constructor(
    private text: string,
    fallbackDate: string,
  ) {
    this.out = { rows: [], invalid: 0, modelVersion: null, date: fallbackDate };
  }

  get done(): boolean {
    return this.start >= this.text.length;
  }

  feed(max: number): void {
    const { text, out } = this;
    let n = 0;
    while (this.start < text.length && n < max) {
      let end = text.indexOf("\n", this.start);
      if (end < 0) end = text.length;
      const line = text.slice(this.start, end).replace(/\r$/, "");
      this.start = end + 1;
      if (!line) continue;
      n++;
      if (line.startsWith("#")) {
        const mv = /model_version:([^,]+)/.exec(line);
        if (mv) out.modelVersion = mv[1]!.trim();
        const sd = /score_date:(\d{4}-\d{2}-\d{2})/.exec(line);
        if (sd) out.date = sd[1]!;
        continue;
      }
      if (!this.headerSeen) {
        this.headerSeen = true;
        if (/^cve,epss,percentile$/i.test(line.trim())) continue;
        throw new FeedError("feed.bad_format", { header: line.slice(0, 80) });
      }
      const [cve, s, p] = line.split(",");
      const score = Number(s);
      const percentile = Number(p);
      if (!cve || !CVE_RE.test(cve) || !(score >= 0 && score <= 1) || !(percentile >= 0 && percentile <= 1)) {
        out.invalid++;
        continue;
      }
      out.rows.push({ cveId: cve, score, percentile, date: out.date });
    }
  }

  finish(): EpssParsed {
    if (!this.headerSeen) throw new FeedError("feed.bad_format");
    for (const r of this.out.rows) r.date = this.out.date;
    return this.out;
  }
}

/** Parses the (decompressed) EPSS CSV in one go. */
export function parseEpss(text: string, fallbackDate: string): EpssParsed {
  const p = new EpssParser(text, fallbackDate);
  p.feed(Number.POSITIVE_INFINITY);
  return p.finish();
}

/** Same as parseEpss, yielding to the event loop every PARSE_SLICE lines. */
export async function parseEpssAsync(text: string, fallbackDate: string, signal?: AbortSignal): Promise<EpssParsed> {
  const p = new EpssParser(text, fallbackDate);
  while (!p.done) {
    p.feed(PARSE_SLICE);
    await yieldNow();
    checkAbort(signal);
  }
  return p.finish();
}

function gunzipAsync(buf: Buffer, maxOutputLength: number): Promise<Buffer> {
  return new Promise((resolve, reject) => gunzip(buf, { maxOutputLength }, (err, out) => (err ? reject(err) : resolve(out))));
}

/** Current scores, read in keyset slices (one short read per slice). */
export async function readEpssScores(db: Db, signal?: AbortSignal, chunk = EPSS_CHUNK * 4): Promise<Map<string, number>> {
  const out = new Map<string, number>();
  const q = db.query<{ cve_id: string; score: number }, [string, number]>("SELECT cve_id, score FROM epss WHERE cve_id > ? ORDER BY cve_id LIMIT ?");
  let cursor = "";
  for (;;) {
    const rows = q.all(cursor, chunk);
    for (const r of rows) out.set(r.cve_id, r.score);
    if (rows.length < chunk) break;
    cursor = rows[rows.length - 1]!.cve_id;
    await yieldNow();
    checkAbort(signal);
  }
  return out;
}

export interface StageOptions {
  chunk?: number;
  signal?: AbortSignal;
  /** Called after each staged chunk (progress; tests use it to fail in the middle). */
  afterChunk?: (done: number, total: number) => void | Promise<void>;
  /**
   * Called with the size of the change after staging and before the swap; throwing refuses the import (the
   * mass-disappearance guard). Counting here avoids building a set of 400k ids in one blocking step.
   */
  beforeSwap?: (s: ShrinkStats) => void;
}

const bucket = (x: number) => THRESHOLDS.filter((t) => x >= t).length;

/**
 * Replaces table epss with `rows` without blocking the event loop and without ever showing a half import:
 * rows go into epss_stage in short transactions (yielding between them), then one short transaction swaps the
 * tables. On any error before the swap the staging table is dropped and epss keeps its previous rows.
 * `old` (cve -> score) is consumed: what remains afterwards are the CVEs that left the file.
 */
export async function replaceEpss(
  db: Db,
  rows: EpssRow[],
  old: Map<string, number>,
  o: StageOptions = {},
): Promise<{ added: number; changed: number; crossed: Set<string> }> {
  const chunk = Math.max(1, o.chunk ?? EPSS_CHUNK);
  let added = 0;
  let changed = 0;
  const crossed = new Set<string>();
  const before = old.size;
  const ddl = db.query<{ sql: string }, []>("SELECT sql FROM sqlite_master WHERE type = 'table' AND name = 'epss'").get()?.sql;
  if (!ddl) throw new FeedError("feed.internal", { detail: "epss table missing" });
  // epss has no secondary indexes and no triggers (schema.ts): the swap only has to move the table itself.
  const stageDdl = ddl.replace(/^CREATE TABLE\s+("?)epss\1/i, `CREATE TABLE ${STAGE}`);
  db.run(`DROP TABLE IF EXISTS ${STAGE}`);
  db.run(stageDdl);
  try {
    const ins = db.query(`INSERT OR REPLACE INTO ${STAGE} (cve_id, score, percentile, date) VALUES (?, ?, ?, ?)`);
    for (let i = 0; i < rows.length; i += chunk) {
      const end = Math.min(rows.length, i + chunk);
      db.transaction(() => {
        for (let j = i; j < end; j++) {
          const e = rows[j]!;
          ins.run(e.cveId, e.score, e.percentile, e.date);
        }
      }).immediate();
      for (let j = i; j < end; j++) {
        const e = rows[j]!;
        const prev = old.get(e.cveId);
        if (prev === undefined) {
          added++;
          if (bucket(e.score) > 0) crossed.add(e.cveId);
        } else {
          if (prev !== e.score) changed++;
          if (bucket(prev) !== bucket(e.score)) crossed.add(e.cveId);
          old.delete(e.cveId);
        }
      }
      await o.afterChunk?.(end, rows.length);
      await yieldNow();
      checkAbort(o.signal);
    }
    const after = db.query<{ n: number }, []>(`SELECT count(*) AS n FROM ${STAGE}`).get()?.n ?? 0;
    o.beforeSwap?.({ before, after, lost: old.size });
    // The swap: one short transaction. legacy_alter_table: the advisory triggers name epss, which does not exist
    // between DROP and RENAME, and the modern RENAME would refuse to check them in that state.
    db.run("PRAGMA legacy_alter_table = ON");
    try {
      db.transaction(() => {
        db.run("DROP TABLE epss");
        db.run(`ALTER TABLE ${STAGE} RENAME TO epss`);
      }).immediate();
    } finally {
      db.run("PRAGMA legacy_alter_table = OFF");
    }
  } catch (e) {
    try {
      db.run(`DROP TABLE IF EXISTS ${STAGE}`);
    } catch {
      // the next import drops it before it starts
    }
    throw e;
  }
  for (const [cve, score] of old) if (bucket(score) > 0) crossed.add(cve);
  return { added, changed, crossed };
}

class EpssAdapter implements FeedAdapter {
  async run(r: FeedRun): Promise<AdapterResult> {
    const count = () => r.db.query<{ n: number }, []>("SELECT count(*) AS n FROM epss").get()?.n ?? 0;
    const dl = await downloadToCache(r, EPSS_URL, "epss.csv.gz", "both", 64_000_000);
    if (dl.notModified || dl.sameHash) return unchangedResult(count(), dl.bytes, { etag: dl.etag, lastModified: dl.lastModified });
    r.progress("parse", 0, null);
    const raw = readVerified(r, dl);
    let text: string;
    try {
      text = (await gunzipAsync(raw, MAX_CSV_BYTES)).toString("utf8");
    } catch {
      throw new FeedError("feed.bad_format", { reason: "gzip" });
    }
    checkAbort(r.signal);
    const parsed = await parseEpssAsync(text, new Date(r.now).toISOString().slice(0, 10), r.signal);
    const old = await readEpssScores(r.db, r.signal);
    if (parsed.rows.length === 0) {
      checkShrink(r, { before: old.size, after: 0, lost: old.size });
      throw new FeedError("feed.invalid_records", { invalid: parsed.invalid });
    }
    r.progress("store", 0, parsed.rows.length);
    let lost = 0;
    const { added, changed, crossed } = await replaceEpss(r.db, parsed.rows, old, {
      signal: r.signal,
      afterChunk: (done, total) => r.progress("store", done, total),
      beforeSwap: (s) => {
        lost = s.lost;
        checkShrink(r, s);
      },
    });
    const removed = old.size;
    const touched = new TouchSet();
    const list = [...crossed];
    for (let i = 0; i < list.length && !touched.overflow; i += TOUCH_SLICE) {
      advisoriesForCves(r.db, list.slice(i, i + TOUCH_SLICE), touched);
      if (i + TOUCH_SLICE < list.length) await yieldNow();
    }
    return {
      outcome: "updated",
      records: parsed.rows.length,
      added,
      changed,
      removed,
      bytes: dl.bytes,
      touched: touched.list(),
      invalid: parsed.invalid,
      etag: dl.etag,
      lastModified: dl.lastModified,
      sha256: dl.sha256,
      active: parsed.rows.length,
      lost,
      cursor: { modelVersion: parsed.modelVersion, date: parsed.date },
    };
  }
}
