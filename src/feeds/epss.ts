// FIRST EPSS adapter: the daily CSV only (the API is not meant for bulk copies), full replace of table epss.

import { gunzipSync } from "node:zlib";
import { tx } from "../core/db.ts";
import type { EpssRow } from "../core/types.ts";
import { type AdapterResult, type FeedAdapter, type FeedDef, type FeedRun, FeedError, TouchSet, advisoriesForCves, checkShrink, downloadToCache, readVerified, shrinkOf, unchangedResult } from "./adapter.ts";

export const EPSS_URL = "https://epss.empiricalsecurity.com/epss_scores-current.csv.gz";
const MAX_CSV_BYTES = 256_000_000;
/** Priority thresholds of the engine (ARCHITEKTURA §5.4). Crossing one makes an advisory "touched". */
const THRESHOLDS = [0.1, 0.5];
const CVE_RE = /^CVE-\d{4}-\d{4,}$/;

export function epssFeedDef(): FeedDef {
  return { id: "epss", sourceId: "epss", label: "FIRST EPSS", url: EPSS_URL, intervalMinutes: 720, defaultEnabled: true, auto: true, adapter: new EpssAdapter() };
}

export interface EpssParsed {
  rows: EpssRow[];
  invalid: number;
  modelVersion: string | null;
  date: string;
}

/** Parses the (decompressed) EPSS CSV. */
export function parseEpss(text: string, fallbackDate: string): EpssParsed {
  let date = fallbackDate;
  let modelVersion: string | null = null;
  const rows: EpssRow[] = [];
  let invalid = 0;
  let headerSeen = false;
  let start = 0;
  while (start < text.length) {
    let end = text.indexOf("\n", start);
    if (end < 0) end = text.length;
    const line = text.slice(start, end).replace(/\r$/, "");
    start = end + 1;
    if (!line) continue;
    if (line.startsWith("#")) {
      const mv = /model_version:([^,]+)/.exec(line);
      if (mv) modelVersion = mv[1]!.trim();
      const sd = /score_date:(\d{4}-\d{2}-\d{2})/.exec(line);
      if (sd) date = sd[1]!;
      continue;
    }
    if (!headerSeen) {
      headerSeen = true;
      if (/^cve,epss,percentile$/i.test(line.trim())) continue;
      throw new FeedError("feed.bad_format", { header: line.slice(0, 80) });
    }
    const [cve, s, p] = line.split(",");
    const score = Number(s);
    const percentile = Number(p);
    if (!cve || !CVE_RE.test(cve) || !(score >= 0 && score <= 1) || !(percentile >= 0 && percentile <= 1)) {
      invalid++;
      continue;
    }
    rows.push({ cveId: cve, score, percentile, date });
  }
  if (!headerSeen) throw new FeedError("feed.bad_format");
  for (const r of rows) r.date = date;
  return { rows, invalid, modelVersion, date };
}

const bucket = (x: number) => THRESHOLDS.filter((t) => x >= t).length;

class EpssAdapter implements FeedAdapter {
  async run(r: FeedRun): Promise<AdapterResult> {
    const count = () => r.db.query<{ n: number }, []>("SELECT count(*) AS n FROM epss").get()?.n ?? 0;
    const dl = await downloadToCache(r, EPSS_URL, "epss.csv.gz", "both", 64_000_000);
    if (dl.notModified || dl.sameHash) return unchangedResult(count(), dl.bytes, { etag: dl.etag, lastModified: dl.lastModified });
    r.progress("parse", 0, null);
    const raw = readVerified(r, dl);
    let text: string;
    try {
      text = gunzipSync(raw, { maxOutputLength: MAX_CSV_BYTES }).toString("utf8");
    } catch {
      throw new FeedError("feed.bad_format", { reason: "gzip" });
    }
    const parsed = parseEpss(text, new Date(r.now).toISOString().slice(0, 10));
    const old = new Map<string, number>();
    for (const row of r.db.query<{ cve_id: string; score: number }, []>("SELECT cve_id, score FROM epss").iterate()) old.set(row.cve_id, row.score);
    const shrink = shrinkOf(old.keys(), new Set(parsed.rows.map((e) => e.cveId)));
    checkShrink(r, shrink);
    if (parsed.rows.length === 0) throw new FeedError("feed.invalid_records", { invalid: parsed.invalid });
    let added = 0;
    let changed = 0;
    const crossed = new Set<string>();
    r.progress("store", 0, parsed.rows.length);
    tx(r.db, () => {
      r.db.run("DELETE FROM epss");
      const ins = r.db.query("INSERT OR REPLACE INTO epss (cve_id, score, percentile, date) VALUES (?, ?, ?, ?)");
      for (const e of parsed.rows) {
        ins.run(e.cveId, e.score, e.percentile, e.date);
        const before = old.get(e.cveId);
        if (before === undefined) {
          added++;
          if (bucket(e.score) > 0) crossed.add(e.cveId);
        } else {
          if (before !== e.score) changed++;
          if (bucket(before) !== bucket(e.score)) crossed.add(e.cveId);
          old.delete(e.cveId);
        }
      }
    });
    for (const [cve, score] of old) if (bucket(score) > 0) crossed.add(cve);
    const touched = new TouchSet();
    advisoriesForCves(r.db, crossed, touched);
    return {
      outcome: "updated",
      records: parsed.rows.length,
      added,
      changed,
      removed: old.size,
      bytes: dl.bytes,
      touched: touched.list(),
      invalid: parsed.invalid,
      etag: dl.etag,
      lastModified: dl.lastModified,
      sha256: dl.sha256,
      active: parsed.rows.length,
      lost: shrink.lost,
      cursor: { modelVersion: parsed.modelVersion, date: parsed.date },
    };
  }
}
