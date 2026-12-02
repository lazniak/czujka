// ENISA EUVD adapter (optional, off by default): only the daily EUVD <-> CVE mapping dump.
// The API has no bulk export (about 4 300 paged requests) and no conditional requests, so it is not used.
// Rows land in table euvd with euvd_id and cve_id; the other columns stay empty in version 0.1.

import { tx } from "../core/db.ts";
import { type AdapterResult, type FeedAdapter, type FeedDef, type FeedRun, FeedError, checkShrink, downloadToCache, readVerified, shrinkOf, unchangedResult } from "./adapter.ts";

export const EUVD_MAPPING_URL = "https://euvdservices.enisa.europa.eu/api/dump/cve-euvd-mapping";
const EUVD_RE = /^EUVD-\d{4}-\d{1,9}$/;
const CVE_RE = /^CVE-\d{4}-\d{4,}$/;

export function euvdFeedDef(): FeedDef {
  return { id: "euvd", sourceId: "euvd", label: "ENISA EUVD (EUVD-CVE mapping)", url: EUVD_MAPPING_URL, intervalMinutes: 1440, defaultEnabled: false, auto: false, adapter: new EuvdAdapter() };
}

export function parseEuvdMapping(text: string): { rows: Array<{ euvdId: string; cveId: string | null }>; invalid: number } {
  const rows: Array<{ euvdId: string; cveId: string | null }> = [];
  const seen = new Set<string>();
  let invalid = 0;
  let first = true;
  for (const raw of text.split("\n")) {
    const line = raw.trim();
    if (!line) continue;
    if (first) {
      first = false;
      if (/^euvd_id\s*,\s*cve_id$/i.test(line)) continue;
      throw new FeedError("feed.bad_format", { header: line.slice(0, 80) });
    }
    const [e, c] = line.split(",").map((x) => x.trim().replace(/^"|"$/g, ""));
    if (!e || !EUVD_RE.test(e) || seen.has(e) || (c && !CVE_RE.test(c))) {
      invalid++;
      continue;
    }
    seen.add(e);
    rows.push({ euvdId: e, cveId: c || null });
  }
  return { rows, invalid };
}

class EuvdAdapter implements FeedAdapter {
  async run(r: FeedRun): Promise<AdapterResult> {
    const count = () => r.db.query<{ n: number }, []>("SELECT count(*) AS n FROM euvd").get()?.n ?? 0;
    const dl = await downloadToCache(r, EUVD_MAPPING_URL, "euvd-mapping.csv", "none", 128_000_000);
    if (dl.sameHash) return unchangedResult(count(), dl.bytes);
    const { rows, invalid } = parseEuvdMapping(readVerified(r, dl).toString("utf8"));
    const oldIds = r.db.query<{ id: string }, []>("SELECT euvd_id AS id FROM euvd").all().map((x) => x.id);
    const shrink = shrinkOf(oldIds, new Set(rows.map((x) => x.euvdId)));
    checkShrink(r, shrink);
    if (rows.length === 0) throw new FeedError("feed.invalid_records", { invalid });
    const before = oldIds.length;
    tx(r.db, () => {
      r.db.run("DELETE FROM euvd");
      const ins = r.db.query("INSERT INTO euvd (euvd_id, cve_id) VALUES (?, ?)");
      for (const x of rows) ins.run(x.euvdId, x.cveId);
    });
    return {
      outcome: "updated",
      records: rows.length,
      added: Math.max(0, rows.length - before),
      changed: 0,
      removed: Math.max(0, before - rows.length),
      bytes: dl.bytes,
      touched: [],
      invalid,
      sha256: dl.sha256,
      active: rows.length,
      lost: shrink.lost,
    };
  }
}
