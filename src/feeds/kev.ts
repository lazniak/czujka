// CISA KEV adapter: one JSON file, full replace of table kev.

import { tx } from "../core/db.ts";
import type { KevRow } from "../core/types.ts";
import { type AdapterResult, type FeedAdapter, type FeedDef, type FeedRun, FeedError, TouchSet, advisoriesForCves, checkShrink, downloadToCache, readVerified, shrinkOf, unchangedResult } from "./adapter.ts";

export const KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json";
const CVE_RE = /^CVE-\d{4}-\d{4,}$/;
const DATE_RE = /^\d{4}-\d{2}-\d{2}$/;

export function kevFeedDef(): FeedDef {
  return { id: "kev", sourceId: "kev", label: "CISA KEV", url: KEV_URL, intervalMinutes: 360, defaultEnabled: true, auto: true, adapter: new KevAdapter() };
}

/** Parses the KEV catalogue. Invalid entries are skipped and counted. */
export function parseKev(json: unknown): { rows: KevRow[]; invalid: number } {
  if (typeof json !== "object" || json === null || !Array.isArray((json as { vulnerabilities?: unknown }).vulnerabilities)) {
    throw new FeedError("feed.bad_format");
  }
  const rows: KevRow[] = [];
  const seen = new Set<string>();
  let invalid = 0;
  for (const v of (json as { vulnerabilities: unknown[] }).vulnerabilities) {
    const o = v as Record<string, unknown>;
    const cve = typeof o?.cveID === "string" ? o.cveID.trim() : "";
    const dateAdded = typeof o?.dateAdded === "string" ? o.dateAdded : "";
    if (!CVE_RE.test(cve) || !DATE_RE.test(dateAdded) || seen.has(cve)) {
      invalid++;
      continue;
    }
    seen.add(cve);
    const s = (k: string, max = 2000): string | null => (typeof o[k] === "string" && (o[k] as string).length ? (o[k] as string).slice(0, max) : null);
    rows.push({
      cveId: cve,
      vendor: s("vendorProject", 200) ?? "",
      product: s("product", 200) ?? "",
      name: s("vulnerabilityName", 500) ?? "",
      dateAdded,
      dueDate: typeof o.dueDate === "string" && DATE_RE.test(o.dueDate) ? o.dueDate : null,
      ransomware: o.knownRansomwareCampaignUse === "Known",
      requiredAction: s("requiredAction"),
      notes: s("notes"),
    });
  }
  return { rows, invalid };
}

class KevAdapter implements FeedAdapter {
  async run(r: FeedRun): Promise<AdapterResult> {
    const count = () => r.db.query<{ n: number }, []>("SELECT count(*) AS n FROM kev").get()?.n ?? 0;
    // CISA's strong ETag changes with the transfer encoding; only Last-Modified is reliable.
    const dl = await downloadToCache(r, KEV_URL, "kev.json", "lm", 64_000_000);
    if (dl.notModified || dl.sameHash) return unchangedResult(count(), dl.bytes, { etag: dl.etag, lastModified: dl.lastModified });
    r.progress("parse", 0, null);
    const raw = readVerified(r, dl);
    let json: unknown;
    try {
      json = JSON.parse(raw.toString("utf8"));
    } catch {
      throw new FeedError("feed.bad_format");
    }
    const { rows, invalid } = parseKev(json);
    const old = new Map<string, string>();
    for (const row of r.db.query<Record<string, unknown>, []>("SELECT * FROM kev").iterate()) old.set(row.cve_id as string, sig(row));
    const shrink = shrinkOf(old.keys(), new Set(rows.map((k) => k.cveId)));
    checkShrink(r, shrink);
    if (rows.length === 0 && invalid > 0) throw new FeedError("feed.invalid_records", { invalid });
    let added = 0;
    let changed = 0;
    const touchedCves = new Set<string>();
    r.progress("store", 0, rows.length);
    tx(r.db, () => {
      r.db.run("DELETE FROM kev");
      const ins = r.db.query("INSERT INTO kev (cve_id, vendor, product, name, date_added, due_date, ransomware, required_action, notes) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)");
      for (const k of rows) {
        const vals = [k.cveId, k.vendor, k.product, k.name, k.dateAdded, k.dueDate, k.ransomware ? 1 : 0, k.requiredAction, k.notes] as const;
        ins.run(...vals);
        const before = old.get(k.cveId);
        const now = sig({ cve_id: vals[0], vendor: vals[1], product: vals[2], name: vals[3], date_added: vals[4], due_date: vals[5], ransomware: vals[6], required_action: vals[7], notes: vals[8] });
        if (before === undefined) {
          added++;
          touchedCves.add(k.cveId);
        } else if (before !== now) {
          changed++;
          touchedCves.add(k.cveId);
        }
        old.delete(k.cveId);
      }
    });
    for (const gone of old.keys()) touchedCves.add(gone);
    const touched = new TouchSet();
    advisoriesForCves(r.db, touchedCves, touched);
    return {
      outcome: added + changed + old.size > 0 ? "updated" : "unchanged",
      records: rows.length,
      added,
      changed,
      removed: old.size,
      bytes: dl.bytes,
      touched: touched.list(),
      invalid,
      etag: dl.etag,
      lastModified: dl.lastModified,
      sha256: dl.sha256,
      active: rows.length,
      lost: shrink.lost,
    };
  }
}

function sig(row: Record<string, unknown>): string {
  return JSON.stringify([row.vendor, row.product, row.name, row.date_added, row.due_date, row.ransomware, row.required_action, row.notes]);
}
