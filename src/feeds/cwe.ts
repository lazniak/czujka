// MITRE CWE adapter: names and short descriptions of weakness classes (table cwe).
// Source: cwec_latest.xml.zip. Parsed with anchored regular expressions (no XML library allowed);
// only ID, Name and the first Description of each top-level element are read.

import { tx } from "../core/db.ts";
import { type AdapterResult, type FeedAdapter, type FeedDef, type FeedRun, FeedError, checkShrink, downloadToCache, shrinkOf, openVerified, unchangedResult } from "./adapter.ts";
import { ZIP_FEED_LIMITS, ZipReader } from "./zip.ts";

export const CWE_URL = "https://cwe.mitre.org/data/xml/cwec_latest.xml.zip";
/** The catalogue XML is ~19 MB, above the default per-entry cap. */
const MAX_XML_BYTES = 96_000_000;
const MAX_DESC = 1000;

export function cweFeedDef(): FeedDef {
  return { id: "cwe", sourceId: "cwe", label: "MITRE CWE", url: CWE_URL, intervalMinutes: 10080, defaultEnabled: true, auto: true, adapter: new CweAdapter() };
}

export interface CweRow {
  id: string;
  name: string;
  description: string | null;
}

const ENTITY: Record<string, string> = { lt: "<", gt: ">", amp: "&", quot: '"', apos: "'" };

export function decodeXml(s: string): string {
  return s.replace(/&(#x[0-9a-fA-F]+|#\d+|[a-z]+);/g, (m, e: string) => {
    if (e[0] === "#") {
      const n = e[1] === "x" ? parseInt(e.slice(2), 16) : parseInt(e.slice(1), 10);
      return Number.isFinite(n) && n > 0 && n <= 0x10ffff ? String.fromCodePoint(n) : "";
    }
    return ENTITY[e] ?? m;
  });
}

export function parseCweXml(xml: string): { rows: CweRow[]; invalid: number } {
  const rows: CweRow[] = [];
  const seen = new Set<string>();
  let invalid = 0;
  const re = /<(Weakness|Category|Grouping|View)\s+ID="(\d{1,6})"\s+Name="([^"]{1,500})"[^>]*?(\/?)>/g;
  let m: RegExpExecArray | null;
  while ((m = re.exec(xml))) {
    const [, tag, num, rawName, selfClose] = m;
    const id = `CWE-${Number(num)}`;
    if (seen.has(id)) {
      invalid++;
      continue;
    }
    seen.add(id);
    let description: string | null = null;
    if (!selfClose) {
      const close = xml.indexOf(`</${tag}>`, re.lastIndex);
      const body = close > 0 ? xml.slice(re.lastIndex, Math.min(close, re.lastIndex + 200_000)) : "";
      const dm = /<(?:Description|Summary)>([\s\S]*?)<\/(?:Description|Summary)>/.exec(body);
      if (dm) {
        description = decodeXml(dm[1]!.replace(/<[^>]+>/g, " ")).replace(/\s+/g, " ").trim().slice(0, MAX_DESC) || null;
      }
    }
    rows.push({ id, name: decodeXml(rawName!).slice(0, 300), description });
  }
  return { rows, invalid };
}

class CweAdapter implements FeedAdapter {
  async run(r: FeedRun): Promise<AdapterResult> {
    const count = () => r.db.query<{ n: number }, []>("SELECT count(*) AS n FROM cwe").get()?.n ?? 0;
    // MITRE sends Last-Modified, no ETag.
    const dl = await downloadToCache(r, CWE_URL, "cwe.xml.zip", "lm", 64_000_000);
    if (dl.notModified || dl.sameHash) return unchangedResult(count(), dl.bytes, { etag: dl.etag, lastModified: dl.lastModified });
    r.progress("parse", 0, null);
    const zip = await ZipReader.fromFd(await openVerified(r, dl), { limits: ZIP_FEED_LIMITS.cwe, signal: r.signal });
    let xml: string;
    try {
      const entry = [...zip.entries()].find((e) => e.flat && e.name.toLowerCase().endsWith(".xml"));
      if (!entry) throw new FeedError("feed.bad_format", { reason: "no_xml" });
      xml = zip.read(entry, MAX_XML_BYTES).toString("utf8");
    } finally {
      zip.close();
    }
    if (!xml.includes("<Weakness_Catalog")) throw new FeedError("feed.bad_format");
    const { rows, invalid } = parseCweXml(xml);
    const old = new Map<string, string>();
    for (const row of r.db.query<{ id: string; name: string; description: string | null }, []>("SELECT id, name, description FROM cwe").iterate()) old.set(row.id, `${row.name}\u0000${row.description ?? ""}`);
    const shrink = shrinkOf(old.keys(), new Set(rows.map((c) => c.id)));
    checkShrink(r, shrink);
    if (rows.length === 0) throw new FeedError("feed.invalid_records", { invalid });
    let added = 0;
    let changed = 0;
    tx(r.db, () => {
      r.db.run("DELETE FROM cwe");
      const ins = r.db.query("INSERT INTO cwe (id, name, description) VALUES (?, ?, ?)");
      for (const c of rows) {
        ins.run(c.id, c.name, c.description);
        const before = old.get(c.id);
        if (before === undefined) added++;
        else if (before !== `${c.name}\u0000${c.description ?? ""}`) changed++;
        old.delete(c.id);
      }
    });
    return { outcome: "updated", records: rows.length, added, changed, removed: old.size, bytes: dl.bytes, touched: [], invalid, etag: dl.etag, lastModified: dl.lastModified, sha256: dl.sha256, active: rows.length, lost: shrink.lost };
  }
}
