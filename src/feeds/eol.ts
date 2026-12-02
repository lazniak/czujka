// endoflife.date adapter (API v1, /products/full): tables eol_product and eol.
// is_eol / is_maintained are computed against "today" when written; recomputeEol() refreshes them daily
// without a download (dates do not change, the calendar does).

import { tx, type Db, parseJson } from "../core/db.ts";
import type { EolRow } from "../core/types.ts";
import { type AdapterResult, type FeedAdapter, type FeedDef, type FeedRun, FeedError, checkShrink, downloadToCache, readVerified, shrinkOf, unchangedResult } from "./adapter.ts";

export const EOL_URL = "https://endoflife.date/api/v1/products/full";
const SLUG_RE = /^[a-z0-9][a-z0-9._+-]{0,99}$/;
const DATE_RE = /^\d{4}-\d{2}-\d{2}$/;

export function eolFeedDef(): FeedDef {
  return { id: "eol", sourceId: "eol", label: "endoflife.date", url: EOL_URL, intervalMinutes: 1440, defaultEnabled: true, auto: true, adapter: new EolAdapter() };
}

export interface EolProductRow {
  product: string;
  label: string;
  category: string | null;
  aliases: string[];
  link: string | null;
}

/** Extended support facts, kept to recompute is_maintained later. Key "product\u0000cycle". */
export type EoesMap = Record<string, { from: string | null; flag: boolean }>;

export interface EolParsed {
  products: EolProductRow[];
  cycles: EolRow[];
  eoes: EoesMap;
  invalid: number;
}

type Obj = Record<string, unknown>;
const s = (v: unknown, max = 300): string | null => (typeof v === "string" && v.length ? v.slice(0, max) : null);
const d = (v: unknown): string | null => (typeof v === "string" && DATE_RE.test(v) ? v : null);

/** End of support has passed: a date on or before today, or a bare "true" flag. */
function passed(from: string | null, flag: boolean, today: string): boolean {
  return from ? from <= today : flag;
}

export function eolStatus(eolFrom: string | null, eolFlag: boolean, eoes: { from: string | null; flag: boolean } | undefined, today: string): { isEol: boolean; isMaintained: boolean } {
  const isEol = passed(eolFrom, eolFlag, today);
  const extended = eoes ? !passed(eoes.from, eoes.flag, today) : false;
  return { isEol, isMaintained: !isEol || extended };
}

export function parseEol(json: unknown, today: string): EolParsed {
  const list = (json as { result?: unknown })?.result;
  if (!Array.isArray(list)) throw new FeedError("feed.bad_format");
  const products: EolProductRow[] = [];
  const cycles: EolRow[] = [];
  const eoes: EoesMap = {};
  let invalid = 0;
  const seen = new Set<string>();
  for (const p of list as Obj[]) {
    const name = s(p?.name, 100);
    if (!name || !SLUG_RE.test(name) || seen.has(name) || !Array.isArray(p.releases)) {
      invalid++;
      continue;
    }
    seen.add(name);
    const links = (typeof p.links === "object" && p.links !== null ? p.links : {}) as Obj;
    const link = s(links.html, 500);
    products.push({
      product: name,
      label: s(p.label, 200) ?? name,
      category: s(p.category, 50),
      aliases: Array.isArray(p.aliases) ? (p.aliases as unknown[]).filter((a): a is string => typeof a === "string" && a.length < 100) : [],
      link: link && /^https:\/\//.test(link) ? link : null,
    });
    const seenCycle = new Set<string>();
    for (const rel of p.releases as Obj[]) {
      const cycle = s(rel?.name, 100);
      if (!cycle || seenCycle.has(cycle)) {
        invalid++;
        continue;
      }
      seenCycle.add(cycle);
      const eolFrom = d(rel.eolFrom);
      const eoesInfo = "isEoes" in rel || "eoesFrom" in rel ? { from: d(rel.eoesFrom), flag: rel.isEoes === true } : undefined;
      if (eoesInfo) eoes[`${name}\u0000${cycle}`] = eoesInfo;
      const st = eolStatus(eolFrom, rel.isEol === true, eoesInfo, today);
      const latest = (typeof rel.latest === "object" && rel.latest !== null ? rel.latest : {}) as Obj;
      const latestLink = s(latest.link, 500);
      cycles.push({
        product: name,
        cycle,
        label: s(rel.label, 200),
        releaseDate: d(rel.releaseDate),
        eolFrom,
        isEol: st.isEol,
        isMaintained: st.isMaintained,
        lts: rel.isLts === true,
        latest: s(latest.name, 100),
        latestDate: d(latest.date),
        link: latestLink && /^https:\/\//.test(latestLink) ? latestLink : null,
      });
    }
  }
  return { products, cycles, eoes, invalid };
}

class EolAdapter implements FeedAdapter {
  async run(r: FeedRun): Promise<AdapterResult> {
    const count = () => r.db.query<{ n: number }, []>("SELECT count(*) AS n FROM eol").get()?.n ?? 0;
    // Netlify sends an ETag but no Last-Modified.
    const dl = await downloadToCache(r, EOL_URL, "eol.json", "etag", 64_000_000);
    const today = new Date(r.now).toISOString().slice(0, 10);
    if (dl.notModified || dl.sameHash) {
      recomputeEol(r.db, r.now);
      return unchangedResult(count(), dl.bytes, { etag: dl.etag, lastModified: dl.lastModified });
    }
    r.progress("parse", 0, null);
    const raw = readVerified(r, dl);
    let json: unknown;
    try {
      json = JSON.parse(raw.toString("utf8"));
    } catch {
      throw new FeedError("feed.bad_format");
    }
    const parsed = parseEol(json, today);
    const old = new Map<string, string>();
    for (const row of r.db.query<Record<string, unknown>, []>("SELECT * FROM eol").iterate()) old.set(`${row.product}\u0000${row.cycle}`, JSON.stringify([row.label, row.release_date, row.eol_from, row.lts, row.latest, row.latest_date, row.link]));
    const shrink = shrinkOf(old.keys(), new Set(parsed.cycles.map((c) => `${c.product}\u0000${c.cycle}`)));
    checkShrink(r, shrink);
    if (parsed.cycles.length === 0) throw new FeedError("feed.invalid_records", { invalid: parsed.invalid });
    let added = 0;
    let changed = 0;
    r.progress("store", 0, parsed.cycles.length);
    tx(r.db, () => {
      r.db.run("DELETE FROM eol");
      r.db.run("DELETE FROM eol_product");
      const insP = r.db.query("INSERT INTO eol_product (product, label, category, aliases, link) VALUES (?, ?, ?, ?, ?)");
      for (const p of parsed.products) insP.run(p.product, p.label, p.category, JSON.stringify(p.aliases), p.link);
      const insC = r.db.query("INSERT INTO eol (product, cycle, label, release_date, eol_from, is_eol, is_maintained, lts, latest, latest_date, link) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)");
      for (const c of parsed.cycles) {
        insC.run(c.product, c.cycle, c.label, c.releaseDate, c.eolFrom, c.isEol ? 1 : 0, c.isMaintained ? 1 : 0, c.lts ? 1 : 0, c.latest, c.latestDate, c.link);
        const key = `${c.product}\u0000${c.cycle}`;
        const before = old.get(key);
        const now = JSON.stringify([c.label, c.releaseDate, c.eolFrom, c.lts ? 1 : 0, c.latest, c.latestDate, c.link]);
        if (before === undefined) added++;
        else if (before !== now) changed++;
        old.delete(key);
      }
    });
    return {
      outcome: "updated",
      records: parsed.cycles.length,
      added,
      changed,
      removed: old.size,
      bytes: dl.bytes,
      touched: [],
      invalid: parsed.invalid,
      etag: dl.etag,
      lastModified: dl.lastModified,
      sha256: dl.sha256,
      active: parsed.cycles.length,
      lost: shrink.lost,
      cursor: { eoes: parsed.eoes, day: today },
    };
  }
}

/**
 * Recomputes is_eol and is_maintained of every cycle for the given moment. Cheap (a few thousand rows).
 * Returns the number of rows whose flags changed. Extended-support dates come from the feed cursor.
 */
export function recomputeEol(db: Db, nowMs: number): number {
  const today = new Date(nowMs).toISOString().slice(0, 10);
  const cur = db.query<{ cursor: string | null }, []>("SELECT cursor FROM feed_state WHERE feed_id = 'eol'").get();
  const wrapped = parseJson<{ a?: { eoes?: EoesMap } }>(cur?.cursor, {});
  const eoes = wrapped.a?.eoes ?? {};
  let changedRows = 0;
  tx(db, () => {
    const upd = db.query("UPDATE eol SET is_eol = ?, is_maintained = ? WHERE product = ? AND cycle = ?");
    const rows = db.query<{ product: string; cycle: string; eol_from: string | null; is_eol: number; is_maintained: number }, []>("SELECT product, cycle, eol_from, is_eol, is_maintained FROM eol").all();
    for (const row of rows) {
      // Without a date the stored flag is the only information we have: keep it.
      const flag = row.eol_from ? false : row.is_eol === 1;
      const e = eoes[`${row.product}\u0000${row.cycle}`];
      const st = eolStatus(row.eol_from, flag, e, today);
      const maint = row.eol_from || e ? st.isMaintained : row.is_maintained === 1;
      if ((st.isEol ? 1 : 0) !== row.is_eol || (maint ? 1 : 0) !== row.is_maintained) {
        upd.run(st.isEol ? 1 : 0, maint ? 1 : 0, row.product, row.cycle);
        changedRows++;
      }
    }
  });
  return changedRows;
}
