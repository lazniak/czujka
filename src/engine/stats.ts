// Public part of the statistics (advisories, KEV, EPSS), computed in small steps on the search helpers and kept in
// meta "stats.public" (JSON), so GET /stats answers at once and survives a restart. Recomputed after every feed
// update and when the search helpers become ready. The local part (projects, findings) is small and stays live.

import type { Db } from "../core/db.ts";
import type { Stats } from "../core/contracts.ts";
import type { Severity } from "../core/types.ts";
import { ECO_OVERFLOW_BIT, SEV_NAMES, type SearchIndex } from "./search.ts";
import { DAY_MS, SEVERITIES, localDate } from "./util.ts";

export type PublicStats = Pick<Stats, "advisories" | "kev" | "epss">;

interface Stored {
  at: number;
  value: PublicStats;
}

/** EPSS is counted in id ranges so no single step reads all 400k rows. */
/** adv_search rows per statistics step. */
const ROWS_PER_SLICE = 40_000;
const EPSS_SPLITS = ["CVE-2016", "CVE-2019", "CVE-2021", "CVE-2023", "CVE-2025"];
/** A stored result older than this is recomputed even without a feed update (the month window moves). */
const MAX_AGE_MS = 6 * 3_600_000;

export function emptyPublicStats(): PublicStats {
  return {
    advisories: { total: 0, bySeverity: Object.fromEntries(SEVERITIES.map((s) => [s, 0])) as Record<Severity, number>, bySource: {}, byEcosystem: [], malicious: 0, publishedPerMonth: [] },
    kev: { total: 0, ransomware: 0, addedLast30d: 0 },
    epss: { total: 0, above50: 0, above10: 0 },
  };
}

export class StatsJob {
  private stored: Stored | null = null;
  private dirty = true;
  private steps: Array<(acc: PublicStats) => void> | null = null;
  private acc: PublicStats | null = null;
  private startedAt = 0;
  private timer: ReturnType<typeof setTimeout> | null = null;

  constructor(
    private db: Db,
    private search: SearchIndex,
    private now: () => number,
  ) {
    try {
      const row = db.query<{ value: string }, [string]>("SELECT value FROM meta WHERE key = ?").get("stats.public");
      if (row) {
        this.stored = JSON.parse(row.value) as Stored;
        this.dirty = false;
      }
    } catch {
      this.stored = null;
    }
  }

  /** Data changed: the next read recomputes (the stored value is served meanwhile). */
  invalidate(): void {
    this.dirty = true;
    this.steps = null;
  }

  /**
   * Current public statistics. Recomputes when stale: synchronously while it fits in budgetMs (always on small
   * databases), otherwise in the background. pending = no complete result exists yet (first run after install).
   */
  get(budgetMs = 120): { value: PublicStats; at: number | null; pending: boolean } {
    const stale = this.dirty || !this.stored || this.now() - this.stored.at > MAX_AGE_MS;
    if (stale && this.search.ready) {
      if (!this.steps) this.begin();
      const end = performance.now() + budgetMs;
      while (this.steps && performance.now() < end) this.runStep();
      if (this.steps) this.schedule();
    }
    if (this.stored) return { value: this.stored.value, at: this.stored.at, pending: false };
    return { value: emptyPublicStats(), at: null, pending: true };
  }

  stop(): void {
    if (this.timer) clearTimeout(this.timer);
    this.timer = null;
  }

  private schedule(): void {
    if (this.timer) return;
    const tick = () => {
      this.timer = null;
      if (!this.steps) return;
      try {
        this.runStep();
      } catch {
        this.steps = null;
        return;
      }
      if (this.steps) {
        this.timer = setTimeout(tick, 10);
        (this.timer as { unref?: () => void }).unref?.();
      }
    };
    this.timer = setTimeout(tick, 10);
    (this.timer as { unref?: () => void }).unref?.();
  }

  private runStep(): void {
    const step = this.steps!.shift()!;
    step(this.acc!);
    if (this.steps!.length === 0) {
      this.stored = { at: this.startedAt, value: this.acc! };
      this.dirty = false;
      this.steps = null;
      this.acc = null;
      try {
        this.db.run("INSERT INTO meta (key, value) VALUES ('stats.public', ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value", [JSON.stringify(this.stored)]);
      } catch {
        // read-only connection: keep it in memory
      }
    }
  }

  private begin(): void {
    const db = this.db;
    this.startedAt = this.now();
    this.dirty = false; // a feed update during the run marks it dirty again
    this.acc = emptyPublicStats();
    const now = this.startedAt;
    // adv_search is read in rowid slices: no single step scans the whole table (about 60 ms per slice on 250k rows)
    const maxRow = db.query<{ m: number | null }, []>("SELECT max(rowid) AS m FROM adv_search").get()?.m ?? 0;
    const slices: Array<[number, number]> = [];
    for (let lo = 0; lo <= maxRow; lo += ROWS_PER_SLICE) slices.push([lo, lo + ROWS_PER_SLICE]);
    const bits = db.query<{ ecosystem: string; bit: number }, []>("SELECT ecosystem, bit FROM eco_bit ORDER BY bit").all();
    const ecoCounts = new Map<number, number>();
    const months = new Map<string, number>();
    const since = Date.UTC(new Date(now).getUTCFullYear() - 2, new Date(now).getUTCMonth(), 1);
    const bitCols = bits.map((b) => `sum((ecos >> ${b.bit}) & 1) AS b${b.bit}`).join(", ");
    this.steps = [
      ...slices.map(([lo, hi]) => (a: PublicStats) => {
        for (const r of db
          .query<{ sev: number; source: string; malicious: number; n: number }, [number, number]>(
            "SELECT sev, source, malicious, count(*) AS n FROM adv_search WHERE rowid >= ? AND rowid < ? GROUP BY sev, source, malicious",
          )
          .all(lo, hi)) {
          const sev = (SEV_NAMES[r.sev] ?? "unknown") as Severity;
          a.advisories.bySeverity[sev] += r.n;
          a.advisories.bySource[r.source] = (a.advisories.bySource[r.source] ?? 0) + r.n;
          if (r.malicious) a.advisories.malicious += r.n;
          a.advisories.total += r.n;
        }
        if (bitCols) {
          const row = db.query<Record<string, number | null>, [number, number]>(`SELECT ${bitCols} FROM adv_search WHERE rowid >= ? AND rowid < ?`).get(lo, hi) ?? {};
          for (const b of bits) ecoCounts.set(b.bit, (ecoCounts.get(b.bit) ?? 0) + (row[`b${b.bit}`] ?? 0));
        }
      }),
      ...slices.map(([lo, hi]) => () => {
        for (const r of db
          .query<{ month: string; count: number }, [number, number, number]>(
            "SELECT strftime('%Y-%m', published / 1000, 'unixepoch') AS month, count(*) AS count FROM adv_search WHERE rowid >= ? AND rowid < ? AND published >= ? GROUP BY month",
          )
          .all(lo, hi, since))
          months.set(r.month, (months.get(r.month) ?? 0) + r.count);
      }),
      (a) => {
        a.advisories.bySource = Object.fromEntries(Object.entries(a.advisories.bySource).sort((x, y) => y[1] - x[1]));
        const out: Array<{ ecosystem: string; count: number }> = bits.map((b) => ({ ecosystem: b.ecosystem, count: ecoCounts.get(b.bit) ?? 0 }));
        if (bits.length >= ECO_OVERFLOW_BIT) {
          // ecosystems past the bit set (not seen in practice): counted from affected
          for (const r of db
            .query<{ ecosystem: string; count: number }, []>(
              "SELECT ecosystem, count(DISTINCT advisory_id) AS count FROM affected WHERE ecosystem NOT IN (SELECT ecosystem FROM eco_bit) GROUP BY ecosystem",
            )
            .all())
            out.push(r);
        }
        a.advisories.byEcosystem = out.filter((x) => x.count > 0).sort((x, y) => y.count - x.count || x.ecosystem.localeCompare(y.ecosystem));
        a.advisories.publishedPerMonth = [...months.entries()].sort((x, y) => x[0].localeCompare(y[0])).map(([month, count]) => ({ month, count }));
      },
      (a) => {
        const k = db.query<{ n: number; r: number | null }, []>("SELECT count(*) AS n, sum(ransomware) AS r FROM kev").get()!;
        const k30 = db.query<{ n: number }, [string]>("SELECT count(*) AS n FROM kev WHERE date_added >= ?").get(localDate(now - 30 * DAY_MS))!.n;
        a.kev = { total: k.n, ransomware: k.r ?? 0, addedLast30d: k30 };
      },
      ...[null, ...EPSS_SPLITS].map((lo, i) => (a: PublicStats) => {
        const hi = EPSS_SPLITS[i] ?? null;
        const w = [lo ? "cve_id >= ?" : null, hi ? "cve_id < ?" : null].filter(Boolean).join(" AND ");
        const params = [lo, hi].filter((x): x is string => !!x);
        const r = db
          .query<{ n: number; a50: number | null; a10: number | null }, string[]>(`SELECT count(*) AS n, sum(score >= 0.5) AS a50, sum(score >= 0.1) AS a10 FROM epss${w ? ` WHERE ${w}` : ""}`)
          .get(...params)!;
        a.epss.total += r.n;
        a.epss.above50 += r.a50 ?? 0;
        a.epss.above10 += r.a10 ?? 0;
      }),
    ];
  }
}
