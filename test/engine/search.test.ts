// Search helpers (migration 2): the fast path must give the same answers as the plain queries it replaces,
// the background build must reach the same state as the triggers, and EPSS updates must reach the index.

import { afterEach, describe, expect, test } from "bun:test";
import type { AdvisorySearch } from "../../src/core/contracts.ts";
import type { Severity } from "../../src/core/types.ts";
import { Queries } from "../../src/engine/match.ts";
import { PublicData } from "../../src/engine/public.ts";
import { SearchIndex } from "../../src/engine/search.ts";
import { addAdvisory, addEpss, addKev, comp, DAY, harness, range, T0, type Harness } from "./helpers.ts";

let h: Harness;
afterEach(() => h?.cleanup());

const SEVS: Severity[] = ["unknown", "low", "medium", "high", "critical"];
const ECOS = ["npm", "PyPI", "Maven", "Go", "crates.io"];

/** 120 advisories over five ecosystems, with KEV, EPSS, malicious records and some ties. */
function seed(h: Harness): void {
  for (let i = 0; i < 120; i++) {
    const eco = ECOS[i % ECOS.length]!;
    const cve = `CVE-2026-${String(1000 + i)}`;
    const src = i % 11 === 0 ? "MAL" : i % 3 === 0 ? "PYSEC" : "GHSA";
    const id = src === "GHSA" ? `GHSA-${String(i).padStart(4, "0")}-aaaa-bbbb` : `${src}-2026-${i}`;
    addAdvisory(h.db, {
      id,
      ecosystem: eco,
      name: `pkg${i % 17}`,
      ranges: range("0", `1.${i % 5}.0`),
      severity: SEVS[i % SEVS.length]!,
      malicious: src === "MAL",
      aliases: i % 4 === 0 ? [] : [cve],
      summary: i % 7 === 0 ? `prototype pollution in pkg${i % 17}` : `issue number ${i}`,
      published: T0 - (i % 40) * DAY, // ties on purpose
      modified: T0 - (i % 23) * DAY,
      cwe: i % 6 === 0 ? ["CWE-79"] : [],
      extraAffected: i % 13 === 0 ? [{ ecosystem: "npm", name: `shared${i}`, ranges: range("0") }] : undefined,
    });
    if (i % 4 !== 0 && i % 9 === 0) addKev(h.db, cve);
    if (i % 4 !== 0 && i % 2 === 1) addEpss(h.db, cve, ((i * 37) % 100) / 100);
  }
}

function legacy(h: Harness): PublicData {
  return new PublicData({ db: h.db, q: new Queries(h.db), scanner: h.scanner, feeds: h.feeds, now: () => h.clock.now });
}
function fast(h: Harness, search?: SearchIndex): PublicData {
  const s = search ?? new SearchIndex(h.db);
  s.drain();
  return new PublicData({ db: h.db, q: new Queries(h.db), scanner: h.scanner, feeds: h.feeds, now: () => h.clock.now, search: s });
}

const QUERIES: AdvisorySearch[] = [
  {},
  { ecosystem: "npm" },
  { ecosystem: "npm", severity: ["critical"] },
  { ecosystem: "PyPI", severity: ["high", "critical"], kev: true },
  { kev: true },
  { kev: false, ecosystem: "Go" },
  { malicious: true },
  { malicious: false, severity: ["low"] },
  { epssMin: 0.5 },
  { epssMin: 0 },
  { cwe: "CWE-79" },
  { source: "PYSEC" },
  { source: "MAL", ecosystem: "Maven" },
  { package: "pkg3" },
  { ecosystem: "npm", package: "shared13" },
  { publishedFrom: "2026-11-01", publishedTo: "2026-11-20" },
  { modifiedFrom: "2026-11-25" },
  { q: "prototype" },
  { q: "pollution", ecosystem: "npm" },
  { q: "CVE-2026-1005" },
  { q: "GHSA-0001-aaaa-bbbb" },
];
const SORTS: Array<Pick<AdvisorySearch, "sort" | "order">> = [{}, { sort: "published" }, { sort: "published", order: "asc" }, { sort: "modified" }, { sort: "severity" }, { sort: "epss" }];

describe("fast path = plain queries", () => {
  test("same totals and the same set of ids for every filter and sort", () => {
    h = harness();
    seed(h);
    const a = legacy(h);
    const b = fast(h);
    for (const q of QUERIES) {
      for (const s of SORTS) {
        const query = { ...q, ...s, limit: 200 };
        const x = a.searchAdvisories(query);
        const y = b.searchAdvisories(query);
        const label = JSON.stringify(query);
        expect([label, y.total]).toEqual([label, x.total]);
        expect([label, y.items.map((i) => i.id).sort()]).toEqual([label, x.items.map((i) => i.id).sort()]);
        // the sort key sequence is the same (ties may come in another order)
        const key = (i: (typeof x.items)[number]) =>
          s.sort === "published" ? i.published : s.sort === "modified" ? i.modified : s.sort === "severity" ? SEVS.indexOf(i.severity) : s.sort === "epss" ? (i.epss ?? -1) : 0;
        if (s.sort) expect([label, y.items.map(key)]).toEqual([label, x.items.map(key)]);
      }
    }
  });

  test("pages do not overlap and cover the result", () => {
    h = harness();
    seed(h);
    const b = fast(h);
    for (const sort of ["published", "severity", "epss", "modified"] as const) {
      const seen = new Set<string>();
      const total = b.searchAdvisories({ sort, limit: 1 }).total;
      for (let off = 0; off < total; off += 25) for (const i of b.searchAdvisories({ sort, limit: 25, offset: off }).items) seen.add(i.id);
      expect([sort, seen.size]).toEqual([sort, total]);
    }
  });

  test("small results are not marked capped or approximate", () => {
    h = harness();
    seed(h);
    const r = fast(h).searchAdvisories({ ecosystem: "npm" });
    expect(r.totalCapped).toBeFalsy();
    expect(r.totalApprox).toBeFalsy();
    expect(r.partial).toBeFalsy();
  });
});

describe("background build", () => {
  test("an existing database is indexed step by step and ends equal to the trigger-maintained state", () => {
    h = harness();
    seed(h);
    const snapshot = () => ({
      search: h.db.query("SELECT id, sev, cvss, published, modified, malicious, source, cwe, ecos, kev, epss FROM adv_search ORDER BY id").all(),
      cve: h.db.query("SELECT a.id, c.cve FROM adv_cve c JOIN adv_search a ON a.rowid = c.rid ORDER BY 1, 2").all(),
    });
    const want = snapshot();
    expect(want.search.length).toBe(120);

    // as after migration 2 on an old database: helpers empty, phase "fill"
    h.db.run("DELETE FROM adv_cve");
    h.db.run("DELETE FROM adv_search");
    h.db.run("UPDATE meta SET value = 'fill' WHERE key = 'search.phase'");
    h.db.run("UPDATE meta SET value = '' WHERE key = 'search.cursor'");
    const idx = new SearchIndex(h.db);
    expect(idx.ready).toBe(false);
    // not ready: the plain queries answer
    const p = new PublicData({ db: h.db, q: new Queries(h.db), scanner: h.scanner, feeds: h.feeds, now: () => h.clock.now, search: idx });
    expect(p.searchAdvisories({ ecosystem: "npm" }).total).toBe(legacy(h).searchAdvisories({ ecosystem: "npm" }).total);

    let steps = 0;
    let readyCalls = 0;
    idx.onReady = () => readyCalls++;
    while (idx.step()) steps++;
    expect(idx.ready).toBe(true);
    expect(readyCalls).toBe(1);
    expect(steps).toBeGreaterThan(0);
    expect(h.db.query<{ value: string }, []>("SELECT value FROM meta WHERE key = 'search.phase'").get()!.value).toBe("ready");
    const got = snapshot();
    expect(got.search).toEqual(want.search);
    expect(got.cve).toEqual(want.cve);
    expect(idx.hasUnmapped()).toBe(false);
    // every row points at its own full-text row (seeded rows had none mapped: the build found them)
    const mapped = h.db.query<{ n: number }, []>("SELECT count(*) AS n FROM adv_search s JOIN advisory_fts f ON f.rowid = s.fts AND f.id = s.id").get()!.n;
    expect(mapped).toBe(120);
  });

  test("a wrong full-text mapping is repaired", () => {
    h = harness();
    seed(h);
    h.db.run("UPDATE adv_search SET fts = fts + 1 WHERE id IN (SELECT id FROM adv_search ORDER BY id LIMIT 3)");
    h.db.run("UPDATE meta SET value = 'verify' WHERE key = 'search.phase'");
    h.db.run("UPDATE meta SET value = '' WHERE key = 'search.cursor'");
    const b = fast(h);
    const r = b.searchAdvisories({ q: "prototype" });
    expect(r.total).toBe(legacy(h).searchAdvisories({ q: "prototype" }).total);
  });
});

describe("EPSS reaches the index", () => {
  test("after an EPSS feed update the engine refreshes adv_search.epss in the background", async () => {
    h = harness();
    addAdvisory(h.db, { id: "GHSA-epss-epss-epss", name: "x", ranges: range("0", "1.0.0"), aliases: ["CVE-2026-4242"], severity: "high" });
    addEpss(h.db, "CVE-2026-4242", 0.93, { refresh: false }); // a bulk import writes no triggers
    expect(h.engine.searchAdvisories({ epssMin: 0.5 }).total).toBe(0);
    h.engine.start();
    h.bus.emit("feed.finished", { feedId: "epss", outcome: "updated", records: 1, added: 1, changed: 0, removed: 0, bytes: 1, durationMs: 1, touchedAdvisories: [], touchedTruncated: false });
    const until = Date.now() + 3000;
    while (Date.now() < until && h.engine.searchAdvisories({ epssMin: 0.5 }).total === 0) await Bun.sleep(10);
    expect(h.engine.searchAdvisories({ epssMin: 0.5 }).total).toBe(1);
    expect(h.engine.searchAdvisories({ sort: "epss" }).items[0]!.epss).toBe(0.93);
  });
});

describe("background rematch after a feed update", () => {
  test("finds a new advisory in slices, same findings as the synchronous rematch", async () => {
    h = harness();
    h.scanner.result = { ...h.scanner.result, components: Array.from({ length: 300 }, (_, i) => comp(`p${i}`, "1.0.0")) };
    const p = h.engine.registerProject({ path: h.mkProjectDir() }, "cli");
    await h.engine.scanProject(p.id, "cli");
    expect(h.engine.listFindings({ projectId: p.id }).total).toBe(0);
    h.engine.start();
    for (let i = 0; i < 300; i += 7) addAdvisory(h.db, { id: `GHSA-new${i}-aaaa-bbbb`, name: `p${i}`, ranges: range("0", "2.0.0"), severity: "high" });
    h.bus.emit("feed.finished", { feedId: "osv:npm", outcome: "updated", records: 1, added: 1, changed: 0, removed: 0, bytes: 1, durationMs: 1, touchedAdvisories: [], touchedTruncated: false });
    const until = Date.now() + 6000;
    while (Date.now() < until && h.engine.listFindings({ projectId: p.id }).total === 0) await Bun.sleep(25);
    // allow the rematch to finish its last project
    await Bun.sleep(100);
    const bg = h.engine.listFindings({ projectId: p.id, limit: 100 }).items.map((f) => f.key).sort();
    expect(bg.length).toBe(43);
    const sync = h.engine.rematch(p.id);
    expect(sync.newFindings).toBe(0);
    expect(h.engine.listFindings({ projectId: p.id, limit: 100 }).items.map((f) => f.key).sort()).toEqual(bg);
  });
});
