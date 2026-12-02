// Mass-disappearance guard on active record ids (U-24), the 30-day window (S-17), acceptShrink, and the
// SHA-256 check of cache files before import. Every source is served locally by FakeNet: no network.

import { afterEach, beforeEach, expect, test } from "bun:test";
import { existsSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import type { FeedsModule, Outbound } from "../../src/core/contracts.ts";
import { SHRINK } from "../../src/feeds/adapter.ts";
import { createFeeds, type UpdateOptions } from "../../src/feeds/index.ts";
import { createOutbound } from "../../src/feeds/outbound.ts";
import { allHosts, hostsFor, OSV_BASE } from "../../src/feeds/sources.ts";
import { rec } from "./fixtures.ts";
import { buildZip, FakeNet, makeCore } from "./helpers.ts";

type Feeds = FeedsModule & { update(feedId: string, o?: UpdateOptions): ReturnType<FeedsModule["update"]> };

let core: ReturnType<typeof makeCore>;
let net: FakeNet;
let feeds: Feeds;
/** Runs after each download finishes (simulates another process writing the cache file). */
let afterDownload: ((file: string) => void) | null = null;

beforeEach(() => {
  core = makeCore();
  net = new FakeNet();
  afterDownload = null;
  const real = createOutbound({ db: core.db, hostsFor, allHosts, transport: net.transport });
  const outbound: Outbound = {
    ...real,
    fetch: real.fetch,
    download: async (url, file, opts) => {
      const res = await real.download(url, file, opts);
      if (afterDownload) afterDownload(file);
      return res;
    },
  };
  feeds = createFeeds(core, { outbound }) as Feeds;
});
afterEach(() => {
  feeds.stopScheduler();
  core.cleanup();
});

const NPM_ZIP = `${OSV_BASE}/npm/all.zip`;
const NPM_CSV = `${OSV_BASE}/npm/modified_id.csv`;
const KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json";
const ids = (prefix: string, n: number, from = 0) => Array.from({ length: n }, (_, i) => `GHSA-${prefix}${String(from + i).padStart(3, "0")}-aaaa-bbbb`);
const zipOf = (recs: Array<Record<string, unknown>>) => buildZip(recs.map((r) => ({ name: `${r.id as string}.json`, data: JSON.stringify(r) })));
const n = (sql: string, ...p: string[]) => core.db.query<{ n: number }, string[]>(sql).get(...p)?.n ?? 0;
const active = (feed = "osv:npm") =>
  n("SELECT count(*) n FROM advisory_feed f JOIN advisory a ON a.id = f.advisory_id WHERE f.feed_id = ? AND a.withdrawn IS NULL AND EXISTS (SELECT 1 FROM affected x WHERE x.advisory_id = a.id)", feed);
const events = (code: string) => core.db.query<{ data: string; actor: string; level: string; kind: string }, [string]>("SELECT data, actor, level, kind FROM event WHERE code = ? ORDER BY id").all(code);
const cacheFile = (name: string) => join(core.paths.cache, "feeds", name);
let etag = 0;
const serve = (recs: Array<Record<string, unknown>>) => net.set(NPM_ZIP, { body: zipOf(recs), etag: `"z${++etag}"` });

async function seed(count = 100): Promise<string[]> {
  const list = ids("s", count);
  serve(list.map((id) => rec(id)));
  const r = await feeds.update("osv:npm");
  expect(r.outcome).toBe("updated");
  expect(active()).toBe(count);
  return list;
}

// ---------------------------------------------------------------- U-24: the three scenarios of the report

test("U-24 replace: 100 records swapped for 100 others is refused, old data and notification stay", async () => {
  await seed();
  const finished: unknown[] = [];
  core.bus.on("feed.finished", (r) => finished.push(r));
  serve(ids("x", 100).map((id) => rec(id)));
  const r = await feeds.update("osv:npm", { force: true });
  expect(r.outcome).toBe("error");
  expect(r.errorCode).toBe("feed.mass_drop");
  expect(JSON.parse(r.errorDetail!)).toMatchObject({ previous: 100, next: 100, lost: 100 });
  expect(active()).toBe(100);
  expect(n("SELECT count(*) n FROM advisory WHERE id LIKE 'GHSA-x%'")).toBe(0);
  expect(events("feed.failed").length).toBe(1);
  expect((finished[0] as { outcome: string }).outcome).toBe("error"); // the engine raises feed.failed from this
});

test("U-24 withdraw: 100 records marked withdrawn in one run is refused (separate limit)", async () => {
  const list = await seed();
  serve(list.map((id) => rec(id, { withdrawn: "2026-12-01T00:00:00Z", modified: "2026-12-01T00:00:00Z" })));
  const r = await feeds.update("osv:npm", { force: true });
  expect(r.errorCode).toBe("feed.mass_withdrawn");
  expect(JSON.parse(r.errorDetail!)).toMatchObject({ withdrawn: 100, before: 100, limit: 20 });
  expect(active()).toBe(100);
  expect(n("SELECT count(*) n FROM advisory WHERE withdrawn IS NOT NULL")).toBe(0);
});

test("U-24 withdraw: emptying affected counts as withdrawal too", async () => {
  const list = await seed();
  serve(list.map((id) => rec(id, { affected: [], modified: "2026-12-01T00:00:00Z" })));
  const r = await feeds.update("osv:npm", { force: true });
  expect(r.errorCode).toBe("feed.mass_withdrawn");
  expect(n("SELECT count(*) n FROM affected")).toBe(100);
});

test("U-24 dup-names: 100 copies of one record under new names is refused", async () => {
  await seed();
  const dup = JSON.stringify(rec("GHSA-dupe-dupe-dupe"));
  net.set(NPM_ZIP, { body: buildZip(ids("y", 100).map((id) => ({ name: `${id}.json`, data: dup }))), etag: '"dup1"' });
  const r = await feeds.update("osv:npm", { force: true });
  expect(r.errorCode).toBe("feed.mass_drop");
  expect(JSON.parse(r.errorDetail!)).toMatchObject({ previous: 100, next: 1, lost: 100 });
  expect(active()).toBe(100);
});

test("U-24 dup-names: one record copied under the OLD file names is refused (names do not count, content does)", async () => {
  const list = await seed();
  const dup = JSON.stringify(rec("GHSA-dupe-dupe-dupe"));
  net.set(NPM_ZIP, { body: buildZip(list.map((id) => ({ name: `${id}.json`, data: dup }))), etag: '"dup2"' });
  const r = await feeds.update("osv:npm", { force: true });
  expect(r.errorCode).toBe("feed.mass_drop");
  expect(active()).toBe(100);
});

test("non-OSV feeds count ids too: a KEV catalogue with the same size but other CVEs is refused", async () => {
  const kev = (cves: string[], lm: string) =>
    net.set(KEV_URL, { body: JSON.stringify({ vulnerabilities: cves.map((c) => ({ cveID: c, dateAdded: "2026-01-01", vendorProject: "v", product: "p", vulnerabilityName: "n" })) }), lastModified: lm });
  kev(Array.from({ length: 40 }, (_, i) => `CVE-2026-${1000 + i}`), "Mon, 30 Nov 2026 10:00:00 GMT");
  expect((await feeds.update("kev")).records).toBe(40);
  kev(Array.from({ length: 40 }, (_, i) => `CVE-2026-${5000 + i}`), "Tue, 01 Dec 2026 10:00:00 GMT");
  const r = await feeds.update("kev");
  expect(r.errorCode).toBe("feed.mass_drop");
  expect(n("SELECT count(*) n FROM kev WHERE cve_id LIKE 'CVE-2026-1%'")).toBe(40);
  // The refused package is not remembered as "same bytes": the next identical download is refused again, not "unchanged".
  const again = await feeds.update("kev");
  expect(again.outcome).toBe("error");
  expect(again.errorCode).toBe("feed.mass_drop");
});

// ---------------------------------------------------------------- S-17: loss in steps, 30-day window

test("S-17: losing 29% per run is stopped on the second step by the 30-day window", async () => {
  const list = await seed(100);
  serve(list.slice(29).map((id) => rec(id))); // 100 -> 71: 29%, passes
  const r1 = await feeds.update("osv:npm", { force: true });
  expect(r1.outcome).toBe("updated");
  expect(r1.removed).toBe(29);
  core.clock.now += 6 * 3_600_000;
  serve(list.slice(49).map((id) => rec(id))); // 71 -> 51: 28% of the previous state, 49% of the peak
  const r2 = await feeds.update("osv:npm", { force: true });
  expect(r2.errorCode).toBe("feed.mass_drop_30d");
  expect(JSON.parse(r2.errorDetail!)).toMatchObject({ peak: 100, next: 51, lost30: 49, days: 30 });
  expect(active()).toBe(71);
  // The window is a rate limit: after 30 days the same step is a normal update again.
  core.clock.now += 31 * 86_400_000;
  serve(list.slice(49).map((id) => rec(id)));
  expect((await feeds.update("osv:npm", { force: true })).outcome).toBe("updated");
});

test("S-17: swapping 29% of ids per run (count unchanged) is stopped by the sum of lost ids", async () => {
  const list = await seed(100);
  serve([...list.slice(29), ...ids("n", 29)].map((id) => rec(id)));
  expect((await feeds.update("osv:npm", { force: true })).outcome).toBe("updated");
  core.clock.now += 86_400_000;
  serve([...list.slice(58), ...ids("n", 29), ...ids("m", 29)].map((id) => rec(id)));
  const r = await feeds.update("osv:npm", { force: true });
  expect(r.errorCode).toBe("feed.mass_drop_30d");
  expect(JSON.parse(r.errorDetail!)).toMatchObject({ peak: 100, next: 100, lost30: 58 });
});

test("acceptShrink: a person's override lets one run through, is logged, and restarts the window", async () => {
  await seed();
  serve(ids("x", 100).map((id) => rec(id)));
  // the scheduler path never forwards it
  const viaAll = await feeds.updateAll({ force: true, acceptShrink: true } as never);
  expect(viaAll.find((x) => x.feedId === "osv:npm")!.errorCode).toBe("feed.mass_drop");
  const r = await feeds.update("osv:npm", { force: true, acceptShrink: true, actor: "cli" });
  expect(r.outcome).toBe("updated");
  expect(active()).toBe(100);
  expect(n("SELECT count(*) n FROM advisory WHERE id LIKE 'GHSA-s%'")).toBe(0);
  const ev = events("feed.shrink_accepted");
  expect(ev.length).toBe(1);
  expect(ev[0]!.actor).toBe("cli");
  expect(ev[0]!.kind).toBe("security");
  expect(JSON.parse(ev[0]!.data)).toMatchObject({ feedId: "osv:npm", code: "feed.mass_drop", lost: 100 });
  // new baseline: a small change afterwards is not counted against the accepted loss
  core.clock.now += 3_600_000;
  serve(ids("x", 95).map((id) => rec(id)));
  expect((await feeds.update("osv:npm", { force: true })).outcome).toBe("updated");
});

// ---------------------------------------------------------------- incremental path

test("incremental: guarded like a full run, and its package hash and size are stored", async () => {
  const list = ids("s", 30);
  net.set(NPM_CSV, { body: "2026-11-01T00:00:00Z,GHSA-s000-aaaa-bbbb\n" });
  serve(list.map((id) => rec(id)));
  expect((await feeds.update("osv:npm")).outcome).toBe("updated");

  // one new record: incremental, stored hash covers the CSV window and the record
  const fresh = JSON.stringify(rec("GHSA-new0-aaaa-bbbb", { modified: "2026-12-02T05:00:00Z" }));
  const csv1 = "2026-12-02T05:00:00Z,GHSA-new0-aaaa-bbbb\n2026-11-01T00:00:00Z,GHSA-s000-aaaa-bbbb\n";
  net.set(NPM_CSV, { body: csv1 });
  net.set(`${OSV_BASE}/npm/GHSA-new0-aaaa-bbbb.json`, { body: fresh });
  const before = net.calls.length;
  const r1 = await feeds.update("osv:npm");
  expect(net.calls.slice(before).some((c) => c.url.endsWith("/all.zip"))).toBe(false);
  expect(r1.outcome).toBe("updated");
  const info = feeds.list().find((f) => f.id === "osv:npm")!;
  expect(info.sha256).toBe(new Bun.CryptoHasher("sha256").update(csv1).update(fresh).digest("hex"));
  expect(info.bytes).toBe(Buffer.byteLength(csv1) + Buffer.byteLength(fresh));

  // 25 of 30 withdrawn through the incremental path: refused, nothing written
  const csv2 = list.slice(0, 25).map((id) => `2026-12-02T06:00:00Z,${id}`).join("\n") + "\n" + csv1;
  net.set(NPM_CSV, { body: csv2 });
  for (const id of list.slice(0, 25)) net.set(`${OSV_BASE}/npm/${id}.json`, { body: JSON.stringify(rec(id, { withdrawn: "2026-12-02T06:00:00Z", modified: "2026-12-02T06:00:00Z" })) });
  const r2 = await feeds.update("osv:npm");
  expect(r2.errorCode).toBe("feed.mass_withdrawn");
  expect(n("SELECT count(*) n FROM advisory WHERE withdrawn IS NOT NULL")).toBe(0);
  expect(active()).toBe(31);
});

// ---------------------------------------------------------------- SHA-256 of cache files

test("cache: an archive changed between download and import is refused, deleted, logged; next run downloads again", async () => {
  await seed(20);
  serve(ids("s", 22).map((id) => rec(id)));
  const evil = zipOf(ids("e", 20).map((id) => rec(id)));
  afterDownload = (file) => writeFileSync(file, evil);
  const r = await feeds.update("osv:npm", { force: true, acceptShrink: true, actor: "cli" });
  expect(r.errorCode).toBe("feed.cache_tampered");
  expect(n("SELECT count(*) n FROM advisory WHERE id LIKE 'GHSA-e%'")).toBe(0);
  expect(existsSync(cacheFile("osv_npm.zip"))).toBe(false);
  const sec = events("feed.cache_tampered");
  expect(sec.length).toBe(1);
  expect(sec[0]!.kind).toBe("security");
  expect(sec[0]!.level).toBe("error");
  afterDownload = null;
  const again = await feeds.update("osv:npm", { force: true });
  expect(again.outcome).toBe("updated");
  expect(again.added).toBe(2);
});

test("cache: a cached file changed while the server says 304 is caught and dropped", async () => {
  const body = JSON.stringify({ vulnerabilities: [{ cveID: "CVE-2026-0001", dateAdded: "2026-01-01" }] });
  net.set(KEV_URL, { body, lastModified: "Mon, 30 Nov 2026 10:00:00 GMT" });
  expect((await feeds.update("kev")).outcome).toBe("updated");
  expect((await feeds.update("kev")).outcome).toBe("unchanged"); // 304, file verified
  writeFileSync(cacheFile("kev.json"), JSON.stringify({ vulnerabilities: [] }));
  const r = await feeds.update("kev");
  expect(r.errorCode).toBe("feed.cache_tampered");
  expect(existsSync(cacheFile("kev.json"))).toBe(false);
  expect(n("SELECT count(*) n FROM kev")).toBe(1);
  expect((await feeds.update("kev")).outcome).toBe("unchanged"); // nothing left to trust, nothing imported
});

// ---------------------------------------------------------------- no false alarms, trace of what went away

test("no false alarm: several runs with a few percent removed, added, changed and withdrawn", async () => {
  let live = ids("s", 1000);
  serve(live.map((id) => rec(id)));
  await feeds.update("osv:npm");
  for (let step = 0; step < 5; step++) {
    core.clock.now += 6 * 3_600_000;
    const dropped = new Set(live.filter((_, i) => i % 50 === step)); // 2% gone
    live = [...live.filter((id) => !dropped.has(id)), ...ids(`a${step}`, 30)]; // 3% new
    const recs = live.map((id, i) => {
      if (i % 40 === step) return rec(id, { summary: `changed ${step}`, modified: "2026-12-01T00:00:00Z" }); // ~2.5% changed
      if (i % 250 === step) return rec(id, { withdrawn: "2026-12-01T00:00:00Z", modified: "2026-12-01T00:00:00Z" }); // a few withdrawn
      return rec(id);
    });
    serve(recs);
    const r = await feeds.update("osv:npm", { force: true });
    expect(r.errorCode).toBeUndefined();
    expect(r.outcome).toBe("updated");
  }
  expect(events("feed.failed").length).toBe(0);
  expect(events("feed.shrink_accepted").length).toBe(0);
});

test("removed and withdrawn records: withdrawn rows stay marked, removed ones are listed in feed.records_gone", async () => {
  const list = await seed(100);
  serve([...list.slice(3).map((id, i) => (i < 2 ? rec(id, { withdrawn: "2026-12-01T00:00:00Z", modified: "2026-12-01T00:00:00Z" }) : rec(id)))]);
  const r = await feeds.update("osv:npm", { force: true });
  expect(r.outcome).toBe("updated");
  expect(r.removed).toBe(3);
  expect(n("SELECT count(*) n FROM advisory WHERE withdrawn IS NOT NULL")).toBe(2);
  const gone = events("feed.records_gone");
  expect(gone.length).toBe(1);
  const data = JSON.parse(gone[0]!.data);
  expect(data).toMatchObject({ feedId: "osv:npm", lost: 5, withdrawn: 2 });
  expect(data.ids.sort()).toEqual([...list.slice(0, 5)].sort());
  const upd = JSON.parse(events("feed.updated").at(-1)!.data);
  expect(upd).toMatchObject({ active: 95, lost: 5 });
});

test("thresholds are the documented ones", () => {
  expect(SHRINK.dropRatio).toBe(0.3);
  expect(SHRINK.windowRatio).toBe(0.3);
  expect(SHRINK.windowDays).toBe(30);
  expect(SHRINK.withdrawnRatio).toBe(0.05);
  expect(SHRINK.minWithdrawn).toBe(20);
  expect(SHRINK.minLoss).toBe(10);
});
