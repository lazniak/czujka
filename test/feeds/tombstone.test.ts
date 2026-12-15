// Tombstones of advisories that vanished from their source (schema 5), through the real OSV import: a record
// missing from the next dump (also after an accepted shrink) leaves id, source, time, summary and packages; a
// record that comes back removes its tombstone.

import { afterEach, beforeEach, expect, test } from "bun:test";
import type { FeedsModule } from "../../src/core/contracts.ts";
import { createFeeds, type UpdateOptions } from "../../src/feeds/index.ts";
import { createOutbound } from "../../src/feeds/outbound.ts";
import { allHosts, hostsFor, OSV_BASE } from "../../src/feeds/sources.ts";
import { rec } from "./fixtures.ts";
import { buildZip, FakeNet, makeCore } from "./helpers.ts";

type Feeds = FeedsModule & { update(feedId: string, o?: UpdateOptions): ReturnType<FeedsModule["update"]> };

let core: ReturnType<typeof makeCore>;
let net: FakeNet;
let feeds: Feeds;

beforeEach(() => {
  core = makeCore();
  net = new FakeNet();
  feeds = createFeeds(core, { outbound: createOutbound({ db: core.db, hostsFor, allHosts, transport: net.transport }) }) as Feeds;
});
afterEach(() => {
  feeds.stopScheduler();
  core.cleanup();
});

const NPM_ZIP = `${OSV_BASE}/npm/all.zip`;
const ids = (prefix: string, n: number) => Array.from({ length: n }, (_, i) => `GHSA-${prefix}${String(i).padStart(3, "0")}-aaaa-bbbb`);
let etag = 0;
const serve = (recs: Array<Record<string, unknown>>) => net.set(NPM_ZIP, { body: buildZip(recs.map((r) => ({ name: `${r.id as string}.json`, data: JSON.stringify(r) }))), etag: `"t${++etag}"` });
type Tomb = { id: string; source: string; feed_id: string; vanished_at: number; summary: string; aliases: string; packages: string };
const tombs = () => core.db.query<Tomb, []>("SELECT * FROM advisory_tombstone ORDER BY id").all();

test("a record that vanished leaves a tombstone; it goes when the record returns", async () => {
  const list = ids("t", 40);
  serve(list.map((id, i) => rec(id, i === 0 ? { aliases: ["CVE-2026-40000"] } : {})));
  expect((await feeds.update("osv:npm")).outcome).toBe("updated");
  expect(tombs()).toEqual([]);

  const before = Date.now();
  serve(list.slice(3).map((id) => rec(id)));
  const r = await feeds.update("osv:npm", { force: true });
  expect(r).toMatchObject({ outcome: "updated", removed: 3 });
  // removed ids are in touchedAdvisories, so the engine re-matches their packages (through the tombstone)
  expect([...r.touchedAdvisories].sort()).toEqual(list.slice(0, 3));
  const t = tombs();
  expect(t.map((x) => x.id)).toEqual(list.slice(0, 3));
  expect(t[0]).toMatchObject({ source: "GHSA", feed_id: "osv:npm", summary: `summary of ${list[0]}` });
  expect(t[0]!.vanished_at).toBeGreaterThanOrEqual(before);
  expect(JSON.parse(t[0]!.aliases)).toEqual(["CVE-2026-40000"]);
  expect(JSON.parse(t[0]!.packages)).toEqual([{ ecosystem: "npm", name: `pkg-${list[0]!.toLowerCase()}` }]);
  // withdrawn records stay as rows (withdrawn column), not tombstones
  expect(core.db.query("SELECT count(*) AS n FROM advisory WHERE id IN (SELECT id FROM advisory_tombstone)").get()).toEqual({ n: 0 });

  serve(list.slice(1).map((id) => rec(id, { modified: "2026-12-05T00:00:00Z" })));
  expect((await feeds.update("osv:npm", { force: true })).outcome).toBe("updated");
  expect(tombs().map((x) => x.id)).toEqual([list[0]!]);
});

test("an accepted shrink leaves tombstones for every vanished record", async () => {
  const list = ids("u", 30);
  serve(list.map((id) => rec(id)));
  await feeds.update("osv:npm");
  serve(list.slice(20).map((id) => rec(id)));
  const refused = await feeds.update("osv:npm", { force: true });
  expect(refused.errorCode).toBe("feed.mass_drop");
  expect(tombs()).toEqual([]);
  const r = await feeds.update("osv:npm", { force: true, acceptShrink: true, actor: "cli" });
  expect(r).toMatchObject({ outcome: "updated", removed: 20 });
  expect(tombs().map((x) => x.id)).toEqual(list.slice(0, 20));
});
