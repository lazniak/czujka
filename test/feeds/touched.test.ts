// touchedTruncated through the real runner: a run that touches more ids than TOUCHED_CAP says so in its result,
// in feed.updated and on FeedInfo (GET /feeds); a later small run clears the FeedInfo flag.

import { afterEach, beforeEach, expect, test } from "bun:test";
import type { FeedsModule } from "../../src/core/contracts.ts";
import type { FeedUpdateResult } from "../../src/core/types.ts";
import { TOUCHED_CAP } from "../../src/feeds/adapter.ts";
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
const ids = (n: number) => Array.from({ length: n }, (_, i) => `GHSA-t${String(i).padStart(5, "0")}-aaaa-bbbb`);
let etag = 0;
const serve = (recs: Array<Record<string, unknown>>) => net.set(NPM_ZIP, { body: buildZip(recs.map((r) => ({ name: `${r.id as string}.json`, data: JSON.stringify(r) }))), etag: `"c${++etag}"` });
const info = () => feeds.list().find((f) => f.id === "osv:npm")!;

test("more touched ids than the cap: touchedTruncated in the result, the event, FeedInfo; cleared by a small run", async () => {
  expect(TOUCHED_CAP).toBe(5000);
  const finished: FeedUpdateResult[] = [];
  core.bus.on("feed.finished", (r) => finished.push(r));
  const list = ids(TOUCHED_CAP + 20);
  serve(list.map((id) => rec(id)));
  const r = await feeds.update("osv:npm");
  expect(r.outcome).toBe("updated");
  expect(r.touchedAdvisories.length).toBe(TOUCHED_CAP);
  expect(r.touchedTruncated).toBe(true);
  expect(finished.at(-1)!.touchedTruncated).toBe(true);
  expect(info().touchedTruncated).toBe(true);
  const ev = core.db.query<{ data: string }, []>("SELECT data FROM event WHERE code = 'feed.updated' ORDER BY id DESC LIMIT 1").get()!;
  expect(JSON.parse(ev.data)).toMatchObject({ touchedTruncated: true, touched: TOUCHED_CAP });

  // nothing new: unchanged keeps the last changing run's flag
  const same = await feeds.update("osv:npm");
  expect(same).toMatchObject({ outcome: "unchanged", touchedTruncated: false });
  expect(info().touchedTruncated).toBe(true);

  // a small change: the flag goes
  serve(list.map((id, i) => rec(id, i < 3 ? { modified: "2026-12-06T00:00:00Z", summary: `new summary ${i}` } : {})));
  const small = await feeds.update("osv:npm", { force: true });
  expect(small).toMatchObject({ outcome: "updated", touchedTruncated: false });
  expect(small.touchedAdvisories.sort()).toEqual(list.slice(0, 3));
  expect(info().touchedTruncated).toBe(false);
}, 30_000);

test("results of skipped and failed runs say touchedTruncated: false", async () => {
  const r = await feeds.update("no-such-feed");
  expect(r).toMatchObject({ outcome: "error", touchedAdvisories: [], touchedTruncated: false });
});
