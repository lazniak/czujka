// U-11e: a cache folder outside the data folder is inspected again before a download writes to it. An insecure
// folder stops the update with feed.cache_insecure before any request; a passed inspection is reused for a while,
// and a different folder is inspected anew.

import { afterEach, beforeEach, describe, expect, test } from "bun:test";
import { mkdirSync, mkdtempSync, realpathSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import type { FeedsModule } from "../../src/core/contracts.ts";
import { createFeeds } from "../../src/feeds/index.ts";
import { createOutbound } from "../../src/feeds/outbound.ts";
import { allHosts, hostsFor, OSV_BASE } from "../../src/feeds/sources.ts";
import { GHSA_NPM } from "./fixtures.ts";
import { buildZip, FakeNet, makeCore } from "./helpers.ts";

let core: ReturnType<typeof makeCore>;
let net: FakeNet;
let outside: string;
let cacheDir: string;
let verdict: { ok: boolean; insecure: string[] };
let inspected: string[];
/** Requests made before each inspection: 0 means the inspection came first. */
const inspectedBeforeCalls: number[] = [];
let feeds: FeedsModule;

beforeEach(() => {
  core = makeCore();
  // the real path: handle checks compare with what the system reports (no short 8.3 names)
  outside = realpathSync.native(mkdtempSync(join(tmpdir(), "czujka-cache-outside-")));
  cacheDir = join(outside, "a");
  mkdirSync(cacheDir, { recursive: true });
  const base = core.setting;
  core.setting = ((k: string) => (k === "cache.dir" ? cacheDir : base(k as never))) as typeof core.setting;
  net = new FakeNet();
  net.set(`${OSV_BASE}/npm/modified_id.csv`, { body: "2026-10-17T02:55:38Z,GHSA-35jh-r3h4-6jhm\n" });
  net.set(`${OSV_BASE}/npm/all.zip`, { body: buildZip([{ name: "GHSA-35jh-r3h4-6jhm.json", data: JSON.stringify(GHSA_NPM) }]), etag: '"n1"' });
  verdict = { ok: true, insecure: [] };
  inspected = [];
  feeds = createFeeds(core, {
    outbound: createOutbound({ db: core.db, hostsFor, allHosts, transport: net.transport }),
    verifyCache: async (dir) => {
      inspected.push(dir);
      // the inspection runs before the download: nothing went out yet at this point of a run
      inspectedBeforeCalls.push(net.calls.length);
      return verdict;
    },
  });
});
afterEach(() => {
  feeds.stopScheduler();
  core.cleanup();
  rmSync(outside, { recursive: true, force: true });
  inspectedBeforeCalls.length = 0;
});

describe("feed.cache_insecure", () => {
  test("an insecure folder outside the data folder stops the update before any request", async () => {
    verdict = { ok: false, insecure: [join(cacheDir, "osv")] };
    const r = await feeds.update("osv:npm");
    expect(r.outcome).toBe("error");
    expect(r.errorCode).toBe("feed.cache_insecure");
    expect(net.calls).toHaveLength(0);
    expect(inspected).toEqual([cacheDir]);
    const ev = core.db.query<{ data: string; level: string }, []>("SELECT data, level FROM event WHERE code = 'daemon.cache_insecure' ORDER BY id DESC LIMIT 1").get()!;
    expect(ev.level).toBe("warn");
    expect(JSON.parse(ev.data)).toMatchObject({ source: "feed_update" });
    const st = feeds.list().find((f) => f.id === "osv:npm")!;
    expect(st.errorCode).toBe("feed.cache_insecure");
  });

  test("a failed inspection is never cached: the next run inspects again and goes on once the folder is fixed", async () => {
    verdict = { ok: false, insecure: [cacheDir] };
    expect((await feeds.update("osv:npm")).errorCode).toBe("feed.cache_insecure");
    verdict = { ok: true, insecure: [] };
    const r = await feeds.update("osv:npm");
    expect(r.outcome).toBe("updated");
    expect(inspected).toHaveLength(2);
    expect(inspectedBeforeCalls).toEqual([0, 0]);
    expect(net.calls.length).toBeGreaterThan(0);
  });

  test("a passed inspection is reused for the same folder; a different folder is inspected anew", async () => {
    expect((await feeds.update("osv:npm")).outcome).toBe("updated");
    await feeds.update("osv:npm");
    expect(inspected).toEqual([cacheDir]);
    cacheDir = join(outside, "b");
    mkdirSync(cacheDir, { recursive: true });
    verdict = { ok: false, insecure: [cacheDir] };
    expect((await feeds.update("osv:npm")).errorCode).toBe("feed.cache_insecure");
    expect(inspected).toEqual([join(outside, "a"), cacheDir]);
  });

  test("the cache inside the data folder is never inspected", async () => {
    cacheDir = "";
    const r = await feeds.update("osv:npm");
    expect(r.outcome).toBe("updated");
    expect(inspected).toHaveLength(0);
  });
});
