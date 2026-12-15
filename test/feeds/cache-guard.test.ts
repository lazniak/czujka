// U-11, round 5: a cache folder outside the data folder is checked right before every use, not once per 10 minutes.
// A quick check (identity of the folder and of feeds, links, handles, names) runs before each download, after it and
// before a cached file is read; the full inspection runs when that identity changed. The feeds folder is pinned for
// the run, every written file is checked by its open descriptor, and a swap to a junction mid-download aborts with
// feed.cache_insecure. Real junctions (no admin needed) and, on Windows, real icacls.

import { afterEach, beforeEach, describe, expect, test } from "bun:test";
import { closeSync, existsSync, mkdirSync, mkdtempSync, openSync, readdirSync, readFileSync, realpathSync, renameSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import type { FeedsModule } from "../../src/core/contracts.ts";
import { CzujkaError } from "../../src/core/types.ts";
import { downloadToCache, type FeedAdapter, openVerified, readVerified, unchangedResult } from "../../src/feeds/adapter.ts";
import { CacheGuard, type CacheVerdict } from "../../src/feeds/cache-guard.ts";
import { createFeeds, feedDefs } from "../../src/feeds/index.ts";
import { createOutbound } from "../../src/feeds/outbound.ts";
import { allHosts, hostsFor, OSV_BASE } from "../../src/feeds/sources.ts";
import { GHSA_NPM } from "./fixtures.ts";
import { buildZip, FakeNet, makeCore } from "./helpers.ts";

const WIN = process.platform === "win32";
const ZIP_URL = `${OSV_BASE}/npm/all.zip`;
const CSV_URL = `${OSV_BASE}/npm/modified_id.csv`;

let core: ReturnType<typeof makeCore>;
let net: FakeNet;
let outside: string;
let cacheDir: string;
let verdict: CacheVerdict;
let inspected: number;
let feeds: FeedsModule;
const zipBody = () => buildZip([{ name: "GHSA-35jh-r3h4-6jhm.json", data: JSON.stringify(GHSA_NPM) }]);

/** A zip route that runs `during` after the first chunk went out, i.e. while the download writes its file. */
function slowZip(during: () => void): () => Response {
  return () => {
    const body = zipBody();
    let step = 0;
    return new Response(
      new ReadableStream<Uint8Array>({
        pull(ctrl) {
          if (step === 0) ctrl.enqueue(body.subarray(0, 10));
          else if (step === 1) {
            during();
            ctrl.enqueue(body.subarray(10));
          } else ctrl.close();
          step++;
        },
      }),
      { status: 200, headers: { etag: '"n1"' } },
    );
  };
}

const events = (code: string) => core.db.query<{ data: string }, [string]>("SELECT data FROM event WHERE code = ? ORDER BY id").all(code).map((r) => JSON.parse(r.data));

beforeEach(() => {
  core = makeCore();
  // the real path: handle checks compare with what the system reports (no short 8.3 names)
  outside = realpathSync.native(mkdtempSync(join(tmpdir(), "czujka-guard-")));
  cacheDir = join(outside, "cache");
  mkdirSync(cacheDir, { recursive: true });
  const base = core.setting;
  core.setting = ((k: string) => (k === "cache.dir" ? cacheDir : base(k as never))) as typeof core.setting;
  net = new FakeNet();
  net.set(CSV_URL, { body: "2026-10-17T02:55:38Z,GHSA-35jh-r3h4-6jhm\n" });
  net.set(ZIP_URL, { body: zipBody(), etag: '"n1"' });
  verdict = { ok: true, insecure: [] };
  inspected = 0;
  feeds = createFeeds(core, {
    outbound: createOutbound({ db: core.db, hostsFor, allHosts, transport: net.transport }),
    verifyCache: async () => {
      inspected++;
      return verdict;
    },
  });
});
afterEach(() => {
  feeds.stopScheduler();
  core.cleanup();
  rmSync(outside, { recursive: true, force: true });
});

describe("U-11 item 1: checked right before each use", () => {
  test("a change after the run started is caught right before the download: nothing is requested from the dump URL", async () => {
    // first run: passes and leaves the folder verified
    expect((await feeds.update("osv:npm")).outcome).toBe("updated");
    const before = inspected;
    // second run: between the start check and the download (during the CSV request) a file appears in the folder
    net.set(CSV_URL, () => {
      writeFileSync(join(cacheDir, "planted.txt"), "x");
      verdict = { ok: false, insecure: [`${cacheDir} (writable by S-1-1-0)`] };
      return new Response("2026-10-17T02:55:38Z,GHSA-35jh-r3h4-6jhm\n", { status: 200 });
    });
    net.calls.length = 0;
    const r = await feeds.update("osv:npm", { force: true });
    expect(r.errorCode).toBe("feed.cache_insecure");
    expect(inspected).toBe(before + 1); // the run start reuses the verdict (unchanged); the download check does not
    expect(net.calls.map((c) => c.url)).toEqual([CSV_URL]); // the dump was never requested
    const ev = events("daemon.cache_insecure").at(-1);
    expect(ev).toMatchObject({ source: "feed_update", stage: "download" });
  });

  test("an unchanged folder is not inspected again; any visible change is (no 10-minute window)", async () => {
    expect((await feeds.update("osv:npm")).outcome).toBe("updated");
    const once = inspected;
    expect((await feeds.update("osv:npm", { force: true })).errorCode).toBeUndefined();
    expect(inspected).toBe(once); // our own download into feeds is not a change
    writeFileSync(join(cacheDir, "feeds", "notes.txt"), "x");
    await feeds.update("osv:npm", { force: true });
    expect(inspected).toBe(once + 1);
  });

  test("a change of rights on the folder is noticed by the quick check (real icacls, Windows)", async () => {
    if (!WIN) return;
    expect((await feeds.update("osv:npm")).outcome).toBe("updated");
    const once = inspected;
    const icacls = join(process.env.SystemRoot ?? "C:\\Windows", "System32", "icacls.exe");
    const p = Bun.spawnSync([icacls, cacheDir, "/grant", "*S-1-5-32-545:(OI)(CI)(M)"]);
    expect(p.exitCode).toBe(0);
    verdict = { ok: false, insecure: [`${cacheDir} (writable by S-1-5-32-545)`] };
    const r = await feeds.update("osv:npm", { force: true });
    expect(r.errorCode).toBe("feed.cache_insecure");
    expect(inspected).toBe(once + 1);
  }, 30_000);

  test("the full inspection is redone after 10 minutes even when nothing visible changed", async () => {
    let now = 1_000_000;
    let calls = 0;
    const g = new CacheGuard({ root: () => cacheDir, verify: async () => (calls++, { ok: true, insecure: [] }), onInsecure() {}, onForeign() {}, now: () => now });
    await g.check("run");
    await g.check("download");
    expect(calls).toBe(1);
    now += 10 * 60_000;
    await g.check("download");
    expect(calls).toBe(2);
  });

  test("a read after the download refuses a folder that changed since the check (synchronous path)", async () => {
    const g = new CacheGuard({ root: () => cacheDir, verify: async () => ({ ok: true, insecure: [] }), onInsecure() {}, onForeign() {} });
    await g.check("run");
    g.checkSync("import");
    writeFileSync(join(cacheDir, "other.txt"), "x");
    expect(() => g.checkSync("import")).toThrow(CzujkaError);
    // never cached: the next asynchronous check inspects again and goes on
    await g.check("run");
    g.checkSync("import");
  });

  test("foreign entries are reported once as a warning, not silently used, and the update goes on", async () => {
    mkdirSync(join(cacheDir, "feeds"), { recursive: true });
    writeFileSync(join(cacheDir, "feeds", "README.txt"), "x");
    verdict = { ok: true, insecure: [], foreign: [join(cacheDir, "feeds", "README.txt")], foreignCount: 1 };
    expect((await feeds.update("osv:npm")).outcome).toBe("updated");
    await feeds.update("osv:npm", { force: true });
    const ev = events("daemon.cache_foreign");
    expect(ev).toHaveLength(1);
    expect(ev[0]).toMatchObject({ count: 1, source: "feed_update" });
    expect(existsSync(join(cacheDir, "feeds", "README.txt"))).toBe(true); // never deleted by the cleanup
  });
});

describe("U-11 item 2: check and use cannot be pulled apart", () => {
  test("while a run uses the cache folder, no file open yet, it cannot be renamed or swapped (pinned, Windows)", async () => {
    if (!WIN) return;
    mkdirSync(join(cacheDir, "feeds"));
    let renameError: string | null = null;
    // the CSV request comes before the download opens any file: only the pin holds the folder in place
    net.set(CSV_URL, () => {
      try {
        renameSync(cacheDir, `${cacheDir}-moved`);
      } catch (e) {
        renameError = (e as NodeJS.ErrnoException).code ?? "error";
      }
      return new Response("2026-10-17T02:55:38Z,GHSA-35jh-r3h4-6jhm\n", { status: 200 });
    });
    const r = await feeds.update("osv:npm");
    expect(renameError).not.toBeNull();
    expect(r.outcome).toBe("updated");
    // after the run the pin is gone
    renameSync(cacheDir, `${cacheDir}-moved`);
    expect(existsSync(`${cacheDir}-moved`)).toBe(true);
  });

  test("mid-download swap without the pin: refused by Windows (open file), else aborted with feed.cache_insecure", async () => {
    const elsewhere = join(outside, "elsewhere");
    mkdirSync(join(elsewhere, "feeds"), { recursive: true });
    const realPin = CacheGuard.prototype.pin;
    CacheGuard.prototype.pin = () => ({ pinned: false, close() {} });
    try {
      // the first run makes the feeds folder and verifies it
      expect((await feeds.update("osv:npm")).outcome).toBe("updated");
      let swapped = false;
      net.set(
        ZIP_URL,
        slowZip(() => {
          try {
            renameSync(cacheDir, `${cacheDir}-old`);
            symlinkSync(elsewhere, cacheDir, "junction");
            swapped = true;
          } catch {
            // Windows: the .tmp file being written keeps every folder above it in place
          }
        }),
      );
      const r = await feeds.update("osv:npm", { force: true });
      if (WIN) {
        expect(swapped).toBe(false);
        expect(r.errorCode).toBeUndefined();
        return;
      }
      expect(swapped).toBe(true);
      expect(r.errorCode).toBe("feed.cache_insecure");
      // nothing was written through the link
      expect(readdirSync(join(elsewhere, "feeds"))).toEqual([]);
      expect(events("daemon.cache_insecure").length).toBeGreaterThan(0);
    } finally {
      CacheGuard.prototype.pin = realPin;
    }
  });

  for (const how of ["readVerified", "openVerified"] as const) {
    test(`a junction swapped in between the download and the import aborts with feed.cache_insecure (${how}, pin not available)`, async () => {
      const elsewhere = join(outside, "elsewhere");
      mkdirSync(join(elsewhere, "feeds"), { recursive: true });
      const npm = feedDefs().find((d) => d.id === "osv:npm")!;
      let swapped = false;
      let imported: string | null = null;
      const adapter: FeedAdapter = {
        async run(r) {
          const dl = await downloadToCache(r, ZIP_URL, "osv-npm.zip", "none");
          // the same bytes, planted where the junction points
          writeFileSync(join(elsewhere, "feeds", "osv-npm.zip"), readFileSync(dl.file));
          renameSync(cacheDir, `${cacheDir}-old`);
          symlinkSync(elsewhere, cacheDir, "junction");
          swapped = true;
          if (how === "readVerified") imported = readVerified(r, dl).toString("hex").slice(0, 8);
          else closeSync(await openVerified(r, dl));
          return unchangedResult(0);
        },
      };
      feeds.stopScheduler();
      const realPin = CacheGuard.prototype.pin;
      CacheGuard.prototype.pin = () => ({ pinned: false, close() {} });
      try {
        const f = createFeeds(core, {
          defs: [{ ...npm, adapter }],
          outbound: createOutbound({ db: core.db, hostsFor, allHosts, transport: net.transport }),
          verifyCache: async () => verdict,
        });
        const r = await f.update("osv:npm");
        expect(swapped).toBe(true);
        expect(imported).toBeNull();
        expect(r.errorCode).toBe("feed.cache_insecure");
      } finally {
        CacheGuard.prototype.pin = realPin;
      }
    });
  }

  test("the feeds folder replaced by a junction between runs is refused before any request", async () => {
    expect((await feeds.update("osv:npm")).outcome).toBe("updated");
    const elsewhere = join(outside, "elsewhere");
    mkdirSync(elsewhere);
    renameSync(join(cacheDir, "feeds"), join(cacheDir, "feeds-old"));
    try {
      symlinkSync(elsewhere, join(cacheDir, "feeds"), "junction");
    } catch {
      return;
    }
    net.calls.length = 0;
    const r = await feeds.update("osv:npm", { force: true });
    expect(r.errorCode).toBe("feed.cache_insecure");
    expect(net.calls).toHaveLength(0);
    expect(readdirSync(elsewhere)).toEqual([]);
  });

  test("a junction with an own file name in feeds is refused; the cleanup does not follow it", async () => {
    expect((await feeds.update("osv:npm")).outcome).toBe("updated");
    const elsewhere = join(outside, "victim");
    mkdirSync(elsewhere);
    writeFileSync(join(elsewhere, "keep.zip"), "x");
    try {
      symlinkSync(elsewhere, join(cacheDir, "feeds", "kev.json"), "junction");
    } catch {
      return;
    }
    const r = await feeds.update("osv:npm", { force: true });
    expect(r.errorCode).toBe("feed.cache_insecure");
    feeds.cleanCache({ all: true });
    expect(existsSync(join(elsewhere, "keep.zip"))).toBe(true);
  });

  test("checkFile: a descriptor reached through a junction is not the checked file", async () => {
    const g = new CacheGuard({ root: () => cacheDir, verify: async () => ({ ok: true, insecure: [] }), onInsecure() {}, onForeign() {} });
    mkdirSync(join(cacheDir, "feeds"), { recursive: true });
    await g.check("run");
    const good = join(cacheDir, "feeds", "a.json");
    writeFileSync(good, "{}");
    const fd = openSync(good, "r");
    try {
      g.checkFile(fd, good, "import");
      // the same descriptor against another path (a swapped name) is refused
      const other = join(cacheDir, "feeds", "b.json");
      writeFileSync(other, "{}");
      expect(() => g.checkFile(fd, other, "import")).toThrow(CzujkaError);
    } finally {
      closeSync(fd);
    }
    const elsewhere = join(outside, "via");
    mkdirSync(elsewhere);
    writeFileSync(join(elsewhere, "c.json"), "{}");
    try {
      symlinkSync(elsewhere, join(outside, "link"), "junction");
    } catch {
      return;
    }
    const via = join(outside, "link", "c.json");
    const fd2 = openSync(via, "r");
    try {
      expect(() => g.checkFile(fd2, via, "import")).toThrow(CzujkaError);
    } finally {
      closeSync(fd2);
    }
  });
});
