// U-29: the self-check scheduler takes any interval without overflowing setTimeout.
// deps.own: from source, the repository's own dev tools in bun.lock are checked against the local database.

import { afterEach, beforeEach, describe, expect, test } from "bun:test";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { Bus } from "../../src/core/bus.ts";
import { DEFAULT_SETTINGS, type Settings } from "../../src/core/config.ts";
import type { Core, Modules } from "../../src/core/contracts.ts";
import { getSetting, openDb, setSetting } from "../../src/core/db.ts";
import { createLogger } from "../../src/core/log.ts";
import { ensureDirs, resolvePaths } from "../../src/core/paths.ts";
import type { PackageCheck, PackageQuery } from "../../src/core/types.ts";
import { createFakeRunner } from "../../src/platform/runner.ts";
import { CHECKS, createSelfCheck, intervalMs, longTimeout, MAX_INTERVAL_HOURS, MAX_TIMER_MS, type CheckContext, type TimerApi } from "../../src/selfcheck/index.ts";

let root: string;
beforeEach(() => {
  root = mkdtempSync(join(tmpdir(), "czujka-selfcheck5-"));
});
afterEach(() => {
  rmSync(root, { recursive: true, force: true });
});

const NOW = Date.UTC(2026, 11, 11, 10, 0, 0);

function answer(q: PackageQuery, verdict: PackageCheck["verdict"] = "clean", ids: string[] = []): PackageCheck {
  return {
    query: q,
    verdict,
    severity: "high",
    hits: ids.map((id) => ({ advisoryId: id, aliases: [], summary: null, severity: "high", cvssScore: null, malicious: verdict === "malicious", kev: false, epss: null, fixedVersion: null, confidence: "confirmed", links: [] })),
    safeVersion: null,
    feedAgeMinutes: 1,
    notes: [],
  };
}

function defaultAnswer(q: PackageQuery): PackageCheck {
  if (q.name === "evil-pkg") return answer(q, "malicious", ["MAL-2026-1"]);
  if (q.name === "lodash" && q.version === "4.17.20") return answer(q, "vulnerable", ["GHSA-35jh-r3h4-6jhm"]);
  return answer(q);
}

function rig() {
  const paths = resolvePaths(join(root, "home"));
  ensureDirs(paths);
  const db = openDb({ file: ":memory:" });
  const core: Core = {
    db,
    bus: new Bus(),
    log: createLogger({ stderr: false }),
    paths,
    setting: <K extends keyof Settings>(k: K) => getSetting<Settings[K]>(db, k, DEFAULT_SETTINGS[k]),
    now: () => NOW,
  };
  const r = { core, engine: { answer: defaultAnswer }, asked: [] as string[], modules: null as unknown as Modules };
  r.modules = {
    core,
    feeds: { list: () => [], outbound: { allowedHosts: () => [] } },
    engine: { checkPackages: (qs: PackageQuery[]) => qs.map((q) => (r.asked.push(q.name), r.engine.answer(q))) },
  } as unknown as Modules;
  return r;
}

function ctx(r: ReturnType<typeof rig>, over: Partial<CheckContext> = {}): CheckContext {
  return {
    modules: r.modules,
    server: () => null,
    token: () => null,
    runner: createFakeRunner(),
    env: { os: "linux", vars: {} },
    compiled: false,
    execPath: process.execPath,
    interfaces: () => [],
    probe: async () => false,
    now: () => NOW,
    packageJson: { dependencies: {} },
    ...over,
  };
}

const depsOwn = (c: CheckContext) => CHECKS.find((x) => x.id === "deps.own")!.run(c);

/** Fake timers: records every delay, fires the oldest pending one on demand. */
function fakeTimers() {
  const pending: Array<{ fn: () => void; ms: number; id: number }> = [];
  const delays: number[] = [];
  let next = 1;
  const api: TimerApi = {
    setTimeout: (fn, ms) => {
      delays.push(ms);
      const id = next++;
      pending.push({ fn, ms, id });
      return id;
    },
    clearTimeout: (t) => {
      const i = pending.findIndex((p) => p.id === t);
      if (i >= 0) pending.splice(i, 1);
    },
  };
  return {
    api,
    delays,
    pending,
    fire() {
      pending.shift()?.fn();
    },
  };
}

describe("U-29: long self-check intervals", () => {
  test("longTimeout chains timers no longer than the 32-bit limit (600 hours from the report)", () => {
    const t = fakeTimers();
    let fired = 0;
    const ms = 600 * 3_600_000;
    longTimeout(() => fired++, ms, t.api);
    for (let i = 0; i < 10 && t.pending.length; i++) t.fire();
    expect(fired).toBe(1);
    expect(t.delays.every((d) => d > 0 && d <= MAX_TIMER_MS)).toBe(true);
    expect(t.delays.reduce((a, b) => a + b, 0)).toBe(ms);
    expect(t.delays).toHaveLength(2);
  });

  test("a short delay is one timer; cancel stops a chain in the middle", () => {
    const t = fakeTimers();
    let fired = 0;
    longTimeout(() => fired++, 1000, t.api);
    expect(t.delays).toEqual([1000]);
    t.fire();
    expect(fired).toBe(1);
    const t2 = fakeTimers();
    const cancel = longTimeout(() => fired++, 2000 * 3_600_000, t2.api);
    t2.fire();
    cancel();
    expect(t2.pending).toHaveLength(0);
    expect(fired).toBe(1);
  });

  test("intervalMs: at least 1 hour, at most ten years, 24 h when unreadable", () => {
    expect(intervalMs(600)).toBe(600 * 3_600_000);
    expect(intervalMs(0.1)).toBe(3_600_000);
    expect(intervalMs("x")).toBe(24 * 3_600_000);
    expect(intervalMs(Infinity)).toBe(24 * 3_600_000);
    expect(intervalMs(-5)).toBe(24 * 3_600_000);
    expect(intervalMs(1e12)).toBe(MAX_INTERVAL_HOURS * 3_600_000);
  });

  test("selfcheck.everyHours = 600 schedules a chain, not a run every millisecond", async () => {
    const r = rig();
    setSetting(r.core.db, "selfcheck.everyHours", 600);
    const t = fakeTimers();
    let n = 0;
    const sc = createSelfCheck(r.modules, { firstDelayMs: 5, timers: t.api, checks: [{ id: "count", timeoutMs: 1000, run: async () => (n++, { status: "pass", data: {} }) }] });
    sc.startScheduler();
    expect(t.delays).toEqual([5]);
    t.fire();
    await Bun.sleep(30);
    expect(n).toBe(1);
    expect(t.pending).toHaveLength(1);
    expect(t.pending[0]!.ms).toBe(MAX_TIMER_MS);
    t.fire(); // first link of the chain: no run yet
    await Bun.sleep(10);
    expect(n).toBe(1);
    expect(t.pending[0]!.ms).toBe(600 * 3_600_000 - MAX_TIMER_MS);
    sc.stopScheduler();
    expect(t.pending).toHaveLength(0);
  });
});

describe("deps.own: the repository's own dev tools", () => {
  const LOCK = (extra: string) =>
    JSON.stringify({
      lockfileVersion: 1,
      workspaces: { "": { name: "czujka", devDependencies: { typescript: "5.9.3", [extra]: "1.0.0", lodash: "4.17.20" } } },
      packages: { typescript: ["typescript@5.9.3", "", {}, "sha512-x"], [extra]: [`${extra}@1.0.0`, "", {}, "sha512-y"], lodash: ["lodash@4.17.20", "", {}, "sha512-z"] },
    });

  test("from source: a malicious dev tool fails, a vulnerable one warns", async () => {
    const bad = await depsOwn(ctx(rig(), { ownLock: () => LOCK("evil-pkg") }));
    expect(bad.status).toBe("fail");
    expect(bad.data.reason).toBe("dev_tools_malicious");
    expect(bad.data.devTools).toBe(3);
    expect(bad.data.malicious).toEqual(["evil-pkg@1.0.0 (MAL-2026-1)"]);
    const vuln = await depsOwn(ctx(rig(), { ownLock: () => LOCK("left-pad") }));
    expect(vuln.status).toBe("warn");
    expect(vuln.data.reason).toBe("dev_tools_vulnerable");
    expect(vuln.data.vulnerable).toEqual(["lodash@4.17.20 (GHSA-35jh-r3h4-6jhm)"]);
  });

  test("the real bun.lock of the repository is read; TypeScript and @types/bun are asked", async () => {
    const r = rig();
    const res = await depsOwn(ctx(r));
    expect(res.status).toBe("pass");
    expect(r.asked).toContain("typescript");
    expect(r.asked).toContain("@types/bun");
    expect(res.data.devTools as number).toBeGreaterThanOrEqual(2);
  });

  test("a binary skips with a reason; a missing, broken or uncovered lock never throws", async () => {
    expect(await depsOwn(ctx(rig(), { compiled: true, ownLock: () => LOCK("evil-pkg") }))).toEqual({ status: "pass", data: { reason: "own_lock_binary" } });
    expect((await depsOwn(ctx(rig(), { ownLock: () => null }))).data.reason).toBe("own_lock_missing");
    expect(await depsOwn(ctx(rig(), { ownLock: () => "{not json" }))).toEqual({ status: "warn", data: { reason: "own_lock_unreadable" } });
    const r = rig();
    r.engine.answer = (q) => answer(q, "feed_missing");
    expect((await depsOwn(ctx(r, { ownLock: () => LOCK("x") }))).data.reason).toBe("own_lock_no_data");
  });

  test("runtime dependencies still fail first", async () => {
    const res = await depsOwn(ctx(rig(), { packageJson: { dependencies: { "left-pad": "1.0.0" } }, ownLock: () => LOCK("evil-pkg") }));
    expect(res).toEqual({ status: "fail", data: { dependencies: ["left-pad"] } });
  });
});
