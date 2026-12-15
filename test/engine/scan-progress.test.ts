// scan.progress: the throttle (at most 4 a second per phase, phase changes and the last step always), the percent
// scale, and the events of a real scan (walk, files, match, store, ending at 100 before scan.finished).

import { afterEach, describe, expect, test } from "bun:test";
import { mkdirSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { Bus, PROGRESS_INTERVAL_MS, progressThrottle, scanPercent, type ScanProgress } from "../../src/core/bus.ts";
import { scanPath } from "../../src/scan/scan.ts";
import { comp, harness, seedLodash, type Harness } from "./helpers.ts";

describe("progressThrottle", () => {
  test("same phase: at most one event per 250 ms; phase changes and forced steps always pass", () => {
    const clock = { t: 0 };
    const out: Array<{ phase: string; done: number }> = [];
    const step = progressThrottle<{ phase: string; done: number }>((p) => out.push(p), { now: () => clock.t });
    expect(PROGRESS_INTERVAL_MS).toBe(250);
    // 1000 steps in one second of the same phase
    for (let i = 0; i < 1000; i++) {
      clock.t = i;
      step({ phase: "files", done: i });
    }
    expect(out.map((x) => x.done)).toEqual([0, 250, 500, 750]);
    // a phase change goes out at once, even 1 ms later
    clock.t = 751;
    step({ phase: "match", done: 0 });
    clock.t = 752;
    step({ phase: "match", done: 1 });
    step({ phase: "store", done: 1 }, true);
    expect(out.slice(4)).toEqual([{ phase: "match", done: 0 }, { phase: "store", done: 1 }]);
  });

  test("never more than 4 a second per phase over a long run with an irregular clock", () => {
    const clock = { t: 0 };
    const times: number[] = [];
    const step = progressThrottle<{ phase: string }>(() => times.push(clock.t), { now: () => clock.t });
    let seed = 7;
    for (let i = 0; i < 20_000; i++) {
      seed = (seed * 1103515245 + 12345) % 2147483648;
      clock.t += seed % 7;
      step({ phase: "files" });
    }
    for (let i = 4; i < times.length; i++) expect(times[i]! - times[i - 4]!).toBeGreaterThanOrEqual(1000);
    expect(times.length).toBeGreaterThan(0);
  });

  test("scanPercent: phases in order, monotonic, 100 only at the end of store", () => {
    expect(scanPercent("walk", 0, null)).toBe(0);
    expect(scanPercent("files", 0, 10)).toBe(5);
    expect(scanPercent("files", 10, 10)).toBe(70);
    expect(scanPercent("match", 0, 0)).toBe(70);
    expect(scanPercent("match", 5, 10)).toBe(82);
    expect(scanPercent("store", 0, 1)).toBe(95);
    expect(scanPercent("store", 1, 1)).toBe(100);
    expect(scanPercent("files", 99, 10)).toBe(70);
    let prev = -1;
    for (const [ph, d, t] of [["walk", 0, null], ["files", 0, 3], ["files", 2, 3], ["match", 0, 4], ["match", 3, 4], ["store", 0, 1], ["store", 1, 1]] as const) {
      const p = scanPercent(ph, d, t);
      expect(p).toBeGreaterThanOrEqual(prev);
      prev = p;
    }
  });
});

describe("scan events", () => {
  let h: Harness;
  afterEach(() => h?.cleanup());

  test("a scan sends match and store steps, the last one is store 100, before scan.finished", async () => {
    h = harness();
    seedLodash(h.db);
    const seen: Array<[string, unknown]> = [];
    h.bus.onAny((name, payload) => {
      if (name === "scan.progress" || name === "scan.started" || name === "scan.finished") seen.push([name, payload]);
    });
    h.scanner.result = { ...h.scanner.result, components: [comp("lodash", "4.17.20"), comp("express", "4.0.0")], files: ["package-lock.json"] };
    const p = h.engine.registerProject({ path: h.mkProjectDir(), exposure: "internal" }, "cli");
    await h.engine.scanProject(p.id, "cli");
    const names = seen.map(([n]) => n);
    expect(names[0]).toBe("scan.started");
    expect(names.at(-1)).toBe("scan.finished");
    const steps = seen.filter(([n]) => n === "scan.progress").map(([, x]) => x as ScanProgress);
    expect(steps.every((s) => s.projectId === p.id)).toBe(true);
    expect(steps[0]).toMatchObject({ phase: "match", done: 0, total: 2 });
    expect(steps.at(-1)).toEqual({ projectId: p.id, phase: "store", done: 1, total: 1, percent: 100 });
    expect(names.at(-2)).toBe("scan.progress");
    for (let i = 1; i < steps.length; i++) expect(steps[i]!.percent).toBeGreaterThanOrEqual(steps[i - 1]!.percent);
    // the matching moved out of the transaction still finds the advisory
    expect(h.engine.listFindings({ projectId: p.id }).items.map((f) => f.refId)).toContain("GHSA-35jh-r3h4-6jhm");
  });

  test("the scanner reports walk and every file through onProgress", async () => {
    h = harness();
    const dir = h.mkProjectDir();
    mkdirSync(join(dir, "a"), { recursive: true });
    writeFileSync(join(dir, "package.json"), JSON.stringify({ name: "x", dependencies: { lodash: "4.17.20" } }));
    writeFileSync(join(dir, "a", "requirements.txt"), "flask==2.0.0\n");
    const calls: Array<[string, number, number | null]> = [];
    await scanPath(dir, { onProgress: (phase, done, total) => calls.push([phase, done, total]) });
    expect(calls[0]).toEqual(["walk", 0, null]);
    const files = calls.filter(([p]) => p === "files");
    expect(files.length).toBeGreaterThanOrEqual(2);
    expect(files.map(([, d]) => d)).toEqual(files.map((_, i) => i));
    expect(files.every(([, , t]) => t === files.length)).toBe(true);
  });

  test("the bus delivers scan.progress to onAny listeners (what the SSE hub forwards)", () => {
    const bus = new Bus();
    const got: unknown[] = [];
    bus.onAny((name, payload) => got.push([name, payload]));
    bus.emit("scan.progress", { projectId: "prj_x", phase: "files", done: 1, total: 2, percent: 37 });
    expect(got).toEqual([["scan.progress", { projectId: "prj_x", phase: "files", done: 1, total: 2, percent: 37 }]]);
  });
});
