// V-03 (fifth review): a lockfile with hundreds of thousands of entries held the daemon's main thread for seconds
// after the worker had parsed it: the component write, the read back, the candidates and the status queries ran in
// one synchronous stretch, so the panel, MCP and the hook (1.2 s limit) waited. Now every pass runs in slices.

import { afterEach, describe, expect, test } from "bun:test";
import { loadFactor, maxLoopBlock } from "../timing.ts";
import { addAdvisory, comp, harness, range, seedLodash, type Harness } from "./helpers.ts";

let h: Harness;
afterEach(() => h?.cleanup());

/** maxLoopBlock counts a gap only when a beat follows it: one more turn of the loop after the work. */
const settle = () => new Promise((r) => setTimeout(r, 5));

describe("V-03: a huge lockfile does not hold the event loop", () => {
  test("scan of 60 000 components: no block over 150 ms, same findings and stats", async () => {
    h = harness();
    seedLodash(h.db);
    addAdvisory(h.db, { id: "MAL-2026-9", name: "pkg-777", ranges: range("0"), malicious: true, severity: "critical" });
    const N = 60_000;
    const comps = [];
    for (let i = 0; i < N; i++) comps.push(comp(`pkg-${i}`, "1.0.0", { direct: i % 7 === 0 }));
    comps.push(comp("lodash", "4.17.20"));
    h.scanner.result = { ...h.scanner.result, components: comps, files: ["package-lock.json"] };
    const p = h.engine.registerProject({ path: h.mkProjectDir(), exposure: "internal" }, "cli");
    const first = await maxLoopBlock(async () => {
      await h.engine.scanProject(p.id, "cli");
      await settle();
    });
    // a second scan that drops half of the rows (the delete runs in slices too)
    h.scanner.result = { ...h.scanner.result, components: comps.filter((_, i) => i % 2 === 0) };
    const second = await maxLoopBlock(async () => {
      await h.engine.scanProject(p.id, "cli");
      await settle();
    });
    const factor = loadFactor();
    console.log(`[perf] V-03 block: first ${first.blockMs.toFixed(0)} ms, second ${second.blockMs.toFixed(0)} ms (load x${factor.toFixed(1)})`);
    expect(first.blockMs).toBeLessThan(150 * factor);
    expect(second.blockMs).toBeLessThan(150 * factor);

    const st = h.engine.getProject(p.id);
    expect(st.components).toBe(N / 2 + 1);
    const n = (h.db.query("SELECT count(*) AS n FROM component WHERE project_id = ?").get(p.id) as { n: number }).n;
    expect(n).toBe(N / 2 + 1);
    const refs = h.engine.listFindings({ projectId: p.id }).items.filter((f) => f.status !== "fixed").map((f) => f.refId).sort();
    // pkg-777 is odd: dropped by the second scan, its malicious finding closed; lodash stays
    expect(refs).toEqual(["GHSA-35jh-r3h4-6jhm"]);
    expect(h.engine.listFindings({ projectId: p.id, status: ["fixed"] }).items.map((f) => f.refId)).toContain("MAL-2026-9");
  }, 120_000);

  test("status cache follows the components: a rescan with another ecosystem shows its data gap at once", async () => {
    h = harness();
    h.scanner.result = { ...h.scanner.result, components: [comp("a", "1.0.0")], files: ["package-lock.json"] };
    const p = h.engine.registerProject({ path: h.mkProjectDir(), exposure: "internal" }, "cli");
    await h.engine.scanProject(p.id, "cli");
    expect(h.engine.getProject(p.id).blockReasons).not.toContain("data.missing");
    h.scanner.result = { ...h.scanner.result, components: [comp("a", "1.0.0"), comp("flask", "2.0.0", { ecosystem: "PyPI", sourceFile: "requirements.txt" })] };
    await h.engine.scanProject(p.id, "cli");
    const st = h.engine.getProject(p.id);
    expect(st.components).toBe(2);
    expect(st.blockReasons).toContain("data.missing");
  });
});
