// Composite gate (T-01, U-01) shared by MCP, REST and the CLI; stale in project lists (U-06); review dates of the
// settings that loosen the gate (src/engine/review.ts).

import { afterEach, describe, expect, spyOn, test } from "bun:test";
import { utimesSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { getSetting } from "../../src/core/db.ts";
import { CzujkaError, type Guidelines } from "../../src/core/types.ts";
import { compositeSummary, composeGate, gateView, scanComposite } from "../../src/engine/composite.ts";
import { createEngine } from "../../src/engine/index.ts";
import { effectiveGuidelines, migrateReviewDates, reviewItems, withReviewDates } from "../../src/engine/review.ts";
import { addDays, localDate } from "../../src/engine/util.ts";
import { DAY, addAdvisory, comp, harness, range, type Harness } from "./helpers.ts";

let h: Harness;
afterEach(() => h?.cleanup());

const errCode = (fn: () => unknown): string => {
  try {
    fn();
  } catch (e) {
    if (e instanceof CzujkaError) return e.code;
    throw e;
  }
  return "no-error";
};

const today = () => localDate(h.clock.now);

/** One malicious npm package in every project the fake scanner reads (always P1). */
function seedMalicious(): void {
  addAdvisory(h.db, { id: "MAL-2026-0042", name: "evil-npm", ranges: range("0"), malicious: true });
  h.scanner.result = { ...h.scanner.result, components: [comp("evil-npm", "1.0.0")], warnings: [] };
}

describe("composite gate: a blocked registered project inside closes the gate of the folder around it", () => {
  test("scanComposite: own gate passes (blockAt never), the nested project blocks: blocked with project.nested", async () => {
    h = harness();
    seedMalicious();
    const outerDir = h.mkProjectDir("outer");
    const innerDir = h.mkProjectDir("outer/svc");
    const outer = h.engine.registerProject({ path: outerDir, guidelines: { blockAt: "never" } }, "panel");
    const inner = h.engine.registerProject({ path: innerDir }, "panel");
    const r = await scanComposite(h, outer.id, "panel");
    expect(r.scan.blocked).toBe(false); // the engine's own answer
    expect(r.fresh.has(inner.id)).toBe(true);
    expect(r.inside).toBe(1);
    const s = compositeSummary(r);
    expect(s.blocked).toBe(true);
    expect(s.ownBlocked).toBe(false);
    expect(s.blockReasons).toContain("project.nested");
    expect(s.related).toEqual([expect.objectContaining({ id: inner.id, relation: "inside", blocked: true, stale: false })]);
    expect(s.rescanned).toEqual({ enclosing: 0, inside: 1, failed: 0 });
    // the nested project's own answer names the project around it, which passes
    const ri = compositeSummary(await scanComposite(h, inner.id, "panel"));
    expect(ri.blocked).toBe(true);
    expect(ri.related).toEqual([expect.objectContaining({ id: outer.id, relation: "contains", blocked: false })]);
  });

  test("composeGate on a stored state: a related project that is not proven fresh closes the gate (stale)", async () => {
    h = harness();
    h.scanner.result = { ...h.scanner.result, components: [], warnings: [] };
    const outer = h.engine.registerProject({ path: h.mkProjectDir("o2") }, "panel");
    h.engine.registerProject({ path: h.mkProjectDir("o2/inner") }, "panel");
    await h.engine.scanProject(outer.id, "panel");
    // the inner project was never scanned: its PASS cannot be trusted
    const g = gateView(composeGate(h.engine, h.engine.getProject(outer.id)));
    expect(g.blocked).toBe(true);
    expect(g.blockReasons).toContain("project.nested_stale");
    expect(g.relatedTotal).toBe(1);
  });
});

describe("U-06: stale in project lists, within a time budget", () => {
  function freshScanner(dir: string, files: string[]): void {
    h.scanner.result = { ...h.scanner.result, components: [], warnings: [], files, dirs: [""] } as typeof h.scanner.result;
    void dir;
  }

  test("listProjects({ stale: true }) and overview: false right after the scan, true after a file changes", async () => {
    h = harness();
    const dir = h.mkProjectDir("listed");
    freshScanner(dir, ["package-lock.json"]);
    const p = h.engine.registerProject({ path: dir }, "panel");
    await h.engine.scanProject(p.id, "panel");
    expect(h.engine.listProjects().find((x) => x.project.id === p.id)!.stale).toBeUndefined();
    expect(h.engine.listProjects({ stale: true }).find((x) => x.project.id === p.id)!.stale).toBe(false);
    expect(h.engine.overview().projects.find((x) => x.id === p.id)!.stale).toBe(false);
    const later = (Date.now() + 60_000) / 1000;
    utimesSync(join(dir, "package-lock.json"), later, later);
    // a proven-stale state is found even within the reuse window of a fresh proof
    expect(h.engine.getProject(p.id).stale).toBe(true);
    expect(h.engine.listProjects({ stale: true }).find((x) => x.project.id === p.id)!.stale).toBe(true);
    expect(h.engine.overview().projects.find((x) => x.id === p.id)!.stale).toBe(true);
  });

  test("a list that runs out of time answers null (not checked), never false", async () => {
    h = harness();
    const dir = h.mkProjectDir("big");
    const files = Array.from({ length: 80 }, (_, i) => `f${i}.json`);
    for (const f of files) writeFileSync(join(dir, f), "{}");
    freshScanner(dir, files);
    const p = h.engine.registerProject({ path: dir }, "panel");
    await h.engine.scanProject(p.id, "panel");
    const real = performance.now.bind(performance);
    let calls = 0;
    const spy = spyOn(performance, "now").mockImplementation(() => real() + (calls++ > 0 ? 10_000_000 : 0));
    try {
      expect(h.engine.overview().projects.find((x) => x.id === p.id)!.stale).toBeNull();
    } finally {
      spy.mockRestore();
    }
    // a single project is always checked to the end
    expect(h.engine.getProject(p.id).stale).toBe(false);
  });

  test("system projects are never stale in a list", () => {
    h = harness();
    const sys = h.engine.registerProject({ kind: "system" }, "panel");
    expect(h.engine.listProjects({ stale: true }).find((x) => x.project.id === sys.id)!.stale).toBe(false);
  });
});

describe("review dates of settings that loosen the gate", () => {
  test("pure rules: loosening without a date is expired; effective guidelines drop expired loosenings", () => {
    const g: Guidelines = { blockAt: "never", minSeverity: "high", exclude: ["a"], disabledRules: [], reviewBy: { blockAt: "2026-12-10", exclude: "2026-12-01" } };
    expect(reviewItems(g, "2026-12-05")).toEqual([
      { key: "blockAt", until: "2026-12-10", expired: false },
      { key: "minSeverity", until: null, expired: true },
      { key: "exclude", until: "2026-12-01", expired: true },
    ]);
    const eff = effectiveGuidelines(g, "2026-12-05");
    expect(eff.blockAt).toBe("never");
    expect(eff.minSeverity).toBeUndefined();
    expect(eff.exclude).toBeUndefined();
    expect(effectiveGuidelines(g, "2026-12-11").blockAt).toBeUndefined();
    expect(migrateReviewDates({ note: "x" }, "2026-12-05")).toBeNull();
    expect(migrateReviewDates({ exclude: ["a"] }, "2026-12-05")!.reviewBy).toEqual({ exclude: "2027-03-05" });
  });

  test("a person sets and renews; an agent never moves a date later and never dates a new loosening", () => {
    const t = "2026-12-05";
    // person: no date = 90 days; a valid date is taken; past and too far are refused
    expect(withReviewDates(null, { blockAt: "never" }, { today: t, human: true }).reviewBy).toEqual({ blockAt: "2027-03-05" });
    expect(withReviewDates(null, { blockAt: "never", reviewBy: { blockAt: "2027-01-10" } }, { today: t, human: true }).reviewBy).toEqual({ blockAt: "2027-01-10" });
    expect(errCode(() => withReviewDates(null, { blockAt: "never", reviewBy: { blockAt: "2026-12-05" } }, { today: t, human: true }))).toBe("review.until_past");
    expect(errCode(() => withReviewDates(null, { blockAt: "never", reviewBy: { blockAt: "2027-12-01" } }, { today: t, human: true }))).toBe("review.until_too_far");
    // a stored date that passed is kept when a person saves another field
    const stored: Guidelines = { exclude: ["a"], reviewBy: { exclude: "2026-11-01" } };
    expect(withReviewDates(stored, { ...stored, note: "n" }, { today: t, human: true }).reviewBy).toEqual({ exclude: "2026-11-01" });
    // agent: later date refused (stored kept), earlier taken, none for a new loosening
    const run: Guidelines = { exclude: ["a"], reviewBy: { exclude: "2027-01-01" } };
    expect(withReviewDates(run, { ...run, reviewBy: { exclude: "2027-05-01" } }, { today: t, human: false }).reviewBy).toEqual({ exclude: "2027-01-01" });
    expect(withReviewDates(run, { ...run, reviewBy: { exclude: "2026-12-20" } }, { today: t, human: false }).reviewBy).toEqual({ exclude: "2026-12-20" });
    expect(withReviewDates({}, { blockAt: "never" }, { today: t, human: false }).reviewBy).toBeUndefined();
    // dates of settings that no longer loosen the gate are dropped
    expect(withReviewDates(run, { exclude: [], reviewBy: { exclude: "2027-01-01" } }, { today: t, human: true }).reviewBy).toBeUndefined();
  });

  test("blockAt never stops opening the gate after its review date (fail closed); the person is notified once", async () => {
    h = harness();
    seedMalicious();
    const p = h.engine.registerProject({ path: h.mkProjectDir("never") }, "panel");
    h.engine.updateProject(p.id, { guidelines: { blockAt: "never" } }, "panel");
    const until = h.engine.getProject(p.id).project.guidelines.reviewBy?.blockAt;
    expect(until).toBe(addDays(today(), 90));
    expect((await h.engine.scanProject(p.id, "panel")).blocked).toBe(false);
    h.clock.now += 91 * DAY;
    const st = h.engine.getProject(p.id);
    expect(st.reviews).toEqual([{ key: "blockAt", until: until!, expired: true }]);
    const s = await h.engine.scanProject(p.id, "panel");
    expect(s.blocked).toBe(true);
    expect(s.blockReasons).toContain("findings");
    h.internal().hourly();
    h.internal().hourly();
    const rows = h.db.query<{ n: number }, [string]>("SELECT COUNT(*) AS n FROM notification WHERE code = ?").get("guidelines.review_expired")!;
    expect(rows.n).toBe(1);
    // a person renews: the gate opens again
    h.engine.updateProject(p.id, { guidelines: { blockAt: "never", reviewBy: { blockAt: addDays(today(), 30) } } }, "panel");
    expect((await h.engine.scanProject(p.id, "panel")).blocked).toBe(false);
  });

  test("an agent cannot renew an expired exception, and its own new loosening has no date (no effect)", async () => {
    h = harness();
    seedMalicious();
    const p = h.engine.registerProject({ path: h.mkProjectDir("agent"), guidelines: { blockAt: "never" } }, "panel");
    h.clock.now += 100 * DAY;
    const later = addDays(today(), 30);
    h.engine.updateProject(p.id, { guidelines: { blockAt: "never", reviewBy: { blockAt: later } } }, "mcp:claude-code");
    expect(h.engine.getProject(p.id).reviews![0]!.expired).toBe(true);
    expect((await h.engine.scanProject(p.id, "mcp:claude-code")).blocked).toBe(true);
    const q = h.engine.registerProject({ path: h.mkProjectDir("agent2") }, "mcp:claude-code");
    h.engine.updateProject(q.id, { guidelines: { exclude: ["src"] } }, "mcp:claude-code");
    expect(h.engine.getProject(q.id).reviews).toEqual([{ key: "exclude", until: null, expired: true }]);
  });

  test("exclude past its review date: the scan reads the skipped path again and the stored state is stale", async () => {
    h = harness();
    const dir = h.mkProjectDir("skip");
    h.scanner.result = { ...h.scanner.result, components: [], warnings: [], files: ["package-lock.json"], dirs: [""] } as typeof h.scanner.result;
    const p = h.engine.registerProject({ path: dir, guidelines: { exclude: ["vendor"], reviewBy: { exclude: addDays(today(), 10) } } }, "panel");
    await h.engine.scanProject(p.id, "panel");
    expect(h.scanner.lastOpts).toMatchObject({ exclude: ["vendor"], disabledRules: [] });
    expect(h.engine.getProject(p.id).stale).toBe(false);
    h.clock.now += 11 * DAY;
    expect(h.engine.getProject(p.id).stale).toBe(true);
    await h.engine.scanProject(p.id, "panel");
    expect(h.scanner.lastOpts).toMatchObject({ exclude: [], disabledRules: [] });
  });

  test("migration: loosening settings stored without a date get today + 90 once, with an event", () => {
    h = harness();
    const p = h.engine.registerProject({ path: h.mkProjectDir("old") }, "panel");
    h.db.run("UPDATE project SET guidelines = ? WHERE id = ?", [JSON.stringify({ blockAt: "never", gateExemptEcosystems: ["Hex"] }), p.id]);
    h.db.run("DELETE FROM setting WHERE key = 'migration.reviewDates'");
    const again = createEngine(h.core, { feeds: h.feeds, scanner: h.scanner, platform: h.platform });
    try {
      const g = again.getProject(p.id).project.guidelines;
      expect(g.reviewBy).toEqual({ blockAt: addDays(today(), 90), gateExemptEcosystems: addDays(today(), 90) });
      expect(getSetting<string | null>(h.db, "migration.reviewDates", null)).toBe(today());
      const ev = h.db.query<{ n: number }, [string]>("SELECT COUNT(*) AS n FROM event WHERE code = ?").get("guidelines.review_migrated")!;
      expect(ev.n).toBe(1);
    } finally {
      again.stop();
    }
  });
});
