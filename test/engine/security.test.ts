// Security fixes in the engine: S-01/S-08 (failed or incomplete scan closes the gate), S-02 (safe version never
// lands on a malicious or high/critical affected version), S-13 (local paths only), S-18 (scan queue).

import { afterEach, describe, expect, test } from "bun:test";
import { CzujkaError } from "../../src/core/types.ts";
import { addAdvisory, comp, harness, range, seedLodash, type Harness } from "./helpers.ts";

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

async function rejectCode(p: Promise<unknown>): Promise<{ code: string; status: number }> {
  try {
    await p;
  } catch (e) {
    if (e instanceof CzujkaError) return { code: e.code, status: e.status };
    throw e;
  }
  return { code: "no-error", status: 0 };
}

/** Project with one open lodash finding (P3) after a full, successful scan. */
async function scanned() {
  seedLodash(h.db);
  h.scanner.result = { ...h.scanner.result, components: [comp("lodash", "4.17.20"), comp("left-pad", "1.0.0")] };
  const p = h.engine.registerProject({ path: h.mkProjectDir(), guidelines: { blockAt: "P3" } }, "cli");
  const first = await h.engine.scanProject(p.id, "cli");
  expect(first.status).toBe("ok");
  expect(first.blockReasons).toEqual(["findings"]);
  return p;
}

const openIds = (projectId: string) =>
  h.engine
    .listFindings({ projectId, status: ["open", "acknowledged"] })
    .items.map((f) => f.refId)
    .sort();

describe("S-01: a scan that throws", () => {
  test("hostile repo: scanner throws, gate closes with scan.failed, findings and components stay", async () => {
    h = harness();
    const p = await scanned();
    const before = openIds(p.id);
    expect(before.length).toBeGreaterThan(0);
    const compsBefore = h.engine.getProject(p.id).components;

    h.scanner.scanPath = async () => {
      throw new Error("parser exploded on purpose");
    };
    const s = await h.engine.scanProject(p.id, "cli");
    expect(s.status).toBe("error");
    expect(s.blocked).toBe(true);
    expect(s.blockReasons).toContain("scan.failed");
    expect(s.fixedFindings).toBe(0);

    expect(openIds(p.id)).toEqual(before); // nothing closed as fixed
    const st = h.engine.getProject(p.id);
    expect(st.components).toBe(compsBefore); // components not overwritten
    expect(st.lastScanStatus).toBe("error");
    expect(st.blockReasons).toContain("scan.failed");
    expect(st.lastScanWarnings?.[0]?.code).toBe("scan.failed");
    expect(st.light).not.toBe("ok");
  });

  test("a failed scan keeps the gate closed even with no findings, until a full scan succeeds", async () => {
    h = harness();
    h.scanner.result = { ...h.scanner.result, components: [comp("left-pad", "1.0.0")] };
    const p = h.engine.registerProject({ path: h.mkProjectDir() }, "cli");
    expect((await h.engine.scanProject(p.id, "cli")).blocked).toBe(false);

    const real = h.scanner.scanPath.bind(h.scanner);
    h.scanner.scanPath = async () => {
      throw new Error("boom");
    };
    const failed = await h.engine.scanProject(p.id, "cli");
    expect(failed).toMatchObject({ status: "error", blocked: true, blockReasons: ["scan.failed"] });
    expect(h.engine.getProject(p.id).light).toBe("warn");

    h.scanner.scanPath = real;
    const ok = await h.engine.scanProject(p.id, "cli");
    expect(ok).toMatchObject({ status: "ok", blocked: false, blockReasons: [] });
    const st = h.engine.getProject(p.id);
    expect(st).toMatchObject({ blocked: false, lastScanStatus: "ok", light: "ok" });
    expect(st.lastScanWarnings?.map((w) => w.code)).not.toContain("scan.failed");
  });

  test("overview carries blocked, blockReasons and lastScanStatus per project", async () => {
    h = harness();
    const p = await scanned();
    h.scanner.scanPath = async () => {
      throw new Error("boom");
    };
    await h.engine.scanProject(p.id, "cli");
    const row = h.engine.overview().projects.find((x) => x.id === p.id)!;
    expect(row).toMatchObject({ blocked: true, lastScanStatus: "error" });
    expect(row.blockReasons).toEqual(["findings", "scan.failed"]);
  });
});

describe("S-08: an incomplete scan", () => {
  test("lockfile not read: scan.incomplete, nothing fixed, components kept, warnings persisted", async () => {
    h = harness();
    const p = await scanned();
    const before = openIds(p.id);
    const compsBefore = h.engine.getProject(p.id).components;

    // lodash is gone from the result only because its lockfile could not be parsed
    h.scanner.result = {
      ...h.scanner.result,
      components: [comp("left-pad", "1.0.0")],
      warnings: [{ code: "manifest.parse_failed", file: "package-lock.json", detail: "json:unexpected@1" }],
    };
    const s = await h.engine.scanProject(p.id, "cli");
    expect(s.status).toBe("partial");
    expect(s.fixedFindings).toBe(0);
    expect(s.blocked).toBe(true);
    expect(s.blockReasons).toEqual(["findings", "scan.incomplete"]);
    expect(openIds(p.id)).toEqual(before);
    const st = h.engine.getProject(p.id);
    expect(st.components).toBe(compsBefore);
    expect(st.lastScanStatus).toBe("partial");
    expect(st.lastScanWarnings?.map((w) => w.code)).toContain("manifest.parse_failed");

    // the next full scan may close it
    h.scanner.result = { ...h.scanner.result, components: [comp("left-pad", "1.0.0")], warnings: [] };
    const ok = await h.engine.scanProject(p.id, "cli");
    expect(ok.status).toBe("ok");
    expect(ok.fixedFindings).toBeGreaterThan(0);
    expect(ok.blocked).toBe(false);
    expect(h.engine.getProject(p.id).lastScanWarnings?.map((w) => w.code)).not.toContain("manifest.parse_failed");
  });

  test("informational warnings (lockfile.missing) do not close the gate", async () => {
    h = harness();
    h.scanner.result = { ...h.scanner.result, components: [comp("left-pad", "1.0.0")], warnings: [{ code: "lockfile.missing", file: "package.json" }] };
    const p = h.engine.registerProject({ path: h.mkProjectDir() }, "cli");
    const s = await h.engine.scanProject(p.id, "cli");
    expect(s.blockReasons).not.toContain("scan.incomplete");
    expect(h.engine.getProject(p.id).lastScanWarnings?.map((w) => w.code)).toContain("lockfile.missing");
  });

  test("persisted warnings are capped at 50", async () => {
    h = harness();
    const warnings = Array.from({ length: 120 }, (_, i) => ({ code: "lockfile.missing", file: `p${i}/package.json` }));
    h.scanner.result = { ...h.scanner.result, components: [], warnings };
    const p = h.engine.registerProject({ path: h.mkProjectDir() }, "cli");
    await h.engine.scanProject(p.id, "cli");
    expect(h.engine.getProject(p.id).lastScanWarnings).toHaveLength(50);
  });
});

describe("S-02: safe version", () => {
  function seedMal() {
    addAdvisory(h.db, { id: "GHSA-fix1-fix1-fix1", name: "pkg", ranges: range("0", "1.2.4"), severity: "high" });
    addAdvisory(h.db, { id: "MAL-2026-1", name: "pkg", versions: ["1.2.4"], malicious: true, severity: "critical" });
  }

  test("a fix that is a malicious release is never proposed; none clean: null with no_clean_version", () => {
    h = harness();
    seedMal();
    const [r] = h.engine.checkPackages([{ ecosystem: "npm", name: "pkg", version: "1.2.3" }]);
    expect(r!.verdict).toBe("vulnerable");
    expect(r!.safeVersion).not.toBe("1.2.4");
    expect(r!.safeVersion).toBeNull();
    expect(r!.notes).toContain("no_clean_version");
    // the per-hit fix does not point at the malicious release either
    expect(r!.hits.find((x) => x.advisoryId === "GHSA-fix1-fix1-fix1")!.fixedVersion).not.toBe("1.2.4");
  });

  test("a later fix that is clean is proposed instead", () => {
    h = harness();
    seedMal();
    addAdvisory(h.db, { id: "GHSA-low1-low1-low1", name: "pkg", ranges: range("1.2.4", "1.3.0"), severity: "low" });
    const [r] = h.engine.checkPackages([{ ecosystem: "npm", name: "pkg", version: "1.2.3" }]);
    expect(r!.safeVersion).toBe("1.3.0");
    expect(r!.notes).not.toContain("no_clean_version");
  });

  test("a package malicious in every version never gets a safe version", () => {
    h = harness();
    addAdvisory(h.db, { id: "MAL-2026-2", name: "evil", ranges: range("0"), malicious: true, severity: "critical" });
    addAdvisory(h.db, { id: "GHSA-evil-evil-evil", name: "evil", ranges: range("0", "2.0.0"), severity: "medium" });
    const [r] = h.engine.checkPackages([{ ecosystem: "npm", name: "evil", version: "1.0.0" }]);
    expect(r!.verdict).toBe("malicious");
    expect(r!.safeVersion).toBeNull();
  });

  test("findings from a scan carry the clean fix, not the malicious one", async () => {
    h = harness();
    seedMal();
    h.scanner.result = { ...h.scanner.result, components: [comp("pkg", "1.2.3")] };
    const p = h.engine.registerProject({ path: h.mkProjectDir() }, "cli");
    await h.engine.scanProject(p.id, "cli");
    const f = h.engine.listFindings({ projectId: p.id }).items.find((x) => x.refId === "GHSA-fix1-fix1-fix1")!;
    expect(f.fixedVersion).not.toBe("1.2.4");
  });
});

describe("S-13: local paths only", () => {
  test("UNC and device paths are refused with path.not_local", () => {
    h = harness();
    for (const path of ["\\\\server\\share\\repo", "//server/share/repo", "\\\\?\\C:\\repo", "\\\\.\\pipe\\x"]) {
      expect(errCode(() => h.engine.registerProject({ path }, "cli"))).toBe("path.not_local");
    }
    // a lookup by path never resolves a network path (no file system access): just not found
    expect(errCode(() => h.engine.getProject("\\\\server\\share\\repo"))).toBe("project.not_found");
  });
});

describe("S-18: scan queue", () => {
  test("one running, eight waiting, the tenth is refused with scan.busy (429); same project is not queued twice", async () => {
    h = harness();
    h.scanner.delayMs = 30;
    const ids = Array.from({ length: 10 }, (_, i) => h.engine.registerProject({ path: h.mkProjectDir(`app${i}`) }, "cli").id);
    const running = ids.slice(0, 9).map((id) => h.engine.scanProject(id, "cli"));
    expect(h.engine.scanProject(ids[0]!, "cli")).toBe(running[0]!); // joins, does not queue again
    expect(h.engine.scanProject(ids[8]!, "cli")).toBe(running[8]!);
    expect(await rejectCode(h.engine.scanProject(ids[9]!, "cli"))).toEqual({ code: "scan.busy", status: 429 });
    const done = await Promise.all(running);
    expect(done.every((s) => s.status === "ok")).toBe(true);
    expect(h.scanner.scans).toBe(9);
    // queue drained: the tenth goes through now
    expect((await h.engine.scanProject(ids[9]!, "cli")).status).toBe("ok");
  });
});


describe("feeds are never switched on by a scan", () => {
  // This test used to say "gate not closed by it" (review 2, N-10): a switched-off feed means the PyPI packages were
  // checked against nothing, and silence is not "clean". Now the scan is partial and the gate closed (data.missing).
  test("disabled feed: one feed_disabled_by_user warning per feed, enabledFeeds empty, gate closed with data.missing", async () => {
    h = harness();
    h.feeds.okFeed("npm", h.clock.now);
    h.feeds.okFeed("PyPI", h.clock.now);
    h.feeds.feeds.at(-1)!.enabled = false;
    h.scanner.result = { ...h.scanner.result, components: [comp("left-pad", "1.0.0"), comp("requests", "2.0.0", { ecosystem: "PyPI" }), comp("flask", "2.0.0", { ecosystem: "PyPI" })] };
    const p = h.engine.registerProject({ path: h.mkProjectDir() }, "cli");
    const s = await h.engine.scanProject(p.id, "cli");
    expect(s.enabledFeeds).toEqual([]);
    expect(h.feeds.ensured).toEqual([]);
    expect(s.warnings.filter((w) => w.code === "feed_disabled_by_user")).toEqual([{ code: "feed_disabled_by_user", file: "osv:PyPI", detail: "PyPI" }]);
    expect(s.status).toBe("partial");
    expect(s.blocked).toBe(true);
    expect(s.blockReasons).toEqual(["data.missing"]);
  });
});

describe("found on live data", () => {
  test("a git commit hash from a GIT range is never offered as a fixed or safe version", () => {
    h = harness();
    const HASH = "2b31342cdf14fc20e07c43d258f1e7334ad664a6";
    addAdvisory(h.db, {
      id: "GHSA-git1-git1-git1",
      name: "pkg",
      severity: "high",
      ranges: [...range("0", "1.5.0"), { type: "GIT", repo: "https://example.org/pkg", events: [{ introduced: "0" }, { fixed: HASH }] }],
    });
    addAdvisory(h.db, { id: "GHSA-git2-git2-git2", name: "pkg", severity: "high", ranges: range("0", "2.0.0") });
    const [r] = h.engine.checkPackages([{ ecosystem: "npm", name: "pkg", version: "1.0.0" }]);
    expect(r!.verdict).toBe("vulnerable");
    expect(r!.safeVersion).toBe("2.0.0");
    for (const hit of r!.hits) expect(hit.fixedVersion).not.toBe(HASH);
  });

  test("malware inside a real package (GHSA record with CWE-506) is malicious, not merely vulnerable", () => {
    h = harness();
    addAdvisory(h.db, { id: "GHSA-mal1-mal1-mal1", name: "event-stream", versions: ["3.3.6"], ranges: [], severity: "critical", cwe: ["CWE-506"] });
    const [bad, good] = h.engine.checkPackages([
      { ecosystem: "npm", name: "event-stream", version: "3.3.6" },
      { ecosystem: "npm", name: "event-stream", version: "4.0.0" },
    ]);
    expect(bad!.verdict).toBe("malicious");
    expect(bad!.safeVersion).toBeNull();
    expect(good!.verdict).not.toBe("malicious");
    expect(good!.hits).toEqual([]);
  });
});
