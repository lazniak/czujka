// Review 2 fixes in the engine: N-01 (malicious is always P1), N-10 (no data closes the gate), blockAt "never"
// (opens only for findings), N-16 (a scan started earlier is not shared), N-17 and the smallest step (safe version),
// N-04 (accepted risk through MCP).

import { afterEach, describe, expect, test } from "bun:test";
import { CzujkaError } from "../../src/core/types.ts";
import { looksPrerelease, majorOf } from "../../src/engine/versions.ts";
import { checkAgentReason, isAdvisoryRef } from "../../src/engine/risk.ts";
import { DAY, addAdvisory, addKev, comp, harness, range, type Harness } from "./helpers.ts";

let h: Harness;
afterEach(() => h?.cleanup());

const errOf = (fn: () => unknown): { code: string; status: number } => {
  try {
    fn();
  } catch (e) {
    if (e instanceof CzujkaError) return { code: e.code, status: e.status };
    throw e;
  }
  return { code: "no-error", status: 0 };
};

const pypi = (name: string, version: string | null, o: Parameters<typeof comp>[2] = {}) => comp(name, version, { ecosystem: "PyPI", sourceFile: "requirements.txt", ...o });

async function scanWith(comps: ReturnType<typeof comp>[], guidelines: Record<string, unknown> = {}, extra: Record<string, unknown> = {}) {
  h.scanner.result = { ...h.scanner.result, components: comps, warnings: [] };
  const p = h.engine.registerProject({ path: h.mkProjectDir(), guidelines, ...extra } as never, "cli");
  const s = await h.engine.scanProject(p.id, "cli");
  return { p, s };
}

// ---------------------------------------------------------------- N-01

describe("N-01: a malicious package without an exact version is P1 and blocks", () => {
  test("requirements.txt evilpkg>=1.0 (version unknown, MAL on every version): P1, blocked", async () => {
    h = harness();
    h.feeds.okFeed("PyPI", h.clock.now);
    addAdvisory(h.db, { id: "MAL-2026-2", ecosystem: "PyPI", name: "evilpkg", ranges: range("0"), malicious: true });
    const { p, s } = await scanWith([pypi("evilpkg", null, { spec: ">=1.0" })]);
    expect(s.open.P1).toBe(1);
    expect(s.blocked).toBe(true);
    expect(s.blockReasons).toEqual(["findings"]);
    const f = h.engine.listFindings({ projectId: p.id }).items[0]!;
    expect(f).toMatchObject({ kind: "malicious", priority: "P1", confidence: "needs_review" });
    expect(f.reasons).not.toContain("needs_review");
  });

  test("package.json without a lockfile, dev dependency, local project, low criticality: still P1", async () => {
    h = harness();
    addAdvisory(h.db, { id: "MAL-2026-3", name: "evil-npm", ranges: range("0"), malicious: true });
    const { s } = await scanWith([comp("evil-npm", null, { spec: "^1.0.0", sourceFile: "package.json", dev: true })], {}, { exposure: "local", criticality: "low" });
    expect(s.open).toMatchObject({ P1: 1, P2: 0 });
    expect(s.blocked).toBe(true);
  });

  test("a confirmed KEV dev dependency in a local project stays P2", async () => {
    h = harness();
    addAdvisory(h.db, { id: "GHSA-kev1-kev1-kev1", name: "kevpkg", ranges: range("0", "2.0.0"), severity: "low", aliases: ["CVE-2026-1111"] });
    addKev(h.db, "CVE-2026-1111");
    const { s } = await scanWith([comp("kevpkg", "1.0.0", { dev: true })], { blockAt: "P2" }, { exposure: "local" });
    expect(s.open.P2).toBe(1);
    expect(s.blocked).toBe(true);
  });
});

// ---------------------------------------------------------------- N-10

describe("N-10: no data for an ecosystem closes the gate", () => {
  test("feed never downloaded: partial, data.missing, warning feed.missing with the feed id", async () => {
    h = harness();
    addAdvisory(h.db, { id: "MAL-2026-4", ecosystem: "PyPI", name: "evilpkg", versions: ["1.0.0"], malicious: true });
    const { p, s } = await scanWith([comp("left-pad", "1.0.0"), pypi("evilpkg", "1.0.0")]);
    expect(s.status).toBe("partial");
    expect(s.blocked).toBe(true);
    expect(s.blockReasons).toContain("data.missing");
    expect(s.warnings.filter((w) => w.code === "feed.missing")).toEqual([{ code: "feed.missing", file: "osv:PyPI", detail: "PyPI" }]);
    expect(h.engine.getProject(p.id).light).not.toBe("ok");
  });

  test("the gate opens once the feed is downloaded, without a rescan (checked live)", async () => {
    h = harness();
    const { p, s } = await scanWith([pypi("requests", "2.31.0")]);
    expect(s.blockReasons).toEqual(["data.missing"]);
    h.feeds.okFeed("PyPI", h.clock.now);
    const st = h.engine.getProject(p.id);
    expect(st.blocked).toBe(false);
    expect(st.blockReasons).toEqual([]);
    // and closes again when the user switches it off
    h.feeds.feeds.at(-1)!.enabled = false;
    expect(h.engine.getProject(p.id).blockReasons).toEqual(["data.missing"]);
    expect(h.engine.overview().projects[0]!.blockReasons).toEqual(["data.missing"]);
  });

  test("feed in error for more than 7 days: feed.stale_error; 3 days: still trusted", async () => {
    h = harness();
    h.feeds.okFeed("PyPI", h.clock.now - 3 * DAY);
    Object.assign(h.feeds.feeds.at(-1)!, { status: "error", errorCode: "http.503" });
    const { p, s } = await scanWith([pypi("requests", "2.31.0")]);
    expect(s).toMatchObject({ status: "ok", blocked: false });
    h.clock.now += 5 * DAY;
    const s2 = await h.engine.scanProject(p.id, "cli");
    expect(s2.status).toBe("partial");
    expect(s2.blockReasons).toEqual(["data.missing"]);
    expect(s2.warnings).toContainEqual({ code: "feed.stale_error", file: "osv:PyPI", detail: "PyPI" });
  });

  test("ecosystem Czujka does not know: ecosystem.unknown, partial, blocked; runtimes and images are not packages", async () => {
    h = harness();
    const { s } = await scanWith([
      comp("left-pad", "1.0.0"),
      comp("somelib", "1.0", { ecosystem: "conan", sourceFile: "conanfile.txt" }),
      comp("nodejs", "18", { ecosystem: "runtime", kind: "runtime", sourceFile: ".nvmrc" }),
      comp("node", "18", { ecosystem: "container", kind: "image", sourceFile: "Dockerfile" }),
    ]);
    expect(s.warnings.filter((w) => w.code === "ecosystem.unknown")).toEqual([{ code: "ecosystem.unknown", detail: "conan" }]);
    expect(s.status).toBe("partial");
    expect(s.blockReasons).toEqual(["data.missing"]);
  });

  test("gateExemptEcosystems: a human exemption opens the gate for an unknown ecosystem, the warning stays", async () => {
    h = harness();
    const { p, s } = await scanWith([comp("left-pad", "1.0.0"), comp("somelib", "1.0", { ecosystem: "conan", sourceFile: "conanfile.txt" })], { gateExemptEcosystems: ["Conan"] });
    expect(s.warnings.filter((w) => w.code === "ecosystem.unknown")).toEqual([]);
    expect(s.warnings).toContainEqual({ code: "gate.exempt", detail: "conan" });
    expect(s.status).toBe("ok");
    expect(s.blockReasons).toEqual([]);
    expect(s.blocked).toBe(false);
    expect(h.engine.getProject(p.id).blockReasons).toEqual([]);
  });

  test("gateExemptEcosystems: covers a feed the user switched off, never a feed that is missing or broken", async () => {
    h = harness();
    h.feeds.okFeed("PyPI", h.clock.now);
    h.feeds.feeds.at(-1)!.enabled = false;
    const { p, s } = await scanWith([pypi("requests", "2.31.0")], { gateExemptEcosystems: ["PyPI"] });
    expect(s.blockReasons).toEqual([]);
    // the same exemption does not cover a feed that was never downloaded
    h.feeds.feeds.length = 0;
    expect(h.engine.getProject(p.id).blockReasons).toEqual(["data.missing"]);
  });

  test("gateExemptEcosystems: shape is validated", () => {
    h = harness();
    const dir = h.mkProjectDir();
    expect(errOf(() => h.engine.registerProject({ path: dir, guidelines: { gateExemptEcosystems: "PyPI" } } as never, "cli")).status).toBe(400);
    expect(errOf(() => h.engine.registerProject({ path: dir, guidelines: { gateExemptEcosystems: ["bad\nname"] } } as never, "cli")).status).toBe(400);
  });

  test("a feed list that cannot be read counts as no data (fail closed)", async () => {
    h = harness();
    h.feeds.list = () => {
      throw new Error("feeds module down");
    };
    const { s } = await scanWith([comp("left-pad", "1.0.0")]);
    expect(s.blockReasons).toEqual(["data.missing"]);
  });

  test("checkPackages keeps the feed_missing verdict", () => {
    h = harness();
    const [r] = h.engine.checkPackages([{ ecosystem: "PyPI", name: "requests", version: "2.0.0" }]);
    expect(r!.verdict).toBe("feed_missing");
  });
});

// ---------------------------------------------------------------- blockAt "never"

describe('blockAt "never" switches off only the findings reason', () => {
  test("findings do not block; a failed scan, an incomplete scan and missing data do", async () => {
    h = harness();
    addAdvisory(h.db, { id: "MAL-2026-5", name: "evil", versions: ["1.0.0"], malicious: true });
    const { p, s } = await scanWith([comp("evil", "1.0.0")], { blockAt: "never" });
    expect(s.open.P1).toBe(1);
    expect(s.blocked).toBe(false);

    h.scanner.result = { ...h.scanner.result, warnings: [{ code: "file.too_large", file: "package-lock.json", detail: "68157440" }] };
    const partial = await h.engine.scanProject(p.id, "cli");
    expect(partial).toMatchObject({ status: "partial", blocked: true, blockReasons: ["scan.incomplete"] });

    h.scanner.scanPath = async () => {
      throw new Error("boom");
    };
    const failed = await h.engine.scanProject(p.id, "cli");
    expect(failed).toMatchObject({ status: "error", blocked: true, blockReasons: ["scan.failed"] });

    h.feeds.feeds = [];
    expect(h.engine.getProject(p.id).blockReasons).toEqual(["scan.failed", "data.missing"]);
  });
});

// ---------------------------------------------------------------- N-16

describe("N-16: a scan already reading files is not shared with a later caller", () => {
  test("a lockfile changed during the first scan is seen by the second call; waiting callers share one scan", async () => {
    h = harness();
    addAdvisory(h.db, { id: "MAL-2026-6", name: "evil", versions: ["1.0.0"], malicious: true });
    const p = h.engine.registerProject({ path: h.mkProjectDir() }, "cli");
    let current = [comp("left-pad", "1.0.0")];
    let calls = 0;
    // a scanner that reads the folder when it starts and answers 40 ms later
    h.scanner.scanPath = async (root: string) => {
      calls++;
      const snapshot = current.map((c) => ({ ...c }));
      await new Promise((r) => setTimeout(r, 40));
      return { root, components: snapshot, configHits: [], warnings: [], files: [], ecosystems: [], durationMs: 40 };
    };
    const first = h.engine.scanProject(p.id, "daemon");
    await new Promise((r) => setTimeout(r, 10)); // the first scan is reading now
    expect(calls).toBe(1);
    current = [comp("left-pad", "1.0.0"), comp("evil", "1.0.0")]; // the agent writes a lockfile
    const second = h.engine.scanProject(p.id, "mcp:test");
    expect(second).not.toBe(first);
    const third = h.engine.scanProject(p.id, "cli");
    expect(third).toBe(second); // waiting callers share the queued scan
    const [a, b, c] = await Promise.all([first, second, third]);
    expect(a.blocked).toBe(false);
    expect(b.blocked).toBe(true);
    expect(b.open.P1).toBe(1);
    expect(c).toBe(b);
    expect(calls).toBe(2);
    // the queue is empty again
    expect((await h.engine.scanProject(p.id, "cli")).open.P1).toBe(1);
    expect(calls).toBe(3);
  });
});

// ---------------------------------------------------------------- N-17 and the smallest step

describe("N-17: pre-releases are not offered as safe or fixed versions", () => {
  test("only a pre-release fix: safeVersion null with only_prerelease_fix, hit fixedVersion null", () => {
    h = harness();
    addAdvisory(h.db, { id: "GHSA-pre1-pre1-pre1", name: "pkg", ranges: range("0", "2.0.0-rc.1"), severity: "high" });
    const [r] = h.engine.checkPackages([{ ecosystem: "npm", name: "pkg", version: "1.0.0" }]);
    expect(r!.verdict).toBe("vulnerable");
    expect(r!.safeVersion).toBeNull();
    expect(r!.notes).toEqual(expect.arrayContaining(["only_prerelease_fix", "no_clean_version"]));
    expect(r!.hits[0]!.fixedVersion).toBeNull();
  });

  test("a release after the pre-release fix is offered instead", () => {
    h = harness();
    addAdvisory(h.db, { id: "GHSA-pre1-pre1-pre1", name: "pkg", ranges: range("0", "2.0.0-rc.1"), severity: "high" });
    addAdvisory(h.db, { id: "GHSA-pre2-pre2-pre2", name: "pkg", ranges: range("3.0.0", "3.0.1"), severity: "low" });
    const [r] = h.engine.checkPackages([{ ecosystem: "npm", name: "pkg", version: "1.0.0" }]);
    expect(r!.safeVersion).toBe("3.0.1");
    expect(r!.notes).toContain("major_upgrade");
    expect(r!.hits[0]!.fixedVersion).toBe("3.0.1");
  });

  test("a component on a pre-release may get a pre-release", () => {
    h = harness();
    addAdvisory(h.db, { id: "GHSA-pre1-pre1-pre1", name: "pkg", ranges: range("0", "2.0.0-rc.1"), severity: "high" });
    const [r] = h.engine.checkPackages([{ ecosystem: "npm", name: "pkg", version: "1.5.0-beta.1" }]);
    expect(r!.safeVersion).toBe("2.0.0-rc.1");
    expect(r!.hits[0]!.fixedVersion).toBe("2.0.0-rc.1");
  });

  test("looksPrerelease per scheme", () => {
    const yes: Array<[string, string]> = [
      ["npm", "2.0.0-rc.1"],
      ["npm", "1.0.0-0"],
      ["npm", "3.0.0-canary.4"],
      ["PyPI", "2.0a1"],
      ["PyPI", "2.0b3"],
      ["PyPI", "2.0rc1"],
      ["PyPI", "2.0.dev4"],
      ["PyPI", "1.0.0.preview2"],
      ["Maven", "5.3.0-SNAPSHOT"],
      ["Maven", "6.0.0-M1"],
      ["Maven", "2.0.0-RC1"],
      ["Maven", "5.4.0.Beta1"],
      ["Maven", "1.0-alpha-2"],
      ["NuGet", "8.0.0-preview.7.23375.6"],
      ["Go", "v0.0.0-20220314234659-1baeb1ce4c0b"],
      ["RubyGems", "7.1.0.rc1"],
      ["Packagist", "2.0.0-beta1"],
      ["Debian", "1.2~rc1-1"],
      ["crates.io", "0.12.0-nightly"],
    ];
    const no: Array<[string, string]> = [
      ["npm", "2.0.0"],
      ["npm", "1.0.0+build.5"],
      ["PyPI", "2.0.post1"],
      ["PyPI", "2.0"],
      ["Maven", "31.1-jre"],
      ["Maven", "5.3.0.RELEASE"],
      ["Maven", "5.4.0.Final"],
      ["Maven", "2.0.0-android"],
      ["CRAN", "1.2-3"],
      ["Debian", "1.2.3-1+deb12u1"],
      ["Packagist", "2.0.0-p1"],
    ];
    for (const [eco, v] of yes) expect({ eco, v, pre: looksPrerelease(eco, v) }).toEqual({ eco, v, pre: true });
    for (const [eco, v] of no) expect({ eco, v, pre: looksPrerelease(eco, v) }).toEqual({ eco, v, pre: false });
    expect(majorOf("1:2.3-1")).toBe(2);
    expect(majorOf("v3.1")).toBe(3);
  });
});

describe("safe version: the smallest step out of every known problem", () => {
  /** A django-like history: several lines, each patched, the 4.2 line hit once more inside its own range. */
  function seedDjangoLike() {
    addAdvisory(h.db, { id: "GHSA-dj01-dj01-dj01", name: "dj", ranges: range("0", "2.2.11"), severity: "high" });
    addAdvisory(h.db, {
      id: "GHSA-dj02-dj02-dj02",
      name: "dj",
      severity: "medium",
      ranges: [{ type: "ECOSYSTEM", events: [{ introduced: "0" }, { fixed: "2.2.28" }, { introduced: "3.0" }, { fixed: "3.2.25" }, { introduced: "4.0" }, { fixed: "4.2.20" }] }],
    });
    addAdvisory(h.db, {
      id: "GHSA-dj03-dj03-dj03",
      name: "dj",
      severity: "low",
      ranges: [{ type: "ECOSYSTEM", events: [{ introduced: "0" }, { fixed: "4.2.25" }, { introduced: "5.0" }, { fixed: "5.2.5" }] }],
    });
    // not affecting 2.2.10 at all, but 4.2.0 up to 4.2.25: the old answer 4.2.25 is not clean
    addAdvisory(h.db, { id: "GHSA-dj04-dj04-dj04", name: "dj", ranges: range("4.2.0", "4.2.26"), severity: "medium" });
    addAdvisory(h.db, { id: "GHSA-dj05-dj05-dj05", name: "dj", ranges: range("5.0", "5.2.17"), severity: "low" });
  }

  test("2.2.10: lowest version of the lowest line no entry touches (4.2.26), not the newest line; major_upgrade", () => {
    h = harness();
    seedDjangoLike();
    const [r] = h.engine.checkPackages([{ ecosystem: "npm", name: "dj", version: "2.2.10" }]);
    expect(r!.verdict).toBe("vulnerable");
    expect(r!.safeVersion).toBe("4.2.26");
    expect(r!.notes).toContain("major_upgrade");
    // per hit: the clean fix of that entry, as before
    expect(r!.hits.find((x) => x.advisoryId === "GHSA-dj01-dj01-dj01")!.fixedVersion).toBe("2.2.11");
  });

  test("a step inside the same major has no major_upgrade note", () => {
    h = harness();
    seedDjangoLike();
    const [r] = h.engine.checkPackages([{ ecosystem: "npm", name: "dj", version: "4.2.21" }]);
    expect(r!.safeVersion).toBe("4.2.26");
    expect(r!.notes).not.toContain("major_upgrade");
  });

  test("a version a malicious record marks is skipped even when the advisories are fixed there", () => {
    h = harness();
    addAdvisory(h.db, { id: "GHSA-m001-m001-m001", name: "pkg", ranges: range("0", "1.2.4"), severity: "low" });
    addAdvisory(h.db, { id: "MAL-2026-7", name: "pkg", versions: ["1.2.4"], malicious: true });
    addAdvisory(h.db, { id: "GHSA-m002-m002-m002", name: "pkg", ranges: range("1.2.5", "1.2.6"), severity: "low" });
    const [r] = h.engine.checkPackages([{ ecosystem: "npm", name: "pkg", version: "1.0.0" }]);
    // 1.2.4 malicious; 1.2.6 is the next fixed version and nothing touches it
    expect(r!.safeVersion).toBe("1.2.6");
  });
});

// ---------------------------------------------------------------- N-04

describe("N-04: accepted risk through MCP needs a person for what matters", () => {
  const until = "2027-02-01";
  const reason = "the vulnerable function is never called here";
  async function project() {
    addAdvisory(h.db, { id: "MAL-2026-8", name: "evil", versions: ["1.0.0"], malicious: true });
    addAdvisory(h.db, { id: "GHSA-p1p1-p1p1-p1p1", name: "crit", ranges: range("0", "2.0.0"), severity: "critical", aliases: ["CVE-2026-2222"] });
    addAdvisory(h.db, { id: "GHSA-med1-med1-med1", name: "med", ranges: range("0", "2.0.0"), severity: "medium", aliases: ["CVE-2026-3333"] });
    for (let i = 0; i < 7; i++) addAdvisory(h.db, { id: `GHSA-lo0${i}-lo0${i}-lo0${i}`, name: `lo${i}`, ranges: range("0", "2.0.0"), severity: "low" });
    const comps = [comp("evil", "1.0.0"), comp("crit", "1.0.0"), comp("med", "1.0.0"), ...Array.from({ length: 7 }, (_, i) => comp(`lo${i}`, "1.0.0"))];
    return (await scanWith(comps, {}, { exposure: "internet" })).p;
  }
  const engine = () => h.engine;

  test("malicious, P1, a configuration rule and an end-of-life ref are refused with risk.needs_human (403)", async () => {
    h = harness();
    const p = await project();
    for (const id of ["MAL-2026-8", "mal-2026-8", "GHSA-p1p1-p1p1-p1p1", "CVE-2026-2222", "docker.user_root", "eol:nodejs:18"]) {
      expect({ id, ...errOf(() => engine().acceptRisk(p.id, { id, reason, until }, { actor: "mcp:claude-code", via: "mcp" })) }).toEqual({ id, code: "risk.needs_human", status: 403 });
    }
    // the same through the contract method, which reads the channel from the actor
    expect(errOf(() => h.engine.addIgnore(p.id, { id: "MAL-2026-8", reason, until }, "mcp:codex"))).toEqual({ code: "risk.needs_human", status: 403 });
    // a person may
    expect(errOf(() => engine().acceptRisk(p.id, { id: "MAL-2026-8", reason: "x", until }, { actor: "panel", via: "panel" })).code).toBe("no-error");
  });

  test("an mcp actor is mcp whatever it declares", async () => {
    h = harness();
    const p = await project();
    expect(errOf(() => engine().acceptRisk(p.id, { id: "MAL-2026-8", reason, until }, { actor: "mcp:x", via: "panel" })).code).toBe("risk.needs_human");
  });

  test("reason: at least 20 characters, not one character or word repeated (risk.reason_too_short, 400)", async () => {
    h = harness();
    const p = await project();
    for (const bad of ["x x", "too short reason", "xxxxxxxxxxxxxxxxxxxxxxxxx", "ok ok ok ok ok ok ok ok ok", "   - - - - - - - - - - - - - - -   "]) {
      expect({ bad, ...errOf(() => engine().acceptRisk(p.id, { id: "GHSA-med1-med1-med1", reason: bad, until }, { actor: "mcp:c", via: "mcp" })) }).toEqual({ bad, code: "risk.reason_too_short", status: 400 });
    }
    expect(() => checkAgentReason("not reachable: only used in the build script")).not.toThrow();
    expect(isAdvisoryRef("GHSA-abcd-efgh-ijkl")).toBe(true);
    expect(isAdvisoryRef("docker.user_root")).toBe(false);
  });

  test("five per project in 24 hours, then risk.too_many (429); each one notifies the user", async () => {
    h = harness();
    const p = await project();
    const ids = ["GHSA-med1-med1-med1", ...Array.from({ length: 7 }, (_, i) => `GHSA-lo0${i}-lo0${i}-lo0${i}`)];
    for (let i = 0; i < 5; i++) expect(errOf(() => engine().acceptRisk(p.id, { id: ids[i]!, reason, until }, { actor: "mcp:c", via: "mcp" })).code).toBe("no-error");
    expect(errOf(() => engine().acceptRisk(p.id, { id: ids[5]!, reason, until }, { actor: "mcp:c", via: "mcp" }))).toEqual({ code: "risk.too_many", status: 429 });
    // setFindingStatus and setGuidelines count against the same quota
    const f = h.engine.listFindings({ projectId: p.id, status: ["open"] }).items.find((x) => x.refId === ids[6])!;
    expect(errOf(() => h.engine.setFindingStatus(f.id, "ignored", { reason, until }, "mcp:c")).code).toBe("risk.too_many");
    const cur = h.engine.getProject(p.id).project.guidelines;
    expect(errOf(() => h.engine.setGuidelines(p.id, { ...cur, ignores: [...(cur.ignores ?? []), { id: ids[7]!, reason, until, createdAt: 0, createdBy: "x" }] }, "mcp:c")).code).toBe("risk.too_many");
    const notes = h.engine.listNotifications({ limit: 100 }).filter((n) => n.code === "risk.accepted_by_agent");
    expect(notes).toHaveLength(5);
    expect(notes[0]).toMatchObject({ level: "warn", projectId: p.id });
    // a person is not limited
    expect(errOf(() => engine().acceptRisk(p.id, { id: ids[5]!, reason: "accepted by me", until }, { actor: "panel", via: "panel" })).code).toBe("no-error");
    // 24 hours later the agent may again
    h.clock.now += DAY + 1000;
    expect(errOf(() => engine().acceptRisk(p.id, { id: ids[6]!, reason, until: "2027-02-02" }, { actor: "mcp:c", via: "mcp" })).code).toBe("no-error");
  });

  test("setFindingStatus ignored through MCP: never malicious or P1; setGuidelines and a new project with ignores are checked too", async () => {
    h = harness();
    const p = await project();
    const items = h.engine.listFindings({ projectId: p.id }).items;
    const mal = items.find((x) => x.kind === "malicious")!;
    const p1 = items.find((x) => x.refId === "GHSA-p1p1-p1p1-p1p1")!;
    expect(p1.priority).toBe("P1");
    expect(errOf(() => h.engine.setFindingStatus(mal.id, "ignored", { reason, until }, "mcp:c")).code).toBe("risk.needs_human");
    expect(errOf(() => h.engine.setFindingStatus(p1.id, "ignored", { reason, until }, "mcp:c")).code).toBe("risk.needs_human");
    expect(errOf(() => h.engine.setGuidelines(p.id, { ignores: [{ id: "MAL-2026-8", reason, until, createdAt: 0, createdBy: "x" }] }, "mcp:c")).code).toBe("risk.needs_human");
    expect(errOf(() => h.engine.registerProject({ path: h.mkProjectDir("other"), guidelines: { ignores: [{ id: "GHSA-med1-med1-med1", reason, until, createdAt: 0, createdBy: "x" }] } }, "mcp:c")).code).toBe(
      "risk.needs_human",
    );
    // acknowledging is not accepting: allowed, the gate stays closed
    expect(errOf(() => h.engine.setFindingStatus(mal.id, "acknowledged", {}, "mcp:c")).code).toBe("no-error");
    expect(h.engine.getProject(p.id).blocked).toBe(true);
  });

  test("a rule an agent stored earlier never covers a malicious package or a finding that became P1", async () => {
    h = harness();
    const p = await project();
    // an older version let an agent accept anything: such rules are in existing databases
    const g = { ...h.engine.getProject(p.id).project.guidelines, ignores: [
      { id: "MAL-2026-8", reason, until, createdAt: h.clock.now, createdBy: "mcp:old" },
      { id: "GHSA-med1-med1-med1", reason, until, createdAt: h.clock.now, createdBy: "mcp:old" },
    ] };
    h.db.run("UPDATE project SET guidelines = ? WHERE id = ?", [JSON.stringify(g), p.id]);
    h.engine.rematch(p.id);
    const byRef = (id: string) => h.engine.listFindings({ projectId: p.id }).items.find((x) => x.refId === id)!;
    expect(byRef("MAL-2026-8").status).toBe("open");
    expect(byRef("GHSA-med1-med1-med1").status).toBe("ignored");
    // the medium one enters KEV: P1 now, the agent's rule no longer covers it
    addKev(h.db, "CVE-2026-3333");
    h.engine.rematch(p.id);
    expect(byRef("GHSA-med1-med1-med1")).toMatchObject({ priority: "P1", status: "open" });
  });
});
