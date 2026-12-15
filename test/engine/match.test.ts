import { afterEach, describe, expect, test } from "bun:test";
import { loadFactor } from "../timing.ts";
import { addAdvisory, addEol, addEpss, addKev, comp, DAY, harness, range, seedLodash, type Harness } from "./helpers.ts";

let h: Harness;
afterEach(() => h?.cleanup());

async function scanWith(components: ReturnType<typeof comp>[], o: { exposure?: "internet" | "internal" | "local"; configHits?: Harness["scanner"]["result"]["configHits"] } = {}) {
  h.scanner.result = { ...h.scanner.result, components, configHits: o.configHits ?? [], files: ["package-lock.json"] };
  const p = h.engine.registerProject({ path: h.mkProjectDir(), exposure: o.exposure ?? "internal" }, "cli");
  const s = await h.engine.scanProject(p.id, "cli");
  return { p, s };
}

describe("scan and match", () => {
  test("lodash 4.17.20 is a confirmed finding with fixed version, 4.17.21 is clean", async () => {
    h = harness();
    seedLodash(h.db);
    h.feeds.okFeed("npm", h.clock.now);
    const { p, s } = await scanWith([comp("lodash", "4.17.20"), comp("left-pad", "1.3.0")]);
    expect(s).toMatchObject({ status: "ok", components: 2, newFindings: 1, fixedFindings: 0 });
    expect(s.open.P3).toBe(1);
    expect(h.feeds.ensured).toEqual([]); // a scan never switches feeds on
    const f = h.engine.listFindings({ projectId: p.id }).items[0]!;
    expect(f).toMatchObject({
      kind: "vulnerability",
      refId: "GHSA-35jh-r3h4-6jhm",
      severity: "high",
      priority: "P3",
      status: "open",
      confidence: "confirmed",
      fixedVersion: "4.17.21",
      aliases: ["CVE-2021-23337"],
      summary: "Command Injection in lodash",
      kev: false,
    });
    expect(f.dueAt).toBe(f.firstSeen + 60 * DAY);
    expect(f.component).toMatchObject({ ecosystem: "npm", name: "lodash", version: "4.17.20" });

    h.scanner.result.components = [comp("lodash", "4.17.21")];
    const s2 = await h.engine.scanProject(p.id, "cli");
    expect(s2).toMatchObject({ newFindings: 0, fixedFindings: 1 });
    const fixed = h.engine.getFinding(f.id);
    expect(fixed.status).toBe("fixed");
    expect(fixed.resolvedAt).toBe(h.clock.now);
    expect(h.engine.listComponents(p.id).items.map((c) => c.version)).toEqual(["4.17.21"]);
  });

  test("names are normalised, unknown versions are needs_review, withdrawn entries are skipped", async () => {
    h = harness();
    seedLodash(h.db);
    addAdvisory(h.db, { id: "GHSA-gone-0000-0000", name: "lodash", ranges: range("0"), severity: "critical", withdrawn: h.clock.now - DAY });
    const { p } = await scanWith([comp("LoDash", null, { spec: "^4.17.0" })]);
    const list = h.engine.listFindings({ projectId: p.id }).items;
    expect(list).toHaveLength(1);
    expect(list[0]).toMatchObject({ refId: "GHSA-35jh-r3h4-6jhm", confidence: "needs_review" });
  });

  test("entries sharing a CVE are merged into one finding (GHSA preferred)", async () => {
    h = harness();
    addAdvisory(h.db, { id: "PYSEC-2023-1", ecosystem: "PyPI", name: "requests", ranges: range("0", "2.31.0"), severity: "medium", aliases: ["CVE-2023-32681"] });
    addAdvisory(h.db, { id: "GHSA-j8r2-6x86-q33q", ecosystem: "PyPI", name: "Requests", ranges: range("2.3.0", "2.31.0"), severity: "high", aliases: ["CVE-2023-32681"] });
    addAdvisory(h.db, { id: "CVE-2023-32681", ecosystem: "PyPI", name: "requests", ranges: range("0", "2.31.0"), severity: "medium" });
    addAdvisory(h.db, { id: "PYSEC-2014-1", ecosystem: "PyPI", name: "requests", ranges: range("0", "2.6.0"), severity: "low", aliases: ["CVE-2014-1829"], related: ["CVE-2023-32681"] });
    const { p } = await scanWith([comp("Requests", "2.5.0", { ecosystem: "pip", sourceFile: "requirements.txt" })]);
    const list = h.engine.listFindings({ projectId: p.id, sort: "severity" }).items;
    expect(list).toHaveLength(2);
    expect(list[0]).toMatchObject({ refId: "GHSA-j8r2-6x86-q33q", severity: "high", fixedVersion: "2.31.0" });
    expect(list[0]!.evidence.advisories).toEqual(["CVE-2023-32681", "GHSA-j8r2-6x86-q33q", "PYSEC-2023-1"]);
    expect(list[0]!.aliases).toContain("CVE-2023-32681");
    expect(list[1]).toMatchObject({ refId: "PYSEC-2014-1", severity: "low" });
  });

  test("malicious package is P1 even as a dev dependency; KEV and EPSS join by alias", async () => {
    h = harness();
    addAdvisory(h.db, { id: "MAL-2025-1", name: "event-stream", versions: ["3.3.6"], malicious: true, summary: "Malicious code in event-stream" });
    addAdvisory(h.db, { id: "GHSA-aaaa-bbbb-cccc", name: "log4js", ranges: range("0", "6.4.0"), severity: "medium", aliases: ["CVE-2026-0001"] });
    addKev(h.db, "CVE-2026-0001");
    addAdvisory(h.db, { id: "GHSA-dddd-eeee-ffff", name: "minimist", ranges: range("0", "1.2.6"), severity: "low", aliases: ["CVE-2026-0002"] });
    addEpss(h.db, "CVE-2026-0002", 0.73);
    const { p } = await scanWith([comp("event-stream", "3.3.6", { dev: true, direct: false }), comp("log4js", "6.3.0"), comp("minimist", "1.2.5")]);
    const byRef = new Map(h.engine.listFindings({ projectId: p.id }).items.map((f) => [f.refId, f]));
    expect(byRef.get("MAL-2025-1")).toMatchObject({ kind: "malicious", priority: "P1", reasons: ["malicious"], severity: "critical", fixedVersion: null });
    expect(byRef.get("GHSA-aaaa-bbbb-cccc")).toMatchObject({ priority: "P1", kev: true, reasons: ["kev"] });
    expect(byRef.get("GHSA-dddd-eeee-ffff")).toMatchObject({ priority: "P1", epss: 0.73 });
    expect(h.engine.getProject(p.id)).toMatchObject({ light: "alert", blocked: true });
  });

  test("config hits, EOL runtimes and images", async () => {
    h = harness();
    addEol(h.db, "nodejs", "Node.js", ["node"], [
      { cycle: "16", eolFrom: "2023-09-11", releaseDate: "2021-04-20", latest: "16.20.2" },
      { cycle: "20", eolFrom: "2027-01-15", releaseDate: "2023-04-18", latest: "20.19.0" },
      { cycle: "24", eolFrom: "2028-04-30", releaseDate: "2025-05-06", latest: "24.1.0" },
    ]);
    addEol(h.db, "python", "Python", [], [{ cycle: "3.13", eolFrom: "2029-10-31", releaseDate: "2024-10-07", latest: "3.13.1" }]);
    const { p } = await scanWith(
      [
        comp("node", "16.20.0", { ecosystem: "docker", kind: "image", sourceFile: "Dockerfile" }),
        comp("node", "20.11.1", { ecosystem: "runtime", kind: "runtime", sourceFile: ".nvmrc" }),
        comp("python", "3.13.0", { ecosystem: "runtime", kind: "runtime", sourceFile: ".python-version" }),
      ],
      {
        exposure: "internet",
        configHits: [
          { ruleId: "docker.user_root", severity: "high", file: "Dockerfile", line: 1, params: {} },
          { ruleId: "docker.user_root", severity: "high", file: "Dockerfile", line: 9, params: {} },
          { ruleId: "npm.no_lockfile", severity: "low", file: "package.json", line: null, params: {} },
        ],
      },
    );
    const items = h.engine.listFindings({ projectId: p.id }).items;
    const eol = items.filter((f) => f.kind === "eol");
    expect(eol).toHaveLength(2);
    expect(eol.find((f) => f.refId === "eol:nodejs:16")).toMatchObject({ priority: "P2", severity: "high", fixedVersion: "24.1.0" });
    expect(eol.find((f) => f.refId === "eol:nodejs:20")).toMatchObject({ priority: "P4", reasons: ["eol_soon"] });
    const cfg = items.filter((f) => f.kind === "config");
    expect(cfg.map((f) => f.key).sort()).toEqual(["config:docker.user_root:Dockerfile:0", "config:docker.user_root:Dockerfile:1", "config:npm.no_lockfile:package.json:0"]);
    expect(cfg.find((f) => f.refId === "docker.user_root")?.priority).toBe("P3");
    const full = h.engine.getFinding(eol[0]!.id);
    expect(full.eol?.product).toBe("nodejs");
    const rule = h.engine.getFinding(cfg.find((f) => f.refId === "docker.user_root")!.id);
    expect(rule.rule?.area).toBe("docker");
  });

  test("one scan at a time: concurrent callers share the running scan", async () => {
    h = harness();
    h.scanner.delayMs = 30;
    h.scanner.result.components = [comp("a", "1.0.0")];
    const p = h.engine.registerProject({ path: h.mkProjectDir() }, "cli");
    const [a, b] = await Promise.all([h.engine.scanProject(p.id, "cli"), h.engine.scanProject(p.id, "mcp:x")]);
    expect(a).toBe(b);
    expect(h.scanner.scans).toBe(1);
  });

  test("scan passes exclude and disabledRules; failing folder gives status error", async () => {
    h = harness();
    const p = h.engine.registerProject({ path: h.mkProjectDir("x1"), guidelines: { exclude: ["fixtures/**"], disabledRules: ["docker.user_root"] } }, "cli");
    await h.engine.scanProject(p.id, "cli");
    // signal: engine.stop() ends a running scan (the scanner terminates its worker, U-22)
    expect(h.scanner.lastOpts).toEqual({ exclude: ["fixtures/**"], disabledRules: ["docker.user_root"], onProgress: expect.any(Function), signal: expect.any(AbortSignal) });
    h.scanner.scanPath = async () => {
      throw Object.assign(new Error("x"), { code: "EACCES" });
    };
    const s = await h.engine.scanProject(p.id, "cli");
    expect(s.status).toBe("error");
    expect(s.warnings[0]).toEqual({ code: "scan.failed", detail: "EACCES" });
    expect(h.engine.getProject(p.id).project.lastScanStatus).toBe("error");
  });

  test("scanSystem: hostname project, EOL runtimes and OS, KEV heuristic for apps, OS packages via OSV", async () => {
    h = harness();
    addEol(h.db, "nodejs", "Node.js", ["node"], [{ cycle: "18", eolFrom: "2025-04-30" }]);
    addEol(h.db, "debian", "Debian", [], [{ cycle: "12", eolFrom: "2028-06-10" }, { cycle: "10", eolFrom: "2024-06-30" }]);
    addKev(h.db, "CVE-2026-1111", { vendor: "7-Zip", product: "7-Zip", dateAdded: "2026-10-01" });
    addKev(h.db, "CVE-2019-0001", { vendor: "7-Zip", product: "7-Zip", dateAdded: "2019-01-01" });
    addKev(h.db, "CVE-2026-2222", { vendor: "Microsoft", product: "Windows", dateAdded: "2026-10-01" });
    addAdvisory(h.db, { id: "DSA-5000-1", ecosystem: "Debian:12", name: "openssl", ranges: [{ type: "ECOSYSTEM", events: [{ introduced: "0" }, { fixed: "3.0.15" }] }], severity: "high" });
    addAdvisory(h.db, { id: "DSA-4000-1", ecosystem: "Debian:10", name: "openssl", ranges: [{ type: "ECOSYSTEM", events: [{ introduced: "0" }, { fixed: "9.9.9" }] }], severity: "high" });
    h.scanner.inv = {
      platform: "linux",
      osName: "Debian GNU/Linux",
      osVersion: "12",
      items: [
        { product: "nodejs", name: "node", version: "18.20.1", kind: "runtime", via: "command:node --version" },
        { product: "7-zip", name: "7-Zip 23.01 (x64)", version: "23.01", kind: "application", via: "registry" },
        { product: "openssl", name: "openssl", version: "3.0.11", kind: "os-package", via: "dpkg" },
      ],
      warnings: [],
      durationMs: 1,
    };
    const s = await h.engine.scanSystem("panel");
    const st = h.engine.getProject(s.projectId);
    expect(st.project.kind).toBe("system");
    expect(st.project.path).toBeNull();
    const items = h.engine.listFindings({ projectId: s.projectId }).items;
    expect(items.find((f) => f.refId === "eol:nodejs:18")).toBeTruthy();
    const kev = items.find((f) => f.key.startsWith("kev:"));
    expect(kev).toMatchObject({ refId: "CVE-2026-1111", confidence: "needs_review", priority: "P2", kev: true });
    expect(kev?.evidence.cves).toBe(1); // only recent KEV entries
    expect(items.filter((f) => f.refId.startsWith("DSA-")).map((f) => f.refId)).toEqual(["DSA-5000-1"]);
    expect(items.some((f) => f.refId === "eol:debian:12")).toBe(false);
    const again = await h.engine.scanSystem("panel");
    expect(again.projectId).toBe(s.projectId);
    expect(h.engine.listProjects()).toHaveLength(1);
  });
});

describe("rematch", () => {
  test("KEV listing escalates an existing finding and notifies once", async () => {
    h = harness();
    seedLodash(h.db);
    const { p } = await scanWith([comp("lodash", "4.17.20")]);
    const before = h.engine.listFindings({ projectId: p.id }).items[0]!;
    expect(before.priority).toBe("P3");
    const n0 = h.engine.listNotifications().length;

    addKev(h.db, "CVE-2021-23337");
    const r = h.engine.rematch(undefined, ["CVE-2021-23337"]);
    expect(r).toMatchObject({ projects: 1, newFindings: 0, fixedFindings: 0 });
    const after = h.engine.getFinding(before.id);
    expect(after).toMatchObject({ priority: "P1", kev: true, reasons: ["kev"], firstSeen: before.firstSeen });
    expect(after.dueAt).toBe(before.firstSeen + 3 * DAY);
    const notes = h.engine.listNotifications().slice(0, h.engine.listNotifications().length - n0);
    expect(notes.map((n) => n.code)).toEqual(["scan.blocked", "finding.escalated"]);
    expect(notes[1]).toMatchObject({ findingId: before.id, params: { from: "P3", priority: "P1" } });

    h.engine.rematch();
    h.engine.rematch(undefined, ["CVE-2021-23337"]);
    expect(h.engine.listNotifications().filter((n) => n.code === "finding.escalated")).toHaveLength(1);
  });

  test("narrowed rematch touches only affected packages; new advisory creates a finding", async () => {
    h = harness();
    seedLodash(h.db);
    const { p } = await scanWith([comp("lodash", "4.17.20"), comp("express", "4.0.0")]);
    addAdvisory(h.db, { id: "GHSA-new0-new0-new0", name: "express", ranges: range("0", "4.20.0"), severity: "critical" });
    const r = h.engine.rematch(p.id, ["GHSA-new0-new0-new0"]);
    expect(r).toMatchObject({ projects: 1, newFindings: 1, fixedFindings: 0 });
    expect(h.engine.listFindings({ projectId: p.id, status: ["open"] }).total).toBe(2);
    const none = h.engine.rematch(p.id, ["GHSA-unrelated"]);
    expect(none.projects).toBe(0);
  });

  test("feed.finished on the bus triggers a debounced rematch when autoRescan is on", async () => {
    h = harness();
    seedLodash(h.db);
    const { p } = await scanWith([comp("lodash", "4.17.20")]);
    h.engine.start();
    addKev(h.db, "CVE-2021-23337");
    h.bus.emit("feed.finished", { feedId: "kev", outcome: "updated", records: 1, added: 1, changed: 0, removed: 0, bytes: 1, durationMs: 1, touchedAdvisories: ["CVE-2021-23337"], touchedTruncated: false });
    h.internal().flushRematch();
    expect(h.engine.listFindings({ projectId: p.id }).items[0]!.priority).toBe("P1");
    h.bus.emit("feed.finished", { feedId: "osv:npm", outcome: "error", records: 0, added: 0, changed: 0, removed: 0, bytes: 0, durationMs: 1, errorCode: "net.timeout", touchedAdvisories: [], touchedTruncated: false });
    h.bus.emit("feed.finished", { feedId: "osv:npm", outcome: "error", records: 0, added: 0, changed: 0, removed: 0, bytes: 0, durationMs: 1, errorCode: "net.timeout", touchedAdvisories: [], touchedTruncated: false });
    expect(h.engine.listNotifications().filter((n) => n.code === "feed.failed")).toHaveLength(1);
  });

  test("db.restored (rollback of a data update) re-matches every project, even with autoRescan off", async () => {
    h = harness({ "scan.autoRescan": false });
    seedLodash(h.db);
    const { p } = await scanWith([comp("lodash", "4.17.20")]);
    h.engine.start();
    addKev(h.db, "CVE-2021-23337");
    h.bus.emit("db.restored", { snapshotId: "1-0a0b0c0d", createdAt: 1, feeds: ["kev"], restoredRows: 1, advisories: 0, durationMs: 1 });
    h.internal().flushRematch();
    expect(h.engine.listFindings({ projectId: p.id }).items[0]!.priority).toBe("P1");
  });

  test("alias change does not churn the finding (key reuse)", async () => {
    h = harness();
    addAdvisory(h.db, { id: "CVE-2026-5000", name: "pkg-a", ranges: range("0", "2.0.0"), severity: "high" });
    const { p } = await scanWith([comp("pkg-a", "1.0.0")]);
    const f0 = h.engine.listFindings({ projectId: p.id }).items[0]!;
    addAdvisory(h.db, { id: "GHSA-zzzz-zzzz-zzzz", name: "pkg-a", ranges: range("0", "2.0.0"), severity: "high", aliases: ["CVE-2026-5000"] });
    h.engine.rematch();
    const items = h.engine.listFindings({ projectId: p.id }).items;
    expect(items).toHaveLength(1);
    expect(items[0]).toMatchObject({ id: f0.id, refId: "GHSA-zzzz-zzzz-zzzz", status: "open" });
  });
});

// Load independent: complexity is asserted as the ratio of the best runs at two sizes (4x the components must cost
// about 4x, a quadratic matcher would cost 16x), and the absolute limit scales with a calibration measured right before.
test("performance: 5000 components matched in linear time and under 2 s (scaled by machine load)", async () => {
  h = harness();
  const db = h.db;
  db.run("BEGIN");
  for (let i = 0; i < 20_000; i++) {
    addAdvisory(db, {
      id: `GHSA-perf-${String(i).padStart(4, "0")}-x`,
      name: `pkg-${i % 6000}`,
      ranges: range("0", `${1 + (i % 3)}.0.0`),
      severity: (["critical", "high", "medium", "low"] as const)[i % 4],
      aliases: [`CVE-2026-${10000 + i}`],
    });
    if (i % 50 === 0) addKev(db, `CVE-2026-${10000 + i}`);
    if (i % 7 === 0) addEpss(db, `CVE-2026-${10000 + i}`, (i % 100) / 100);
  }
  db.run("COMMIT");
  const SMALL = 1250;
  const BIG = 5000;
  const make = (n: number) => Array.from({ length: n }, (_, i) => comp(`pkg-${i}`, `${i % 4}.5.0`, { dev: i % 5 === 0 }));
  let seq = 0;
  /** Registers a fresh project with n components; the best of several scans and rematches is the least disturbed one. */
  const measure = async (n: number, runs: number) => {
    const comps = make(n);
    let scanMs = Infinity;
    let rematchMs = Infinity;
    let last!: Awaited<ReturnType<typeof h.engine.scanProject>>;
    for (let r = 0; r < runs; r++) {
      h.scanner.result = { ...h.scanner.result, components: comps };
      const p = h.engine.registerProject({ path: h.mkProjectDir(`perf-${n}-${seq++}`) }, "cli");
      const t0 = performance.now();
      last = await h.engine.scanProject(p.id, "cli");
      scanMs = Math.min(scanMs, performance.now() - t0);
      const t1 = performance.now();
      h.engine.rematch(p.id);
      rematchMs = Math.min(rematchMs, performance.now() - t1);
    }
    return { scanMs, rematchMs, last };
  };
  await measure(SMALL, 1); // warm up (JIT, statement cache)
  const factor = loadFactor();
  const small = await measure(SMALL, 3);
  const big = await measure(BIG, 3);
  const scanRatio = big.scanMs / small.scanMs;
  const rematchRatio = big.rematchMs / small.rematchMs;
  console.log(
    `[perf] load factor ${factor.toFixed(2)}; scan(${BIG} comps, 20000 advisories, ${big.last.newFindings} findings): ${big.scanMs.toFixed(0)} ms (${SMALL}: ${small.scanMs.toFixed(0)} ms, x${scanRatio.toFixed(1)}), rematch: ${big.rematchMs.toFixed(0)} ms (x${rematchRatio.toFixed(1)})`,
  );
  expect(big.last.components).toBe(BIG);
  expect(big.last.newFindings).toBeGreaterThan(1000);
  // 4x the components: linear gives about 4, n log n a little more, quadratic 16
  expect(scanRatio).toBeLessThan(9);
  expect(rematchRatio).toBeLessThan(9);
  expect(big.scanMs).toBeLessThan(2000 * factor);
  expect(big.rematchMs).toBeLessThan(2000 * factor);
}, 300_000); // only a hang guard: seeding alone takes minutes on a saturated machine
