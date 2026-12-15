import { afterAll, afterEach, beforeEach, describe, expect, test } from "bun:test";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { createHash } from "node:crypto";
import { Bus } from "../../src/core/bus.ts";
import { DEFAULT_SETTINGS, type Settings } from "../../src/core/config.ts";
import type { Core, Modules } from "../../src/core/contracts.ts";
import { getSetting, logEvent, openDb } from "../../src/core/db.ts";
import { createLogger } from "../../src/core/log.ts";
import { ensureDirs, resolvePaths } from "../../src/core/paths.ts";
import type { FeedInfo, PackageCheck, PackageQuery, SelfCheckReport } from "../../src/core/types.ts";
import { createFakeRunner } from "../../src/platform/runner.ts";
import { CHECKS, createSelfCheck, type CheckContext, type CheckDef, type SelfCheckOptions } from "../../src/selfcheck/index.ts";

let root: string;
beforeEach(() => {
  root = mkdtempSync(join(tmpdir(), "czujka-selfcheck-"));
});
afterEach(() => {
  rmSync(root, { recursive: true, force: true });
});

const NOW = Date.UTC(2026, 11, 2, 10, 0, 0);
const TOKEN = "Zk3pQ9vX2mL7rT1yB8nC4hJ6wE0sD5aF_gUiOoP-qRs";

function feed(over: Partial<FeedInfo>): FeedInfo {
  return { id: "osv:npm", sourceId: "osv", label: "npm", enabled: true, enabledBy: "default", url: "https://x", status: "ok", records: 100, bytes: 1, sha256: null, lastAttemptAt: NOW - 60_000, lastSuccessAt: NOW - 60_000, lastChangedAt: null, nextDueAt: null, errorCode: null, errorDetail: null, intervalMinutes: 360, touchedTruncated: false, ...over };
}

const ALL_FEEDS = [feed({}), feed({ id: "osv:Maven", label: "Maven" }), feed({ id: "osv:PyPI", label: "PyPI" }), feed({ id: "kev", sourceId: "kev", label: "KEV" })];

function check(verdict: PackageCheck["verdict"], hits: Array<{ id: string; kev?: boolean; aliases?: string[] }>, q: PackageQuery): PackageCheck {
  return {
    query: q,
    verdict,
    severity: "high",
    hits: hits.map((h) => ({ advisoryId: h.id, aliases: h.aliases ?? [], summary: null, severity: "high", cvssScore: null, malicious: verdict === "malicious", kev: !!h.kev, epss: null, fixedVersion: null, confidence: "confirmed", links: [] })),
    safeVersion: null,
    feedAgeMinutes: 1,
    notes: [],
  };
}

/** Engine answers that a healthy database would give. */
function goodEngine(q: PackageQuery): PackageCheck {
  const k = `${q.ecosystem}/${q.name}@${q.version}`;
  if (k === "Maven/org.apache.logging.log4j:log4j-core@2.14.1") return check("vulnerable", [{ id: "GHSA-jfh8-c2jp-5v3q", aliases: ["CVE-2021-44228"], kev: true }], q);
  if (k === "npm/lodash@4.17.20") return check("vulnerable", [{ id: "GHSA-35jh-r3h4-6jhm" }, { id: "GHSA-new-2025" }], q);
  if (k === "npm/lodash@4.17.21") return check("vulnerable", [{ id: "GHSA-new-2025" }], q);
  if (k === "npm/event-stream@3.3.6") return check("malicious", [{ id: "GHSA-mh6f-8j2x-4483" }], q);
  if (k === "PyPI/requests@2.5.0") return check("vulnerable", [{ id: "PYSEC-2014-13" }], q);
  if (q.name === "evil-pkg") return check("malicious", [{ id: "MAL-2026-1" }], q);
  return check("clean", [], q);
}

interface Rig {
  modules: Modules;
  core: Core;
  feeds: FeedInfo[];
  engine: { answer: (q: PackageQuery) => PackageCheck };
  hosts: string[];
}

function rig(): Rig {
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
  const r = { feeds: [...ALL_FEEDS], engine: { answer: goodEngine }, hosts: ["osv-vulnerabilities.storage.googleapis.com", "www.cisa.gov"], core } as Rig;
  r.modules = {
    core,
    feeds: { list: () => r.feeds, outbound: { allowedHosts: () => r.hosts } },
    engine: { checkPackages: (qs: PackageQuery[]) => qs.map((q) => r.engine.answer(q)) },
  } as unknown as Modules;
  return r;
}

function ctx(r: Rig, over: Partial<CheckContext> = {}): CheckContext {
  return {
    modules: r.modules,
    server: () => ({ port: 47650, url: "http://127.0.0.1:47650" }),
    token: () => TOKEN,
    runner: createFakeRunner(),
    env: { os: "linux", vars: {} },
    compiled: false,
    execPath: process.execPath,
    interfaces: () => ["192.168.1.10", "10.0.0.5"],
    probe: async () => false,
    now: () => NOW,
    packageJson: { dependencies: {} },
    ...over,
  };
}

const byId = (id: string): CheckDef => CHECKS.find((c) => c.id === id)!;
const runCheck = (id: string, c: CheckContext) => byId(id).run(c);

test("every check from ARCHITEKTURA §7 is present with a time limit", () => {
  const ids = CHECKS.map((c) => c.id);
  for (const id of ["net.loopback_only", "http.guards", "db.integrity", "feeds.fresh", "canary.log4shell", "canary.lodash", "canary.event_stream", "canary.requests", "canary.malicious", "binary.hash", "deps.own", "perms.data_dir", "outbound.allowlist", "clock", "token.strength", "schema.version"]) {
    expect(ids).toContain(id);
  }
  for (const c of CHECKS) expect(c.timeoutMs).toBeGreaterThan(0);
});

describe("net.loopback_only", () => {
  test("pass: bound to 127.0.0.1, no other address answers", async () => {
    const probed: string[] = [];
    const r = await runCheck("net.loopback_only", ctx(rig(), { probe: async (a) => (probed.push(a), false) }));
    expect(r.status).toBe("pass");
    expect(probed).toEqual(["192.168.1.10", "10.0.0.5"]);
  });
  test("fail: reachable from a LAN address", async () => {
    const r = await runCheck("net.loopback_only", ctx(rig(), { probe: async (a) => a === "10.0.0.5" }));
    expect(r.status).toBe("fail");
    expect(r.data.addresses).toEqual(["10.0.0.5"]);
  });
  test("fail: bound elsewhere or no server", async () => {
    expect((await runCheck("net.loopback_only", ctx(rig(), { server: () => ({ port: 1, url: "http://0.0.0.0:1" }) }))).status).toBe("fail");
    expect((await runCheck("net.loopback_only", ctx(rig(), { server: () => null }))).status).toBe("fail");
  });
});

describe("http.guards", () => {
  const strict = Bun.serve({
    hostname: "127.0.0.1",
    port: 0,
    fetch(req) {
      const host = req.headers.get("host") ?? "";
      if (!/^(127\.0\.0\.1|localhost):\d+$/.test(host)) return new Response("", { status: 421 });
      const origin = req.headers.get("origin");
      if (origin && !origin.startsWith("http://127.0.0.1:")) return new Response("", { status: 403 });
      if (req.headers.get("authorization") !== `Bearer ${TOKEN}`) return new Response("", { status: 401 });
      if (req.method !== "GET" && req.headers.get("x-czujka") !== "1") return new Response("", { status: 400 });
      return Response.json({});
    },
  });
  const naive = Bun.serve({ hostname: "127.0.0.1", port: 0, fetch: () => Response.json({}) });
  afterAll(() => {
    strict.stop(true);
    naive.stop(true);
  });

  test("pass against a server that refuses everything it should", async () => {
    const r = await runCheck("http.guards", ctx(rig(), { server: () => ({ port: strict.port!, url: `http://127.0.0.1:${strict.port}` }) }));
    expect(r.status).toBe("pass");
    expect(r.data.statuses).toEqual({ foreign_host: 421, foreign_origin: 403, no_token: 401, no_csrf_header: 400, mcp_no_token: 401 });
  });
  test("fail against a server that accepts everything", async () => {
    const r = await runCheck("http.guards", ctx(rig(), { server: () => ({ port: naive.port!, url: `http://127.0.0.1:${naive.port}` }) }));
    expect(r.status).toBe("fail");
    expect(r.data.failed).toEqual(["foreign_host", "foreign_origin", "no_token", "no_csrf_header", "mcp_no_token"]);
  });
});

describe("data checks", () => {
  test("db.integrity: pass, and fail on a foreign key violation", async () => {
    const r = rig();
    expect((await runCheck("db.integrity", ctx(r))).status).toBe("pass");
    r.core.db.run("PRAGMA foreign_keys = OFF");
    r.core.db.run("INSERT INTO component (project_id, ecosystem, name, source_file, first_seen, last_seen) VALUES ('prj_missing', 'npm', 'x', 'package.json', 0, 0)");
    const bad = await runCheck("db.integrity", ctx(r));
    expect(bad.status).toBe("fail");
    expect(bad.data.foreignKeyErrors).toBe(1);
  });

  test("schema.version", async () => {
    const r = rig();
    expect((await runCheck("schema.version", ctx(r))).status).toBe("pass");
    r.core.db.run("PRAGMA user_version = 99");
    expect((await runCheck("schema.version", ctx(r))).status).toBe("fail");
  });

  test("feeds.fresh: pass, warn when never downloaded, fail when stale", async () => {
    const r = rig();
    expect((await runCheck("feeds.fresh", ctx(r))).status).toBe("pass");
    r.feeds.push(feed({ id: "osv:Go", label: "Go", lastSuccessAt: null, status: "never" }));
    expect((await runCheck("feeds.fresh", ctx(r))).status).toBe("warn");
    r.feeds.push(feed({ id: "eol", sourceId: "eol", lastSuccessAt: NOW - 4 * 360 * 60_000 }));
    const bad = await runCheck("feeds.fresh", ctx(r));
    expect(bad.status).toBe("fail");
    expect(bad.data.stale).toEqual(["eol"]);
  });

  test("outbound.allowlist", async () => {
    const r = rig();
    logEvent(r.core.db, "outbound", "outbound.get", { host: "www.cisa.gov", path: "/x" });
    expect((await runCheck("outbound.allowlist", ctx(r))).status).toBe("pass");
    logEvent(r.core.db, "outbound", "outbound.get", { host: "evil.example", path: "/" });
    const bad = await runCheck("outbound.allowlist", ctx(r));
    expect(bad.status).toBe("fail");
    expect(bad.data.foreign).toEqual(["evil.example"]);
  });

  test("clock", async () => {
    const r = rig();
    expect((await runCheck("clock", ctx(r))).status).toBe("skip");
    r.core.db.run("INSERT INTO advisory (id, feed_id, source, modified) VALUES ('A', 'osv:npm', 'GHSA', ?)", [NOW - 86_400_000]);
    expect((await runCheck("clock", ctx(r))).status).toBe("pass");
    r.core.db.run("INSERT INTO advisory (id, feed_id, source, modified) VALUES ('B', 'osv:npm', 'GHSA', ?)", [NOW + 10 * 86_400_000]);
    const bad = await runCheck("clock", ctx(r));
    expect(bad.status).toBe("fail");
    expect(bad.data.reason).toBe("behind_advisories");
    expect((await runCheck("clock", ctx(rig(), { now: () => Date.UTC(2001, 0, 1) }))).status).toBe("fail");
  });
});

describe("program and files", () => {
  test("token.strength", async () => {
    expect((await runCheck("token.strength", ctx(rig()))).status).toBe("pass");
    expect((await runCheck("token.strength", ctx(rig(), { token: () => "short" }))).status).toBe("fail");
    expect((await runCheck("token.strength", ctx(rig(), { token: () => "a".repeat(64) }))).status).toBe("fail");
    expect((await runCheck("token.strength", ctx(rig(), { token: () => null }))).status).toBe("fail");
  });

  test("deps.own", async () => {
    expect((await runCheck("deps.own", ctx(rig()))).status).toBe("pass");
    const bad = await runCheck("deps.own", ctx(rig(), { packageJson: { dependencies: { "left-pad": "1.0.0" } } }));
    expect(bad.status).toBe("fail");
    expect(bad.data.dependencies).toEqual(["left-pad"]);
  });

  test("deps.own on the real package.json passes", async () => {
    const { PACKAGE_JSON } = await import("../../src/selfcheck/checks.ts");
    expect((await runCheck("deps.own", ctx(rig(), { packageJson: PACKAGE_JSON }))).status).toBe("pass");
  });

  test("binary.hash: skip in development, pass on match, fail on mismatch", async () => {
    const r = rig();
    expect((await runCheck("binary.hash", ctx(r))).status).toBe("skip");
    const exe = join(root, "czujka.exe");
    writeFileSync(exe, "binary-bytes");
    const sha = createHash("sha256").update("binary-bytes").digest("hex");
    const c = ctx(r, { compiled: true, execPath: exe });
    expect((await runCheck("binary.hash", c)).status).toBe("warn"); // no install.json
    writeFileSync(join(r.core.paths.home, "install.json"), JSON.stringify({ path: exe, sha256: sha }));
    expect((await runCheck("binary.hash", c)).status).toBe("pass");
    writeFileSync(exe, "tampered");
    const bad = await runCheck("binary.hash", c);
    expect(bad.status).toBe("fail");
    expect(bad.data.reason).toBe("mismatch");
  });

  test("perms.data_dir on Windows reads SIDs (locale independent)", async () => {
    const r = rig();
    const ok = createFakeRunner(() => ({ stdout: "C:\\run|S-1-5-18|Allow\r\nC:\\run|S-1-5-21-1-2-3-1001|Allow\r\nC:\\run|S-1-5-32-544|Allow\r\n" }));
    expect((await runCheck("perms.data_dir", ctx(r, { env: { os: "win32", vars: {} }, runner: ok }))).status).toBe("pass");
    const call = ok.calls[0]!;
    expect(call.opts.env).toEqual({ CZUJKA_ACL_A: r.core.paths.run, CZUJKA_ACL_B: r.core.paths.tokenFile });
    const bad = createFakeRunner(() => ({ stdout: "C:\\run|S-1-5-18|Allow\nC:\\run|S-1-5-32-545|Allow\n" }));
    const res = await runCheck("perms.data_dir", ctx(r, { env: { os: "win32", vars: {} }, runner: bad }));
    expect(res.status).toBe("fail");
    expect(res.data.broad).toEqual([{ path: "C:\\run", sid: "S-1-5-32-545" }]);
    const deny = createFakeRunner(() => ({ stdout: "C:\\run|S-1-1-0|Deny\n" }));
    expect((await runCheck("perms.data_dir", ctx(r, { env: { os: "win32", vars: {} }, runner: deny }))).status).toBe("pass");
  });

  test.skipIf(process.platform === "win32")("perms.data_dir on POSIX checks modes", async () => {
    const r = rig();
    const { chmodSync } = await import("node:fs");
    chmodSync(r.core.paths.home, 0o700);
    chmodSync(r.core.paths.run, 0o700);
    expect((await runCheck("perms.data_dir", ctx(r))).status).toBe("pass");
    chmodSync(r.core.paths.run, 0o755);
    expect((await runCheck("perms.data_dir", ctx(r))).status).toBe("fail");
  });
});

describe("canaries", () => {
  const ids = ["canary.log4shell", "canary.lodash", "canary.event_stream", "canary.requests"];
  test("pass on healthy data", async () => {
    for (const id of ids) expect([id, (await runCheck(id, ctx(rig()))).status]).toEqual([id, "pass"]);
  });
  test("fail when the database stays silent", async () => {
    const r = rig();
    r.engine.answer = (q) => check("clean", [], q);
    for (const id of ids) expect([id, (await runCheck(id, ctx(r))).status]).toEqual([id, "fail"]);
  });
  test("lodash: fail when the fixed version still matches the same advisory", async () => {
    const r = rig();
    r.engine.answer = (q) => (q.name === "lodash" ? check("vulnerable", [{ id: "GHSA-35jh-r3h4-6jhm" }], q) : goodEngine(q));
    const res = await runCheck("canary.lodash", ctx(r));
    expect(res.status).toBe("fail");
    expect(res.data.reason).toBe("fixed_version_still_matches");
  });
  test("log4shell: fail without the KEV flag, warn when KEV was never downloaded", async () => {
    const r = rig();
    r.engine.answer = (q) => (q.name.includes("log4j") ? check("vulnerable", [{ id: "CVE-2021-44228" }], q) : goodEngine(q));
    expect((await runCheck("canary.log4shell", ctx(r))).status).toBe("fail");
    r.feeds = r.feeds.filter((f) => f.id !== "kev");
    expect((await runCheck("canary.log4shell", ctx(r))).status).toBe("warn");
  });
  test("skip when the ecosystem feed is not downloaded yet", async () => {
    const r = rig();
    r.feeds = [];
    for (const id of ids) expect((await runCheck(id, ctx(r))).status).toBe("skip");
  });
  test("malicious package picked from the database", async () => {
    const r = rig();
    expect((await runCheck("canary.malicious", ctx(r))).status).toBe("skip");
    r.core.db.run("INSERT INTO advisory (id, feed_id, source, malicious, modified) VALUES ('MAL-2026-1', 'osv:npm', 'MAL', 1, ?)", [NOW]);
    r.core.db.run("INSERT INTO affected (advisory_id, ecosystem, ecosystem_full, name, versions) VALUES ('MAL-2026-1', 'npm', 'npm', 'evil-pkg', '[\"1.0.0\"]')");
    const ok = await runCheck("canary.malicious", ctx(r));
    expect(ok.status).toBe("pass");
    expect(ok.data.advisory).toBe("MAL-2026-1");
    r.engine.answer = (q) => check("clean", [], q);
    expect((await runCheck("canary.malicious", ctx(r))).status).toBe("fail");
  });
});

describe("module", () => {
  function make(r: Rig, over: SelfCheckOptions = {}) {
    return createSelfCheck(r.modules, {
      server: () => ({ port: 47650, url: "http://127.0.0.1:47650" }),
      token: () => TOKEN,
      runner: createFakeRunner(),
      env: { os: "linux", vars: {} },
      compiled: false,
      interfaces: () => [],
      probe: async () => false,
      ...over,
    });
  }

  test("run stores the report, emits the event, aggregates the status", async () => {
    const r = rig();
    const events: SelfCheckReport[] = [];
    r.core.bus.on("selfcheck.finished", (e) => events.push(e));
    const checks: CheckDef[] = [
      { id: "a", timeoutMs: 1000, run: async () => ({ status: "pass", data: {} }) },
      { id: "b", timeoutMs: 1000, run: async () => ({ status: "warn", data: { x: 1 } }) },
      { id: "c", timeoutMs: 1000, run: async () => ({ status: "skip", data: {} }) },
    ];
    const sc = make(r, { checks });
    expect(sc.last()).toBeNull();
    const rep = await sc.run();
    expect(rep.status).toBe("warn");
    expect(rep.items.map((i) => i.id)).toEqual(["a", "b", "c"]);
    expect(events.length).toBe(1);
    expect(sc.last()).toEqual(rep);
    const ev = r.core.db.query<{ code: string; level: string }, []>("SELECT code, level FROM event WHERE kind = 'selfcheck'").all();
    expect(ev).toEqual([{ code: "selfcheck.finished", level: "warn" }]);
  });

  test("a check that hangs or throws becomes a failure, the run continues", async () => {
    const r = rig();
    const sc = make(r, {
      checks: [
        { id: "slow", timeoutMs: 50, run: () => new Promise(() => {}) },
        { id: "boom", timeoutMs: 1000, run: async () => Promise.reject(new Error("x")) },
        { id: "fine", timeoutMs: 1000, run: async () => ({ status: "pass", data: {} }) },
      ],
    });
    const rep = await sc.run();
    expect(rep.status).toBe("fail");
    expect(rep.items.map((i) => [i.id, i.status, i.data.error ?? null])).toEqual([
      ["slow", "fail", "timeout"],
      ["boom", "fail", "exception"],
      ["fine", "pass", null],
    ]);
  });

  test("concurrent runs share one pass; scheduler runs after the first delay", async () => {
    const r = rig();
    let n = 0;
    const sc = make(r, { firstDelayMs: 20, checks: [{ id: "count", timeoutMs: 1000, run: async () => (n++, { status: "pass", data: {} }) }] });
    await Promise.all([sc.run(), sc.run()]);
    expect(n).toBe(1);
    sc.startScheduler();
    await Bun.sleep(150);
    sc.stopScheduler();
    expect(n).toBe(2);
  });

  test("full default suite on a fresh install does not throw", async () => {
    const r = rig();
    const sc = make(r);
    const rep = await sc.run();
    expect(rep.items.length).toBe(CHECKS.length);
    expect(rep.items.find((i) => i.id === "binary.hash")!.status).toBe("skip");
  });
});

// ---------------------------------------------------------------- performance and S-12 additions

describe("db.integrity in its own process", () => {
  /** A file database over the in-process limit (8 MB), so the check goes to `internal dbcheck`. */
  function bigFileRig(): { r: Rig; file: string } {
    const r = rig();
    const file = join(root, "big.db");
    const db = openDb({ file });
    db.run("INSERT INTO meta (key, value) VALUES ('test.pad', ?)", ["x".repeat(9 * 1024 * 1024)]);
    r.core.db.close();
    (r.core as { db: typeof db }).db = db;
    return { r, file };
  }
  const line = (o: object) => ({ stdout: "noise\n" + JSON.stringify(o) + "\n" });
  const okResult = (mode: "full" | "quick") => line({ ok: true, mode, integrity: [], foreignKeyErrors: 0, ms: 5 });

  test("full first (and records it), quick until a week has passed; runs the program given in ctx.self", async () => {
    const { r, file } = bigFileRig();
    try {
      const runner = createFakeRunner((c) => okResult(c.args.includes("--quick") ? "quick" : "full"));
      const self = { command: "/opt/czujka", args: ["--x"] };
      const first = await runCheck("db.integrity", ctx(r, { runner, self }));
      expect(first).toMatchObject({ status: "pass", data: { mode: "full", where: "child" } });
      expect(runner.calls[0]!.cmd).toBe("/opt/czujka");
      expect(runner.calls[0]!.args).toEqual(["--x", "internal", "dbcheck", file]);
      const second = await runCheck("db.integrity", ctx(r, { runner, self, now: () => NOW + 86_400_000 }));
      expect(second.data.mode).toBe("quick");
      expect(runner.calls[1]!.args).toEqual(["--x", "internal", "dbcheck", file, "--quick"]);
      await runCheck("db.integrity", ctx(r, { runner, self, now: () => NOW + 8 * 86_400_000 }));
      expect(runner.calls[2]!.args).not.toContain("--quick");
    } finally {
      r.core.db.close();
    }
  });

  test("corruption fails; timeout, garbage and an unreadable file warn", async () => {
    const { r } = bigFileRig();
    try {
      const self = { command: "/opt/czujka", args: [] };
      const bad = createFakeRunner(() => line({ ok: false, mode: "full", integrity: ["*** in database main ***", "Page 7: btree"], foreignKeyErrors: 0, ms: 9 }));
      const res = await runCheck("db.integrity", ctx(r, { runner: bad, self }));
      expect(res.status).toBe("fail");
      expect(res.data.integrity).toEqual(["*** in database main ***", "Page 7: btree"]);
      const slow = createFakeRunner(() => ({ timedOut: true, code: 1 }));
      expect(await runCheck("db.integrity", ctx(r, { runner: slow, self }))).toMatchObject({ status: "warn", data: { reason: "timeout" } });
      const junk = createFakeRunner(() => ({ stdout: "not json", code: 3 }));
      expect(await runCheck("db.integrity", ctx(r, { runner: junk, self }))).toMatchObject({ status: "warn", data: { reason: "no_result", exit: 3 } });
      const locked = createFakeRunner(() => line({ ok: false, mode: "full", integrity: [], foreignKeyErrors: 0, ms: 0, error: "database is locked" }));
      expect(await runCheck("db.integrity", ctx(r, { runner: locked, self }))).toMatchObject({ status: "warn", data: { reason: "unreadable" } });
    } finally {
      r.core.db.close();
    }
  });
});

describe("canary.malicious picks a record through an index", () => {
  function addMal(r: Rig, id: string, name: string, modified: number, o: { malicious?: boolean; withdrawn?: number | null } = {}) {
    r.core.db.run(
      "INSERT INTO advisory (id, feed_id, source, summary, details, published, modified, withdrawn, severity, cvss_score, cvss_vector, cwe, malicious) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)",
      [id, "osv:npm", id.split("-")[0]!, null, null, modified, modified, o.withdrawn ?? null, "critical", null, null, "[]", o.malicious === false ? 0 : 1],
    );
    r.core.db.run("INSERT INTO affected (advisory_id, ecosystem, ecosystem_full, name, purl, ranges, versions, fixed) VALUES (?,?,?,?,?,?,?,?)", [id, "npm", "npm", name, null, "[]", JSON.stringify(["1.0.0"]), "[]"]);
  }

  test("newest live malicious record; skips withdrawn and non-malicious ones", async () => {
    const r = rig();
    addMal(r, "MAL-2026-1", "evil-pkg", NOW - 5000);
    addMal(r, "MAL-2026-2", "withdrawn-pkg", NOW - 10, { withdrawn: NOW - 5 });
    addMal(r, "GHSA-aaaa-bbbb-cccc", "plain", NOW, { malicious: false });
    const { pickMalicious } = await import("../../src/selfcheck/checks.ts");
    expect(pickMalicious(r.core.db)).toMatchObject({ id: "MAL-2026-1", ecosystem: "npm", name: "evil-pkg" });
    const plan = r.core.db
      .query<{ detail: string }, []>("EXPLAIN QUERY PLAN SELECT id, malicious, withdrawn FROM advisory INDEXED BY advisory_modified ORDER BY modified DESC LIMIT 200")
      .all()
      .map((x) => x.detail)
      .join(" ");
    expect(plan).not.toContain("TEMP B-TREE");
    const res = await runCheck("canary.malicious", ctx(r));
    expect(res).toMatchObject({ status: "pass", data: { advisory: "MAL-2026-1" } });
  });

  test("no malicious records: skip", async () => {
    expect((await runCheck("canary.malicious", ctx(rig()))).status).toBe("skip");
  });
});

describe("S-12: perms.data_dir checks the data folder ACL with icacls (full path)", () => {
  function sysroot(withIcacls: boolean): string {
    const dir = join(root, "Windows");
    const { mkdirSync } = require("node:fs") as typeof import("node:fs");
    mkdirSync(join(dir, "System32"), { recursive: true });
    if (withIcacls) writeFileSync(join(dir, "System32", "icacls.exe"), "");
    return dir;
  }
  const utf16 = (s: string) => Buffer.concat([Buffer.from([0xff, 0xfe]), Buffer.from(s, "utf16le")]);
  function runnerWith(sddl: string) {
    return createFakeRunner((c) => {
      if (c.cmd.endsWith("icacls.exe")) {
        writeFileSync(c.args[2]!, utf16(`/home\r\n${sddl}\r\n`));
        return { code: 0 };
      }
      return { stdout: "C:\\run|S-1-5-18|Allow\r\n" };
    });
  }

  test("owner-only home passes; icacls is called by its full path with /save", async () => {
    const r = rig();
    const sr = sysroot(true);
    const runner = runnerWith("D:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;S-1-5-21-1-2-3-1001)(A;;0x1200a9;;;BU)");
    const res = await runCheck("perms.data_dir", ctx(r, { env: { os: "win32", vars: { SystemRoot: sr } }, runner }));
    expect(res).toMatchObject({ status: "pass", data: { home: "ok" } });
    const call = runner.calls.find((c) => c.cmd.endsWith("icacls.exe"))!;
    expect(call.cmd).toBe(join(sr, "System32", "icacls.exe"));
    expect(call.args[0]).toBe(r.core.paths.home);
    expect(call.args[1]).toBe("/save");
  });

  test("Users, Everyone or Authenticated Users with write rights on home: fail", async () => {
    const r = rig();
    const sr = sysroot(true);
    for (const [sddl, sid] of [
      ["D:(A;OICI;FA;;;SY)(A;OICI;0x1301bf;;;BU)", "S-1-5-32-545"],
      ["D:(A;OICIIO;GA;;;WD)", "S-1-1-0"],
      ["D:(A;;FW;;;AU)", "S-1-5-11"],
      ["D:(A;;0x2;;;S-1-5-32-545)", "S-1-5-32-545"],
    ] as const) {
      const res = await runCheck("perms.data_dir", ctx(r, { env: { os: "win32", vars: { SystemRoot: sr } }, runner: runnerWith(sddl) }));
      expect(res.status).toBe("fail");
      expect(res.data.homeWritable).toEqual([{ path: r.core.paths.home, sid }]);
    }
    // deny entries and read-only access are fine
    const ok = await runCheck("perms.data_dir", ctx(r, { env: { os: "win32", vars: { SystemRoot: sr } }, runner: runnerWith("D:(D;;FA;;;WD)(A;;0x1200a9;;;AU)") }));
    expect(ok.status).toBe("pass");
  });

  test("no icacls.exe: home check skipped, not failed", async () => {
    const r = rig();
    const sr = sysroot(false);
    const runner = runnerWith("D:(A;;FA;;;WD)");
    const res = await runCheck("perms.data_dir", ctx(r, { env: { os: "win32", vars: { SystemRoot: sr } }, runner }));
    expect(res).toMatchObject({ status: "pass", data: { home: "skipped" } });
    expect(runner.calls.some((c) => c.cmd.endsWith("icacls.exe"))).toBe(false);
  });

  test.skipIf(process.platform === "win32")("POSIX: home 0700 and token 0600 required", async () => {
    const r = rig();
    const { chmodSync } = await import("node:fs");
    chmodSync(r.core.paths.home, 0o700);
    chmodSync(r.core.paths.run, 0o700);
    writeFileSync(r.core.paths.tokenFile, TOKEN, { mode: 0o600 });
    chmodSync(r.core.paths.tokenFile, 0o600);
    expect((await runCheck("perms.data_dir", ctx(r))).status).toBe("pass");
    chmodSync(r.core.paths.tokenFile, 0o644);
    expect((await runCheck("perms.data_dir", ctx(r))).status).toBe("fail");
    chmodSync(r.core.paths.tokenFile, 0o600);
    chmodSync(r.core.paths.home, 0o770);
    expect((await runCheck("perms.data_dir", ctx(r))).status).toBe("fail");
  });
});
