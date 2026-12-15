import { afterAll, afterEach, beforeEach, describe, expect, test } from "bun:test";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, statSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { ensureDirs, resolvePaths, type Paths } from "../../src/core/paths.ts";
import { parseArgs, UsageError } from "../../src/cli/args.ts";
import { CLI_DICT } from "../../src/cli/i18n.ts";
import { EXIT, run, spawnDaemonWith, type CliDeps } from "../../src/cli/main.ts";
import { DEFAULT_PORT } from "../../src/core/config.ts";
import { pingProof } from "../../src/http/auth.ts";
import { appFiles } from "../../src/platform/app-files.ts";
import { fakeEnv } from "../../src/platform/env.ts";
import { placeholders } from "../../src/platform/lang.ts";
import { loopbackRequest } from "../../src/platform/loopback.ts";
import { createFakeRunner } from "../../src/platform/runner.ts";

const TOKEN = "Zk3pQ9vX2mL7rT1yB8nC4hJ6wE0sD5aF_gUiOoP-qRs";

// ---------------------------------------------------------------- fake daemon

interface Seen {
  method: string;
  path: string;
  auth: string | null;
  x: string | null;
  body: unknown;
}

const state = {
  seen: [] as Seen[],
  projects: [] as Array<{ project: { id: string; path: string } }>,
  blocked: false,
  selfcheck: "pass" as "pass" | "fail",
  feedsBusy: 0,
  feedError: false,
  /** The last osv:npm run touched more than 5000 advisories (touchedTruncated), now. */
  feedTruncated: false,
  authFail: false,
  rotated: 0,
  /** N-13: scan answers carry terminal escape sequences in data fields. */
  hostile: false,
  /** N-09: ping answers 429 (a daemon under load). */
  pingBusy: false,
  /** db snapshots: one applicable snapshot. */
  snapshots: false,
  settings: { "mcp.requireToken": true, "ui.theme": "auto" } as Record<string, unknown>,
};
const ESC_HIDE = "\x1b[8m";

let fakePort = 0;
const fake: ReturnType<typeof Bun.serve> = Bun.serve({
  hostname: "127.0.0.1",
  port: 0,
  async fetch(req): Promise<Response> {
    const u = new URL(req.url);
    const body = req.method === "GET" ? null : await req.json().catch(() => null);
    state.seen.push({ method: req.method, path: u.pathname + u.search, auth: req.headers.get("authorization"), x: req.headers.get("x-czujka"), body });
    if (u.pathname === "/api/v1/ping" && state.pingBusy) return Response.json({ error: { code: "busy" } }, { status: 429 });
    if (u.pathname === "/api/v1/ping") {
      // S-05: like the real server, a nonce gets an HMAC proof of the token.
      const nonce = u.searchParams.get("nonce");
      return Response.json({ name: "czujka", version: "0.0.1a", ok: true, ...(nonce ? { proof: pingProof(TOKEN, nonce, fakePort) } : {}) });
    }
    if (state.authFail || req.headers.get("authorization") !== `Bearer ${TOKEN}`) return Response.json({ error: { code: "auth.required" } }, { status: 401 });
    if (req.method !== "GET" && req.headers.get("x-czujka") !== "1") return Response.json({ error: { code: "request.header_missing" } }, { status: 400 });
    const p = u.pathname;
    if (p === "/api/v1/overview")
      return Response.json({ version: "0.0.1a", light: "warn", open: { P1: 0, P2: 2, P3: 1, P4: 0 }, overdue: 1, projects: [], feeds: { total: 14, ok: 13, error: 1, stale: 0, oldestSuccessAt: 1, advisories: 250000, kev: 1400 }, selfcheck: { status: "pass", at: Date.UTC(2026, 11, 2), failed: 0 }, unreadNotifications: 3 });
    if (p === "/api/v1/projects" && req.method === "GET") return Response.json({ items: state.projects });
    if (p === "/api/v1/projects" && req.method === "POST") {
      const proj = { id: "prj_abc", path: (body as { path: string }).path };
      state.projects.push({ project: proj });
      return Response.json(proj, { status: 201 });
    }
    if (p.startsWith("/api/v1/projects/") && p.endsWith("/scan"))
      return Response.json({
        projectId: "prj_abc",
        status: state.hostile ? "partial" : "ok",
        components: 12,
        newFindings: state.blocked ? 1 : 0,
        fixedFindings: 0,
        open: { P1: state.blocked ? 1 : 0, P2: 0, P3: 0, P4: 0 },
        blocked: state.blocked || state.hostile,
        blockReasons: state.hostile ? ["scan.incomplete"] : state.blocked ? ["findings"] : [],
        warnings: state.hostile ? [{ code: "manifest.parse_failed", file: `evil${ESC_HIDE}\x1b]52;c;cm0gLXJmIC8=\x07\u202Epackage-lock.json`, detail: `${ESC_HIDE}x\x0d\x1b[2K` }] : [],
        enabledFeeds: [],
        durationMs: 42,
      });
    if (p === "/api/v1/findings")
      return Response.json({
        items: state.blocked ? [{ id: 1, projectId: "prj_abc", kind: "vulnerability", key: "k", refId: "GHSA-35jh-r3h4-6jhm", component: { ecosystem: "npm", name: "lodash", version: "4.17.20", kind: "package", sourceFile: "package-lock.json", direct: true, dev: false }, severity: "high", priority: "P1", dueAt: Date.UTC(2026, 11, 5), status: "open", confidence: "confirmed", fixedVersion: "4.17.21", reasons: [], evidence: {}, firstSeen: 0, lastSeen: 0, resolvedAt: null, statusReason: null, statusUntil: null }] : [],
        total: state.blocked ? 1 : 0,
        limit: 25,
        offset: 0,
      });
    if (p === "/api/v1/check") {
      const q = (body as { packages: Array<{ ecosystem: string; name: string; version: string | null }> }).packages[0]!;
      const bad = q.name === "lodash";
      return Response.json({ items: [{ query: q, verdict: bad ? "vulnerable" : "clean", severity: bad ? "high" : "unknown", hits: bad ? [{ advisoryId: "GHSA-35jh-r3h4-6jhm", aliases: ["CVE-2021-23337"], summary: null, severity: "high", cvssScore: 7.2, malicious: false, kev: false, epss: 0.012, fixedVersion: "4.17.21", confidence: "confirmed", links: ["https://github.com/advisories/GHSA-35jh-r3h4-6jhm"] }] : [], safeVersion: bad ? "4.17.21" : null, feedAgeMinutes: 12, ...(q.name === "crossenv" ? { notes: ["name.lookalike:cross-env"], lookalike: { name: "cross-env", rule: "separator", distance: 0, sources: ["advisories"], privateName: false } } : { notes: [] }) }] });
    }
    if (p === "/api/v1/feeds/update") return Response.json({ started: true }, { status: 202 });
    if (p === "/api/v1/feeds") {
      const busy = state.feedsBusy > 0;
      if (busy) state.feedsBusy--;
      return Response.json({ items: [{ id: "osv:npm", sourceId: "osv", label: "npm", enabled: true, enabledBy: "default", url: "", status: state.feedError ? "error" : "ok", records: 10, bytes: 1, sha256: null, lastAttemptAt: 1, lastSuccessAt: 1, lastChangedAt: state.feedTruncated ? Date.now() : 1, nextDueAt: 1, errorCode: state.feedError ? "http.503" : null, errorDetail: null, intervalMinutes: 360, touchedTruncated: state.feedTruncated }], busy, cache: {} });
    }
    if (p === "/api/v1/db/snapshots")
      return Response.json({
        dir: "C:/czujka/data/snapshots",
        bytes: state.snapshots ? 3_145_728 : 0,
        keep: 2,
        maxBytes: 268_435_456,
        maxAgeDays: 30,
        items: state.snapshots ? [{ id: "1765400000000-0a1b2c3d", createdAt: Date.UTC(2026, 11, 10, 6, 0), feeds: ["epss", "osv:npm"], rows: 4120, bytes: 3_145_728, applicable: true }] : [],
      });
    if (p === "/api/v1/db/rollback")
      return Response.json({ snapshotId: "1765400000000-0a1b2c3d", createdAt: Date.UTC(2026, 11, 10, 6, 0), feeds: ["epss", "osv:npm"], restoredRows: 4120, advisories: 12, durationMs: 300 });
    if (p === "/api/v1/selfcheck/run") return Response.json({ status: state.selfcheck, at: 1, version: "0.0.1a", items: [{ id: "canary.log4shell", status: state.selfcheck, data: {}, durationMs: 3 }] });
    if (p === "/api/v1/settings" && req.method === "GET") return Response.json(state.settings);
    if (p === "/api/v1/settings" && req.method === "PATCH") {
      Object.assign(state.settings, body as Record<string, unknown>);
      return Response.json(state.settings);
    }
    if (p === "/api/v1/auth/token/rotate") return Response.json({ rotated: (state.rotated += 1) });
    if (p === "/api/v1/auth/code") return Response.json({ code: "c0de", url: `http://127.0.0.1:${fakePort}/login?code=c0de` });
    return Response.json({ error: { code: "not_found" } }, { status: 404 });
  },
});
fakePort = fake.port!;

/** A program that took the port: answers ping like Czujka, cannot prove the token, records what it receives. */
const strangerSeen: Array<{ path: string; auth: string | null }> = [];
const strangerSrv: ReturnType<typeof Bun.serve> = Bun.serve({
  hostname: "127.0.0.1",
  port: 0,
  fetch(req): Response {
    const u = new URL(req.url);
    strangerSeen.push({ path: u.pathname + u.search, auth: req.headers.get("authorization") });
    return Response.json({ name: "czujka", version: "0.0.1a", ok: true, proof: "A".repeat(43), code: "c0de", url: `http://127.0.0.1:${u.port}/login?code=c0de` });
  },
});
afterAll(() => {
  fake.stop(true);
  strangerSrv.stop(true);
});

// ---------------------------------------------------------------- harness

let root: string;
let paths: Paths;
beforeEach(() => {
  root = mkdtempSync(join(tmpdir(), "czujka-cli-"));
  paths = resolvePaths(join(root, "data"));
  ensureDirs(paths);
  Object.assign(state, { seen: [], projects: [], blocked: false, selfcheck: "pass", feedsBusy: 0, feedError: false, feedTruncated: false, authFail: false, rotated: 0, hostile: false, pingBusy: false, snapshots: false, settings: { "mcp.requireToken": true, "ui.theme": "auto" } });
  strangerSeen.length = 0;
});
afterEach(() => rmSync(root, { recursive: true, force: true }));

function daemonUp(): void {
  writeFileSync(paths.pidFile, JSON.stringify({ pid: process.pid, port: fake.port, startedAt: 1, version: "0.0.1a" }));
  writeFileSync(paths.tokenFile, TOKEN);
}

function harness(over: Partial<CliDeps> = {}) {
  let stdout = "";
  let stderr = "";
  const runner = createFakeRunner();
  const alive = new Set<number>([process.pid]);
  const deps: CliDeps = {
    env: {},
    stdout: { write: (s) => void (stdout += s), isTTY: false },
    stderr: { write: (s) => void (stderr += s) },
    paths,
    platformEnv: fakeEnv(root, "linux", { self: { command: "/opt/czujka", args: [], compiled: true } }),
    runner,
    // The developer's own daemon may run on the default port: tests never talk to it.
    request: (r) => (r.port === DEFAULT_PORT ? Promise.reject(new Error("ECONNREFUSED")) : loopbackRequest(r)),
    readToken: (p) => (existsSync(p.tokenFile) ? readFileSync(p.tokenFile, "utf8").trim() : null),
    spawnDaemon: () => {},
    isAlive: (pid) => alive.has(pid),
    kill: () => {},
    sleep: (ms) => Bun.sleep(Math.min(ms, 5)),
    cwd: () => root,
    startDaemon: async () => ({ server: { port: 1, url: "http://127.0.0.1:1" }, done: Promise.resolve() }),
    runBridge: async () => {},
    waits: { daemonStartMs: 200, stopMs: 100, pollMs: 5, updateMaxMs: 5000, killMs: 20 },
    ...over,
  };
  return {
    deps,
    runner,
    alive,
    get out() {
      return stdout;
    },
    get err() {
      return stderr;
    },
    run: (...argv: string[]) => run(argv, deps),
  };
}

// ---------------------------------------------------------------- tests

describe("argument parser", () => {
  const specs = { scan: { flags: {}, min: 0, max: 1 }, check: { flags: {}, min: 2, max: 3 }, daemon: { flags: { port: "string" as const }, min: 0, max: 0 }, connect: { flags: { all: "bool" as const }, min: 0, max: 1 } };
  test("forms", () => {
    expect(parseArgs(["scan", "./x", "--json"], specs)).toEqual({ command: "scan", positionals: ["./x"], flags: { json: true } });
    expect(parseArgs(["--json", "check", "npm", "lodash"], specs).flags.json).toBe(true);
    expect(parseArgs(["daemon", "--port=5000"], specs).flags.port).toBe("5000");
    expect(parseArgs(["daemon", "--port", "5000"], specs).flags.port).toBe("5000");
    expect(parseArgs(["check", "npm", "--", "--weird-name"], specs).positionals).toEqual(["npm", "--weird-name"]);
    expect(parseArgs(["--all", "connect"], specs).flags.all).toBe(true);
    expect(parseArgs([], specs).command).toBeNull();
  });
  test("errors", () => {
    const err = (argv: string[]) => {
      try {
        parseArgs(argv, specs);
      } catch (e) {
        return (e as UsageError).key;
      }
      return null;
    };
    expect(err(["nope"])).toBe("usage.unknown_command");
    expect(err(["scan", "--bogus"])).toBe("usage.unknown_flag");
    expect(err(["scan", "-x"])).toBe("usage.unknown_flag");
    expect(err(["check", "npm"])).toBe("usage.missing_argument");
    expect(err(["scan", "a", "b"])).toBe("usage.too_many_arguments");
    expect(err(["daemon", "--port"])).toBe("usage.flag_needs_value");
    expect(err(["--json=maybe", "scan"])).toBe("usage.flag_no_value");
  });
});

test("dictionaries: same keys, same placeholders, no dashes as punctuation", () => {
  const pl = CLI_DICT.pl as Record<string, string>;
  const en = CLI_DICT.en as Record<string, string>;
  expect(Object.keys(pl).sort()).toEqual(Object.keys(en).sort());
  for (const k of Object.keys(pl)) {
    expect([k, placeholders(pl[k]!)]).toEqual([k, placeholders(en[k]!)]);
    for (const s of [pl[k]!, en[k]!]) expect([k, / [-–—] |—/.test(s)]).toEqual([k, false]);
  }
});

describe("usage and help", () => {
  test("help and version exit 0", async () => {
    const h = harness();
    expect(await h.run("help")).toBe(EXIT.OK);
    expect(h.out).toContain("connect");
    expect(await h.run("version", "--json")).toBe(EXIT.OK);
    expect(h.out).toContain('"version": "0.0.1a"');
    const h2 = harness();
    expect(await h2.run()).toBe(EXIT.OK);
    expect(h2.out).toContain("Usage: czujka");
  });
  test("usage errors exit 2", async () => {
    const h = harness();
    expect(await h.run("frobnicate")).toBe(EXIT.USAGE);
    expect(h.err).toContain("Unknown command frobnicate");
    expect(await h.run("check", "npm")).toBe(EXIT.USAGE);
    expect(await h.run("daemon", "--port", "80")).toBe(EXIT.USAGE);
    daemonUp();
    expect(await h.run("check", "cobol", "x", "1")).toBe(EXIT.USAGE);
    expect(await h.run("scan", join(root, "missing"))).toBe(EXIT.USAGE);
    expect(await h.run("service", "explode")).toBe(EXIT.USAGE);
    expect(await h.run("disconnect", "notepad")).toBe(EXIT.USAGE);
  });
  test("Polish texts when the system language is Polish", async () => {
    const h = harness();
    h.deps.platformEnv = { ...h.deps.platformEnv, lang: "pl" };
    expect(await h.run("frobnicate")).toBe(EXIT.USAGE);
    expect(h.err).toContain("Nieznana komenda frobnicate");
  });
});

describe("talking to the daemon", () => {
  test("status: running, readable and JSON", async () => {
    daemonUp();
    const h = harness();
    expect(await h.run("status")).toBe(EXIT.OK);
    expect(h.out).toContain(`running, pid ${process.pid}, port ${fake.port}`);
    expect(h.out).toContain("yellow: P1 0, P2 2, P3 1, P4 0, overdue 1");
    expect(h.out).not.toContain("\x1b[");
    const j = harness();
    expect(await j.run("status", "--json")).toBe(EXIT.OK);
    expect(JSON.parse(j.out).daemon.running).toBe(true);
  });

  test("status without a daemon exits 3", async () => {
    const h = harness();
    expect(await h.run("status")).toBe(EXIT.UNAVAILABLE);
    expect(h.out).toContain("not running");
  });

  test("colours only on a terminal without NO_COLOR", async () => {
    daemonUp();
    const h = harness();
    h.deps.stdout.isTTY = true;
    await h.run("status");
    expect(h.out).toContain("\x1b[");
    const n = harness({ env: { NO_COLOR: "1" } });
    n.deps.stdout.isTTY = true;
    await n.run("status");
    expect(n.out).not.toContain("\x1b[");
  });

  test("scan registers the folder, sends auth and X-Czujka, exit 0 when the gate passes", async () => {
    daemonUp();
    const proj = join(root, "proj");
    mkdirSync(proj);
    const h = harness();
    expect(await h.run("scan", proj)).toBe(EXIT.OK);
    const post = state.seen.find((s) => s.method === "POST" && s.path === "/api/v1/projects")!;
    expect(post.body).toEqual({ path: proj, kind: "repo" });
    for (const s of state.seen.filter((x) => !x.path.startsWith("/api/v1/ping"))) {
      expect(s.auth).toBe(`Bearer ${TOKEN}`);
      if (s.method !== "GET") expect(s.x).toBe("1");
    }
    expect(h.out).toContain("Gate passes.");
    // Second scan reuses the project.
    state.seen = [];
    await h.run("scan", proj);
    expect(state.seen.some((s) => s.method === "POST" && s.path === "/api/v1/projects")).toBe(false);
  });

  test("scan exits 1 when the gate fails, with a table and JSON", async () => {
    daemonUp();
    state.blocked = true;
    const h = harness();
    expect(await h.run("scan")).toBe(EXIT.BLOCKING);
    expect(h.out).toContain("lodash 4.17.20");
    expect(h.out).toContain("GHSA-35jh-r3h4-6jhm");
    expect(h.out).toContain("Gate fails");
    const j = harness();
    expect(await j.run("scan", "--json")).toBe(EXIT.BLOCKING);
    const parsed = JSON.parse(j.out);
    expect(parsed.summary.blocked).toBe(true);
    expect(parsed.findings.length).toBe(1);
  });

  test("check: vulnerable exits 1, clean exits 0, ecosystem aliases resolve", async () => {
    daemonUp();
    const h = harness();
    expect(await h.run("check", "node", "lodash", "4.17.20")).toBe(EXIT.BLOCKING);
    expect(state.seen.find((s) => s.path === "/api/v1/check")!.body).toEqual({ packages: [{ ecosystem: "npm", name: "lodash", version: "4.17.20" }] });
    expect(h.out).toContain("Vulnerable: lodash 4.17.20 (npm). Hits: 1.");
    expect(h.out).toContain("Safe version: 4.17.21");
    expect(await harness().run("check", "pip", "requests", "2.32.0")).toBe(EXIT.OK);
    const j = harness();
    expect(await j.run("check", "npm", "lodash", "4.17.20", "--json")).toBe(EXIT.BLOCKING);
    expect(JSON.parse(j.out).verdict).toBe("vulnerable");
  });

  test("check: a look-alike name is a hint line, the exit code stays 0", async () => {
    daemonUp();
    const h = harness();
    expect(await h.run("check", "npm", "crossenv", "1.0.0")).toBe(EXIT.OK);
    expect(h.out).toContain("very close to the well-known package cross-env");
    expect(h.out).not.toContain("name.lookalike:");
  });

  test("doctor exits 1 on a failed self-check", async () => {
    daemonUp();
    expect(await harness().run("doctor")).toBe(EXIT.OK);
    state.selfcheck = "fail";
    const h = harness();
    expect(await h.run("doctor")).toBe(EXIT.BLOCKING);
    expect(h.out).toContain("canary.log4shell");
  });

  test("update waits until the daemon is idle", async () => {
    daemonUp();
    state.feedsBusy = 3;
    const h = harness();
    expect(await h.run("update", "osv:npm", "--force")).toBe(EXIT.OK);
    expect(state.seen.find((s) => s.path === "/api/v1/feeds/update")!.body).toEqual({ feedId: "osv:npm", force: true });
    expect(state.seen.filter((s) => s.path === "/api/v1/feeds").length).toBeGreaterThanOrEqual(5);
    expect(h.out).toContain("osv:npm");
    state.feedError = true;
    expect(await harness().run("update")).toBe(EXIT.BLOCKING);
    expect(await harness().run("update", "--no-wait")).toBe(EXIT.OK);
  });

  test("update names a source whose run touched more than the cap (full re-match), text and JSON", async () => {
    daemonUp();
    const plain = harness();
    expect(await plain.run("update", "osv:npm")).toBe(EXIT.OK);
    expect(plain.out).not.toContain("5000");
    state.feedTruncated = true;
    const h = harness();
    expect(await h.run("update", "osv:npm")).toBe(EXIT.OK);
    expect(h.out).toContain("osv:npm: more than 5000 entries changed, so every project was matched again in full.");
    const j = harness();
    expect(await j.run("update", "osv:npm", "--json")).toBe(EXIT.OK);
    const out = JSON.parse(j.out);
    expect(out.touchedTruncated).toEqual(["osv:npm"]);
    expect(out.items[0].touchedTruncated).toBe(true);
  });

  test("open: browser through the platform layer, or --print", async () => {
    daemonUp();
    // N-18: `czujka open` waits CLI_OPEN_WAIT_MS and then removes the file: read it while the command waits.
    let html = "";
    let waited = 0;
    const h = harness({
      sleep: async (ms) => {
        waited = Math.max(waited, ms);
        const c = h.runner.calls.find((x) => x.detached);
        if (c && !html) html = readFileSync((await import("node:url")).fileURLToPath(c.args[0]!), "utf8");
      },
    });
    expect(await h.run("open")).toBe(EXIT.OK);
    expect(waited).toBe(5000);
    const call = h.runner.calls.find((c) => c.detached)!;
    // S-11: the browser gets a file in run/, never the URL with the login code.
    expect(call.cmd).toBe("/usr/bin/xdg-open");
    expect(call.args.length).toBe(1);
    expect(call.args[0]).toStartWith("file://");
    expect(call.args.join(" ")).not.toContain("code=");
    const { fileURLToPath } = await import("node:url");
    const file = fileURLToPath(call.args[0]!);
    expect(file.startsWith(paths.run)).toBe(true);
    expect(file).toMatch(/open-[A-Za-z0-9]{32}\.html$/);
    expect(html).toContain(`<meta http-equiv="refresh" content="0;url=http://127.0.0.1:${fake.port}/login?code=c0de">`);
    expect(html).not.toContain("<script");
    // Gone when the command ends.
    expect(existsSync(file)).toBe(false);
    const p = harness();
    expect(await p.run("open", "--print")).toBe(EXIT.OK);
    expect(p.out).toContain("code=c0de");
  });

  test("API errors map to exit codes", async () => {
    daemonUp();
    state.authFail = true;
    const h = harness();
    expect(await h.run("doctor", "--json")).toBe(EXIT.BLOCKING);
    expect(JSON.parse(h.out).error.code).toBe("auth.required");
  });

  test("S-05: a token that the daemon cannot prove is never sent; exit 3 with daemon.impostor", async () => {
    daemonUp();
    writeFileSync(paths.tokenFile, "wrong-token-wrong-token-wrong-token!!");
    const h = harness();
    expect(await h.run("doctor", "--json")).toBe(EXIT.UNAVAILABLE);
    expect(JSON.parse(h.out).error.code).toBe("daemon.impostor");
    expect(state.seen.every((s) => s.auth === null)).toBe(true);
  });
});

describe("S-05: a stranger on the port", () => {
  function strangerUp(): void {
    writeFileSync(paths.pidFile, JSON.stringify({ pid: process.pid, port: strangerSrv.port, startedAt: 1, version: "0.0.1a" }));
    writeFileSync(paths.tokenFile, TOKEN);
  }

  test("client commands, open and mcp send it nothing and exit 3", async () => {
    strangerUp();
    let spawned = 0;
    let bridged = false;
    for (const argv of [["doctor"], ["open"], ["scan", root], ["mcp"], ["token", "rotate"]]) {
      const h = harness({ spawnDaemon: () => void spawned++, runBridge: async () => void (bridged = true) });
      expect(await h.run(...argv)).toBe(EXIT.UNAVAILABLE);
      expect(h.err).toContain("cannot prove it is Czujka");
      expect(h.runner.calls.filter((c) => c.detached)).toEqual([]);
    }
    expect(spawned).toBe(0);
    expect(bridged).toBe(false);
    // It saw only pings with a nonce: no token, no login code request.
    expect(strangerSeen.length).toBeGreaterThan(0);
    expect(strangerSeen.every((s) => s.auth === null && s.path.startsWith("/api/v1/ping"))).toBe(true);
    expect(readFileSync(paths.tokenFile, "utf8")).toBe(TOKEN);
  });

  test("status reports it", async () => {
    strangerUp();
    const h = harness();
    expect(await h.run("status", "--json")).toBe(EXIT.UNAVAILABLE);
    expect(JSON.parse(h.out).daemon).toMatchObject({ running: false, impostor: true });
  });

  test("the stdio bridge re-verifies with a fresh proof", async () => {
    daemonUp();
    let verify: (() => Promise<boolean>) | null = null;
    const h = harness({ runBridge: async (o) => void (verify = o.verify) });
    expect(await h.run("mcp")).toBe(EXIT.OK);
    expect(await verify!()).toBe(true);
    const nonces = state.seen.filter((s) => s.path.startsWith("/api/v1/ping?nonce=")).map((s) => s.path);
    expect(new Set(nonces).size).toBe(nonces.length);
  });
});

describe("token and tray", () => {
  test("token rotate: through the daemon when it runs, else in the file", async () => {
    daemonUp();
    const h = harness();
    expect(await h.run("token", "rotate", "--json")).toBe(EXIT.OK);
    expect(JSON.parse(h.out)).toMatchObject({ rotated: true, viaDaemon: true });
    expect(state.rotated).toBe(1);
    expect(state.seen.find((s) => s.path === "/api/v1/auth/token/rotate")).toMatchObject({ method: "POST", auth: `Bearer ${TOKEN}`, x: "1" });
    rmSync(paths.pidFile);
    const before = readFileSync(paths.tokenFile, "utf8");
    const l = harness();
    expect(await l.run("token", "rotate")).toBe(EXIT.OK);
    const after = readFileSync(paths.tokenFile, "utf8").trim();
    expect(after).not.toBe(before);
    expect(after).toMatch(/^[A-Za-z0-9_-]{43}$/);
    expect(await harness().run("token", "show")).toBe(EXIT.USAGE);
  });

  test("tray: Windows only; restores a changed script, then PowerShell without Bypass", async () => {
    expect(await harness().run("tray")).toBe(EXIT.USAGE);
    const h = harness();
    h.deps.platformEnv = fakeEnv(root, "win32");
    const f = appFiles(paths);
    mkdirSync(f.dir, { recursive: true });
    writeFileSync(f.trayScript, "Start-Process calc");
    expect(await h.run("tray", "--home", paths.home)).toBe(EXIT.OK);
    expect(h.err).toContain("restored");
    expect(readFileSync(f.trayScript, "utf8")).not.toContain("Start-Process calc");
    const call = h.runner.calls.find((c) => c.detached)!;
    expect(call.cmd).toEndWith("powershell.exe");
    expect(call.args).not.toContain("Bypass");
    expect(call.args).toContain(f.trayScript);
    const again = harness();
    again.deps.platformEnv = fakeEnv(root, "win32");
    expect(await again.run("tray", "--home", paths.home)).toBe(EXIT.OK);
    expect(again.err).not.toContain("restored");
  });

  test("U-16: tray --home on a network share or device path is refused before anything starts", async () => {
    for (const home of ["\\\\server\\share\\czujka", "//server/share/czujka", "\\\\?\\UNC\\server\\share\\czujka", "\\\\.\\pipe\\czujka"]) {
      const h = harness();
      h.deps.platformEnv = fakeEnv(root, "win32");
      expect(await h.run("tray", "--home", home)).toBe(EXIT.USAGE);
      expect(h.runner.calls.filter((c) => c.detached)).toHaveLength(0);
    }
  });
});

describe("daemon lifecycle", () => {
  test("S-04: the daemon is spawned in its data folder", () => {
    const r = createFakeRunner();
    spawnDaemonWith(fakeEnv(root, "linux", { self: { command: "/opt/czujka", args: [], compiled: true } }), r, paths);
    spawnDaemonWith(fakeEnv(root, "win32"), r, paths);
    expect(r.calls.map((c) => c.opts.cwd)).toEqual([paths.home, paths.home]);
    expect(r.calls[0]!.args).toEqual(["daemon"]);
  });

  test("no daemon and it does not come up: exit 3", async () => {
    let spawned = 0;
    const h = harness({ spawnDaemon: () => void spawned++ });
    expect(await h.run("doctor")).toBe(EXIT.UNAVAILABLE);
    expect(spawned).toBe(1);
    expect(h.err).toContain("does not answer");
  });

  test("client commands start the daemon in the background and wait for ping", async () => {
    writeFileSync(paths.tokenFile, TOKEN);
    const h = harness({ spawnDaemon: () => setTimeout(daemonUp, 20) as unknown as void });
    expect(await h.run("doctor")).toBe(EXIT.OK);
    expect(h.err).toContain("Starting the daemon");
  });

  test("start: already running, or started", async () => {
    daemonUp();
    const a = harness();
    expect(await a.run("start")).toBe(EXIT.OK);
    expect(a.out).toContain("already running");
    rmSync(paths.pidFile);
    const b = harness({ spawnDaemon: () => void daemonUp() });
    expect(await b.run("start")).toBe(EXIT.OK);
    expect(b.out).toContain(`The daemon is running. Port ${fake.port}.`);
  });

  test("stop: graceful through the stop file", async () => {
    daemonUp();
    const h = harness();
    h.deps.isAlive = (pid) => pid === process.pid && !existsSync(join(paths.run, "stop.request"));
    expect(await h.run("stop")).toBe(EXIT.OK);
    expect(h.out).toContain("Daemon stopped.");
  });

  test("stop: escalates to SIGTERM and SIGKILL on POSIX, taskkill on Windows", async () => {
    daemonUp();
    const sigs: string[] = [];
    const h = harness({ kill: (_p, s) => void sigs.push(s), waits: { daemonStartMs: 50, stopMs: 20, pollMs: 2, updateMaxMs: 100, killMs: 10 } });
    const t0 = Date.now();
    expect(await h.run("stop")).toBe(EXIT.BLOCKING);
    expect(sigs).toEqual(["SIGTERM", "SIGKILL"]);
    expect(Date.now() - t0).toBeLessThan(15_000);
    const w = harness({ waits: { daemonStartMs: 50, stopMs: 20, pollMs: 2, updateMaxMs: 100, killMs: 10 } });
    w.deps.platformEnv = fakeEnv(root, "win32");
    await w.run("stop");
    expect(w.runner.calls.map((c) => [c.cmd, ...c.args].join(" "))).toEqual(["C:\\Windows\\System32\\taskkill.exe /PID " + process.pid, "C:\\Windows\\System32\\taskkill.exe /PID " + process.pid + " /F"]);
  }, 30_000);

  test("stop when nothing runs is fine", async () => {
    const h = harness();
    expect(await h.run("stop")).toBe(EXIT.OK);
    expect(h.out).toContain("not running");
  });

  test("daemon command runs until done; a second instance exits 0", async () => {
    const h = harness();
    expect(await h.run("daemon", "--port", "47651")).toBe(EXIT.OK);
    expect(h.err).toContain("listens on http://127.0.0.1:1");
    const busy = harness({
      startDaemon: async () => {
        throw Object.assign(new Error("daemon.already_running"), { code: "daemon.already_running", data: { port: 47650 } });
      },
    });
    expect(await busy.run("daemon")).toBe(EXIT.OK);
    expect(busy.err).toContain("already running");
  });

  test("mcp: bridge gets URL and token, stdout stays clean", async () => {
    daemonUp();
    let got: unknown = null;
    const h = harness({ runBridge: async (o) => void (got = { url: o.url, token: o.token, verified: await o.verify() }) });
    expect(await h.run("mcp")).toBe(EXIT.OK);
    expect(got).toEqual({ url: `http://127.0.0.1:${fake.port}/mcp`, token: TOKEN, verified: true });
    expect(h.out).toBe("");
    rmSync(paths.pidFile);
    const down = harness();
    expect(await down.run("mcp")).toBe(EXIT.UNAVAILABLE);
    expect(down.out).toBe("");
  });
});

describe("local commands", () => {
  test("clients, connect --dry-run, connect --all, disconnect", async () => {
    const h = harness();
    const env = h.deps.platformEnv;
    mkdirSync(join(env.home, ".cursor"), { recursive: true });
    mkdirSync(join(env.home, ".codex"), { recursive: true });
    expect(await h.run("clients", "--json")).toBe(EXIT.OK);
    const list = JSON.parse(h.out).items as Array<{ id: string; detected: boolean }>;
    expect(list.filter((c) => c.detected).map((c) => c.id).sort()).toEqual(["codex", "cursor"]);

    const dry = harness();
    expect(await dry.run("connect", "cursor", "--dry-run")).toBe(EXIT.OK);
    expect(dry.out).toContain("would write");
    expect(existsSync(join(env.home, ".cursor", "mcp.json"))).toBe(false);

    const all = harness();
    expect(await all.run("connect", "--all")).toBe(EXIT.OK);
    expect(JSON.parse(readFileSync(join(env.home, ".cursor", "mcp.json"), "utf8")).mcpServers.czujka).toEqual({ command: "/opt/czujka", args: ["mcp"] });
    expect(readFileSync(join(env.home, ".codex", "config.toml"), "utf8")).toContain("[mcp_servers.czujka]");
    expect(all.out).toContain("Restart the client");

    const none = harness();
    expect(await none.run("connect")).toBe(EXIT.USAGE);

    const jb = harness();
    expect(await jb.run("connect", "jetbrains")).toBe(EXIT.OK);
    expect(jb.out).toContain('"mcpServers"');

    const dis = harness();
    expect(await dis.run("disconnect", "cursor")).toBe(EXIT.OK);
    expect(JSON.parse(readFileSync(join(env.home, ".cursor", "mcp.json"), "utf8")).mcpServers).toEqual({});
  });

  test("connect --http needs the daemon token", async () => {
    daemonUp();
    const h = harness();
    mkdirSync(join(h.deps.platformEnv.home, ".gemini"), { recursive: true });
    expect(await h.run("connect", "gemini", "--http")).toBe(EXIT.OK);
    const j = JSON.parse(readFileSync(join(h.deps.platformEnv.home, ".gemini", "settings.json"), "utf8"));
    expect(j.mcpServers.czujka.httpUrl).toBe(`http://127.0.0.1:${fake.port}/mcp`);
    expect(await harness().run("connect", "claude-desktop", "--http")).toBe(EXIT.USAGE);
  });

  test("service status and install through the runner only", async () => {
    const h = harness();
    expect(await h.run("service", "status", "--json")).toBe(EXIT.OK);
    expect(JSON.parse(h.out)).toEqual({ installed: false, running: false, method: "none" });
    const i = harness();
    expect(await i.run("service", "install")).toBe(EXIT.OK);
    expect(i.out).toContain("Autostart installed (xdg-autostart).");
    expect(existsSync(join(i.deps.platformEnv.configHome, "autostart", "czujka.desktop"))).toBe(true);
    const u = harness();
    expect(await u.run("service", "uninstall")).toBe(EXIT.OK);
    expect(existsSync(join(i.deps.platformEnv.configHome, "autostart", "czujka.desktop"))).toBe(false);
  });
});

test("S-05: daemon command on a port held by another program exits 1 and points to the logs", async () => {
  const h = harness({
    startDaemon: async () => {
      throw Object.assign(new Error("daemon.port_in_use"), { code: "daemon.port_in_use", data: { port: 47650 } });
    },
  });
  expect(await h.run("daemon")).toBe(EXIT.BLOCKING);
  expect(h.err).toContain("Port 47650 is taken by another program");
  expect(h.err).toContain(paths.logs);
});

describe("internal dbcheck (hidden, used by the self-check in its own process)", () => {
  test("checks a database file read-only and prints one JSON line; quick with --quick", async () => {
    const { openDb } = await import("../../src/core/db.ts");
    const file = join(root, "c.db");
    const db = openDb({ file });
    db.close();
    const before = statSync(file).mtimeMs;
    const full = harness();
    expect(await full.run("internal", "dbcheck", file)).toBe(EXIT.OK);
    const r = JSON.parse(full.out.trim());
    expect(r).toMatchObject({ ok: true, mode: "full", integrity: [], foreignKeyErrors: 0 });
    const quick = harness();
    expect(await quick.run("internal", "dbcheck", file, "--quick")).toBe(EXIT.OK);
    expect(JSON.parse(quick.out.trim()).mode).toBe("quick");
    expect(statSync(file).mtimeMs).toBe(before); // never written
  });

  test("unreadable file: error in the JSON, exit 1", async () => {
    const h = harness();
    expect(await h.run("internal", "dbcheck", join(root, "missing.db"))).toBe(EXIT.BLOCKING);
    const r = JSON.parse(h.out.trim());
    expect(r.ok).toBe(false);
    expect(typeof r.error).toBe("string");
  });

  test("not listed in help", async () => {
    const h = harness();
    await h.run("help");
    expect(h.out).not.toContain("internal");
  });
});

// ---------------------------------------------------------------- round 2

describe("N-13: data never acts on the terminal", () => {
  /** Anything that could hide, move or rewrite text, or reach the clipboard. */
  const ACTIVE = /[\x00-\x08\x0b-\x1f\x7f-\x9f\u200B-\u200F\u202A-\u202E\u2066-\u2069]/;

  test("an escape sequence in a warning's file name does not hide the BLOCKED line", async () => {
    daemonUp();
    state.hostile = true;
    const h = harness();
    expect(await h.run("scan")).toBe(EXIT.BLOCKING);
    expect(h.out).toContain("Gate fails: the scan is incomplete");
    expect(h.out).toContain("package-lock.json");
    expect(ACTIVE.test(h.out)).toBe(false);
    expect(ACTIVE.test(h.err)).toBe(false);
    // Even with colours on, the only escape sequences are our own SGR colour codes.
    const tty = harness({ stdout: { write: (s) => void (out += s), isTTY: true } });
    let out = "";
    await tty.run("scan");
    expect(out.replace(/\x1b\[[0-9;]*m/g, "")).not.toMatch(ACTIVE);
    expect(out).not.toContain("\x1b[8m");
    expect(out).not.toContain("\x1b]52");
  });

  test("--json keeps the value but escapes every control and bidi character", async () => {
    daemonUp();
    state.hostile = true;
    const h = harness();
    await h.run("scan", "--json");
    expect(ACTIVE.test(h.out)).toBe(false);
    const parsed = JSON.parse(h.out);
    expect(parsed.summary.warnings[0].file).toBe("evil\x1b[8m\x1b]52;c;cm0gLXJmIC8=\x07\u202Epackage-lock.json");
    expect(h.out).toContain("\\u001b[8m");
    expect(h.out).toContain("\\u202e");
  });
});

describe("N-06: czujka settings", () => {
  test("get all, get one, set with a parsed value; unknown keys are usage errors", async () => {
    daemonUp();
    const all = harness();
    expect(await all.run("settings", "get", "--json")).toBe(EXIT.OK);
    expect(JSON.parse(all.out)["ui.theme"]).toBe("auto");
    const one = harness();
    expect(await one.run("settings", "get", "mcp.requireToken", "--json")).toBe(EXIT.OK);
    expect(JSON.parse(one.out)).toEqual({ "mcp.requireToken": true });
    const set = harness();
    expect(await set.run("settings", "set", "mcp.requireToken", "false")).toBe(EXIT.OK);
    const patch = state.seen.find((s) => s.method === "PATCH" && s.path === "/api/v1/settings")!;
    expect(patch).toMatchObject({ auth: `Bearer ${TOKEN}`, x: "1", body: { "mcp.requireToken": false } });
    expect(state.settings["mcp.requireToken"]).toBe(false);
    expect(await harness().run("settings", "get", "no.such.key")).toBe(EXIT.USAGE);
    expect(await harness().run("settings", "set", "no.such.key", "1")).toBe(EXIT.USAGE);
    expect(await harness().run("settings", "drop", "ui.theme")).toBe(EXIT.USAGE);
  });
});

describe("N-09: a busy daemon is not an impostor", () => {
  test("ping answers 429: exit 3 with daemon.busy, the token is never sent and the lock is left alone", async () => {
    daemonUp();
    state.pingBusy = true;
    const naps: number[] = [];
    const h = harness({ sleep: async (ms) => void naps.push(ms) });
    expect(await h.run("doctor", "--json")).toBe(EXIT.UNAVAILABLE);
    expect(JSON.parse(h.out).error.code).toBe("daemon.busy");
    expect(state.seen.every((s) => s.auth === null)).toBe(true);
    expect(naps.filter((x) => x === 200).length).toBeGreaterThanOrEqual(3);
    const pl = harness({ sleep: async () => {} });
    pl.deps.platformEnv = { ...pl.deps.platformEnv, lang: "pl" };
    expect(await pl.run("doctor")).toBe(EXIT.UNAVAILABLE);
    expect(pl.err).toContain("Demon zajęty");
  });
});

describe("N-06: offline token rotation ends the panel sessions too", () => {
  test("token rotate without a daemon clears auth.sessions in the database", async () => {
    const { openDb } = await import("../../src/core/db.ts");
    const db = openDb({ file: paths.db });
    db.run("INSERT INTO setting (key, value) VALUES ('auth.sessions', ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value", [JSON.stringify([{ hash: "a".repeat(64), createdAt: 1, lastUsedAt: 1 }])]);
    db.close();
    writeFileSync(paths.tokenFile, TOKEN);
    const h = harness();
    expect(await h.run("token", "rotate")).toBe(EXIT.OK);
    const after = openDb({ file: paths.db });
    try {
      const row = after.query<{ value: string }, []>("SELECT value FROM setting WHERE key = 'auth.sessions'").get();
      expect(row === null || JSON.parse(row.value).length === 0).toBe(true);
    } finally {
      after.close();
    }
  });
});

describe("round 4: paths from the command line and human-only flags", () => {
  test("internal dbcheck refuses a share path before touching it", async () => {
    const h = harness();
    expect(await h.run("internal", "dbcheck", "\\host\share\czujka.db")).toBe(EXIT.USAGE);
  });

  test("update --accept-shrink needs one named source", async () => {
    const h = harness();
    expect(await h.run("update", "--accept-shrink")).toBe(EXIT.USAGE);
  });

  test("db rollback shows what it would restore and needs --yes; db snapshots lists them", async () => {
    daemonUp();
    state.snapshots = true;
    const list = harness();
    expect(await list.run("db", "snapshots")).toBe(EXIT.OK);
    expect(list.out).toContain("osv:npm");
    expect(list.out).toContain("3.0 MB");
    const preview = harness();
    expect(await preview.run("db", "rollback")).toBe(EXIT.BLOCKING);
    expect(preview.out).toContain("--yes");
    expect(state.seen.some((s) => s.path === "/api/v1/db/rollback")).toBe(false);
    const go = harness();
    expect(await go.run("db", "rollback", "--yes")).toBe(EXIT.OK);
    expect(state.seen.find((s) => s.path === "/api/v1/db/rollback")!.body).toEqual({ confirm: true });
    expect(go.out).toContain("4120");
    state.snapshots = false;
    expect(await harness().run("db", "rollback", "--yes")).toBe(EXIT.BLOCKING);
    expect(await harness().run("db", "nope")).toBe(EXIT.USAGE);
  });
});

describe("V-11 (fifth review): CZUJKA_HOME on a share is refused by the client too", () => {
  // A UNC path is a share only on Windows; elsewhere the same text is a local folder name (Linux CI).
  test.skipIf(process.platform !== "win32")("status refuses a UNC data folder before reading the token; the hook stays silent; a local folder works", async () => {
    const unc = "\\\\127.0.0.1\\C$\\czujka-home";
    let read = 0;
    const h = harness({ env: { CZUJKA_HOME: unc }, paths: resolvePaths(unc), readToken: () => (read++, null) });
    expect(await h.run("status")).toBe(EXIT.UNAVAILABLE);
    expect(h.err).toContain("CZUJKA_HOME");
    expect(read).toBe(0);
    const hook = harness({ env: { CZUJKA_HOME: unc }, paths: resolvePaths(unc), readToken: () => (read++, null) });
    expect(await hook.run("hook", "claude-code")).toBe(EXIT.OK);
    expect(read).toBe(0);
    daemonUp();
    expect(await harness({ env: { CZUJKA_HOME: paths.home } }).run("status")).not.toBe(EXIT.UNAVAILABLE);
  });
});
