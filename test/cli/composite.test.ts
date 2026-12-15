// T-01, U-01: czujka scan answers the same composite gate as MCP scan_project and REST for a repository that holds a
// blocked registered project. The CLI talks to a real HTTP server over a real engine and the real scanner.

import { afterEach, beforeEach, describe, expect, test } from "bun:test";
import { existsSync, readFileSync, writeFileSync } from "node:fs";
import { EXIT, run, type CliDeps } from "../../src/cli/main.ts";
import { DEFAULT_PORT, VERSION } from "../../src/core/config.ts";
import type { HttpServer } from "../../src/core/contracts.ts";
import { ensureDirs } from "../../src/core/paths.ts";
import { createHttpServer } from "../../src/http/index.ts";
import { createMcp } from "../../src/mcp/index.ts";
import { fakeEnv } from "../../src/platform/env.ts";
import { loopbackRequest } from "../../src/platform/loopback.ts";
import { createFakeRunner } from "../../src/platform/runner.ts";
import { addAdvisory, range } from "../engine/helpers.ts";
import { realMcp, type RealMcp, withDirs, writeLock } from "../security/real-mcp.ts";

let m: RealMcp;
let srv: HttpServer;

beforeEach(() => {
  m = realMcp({ scanner: "real" });
  withDirs(m);
  addAdvisory(m.modules.core.db, { id: "GHSA-crit-crit-crit", name: "express", ranges: range("0", "4.20.0"), severity: "critical", cvss: 9.8, summary: "Critical bug in express" });
  ensureDirs(m.modules.core.paths);
  srv = createHttpServer(m.modules, createMcp(m.modules), { port: 0, prepareCacheDir: async (dir) => ({ ok: true, real: dir, actions: [] }) });
  writeFileSync(m.modules.core.paths.pidFile, JSON.stringify({ pid: process.pid, port: srv.port, startedAt: 1, version: VERSION }));
});
afterEach(async () => {
  await srv.stop();
  m.cleanup();
});

function cli(cwd: string, lang: "pl" | "en" = "en") {
  let stdout = "";
  let stderr = "";
  const paths = m.modules.core.paths;
  const deps: CliDeps = {
    env: {},
    stdout: { write: (s) => void (stdout += s), isTTY: false },
    stderr: { write: (s) => void (stderr += s) },
    paths,
    platformEnv: fakeEnv(m.root, process.platform === "win32" ? "win32" : "linux", { self: { command: "/opt/czujka", args: [], compiled: true }, lang }),
    runner: createFakeRunner(),
    request: (r) => (r.port === DEFAULT_PORT && r.port !== srv.port ? Promise.reject(new Error("ECONNREFUSED")) : loopbackRequest(r)),
    readToken: (p) => (existsSync(p.tokenFile) ? readFileSync(p.tokenFile, "utf8").trim() : null),
    spawnDaemon: () => {},
    isAlive: (pid) => pid === process.pid,
    kill: () => {},
    sleep: (ms) => Bun.sleep(Math.min(ms, 5)),
    cwd: () => cwd,
    startDaemon: async () => ({ server: { port: 1, url: "http://127.0.0.1:1" }, done: Promise.resolve() }),
    runBridge: async () => {},
    waits: { daemonStartMs: 200, stopMs: 100, pollMs: 5, updateMaxMs: 5000, killMs: 20 },
  };
  return {
    run: (...argv: string[]) => run(argv, deps),
    get out() {
      return stdout;
    },
    get err() {
      return stderr;
    },
  };
}

async function nestedRepo(): Promise<{ outer: string; svc: string }> {
  const outer = m.dir("outer");
  writeLock(outer, { lodash: "4.17.21" });
  const svc = m.dir("outer", "svc");
  writeLock(svc, { express: "4.0.0" });
  m.modules.engine.registerProject({ path: outer, kind: "repo" }, "panel");
  m.modules.engine.registerProject({ path: svc, kind: "repo", exposure: "internet" }, "panel");
  return { outer, svc };
}

describe("czujka scan: the composite gate", () => {
  test("--json: the same blocked and blockReasons as MCP scan_project (project.nested), exit 1", async () => {
    const r = await nestedRepo();
    const c = cli(r.outer);
    expect(await c.run("scan", r.outer, "--json")).toBe(EXIT.BLOCKING);
    const out = JSON.parse(c.out);
    expect(out.summary.blocked).toBe(true);
    expect(out.summary.ownBlocked).toBe(false);
    expect(out.summary.blockReasons).toContain("project.nested");
    const viaMcp = (await m.call("scan_project", { path: r.outer })).structuredContent;
    expect(viaMcp.blocked).toBe(out.summary.blocked);
    expect(viaMcp.blockReasons).toEqual(out.summary.blockReasons);
  });

  test("text: names the nested project and why the gate is closed (English and Polish)", async () => {
    const r = await nestedRepo();
    const en = cli(r.outer, "en");
    expect(await en.run("scan", r.outer)).toBe(EXIT.BLOCKING);
    expect(en.out).toContain("This project's own findings do not block");
    expect(en.out).toContain("a registered project inside this project's folder fails its gate");
    expect(en.out).toContain("Project inside: svc");
    const pl = cli(r.outer, "pl");
    expect(await pl.run("scan", r.outer)).toBe(EXIT.BLOCKING);
    expect(pl.out).toContain("Projekt w środku: svc");
  });

  test("a clean repository with a clean nested project passes in all three", async () => {
    const outer = m.dir("calm");
    writeLock(outer, { lodash: "4.17.21" });
    const inner = m.dir("calm", "lib");
    writeLock(inner, { lodash: "4.17.21" });
    m.modules.engine.registerProject({ path: inner, kind: "repo" }, "panel");
    const c = cli(outer);
    expect(await c.run("scan", outer, "--json")).toBe(EXIT.OK);
    const out = JSON.parse(c.out);
    expect(out.summary.blocked).toBe(false);
    expect(out.summary.related).toEqual([expect.objectContaining({ relation: "inside", blocked: false, stale: false })]);
    expect((await m.call("scan_project", { path: outer })).structuredContent.blocked).toBe(false);
  });
});
