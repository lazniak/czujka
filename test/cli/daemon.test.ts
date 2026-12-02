import { afterEach, beforeEach, expect, test } from "bun:test";
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import type { HttpServer, Modules } from "../../src/core/contracts.ts";
import { resolvePaths } from "../../src/core/paths.ts";
import { startDaemon, type Factories } from "../../src/daemon.ts";
import { pingProof } from "../../src/http/auth.ts";
import { CzujkaError } from "../../src/core/types.ts";
import { fakeEnv } from "../../src/platform/env.ts";
import { createFakeRunner } from "../../src/platform/runner.ts";

const TOKEN = "t".repeat(43);
let root: string;
beforeEach(() => {
  root = mkdtempSync(join(tmpdir(), "czujka-daemon-"));
});
afterEach(() => rmSync(root, { recursive: true, force: true }));

function factories(log: string[], over: Partial<Factories> = {}): Partial<Factories> {
  return {
    createFeeds: () =>
      ({
        startScheduler: () => log.push("feeds.start"),
        stopScheduler: () => log.push("feeds.stop"),
        isBusy: () => false,
        updateAll: async () => (log.push("feeds.updateAll"), []),
        list: () => [],
        outbound: { allowedHosts: () => [] },
      }) as unknown as Modules["feeds"],
    createScanner: () => ({}) as Modules["scanner"],
    createEngine: (_core, deps) => {
      expect(deps.platform).toBeDefined();
      return { start: () => log.push("engine.start"), stop: () => log.push("engine.stop") } as unknown as Modules["engine"];
    },
    createUi: () => ({ asset: () => null }),
    createMcp: () => ({ handle: async () => null, describe: () => ({}) as never }),
    createHttpServer: (_m, _mcp, opts) => {
      expect(opts.host).toBe("127.0.0.1");
      // Answers the S-05 proof like the real server.
      const s = Bun.serve({
        hostname: "127.0.0.1",
        port: 0,
        fetch: (req): Response => {
          const nonce = new URL(req.url).searchParams.get("nonce");
          return Response.json({ name: "czujka", version: "0.0.1a", ok: true, ...(nonce ? { proof: pingProof(TOKEN, nonce, s.port!) } : {}) });
        },
      });
      return { port: s.port!, url: `http://127.0.0.1:${s.port}`, stop: async () => void (s.stop(true), log.push("http.stop")), issueLoginCode: () => "x" } satisfies HttpServer;
    },
    ensureToken: (p) => {
      writeFileSync(p.tokenFile, TOKEN);
      return TOKEN;
    },
    ...over,
  };
}

const base = (log: string[], over: Partial<Factories> = {}) => ({
  home: join(root, "home"),
  port: 0,
  handleSignals: false,
  initialUpdate: false,
  logToStderr: false,
  stopPollMs: 20,
  factories: factories(log, over),
  platform: { env: fakeEnv(root, "linux"), runner: createFakeRunner() },
  selfcheck: { firstDelayMs: 60_000 },
});

test("starts, writes daemon.json, refuses a second instance, stops cleanly", async () => {
  const log: string[] = [];
  const d = await startDaemon(base(log));
  const paths = resolvePaths(join(root, "home"));
  const info = JSON.parse(readFileSync(paths.pidFile, "utf8"));
  expect(info.pid).toBe(process.pid);
  expect(info.port).toBe(d.server.port);
  expect(info.version).toBe("0.0.1a");
  expect(existsSync(join(paths.run, "daemon.lock"))).toBe(true);
  expect(log).toEqual(["feeds.start", "engine.start"]);
  expect(d.modules.selfcheck).toBeDefined();
  expect(d.modules.platform).toBeDefined();

  await expect(startDaemon(base([]))).rejects.toMatchObject({ code: "daemon.already_running" });

  await d.stop();
  await d.done;
  expect(log).toEqual(["feeds.start", "engine.start", "engine.stop", "feeds.stop", "http.stop"]);
  expect(existsSync(paths.pidFile)).toBe(false);
  expect(existsSync(join(paths.run, "daemon.lock"))).toBe(false);
  const ev = (await import("bun:sqlite")).Database;
  const db = new ev(paths.db, { readonly: true });
  expect(db.query("SELECT code FROM event WHERE kind = 'admin' ORDER BY id").all()).toEqual([{ code: "daemon.started" }, { code: "daemon.stopped" }]);
  db.close();
});

test("the stop file shuts the daemon down", async () => {
  const log: string[] = [];
  const d = await startDaemon(base(log));
  writeFileSync(join(resolvePaths(join(root, "home")).run, "stop.request"), "1");
  await d.done;
  expect(log).toContain("http.stop");
  expect(existsSync(join(resolvePaths(join(root, "home")).run, "stop.request"))).toBe(false);
});

test("a stale lock from a dead process is taken over", async () => {
  const paths = resolvePaths(join(root, "home"));
  const { mkdirSync } = await import("node:fs");
  mkdirSync(paths.run, { recursive: true });
  writeFileSync(join(paths.run, "daemon.lock"), "999999");
  writeFileSync(paths.pidFile, JSON.stringify({ pid: 999999, port: 1, startedAt: 1, version: "0.0.1" }));
  const d = await startDaemon(base([]));
  expect(JSON.parse(readFileSync(paths.pidFile, "utf8")).pid).toBe(process.pid);
  await d.stop();
});

test("a server that is not on 127.0.0.1 is refused and everything is cleaned up", async () => {
  const log: string[] = [];
  const bad = base(log, {
    createHttpServer: () => ({ port: 1, url: "http://0.0.0.0:1", stop: async () => void log.push("http.stop"), issueLoginCode: () => "" }),
  });
  await expect(startDaemon(bad)).rejects.toMatchObject({ code: "daemon.bind_refused" });
  const paths = resolvePaths(join(root, "home"));
  expect(existsSync(paths.pidFile)).toBe(false);
  expect(existsSync(join(paths.run, "daemon.lock"))).toBe(false);
  expect(log).toContain("http.stop");
});

test("first data update runs in the background after start", async () => {
  const log: string[] = [];
  const opts = { ...base(log), initialUpdate: true };
  const d = await startDaemon(opts);
  await Bun.sleep(3300);
  expect(log).toContain("feeds.updateAll");
  await d.stop();
}, 10_000);

/** Something else on a port: answers ping, cannot prove the token. */
function stranger() {
  return Bun.serve({ hostname: "127.0.0.1", port: 0, fetch: () => Response.json({ name: "czujka", version: "9.9.9", ok: true, proof: "x".repeat(43) }) });
}

test("S-04: the working directory is the data folder while running, and comes back after stop", async () => {
  const before = process.cwd();
  const d = await startDaemon(base([]));
  expect(process.cwd()).toBe(join(root, "home"));
  await d.stop();
  expect(process.cwd()).toBe(before);
});

test("S-05: a live pid in the lock with a stranger on the port is not 'already running'", async () => {
  const paths = resolvePaths(join(root, "home"));
  const { mkdirSync } = await import("node:fs");
  mkdirSync(paths.run, { recursive: true });
  const s = stranger();
  try {
    // process.ppid is alive and not us: only the proof decides.
    writeFileSync(join(paths.run, "daemon.lock"), JSON.stringify({ pid: process.ppid, startedAt: 1 }));
    writeFileSync(paths.pidFile, JSON.stringify({ pid: process.ppid, port: s.port, startedAt: 1, version: "0.0.1a" }));
    writeFileSync(paths.tokenFile, TOKEN);
    const d = await startDaemon(base([]));
    const lock = JSON.parse(readFileSync(join(paths.run, "daemon.lock"), "utf8"));
    expect(lock.pid).toBe(process.pid);
    expect(typeof lock.startedAt).toBe("number");
    await d.stop();
  } finally {
    s.stop(true);
  }
}, 15_000);

test("S-05: a foreign program on our port stops the start with daemon.port_in_use and a security event", async () => {
  const s = stranger();
  try {
    const opts = base([], {
      createHttpServer: () => {
        throw new CzujkaError("daemon.port_in_use", 409, { port: s.port });
      },
    });
    await expect(startDaemon({ ...opts, port: s.port })).rejects.toMatchObject({ code: "daemon.port_in_use" });
    const paths = resolvePaths(join(root, "home"));
    expect(existsSync(join(paths.run, "daemon.lock"))).toBe(false);
    const { Database } = await import("bun:sqlite");
    const db = new Database(paths.db, { readonly: true });
    expect(db.query("SELECT code FROM event WHERE kind = 'security'").all()).toEqual([{ code: "daemon.port_in_use" }]);
    db.close();
  } finally {
    s.stop(true);
  }
});

test("S-12: a data folder others can still write to stops the start", async () => {
  const user = "S-1-5-21-1-2-3-1001";
  const runner = createFakeRunner((c) => {
    if (c.cmd.endsWith("whoami.exe")) return { stdout: `"pc\\user","${user}"` };
    if (c.cmd.endsWith("powershell.exe")) return { stdout: `A|${join(root, "home")}|S-1-1-0|Allow|1245631` };
    if (c.args.includes("/remove:g")) return { code: 5, stderr: "Access is denied." };
    return {};
  });
  const opts = { ...base([]), platform: { env: fakeEnv(root, "win32"), runner } };
  await expect(startDaemon(opts)).rejects.toMatchObject({ code: "daemon.home_insecure" });
  expect(existsSync(join(resolvePaths(join(root, "home")).run, "daemon.lock"))).toBe(false);
});
