// Wires the modules into one running daemon: core, feeds, scanner, platform, engine, self-check, panel, MCP, HTTP.
// One instance per data folder (lock file + live pid + verified ping), run/daemon.json for the CLI, graceful stop
// on SIGINT/SIGTERM and on run/stop.request (written by `czujka stop`, works the same on every OS).
//
// S-05: "already running" needs both a live pid in run/daemon.lock and a daemon on the port that proves it holds
// our token (verifyDaemon). Anything else on the port is a stranger: daemon.port_in_use, logged, exit 1.
// S-12: the data folder is tightened (hardenHome) before anything is read from it; S-04: the working directory is
// the data folder, so nothing is ever resolved against the folder the daemon was started from.

import { closeSync, existsSync, openSync, unlinkSync, writeSync } from "node:fs";
import { dirname, isAbsolute, join, relative, resolve } from "node:path";
import { Bus } from "./core/bus.ts";
import { BIND_HOST, DEFAULT_PORT, DEFAULT_SETTINGS, VERSION, type Settings } from "./core/config.ts";
import type { Core, EngineModule, FeedsModule, HttpServer, McpModule, Modules, PlatformModule, ScannerModule, UiModule } from "./core/contracts.ts";
import { getSetting, logEvent, openDb } from "./core/db.ts";
import { createLogger, type Logger } from "./core/log.ts";
import { defaultHome, ensureDirs, resolvePaths, type Paths } from "./core/paths.ts";
import { CzujkaError } from "./core/types.ts";
import { clearStopRequest, daemonRunning, isAlive, lockFile, lockOwnerAlive, readDaemonInfo, readLock, removeDaemonInfo, stopRequestFile, verifyDaemon, writeDaemonInfo } from "./platform/daemon-info.ts";
import { defaultEnv } from "./platform/env.ts";
import { readTokenFile } from "./platform/fsutil.ts";
import { cacheMarkerFile, hardenHome, prepareCacheDir, verifyCacheDir, type CacheDirCheck } from "./platform/harden.ts";
import { driveTypeSupport, resolveLocalPath } from "./core/localpath.ts";
import { createPlatform, type Platform, type PlatformOptions } from "./platform/index.ts";
import { OPEN_FILE_TTL_MS, sweepOpenFiles } from "./platform/open.ts";
import { createRunner } from "./platform/runner.ts";
import { createSelfCheck, type SelfCheckOptions } from "./selfcheck/index.ts";

export interface Factories {
  createFeeds(core: Core, opts?: { verifyCache?: (dir: string) => Promise<{ ok: boolean; insecure: string[] }> }): FeedsModule;
  createScanner(core: Core): ScannerModule;
  createEngine(core: Core, deps: { feeds: FeedsModule; scanner: ScannerModule; platform: PlatformModule }): EngineModule;
  createUi(): UiModule;
  createMcp(modules: Modules): McpModule;
  createHttpServer(modules: Modules, mcp: McpModule, opts: { port?: number; host?: string; prepareCacheDir?: (dir: string) => Promise<CacheDirCheck> }): HttpServer | Promise<HttpServer>;
  ensureToken(paths: Paths): string;
}

export interface DaemonOptions {
  port?: number;
  home?: string;
  /** SIGINT/SIGTERM handlers (default true). Tests turn them off. */
  handleSignals?: boolean;
  /** Replace module factories (tests). Missing ones are loaded from their modules. */
  factories?: Partial<Factories>;
  platform?: PlatformOptions;
  selfcheck?: Omit<SelfCheckOptions, "server" | "token">;
  /** First feed update right after start (default true, respects feeds.autoUpdate). */
  initialUpdate?: boolean;
  /** Write log lines to stderr too (default: only when stderr is a terminal). */
  logToStderr?: boolean;
  /** Poll interval for run/stop.request. */
  stopPollMs?: number;
}

export interface RunningDaemon {
  modules: Modules;
  server: HttpServer;
  stop(): Promise<void>;
  /** Resolves after stop() finished (from any cause). */
  done: Promise<void>;
}

async function loadFactories(over: Partial<Factories>): Promise<Factories> {
  return {
    createFeeds: over.createFeeds ?? (await import("./feeds/index.ts")).createFeeds,
    createScanner: over.createScanner ?? (await import("./scan/index.ts")).createScanner,
    createEngine: over.createEngine ?? (await import("./engine/index.ts")).createEngine,
    createUi: over.createUi ?? (await import("./ui/index.ts")).createUi,
    createMcp: over.createMcp ?? (await import("./mcp/index.ts")).createMcp,
    createHttpServer: over.createHttpServer ?? (await import("./http/index.ts")).createHttpServer,
    ensureToken: over.ensureToken ?? (await import("./http/auth.ts")).ensureToken,
  };
}

/** True when a daemon on port proves it holds this data folder's token. */
async function ourDaemonOn(paths: Paths, port: number): Promise<boolean> {
  const token = readTokenFile(paths.tokenFile);
  return !!token && (await verifyDaemon(port, token).catch(() => false));
}

/**
 * Exclusive lock file run/daemon.lock with {pid, startedAt}, created with "wx". An existing lock means "already
 * running" only when its pid is alive AND a daemon on the port proves it holds our token; otherwise it is stale
 * (dead pid, pid reused by another program, or a stranger on the port) and is taken over.
 */
async function acquireLock(paths: Paths, port: number): Promise<() => void> {
  const f = lockFile(paths);
  const mine = { pid: process.pid, startedAt: Date.now() };
  for (let attempt = 0; attempt < 3; attempt++) {
    try {
      const fd = openSync(f, "wx", 0o600);
      writeSync(fd, JSON.stringify(mine));
      closeSync(fd);
      return () => {
        try {
          const l = readLock(paths);
          if (l && l.pid === mine.pid && l.startedAt === mine.startedAt) unlinkSync(f);
        } catch {
          // already gone
        }
      };
    } catch (e) {
      if ((e as NodeJS.ErrnoException).code !== "EEXIST") throw e;
      const lock = readLock(paths);
      const owner = lock?.pid ?? 0;
      if (lock && owner && owner !== process.pid && isAlive(owner)) {
        // Maybe it is still starting: give it a few seconds to answer with a valid proof.
        const at = readDaemonInfo(paths)?.port ?? port;
        for (let i = 0; i < 10; i++) {
          if (await ourDaemonOn(paths, at)) throw new CzujkaError("daemon.already_running", 409, { pid: owner, port: at });
          await Bun.sleep(500);
        }
        // N-09: no proof yet, but the owner is a live Czujka (busy, flooded or still opening the database): its
        // lock is never taken over. A stale lock is one whose pid is dead, from before a restart, or another program.
        if (lockOwnerAlive(lock)) throw new CzujkaError("daemon.busy", 409, { pid: owner, port: at });
      }
      try {
        unlinkSync(f);
      } catch {
        // raced with another starter; loop again
      }
    }
  }
  throw new CzujkaError("daemon.lock_failed", 500);
}

/**
 * U-16: the data folder (CZUJKA_HOME, --home) passes the same gate as any path from outside: no share, device,
 * mapped or unknown drive, or link to one, checked on the nearest folder that exists before anything is created.
 */
function assertLocalHome(home: string): void {
  let cur = resolve(home);
  for (let i = 0; i < 64; i++) {
    try {
      resolveLocalPath(cur);
      return;
    } catch (e) {
      const code = e instanceof CzujkaError ? e.code : "";
      if (code !== "path.not_found") throw new CzujkaError("daemon.home_not_local", 500, { reason: (e as CzujkaError).data?.reason ?? code });
      const up = dirname(cur);
      if (up === cur) return;
      cur = up;
    }
  }
}

export async function startDaemon(opts: DaemonOptions = {}): Promise<RunningDaemon> {
  const home = opts.home ?? defaultHome();
  assertLocalHome(home);
  // T-07: the cache folder stays the default inside the data folder until startIn has checked any other one, so
  // nothing outside the data folder is created or touched before that.
  let paths = resolvePaths(home, join(home, "cache"));
  ensureDirs(paths);
  // S-04: relative paths (and programs that look in the current folder) never see the caller's folder.
  // The previous folder comes back after stop, so a host process (tests) can remove the data folder.
  const callerCwd = process.cwd();
  process.chdir(paths.home);
  const restoreCwd = () => {
    try {
      if (process.cwd() === paths.home) process.chdir(callerCwd);
    } catch {
      // the caller's folder is gone; staying in the data folder is fine
    }
  };
  try {
    return await startIn(paths, home, opts, restoreCwd);
  } catch (e) {
    restoreCwd();
    throw e;
  }
}

async function startIn(initialPaths: Paths, home: string, opts: DaemonOptions, restoreCwd: () => void): Promise<RunningDaemon> {
  let paths = initialPaths;
  const wantPort = opts.port ?? DEFAULT_PORT;
  const log: Logger = createLogger({ dir: paths.logs, stderr: opts.logToStderr ?? !!process.stderr.isTTY });

  // S-12: only the user (and the system) may write to the data folder.
  const hardened = await hardenHome(paths, opts.platform?.runner ?? createRunner(), opts.platform?.env ?? defaultEnv());
  for (const a of hardened.actions) log.info("daemon.home_hardened", { action: a });
  for (const err of hardened.errors) log.warn("daemon.home_harden_failed", { error: err });
  if (hardened.insecure.length > 0) {
    log.error("daemon.home_insecure", { paths: hardened.insecure });
    throw new CzujkaError("daemon.home_insecure", 500, { paths: hardened.insecure });
  }

  const already = await daemonRunning(paths);
  if (already.running) throw new CzujkaError("daemon.already_running", 409, { pid: already.info?.pid ?? null, port: already.info?.port ?? wantPort });
  const releaseLock = await acquireLock(paths, already.info?.port ?? wantPort);
  clearStopRequest(paths);
  // Redirect files of `czujka open` runs that exited before their timer fired.
  sweepOpenFiles(paths.run);

  let db: ReturnType<typeof openDb>;
  try {
    db = openDb({ file: paths.db });
  } catch (e) {
    releaseLock();
    throw e;
  }
  // T-07 (N-11, S-12): a cache folder outside the data folder (setting cache.dir or CZUJKA_CACHE) is created when
  // missing, tightened and checked before anything is read from it. A folder that cannot be made safe (foreign owner,
  // another account may write, tightening failed, not a local disk) is not used: the daemon falls back to the default
  // folder in the data folder and records daemon.cache_rejected. Archives there decide the gate (S-17).
  const storedCache = getSetting<string>(db, "cache.dir", "");
  const wantedCache = storedCache || process.env.CZUJKA_CACHE || "";
  const defaultCache = join(home, "cache");
  let cacheRoot = defaultCache;
  let rejectedCache: string | null = null;
  if (wantedCache) {
    const rel = relative(paths.home, wantedCache);
    if (!rel.startsWith("..") && !isAbsolute(rel)) cacheRoot = wantedCache;
    else {
      // U-11: only a new, empty or earlier accepted (marked) folder is used; its contents are inspected too.
      const pc = await prepareCacheDir(wantedCache, opts.platform?.runner ?? createRunner(), opts.platform?.env ?? defaultEnv(), { markerFile: cacheMarkerFile(paths) });
      if (pc.ok) {
        cacheRoot = pc.real;
        for (const a of pc.actions) log.info("daemon.cache_hardened", { action: a });
      } else {
        rejectedCache = storedCache || null;
        const data = { reason: pc.reason, errors: pc.errors.slice(0, 5), paths: pc.insecure.slice(0, 5), source: storedCache ? "setting" : "env" };
        log.warn("daemon.cache_rejected", data);
        try {
          logEvent(db, "security", "daemon.cache_rejected", data, { level: "warn", actor: "daemon" });
        } catch {
          // audit log unavailable
        }
      }
    }
  }
  paths = resolvePaths(home, cacheRoot);
  ensureDirs(paths);
  if (hardened.errors.length > 0) {
    try {
      logEvent(db, "security", "daemon.home_harden_failed", { errors: hardened.errors.slice(0, 5) }, { level: "warn", actor: "daemon" });
    } catch {
      // audit log unavailable
    }
  }
  // U-16: without drive types (no bun:ffi) a drive mapped to a share is not recognised; refusing would stop every
  // path, so it is recorded once per start and the self-check paths.drive_type warns.
  if (driveTypeSupport() === "unavailable") {
    log.warn("daemon.drive_type_unavailable");
    try {
      logEvent(db, "security", "daemon.drive_type_unavailable", {}, { level: "warn", actor: "daemon" });
    } catch {
      // audit log unavailable
    }
  }
  // N-11: a token another account owned was removed by hardenHome; ensureToken below writes a new one.
  if (hardened.tokenReset) {
    log.warn("auth.token_foreign_owner");
    try {
      logEvent(db, "security", "auth.token_foreign_owner", {}, { level: "warn", actor: "daemon" });
    } catch {
      // audit log unavailable
    }
  }
  const core: Core = {
    db,
    bus: new Bus(),
    log,
    paths,
    setting<K extends keyof Settings>(key: K): Settings[K] {
      const v = getSetting<Settings[K]>(db, key, DEFAULT_SETTINGS[key]);
      // T-07: a rejected cache folder is never read; everyone (feeds included) sees the default instead.
      if (key === "cache.dir" && rejectedCache !== null && v === rejectedCache) return "" as Settings[K];
      return v;
    },
    now: () => Date.now(),
  };
  // A new cache.dir is stored only after PATCH /settings checked it (prepareCacheDir): the old rejection is over.
  const offCacheWatch = core.bus.on("settings.changed", (e) => {
    if (e.key === "cache.dir") rejectedCache = null;
  });

  let server: HttpServer | null = null;
  let token: string | null = null;
  let platform: Platform | null = null;
  const cleanups: Array<() => void> = [offCacheWatch];
  const abort = new AbortController();
  let stopping: Promise<void> | null = null;
  let resolveDone!: () => void;
  const done = new Promise<void>((r) => (resolveDone = r));

  try {
    const f = await loadFactories(opts.factories ?? {});
    // The token can be rotated while running (czujka token rotate): read the file, the variable is the fallback.
    const currentToken = () => readTokenFile(paths.tokenFile) ?? token;
    platform = createPlatform(core, { port: () => server?.port ?? wantPort, token: currentToken, ...(opts.platform ?? {}) });
    // U-11e: a cache folder outside the data folder is inspected again before each download writes to it.
    const cacheRunner = opts.platform?.runner ?? createRunner();
    const cacheEnv = opts.platform?.env ?? defaultEnv();
    const feeds = f.createFeeds(core, { verifyCache: (dir) => verifyCacheDir(dir, cacheRunner, cacheEnv) });
    const scanner = f.createScanner(core);
    const engine = f.createEngine(core, { feeds, scanner, platform });
    const ui = f.createUi();
    // selfcheck needs the finished modules object, so it is filled in right below.
    const modules: Modules = { core, feeds, scanner, engine, platform, ui, selfcheck: null as unknown as Modules["selfcheck"] };
    modules.selfcheck = createSelfCheck(modules, {
      ...(opts.selfcheck ?? {}),
      server: () => (server ? { port: server.port, url: server.url } : null),
      token: currentToken,
    });
    const mcp = f.createMcp(modules);
    token = f.ensureToken(paths);
    try {
      const plat = platform;
      server = await f.createHttpServer(modules, mcp, { port: wantPort, host: BIND_HOST, prepareCacheDir: (dir) => prepareCacheDir(dir, plat.runner, plat.env, { markerFile: cacheMarkerFile(paths) }) });
    } catch (e) {
      if (e instanceof CzujkaError && e.code === "daemon.port_in_use") {
        // Ours (started meanwhile) or a stranger: only a valid proof of our token counts as ours.
        if (await ourDaemonOn(paths, wantPort)) throw new CzujkaError("daemon.already_running", 409, { pid: readLock(paths)?.pid ?? null, port: wantPort });
        log.error("daemon.port_in_use", { port: wantPort });
        try {
          logEvent(db, "security", "daemon.port_in_use", { port: wantPort }, { level: "warn", actor: "daemon" });
        } catch {
          // audit log unavailable
        }
      }
      throw e;
    }
    let bound = "";
    try {
      bound = new URL(server.url).hostname;
    } catch {
      bound = "";
    }
    if (bound !== BIND_HOST) {
      await server.stop();
      throw new CzujkaError("daemon.bind_refused", 500, { url: server.url });
    }
    writeDaemonInfo(paths, { pid: process.pid, port: server.port, startedAt: Date.now(), version: VERSION });

    feeds.startScheduler();
    engine.start();
    modules.selfcheck.startScheduler();
    if (platform.env.os === "win32") void platform.service.refreshAppFiles().catch(() => {});
    logEvent(db, "admin", "daemon.started", { version: VERSION, port: server.port, pid: process.pid });
    log.info("daemon.started", { port: server.port, version: VERSION });

    if (opts.initialUpdate !== false) {
      const t = setTimeout(() => {
        if (abort.signal.aborted || !core.setting("feeds.autoUpdate") || feeds.isBusy()) return;
        feeds.updateAll({ signal: abort.signal }).catch((e) => log.warn("daemon.initial_update_failed", { error: String((e as Error)?.message ?? e) }));
      }, 3000);
      cleanups.push(() => clearTimeout(t));
    }

    const stopFile = stopRequestFile(paths);
    const pollMs = opts.stopPollMs ?? 1000;
    // N-18: every poll removes redirect files of `czujka open` older than OPEN_FILE_TTL_MS minus one poll, so none
    // lives longer than OPEN_FILE_TTL_MS (10 s) while the daemon runs (before: up to about 20 s).
    const openMaxAge = Math.max(1, OPEN_FILE_TTL_MS - pollMs);
    const poll = setInterval(() => {
      if (existsSync(stopFile)) void stop();
      sweepOpenFiles(paths.run, openMaxAge);
    }, pollMs);
    cleanups.push(() => clearInterval(poll));

    if (opts.handleSignals !== false) {
      const onSignal = () => {
        void stop().then(() => process.exit(0));
      };
      const signals: NodeJS.Signals[] = process.platform === "win32" ? ["SIGINT", "SIGTERM", "SIGBREAK"] : ["SIGINT", "SIGTERM", "SIGHUP"];
      for (const s of signals) process.on(s, onSignal);
      cleanups.push(() => {
        for (const s of signals) process.off(s, onSignal);
      });
    }

    async function stop(): Promise<void> {
      if (stopping) return stopping;
      stopping = (async () => {
        log.info("daemon.stopping");
        for (const c of cleanups.splice(0)) c();
        abort.abort();
        const step = async (fn: () => unknown) => {
          try {
            await fn();
          } catch (e) {
            log.warn("daemon.stop_step_failed", { error: String((e as Error)?.message ?? e) });
          }
        };
        await step(() => modules.selfcheck.stopScheduler());
        await step(() => engine.stop());
        await step(() => feeds.stopScheduler());
        // Let a running feed import notice the abort and finish its transaction.
        for (let i = 0; i < 50 && feeds.isBusy(); i++) await Bun.sleep(100);
        await step(() => server?.stop());
        await step(() => platform?.dispose());
        await step(() => logEvent(db, "admin", "daemon.stopped", { pid: process.pid }));
        await step(() => db.close());
        removeDaemonInfo(paths);
        clearStopRequest(paths);
        releaseLock();
        log.info("daemon.stopped");
        restoreCwd();
        resolveDone();
      })();
      return stopping;
    }

    return { modules, server, stop, done };
  } catch (e) {
    for (const c of cleanups.splice(0)) c();
    try {
      await server?.stop();
    } catch {
      // ignore
    }
    platform?.dispose();
    try {
      db.close();
    } catch {
      // ignore
    }
    removeDaemonInfo(paths);
    releaseLock();
    throw e;
  }
}
