// The MCP server on the REAL engine (createEngine, in-memory database) and, when asked, the REAL scanner: the
// round-2 regression tests drive attacks through the same code an agent reaches, not through test doubles of the
// engine. Feeds, platform and self-check stay doubles (no network, no OS notifications).

import { mkdirSync, mkdtempSync, readdirSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { Bus } from "../../src/core/bus.ts";
import { DEFAULT_SETTINGS, type Settings } from "../../src/core/config.ts";
import type { Core, Modules, ScannerModule } from "../../src/core/contracts.ts";
import { openDb } from "../../src/core/db.ts";
import { createLogger } from "../../src/core/log.ts";
import { resolvePaths } from "../../src/core/paths.ts";
import { createEngine } from "../../src/engine/index.ts";
import { createMcp } from "../../src/mcp/index.ts";
import { createScanner } from "../../src/scan/index.ts";
import { FakeFeeds, FakePlatform, FakeScanner, T0 } from "../engine/helpers.ts";
import { metaFor, MODERN } from "../mcp/helpers.ts";

export interface ToolResult {
  content: Array<{ type: string; text: string }>;
  structuredContent?: any;
  isError: boolean;
  _meta?: Record<string, unknown>;
}

export interface RealMcp {
  modules: Modules;
  feeds: FakeFeeds;
  platform: FakePlatform;
  /** Set when the fake scanner was asked for. */
  fakeScanner: FakeScanner | null;
  clock: { now: number };
  root: string;
  /** A folder under the test root (created). */
  dir(...parts: string[]): string;
  call(name: string, args: Record<string, unknown>, client?: string): Promise<ToolResult>;
  rpc(method: string, params: Record<string, unknown>, client?: string): Promise<any>;
  cleanup(): void;
}

export function realMcp(opts: { scanner?: "real" | "fake"; settings?: Partial<Settings> } = {}): RealMcp {
  const db = openDb({ file: ":memory:" });
  const clock = { now: T0 };
  const settings: Partial<Settings> = { ...(opts.settings ?? {}) };
  const root = mkdtempSync(join(tmpdir(), "czujka-r2-"));
  const core: Core = {
    db,
    bus: new Bus(),
    log: createLogger({ stderr: false, level: "error" }),
    paths: resolvePaths(join(root, ".home")),
    setting: (k) => (k in settings ? settings[k] : DEFAULT_SETTINGS[k]) as never,
    now: () => clock.now,
  };
  const feeds = new FakeFeeds();
  for (const eco of ["npm", "PyPI", "crates.io", "Go", "Maven"]) feeds.okFeed(eco, T0 - 3_600_000);
  const fake = opts.scanner === "fake" ? new FakeScanner() : null;
  const scanner: ScannerModule = fake ?? createScanner(core);
  const platform = new FakePlatform();
  const engine = createEngine(core, { feeds, scanner, platform });
  const modules: Modules = {
    core,
    feeds,
    scanner,
    engine,
    platform,
    ui: { asset: () => null },
    selfcheck: { run: async () => Promise.reject(new Error("not in tests")), last: () => null, startScheduler() {}, stopScheduler() {} },
  };
  const mcp = createMcp(modules);
  let id = 0;
  const ctx = { client: null, transport: "http" as const, principal: "token", remote: "127.0.0.1" };
  const rpc = async (method: string, params: Record<string, unknown>, client = "test-agent") => {
    const res = (await mcp.handle({ jsonrpc: "2.0", id: ++id, method, params: { ...params, _meta: metaFor(client, MODERN) } }, ctx)) as any;
    if (res.error) throw new Error(`rpc ${method}: ${JSON.stringify(res.error)}`);
    return res.result;
  };
  return {
    modules,
    feeds,
    platform,
    fakeScanner: fake,
    clock,
    root,
    dir(...parts) {
      const d = join(root, ...parts);
      mkdirSync(d, { recursive: true });
      return d;
    },
    call: (name, args, client) => rpc("tools/call", { name, arguments: args }, client) as Promise<ToolResult>,
    rpc,
    cleanup() {
      engine.stop();
      db.close();
      rmSync(root, { recursive: true, force: true });
    },
  };
}

/**
 * U-06: makes the scanner report every folder under the scanned root in ScanResult.dirs (as the walk will once the
 * scanner lists them), so the engine can prove a stored state fresh. Folders named .git are left out.
 */
export function withDirs(m: RealMcp): void {
  const s = m.modules.scanner;
  const orig = s.scanPath.bind(s);
  s.scanPath = async (root, opts) => {
    const r = await orig(root, opts);
    const dirs: string[] = [""];
    const walk = (rel: string, depth: number) => {
      if (depth > 20) return;
      for (const e of readdirSync(rel ? join(root, rel) : root, { withFileTypes: true })) {
        if (!e.isDirectory() || e.name === ".git") continue;
        const child = rel ? `${rel}/${e.name}` : e.name;
        dirs.push(child);
        walk(child, depth + 1);
      }
    };
    walk("", 0);
    return { ...r, dirs };
  };
}

/** package-lock.json (v3) with the given name -> version pairs. */
export function lockfile(deps: Record<string, string>): string {
  const packages: Record<string, unknown> = { "": { name: "app", version: "1.0.0", dependencies: deps } };
  for (const [n, v] of Object.entries(deps)) packages[`node_modules/${n}`] = { version: v };
  return JSON.stringify({ name: "app", version: "1.0.0", lockfileVersion: 3, requires: true, packages }, null, 2);
}

export function writeLock(dir: string, deps: Record<string, string>): void {
  writeFileSync(join(dir, "package-lock.json"), lockfile(deps));
}
