// Individual self-checks (docs/ARCHITEKTURA.md §7). Each is small, has an id and a time limit, and returns a
// status with machine data for the panel. Nothing here sends data off the machine: probes go to our own
// addresses only.

import { existsSync, readFileSync, rmSync, statSync } from "node:fs";
import { networkInterfaces, tmpdir } from "node:os";
import { connect } from "node:net";
import { join } from "node:path";
import type { Modules } from "../core/contracts.ts";
import { schemaVersion, parseJson } from "../core/db.ts";
import { driveTypeSupport } from "../core/localpath.ts";
import { MIGRATIONS } from "../core/schema.ts";
import type { SelfCheckItem } from "../core/types.ts";
import { isCompiled, psArgs, selfCommand, windowsPowerShell, type PlatformEnv } from "../platform/env.ts";
import { checkDb, type DbCheckResult } from "./dbcheck.ts";
import { loopbackRequest } from "../platform/loopback.ts";
import type { Runner } from "../platform/runner.ts";
import { parseBunLock } from "../scan/parsers/npm.ts";
import pkg from "../../package.json" with { type: "json" };

export type CheckStatus = SelfCheckItem["status"];
export interface CheckResult {
  status: CheckStatus;
  data: Record<string, unknown>;
}

export interface CheckContext {
  modules: Modules;
  server(): { port: number; url: string } | null;
  token(): string | null;
  runner: Runner;
  env: Pick<PlatformEnv, "os" | "vars">;
  compiled: boolean;
  execPath: string;
  /** Non-loopback addresses of this machine. */
  interfaces(): string[];
  /** True when a TCP connection to address:port succeeds. */
  probe(address: string, port: number): Promise<boolean>;
  now(): number;
  packageJson: { dependencies?: Record<string, string>; optionalDependencies?: Record<string, string>; peerDependencies?: Record<string, string> };
  /** The repository's own bun.lock (deps.own, from source only). Default: readOwnLock(). */
  ownLock?: () => string | null;
  /** How to start this program (for `internal dbcheck`). Default: selfCommand() (bun + main.ts in development). */
  self?: { command: string; args: string[] };
}

export interface CheckDef {
  id: string;
  timeoutMs: number;
  run(ctx: CheckContext): Promise<CheckResult>;
}

const pass = (data: Record<string, unknown> = {}): CheckResult => ({ status: "pass", data });
const warn = (data: Record<string, unknown> = {}): CheckResult => ({ status: "warn", data });
const fail = (data: Record<string, unknown> = {}): CheckResult => ({ status: "fail", data });
const skip = (data: Record<string, unknown> = {}): CheckResult => ({ status: "skip", data });

// ---------------------------------------------------------------- defaults for the context

export function localAddresses(): string[] {
  const out: string[] = [];
  for (const list of Object.values(networkInterfaces())) {
    for (const a of list ?? []) {
      if (a.internal) continue;
      if (a.family === "IPv6" && a.address.toLowerCase().startsWith("fe80")) continue; // link-local needs a scope id
      out.push(a.address);
    }
  }
  return out;
}

export function tcpProbe(address: string, port: number, timeoutMs = 1500): Promise<boolean> {
  return new Promise((resolve) => {
    const s = connect({ host: address, port });
    const done = (ok: boolean) => {
      s.destroy();
      resolve(ok);
    };
    s.setTimeout(timeoutMs, () => done(false));
    s.on("connect", () => done(true));
    s.on("error", () => done(false));
  });
}

export function defaultCompiled(): boolean {
  return isCompiled();
}

export const PACKAGE_JSON = pkg as CheckContext["packageJson"];

// ---------------------------------------------------------------- network and HTTP

const loopbackOnly: CheckDef = {
  id: "net.loopback_only",
  timeoutMs: 15_000,
  async run(ctx) {
    const s = ctx.server();
    if (!s) return fail({ reason: "server_missing" });
    let host = "";
    try {
      host = new URL(s.url).hostname;
    } catch {
      return fail({ reason: "url_invalid" });
    }
    if (host !== "127.0.0.1") return fail({ reason: "bound_elsewhere", host });
    const addrs = ctx.interfaces();
    const reachable: string[] = [];
    await Promise.all(
      addrs.map(async (a) => {
        if (await ctx.probe(a, s.port)) reachable.push(a);
      }),
    );
    if (reachable.length) return fail({ reason: "reachable_from_network", addresses: reachable, port: s.port });
    return pass({ port: s.port, probed: addrs.length });
  },
};

const httpGuards: CheckDef = {
  id: "http.guards",
  timeoutMs: 20_000,
  async run(ctx) {
    const s = ctx.server();
    if (!s) return fail({ reason: "server_missing" });
    const token = ctx.token();
    const auth: Record<string, string> = token ? { Authorization: `Bearer ${token}` } : {};
    const cases: Array<{ name: string; req: Parameters<typeof loopbackRequest>[0]; expect: number[] }> = [
      { name: "foreign_host", req: { port: s.port, path: "/api/v1/overview", headers: { ...auth, Host: `evil.example:${s.port}` } }, expect: [421] },
      { name: "foreign_origin", req: { port: s.port, path: "/api/v1/overview", headers: { ...auth, Origin: "https://evil.example" } }, expect: [403] },
      { name: "no_token", req: { port: s.port, path: "/api/v1/overview" }, expect: [401] },
      { name: "no_csrf_header", req: { port: s.port, method: "POST", path: "/api/v1/logout", headers: auth, body: {} }, expect: [400, 403] },
      { name: "mcp_no_token", req: { port: s.port, method: "POST", path: "/mcp", headers: { Accept: "application/json, text/event-stream" }, body: { jsonrpc: "2.0", id: 1, method: "tools/list" } }, expect: [401, 403] },
    ];
    const results: Record<string, number | string> = {};
    const bad: string[] = [];
    for (const c of cases) {
      try {
        const r = await loopbackRequest({ ...c.req, timeoutMs: 4000 });
        results[c.name] = r.status;
        if (!c.expect.includes(r.status)) bad.push(c.name);
      } catch (e) {
        results[c.name] = (e as Error).message;
        bad.push(c.name);
      }
    }
    // MCP without token is allowed when the user switched mcp.requireToken off.
    if (bad.includes("mcp_no_token") && !ctx.modules.core.setting("mcp.requireToken")) bad.splice(bad.indexOf("mcp_no_token"), 1);
    return bad.length ? fail({ failed: bad, statuses: results }) : pass({ statuses: results });
  },
};

// ---------------------------------------------------------------- data

/** Full integrity_check at most this often; quick_check (no index content comparison) in between. */
export const FULL_CHECK_EVERY_MS = 7 * 86_400_000;
/** Below this size (and for in-memory databases) the check runs in process: it takes well under 300 ms. */
const IN_PROCESS_MAX_BYTES = 8 * 1024 * 1024;
const FULL_AT_KEY = "selfcheck.integrity_full_at";

function metaGet(db: Modules["core"]["db"], key: string): string | null {
  try {
    return db.query<{ value: string }, [string]>("SELECT value FROM meta WHERE key = ?").get(key)?.value ?? null;
  } catch {
    return null;
  }
}

const dbIntegrity: CheckDef = {
  id: "db.integrity",
  // a full check of a 1 GB database takes about 40 s in its own process; the limit leaves room for slow disks
  timeoutMs: 15 * 60_000,
  async run(ctx) {
    const db = ctx.modules.core.db;
    const now = ctx.now();
    const lastFull = Number(metaGet(db, FULL_AT_KEY)) || 0;
    const quick = now - lastFull < FULL_CHECK_EVERY_MS;
    const file = db.filename;
    let size = 0;
    try {
      size = file && file !== ":memory:" ? statSync(file).size : 0;
    } catch {
      size = 0;
    }
    let r: DbCheckResult;
    let where: "process" | "child" = "process";
    if (!file || file === ":memory:" || size < IN_PROCESS_MAX_BYTES) {
      r = checkDb(db, quick);
    } else {
      // Own process, read-only: the daemon keeps serving the panel and agents meanwhile (WAL allows it).
      where = "child";
      const self = ctx.self ?? selfCommand();
      const out = await ctx.runner.run(self.command, [...self.args, "internal", "dbcheck", file, ...(quick ? ["--quick"] : [])], { timeoutMs: this.timeoutMs - 30_000 });
      if (out.timedOut) return warn({ reason: "timeout", mode: quick ? "quick" : "full" });
      let parsed: DbCheckResult | null = null;
      try {
        parsed = JSON.parse(out.stdout.trim().split(/\r?\n/).pop() ?? "") as DbCheckResult;
      } catch {
        parsed = null;
      }
      if (!parsed || typeof parsed.ok !== "boolean") return warn({ reason: "no_result", exit: out.code });
      if (parsed.error) return warn({ reason: "unreadable", detail: parsed.error });
      r = parsed;
    }
    const data = { mode: r.mode, ms: r.ms, where };
    if (r.integrity.length) return fail({ ...data, integrity: r.integrity.slice(0, 5) });
    if (r.foreignKeyErrors) return fail({ ...data, foreignKeyErrors: r.foreignKeyErrors });
    if (r.mode === "full") {
      try {
        db.run("INSERT INTO meta (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value", [FULL_AT_KEY, String(now)]);
      } catch {
        // read-only: the next run is full again
      }
    }
    return pass(data);
  },
};

const schemaCheck: CheckDef = {
  id: "schema.version",
  timeoutMs: 2_000,
  async run(ctx) {
    const have = schemaVersion(ctx.modules.core.db);
    const want = Math.max(...MIGRATIONS.map((m) => m.version));
    return have === want ? pass({ version: have }) : fail({ version: have, expected: want });
  },
};

const feedsFresh: CheckDef = {
  id: "feeds.fresh",
  timeoutMs: 5_000,
  async run(ctx) {
    const now = ctx.now();
    const enabled = ctx.modules.feeds.list().filter((f) => f.enabled);
    if (!enabled.length) return warn({ reason: "no_feeds_enabled" });
    const never = enabled.filter((f) => !f.lastSuccessAt).map((f) => f.id);
    const stale = enabled.filter((f) => f.lastSuccessAt && now - f.lastSuccessAt > 3 * f.intervalMinutes * 60_000).map((f) => f.id);
    if (stale.length) return fail({ stale, never });
    if (never.length) return warn({ never, total: enabled.length });
    return pass({ total: enabled.length });
  },
};

const outboundAllowlist: CheckDef = {
  id: "outbound.allowlist",
  timeoutMs: 10_000,
  async run(ctx) {
    const allowed = new Set(ctx.modules.feeds.outbound.allowedHosts().map((h) => h.toLowerCase()));
    const rows = ctx.modules.core.db
      .query<{ data: string }, [number]>("SELECT data FROM event WHERE kind = 'outbound' AND ts >= ? ORDER BY id DESC LIMIT 20000")
      .all(ctx.now() - 30 * 86_400_000);
    const foreign = new Set<string>();
    for (const r of rows) {
      const d = parseJson<Record<string, unknown>>(r.data, {});
      const host = typeof d.host === "string" ? d.host.toLowerCase() : typeof d.url === "string" ? safeHost(d.url) : null;
      if (host && !allowed.has(host)) foreign.add(host);
    }
    if (foreign.size) return fail({ foreign: [...foreign].slice(0, 10), checked: rows.length });
    return pass({ checked: rows.length, hosts: allowed.size });
  },
};

function safeHost(u: string): string | null {
  try {
    return new URL(u).hostname.toLowerCase();
  } catch {
    return null;
  }
}

const clock: CheckDef = {
  id: "clock",
  timeoutMs: 5_000,
  async run(ctx) {
    const now = ctx.now();
    const db = ctx.modules.core.db;
    if (new Date(now).getUTCFullYear() < 2025) return fail({ reason: "year", now });
    const adv = db.query<{ m: number | null }, []>("SELECT max(modified) AS m FROM advisory").get()?.m ?? null;
    const kev = db.query<{ d: string | null }, []>("SELECT max(date_added) AS d FROM kev").get()?.d ?? null;
    const feed = db.query<{ s: number | null }, []>("SELECT max(last_success_at) AS s FROM feed_state").get()?.s ?? null;
    const kevMs = kev ? Date.parse(kev + "T00:00:00Z") : null;
    if (adv === null && kevMs === null && feed === null) return skip({ reason: "no_data" });
    const day = 86_400_000;
    if (adv !== null && now < adv - day) return fail({ reason: "behind_advisories", behindMs: adv - now });
    if (kevMs !== null && now < kevMs - 2 * day) return fail({ reason: "behind_kev", behindMs: kevMs - now });
    if (feed !== null && now < feed - 5 * 60_000) return fail({ reason: "behind_last_update", behindMs: feed - now });
    return pass({ newestAdvisory: adv, newestKev: kev });
  },
};

// ---------------------------------------------------------------- program and files

async function sha256File(path: string): Promise<string> {
  const h = new Bun.CryptoHasher("sha256");
  const stream = Bun.file(path).stream();
  for await (const chunk of stream) h.update(chunk);
  return h.digest("hex");
}

const binaryHash: CheckDef = {
  id: "binary.hash",
  timeoutMs: 60_000,
  async run(ctx) {
    if (!ctx.compiled) return skip({ reason: "development" });
    const file = join(ctx.modules.core.paths.home, "install.json");
    const info = await Bun.file(file)
      .json()
      .catch(() => null);
    if (!info || typeof info !== "object") return warn({ reason: "not_installed" });
    const want = String((info as { sha256?: string }).sha256 ?? "").toLowerCase();
    const where = String((info as { path?: string }).path ?? "");
    const same = ctx.env.os === "win32" ? where.toLowerCase() === ctx.execPath.toLowerCase() : where === ctx.execPath;
    if (!same) return warn({ reason: "other_copy", installed: where });
    const have = await sha256File(ctx.execPath);
    return have === want ? pass({ sha256: have }) : fail({ reason: "mismatch", sha256: have, expected: want });
  },
};

/** The repository's own bun.lock, read when Czujka runs from source (a compiled binary has none). */
export function readOwnLock(): string | null {
  try {
    return readFileSync(join(import.meta.dir, "..", "..", "bun.lock"), "utf8");
  } catch {
    return null;
  }
}

/**
 * Runtime dependencies must be empty (fail otherwise). From source, the dev tools in the repository's own bun.lock
 * (TypeScript, @types/bun and what they pull in) are checked against the local database too: a malicious one
 * fails, a vulnerable one warns (they never ship in the binary). A compiled binary skips that part with a reason.
 */
const depsOwn: CheckDef = {
  id: "deps.own",
  timeoutMs: 2_000,
  async run(ctx) {
    const p = ctx.packageJson;
    const names = [...Object.keys(p.dependencies ?? {}), ...Object.keys(p.optionalDependencies ?? {}), ...Object.keys(p.peerDependencies ?? {})];
    if (names.length) return fail({ dependencies: names });
    if (ctx.compiled) return pass({ reason: "own_lock_binary" });
    const text = (ctx.ownLock ?? readOwnLock)();
    if (text === null) return pass({ reason: "own_lock_missing" });
    let comps: Array<{ name: string; version: string }>;
    try {
      comps = parseBunLock(text, "bun.lock").components.filter((c) => c.ecosystem === "npm" && typeof c.version === "string").map((c) => ({ name: c.name, version: c.version as string }));
    } catch {
      return warn({ reason: "own_lock_unreadable" });
    }
    const unique = [...new Map(comps.map((c) => [`${c.name}@${c.version}`, c])).values()];
    const results = ctx.modules.engine.checkPackages(unique.map((c) => ({ ecosystem: "npm", name: c.name, version: c.version })));
    const label = (r: (typeof results)[number]) => `${r.query.name}@${r.query.version} (${r.hits.slice(0, 3).map((h) => h.advisoryId).join(", ")})`;
    const malicious = results.filter((r) => r.verdict === "malicious").map(label);
    const vulnerable = results.filter((r) => r.verdict === "vulnerable").map(label);
    const devTools = unique.length;
    if (malicious.length) return fail({ reason: "dev_tools_malicious", devTools, malicious, vulnerable });
    if (vulnerable.length) return warn({ reason: "dev_tools_vulnerable", devTools, vulnerable });
    if (results.some((r) => r.verdict === "feed_missing")) return pass({ reason: "own_lock_no_data", devTools });
    return pass({ devTools });
  },
};

/** SIDs that must never get access: Everyone, Users, Authenticated Users, Anonymous, Guests. */
export const BROAD_SIDS = ["S-1-1-0", "S-1-5-32-545", "S-1-5-11", "S-1-5-7", "S-1-5-32-546"];

// Get-Acl + SID translation: locale independent (icacls prints localised group names).
const ACL_PS = `$ErrorActionPreference = 'Stop'
foreach ($p in @($env:CZUJKA_ACL_A, $env:CZUJKA_ACL_B)) {
  if (-not $p -or -not (Test-Path -LiteralPath $p)) { continue }
  foreach ($a in (Get-Acl -LiteralPath $p).Access) {
    $sid = try { $a.IdentityReference.Translate([System.Security.Principal.SecurityIdentifier]).Value } catch { [string]$a.IdentityReference }
    [Console]::Out.WriteLine($p + '|' + $sid + '|' + $a.AccessControlType)
  }
}`;

const permsDataDir: CheckDef = {
  id: "perms.data_dir",
  timeoutMs: 20_000,
  async run(ctx) {
    const { paths } = ctx.modules.core;
    if (ctx.env.os !== "win32") {
      const loose: Array<{ path: string; mode: string }> = [];
      for (const p of [paths.home, paths.run, paths.tokenFile]) {
        try {
          const m = statSync(p).mode & 0o777;
          if (m & 0o077) loose.push({ path: p, mode: m.toString(8) });
        } catch {
          // missing token is reported by token.strength
        }
      }
      return loose.length ? fail({ loose }) : pass();
    }
    const r = await ctx.runner.run(windowsPowerShell(ctx.env as PlatformEnv), psArgs(ACL_PS), { env: { CZUJKA_ACL_A: paths.run, CZUJKA_ACL_B: paths.tokenFile }, timeoutMs: 15_000 });
    if (r.code !== 0) return warn({ reason: "acl_unreadable", exit: r.code });
    const broad = r.stdout
      .split(/\r?\n/)
      .map((l) => l.split("|"))
      .filter((p) => p.length >= 3 && BROAD_SIDS.includes(p[1]!) && /allow/i.test(p[2]!))
      .map((p) => ({ path: p[0], sid: p[1] }));
    // S-12: the data folder itself must not be writable by broad groups (a planted database, config or binary)
    const home = await homeAcl(ctx, paths.home);
    if (home.writable.length) return fail({ broad, homeWritable: home.writable.map((sid) => ({ path: paths.home, sid })) });
    if (broad.length) return fail({ broad, home: home.state });
    return pass({ home: home.state });
  },
};

/** SDDL abbreviations of broad groups (Everyone, Users, Authenticated Users, Anonymous, Guests, Interactive). */
const BROAD_SDDL: Record<string, string> = { WD: "S-1-1-0", BU: "S-1-5-32-545", AU: "S-1-5-11", AN: "S-1-5-7", BG: "S-1-5-32-546", IU: "S-1-5-4" };
/** Access mask bits that let someone change a folder's content or its ACL. */
const WRITE_MASK = 0x2 | 0x4 | 0x10 | 0x40 | 0x100 | 0x10000 | 0x40000 | 0x80000 | 0x10000000 | 0x40000000;
const WRITE_RIGHTS = new Set(["GA", "GW", "FA", "FW", "WD", "WO", "SD", "CC", "DC", "WP", "DT"]);

/**
 * Broad SIDs with an allow ACE carrying write rights in an SDDL string (inherit-only ACEs count too: they reach
 * every file created inside). Exported for tests.
 */
export function sddlBroadWriters(sddl: string): string[] {
  const d = sddl.indexOf("D:");
  if (d < 0) return [];
  const dacl = sddl.slice(d);
  const out = new Set<string>();
  for (const m of dacl.matchAll(/\(([^;()]*);([^;()]*);([^;()]*);[^;()]*;[^;()]*;([^;()]*)(?:;[^()]*)?\)/g)) {
    const type = m[1]!;
    const rights = m[3]!;
    const sid = BROAD_SDDL[m[4]!] ?? m[4]!;
    if (type !== "A" && type !== "OA") continue;
    if (!BROAD_SIDS.includes(sid) && sid !== "S-1-5-4") continue;
    let write = false;
    if (/^0x[0-9a-f]+$/i.test(rights)) write = (Number.parseInt(rights, 16) & WRITE_MASK) !== 0;
    else for (let i = 0; i + 1 < rights.length; i += 2) if (WRITE_RIGHTS.has(rights.slice(i, i + 2).toUpperCase())) write = true;
    if (write) out.add(sid);
  }
  return [...out];
}

/**
 * Reads the folder's DACL with %SystemRoot%\System32\icacls.exe (full path, never PATH) as SDDL through /save:
 * SIDs instead of localised group names. No icacls = "skipped", not a failure.
 */
async function homeAcl(ctx: CheckContext, home: string): Promise<{ state: "ok" | "skipped" | "unreadable"; writable: string[] }> {
  const vars = ctx.env.vars as Record<string, string | undefined>;
  const sysroot = vars.SystemRoot ?? vars.SYSTEMROOT ?? vars.windir ?? vars.WINDIR ?? "C:\\Windows";
  const icacls = join(sysroot, "System32", "icacls.exe");
  if (!existsSync(icacls)) return { state: "skipped", writable: [] };
  const out = join(tmpdir(), `czujka-acl-${process.pid}-${Date.now().toString(36)}-${Math.random().toString(36).slice(2, 8)}.txt`);
  try {
    const r = await ctx.runner.run(icacls, [home, "/save", out, "/Q"], { timeoutMs: 10_000 });
    if (r.code !== 0 || !existsSync(out)) return { state: "unreadable", writable: [] };
    const buf = readFileSync(out);
    // icacls writes UTF-16LE (with or without a byte order mark)
    const utf16 = buf.length > 1 && (buf[1] === 0 || (buf[0] === 0xff && buf[1] === 0xfe));
    const text = utf16 ? buf.toString("utf16le") : buf.toString("utf8");
    if (!text.includes("D:")) return { state: "unreadable", writable: [] };
    return { state: "ok", writable: sddlBroadWriters(text) };
  } catch {
    return { state: "unreadable", writable: [] };
  } finally {
    try {
      rmSync(out, { force: true });
    } catch {
      // already gone
    }
  }
}

const tokenStrength: CheckDef = {
  id: "token.strength",
  timeoutMs: 2_000,
  async run(ctx) {
    const t = ctx.token();
    if (!t) return fail({ reason: "missing" });
    const distinct = new Set(t).size;
    if (t.length < 32 || distinct < 12) return fail({ reason: "weak", length: t.length, distinct });
    return pass({ length: t.length });
  },
};

/**
 * U-16: on Windows a drive mapped to a share is recognised by its drive type (GetDriveTypeW through bun:ffi). When
 * that cannot be read, such a drive would pass as local: a warning, not a failure (refusing would stop every path).
 */
const pathsDriveType: CheckDef = {
  id: "paths.drive_type",
  timeoutMs: 2_000,
  async run() {
    const s = driveTypeSupport();
    if (s === "n/a") return skip({ reason: "not_windows" });
    if (s === "unavailable") return warn({ reason: "drive_type_unavailable" });
    return pass({});
  },
};

// ---------------------------------------------------------------- canaries

function feedReady(ctx: CheckContext, ecosystem: string): boolean {
  return ctx.modules.feeds.list().some((f) => f.sourceId === "osv" && (f.label === ecosystem || f.id === `osv:${ecosystem}`) && !!f.lastSuccessAt && f.records > 0);
}

function kevReady(ctx: CheckContext): boolean {
  return ctx.modules.feeds.list().some((f) => (f.id === "kev" || f.sourceId === "kev") && !!f.lastSuccessAt && f.records > 0);
}

const hasId = (h: { advisoryId: string; aliases: string[] }, id: string) => h.advisoryId === id || h.aliases.includes(id);

const canaryLog4shell: CheckDef = {
  id: "canary.log4shell",
  timeoutMs: 10_000,
  async run(ctx) {
    if (!feedReady(ctx, "Maven")) return skip({ reason: "feed_missing", ecosystem: "Maven" });
    const [r] = ctx.modules.engine.checkPackages([{ ecosystem: "Maven", name: "org.apache.logging.log4j:log4j-core", version: "2.14.1" }]);
    const hit = r?.hits.find((h) => hasId(h, "CVE-2021-44228"));
    if (!hit) return fail({ reason: "not_detected", verdict: r?.verdict ?? null });
    if (!kevReady(ctx)) return warn({ advisory: hit.advisoryId, kevChecked: false });
    if (!hit.kev) return fail({ reason: "kev_missing", advisory: hit.advisoryId });
    return pass({ advisory: hit.advisoryId, kev: true });
  },
};

const canaryLodash: CheckDef = {
  id: "canary.lodash",
  timeoutMs: 10_000,
  async run(ctx) {
    if (!feedReady(ctx, "npm")) return skip({ reason: "feed_missing", ecosystem: "npm" });
    const [bad, good] = ctx.modules.engine.checkPackages([
      { ecosystem: "npm", name: "lodash", version: "4.17.20" },
      { ecosystem: "npm", name: "lodash", version: "4.17.21" },
    ]);
    if (!bad || bad.verdict !== "vulnerable" || !bad.hits.length) return fail({ reason: "not_detected", verdict: bad?.verdict ?? null });
    // The same advisory must stop matching at the fixed version (newer lodash advisories may still hit 4.17.21).
    const goodIds = new Set((good?.hits ?? []).map((h) => h.advisoryId));
    const fixedHere = bad.hits.find((h) => !goodIds.has(h.advisoryId));
    if (!fixedHere) return fail({ reason: "fixed_version_still_matches", advisories: bad.hits.map((h) => h.advisoryId).slice(0, 5) });
    return pass({ advisory: fixedHere.advisoryId });
  },
};

const canaryEventStream: CheckDef = {
  id: "canary.event_stream",
  timeoutMs: 10_000,
  async run(ctx) {
    if (!feedReady(ctx, "npm")) return skip({ reason: "feed_missing", ecosystem: "npm" });
    const [r] = ctx.modules.engine.checkPackages([{ ecosystem: "npm", name: "event-stream", version: "3.3.6" }]);
    if (!r || (r.verdict !== "malicious" && r.verdict !== "vulnerable")) return fail({ reason: "not_detected", verdict: r?.verdict ?? null });
    return pass({ verdict: r.verdict, advisory: r.hits[0]?.advisoryId ?? null });
  },
};

const canaryRequests: CheckDef = {
  id: "canary.requests",
  timeoutMs: 10_000,
  async run(ctx) {
    if (!feedReady(ctx, "PyPI")) return skip({ reason: "feed_missing", ecosystem: "PyPI" });
    const [r] = ctx.modules.engine.checkPackages([{ ecosystem: "PyPI", name: "requests", version: "2.5.0" }]);
    if (!r || r.verdict !== "vulnerable") return fail({ reason: "not_detected", verdict: r?.verdict ?? null });
    return pass({ hits: r.hits.length });
  },
};

/**
 * A current malicious-package record, found by index: the newest records by modification time (advisory_modified),
 * then the MAL- id range of the primary key. Milliseconds on a 300k-record database (0.1 sorted the whole join).
 */
export function pickMalicious(db: Modules["core"]["db"]): { id: string; ecosystem: string; name: string; versions: string } | null {
  const aff = db.query<{ ecosystem: string; name: string; versions: string }, [string]>("SELECT ecosystem, name, versions FROM affected WHERE advisory_id = ? ORDER BY id LIMIT 1");
  const tryIds = (ids: Array<{ id: string; malicious: number; withdrawn: number | null }>) => {
    for (const r of ids) {
      if (!r.malicious || r.withdrawn !== null) continue;
      const a = aff.get(r.id);
      if (a) return { id: r.id, ...a };
    }
    return null;
  };
  return (
    tryIds(db.query<{ id: string; malicious: number; withdrawn: number | null }, []>("SELECT id, malicious, withdrawn FROM advisory INDEXED BY advisory_modified ORDER BY modified DESC LIMIT 200").all()) ??
    tryIds(db.query<{ id: string; malicious: number; withdrawn: number | null }, []>("SELECT id, malicious, withdrawn FROM advisory WHERE id >= 'MAL-' AND id < 'MAL.' ORDER BY id DESC LIMIT 200").all())
  );
}

const canaryMalicious: CheckDef = {
  id: "canary.malicious",
  timeoutMs: 10_000,
  async run(ctx) {
    const row = pickMalicious(ctx.modules.core.db);
    if (!row) return skip({ reason: "no_malicious_records" });
    const versions = parseJson<string[]>(row.versions, []);
    const version = versions[0] ?? null;
    const [r] = ctx.modules.engine.checkPackages([{ ecosystem: row.ecosystem, name: row.name, version }]);
    if (!r || r.verdict !== "malicious") return fail({ reason: "not_detected", advisory: row.id, ecosystem: row.ecosystem, verdict: r?.verdict ?? null });
    return pass({ advisory: row.id, ecosystem: row.ecosystem });
  },
};

export const CHECKS: readonly CheckDef[] = [
  loopbackOnly,
  httpGuards,
  tokenStrength,
  pathsDriveType,
  permsDataDir,
  binaryHash,
  depsOwn,
  schemaCheck,
  dbIntegrity,
  feedsFresh,
  outboundAllowlist,
  clock,
  canaryLog4shell,
  canaryLodash,
  canaryEventStream,
  canaryRequests,
  canaryMalicious,
];
