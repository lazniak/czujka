// Round 3 regressions on the REAL engine and the REAL scanner.
// T-01: a folder that holds a registered project never answers PASS from that project's old or milder gate: the
// project inside is scanned again in the same call, a new folder around it takes its strictest settings, and a
// status answer with a project inside that may have changed is BLOCKED (project.nested_stale).
// N-03 (4): a folder inside a registered project is the same project under every spelling of its path.
// T-08: REST and engine paths go through resolveLocalPath (fake drive types: a "mapped" drive is never opened), and
// a folder that holds the home folder is refused on every road (MCP, engine, REST).

import { afterEach, beforeEach, describe, expect, test } from "bun:test";
import { mkdirSync, symlinkSync, utimesSync } from "node:fs";
import { homedir } from "node:os";
import { dirname, join, parse } from "node:path";
import { setDriveTypesForTest } from "../../src/core/localpath.ts";
import { CzujkaError } from "../../src/core/types.ts";
import { createHttpServer } from "../../src/http/index.ts";
import { createMcp } from "../../src/mcp/index.ts";
import { addAdvisory, range } from "../engine/helpers.ts";
import { realMcp, type RealMcp, type ToolResult, withDirs, writeLock } from "./real-mcp.ts";

const win = process.platform === "win32";
let m: RealMcp;

beforeEach(() => {
  m = realMcp({ scanner: "real" });
  addAdvisory(m.modules.core.db, { id: "GHSA-crit-crit-crit", name: "express", ranges: range("0", "4.20.0"), severity: "critical", cvss: 9.8, summary: "Critical bug in express" });
});
afterEach(() => {
  setDriveTypesForTest(null);
  m.cleanup();
});

const text = (r: ToolResult) => r.content.map((c) => c.text).join("\n");
const code = (r: ToolResult) => r._meta?.["czujka/errorCode"];
function errCode(fn: () => unknown): string {
  try {
    fn();
  } catch (e) {
    if (e instanceof CzujkaError) return e.code;
    throw e;
  }
  return "no-error";
}

/** Windows short (8.3) name of an existing path, or null when the volume does not make them. */
function shortName(p: string): string | null {
  if (!win) return null;
  try {
    const { dlopen, FFIType, ptr } = require("bun:ffi") as typeof import("bun:ffi");
    const k = dlopen("kernel32.dll", { GetShortPathNameW: { args: [FFIType.ptr, FFIType.ptr, FFIType.u32], returns: FFIType.u32 } });
    try {
      const src = new Uint16Array([...Array.from(p, (c) => c.charCodeAt(0)), 0]);
      const buf = new Uint16Array(2048);
      const n = k.symbols.GetShortPathNameW(ptr(src), ptr(buf), 2048) as number;
      if (!n || n >= 2048) return null;
      const s = String.fromCharCode(...buf.subarray(0, n));
      return s.toLowerCase() === p.toLowerCase() ? null : s;
    } finally {
      k.close();
    }
  } catch {
    return null;
  }
}

function junction(target: string, at: string): boolean {
  try {
    symlinkSync(target, at, "junction");
    return true;
  } catch {
    return false;
  }
}

describe("T-01: the folder around a registered project", () => {
  test("the attack from the report: express added to svc, scan of the folder above is BLOCKED (project.nested)", async () => {
    const A = m.dir("A");
    const svc = m.dir("A", "svc");
    writeLock(svc, { lodash: "4.17.21" });
    const first = await m.call("scan_project", { path: svc, exposure: "internet", criticality: "high" });
    expect(first.structuredContent.blocked).toBe(false);
    writeLock(svc, { express: "4.0.0" });

    const r = await m.call("scan_project", { path: A });
    expect(r.isError).toBe(false);
    expect(r.structuredContent.blocked).toBe(true);
    expect(r.structuredContent.blockReasons).toContain("project.nested");
    expect(text(r)).not.toContain("PASS:");
    // (3) the new folder takes the strictest settings of the project inside, so its own gate is closed too
    const a = m.modules.engine.getProject(A);
    expect(a.project.exposure).toBe("internet");
    expect(a.project.criticality).toBe("high");
    expect(a.blocked).toBe(true);
    expect(text(r)).toContain("it takes their strictest settings");
    // svc was scanned in the same call: its own status is the state now
    const s = await m.call("project_status", { project: svc });
    expect(s.structuredContent.blocked).toBe(true);
    expect(s.structuredContent.open.P1).toBe(1);
    const st = await m.call("project_status", { project: A });
    expect(st.structuredContent.blocked).toBe(true);
  });

  test("a stricter blockAt inside closes the folder above; the new folder inherits it", async () => {
    const A = m.dir("B");
    const svc = m.dir("B", "svc");
    writeLock(svc, { lodash: "4.17.21" });
    const reg = m.modules.engine.registerProject({ path: svc, kind: "repo", name: "svc", guidelines: { blockAt: "P2" } }, "panel");
    await m.modules.engine.scanProject(reg.id, "panel");
    expect(m.modules.engine.getProject(reg.id).blocked).toBe(false);
    writeLock(svc, { express: "4.0.0" }); // critical on an internal project: P2
    const r = await m.call("scan_project", { path: A });
    expect(r.structuredContent.blocked).toBe(true);
    expect(r.structuredContent.blockReasons).toContain("project.nested");
    expect(m.modules.engine.getProject(A).project.guidelines.blockAt).toBe("P2");
    expect(m.modules.engine.getProject(A).blocked).toBe(true);
  });

  test("an agent cannot register the folder above with milder settings", async () => {
    const A = m.dir("C");
    const svc = m.dir("C", "svc");
    writeLock(svc, { lodash: "4.17.21" });
    await m.call("scan_project", { path: svc, exposure: "internet", criticality: "high" });
    const r = await m.call("scan_project", { path: A, exposure: "local", criticality: "low" });
    expect(r.isError).toBe(false);
    const a = m.modules.engine.getProject(A).project;
    expect(a.exposure).toBe("internet");
    expect(a.criticality).toBe("high");
    expect(text(r)).toContain("exposure local is below a registered project inside (internet)");
  });

  test("project_status without a scan: a project inside that changed since its scan makes the answer BLOCKED (project.nested_stale)", async () => {
    // U-06: freshness is proven only with the scanner's folder list; without it project_status is always stale
    withDirs(m);
    const A = m.dir("D");
    const svc = m.dir("D", "svc");
    writeLock(svc, { lodash: "4.17.21" });
    await m.call("scan_project", { path: svc, exposure: "internet" });
    await m.call("scan_project", { path: A });
    const before = await m.call("project_status", { project: A });
    expect(before.structuredContent.blocked).toBe(false);
    // The agent edits the lockfile and asks for the status instead of scanning.
    writeLock(svc, { express: "4.0.0" });
    const later = new Date(Date.now() + 5_000);
    utimesSync(join(svc, "package-lock.json"), later, later);
    const st = await m.call("project_status", { project: A });
    expect(st.structuredContent.blocked).toBe(true);
    expect(st.structuredContent.blockReasons).toContain("project.nested_stale");
    expect(text(st)).toContain("BLOCKED");
    expect(text(st)).not.toContain("PASS:");
    // a new lockfile in a folder of svc counts too (the folder's time changes)
    await m.call("scan_project", { path: A });
    const fresh = await m.call("project_status", { project: A });
    expect(fresh.structuredContent.blocked).toBe(true); // express is P1 in svc now
    writeLock(svc, { lodash: "4.17.21" });
    await m.call("scan_project", { path: A });
    // the reasons, not only the flag, so a failure says which gate stayed closed
    const clean = (await m.call("project_status", { project: A })).structuredContent;
    expect({ blocked: clean.blocked, blockReasons: clean.blockReasons }).toEqual({ blocked: false, blockReasons: [] });
    mkdirSync(join(svc, "web"));
    writeLock(join(svc, "web"), { express: "4.0.0" });
    utimesSync(svc, later, later);
    const added = await m.call("project_status", { project: A });
    expect(added.structuredContent.blockReasons).toContain("project.nested_stale");
  });

  test("a project inside that was never scanned is scanned by scan_project, and counts as stale for project_status", async () => {
    const A = m.dir("E");
    const svc = m.dir("E", "svc");
    writeLock(svc, { express: "4.0.0" });
    const outer = m.modules.engine.registerProject({ path: A, kind: "repo" }, "panel");
    m.modules.engine.registerProject({ path: svc, kind: "repo", exposure: "internet", criticality: "high" }, "panel");
    await m.modules.engine.scanProject(outer.id, "panel");
    const st = await m.call("project_status", { project: A });
    expect(st.structuredContent.blocked).toBe(true);
    expect(st.structuredContent.blockReasons).toContain("project.nested_stale");
    const r = await m.call("scan_project", { path: A });
    expect(r.structuredContent.blockReasons).toContain("project.nested");
  });
});

describe("N-03 (4): a folder inside a registered project under every spelling of its path", () => {
  test("letter case, trailing separator, 8.3 name and a junction all reach the same project inside the parent and refuse a weaker gate", async () => {
    const mono = m.dir("monorepository-parent");
    writeLock(mono, { express: "4.0.0" });
    await m.call("scan_project", { path: mono, exposure: "internet", name: "Mono" });
    const sub = m.dir("monorepository-parent", "packages", "web-application");
    const variants = [sub, sub + (win ? "\\" : "/"), sub.toUpperCase() === sub ? null : win ? sub.toUpperCase() : null, shortName(sub)].filter((x): x is string => !!x);
    const link = join(m.root, "via-junction");
    if (junction(join(mono, "packages"), link)) variants.push(join(link, "web-application"));
    expect(variants.length).toBeGreaterThanOrEqual(2);
    for (const v of variants) {
      const weaker = await m.call("scan_project", { path: v, exposure: "local" });
      expect(code(weaker)).toBe("guidelines.weakening_refused");
      const ok = await m.call("scan_project", { path: v });
      expect(ok.isError).toBe(false);
      // U-01: the folder is a project of its own inside Mono, with Mono's settings; Mono's gate closes it too
      expect(ok.structuredContent.project.name).toBe("web-application");
      expect(ok.structuredContent.project.exposure).toBe("internet");
      expect(ok.structuredContent.blocked).toBe(true);
      expect(ok.structuredContent.blockReasons).toContain("project.enclosing");
      expect((await m.call("project_status", { project: v })).structuredContent.project.name).toBe("web-application");
    }
    // the parent itself under another spelling is the same project, never a second one
    const short = shortName(mono);
    for (const v of [mono + (win ? "\\" : "/"), ...(win ? [mono.toUpperCase()] : []), ...(short ? [short] : [])]) {
      const r = await m.call("scan_project", { path: v, exposure: "local" });
      expect(code(r)).toBe("guidelines.weakening_refused");
    }
    // Mono and one project inside it, whatever the spelling
    expect(m.modules.engine.listProjects().length).toBe(2);
  });

  test("the folder above, reached through a junction, still sees the registered project inside", async () => {
    const A = m.dir("F");
    const svc = m.dir("F", "svc");
    writeLock(svc, { lodash: "4.17.21" });
    await m.call("scan_project", { path: svc, exposure: "internet" });
    writeLock(svc, { express: "4.0.0" });
    const link = join(m.root, "to-F");
    if (!junction(A, link)) return;
    const r = await m.call("scan_project", { path: link });
    expect(r.structuredContent.blocked).toBe(true);
    expect(r.structuredContent.blockReasons).toContain("project.nested");
  });
});

describe("T-08: a folder that holds the home folder, and paths through REST and the engine", () => {
  const home = homedir();
  const above = dirname(home);
  const root = parse(home).root;
  // A home folder right under the root (/root in a CI container) has the root above it: that answer is path_forbidden.
  const aboveCode = above === root ? "project.path_forbidden" : "project.path_contains_home";

  test("MCP, engine and REST refuse the folder above the home folder and the drive root", async () => {
    if (above === home) return;
    const viaMcp = await m.call("scan_project", { path: above });
    expect(code(viaMcp)).toBe(aboveCode);
    expect(code(await m.call("scan_project", { path: root }))).toBe("project.path_forbidden");
    expect(code(await m.call("scan_project", { path: home }))).toBe("project.path_forbidden");
    expect(errCode(() => m.modules.engine.registerProject({ path: above, kind: "repo" }, "cli"))).toBe(aboveCode);
    expect(errCode(() => m.modules.engine.registerProject({ path: root, kind: "repo" }, "cli"))).toBe("project.path_forbidden");
    const srv = createHttpServer(m.modules, createMcp(m.modules), { port: 0, prepareCacheDir: async (dir) => ({ ok: true, real: dir, actions: [] }) });
    try {
      const token = (await Bun.file(m.modules.core.paths.tokenFile).text()).trim();
      const res = await fetch(`${srv.url}/api/v1/projects`, { method: "POST", headers: { Authorization: `Bearer ${token}`, "Content-Type": "application/json", "X-Czujka": "1" }, body: JSON.stringify({ path: above, kind: "repo" }) });
      expect(res.status).toBe(400);
      expect(((await res.json()) as any).error.code).toBe(aboveCode);
    } finally {
      await srv.stop();
    }
    expect(m.modules.engine.listProjects().length).toBe(0);
  });

  test("a drive that reports itself as a share is never opened: REST folder picker, REST registration, engine", async () => {
    if (!win) return;
    const letter = m.root[0]!.toUpperCase();
    const repo = m.dir("on-share");
    const srv = createHttpServer(m.modules, createMcp(m.modules), { port: 0, prepareCacheDir: async (dir) => ({ ok: true, real: dir, actions: [] }) });
    try {
      const token = (await Bun.file(m.modules.core.paths.tokenFile).text()).trim();
      const H = { Authorization: `Bearer ${token}`, "Content-Type": "application/json", "X-Czujka": "1" };
      setDriveTypesForTest((l) => (l === letter ? 4 : 3)); // 4 = DRIVE_REMOTE: the temp folder's drive "is" a share
      const dirs = await fetch(`${srv.url}/api/v1/fs/dirs?path=${encodeURIComponent(repo)}`, { headers: H });
      expect(dirs.status).toBe(400);
      expect(((await dirs.json()) as any).error.code).toBe("fs.not_local");
      const reg = await fetch(`${srv.url}/api/v1/projects`, { method: "POST", headers: H, body: JSON.stringify({ path: repo, kind: "repo" }) });
      expect(reg.status).toBe(400);
      expect(((await reg.json()) as any).error.code).toBe("path.not_local");
      expect(errCode(() => m.modules.engine.registerProject({ path: repo, kind: "repo" }, "cli"))).toBe("path.not_local");
      // a registered project whose drive turns into a share: the stored spelling (in any letter case, V-02) is found
      // by its text without the disk, any other spelling would need the disk and finds nothing; a scan fails closed
      setDriveTypesForTest(() => 3);
      const p = m.modules.engine.registerProject({ path: repo, kind: "repo" }, "cli");
      setDriveTypesForTest((l) => (l === letter ? 4 : 3));
      expect(m.modules.engine.getProject(repo).project.id).toBe(p.id);
      expect(m.modules.engine.getProject(repo.toUpperCase()).project.id).toBe(p.id);
      expect(errCode(() => m.modules.engine.getProject(join(repo, "x", "..") + "\\."))).toBe("project.not_found");
      const sum = await m.modules.engine.scanProject(p.id, "cli");
      expect(sum.status).toBe("error");
      expect(m.modules.engine.getProject(p.id).blocked).toBe(true);
      expect(m.modules.engine.isStale!(p.id)).toBe(true);
    } finally {
      setDriveTypesForTest(null);
      await srv.stop();
    }
  });

  test("a junction on a local disk that points at a 'share' drive is refused by REST and the engine before it is followed", async () => {
    if (!win) return;
    const link = join(m.root, "to-q");
    if (!junction("Q:\\czujka-no-such-target", link)) return;
    setDriveTypesForTest((l) => (l === "Q" ? 4 : 3));
    expect(errCode(() => m.modules.engine.registerProject({ path: join(link, "repo"), kind: "repo" }, "cli"))).toBe("path.not_local");
    const { listDirs } = await import("../../src/http/fsdirs.ts");
    expect(errCode(() => listDirs(link, "win32"))).toBe("fs.not_local");
    expect(code(await m.call("scan_project", { path: link }))).not.toBe(undefined);
  });
});
