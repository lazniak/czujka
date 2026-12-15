// T-01, U-01: REST answers the same composite gate as MCP scan_project and project_status for a repository that
// holds a blocked registered project; GET /projects carries stale (U-06); reviewBy is for people only.

import { afterEach, beforeEach, describe, expect, test } from "bun:test";
import type { HttpServer } from "../../src/core/contracts.ts";
import { createHttpServer } from "../../src/http/index.ts";
import { createMcp } from "../../src/mcp/index.ts";
import { addAdvisory, range } from "../engine/helpers.ts";
import { realMcp, type RealMcp, withDirs, writeLock } from "../security/real-mcp.ts";

let m: RealMcp;
let srv: HttpServer;
let H: Record<string, string>;

beforeEach(async () => {
  m = realMcp({ scanner: "real" });
  withDirs(m);
  addAdvisory(m.modules.core.db, { id: "GHSA-crit-crit-crit", name: "express", ranges: range("0", "4.20.0"), severity: "critical", cvss: 9.8, summary: "Critical bug in express" });
  srv = createHttpServer(m.modules, createMcp(m.modules), { port: 0, prepareCacheDir: async (dir) => ({ ok: true, real: dir, actions: [] }) });
  const token = (await Bun.file(m.modules.core.paths.tokenFile).text()).trim();
  H = { Authorization: `Bearer ${token}`, "Content-Type": "application/json", "X-Czujka": "1" };
});
afterEach(async () => {
  await srv.stop();
  m.cleanup();
});

const rest = async (method: string, path: string, body?: unknown): Promise<{ status: number; json: any }> => {
  const res = await fetch(`${srv.url}/api/v1${path}`, { method, headers: H, ...(body === undefined ? {} : { body: JSON.stringify(body) }) });
  return { status: res.status, json: res.status === 204 ? null : await res.json() };
};

/** outer (clean, registered by a person) holds svc (express 4.0.0 on the internet, registered by a person). */
async function nestedRepo(): Promise<{ outer: string; svc: string; outerId: string; svcId: string }> {
  const outer = m.dir("outer");
  writeLock(outer, { lodash: "4.17.21" });
  const svc = m.dir("outer", "svc");
  writeLock(svc, { express: "4.0.0" });
  const o = await rest("POST", "/projects", { path: outer, kind: "repo" });
  const s = await rest("POST", "/projects", { path: svc, kind: "repo", exposure: "internet" });
  expect([o.status, s.status]).toEqual([201, 201]);
  return { outer, svc, outerId: o.json.id, svcId: s.json.id };
}

describe("one composite gate for REST and MCP", () => {
  test("POST /projects/:id/scan and scan_project give the same blocked and blockReasons (project.nested)", async () => {
    const r = await nestedRepo();
    const viaRest = await rest("POST", `/projects/${r.outerId}/scan`, {});
    expect(viaRest.status).toBe(200);
    expect(viaRest.json.blocked).toBe(true);
    expect(viaRest.json.ownBlocked).toBe(false);
    expect(viaRest.json.blockReasons).toContain("project.nested");
    expect(viaRest.json.related).toEqual([expect.objectContaining({ id: r.svcId, relation: "inside", blocked: true, stale: false })]);
    expect(viaRest.json.rescanned).toEqual({ enclosing: 0, inside: 1, failed: 0 });
    const viaMcp = (await m.call("scan_project", { path: r.outer })).structuredContent;
    expect(viaMcp.blocked).toBe(viaRest.json.blocked);
    expect(viaMcp.blockReasons).toEqual(viaRest.json.blockReasons);
    // the stored answer: GET /projects/:id gate and project_status agree too
    const got = await rest("GET", `/projects/${r.outerId}`);
    expect(got.json.blocked).toBe(false); // the project's own gate
    expect(got.json.gate.blocked).toBe(true);
    const st = (await m.call("project_status", { project: r.outer })).structuredContent;
    expect(st.blocked).toBe(got.json.gate.blocked);
    expect(st.blockReasons).toEqual(got.json.gate.blockReasons);
    // from inside: the project around passes, the nested one is blocked by its own findings
    const inner = await rest("POST", `/projects/${r.svcId}/scan`, {});
    expect(inner.json.blocked).toBe(true);
    expect(inner.json.blockReasons).toEqual((await m.call("scan_project", { path: r.svc })).structuredContent.blockReasons);
  });

  test("GET /projects and /overview carry stale per repository", async () => {
    const r = await nestedRepo();
    await rest("POST", `/projects/${r.outerId}/scan`, {});
    const list = await rest("GET", "/projects");
    const row = list.json.items.find((x: any) => x.project.id === r.outerId);
    expect(row.stale).toBe(false);
    const ov = await rest("GET", "/overview");
    expect(ov.json.projects.find((x: any) => x.id === r.outerId).stale).toBe(false);
    // a new folder after the scan: the project page proves it stale at once; the list keeps that proof until the
    // next scan (a fresh proof is reused by lists for a few seconds only)
    writeLock(m.dir("outer", "tools"), { lodash: "4.17.21" });
    expect((await rest("GET", `/projects/${r.outerId}`)).json.stale).toBe(true);
    const after = await rest("GET", "/projects");
    expect(after.json.items.find((x: any) => x.project.id === r.outerId).stale).toBe(true);
  });
});

describe("review dates: people set them over REST, agents cannot", () => {
  test("PATCH with reviewBy is taken from a person; GET shows reviews; MCP set_guidelines refuses reviewBy", async () => {
    const r = await nestedRepo();
    const far = await rest("PATCH", `/projects/${r.outerId}`, { guidelines: { blockAt: "never", reviewBy: { blockAt: "2099-01-01" } } });
    expect(far.status).toBe(400);
    expect(far.json.error.code).toBe("review.until_too_far");
    const ok = await rest("PATCH", `/projects/${r.outerId}`, { guidelines: { blockAt: "never" } });
    expect(ok.status).toBe(200);
    const got = await rest("GET", `/projects/${r.outerId}`);
    expect(got.json.reviews).toEqual([{ key: "blockAt", until: expect.stringMatching(/^\d{4}-\d{2}-\d{2}$/), expired: false }]);
    const agent = await m.call("set_guidelines", { project: r.outer, guidelines: { reviewBy: { blockAt: "2027-01-01" } } });
    expect(agent.isError).toBe(true);
    const after = await rest("GET", `/projects/${r.outerId}`);
    expect(after.json.project.guidelines.reviewBy).toEqual(got.json.project.guidelines.reviewBy);
  });
});
