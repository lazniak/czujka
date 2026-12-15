// Mock server smoke test: every endpoint of docs/API.md answers with the right shape, mutations work in memory,
// guards behave like the real server, and every panel file obeys the CSP (no inline scripts or styles).

import { afterAll, describe, expect, test } from "bun:test";
import { readdirSync, readFileSync, statSync } from "node:fs";
import { join, relative, resolve } from "node:path";
import { createMockApp, CSP } from "../../src/ui/dev/mock-server.ts";

const app = createMockApp({ ticker: false, workMs: 0 });
afterAll(() => app.stop());

const BASE = "http://127.0.0.1:47651";
const S = { "X-Czujka-Session": app.devSession };
const H = { "Content-Type": "application/json", "X-Czujka": "1", ...S };

async function call(method: string, path: string, body?: unknown, headers: Record<string, string> = H) {
  const res = await app.fetch(new Request(BASE + "/api/v1" + path, { method, headers: method === "GET" ? S : headers, body: body === undefined || method === "GET" ? undefined : JSON.stringify(body) }));
  const type = res.headers.get("content-type") ?? "";
  const data = type.includes("json") ? await res.json() : null;
  return { status: res.status, data: data as any, res };
}
const get = (p: string) => call("GET", p);

function isPage(d: any) {
  expect(Array.isArray(d.items)).toBe(true);
  expect(typeof d.total).toBe("number");
  expect(typeof d.limit).toBe("number");
  expect(typeof d.offset).toBe("number");
}
const PRIOS = { P1: expect.any(Number), P2: expect.any(Number), P3: expect.any(Number), P4: expect.any(Number) };

describe("read endpoints", () => {
  test("ping, session, overview", async () => {
    expect((await get("/ping")).data).toMatchObject({ name: "czujka", ok: true });
    expect((await get("/session")).data).toMatchObject({ authenticated: true, version: expect.any(String), settings: expect.any(Object) });
    const ov = (await get("/overview")).data;
    expect(ov).toMatchObject({ light: expect.stringMatching(/^(ok|warn|alert|unknown)$/), open: PRIOS, overdue: expect.any(Number), unreadNotifications: expect.any(Number) });
    expect(ov.projects.length).toBeGreaterThan(3);
    expect(ov.feeds).toMatchObject({ total: expect.any(Number), advisories: expect.any(Number), kev: expect.any(Number) });
    expect(ov.selfcheck.status).toMatch(/^(pass|warn|fail|never)$/);
  });

  test("projects, project status, components, SBOM", async () => {
    // Note: Bun's toMatchObject writes the asymmetric matchers into the received object, so values are read first.
    const list = (await get("/projects")).data.items;
    const id = list[0].project.id;
    expect(list[0]).toMatchObject({ project: { id: expect.any(String), name: expect.any(String) }, light: expect.any(String), open: PRIOS, blocked: expect.any(Boolean), top: expect.any(Array) });
    expect((await get("/projects/" + id)).data.project.id).toBe(id);
    const comps = (await get(`/projects/${id}/components?limit=5`)).data;
    isPage(comps);
    expect(comps.items[0]).toMatchObject({ ecosystem: expect.any(String), name: expect.any(String), sourceFile: expect.any(String) });
    const sbom = await get(`/projects/${id}/sbom`);
    expect(sbom.data.bomFormat).toBe("CycloneDX");
    expect(sbom.res.headers.get("content-disposition")).toContain(".cdx.json");
    expect((await get("/projects/prj_nope")).status).toBe(404);
  });

  test("findings list and detail", async () => {
    const page = (await get("/findings?status=open&sort=priority&limit=8")).data;
    isPage(page);
    expect(page.items.length).toBeLessThanOrEqual(8);
    const prios = page.items.map((f: any) => f.priority);
    expect([...prios].sort()).toEqual(prios);
    const f = page.items[0];
    const fid = f.id;
    expect(f).toMatchObject({ id: expect.any(Number), kind: expect.any(String), refId: expect.any(String), priority: "P1", status: "open", reasons: expect.any(Array) });
    const d = (await get("/findings/" + fid)).data;
    expect(d.id).toBe(fid);
    expect("advisory" in d && "rule" in d && "eol" in d).toBe(true);
  });

  test("advisories: search, filters, detail, aliases", async () => {
    const page = (await get("/advisories?q=log4j&limit=10")).data;
    isPage(page);
    expect(page.items[0]).toMatchObject({ id: expect.any(String), aliases: expect.any(Array), kev: expect.any(Boolean), packages: expect.any(Array), localHits: expect.any(Number) });
    expect((await get("/advisories?malicious=true")).data.items.every((a: any) => a.malicious)).toBe(true);
    expect((await get("/advisories?kev=true&severity=critical")).data.items.every((a: any) => a.kev && a.severity === "critical")).toBe(true);
    const a = (await get("/advisories/CVE-2021-44228")).data;
    expect(a.id).toBe("GHSA-jfh8-c2jp-5v3q");
    expect(a).toMatchObject({ affected: expect.any(Array), references: expect.any(Array), links: expect.any(Array), local: expect.any(Array), origin: { licence: expect.any(String) } });
    expect(a.epss).toMatchObject({ score: expect.any(Number), percentile: expect.any(Number) });
    expect((await get("/advisories/CVE-1999-0000")).data.error.code).toBe("advisory.not_found");
  });

  test("packages, check, tech, eol, kev, stats, rules", async () => {
    const p = (await get("/packages/npm/lodash")).data;
    const first = p.advisories[0];
    expect(p).toMatchObject({ ecosystem: "npm", name: "lodash", advisories: expect.any(Array), usedBy: expect.any(Array) });
    expect(first).toMatchObject({ ranges: expect.any(Array), fixed: expect.any(Array) });
    const c = await call("POST", "/check", { packages: [{ ecosystem: "npm", name: "lodash", version: "4.17.20" }, { ecosystem: "npm", name: "event-stream", version: "3.3.6" }, { ecosystem: "Nope", name: "x" }] });
    expect(c.data.items.map((x: any) => x.verdict)).toEqual(["vulnerable", "malicious", "unknown_ecosystem"]);
    expect((await call("POST", "/check", { packages: [] })).data.error.code).toBe("request.invalid");
    expect((await get("/tech?name=nodejs&version=16")).data).toMatchObject({ product: "nodejs", status: "eol" });
    expect((await get("/eol?q=python")).data.items[0].cycles.length).toBeGreaterThan(0);
    isPage((await get("/kev?limit=5")).data);
    expect((await get("/stats")).data).toMatchObject({ advisories: { total: expect.any(Number) }, kev: expect.any(Object), epss: expect.any(Object), local: { openByPriority: PRIOS } });
    expect((await get("/rules")).data.items.length).toBeGreaterThan(0);
  });

  test("feeds, sources, events, notifications, selfcheck, settings, mcp, clients, service, fs", async () => {
    const feeds = (await get("/feeds")).data;
    expect(feeds.items[0]).toMatchObject({ id: expect.any(String), status: expect.any(String), records: expect.any(Number) });
    expect(feeds.cache).toMatchObject({ bytes: expect.any(Number), maxBytes: expect.any(Number) });
    expect((await get("/sources")).data.items.find((s: any) => s.id === "osv")).toMatchObject({ licenceName: expect.any(String), hosts: expect.any(Array) });
    expect((await get("/events?kind=outbound&limit=5")).data.items.every((e: any) => e.kind === "outbound")).toBe(true);
    expect((await get("/notifications?limit=10")).data.items[0]).toMatchObject({ code: expect.any(String), params: expect.any(Object) });
    expect((await get("/selfcheck")).data.items.length).toBeGreaterThan(5);
    expect((await get("/settings")).data["ui.theme"]).toBeDefined();
    expect((await get("/mcp/describe")).data.tools.length).toBeGreaterThan(5);
    expect((await get("/clients")).data.items[0]).toMatchObject({ id: expect.any(String), detected: expect.any(Boolean) });
    expect((await get("/service")).data).toMatchObject({ installed: expect.any(Boolean) });
    expect((await get("/fs/dirs")).data.dirs.length).toBeGreaterThan(0);
    expect((await get("/fs/dirs?path=C:%5CUsers%5Cdemo%5Ccode")).data.dirs.some((d: any) => d.isRepo)).toBe(true);
    expect((await get("/saved-queries")).data.items.length).toBeGreaterThan(0);
  });
});

describe("mutations in memory", () => {
  test("acknowledge, accept risk with limits, undo", async () => {
    const f = (await get("/findings?status=open&limit=1")).data.items[0];
    expect((await call("PATCH", "/findings/" + f.id, { status: "acknowledged" })).data.status).toBe("acknowledged");
    expect((await call("PATCH", "/findings/" + f.id, { status: "ignored", reason: "" , until: "2026-12-31" })).data.error.code).toBe("ignore.reason_required");
    expect((await call("PATCH", "/findings/" + f.id, { status: "ignored", reason: "test", until: "2099-01-01" })).data.error.code).toBe("ignore.until_too_far");
    const until = new Date(Date.now() + 20 * 86_400_000).toISOString().slice(0, 10);
    expect((await call("PATCH", "/findings/" + f.id, { status: "ignored", reason: "Waiting for the vendor", until })).data.status).toBe("ignored");
    expect((await call("PATCH", "/findings/" + f.id, { status: "fixed" })).data.error.code).toBe("finding.status_forbidden");
    expect((await call("PATCH", "/findings/" + f.id, { status: "open" })).data.status).toBe("open");
  });

  test("add, scan, guidelines, ignores, delete a project", async () => {
    expect((await call("POST", "/projects", { path: "" })).data.error.code).toBe("project.path_required");
    expect((await call("POST", "/projects", { path: "C:\\" })).data.error.code).toBe("project.path_forbidden");
    const p = (await call("POST", "/projects", { path: "C:\\Users\\demo\\code\\panel-admina", exposure: "internet", criticality: "high" })).data;
    expect(p).toMatchObject({ name: "panel-admina", exposure: "internet" });
    const scan = (await call("POST", `/projects/${p.id}/scan`, {})).data;
    expect(scan).toMatchObject({ projectId: p.id, status: "ok", components: 3, open: PRIOS });
    const until = new Date(Date.now() + 10 * 86_400_000).toISOString().slice(0, 10);
    expect((await call("PUT", `/projects/${p.id}/guidelines`, { blockAt: "P2", note: "test", ignores: [{ id: "CVE-2024-0001", reason: "test only", until }] })).data.guidelines.blockAt).toBe("P2");
    expect((await call("PUT", `/projects/${p.id}/guidelines`, { blockAt: "P9" })).status).toBe(400);
    expect((await call("POST", `/projects/${p.id}/ignores`, { id: "CVE-2024-0002", reason: "test only", until })).data.guidelines.ignores.length).toBe(2);
    expect((await call("DELETE", `/projects/${p.id}/ignores/CVE-2024-0002`)).data.guidelines.ignores.length).toBe(1);
    expect((await call("PATCH", `/projects/${p.id}`, { name: "Panel admina" })).data.name).toBe("Panel admina");
    expect((await call("DELETE", `/projects/${p.id}`)).status).toBe(204);
    expect((await get(`/projects/${p.id}`)).status).toBe(404);
  });

  test("settings, notifications, feeds, cache, selfcheck, clients, service, saved queries, system scan", async () => {
    expect((await call("PATCH", "/settings", { "ui.theme": "light" })).data["ui.theme"]).toBe("light");
    expect((await call("PATCH", "/settings", { "no.such": 1 })).data.error.code).toBe("settings.unknown_key");
    expect((await call("PATCH", "/settings", { "cache.maxMb": "x" })).data.error.code).toBe("settings.invalid");
    expect((await call("POST", "/notifications/read", {})).status).toBe(204);
    expect((await get("/overview")).data.unreadNotifications).toBe(0);
    expect((await call("PATCH", "/feeds/euvd", { enabled: true })).data.enabled).toBe(true);
    expect((await call("POST", "/feeds/update", { feedId: "nope" })).data.error.code).toBe("feed.not_found");
    expect((await call("POST", "/feeds/cache/clean", {})).data).toMatchObject({ removedFiles: expect.any(Number), freedBytes: expect.any(Number) });
    const snaps = (await get("/db/snapshots")).data;
    expect(snaps.items.length).toBe(2);
    expect(snaps.items[0].applicable).toBe(true);
    expect((await call("POST", "/db/rollback", {})).status).toBe(400);
    expect((await call("POST", "/db/rollback", { confirm: true })).data.feeds).toEqual(snaps.items[0].feeds);
    expect((await get("/db/snapshots")).data.items.length).toBe(1);
    expect((await call("POST", "/selfcheck/run", {})).data.status).toBeDefined();
    expect((await call("POST", "/clients/codex/connect", { transport: "stdio", withInstructions: true })).data.backups.length).toBe(2);
    expect((await call("POST", "/clients/zed/connect", { transport: "stdio" })).data.error.code).toBe("client.not_detected");
    const manual = await call("POST", "/clients/vscode-copilot/connect", { transport: "http" });
    expect(manual.status).toBe(409);
    expect(manual.data.error).toMatchObject({ code: "client.manual", data: { reason: "client.file_foreign", file: expect.any(String), snippet: expect.any(String) } });
    expect((await call("POST", "/clients/codex/disconnect", {})).data.files.length).toBe(1);
    expect((await call("POST", "/service/uninstall", {})).data.installed).toBe(false);
    expect((await call("POST", "/service/install", {})).data.installed).toBe(true);
    const q = (await call("POST", "/saved-queries", { name: "Test", query: "q=x" })).data;
    expect((await call("DELETE", "/saved-queries/" + q.id)).status).toBe(204);
    expect((await call("POST", "/system/scan", {})).data.projectId).toBeDefined();
  });
});

describe("guards like the real server", () => {
  test("mutations need the JSON and X-Czujka headers", async () => {
    expect((await call("POST", "/notifications/read", {}, { "Content-Type": "application/json", ...S })).data.error.code).toBe("request.header_missing");
    expect((await call("POST", "/notifications/read", {}, { "X-Czujka": "1", "Content-Type": "text/plain", ...S })).data.error.code).toBe("request.header_missing");
  });
  test("foreign Host and Origin are refused", async () => {
    const r1 = await app.fetch(new Request("http://evil.example/api/v1/ping"));
    expect(r1.status).toBe(421);
    const r2 = await app.fetch(new Request(BASE + "/api/v1/overview", { headers: { Origin: "https://evil.example" } }));
    expect(r2.status).toBe(403);
  });
  test("unknown path and method", async () => {
    expect((await get("/nope")).data.error.code).toBe("request.not_found");
    expect((await call("DELETE", "/overview")).data.error.code).toBe("request.method_not_allowed");
  });
  test("every request needs the session header, a wrong one is 401, ping answers without", async () => {
    expect((await call("GET", "/overview", undefined, {})).status).toBe(200);
    const none = await app.fetch(new Request(BASE + "/api/v1/overview"));
    expect(none.status).toBe(401);
    expect(((await none.json()) as any).error.code).toBe("auth.required");
    expect((await app.fetch(new Request(BASE + "/api/v1/overview", { headers: { "X-Czujka-Session": "x".repeat(43) } }))).status).toBe(401);
    expect((await app.fetch(new Request(BASE + "/api/v1/ping"))).status).toBe(200);
  });
  test("/login?code=dev answers 302 to /#k=<secret>, a bad code opens nothing, no cookies", async () => {
    app.setLocked(true);
    expect((await get("/overview")).status).toBe(401);
    const bad = await app.fetch(new Request(BASE + "/login?code=nope"));
    expect(bad.status).toBe(302);
    expect(bad.headers.get("location")).not.toContain("k=");
    const login = await app.fetch(new Request(BASE + "/login?code=dev"));
    expect(login.status).toBe(302);
    expect(login.headers.get("set-cookie")).toBeNull();
    const loc = login.headers.get("location") ?? "";
    expect(loc).toMatch(/^\/#k=[A-Za-z0-9_-]{16,128}$/);
    const secret = loc.slice("/#k=".length);
    expect((await app.fetch(new Request(BASE + "/api/v1/overview", { headers: { "X-Czujka-Session": secret } }))).status).toBe(200);
    const out = await app.fetch(new Request(BASE + "/api/v1/logout", { method: "POST", headers: { "Content-Type": "application/json", "X-Czujka": "1", "X-Czujka-Session": secret }, body: "{}" }));
    expect(out.status).toBe(204);
    expect((await app.fetch(new Request(BASE + "/api/v1/overview", { headers: { "X-Czujka-Session": secret } }))).status).toBe(401);
    app.setLocked(false);
  });
  test("SSE opens only with a fresh one-time ticket", async () => {
    expect((await app.fetch(new Request(BASE + "/api/v1/stream"))).status).toBe(401);
    const tk = (await call("POST", "/stream/ticket", {})).data;
    const ticket = String(tk.ticket);
    expect(ticket).toMatch(/^[A-Za-z0-9_-]{16,128}$/);
    expect(tk.expiresInMs).toBe(30_000);
    const r = await app.fetch(new Request(BASE + "/api/v1/stream?ticket=" + ticket));
    expect(r.headers.get("content-type")).toContain("text/event-stream");
    await r.body?.cancel();
    expect((await app.fetch(new Request(BASE + "/api/v1/stream?ticket=" + ticket))).status).toBe(401);
  });
});

describe("mock data has the daemon's shapes", () => {
  test("self-check ids, events and notifications use the real codes and fields", async () => {
    const sc = (await get("/selfcheck")).data;
    expect(sc.items.map((i: any) => i.id)).toContain("canary.malicious");
    expect(sc.items.find((i: any) => i.id === "canary.event_stream").data).toMatchObject({ advisory: "GHSA-mh6f-8j2x-4483" });
    const ev = (await get("/events?limit=200")).data.items;
    const codes = new Set(ev.map((e: any) => e.code));
    expect(codes.has("notify.sent") || codes.has("finding.status")).toBe(false);
    expect(ev.find((e: any) => e.code === "scan.finished").data).toMatchObject({ projectId: expect.any(String), durationMs: expect.any(Number) });
    expect(ev.find((e: any) => e.code === "feed.failed").data).toMatchObject({ feedId: expect.any(String), code: expect.any(String) });
    const n = (await get("/notifications?limit=50")).data.items;
    for (const x of n) expect("project" in x.params || "advisory" in x.params || "feed" in x.params).toBe(false);
    const kev = (await get("/kev?limit=50")).data.items.find((k: any) => k.epss);
    expect(kev.epss).toMatchObject({ score: expect.any(Number), percentile: expect.any(Number) });
  });
});

describe("panel files obey the CSP", () => {
  test("every response carries the CSP and static files get an ETag", async () => {
    for (const p of ["/", "/js/app.js", "/css/app.css", "/manifest.webmanifest"]) {
      const r = await app.fetch(new Request(BASE + p));
      expect(r.status).toBe(200);
      expect(r.headers.get("content-security-policy")).toBe(CSP);
      expect(r.headers.get("etag")).toMatch(/^"[0-9a-f]{32}"$/);
      const again = await app.fetch(new Request(BASE + p, { headers: { "If-None-Match": r.headers.get("etag")! } }));
      expect(again.status).toBe(304);
    }
    expect(CSP).toContain("script-src 'self'");
    expect(CSP).not.toContain("unsafe-inline");
    expect(CSP).not.toContain("unsafe-eval");
  });

  const PUBLIC = resolve(import.meta.dir, "../../src/ui/public");
  const walk = (d: string): string[] => readdirSync(d).flatMap((n) => { const p = join(d, n); return statSync(p).isDirectory() ? walk(p) : [p]; });
  const files = walk(PUBLIC).filter((f) => /\.(html|js|css|svg)$/.test(f));

  test.each(files.map((f) => [relative(PUBLIC, f).replace(/\\/g, "/"), f]))("%s has no inline script, style, handlers or eval", (_name, file) => {
    const src = readFileSync(file as string, "utf8");
    const ext = String(file).split(".").pop();
    if (ext === "html" || ext === "svg") {
      expect(src).not.toMatch(/<script(?![^>]*\bsrc=)[^>]*>/i);
      expect(src).not.toMatch(/<style[\s>]/i);
      expect(src).not.toMatch(/\sstyle\s*=/i);
      expect(src).not.toMatch(/\son[a-z]+\s*=/i);
      expect(src).not.toMatch(/javascript:/i);
    }
    if (ext === "js") {
      expect(src).not.toMatch(/\.innerHTML\s*=|\.outerHTML\s*=|insertAdjacentHTML|document\.write/);
      expect(src).not.toMatch(/\beval\s*\(|new\s+Function\s*\(|setTimeout\(\s*["'`]/);
      expect(src).not.toMatch(/setAttribute\(\s*["'](style|on[a-z]+)["']/);
      expect(src).not.toMatch(/\.style\.(?!setProperty)[a-zA-Z]+\s*=/);
      expect(src).not.toMatch(/https?:\/\/(?!127\.0\.0\.1|localhost)[^"'`\s]*\.(js|css|woff2?)\b/);
    }
    if (ext === "css") {
      expect(src).not.toMatch(/@import\s+url\(\s*["']?https?:/i);
      expect(src).not.toMatch(/url\(\s*["']?https?:/i);
    }
  });
});
