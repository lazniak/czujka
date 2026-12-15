// Every REST route from docs/API.md against module doubles: status codes, response shapes, validation.

import { afterAll, beforeAll, describe, expect, test } from "bun:test";
import { mkdirSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { DEFAULT_SETTINGS } from "../../src/core/config.ts";
import { SseHub } from "../../src/http/sse.ts";
import { Bus } from "../../src/core/bus.ts";
import { start, type Running } from "./fixtures.ts";

let r: Running;
beforeAll(async () => {
  r = await start();
});
afterAll(async () => {
  await r.stop();
});

async function call(method: string, path: string, body?: unknown): Promise<{ status: number; json: any; res: Response }> {
  const headers: Record<string, string> = { Authorization: `Bearer ${r.token}` };
  if (method !== "GET") {
    headers["X-Czujka"] = "1";
    headers["Content-Type"] = "application/json";
  }
  const res = await fetch(`${r.base}/api/v1${path}`, { method, headers, body: body === undefined ? undefined : JSON.stringify(body) });
  const text = await res.text();
  return { status: res.status, json: text ? JSON.parse(text) : null, res };
}

describe("projects", () => {
  test("overview and project list", async () => {
    const o = await call("GET", "/overview");
    expect(o.status).toBe(200);
    expect(o.json.light).toBe("alert");
    const l = await call("GET", "/projects");
    expect(Array.isArray(l.json.items)).toBe(true);
    expect(l.json.items[0].project.id).toBe("prj_demo00000001");
  });

  test("create (201), read, update, scan, guidelines, ignores, components, sbom, delete (204)", async () => {
    const c = await call("POST", "/projects", { path: r.fx.projectDir, name: "made", exposure: "internet" });
    expect(c.status).toBe(201);
    const id = c.json.id as string;
    expect(r.fx.calls).toContain("engine.registerProject:cli");
    expect((await call("GET", `/projects/${id}`)).json.project.id).toBe(id);
    expect((await call("PATCH", `/projects/${id}`, { name: "renamed" })).json.name).toBe("renamed");
    const s = await call("POST", `/projects/${id}/scan`);
    expect(s.status).toBe(200);
    expect(s.json).toMatchObject({ projectId: id, status: "ok", blocked: true });
    const g = await call("PUT", `/projects/${id}/guidelines`, { minSeverity: "high", blockAt: "P2", exclude: ["vendor/**"] });
    expect(g.json.guidelines).toEqual({ minSeverity: "high", blockAt: "P2", exclude: ["vendor/**"] });
    const until = new Date(r.fx.clock.t + 30 * 86_400_000).toISOString().slice(0, 10);
    const ig = await call("POST", `/projects/${id}/ignores`, { id: "CVE-2021-23337", reason: "not reachable", until });
    expect(ig.status).toBe(200);
    expect(ig.json.guidelines.ignores[0]).toMatchObject({ id: "CVE-2021-23337", until });
    const del = await call("DELETE", `/projects/${id}/ignores/CVE-2021-23337`);
    expect(del.json.guidelines.ignores).toEqual([]);
    expect((await call("DELETE", `/projects/${id}/ignores/CVE-0000-0000`)).status).toBe(404);
    const comp = await call("GET", `/projects/${id}/components?q=lod&limit=10`);
    expect(comp.json).toMatchObject({ total: 1, limit: 10, offset: 0 });
    const sb = await call("GET", `/projects/${id}/sbom`);
    expect(sb.json.bomFormat).toBe("CycloneDX");
    expect(sb.res.headers.get("content-disposition")).toMatch(/^attachment; filename="czujka-[A-Za-z0-9_-]+\.cdx\.json"$/);
    const d = await call("DELETE", `/projects/${id}`);
    expect(d.status).toBe(204);
    expect((await call("GET", `/projects/${id}`)).status).toBe(404);
  });

  test("validation: repo needs a path, enums, unknown fields, ignore dates", async () => {
    expect((await call("POST", "/projects", { name: "x" })).json).toEqual({ error: { code: "request.invalid", data: { field: "path", reason: "required" } } });
    expect((await call("POST", "/projects", { path: "/x", exposure: "everywhere" })).status).toBe(400);
    expect((await call("POST", "/projects", { path: "/x", evil: 1 })).json.error.data).toEqual({ field: "evil", reason: "unknown_field" });
    expect((await call("PUT", "/projects/prj_demo00000001/guidelines", { blockAt: "P9" })).status).toBe(400);
    const far = new Date(r.fx.clock.t + 200 * 86_400_000).toISOString().slice(0, 10);
    expect((await call("POST", "/projects/prj_demo00000001/ignores", { id: "X", reason: "because", until: far })).json.error.data.reason).toBe("date_too_far");
    expect((await call("POST", "/projects/prj_demo00000001/ignores", { id: "X", reason: "because", until: "2020-01-01" })).json.error.data.reason).toBe("date_in_past");
    expect((await call("POST", "/projects/prj_demo00000001/ignores", { id: "X", reason: "because", until: "2026-02-30" })).json.error.data.reason).toBe("date_expected");
  });

  test("system scan", async () => {
    const s = await call("POST", "/system/scan");
    expect(s.json.projectId).toBe("prj_system000001");
  });
});

describe("folder picker", () => {
  test("lists folder names only, marks repos, skips files and hidden folders", async () => {
    const root = join(r.fx.home, "picker");
    mkdirSync(join(root, "alpha"), { recursive: true });
    mkdirSync(join(root, "beta", ".git"), { recursive: true });
    mkdirSync(join(root, ".hidden"), { recursive: true });
    mkdirSync(join(root, "node_modules"), { recursive: true });
    writeFileSync(join(root, "secret.txt"), "do not list");
    const res = await call("GET", `/fs/dirs?path=${encodeURIComponent(root)}`);
    expect(res.status).toBe(200);
    expect(res.json.dirs.map((d: { name: string }) => d.name)).toEqual(["alpha", "beta"]);
    expect(res.json.dirs.find((d: { name: string }) => d.name === "beta").isRepo).toBe(true);
    expect(JSON.stringify(res.json)).not.toContain("secret.txt");
    expect(typeof res.json.parent).toBe("string");
  });

  test("empty path: drives on Windows, home elsewhere; errors are codes", async () => {
    const res = await call("GET", "/fs/dirs");
    expect(res.status).toBe(200);
    if (process.platform === "win32") {
      expect(res.json.path).toBe("");
      expect(res.json.dirs.some((d: { name: string }) => /^[A-Z]:$/.test(d.name))).toBe(true);
    }
    expect((await call("GET", `/fs/dirs?path=relative/dir`)).json.error.code).toBe("fs.path_invalid");
    expect((await call("GET", `/fs/dirs?path=${encodeURIComponent(join(r.fx.home, "nope"))}`)).json.error.code).toBe("fs.not_found");
  });
});

describe("findings", () => {
  test("list with filters, one, status change", async () => {
    const l = await call("GET", "/findings?project=prj_demo00000001&status=open,acknowledged&priority=P1&kind=vulnerability&overdue=false&sort=due&limit=2&offset=0");
    expect(l.json).toMatchObject({ total: 3, limit: 2, offset: 0 });
    expect(l.json.items).toHaveLength(2);
    const q = JSON.parse(r.fx.calls.filter((c) => c.startsWith("engine.listFindings:")).at(-1)!.slice("engine.listFindings:".length));
    expect(q).toMatchObject({ projectId: "prj_demo00000001", status: ["open", "acknowledged"], priority: ["P1"], kind: ["vulnerability"], overdue: false, sort: "due", limit: 2 });
    expect((await call("GET", "/findings?status=bogus")).status).toBe(400);
    expect((await call("GET", "/findings?limit=201")).json.error.data).toEqual({ field: "limit", reason: "out_of_range" });
    const one = await call("GET", "/findings/2");
    expect(one.json.advisory.id).toBe("GHSA-aaaa-bbbb-cccc");
    expect((await call("GET", "/findings/abc")).status).toBe(400);
    expect((await call("PATCH", "/findings/2", { status: "fixed" })).json.error.code).toBe("finding.status_forbidden");
    expect((await call("PATCH", "/findings/2", { status: "ignored" })).json.error.data).toEqual({ field: "reason", reason: "required" });
    const until = new Date(r.fx.clock.t + 10 * 86_400_000).toISOString().slice(0, 10);
    const ok = await call("PATCH", "/findings/2", { status: "ignored", reason: "behind VPN", until });
    expect(ok.json.status).toBe("ignored");
    expect(r.fx.calls).toContain("engine.setFindingStatus:2:ignored:behind VPN:cli");
  });
});

describe("public data", () => {
  test("advisories, one advisory, package history, check, tech", async () => {
    const a = await call("GET", "/advisories?q=lodash&severity=high,critical&kev=false&epssMin=0.1&sort=published&order=desc&limit=5");
    expect(a.json).toMatchObject({ total: 1, limit: 5 });
    expect((await call("GET", "/advisories?severity=huge")).status).toBe(400);
    expect((await call("GET", "/advisories/CVE-2021-23337")).json.id).toBe("GHSA-aaaa-bbbb-cccc");
    expect((await call("GET", "/advisories/GHSA-none")).json).toEqual({ error: { code: "advisory.not_found", data: {} } });
    expect((await call("GET", "/packages/npm/%40scope%2Fpkg")).json).toMatchObject({ ecosystem: "npm", name: "@scope/pkg" });
    expect((await call("GET", "/packages/Go/github.com/foo/bar")).json).toMatchObject({ ecosystem: "Go", name: "github.com/foo/bar" });
    expect((await call("GET", "/packages/nope/x")).json.error.code).toBe("ecosystem.unknown");
    const ch = await call("POST", "/check", { packages: [{ ecosystem: "npm", name: "lodash", version: "4.17.20" }] });
    expect(ch.json.items[0].verdict).toBe("vulnerable");
    expect((await call("POST", "/check", { packages: Array.from({ length: 501 }, () => ({ ecosystem: "npm", name: "a" })) })).json.error.data.reason).toBe("too_many");
    expect((await call("GET", "/tech?name=nodejs&version=16")).json.status).toBe("eol");
    expect((await call("GET", "/tech")).status).toBe(400);
  });

  test("eol and kev read the public tables", async () => {
    const db = r.fx.modules.core.db;
    db.run("INSERT INTO eol_product (product, label, category, aliases, link) VALUES ('nodejs', 'Node.js', 'lang', '[\"node\"]', 'https://endoflife.date/nodejs')");
    db.run("INSERT INTO eol (product, cycle, release_date, eol_from, is_eol, is_maintained, lts, latest) VALUES ('nodejs', '18', '2022-04-19', '2025-04-30', 1, 0, 1, '18.20.8')");
    db.run("INSERT INTO kev (cve_id, vendor, product, name, date_added, ransomware) VALUES ('CVE-2021-44228', 'Apache', 'Log4j', 'Log4Shell', '2021-12-10', 1)");
    db.run("INSERT INTO epss (cve_id, score, percentile, date) VALUES ('CVE-2021-44228', 0.97, 0.99, '2026-12-01')");
    const e = await call("GET", "/eol?q=node");
    expect(e.json.items[0]).toMatchObject({ product: "nodejs", label: "Node.js" });
    expect(e.json.items[0].cycles[0]).toMatchObject({ cycle: "18", isEol: true, lts: true, latest: "18.20.8" });
    const k = await call("GET", "/kev?q=log4&ransomware=true");
    expect(k.json).toMatchObject({ total: 1, limit: 50, offset: 0 });
    expect(k.json.items[0]).toMatchObject({ cveId: "CVE-2021-44228", ransomware: true, epss: { score: 0.97 } });
    expect((await call("GET", "/kev?q=%25")).json.total).toBe(0);
  });

  test("rules and saved queries", async () => {
    expect((await call("GET", "/rules")).json.items[0].id).toBe("docker.user_root");
    const c = await call("POST", "/saved-queries", { name: "kev npm", query: { kev: true, ecosystem: "npm" } });
    expect(c.status).toBe(201);
    expect((await call("GET", "/saved-queries")).json.items[0]).toMatchObject({ name: "kev npm", query: { kev: true } });
    expect((await call("DELETE", `/saved-queries/${c.json.id}`)).status).toBe(204);
    expect((await call("DELETE", `/saved-queries/${c.json.id}`)).status).toBe(404);
    expect((await call("POST", "/saved-queries", { name: "x", query: "not an object" })).status).toBe(400);
  });
});

describe("feeds, audit, self-check, settings, agents", () => {
  test("feeds and background update (202)", async () => {
    const f = await call("GET", "/feeds");
    expect(f.json).toMatchObject({ busy: false });
    expect(f.json.items).toHaveLength(3);
    expect(f.json.cache).toHaveProperty("maxBytes");
    const u = await call("POST", "/feeds/update", { feedId: "kev", force: true });
    expect(u.status).toBe(202);
    expect(u.json).toEqual({ started: true });
    await Bun.sleep(10);
    expect(r.fx.calls).toContain("feeds.update:kev");
    expect((await call("POST", "/feeds/update", { feedId: "nope" })).status).toBe(404);
    expect((await call("POST", "/feeds/update")).status).toBe(202);
    expect((await call("PATCH", "/feeds/kev", { enabled: false })).json.enabled).toBe(false);
    expect((await call("PATCH", "/feeds/kev", { enabled: "no" })).status).toBe(400);
    expect((await call("POST", "/feeds/cache/clean", { all: true })).json).toEqual({ removedFiles: 0, freedBytes: 0 });
    expect((await call("GET", "/sources")).json).toEqual({ items: [] });
  });

  test("db snapshots and rollback (explicit confirmation, actor recorded)", async () => {
    const s = await call("GET", "/db/snapshots");
    expect(s.json).toMatchObject({ keep: 2, maxAgeDays: 30, bytes: 2048 });
    expect(s.json.items[0]).toMatchObject({ feeds: ["kev"], applicable: true });
    expect((await call("POST", "/db/rollback", {})).status).toBe(400);
    expect((await call("POST", "/db/rollback", { confirm: "yes" })).status).toBe(400);
    expect((await call("POST", "/db/rollback", { confirm: true, extra: 1 })).status).toBe(400);
    expect(r.fx.calls).not.toContain("feeds.rollback:cli");
    const res = await call("POST", "/db/rollback", { confirm: true });
    expect(res.status).toBe(200);
    expect(res.json).toMatchObject({ snapshotId: "1765400000000-0a1b2c3d", feeds: ["kev"], restoredRows: 3 });
    expect(r.fx.calls).toContain("feeds.rollback:cli");
  });

  test("events, notifications, self-check", async () => {
    const e = await call("GET", "/events?kind=admin&limit=10");
    expect(Array.isArray(e.json.items)).toBe(true);
    expect((await call("GET", "/events?kind=bogus")).status).toBe(400);
    expect((await call("GET", "/notifications?unread=true")).json).toEqual({ items: [] });
    expect((await call("POST", "/notifications/read", { ids: [1, 2] })).status).toBe(204);
    expect(r.fx.calls).toContain("engine.markNotificationsRead:[1,2]");
    expect((await call("POST", "/notifications/read", { ids: ["x"] })).status).toBe(400);
    expect((await call("GET", "/selfcheck")).json).toEqual({ status: "never" });
    expect((await call("POST", "/selfcheck/run")).json.status).toBe("pass");
  });

  test("settings: only known keys, validated, change event and audit entry", async () => {
    const all = await call("GET", "/settings");
    expect(Object.keys(all.json).sort()).toEqual(Object.keys(DEFAULT_SETTINGS).sort());
    const seen: string[] = [];
    const off = r.fx.modules.core.bus.on("settings.changed", (p) => seen.push(p.key));
    const ok = await call("PATCH", "/settings", { "ui.theme": "dark", "mcp.maxDetailChars": 800 });
    off();
    expect(ok.json["ui.theme"]).toBe("dark");
    expect(ok.json["mcp.maxDetailChars"]).toBe(800);
    expect(seen.sort()).toEqual(["mcp.maxDetailChars", "ui.theme"]);
    expect((await call("PATCH", "/settings", { "ui.theme": "pink" })).json.error.data).toEqual({ field: "ui.theme", reason: "enum_expected" });
    expect((await call("PATCH", "/settings", { "auth.sessions": [] })).json.error.data.reason).toBe("unknown_setting");
    expect((await call("PATCH", "/settings", { "cache.maxMb": 5 })).json.error.data.reason).toBe("out_of_range");
    expect((await call("PATCH", "/settings", { "cache.dir": "relative" })).json.error.data.reason).toBe("absolute_path_expected");
    const n = r.fx.modules.core.db.query<{ n: number }, []>("SELECT count(*) AS n FROM event WHERE kind='admin' AND code='settings.changed'").get()!.n;
    expect(n).toBeGreaterThanOrEqual(1);
  });

  test("MCP map, clients, service", async () => {
    const d = await call("GET", "/mcp/describe");
    expect(d.json.name).toBe("czujka");
    expect(d.json.tools.map((t: { name: string }) => t.name)[0]).toBe("check_packages");
    expect((await call("GET", "/clients")).json.items[0].id).toBe("claude-code");
    expect((await call("POST", "/clients/claude-code/connect", { transport: "stdio", withInstructions: true })).json).toEqual({ files: ["x"], backups: [] });
    expect((await call("POST", "/clients/claude-code/disconnect")).json).toEqual({ files: ["x"] });
    expect((await call("POST", "/clients/..%2fevil/connect")).status).toBe(400);
    expect((await call("GET", "/service")).json).toMatchObject({ installed: false, running: true });
    expect((await call("POST", "/service/install")).status).toBe(200);
    expect(r.fx.calls).toContain("autostart.install");
  });
});

type Reader = { read(): Promise<{ done: boolean; value?: any }>; cancel(): Promise<void> };
describe("SSE stream", () => {
  async function readUntil(reader: Reader, needle: string, ms = 2000): Promise<string> {
    const dec = new TextDecoder();
    let acc = "";
    const deadline = Date.now() + ms;
    while (!acc.includes(needle) && Date.now() < deadline) {
      const chunk = await Promise.race([reader.read(), Bun.sleep(deadline - Date.now()).then(() => null)]);
      if (!chunk || chunk.done) break;
      acc += dec.decode(chunk.value);
    }
    return acc;
  }

  test("bus events arrive as SSE events; needs auth", async () => {
    expect((await fetch(`${r.base}/api/v1/stream`)).status).toBe(401);
    const ctrl = new AbortController();
    const res = await fetch(`${r.base}/api/v1/stream`, { headers: { Authorization: `Bearer ${r.token}` }, signal: ctrl.signal });
    expect(res.status).toBe(200);
    expect(res.headers.get("content-type")).toContain("text/event-stream");
    expect(res.headers.get("cache-control")).toBe("no-store");
    const reader = res.body!.getReader();
    await readUntil(reader, ": connected");
    r.fx.modules.core.bus.emit("scan.started", { projectId: "prj_demo00000001" });
    const got = await readUntil(reader, "prj_demo00000001");
    expect(got).toContain("event: scan.started\ndata: {\"projectId\":\"prj_demo00000001\"}\n\n");
    ctrl.abort();
  });

  test("S-11, U-17: at most 4 streams per session (a new one closes the oldest), 20 in total, a full pool still admits a new credential", async () => {
    const ctrls: AbortController[] = [];
    const open = async (headers: Record<string, string>) => {
      const c = new AbortController();
      const res = await fetch(`${r.base}/api/v1/stream`, { headers, signal: c.signal });
      ctrls.push(c);
      return res;
    };
    const bearer = { Authorization: `Bearer ${r.token}` };
    const first = await open(bearer);
    expect(first.status).toBe(200);
    const firstReader = first.body!.getReader();
    await readUntil(firstReader, ": connected");
    for (let i = 0; i < 4; i++) {
      const res = await open(bearer);
      expect(res.status).toBe(200);
      await readUntil(res.body!.getReader(), ": connected");
    }
    // The fifth stream of the same owner closed the first one.
    const end = await Promise.race([
      (async () => {
        for (;;) {
          const x = await firstReader.read();
          if (x.done) return "closed";
        }
      })(),
      Bun.sleep(3000).then(() => "open"),
    ]);
    expect(end).toBe("closed");
    // Four more owners (panel sessions) with four streams each: 20 in total.
    const sessions: string[] = [];
    for (let i = 0; i < 5; i++) {
      const loc = (await fetch(`${r.base}/login?code=${r.issueLoginCode()}`, { redirect: "manual" })).headers.get("location")!;
      sessions.push(loc.slice(4));
    }
    for (const k of sessions.slice(0, 4)) {
      for (let i = 0; i < 4; i++) {
        const res = await open({ "X-Czujka-Session": k });
        expect(res.status).toBe(200);
        await readUntil(res.body!.getReader(), ": connected");
      }
    }
    // U-17: the pool is full, yet a fifth session still gets its stream: the oldest stream of the largest owner goes.
    const over = await open({ "X-Czujka-Session": sessions[4]! });
    expect(over.status).toBe(200);
    await readUntil(over.body!.getReader(), ": connected");
    for (const c of ctrls) c.abort();
  });

  test("scan.progress is forwarded as an SSE event with its whole payload (hub in isolation)", async () => {
    const bus = new Bus();
    const hub = new SseHub(bus, 60_000);
    const ctrl = new AbortController();
    const reader = hub.open(new Request("http://127.0.0.1/api/v1/stream", { signal: ctrl.signal })).body!.getReader();
    await readUntil(reader, ": connected");
    bus.emit("scan.progress", { projectId: "prj_demo00000001", phase: "files", done: 12, total: 40, percent: 24 });
    const got = await readUntil(reader, "percent");
    expect(got).toContain('event: scan.progress\ndata: {"projectId":"prj_demo00000001","phase":"files","done":12,"total":40,"percent":24}\n\n');
    ctrl.abort();
  });

  test("ping comment and cleanup (hub in isolation)", async () => {
    const bus = new Bus();
    const hub = new SseHub(bus, 30);
    const ctrl = new AbortController();
    const res = hub.open(new Request("http://127.0.0.1/api/v1/stream", { signal: ctrl.signal }));
    const reader = res.body!.getReader();
    const got = await readUntil(reader, ": ping");
    expect(got).toContain(": ping\n\n");
    expect(hub.count).toBe(1);
    ctrl.abort();
    await Bun.sleep(10);
    expect(hub.count).toBe(0);
  });
});
