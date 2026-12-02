// Round 4 regressions over real HTTP (random port, temporary home), the cache folder rule and drive types.
// U-02: no answer to a panel session carries the token (the client.manual snippet of review 4 included), checked
//       on every route the session can reach, in raw, base64 and hex spellings.
// U-05: the credential is checked again after the body: a request whose body arrives after a rotation or logout
//       is refused (REST and /mcp), and a ticket carries the token generation of its issue.
// U-17: one credential cannot lock the others out of streams and tickets.
// U-11: cache.dir is accepted only when new, empty or marked by Czujka; contents are inspected before any right
//       is changed; names ending in a dot or space are refused; resending the current value changes nothing.
// U-16: unknown and missing drive types are not local; drive types that cannot be read are reported.

import { afterEach, describe, expect, test } from "bun:test";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { connect } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import type { HttpServer, Modules } from "../../src/core/contracts.ts";
import { logEvent, openDb, setSetting } from "../../src/core/db.ts";
import { driveTypeSupport, resolveLocalPath, setDriveTypesForTest } from "../../src/core/localpath.ts";
import { ensureDirs, resolvePaths } from "../../src/core/paths.ts";
import { startDaemon, type Factories } from "../../src/daemon.ts";
import { MAX_TICKETS, MAX_TICKETS_PER_OWNER, pingProof, StreamTickets, tokenNeedles } from "../../src/http/auth.ts";
import { listDirs } from "../../src/http/fsdirs.ts";
import { buildRoutes, type Route } from "../../src/http/routes.ts";
import { CLIENTS, createClients, TOKEN_PLACEHOLDER } from "../../src/platform/clients/index.ts";
import { fakeEnv } from "../../src/platform/env.ts";
import { cacheMarkerFile, prepareCacheDir } from "../../src/platform/harden.ts";
import { createFakeRunner, createRunner } from "../../src/platform/runner.ts";
import { CHECKS, type CheckContext } from "../../src/selfcheck/index.ts";
import { start, type Running } from "../http/fixtures.ts";

const JSONH = { "Content-Type": "application/json", "X-Czujka": "1" };
const WIN = process.platform === "win32";
let r: Running | null = null;
const tmp: string[] = [];
afterEach(async () => {
  setDriveTypesForTest(null);
  if (r) await r.stop();
  r = null;
  for (const d of tmp.splice(0)) rmSync(d, { recursive: true, force: true });
});

function scratch(): string {
  const d = mkdtempSync(join(tmpdir(), "czujka-r4-"));
  tmp.push(d);
  return d;
}

async function login(run: Running): Promise<string> {
  const res = await fetch(`${run.base}/login?code=${run.issueLoginCode()}`, { redirect: "manual" });
  return res.headers.get("location")!.slice("/#k=".length);
}
const S = (k: string, extra: Record<string, string> = {}) => ({ "X-Czujka-Session": k, ...extra });
const B = (run: Running, extra: Record<string, string> = {}) => ({ Authorization: `Bearer ${run.token}`, ...extra });

/** Real client connectors over a temporary home, in place of the fixture's fake ones. */
function realClients(run: Running): string {
  const root = scratch();
  const c = createClients({ env: fakeEnv(root, "win32"), runner: createFakeRunner(), port: () => run.port, token: () => readFileSync(run.fx.modules.core.paths.tokenFile, "utf8").trim() });
  (run.fx.modules.platform as { clients: Modules["platform"]["clients"] }).clients = { list: () => c.list(), connect: (id, o) => c.connect(id, o), disconnect: (id) => c.disconnect(id) };
  return root;
}

function leaks(text: string, token: string): string[] {
  return tokenNeedles(token).filter((n) => text.includes(n));
}

/**
 * Raw HTTP/1.1 request whose body is held back: headers go out at once, the body only when send() is called.
 * Resolves with the status code of the answer.
 */
function heldRequest(port: number, method: string, path: string, headers: Record<string, string>, body: string): { send(): void; status: Promise<number> } {
  const sock = connect(port, "127.0.0.1");
  let buf = "";
  const status = new Promise<number>((resolve, reject) => {
    sock.on("data", (d) => {
      buf += d.toString("utf8");
      const m = /^HTTP\/1\.1 (\d{3})/.exec(buf);
      if (m) {
        resolve(Number(m[1]));
        sock.destroy();
      }
    });
    sock.on("error", reject);
  });
  const head = [`${method} ${path} HTTP/1.1`, `Host: 127.0.0.1:${port}`, `Content-Length: ${Buffer.byteLength(body)}`, "Connection: close", ...Object.entries(headers).map(([k, v]) => `${k}: ${v}`), "", ""].join("\r\n");
  sock.write(head);
  return { send: () => void sock.write(body), status };
}

async function readFor(res: Response, ms: number): Promise<{ ended: boolean; text: string }> {
  const reader = res.body!.getReader();
  const dec = new TextDecoder();
  let text = "";
  const deadline = Date.now() + ms;
  for (;;) {
    const left = deadline - Date.now();
    if (left <= 0) {
      await reader.cancel().catch(() => {});
      return { ended: false, text };
    }
    const x = await Promise.race([reader.read(), new Promise<null>((res) => setTimeout(() => res(null), left))]);
    if (x === null) continue;
    if (x.done) return { ended: true, text };
    text += dec.decode(x.value);
  }
}

// ------------------------------------------------------------------ U-02

describe("U-02: a panel session never receives the token", () => {
  test("the attack of review 4: JetBrains over HTTP gives a placeholder snippet; the token never leaves; settings stay token-only", async () => {
    r = await start();
    realClients(r);
    const k = await login(r);
    const res = await fetch(`${r.base}/api/v1/clients/jetbrains-ai-assistant/connect`, { method: "POST", headers: S(k, JSONH), body: JSON.stringify({ transport: "http" }) });
    const text = await res.text();
    expect(res.status).toBe(409);
    expect(leaks(text, r.token)).toEqual([]);
    const body = JSON.parse(text) as { error: { code: string; data: { snippet: string; tokenPlaceholder: string; command: string } } };
    expect(body.error.code).toBe("client.manual");
    expect(body.error.data.snippet).toContain(`Bearer ${TOKEN_PLACEHOLDER}`);
    expect(body.error.data.tokenPlaceholder).toBe(TOKEN_PLACEHOLDER);
    expect(body.error.data.command).toBe("czujka connect jetbrains-ai-assistant --http");
    // the CLI still gets the real snippet
    const viaToken = await fetch(`${r.base}/api/v1/clients/jetbrains-ai-assistant/connect`, { method: "POST", headers: B(r, JSONH), body: JSON.stringify({ transport: "http" }) });
    expect(await viaToken.text()).toContain(r.token);
    // what the stolen token would have allowed stays closed to the session
    expect((await fetch(`${r.base}/api/v1/settings`, { method: "PATCH", headers: S(k, JSONH), body: JSON.stringify({ "mcp.requireToken": false }) })).status).toBe(403);
  });

  test("a client whose file Czujka writes: HTTP from a session is 403 client.token_required and nothing is written", async () => {
    r = await start();
    const root = realClients(r);
    const k = await login(r);
    const file = join(root, "home", ".mcp.json"); // Visual Studio on Windows
    const res = await fetch(`${r.base}/api/v1/clients/visual-studio/connect`, { method: "POST", headers: S(k, JSONH), body: JSON.stringify({ transport: "http" }) });
    expect(res.status).toBe(403);
    const body = (await res.json()) as { error: { code: string; data: Record<string, unknown> } };
    expect(body.error.code).toBe("client.token_required");
    expect(body.error.data).toEqual({ id: "visual-studio", transport: "http", command: "czujka connect visual-studio --http" });
    expect(existsSync(file)).toBe(false);
    // stdio from the session is fine (no token in it), and the token writes the HTTP entry
    expect((await fetch(`${r.base}/api/v1/clients/visual-studio/connect`, { method: "POST", headers: S(k, JSONH), body: JSON.stringify({ transport: "stdio" }) })).status).toBe(200);
    expect(readFileSync(file, "utf8")).not.toContain(r.token);
    expect((await fetch(`${r.base}/api/v1/clients/visual-studio/connect`, { method: "POST", headers: B(r, JSONH), body: JSON.stringify({ transport: "http" }) })).status).toBe(200);
    expect(readFileSync(file, "utf8")).toContain(r.token);
    // with the token in that file, a session's answers (client list, a later connect) still carry none of it
    for (const [m, p, b] of [["GET", "/api/v1/clients", undefined], ["POST", "/api/v1/clients/visual-studio/connect", { transport: "http" }], ["POST", "/api/v1/clients/visual-studio/disconnect", undefined]] as const) {
      const x = await fetch(`${r.base}${p}`, { method: m, headers: S(k, JSONH), ...(b ? { body: JSON.stringify(b) } : {}) });
      expect(leaks(await x.text(), r.token)).toEqual([]);
    }
  });

  test("generative: every route a session can reach, with the token planted in events, saved queries and the bus, answers without it", async () => {
    r = await start({ ssePingMs: 50 });
    realClients(r);
    const db = r.fx.modules.core.db;
    const tok = r.token;
    const b64 = Buffer.from(tok, "base64url").toString("base64");
    const hex = Buffer.from(tok, "base64url").toString("hex");
    // a module that put the token somewhere by mistake: the last guard must still hold
    logEvent(db, "admin", "test.planted", { a: tok, b: b64, c: hex.toUpperCase(), d: Buffer.from(tok).toString("base64") }, { actor: "daemon" });
    db.run("INSERT INTO saved_query (name, query, created_at) VALUES (?, ?, ?)", [`q ${tok}`, JSON.stringify({ q: hex }), 1]);
    const k = await login(r);
    // another tab's session secret and a live login code must not come back either
    const otherTab = await login(r);
    const code = r.issueLoginCode();

    // every route definition, read from the same table the server uses
    const defs: Route[] = buildRoutes({ modules: { core: { db, now: () => 0 } } } as never);
    const sample = (part: string) => (part === ":id" ? "prj_demo00000001" : part === ":ruleId" ? "1" : part === ":ecosystem" ? "npm" : part === "*name" ? "left-pad" : part);
    const bodies: Record<string, unknown[]> = {
      "POST /api/v1/clients/:id/connect": [{ transport: "http" }, { transport: "stdio" }, {}],
      "PATCH /api/v1/settings": [{ "mcp.requireToken": false }, { "ui.theme": "light" }],
      "POST /api/v1/check": [{ packages: [{ ecosystem: "npm", name: tok, version: "1.0.0" }] }],
      "POST /api/v1/saved-queries": [{ name: "x", query: { t: tok } }],
    };
    let seen = 0;
    for (const def of defs) {
      if (def.auth === "bearer" || def.auth === "none") continue;
      const path = "/" + def.parts.map(sample).join("/");
      const key = `${def.method} /${def.parts.join("/")}`;
      if (def.method === "GET" && path === "/api/v1/stream") continue; // checked below
      const ids = key.startsWith("POST /api/v1/clients/:id") ? CLIENTS.map((c) => c.id) : [null];
      for (const id of ids) {
        const p = id ? path.replace("prj_demo00000001", id) : path;
        for (const b of bodies[key] ?? [def.method === "GET" || def.method === "DELETE" ? undefined : {}]) {
          const res = await fetch(`${r.base}${p}${def.method === "GET" ? `?q=${encodeURIComponent(tok.slice(0, 10))}` : ""}`, { method: def.method, headers: S(k, JSONH), ...(b !== undefined ? { body: JSON.stringify(b) } : {}) });
          const text = await res.text();
          expect({ key, id, leaks: leaks(text, tok), otherTab: text.includes(otherTab), code: text.includes(code) }).toEqual({ key, id, leaks: [], otherTab: false, code: false });
          seen++;
        }
      }
    }
    expect(seen).toBeGreaterThan(defs.length);
    // the event stream of a session: a bus event with the token is scrubbed
    const t = (await (await fetch(`${r.base}/api/v1/stream/ticket`, { method: "POST", headers: S(k, JSONH) })).json()) as { ticket: string };
    const stream = await fetch(`${r.base}/api/v1/stream?ticket=${t.ticket}`);
    setTimeout(() => r!.fx.modules.core.bus.emit("notification" as never, { leak: tok, b64 } as never), 100);
    const out = await readFor(stream, 600);
    expect(out.text).toContain("[redacted]");
    expect(leaks(out.text, tok)).toEqual([]);
    // the guard said so in the audit log
    const ev = db.query<{ n: number }, []>("SELECT count(*) AS n FROM event WHERE code = 'security.token_redacted'").get();
    expect(ev!.n).toBeGreaterThan(0);
  }, 60_000);
});

// ------------------------------------------------------------------ U-05

describe("U-05: the credential is checked again after the body", () => {
  test("the attack of review 4: a ticket request with the old token whose body arrives 9 s after rotation gets 401 and no stream", async () => {
    r = await start();
    const old = r.token;
    const held = heldRequest(r.port, "POST", "/api/v1/stream/ticket", { Authorization: `Bearer ${old}`, ...JSONH }, "{}");
    await Bun.sleep(200);
    const rot = await fetch(`${r.base}/api/v1/auth/token/rotate`, { method: "POST", headers: B(r, JSONH) });
    expect(rot.status).toBe(200);
    await Bun.sleep(9_000);
    held.send();
    expect(await held.status).toBe(401);
    const ev = r.fx.modules.core.db.query<{ n: number }, []>("SELECT count(*) AS n FROM event WHERE code = 'security.credential_expired'").get();
    expect(ev!.n).toBe(1);
    r.token = readFileSync(r.fx.modules.core.paths.tokenFile, "utf8").trim();
  }, 20_000);

  test("PATCH mcp.requireToken=false with the old token, PATCH from a session after its logout, and /mcp with the old token: all 401, nothing changed", async () => {
    r = await start();
    const k = await login(r);
    const old = r.token;
    const patchOld = heldRequest(r.port, "PATCH", "/api/v1/settings", { Authorization: `Bearer ${old}`, ...JSONH }, JSON.stringify({ "mcp.requireToken": false }));
    const mcpOld = heldRequest(r.port, "POST", "/mcp", { Authorization: `Bearer ${old}`, "Content-Type": "application/json", Accept: "application/json, text/event-stream" }, JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/list" }));
    const sessionPatch = heldRequest(r.port, "PATCH", "/api/v1/settings", { "X-Czujka-Session": k, ...JSONH }, JSON.stringify({ "ui.theme": "light" }));
    await Bun.sleep(150);
    expect((await fetch(`${r.base}/api/v1/logout`, { method: "POST", headers: S(k, JSONH) })).status).toBe(204);
    expect((await fetch(`${r.base}/api/v1/auth/token/rotate`, { method: "POST", headers: B(r, JSONH) })).status).toBe(200);
    for (const h of [patchOld, mcpOld, sessionPatch]) h.send();
    expect(await patchOld.status).toBe(401);
    expect(await mcpOld.status).toBe(401);
    expect(await sessionPatch.status).toBe(401);
    expect(r.fx.modules.core.setting("mcp.requireToken")).toBe(true);
    expect(r.fx.modules.core.setting("ui.theme")).not.toBe("light");
    r.token = readFileSync(r.fx.modules.core.paths.tokenFile, "utf8").trim();
  });

  test("a ticket keeps the token generation of its issue; the stream it opens dies with that generation", async () => {
    const t = new StreamTickets(() => 0);
    const { ticket } = t.issue("token", 7);
    expect(t.redeem(ticket)).toEqual({ owner: "token", gen: 7 });
    r = await start({ ssePingMs: 40 });
    const tk = (await (await fetch(`${r.base}/api/v1/stream/ticket`, { method: "POST", headers: B(r, JSONH) })).json()) as { ticket: string };
    const s = await fetch(`${r.base}/api/v1/stream?ticket=${tk.ticket}`);
    expect(s.status).toBe(200);
    expect((await fetch(`${r.base}/api/v1/auth/token/rotate`, { method: "POST", headers: B(r, JSONH) })).status).toBe(200);
    expect((await readFor(s, 2000)).ended).toBe(true);
    r.token = readFileSync(r.fx.modules.core.paths.tokenFile, "utf8").trim();
  });
});

// ------------------------------------------------------------------ U-17

describe("U-17: one credential cannot lock out the others", () => {
  test("5 sessions with 4 streams each: the token still opens a stream (review 4 got 429)", async () => {
    r = await start({ ssePingMs: 1000 });
    const ctrls: AbortController[] = [];
    const open = async (headers: Record<string, string>) => {
      const c = new AbortController();
      ctrls.push(c);
      return fetch(`${r!.base}/api/v1/stream`, { headers, signal: c.signal });
    };
    for (let s = 0; s < 5; s++) {
      const k = await login(r);
      for (let i = 0; i < 4; i++) expect((await open(S(k))).status).toBe(200);
    }
    const mine = await open(B(r));
    expect(mine.status).toBe(200);
    for (const c of ctrls) c.abort();
  });

  test("205 tickets of one session do not push out another session's waiting ticket", async () => {
    r = await start();
    const a = await login(r);
    const b = await login(r);
    const theirs = (await (await fetch(`${r.base}/api/v1/stream/ticket`, { method: "POST", headers: S(b, JSONH) })).json()) as { ticket: string };
    for (let i = 0; i < 205; i++) await fetch(`${r.base}/api/v1/stream/ticket`, { method: "POST", headers: S(a, JSONH) });
    const c = new AbortController();
    const res = await fetch(`${r.base}/api/v1/stream?ticket=${theirs.ticket}`, { signal: c.signal });
    expect(res.status).toBe(200);
    c.abort();
  });

  test("tickets: per-owner cap, and a full pool loses a ticket of the largest owner", () => {
    const t = new StreamTickets(() => 0);
    for (let i = 0; i < 50; i++) t.issue("s:a");
    expect(t.countOf("s:a")).toBe(MAX_TICKETS_PER_OWNER);
    for (let o = 0; o < MAX_TICKETS / MAX_TICKETS_PER_OWNER + 2; o++) for (let i = 0; i < MAX_TICKETS_PER_OWNER; i++) t.issue(`s:${o}`);
    const late = t.issue("token");
    expect(t.redeem(late.ticket)?.owner).toBe("token");
  });
});

// ------------------------------------------------------------------ U-11

const USER = "S-1-5-21-1111111111-2222222222-3333333333-1001";
const OTHER = "S-1-5-21-9999999999-8888888888-7777777777-1002";

/** Windows through a fake runner. lines(root): the tree listing PowerShell would print for that root. */
function treeRunner(lines: (root: string) => string[], icaclsCode = 0) {
  return createFakeRunner((c) => {
    if (c.cmd.endsWith("whoami.exe")) return { stdout: `"pc\\user","${USER}"` };
    if (c.cmd.endsWith("icacls.exe")) return { code: icaclsCode };
    if (c.cmd.endsWith("powershell.exe")) return { stdout: c.opts.env!.CZUJKA_ACL_PATHS!.split("|").flatMap(lines).join("\r\n") };
    return {};
  });
}
const mine = (p: string) => [`O|${p}|${USER}`, `A|${p}|${USER}|Allow|2032127`];

describe("U-11: cache folder", () => {
  test("a non-empty folder Czujka never accepted is refused before any right changes", async () => {
    const root = scratch();
    const dir = join(root, "shared");
    mkdirSync(join(dir, "feeds"), { recursive: true });
    writeFileSync(join(dir, "feeds", "osv-npm.zip"), "x");
    const run = treeRunner(mine);
    const res = await prepareCacheDir(dir, run, fakeEnv(root, "win32"), { markerFile: join(root, "marks.json") });
    expect(!res.ok && res.reason).toBe("not_empty");
    expect(run.calls.length).toBe(0); // no whoami, no ACL read, no icacls
  });

  test("review 4 (U-11a): a marked folder whose feeds subfolder others may write is refused, untouched", async () => {
    const root = scratch();
    const marks = join(root, "marks.json");
    const dir = join(root, "cache");
    const first = await prepareCacheDir(dir, treeRunner(mine), fakeEnv(root, "win32"), { markerFile: marks });
    expect(first.ok).toBe(true);
    mkdirSync(join(dir, "feeds"));
    writeFileSync(join(dir, "feeds", "a.zip"), "x");
    const feeds = join(dir, "feeds");
    const run = treeRunner((p) => [...mine(p), `O|${feeds}|${USER}`, `A|${feeds}|S-1-1-0|Allow|2032127`]);
    const res = await prepareCacheDir(dir, run, fakeEnv(root, "win32"), { markerFile: marks });
    expect(!res.ok && res.reason).toBe("insecure");
    expect(!res.ok && res.insecure).toEqual([`${feeds} (writable by S-1-1-0)`]);
    expect(run.calls.some((c) => c.cmd.endsWith("icacls.exe"))).toBe(false);
    // a foreign owner deep inside: the same
    const owned = await prepareCacheDir(dir, treeRunner((p) => [...mine(p), `O|${feeds}\\a.zip|${OTHER}`]), fakeEnv(root, "win32"), { markerFile: marks });
    expect(!owned.ok && owned.reason).toBe("insecure");
    // clean contents: accepted again
    expect((await prepareCacheDir(dir, treeRunner(mine), fakeEnv(root, "win32"), { markerFile: marks })).ok).toBe(true);
  });

  test("a link or junction inside a marked folder is refused", async () => {
    if (!WIN) return;
    const root = scratch();
    const marks = join(root, "marks.json");
    const dir = join(root, "cache");
    expect((await prepareCacheDir(dir, treeRunner(mine), fakeEnv(root, "win32"), { markerFile: marks })).ok).toBe(true);
    const elsewhere = join(root, "elsewhere");
    mkdirSync(elsewhere);
    try {
      symlinkSync(elsewhere, join(dir, "feeds"), "junction");
    } catch {
      return;
    }
    const res = await prepareCacheDir(dir, treeRunner(mine), fakeEnv(root, "win32"), { markerFile: marks });
    expect(!res.ok && res.reason).toBe("insecure");
    expect(!res.ok && res.insecure[0]).toContain("(link)");
  });

  test("review 4 (U-11b): names ending in a dot or a space are refused", async () => {
    if (!WIN) return;
    const root = scratch();
    for (const bad of ["X. ", "X.", "cache "]) {
      const res = await prepareCacheDir(join(root, bad), treeRunner(mine), fakeEnv(root, "win32"));
      expect(!res.ok && res.reason).toBe("path_invalid");
      expect(existsSync(join(root, bad))).toBe(false);
    }
    expect(() => resolveLocalPath(`${root}\\x.\\y`)).toThrow();
  });

  test("real icacls (Windows): an existing non-empty folder with an Everyone entry is refused and its ACL is not changed", async () => {
    if (!WIN) return;
    const root = scratch();
    const dir = join(root, "shared");
    mkdirSync(join(dir, "feeds"), { recursive: true });
    writeFileSync(join(dir, "feeds", "a.zip"), "x");
    const runner = createRunner();
    const icacls = join(process.env.SystemRoot ?? "C:\\Windows", "System32", "icacls.exe");
    expect((await runner.run(icacls, [join(dir, "feeds"), "/grant", "*S-1-1-0:(OI)(CI)F"], { timeoutMs: 30_000 })).code).toBe(0);
    const before = (await runner.run(icacls, [dir], { timeoutMs: 30_000 })).stdout;
    const res = await prepareCacheDir(dir, runner, fakeEnv(root, "win32", { vars: { SystemRoot: process.env.SystemRoot ?? "C:\\Windows" } }), { markerFile: join(root, "marks.json") });
    expect(!res.ok && res.reason).toBe("not_empty");
    expect((await runner.run(icacls, [dir], { timeoutMs: 30_000 })).stdout).toBe(before);
    // marked (as if Czujka had used it), the foreign writer in feeds is found by the real ACL read
    writeFileSync(join(root, "marks.json"), JSON.stringify([resolveLocalPath(dir)]));
    const marked = await prepareCacheDir(dir, runner, fakeEnv(root, "win32", { vars: { SystemRoot: process.env.SystemRoot ?? "C:\\Windows" } }), { markerFile: join(root, "marks.json") });
    expect(!marked.ok && marked.reason).toBe("insecure");
    expect((await runner.run(icacls, [dir], { timeoutMs: 30_000 })).stdout).toBe(before);
  }, 60_000);

  test("real icacls (Windows): a new folder is created, tightened and accepted; filled by Czujka, it is accepted again", async () => {
    if (!WIN) return;
    const root = scratch();
    const marks = join(root, "marks.json");
    const dir = join(root, "new", "cache");
    const env = fakeEnv(root, "win32", { vars: { SystemRoot: process.env.SystemRoot ?? "C:\\Windows" } });
    const runner = createRunner();
    const first = await prepareCacheDir(dir, runner, env, { markerFile: marks });
    expect(first.ok).toBe(true);
    mkdirSync(join(dir, "feeds"));
    writeFileSync(join(dir, "feeds", "osv-npm.zip"), "x");
    const again = await prepareCacheDir(dir, runner, env, { markerFile: marks });
    expect(again.ok).toBe(true);
  }, 60_000);

  test("review 4 (U-11d): the current value sent back by a session is a no-op, nothing is re-resolved", async () => {
    const seen: string[] = [];
    r = await start({ prepareCacheDir: async (dir) => (seen.push(dir), { ok: true, real: dir, actions: [] }) });
    const dir = join(tmpdir(), "czujka-r4-cache-current");
    expect((await fetch(`${r.base}/api/v1/settings`, { method: "PATCH", headers: B(r, JSONH), body: JSON.stringify({ "cache.dir": dir }) })).status).toBe(200);
    const k = await login(r);
    const res = await fetch(`${r.base}/api/v1/settings`, { method: "PATCH", headers: S(k, JSONH), body: JSON.stringify({ "cache.dir": dir, "ui.theme": "light" }) });
    expect(res.status).toBe(200);
    expect(seen).toEqual([dir]);
    expect(r.fx.modules.core.setting("cache.dir")).toBe(dir);
  });
});

// ------------------------------------------------------------------ U-16

describe("U-16: drive types", () => {
  test("unknown (0) and missing (1) drives are not local; a remote drive stays refused", () => {
    if (!WIN) return;
    const here = scratch();
    for (const [type, reason] of [
      [0, "drive_unknown"],
      [1, "drive_missing"],
      [4, "mapped_drive"],
    ] as const) {
      setDriveTypesForTest(() => type);
      let got: unknown = null;
      try {
        resolveLocalPath(here);
      } catch (e) {
        got = (e as { code: string; data: { reason: string } }).data.reason;
      }
      expect(got).toBe(reason);
    }
    setDriveTypesForTest(() => 3);
    expect(resolveLocalPath(here).toLowerCase()).toBe(here.toLowerCase());
  });

  test("the folder browser refuses an unknown drive; a .git junction is seen without being followed", async () => {
    if (!WIN) return;
    r = await start();
    const k = await login(r);
    const here = scratch();
    mkdirSync(join(here, "repo"));
    let made = true;
    try {
      symlinkSync("Q:\\czujka-no-such-share", join(here, "repo", ".git"), "junction");
    } catch {
      made = false;
    }
    setDriveTypesForTest((l) => (l === "Q" ? 4 : 3));
    if (made) expect(listDirs(here).dirs.find((d) => d.name === "repo")?.isRepo).toBe(true);
    setDriveTypesForTest(() => 0);
    const res = await fetch(`${r.base}/api/v1/fs/dirs?path=${encodeURIComponent(here)}`, { headers: S(k) });
    expect(res.status).toBe(400);
    expect(((await res.json()) as { error: { code: string } }).error.code).toBe("fs.not_local");
  });

  test("drive types that cannot be read: paths still work, the self-check warns, the daemon records it once", async () => {
    if (!WIN) return;
    setDriveTypesForTest("unavailable");
    expect(driveTypeSupport()).toBe("unavailable");
    const here = scratch();
    expect(resolveLocalPath(here).toLowerCase()).toBe(here.toLowerCase());
    const check = CHECKS.find((c) => c.id === "paths.drive_type")!;
    expect((await check.run({} as CheckContext)).status).toBe("warn");

    const TOKEN = "t".repeat(43);
    const factories: Partial<Factories> = {
      createFeeds: () => ({ startScheduler() {}, stopScheduler() {}, isBusy: () => false, updateAll: async () => [], list: () => [], outbound: { allowedHosts: () => [] } }) as unknown as Modules["feeds"],
      createScanner: () => ({}) as Modules["scanner"],
      createEngine: () => ({ start() {}, stop() {} }) as unknown as Modules["engine"],
      createUi: () => ({ asset: () => null }),
      createMcp: () => ({ handle: async () => null, describe: () => ({}) as never }),
      createHttpServer: () => {
        const s = Bun.serve({ hostname: "127.0.0.1", port: 0, fetch: (req): Response => Response.json({ name: "czujka", ok: true, proof: pingProof(TOKEN, new URL(req.url).searchParams.get("nonce") ?? "", s.port!) }) });
        return { port: s.port!, url: `http://127.0.0.1:${s.port}`, stop: async () => void s.stop(true), issueLoginCode: () => "x" } satisfies HttpServer;
      },
      ensureToken: (p) => {
        writeFileSync(p.tokenFile, TOKEN);
        return TOKEN;
      },
    };
    const home = join(scratch(), "home");
    const d = await startDaemon({ home, port: 0, handleSignals: false, initialUpdate: false, logToStderr: false, stopPollMs: 20, factories, platform: { env: fakeEnv(home, "linux"), runner: createFakeRunner() }, selfcheck: { firstDelayMs: 60_000 } });
    try {
      const n = d.modules.core.db.query<{ n: number }, []>("SELECT count(*) AS n FROM event WHERE code = 'daemon.drive_type_unavailable'").get();
      expect(n!.n).toBe(1);
    } finally {
      await d.stop();
    }
  });
});

// ------------------------------------------------------------------ U-11 at daemon start

describe("U-11: the daemon start", () => {
  test("a stored cache.dir that is not empty and not marked is not used: default folder, daemon.cache_rejected not_empty", async () => {
    const root = scratch();
    const home = join(root, "home");
    const outside = join(root, "shared-cache");
    mkdirSync(join(outside, "feeds"), { recursive: true });
    writeFileSync(join(outside, "feeds", "planted.zip"), "x");
    const paths = resolvePaths(home, join(home, "cache"));
    ensureDirs(paths);
    const db = openDb({ file: paths.db });
    setSetting(db, "cache.dir", outside);
    db.close();
    const TOKEN = "t".repeat(43);
    const d = await startDaemon({
      home,
      port: 0,
      handleSignals: false,
      initialUpdate: false,
      logToStderr: false,
      stopPollMs: 20,
      factories: {
        createFeeds: () => ({ startScheduler() {}, stopScheduler() {}, isBusy: () => false, updateAll: async () => [], list: () => [], outbound: { allowedHosts: () => [] } }) as unknown as Modules["feeds"],
        createScanner: () => ({}) as Modules["scanner"],
        createEngine: () => ({ start() {}, stop() {} }) as unknown as Modules["engine"],
        createUi: () => ({ asset: () => null }),
        createMcp: () => ({ handle: async () => null, describe: () => ({}) as never }),
        createHttpServer: () => {
          const s = Bun.serve({ hostname: "127.0.0.1", port: 0, fetch: (req): Response => Response.json({ name: "czujka", ok: true, proof: pingProof(TOKEN, new URL(req.url).searchParams.get("nonce") ?? "", s.port!) }) });
          return { port: s.port!, url: `http://127.0.0.1:${s.port}`, stop: async () => void s.stop(true), issueLoginCode: () => "x" } satisfies HttpServer;
        },
        ensureToken: (p) => {
          writeFileSync(p.tokenFile, TOKEN);
          return TOKEN;
        },
      },
      platform: { env: fakeEnv(root, "win32"), runner: treeRunner(mine) },
      selfcheck: { firstDelayMs: 60_000 },
    });
    try {
      expect(d.modules.core.setting("cache.dir")).toBe("");
      const ev = d.modules.core.db.query<{ data: string }, []>("SELECT data FROM event WHERE code = 'daemon.cache_rejected'").get();
      expect(JSON.parse(ev!.data).reason).toBe("not_empty");
      expect(existsSync(cacheMarkerFile(paths))).toBe(false);
    } finally {
      await d.stop();
    }
  });
});
