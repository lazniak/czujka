// Token file, one-time login codes, panel sessions, server lifecycle.

import { afterAll, beforeAll, describe, expect, test } from "bun:test";
import { mkdtempSync, rmSync, statSync } from "node:fs";
import { platform, tmpdir } from "node:os";
import { join } from "node:path";
import { CzujkaError } from "../../src/core/types.ts";
import { resolvePaths } from "../../src/core/paths.ts";
import { ensureToken, readToken } from "../../src/http/auth.ts";
import { createHttpServer } from "../../src/http/index.ts";
import { createMcp } from "../../src/mcp/index.ts";
import { makeFixture, start, type Running } from "./fixtures.ts";

describe("token file", () => {
  test("created once, 32 random bytes as base64url, stable, owner-only on POSIX", () => {
    const home = mkdtempSync(join(tmpdir(), "czujka-token-"));
    try {
      const paths = resolvePaths(home);
      expect(readToken(paths)).toBeNull();
      const t = ensureToken(paths);
      expect(t).toMatch(/^[A-Za-z0-9_-]{43}$/);
      expect(Buffer.from(t, "base64url").length).toBe(32);
      expect(ensureToken(paths)).toBe(t);
      expect(readToken(paths)).toBe(t);
      if (platform() !== "win32") expect(statSync(paths.tokenFile).mode & 0o777).toBe(0o600);
      const other = ensureToken(resolvePaths(mkdtempSync(join(tmpdir(), "czujka-token2-"))));
      expect(other).not.toBe(t);
    } finally {
      rmSync(home, { recursive: true, force: true });
    }
  });
});

describe("login with a one-time code (S-06/S-11)", () => {
  let r: Running;
  beforeAll(async () => {
    r = await start();
  });
  afterAll(async () => {
    await r.stop();
  });

  /** Logs in and returns the session secret from the fragment. */
  async function login(): Promise<string> {
    const res = await fetch(`${r.base}/login?code=${r.issueLoginCode()}`, { redirect: "manual" });
    expect(res.status).toBe(302);
    const loc = res.headers.get("location")!;
    expect(loc).toMatch(/^\/#k=[A-Za-z0-9_-]{22}$/);
    return loc.slice("/#k=".length);
  }
  const H = (k: string, extra: Record<string, string> = {}) => ({ "X-Czujka-Session": k, ...extra });

  test("code -> 302 /#k=<secret>, no cookie; the X-Czujka-Session header opens the API as panel", async () => {
    const res = await fetch(`${r.base}/login?code=${r.issueLoginCode()}`, { redirect: "manual" });
    expect(res.status).toBe(302);
    // The secret is in the fragment: never sent to a server, never in a Referer.
    expect(res.headers.get("location")).toMatch(/^\/#k=[A-Za-z0-9_-]{22}$/);
    expect(res.headers.get("set-cookie")).toBeNull();
    const k = res.headers.get("location")!.slice(4);
    expect(Buffer.from(k, "base64url").length).toBe(16);
    const s = await fetch(`${r.base}/api/v1/session`, { headers: H(k) });
    expect(s.status).toBe(200);
    const body = (await s.json()) as Record<string, unknown>;
    expect(body.authenticated).toBe(true);
    expect(body.version).toBe("0.0.1a");
    expect((body.settings as Record<string, unknown>)["mcp.requireToken"]).toBe(true);
    // only the hash is stored
    const stored = r.fx.modules.core.db.query<{ value: string }, []>("SELECT value FROM setting WHERE key = 'auth.sessions'").get()!.value;
    expect(stored).not.toContain(k);
    // actions through the session are attributed to the panel
    await fetch(`${r.base}/api/v1/projects/prj_demo00000001`, { method: "PATCH", headers: H(k, { "X-Czujka": "1", "Content-Type": "application/json" }), body: JSON.stringify({ name: "renamed" }) });
    expect(r.fx.calls).toContain("engine.updateProject:panel");
    // logout revokes
    const out = await fetch(`${r.base}/api/v1/logout`, { method: "POST", headers: H(k, { "X-Czujka": "1", "Content-Type": "application/json" }) });
    expect(out.status).toBe(204);
    expect((await fetch(`${r.base}/api/v1/session`, { headers: H(k) })).status).toBe(401);
  });

  test("a cookie never authenticates; an old-build cookie is deleted", async () => {
    const k = await login();
    const res = await fetch(`${r.base}/api/v1/overview`, { headers: { Cookie: `czujka_session=${k}` } });
    expect(res.status).toBe(401);
    expect(res.headers.get("set-cookie")).toContain("czujka_session=;");
    expect(res.headers.get("set-cookie")).toContain("Max-Age=0");
    // Header plus a stale cookie: works, and the cookie is cleared.
    const both = await fetch(`${r.base}/api/v1/overview`, { headers: H(k, { Cookie: "czujka_session=old" }) });
    expect(both.status).toBe(200);
    expect(both.headers.get("set-cookie")).toContain("Max-Age=0");
  });

  test("a code works once", async () => {
    const code = r.issueLoginCode();
    expect((await fetch(`${r.base}/login?code=${code}`, { redirect: "manual" })).headers.get("location")).toStartWith("/#k=");
    const again = await fetch(`${r.base}/login?code=${code}`, { redirect: "manual" });
    expect(again.status).toBe(302);
    expect(again.headers.get("location")).toBe("/#/locked");
    expect(again.headers.get("set-cookie")).toBeNull();
  });

  test("a code expires after 60 s", async () => {
    const code = r.issueLoginCode();
    r.fx.clock.t += 61_000;
    const res = await fetch(`${r.base}/login?code=${code}`, { redirect: "manual" });
    expect(res.headers.get("location")).toBe("/#/locked");
  });

  test("N-07: sessions roll 12 hours idle, never past 7 days from login", async () => {
    const k = await login();
    r.fx.clock.t += 11 * 3_600_000;
    expect((await fetch(`${r.base}/api/v1/overview`, { headers: H(k) })).status).toBe(200);
    // Used every 11 hours: still valid after 6 days and 21 hours.
    for (let h = 22; h <= 165; h += 11) {
      r.fx.clock.t += 11 * 3_600_000;
      expect((await fetch(`${r.base}/api/v1/overview`, { headers: H(k) })).status).toBe(200);
    }
    // Hard ceiling: 7 days after login, however often it is used.
    r.fx.clock.t += 11 * 3_600_000;
    expect((await fetch(`${r.base}/api/v1/overview`, { headers: H(k) })).status).toBe(401);
    // Idle for 13 hours: gone.
    const idle = await login();
    r.fx.clock.t += 13 * 3_600_000;
    expect((await fetch(`${r.base}/api/v1/overview`, { headers: H(idle) })).status).toBe(401);
  });

  test("at most 20 sessions: the oldest drops out", async () => {
    const first = await login();
    r.fx.clock.t += 1000;
    for (let i = 0; i < 20; i++) {
      await login();
      r.fx.clock.t += 1000;
    }
    expect((await fetch(`${r.base}/api/v1/overview`, { headers: H(first) })).status).toBe(401);
  });

  test("S-06: failed codes cost 250 ms each and never lock out the user", async () => {
    r.fx.clock.t += 120_000;
    const t0 = Date.now();
    for (let i = 0; i < 12; i++) {
      const res = await fetch(`${r.base}/login?code=AAAAAAAAAAAAAAAAAAAAA${i}`, { redirect: "manual" });
      expect(res.headers.get("location")).toBe("/#/locked");
    }
    expect(Date.now() - t0).toBeGreaterThanOrEqual(12 * 240);
    // No global lock: a stranger's guesses do not block the real code.
    const good = await fetch(`${r.base}/login?code=${r.issueLoginCode()}`, { redirect: "manual" });
    expect(good.headers.get("location")).toStartWith("/#k=");
  }, 15_000);

  test("missing code goes to the locked screen", async () => {
    r.fx.clock.t += 120_000;
    const res = await fetch(`${r.base}/login`, { redirect: "manual" });
    expect(res.headers.get("location")).toBe("/#/locked");
  });

  test("login refuses cross-site requests that are not a top-level navigation", async () => {
    const plain = await fetch(`${r.base}/login?code=x`, { redirect: "manual", headers: { "Sec-Fetch-Site": "cross-site" } });
    expect(plain.status).toBe(403);
    const frame = await fetch(`${r.base}/login?code=${r.issueLoginCode()}`, { redirect: "manual", headers: { "Sec-Fetch-Site": "cross-site", "Sec-Fetch-Mode": "navigate", "Sec-Fetch-Dest": "iframe" } });
    expect(frame.status).toBe(403);
    const script = await fetch(`${r.base}/login?code=${r.issueLoginCode()}`, { redirect: "manual", headers: { "Sec-Fetch-Site": "cross-site", "Sec-Fetch-Mode": "no-cors", "Sec-Fetch-Dest": "document" } });
    expect(script.status).toBe(403);
    const withOrigin = await fetch(`${r.base}/login?code=${r.issueLoginCode()}`, { redirect: "manual", headers: { "Sec-Fetch-Site": "cross-site", "Sec-Fetch-Mode": "navigate", "Sec-Fetch-Dest": "document", Origin: "https://evil.example" } });
    expect(withOrigin.status).toBe(403);
  });

  test("czujka open: the browser comes from a local redirect file, a top-level cross-site navigation with a good code logs in", async () => {
    // What Chrome and Firefox send when a file: page redirects to http://127.0.0.1/login?code=...
    const nav = { "Sec-Fetch-Site": "cross-site", "Sec-Fetch-Mode": "navigate", "Sec-Fetch-Dest": "document" };
    const good = await fetch(`${r.base}/login?code=${r.issueLoginCode()}`, { redirect: "manual", headers: nav });
    expect(good.status).toBe(302);
    expect(good.headers.get("location")).toStartWith("/#k=");
    // A wrong code on the same path still ends on the locked screen, and the API stays closed to cross-site requests.
    const bad = await fetch(`${r.base}/login?code=AAAAAAAAAAAAAAAAAAAAAA`, { redirect: "manual", headers: nav });
    expect(bad.headers.get("location")).toBe("/#/locked");
    expect((await fetch(`${r.base}/api/v1/ping`, { headers: nav })).status).toBe(403);
  });

  test("S-11: event stream through a single-use 30 s ticket, never with the session in the URL", async () => {
    const k = await login();
    // The session never travels in a URL: as a query parameter it opens nothing.
    expect((await fetch(`${r.base}/api/v1/stream?k=${k}`)).status).toBe(401);
    expect((await fetch(`${r.base}/api/v1/stream?ticket=${k}`)).status).toBe(401);
    const t = await fetch(`${r.base}/api/v1/stream/ticket`, { method: "POST", headers: H(k, { "X-Czujka": "1", "Content-Type": "application/json" }), body: "{}" });
    expect(t.status).toBe(200);
    const { ticket, expiresInMs } = (await t.json()) as { ticket: string; expiresInMs: number };
    expect(ticket).toMatch(/^[A-Za-z0-9_-]{22}$/);
    expect(expiresInMs).toBe(30_000);
    const ac = new AbortController();
    const s = await fetch(`${r.base}/api/v1/stream?ticket=${ticket}`, { signal: ac.signal });
    expect(s.status).toBe(200);
    ac.abort();
    // Single use.
    expect((await fetch(`${r.base}/api/v1/stream?ticket=${ticket}`)).status).toBe(401);
    // Expired.
    const t2 = (await (await fetch(`${r.base}/api/v1/stream/ticket`, { method: "POST", headers: H(k, { "X-Czujka": "1", "Content-Type": "application/json" }), body: "{}" })).json()) as { ticket: string };
    r.fx.clock.t += 31_000;
    expect((await fetch(`${r.base}/api/v1/stream?ticket=${t2.ticket}`)).status).toBe(401);
    // A ticket needs a session or the token.
    expect((await fetch(`${r.base}/api/v1/stream/ticket`, { method: "POST", headers: { "X-Czujka": "1", "Content-Type": "application/json" }, body: "{}" })).status).toBe(401);
  });
});

describe("lifecycle", () => {
  test("refuses to bind anywhere but 127.0.0.1", () => {
    const fx = makeFixture();
    try {
      expect(() => createHttpServer(fx.modules, createMcp(fx.modules), { port: 0, host: "0.0.0.0" })).toThrow(CzujkaError);
      try {
        createHttpServer(fx.modules, createMcp(fx.modules), { port: 0, host: "0.0.0.0" });
      } catch (e) {
        expect((e as CzujkaError).code).toBe("daemon.bind_refused");
      }
    } finally {
      fx.cleanup();
    }
  });

  test("port in use is daemon.port_in_use", async () => {
    const fx = makeFixture();
    const a = createHttpServer(fx.modules, createMcp(fx.modules), { port: 0 });
    try {
      let err: unknown = null;
      try {
        const b = createHttpServer(fx.modules, createMcp(fx.modules), { port: a.port });
        await b.stop();
      } catch (e) {
        err = e;
      }
      expect(err).toBeInstanceOf(CzujkaError);
      expect((err as CzujkaError).code).toBe("daemon.port_in_use");
    } finally {
      await a.stop();
      fx.cleanup();
    }
  });

  test("stop closes the server and open streams", async () => {
    const r = await start();
    const res = await fetch(`${r.base}/api/v1/stream`, { headers: { Authorization: `Bearer ${r.token}` } });
    expect(res.status).toBe(200);
    const reader = res.body!.getReader();
    await reader.read();
    await r.stop();
    const end = await Promise.race([reader.read().then(() => "ended", () => "ended"), Bun.sleep(3000).then(() => "hung")]);
    expect(end).toBe("ended");
    let refused = false;
    try {
      await fetch(`${r.base}/api/v1/ping`);
    } catch {
      refused = true;
    }
    expect(refused).toBe(true);
  });
});
