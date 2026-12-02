// Security gates of the HTTP server: every request passes method, Host, Origin, fetch metadata, body size,
// authentication and the state-changing header checks, in that order.

import { afterAll, beforeAll, describe, expect, test } from "bun:test";
import { connect } from "node:net";
import { LIMITS } from "../../src/core/config.ts";
import { CSP } from "../../src/http/respond.ts";
import { start, type Running } from "./fixtures.ts";

let r: Running;
beforeAll(async () => {
  r = await start();
});
afterAll(async () => {
  await r.stop();
});

/** Raw HTTP/1.1 request, so Host and other headers are exactly what the test says. */
function raw(port: number, text: string): Promise<{ status: number; headers: Record<string, string>; body: string }> {
  return new Promise((resolve, reject) => {
    const sock = connect(port, "127.0.0.1");
    let buf = "";
    sock.setEncoding("utf8");
    sock.on("data", (d) => (buf += d));
    sock.on("error", reject);
    sock.on("end", () => {
      const [head = "", ...rest] = buf.split("\r\n\r\n");
      const lines = head.split("\r\n");
      const status = Number(lines[0]?.split(" ")[1]);
      const headers: Record<string, string> = {};
      for (const l of lines.slice(1)) {
        const i = l.indexOf(":");
        if (i > 0) headers[l.slice(0, i).toLowerCase()] = l.slice(i + 1).trim();
      }
      resolve({ status, headers, body: rest.join("\r\n\r\n") });
    });
    sock.write(text.replace(/\n/g, "\r\n") + "\r\n\r\n");
  });
}

const auth = () => ({ Authorization: `Bearer ${r.token}` });
const host = () => `127.0.0.1:${r.port}`;

function securityEvents(code: string): number {
  return r.fx.modules.core.db.query<{ n: number }, [string]>("SELECT count(*) AS n FROM event WHERE kind = 'security' AND code = ?").get(code)?.n ?? 0;
}

describe("headers on every response", () => {
  test("API answer carries the full security header set and no CORS or Server header", async () => {
    const res = await fetch(`${r.base}/api/v1/ping`);
    expect(res.status).toBe(200);
    expect(await res.json()).toEqual({ name: "czujka", version: "0.0.1a", ok: true });
    expect(res.headers.get("content-security-policy")).toBe(CSP);
    expect(res.headers.get("x-content-type-options")).toBe("nosniff");
    expect(res.headers.get("referrer-policy")).toBe("no-referrer");
    expect(res.headers.get("cross-origin-opener-policy")).toBe("same-origin");
    expect(res.headers.get("cross-origin-resource-policy")).toBe("same-origin");
    expect(res.headers.get("x-frame-options")).toBe("DENY");
    expect(res.headers.get("cache-control")).toBe("no-store");
    expect(res.headers.get("server")).toBeNull();
    for (const [k] of res.headers) expect(k.startsWith("access-control-")).toBe(false);
  });

  test("CSP matches ARCHITEKTURA section 7 exactly", () => {
    expect(CSP).toBe("default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; font-src 'self'; connect-src 'self'; manifest-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'");
  });

  test("panel file: ETag, no-cache, CSP, 304 on match", async () => {
    const res = await fetch(`${r.base}/`);
    expect(res.status).toBe(200);
    expect(res.headers.get("content-type")).toContain("text/html");
    expect(res.headers.get("etag")).toBe('"html1"');
    expect(res.headers.get("cache-control")).toBe("no-cache");
    expect(res.headers.get("content-security-policy")).toBe(CSP);
    const again = await fetch(`${r.base}/`, { headers: { "If-None-Match": '"html1"' } });
    expect(again.status).toBe(304);
    const missing = await fetch(`${r.base}/missing.png`);
    expect(missing.status).toBe(404);
  });
});

describe("method gate", () => {
  test("OPTIONS is always 405 and never answers CORS preflight", async () => {
    for (const path of ["/api/v1/ping", "/mcp", "/"]) {
      const res = await fetch(`${r.base}${path}`, { method: "OPTIONS", headers: { Origin: "https://evil.example", "Access-Control-Request-Method": "POST" } });
      expect(res.status).toBe(405);
      expect(res.headers.get("access-control-allow-origin")).toBeNull();
    }
  });

  test("unknown methods are refused", async () => {
    const res = await raw(r.port, `TRACE /api/v1/ping HTTP/1.1\nHost: ${host()}\nConnection: close`);
    expect(res.status).toBe(405);
  });

  test("wrong method on a known route is 405 with Allow", async () => {
    const res = await fetch(`${r.base}/api/v1/overview`, { method: "DELETE", headers: { ...auth(), "X-Czujka": "1", "Content-Type": "application/json" } });
    expect(res.status).toBe(405);
    expect(res.headers.get("allow")).toContain("GET");
  });
});

describe("Host gate (DNS rebinding)", () => {
  test("foreign Host is 421 and logged", async () => {
    const before = securityEvents("security.host_rejected");
    const res = await raw(r.port, `GET /api/v1/ping HTTP/1.1\nHost: evil.example:${r.port}\nConnection: close`);
    expect(res.status).toBe(421);
    expect(JSON.parse(res.body)).toEqual({ error: { code: "security.host_rejected", data: {} } });
    expect(securityEvents("security.host_rejected")).toBe(before + 1);
  });

  test("right name with the wrong port, and a missing port, are refused", async () => {
    expect((await raw(r.port, `GET /api/v1/ping HTTP/1.1\nHost: 127.0.0.1:1\nConnection: close`)).status).toBe(421);
    expect((await raw(r.port, `GET /api/v1/ping HTTP/1.1\nHost: localhost\nConnection: close`)).status).toBe(421);
  });

  test("all three allowed names pass", async () => {
    for (const h of ["127.0.0.1", "localhost", "czujka.localhost", "LOCALHOST"]) {
      const res = await raw(r.port, `GET /api/v1/ping HTTP/1.1\nHost: ${h}:${r.port}\nConnection: close`);
      expect(res.status).toBe(200);
    }
  });

  test("the MCP endpoint applies the same Host gate", async () => {
    const res = await raw(r.port, `POST /mcp HTTP/1.1\nHost: attacker.example:${r.port}\nContent-Type: application/json\nContent-Length: 2\nConnection: close\n\n{}`);
    expect(res.status).toBe(421);
  });
});

describe("Origin and fetch-metadata gates", () => {
  test("foreign Origin is 403 on API, MCP and panel files", async () => {
    for (const path of ["/api/v1/ping", "/"]) {
      const res = await fetch(`${r.base}${path}`, { headers: { Origin: "https://evil.example" } });
      expect(res.status).toBe(403);
    }
    const res = await fetch(`${r.base}/api/v1/ping`, { headers: { Origin: "https://evil.example" } });
    expect(await res.json()).toEqual({ error: { code: "security.origin_rejected", data: {} } });
    const m = await fetch(`${r.base}/mcp`, { method: "POST", headers: { ...auth(), Origin: `http://localhost:${r.port + 1}`, "Content-Type": "application/json" }, body: "{}" });
    expect(m.status).toBe(403);
    const body = (await m.json()) as { jsonrpc: string; id: unknown; error: { code: number } };
    expect(body.jsonrpc).toBe("2.0");
    expect(body.id).toBeNull();
  });

  test("own Origin passes; Origin: null is refused for API and MCP only", async () => {
    expect((await fetch(`${r.base}/api/v1/ping`, { headers: { Origin: `http://127.0.0.1:${r.port}` } })).status).toBe(200);
    expect((await fetch(`${r.base}/api/v1/ping`, { headers: { Origin: `http://czujka.localhost:${r.port}` } })).status).toBe(200);
    expect((await fetch(`${r.base}/api/v1/ping`, { headers: { Origin: "null" } })).status).toBe(403);
    expect((await fetch(`${r.base}/mcp`, { method: "POST", headers: { ...auth(), Origin: "null", "Content-Type": "application/json" }, body: "{}" })).status).toBe(403);
    expect((await fetch(`${r.base}/`, { headers: { Origin: "null" } })).status).toBe(200);
  });

  test("Sec-Fetch-Site: cross-site is refused for API and MCP, same-origin passes", async () => {
    expect((await fetch(`${r.base}/api/v1/ping`, { headers: { "Sec-Fetch-Site": "cross-site" } })).status).toBe(403);
    expect((await fetch(`${r.base}/mcp`, { method: "POST", headers: { ...auth(), "Sec-Fetch-Site": "cross-site", "Content-Type": "application/json" }, body: "{}" })).status).toBe(403);
    expect((await fetch(`${r.base}/api/v1/ping`, { headers: { "Sec-Fetch-Site": "same-origin" } })).status).toBe(200);
  });
});

describe("authentication", () => {
  test("no token and a wrong token are 401 auth.required", async () => {
    const a = await fetch(`${r.base}/api/v1/overview`);
    expect(a.status).toBe(401);
    expect(await a.json()).toEqual({ error: { code: "auth.required", data: {} } });
    const b = await fetch(`${r.base}/api/v1/overview`, { headers: { Authorization: `Bearer ${r.token.slice(0, -1)}x` } });
    expect(b.status).toBe(401);
    const c = await fetch(`${r.base}/api/v1/overview`, { headers: { Authorization: `Basic ${btoa("a:b")}` } });
    expect(c.status).toBe(401);
    const ok = await fetch(`${r.base}/api/v1/overview`, { headers: auth() });
    expect(ok.status).toBe(200);
  });

  test("a forged session cookie is 401", async () => {
    const res = await fetch(`${r.base}/api/v1/overview`, { headers: { Cookie: "czujka_session=AAAAAAAAAAAAAAAAAAAAAA" } });
    expect(res.status).toBe(401);
  });

  test("POST /auth/code needs the bearer token, a session is not enough", async () => {
    const res = await fetch(`${r.base}/api/v1/auth/code`, { method: "POST", headers: { ...auth(), "X-Czujka": "1", "Content-Type": "application/json" } });
    expect(res.status).toBe(200);
    const body = (await res.json()) as { code: string; url: string };
    expect(body.code).toMatch(/^[A-Za-z0-9_-]{22}$/);
    expect(body.url).toBe(`${r.base}/login?code=${body.code}`);
    // turn that code into a session and try with the session only
    const login = await fetch(body.url, { redirect: "manual" });
    const k = login.headers.get("location")!.slice(4);
    const res2 = await fetch(`${r.base}/api/v1/auth/code`, { method: "POST", headers: { "X-Czujka-Session": k, "X-Czujka": "1", "Content-Type": "application/json" } });
    expect(res2.status).toBe(401);
  });
});

describe("state-changing requests", () => {
  test("missing X-Czujka is 400 request.header_missing", async () => {
    const res = await fetch(`${r.base}/api/v1/check`, { method: "POST", headers: { ...auth(), "Content-Type": "application/json" }, body: JSON.stringify({ packages: [{ ecosystem: "npm", name: "x" }] }) });
    expect(res.status).toBe(400);
    expect(await res.json()).toEqual({ error: { code: "request.header_missing", data: { header: "X-Czujka" } } });
  });

  test("wrong Content-Type is 400 (a form post from a page cannot pass)", async () => {
    const res = await fetch(`${r.base}/api/v1/check`, { method: "POST", headers: { ...auth(), "X-Czujka": "1", "Content-Type": "text/plain" }, body: "{}" });
    expect(res.status).toBe(400);
    expect(((await res.json()) as { error: { code: string } }).error.code).toBe("request.header_missing");
  });

  test("authentication comes before the header check", async () => {
    const res = await fetch(`${r.base}/api/v1/check`, { method: "POST", body: "{}" });
    expect(res.status).toBe(401);
  });

  test("body over the limit is 413, by header and by stream", async () => {
    const big = "x".repeat(LIMITS.maxBodyBytes + 10);
    const res = await fetch(`${r.base}/api/v1/check`, { method: "POST", headers: { ...auth(), "X-Czujka": "1", "Content-Type": "application/json" }, body: big });
    expect(res.status).toBe(413);
    // chunked, no Content-Length
    const stream = new ReadableStream({
      start(c) {
        for (let i = 0; i < 11; i++) c.enqueue(new TextEncoder().encode("y".repeat(100_000)));
        c.close();
      },
    });
    const res2 = await fetch(`${r.base}/api/v1/check`, { method: "POST", headers: { ...auth(), "X-Czujka": "1", "Content-Type": "application/json" }, body: stream });
    expect(res2.status).toBe(413);
  });

  test("invalid JSON is 400 request.invalid_json", async () => {
    const res = await fetch(`${r.base}/api/v1/check`, { method: "POST", headers: { ...auth(), "X-Czujka": "1", "Content-Type": "application/json" }, body: "{nope" });
    expect(res.status).toBe(400);
    expect(((await res.json()) as { error: { code: string } }).error.code).toBe("request.invalid_json");
  });
});

describe("panel files: path traversal", () => {
  test("encoded dot segments and separators never reach the UI module", async () => {
    // Encoded separators, dot segments, NUL and drive letters inside one segment: refused outright.
    const refused = ["/..%2f..%2fetc%2fpasswd", "/assets/..%5c..%5cwindows%5cwin.ini", "/a/%2e%2e%2f%2e%2e%2fx", "/x%00.js", "/C:%5cWindows", "/assets/%252e%252e/x"];
    for (const p of refused) {
      const res = await raw(r.port, `GET ${p} HTTP/1.1\nHost: ${host()}\nConnection: close`);
      expect([400, 404]).toContain(res.status);
    }
    // Whole-segment %2e%2e is resolved by the URL parser before routing and stays inside the panel root.
    for (const p of ["/%2e%2e/%2e%2e/secret"]) {
      const res = await raw(r.port, `GET ${p} HTTP/1.1\nHost: ${host()}\nConnection: close`);
      expect(res.status).not.toBe(500);
    }
    for (const seen of r.fx.assetPaths) {
      expect(seen.split("/")).not.toContain("..");
      expect(seen).not.toContain("\\");
      expect(seen).not.toContain("\u0000");
      expect(seen).not.toContain(":");
    }
  });

  test("literal ../ in the request line is normalised and stays inside", async () => {
    const res = await raw(r.port, `GET /../../etc/passwd HTTP/1.1\nHost: ${host()}\nConnection: close`);
    expect(res.status).not.toBe(500);
    for (const seen of r.fx.assetPaths) expect(seen.split("/")).not.toContain("..");
  });
});

describe("errors", () => {
  test("unknown exceptions are 500 internal without any detail", async () => {
    const res = await fetch(`${r.base}/api/v1/stats`, { headers: auth() });
    expect(res.status).toBe(500);
    const text = await res.text();
    expect(JSON.parse(text)).toEqual({ error: { code: "internal", data: {} } });
    expect(text).not.toContain("boom");
    expect(text).not.toContain("stack");
  });

  test("unknown API route is 404 route.not_found", async () => {
    const res = await fetch(`${r.base}/api/v1/nope`, { headers: auth() });
    expect(res.status).toBe(404);
    expect(((await res.json()) as { error: { code: string } }).error.code).toBe("route.not_found");
  });
});

describe("security log", () => {
  test("a flood of rejections is rate limited in the audit log", async () => {
    const before = securityEvents("security.origin_rejected");
    await Promise.all(Array.from({ length: 40 }, () => fetch(`${r.base}/api/v1/ping`, { headers: { Origin: "https://flood.example" } })));
    const after = securityEvents("security.origin_rejected");
    expect(after - before).toBeLessThanOrEqual(20);
    expect(after).toBeGreaterThan(0);
  });
});
