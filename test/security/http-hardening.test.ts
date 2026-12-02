// Regression tests for the HTTP/MCP findings of the first security review: S-05 (ping proof), S-14 (prototype
// keys), S-18 (gates before the body, body timeout, one scan per batch, rate limit per credential and address), N-09.

import { afterAll, beforeAll, describe, expect, test } from "bun:test";
import { randomBytes } from "node:crypto";
import { pingProof } from "../../src/http/auth.ts";
import { createMcp, TOOL_CALLS_PER_MINUTE } from "../../src/mcp/index.ts";
import { makeFixture, start, type Running } from "../http/fixtures.ts";
import { metaFor, MODERN, post } from "../mcp/helpers.ts";

let r: Running;
beforeAll(async () => {
  r = await start();
});
afterAll(async () => {
  await r.stop();
});

const auth = () => ({ Authorization: `Bearer ${r.token}`, "X-Czujka": "1", "Content-Type": "application/json" });

/** A request body that sends a few bytes and then never finishes. */
function stalledBody(): ReadableStream<Uint8Array> {
  return new ReadableStream({
    start(c) {
      c.enqueue(new TextEncoder().encode('{"path": "'));
    },
  });
}

describe("S-05: ping proves the token without revealing it", () => {
  test("a nonce gets HMAC(token, nonce, port); no nonce, no proof; a bad nonce is refused", async () => {
    const nonce = randomBytes(32).toString("base64url");
    const res = await fetch(`${r.base}/api/v1/ping?nonce=${nonce}`);
    expect(res.status).toBe(200);
    const j = (await res.json()) as { name: string; proof: string };
    expect(j.name).toBe("czujka");
    expect(j.proof).toBe(pingProof(r.token, nonce, r.port));
    expect(JSON.stringify(j)).not.toContain(r.token);
    const plain = (await (await fetch(`${r.base}/api/v1/ping`)).json()) as Record<string, unknown>;
    expect(plain.proof).toBeUndefined();
    for (const bad of ["short", "x".repeat(200), "%00%00%00%00%00%00%00%00%00%00%00%00%00%00%00%00%00%00%00%00%00%00"]) {
      expect((await fetch(`${r.base}/api/v1/ping?nonce=${bad}`)).status).toBe(400);
    }
  });

  test("N-09: proofs are not rate limited (HMAC under a 256-bit key is no oracle; a limit was a DoS)", async () => {
    const statuses = await Promise.all(Array.from({ length: 300 }, () => fetch(`${r.base}/api/v1/ping?nonce=${randomBytes(16).toString("base64url")}`).then((x) => x.status)));
    expect(statuses.every((s) => s === 200)).toBe(true);
  });
});

describe("S-14: prototype keys are refused at the parser", () => {
  test("REST: __proto__, constructor and prototype anywhere in the body", async () => {
    for (const body of ['{"__proto__": {"x": 1}}', '{"name": "a", "guidelines": {"constructor": {"prototype": {"polluted": true}}}}', '{"items": [{"prototype": 1}]}']) {
      const res = await fetch(`${r.base}/api/v1/projects`, { method: "POST", headers: auth(), body });
      expect(res.status).toBe(400);
      expect(((await res.json()) as { error: { code: string } }).error.code).toBe("security.proto_key");
    }
    expect(({} as Record<string, unknown>).polluted).toBeUndefined();
    const settings = await fetch(`${r.base}/api/v1/settings`, { method: "PATCH", headers: auth(), body: '{"__proto__": {"feeds.autoUpdate": false}}' });
    expect(settings.status).toBe(400);
  });

  test("MCP: the same", async () => {
    const res = await post(r, `{"jsonrpc": "2.0", "id": 1, "method": "ping", "params": {"__proto__": {"x": 1}}}`);
    expect(res.status).toBe(400);
  });
});

describe("S-18: gates before the body", () => {
  test("an unauthenticated request is answered without waiting for its body (REST and MCP)", async () => {
    for (const path of ["/api/v1/projects", "/mcp"]) {
      const t0 = Date.now();
      const res = await fetch(`${r.base}${path}`, { method: "POST", headers: { "X-Czujka": "1", "Content-Type": "application/json" }, body: stalledBody(), duplex: "half" } as RequestInit);
      expect(res.status).toBe(401);
      expect(Date.now() - t0).toBeLessThan(3000);
    }
  });

  test("a missing X-Czujka header is refused before the body is read", async () => {
    const t0 = Date.now();
    const res = await fetch(`${r.base}/api/v1/projects`, { method: "POST", headers: { Authorization: `Bearer ${r.token}`, "Content-Type": "application/json" }, body: stalledBody(), duplex: "half" } as RequestInit);
    expect(res.status).toBe(400);
    expect(Date.now() - t0).toBeLessThan(3000);
  });

  test("an authenticated body that never ends is cut after 10 s", async () => {
    const t0 = Date.now();
    const res = await fetch(`${r.base}/api/v1/projects`, { method: "POST", headers: auth(), body: stalledBody(), duplex: "half" } as RequestInit);
    expect(res.status).toBe(408);
    expect(((await res.json()) as { error: { code: string } }).error.code).toBe("security.body_timeout");
    expect(Date.now() - t0).toBeGreaterThanOrEqual(9_500);
  }, 20_000);
});

describe("S-18: MCP limits", () => {
  test("one scan per JSON-RPC batch", async () => {
    const call = (id: number, name: string) => ({ jsonrpc: "2.0", id, method: "tools/call", params: { name, arguments: name === "scan_project" ? { path: r.fx.projectDir } : {} } });
    const res = await post(r, [call(1, "scan_project"), call(2, "system_scan"), call(3, "scan_project"), call(4, "czujka_status")], { "MCP-Protocol-Version": "2025-03-26" });
    expect(res.status).toBe(200);
    const byId = new Map((res.json as Array<{ id: number; error?: { message: string } }>).map((x) => [x.id, x]));
    expect(byId.get(1)!.error).toBeUndefined();
    expect(byId.get(2)!.error!.message).toContain("Only one scan_project or system_scan per JSON-RPC batch");
    expect(byId.get(3)!.error!.message).toContain("Only one scan_project or system_scan per JSON-RPC batch");
    expect(byId.get(4)!.error).toBeUndefined();
    expect(r.fx.calls.filter((c) => c.startsWith("engine.scanProject") || c.startsWith("engine.scanSystem")).length).toBe(1);
  });

  test("S-18: the rate limit does not depend on the self-declared client name; another credential has its own bucket", async () => {
    const fx = makeFixture();
    try {
      const mcp = createMcp(fx.modules);
      const msg = (id: number, client: string) => ({ jsonrpc: "2.0", id, method: "tools/call", params: { name: "czujka_status", arguments: {}, _meta: metaFor(client, MODERN) } });
      const ctx = { client: null, transport: "http" as const, protocolVersion: MODERN, principal: "token", remote: "127.0.0.1" };
      let last: any = null;
      // A new client name on every call does not open a new bucket.
      for (let i = 0; i <= TOOL_CALLS_PER_MINUTE; i++) last = await mcp.handle(msg(i, `looping-agent-${i}`), ctx);
      expect(last.result.isError).toBe(true);
      expect(last.result.content[0].text).toContain("Too many Czujka tool calls");
      expect(last.result._meta["czujka/errorCode"]).toBe("mcp.rate_limited");
      const renamed = (await mcp.handle(msg(9998, "other-agent"), ctx)) as any;
      expect(renamed.result.isError).toBe(true);
      const anonymous = { ...ctx, principal: "anonymous" };
      const other = (await mcp.handle(msg(9999, "other-agent"), anonymous)) as any;
      expect(other.result.isError).toBe(false);
      // After a minute the looping agent may call again.
      fx.clock.t += 61_000;
      const again = (await mcp.handle(msg(10_000, "looping-agent"), ctx)) as any;
      expect(again.result.isError).toBe(false);
    } finally {
      fx.cleanup();
    }
  });
});

describe("S-13: no network or device paths through the REST API", () => {
  const UNC = ["\\\\attacker.example\\share\\repo", "//attacker.example/share/repo", "\\\\?\\UNC\\attacker.example\\share", "\\\\.\\pipe\\x"];

  test("folder picker, project registration and cache folder refuse them before touching the file system", async () => {
    for (const p of UNC) {
      const dirs = await fetch(`${r.base}/api/v1/fs/dirs?path=${encodeURIComponent(p)}`, { headers: { Authorization: `Bearer ${r.token}` } });
      expect(dirs.status).toBe(400);
      expect(((await dirs.json()) as { error: { code: string } }).error.code).toMatch(/^fs\.(not_local|path_invalid)$/);
      const proj = await fetch(`${r.base}/api/v1/projects`, { method: "POST", headers: auth(), body: JSON.stringify({ path: p }) });
      expect(proj.status).toBe(400);
      const set = await fetch(`${r.base}/api/v1/settings`, { method: "PATCH", headers: auth(), body: JSON.stringify({ "cache.dir": p }) });
      expect(set.status).toBe(400);
    }
    expect(r.fx.calls.some((c) => c.startsWith("engine.addProject"))).toBe(false);
  });

  test("the drive list holds local fixed disks only", async () => {
    const { listDirs } = await import("../../src/http/fsdirs.ts");
    // Injected drive types: only C is a fixed disk; Z (a mapped share) is never listed or touched.
    const l = listDirs("", "win32", ["C"]);
    expect(l.dirs.map((d) => d.name).every((n) => n === "C:")).toBe(true);
    if (process.platform === "win32") {
      const { fixedDriveLetters } = await import("../../src/http/fsdirs.ts");
      const letters = fixedDriveLetters();
      expect(letters).not.toBeNull();
      expect(letters!).toContain("C");
    }
  });
});
