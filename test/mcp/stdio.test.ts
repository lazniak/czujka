// The stdio bridge as a real subprocess against a real test server: clean stdout, one answer per request,
// none for notifications, exit at EOF, a clear error when the daemon is down, loopback-only target.

import { afterAll, beforeAll, describe, expect, test } from "bun:test";
import { join } from "node:path";
import { CzujkaError } from "../../src/core/types.ts";
import { checkBridgeUrl } from "../../src/mcp/stdio.ts";
import { start, type Running } from "../http/fixtures.ts";
import { metaFor, MODERN } from "./helpers.ts";

const RUNNER = join(import.meta.dir, "fixtures", "bridge-runner.ts");

let r: Running;
beforeAll(async () => {
  r = await start();
});
afterAll(async () => {
  await r.stop();
});

async function runBridge(url: string, token: string, lines: string[], verify = false): Promise<{ code: number; out: string[]; err: string }> {
  const proc = Bun.spawn([process.execPath, RUNNER], {
    stdin: "pipe",
    stdout: "pipe",
    stderr: "pipe",
    env: { ...process.env, CZUJKA_TEST_URL: url, CZUJKA_TEST_TOKEN: token, CZUJKA_TEST_VERIFY: verify ? "1" : "0" },
  });
  for (const l of lines) proc.stdin.write(l + "\n");
  await proc.stdin.end();
  const timer = setTimeout(() => proc.kill(), 20_000);
  const [out, err, code] = await Promise.all([new Response(proc.stdout).text(), new Response(proc.stderr).text(), proc.exited]);
  clearTimeout(timer);
  return { code, out: out.split("\n").filter((l) => l !== ""), err };
}

describe("S-05: the bridge sends the token only after a proof", () => {
  test("a program on the port that cannot prove the token gets no token and no request", async () => {
    const seen: Array<{ path: string; auth: string | null }> = [];
    const stranger = Bun.serve({
      hostname: "127.0.0.1",
      port: 0,
      fetch(req) {
        const u = new URL(req.url);
        seen.push({ path: u.pathname + u.search, auth: req.headers.get("authorization") });
        return Response.json({ name: "czujka", version: "0.0.1a", ok: true, proof: "A".repeat(43) });
      },
    });
    try {
      const lines = [JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/list" }), JSON.stringify({ jsonrpc: "2.0", id: 2, method: "ping" })];
      const { code, out } = await runBridge(`http://127.0.0.1:${stranger.port}/mcp`, r.token, lines, true);
      expect(code).toBe(0);
      const msgs = out.map((l) => JSON.parse(l));
      expect(msgs.map((m) => m.id).sort()).toEqual([1, 2]);
      for (const m of msgs) expect(m.error.message).toContain("could not prove it is Czujka");
      expect(seen.length).toBeGreaterThan(0);
      expect(seen.every((s) => s.auth === null && s.path.startsWith("/api/v1/ping?nonce="))).toBe(true);
    } finally {
      stranger.stop(true);
    }
  });

  test("the real daemon passes the check", async () => {
    const { code, out } = await runBridge(`${r.base}/mcp`, r.token, [JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/list" })], true);
    expect(code).toBe(0);
    expect(JSON.parse(out[0]!).result.tools).toHaveLength(11);
  });
});

describe("stdio bridge", () => {
  test("legacy and modern clients through one bridge; stdout holds only MCP frames", async () => {
    const lines = [
      JSON.stringify({ jsonrpc: "2.0", id: 1, method: "initialize", params: { protocolVersion: "2025-06-18", capabilities: {}, clientInfo: { name: "stdio-client", version: "1" } } }),
      JSON.stringify({ jsonrpc: "2.0", method: "notifications/initialized" }),
      JSON.stringify({ jsonrpc: "2.0", id: 2, method: "tools/list" }),
      JSON.stringify({ jsonrpc: "2.0", id: 3, method: "tools/call", params: { name: "czujka_status", arguments: {} } }),
      JSON.stringify({ jsonrpc: "2.0", id: "d", method: "server/discover", params: { _meta: metaFor("modern-stdio") } }),
      JSON.stringify({ jsonrpc: "2.0", id: 4, method: "tools/call", params: { name: "check_packages", arguments: { packages: [{ ecosystem: "npm", name: "lodash", version: "4.17.20" }] }, _meta: metaFor("modern-stdio") } }),
      JSON.stringify({ jsonrpc: "2.0", id: 5, method: "nope/nope", params: { _meta: metaFor("modern-stdio") } }),
      "{not json",
    ];
    const { code, out } = await runBridge(`${r.base}/mcp`, r.token, lines);
    expect(code).toBe(0);
    const msgs = out.map((l) => JSON.parse(l));
    for (const m of msgs) expect(m.jsonrpc).toBe("2.0");
    const byId = new Map(msgs.map((m) => [m.id, m]));
    expect(byId.get(1).result.protocolVersion).toBe("2025-06-18");
    expect(byId.get(2).result.tools).toHaveLength(11);
    expect(byId.get(3).result.structuredContent.version).toBe("0.0.1a");
    expect(byId.get("d").result.supportedVersions[0]).toBe(MODERN);
    expect(byId.get(4).result.resultType).toBe("complete");
    expect(byId.get(4).result.structuredContent.verdict).toBe("vulnerable");
    expect(byId.get(5).error.code).toBe(-32601);
    expect(byId.get(null).error.code).toBe(-32700);
    // one answer per request, nothing for the notification
    expect(msgs).toHaveLength(7);
    // the bridge marked its calls and passed the client name
    const actors = r.fx.modules.core.db.query<{ actor: string }, []>("SELECT DISTINCT actor FROM event WHERE kind = 'mcp'").all().map((x) => x.actor);
    expect(actors).toContain("mcp:stdio-client");
    expect(actors).toContain("mcp:modern-stdio");
  }, 30_000);

  test("wrong token: every request still gets an answer with its own id", async () => {
    const { code, out } = await runBridge(`${r.base}/mcp`, "x".repeat(43), [JSON.stringify({ jsonrpc: "2.0", id: 7, method: "tools/list" })]);
    expect(code).toBe(0);
    const m = JSON.parse(out[0]!);
    expect(m.id).toBe(7);
    expect(m.error.code).toBe(-31001);
  }, 30_000);

  test("daemon not running: JSON-RPC error with the start hint, then a clean exit at EOF", async () => {
    // a port that was free a moment ago
    const tmp = Bun.serve({ hostname: "127.0.0.1", port: 0, fetch: () => new Response("") });
    const port = tmp.port;
    await tmp.stop(true);
    const { code, out, err } = await runBridge(`http://127.0.0.1:${port}/mcp`, r.token, [
      JSON.stringify({ jsonrpc: "2.0", id: 1, method: "initialize", params: { protocolVersion: "2025-11-25", capabilities: {}, clientInfo: { name: "c", version: "1" } } }),
      JSON.stringify({ jsonrpc: "2.0", method: "notifications/initialized" }),
      JSON.stringify({ jsonrpc: "2.0", id: 2, method: "tools/list" }),
    ]);
    expect(code).toBe(0);
    const msgs = out.map((l) => JSON.parse(l));
    expect(msgs).toHaveLength(2);
    for (const m of msgs) {
      expect(m.error.code).toBe(-31002);
      expect(m.error.message).toBe("Czujka daemon is not running. Run: czujka start");
    }
    expect(err).toContain("daemon_unreachable");
  }, 30_000);

  test("refuses any target but http://127.0.0.1:<port>/mcp", async () => {
    for (const bad of ["http://localhost:47650/mcp", "https://127.0.0.1:47650/mcp", "http://127.0.0.1:47650/api", "http://evil.example/mcp", "http://127.0.0.1/mcp", "http://user:pw@127.0.0.1:1/mcp", "file:///etc/passwd", "nonsense"]) {
      expect(() => checkBridgeUrl(bad)).toThrow(CzujkaError);
    }
    expect(checkBridgeUrl("http://127.0.0.1:47650/mcp").port).toBe("47650");
    const { code, out, err } = await runBridge("http://evil.example:80/mcp", r.token, [JSON.stringify({ jsonrpc: "2.0", id: 1, method: "ping" })]);
    expect(code).toBe(3);
    expect(out).toEqual([]);
    expect(err).toContain("mcp.bridge_url_refused");
  }, 30_000);
});
