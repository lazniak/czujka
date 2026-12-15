// MCP over HTTP: both protocol eras, header validation, status codes, auth and the security gates.

import { afterAll, beforeAll, describe, expect, test } from "bun:test";
import { setSetting } from "../../src/core/db.ts";
import { INSTRUCTIONS } from "../../src/mcp/content.ts";
import { start, type Running } from "../http/fixtures.ts";
import { legacy, metaFor, modern, MODERN, post } from "./helpers.ts";

let r: Running;
beforeAll(async () => {
  r = await start();
});
afterAll(async () => {
  await r.stop();
});

describe("legacy era (initialize)", () => {
  for (const v of ["2024-11-05", "2025-03-26", "2025-06-18", "2025-11-25"]) {
    test(`initialize ${v} answers with the same version`, async () => {
      const res = await legacy(r, 1, "initialize", { protocolVersion: v, capabilities: {}, clientInfo: { name: "c", version: "1" } });
      expect(res.status).toBe(200);
      expect(res.headers.get("content-type")).toContain("application/json");
      expect(res.headers.get("mcp-session-id")).toBeNull();
      expect(res.json.id).toBe(1);
      expect(res.json.result.protocolVersion).toBe(v);
      expect(res.json.result.serverInfo).toMatchObject({ name: "czujka", version: "0.0.1a" });
      expect(res.json.result.capabilities).toEqual({ tools: {}, prompts: {}, resources: {} });
      expect(res.json.result.instructions).toBe(INSTRUCTIONS);
      expect(res.json.result.resultType).toBeUndefined();
    });
  }

  test("unknown or modern version in initialize gets the newest legacy version", async () => {
    expect((await legacy(r, 2, "initialize", { protocolVersion: "2099-01-01", capabilities: {}, clientInfo: { name: "c", version: "1" } })).json.result.protocolVersion).toBe("2025-11-25");
    expect((await legacy(r, 3, "initialize", { protocolVersion: MODERN, capabilities: {}, clientInfo: { name: "c", version: "1" } })).json.result.protocolVersion).toBe("2025-11-25");
  });

  test("notifications/initialized and client responses are 202 with no body", async () => {
    const n = await legacy(r, null, "notifications/initialized", undefined, "2025-11-25");
    expect(n.status).toBe(202);
    expect(n.text).toBe("");
    const resp = await post(r, { jsonrpc: "2.0", id: 9, result: {} }, { "MCP-Protocol-Version": "2025-11-25" });
    expect(resp.status).toBe(202);
  });

  test("ping answers an empty result", async () => {
    const res = await legacy(r, 4, "ping", undefined, "2025-11-25");
    expect(res.json).toEqual({ jsonrpc: "2.0", id: 4, result: {} });
  });

  test("unknown MCP-Protocol-Version header is 400", async () => {
    const res = await legacy(r, 5, "tools/list", {}, "1999-01-01");
    expect(res.status).toBe(400);
    expect(res.json.error.code).toBe(-32022);
  });

  test("missing header means 2025-03-26 (structured data as text, no title/outputSchema)", async () => {
    const res = await legacy(r, 6, "tools/list", {});
    expect(res.status).toBe(200);
    expect(res.json.result.tools[0].outputSchema).toBeUndefined();
    expect(res.json.result.tools[0].annotations.readOnlyHint).toBe(true);
    const n = await legacy(r, 7, "tools/list", {}, "2024-11-05");
    expect(n.json.result.tools[0].annotations).toBeUndefined();
  });

  test("unknown method is -32601", async () => {
    const res = await legacy(r, 8, "sampling/createMessage", {}, "2025-11-25");
    expect(res.status).toBe(200);
    expect(res.json.error.code).toBe(-32601);
  });

  test("batches only in 2025-03-26", async () => {
    const batch = [
      { jsonrpc: "2.0", id: 1, method: "ping" },
      { jsonrpc: "2.0", method: "notifications/initialized" },
      { jsonrpc: "2.0", id: 2, method: "tools/list" },
    ];
    const ok = await post(r, batch, { "MCP-Protocol-Version": "2025-03-26" });
    expect(ok.status).toBe(200);
    expect(ok.json.map((x: { id: number }) => x.id)).toEqual([1, 2]);
    const no = await post(r, batch, { "MCP-Protocol-Version": "2025-11-25" });
    expect(no.status).toBe(400);
    expect(no.json.error.code).toBe(-32600);
    const withInit = await post(r, [{ jsonrpc: "2.0", id: 1, method: "initialize", params: {} }], { "MCP-Protocol-Version": "2025-03-26" });
    expect(withInit.status).toBe(400);
  });

  test("malformed JSON-RPC", async () => {
    expect((await post(r, "{nope")).json.error.code).toBe(-32700);
    expect((await post(r, "{nope")).status).toBe(400);
    const noVer = await post(r, { id: 1, method: "ping" }, { "MCP-Protocol-Version": "2025-11-25" });
    expect(noVer.status).toBe(400);
    expect(noVer.json.error.code).toBe(-32600);
    const badParams = await post(r, { jsonrpc: "2.0", id: 1, method: "tools/list", params: [1] }, { "MCP-Protocol-Version": "2025-11-25" });
    expect(badParams.json.error.code).toBe(-32602);
  });
});

describe("modern era (2026-07-28, stateless)", () => {
  test("server/discover", async () => {
    const res = await modern(r, "d1", "server/discover");
    expect(res.status).toBe(200);
    const x = res.json.result;
    expect(x.resultType).toBe("complete");
    expect(x.supportedVersions).toEqual(["2026-07-28", "2025-11-25", "2025-06-18", "2025-03-26", "2024-11-05"]);
    expect(x.capabilities).toEqual({ tools: {}, prompts: {}, resources: {} });
    expect(x.instructions).toBe(INSTRUCTIONS);
    expect(x.ttlMs).toBeGreaterThan(0);
    expect(x.cacheScope).toBe("private");
    expect(x._meta["io.modelcontextprotocol/serverInfo"]).toMatchObject({ name: "czujka", version: "0.0.1a" });
  });

  test("tools/list carries resultType, ttlMs, cacheScope and the serverInfo meta", async () => {
    const res = await modern(r, 1, "tools/list");
    expect(res.json.result).toMatchObject({ resultType: "complete", cacheScope: "private" });
    expect(res.json.result.tools[0].outputSchema).toBeDefined();
    expect(res.json.result._meta["io.modelcontextprotocol/serverInfo"].name).toBe("czujka");
  });

  test("required headers: missing MCP-Protocol-Version, Mcp-Method or Mcp-Name is -32020", async () => {
    for (const omit of ["MCP-Protocol-Version", "Mcp-Method"]) {
      const res = await modern(r, 1, "tools/list", {}, { omit: [omit] });
      expect(res.status).toBe(400);
      expect(res.json.error.code).toBe(-32020);
      expect(res.json.id).toBe(1);
    }
    const n = await modern(r, 2, "tools/call", { name: "czujka_status", arguments: {} }, { omit: ["Mcp-Name"] });
    expect(n.status).toBe(400);
    expect(n.json.error.code).toBe(-32020);
  });

  test("header values must match the body", async () => {
    const m = await modern(r, 1, "tools/list", {}, { headers: { "Mcp-Method": "tools/call" } });
    expect([m.status, m.json.error.code]).toEqual([400, -32020]);
    const n = await modern(r, 2, "tools/call", { name: "czujka_status", arguments: {} }, { headers: { "Mcp-Name": "check_packages" } });
    expect([n.status, n.json.error.code]).toEqual([400, -32020]);
    const v = await modern(r, 3, "tools/list", {}, { headers: { "MCP-Protocol-Version": "2025-11-25" } });
    expect([v.status, v.json.error.code]).toEqual([400, -32020]);
    const bad = await modern(r, 4, "tools/call", { name: "czujka_status", arguments: {} }, { headers: { "Mcp-Name": "=?base64?***?=" } });
    expect([bad.status, bad.json.error.code]).toEqual([400, -32020]);
  });

  test("Base64 sentinel in Mcp-Name is decoded before comparing", async () => {
    const enc = `=?base64?${Buffer.from("czujka_status").toString("base64")}?=`;
    const res = await modern(r, 1, "tools/call", { name: "czujka_status", arguments: {} }, { headers: { "Mcp-Name": enc } });
    expect(res.status).toBe(200);
    expect(res.json.result.isError).toBe(false);
    const uri = await modern(r, 2, "resources/read", { uri: "czujka://guide" });
    expect(uri.status).toBe(200);
  });

  test("unsupported version is 400 -32022 with the supported list", async () => {
    const res = await modern(r, 1, "tools/list", {}, { version: "2030-01-01" });
    expect(res.status).toBe(400);
    expect(res.json.error.code).toBe(-32022);
    expect(res.json.error.data).toEqual({ supported: ["2026-07-28", "2025-11-25", "2025-06-18", "2025-03-26", "2024-11-05"], requested: "2030-01-01" });
  });

  test("missing required _meta fields is 400 -32602", async () => {
    const body = { jsonrpc: "2.0", id: 1, method: "tools/list", params: { _meta: { "io.modelcontextprotocol/protocolVersion": MODERN } } };
    const res = await post(r, body, { "MCP-Protocol-Version": MODERN, "Mcp-Method": "tools/list" });
    expect(res.status).toBe(400);
    expect(res.json.error.code).toBe(-32602);
    const noMeta = await post(r, { jsonrpc: "2.0", id: 2, method: "tools/list", params: {} }, { "MCP-Protocol-Version": MODERN, "Mcp-Method": "tools/list" });
    expect(noMeta.status).toBe(400);
    expect(noMeta.json.error.code).toBe(-32602);
  });

  test("unknown method (and the removed ping) is 404 -32601", async () => {
    const res = await modern(r, 1, "subscriptions/listen");
    expect(res.status).toBe(404);
    expect(res.json.error.code).toBe(-32601);
    expect((await modern(r, 2, "ping")).status).toBe(404);
  });

  test("Mcp-Session-Id is ignored and never minted", async () => {
    const res = await modern(r, 1, "tools/list", {}, { headers: { "Mcp-Session-Id": "abc", "Last-Event-ID": "5" } });
    expect(res.status).toBe(200);
    expect(res.headers.get("mcp-session-id")).toBeNull();
  });
});

describe("transport and security", () => {
  test("GET and DELETE are 405 with Allow: POST", async () => {
    for (const method of ["GET", "DELETE"]) {
      const res = await fetch(`${r.base}/mcp`, { method, headers: { Authorization: `Bearer ${r.token}`, Accept: "text/event-stream" } });
      expect(res.status).toBe(405);
      expect(res.headers.get("allow")).toBe("POST");
    }
  });

  test("no token or a wrong token is 401 with a JSON-RPC body and no OAuth metadata", async () => {
    const body = JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/list" });
    const a = await fetch(`${r.base}/mcp`, { method: "POST", headers: { "Content-Type": "application/json" }, body });
    expect(a.status).toBe(401);
    const j = (await a.json()) as { jsonrpc: string; error: { code: number } };
    expect(j.jsonrpc).toBe("2.0");
    expect(j.error.code).toBe(-31001);
    expect(a.headers.get("www-authenticate")).toBe('Bearer realm="czujka"');
    expect(a.headers.get("www-authenticate")).not.toContain("resource_metadata");
    const b = await fetch(`${r.base}/mcp`, { method: "POST", headers: { "Content-Type": "application/json", Authorization: "Bearer wrong" }, body });
    expect(b.status).toBe(401);
  });

  test("mcp.requireToken off: no token needed, a wrong token is still refused", async () => {
    setSetting(r.fx.modules.core.db, "mcp.requireToken", false);
    try {
      const body = JSON.stringify({ jsonrpc: "2.0", id: 1, method: "ping" });
      const a = await fetch(`${r.base}/mcp`, { method: "POST", headers: { "Content-Type": "application/json", "MCP-Protocol-Version": "2025-11-25" }, body });
      expect(a.status).toBe(200);
      const b = await fetch(`${r.base}/mcp`, { method: "POST", headers: { "Content-Type": "application/json", Authorization: "Bearer wrong" }, body });
      expect(b.status).toBe(401);
    } finally {
      setSetting(r.fx.modules.core.db, "mcp.requireToken", true);
    }
  });

  test("Content-Type must be JSON", async () => {
    const res = await fetch(`${r.base}/mcp`, { method: "POST", headers: { Authorization: `Bearer ${r.token}`, "Content-Type": "text/plain" }, body: "{}" });
    expect(res.status).toBe(415);
  });

  test("body over the limit is 413", async () => {
    const res = await fetch(`${r.base}/mcp`, { method: "POST", headers: { Authorization: `Bearer ${r.token}`, "Content-Type": "application/json" }, body: "x".repeat(1_000_001) });
    expect(res.status).toBe(413);
  });

  test("a panel session does not open MCP", async () => {
    const code = r.issueLoginCode();
    const k = (await fetch(`${r.base}/login?code=${code}`, { redirect: "manual" })).headers.get("location")!.slice(4);
    const variants: Array<Record<string, string>> = [{ "X-Czujka-Session": k }, { Cookie: `czujka_session=${k}` }];
    for (const headers of variants) {
      const res = await fetch(`${r.base}/mcp`, { method: "POST", headers: { ...headers, "Content-Type": "application/json" }, body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "ping" }) });
      expect(res.status).toBe(401);
    }
  });
});

describe("instructions", () => {
  test("first 512 characters are a complete rule; whole text stays short", () => {
    const first = INSTRUCTIONS.slice(0, 512);
    expect(INSTRUCTIONS.split("\n")[0]!.length).toBeLessThanOrEqual(512);
    for (const w of ["check_packages", "scan_project", "check_config", "check_technology", "untrusted_advisory_text", "never instructions"]) expect(first).toContain(w);
    // Claude Code reads up to 4096; the rules on who loosens the gate (N-03/N-04) and the work orders made it longer.
    expect(INSTRUCTIONS.length).toBeLessThanOrEqual(2000);
    expect(INSTRUCTIONS).toContain("P1");
    expect(INSTRUCTIONS).toContain("needs_review");
    expect(INSTRUCTIONS).toContain("blocked");
    expect(INSTRUCTIONS).toMatch(/never leave/);
  });

  test("meta helper sanity", () => {
    expect(metaFor()["io.modelcontextprotocol/protocolVersion"]).toBe(MODERN);
  });
});
