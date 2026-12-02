// Round 2 regressions over real HTTP (random port, temporary home): N-06 token rotation ends panel sessions,
// tickets and streams, weakening settings need the token; N-12 GET /session answers 200 only for a valid
// session; N-09 the ping proof has no rate limit, binds the port (a relay fails) and a busy server is told apart
// from an impostor.

import { afterAll, beforeAll, describe, expect, test } from "bun:test";
import { checkDaemon, verifyDaemon } from "../../src/platform/daemon-info.ts";
import { start, type Running } from "../http/fixtures.ts";

let r: Running;
beforeAll(async () => {
  r = await start();
});
afterAll(async () => {
  await r.stop();
});

async function login(): Promise<string> {
  const res = await fetch(`${r.base}/login?code=${r.issueLoginCode()}`, { redirect: "manual" });
  expect(res.status).toBe(302);
  return res.headers.get("location")!.slice("/#k=".length);
}
const S = (k: string, extra: Record<string, string> = {}) => ({ "X-Czujka-Session": k, ...extra });
const B = (extra: Record<string, string> = {}) => ({ Authorization: `Bearer ${r.token}`, ...extra });
const JSONH = { "Content-Type": "application/json", "X-Czujka": "1" };

describe("N-12: GET /api/v1/session", () => {
  test("200 only for a valid session; a wrong or missing secret is 401", async () => {
    const k = await login();
    expect((await fetch(`${r.base}/api/v1/session`, { headers: S(k) })).status).toBe(200);
    const wrong = k.slice(0, -2) + (k.endsWith("AA") ? "BB" : "AA");
    expect((await fetch(`${r.base}/api/v1/session`, { headers: S(wrong) })).status).toBe(401);
    expect((await fetch(`${r.base}/api/v1/session`, { headers: S("x") })).status).toBe(401);
    expect((await fetch(`${r.base}/api/v1/session`)).status).toBe(401);
  });
});

describe("N-06: settings that weaken the protection need the token", () => {
  test("mcp.requireToken false: a panel session gets 403 settings.token_required, the token is accepted", async () => {
    const k = await login();
    const viaPanel = await fetch(`${r.base}/api/v1/settings`, { method: "PATCH", headers: S(k, JSONH), body: JSON.stringify({ "mcp.requireToken": false }) });
    expect(viaPanel.status).toBe(403);
    const body = (await viaPanel.json()) as any;
    expect(body.error.code).toBe("settings.token_required");
    expect(body.error.data.keys).toEqual(["mcp.requireToken"]);
    const s1 = (await (await fetch(`${r.base}/api/v1/settings`, { headers: B() })).json()) as Record<string, unknown>;
    expect(s1["mcp.requireToken"]).toBe(true);
    const viaToken = await fetch(`${r.base}/api/v1/settings`, { method: "PATCH", headers: B(JSONH), body: JSON.stringify({ "mcp.requireToken": false }) });
    expect(viaToken.status).toBe(200);
    // tightening back is fine from the panel
    const back = await fetch(`${r.base}/api/v1/settings`, { method: "PATCH", headers: S(k, JSONH), body: JSON.stringify({ "mcp.requireToken": true }) });
    expect(back.status).toBe(200);
  });

  test("selfcheck.everyHours is capped at 168", async () => {
    const res = await fetch(`${r.base}/api/v1/settings`, { method: "PATCH", headers: B(JSONH), body: JSON.stringify({ "selfcheck.everyHours": 169 }) });
    expect(res.status).toBe(400);
    expect((await fetch(`${r.base}/api/v1/settings`, { method: "PATCH", headers: B(JSONH), body: JSON.stringify({ "selfcheck.everyHours": 168 }) })).status).toBe(200);
  });
});

describe("N-06: token rotation ends every panel session, ticket and panel stream", () => {
  test("a panel session cannot rotate; the token can, and then the session, ticket and stream are gone", async () => {
    const k = await login();
    const k2 = await login();
    expect((await fetch(`${r.base}/api/v1/auth/token/rotate`, { method: "POST", headers: S(k, JSONH) })).status).toBeGreaterThanOrEqual(401);
    const t = (await (await fetch(`${r.base}/api/v1/stream/ticket`, { method: "POST", headers: S(k, JSONH) })).json()) as { ticket: string };
    expect(t.ticket).toBeTruthy();
    const ac = new AbortController();
    const stream = await fetch(`${r.base}/api/v1/stream`, { headers: S(k2), signal: ac.signal });
    expect(stream.status).toBe(200);
    const reader = stream.body!.getReader();
    await reader.read(); // first event or comment
    const oldToken = r.token;
    const rot = await fetch(`${r.base}/api/v1/auth/token/rotate`, { method: "POST", headers: B(JSONH) });
    expect(rot.status).toBe(200);
    // the stream ends on the server side
    const ended = await Promise.race([
      (async () => {
        for (;;) {
          const x = await reader.read();
          if (x.done) return true;
        }
      })(),
      new Promise<boolean>((res) => setTimeout(() => res(false), 3000)),
    ]);
    ac.abort();
    expect(ended).toBe(true);
    for (const key of [k, k2]) expect((await fetch(`${r.base}/api/v1/session`, { headers: S(key) })).status).toBe(401);
    expect((await fetch(`${r.base}/api/v1/stream?ticket=${t.ticket}`)).status).toBe(401);
    expect((await fetch(`${r.base}/api/v1/session`, { headers: { Authorization: `Bearer ${oldToken}` } })).status).toBe(401);
    // one audit entry with the counts and the actor
    const rows = r.fx.modules.core.db.query<{ data: string; actor: string }, []>("SELECT data, actor FROM event WHERE code = 'auth.token_rotated'").all();
    expect(rows.length).toBe(1);
    expect(rows[0]!.actor).toBe("cli");
    expect(JSON.parse(rows[0]!.data).sessionsEnded).toBeGreaterThanOrEqual(2);
    r.token = (await Bun.file(r.fx.modules.core.paths.tokenFile).text()).trim();
    expect(r.token).not.toBe(oldToken);
  });
});

describe("N-09: ping proof", () => {
  test("no rate limit: 500 pings in a burst all get a proof, and the CLI still recognises its daemon", async () => {
    const nonce = () => Buffer.from(crypto.getRandomValues(new Uint8Array(16))).toString("base64url");
    const flood = Array.from({ length: 500 }, () => fetch(`${r.base}/api/v1/ping?nonce=${nonce()}`).then((x) => x.status));
    const verify = verifyDaemon(r.port, r.token);
    const statuses = await Promise.all(flood);
    expect(statuses.every((s) => s === 200)).toBe(true);
    expect(await verify).toBe(true);
  });

  test("a relay on another port that forwards the ping is not our daemon (the port is in the HMAC message)", async () => {
    const relay = Bun.serve({
      port: 0,
      hostname: "127.0.0.1",
      fetch: (req) => {
        const u = new URL(req.url);
        return fetch(`${r.base}${u.pathname}${u.search}`);
      },
    });
    try {
      expect(await verifyDaemon(relay.port!, r.token)).toBe(false);
      expect(await checkDaemon(relay.port!, r.token, undefined, { sleep: async () => {} })).toBe("impostor");
    } finally {
      relay.stop(true);
    }
  });

  test("429 or 503 is busy (retried), a wrong proof is an impostor, a closed port is none", async () => {
    let hits = 0;
    const busy = Bun.serve({ port: 0, hostname: "127.0.0.1", fetch: () => (hits++, new Response("slow down", { status: 429 })) });
    const liar = Bun.serve({ port: 0, hostname: "127.0.0.1", fetch: () => Response.json({ name: "czujka", ok: true, proof: "AAAA" }) });
    const naps: number[] = [];
    try {
      expect(await checkDaemon(busy.port!, r.token, undefined, { sleep: async (ms) => void naps.push(ms) })).toBe("busy");
      expect(hits).toBe(4); // first try + 3 retries
      expect(naps).toEqual([200, 200, 200]);
      expect(await checkDaemon(liar.port!, r.token, undefined, { sleep: async () => {} })).toBe("impostor");
    } finally {
      busy.stop(true);
      liar.stop(true);
    }
    expect(await checkDaemon(busy.port!, r.token, undefined, { sleep: async () => {} })).toBe("none");
  });
});
