import { afterEach, beforeEach, expect, test } from "bun:test";
import { existsSync, readdirSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { USER_AGENT } from "../../src/core/config.ts";
import { CzujkaError } from "../../src/core/types.ts";
import { createOutbound } from "../../src/feeds/outbound.ts";
import { FakeNet, makeCore } from "./helpers.ts";

const hosts: Record<string, string[]> = { a: ["files.example.org", "cdn.example.org"], b: ["other.example.net"] };
let core: ReturnType<typeof makeCore>;
beforeEach(() => {
  core = makeCore();
});
afterEach(() => core.cleanup());

function setup(net = new FakeNet(), extra: Partial<Parameters<typeof createOutbound>[0]> = {}) {
  const ob = createOutbound({ db: core.db, hostsFor: (s) => hosts[s] ?? null, allHosts: () => Object.values(hosts).flat(), transport: net.transport, ...extra });
  return { ob, net };
}

async function errCode(p: Promise<unknown>): Promise<string> {
  try {
    await p;
  } catch (e) {
    return e instanceof CzujkaError ? e.code : `other:${(e as Error).message}`;
  }
  return "no-error";
}

const events = () => core.db.query<{ code: string; data: string; level: string }, []>("SELECT code, data, level FROM event WHERE kind = 'outbound' ORDER BY id").all();

test("plain http, foreign host, unknown source, credentials and odd ports are refused without a request", async () => {
  const { ob, net } = setup();
  expect(await errCode(ob.fetch("http://files.example.org/x", { sourceId: "a" }))).toBe("outbound.https_only");
  expect(await errCode(ob.fetch("https://evil.example.com/x", { sourceId: "a" }))).toBe("outbound.host_refused");
  expect(await errCode(ob.fetch("https://other.example.net/x", { sourceId: "a" }))).toBe("outbound.host_refused");
  expect(await errCode(ob.fetch("https://files.example.org/x", { sourceId: "zzz" }))).toBe("outbound.unknown_source");
  expect(await errCode(ob.fetch("https://u:p@files.example.org/x", { sourceId: "a" }))).toBe("outbound.credentials_in_url");
  expect(await errCode(ob.fetch("https://files.example.org:8443/x", { sourceId: "a" }))).toBe("outbound.port_refused");
  expect(await errCode(ob.fetch("https://files.example.org/x", { sourceId: "a", method: "POST" as never }))).toBe("outbound.method_refused");
  expect(await errCode(ob.fetch("https://files.example.org/x", { sourceId: "a", headers: { cookie: "s=1" } }))).toBe("outbound.header_refused");
  expect(await errCode(ob.download("ftp://files.example.org/x", join(core.paths.cache, "x"), { sourceId: "a" }))).toBe("outbound.https_only");
  expect(net.calls.length).toBe(0);
  expect(events().filter((e) => e.code === "outbound.refused").length).toBeGreaterThanOrEqual(8);
});

test("fixed User-Agent, no cookies forwarded, every request logged", async () => {
  const net = new FakeNet();
  net.set("https://files.example.org/data.json", { body: '{"ok":true}', headers: { "set-cookie": "track=1" } });
  const { ob } = setup(net);
  const res = await ob.fetch("https://files.example.org/data.json", { sourceId: "a", headers: { "If-None-Match": '"x"' } });
  expect(res.status).toBe(200);
  expect(await res.json()).toEqual({ ok: true });
  expect(res.headers.get("set-cookie")).toBeNull();
  expect(net.calls[0]!.headers["user-agent"]).toBe(USER_AGENT);
  expect(net.calls[0]!.headers["if-none-match"]).toBe('"x"');
  expect(net.calls[0]!.headers["cookie"]).toBeUndefined();
  const ev = events();
  expect(ev.length).toBe(1);
  expect(JSON.parse(ev[0]!.data)).toMatchObject({ host: "files.example.org", path: "/data.json", status: 200, bytes: 11, sourceId: "a" });
});

test("redirects: same allowlist followed (relative too), foreign host refused, max 3 hops", async () => {
  const net = new FakeNet();
  net.set("https://files.example.org/current", () => new Response(null, { status: 302, headers: { location: "dated-2026.csv" } }));
  net.set("https://files.example.org/dated-2026.csv", { body: "a,b" });
  net.set("https://files.example.org/away", () => new Response(null, { status: 301, headers: { location: "https://other.example.net/x" } }));
  net.set("https://files.example.org/r0", () => new Response(null, { status: 302, headers: { location: "/r1" } }));
  net.set("https://files.example.org/r1", () => new Response(null, { status: 302, headers: { location: "/r2" } }));
  net.set("https://files.example.org/r2", () => new Response(null, { status: 302, headers: { location: "/r3" } }));
  net.set("https://files.example.org/r3", () => new Response(null, { status: 302, headers: { location: "/r4" } }));
  net.set("https://files.example.org/r4", { body: "end" });
  net.set("https://files.example.org/tohttp", () => new Response(null, { status: 302, headers: { location: "http://files.example.org/x" } }));
  const { ob } = setup(net);
  const ok = await ob.fetch("https://files.example.org/current", { sourceId: "a" });
  expect(await ok.text()).toBe("a,b");
  expect(await errCode(ob.fetch("https://files.example.org/away", { sourceId: "a" }))).toBe("outbound.redirect_refused");
  expect(net.calls.some((c) => c.url.startsWith("https://other.example.net"))).toBe(false);
  expect(await errCode(ob.fetch("https://files.example.org/r0", { sourceId: "a" }))).toBe("outbound.too_many_redirects");
  expect(await errCode(ob.fetch("https://files.example.org/tohttp", { sourceId: "a" }))).toBe("outbound.redirect_refused");
});

test("size cap is enforced on the stream, also without Content-Length", async () => {
  const net = new FakeNet();
  net.set("https://files.example.org/big", () => {
    const stream = new ReadableStream({
      pull(c) {
        c.enqueue(new Uint8Array(1000));
      },
    });
    return new Response(stream, { status: 200 });
  });
  const { ob } = setup(net);
  expect(await errCode(ob.fetch("https://files.example.org/big", { sourceId: "a", maxBytes: 5000 }))).toBe("outbound.too_large");
  expect(await errCode(ob.download("https://files.example.org/big", join(core.paths.cache, "big.zip"), { sourceId: "a", maxBytes: 5000 }))).toBe("outbound.too_large");
  expect(readdirSync(core.paths.cache).length).toBe(0); // no temp file left behind
});

test("download writes atomically, returns SHA-256, ETag and handles 304", async () => {
  const net = new FakeNet();
  net.set("https://cdn.example.org/all.zip", { body: "payload-bytes", etag: '"v1"', lastModified: "Wed, 02 Dec 2026 02:48:23 GMT" });
  const { ob } = setup(net);
  const dest = join(core.paths.cache, "all.zip");
  const r = await ob.download("https://cdn.example.org/all.zip", dest, { sourceId: "a" });
  expect(r.status).toBe(200);
  expect(r.bytes).toBe(13);
  expect(r.sha256).toBe(new Bun.CryptoHasher("sha256").update("payload-bytes").digest("hex"));
  expect(r.etag).toBe('"v1"');
  expect(readFileSync(dest, "utf8")).toBe("payload-bytes");
  expect(readdirSync(core.paths.cache)).toEqual(["all.zip"]);
  const again = await ob.download("https://cdn.example.org/all.zip", dest, { sourceId: "a", headers: { "if-none-match": '"v1"' } });
  expect(again.status).toBe(304);
  expect(again.bytes).toBe(0);
  net.set("https://cdn.example.org/missing", { status: 500, body: "x" });
  expect(await errCode(ob.download("https://cdn.example.org/missing", join(core.paths.cache, "m.zip"), { sourceId: "a" }))).toBe("outbound.http_status");
  expect(existsSync(join(core.paths.cache, "m.zip"))).toBe(false);
});

test("timeouts and network errors become codes", async () => {
  const net = new FakeNet();
  net.set("https://files.example.org/slow", () => new Response(new ReadableStream({ start() {} }), { status: 200 }));
  net.set("https://files.example.org/fail", () => {
    throw new TypeError("connection reset");
  });
  const { ob } = setup(net, { idleTimeoutMs: 50 });
  expect(await errCode(ob.fetch("https://files.example.org/slow", { sourceId: "a" }))).toBe("outbound.timeout");
  expect(await errCode(ob.fetch("https://files.example.org/fail", { sourceId: "a" }))).toBe("outbound.network");
  const ac = new AbortController();
  ac.abort();
  expect(await errCode(ob.fetch("https://files.example.org/slow", { sourceId: "a", signal: ac.signal }))).toMatch(/outbound\.(aborted|network)/);
});

test("allowedHosts lists the union", () => {
  const { ob } = setup();
  expect(ob.allowedHosts()).toEqual(["cdn.example.org", "files.example.org", "other.example.net"]);
});

test("no fetch() outside outbound.ts in src/feeds", () => {
  const dir = join(import.meta.dir, "../../src/feeds");
  for (const f of readdirSync(dir)) {
    if (!f.endsWith(".ts") || f === "outbound.ts") continue;
    const src = readFileSync(join(dir, f), "utf8");
    expect(/(^|[^.\w])fetch\s*\(/m.test(src), f).toBe(false);
    expect(/globalThis\.fetch|Bun\.connect|node:(http|https|net|tls|dgram)/.test(src), f).toBe(false);
  }
});
