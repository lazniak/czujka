// Panel session contract: the secret from /#k=, the X-Czujka-Session header on every request, 401 to the locked
// screen, a new SSE ticket on every reconnect, and no cookies anywhere in the panel sources.

import { afterEach, beforeEach, describe, expect, test } from "bun:test";
import { readdirSync, readFileSync, statSync } from "node:fs";
import { join, relative, resolve } from "node:path";

const LIB = resolve(import.meta.dir, "../../src/ui/public/js/lib");
const load = (p: string): Promise<any> => import(p);

/** In-memory localStorage. */
function fakeStorage(): Storage & { data: Map<string, string> } {
  const data = new Map<string, string>();
  return {
    data,
    get length() {
      return data.size;
    },
    clear: () => data.clear(),
    getItem: (k: string) => data.get(k) ?? null,
    key: (i: number) => [...data.keys()][i] ?? null,
    removeItem: (k: string) => void data.delete(k),
    setItem: (k: string, v: string) => void data.set(k, String(v)),
  } as any;
}

const storage = fakeStorage();
const legacy = fakeStorage();
legacy.setItem("czujka.session", "left-by-an-older-build-0123456789");
(globalThis as any).sessionStorage = storage;
(globalThis as any).localStorage = legacy;
const session = await load(resolve(LIB, "session.js"));
const api = await load(resolve(LIB, "api.js"));
const sse = await load(resolve(LIB, "sse.js"));

const SECRET = "AbC_def-0123456789xyzABCDEFGHIJKLMNOPQRSTUV";
const realFetch = globalThis.fetch;

beforeEach(() => {
  session.clearSecret();
  storage.clear();
});
afterEach(() => {
  globalThis.fetch = realFetch;
});

describe("where the secret lives", () => {
  test("sessionStorage only; what an older build left in localStorage is removed on load", () => {
    legacy.setItem("czujka.session", "left-by-an-older-build-0123456789");
    session.forgetLegacy();
    expect(legacy.getItem("czujka.session")).toBeNull();
    session.setSecret(SECRET);
    expect(storage.getItem("czujka.session")).toBe(SECRET);
    expect(legacy.getItem("czujka.session")).toBeNull();
  });

  test("N-12: a link with another secret does not replace a live session until the daemon confirms it", async () => {
    const OTHER = "ZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZ";
    session.setSecret(SECRET);
    const calls: string[] = [];
    const env = { location: { hash: "#k=" + OTHER, pathname: "/" }, history: { replaceState: (_d: unknown, _t: string, u: string) => calls.push(u) }, storage };
    expect(session.takeSecretFromUrl(env)).toBe(false);
    expect(calls).toEqual(["/#/"]);
    expect(session.getSecret()).toBe(SECRET);
    expect(session.hasPending()).toBe(true);
    // the daemon does not know it: the good session stays
    expect(await session.confirmPending(async () => false)).toBe(false);
    expect(session.getSecret()).toBe(SECRET);
    expect(session.hasPending()).toBe(false);
    // a real new login: adopted
    session.takeSecretFromUrl(env);
    expect(await session.confirmPending(async (s: string) => s === OTHER)).toBe(true);
    expect(session.getSecret()).toBe(OTHER);
  });
});

describe("secret from the address", () => {
  test("parseFragment accepts base64url of 16 to 128 characters only", () => {
    expect(session.parseFragment("#k=" + SECRET)).toEqual({ present: true, secret: SECRET });
    expect(session.parseFragment("#k=short")).toEqual({ present: true, secret: null });
    expect(session.parseFragment("#k=" + "a".repeat(129))).toEqual({ present: true, secret: null });
    expect(session.parseFragment("#k=" + "a".repeat(20) + "%3Cb%3E")).toEqual({ present: true, secret: null });
    expect(session.parseFragment("#/projects")).toEqual({ present: false, secret: null });
    expect(session.parseFragment("")).toEqual({ present: false, secret: null });
  });

  test("takeSecretFromUrl stores the secret and cleans the address before the router runs", () => {
    const calls: string[] = [];
    const ok = session.takeSecretFromUrl({ location: { hash: "#k=" + SECRET, pathname: "/" }, history: { replaceState: (_d: unknown, _t: string, u: string) => calls.push(u) }, storage });
    expect(ok).toBe(true);
    expect(calls).toEqual(["/#/"]);
    expect(storage.getItem(session.STORAGE_KEY)).toBe(SECRET);
    expect(session.getSecret()).toBe(SECRET);
  });

  test("a malformed secret is refused, but the address is cleaned all the same", () => {
    const calls: string[] = [];
    expect(session.takeSecretFromUrl({ location: { hash: "#k=<script>", pathname: "/" }, history: { replaceState: (_d: unknown, _t: string, u: string) => calls.push(u) }, storage })).toBe(false);
    expect(calls).toEqual(["/#/"]);
    expect(session.getSecret()).toBeNull();
  });

  test("no #k= leaves the address alone", () => {
    const calls: string[] = [];
    expect(session.takeSecretFromUrl({ location: { hash: "#/kev", pathname: "/" }, history: { replaceState: (_d: unknown, _t: string, u: string) => calls.push(u) }, storage })).toBe(false);
    expect(calls).toEqual([]);
  });

  test("blocked storage keeps the secret in memory", () => {
    const blocked = { getItem: () => { throw new Error("blocked"); }, setItem: () => { throw new Error("blocked"); }, removeItem: () => { throw new Error("blocked"); } };
    expect(session.setSecret(SECRET, blocked)).toBe(true);
    expect(session.getSecret(blocked)).toBe(SECRET);
    session.clearSecret(blocked);
    expect(session.getSecret(blocked)).toBeNull();
  });
});

describe("requests", () => {
  /** Captures fetch calls and answers with the given status. */
  function stubFetch(status = 200, body: unknown = { ok: true }) {
    const seen: Array<{ url: string; init: RequestInit }> = [];
    globalThis.fetch = (async (url: string, init: RequestInit) => {
      seen.push({ url, init });
      return new Response(status === 204 ? null : JSON.stringify(status >= 400 ? { error: { code: status === 401 ? "auth.required" : "x" } } : body), { status, headers: { "content-type": "application/json" } });
    }) as any;
    return seen;
  }

  test("every request sends X-Czujka-Session, without cookies", async () => {
    session.setSecret(SECRET);
    const seen = stubFetch();
    await api.api.get("/overview");
    await api.api.post("/projects", { path: "C:\\x" });
    await api.api.patch("/settings", {});
    await api.api.del("/projects/p1");
    expect(seen.length).toBe(4);
    for (const { init } of seen) {
      const h = init.headers as Record<string, string>;
      expect(h["X-Czujka-Session"]).toBe(SECRET);
      expect(init.credentials).toBe("omit");
    }
    const post = seen[1]!.init.headers as Record<string, string>;
    expect(post["X-Czujka"]).toBe("1");
    expect(post["Content-Type"]).toBe("application/json");
    expect(seen.every(({ url }) => !url.includes(SECRET))).toBe(true);
  });

  test("401 forgets the secret and switches to the locked screen", async () => {
    session.setSecret(SECRET);
    stubFetch(401);
    let locked = 0;
    const off = api.onLocked(() => locked++);
    await expect(api.api.get("/overview")).rejects.toMatchObject({ status: 401, code: "auth.required" });
    off();
    expect(locked).toBe(1);
    expect(session.getSecret()).toBeNull();
    expect(storage.getItem(session.STORAGE_KEY)).toBeNull();
  });

  test("endSession (logout) clears the secret too", () => {
    session.setSecret(SECRET);
    let locked = 0;
    const off = api.onLocked(() => locked++);
    api.endSession();
    off();
    expect(locked).toBe(1);
    expect(session.getSecret()).toBeNull();
  });
});

describe("SSE with one-time tickets", () => {
  class FakeES {
    static all: FakeES[] = [];
    url: string;
    closed = false;
    onopen: (() => void) | null = null;
    onerror: (() => void) | null = null;
    constructor(url: string) {
      this.url = url;
      FakeES.all.push(this);
    }
    addEventListener() {}
    close() {
      this.closed = true;
    }
  }
  const tick = () => new Promise((r) => setTimeout(r, 0));

  test("each reconnect asks for a new ticket, closes the old source and waits 1, 2, 5 s", async () => {
    FakeES.all = [];
    let n = 0;
    const timers: Array<{ fn: () => void; ms: number }> = [];
    const states: string[] = [];
    const stop = sse.connectStream(() => {}, (s: string) => states.push(s), {
      getTicket: async () => "ticket-" + ++n,
      EventSource: FakeES as any,
      setTimeout: (fn: () => void, ms: number) => timers.push({ fn, ms }),
      clearTimeout: () => {},
      doc: null,
    });
    await tick();
    expect(FakeES.all.map((e) => e.url)).toEqual(["/api/v1/stream?ticket=ticket-1"]);
    for (let i = 0; i < 3; i++) {
      FakeES.all.at(-1)!.onerror!();
      expect(FakeES.all.at(-1)!.closed).toBe(true);
      timers.at(-1)!.fn();
      await tick();
    }
    expect(FakeES.all.map((e) => e.url)).toEqual(["ticket-1", "ticket-2", "ticket-3", "ticket-4"].map((t) => "/api/v1/stream?ticket=" + t));
    expect(timers.map((t) => t.ms)).toEqual([1000, 2000, 5000]);
    expect(FakeES.all.filter((e) => !e.closed).length).toBe(1);
    FakeES.all.at(-1)!.onopen!();
    expect(states.at(-1)).toBe("open");
    stop();
    expect(FakeES.all.every((e) => e.closed)).toBe(true);
  });

  test("a failed ticket retries with the same pauses, a 401 stops for good", async () => {
    FakeES.all = [];
    const timers: Array<{ fn: () => void; ms: number }> = [];
    let fail = true;
    sse.connectStream(() => {}, () => {}, {
      getTicket: async () => {
        if (fail) throw new api.ApiError(0, "network");
        throw new api.ApiError(401, "auth.required");
      },
      EventSource: FakeES as any,
      setTimeout: (fn: () => void, ms: number) => timers.push({ fn, ms }),
      clearTimeout: () => {},
      doc: null,
    });
    await tick();
    expect(timers.map((t) => t.ms)).toEqual([1000]);
    fail = false;
    timers[0]!.fn();
    await tick();
    expect(timers.length).toBe(1);
    expect(FakeES.all.length).toBe(0);
  });
});

describe("no cookies in the panel", () => {
  const ROOT = resolve(import.meta.dir, "../../src/ui");
  const walk = (d: string): string[] => readdirSync(d).flatMap((n) => { const p = join(d, n); return statSync(p).isDirectory() ? walk(p) : [p]; });
  const files = walk(ROOT).filter((f) => /\.(js|ts|html)$/.test(f));

  test.each(files.map((f) => [relative(ROOT, f).replace(/\\/g, "/"), f]))("%s: no document.cookie, no credentials include, no API links", (_n, file) => {
    const src = readFileSync(file as string, "utf8");
    expect(src).not.toMatch(/document\.cookie/);
    expect(src).not.toMatch(/credentials\s*:\s*["']include["']/);
    expect(src).not.toMatch(/href\s*[:=]\s*["'`]\/api\//);
  });
});
