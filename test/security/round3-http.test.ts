// Round 3 regressions over real HTTP (random port, temporary home), and the daemon start in a temporary home.
// T-02: an event stream ends with the credential that opened it: token rotation (streams opened with the token too),
// logout (and that session's tickets), session expiry (found by the periodic check; the stream never extends the
// session), and a ticket whose session is gone is refused.
// T-07: cache.dir set to a folder needs the token and a folder that passes prepareCacheDir; a folder that cannot be
// made safe is refused at change time and, at daemon start, not used (default folder, daemon.cache_rejected).

import { afterEach, describe, expect, test } from "bun:test";
import { existsSync, mkdirSync, mkdtempSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import type { HttpServer, Modules } from "../../src/core/contracts.ts";
import { openDb, setSetting } from "../../src/core/db.ts";
import { setDriveTypesForTest } from "../../src/core/localpath.ts";
import { ensureDirs, resolvePaths } from "../../src/core/paths.ts";
import { startDaemon, type Factories } from "../../src/daemon.ts";
import { pingProof, revokeAllSessions } from "../../src/http/auth.ts";
import { fakeEnv } from "../../src/platform/env.ts";
import { prepareCacheDir, SID_ADMINISTRATORS } from "../../src/platform/harden.ts";
import { createFakeRunner } from "../../src/platform/runner.ts";
import { start, type Running } from "../http/fixtures.ts";

const JSONH = { "Content-Type": "application/json", "X-Czujka": "1" };
let r: Running | null = null;
const tmp: string[] = [];
afterEach(async () => {
  setDriveTypesForTest(null);
  if (r) await r.stop();
  r = null;
  for (const d of tmp.splice(0)) rmSync(d, { recursive: true, force: true });
});

async function login(run: Running): Promise<string> {
  const res = await fetch(`${run.base}/login?code=${run.issueLoginCode()}`, { redirect: "manual" });
  return res.headers.get("location")!.slice("/#k=".length);
}
const S = (k: string, extra: Record<string, string> = {}) => ({ "X-Czujka-Session": k, ...extra });
const B = (run: Running, extra: Record<string, string> = {}) => ({ Authorization: `Bearer ${run.token}`, ...extra });

/** Reads the stream until it ends or ms pass. ended: the server closed it. */
async function drain(res: Response, ms: number): Promise<{ ended: boolean; text: string }> {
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

async function firstChunk(res: Response) {
  expect(res.status).toBe(200);
  return res.body!.getReader();
}

async function ticketFor(run: Running, headers: Record<string, string>): Promise<string> {
  const t = (await (await fetch(`${run.base}/api/v1/stream/ticket`, { method: "POST", headers: { ...headers, ...JSONH } })).json()) as { ticket: string };
  return t.ticket;
}

describe("T-02: an event stream lives only as long as its credential", () => {
  test("rotation closes streams opened with the token itself and with a token ticket", async () => {
    r = await start({ ssePingMs: 40 });
    const direct = await fetch(`${r.base}/api/v1/stream`, { headers: B(r) });
    expect(direct.status).toBe(200);
    const viaTicket = await fetch(`${r.base}/api/v1/stream?ticket=${await ticketFor(r, B(r))}`);
    expect(viaTicket.status).toBe(200);
    const rot = await fetch(`${r.base}/api/v1/auth/token/rotate`, { method: "POST", headers: B(r, JSONH) });
    expect(rot.status).toBe(200);
    r.fx.modules.core.bus.emit("notification" as never, { projectName: "secret-project", refId: "GHSA-xxxx" } as never);
    for (const s of [direct, viaTicket]) {
      const out = await drain(s, 2000);
      expect(out.ended).toBe(true);
      expect(out.text).not.toContain("secret-project");
    }
    const row = r.fx.modules.core.db.query<{ data: string }, []>("SELECT data FROM event WHERE code = 'auth.token_rotated'").get();
    expect(JSON.parse(row!.data).streamsClosed).toBe(2);
    r.token = (await Bun.file(r.fx.modules.core.paths.tokenFile).text()).trim();
  });

  test("logout closes that session's streams and voids its unused tickets; other sessions keep theirs", async () => {
    r = await start({ ssePingMs: 40 });
    const k = await login(r);
    const other = await login(r);
    const mine = await fetch(`${r.base}/api/v1/stream?ticket=${await ticketFor(r, S(k))}`);
    const theirs = await fetch(`${r.base}/api/v1/stream?ticket=${await ticketFor(r, S(other))}`);
    expect(mine.status).toBe(200);
    expect(theirs.status).toBe(200);
    const spare = await ticketFor(r, S(k));
    const out = await fetch(`${r.base}/api/v1/logout`, { method: "POST", headers: S(k, JSONH) });
    expect(out.status).toBe(204);
    r.fx.modules.core.bus.emit("notification" as never, { projectName: "after-logout" } as never);
    const a = await drain(mine, 2000);
    expect(a.ended).toBe(true);
    expect(a.text).not.toContain("after-logout");
    expect((await fetch(`${r.base}/api/v1/stream?ticket=${spare}`)).status).toBe(401);
    const b = await drain(theirs, 300);
    expect(b.ended).toBe(false);
    expect(b.text).toContain("after-logout");
  });

  test("session expiry (12 h idle, 7 days) closes the stream at the next check; the stream does not extend the session", async () => {
    r = await start({ ssePingMs: 30 });
    const k = await login(r);
    const res = await fetch(`${r.base}/api/v1/stream?ticket=${await ticketFor(r, S(k))}`);
    const reader = await firstChunk(res);
    // 11 h later, with pings (and their checks) running: still open, and no request renewed the session
    r.fx.clock.t += 11 * 3_600_000;
    await Bun.sleep(150);
    // 2 h more: 13 h since the last request, so the session is gone and the stream must end
    r.fx.clock.t += 2 * 3_600_000;
    r.fx.modules.core.bus.emit("notification" as never, { projectName: "after-expiry" } as never);
    const dec = new TextDecoder();
    let text = "";
    let ended = false;
    const deadline = Date.now() + 2000;
    while (Date.now() < deadline) {
      const x = await Promise.race([reader.read(), Bun.sleep(deadline - Date.now()).then(() => null)]);
      if (x === null) break;
      if (x.done) {
        ended = true;
        break;
      }
      text += dec.decode(x.value);
    }
    expect(ended).toBe(true);
    // the credential is checked before every event: nothing is sent once the session is gone
    expect(text).not.toContain("after-expiry");
    expect((await fetch(`${r.base}/api/v1/session`, { headers: S(k) })).status).toBe(401);
  });

  test("the 7-day ceiling: a session used every hour still ends, and so does its stream", async () => {
    r = await start({ ssePingMs: 30 });
    const k = await login(r);
    const res = await fetch(`${r.base}/api/v1/stream?ticket=${await ticketFor(r, S(k))}`);
    expect(res.status).toBe(200);
    for (let h = 0; h < 7 * 24; h += 6) {
      r.fx.clock.t += 6 * 3_600_000;
      if (h + 6 < 7 * 24) expect((await fetch(`${r.base}/api/v1/session`, { headers: S(k) })).status).toBe(200);
    }
    r.fx.clock.t += 3_600_000;
    const out = await drain(res, 2000);
    expect(out.ended).toBe(true);
  });

  test("a ticket is worth no more than its session: a session ended elsewhere makes its live ticket useless", async () => {
    r = await start({ ssePingMs: 1000 });
    const k = await login(r);
    const t = await ticketFor(r, S(k));
    // `czujka token rotate` without the daemon's help (or the 7-day ceiling) ends the session in the database while
    // the 30 s ticket is still within its time
    revokeAllSessions(r.fx.modules.core.db);
    expect((await fetch(`${r.base}/api/v1/stream?ticket=${t}`)).status).toBe(401);
  });
});

describe("T-07: cache.dir", () => {
  test("a folder needs the token (403 from a panel session) and passes prepareCacheDir before it is stored", async () => {
    const seen: string[] = [];
    r = await start({ prepareCacheDir: async (dir) => (seen.push(dir), { ok: true, real: `${dir}-real`, actions: [] }) });
    const k = await login(r);
    const dir = join(tmpdir(), "czujka-cache-x");
    const viaPanel = await fetch(`${r.base}/api/v1/settings`, { method: "PATCH", headers: S(k, JSONH), body: JSON.stringify({ "cache.dir": dir }) });
    expect(viaPanel.status).toBe(403);
    const body = (await viaPanel.json()) as any;
    expect(body.error.code).toBe("settings.token_required");
    expect(body.error.data.keys).toEqual(["cache.dir"]);
    expect(seen).toEqual([]);
    const viaToken = await fetch(`${r.base}/api/v1/settings`, { method: "PATCH", headers: B(r, JSONH), body: JSON.stringify({ "cache.dir": dir }) });
    expect(viaToken.status).toBe(200);
    expect(seen).toEqual([dir]);
    expect(((await viaToken.json()) as any)["cache.dir"]).toBe(`${dir}-real`);
    // back to the default is a tightening: a session may do it
    const back = await fetch(`${r.base}/api/v1/settings`, { method: "PATCH", headers: S(k, JSONH), body: JSON.stringify({ "cache.dir": "" }) });
    expect(back.status).toBe(200);
  });

  test("a folder that cannot be made safe is refused at change time and nothing is stored", async () => {
    r = await start({ prepareCacheDir: async () => ({ ok: false, reason: "insecure", errors: [], insecure: ["X (owner S-1-5-21-9)"] }) });
    const res = await fetch(`${r.base}/api/v1/settings`, { method: "PATCH", headers: B(r, JSONH), body: JSON.stringify({ "cache.dir": join(tmpdir(), "czujka-cache-y") }) });
    expect(res.status).toBe(400);
    const body = (await res.json()) as any;
    expect(body.error.code).toBe("settings.cache_dir_refused");
    expect(body.error.data.reason).toBe("insecure");
    expect(r.fx.modules.core.setting("cache.dir")).toBe("");
    const ev = r.fx.modules.core.db.query<{ kind: string }, []>("SELECT kind FROM event WHERE code = 'settings.cache_dir_refused'").get();
    expect(ev?.kind).toBe("security");
  });
});

// ------------------------------------------------------------------ prepareCacheDir and the daemon start

const USER = "S-1-5-21-1111111111-2222222222-3333333333-1001";
const OTHER = "S-1-5-21-9999999999-8888888888-7777777777-1002";

/** Windows as seen through a fake runner: whoami says USER, owners come from ownerOf, rights are the user's only. */
function winRunner(ownerOf: (path: string) => string, icaclsCode = 0) {
  return createFakeRunner((c) => {
    if (c.cmd.endsWith("whoami.exe")) return { stdout: `"pc\\user","${USER}"` };
    if (c.cmd.endsWith("icacls.exe")) return { code: icaclsCode, stderr: icaclsCode ? "not supported" : "" };
    if (c.cmd.endsWith("powershell.exe")) {
      const paths = c.opts.env!.CZUJKA_ACL_PATHS!.split("|");
      return { stdout: paths.flatMap((x) => [`O|${x}|${ownerOf(x)}`, `A|${x}|${USER}|Allow|2032127`]).join("\r\n") };
    }
    return {};
  });
}

function scratch(): string {
  const d = mkdtempSync(join(tmpdir(), "czujka-r3-"));
  tmp.push(d);
  return d;
}

describe("T-07: prepareCacheDir", () => {
  test("a missing folder is created and tightened; a foreign owner, a failed tightening or a share is refused", async () => {
    const root = scratch();
    const env = fakeEnv(root, "win32");
    const dir = join(root, "outside", "cache");
    const ok = await prepareCacheDir(dir, winRunner(() => USER), env);
    expect(ok.ok).toBe(true);
    expect(existsSync(dir)).toBe(true);
    const admins = await prepareCacheDir(dir, winRunner(() => SID_ADMINISTRATORS), env);
    expect(admins.ok).toBe(true);
    const foreign = await prepareCacheDir(dir, winRunner(() => OTHER), env);
    expect(foreign.ok).toBe(false);
    expect(!foreign.ok && foreign.reason).toBe("insecure");
    const failed = await prepareCacheDir(dir, winRunner(() => USER, 5), env);
    expect(!failed.ok && failed.reason).toBe("harden_failed");
    expect(!(await prepareCacheDir("\\\\host\\share\\cache", winRunner(() => USER), env)).ok).toBe(true);
    if (process.platform === "win32") {
      // the drive "is" a share: refused before anything is created on it
      const letter = root[0]!.toUpperCase();
      setDriveTypesForTest((l) => (l === letter ? 4 : 3));
      const other = join(root, "never-created");
      const share = await prepareCacheDir(other, winRunner(() => USER), env);
      expect(!share.ok && share.reason).toBe("not_local");
      setDriveTypesForTest(null);
      expect(existsSync(other)).toBe(false);
      // a junction to a "share" drive: refused from the link, nothing is created behind it
      const link = join(root, "to-q");
      let made = true;
      try {
        symlinkSync("Q:\\czujka-no-such-target", link, "junction");
      } catch {
        made = false;
      }
      if (made) {
        setDriveTypesForTest((l) => (l === "Q" ? 4 : 3));
        const viaLink = await prepareCacheDir(join(link, "cache"), winRunner(() => USER), env);
        expect(!viaLink.ok && viaLink.reason).toBe("not_local");
      }
    }
  });
});

describe("T-07: the daemon start", () => {
  const TOKEN = "t".repeat(43);

  function factories(): Partial<Factories> {
    return {
      createFeeds: () => ({ startScheduler() {}, stopScheduler() {}, isBusy: () => false, updateAll: async () => [], list: () => [], outbound: { allowedHosts: () => [] } }) as unknown as Modules["feeds"],
      createScanner: () => ({}) as Modules["scanner"],
      createEngine: () => ({ start() {}, stop() {} }) as unknown as Modules["engine"],
      createUi: () => ({ asset: () => null }),
      createMcp: () => ({ handle: async () => null, describe: () => ({}) as never }),
      createHttpServer: () => {
        const s = Bun.serve({
          hostname: "127.0.0.1",
          port: 0,
          fetch: (req): Response => {
            const nonce = new URL(req.url).searchParams.get("nonce");
            return Response.json({ name: "czujka", ok: true, ...(nonce ? { proof: pingProof(TOKEN, nonce, s.port!) } : {}) });
          },
        });
        return { port: s.port!, url: `http://127.0.0.1:${s.port}`, stop: async () => void s.stop(true), issueLoginCode: () => "x" } satisfies HttpServer;
      },
      ensureToken: (p) => {
        writeFileSync(p.tokenFile, TOKEN);
        return TOKEN;
      },
    };
  }

  async function startWith(cacheDir: string, ownerOf: (p: string) => string) {
    const root = scratch();
    const home = join(root, "home");
    const paths = resolvePaths(home, join(home, "cache"));
    ensureDirs(paths);
    const db = openDb({ file: paths.db });
    setSetting(db, "cache.dir", cacheDir);
    db.close();
    const d = await startDaemon({
      home,
      port: 0,
      handleSignals: false,
      initialUpdate: false,
      logToStderr: false,
      stopPollMs: 20,
      factories: factories(),
      platform: { env: fakeEnv(root, "win32"), runner: winRunner(ownerOf) },
      selfcheck: { firstDelayMs: 60_000 },
    });
    return { d, home };
  }

  test("a cache folder owned by another account is not used: default folder, daemon.cache_rejected", async () => {
    const outside = join(scratch(), "shared-cache");
    mkdirSync(outside, { recursive: true });
    const { d, home } = await startWith(outside, (p) => (p.toLowerCase().startsWith(outside.toLowerCase()) ? OTHER : USER));
    try {
      expect(d.modules.core.setting("cache.dir")).toBe("");
      expect(d.modules.core.paths.cache).toBe(join(home, "cache"));
      const ev = d.modules.core.db.query<{ kind: string; data: string }, []>("SELECT kind, data FROM event WHERE code = 'daemon.cache_rejected'").get();
      expect(ev?.kind).toBe("security");
      expect(JSON.parse(ev!.data).reason).toBe("insecure");
    } finally {
      await d.stop();
    }
  });

  test("a cache folder missing at start is created, tightened and used", async () => {
    const outside = join(scratch(), "new", "cache");
    const { d } = await startWith(outside, () => USER);
    try {
      expect(existsSync(outside)).toBe(true);
      expect(d.modules.core.setting("cache.dir")).toBe(outside);
      expect(d.modules.core.paths.cache.toLowerCase()).toBe(outside.toLowerCase());
    } finally {
      await d.stop();
    }
  });
});
