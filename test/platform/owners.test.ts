// N-11: who owns the data folder and the files that matter (token, database, service and install records), the
// cache folder outside home, and N-09: run/daemon.lock is never taken from a live Czujka.

import { afterEach, describe, expect, test } from "bun:test";
import { existsSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { ensureDirs, resolvePaths } from "../../src/core/paths.ts";
import { lockOwnerAlive } from "../../src/platform/daemon-info.ts";
import { fakeEnv } from "../../src/platform/env.ts";
import { hardenHome, ownedFiles, ownerAllowed, prepareCacheDir, SID_ADMINISTRATORS, SID_SYSTEM } from "../../src/platform/harden.ts";
import { createFakeRunner } from "../../src/platform/runner.ts";

const USER = "S-1-5-21-1111111111-2222222222-3333333333-1001";
const OTHER = "S-1-5-21-9999999999-8888888888-7777777777-1002";
const USERS_GROUP = "S-1-5-32-545";
const WHOAMI = { stdout: `"pc\\user","${USER}"` };

const dirs: string[] = [];
afterEach(() => {
  for (const d of dirs.splice(0)) rmSync(d, { recursive: true, force: true });
});

function home() {
  const h = mkdtempSync(join(tmpdir(), "czujka-owner-"));
  dirs.push(h);
  const p = resolvePaths(h);
  ensureDirs(p);
  return p;
}

/** ACL listing with the given owner per path (default the user) and only the user's own rights. */
function ownerRunner(owners: (path: string) => string) {
  return createFakeRunner((c) => {
    if (c.cmd.endsWith("whoami.exe")) return WHOAMI;
    if (c.cmd.endsWith("powershell.exe")) {
      const paths = c.opts.env!.CZUJKA_ACL_PATHS!.split("|");
      return { stdout: paths.flatMap((x) => [`O|${x}|${owners(x)}`, `A|${x}|${USER}|Allow|2032127`]).join("\r\n") };
    }
    return {};
  });
}

describe("N-11: owners", () => {
  test("allowed owners: the user, Administrators, SYSTEM; the watched files", () => {
    expect(ownerAllowed(USER, USER)).toBe(true);
    expect(ownerAllowed(SID_ADMINISTRATORS, USER)).toBe(true);
    expect(ownerAllowed(SID_SYSTEM, USER)).toBe(true);
    expect(ownerAllowed(OTHER, USER)).toBe(false);
    expect(ownerAllowed(USERS_GROUP, USER)).toBe(false);
    const p = home();
    expect(ownedFiles(p)).toEqual([p.tokenFile, p.db, join(p.home, "service.json"), join(p.home, "install.json")]);
  });

  test("a home owned by another account is insecure (the daemon refuses to start); Administrators or SYSTEM is fine", async () => {
    const p = home();
    const bad = await hardenHome(p, ownerRunner((x) => (x === p.home ? OTHER : USER)), fakeEnv("/r", "win32"));
    expect(bad.insecure).toEqual([`${p.home} (owner ${OTHER})`]);
    const ok = await hardenHome(p, ownerRunner((x) => (x === p.home ? SID_ADMINISTRATORS : SID_SYSTEM)), fakeEnv("/r", "win32"));
    expect(ok.insecure).toEqual([]);
  });

  test("a token owned by another account is removed (tokenReset); another foreign-owned file blocks the start", async () => {
    const p = home();
    writeFileSync(p.tokenFile, "known-to-someone-else");
    writeFileSync(p.db, "");
    writeFileSync(join(p.home, "service.json"), "{}");
    const runner = ownerRunner((x) => (x === p.tokenFile || x === p.db ? OTHER : USER));
    const r = await hardenHome(p, runner, fakeEnv("/r", "win32"));
    expect(r.tokenReset).toBe(true);
    expect(existsSync(p.tokenFile)).toBe(false);
    expect(r.actions.some((a) => a.startsWith("token: owned by"))).toBe(true);
    expect(r.insecure).toEqual([`${p.db} (owner ${OTHER})`]);
    const listed = runner.calls.find((c) => c.cmd.endsWith("powershell.exe"))!.opts.env!.CZUJKA_ACL_PATHS!.split("|");
    expect(listed).toContain(p.tokenFile);
    expect(listed).toContain(join(p.home, "service.json"));
    expect(listed).not.toContain(join(p.home, "install.json")); // missing files are not listed
  });

  test("prepareCacheDir: a foreign owner is refused before icacls runs; a writer left after icacls is refused; failures never thrown", async () => {
    const dir = mkdtempSync(join(tmpdir(), "czujka-cache-"));
    dirs.push(dir);
    // U-11c: read first, change rights only when the read is clean
    const foreign = createFakeRunner((c) => {
      if (c.cmd.endsWith("whoami.exe")) return WHOAMI;
      if (c.cmd.endsWith("powershell.exe")) return { stdout: `O|${dir}|${OTHER}\r\nA|${dir}|S-1-1-0|Allow|1245631` };
      return {};
    });
    const r = await prepareCacheDir(dir, foreign, fakeEnv("/r", "win32"));
    expect(!r.ok && r.reason).toBe("insecure");
    expect(!r.ok && r.insecure).toEqual([`${dir} (owner ${OTHER})`]);
    expect(foreign.calls.some((c) => c.cmd.endsWith("icacls.exe"))).toBe(false);
    // an inherited writer on the root is what icacls removes; one that survives it is a refusal
    const stays = createFakeRunner((c) => {
      if (c.cmd.endsWith("whoami.exe")) return WHOAMI;
      if (c.cmd.endsWith("powershell.exe")) return { stdout: `O|${dir}|${USER}\r\nA|${dir}|S-1-1-0|Allow|1245631` };
      return {};
    });
    const s = await prepareCacheDir(dir, stays, fakeEnv("/r", "win32"));
    expect(stays.calls.find((c) => c.cmd.endsWith("icacls.exe"))!.args.slice(0, 3)).toEqual([dir, "/inheritance:r", "/grant:r"]);
    expect(!s.ok && s.insecure).toEqual([`${dir} (writable by S-1-1-0)`]);
    const failing = await prepareCacheDir(dir, createFakeRunner((c) => (c.cmd.endsWith("whoami.exe") ? WHOAMI : { code: 5, stderr: "not supported" })), fakeEnv("/r", "win32"));
    expect(!failing.ok && failing.reason).toBe("harden_failed");
  });
});

describe("N-09: run/daemon.lock", () => {
  test("dead pid, our own pid or a pid from before the last boot: free; a live pid after boot: taken", () => {
    const now = Date.now();
    expect(lockOwnerAlive({ pid: 4242, startedAt: now - 1000 }, () => false)).toBe(false);
    expect(lockOwnerAlive({ pid: process.pid, startedAt: now }, () => true)).toBe(false);
    expect(lockOwnerAlive({ pid: 4242, startedAt: 1 }, () => true)).toBe(false);
    if (process.platform !== "linux") {
      expect(lockOwnerAlive({ pid: 4242, startedAt: now - 1000 }, () => true)).toBe(true);
      expect(lockOwnerAlive({ pid: 4242, startedAt: 0 }, () => true)).toBe(true); // bare pid from an earlier build
    }
  });
});
