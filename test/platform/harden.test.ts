// S-12: the data folder is tightened at every start; a folder others can still write to stops the daemon.

import { afterEach, describe, expect, test } from "bun:test";
import { chmodSync, mkdtempSync, rmSync, statSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { ensureDirs, resolvePaths } from "../../src/core/paths.ts";
import { fakeEnv } from "../../src/platform/env.ts";
import { foreignWriters, hardenHome, parseAclListing, parseWhoamiSid, SID_ADMINISTRATORS, SID_SYSTEM } from "../../src/platform/harden.ts";
import { createFakeRunner } from "../../src/platform/runner.ts";

const USER = "S-1-5-21-1111111111-2222222222-3333333333-1001";
const USERS_GROUP = "S-1-5-32-545";
const homes: string[] = [];
afterEach(() => {
  for (const h of homes.splice(0)) rmSync(h, { recursive: true, force: true });
});

function home() {
  const h = mkdtempSync(join(tmpdir(), "czujka-harden-"));
  homes.push(h);
  const p = resolvePaths(h);
  ensureDirs(p);
  return p;
}

describe("Windows ACL", () => {
  test("parsers", () => {
    expect(parseWhoamiSid('"desktop-x\\pawel","' + USER + '"\r\n')).toBe(USER);
    expect(parseWhoamiSid("garbage")).toBeNull();
    const l = parseAclListing(`O|C:\\h|${USER}\r\nA|C:\\h|${USER}|Allow|2032127\r\nA|C:\\h|${USERS_GROUP}|Allow|1179817\r\nA|C:\\h|${USERS_GROUP}|Allow|278\r\n`);
    expect(l.owners.get("C:\\h")).toBe(USER);
    // Read & execute (1179817) is not write; 278 (write data, append, write attributes) is.
    expect([...foreignWriters(l.entries, USER).entries()].map(([p, s]) => [p, [...s]])).toEqual([["C:\\h", [USERS_GROUP]]]);
  });

  test("icacls with SIDs only, full paths, and a foreign writer removed", async () => {
    const p = home();
    let listings = 0;
    const runner = createFakeRunner((c) => {
      if (c.cmd.endsWith("whoami.exe")) return { stdout: `"pc\\user","${USER}"` };
      if (c.cmd.endsWith("powershell.exe")) {
        listings++;
        const paths = c.opts.env!.CZUJKA_ACL_PATHS!.split("|");
        const rows = paths.map((x) => `A|${x}|${USER}|Allow|2032127`);
        if (listings === 1) rows.push(`A|${p.home}|${USERS_GROUP}|Allow|1245631`);
        return { stdout: rows.join("\r\n") };
      }
      return {};
    });
    const r = await hardenHome(p, runner, fakeEnv("/r", "win32"));
    expect(r.insecure).toEqual([]);
    expect(r.errors).toEqual([]);
    const cmds = runner.calls.map((c) => c.cmd);
    expect(cmds[0]).toBe("C:\\Windows\\System32\\whoami.exe");
    expect(runner.calls[0]!.args).toEqual(["/user", "/fo", "csv", "/nh"]);
    expect(cmds[1]).toBe("C:\\Windows\\System32\\icacls.exe");
    expect(runner.calls[1]!.args).toEqual([p.home, "/inheritance:r", "/grant:r", `*${SID_SYSTEM}:(OI)(CI)F`, `*${SID_ADMINISTRATORS}:(OI)(CI)F`, `*${USER}:(OI)(CI)F`, "/C", "/Q"]);
    const remove = runner.calls.find((c) => c.args.includes("/remove:g"))!;
    expect(remove.args).toEqual([p.home, "/remove:g", `*${USERS_GROUP}`, "/C", "/Q"]);
    // No account names anywhere (they are localised).
    for (const c of runner.calls) for (const a of c.args) if (a.startsWith("*") || a.includes(":(")) expect(a).toMatch(/^\*S-1-[0-9-]+(:\(OI\)\(CI\)F)?$/);
  });

  test("a writer that cannot be removed makes the folder insecure", async () => {
    const p = home();
    const runner = createFakeRunner((c) => {
      if (c.cmd.endsWith("whoami.exe")) return { stdout: `"pc\\user","${USER}"` };
      if (c.cmd.endsWith("powershell.exe")) return { stdout: `A|${p.run}|S-1-1-0|Allow|1245631` };
      if (c.args.includes("/remove:g")) return { code: 5, stderr: "Access is denied." };
      return {};
    });
    const r = await hardenHome(p, runner, fakeEnv("/r", "win32"));
    expect(r.insecure).toEqual([p.run]);
    expect(r.errors[0]).toContain("Access is denied.");
  });

  test("failures are reported, never thrown, and do not by themselves stop the start", async () => {
    const p = home();
    const runner = createFakeRunner((c) => (c.cmd.endsWith("whoami.exe") ? { code: 1, stderr: "boom" } : {}));
    const r = await hardenHome(p, runner, fakeEnv("/r", "win32"));
    expect(r.insecure).toEqual([]);
    expect(r.errors).toEqual(["whoami: boom"]);
    expect(runner.calls.length).toBe(1);
  });
});

describe.skipIf(process.platform === "win32")("POSIX modes", () => {
  test("folders 0700, files 0600, group-writable home refused when it cannot be fixed", async () => {
    const p = home();
    writeFileSync(p.tokenFile, "x");
    chmodSync(p.tokenFile, 0o644);
    chmodSync(p.home, 0o777);
    const r = await hardenHome(p, createFakeRunner(), fakeEnv("/r", "linux"));
    expect(statSync(p.home).mode & 0o777).toBe(0o700);
    expect(statSync(p.tokenFile).mode & 0o777).toBe(0o600);
    expect(r.insecure).toEqual([]);
  });
});
