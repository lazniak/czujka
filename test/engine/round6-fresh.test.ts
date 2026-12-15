// Round 6 (U-06 remainder): the freshness proof behind project_status compares content, not only modification times.
// A lockfile rewritten and given its old time back, an archive unpacked or a copy with kept times (cp -p, tar x,
// rsync -t) must not leave a PASS standing. Real engine and real scanner on a temporary folder.

import { afterEach, beforeEach, describe, expect, test } from "bun:test";
import { statSync, utimesSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { fingerprint } from "../../src/scan/walk.ts";
import { realMcp, type RealMcp, writeLock } from "../security/real-mcp.ts";

let m: RealMcp;
beforeEach(() => {
  m = realMcp({ scanner: "real" });
});
afterEach(() => m.cleanup());

const stale = (repo: string) => m.modules.engine.getProject(repo).stale;

async function scanned(name: string): Promise<string> {
  const repo = m.dir(name);
  writeLock(repo, { lodash: "4.17.21" });
  await m.call("scan_project", { path: repo });
  expect(stale(repo)).toBe(false);
  return repo;
}

describe("U-06: content fingerprints and change times", () => {
  test("the scanner gives a fingerprint (size and hash of the bytes) for every file it read", async () => {
    const repo = m.dir("prints");
    writeLock(repo, { lodash: "4.17.21" });
    writeFileSync(join(repo, "requirements.txt"), "flask==2.0.0\n");
    const r = await m.modules.scanner.scanPath(repo, {});
    expect(Object.keys(r.fingerprints ?? {}).sort()).toEqual([...r.files].sort());
    expect(r.fingerprints!["requirements.txt"]).toBe(fingerprint(new TextEncoder().encode("flask==2.0.0\n")));
    expect(r.fingerprints!["requirements.txt"]!.startsWith("13:")).toBe(true);
  });

  test("a lockfile rewritten with its old modification time put back is stale", async () => {
    const repo = await scanned("timeback");
    const lock = join(repo, "package-lock.json");
    const before = statSync(lock);
    writeLock(repo, { express: "4.0.0" });
    utimesSync(lock, before.atime, before.mtime);
    expect(Math.abs(statSync(lock).mtimeMs - before.mtimeMs)).toBeLessThan(1);
    expect(stale(repo)).toBe(true);
    const st = await m.call("project_status", { project: repo });
    expect(st.structuredContent.blockReasons).toContain("project.stale");
  });

  test("a file in a new folder whose times are set back (an unpacked archive) is stale through the folder", async () => {
    const repo = await scanned("unpacked");
    const old = new Date(Date.now() - 86_400_000);
    writeFileSync(join(repo, "requirements.txt"), "evil==1.0\n");
    utimesSync(join(repo, "requirements.txt"), old, old);
    utimesSync(repo, old, old);
    expect(stale(repo)).toBe(true);
  });

  test("the content is compared: a fingerprint that does not match, or is missing, is stale", async () => {
    const repo = m.dir("hash");
    writeLock(repo, { lodash: "4.17.21" });
    const s = m.modules.scanner;
    const orig = s.scanPath.bind(s);
    let mode: "real" | "other" | "missing" = "real";
    s.scanPath = async (root, opts) => {
      const r = await orig(root, opts);
      const prints = { ...(r.fingerprints ?? {}) };
      const size = prints["package-lock.json"]!.split(":")[0];
      // the same size and other bytes: what a scan of different content with the time set back would have given
      if (mode === "other") prints["package-lock.json"] = `${size}:0`;
      if (mode === "missing") delete prints["package-lock.json"];
      return { ...r, fingerprints: prints };
    };
    await m.call("scan_project", { path: repo });
    expect(stale(repo)).toBe(false);
    mode = "other";
    await m.call("scan_project", { path: repo });
    expect(stale(repo)).toBe(true);
    mode = "missing";
    await m.call("scan_project", { path: repo });
    expect(stale(repo)).toBe(true);
    mode = "real";
    await m.call("scan_project", { path: repo });
    expect(stale(repo)).toBe(false);
  });

  test("a stand-in scanner without fingerprints is checked by times only (no false stale)", async () => {
    const repo = m.dir("legacy");
    writeLock(repo, { lodash: "4.17.21" });
    const s = m.modules.scanner;
    const orig = s.scanPath.bind(s);
    s.scanPath = async (root, opts) => {
      const { fingerprints: _drop, ...r } = await orig(root, opts);
      void _drop;
      return r;
    };
    await m.call("scan_project", { path: repo });
    expect(stale(repo)).toBe(false);
    writeLock(repo, { express: "4.0.0" });
    expect(stale(repo)).toBe(true);
  });
});
