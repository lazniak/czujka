// S-13 / U-16: a path is checked, then opened. These tests swap a folder on the way for a junction (Windows, works
// without admin rights) or a symbolic link (POSIX) between the check and the open: the open handle must be caught
// pointing elsewhere, and nothing must be read from there.
import { afterAll, beforeAll, expect, test } from "bun:test";
import { mkdirSync, mkdtempSync, renameSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { handleCheckSupport, openVerifiedDir, readVerifiedFile, resolveLocalPath } from "../src/core/localpath.ts";
import { CzujkaError } from "../src/core/types.ts";

const win = process.platform === "win32";
let base: string;
beforeAll(() => {
  base = resolveLocalPath(mkdtempSync(join(tmpdir(), "czujka-handle-")));
});
afterAll(() => {
  rmSync(base, { recursive: true, force: true });
});

const codeOf = (fn: () => unknown): string => {
  try {
    fn();
  } catch (e) {
    if (e instanceof CzujkaError) return e.code;
    throw e;
  }
  return "no-error";
};

/** A folder link: a junction on Windows (no admin rights needed), a symbolic link elsewhere. */
function dirLink(target: string, at: string): void {
  symlinkSync(target, at, win ? "junction" : "dir");
}

test("handle checks are available here (kernel32 through bun:ffi on Windows)", () => {
  expect(handleCheckSupport()).toBe("ok");
});

test("a checked file is read from the handle that was checked", () => {
  const dir = join(base, "plain");
  mkdirSync(dir);
  const f = join(dir, "package-lock.json");
  writeFileSync(f, "{}\n");
  const real = resolveLocalPath(f);
  expect(new TextDecoder().decode(readVerifiedFile(real, 1024))).toBe("{}\n");
  writeFileSync(join(dir, "empty.txt"), "");
  expect(readVerifiedFile(resolveLocalPath(join(dir, "empty.txt")), 10).length).toBe(0);
  expect(codeOf(() => readVerifiedFile(real, 2))).toBe("file.too_large");
  expect(codeOf(() => readVerifiedFile(join(dir, "missing.json"), 10))).toBe("path.not_found");
  expect(openVerifiedDir(resolveLocalPath(dir)).pinned).toBe(false);
});

test("a folder swapped for a link after the check: the read is refused, the other file is never returned", () => {
  const root = join(base, "swap");
  const outside = join(base, "outside");
  mkdirSync(join(root, "sub"), { recursive: true });
  mkdirSync(outside);
  writeFileSync(join(root, "sub", "package-lock.json"), "good");
  writeFileSync(join(outside, "package-lock.json"), "evil");
  const checked = resolveLocalPath(join(root, "sub", "package-lock.json"));
  // the race: after the check, sub/ becomes a link to a folder outside the project
  renameSync(join(root, "sub"), join(root, "sub-old"));
  dirLink(outside, join(root, "sub"));
  expect(codeOf(() => readVerifiedFile(checked, 1024))).toBe("path.changed");
  // the folder itself, checked and then swapped
  const checkedDir = join(root, "sub");
  expect(codeOf(() => openVerifiedDir(checkedDir))).toBe("path.changed");
  expect(codeOf(() => openVerifiedDir(checkedDir, { pin: true }))).toBe("path.changed");
});

test("a pinned folder (Windows): it and every folder above it cannot be renamed until the pin is closed", () => {
  if (!win) return;
  const top = join(base, "pin-top");
  const dir = join(top, "repo");
  mkdirSync(dir, { recursive: true });
  const pin = openVerifiedDir(resolveLocalPath(dir), { pin: true });
  try {
    expect(pin.pinned).toBe(true);
    expect(() => renameSync(dir, join(top, "repo2"))).toThrow();
    expect(() => renameSync(top, join(base, "pin-top2"))).toThrow();
    // reading inside is not blocked
    writeFileSync(join(dir, "a.txt"), "x");
    expect(readVerifiedFile(join(dir, "a.txt"), 10).length).toBe(1);
  } finally {
    pin.close();
    pin.close(); // twice is harmless
  }
  renameSync(dir, join(top, "repo2"));
});

test("the handle check is cheap", () => {
  const f = join(base, "cheap.txt");
  writeFileSync(f, "x".repeat(100));
  const real = resolveLocalPath(f);
  readVerifiedFile(real, 1000);
  const t = performance.now();
  for (let i = 0; i < 200; i++) readVerifiedFile(real, 1000);
  const per = (performance.now() - t) / 200;
  console.log(`[perf] readVerifiedFile ${(per * 1000).toFixed(0)} us per small file`);
  expect(per).toBeLessThan(20); // ms; about 0.05 ms on the development workstation
});
