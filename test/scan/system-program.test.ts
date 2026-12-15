// U-29: dpkg-query, rpm and sw_vers come from the system folders, never from PATH.

import { describe, expect, test } from "bun:test";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { SYSTEM_PROGRAM_DIRS, systemProgram } from "../../src/scan/inventory.ts";

const file = (mode: number) => ({ isFile: () => true, mode });
const dir = { isFile: () => false, mode: 0o755 };

function fakeStat(tree: Record<string, { isFile(): boolean; mode: number }>) {
  return (p: string) => {
    const st = tree[p];
    if (!st) throw Object.assign(new Error("ENOENT"), { code: "ENOENT" });
    return st;
  };
}

describe("U-29: system programs by absolute path", () => {
  test("the system folders are fixed and absolute", () => {
    expect(SYSTEM_PROGRAM_DIRS).toEqual(["/usr/bin", "/bin", "/usr/sbin", "/sbin"]);
  });

  test("first executable file in the system folders wins", () => {
    const stat = fakeStat({ "/usr/bin/dpkg-query": file(0o755), "/bin/rpm": file(0o755), "/usr/bin/rpm": file(0o644), "/usr/bin/sw_vers": dir, "/usr/sbin/sw_vers": file(0o555) });
    expect(systemProgram("dpkg-query", SYSTEM_PROGRAM_DIRS, stat)).toBe("/usr/bin/dpkg-query");
    expect(systemProgram("rpm", SYSTEM_PROGRAM_DIRS, stat)).toBe("/bin/rpm"); // /usr/bin/rpm is not executable
    expect(systemProgram("sw_vers", SYSTEM_PROGRAM_DIRS, stat)).toBe("/usr/sbin/sw_vers"); // /usr/bin/sw_vers is a folder
  });

  test("a program only in a PATH folder is refused, whatever PATH says", () => {
    const stat = fakeStat({ "/home/u/bin/rpm": file(0o755), "/opt/evil/dpkg-query": file(0o755) });
    const old = process.env.PATH;
    process.env.PATH = "/home/u/bin:/opt/evil";
    try {
      expect(systemProgram("rpm", SYSTEM_PROGRAM_DIRS, stat)).toBeNull();
      expect(systemProgram("dpkg-query", SYSTEM_PROGRAM_DIRS, stat)).toBeNull();
    } finally {
      process.env.PATH = old;
    }
  });

  test("names with a separator or other characters are refused", () => {
    const stat = fakeStat({ "/usr/bin/../tmp/x": file(0o755) });
    for (const bad of ["../tmp/x", "a/b", "rpm;id", "", "x y"]) expect(systemProgram(bad, SYSTEM_PROGRAM_DIRS, stat)).toBeNull();
  });

  test("the inventory calls dpkg-query, rpm and sw_vers only through systemProgram", () => {
    const src = readFileSync(join(import.meta.dir, "../../src/scan/inventory.ts"), "utf8");
    for (const exe of ["dpkg-query", "rpm", "sw_vers"]) {
      expect(src).not.toContain(`which("${exe}")`);
      expect(src).toContain(`systemProgram("${exe}")`);
    }
  });
});
