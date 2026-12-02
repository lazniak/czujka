import { expect, test } from "bun:test";
import { tmpdir } from "node:os";
import { assertLocalPath, resolveLocalPath } from "../src/core/localpath.ts";

const win = process.platform === "win32";
const BS = String.fromCharCode(92);
const w = (s: string) => s.replaceAll("/", BS);

test("network and device paths are refused before the file system is touched", () => {
  for (const p of [w("//host/share/repo"), "//host/share/repo", w("//?/C:/x"), w("//./PhysicalDrive0"), "", "relative/dir", "a" + String.fromCharCode(0) + "b"]) {
    expect(() => assertLocalPath(p)).toThrow();
  }
  if (win) {
    for (const p of [w("C:/repo/file.txt:stream"), w("C:/repo/CON"), w("C:/repo/nul.txt"), "C:repo", w("/repo")]) expect(() => assertLocalPath(p)).toThrow();
    expect(() => assertLocalPath(w("C:/Users/me/code"))).not.toThrow();
  } else {
    expect(() => assertLocalPath("/home/me/code")).not.toThrow();
  }
});

test("resolveLocalPath returns a real local path", () => {
  expect(resolveLocalPath(tmpdir()).length).toBeGreaterThan(1);
  expect(() => resolveLocalPath(win ? w("C:/definitely/missing/dir") : "/definitely/missing/dir")).toThrow("path.not_found");
});

import { mkdtempSync, mkdirSync, rmSync, symlinkSync } from "node:fs";
import { join } from "node:path";
import { afterEach } from "bun:test";
import { setDriveTypesForTest } from "../src/core/localpath.ts";
import { CzujkaError } from "../src/core/types.ts";

afterEach(() => setDriveTypesForTest(null));

const reason = (fn: () => unknown): string => {
  try {
    fn();
  } catch (e) {
    if (e instanceof CzujkaError) return `${e.code}:${String((e.data as { reason?: string } | undefined)?.reason ?? "")}`;
    throw e;
  }
  return "no-error";
};

test("a drive letter mapped to a share is refused by drive type, before the drive is opened", () => {
  if (!win) return;
  const letter = tmpdir()[0]!.toUpperCase();
  setDriveTypesForTest((l) => (l === letter ? 4 : 3)); // 4 = DRIVE_REMOTE
  expect(reason(() => resolveLocalPath(tmpdir()))).toBe("path.not_local:mapped_drive");
  setDriveTypesForTest(() => 3);
  expect(resolveLocalPath(tmpdir()).length).toBeGreaterThan(1);
});

test("links are followed one hop at a time: a local target resolves, a share target is refused unread", () => {
  const root = mkdtempSync(join(tmpdir(), "czujka-lp-"));
  try {
    const real = join(root, "real", "repo");
    mkdirSync(real, { recursive: true });
    const viaLink = join(root, "link");
    symlinkSync(join(root, "real"), viaLink, "junction");
    expect(resolveLocalPath(join(viaLink, "repo")).toLowerCase()).toBe(resolveLocalPath(real).toLowerCase());
    // a link whose target is a share: only creatable with the symlink privilege, so skip when the system says no
    const toShare = join(root, "share");
    let made = true;
    try {
      symlinkSync(win ? w("//czujka-test-no-such-host.invalid/share") : "//czujka-test-no-such-host.invalid/share", toShare, "dir");
    } catch {
      made = false;
    }
    if (made && win) {
      const t0 = Date.now();
      expect(reason(() => resolveLocalPath(join(toShare, "repo")))).toBe("path.not_local:network_or_device");
      // refused from the link text: no name lookup, no connection attempt (those take seconds)
      expect(Date.now() - t0).toBeLessThan(500);
    }
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});
