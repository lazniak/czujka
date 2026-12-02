// One gate for every path that comes from outside (MCP tool arguments, REST bodies, settings).
// Why: on Windows, touching \\host\share makes the OS authenticate to that host and hand over the user's
// NTLM hash. That is outbound traffic outside the allowlist and a classic credential-theft trick, so
// network and device paths are refused before the file system ever sees them.
//
// Three ways lead to a share: a UNC string (refused from the text alone), a drive letter mapped to a share
// (refused by drive type, read from the system without opening the drive), and a link or junction on a local
// disk that points at a share (found by walking the path one segment at a time and reading each link's target
// before following it). Only after all three does realpath run.

import { lstatSync, readlinkSync, realpathSync } from "node:fs";
import { isAbsolute, normalize, parse, resolve, sep } from "node:path";
import { CzujkaError } from "./types.ts";

const WIN = process.platform === "win32";
const DEVICE = /^(con|prn|aux|nul|com[0-9¹²³]|lpt[0-9¹²³])(\.[^\\/]*)?$/i;
const MAX_LINK_HOPS = 40;

/** Throws CzujkaError("path.not_local") unless p is an absolute path on a local disk. Does not touch the file system. */
export function assertLocalPath(p: unknown): asserts p is string {
  if (typeof p !== "string" || p.length === 0 || p.length > 4096) throw new CzujkaError("path.invalid", 400);
  if (p.includes("\0")) throw new CzujkaError("path.invalid", 400);
  // UNC (\\host\share, //host/share), long/device namespaces (\\?\, \\.\), in either slash style
  if (/^[\\/]{2}/.test(p)) throw new CzujkaError("path.not_local", 400, { reason: "network_or_device" });
  if (!isAbsolute(p)) throw new CzujkaError("path.not_absolute", 400);
  if (WIN) {
    if (!/^[A-Za-z]:[\\/]/.test(p)) throw new CzujkaError("path.not_local", 400, { reason: "no_drive" });
    // a second colon means an alternate data stream (file.txt:stream) or a device
    if (p.indexOf(":", 2) !== -1) throw new CzujkaError("path.not_local", 400, { reason: "stream_or_device" });
    for (const seg of p.slice(3).split(/[\\/]+/)) {
      if (DEVICE.test(seg)) throw new CzujkaError("path.not_local", 400, { reason: "device_name" });
      // U-11b: Win32 strips a trailing dot or space, so "X. " names another folder than the one Bun creates and
      // icacls tightens; such names are refused outright ("." and ".." are path steps, not names).
      if (seg !== "." && seg !== ".." && /[. ]$/.test(seg)) throw new CzujkaError("path.invalid", 400, { reason: "trailing_dot_or_space" });
    }
  }
}

// ---------------------------------------------------------------- drive types (Windows)

const DRIVE_UNKNOWN = 0;
const DRIVE_NO_ROOT_DIR = 1;
const DRIVE_REMOTE = 4;
let driveTypeFn: ((letter: string) => number | null) | null | undefined;
const driveTypes = new Map<string, { type: number | null; at: number }>();

/**
 * U-16: whether drive types can be read on this system. "unavailable" (bun:ffi or kernel32 missing) means a drive
 * mapped to a share is not recognised by its type; the daemon records daemon.drive_type_unavailable once and the
 * self-check paths.drive_type warns. Links to shares and UNC text are still refused. "n/a" off Windows.
 */
export function driveTypeSupport(): "ok" | "unavailable" | "n/a" {
  if (!WIN) return "n/a";
  driveType("C");
  return driveTypeFn ? "ok" : "unavailable";
}

/** GetDriveTypeW for "X:\". Asks the mount manager, never opens the drive, so a mapped share is not contacted. */
function driveType(letter: string): number | null {
  if (driveTypeFn === undefined) {
    try {
      const { dlopen, FFIType, ptr } = require("bun:ffi") as typeof import("bun:ffi");
      const k = dlopen("kernel32.dll", { GetDriveTypeW: { args: [FFIType.ptr], returns: FFIType.u32 } });
      driveTypeFn = (l) => {
        try {
          return k.symbols.GetDriveTypeW(ptr(new Uint16Array([l.toUpperCase().charCodeAt(0), 58, 92, 0]))) as number;
        } catch {
          return null;
        }
      };
    } catch {
      driveTypeFn = null;
    }
  }
  if (!driveTypeFn) return null;
  const key = letter.toUpperCase();
  const hit = driveTypes.get(key);
  const now = Date.now();
  if (hit && now - hit.at < 30_000) return hit.type;
  const type = driveTypeFn(key);
  driveTypes.set(key, { type, at: now });
  return type;
}

/**
 * Test seam: pretend drive letters have the given types (GetDriveTypeW values). "unavailable": as if bun:ffi could
 * not load. Pass null to restore.
 */
export function setDriveTypesForTest(fake: ((letter: string) => number | null) | "unavailable" | null): void {
  driveTypeFn = fake === "unavailable" ? null : (fake ?? undefined);
  driveTypes.clear();
}

/**
 * U-16: remote, unknown and missing drives are not local. With drive types unreadable altogether (no FFI) the check
 * is skipped rather than blocking every path; that state is reported (driveTypeSupport). A single failed call while
 * FFI works is a refusal.
 */
function assertLocalDrive(p: string): void {
  if (!WIN) return;
  const t = driveType(p[0]!);
  if (t === DRIVE_REMOTE) throw new CzujkaError("path.not_local", 400, { reason: "mapped_drive" });
  if (t === DRIVE_UNKNOWN) throw new CzujkaError("path.not_local", 400, { reason: "drive_unknown" });
  if (t === DRIVE_NO_ROOT_DIR) throw new CzujkaError("path.not_local", 400, { reason: "drive_missing" });
  if (t === null && driveTypeFn) throw new CzujkaError("path.not_local", 400, { reason: "drive_type_unreadable" });
}

// ---------------------------------------------------------------- resolve

/**
 * Returns the real, normalised path of p, or throws: path.not_local when the path leaves the local disks at any
 * point (a mapped drive, a link to a share), path.not_found when it does not exist. The share is never contacted.
 */
export function resolveLocalPath(p: unknown): string {
  assertLocalPath(p);
  assertLocalDrive(p);
  // Walk segment by segment. A link's target is read (readlink reads the link itself, on the local disk) and
  // checked before anything inside it is touched.
  let pending = normalize(p);
  for (let hops = 0; ; hops++) {
    if (hops > MAX_LINK_HOPS) throw new CzujkaError("path.not_local", 400, { reason: "too_many_links" });
    const root = parse(pending).root;
    const segments = pending.slice(root.length).split(/[\\/]+/).filter(Boolean);
    let current = root;
    let jumped = false;
    for (let i = 0; i < segments.length; i++) {
      const next = current.endsWith(sep) ? current + segments[i]! : current + sep + segments[i]!;
      let isLink: boolean;
      try {
        isLink = lstatSync(next).isSymbolicLink();
      } catch {
        throw new CzujkaError("path.not_found", 404);
      }
      if (!isLink) {
        current = next;
        continue;
      }
      let target: string;
      try {
        target = readlinkSync(next);
      } catch {
        throw new CzujkaError("path.not_found", 404);
      }
      // \\?\C:\dir and \??\C:\dir are how Windows stores a local link target; \\?\UNC\host\share is a share
      const local = /^\\\\\?\\[A-Za-z]:\\/.test(target) ? target.slice(4) : /^\\\?\?\\[A-Za-z]:\\/.test(target) ? target.slice(4) : target;
      const abs = isAbsolute(local) || /^[\\/]{2}/.test(local) ? local : resolve(current, local);
      assertLocalPath(abs);
      assertLocalDrive(abs);
      pending = normalize([abs, ...segments.slice(i + 1)].join(sep));
      jumped = true;
      break;
    }
    if (!jumped) break;
  }
  // Every hop is local: now the system may resolve it (true letter case, short names).
  let real: string;
  try {
    real = realpathSync.native(pending);
  } catch {
    throw new CzujkaError("path.not_found", 404);
  }
  assertLocalPath(real);
  assertLocalDrive(real);
  return normalize(real);
}
