// Folder picker for the panel: folder names only, never file names or contents.
// S-13: no UNC or device paths (touching a share makes Windows send the user's NTLM hash to that host), and on
// Windows the drive list holds local fixed disks only, typed with GetDriveTypeW, which never connects to a share.

import { existsSync, lstatSync, readdirSync, statSync } from "node:fs";
import { homedir, platform } from "node:os";
import { dirname, join, parse } from "node:path";
import { openVerifiedDir, resolveLocalPath, type VerifiedDir } from "../core/localpath.ts";
import { CzujkaError } from "../core/types.ts";

export const MAX_DIRS = 500;

/** Skipped everywhere. */
const SYSTEM_NAMES = new Set(["system volume information", "config.msi", "node_modules", "appdata"]);
/** Skipped directly under a drive or filesystem root. */
const ROOT_SYSTEM_NAMES = new Set(["windows", "program files", "program files (x86)", "programdata", "perflogs", "recovery", "msocache", "boot", "proc", "sys", "dev", "run", "lost+found", "snap"]);

export interface DirListing {
  path: string;
  parent: string | null;
  dirs: Array<{ name: string; path: string; isRepo: boolean }>;
}

function hidden(name: string, atRoot: boolean): boolean {
  const n = name.toLowerCase();
  return name.startsWith(".") || name.startsWith("$") || name.startsWith("~") || SYSTEM_NAMES.has(n) || (atRoot && ROOT_SYSTEM_NAMES.has(n));
}

const DRIVE_FIXED = 3;
const COLON = 58;
const BACKSLASH = 92;

/** Letters of local fixed disks (Windows, GetLogicalDrives + GetDriveTypeW). Null when the call is not available. */
export function fixedDriveLetters(): string[] | null {
  if (process.platform !== "win32") return null;
  try {
    const { dlopen, FFIType, ptr } = require("bun:ffi") as typeof import("bun:ffi");
    const k = dlopen("kernel32.dll", { GetLogicalDrives: { args: [], returns: FFIType.u32 }, GetDriveTypeW: { args: [FFIType.ptr], returns: FFIType.u32 } });
    try {
      const mask = k.symbols.GetLogicalDrives() as number;
      const out: string[] = [];
      for (let i = 0; i < 26; i++) {
        if (!(mask & (1 << i))) continue;
        // "X:" + backslash as a NUL-terminated UTF-16 string
        if (k.symbols.GetDriveTypeW(ptr(new Uint16Array([65 + i, COLON, BACKSLASH, 0]))) === DRIVE_FIXED) out.push(String.fromCharCode(65 + i));
      }
      return out;
    } finally {
      k.close();
    }
  } catch {
    return null;
  }
}

function drives(letters: string[] | null): DirListing {
  const dirs: DirListing["dirs"] = [];
  for (let c = 65; c <= 90; c++) {
    const l = String.fromCharCode(c);
    if (letters !== null && !letters.includes(l)) continue;
    const root = `${l}:${String.fromCharCode(BACKSLASH)}`;
    try {
      // Without drive types from the list: a letter that resolves to a share is skipped (checked before opening).
      if (letters === null) resolveLocalPath(root);
      if (!existsSync(root)) continue;
      dirs.push({ name: `${l}:`, path: root, isRepo: hasGit(root) });
    } catch {
      // drive not ready, or not local
    }
  }
  return { path: "", parent: null, dirs };
}

/** T-08: ".git" seen without following it (a link named .git could lead to a share). */
function hasGit(dir: string): boolean {
  try {
    lstatSync(join(dir, ".git"));
    return true;
  } catch {
    return false;
  }
}

/** letters: fixed drive letters (tests inject them); default asks the system. */
export function listDirs(input: string, os: string = platform(), letters?: string[] | null): DirListing {
  if (input === "") {
    if (os === "win32") return drives(letters === undefined ? fixedDriveLetters() : letters);
    return listDirs(homedir(), os);
  }
  // T-08: resolveLocalPath refuses UNC and device text, a drive mapped to a share (by drive type) and any link on the
  // way that leads to one, before anything is opened.
  let real: string;
  try {
    real = resolveLocalPath(input);
  } catch (e) {
    const code = e instanceof CzujkaError ? e.code : "";
    if (code === "path.not_found") throw new CzujkaError("fs.not_found", 404, {});
    throw new CzujkaError(code === "path.not_local" ? "fs.not_local" : "fs.path_invalid", 400, {});
  }
  let entries;
  let pin: VerifiedDir | null = null;
  try {
    if (!statSync(real).isDirectory()) throw new CzujkaError("fs.not_directory", 400, {});
    // S-13: open the folder and check where the handle points before listing it; on Windows the held handle keeps
    // the folder and every folder above it from being renamed until the listing is read
    try {
      pin = openVerifiedDir(real, { pin: true });
    } catch (e) {
      const code = e instanceof CzujkaError ? e.code : "";
      if (code === "path.not_local") throw new CzujkaError("fs.not_local", 400, {});
      if (code === "path.changed") throw new CzujkaError("fs.changed", 409, {});
      throw new CzujkaError("fs.not_found", 404, {});
    }
    entries = readdirSync(real, { withFileTypes: true });
  } catch (e) {
    if (e instanceof CzujkaError) throw e;
    throw new CzujkaError("fs.denied", 403, {});
  } finally {
    pin?.close();
  }
  const root = parse(real).root;
  const dirs: DirListing["dirs"] = [];
  for (const d of entries) {
    if (!d.isDirectory() || hidden(d.name, real === root)) continue; // symlinks and junctions are skipped (isDirectory is false for them)
    const p = join(real, d.name);
    dirs.push({ name: d.name, path: p, isRepo: hasGit(p) });
  }
  dirs.sort((a, b) => a.name.localeCompare(b.name, undefined, { sensitivity: "base" }));
  const parent = real === root ? (os === "win32" ? "" : null) : dirname(real);
  return { path: real, parent, dirs: dirs.slice(0, MAX_DIRS) };
}
