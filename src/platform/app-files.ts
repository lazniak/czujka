// Icons and helper scripts embedded in the binary, copied to <home>/app on install (and refreshed at daemon start
// on Windows), because Task Scheduler, the tray script, notify-send and .desktop files need real files.

import { createHash } from "node:crypto";
import { existsSync, mkdirSync, readFileSync } from "node:fs";
import { join } from "node:path";
import type { Paths } from "../core/paths.ts";
import { writeAtomic } from "./fsutil.ts";
import iconIco from "../../assets/icon/icon.ico" with { type: "file" };
import icon256 from "../../assets/icon/icon-256.png" with { type: "file" };
import trayOk from "../../assets/icon/tray-ok.ico" with { type: "file" };
import trayWarn from "../../assets/icon/tray-warn.ico" with { type: "file" };
import trayAlert from "../../assets/icon/tray-alert.ico" with { type: "file" };
import trayScript from "./windows/tray.ps1" with { type: "text" };

export interface AppFiles {
  dir: string;
  iconIco: string;
  iconPng: string;
  trayOk: string;
  trayWarn: string;
  trayAlert: string;
  trayScript: string;
}

export function appDir(paths: Paths): string {
  return join(paths.home, "app");
}

export function appFiles(paths: Paths): AppFiles {
  const dir = appDir(paths);
  return {
    dir,
    iconIco: join(dir, "icon.ico"),
    iconPng: join(dir, "icon-256.png"),
    trayOk: join(dir, "tray-ok.ico"),
    trayWarn: join(dir, "tray-warn.ico"),
    trayAlert: join(dir, "tray-alert.ico"),
    trayScript: join(dir, "tray.ps1"),
  };
}

async function embedded(path: string): Promise<Uint8Array> {
  try {
    return new Uint8Array(await Bun.file(path).arrayBuffer());
  } catch {
    return new Uint8Array(readFileSync(path));
  }
}

/** The exact bytes of tray.ps1 as installed: UTF-8 BOM (PowerShell 5.1 reads BOM-less scripts as ANSI) and CRLF. */
export function trayScriptBytes(): Uint8Array {
  const text = trayScript.charCodeAt(0) === 0xfeff ? trayScript.slice(1) : trayScript;
  return new Uint8Array(Buffer.from(String.fromCharCode(0xfeff) + text.replace(/\r?\n/g, "\r\n"), "utf8"));
}

/** SHA-256 of the built-in tray script (hex). */
export function trayScriptSha256(): string {
  return createHash("sha256").update(trayScriptBytes()).digest("hex");
}

/**
 * S-12: before the tray script runs, its SHA-256 must equal the one built into this binary; a different file
 * (edited, or replaced by someone who could write to the folder) is restored first.
 */
export function verifyTrayScript(paths: Paths): { restored: boolean } {
  const f = appFiles(paths);
  let current: string | null = null;
  try {
    current = createHash("sha256").update(readFileSync(f.trayScript)).digest("hex");
  } catch {
    current = null;
  }
  if (current === trayScriptSha256()) return { restored: false };
  mkdirSync(f.dir, { recursive: true });
  writeAtomic(f.trayScript, trayScriptBytes());
  return { restored: current !== null };
}

/** Writes (or refreshes) the files. Only rewrites a file whose content changed. Returns every path it owns. */
export async function installAppFiles(paths: Paths, opts: { windows: boolean }): Promise<AppFiles> {
  const f = appFiles(paths);
  mkdirSync(f.dir, { recursive: true });
  const put = (file: string, data: Uint8Array) => {
    if (existsSync(file)) {
      const cur = readFileSync(file);
      if (cur.length === data.length && Buffer.compare(cur, Buffer.from(data)) === 0) return;
    }
    writeAtomic(file, data);
  };
  put(f.iconPng, await embedded(icon256));
  if (opts.windows) {
    put(f.iconIco, await embedded(iconIco));
    put(f.trayOk, await embedded(trayOk));
    put(f.trayWarn, await embedded(trayWarn));
    put(f.trayAlert, await embedded(trayAlert));
    put(f.trayScript, trayScriptBytes());
  }
  return f;
}

export function appFileList(f: AppFiles, windows: boolean): string[] {
  return windows ? [f.iconPng, f.iconIco, f.trayOk, f.trayWarn, f.trayAlert, f.trayScript] : [f.iconPng];
}
