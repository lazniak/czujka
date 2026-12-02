// Small file helpers: atomic writes, timestamped backups with a cap, BOM handling.

import { chmodSync, copyFileSync, existsSync, mkdirSync, readdirSync, readFileSync, renameSync, statSync, unlinkSync, writeFileSync } from "node:fs";
import { basename, dirname, join } from "node:path";
import { randomBytes } from "node:crypto";

/** Writes via a unique temporary file and rename. Keeps the POSIX mode of an existing file. */
export function writeAtomic(file: string, data: string | Uint8Array, opts: { mode?: number } = {}): void {
  mkdirSync(dirname(file), { recursive: true });
  const tmp = join(dirname(file), `.${basename(file)}.${process.pid}.${randomBytes(4).toString("hex")}.tmp`);
  let mode = opts.mode;
  if (mode === undefined && existsSync(file) && process.platform !== "win32") {
    try {
      mode = statSync(file).mode & 0o777;
    } catch {
      // keep default
    }
  }
  try {
    writeFileSync(tmp, data, mode !== undefined ? { mode } : undefined);
    if (mode !== undefined && process.platform !== "win32") chmodSync(tmp, mode);
    renameOver(tmp, file);
  } catch (e) {
    try {
      unlinkSync(tmp);
    } catch {
      // nothing to clean
    }
    throw e;
  }
}

/**
 * rename() onto an existing file. On Windows it fails with EPERM, EACCES or EBUSY while another process holds the
 * target open for a moment (antivirus, a search indexer, an editor reading its config): try again a few times.
 */
function renameOver(from: string, to: string): void {
  for (let attempt = 0; ; attempt++) {
    try {
      renameSync(from, to);
      return;
    } catch (e) {
      const code = (e as { code?: string }).code;
      if (process.platform !== "win32" || attempt >= 8 || (code !== "EPERM" && code !== "EACCES" && code !== "EBUSY")) throw e;
      Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 15 * (attempt + 1));
    }
  }
}

export function stamp(d = new Date()): string {
  const p = (n: number) => String(n).padStart(2, "0");
  return `${d.getFullYear()}${p(d.getMonth() + 1)}${p(d.getDate())}-${p(d.getHours())}${p(d.getMinutes())}${p(d.getSeconds())}`;
}

export const BACKUP_TAG = ".czujka-backup-";
const KEEP_BACKUPS = 5;

/** Copies file to "<file>.czujka-backup-<stamp>" next to it. Keeps the newest five of ours. Returns the backup path. */
export function backupFile(file: string, now = new Date()): string | null {
  if (!existsSync(file)) return null;
  let target = file + BACKUP_TAG + stamp(now);
  for (let i = 2; existsSync(target); i++) target = file + BACKUP_TAG + stamp(now) + "-" + i;
  copyFileSync(file, target);
  // S-10: a client config may hold the Czujka token; its backup is owner-only like the file itself.
  if (process.platform !== "win32") {
    try {
      chmodSync(target, 0o600);
    } catch {
      // best effort
    }
  }
  try {
    const dir = dirname(file);
    const prefix = basename(file) + BACKUP_TAG;
    const ours = readdirSync(dir)
      .filter((n) => n.startsWith(prefix))
      .map((n) => ({ n, t: statSync(join(dir, n)).mtimeMs }))
      .sort((a, b) => b.t - a.t || b.n.localeCompare(a.n));
    for (const old of ours.slice(KEEP_BACKUPS)) unlinkSync(join(dir, old.n));
  } catch {
    // pruning is best effort
  }
  return target;
}

/** Our backups of file ("<file>.czujka-backup-<stamp>"), full paths. */
export function backupsOf(file: string): string[] {
  try {
    const dir = dirname(file);
    const prefix = basename(file) + BACKUP_TAG;
    return readdirSync(dir)
      .filter((n) => n.startsWith(prefix))
      .map((n) => join(dir, n));
  } catch {
    return [];
  }
}

export function readText(file: string): { text: string; bom: boolean } | null {
  if (!existsSync(file)) return null;
  let text = readFileSync(file, "utf8");
  const bom = text.charCodeAt(0) === 0xfeff;
  if (bom) text = text.slice(1);
  return { text, bom };
}

export function withBom(text: string, bom: boolean): string {
  return bom ? "﻿" + text : text;
}

export function detectEol(text: string): "\r\n" | "\n" {
  return text.includes("\r\n") ? "\r\n" : "\n";
}

/** Access token from the run folder (trimmed). Null when missing. Never log the result. */
export function readTokenFile(file: string): string | null {
  try {
    const t = readFileSync(file, "utf8").trim();
    return t || null;
  } catch {
    return null;
  }
}
