// U-07: which repository a folder belongs to, read from small git files only. Nothing is executed (no `git`), no
// link is followed: the ".git" entry and the files inside it are opened only when lstat says they are plain files
// or folders, and a path written in a ".git" file passes resolveLocalPath (no share, no device) before it is used.

import { lstatSync, readFileSync } from "node:fs";
import { basename, dirname, isAbsolute, join, resolve } from "node:path";
import { resolveLocalPath } from "../core/localpath.ts";

const GIT_FILE_MAX = 4096;
const GIT_CONFIG_MAX = 256 * 1024;

/** Contents of a small regular file (never a link), or null. */
function readSmall(path: string, max: number): string | null {
  try {
    const st = lstatSync(path);
    if (!st.isFile() || st.size > max) return null;
    return readFileSync(path, "utf8");
  } catch {
    return null;
  }
}

function isPlainDir(path: string): boolean {
  try {
    const st = lstatSync(path);
    return st.isDirectory() && !st.isSymbolicLink();
  } catch {
    return false;
  }
}

/** A path written in a git file, resolved against base and checked as local; null when anything is off. */
function localTarget(base: string, written: string): string | null {
  const t = written.trim();
  if (!t || t.length > 1024 || /[\0\r\n]/.test(t)) return null;
  try {
    return resolveLocalPath(isAbsolute(t) ? t : resolve(base, t));
  } catch {
    return null;
  }
}

/**
 * The main working tree of a git worktree folder: its ".git" is a file "gitdir: <repo>/.git/worktrees/<name>", and
 * that folder holds "commondir" pointing at "<repo>/.git". Returns "<repo>" (real path) or null (not a worktree,
 * a bare repository, or anything unexpected).
 */
export function worktreeMain(folder: string): string | null {
  const text = readSmall(join(folder, ".git"), GIT_FILE_MAX);
  if (text === null) return null;
  const m = /^gitdir:[ \t]*(.+?)[ \t]*$/m.exec(text);
  if (!m) return null;
  const gitdir = localTarget(folder, m[1]!);
  if (!gitdir || basename(dirname(gitdir)).toLowerCase() !== "worktrees" || !isPlainDir(gitdir)) return null;
  const common = readSmall(join(gitdir, "commondir"), GIT_FILE_MAX);
  if (common === null) return null;
  const commonDir = localTarget(gitdir, common.split(/\r?\n/)[0] ?? "");
  if (!commonDir || basename(commonDir).toLowerCase() !== ".git" || !isPlainDir(commonDir)) return null;
  return dirname(commonDir);
}

/** The url of remote "origin" in a git config text, or null. */
export function originFromConfig(text: string): string | null {
  let inOrigin = false;
  for (const raw of text.split(/\r?\n/)) {
    const line = raw.trim();
    if (!line || line.startsWith("#") || line.startsWith(";")) continue;
    const sec = /^\[\s*([A-Za-z0-9.-]+)(?:\s+"((?:[^"\\]|\\.)*)")?\s*\]$/.exec(line);
    if (sec) {
      inOrigin = sec[1]!.toLowerCase() === "remote" && sec[2] === "origin";
      continue;
    }
    if (line.startsWith("[")) {
      inOrigin = false;
      continue;
    }
    if (!inOrigin) continue;
    const kv = /^url\s*=\s*(.+)$/i.exec(line);
    if (kv) return normalizeRemote(kv[1]!);
  }
  return null;
}

/**
 * A remote url for comparison: quotes and blanks trimmed, user and password dropped, case of the host ignored,
 * no trailing "/" or ".git". Null when nothing usable remains.
 */
export function normalizeRemote(url: string): string | null {
  let u = url.trim().replace(/^"(.*)"$/, "$1").trim();
  if (!u || u.length > 1000) return null;
  u = u.replace(/^([a-z][a-z0-9+.-]*:\/\/)[^@/]*@/i, "$1"); // scheme://user:pass@host
  u = u.replace(/^[^@/:]+@([^:/]+):/, "$1:"); // user@host:path (scp form)
  u = u.replace(/\/+$/, "").replace(/\.git$/i, "").replace(/\/+$/, "");
  const host = /^([a-z][a-z0-9+.-]*:\/\/)?([^/:]+)(.*)$/i.exec(u);
  if (host) u = `${(host[1] ?? "").toLowerCase()}${host[2]!.toLowerCase()}${host[3]}`;
  return u || null;
}

/**
 * Remote "origin" of the repository in folder: from ".git/config" when ".git" is a plain folder, or from the main
 * repository's config for a worktree. Null when there is none or anything is off.
 */
export function originOf(folder: string): string | null {
  const dotGit = join(folder, ".git");
  let configDir: string | null = null;
  if (isPlainDir(dotGit)) configDir = dotGit;
  else {
    const main = worktreeMain(folder);
    if (main) configDir = join(main, ".git");
  }
  if (!configDir) return null;
  const text = readSmall(join(configDir, "config"), GIT_CONFIG_MAX);
  return text === null ? null : originFromConfig(text);
}
