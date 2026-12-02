// Opens the panel in the default browser. Only our own loopback address is accepted; no shell is involved.
//
// S-11: the address with the one-time login code never goes on a command line (argv of xdg-open, rundll32 and the
// browser is readable by other users through /proc or the process list). Instead the code goes into a small
// HTML file in run/ (owner-only, written atomically) that only redirects with <meta http-equiv="refresh">, and the
// browser is given the file's path. `czujka open` removes it after 5 s; the daemon sweeps older ones every 10 s.
//
// A meta refresh from a file: page to http://127.0.0.1 is an ordinary top-level navigation: Chrome, Edge and
// Firefox follow it (a script would be needed only for a cross-origin fetch, which this is not). The page has no
// script, so it also works where file: pages run with scripts disabled.

import { randomBytes } from "node:crypto";
import { readdirSync, statSync, unlinkSync } from "node:fs";
import { join } from "node:path";
import { pathToFileURL } from "node:url";
import { CzujkaError } from "../core/types.ts";
import type { PlatformEnv } from "./env.ts";
import { systemRoot } from "./env.ts";
import { writeAtomic } from "./fsutil.ts";
import { systemProgram, type Runner } from "./runner.ts";

/**
 * Lifetime of a redirect file (N-18): `czujka open` waits CLI_OPEN_WAIT_MS for the browser and removes the file
 * itself; the daemon sweeps every second (stopPollMs) and removes files older than this minus one poll, so a file
 * lives at most this long while the daemon runs.
 */
export const OPEN_FILE_TTL_MS = 10_000;
/** How long `czujka open` (and the tray, which runs it) waits before removing its redirect file. */
export const CLI_OPEN_WAIT_MS = 5_000;
const OPEN_FILE_RE = /^open-[A-Za-z0-9]{32}\.html$/;

/** Accepts exactly http://127.0.0.1:<port>/… without credentials. Returns the normalised URL. */
export function validatePanelUrl(url: string): string {
  let u: URL;
  try {
    u = new URL(url);
  } catch {
    throw new CzujkaError("panel.url_rejected", 400);
  }
  const port = Number(u.port);
  if (u.protocol !== "http:" || u.hostname !== "127.0.0.1" || !u.port || !(port >= 1 && port <= 65535) || u.username || u.password) {
    throw new CzujkaError("panel.url_rejected", 400);
  }
  if (!/^http:\/\/127\.0\.0\.1:\d{1,5}\//.test(url)) throw new CzujkaError("panel.url_rejected", 400);
  return u.toString();
}

/** The command that opens a target (an http URL or a local file) in the default browser. */
export function openCommand(target: string, env: PlatformEnv, runner?: Pick<Runner, "which">): { cmd: string; args: string[] } {
  if (env.os === "win32") return { cmd: `${systemRoot(env)}\\System32\\rundll32.exe`, args: ["url.dll,FileProtocolHandler", target] };
  if (env.os === "darwin") return { cmd: "/usr/bin/open", args: [target] };
  return { cmd: runner ? systemProgram(runner, "xdg-open") : "/usr/bin/xdg-open", args: [target] };
}

function htmlAttr(s: string): string {
  return s.replace(/&/g, "&amp;").replace(/"/g, "&quot;").replace(/</g, "&lt;").replace(/>/g, "&gt;");
}

/** Content of the redirect file: no script, no external resource, the URL only in the meta refresh. */
export function redirectPage(url: string): string {
  const safe = validatePanelUrl(url);
  return [
    "<!doctype html>",
    '<html lang="en"><head><meta charset="utf-8">',
    '<meta name="referrer" content="no-referrer">',
    `<meta http-equiv="refresh" content="0;url=${htmlAttr(safe)}">`,
    "<title>Czujka</title></head><body></body></html>",
    "",
  ].join("\n");
}

/** Removes redirect files older than maxAgeMs (0: all). Only our own open-<32 chars>.html names are touched. */
export function sweepOpenFiles(runDir: string, maxAgeMs = OPEN_FILE_TTL_MS, now = Date.now()): number {
  let removed = 0;
  let names: string[];
  try {
    names = readdirSync(runDir);
  } catch {
    return 0;
  }
  for (const n of names) {
    if (!OPEN_FILE_RE.test(n)) continue;
    const f = join(runDir, n);
    try {
      if (maxAgeMs > 0 && now - statSync(f).mtimeMs < maxAgeMs) continue;
      unlinkSync(f);
      removed++;
    } catch {
      // gone already, or in use: the next sweep takes it
    }
  }
  return removed;
}

/**
 * Opens the panel: writes run/open-<32 random chars>.html (0600) with the redirect and hands the browser its
 * file: URL. Returns the file path. The file is removed after OPEN_FILE_TTL_MS (timer that does not keep the
 * process alive; the daemon's sweep catches files of processes that exited sooner).
 */
export function openPanelFile(url: string, env: PlatformEnv, runner: Runner, runDir: string, opts: { ttlMs?: number } = {}): string {
  const page = redirectPage(url);
  const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
  const name = `open-${[...randomBytes(32)].map((b) => alphabet[b % alphabet.length]).join("")}.html`;
  const file = join(runDir, name);
  writeAtomic(file, page, { mode: 0o600 });
  const c = openCommand(pathToFileURL(file).href, env, runner);
  runner.spawnDetached(c.cmd, c.args);
  const t = setTimeout(() => {
    try {
      unlinkSync(file);
    } catch {
      // already gone
    }
  }, opts.ttlMs ?? OPEN_FILE_TTL_MS);
  t.unref?.();
  return file;
}

/** Plain http URL without a secret (the panel itself, no login code). */
export async function openUrl(url: string, env: PlatformEnv, runner: Runner): Promise<void> {
  const safe = validatePanelUrl(url);
  if (new URL(safe).searchParams.has("code")) throw new CzujkaError("panel.url_rejected", 400, { reason: "secret_in_argv" });
  const c = openCommand(safe, env, runner);
  runner.spawnDetached(c.cmd, c.args);
}
