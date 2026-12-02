// Where Czujka keeps its files. Everything lives under one home folder owned by the current user.
// Override for tests and portable installs: CZUJKA_HOME. Cache folder alone: CZUJKA_CACHE (or setting "cache.dir").

import { homedir, platform } from "node:os";
import { join } from "node:path";
import { chmodSync, mkdirSync } from "node:fs";

export interface Paths {
  home: string;
  /** SQLite database. */
  db: string;
  /** Downloaded feed archives. Re-creatable; has a size limit and LRU cleanup. */
  cache: string;
  logs: string;
  /** pid file, port file, access token. User-only permissions. */
  run: string;
  tokenFile: string;
  pidFile: string;
  /** Snapshots kept before a risky feed swap. */
  snapshots: string;
}

export function defaultHome(): string {
  const env = process.env.CZUJKA_HOME;
  if (env) return env;
  switch (platform()) {
    case "win32":
      return join(process.env.LOCALAPPDATA ?? join(homedir(), "AppData", "Local"), "HEXART", "Czujka");
    case "darwin":
      return join(homedir(), "Library", "Application Support", "Czujka");
    default:
      return join(process.env.XDG_DATA_HOME ?? join(homedir(), ".local", "share"), "czujka");
  }
}

export function resolvePaths(home: string = defaultHome(), cacheOverride?: string | null): Paths {
  const run = join(home, "run");
  return {
    home,
    db: join(home, "data", "czujka.db"),
    cache: cacheOverride || process.env.CZUJKA_CACHE || join(home, "cache"),
    logs: join(home, "logs"),
    run,
    tokenFile: join(run, "token"),
    pidFile: join(run, "daemon.json"),
    snapshots: join(home, "data", "snapshots"),
  };
}

/** Creates folders. On POSIX the home is 0700. On Windows %LOCALAPPDATA% is already per-user (self-check verifies the ACL). */
export function ensureDirs(p: Paths): void {
  for (const d of [p.home, join(p.home, "data"), p.cache, p.logs, p.run, p.snapshots]) {
    mkdirSync(d, { recursive: true });
  }
  if (platform() !== "win32") {
    for (const d of [p.home, p.run]) {
      try {
        chmodSync(d, 0o700);
      } catch {
        // self-check reports wrong permissions
      }
    }
  }
}
