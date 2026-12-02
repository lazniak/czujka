// Tiny logger. Lines go to stderr (stdout is reserved: the stdio MCP bridge speaks JSON-RPC there) and to a daily file.
// Never log secrets, tokens, file contents or full request bodies.

import { appendFileSync, mkdirSync, readdirSync, statSync, unlinkSync } from "node:fs";
import { join } from "node:path";

export type Level = "debug" | "info" | "warn" | "error";
const ORDER: Record<Level, number> = { debug: 10, info: 20, warn: 30, error: 40 };

export interface Logger {
  debug(msg: string, data?: Record<string, unknown>): void;
  info(msg: string, data?: Record<string, unknown>): void;
  warn(msg: string, data?: Record<string, unknown>): void;
  error(msg: string, data?: Record<string, unknown>): void;
  child(scope: string): Logger;
}

export interface LoggerOptions {
  dir?: string | null;
  level?: Level;
  /** Write to stderr too. Off for the stdio bridge unless CZUJKA_DEBUG is set. */
  stderr?: boolean;
  keepDays?: number;
}

export function createLogger(opts: LoggerOptions = {}, scope = "czujka"): Logger {
  const min = ORDER[opts.level ?? ((process.env.CZUJKA_LOG as Level) || "info")] ?? 20;
  const dir = opts.dir ?? null;
  if (dir) {
    try {
      mkdirSync(dir, { recursive: true });
      pruneLogs(dir, opts.keepDays ?? 14);
    } catch {
      // logging must never stop the program
    }
  }
  const write = (level: Level, sc: string, msg: string, data?: Record<string, unknown>) => {
    if (ORDER[level] < min) return;
    const line = JSON.stringify({ t: new Date().toISOString(), level, scope: sc, msg, ...(data ?? {}) });
    if (opts.stderr !== false) process.stderr.write(line + "\n");
    if (dir) {
      try {
        appendFileSync(join(dir, `czujka-${new Date().toISOString().slice(0, 10)}.log`), line + "\n");
      } catch {
        // ignore
      }
    }
  };
  const make = (sc: string): Logger => ({
    debug: (m, d) => write("debug", sc, m, d),
    info: (m, d) => write("info", sc, m, d),
    warn: (m, d) => write("warn", sc, m, d),
    error: (m, d) => write("error", sc, m, d),
    child: (s) => make(`${sc}.${s}`),
  });
  return make(scope);
}

function pruneLogs(dir: string, keepDays: number): void {
  const limit = Date.now() - keepDays * 86_400_000;
  for (const f of readdirSync(dir)) {
    if (!/^czujka-\d{4}-\d{2}-\d{2}\.log$/.test(f)) continue;
    const p = join(dir, f);
    if (statSync(p).mtimeMs < limit) unlinkSync(p);
  }
}
