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
  /** V-15: at most this many bytes in one daily file; past it one "log.capped" line, then nothing until the next day. */
  maxFileBytes?: number;
}

/** V-15: default size limit of one daily log file, and the longest line written (a stack trace is cut). */
export const LOG_FILE_MAX_BYTES = 32 * 1024 * 1024;
export const LOG_LINE_MAX = 16 * 1024;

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
  const maxBytes = opts.maxFileBytes ?? LOG_FILE_MAX_BYTES;
  // bytes in today's file: read once per day from the file, then counted
  let day = "";
  let bytes = 0;
  const write = (level: Level, sc: string, msg: string, data?: Record<string, unknown>) => {
    if (ORDER[level] < min) return;
    let line = JSON.stringify({ t: new Date().toISOString(), level, scope: sc, msg, ...(data ?? {}) });
    if (line.length > LOG_LINE_MAX) line = JSON.stringify({ t: new Date().toISOString(), level, scope: sc, msg, cut: line.slice(0, LOG_LINE_MAX) });
    if (opts.stderr !== false) process.stderr.write(line + "\n");
    if (dir) {
      try {
        const today = new Date().toISOString().slice(0, 10);
        const file = join(dir, `czujka-${today}.log`);
        if (today !== day) {
          day = today;
          try {
            bytes = statSync(file).size;
          } catch {
            bytes = 0;
          }
        }
        if (bytes >= maxBytes) return;
        const capped = Buffer.byteLength(line) + 1 + bytes >= maxBytes;
        const out = capped ? JSON.stringify({ t: new Date().toISOString(), level: "warn", scope: "czujka", msg: "log.capped", maxBytes }) : line;
        appendFileSync(file, out + "\n");
        bytes = capped ? maxBytes : bytes + Buffer.byteLength(line) + 1;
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
