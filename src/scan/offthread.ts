// Runs a project scan or a config check in a Bun Worker (worker.ts), off the thread that serves HTTP, MCP and the
// scheduler (ARCHITEKTURA §6, U-22). One worker per job, ended when the job ends: nothing a hostile project left in
// the parser's memory outlives its scan. The result contract is the in-thread one (scanPath, checkConfigFile).
//
// The main thread owns the limits: progress comes back as messages, an AbortSignal terminates the worker
// (scan.aborted), and a job still running KILL_GRACE_MS after its own time limit is terminated too (scan.timeout:
// a synchronous parser step that never ends cannot hold the daemon). A worker that fails after it started gives
// scan.worker_failed and the job is not repeated on the main thread (the input may be what broke it). Only when no
// worker can be started at all does the job run on the calling thread, and the caller is told (onUnavailable).

import { LIMITS } from "../core/config.ts";
import { CzujkaError, type Component, type ConfigHit, type ScanResult } from "../core/types.ts";
import { checkConfigFile, DEFAULT_SCAN_TIMEOUT_MS, scanPath, type ScanOptions } from "./scan.ts";

export interface ScanLimits {
  maxScanFileBytes: number;
  maxScanFiles: number;
  maxScanDepth: number;
}

export type JobRequest =
  | { type: "scan"; root: string; exclude?: string[]; disabledRules?: string[]; timeoutMs?: number; limits: ScanLimits }
  | { type: "check"; file: string; content?: string; disabledRules?: string[]; limits: ScanLimits };

export type JobReply =
  | { type: "ready" }
  | { type: "progress"; phase: "walk" | "files"; done: number; total: number | null }
  | { type: "components"; chunk: Component[] }
  /** components: how many came before in "components" messages (V-03), the result's own list is then empty. */
  | { type: "scan-result"; result: ScanResult; components?: number }
  | { type: "check-result"; hits: ConfigHit[]; crashed: string[] }
  | { type: "error"; code: string; status: number; data: Record<string, unknown> };

/**
 * V-03: a scan's components cross from the worker in messages of this many. One message with 600 000 of them took
 * half a second to receive on the main thread; small ones let it serve requests in between.
 */
export const COMPONENTS_PER_MESSAGE = 5000;

/** Time past the scan's own limit (ScanOptions.timeoutMs) before the worker is terminated. */
export const KILL_GRACE_MS = 15_000;
/** A config check is one file; the worker gets this long in all. */
export const CHECK_TIMEOUT_MS = 60_000;
/** Time a new worker has to load its code and say it is ready. */
const START_TIMEOUT_MS = 30_000;

/** Why no worker could be started: the constructor threw, its code did not load, it did not answer, it exited. */
export type UnavailableReason = "constructor" | "load_error" | "start_timeout" | "closed";

export interface OffThreadStatus {
  /** How the last job ran: in a worker, or on the calling thread because no worker could be started. */
  last: "none" | "worker" | "thread";
  /** Why the last job could not get a worker (null when it got one). */
  reason: UnavailableReason | null;
  /** Workers that have not exited yet (a terminated worker leaves this count when its thread is gone). */
  live: number;
}

const status: OffThreadStatus = { last: "none", reason: null, live: 0 };

export function offThreadStatus(): OffThreadStatus {
  return { ...status };
}

const COMPILED = /^file:\/\/\/(?:[A-Za-z]:\/(?:%7E|~)BUN|\$bunfs)\/root\//i;
let urlOverride: string | null = null;

/**
 * URL of worker.ts. In a binary from `bun build --compile` every bundled module reports the executable's own URL
 * inside the embedded file system (B:/~BUN/root/<exe> on Windows, /$bunfs/root/<exe> elsewhere), and the worker entry
 * that scripts/build.ts adds sits at scan/worker.ts there (entry points keep their place under src/). An absolute URL
 * is used on purpose: a relative one that is not embedded would be looked up in the current folder.
 */
export function workerUrl(here: string = import.meta.url): string {
  if (urlOverride !== null) return urlOverride;
  if (COMPILED.test(here)) return new URL("./scan/worker.ts", here).href;
  return new URL("./worker.ts", here).href;
}

/** Test seam: start workers from another URL (a missing file simulates a worker that cannot start). null restores. */
export function setWorkerUrlForTest(url: string | null): void {
  urlOverride = url;
}

function limits(): ScanLimits {
  return { maxScanFileBytes: LIMITS.maxScanFileBytes, maxScanFiles: LIMITS.maxScanFiles, maxScanDepth: LIMITS.maxScanDepth };
}

/** The job did not run: no worker could be started. */
class Unavailable {
  constructor(
    readonly reason: UnavailableReason,
    readonly message: string,
  ) {}
}

interface RunOpts {
  signal?: AbortSignal;
  killAfterMs: number;
  onProgress?: (phase: "walk" | "files", done: number, total: number | null) => void;
}

const short = (e: unknown) => (e instanceof Error ? e.message : String(e ?? "")).slice(0, 200);

function runInWorker(job: JobRequest, o: RunOpts): Promise<JobReply | Unavailable> {
  if (o.signal?.aborted) return Promise.reject(new CzujkaError("scan.aborted", 499));
  return new Promise((resolve, reject) => {
    let w: Worker;
    try {
      w = new Worker(workerUrl());
    } catch (e) {
      resolve(new Unavailable("constructor", short(e)));
      return;
    }
    status.live++;
    let exited = false;
    let ready = false;
    let settled = false;
    const finish = (then: () => void) => {
      if (settled) return;
      settled = true;
      clearTimeout(startTimer);
      clearTimeout(killTimer);
      o.signal?.removeEventListener("abort", onAbort);
      w.terminate();
      then();
    };
    const failed = (reason: string) => reject(new CzujkaError("scan.worker_failed", 500, { reason: reason.slice(0, 200) }));
    const startTimer = setTimeout(() => {
      if (!ready) finish(() => resolve(new Unavailable("start_timeout", "")));
    }, START_TIMEOUT_MS);
    const killTimer = setTimeout(() => finish(() => reject(new CzujkaError("scan.timeout", 504, { reason: "worker_terminated" }))), o.killAfterMs);
    const onAbort = () => finish(() => reject(new CzujkaError("scan.aborted", 499)));
    o.signal?.addEventListener("abort", onAbort, { once: true });
    const parts: Component[] = [];
    w.onmessage = (ev: MessageEvent<JobReply>) => {
      const m = ev.data;
      if (!m || typeof m !== "object") return;
      if (m.type === "components") {
        if (Array.isArray(m.chunk)) for (const c of m.chunk) parts.push(c);
        return;
      }
      if (m.type === "scan-result" && typeof m.components === "number") {
        // every chunk arrives before the result (one port, in order); a count that does not match is a broken worker
        if (parts.length !== m.components) {
          finish(() => failed("components_lost"));
          return;
        }
        m.result.components = parts;
      }
      if (m.type === "ready") {
        ready = true;
        return;
      }
      if (m.type === "progress") {
        try {
          o.onProgress?.(m.phase, m.done, m.total);
        } catch {
          // a progress listener must not end the scan
        }
        return;
      }
      if (m.type === "error") finish(() => reject(new CzujkaError(m.code, m.status, m.data ?? {})));
      else finish(() => resolve(m));
    };
    w.onerror = (ev: ErrorEvent) => {
      ev.preventDefault?.();
      const msg = short(ev.message ?? ev.error);
      finish(() => (ready ? failed(msg) : resolve(new Unavailable("load_error", msg))));
    };
    w.addEventListener("close", () => {
      if (!exited) status.live--;
      exited = true;
      finish(() => (ready ? failed("closed") : resolve(new Unavailable("closed", ""))));
    });
    w.postMessage(job);
  });
}

export interface OffThreadHooks {
  /** Called when no worker could be started and the job runs on the calling thread instead (message: for the log). */
  onUnavailable?: (reason: UnavailableReason, message: string) => void;
  /** Overrides KILL_GRACE_MS (tests). */
  killGraceMs?: number;
}

function ranOn(r: JobReply | Unavailable, hooks: OffThreadHooks): r is JobReply {
  if (r instanceof Unavailable) {
    status.last = "thread";
    status.reason = r.reason;
    hooks.onUnavailable?.(r.reason, r.message);
    return false;
  }
  status.last = "worker";
  status.reason = null;
  return true;
}

/** scanPath in a worker, with the same options and result. Falls back to the calling thread only if no worker starts. */
export async function scanOffThread(root: string, opts: ScanOptions = {}, hooks: OffThreadHooks = {}): Promise<ScanResult> {
  const timeoutMs = typeof opts.timeoutMs === "number" && opts.timeoutMs > 0 ? opts.timeoutMs : DEFAULT_SCAN_TIMEOUT_MS;
  const job: JobRequest = { type: "scan", root, exclude: opts.exclude, disabledRules: opts.disabledRules, timeoutMs, limits: limits() };
  const r = await runInWorker(job, { signal: opts.signal, onProgress: opts.onProgress, killAfterMs: timeoutMs + (hooks.killGraceMs ?? KILL_GRACE_MS) });
  if (!ranOn(r, hooks)) return scanPath(root, opts);
  if (r.type !== "scan-result") throw new CzujkaError("scan.worker_failed", 500, { reason: "reply" });
  return r.result;
}

/** checkConfigFile in a worker (same arguments and result; rules that crashed are reported through onError). */
export async function checkConfigOffThread(
  file: string,
  content: string | undefined,
  disabledRules: string[] | undefined,
  onError: ((ruleId: string) => void) | undefined,
  hooks: OffThreadHooks = {},
): Promise<ConfigHit[]> {
  const job: JobRequest = { type: "check", file, content, disabledRules, limits: limits() };
  const r = await runInWorker(job, { killAfterMs: CHECK_TIMEOUT_MS });
  if (!ranOn(r, hooks)) return checkConfigFile(file, content, disabledRules, onError);
  if (r.type !== "check-result") throw new CzujkaError("scan.worker_failed", 500, { reason: "reply" });
  for (const id of r.crashed) onError?.(id);
  return r.hits;
}
