// Self-check module: runs every check with its own time limit, stores the report in setting "selfcheck.last",
// emits "selfcheck.finished" and repeats every selfcheck.everyHours (first run 2 minutes after start).

import type { Modules, SelfCheckModule } from "../core/contracts.ts";
import { VERSION } from "../core/config.ts";
import { getSetting, logEvent, setSetting } from "../core/db.ts";
import type { SelfCheckItem, SelfCheckReport } from "../core/types.ts";
import { defaultEnv, type PlatformEnv } from "../platform/env.ts";
import { readTokenFile } from "../platform/fsutil.ts";
import { createRunner, type Runner } from "../platform/runner.ts";
import { CHECKS, PACKAGE_JSON, defaultCompiled, localAddresses, tcpProbe, type CheckContext, type CheckDef } from "./checks.ts";

export { CHECKS } from "./checks.ts";
export type { CheckContext, CheckDef, CheckResult } from "./checks.ts";

export interface SelfCheckOptions {
  /** The HTTP server, bound late (the daemon creates it after this module). */
  server?: () => { port: number; url: string } | null;
  token?: () => string | null;
  runner?: Runner;
  env?: Pick<PlatformEnv, "os" | "vars">;
  compiled?: boolean;
  execPath?: string;
  interfaces?: () => string[];
  probe?: (address: string, port: number) => Promise<boolean>;
  checks?: readonly CheckDef[];
  packageJson?: CheckContext["packageJson"];
  firstDelayMs?: number;
  /** Timer functions (tests). */
  timers?: TimerApi;
}

export const SETTING_KEY = "selfcheck.last";

export function aggregate(items: SelfCheckItem[]): SelfCheckReport["status"] {
  if (items.some((i) => i.status === "fail")) return "fail";
  if (items.some((i) => i.status === "warn")) return "warn";
  return "pass";
}

async function runOne(def: CheckDef, ctx: CheckContext): Promise<SelfCheckItem> {
  const t0 = performance.now();
  let timer: ReturnType<typeof setTimeout> | undefined;
  try {
    const timeout = new Promise<never>((_, reject) => {
      timer = setTimeout(() => reject(new Error("timeout")), def.timeoutMs);
    });
    const r = await Promise.race([def.run(ctx), timeout]);
    return { id: def.id, status: r.status, data: r.data, durationMs: Math.round(performance.now() - t0) };
  } catch (e) {
    const msg = (e as Error)?.message === "timeout" ? "timeout" : "exception";
    return { id: def.id, status: "fail", data: { error: msg, detail: String((e as Error)?.message ?? e).slice(0, 200) }, durationMs: Math.round(performance.now() - t0) };
  } finally {
    if (timer) clearTimeout(timer);
  }
}

/** Largest delay setTimeout takes (signed 32-bit ms, about 24.8 days); a longer one fires at once (U-29). */
export const MAX_TIMER_MS = 2_147_483_647;
/** Longest self-check interval the scheduler honours: ten years (anything longer, or not finite, is cut to it). */
export const MAX_INTERVAL_HOURS = 24 * 365 * 10;

export interface TimerApi {
  setTimeout(fn: () => void, ms: number): unknown;
  clearTimeout(t: unknown): void;
}

const REAL_TIMERS: TimerApi = {
  setTimeout: (fn, ms) => {
    const t = setTimeout(fn, ms);
    (t as { unref?: () => void }).unref?.();
    return t;
  },
  clearTimeout: (t) => clearTimeout(t as ReturnType<typeof setTimeout>),
};

/**
 * U-29: a timer for any delay. setTimeout overflows above MAX_TIMER_MS (a 600-hour interval fired every
 * millisecond), so a long delay is a chain of shorter timers. Returns a cancel function.
 */
export function longTimeout(fn: () => void, ms: number, api: TimerApi = REAL_TIMERS): () => void {
  let left = Number.isFinite(ms) && ms > 0 ? ms : 0;
  let handle: unknown = null;
  let cancelled = false;
  const step = () => {
    if (cancelled) return;
    if (left <= MAX_TIMER_MS) {
      handle = api.setTimeout(() => {
        if (!cancelled) fn();
      }, left);
      return;
    }
    left -= MAX_TIMER_MS;
    handle = api.setTimeout(step, MAX_TIMER_MS);
  };
  step();
  return () => {
    cancelled = true;
    if (handle !== null) api.clearTimeout(handle);
  };
}

/** Interval between self-checks in ms from the setting: at least 1 hour, at most MAX_INTERVAL_HOURS. */
export function intervalMs(everyHours: unknown): number {
  const h = Number(everyHours);
  const hours = Number.isFinite(h) && h > 0 ? h : 24;
  return Math.min(MAX_INTERVAL_HOURS, Math.max(1, hours)) * 3_600_000;
}

export function createSelfCheck(modules: Modules, opts: SelfCheckOptions = {}): SelfCheckModule {
  const core = modules.core;
  const env = opts.env ?? defaultEnv();
  const ctx: CheckContext = {
    modules,
    server: opts.server ?? (() => null),
    token: opts.token ?? (() => readTokenFile(core.paths.tokenFile)),
    runner: opts.runner ?? createRunner(),
    env,
    compiled: opts.compiled ?? defaultCompiled(),
    execPath: opts.execPath ?? process.execPath,
    interfaces: opts.interfaces ?? localAddresses,
    probe: opts.probe ?? ((a, p) => tcpProbe(a, p)),
    now: () => core.now(),
    packageJson: opts.packageJson ?? PACKAGE_JSON,
  };
  const checks = opts.checks ?? CHECKS;
  let inflight: Promise<SelfCheckReport> | null = null;
  let cancelTimer: (() => void) | null = null;
  let running = false;
  const timers = opts.timers ?? REAL_TIMERS;

  async function doRun(): Promise<SelfCheckReport> {
    const items: SelfCheckItem[] = [];
    // Sequential: checks are cheap, and running them one by one keeps the timing data honest.
    for (const def of checks) items.push(await runOne(def, ctx));
    const report: SelfCheckReport = { status: aggregate(items), at: core.now(), version: VERSION, items };
    try {
      setSetting(core.db, SETTING_KEY, report);
      const failed = items.filter((i) => i.status === "fail").map((i) => i.id);
      logEvent(core.db, "selfcheck", "selfcheck.finished", { status: report.status, failed }, { level: report.status === "fail" ? "error" : report.status === "warn" ? "warn" : "info" });
    } catch (e) {
      core.log.error("selfcheck.store_failed", { error: String((e as Error)?.message ?? e) });
    }
    core.bus.emit("selfcheck.finished", report);
    return report;
  }

  const schedule = (ms: number) => {
    if (!running) return;
    cancelTimer = longTimeout(async () => {
      try {
        await module.run();
      } catch {
        // run() reports through the bus and the log
      }
      schedule(intervalMs(core.setting("selfcheck.everyHours")));
    }, ms, timers);
  };

  const module: SelfCheckModule = {
    run() {
      if (!inflight) inflight = doRun().finally(() => (inflight = null));
      return inflight;
    },
    last() {
      return getSetting<SelfCheckReport | null>(core.db, SETTING_KEY, null);
    },
    startScheduler() {
      if (running) return;
      running = true;
      schedule(opts.firstDelayMs ?? 120_000);
    },
    stopScheduler() {
      running = false;
      cancelTimer?.();
      cancelTimer = null;
    },
  };
  return module;
}
