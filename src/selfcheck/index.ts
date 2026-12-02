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
  let timer: ReturnType<typeof setTimeout> | null = null;
  let running = false;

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
    timer = setTimeout(async () => {
      try {
        await module.run();
      } catch {
        // run() reports through the bus and the log
      }
      const hours = Math.max(1, Number(core.setting("selfcheck.everyHours")) || 24);
      schedule(hours * 3_600_000);
    }, ms);
    (timer as { unref?: () => void }).unref?.();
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
      if (timer) clearTimeout(timer);
      timer = null;
    },
  };
  return module;
}
