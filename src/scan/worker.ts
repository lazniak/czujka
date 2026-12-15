// Worker entry: one project scan or one config check off the daemon's main thread (ARCHITEKTURA §6, U-22).
// Walking, reading, parsing (YAML, TOML, JSON, XML) and the config rules all run here, so a big or hostile project
// cannot stall the panel, MCP or the scheduler. The main thread (offthread.ts) owns the time limit and cancellation:
// it terminates this worker. Nothing here talks to the database, the bus or the network.
//
// Compiled binary: scripts/build.ts embeds this file as a second entry point (at scan/worker.ts in the executable's
// own file system); offthread.ts workerUrl() names it there.

import { LIMITS } from "../core/config.ts";
import { CzujkaError } from "../core/types.ts";
import { COMPONENTS_PER_MESSAGE, type JobReply, type JobRequest, type ScanLimits } from "./offthread.ts";
import { checkConfigFile, scanPath } from "./scan.ts";

/** Progress goes out at most this often (ms), plus every phase change and the last file. */
const PROGRESS_EVERY_MS = 50;

declare const self: { onmessage: ((ev: MessageEvent<JobRequest>) => void) | null; postMessage(m: JobReply): void };

function post(m: JobReply): void {
  self.postMessage(m);
}

/** The daemon's limits hold here too (the main thread sends its values with every job). */
function applyLimits(l: ScanLimits | undefined): void {
  if (!l) return;
  const target = LIMITS as { -readonly [K in keyof ScanLimits]: number };
  for (const k of ["maxScanFileBytes", "maxScanFiles", "maxScanDepth"] as const) if (typeof l[k] === "number" && l[k] > 0) target[k] = l[k];
}

async function run(job: JobRequest): Promise<JobReply> {
  applyLimits(job.limits);
  if (job.type === "scan") {
    let lastAt = 0;
    let lastPhase = "";
    const result = await scanPath(job.root, {
      exclude: job.exclude,
      disabledRules: job.disabledRules,
      timeoutMs: job.timeoutMs,
      onProgress: (phase, done, total) => {
        const now = performance.now();
        if (phase === lastPhase && now - lastAt < PROGRESS_EVERY_MS && !(total !== null && done >= total - 1)) return;
        lastPhase = phase;
        lastAt = now;
        post({ type: "progress", phase, done, total });
      },
    });
    // V-03: the components go across in small messages, so receiving them never holds the daemon's main thread
    const comps = result.components;
    for (let i = 0; i < comps.length; i += COMPONENTS_PER_MESSAGE) post({ type: "components", chunk: comps.slice(i, i + COMPONENTS_PER_MESSAGE) });
    return { type: "scan-result", result: { ...result, components: [] }, components: comps.length };
  }
  const crashed: string[] = [];
  const hits = await checkConfigFile(job.file, job.content, job.disabledRules, (ruleId) => crashed.push(ruleId));
  return { type: "check-result", hits, crashed };
}

self.onmessage = (ev) => {
  run(ev.data).then(post, (e: unknown) => {
    const err = e instanceof CzujkaError ? e : new CzujkaError("scan.error", 500, { reason: e instanceof Error ? e.message.slice(0, 120) : "error" });
    post({ type: "error", code: err.code, status: err.status, data: err.data });
  });
};

post({ type: "ready" });
