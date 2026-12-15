// Helpers for tests that guard performance without being flaky on a busy machine (CI runners, a second `bun test`
// running next to this one). Wall-clock limits written as plain numbers fail under load although the code is fine, so:
//  - complexity is asserted as a ratio between two sizes measured in the same process, best of several runs
//    (load only ever makes a run slower, so the minimum is the least disturbed one);
//  - absolute limits are scaled by loadFactor(), a calibration measured right before, in the same process;
//  - "the event loop was blocked" is judged by CPU time spent inside the gap, not by wall time (see maxLoopBlock).

/** A fixed, allocation-light CPU workload (Map, string, sort and arithmetic work, like the engine's hot paths). */
function workload(): number {
  const m = new Map<string, number>();
  let acc = 0;
  for (let i = 0; i < 40_000; i++) {
    const k = `k${(i * 7919) % 5003}`;
    m.set(k, (m.get(k) ?? 0) + i);
    acc = (acc + k.length * i) % 1_000_003;
  }
  const keys = [...m.keys()].sort();
  return acc + keys.length;
}

/** Time of the workload on an idle machine of the development workstation class (ms, best of several). Measured 2026-12-11. */
const REFERENCE_MS = 7;
/** Beyond this the machine is so slow or so busy that a verdict from wall time means nothing. */
const MAX_FACTOR = 12;

/**
 * How much slower than an idle machine this process runs right now: 1 when idle, 3 when something else takes two
 * thirds of the CPU. Best of 9 short runs, never below 1, capped so that a scaled limit cannot become meaningless.
 */
export function loadFactor(): number {
  workload(); // warm up the JIT
  let best = Infinity;
  for (let i = 0; i < 9; i++) {
    const t = performance.now();
    workload();
    best = Math.min(best, performance.now() - t);
  }
  return Math.min(MAX_FACTOR, Math.max(1, best / REFERENCE_MS));
}

/** Runs fn `times` times and returns the fastest run in ms (and the last result). */
export async function bestOf<T>(times: number, fn: (run: number) => T | Promise<T>): Promise<{ ms: number; result: T }> {
  let ms = Infinity;
  let result!: T;
  for (let r = 0; r < times; r++) {
    const t = performance.now();
    result = await fn(r);
    ms = Math.min(ms, performance.now() - t);
  }
  return { ms, result };
}

/**
 * Runs `work` while a setImmediate heartbeat watches the event loop. Returns the longest time the loop was
 * really blocked: for each gap between two beats, the smaller of the wall time and the CPU time the process used
 * in it. A synchronous block of B ms takes at least B ms of both. Being descheduled by the OS (a loaded machine)
 * stretches the wall time but not the CPU time; work on other threads stretches the CPU time but not the wall time.
 * Both are therefore not mistaken for a blocked loop. `wallGapMs` is the plain wall-time maximum, for information.
 */
export async function maxLoopBlock(work: () => Promise<unknown>): Promise<{ blockMs: number; wallGapMs: number }> {
  let blockMs = 0;
  let wallGapMs = 0;
  let lastWall = performance.now();
  let lastCpu = cpuMs();
  let running = true;
  const beat = () => {
    const wall = performance.now();
    const cpu = cpuMs();
    wallGapMs = Math.max(wallGapMs, wall - lastWall);
    blockMs = Math.max(blockMs, Math.min(wall - lastWall, cpu - lastCpu));
    lastWall = wall;
    lastCpu = cpu;
    if (running) setImmediate(beat);
  };
  setImmediate(beat);
  try {
    await work();
  } finally {
    running = false;
  }
  return { blockMs, wallGapMs };
}

function cpuMs(): number {
  const u = process.cpuUsage();
  return (u.user + u.system) / 1000;
}
