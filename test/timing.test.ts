// The timing helpers must keep their meaning: they have to ignore a busy machine and still see a real regression.
import { describe, expect, test } from "bun:test";
import { bestOf, loadFactor, maxLoopBlock } from "./timing.ts";

const sleep = (ms: number) => new Promise<void>((r) => setTimeout(r, ms));
function spin(ms: number): void {
  const end = performance.now() + ms;
  while (performance.now() < end);
}

describe("maxLoopBlock", () => {
  test("a long synchronous block is seen", async () => {
    const r = await maxLoopBlock(async () => {
      await sleep(20);
      spin(400);
      await sleep(20);
    });
    expect(r.blockMs).toBeGreaterThan(300);
  });

  test("many short synchronous slices that give the loop back are not a block", async () => {
    const r = await maxLoopBlock(async () => {
      for (let i = 0; i < 40; i++) {
        spin(5);
        await new Promise<void>((res) => setImmediate(res));
      }
    });
    expect(r.blockMs).toBeLessThan(100);
  });

  test("a wall time gap without CPU time (a descheduled process, a sleeping thread) is not a block", async () => {
    // Simulates a loaded machine: the loop does nothing for 300 ms of wall time, the process uses no CPU in it.
    const r = await maxLoopBlock(async () => {
      Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 300);
      await sleep(10); // lets the heartbeat run once after the stall
    });
    expect(r.wallGapMs).toBeGreaterThan(250);
    expect(r.blockMs).toBeLessThan(100);
  });
});

describe("loadFactor and bestOf", () => {
  test("loadFactor is a bounded multiplier", () => {
    const f = loadFactor();
    expect(f).toBeGreaterThanOrEqual(1);
    expect(f).toBeLessThanOrEqual(12);
  });

  test("bestOf returns the fastest run and the last result", async () => {
    const delays = [30, 5, 20];
    const r = await bestOf(3, async (i) => {
      await sleep(delays[i]!);
      return i;
    });
    expect(r.result).toBe(2);
    expect(r.ms).toBeGreaterThanOrEqual(4);
    expect(r.ms).toBeLessThan(20);
  });
});
