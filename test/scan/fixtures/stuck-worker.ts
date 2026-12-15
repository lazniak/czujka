// Test double for src/scan/worker.ts: says it is ready, then never answers (a synchronous step that does not end).
declare const self: { onmessage: (() => void) | null; postMessage(m: unknown): void };
self.onmessage = () => {
  const end = Date.now() + 20_000;
  while (Date.now() < end) {
    // busy, like a parser stuck in a loop
  }
};
self.postMessage({ type: "ready" });
export {};
