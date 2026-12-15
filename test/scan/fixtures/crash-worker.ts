// Test double for src/scan/worker.ts: says it is ready, then throws on the job (a crash after start).
declare const self: { onmessage: (() => void) | null; postMessage(m: unknown): void };
self.onmessage = () => {
  throw new Error("boom");
};
self.postMessage({ type: "ready" });
export {};
