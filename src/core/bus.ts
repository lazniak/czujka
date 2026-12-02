// In-process event bus. The HTTP layer forwards these to the panel over SSE; the platform layer turns some into OS notifications.

import type { FeedUpdateResult, NotificationRow, SelfCheckReport } from "./types.ts";

export interface BusEvents {
  "feed.started": { feedId: string };
  "feed.progress": { feedId: string; phase: "download" | "parse" | "store"; done: number; total: number | null };
  "feed.finished": FeedUpdateResult;
  "scan.started": { projectId: string };
  "scan.finished": { projectId: string; components: number; newFindings: number; fixedFindings: number; status: "ok" | "partial" | "error" };
  "findings.changed": { projectId: string | null };
  "project.changed": { projectId: string; change: "created" | "updated" | "deleted" };
  "notification": NotificationRow;
  "selfcheck.finished": SelfCheckReport;
  "settings.changed": { key: string };
}

type Handler<K extends keyof BusEvents> = (payload: BusEvents[K]) => void;

export class Bus {
  private handlers = new Map<keyof BusEvents, Set<Handler<never>>>();
  private anyHandlers = new Set<(name: keyof BusEvents, payload: unknown) => void>();

  on<K extends keyof BusEvents>(name: K, fn: Handler<K>): () => void {
    let set = this.handlers.get(name);
    if (!set) this.handlers.set(name, (set = new Set()));
    set.add(fn as Handler<never>);
    return () => set.delete(fn as Handler<never>);
  }

  /** Every event, for the SSE stream. */
  onAny(fn: (name: keyof BusEvents, payload: unknown) => void): () => void {
    this.anyHandlers.add(fn);
    return () => this.anyHandlers.delete(fn);
  }

  emit<K extends keyof BusEvents>(name: K, payload: BusEvents[K]): void {
    for (const fn of this.handlers.get(name) ?? []) {
      try {
        (fn as Handler<K>)(payload);
      } catch {
        // a broken listener must not break the emitter
      }
    }
    for (const fn of this.anyHandlers) {
      try {
        fn(name, payload);
      } catch {
        // same
      }
    }
  }
}
