// In-process event bus. The HTTP layer forwards these to the panel over SSE; the platform layer turns some into OS notifications.

import type { FeedUpdateResult, NotificationRow, SelfCheckReport } from "./types.ts";

/** Phases of one project scan, in order: find files, read them, match components, store the result. */
export type ScanPhase = "walk" | "files" | "match" | "store";

/**
 * Progress of a running scan. done/total count files (walk: files found so far, total null; files: files read)
 * or components (match); store has done 0 or 1 of 1. percent (0..100) covers the whole scan, weighted by phase.
 */
export interface ScanProgress {
  projectId: string;
  phase: ScanPhase;
  done: number;
  total: number | null;
  percent: number;
}

export interface BusEvents {
  "feed.started": { feedId: string };
  "feed.progress": { feedId: string; phase: "download" | "parse" | "store"; done: number; total: number | null };
  "feed.finished": FeedUpdateResult;
  /** Public data went back to a snapshot (feeds.rollback): everything is re-matched. */
  "db.restored": { snapshotId: string; createdAt: number; feeds: string[]; restoredRows: number; advisories: number; durationMs: number };
  "scan.started": { projectId: string };
  /** At most 4 a second per scan; a phase change and the last step (store, 100) always go out. */
  "scan.progress": ScanProgress;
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

/** Shares of the scan percent: [start, end) per phase. */
const PHASE_SPAN: Record<ScanPhase, [number, number]> = { walk: [0, 5], files: [5, 70], match: [70, 95], store: [95, 100] };

/** Whole-scan percent (integer 0..100) for a step of a phase. */
export function scanPercent(phase: ScanPhase, done: number, total: number | null): number {
  const [a, b] = PHASE_SPAN[phase];
  if (total === null || !(total > 0)) return a;
  const share = Math.max(0, Math.min(1, done / total));
  return Math.min(100, Math.floor(a + (b - a) * share));
}

/** Minimum gap between two progress events of the same phase (4 a second). */
export const PROGRESS_INTERVAL_MS = 250;

/**
 * Throttle for progress events: a step goes out when the phase changed, when `force` is set (the last step), or
 * when PROGRESS_INTERVAL_MS passed since the previous one. Steps in between are dropped, never queued. The clock
 * is injectable for tests.
 */
export function progressThrottle<T extends { phase: string }>(
  emit: (p: T) => void,
  o: { intervalMs?: number; now?: () => number } = {},
): (p: T, force?: boolean) => void {
  const gap = o.intervalMs ?? PROGRESS_INTERVAL_MS;
  const now = o.now ?? (() => performance.now());
  let last = -Infinity;
  let phase: string | null = null;
  return (p, force = false) => {
    const t = now();
    if (!force && p.phase === phase && t - last < gap) return;
    last = t;
    phase = p.phase;
    emit(p);
  };
}
