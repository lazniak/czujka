// Notifications: one row per event, deduplicated by a stable key, emitted on the bus and (optionally) to the OS.

import type { Core, PlatformModule } from "../core/contracts.ts";
import { parseJson } from "../core/db.ts";
import type { Finding, NotificationRow, Priority, Project } from "../core/types.ts";
import { PRIORITY_RANK } from "./util.ts";

interface NotificationRaw {
  id: number;
  ts: number;
  level: string;
  code: string;
  project_id: string | null;
  finding_id: number | null;
  params: string;
  read_at: number | null;
}

export function notificationFrom(r: NotificationRaw): NotificationRow {
  return {
    id: r.id,
    ts: r.ts,
    level: r.level as NotificationRow["level"],
    code: r.code,
    projectId: r.project_id,
    findingId: r.finding_id,
    params: parseJson<Record<string, string | number>>(r.params, {}),
    readAt: r.read_at,
  };
}

export interface RaiseOpts {
  projectId?: string | null;
  findingId?: number | null;
  params?: Record<string, string | number>;
  dedupe: string;
  /** For findings: OS notification only at or above notify.minPriority. */
  priority?: Priority;
  /** Stored already read and not emitted: a dedupe marker for findings covered by a summary. */
  silent?: boolean;
}

/** Above this many per pass, findings are announced in one summary instead of one by one. */
export const SUMMARY_THRESHOLD = 5;

export class Notifier {
  private ins;

  constructor(
    private core: Core,
    private platform: PlatformModule,
  ) {
    this.ins = core.db.query<NotificationRaw, [number, string, string, string | null, number | null, string, number | null, string]>(
      `INSERT INTO notification (ts, level, code, project_id, finding_id, params, read_at, dedupe) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
       ON CONFLICT(dedupe) DO NOTHING RETURNING *`,
    );
  }

  /** Inserts unless the dedupe key exists. Returns the row, or null for a duplicate. */
  raise(code: string, level: NotificationRow["level"], o: RaiseOpts): NotificationRow | null {
    const now = this.core.now();
    const raw = this.ins.get(now, level, code, o.projectId ?? null, o.findingId ?? null, JSON.stringify(o.params ?? {}), o.silent ? now : null, o.dedupe.slice(0, 300));
    if (!raw) return null;
    const row = notificationFrom(raw);
    if (o.silent) return row;
    this.core.bus.emit("notification", row);
    let os = false;
    try {
      os = !!this.core.setting("notify.os");
      if (os && o.priority) os = PRIORITY_RANK[o.priority] <= PRIORITY_RANK[this.core.setting("notify.minPriority")];
    } catch {
      os = false;
    }
    if (os) {
      try {
        this.platform.notify(row).catch(() => {});
      } catch {
        // platform layer never breaks the engine
      }
    }
    return row;
  }

  /** New P1/P2 findings of one pass. First scan or a burst: one summary per class, members stored silently. */
  newFindings(project: Project, found: Finding[], firstScan: boolean): void {
    const list = found.filter((f) => f.status === "open" && (f.priority === "P1" || f.priority === "P2"));
    if (list.length === 0) return;
    const summary = firstScan || list.length > SUMMARY_THRESHOLD;
    const now = this.core.now();
    for (const f of list) {
      this.raise(f.priority === "P1" ? "finding.new_p1" : "finding.new_p2", f.priority === "P1" ? "alert" : "warn", {
        projectId: project.id,
        findingId: f.id,
        params: findingParams(project, f),
        dedupe: `new:${f.id}`,
        priority: f.priority,
        silent: summary,
      });
    }
    if (!summary) return;
    for (const p of ["P1", "P2"] as const) {
      const n = list.filter((f) => f.priority === p).length;
      if (!n) continue;
      this.raise(p === "P1" ? "finding.new_p1" : "finding.new_p2", p === "P1" ? "alert" : "warn", {
        projectId: project.id,
        params: { projectName: project.name, count: n, priority: p, summary: firstScan ? "first_scan" : "burst" },
        dedupe: `new-sum:${project.id}:${p}:${now}`,
        priority: p,
      });
    }
  }

  escalated(project: Project, list: Array<{ finding: Finding; from: Priority }>): void {
    const items = list.filter((e) => (e.finding.status === "open" || e.finding.status === "acknowledged") && (e.finding.priority === "P1" || e.finding.priority === "P2"));
    if (!items.length) return;
    const summary = items.length > SUMMARY_THRESHOLD;
    for (const { finding: f, from } of items) {
      this.raise("finding.escalated", f.priority === "P1" ? "alert" : "warn", {
        projectId: project.id,
        findingId: f.id,
        params: { ...findingParams(project, f), from },
        dedupe: `esc:${f.id}:${f.priority}`,
        priority: f.priority,
        silent: summary,
      });
    }
    if (summary) {
      const top = items.some((e) => e.finding.priority === "P1") ? "P1" : "P2";
      this.raise("finding.escalated", top === "P1" ? "alert" : "warn", {
        projectId: project.id,
        params: { projectName: project.name, count: items.length, priority: top, summary: "burst" },
        dedupe: `esc-sum:${project.id}:${this.core.now()}`,
        priority: top,
      });
    }
  }

  overdue(project: Project, list: Finding[]): void {
    if (!list.length) return;
    const summary = list.length > SUMMARY_THRESHOLD;
    for (const f of list) {
      this.raise("finding.overdue", "warn", {
        projectId: project.id,
        findingId: f.id,
        params: findingParams(project, f),
        dedupe: `overdue:${f.id}`,
        priority: f.priority,
        silent: summary,
      });
    }
    if (summary) {
      const top = list.some((f) => f.priority === "P1") ? "P1" : "P2";
      this.raise("finding.overdue", "warn", {
        projectId: project.id,
        params: { projectName: project.name, count: list.length, priority: top, summary: "burst" },
        dedupe: `overdue-sum:${project.id}:${this.core.now()}`,
        priority: top,
      });
    }
  }
}

export function findingParams(project: Project, f: Finding): Record<string, string | number> {
  const p: Record<string, string | number> = { projectName: project.name, refId: f.refId, priority: f.priority, kind: f.kind };
  if (f.component) {
    p.ecosystem = f.component.ecosystem;
    p.package = f.component.name;
    if (f.component.version) p.version = f.component.version;
  }
  if (f.fixedVersion) p.fixedVersion = f.fixedVersion;
  return p;
}
