// Work orders ("Zleć wdrożenie"): a person asks, from the panel, for a fix to be rolled out in a project.
// The order waits here until a coding agent working in that project picks it up: the Claude Code hook
// (`czujka hook claude-code`) puts pending orders into the agent's context, the agent claims one through MCP
// (claim_order), fixes it, scans the project again and closes it (complete_order).
//
// Rules:
// - Only a person creates or cancels an order (panel session or token, never MCP).
// - An agent may close an order as done only when no finding it names is still open or acknowledged: the proof is
//   a fresh scan, not the agent's word. "failed" needs a reason and goes back to the person.
// - A scan that fixes every finding of an order closes it by itself (closed_by "czujka").
// Private data: never leaves the machine.

import type { Bus } from "../core/bus.ts";
import { logEvent, type Db } from "../core/db.ts";
import { CzujkaError, type Finding } from "../core/types.ts";
import { findingFrom, projectFrom, type FindingRaw, type ProjectRaw } from "./store.ts";
import { isAgentActor } from "./risk.ts";

export type OrderStatus = "pending" | "claimed" | "done" | "failed" | "cancelled";
export const ORDER_STATUSES: readonly OrderStatus[] = ["pending", "claimed", "done", "failed", "cancelled"];
export const ACTIVE_ORDER: readonly OrderStatus[] = ["pending", "claimed"];

export interface WorkOrder {
  id: number;
  projectId: string;
  projectName: string | null;
  projectPath: string | null;
  findingIds: number[];
  title: string;
  ecosystem: string | null;
  name: string | null;
  version: string | null;
  targetVersion: string | null;
  note: string | null;
  status: OrderStatus;
  createdAt: number;
  createdBy: string;
  claimedAt: number | null;
  claimedBy: string | null;
  closedAt: number | null;
  closedBy: string | null;
  result: string | null;
  /** Filled on read: findings of the order that are still open or acknowledged. */
  openFindings?: Array<{ id: number; refId: string; priority: string; fixedVersion: string | null }>;
}

export interface OrderInput {
  /** Findings to fix, all from one project. Required. */
  findingIds: number[];
  /** Version to move the package to (the panel knows the safe version of a group). */
  targetVersion?: string | null;
  /** Free text for the agent from the person. */
  note?: string | null;
}

export interface OrdersApi {
  create(input: OrderInput, actor: string): WorkOrder;
  get(id: number): WorkOrder;
  list(q: { projectId?: string; path?: string; status?: OrderStatus[]; limit?: number }): WorkOrder[];
  /** Active order per finding id (newest first wins), for the panel's chips. */
  activeByFinding(findingIds: number[]): Map<number, { id: number; status: OrderStatus }>;
  claim(id: number, actor: string): WorkOrder;
  complete(id: number, outcome: "done" | "failed", summary: string, actor: string): WorkOrder;
  cancel(id: number, actor: string): WorkOrder;
  /** Closes active orders of the project whose findings are all fixed. Returns how many. */
  sweep(projectId: string | null): number;
}

interface OrderRaw {
  id: number;
  project_id: string;
  finding_ids: string;
  title: string;
  ecosystem: string | null;
  name: string | null;
  version: string | null;
  target_version: string | null;
  note: string | null;
  status: string;
  created_at: number;
  created_by: string;
  claimed_at: number | null;
  claimed_by: string | null;
  closed_at: number | null;
  closed_by: string | null;
  result: string | null;
}

const MAX_FINDINGS = 200;
const MAX_NOTE = 2000;
const MAX_RESULT = 2000;
const MIN_FAIL_REASON = 10;
const UNRESOLVED = new Set(["open", "acknowledged"]);

function clean(s: unknown, max: number): string | null {
  if (s === undefined || s === null) return null;
  if (typeof s !== "string") throw new CzujkaError("validation.type", 400, { field: "text" });
  // eslint-disable-next-line no-control-regex
  const t = s.replace(/[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f]/g, "").trim();
  if (!t) return null;
  return t.length > max ? t.slice(0, max) : t;
}

/** Folded path for prefix tests: one separator, no trailing one, case folded on Windows. */
function foldPath(p: string): string {
  let s = p.replace(/[\\/]+/g, "/").replace(/\/$/, "");
  if (process.platform === "win32") s = s.toLowerCase();
  return s;
}

function titleOf(findings: Finding[], target: string | null): string {
  const f0 = findings[0]!;
  const c = f0.component;
  const ids = findings.map((f) => f.refId);
  const idText = ids.length > 3 ? `${ids.slice(0, 3).join(", ")} +${ids.length - 3}` : ids.join(", ");
  if (f0.kind === "config") {
    const file = typeof f0.evidence?.file === "string" ? f0.evidence.file : c?.sourceFile ?? "config";
    return `${file}: ${idText}`;
  }
  if (c) {
    const to = target ?? (findings.length === 1 ? f0.fixedVersion : null);
    return `${c.name}${c.version ? " " + c.version : ""} (${c.ecosystem})${to ? " -> " + to : ""}: ${idText}`;
  }
  return idText;
}

export function createOrders(db: Db, bus: Bus, now: () => number): OrdersApi {
  const sql = {
    insert: db.query<{ id: number }, [string, string, string, string | null, string | null, string | null, string | null, string | null, number, string]>(
      `INSERT INTO work_order (project_id, finding_ids, title, ecosystem, name, version, target_version, note, status, created_at, created_by)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'pending', ?, ?) RETURNING id`,
    ),
    byId: db.query<OrderRaw, [number]>("SELECT * FROM work_order WHERE id = ?"),
    finding: db.query<FindingRaw, [number]>("SELECT * FROM finding WHERE id = ?"),
    project: db.query<ProjectRaw, [string]>("SELECT * FROM project WHERE id = ?"),
    projects: db.query<ProjectRaw, []>("SELECT * FROM project WHERE path IS NOT NULL"),
    activeIn: db.query<OrderRaw, [string]>("SELECT * FROM work_order WHERE project_id = ? AND status IN ('pending','claimed')"),
    activeAll: db.query<OrderRaw, []>("SELECT * FROM work_order WHERE status IN ('pending','claimed')"),
    claim: db.query<null, [number, string, number]>("UPDATE work_order SET status = 'claimed', claimed_at = ?, claimed_by = ? WHERE id = ? AND status = 'pending'"),
    close: db.query<null, [string, number, string, string | null, number]>("UPDATE work_order SET status = ?, closed_at = ?, closed_by = ?, result = ? WHERE id = ?"),
  };

  function projectInfo(id: string) {
    const r = sql.project.get(id);
    const pr = r ? projectFrom(r) : null;
    return { name: pr?.name ?? null, path: pr?.path ?? null };
  }

  function from(r: OrderRaw, withFindings = true): WorkOrder {
    let ids: number[] = [];
    try {
      const v = JSON.parse(r.finding_ids);
      if (Array.isArray(v)) ids = v.filter((x) => Number.isInteger(x));
    } catch {
      ids = [];
    }
    const p = projectInfo(r.project_id);
    const o: WorkOrder = {
      id: r.id,
      projectId: r.project_id,
      projectName: p.name,
      projectPath: p.path,
      findingIds: ids,
      title: r.title,
      ecosystem: r.ecosystem,
      name: r.name,
      version: r.version,
      targetVersion: r.target_version,
      note: r.note,
      status: r.status as OrderStatus,
      createdAt: r.created_at,
      createdBy: r.created_by,
      claimedAt: r.claimed_at,
      claimedBy: r.claimed_by,
      closedAt: r.closed_at,
      closedBy: r.closed_by,
      result: r.result,
    };
    if (withFindings) o.openFindings = openOf(ids);
    return o;
  }

  function openOf(ids: number[]) {
    const out: NonNullable<WorkOrder["openFindings"]> = [];
    for (const id of ids) {
      const r = sql.finding.get(id);
      if (r && UNRESOLVED.has(r.status)) out.push({ id: r.id, refId: r.ref_id, priority: r.priority, fixedVersion: r.fixed_version });
    }
    return out;
  }

  function require(id: number): OrderRaw {
    const r = Number.isInteger(id) ? sql.byId.get(id) : null;
    if (!r) throw new CzujkaError("order.not_found", 404, { id });
    return r;
  }

  function humanOnly(actor: string, what: string) {
    if (isAgentActor(actor)) throw new CzujkaError("order.human_only", 403, { action: what });
  }

  function closeRow(r: OrderRaw, status: OrderStatus, actor: string, result: string | null) {
    sql.close.run(status, now(), actor, result, r.id);
    logEvent(db, "admin", "order.closed", { orderId: r.id, projectId: r.project_id, from: r.status, to: status }, { actor });
    bus.emit("findings.changed", { projectId: r.project_id });
  }

  const api: OrdersApi = {
    create(input, actor) {
      humanOnly(actor, "create");
      const raw = Array.isArray(input?.findingIds) ? input.findingIds : [];
      const ids = [...new Set(raw.filter((x) => Number.isInteger(x)))].slice(0, MAX_FINDINGS);
      if (!ids.length) throw new CzujkaError("validation.required", 400, { field: "findingIds" });
      const findings: Finding[] = [];
      for (const id of ids) {
        const r = sql.finding.get(id);
        if (!r) throw new CzujkaError("finding.not_found", 404, { id });
        findings.push(findingFrom(r));
      }
      const projectId = findings[0]!.projectId;
      if (findings.some((f) => f.projectId !== projectId)) throw new CzujkaError("order.mixed_projects", 400, { field: "findingIds" });
      const live = findings.filter((f) => UNRESOLVED.has(f.status) || f.status === "ignored");
      if (!live.length) throw new CzujkaError("order.nothing_to_do", 409, { field: "findingIds" });
      const target = clean(input.targetVersion, 200);
      const note = clean(input.note, MAX_NOTE);
      const c = live[0]!.component;
      const row = sql.insert.get(projectId, JSON.stringify(live.map((f) => f.id)), titleOf(live, target), c?.ecosystem ?? null, c?.name ?? null, c?.version ?? null, target, note, now(), actor.slice(0, 200));
      const id = row!.id;
      logEvent(db, "admin", "order.created", { orderId: id, projectId, findings: live.length }, { actor });
      bus.emit("findings.changed", { projectId });
      return from(sql.byId.get(id)!);
    },

    get(id) {
      return from(require(id));
    },

    list(q) {
      const where: string[] = [];
      const args: Array<string | number> = [];
      let projectIds: string[] | null = null;
      if (q.projectId) projectIds = [q.projectId];
      if (q.path) {
        // The project whose folder holds the path (longest match wins: nested repositories).
        const want = foldPath(q.path);
        let best: { id: string; len: number } | null = null;
        for (const r of sql.projects.all()) {
          const p = r.path ? foldPath(r.path) : null;
          if (!p) continue;
          if ((want === p || want.startsWith(p + "/")) && (!best || p.length > best.len)) best = { id: r.id, len: p.length };
        }
        if (!best) return [];
        projectIds = projectIds ? projectIds.filter((x) => x === best!.id) : [best.id];
        if (!projectIds.length) return [];
      }
      if (projectIds) {
        where.push(`project_id IN (${projectIds.map(() => "?").join(",")})`);
        args.push(...projectIds);
      }
      const st = (q.status?.length ? q.status : ORDER_STATUSES).filter((s) => ORDER_STATUSES.includes(s));
      where.push(`status IN (${st.map(() => "?").join(",")})`);
      args.push(...st);
      const limit = Math.min(Math.max(q.limit ?? 100, 1), 500);
      const rows = db.query<OrderRaw, Array<string | number>>(`SELECT * FROM work_order WHERE ${where.join(" AND ")} ORDER BY id DESC LIMIT ${limit}`).all(...args);
      return rows.map((r) => from(r));
    },

    activeByFinding(findingIds) {
      const want = new Set(findingIds);
      const out = new Map<number, { id: number; status: OrderStatus }>();
      if (!want.size) return out;
      for (const r of sql.activeAll.all().sort((a, b) => b.id - a.id)) {
        for (const fid of from(r, false).findingIds) if (want.has(fid) && !out.has(fid)) out.set(fid, { id: r.id, status: r.status as OrderStatus });
      }
      return out;
    },

    claim(id, actor) {
      const r = require(id);
      if (r.status === "claimed") throw new CzujkaError("order.already_claimed", 409, { id, by: r.claimed_by });
      if (r.status !== "pending") throw new CzujkaError("order.closed", 409, { id, status: r.status });
      sql.claim.run(now(), actor.slice(0, 200), r.id);
      logEvent(db, "admin", "order.claimed", { orderId: r.id, projectId: r.project_id }, { actor });
      bus.emit("findings.changed", { projectId: r.project_id });
      return from(sql.byId.get(r.id)!);
    },

    complete(id, outcome, summary, actor) {
      const r = require(id);
      if (!ACTIVE_ORDER.includes(r.status as OrderStatus)) throw new CzujkaError("order.closed", 409, { id, status: r.status });
      const text = clean(summary, MAX_RESULT);
      if (outcome === "failed") {
        if (!text || text.length < MIN_FAIL_REASON) throw new CzujkaError("order.reason_required", 400, { field: "summary" });
        closeRow(r, "failed", actor, text);
        return from(sql.byId.get(r.id)!);
      }
      if (outcome !== "done") throw new CzujkaError("validation.enum", 400, { field: "outcome" });
      const open = openOf(from(r, false).findingIds);
      if (open.length) throw new CzujkaError("order.findings_open", 409, { id, open: open.map((f) => f.refId).slice(0, 20) });
      closeRow(r, "done", actor, text);
      return from(sql.byId.get(r.id)!);
    },

    cancel(id, actor) {
      humanOnly(actor, "cancel");
      const r = require(id);
      if (!ACTIVE_ORDER.includes(r.status as OrderStatus)) throw new CzujkaError("order.closed", 409, { id, status: r.status });
      closeRow(r, "cancelled", actor, null);
      return from(sql.byId.get(r.id)!);
    },

    sweep(projectId) {
      const rows = projectId ? sql.activeIn.all(projectId) : sql.activeAll.all();
      let n = 0;
      for (const r of rows) {
        const ids = from(r, false).findingIds;
        if (!ids.length) continue;
        // Done only when every finding is fixed by a scan (or gone); an ignored one leaves the order to the person.
        if (!ids.every((id) => { const f = sql.finding.get(id); return !f || f.status === "fixed"; })) continue;
        sql.close.run("done", now(), "czujka", "scan: findings fixed", r.id);
        logEvent(db, "admin", "order.closed", { orderId: r.id, projectId: r.project_id, from: r.status, to: "done", by: "scan" }, { actor: "czujka" });
        n++;
      }
      return n;
    },
  };

  // A scan or a status change may close orders. sweep() does not emit, so this cannot loop.
  bus.on("findings.changed", ({ projectId }) => {
    try {
      api.sweep(projectId);
    } catch {
      // never break the emitter
    }
  });

  return api;
}
