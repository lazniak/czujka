// Composite commit gate (T-01, U-01): the gate of a repository project together with the gates of every registered
// repository project around it (a folder that contains it) and inside it. One scan of a folder never stands in for
// the gate of another registered folder: their gates close this one too, and one whose stored gate cannot be shown
// to be current counts as closed. MCP (scan_project, project_status), REST (POST /projects/:id/scan,
// GET /projects/:id) and the CLI (czujka scan, through REST) all answer from these functions, so they agree.
//
// Pure over the EngineModule interface (works with the real engine and with test doubles).

import { isAbsolute, relative } from "node:path";
import type { EngineModule, ScanSummary } from "../core/contracts.ts";
import type { Db } from "../core/db.ts";
import { logEvent } from "../core/db.ts";
import { resolveLocalPath } from "../core/localpath.ts";
import { CzujkaError, type Project, type ProjectStatus } from "../core/types.ts";

/** At most this many registered projects around, and as many inside, a scanned folder are scanned again in the same call. */
export const NESTED_RESCAN_MAX = 16;

/** At most this many related projects are listed in an answer (all of them close the gate). */
export const RELATED_SHOWN = 20;

export type Relation = "contains" | "inside";

/** Reasons the composite gate adds to the project's own blockReasons. */
export const RELATED_REASONS = ["project.enclosing", "project.nested", "project.enclosing_stale", "project.nested_stale"] as const;

export interface RelatedProject {
  st: ProjectStatus;
  /** "contains": the other project's folder holds this one; "inside": it lies inside this one. */
  relation: Relation;
  /** Its stored gate cannot be shown to be current (see relatedIsStale): it closes this gate too. */
  stale: boolean;
}

export interface CompositeGate {
  blocked: boolean;
  /** The project's own reasons (findings, scan.incomplete, ...), then forced ones, then the related-project reasons. */
  blockReasons: string[];
  /** Every related project, the ones that close the gate (blocked or stale) first. */
  related: RelatedProject[];
}

/** A related project as REST returns it. */
export interface RelatedGateView {
  id: string;
  name: string;
  path: string | null;
  relation: Relation;
  blocked: boolean;
  stale: boolean;
  blockReasons: string[];
}

type Engine = Pick<EngineModule, "listProjects" | "isStale">;

/** True when child lies strictly inside parent (both real paths). */
export function isInside(parent: string, child: string): boolean {
  const rel = relative(parent, child);
  return rel !== "" && !rel.startsWith("..") && !isAbsolute(rel);
}

/** Every registered repository project strictly inside folder (real path). */
export function nestedProjects(engine: Pick<EngineModule, "listProjects">, folder: string): ProjectStatus[] {
  return engine.listProjects().filter((o) => o.project.kind === "repo" && !!o.project.path && isInside(folder, o.project.path));
}

/** Every registered repository project that contains path (strictly), innermost first. */
export function enclosingProjects(engine: Pick<EngineModule, "listProjects">, path: string): ProjectStatus[] {
  return engine
    .listProjects()
    .filter((st) => st.project.kind === "repo" && !!st.project.path && isInside(st.project.path, path))
    .sort((a, b) => b.project.path!.length - a.project.path!.length);
}

/** Registered repository projects around a project (contains its folder) and inside it. */
export function relatedProjects(engine: Pick<EngineModule, "listProjects">, st: ProjectStatus): Array<{ st: ProjectStatus; relation: Relation }> {
  const own = st.project;
  if (own.kind !== "repo" || !own.path) return [];
  const out: Array<{ st: ProjectStatus; relation: Relation }> = [];
  for (const o of engine.listProjects()) {
    if (o.project.id === own.id || o.project.kind !== "repo" || !o.project.path) continue;
    if (isInside(o.project.path, own.path)) out.push({ st: o, relation: "contains" });
    else if (isInside(own.path, o.project.path)) out.push({ st: o, relation: "inside" });
  }
  return out;
}

/**
 * A project around or inside the answered one whose stored gate cannot be trusted now: not scanned in this call and
 * not proven fresh (engine.isStale; an engine without it counts as stale), never scanned, a rescan in this call
 * failed, or (inside) its scan is older than the answered project's. Its stored PASS is never taken on faith.
 */
export function relatedIsStale(engine: Pick<EngineModule, "isStale">, answered: Project, other: ProjectStatus, relation: Relation, fresh: ReadonlySet<string>, failed: ReadonlySet<string>): boolean {
  const id = other.project.id;
  if (failed.has(id)) return true;
  if (fresh.has(id)) return false;
  if (other.project.lastScanAt === null) return true;
  if (relation === "inside" && answered.lastScanAt !== null && other.project.lastScanAt < answered.lastScanAt) return true;
  try {
    return engine.isStale ? engine.isStale(id) : true;
  } catch {
    return true;
  }
}

/**
 * The gate of st together with every registered project around and inside it, as they are now. fresh: projects
 * scanned again in this call; failed: projects whose rescan in this call failed; forced: reasons that close the gate
 * whatever the stored state says (project.stale, project.nested_limit).
 */
export function composeGate(engine: Engine, st: ProjectStatus, opts: { fresh?: ReadonlySet<string>; failed?: ReadonlySet<string>; forced?: readonly string[] } = {}): CompositeGate {
  const fresh = opts.fresh ?? new Set<string>();
  const failed = opts.failed ?? new Set<string>();
  const forced = opts.forced ?? [];
  const related = relatedProjects(engine, st)
    .map((r) => ({ ...r, stale: relatedIsStale(engine, st.project, r.st, r.relation, fresh, failed) }))
    // the ones that close the gate first, so a cut list never hides them
    .sort((a, b) => Number(b.st.blocked || b.stale) - Number(a.st.blocked || a.stale));
  const relatedBlocked = related.filter((r) => r.st.blocked);
  const staleRelated = related.filter((r) => r.stale);
  const blocked = st.blocked || relatedBlocked.length > 0 || staleRelated.length > 0 || forced.length > 0;
  const blockReasons = [...(st.blockReasons ?? (st.blocked ? ["findings"] : []))];
  for (const f of forced) if (!blockReasons.includes(f)) blockReasons.push(f);
  if (relatedBlocked.some((r) => r.relation === "contains")) blockReasons.push("project.enclosing");
  if (relatedBlocked.some((r) => r.relation === "inside")) blockReasons.push("project.nested");
  if (staleRelated.some((r) => r.relation === "contains")) blockReasons.push("project.enclosing_stale");
  if (staleRelated.some((r) => r.relation === "inside")) blockReasons.push("project.nested_stale");
  return { blocked, blockReasons, related };
}

/** REST view of a composite gate: codes and ids, the first RELATED_SHOWN related projects, and how many there are. */
export function gateView(g: CompositeGate): { blocked: boolean; blockReasons: string[]; related: RelatedGateView[]; relatedTotal: number } {
  return {
    blocked: g.blocked,
    blockReasons: g.blockReasons,
    related: g.related.slice(0, RELATED_SHOWN).map((r) => ({
      id: r.st.project.id,
      name: r.st.project.name,
      path: r.st.project.path,
      relation: r.relation,
      blocked: r.st.blocked,
      stale: r.stale,
      blockReasons: r.st.blockReasons ?? (r.st.blocked ? ["findings"] : []),
    })),
    relatedTotal: g.related.length,
  };
}

/** Registered by an agent: its createdBy is "mcp" or "mcp:<client>". */
export function agentMade(p: Project): boolean {
  return /^mcp(?::|$)/i.test(p.createdBy ?? "");
}

/**
 * U-01: projects an agent registered inside folder whose folder is gone are removed (event project.pruned): there is
 * nothing left to read, and a dead one would keep the gate around it closed for ever. A person's project stays (its
 * failed rescan keeps the gate closed until the person removes it). Returns how many were removed.
 */
export function pruneGone(engine: Pick<EngineModule, "listProjects" | "deleteProject">, db: Db | null, folder: string, actor: string): number {
  let n = 0;
  for (const st of nestedProjects(engine, folder)) {
    if (!agentMade(st.project)) continue;
    let gone = false;
    try {
      resolveLocalPath(st.project.path!);
    } catch (e) {
      gone = e instanceof CzujkaError && e.code === "path.not_found";
    }
    if (!gone) continue;
    try {
      if (db) logEvent(db, "admin", "project.pruned", { projectId: st.project.id, reason: "folder_gone" }, { actor });
      engine.deleteProject(st.project.id, actor);
      n++;
    } catch {
      // stays; its rescan fails and keeps the gate closed
    }
  }
  return n;
}

export interface CompositeScan {
  /** The scan of the project itself, as the engine returned it (its own gate). */
  scan: ScanSummary;
  /** The project's status after every rescan. */
  status: ProjectStatus;
  gate: CompositeGate;
  fresh: Set<string>;
  failed: Set<string>;
  /** Registered projects around it that were scanned again (count). */
  enclosing: number;
  /** Registered projects inside it that were scanned again (count). */
  inside: number;
}

/**
 * Scans a project and then, for a repository, every registered project around it and inside it (at most
 * NESTED_RESCAN_MAX of each, one at a time, each with its own settings), after pruning dead agent-made projects
 * inside it. Returns the composite gate: the same answer through MCP, REST and the CLI.
 */
export async function scanComposite(
  modules: { engine: EngineModule; core?: { db: Db } },
  id: string,
  actor: string,
  opts: { confirmVanished?: boolean } = {},
): Promise<CompositeScan> {
  const engine = modules.engine;
  const scan = await engine.scanProject(id, actor, opts.confirmVanished ? { confirmVanished: true } : undefined);
  const answered = engine.getProject(id).project;
  const fresh = new Set<string>();
  const failed = new Set<string>();
  let enclosing = 0;
  let inside = 0;
  const rescan = async (ids: string[]) => {
    for (const pid of ids) {
      try {
        await engine.scanProject(pid, actor);
        fresh.add(pid);
      } catch {
        failed.add(pid);
      }
    }
  };
  if (answered.kind === "repo" && answered.path) {
    pruneGone(engine, modules.core?.db ?? null, answered.path, actor);
    const around = enclosingProjects(engine, answered.path).slice(0, NESTED_RESCAN_MAX).map((e) => e.project.id);
    await rescan(around);
    enclosing = around.filter((x) => fresh.has(x)).length;
    const within = nestedProjects(engine, answered.path).slice(0, NESTED_RESCAN_MAX).map((n) => n.project.id);
    await rescan(within);
    inside = within.filter((x) => fresh.has(x)).length;
  }
  const status = engine.getProject(id);
  const gate = composeGate(engine, status, { fresh, failed });
  return { scan, status, gate, fresh, failed, enclosing, inside };
}

/**
 * ScanSummary with the composite gate (REST POST /projects/:id/scan, czujka scan): blocked and blockReasons are the
 * composite ones; own* keep the project's own gate; related lists the projects around and inside.
 */
export function compositeSummary(r: CompositeScan): ScanSummary {
  const v = gateView(r.gate);
  return {
    ...r.scan,
    blocked: v.blocked,
    blockReasons: v.blockReasons,
    ownBlocked: r.scan.blocked,
    ownBlockReasons: r.scan.blockReasons ?? [],
    related: v.related,
    relatedTotal: v.relatedTotal,
    rescanned: { enclosing: r.enclosing, inside: r.inside, failed: r.failed.size },
  };
}
