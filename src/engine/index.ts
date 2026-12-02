// Engine: projects, matching, priorities, findings, guidelines, explorer, stats, notifications, background jobs.
// Talks to feeds, scanner and platform only through contracts.ts. Returns codes and data, never sentences (Z8).

import { lstatSync, statSync } from "node:fs";
import { homedir, hostname } from "node:os";
import { basename, dirname, isAbsolute, join, normalize, parse, relative } from "node:path";
import type {
  AdvisoryDetail,
  Core,
  EngineModule,
  FeedsModule,
  FindingQuery,
  Page,
  PlatformModule,
  ProjectInput,
  ScannerModule,
  ScanSummary,
  Stats,
} from "../core/contracts.ts";
import { VERSION } from "../core/config.ts";
import { getSetting, logEvent, parseJson, pruneEvents, setSetting, tx } from "../core/db.ts";
import { baseEcosystem, resolveEcosystem } from "../core/ecosystems.ts";
import {
  CzujkaError,
  type Component,
  type ConfigHit,
  type ConfigRuleInfo,
  type EolRow,
  type EventKind,
  type EventRow,
  type FeedInfo,
  type Finding,
  type FindingKind,
  type FindingStatus,
  type IgnoreRule,
  type Guidelines,
  type NotificationRow,
  type Overview,
  type Priority,
  type Project,
  type ProjectStatus,
  type ScanWarning,
  type SelfCheckReport,
} from "../core/types.ts";
import { buildCandidates, warmMatches, componentFrom, inventoryComponents, KevApps, normalizeComponents, type CompRow } from "./candidates.ts";
import { EolIndex, Matcher, Queries, eolRowFrom } from "./match.ts";
import { Notifier, notificationFrom } from "./notify.ts";
import { PublicData } from "./public.ts";
import { DATA_MISSING, DATA_MISSING_CODES, GATE_EXEMPT, dataGaps, exemptSet } from "./gate.ts";
import {
  AGENT_ACCEPT_LIMIT,
  AGENT_ACCEPT_NOTIFICATION,
  AGENT_ACCEPT_WINDOW_MS,
  AGENT_ACCEPTS_KEY,
  checkAgentReason,
  isAdvisoryRef,
  isAgentActor,
  needsHuman,
  viaOf,
  type RiskVia,
} from "./risk.ts";
import { cycloneDx } from "./sbom.ts";
import { SearchIndex } from "./search.ts";
import { StatsJob } from "./stats.ts";
import { FindingStore, findingFrom, projectFrom, ruleFor, scopeKeyOf, type FindingRaw, type ProjectRaw, type ReconcileScope } from "./store.ts";
import {
  PRIORITY_RANK,
  clampLimit,
  clampOffset,
  cveIds,
  idVariants,
  emptyPriorityCounts,
  isPriority,
  likeContains,
  localDate,
  newProjectId,
} from "./util.ts";
import { resolveLocalPath } from "../core/localpath.ts";
import { INCOMPLETE_WARNING_CODES, isIncomplete } from "../scan/incomplete.ts";
import { validateGuidelines, validateIgnore, validateProjectInput, validateReason, validateUntil, type ValidProjectInput } from "./validate.ts";

export { computePriority, dueAt } from "./priority.ts";
export type { PriorityInput, PriorityResult } from "./priority.ts";
export { buildFtsQuery } from "./fts.ts";
export { buildPurl } from "./sbom.ts";

export type { RiskVia } from "./risk.ts";

export interface EngineDeps {
  feeds: FeedsModule;
  scanner: ScannerModule;
  platform: PlatformModule;
}

const ALL_KINDS: ReadonlySet<FindingKind> = new Set(["vulnerability", "malicious", "eol", "config"]);
const MATCH_KINDS: ReadonlySet<FindingKind> = new Set(["vulnerability", "malicious", "eol"]);
const FINDING_STATUSES: readonly FindingStatus[] = ["open", "acknowledged", "ignored", "fixed"];
const FINDING_KINDS: readonly FindingKind[] = ["vulnerability", "malicious", "eol", "config"];
const EVENT_KINDS: readonly EventKind[] = ["outbound", "mcp", "scan", "feed", "security", "notify", "selfcheck", "admin"];
const PARTIAL_WARNING = /fail|error|too_large|limit|truncat|denied/i;
/** Scanner warnings that never mean "something was not read" (src/scan/incomplete.ts lists the ones that do). */
const INFO_WARNINGS: ReadonlySet<string> = new Set(["lockfile.missing", "scan.rules_capped", "scan.outside_root", "scan.reparse_point", "file.device_name", "feed_disabled_by_user", GATE_EXEMPT]);
/** U-23: warning, gate reason and audit code for a source file with open findings that the scan no longer reads. */
export const SOURCE_VANISHED = "source.vanished";
/** S-18: scans run one at a time; this many may wait. */
const SCAN_PARALLEL = 1;
const SCAN_QUEUE_MAX = 8;
/** A background rematch gives the event loop back after about this long. */
const REMATCH_SLICE_MS = 40;

const notFound = (code: string, data: Record<string, unknown> = {}) => new CzujkaError(code, 404, data);
/** U-06: above this many read files or walked folders a project's state is never proven fresh. */
const STALE_FILES_MAX = 5000;
const STALE_DIRS_MAX = 5000;

const WIN = process.platform === "win32";
/** Relative path for comparisons: forward slashes, no leading "./" or trailing "/", case folded on Windows. */
function foldRel(p: string): string {
  const s = p.replace(/\\/g, "/").replace(/^\.\/+/, "").replace(/\/+$/, "");
  const t = s === "." ? "" : s;
  return WIN ? t.toLowerCase() : t;
}
function samePath(a: string, b: string): boolean {
  const n = (s: string) => (WIN ? s.replace(/[\\/]+$/, "").toLowerCase() : s.replace(/\/+$/, ""));
  return n(a) === n(b);
}
/** child lies strictly inside parent (both normalised real paths). */
function pathInside(parent: string, child: string): boolean {
  const rel = relative(parent, child);
  return rel !== "" && !rel.startsWith("..") && !isAbsolute(rel);
}
/** The real home folder (links and 8.3 names resolved when possible). */
function homeFolder(): string {
  try {
    return resolveLocalPath(homedir());
  } catch {
    return normalize(homedir());
  }
}

export function createEngine(core: Core, deps: EngineDeps): EngineModule {
  const { db, bus } = core;
  const { feeds, scanner, platform } = deps;
  const log = core.log.child("engine");
  const q = new Queries(db);
  const store = new FindingStore(db);
  const notifier = new Notifier(core, platform);
  // Search helpers (migration 2): built in the background on an existing database; small ones finish right here.
  const search = new SearchIndex(db);
  try {
    search.runFor(40);
  } catch (e) {
    log.warn("search index step failed", { error: String(e) });
  }
  const pub = new PublicData({ db, q, scanner, feeds, now: () => core.now(), search });
  const statsJob = new StatsJob(db, search, () => core.now());
  search.onReady = () => statsJob.invalidate();

  /** Per project (or "system"): the scan reading files now, and the one waiting to start (callers join it). */
  const scanJobs = new Map<string, { running: Promise<ScanSummary> | null; pending: Promise<ScanSummary> | null }>();
  let scanRunning = 0;
  /** Scans created but not yet given the slot (waiting for the slot or for the same project's running scan). */
  let scanQueued = 0;
  const scanWaiting: Array<() => void> = [];
  const watchFiles = new Map<string, string[]>();
  /** U-06: folders the last scan of this daemon run walked (ScanResult.dirs); absent = freshness cannot be proven. */
  const watchDirs = new Map<string, { dirs: string[]; truncated: boolean }>();
  const watchChecked = new Map<string, number>();
  /** T-01: wall-clock time each project's last successful scan started (file times are wall-clock too). */
  const scanWall = new Map<string, number>();

  const today = () => localDate(core.now());
  const vctx = (actor: string, existing?: Guidelines["ignores"]) => ({ today: today(), now: core.now(), actor, existing });

  // ------------------------------------------------------------ statements

  const sql = {
    projectById: db.query<ProjectRaw, [string]>("SELECT * FROM project WHERE id = ?"),
    projectByPath: db.query<ProjectRaw, [string]>("SELECT * FROM project WHERE path = ?"),
    projectSystem: db.query<ProjectRaw, []>("SELECT * FROM project WHERE kind = 'system' ORDER BY created_at LIMIT 1"),
    projectsAll: db.query<ProjectRaw, []>("SELECT * FROM project ORDER BY name COLLATE NOCASE, id"),
    insertProject: db.query<unknown, [string, string, string | null, string, string, string, string, number, number, string]>(
      "INSERT INTO project (id, name, path, kind, exposure, criticality, guidelines, created_at, updated_at, created_by) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
    ),
    updateProject: db.query<unknown, [string, string | null, string, string, string, number, string]>(
      "UPDATE project SET name = ?, path = ?, exposure = ?, criticality = ?, guidelines = ?, updated_at = ? WHERE id = ?",
    ),
    scanDone: db.query<unknown, [number, string, string]>("UPDATE project SET last_scan_at = ?, last_scan_status = ? WHERE id = ?"),
    scanStatus: db.query<unknown, [string, string]>("UPDATE project SET last_scan_status = ? WHERE id = ?"),
    upsertComponent: db.query<{ id: number }, [string, string, string, string | null, string | null, string, string, number, number, string | null, number, number]>(
      `INSERT INTO component (project_id, ecosystem, name, version, spec, kind, source_file, direct, dev, purl, first_seen, last_seen)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
       ON CONFLICT (project_id, ecosystem, name, ifnull(version, ''), source_file)
       DO UPDATE SET spec = excluded.spec, kind = excluded.kind, direct = excluded.direct, dev = excluded.dev, purl = excluded.purl, last_seen = excluded.last_seen
       RETURNING id`,
    ),
    dropUnseen: db.query<unknown, [string, string]>("DELETE FROM component WHERE project_id = ? AND id NOT IN (SELECT value FROM json_each(?))"),
    componentsOf: db.query<CompRow, [string]>("SELECT * FROM component WHERE project_id = ? ORDER BY ecosystem, name, version, source_file"),
    countComponents: db.query<{ n: number }, [string]>("SELECT count(*) AS n FROM component WHERE project_id = ?"),
    openCounts: db.query<{ priority: string; n: number }, [string]>(
      "SELECT priority, count(*) AS n FROM finding WHERE project_id = ? AND status IN ('open','acknowledged') GROUP BY priority",
    ),
    overdueCount: db.query<{ n: number }, [string, number]>(
      "SELECT count(*) AS n FROM finding WHERE project_id = ? AND status IN ('open','acknowledged') AND due_at IS NOT NULL AND due_at < ?",
    ),
    topFindings: db.query<FindingRaw, [string]>(
      "SELECT * FROM finding WHERE project_id = ? AND status IN ('open','acknowledged') ORDER BY priority, due_at IS NULL, due_at, id LIMIT 5",
    ),
    findingById: db.query<FindingRaw, [number]>("SELECT * FROM finding WHERE id = ?"),
    findingsOf: db.query<FindingRaw, [string]>("SELECT * FROM finding WHERE project_id = ? AND status != 'fixed'"),
    setStatus: db.query<unknown, [string, string | null, string | null, string, number]>(
      "UPDATE finding SET status = ?, status_reason = ?, status_until = ?, evidence = ? WHERE id = ?",
    ),
    expired: db.query<{ id: number; project_id: string; evidence: string }, [string]>(
      "SELECT id, project_id, evidence FROM finding WHERE status IN ('ignored','acknowledged') AND status_until IS NOT NULL AND status_until < ?",
    ),
    reopen: db.query<unknown, [string, number]>("UPDATE finding SET status = 'open', status_reason = NULL, status_until = NULL, evidence = ? WHERE id = ?"),
    overdueOpen: db.query<FindingRaw, [number]>(
      "SELECT * FROM finding WHERE status = 'open' AND priority IN ('P1','P2') AND due_at IS NOT NULL AND due_at < ? ORDER BY project_id, priority, due_at",
    ),
    eolRow: db.query<Parameters<typeof eolRowFrom>[0], [string, string]>(
      "SELECT product, cycle, label, release_date, eol_from, is_eol, is_maintained, lts, latest, latest_date, link FROM eol WHERE product = ? AND cycle = ?",
    ),
    unread: db.query<{ n: number }, []>("SELECT count(*) AS n FROM notification WHERE read_at IS NULL"),
    compKinds: db.query<{ ecosystem: string; kind: string }, [string]>("SELECT DISTINCT ecosystem, kind FROM component WHERE project_id = ?"),
    lastWarnings: db.query<{ w: string }, [string]>("SELECT last_scan_warnings AS w FROM project WHERE id = ?"),
    setWarnings: db.query<unknown, [string, string]>("UPDATE project SET last_scan_warnings = ? WHERE id = ?"),
  };

  // ------------------------------------------------------------ projects

  function rowToProject(id: string): Project | null {
    const r = sql.projectById.get(id);
    return r ? projectFrom(r) : null;
  }

  function requireProject(id: string): Project {
    if (typeof id !== "string" || !id) throw notFound("project.not_found");
    const p = rowToProject(id);
    if (!p) throw notFound("project.not_found", { id });
    return p;
  }

  /**
   * Absolute, real, existing folder that is neither a drive root, nor the home folder, nor a folder that holds the
   * home folder (C:\Users, /home). T-08: resolveLocalPath checks the text, the drive type and every link on the way
   * before the file system opens anything, so a mapped share or a junction to one is never contacted.
   */
  function resolveDir(path: string): string {
    if (typeof path !== "string" || (!isAbsolute(path) && !/^[\\/]{2}/.test(path))) throw new CzujkaError("project.path_not_absolute", 400, { field: "path" });
    let real: string;
    try {
      real = resolveLocalPath(path);
    } catch (e) {
      if (e instanceof CzujkaError && e.code === "path.not_found") throw new CzujkaError("project.path_not_found", 400, { field: "path" });
      throw e;
    }
    let isDir = false;
    try {
      isDir = statSync(real).isDirectory();
    } catch {
      isDir = false;
    }
    if (!isDir) throw new CzujkaError("project.path_not_dir", 400, { field: "path" });
    const home = homeFolder();
    if (parse(real).root === real || samePath(real, home)) throw new CzujkaError("project.path_forbidden", 400, { field: "path" });
    // A folder above the home folder holds every file of the user: not a project either (docs/BEZPIECZENSTWO.md).
    if (pathInside(real, home)) throw new CzujkaError("project.path_contains_home", 400, { field: "path" });
    return real;
  }

  function findByPath(path: string): Project | null {
    const direct = sql.projectByPath.get(path);
    if (direct) return projectFrom(direct);
    if (!isAbsolute(path)) return null;
    try {
      const r = sql.projectByPath.get(resolveLocalPath(path));
      return r ? projectFrom(r) : null;
    } catch {
      return null;
    }
  }

  /**
   * U-06: fresh only when proven. A repository project's stored state counts as fresh only when its last scan ran in
   * this daemon run, the scanner listed every folder it walked (ScanResult.dirs, not truncated, within
   * STALE_DIRS_MAX) and every file it read (within STALE_FILES_MAX), and none of those folders and files changed,
   * vanished or became a link since that scan started. Anything else (never scanned, restart, no folder list, a limit
   * hit, the folder gone or not local, any error) is stale. Folders are checked before files, from the root down,
   * with lstat (no link is followed; T-08).
   */
  function isStale(p: Project): boolean {
    if (p.kind !== "repo" || !p.path) return false;
    if (p.lastScanAt === null) return true;
    const since = scanWall.get(p.id);
    const files = watchFiles.get(p.id);
    const seen = watchDirs.get(p.id);
    if (since === undefined || !files || !seen || seen.truncated || files.length > STALE_FILES_MAX) return true;
    let root: string;
    try {
      root = resolveLocalPath(p.path);
    } catch {
      return true;
    }
    const dirs = seen.dirs;
    const dirSet = new Set(dirs.map((d) => foldRel(d)));
    if (!dirSet.has("")) return true;
    for (const f of files) if (!dirSet.has(foldRel(f.includes("/") ? f.slice(0, f.lastIndexOf("/")) : ""))) return true;
    for (const rel of [...dirs, ...files]) {
      try {
        const st = lstatSync(rel ? join(root, rel) : root);
        if (st.isSymbolicLink() || st.mtimeMs > since) return true;
      } catch {
        return true; // gone, or not readable
      }
    }
    return false;
  }

  function changed(projectId: string, change: "created" | "updated" | "deleted") {
    bus.emit("project.changed", { projectId, change });
  }

  function insertProject(v: ValidProjectInput, kind: Project["kind"], path: string | null, actor: string): Project {
    const now = core.now();
    let id = newProjectId();
    while (sql.projectById.get(id)) id = newProjectId();
    // an agent cannot bring accepted risks along with a project it registers (N-04)
    guardAgentIgnores(null, v.guidelines, actor);
    const name = v.name ?? (path ? basename(path) || path : kind === "system" ? hostname() || "system" : kind);
    sql.insertProject.run(id, name, path, kind, v.exposure ?? "internal", v.criticality ?? "normal", JSON.stringify(v.guidelines ?? {}), now, now, actor);
    logEvent(db, "admin", "project.created", { projectId: id, kind }, { actor });
    if (v.guidelines) logEvent(db, "admin", "guidelines.changed", { projectId: id, fields: Object.keys(v.guidelines) }, { actor });
    changed(id, "created");
    return requireProject(id);
  }

  // ------------------------------------------------------------ accepted risk through MCP (N-04)

  /** Findings of the project (not fixed) that an accepted-risk rule would cover. */
  function findingsCoveredBy(p: Project, r: { id: string; package?: string }): Finding[] {
    const rule: IgnoreRule = { id: r.id, reason: "", until: "9999-12-31", createdAt: 0, createdBy: "" };
    if (r.package) rule.package = r.package;
    return sql.findingsOf
      .all(p.id)
      .map(findingFrom)
      .filter((f) => ruleFor([rule], { ids: Array.isArray(f.evidence.ids) ? (f.evidence.ids as string[]) : [f.refId], refId: f.refId, component: f.component }) !== null);
  }

  /** The id (or an alias of it) names a malicious-package record. */
  function advisoryIsMalicious(id: string): boolean {
    const m = new Matcher(q, scanner);
    for (const v of idVariants(id)) {
      if (/^MAL-/i.test(v) || m.advisory(v)?.malicious) return true;
      for (const a of q.advisoriesByAlias.all(v)) if (m.advisory(a.advisory_id)?.malicious) return true;
    }
    return false;
  }

  function isConfigRuleId(id: string): boolean {
    try {
      const k = id.trim().toLowerCase();
      return scanner.rules().some((r) => r.id.toLowerCase() === k);
    } catch {
      return false;
    }
  }

  /** What an agent may not accept: a whole configuration rule, a malicious package, anything that is P1 now. */
  function refuseForAgent(p: Project | null, r: { id: string; package?: string }): void {
    if (!isAdvisoryRef(r.id) || isConfigRuleId(r.id)) throw needsHuman("rule", r.id);
    if (advisoryIsMalicious(r.id)) throw needsHuman("malicious", r.id);
    if (!p) return;
    for (const f of findingsCoveredBy(p, r)) {
      if (f.kind === "malicious") throw needsHuman("malicious", r.id);
      if (f.priority === "P1") throw needsHuman("P1", r.id);
    }
  }

  function agentAccepts(): Record<string, number[]> {
    const all = getSetting<Record<string, unknown>>(db, AGENT_ACCEPTS_KEY, {});
    return all && typeof all === "object" && !Array.isArray(all) ? (all as Record<string, number[]>) : {};
  }

  /** Acceptances through MCP for the project in the last 24 hours; throws risk.too_many when n more would exceed the limit. */
  function checkAgentQuota(projectId: string, n: number): void {
    const since = core.now() - AGENT_ACCEPT_WINDOW_MS;
    const list = (agentAccepts()[projectId] ?? []).filter((t) => typeof t === "number" && t > since);
    if (list.length + n > AGENT_ACCEPT_LIMIT) {
      throw new CzujkaError("risk.too_many", 429, { limit: AGENT_ACCEPT_LIMIT, windowHours: AGENT_ACCEPT_WINDOW_MS / 3_600_000, used: list.length });
    }
  }

  /** Records n acceptances through MCP and notifies the user about each (OS notification as a warning). */
  function recordAgentAccepts(p: Project, items: Array<{ id: string; until: string | null; findingId?: number }>, actor: string): void {
    const now = core.now();
    const since = now - AGENT_ACCEPT_WINDOW_MS;
    const all = agentAccepts();
    const next: Record<string, number[]> = {};
    for (const [k, v] of Object.entries(all)) {
      const kept = Array.isArray(v) ? v.filter((t) => typeof t === "number" && t > since) : [];
      if (kept.length) next[k] = kept;
    }
    next[p.id] = [...(next[p.id] ?? []), ...items.map(() => now)];
    setSetting(db, AGENT_ACCEPTS_KEY, next);
    items.forEach((it, i) => {
      logEvent(db, "admin", AGENT_ACCEPT_NOTIFICATION, { projectId: p.id, id: it.id, until: it.until, findingId: it.findingId ?? null }, { actor, level: "warn" });
      notifier.raise(AGENT_ACCEPT_NOTIFICATION, "warn", {
        projectId: p.id,
        findingId: it.findingId ?? null,
        params: { projectName: p.name, refId: it.id, until: it.until ?? "", actor: actor.slice(0, 100) },
        dedupe: `risk-agent:${p.id}:${it.id}:${it.findingId ?? ""}:${now}:${i}`,
      });
    });
  }

  /** Rules in `next` that are new or changed against `prev` (same id, package, reason and end date = unchanged). */
  function addedIgnores(prev: IgnoreRule[] | undefined, next: IgnoreRule[] | undefined): IgnoreRule[] {
    const key = (r: IgnoreRule) => `${r.id.toLowerCase()}\u0000${r.package ?? ""}\u0000${r.reason}\u0000${r.until}`;
    const had = new Set((prev ?? []).map(key));
    return (next ?? []).filter((r) => !had.has(key(r)));
  }

  /** Every accepted-risk rule an agent adds or changes passes the agent policy (and counts against its quota). */
  function guardAgentIgnores(p: Project | null, next: Guidelines | undefined, actor: string): IgnoreRule[] {
    if (!isAgentActor(actor) || !next) return [];
    const added = addedIgnores(p?.guidelines.ignores, next.ignores);
    if (added.length === 0) return [];
    if (!p) throw needsHuman("new_project", added[0]!.id);
    for (const r of added) refuseForAgent(p, r);
    for (const r of added) checkAgentReason(r.reason);
    checkAgentQuota(p.id, added.length);
    return added;
  }

  function applyUpdate(p: Project, v: ValidProjectInput, actor: string, agentChecked = false): Project {
    if (v.kind && v.kind !== p.kind) throw new CzujkaError("project.kind_immutable", 400, { field: "kind" });
    const agentAdded = agentChecked ? [] : guardAgentIgnores(p, v.guidelines, actor);
    let path = p.path;
    if (v.path !== undefined && p.kind === "repo") {
      if (!v.path) throw new CzujkaError("project.path_required", 400, { field: "path" });
      path = resolveDir(v.path);
      const other = sql.projectByPath.get(path);
      if (other && other.id !== p.id) throw new CzujkaError("project.path_taken", 409, { field: "path", projectId: other.id });
    } else if (v.path && p.kind !== "repo") {
      throw new CzujkaError("project.path_not_allowed", 400, { field: "path" });
    }
    const next = {
      name: v.name ?? p.name,
      exposure: v.exposure ?? p.exposure,
      criticality: v.criticality ?? p.criticality,
      guidelines: v.guidelines ?? p.guidelines,
    };
    const fields: string[] = [];
    if (next.name !== p.name) fields.push("name");
    if (path !== p.path) fields.push("path");
    if (next.exposure !== p.exposure) fields.push("exposure");
    if (next.criticality !== p.criticality) fields.push("criticality");
    const guidelinesChanged = v.guidelines !== undefined && JSON.stringify(v.guidelines) !== JSON.stringify(p.guidelines);
    if (guidelinesChanged) fields.push("guidelines");
    if (fields.length === 0) return p;
    sql.updateProject.run(next.name, path, next.exposure, next.criticality, JSON.stringify(next.guidelines), core.now(), p.id);
    logEvent(db, "admin", "project.updated", { projectId: p.id, fields }, { actor });
    if (guidelinesChanged) logEvent(db, "admin", "guidelines.changed", { projectId: p.id, ignores: (next.guidelines.ignores ?? []).length }, { actor });
    changed(p.id, "updated");
    const updated = requireProject(p.id);
    if (agentAdded.length) recordAgentAccepts(updated, agentAdded.map((r) => ({ id: r.id, until: r.until })), actor);
    // priorities and accepted risks depend on these: re-match stored components (no disk access)
    if (updated.lastScanAt !== null && (fields.includes("exposure") || fields.includes("criticality") || guidelinesChanged)) rematchProjects([updated], null);
    return updated;
  }

  /** Feed list for the data checks; null when it cannot be read (then every ecosystem counts as missing). */
  function feedList(): FeedInfo[] | null {
    try {
      const l = feeds.list();
      return Array.isArray(l) ? l : null;
    } catch {
      return null;
    }
  }

  /** Ecosystems of the project's stored components without usable data, checked against the feeds as they are now. */
  function gapsOf(p: Project, list: FeedInfo[] | null): ScanWarning[] {
    if (p.lastScanAt === null) return [];
    return dataGaps(sql.compKinds.all(p.id), list, core.now(), { exempt: exemptSet(p.guidelines.gateExemptEcosystems) });
  }

  function statusOf(p: Project, list: FeedInfo[] | null | undefined = undefined): ProjectStatus {
    const now = core.now();
    const open = emptyPriorityCounts();
    for (const r of sql.openCounts.all(p.id)) if (isPriority(r.priority)) open[r.priority] = r.n;
    const overdue = sql.overdueCount.get(p.id, now)!.n;
    const components = sql.countComponents.get(p.id)!.n;
    const m = new Matcher(q, scanner);
    const top = sql.topFindings.all(p.id).map((r) => enrich(findingFrom(r), m));
    const warnings = parseJson<ScanWarning[]>(sql.lastWarnings.get(p.id)?.w, []);
    // N-10: live, so a feed downloaded (or switched off) after the scan counts at once
    const gaps = gapsOf(p, list === undefined ? feedList() : list);
    let light: ProjectStatus["light"] = "ok";
    if (p.lastScanAt === null) light = "unknown";
    else if (open.P1 > 0) light = "alert";
    else if (open.P2 + open.P3 > 0) light = "warn";
    // a failed or incomplete last scan, or components with no data to check them, is never green (S-01, S-08, N-10)
    const scanBad = p.lastScanStatus === "error" || (p.lastScanStatus === "partial" && incompleteByScan(warnings)) || gaps.length > 0 || vanishedWarnings(warnings).length > 0;
    if (scanBad && light !== "alert") light = "warn";
    const blockReasons = blockReasonsOf(p, open, warnings, gaps);
    return {
      project: p,
      light,
      open,
      overdue,
      components,
      blocked: blockReasons.length > 0,
      blockReasons,
      lastScanStatus: p.lastScanStatus,
      lastScanWarnings: warnings,
      top,
    };
  }

  /**
   * The stored warnings of a "partial" scan explain it by something the scanner could not read (S-08), not only by
   * missing data (N-10, checked live). A partial scan with no explaining warning (truncated list, older version)
   * counts as incomplete: fail closed.
   */
  function incompleteByScan(warnings: ScanWarning[]): boolean {
    let data = false;
    for (const w of warnings) {
      if (!w || typeof w.code !== "string") continue;
      if (DATA_MISSING_CODES.has(w.code)) {
        data = true;
        continue;
      }
      if (INCOMPLETE_WARNING_CODES.has(w.code) || (PARTIAL_WARNING.test(w.code) && !INFO_WARNINGS.has(w.code))) return true;
    }
    return !data;
  }

  /**
   * Why the commit gate is closed: "findings" (open findings at or above blockAt), "scan.failed" (the last scan
   * threw), "scan.incomplete" (the last scan could not read everything), "data.missing" (components of an
   * ecosystem with no usable data: feed never downloaded, failing for over 7 days, switched off, or an ecosystem
   * Czujka does not know). Empty = open.
   * blockAt "never" switches off only the "findings" reason: a failed or incomplete scan and missing data close the
   * gate whatever the guidelines say (a scan that saw nothing is not a clean scan).
   */
  function blockReasonsOf(p: Project, open: Record<Priority, number>, warnings: ScanWarning[], gaps: ScanWarning[]): string[] {
    const at = p.guidelines.blockAt ?? "P1";
    const out: string[] = [];
    if (at !== "never" && (Object.keys(open) as Priority[]).some((k) => open[k] > 0 && PRIORITY_RANK[k] <= PRIORITY_RANK[at])) out.push("findings");
    if (p.lastScanStatus === "error") out.push("scan.failed");
    else if (p.lastScanStatus === "partial" && incompleteByScan(warnings)) out.push("scan.incomplete");
    if (gaps.length > 0) out.push(DATA_MISSING);
    // U-23: whatever blockAt says, like an incomplete scan
    if (vanishedWarnings(warnings).length) out.push(SOURCE_VANISHED);
    return out;
  }

  // ------------------------------------------------------------ findings enrichment

  function enrich(f: Finding, m: Matcher): Finding {
    if (f.kind === "vulnerability" || f.kind === "malicious") {
      const ids = Array.isArray(f.evidence.ids) ? (f.evidence.ids as string[]) : [f.refId];
      let kev = f.evidence.heuristic === "kev_text";
      let epss: number | null = null;
      for (const c of cveIds(ids)) {
        if (!kev && q.kevById.get(c)) kev = true;
        const e = q.epssById.get(c);
        if (e && (epss === null || e.score > epss)) epss = e.score;
      }
      const meta = f.evidence.heuristic === "kev_text" ? null : m.advisory(f.refId);
      return { ...f, kev, epss, aliases: ids.filter((i) => i !== f.refId), summary: meta?.summary ?? null };
    }
    return { ...f, kev: false, epss: null, aliases: [], summary: null };
  }

  // ------------------------------------------------------------ matching passes

  function loadComponents(projectId: string): Array<Component & { id: number }> {
    return sql.componentsOf.all(projectId).map(componentFrom);
  }

  function tools(m: Matcher) {
    const now = core.now();
    return { matcher: m, eol: new EolIndex(q), kevApps: new KevApps(db, now), now, epssOf: (c: string) => q.epssById.get(c)?.score ?? null };
  }

  /** keepUnseen: an incomplete scan adds what it read but never forgets components it could not see. */
  function storeComponents(projectId: string, comps: Component[], now: number, keepUnseen = false, keepIds: number[] = []): void {
    const keep: number[] = [...keepIds];
    for (const c of comps) {
      const r = sql.upsertComponent.get(projectId, c.ecosystem, c.name, c.version, c.spec ?? null, c.kind, c.sourceFile, c.direct ? 1 : 0, c.dev ? 1 : 0, c.purl ?? null, now, now);
      if (r) keep.push(r.id);
    }
    if (!keepUnseen) sql.dropUnseen.run(projectId, JSON.stringify(keep));
  }

  /** Keeps at most 50; the ones that close the gate (incomplete, missing data) first so the cap never drops them. */
  function saveWarnings(projectId: string, warnings: ScanWarning[]): void {
    const rank = (w: ScanWarning) => (INCOMPLETE_WARNING_CODES.has(w.code) || w.code === "scan.failed" || w.code === SOURCE_VANISHED ? 0 : DATA_MISSING_CODES.has(w.code) ? 1 : 2);
    const sorted = warnings.map((w, i) => ({ w, i })).sort((a, b) => rank(a.w) - rank(b.w) || a.i - b.i).map((x) => x.w);
    sql.setWarnings.run(JSON.stringify(sorted.slice(0, 50)), projectId);
  }

  function afterPass(p: Project, res: ReturnType<FindingStore["reconcile"]>, opts: { firstScan: boolean; blockedBefore: boolean }, list?: FeedInfo[] | null) {
    notifier.newFindings(p, res.inserted, opts.firstScan);
    notifier.escalated(p, res.escalated);
    const st = statusOf(p, list);
    if (st.blocked && !opts.blockedBefore) {
      notifier.raise("scan.blocked", "alert", {
        projectId: p.id,
        params: { projectName: p.name, blockAt: p.guidelines.blockAt ?? "P1", P1: st.open.P1, P2: st.open.P2 },
        dedupe: `blocked:${p.id}:${core.now()}`,
      });
    }
    if (res.changed || opts.firstScan) bus.emit("findings.changed", { projectId: p.id });
    return st;
  }

  /** Re-matches stored components. scopePkgs (ecosystem\0name) narrows the work to touched packages. */
  function rematchProjects(
    projects: Project[],
    narrow: { pkgs: Set<string>; eol: boolean; kevApps: boolean } | null,
    matcher?: Matcher,
  ): { projects: number; newFindings: number; fixedFindings: number } {
    const m = matcher ?? new Matcher(q, scanner);
    const t = tools(m);
    const now = core.now();
    let touched = 0;
    let newFindings = 0;
    let fixedFindings = 0;
    for (const p of projects) {
      if (p.lastScanAt === null) continue;
      let comps = loadComponents(p.id);
      if (narrow) {
        comps = comps.filter(
          (c) =>
            narrow.pkgs.has(`${baseEcosystem(c.ecosystem)}\u0000${c.name}`) ||
            (narrow.eol && (c.kind === "runtime" || c.kind === "os" || c.kind === "image")) ||
            (narrow.kevApps && c.kind === "application"),
        );
        if (comps.length === 0) continue;
      }
      const scope: ReconcileScope = { kinds: MATCH_KINDS };
      if (narrow) scope.scopeKeys = new Set(comps.map((c) => scopeKeyOf({ ...c })!));
      const before = statusOf(p).blocked;
      const res = tx(db, () => store.reconcile(p, buildCandidates(comps, null, t), scope, now));
      logFixed(p, res.fixedList, "daemon");
      touched++;
      newFindings += res.inserted.length;
      fixedFindings += res.fixed;
      afterPass(p, res, { firstScan: false, blockedBefore: before });
    }
    return { projects: touched, newFindings, fixedFindings };
  }

  type Narrow = { pkgs: Set<string>; eol: boolean; kevApps: boolean };

  /** Packages (and EOL / KEV-application flags) touched by the given advisory ids; null = everything. */
  function narrowOf(touchedAdvisories: string[] | undefined): Narrow | null {
    if (!Array.isArray(touchedAdvisories) || touchedAdvisories.length === 0) return null;
    const ids = new Set<string>();
    for (const t of touchedAdvisories.slice(0, 200_000)) if (typeof t === "string" && t) ids.add(t);
    // aliases resolve to stored advisories (a KEV or EPSS change names CVEs)
    const advIds = new Set(ids);
    const byAlias = db.query<{ advisory_id: string }, [string]>("SELECT advisory_id FROM alias WHERE alias = ?");
    for (const id of ids) for (const r of byAlias.all(id)) advIds.add(r.advisory_id);
    const pkgs = new Set<string>();
    const rows = db
      .query<{ ecosystem: string; name: string }, [string]>("SELECT DISTINCT ecosystem, name FROM affected WHERE advisory_id IN (SELECT value FROM json_each(?))")
      .all(JSON.stringify([...advIds]));
    for (const r of rows) pkgs.add(`${r.ecosystem}\u0000${r.name}`);
    return { pkgs, eol: [...ids].some((i) => /^eol[:]/i.test(i)), kevApps: cveIds(ids).length > 0 };
  }

  /**
   * The rematch after a feed update, without blocking the daemon: per project the OSV matching (the slow part)
   * runs in slices of about REMATCH_SLICE_MS with the event loop free in between, then the reconcile answers
   * from the matcher's memo in one short transaction. Same result as rematch().
   */
  async function rematchInBackground(touchedAdvisories: string[] | undefined): Promise<{ projects: number; newFindings: number; fixedFindings: number }> {
    expireStatuses();
    const narrow = narrowOf(touchedAdvisories);
    let touched = 0;
    let newFindings = 0;
    let fixedFindings = 0;
    for (const raw of sql.projectsAll.all()) {
      if (stopped) break;
      const p0 = projectFrom(raw);
      if (p0.lastScanAt === null) continue;
      const m = new Matcher(q, scanner);
      const t = tools(m);
      let comps = loadComponents(p0.id);
      if (narrow) comps = comps.filter((c) => narrow.pkgs.has(`${baseEcosystem(c.ecosystem)}\u0000${c.name}`));
      let end = performance.now() + REMATCH_SLICE_MS;
      for (const _step of warmMatches(comps, t)) {
        if (performance.now() > end) {
          await new Promise((r) => setTimeout(r, 0));
          if (stopped) break;
          end = performance.now() + REMATCH_SLICE_MS;
        }
      }
      if (stopped) break;
      // the project may have changed (deleted, scanned) while we yielded: reload; new components are matched now
      const p = rowToProject(p0.id);
      if (!p || p.lastScanAt === null) continue;
      const r = rematchProjects([p], narrow, m);
      touched += r.projects;
      newFindings += r.newFindings;
      fixedFindings += r.fixedFindings;
      await new Promise((r) => setTimeout(r, 0));
    }
    const out = { projects: touched, newFindings, fixedFindings };
    logEvent(db, "scan", "rematch.finished", { ...out, narrowed: narrow !== null }, { actor: "daemon" });
    return out;
  }

  /** Accepted risks and acknowledgements past their date go back to open; expired rules leave the guidelines. */
  function expireStatuses(): number {
    const t = today();
    const rows = sql.expired.all(t);
    const projects = new Set<string>();
    if (rows.length) {
      tx(db, () => {
        for (const r of rows) {
          const ev = parseJson<Record<string, unknown>>(r.evidence, {});
          delete ev.ignoredBy;
          sql.reopen.run(JSON.stringify(ev), r.id);
          projects.add(r.project_id);
        }
      });
      logEvent(db, "admin", "finding.status_expired", { count: rows.length, findings: rows.slice(0, 50).map((r) => r.id) }, { actor: "daemon" });
    }
    for (const raw of sql.projectsAll.all()) {
      const p = projectFrom(raw);
      const ign = p.guidelines.ignores ?? [];
      const keep = ign.filter((r) => r.until >= t);
      if (keep.length === ign.length) continue;
      const g = { ...p.guidelines, ignores: keep };
      sql.updateProject.run(p.name, p.path, p.exposure, p.criticality, JSON.stringify(g), core.now(), p.id);
      logEvent(db, "admin", "guidelines.ignore_expired", { projectId: p.id, ids: ign.filter((r) => r.until < t).map((r) => r.id) }, { actor: "daemon" });
      changed(p.id, "updated");
      projects.add(p.id);
    }
    for (const id of projects) bus.emit("findings.changed", { projectId: id });
    return rows.length;
  }

  // ------------------------------------------------------------ scanning

  interface Collected {
    /** Scanner verdict (isIncomplete); when absent the warning codes decide. */
    incomplete?: boolean;
    components: Component[];
    configHits: ConfigHit[];
    warnings: ScanWarning[];
    files: string[];
    ecosystems: string[];
    dirs?: string[];
    dirsTruncated?: boolean;
  }

  /** Open or acknowledged findings per source file (folded), with the file as stored. */
  const openBySource = db.query<{ file: string | null; n: number }, [string]>(
    "SELECT json_extract(component, '$.sourceFile') AS file, count(*) AS n FROM finding WHERE project_id = ? AND status IN ('open','acknowledged') AND component IS NOT NULL GROUP BY file",
  );
  const compIdsOfFile = db.query<{ id: number; source_file: string }, [string]>("SELECT id, source_file FROM component WHERE project_id = ?");

  /** U-23: the stored warnings of the last scan that name a vanished source. */
  function vanishedWarnings(warnings: readonly ScanWarning[]): ScanWarning[] {
    return warnings.filter((w) => w && w.code === SOURCE_VANISHED);
  }

  /** U-23: one event per pass that closed findings, with the reason of each (at most 100 listed, all counted). */
  function logFixed(p: Project, list: ReturnType<FindingStore["reconcile"]>["fixedList"], actor: string): void {
    if (!list.length) return;
    const reasons: Record<string, number> = {};
    for (const x of list) reasons[x.reason] = (reasons[x.reason] ?? 0) + 1;
    logEvent(db, "admin", "finding.fixed", { projectId: p.id, count: list.length, reasons, findings: list.slice(0, 100) }, { actor });
  }

  async function runScan(p: Project, actor: string, collect: () => Promise<Collected>, opts: { confirmVanished?: boolean } = {}): Promise<ScanSummary> {
    const t0 = performance.now();
    const wallStart = Date.now();
    bus.emit("scan.started", { projectId: p.id });
    logEvent(db, "scan", "scan.started", { projectId: p.id, kind: p.kind }, { actor });
    // S-01: a scan that throws changes nothing (components and findings stay) and closes the gate until a full scan
    const fail = (code: string): ScanSummary => {
      sql.scanStatus.run("error", p.id);
      saveWarnings(p.id, [{ code: "scan.failed", detail: code }]);
      const st = statusOf(requireProject(p.id));
      bus.emit("scan.finished", { projectId: p.id, components: st.components, newFindings: 0, fixedFindings: 0, status: "error" });
      logEvent(db, "scan", "scan.failed", { projectId: p.id, error: code }, { actor, level: "error" });
      return {
        projectId: p.id,
        status: "error",
        components: st.components,
        newFindings: 0,
        fixedFindings: 0,
        open: st.open,
        blocked: st.blocked,
        blockReasons: st.blockReasons ?? [],
        warnings: [{ code: "scan.failed", detail: code }],
        enabledFeeds: [],
        durationMs: Math.round(performance.now() - t0),
      };
    };

    let got: Collected;
    try {
      got = await collect();
    } catch (e) {
      const code = e instanceof CzujkaError ? e.code : e && typeof e === "object" && "code" in e && typeof e.code === "string" ? e.code : "scan.error";
      log.warn("scan failed", { projectId: p.id, code });
      return fail(code);
    }

    const current = rowToProject(p.id);
    if (!current) throw notFound("project.not_found", { id: p.id }); // deleted while scanning
    const warnings: ScanWarning[] = [...(got.warnings ?? [])].slice(0, 200);
    const comps = normalizeComponents(got.components ?? []);

    // The set of downloaded feeds never depends on project content (feeds.ensureEcosystems enables nothing).
    const enabledFeeds: string[] = [];
    const list = feedList();

    const now = core.now();
    const firstScan = current.lastScanAt === null;
    const blockedBefore = firstScan ? false : statusOf(current).blocked;
    const m = new Matcher(q, scanner);
    const t = tools(m);
    // S-08: an incomplete scan (a lockfile not read, a limit hit) keeps the components it could not see and closes
    // nothing as fixed: "not read" must never look like "removed".
    const incomplete = got.incomplete ?? warnings.some((w) => INCOMPLETE_WARNING_CODES.has(w.code));
    // U-23: a file that held components with open findings and is neither read nor a source of any component now is
    // "vanished" (moved, renamed, hidden in a skipped folder, deleted). Its components and findings stay and the gate
    // closes (source.vanished) until a person confirms; only then are its findings closed, with that reason.
    const readNow = new Set<string>([...(got.files ?? []), ...comps.map((c) => c.sourceFile)].map(foldRel));
    const vanished: Array<{ file: string; findings: number }> = [];
    if (!incomplete) {
      for (const r of openBySource.all(current.id)) {
        if (typeof r.file !== "string" || !r.file) continue;
        if (!readNow.has(foldRel(r.file))) vanished.push({ file: r.file, findings: r.n });
      }
    }
    const confirmed = vanished.length > 0 && opts.confirmVanished === true;
    const keepFiles = new Set(confirmed ? [] : vanished.map((v) => foldRel(v.file)));
    const present = {
      files: new Set([...readNow]),
      pkgs: new Set(comps.map((c) => foldRel(`${c.ecosystem}\u0000${c.name}\u0000${c.sourceFile}`))),
      fold: foldRel,
    };
    const res = tx(db, () => {
      const keepIds = keepFiles.size ? compIdsOfFile.all(current.id).filter((c) => keepFiles.has(foldRel(c.source_file))).map((c) => c.id) : [];
      storeComponents(current.id, comps, now, incomplete, keepIds);
      const stored = loadComponents(current.id);
      return store.reconcile(current, buildCandidates(stored, got.configHits ?? [], t), { kinds: ALL_KINDS, noFix: incomplete, present }, now);
    });
    if (confirmed) {
      logEvent(db, "admin", "source.vanished_confirmed", { projectId: current.id, files: vanished.slice(0, 50).map((v) => ({ file: v.file, findings: v.findings })) }, { actor, level: "warn" });
    } else {
      for (const v of vanished.slice(0, 50)) warnings.push({ code: SOURCE_VANISHED, file: v.file, detail: String(v.findings) });
      if (vanished.length) logEvent(db, "security", "source.vanished", { projectId: current.id, files: vanished.slice(0, 50) }, { actor, level: "warn" });
    }
    logFixed(current, res.fixedList, actor);
    // N-10: one warning per ecosystem whose components (stored, so also those an incomplete scan kept) have no
    // usable data. Missing data makes the scan partial and closes the gate ("data.missing"), never "clean".
    const exempted: ScanWarning[] = [];
    const gaps = dataGaps(sql.compKinds.all(current.id), list, now, { exempt: exemptSet(current.guidelines.gateExemptEcosystems), exempted });
    warnings.push(...gaps, ...exempted);
    const status: ScanSummary["status"] =
      incomplete || gaps.length > 0 || warnings.some((w) => PARTIAL_WARNING.test(w.code) && !INFO_WARNINGS.has(w.code) && !DATA_MISSING_CODES.has(w.code)) ? "partial" : "ok";
    sql.scanDone.run(now, status, current.id);
    saveWarnings(current.id, warnings);
    const after = requireProject(current.id);
    const st = afterPass(after, res, { firstScan, blockedBefore }, list);
    watchFiles.set(current.id, (got.files ?? []).slice(0, STALE_FILES_MAX + 1));
    if (Array.isArray(got.dirs)) watchDirs.set(current.id, { dirs: got.dirs.slice(0, STALE_DIRS_MAX), truncated: got.dirsTruncated === true || got.dirs.length > STALE_DIRS_MAX });
    else watchDirs.delete(current.id);
    watchChecked.set(current.id, Date.now());
    scanWall.set(current.id, wallStart);

    const summary: ScanSummary = {
      projectId: current.id,
      status,
      components: st.components,
      newFindings: res.inserted.length,
      fixedFindings: res.fixed,
      open: st.open,
      blocked: st.blocked,
      blockReasons: st.blockReasons ?? [],
      warnings,
      enabledFeeds,
      durationMs: Math.round(performance.now() - t0),
    };
    bus.emit("scan.finished", { projectId: current.id, components: st.components, newFindings: res.inserted.length, fixedFindings: res.fixed, status });
    logEvent(
      db,
      "scan",
      "scan.finished",
      { projectId: current.id, status, components: st.components, newFindings: res.inserted.length, fixedFindings: res.fixed, durationMs: summary.durationMs },
      { actor },
    );
    return summary;
  }

  function scanRepo(p: Project, actor: string, opts: { confirmVanished?: boolean } = {}): Promise<ScanSummary> {
    return runScan(p, actor, async () => {
      if (!p.path) throw new CzujkaError("project.path_required", 400);
      let isDir = false;
      try {
        // T-08: the stored folder may have become a link to a share since it was registered.
        isDir = statSync(resolveLocalPath(p.path)).isDirectory();
      } catch (e) {
        if (e instanceof CzujkaError && e.code === "path.not_local") throw e;
        isDir = false;
      }
      if (!isDir) throw new CzujkaError("project.path_not_found", 400);
      const r = await scanner.scanPath(p.path, { exclude: p.guidelines.exclude ?? [], disabledRules: p.guidelines.disabledRules ?? [] });
      return { components: r.components, configHits: r.configHits, warnings: r.warnings, files: r.files, ecosystems: r.ecosystems, incomplete: isIncomplete(r), dirs: r.dirs, dirsTruncated: r.dirsTruncated };
    }, opts);
  }

  /**
   * S-18: one scan at a time, at most SCAN_QUEUE_MAX waiting; more is refused with scan.busy (429).
   * N-16: only callers whose scan has not started yet share it. A caller that comes while the project's scan is
   * already reading files gets a new scan queued after it (one waiting scan per project; later callers join that
   * one): a lockfile written during the running scan is seen by the scan the caller waits for.
   */
  function single(key: string, run: () => Promise<ScanSummary>): Promise<ScanSummary> {
    let st = scanJobs.get(key);
    if (st?.pending) return st.pending;
    if (scanRunning >= SCAN_PARALLEL && scanQueued >= SCAN_QUEUE_MAX) {
      return Promise.reject(new CzujkaError("scan.busy", 429, { queued: scanQueued }));
    }
    if (!st) scanJobs.set(key, (st = { running: null, pending: null }));
    const state = st;
    const before = state.running;
    scanQueued++;
    let granted = false;
    const grant = () => {
      if (granted) return;
      granted = true;
      scanQueued--;
    };
    const acquire = () =>
      new Promise<void>((resolve) => {
        if (scanRunning < SCAN_PARALLEL) {
          scanRunning++;
          grant();
          resolve();
        } else
          scanWaiting.push(() => {
            grant();
            resolve();
          });
      });
    const release = () => {
      const next = scanWaiting.shift();
      if (next) next();
      else scanRunning--;
    };
    let job!: Promise<ScanSummary>;
    job = (async () => {
      // the same project's running scan first (its outcome does not matter here)
      if (before) await before.catch(() => undefined);
      await acquire();
      // started: from now on a new caller queues a fresh scan instead of joining this one
      if (state.pending === job) state.pending = null;
      state.running = job;
      try {
        return await run();
      } finally {
        if (state.running === job) state.running = null;
        if (!state.running && !state.pending) scanJobs.delete(key);
        release();
      }
    })();
    state.pending = job;
    return job;
  }

  function systemProject(actor: string): Project {
    const r = sql.projectSystem.get();
    if (r) return projectFrom(r);
    return insertProject({}, "system", null, actor);
  }

  // ------------------------------------------------------------ listing

  function listFindingsImpl(fq: FindingQuery): Page<Finding> {
    if (typeof fq !== "object" || fq === null) throw new CzujkaError("validation.type", 400, { field: "query" });
    const limit = clampLimit(fq.limit);
    const offset = clampOffset(fq.offset);
    const where: string[] = [];
    const params: Array<string | number> = [];
    const list = <T extends string>(v: unknown, field: string, allowed: readonly T[]): T[] | null => {
      if (v === undefined || v === null) return null;
      const arr = Array.isArray(v) ? v : [v];
      for (const x of arr) if (!allowed.includes(x as T)) throw new CzujkaError("validation.enum", 400, { field });
      return arr as T[];
    };
    if (fq.projectId) {
      where.push("f.project_id = ?");
      params.push(String(fq.projectId));
    }
    for (const [v, col, field, allowed] of [
      [fq.status, "f.status", "status", FINDING_STATUSES],
      [fq.priority, "f.priority", "priority", ["P1", "P2", "P3", "P4"]],
      [fq.kind, "f.kind", "kind", FINDING_KINDS],
    ] as const) {
      const l = list(v, field, allowed as readonly string[]);
      if (l && l.length) {
        where.push(`${col} IN (${l.map(() => "?").join(",")})`);
        params.push(...l);
      }
    }
    if (fq.q && String(fq.q).trim()) {
      const like = likeContains(String(fq.q).trim().slice(0, 200));
      where.push(
        "(f.key LIKE ? ESCAPE '\\' OR f.ref_id LIKE ? ESCAPE '\\' OR f.evidence LIKE ? ESCAPE '\\' OR EXISTS (SELECT 1 FROM advisory a WHERE a.id = f.ref_id AND a.summary LIKE ? ESCAPE '\\'))",
      );
      params.push(like, like, like, like);
    }
    if (fq.overdue === true) {
      where.push("f.status IN ('open','acknowledged') AND f.due_at IS NOT NULL AND f.due_at < ?");
      params.push(core.now());
    }
    const sort = fq.sort ?? "priority";
    const orders: Record<string, string> = {
      priority: "f.priority, f.due_at IS NULL, f.due_at, f.id",
      due: "f.due_at IS NULL, f.due_at, f.priority, f.id",
      firstSeen: "f.first_seen DESC, f.id DESC",
      severity: "CASE f.severity WHEN 'critical' THEN 0 WHEN 'high' THEN 1 WHEN 'medium' THEN 2 WHEN 'low' THEN 3 ELSE 4 END, f.priority, f.id",
    };
    if (!orders[sort]) throw new CzujkaError("validation.enum", 400, { field: "sort" });
    const w = where.length ? ` WHERE ${where.join(" AND ")}` : "";
    const total = db.query<{ n: number }, Array<string | number>>(`SELECT count(*) AS n FROM finding f${w}`).get(...params)!.n;
    const rows = db.query<FindingRaw, Array<string | number>>(`SELECT f.* FROM finding f${w} ORDER BY ${orders[sort]} LIMIT ? OFFSET ?`).all(...params, limit, offset);
    const m = new Matcher(q, scanner);
    return { items: rows.map((r) => enrich(findingFrom(r), m)), total, limit, offset };
  }

  // ------------------------------------------------------------ background

  let timers: Array<ReturnType<typeof setInterval>> = [];
  let unsubs: Array<() => void> = [];
  let pending: { full: boolean; ids: Set<string> } | null = null;
  let pendingTimer: ReturnType<typeof setTimeout> | null = null;
  let rematchRunning: Promise<unknown> | null = null;
  let stopped = false;
  let hourlyBusy = false;

  function scheduleRematch(full: boolean, ids: string[]) {
    if (!pending) pending = { full: false, ids: new Set() };
    if (full) pending.full = true;
    for (const id of ids) {
      if (pending.ids.size >= 100_000) {
        pending.full = true;
        break;
      }
      pending.ids.add(id);
    }
    if (pendingTimer) return;
    pendingTimer = setTimeout(() => {
      pendingTimer = null;
      const job = pending;
      pending = null;
      if (!job) return;
      if (rematchRunning) {
        // one at a time: try again after the running one
        scheduleRematch(job.full, [...job.ids]);
        return;
      }
      rematchRunning = rematchInBackground(job.full ? undefined : [...job.ids])
        .catch((e) => {
          log.error("rematch failed", { error: String(e) });
          return null;
        })
        .finally(() => {
          rematchRunning = null;
        });
    }, 1500);
    pendingTimer.unref?.();
  }

  function hourly() {
    if (hourlyBusy) return;
    hourlyBusy = true;
    try {
      expireStatuses();
      const byProject = new Map<string, Finding[]>();
      for (const r of sql.overdueOpen.all(core.now())) {
        const f = findingFrom(r);
        let l = byProject.get(f.projectId);
        if (!l) byProject.set(f.projectId, (l = []));
        l.push(f);
      }
      for (const [pid, list] of byProject) {
        const p = rowToProject(pid);
        if (p) notifier.overdue(p, list);
      }
      pruneEvents(db);
    } catch (e) {
      log.error("hourly job failed", { error: String(e) });
    } finally {
      hourlyBusy = false;
    }
  }

  function watchTick() {
    let minutes = 0;
    try {
      minutes = Number(core.setting("scan.watchMinutes")) || 0;
    } catch {
      minutes = 0;
    }
    if (minutes <= 0) return;
    const nowWall = Date.now();
    for (const raw of sql.projectsAll.all()) {
      const p = projectFrom(raw);
      if (p.kind !== "repo" || !p.path || p.lastScanAt === null || scanJobs.has(p.id)) continue;
      if (nowWall - (watchChecked.get(p.id) ?? 0) < minutes * 60_000) continue;
      watchChecked.set(p.id, nowWall);
      const files = watchFiles.get(p.id) ?? [...new Set(sql.componentsOf.all(p.id).map((c) => c.source_file))];
      let dirty = false;
      for (const f of files.slice(0, 2000)) {
        try {
          // T-08: never follow a link that leads off the local disks (a rescan reports it instead).
          if (statSync(resolveLocalPath(join(p.path, f))).mtimeMs > p.lastScanAt) {
            dirty = true;
            break;
          }
        } catch {
          dirty = true; // a file we read last time is gone
          break;
        }
      }
      if (dirty) engine.scanProject(p.id, "daemon").catch((e) => log.warn("watch rescan failed", { projectId: p.id, error: String(e) }));
    }
  }

  // ------------------------------------------------------------ module

  /**
   * Adds one accepted-risk rule (validates reason and end date). Through MCP (`via: "mcp"`, or any "mcp:" actor) it
   * refuses with risk.needs_human (403) a malicious package, anything P1 now and a whole configuration rule (or any id
   * that is not an advisory id), with risk.too_many (429) more than AGENT_ACCEPT_LIMIT per project in 24 h, with
   * risk.reason_too_short (400) a reason under 20 characters or one character or word repeated; each acceptance
   * through MCP raises the notification risk.accepted_by_agent.
   */
  function acceptRisk(projectId: string, rule: { id: string; package?: string; reason: string; until: string }, opts: { actor: string; via?: RiskVia }): Project {
    const p = requireProject(projectId);
    const actor = typeof opts?.actor === "string" && opts.actor ? opts.actor : "cli";
    const via = viaOf(actor, opts?.via);
    const r = validateIgnore(rule, "ignore", vctx(actor));
    if (via === "mcp") {
      refuseForAgent(p, r);
      checkAgentReason(r.reason);
      checkAgentQuota(p.id, 1);
      // the stored author says it came from an agent even when the caller passed a person's actor
      if (!isAgentActor(r.createdBy)) r.createdBy = `mcp:${actor.replace(/^mcp:/i, "")}`.slice(0, 200);
    }
    const rest = (p.guidelines.ignores ?? []).filter((x) => !(x.id.toLowerCase() === r.id.toLowerCase() && (x.package ?? "") === (r.package ?? "")));
    const g: Guidelines = { ...p.guidelines, ignores: [...rest, r] };
    logEvent(db, "admin", "ignore.added", { projectId: p.id, id: r.id, package: r.package ?? null, until: r.until, via }, { actor, ts: core.now() });
    const out = applyUpdate(p, { guidelines: g }, actor, true);
    if (via === "mcp") recordAgentAccepts(out, [{ id: r.id, until: r.until }], actor);
    return out;
  }

  const engine: EngineModule = {
    overview(): Overview {
      const fl0 = feedList();
      const projects = sql.projectsAll.all().map((r) => statusOf(projectFrom(r), fl0));
      const open = emptyPriorityCounts();
      let overdue = 0;
      for (const s of projects) {
        for (const k of Object.keys(open) as Priority[]) open[k] += s.open[k];
        overdue += s.overdue;
      }
      let light: Overview["light"] = "unknown";
      if (projects.some((s) => s.light === "alert")) light = "alert";
      else if (projects.some((s) => s.light === "warn")) light = "warn";
      else if (projects.some((s) => s.light === "ok")) light = "ok";
      let fl: ReturnType<FeedsModule["list"]> = [];
      try {
        fl = feeds.list();
      } catch {
        fl = [];
      }
      const enabled = fl.filter((f) => f.enabled);
      const successes = enabled.map((f) => f.lastSuccessAt).filter((x): x is number => x !== null);
      const sc = getSetting<SelfCheckReport | null>(db, "selfcheck.last", null);
      return {
        version: VERSION,
        light,
        open,
        overdue,
        projects: projects.map((s) => ({
          id: s.project.id,
          name: s.project.name,
          path: s.project.path,
          kind: s.project.kind,
          lastScanAt: s.project.lastScanAt,
          light: s.light,
          open: s.open,
          overdue: s.overdue,
          components: s.components,
          blocked: s.blocked,
          blockReasons: s.blockReasons ?? [],
          lastScanStatus: s.lastScanStatus ?? null,
        })),
        feeds: {
          total: enabled.length,
          ok: enabled.filter((f) => f.status === "ok").length,
          error: enabled.filter((f) => f.status === "error").length,
          stale: enabled.filter((f) => f.status === "stale").length,
          oldestSuccessAt: successes.length ? Math.min(...successes) : null,
          advisories: db.query<{ n: number }, []>("SELECT count(*) AS n FROM advisory").get()!.n,
          kev: db.query<{ n: number }, []>("SELECT count(*) AS n FROM kev").get()!.n,
        },
        selfcheck: {
          status: sc?.status ?? "never",
          at: sc?.at ?? null,
          failed: Array.isArray(sc?.items) ? sc!.items.filter((i) => i.status === "fail").length : 0,
        },
        unreadNotifications: sql.unread.get()!.n,
      };
    },

    listProjects() {
      const fl = feedList();
      return sql.projectsAll.all().map((r) => statusOf(projectFrom(r), fl));
    },

    getProject(idOrPath: string) {
      if (typeof idOrPath !== "string" || !idOrPath.trim()) throw notFound("project.not_found");
      const p = /^prj_/.test(idOrPath) ? rowToProject(idOrPath) : findByPath(idOrPath);
      if (!p) throw notFound("project.not_found");
      const st = statusOf(p);
      // U-06: one project at a time (lists stay cheap); the panel may show it, agents get BLOCKED (project.stale)
      if (p.kind === "repo") st.stale = isStale(p);
      return st;
    },

    isStale(id: string) {
      return isStale(requireProject(id));
    },

    registerProject(input: ProjectInput, actor: string) {
      // an existing project's stored ignores let unchanged rules keep author and date on re-registration
      const rawPath = input && typeof input === "object" && typeof input.path === "string" ? input.path : null;
      const known = rawPath && (input.kind ?? "repo") === "repo" ? findByPath(rawPath) : null;
      const v = validateProjectInput(input, vctx(actor, known?.guidelines.ignores));
      const kind = v.kind ?? "repo";
      if (kind === "repo") {
        if (!v.path) throw new CzujkaError("project.path_required", 400, { field: "path" });
        const real = resolveDir(v.path);
        const existing = sql.projectByPath.get(real);
        if (existing) return applyUpdate(projectFrom(existing), { ...v, path: undefined, kind: undefined }, actor);
        return insertProject(v, "repo", real, actor);
      }
      if (v.path) throw new CzujkaError("project.path_not_allowed", 400, { field: "path" });
      if (kind === "system") {
        const r = sql.projectSystem.get();
        if (r) return applyUpdate(projectFrom(r), { ...v, kind: undefined }, actor);
      }
      return insertProject(v, kind, null, actor);
    },

    updateProject(id: string, patch: ProjectInput, actor: string) {
      const p = requireProject(id);
      return applyUpdate(p, validateProjectInput(patch, vctx(actor, p.guidelines.ignores)), actor);
    },

    deleteProject(id: string, actor: string) {
      const p = requireProject(id);
      tx(db, () => {
        db.run("DELETE FROM notification WHERE project_id = ?", [p.id]);
        db.run("DELETE FROM project WHERE id = ?", [p.id]);
      });
      watchFiles.delete(p.id);
      watchDirs.delete(p.id);
      watchChecked.delete(p.id);
      scanWall.delete(p.id);
      logEvent(db, "admin", "project.deleted", { projectId: p.id, kind: p.kind }, { actor });
      changed(p.id, "deleted");
      bus.emit("findings.changed", { projectId: p.id });
    },

    setGuidelines(id: string, guidelines: Guidelines, actor: string) {
      const p = requireProject(id);
      const g = validateGuidelines(guidelines, vctx(actor, p.guidelines.ignores));
      const out = applyUpdate(p, { guidelines: g }, actor);
      return out;
    },

    addIgnore(id: string, rule, actor: string) {
      return acceptRisk(id, rule, { actor, via: viaOf(actor) });
    },

    acceptRisk(id: string, rule, opts) {
      return acceptRisk(id, rule, opts);
    },

    scanProject(id: string, actor: string, opts?: { confirmVanished?: boolean }) {
      let p: Project;
      try {
        p = requireProject(id);
      } catch (e) {
        return Promise.reject(e);
      }
      if (p.kind === "system") return engine.scanSystem(actor);
      if (p.kind !== "repo") return Promise.reject(new CzujkaError("project.not_scannable", 400, { kind: p.kind }));
      if (opts?.confirmVanished === true) {
        // U-23: only a person accepts that a file with open findings is gone
        if (isAgentActor(actor)) return Promise.reject(new CzujkaError("scan.confirm_human_only", 403));
        // a confirming scan never joins a waiting plain scan (that one would not confirm)
        return single(`${p.id}\u0000confirm`, () => scanRepo(p, actor, { confirmVanished: true }));
      }
      return single(p.id, () => scanRepo(p, actor));
    },

    scanSystem(actor: string) {
      return single("system", async () => {
        const p = systemProject(actor);
        return runScan(p, actor, async () => {
          const inv = await scanner.inventory();
          const comps = inventoryComponents(inv);
          return { components: comps, configHits: [], warnings: inv.warnings ?? [], files: [], ecosystems: [] };
        });
      });
    },

    listComponents(projectId, opts = {}) {
      requireProject(projectId);
      const limit = clampLimit(opts.limit);
      const offset = clampOffset(opts.offset);
      const where = ["c.project_id = ?"];
      const params: Array<string | number> = [projectId];
      if (opts.q && String(opts.q).trim()) {
        where.push("(c.name LIKE ? ESCAPE '\\' OR c.version LIKE ? ESCAPE '\\')");
        const l = likeContains(String(opts.q).trim().slice(0, 200));
        params.push(l, l);
      }
      if (opts.ecosystem) {
        const info = resolveEcosystem(String(opts.ecosystem));
        where.push("(c.ecosystem = ? OR c.ecosystem LIKE ? ESCAPE '\\')");
        const e = info?.id ?? String(opts.ecosystem);
        params.push(e, e.replace(/[\\%_]/g, (x) => "\\" + x) + ":%");
      }
      const w = where.join(" AND ");
      const total = db.query<{ n: number }, Array<string | number>>(`SELECT count(*) AS n FROM component c WHERE ${w}`).get(...params)!.n;
      const rows = db
        .query<CompRow & { findings: number }, Array<string | number>>(
          `SELECT c.*, (SELECT count(*) FROM finding f WHERE f.project_id = c.project_id AND f.status IN ('open','acknowledged')
             AND json_extract(f.component, '$.ecosystem') = c.ecosystem AND json_extract(f.component, '$.name') = c.name
             AND ifnull(json_extract(f.component, '$.version'), '') = ifnull(c.version, '')) AS findings
           FROM component c WHERE ${w} ORDER BY c.ecosystem, c.name, c.version, c.source_file LIMIT ? OFFSET ?`,
        )
        .all(...params, limit, offset);
      return { items: rows.map((r) => ({ ...componentFrom(r), findings: r.findings })), total, limit, offset };
    },

    sbom(projectId: string) {
      const p = requireProject(projectId);
      return cycloneDx(p, loadComponents(p.id), core.now());
    },

    listFindings(fq: FindingQuery) {
      return listFindingsImpl(fq);
    },

    getFinding(id: number) {
      const r = typeof id === "number" && Number.isInteger(id) ? sql.findingById.get(id) : null;
      if (!r) throw notFound("finding.not_found", { id });
      const f = enrich(findingFrom(r), new Matcher(q, scanner));
      let advisory: AdvisoryDetail | null = null;
      let rule: ConfigRuleInfo | null = null;
      let eol: EolRow | null = null;
      if (f.kind === "vulnerability" || f.kind === "malicious") advisory = pub.getAdvisory(f.refId);
      else if (f.kind === "config") {
        try {
          rule = scanner.rules().find((x) => x.id === f.refId) ?? null;
        } catch {
          rule = null;
        }
      } else if (f.kind === "eol") {
        const m = /^eol:([^:]+):(.+)$/.exec(f.refId);
        const row = m ? sql.eolRow.get(m[1]!, m[2]!) : null;
        eol = row ? eolRowFrom(row) : null;
      }
      return { ...f, advisory, rule, eol };
    },

    setFindingStatus(id: number, status: FindingStatus, opts: { reason?: string; until?: string }, actor: string) {
      const r = typeof id === "number" && Number.isInteger(id) ? sql.findingById.get(id) : null;
      if (!r) throw notFound("finding.not_found", { id });
      const f = findingFrom(r);
      if (status === "fixed") throw new CzujkaError("finding.fixed_by_scan_only", 400, { field: "status" });
      if (!FINDING_STATUSES.includes(status)) throw new CzujkaError("validation.enum", 400, { field: "status" });
      if (f.status === "fixed") throw new CzujkaError("finding.already_fixed", 409, { id });
      const o = opts ?? {};
      let reason: string | null = null;
      let until: string | null = null;
      const ev = { ...f.evidence };
      delete ev.ignoredBy;
      const agent = isAgentActor(actor);
      if (status === "ignored") {
        reason = validateReason(o.reason, "reason");
        until = validateUntil(o.until, "until", today());
        ev.ignoredBy = "user";
        if (agent) {
          // N-04: one specific finding, never malicious, never P1, within the quota, with a real reason
          if (f.kind === "malicious") throw needsHuman("malicious", f.refId);
          if (f.priority === "P1") throw needsHuman("P1", f.refId);
          checkAgentReason(reason);
          checkAgentQuota(f.projectId, 1);
          ev.ignoredBy = "agent";
        }
      } else if (status === "acknowledged") {
        if (o.reason !== undefined && o.reason !== null && String(o.reason).trim()) reason = validateReason(o.reason, "reason");
        if (o.until !== undefined && o.until !== null && o.until !== "") until = validateUntil(o.until, "until", today());
      }
      sql.setStatus.run(status, reason, until, JSON.stringify(ev), f.id);
      logEvent(db, "admin", "finding.status_changed", { findingId: f.id, projectId: f.projectId, from: f.status, to: status, until }, { actor });
      if (agent && status === "ignored") {
        const p = rowToProject(f.projectId);
        if (p) recordAgentAccepts(p, [{ id: f.refId, until, findingId: f.id }], actor);
      }
      bus.emit("findings.changed", { projectId: f.projectId });
      return enrich(findingFrom(sql.findingById.get(f.id)!), new Matcher(q, scanner));
    },

    rematch(projectId?: string, touchedAdvisories?: string[]) {
      expireStatuses();
      const projects = projectId ? [requireProject(projectId)] : sql.projectsAll.all().map(projectFrom);
      const narrow = narrowOf(touchedAdvisories);
      const r = rematchProjects(projects, narrow);
      logEvent(db, "scan", "rematch.finished", { ...r, narrowed: narrow !== null }, { actor: "daemon" });
      return r;
    },

    checkPackages(queries) {
      return pub.checkPackages(queries);
    },

    checkTechnology(name, version) {
      return pub.checkTechnology(name, version);
    },

    searchAdvisories(s) {
      return pub.searchAdvisories(s);
    },

    getAdvisory(idOrAlias) {
      return pub.getAdvisory(idOrAlias);
    },

    packageHistory(ecosystem, name) {
      return pub.packageHistory(ecosystem, name);
    },

    stats() {
      return pub.stats(statsJob);
    },

    listNotifications(opts = {}) {
      const limit = clampLimit(opts.limit);
      const w = opts.unread ? "WHERE read_at IS NULL" : "";
      return db
        .query<Parameters<typeof notificationFrom>[0], [number]>(`SELECT id, ts, level, code, project_id, finding_id, params, read_at FROM notification ${w} ORDER BY id DESC LIMIT ?`)
        .all(limit)
        .map(notificationFrom);
    },

    markNotificationsRead(ids?: number[]) {
      const now = core.now();
      if (Array.isArray(ids)) {
        const clean = ids.filter((i) => Number.isInteger(i)).slice(0, 10_000);
        if (!clean.length) return;
        db.run("UPDATE notification SET read_at = ? WHERE read_at IS NULL AND id IN (SELECT value FROM json_each(?))", [now, JSON.stringify(clean)]);
      } else {
        db.run("UPDATE notification SET read_at = ? WHERE read_at IS NULL", [now]);
      }
    },

    listEvents(opts) {
      const o = opts ?? {};
      const limit = clampLimit(o.limit, 100, 500);
      const where: string[] = [];
      const params: Array<string | number> = [];
      if (o.kind) {
        if (!EVENT_KINDS.includes(o.kind)) throw new CzujkaError("validation.enum", 400, { field: "kind" });
        where.push("kind = ?");
        params.push(o.kind);
      }
      if (typeof o.beforeId === "number" && Number.isFinite(o.beforeId)) {
        where.push("id < ?");
        params.push(Math.floor(o.beforeId));
      }
      const w = where.length ? `WHERE ${where.join(" AND ")}` : "";
      return db
        .query<{ id: number; ts: number; kind: string; level: string; actor: string; code: string; data: string }, Array<string | number>>(
          `SELECT * FROM event ${w} ORDER BY id DESC LIMIT ?`,
        )
        .all(...params, limit)
        .map(
          (r): EventRow => ({
            id: r.id,
            ts: r.ts,
            kind: r.kind as EventKind,
            level: r.level as EventRow["level"],
            actor: r.actor,
            code: r.code,
            data: parseJson<Record<string, unknown>>(r.data, {}),
          }),
        );
    },

    start() {
      if (timers.length || unsubs.length) return;
      stopped = false;
      unsubs.push(
        bus.on("feed.finished", (r) => {
          if (r.outcome === "error") {
            // U-24, S-17: a source that lost many records or whose cached archive was changed is an alarm, not a
            // failed download: previous data stays, a person decides.
            const ec = r.errorCode ?? "";
            const code = ec === "feed.mass_drop" || ec === "feed.mass_drop_30d" || ec === "feed.mass_withdrawn" ? "feed.mass_drop" : ec === "feed.cache_tampered" || ec === "feed.cache_insecure" ? "feed.cache_tampered" : "feed.failed";
            notifier.raise(code, code === "feed.failed" ? "warn" : "alert", {
              params: { feedId: r.feedId, errorCode: r.errorCode ?? "unknown" },
              dedupe: `feed.failed:${r.feedId}:${r.errorCode ?? ""}:${today()}`,
            });
            return;
          }
          if (r.outcome !== "updated") return;
          if (r.feedId === "epss") search.refreshEpss();
          statsJob.invalidate();
          let auto = true;
          try {
            auto = !!core.setting("scan.autoRescan");
          } catch {
            auto = true;
          }
          if (!auto) return;
          const full = /^eol/i.test(r.feedId) || !Array.isArray(r.touchedAdvisories) || r.touchedAdvisories.length === 0;
          scheduleRematch(full, full ? [] : r.touchedAdvisories);
        }),
      );
      unsubs.push(
        bus.on("selfcheck.finished", (rep) => {
          if (rep.status !== "fail") return;
          const failed = (rep.items ?? []).filter((i) => i.status === "fail");
          notifier.raise("selfcheck.failed", "alert", {
            params: { failed: failed.length, first: failed[0]?.id ?? "" },
            dedupe: `selfcheck.failed:${today()}`,
          });
        }),
      );
      search.startBackground();
      const w = setInterval(watchTick, 60_000);
      const h = setInterval(hourly, 3_600_000);
      w.unref?.();
      h.unref?.();
      timers.push(w, h);
      const first = setTimeout(hourly, 5_000);
      first.unref?.();
      timers.push(first as unknown as ReturnType<typeof setInterval>);
    },

    stop() {
      for (const t of timers) clearInterval(t);
      timers = [];
      for (const u of unsubs) u();
      unsubs = [];
      if (pendingTimer) clearTimeout(pendingTimer);
      pendingTimer = null;
      pending = null;
      stopped = true; // a background rematch stops at its next slice
      search.stopBackground();
      statsJob.stop();
    },
  };

  // test and wiring hooks (not part of the contract)
  Object.defineProperty(engine, "_internal", {
    enumerable: false,
    value: { hourly, watchTick, expireStatuses, flushRematch, search },
  });
  /** Runs a debounced rematch now (tests, shutdown). */
  function flushRematch() {
    if (pendingTimer) clearTimeout(pendingTimer);
    pendingTimer = null;
    const job = pending;
    pending = null;
    if (job) engine.rematch(undefined, job.full ? undefined : [...job.ids]);
  }

  return engine;
}
