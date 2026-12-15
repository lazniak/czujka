// Row mapping and the finding reconciler (lifecycle of §5.5): new -> open, unseen -> fixed (scan only),
// accepted risks from guidelines applied on every match, priority recomputed on every match.

import type { Db } from "../core/db.ts";
import { parseJson } from "../core/db.ts";
import { normalizeName, resolveEcosystem } from "../core/ecosystems.ts";
import type { Confidence, Finding, FindingFixReason, FindingKind, FindingStatus, Guidelines, IgnoreRule, Priority, Project, Severity } from "../core/types.ts";
import { computePriority, dueAt } from "./priority.ts";
import { PRIORITY_RANK, localDate } from "./util.ts";

// ---------------------------------------------------------------- rows

export interface ProjectRaw {
  id: string;
  name: string;
  path: string | null;
  kind: string;
  exposure: string;
  criticality: string;
  guidelines: string;
  created_at: number;
  updated_at: number;
  created_by: string;
  last_scan_at: number | null;
  last_scan_status: string | null;
}

export function projectFrom(r: ProjectRaw): Project {
  return {
    id: r.id,
    name: r.name,
    path: r.path,
    kind: r.kind as Project["kind"],
    exposure: r.exposure as Project["exposure"],
    criticality: r.criticality as Project["criticality"],
    guidelines: parseJson<Guidelines>(r.guidelines, {}),
    createdAt: r.created_at,
    updatedAt: r.updated_at,
    createdBy: r.created_by,
    lastScanAt: r.last_scan_at,
    lastScanStatus: r.last_scan_status as Project["lastScanStatus"],
  };
}

export interface FindingRaw {
  id: number;
  project_id: string;
  kind: string;
  key: string;
  ref_id: string;
  component: string | null;
  severity: string;
  priority: string;
  due_at: number | null;
  status: string;
  confidence: string;
  fixed_version: string | null;
  reasons: string;
  evidence: string;
  first_seen: number;
  last_seen: number;
  resolved_at: number | null;
  status_reason: string | null;
  status_until: string | null;
  /** Schema 5; absent in rows read through older queries. */
  fix_reason?: string | null;
  withdrawn_at?: number | null;
}

export function findingFrom(r: FindingRaw): Finding {
  return {
    id: r.id,
    projectId: r.project_id,
    kind: r.kind as FindingKind,
    key: r.key,
    refId: r.ref_id,
    component: parseJson<Finding["component"]>(r.component, null),
    severity: r.severity as Severity,
    priority: r.priority as Priority,
    dueAt: r.due_at,
    status: r.status as FindingStatus,
    confidence: r.confidence as Confidence,
    fixedVersion: r.fixed_version,
    reasons: parseJson<string[]>(r.reasons, []),
    evidence: parseJson<Record<string, unknown>>(r.evidence, {}),
    firstSeen: r.first_seen,
    lastSeen: r.last_seen,
    resolvedAt: r.resolved_at,
    statusReason: r.status_reason,
    statusUntil: r.status_until,
    fixReason: r.status === "fixed" ? ((r.fix_reason ?? null) as FixReason | null) : null,
    withdrawnAt: r.status === "fixed" ? (r.withdrawn_at ?? null) : null,
  };
}

/** Unresolved = still a risk: open or acknowledged. Ignored and fixed are not. */
export const UNRESOLVED: readonly FindingStatus[] = ["open", "acknowledged"];

// ---------------------------------------------------------------- candidates

export interface Candidate {
  kind: FindingKind;
  key: string;
  refId: string;
  component: Finding["component"];
  severity: Severity;
  confidence: Confidence;
  fixedVersion: string | null;
  evidence: Record<string, unknown>;
  /** Ids an accepted-risk rule may name (advisory ids, aliases, rule id, eol ref). */
  ids: string[];
  kev: boolean;
  epss: number | null;
  eolStatus?: "eol" | "eol_soon" | null;
}

/** Identity of the component a finding is bound to; null for config findings. */
export function scopeKeyOf(c: Finding["component"]): string | null {
  return c ? `${c.ecosystem}\u0000${c.name}\u0000${c.version ?? ""}` : null;
}

export function activeIgnores(g: Guidelines, today: string): IgnoreRule[] {
  return (g.ignores ?? []).filter((r) => r.until >= today);
}

/** First accepted-risk rule that covers the candidate. */
export function ruleFor(rules: IgnoreRule[], cand: { ids: string[]; refId: string; component: Finding["component"] }): IgnoreRule | null {
  if (rules.length === 0) return null;
  const ids = new Set([cand.refId, ...cand.ids].map((i) => i.toLowerCase()));
  for (const r of rules) {
    if (!ids.has(r.id.toLowerCase())) continue;
    if (r.package) {
      const c = cand.component;
      if (!c) continue;
      const i = r.package.indexOf("/");
      const eco = resolveEcosystem(r.package.slice(0, i))?.id ?? r.package.slice(0, i);
      if (eco !== c.ecosystem || normalizeName(eco, r.package.slice(i + 1)) !== normalizeName(c.ecosystem, c.name)) continue;
    }
    return r;
  }
  return null;
}

export interface ReconcileScope {
  /** Kinds this pass is authoritative for (rematch never touches config findings). */
  kinds: ReadonlySet<FindingKind>;
  /** When set, only findings of these components may be fixed. */
  scopeKeys?: ReadonlySet<string>;
  /** Incomplete scan: nothing is marked fixed (what was not read is not gone). */
  noFix?: boolean;
  /**
   * U-23: what the scan saw, to give every closed finding its reason: files read or holding components (relative,
   * as in Component.sourceFile) and "ecosystem\0name\0sourceFile" of every stored component. Absent (a rematch after
   * a feed update): every closure has the reason "advisory.changed". versions (V-06): scopeKeyOf of every stored
   * component; a vulnerability or malicious finding whose package is still there in the same version was closed by a
   * change of the record (empty range, another package name), never by the project: "advisory.changed".
   */
  present?: { files: ReadonlySet<string>; pkgs: ReadonlySet<string>; fold?: (s: string) => string; versions?: ReadonlySet<string> };
  /**
   * "Withdrawn by source": when every advisory of a vulnerability or malicious-package finding was withdrawn by its
   * source or vanished from it, the time of that (ms); null otherwise. Such a finding is closed with the reason
   * "advisory.withdrawn" instead of the reason from what the scan saw.
   */
  withdrawnOf?: (f: Finding) => number | null;
}

/** Why a finding was closed as fixed (U-23). */
export type FixReason = FindingFixReason;

export interface ReconcileResult {
  inserted: Finding[];
  escalated: Array<{ finding: Finding; from: Priority }>;
  fixed: number;
  /** U-23: every finding closed as fixed in this pass, with its reason. */
  fixedList: Array<{ id: number; refId: string; reason: FixReason; kind: FindingKind; component: Finding["component"] }>;
  changed: boolean;
}

/** U-23: the reason a finding is closed, from what the scan saw. */
export function fixReasonOf(f: Pick<Finding, "kind" | "component" | "evidence">, present: ReconcileScope["present"]): FixReason {
  if (!present) return "advisory.changed";
  const fold = present.fold ?? ((s: string) => s);
  const c = f.component;
  if (!c) {
    const file = typeof f.evidence.file === "string" ? f.evidence.file : null;
    return file && !present.files.has(fold(file)) ? "source.vanished" : "config.resolved";
  }
  if ((f.kind === "vulnerability" || f.kind === "malicious") && present.versions?.has(scopeKeyOf(c)!)) return "advisory.changed";
  if (present.pkgs.has(fold(`${c.ecosystem}\u0000${c.name}\u0000${c.sourceFile}`))) return "version.changed";
  return present.files.has(fold(c.sourceFile)) ? "package.removed" : "source.vanished";
}

const sameJson = (a: unknown, b: unknown) => JSON.stringify(a) === JSON.stringify(b);

export class FindingStore {
  private selectProject;
  private insert;
  private update;
  private markFixed;

  constructor(private db: Db) {
    this.selectProject = db.query<FindingRaw, [string]>("SELECT * FROM finding WHERE project_id = ?");
    this.insert = db.query<
      { id: number },
      [string, string, string, string, string | null, string, string, number | null, string, string, string | null, string, string, number, number, string | null, string | null]
    >(
      `INSERT INTO finding (project_id, kind, key, ref_id, component, severity, priority, due_at, status, confidence, fixed_version, reasons, evidence, first_seen, last_seen, status_reason, status_until)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) RETURNING id`,
    );
    this.update = db.query<
      unknown,
      [string, string, string | null, string, string, number | null, string, string, string | null, string, string, number, number, number | null, string | null, string | null, number]
    >(
      `UPDATE finding SET kind = ?, ref_id = ?, component = ?, severity = ?, priority = ?, due_at = ?, status = ?, confidence = ?, fixed_version = ?,
       reasons = ?, evidence = ?, first_seen = ?, last_seen = ?, resolved_at = ?, status_reason = ?, status_until = ?, fix_reason = NULL, withdrawn_at = NULL WHERE id = ?`,
    );
    this.markFixed = db.query<unknown, [number, string, number | null, number]>("UPDATE finding SET status = 'fixed', resolved_at = ?, fix_reason = ?, withdrawn_at = ? WHERE id = ?");
  }

  /**
   * Writes one match pass for a project. Must run inside a transaction (caller).
   * Existing findings in scope that the pass did not produce become "fixed" (only scans and rematches call this).
   */
  reconcile(project: Project, candidates: Candidate[], scope: ReconcileScope, now: number): ReconcileResult {
    const today = localDate(now);
    const rules = activeIgnores(project.guidelines, today);
    const relaxDev = project.guidelines.relaxDevDependencies !== false;
    const existing = this.selectProject.all(project.id).map(findingFrom);
    const byKey = new Map(existing.map((f) => [f.key, f]));
    const byScope = new Map<string, Finding[]>();
    for (const f of existing) {
      if (f.kind !== "vulnerability" && f.kind !== "malicious") continue;
      const s = scopeKeyOf(f.component);
      if (!s) continue;
      let l = byScope.get(s);
      if (!l) byScope.set(s, (l = []));
      l.push(f);
    }
    const seen = new Set<number>();
    const claimed = new Set<string>();
    const res: ReconcileResult = { inserted: [], escalated: [], fixed: 0, fixedList: [], changed: false };

    // one candidate per key (duplicate component rows from several files were merged by the caller)
    const uniq = new Map<string, Candidate>();
    for (const c of candidates) if (!uniq.has(c.key)) uniq.set(c.key, c);
    for (const c of uniq.values()) claimed.add(c.key);

    for (const cand of uniq.values()) {
      let prev = byKey.get(cand.key);
      if (!prev && (cand.kind === "vulnerability" || cand.kind === "malicious")) {
        // the group id may change when a feed adds an alias: reuse the finding that shares an id
        const s = scopeKeyOf(cand.component);
        const ids = new Set(cand.ids.map((i) => i.toUpperCase()));
        prev = (s ? byScope.get(s) : undefined)?.find(
          (f) => !claimed.has(f.key) && !seen.has(f.id) && ((f.evidence.ids as string[] | undefined) ?? [f.refId]).some((i) => ids.has(String(i).toUpperCase())),
        );
        if (prev) claimed.add(prev.key);
      }

      const pr = computePriority({
        kind: cand.kind,
        severity: cand.severity,
        kev: cand.kev,
        epss: cand.epss,
        exposure: project.exposure,
        criticality: project.criticality,
        dev: cand.component?.dev ?? false,
        relaxDev,
        confidence: cand.confidence,
        eolStatus: cand.eolStatus ?? null,
      });
      // N-04: a risk an agent recorded never covers a malicious package or a P1, also one that became P1 later
      // (an advisory entering KEV): only a person accepts those
      const needsHuman = cand.kind === "malicious" || pr.priority === "P1";
      let rule = ruleFor(rules, cand);
      if (rule && needsHuman && /^mcp(?::|$)/i.test(rule.createdBy ?? "")) rule = ruleFor(rules.filter((r) => !/^mcp(?::|$)/i.test(r.createdBy ?? "")), cand);
      const evidence: Record<string, unknown> = { ...cand.evidence };

      if (!prev) {
        const status: FindingStatus = rule ? "ignored" : "open";
        if (rule) evidence.ignoredBy = "guidelines";
        const row = this.insert.get(
          project.id,
          cand.kind,
          cand.key,
          cand.refId,
          cand.component ? JSON.stringify(cand.component) : null,
          cand.severity,
          pr.priority,
          dueAt(pr.priority, now),
          status,
          cand.confidence,
          cand.fixedVersion,
          JSON.stringify(pr.reasons),
          JSON.stringify(evidence),
          now,
          now,
          rule ? rule.reason : null,
          rule ? rule.until : null,
        )!;
        const f: Finding = {
          id: row.id,
          projectId: project.id,
          kind: cand.kind,
          key: cand.key,
          refId: cand.refId,
          component: cand.component,
          severity: cand.severity,
          priority: pr.priority,
          dueAt: dueAt(pr.priority, now),
          status,
          confidence: cand.confidence,
          fixedVersion: cand.fixedVersion,
          reasons: pr.reasons,
          evidence,
          firstSeen: now,
          lastSeen: now,
          resolvedAt: null,
          statusReason: rule ? rule.reason : null,
          statusUntil: rule ? rule.until : null,
        };
        seen.add(f.id);
        res.inserted.push(f);
        res.changed = true;
        continue;
      }

      seen.add(prev.id);
      let status = prev.status;
      let statusReason = prev.statusReason;
      let statusUntil = prev.statusUntil;
      let firstSeen = prev.firstSeen;
      let resolvedAt = prev.resolvedAt;
      const reopened = prev.status === "fixed";
      if (prev.evidence.ignoredBy && status === "ignored") evidence.ignoredBy = prev.evidence.ignoredBy;

      if (reopened) {
        // regression: counts as a new finding with a fresh deadline
        status = "open";
        statusReason = null;
        statusUntil = null;
        firstSeen = now;
        resolvedAt = null;
      }
      if (status === "ignored" && evidence.ignoredBy === "agent" && needsHuman) {
        // N-04: a finding an agent marked ignored that is (now) malicious or P1 is open again
        status = "open";
        statusReason = null;
        statusUntil = null;
        delete evidence.ignoredBy;
      }
      if (rule && (status === "open" || status === "acknowledged")) {
        status = "ignored";
        statusReason = rule.reason;
        statusUntil = rule.until;
        evidence.ignoredBy = "guidelines";
      } else if (rule && status === "ignored" && evidence.ignoredBy === "guidelines") {
        statusReason = rule.reason;
        statusUntil = rule.until;
      } else if (!rule && status === "ignored" && evidence.ignoredBy === "guidelines") {
        // the rule was removed from the guidelines
        status = "open";
        statusReason = null;
        statusUntil = null;
        delete evidence.ignoredBy;
      }
      // Escalation (e.g. the advisory entered KEV): the new, shorter deadline runs from today, not from the day
      // the finding was first seen. Otherwise an old finding would be overdue the moment it is escalated.
      const escalated = !reopened && pr.priority < prev.priority;
      const fromFirst = dueAt(pr.priority, firstSeen);
      const fromNow = dueAt(pr.priority, now);
      const due = escalated && fromNow !== null ? Math.min(fromNow, prev.dueAt ?? fromNow) : !reopened && pr.priority === prev.priority ? prev.dueAt ?? fromFirst : fromFirst;
      this.update.run(
        cand.kind,
        cand.refId,
        cand.component ? JSON.stringify(cand.component) : null,
        cand.severity,
        pr.priority,
        due,
        status,
        cand.confidence,
        cand.fixedVersion,
        JSON.stringify(pr.reasons),
        JSON.stringify(evidence),
        firstSeen,
        now,
        resolvedAt,
        statusReason,
        statusUntil,
        prev.id,
      );
      const f: Finding = {
        ...prev,
        kind: cand.kind,
        key: prev.key,
        refId: cand.refId,
        component: cand.component,
        severity: cand.severity,
        priority: pr.priority,
        dueAt: due,
        status,
        confidence: cand.confidence,
        fixedVersion: cand.fixedVersion,
        reasons: pr.reasons,
        evidence,
        firstSeen,
        lastSeen: now,
        resolvedAt,
        statusReason,
        statusUntil,
        fixReason: null,
        withdrawnAt: null,
      };
      if (reopened) {
        res.inserted.push(f);
        res.changed = true;
      } else {
        if (PRIORITY_RANK[pr.priority] < PRIORITY_RANK[prev.priority]) res.escalated.push({ finding: f, from: prev.priority });
        if (
          prev.priority !== pr.priority ||
          prev.status !== status ||
          prev.severity !== cand.severity ||
          prev.refId !== cand.refId ||
          prev.fixedVersion !== cand.fixedVersion ||
          prev.confidence !== cand.confidence ||
          !sameJson(prev.reasons, pr.reasons)
        )
          res.changed = true;
      }
    }

    for (const f of existing) {
      if (scope.noFix) break;
      if (seen.has(f.id) || f.status === "fixed" || !scope.kinds.has(f.kind)) continue;
      if (scope.scopeKeys) {
        const s = scopeKeyOf(f.component);
        if (!s || !scope.scopeKeys.has(s)) continue;
      }
      const withdrawnAt = (f.kind === "vulnerability" || f.kind === "malicious") && scope.withdrawnOf ? scope.withdrawnOf(f) : null;
      const reason: FixReason = withdrawnAt !== null ? "advisory.withdrawn" : fixReasonOf(f, scope.present);
      this.markFixed.run(now, reason, withdrawnAt, f.id);
      res.fixed++;
      res.fixedList.push({ id: f.id, refId: f.refId, reason, kind: f.kind, component: f.component });
      res.changed = true;
    }
    return res;
  }
}
