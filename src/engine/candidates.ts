// Turns stored components and config hits into finding candidates: OSV, end of life, KEV heuristics, config rules.

import type { Db } from "../core/db.ts";
import { baseEcosystem, normalizeName, resolveEcosystem } from "../core/ecosystems.ts";
import type { Component, ComponentKind, ConfigHit, Finding, InventoryResult } from "../core/types.ts";
import { EolIndex, Matcher, eolStatusOf } from "./match.ts";
import type { Candidate } from "./store.ts";
import { DAY_MS, localDate } from "./util.ts";

export interface CompRow {
  id: number;
  project_id: string;
  ecosystem: string;
  name: string;
  version: string | null;
  spec: string | null;
  kind: string;
  source_file: string;
  direct: number;
  dev: number;
  purl: string | null;
  first_seen: number;
  last_seen: number;
}

export function componentFrom(r: CompRow): Component & { id: number } {
  return {
    id: r.id,
    ecosystem: r.ecosystem,
    name: r.name,
    version: r.version,
    spec: r.spec,
    kind: r.kind as ComponentKind,
    sourceFile: r.source_file,
    direct: !!r.direct,
    dev: !!r.dev,
    purl: r.purl,
  };
}

/** Canonical ecosystem spelling, keeping a release suffix ("debian:12" -> "Debian:12"). Unknown ones stay as given. */
export function canonicalEcosystem(eco: string): string {
  const info = resolveEcosystem(eco);
  if (!info) return eco.trim();
  const i = eco.indexOf(":");
  return i < 0 ? info.id : info.id + eco.slice(i).trim();
}

/** Runs a step generator to its end in one go (the synchronous form of the *Steps functions). */
export function drain<T>(gen: Generator<void, T>): T {
  for (;;) {
    const r = gen.next();
    if (r.done) return r.value;
  }
}

/** How many items a *Steps generator handles between two yields. */
export const STEP_ITEMS = 500;

/** Normalises scanner output and merges duplicates (same package, version and file). */
export function normalizeComponents(list: Component[]): Component[] {
  return drain(normalizeComponentsSteps(list));
}

/** normalizeComponents in small units (a yield every STEP_ITEMS items), so a huge lockfile never holds the event loop (V-03). */
export function* normalizeComponentsSteps(list: Component[]): Generator<void, Component[]> {
  const out = new Map<string, Component>();
  let n = 0;
  for (const c of list) {
    if (++n % STEP_ITEMS === 0) yield;
    if (!c || typeof c.name !== "string" || !c.name.trim() || typeof c.ecosystem !== "string") continue;
    const ecosystem = canonicalEcosystem(c.ecosystem);
    const name = normalizeName(ecosystem, c.name).slice(0, 500);
    const version = typeof c.version === "string" && c.version.trim() ? c.version.trim().slice(0, 200) : null;
    const sourceFile = (c.sourceFile || "").replace(/\\/g, "/").slice(0, 1000);
    const k = `${ecosystem}\u0000${name}\u0000${version ?? ""}\u0000${sourceFile}`;
    const prev = out.get(k);
    if (prev) {
      prev.direct ||= !!c.direct;
      prev.dev &&= !!c.dev;
      continue;
    }
    out.set(k, {
      ecosystem,
      name,
      version,
      spec: version ? null : (c.spec ?? null),
      kind: c.kind ?? "package",
      sourceFile,
      direct: !!c.direct,
      dev: !!c.dev,
      purl: c.purl ?? null,
    });
  }
  return [...out.values()];
}

// ---------------------------------------------------------------- system inventory

function distroEcosystem(via: string, osName: string, osVersion: string): string | null {
  const v = via.toLowerCase();
  const os = osName.toLowerCase();
  if (v.includes("dpkg")) {
    if (os.includes("ubuntu")) {
      const m = /^(\d+\.\d+)/.exec(osVersion);
      return m ? `Ubuntu:${m[1]}` : "Ubuntu";
    }
    const m = /^(\d+)/.exec(osVersion);
    return m ? `Debian:${m[1]}` : "Debian";
  }
  if (v.includes("apk")) {
    const m = /^v?(\d+\.\d+)/.exec(osVersion);
    return m ? `Alpine:v${m[1]}` : "Alpine";
  }
  if (v.includes("rpm")) {
    const major = /^(\d+)/.exec(osVersion)?.[1];
    if (os.includes("rocky")) return major ? `Rocky Linux:${major}` : "Rocky Linux";
    if (os.includes("alma")) return major ? `AlmaLinux:${major}` : "AlmaLinux";
    if (os.includes("opensuse")) return "openSUSE";
    if (os.includes("suse")) return "SUSE";
    if (os.includes("red hat") || os.includes("rhel")) return "Red Hat";
  }
  return null;
}

function osSlug(platform: string, osName: string): string {
  if (platform === "win32") return "windows";
  if (platform === "darwin") return "macos";
  return (osName.trim().split(/\s+/)[0] ?? "linux").toLowerCase();
}

/** Inventory items as components of the "system" project. */
export function inventoryComponents(inv: InventoryResult): Component[] {
  const out: Component[] = [];
  for (const it of inv.items ?? []) {
    if (!it || typeof it.name !== "string") continue;
    let ecosystem = "system";
    if (it.kind === "os-package") ecosystem = distroEcosystem(it.via ?? "", inv.osName ?? "", inv.osVersion ?? "") ?? "system";
    const eolBound = it.kind === "runtime" || it.kind === "os" || it.kind === "image";
    out.push({
      ecosystem,
      name: (eolBound && it.product ? it.product : it.name).slice(0, 300),
      version: it.version,
      kind: it.kind,
      sourceFile: (it.via || "inventory").slice(0, 200),
      direct: true,
      dev: false,
    });
  }
  if (!out.some((c) => c.kind === "os") && inv.osName) {
    out.push({ ecosystem: "system", name: osSlug(inv.platform, inv.osName), version: inv.osVersion || null, kind: "os", sourceFile: "os", direct: true, dev: false });
  }
  return out;
}

// ---------------------------------------------------------------- KEV text heuristic for installed applications

const norm = (s: string) => ` ${s.toLowerCase().replace(/[^\p{L}\p{N}]+/gu, " ").trim()} `;

export class KevApps {
  private rows: Array<{ cve: string; vendor: string; product: string; vendorN: string; productN: string; dateAdded: string }> | null = null;

  constructor(
    private db: Db,
    private now: number,
  ) {}

  private load() {
    if (!this.rows) {
      // only recent entries: old ones are almost always patched by a current install, and would drown the list
      this.rows = this.db
        .query<{ cve_id: string; vendor: string; product: string; date_added: string }, [string]>("SELECT cve_id, vendor, product, date_added FROM kev WHERE date_added >= ?")
        .all(localDate(this.now - 365 * DAY_MS))
        .map((r) => ({ cve: r.cve_id, vendor: r.vendor, product: r.product, vendorN: norm(r.vendor), productN: norm(r.product), dateAdded: r.date_added }));
    }
    return this.rows;
  }

  /** Groups of KEV entries whose vendor and product words both appear in the application name. */
  match(appName: string): Array<{ vendor: string; product: string; cves: string[] }> {
    const app = norm(appName);
    const groups = new Map<string, { vendor: string; product: string; cves: Array<{ cve: string; d: string }> }>();
    for (const r of this.load()) {
      if (r.productN.trim().length < 3 || !app.includes(r.productN)) continue;
      if (r.vendorN !== r.productN && !app.includes(r.vendorN)) continue;
      const k = `${r.vendor}\u0000${r.product}`;
      let g = groups.get(k);
      if (!g) groups.set(k, (g = { vendor: r.vendor, product: r.product, cves: [] }));
      g.cves.push({ cve: r.cve, d: r.dateAdded });
    }
    return [...groups.values()].map((g) => ({
      vendor: g.vendor,
      product: g.product,
      cves: g.cves.sort((a, b) => b.d.localeCompare(a.d) || a.cve.localeCompare(b.cve)).map((x) => x.cve),
    }));
  }
}

// ---------------------------------------------------------------- candidates

export interface CandidateTools {
  matcher: Matcher;
  eol: EolIndex;
  kevApps: KevApps;
  now: number;
  epssOf(cve: string): number | null;
}

const EOL_KINDS = new Set<string>(["runtime", "os", "image"]);

/** Image references like "docker.io/library/node" -> "node". */
function imageName(name: string): string {
  const last = name.split("/").pop() ?? name;
  return last.split("@")[0]!;
}

/**
 * Runs the OSV matching of the components (the slow part of buildCandidates) in small units (one yield each) so
 * that a later buildCandidates with the same matcher answers from its memo. Same keys as buildCandidates.
 */
export function* warmMatches(comps: Component[], t: CandidateTools): Generator<void> {
  for (const c of comps) {
    const info = resolveEcosystem(c.ecosystem);
    if (!info || c.kind === "application") continue;
    const full = c.ecosystem;
    const base = baseEcosystem(full);
    const filter = full.includes(":") ? (ef: string) => ef === base || ef === full || ef.startsWith(full + ":") : undefined;
    // a declared range (">=1.0", "^2") when no exact version is known: an advisory that covers every version,
    // or every version of that range, is then a confirmed hit (review 2, N-01)
    yield* t.matcher.matchSteps(info.id, c.name, c.version ?? c.spec ?? null, filter);
    t.matcher.match(info.id, c.name, c.version ?? c.spec ?? null, filter, full);
    yield;
  }
}

export function buildCandidates(comps: Array<Component & { id?: number }>, configHits: ConfigHit[] | null, t: CandidateTools): Candidate[] {
  return drain(buildCandidatesSteps(comps, configHits, t));
}

/** buildCandidates in small units (a yield every STEP_ITEMS components or groups), same result (V-03). */
export function* buildCandidatesSteps(comps: Array<Component & { id?: number }>, configHits: ConfigHit[] | null, t: CandidateTools): Generator<void, Candidate[]> {
  const out: Candidate[] = [];
  // one end-of-life finding per product cycle, however many files mention it (Dockerfile image, .nvmrc, engines…)
  const eolSeen = new Map<string, Candidate>();
  // merge rows of the same package version found in several files
  const groups = new Map<string, Array<Component>>();
  let n = 0;
  for (const c of comps) {
    if (++n % STEP_ITEMS === 0) yield;
    const k = `${c.ecosystem}\u0000${c.name}\u0000${c.version ?? ""}`;
    let g = groups.get(k);
    if (!g) groups.set(k, (g = []));
    g.push(c);
  }
  for (const list of groups.values()) {
    if (++n % STEP_ITEMS === 0) yield;
    list.sort((a, b) => Number(b.direct) - Number(a.direct) || Number(a.dev) - Number(b.dev) || a.sourceFile.localeCompare(b.sourceFile));
    const first = list[0]!;
    const files = [...new Set(list.map((c) => c.sourceFile))].sort().slice(0, 20);
    const snapshot: NonNullable<Finding["component"]> = {
      ecosystem: first.ecosystem,
      name: first.name,
      version: first.version,
      kind: first.kind,
      sourceFile: first.sourceFile,
      direct: list.some((c) => c.direct),
      dev: list.every((c) => c.dev),
    };
    const ident = `${first.ecosystem}:${first.name}@${first.version ?? "*"}`;

    // OSV
    const info = resolveEcosystem(first.ecosystem);
    if (info && first.kind !== "application") {
      const full = first.ecosystem;
      const base = baseEcosystem(full);
      const filter = full.includes(":") ? (ef: string) => ef === base || ef === full || ef.startsWith(full + ":") : undefined;
      for (const g of t.matcher.match(info.id, first.name, first.version ?? first.spec ?? null, filter, full)) {
        const kind = g.malicious ? "malicious" : "vulnerability";
        out.push({
          kind,
          key: `${kind === "malicious" ? "mal" : "vuln"}:${ident}:${g.groupId}`,
          refId: g.refId,
          component: snapshot,
          severity: g.severity,
          confidence: g.confidence,
          fixedVersion: g.fixedVersion,
          evidence: { advisories: g.advisoryIds, ids: g.ids, matchedRange: g.matchedRange, files },
          ids: g.ids,
          kev: g.kev,
          epss: g.epss,
        });
      }
    }

    // end of life
    if (EOL_KINDS.has(first.kind)) {
      const name = first.kind === "image" ? imageName(first.name) : first.name;
      const prod = t.eol.product(name);
      const cycle = prod ? t.eol.cycleFor(prod.product, first.version) : null;
      const status = cycle ? eolStatusOf(cycle, t.now) : null;
      if (prod && cycle && status) {
        const refId = `eol:${prod.product}:${cycle.cycle}`;
        const upgrade = t.eol.newestSupported(prod.product);
        const dup = eolSeen.get(refId);
        if (dup) {
          const merged = new Set([...((dup.evidence.files as string[] | undefined) ?? []), ...files]);
          dup.evidence.files = [...merged].sort().slice(0, 20);
        } else {
          const cand: Candidate = {
          kind: "eol",
          key: refId,
          refId,
          component: snapshot,
          severity: status === "eol" ? "high" : "low",
          confidence: "confirmed",
          fixedVersion: upgrade?.latest ?? null,
          evidence: { product: prod.product, cycle: cycle.cycle, eolFrom: cycle.eolFrom, status, upgradeCycle: upgrade?.cycle ?? null, files },
          ids: [refId, `eol:${prod.product}`],
          kev: false,
          epss: null,
          eolStatus: status,
          };
          eolSeen.set(refId, cand);
          out.push(cand);
        }
      }
    }

    // KEV by vendor/product text (installed applications): heuristic, always needs_review
    if (first.kind === "application") {
      for (const g of t.kevApps.match(first.name)) {
        let epss: number | null = null;
        for (const c of g.cves) {
          const e = t.epssOf(c);
          if (e !== null && (epss === null || e > epss)) epss = e;
        }
        out.push({
          kind: "vulnerability",
          key: `kev:${ident}:${g.vendor}/${g.product}`.slice(0, 500),
          refId: g.cves[0]!,
          component: snapshot,
          severity: "high",
          confidence: "needs_review",
          fixedVersion: null,
          evidence: { heuristic: "kev_text", vendor: g.vendor, product: g.product, cves: g.cves.length, recent: g.cves.slice(0, 5), ids: g.cves.slice(0, 50), advisories: [], files },
          ids: g.cves,
          kev: true,
          epss,
        });
      }
    }
  }

  // config rules: key by rule, file and occurrence, so a moved line does not churn the finding
  if (configHits) {
    const seen = new Map<string, number>();
    for (const h of configHits) {
      if (!h || typeof h.ruleId !== "string") continue;
      const file = (h.file ?? "").replace(/\\/g, "/");
      const base = `config:${h.ruleId}:${file}`;
      const n = seen.get(base) ?? 0;
      seen.set(base, n + 1);
      out.push({
        kind: "config",
        key: `${base}:${n}`,
        refId: h.ruleId,
        component: null,
        severity: h.severity,
        confidence: "confirmed",
        fixedVersion: null,
        evidence: { file, line: h.line, params: h.params ?? {} },
        ids: [h.ruleId],
        kev: false,
        epss: null,
      });
    }
  }
  return out;
}
