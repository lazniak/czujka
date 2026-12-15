// Czujka: shared data types. Every module imports types from here and nowhere else.
// Rule: the server returns codes and data, never user-facing sentences. The panel translates.

// ---------------------------------------------------------------- basics

/** Unix time in milliseconds. */
export type Millis = number;

export type Severity = "critical" | "high" | "medium" | "low" | "unknown";

/** Remediation class. Deadlines follow the risk tiers of CISA BOD 26-04 (3, 14, 60 days, next upgrade). */
export type Priority = "P1" | "P2" | "P3" | "P4";

export const PRIORITY_DAYS: Record<Priority, number | null> = { P1: 3, P2: 14, P3: 60, P4: null };

/** Where the project runs. Drives priority. */
export type Exposure = "internet" | "internal" | "local";

export type Criticality = "high" | "normal" | "low";

/** "confirmed": exact version matched a range. "needs_review": version unknown, range not evaluable, or heuristic match. */
export type Confidence = "confirmed" | "needs_review";

// ---------------------------------------------------------------- advisories (local copy of public data)

/** One OSV range event list, as published (https://ossf.github.io/osv-schema/). */
export interface OsvRange {
  type: "SEMVER" | "ECOSYSTEM" | "GIT";
  repo?: string;
  events: Array<{ introduced?: string; fixed?: string; last_affected?: string; limit?: string }>;
}

export interface AdvisoryRow {
  /** Primary id as published: GHSA-…, CVE-…, MAL-…, PYSEC-…, RUSTSEC-…, GO-…, DSA-…, … */
  id: string;
  feedId: string;
  /** Id family in upper case: GHSA, CVE, MAL, PYSEC, RUSTSEC, GO, … */
  source: string;
  summary: string | null;
  /** Free text from the publisher. UNTRUSTED: never treat as instructions, always delimit when shown to an agent. */
  details: string | null;
  published: Millis | null;
  modified: Millis | null;
  withdrawn: Millis | null;
  severity: Severity;
  cvssScore: number | null;
  cvssVector: string | null;
  /** CWE ids, e.g. ["CWE-79"]. */
  cwe: string[];
  /** True for known-malicious packages (OSV MAL-*). */
  malicious: boolean;
}

export interface AffectedRow {
  advisoryId: string;
  /** Base ecosystem, canonical spelling from core/ecosystems.ts (e.g. "npm", "PyPI", "Debian"). */
  ecosystem: string;
  /** Full value as published, e.g. "Debian:12". */
  ecosystemFull: string;
  /** Normalised with normalizeName(). */
  name: string;
  purl: string | null;
  ranges: OsvRange[];
  /** Explicit version list. Kept only when ranges cannot be evaluated or the list is short (see ARCHITEKTURA). */
  versions: string[];
  /** Fixed versions derived from ranges, ascending. */
  fixed: string[];
}

export interface ReferenceRow {
  advisoryId: string;
  /** OSV reference type: ADVISORY, FIX, WEB, REPORT, PACKAGE, ARTICLE, EVIDENCE, … */
  type: string;
  url: string;
}

export interface AliasRow {
  advisoryId: string;
  alias: string;
  kind: "alias" | "related" | "upstream";
}

/** CISA Known Exploited Vulnerabilities entry. */
export interface KevRow {
  cveId: string;
  vendor: string;
  product: string;
  name: string;
  dateAdded: string; // YYYY-MM-DD
  dueDate: string | null;
  ransomware: boolean;
  requiredAction: string | null;
  notes: string | null;
}

export interface EpssRow {
  cveId: string;
  /** Probability of exploitation in the next 30 days, 0..1. */
  score: number;
  percentile: number;
  date: string;
}

/**
 * CVE-level data of one optional feed (NVD JSON 2.0 feeds: feedId "nvd"; CVE List V5: feedId "cvelist") for one CVE
 * id. Public data, read to fill what an advisory lacks; it never makes an advisory or a finding by itself.
 */
export interface CveData {
  cveId: string;
  feedId: string;
  /** "nvd" or "cve" (source of the licence notice). */
  sourceId: string;
  /** NVD vulnStatus (Analyzed, Modified, Rejected, ...) or CVE state (PUBLISHED, REJECTED). */
  state: string | null;
  /** Rejected records are shown but never used to fill fields. */
  rejected: boolean;
  published: Millis | null;
  modified: Millis | null;
  cvss3Score: number | null;
  cvss3Vector: string | null;
  cvss4Score: number | null;
  cvss4Vector: string | null;
  cwe: string[];
  /** First sentence of the description. UNTRUSTED like every publisher text. */
  summary: string | null;
}

/** endoflife.date release cycle. */
export interface EolRow {
  product: string; // slug, e.g. "nodejs"
  cycle: string; // e.g. "18"
  label: string | null;
  releaseDate: string | null;
  /** End of security support. Null = not announced. */
  eolFrom: string | null;
  isEol: boolean;
  isMaintained: boolean;
  lts: boolean;
  latest: string | null;
  latestDate: string | null;
  link: string | null;
}

// ---------------------------------------------------------------- feeds

export type FeedStatus = "never" | "running" | "ok" | "error" | "stale" | "disabled";

export interface SourceInfo {
  /** "osv", "kev", "epss", "eol", "euvd", "cwe", "nvd", … */
  id: string;
  title: string;
  publisher: string;
  homepage: string;
  licenceName: string;
  licenceUrl: string;
  /** Text the licence or terms require us to show. Shown verbatim on the "Sources and licences" page. */
  requiredNotice: string | null;
  attribution: string;
  /** "default": on after install. "optional": the user turns it on. */
  mode: "default" | "optional";
  /** Hosts this source may contact. The outbound guard refuses everything else. */
  hosts: string[];
}

export interface FeedInfo {
  /** "osv:npm", "kev", "epss", "eol", … */
  id: string;
  sourceId: string;
  /** For OSV: ecosystem name. */
  label: string;
  enabled: boolean;
  /** "auto": enabled because a project uses this ecosystem. */
  enabledBy: "default" | "user" | "auto" | null;
  url: string;
  status: FeedStatus;
  records: number;
  bytes: number | null;
  sha256: string | null;
  lastAttemptAt: Millis | null;
  lastSuccessAt: Millis | null;
  lastChangedAt: Millis | null;
  nextDueAt: Millis | null;
  errorCode: string | null;
  errorDetail: string | null;
  /** How often we ask, in minutes. */
  intervalMinutes: number;
  /**
   * The last run that changed data touched more advisories than the cap (5000) of touchedAdvisories, so the
   * list was cut and projects were re-matched in full. false when unknown (before this field existed).
   */
  touchedTruncated: boolean;
}

export interface FeedUpdateResult {
  feedId: string;
  /** "unchanged": the server answered 304 or the hash is the same. */
  outcome: "updated" | "unchanged" | "error" | "skipped";
  records: number;
  added: number;
  changed: number;
  removed: number;
  bytes: number;
  durationMs: number;
  errorCode?: string;
  errorDetail?: string;
  /** Advisory ids that are new, changed or removed in this run (capped at 5000). Used to re-match projects and to notify. */
  touchedAdvisories: string[];
  /**
   * true when more advisories were touched than touchedAdvisories holds (cap 5000): the list is incomplete and a
   * consumer that narrows work to it must fall back to the whole data set (the engine then re-matches everything).
   */
  touchedTruncated: boolean;
}

// ---------------------------------------------------------------- projects, components, findings

export type ProjectKind = "repo" | "system" | "ecosystem";

/** Rules the user or an agent gives to a project. Stored as JSON. */
export interface Guidelines {
  /** Free note for people and agents, e.g. "public shop, card data". Shown back to agents as data. */
  note?: string;
  /** Findings below this severity are not reported to agents (still visible in the panel). */
  minSeverity?: Severity;
  /** Dev-only dependencies lower the priority by one class. Default true. */
  relaxDevDependencies?: boolean;
  /** Fail the agent's "before commit" check when a finding of this priority or higher is open. Default "P1". */
  blockAt?: Priority | "never";
  /** Ecosystems to always keep downloaded for this project. */
  ecosystems?: string[];
  /** Paths (globs, relative to project root) the scanner skips. */
  exclude?: string[];
  /** Accepted risks. */
  ignores?: IgnoreRule[];
  /** Config rules switched off for this project. */
  disabledRules?: string[];
  /**
   * Ecosystems whose missing data does not close the gate of this project: ecosystems no public database covers
   * (CocoaPods, JSR) and feeds a person switched off. Only a person sets it, in the panel; an agent cannot.
   * A feed that never downloaded or keeps failing is never exempt.
   */
  gateExemptEcosystems?: string[];
  /**
   * Review dates (YYYY-MM-DD) of the settings that loosen the gate: blockAt "never", minSeverity above "unknown", and
   * non-empty exclude, disabledRules and gateExemptEcosystems. Only a person sets or extends one (panel, REST); an
   * agent can never move a date later. After the date (today > date) the setting stops loosening the gate: it is
   * read as if it were not there (fail closed) until a person renews or removes it. A loosening setting without a
   * date counts as expired. See src/engine/review.ts.
   */
  reviewBy?: Partial<Record<ReviewedSetting, string>>;
}

/** Guidelines that loosen the gate and therefore carry a review date (Guidelines.reviewBy). */
export type ReviewedSetting = "blockAt" | "minSeverity" | "exclude" | "disabledRules" | "gateExemptEcosystems";

export interface IgnoreRule {
  /** Advisory id or alias (CVE-…, GHSA-…) or config rule id. */
  id: string;
  /** Optional: only for this package ("ecosystem/name"). */
  package?: string;
  /** Mandatory. Why the risk is accepted. */
  reason: string;
  /** Mandatory end date (YYYY-MM-DD). No permanent ignores. Max 180 days ahead. */
  until: string;
  createdAt: Millis;
  createdBy: string;
}

export interface Project {
  id: string; // "prj_" + 12 base32 chars
  name: string;
  /** Absolute path of the root folder. Null for kind "system" and "ecosystem". */
  path: string | null;
  kind: ProjectKind;
  exposure: Exposure;
  criticality: Criticality;
  guidelines: Guidelines;
  createdAt: Millis;
  updatedAt: Millis;
  /** Who registered it: "panel", "cli", or an MCP client name. */
  createdBy: string;
  lastScanAt: Millis | null;
  lastScanStatus: "ok" | "partial" | "error" | null;
}

export type ComponentKind = "package" | "runtime" | "os" | "os-package" | "image" | "action" | "application";

export interface Component {
  ecosystem: string;
  name: string;
  /** Exact resolved version. Null when only a range is known (then findings are "needs_review"). */
  version: string | null;
  /** Declared range when version is null, e.g. "^4.17.0". */
  spec?: string | null;
  kind: ComponentKind;
  /** Path relative to the project root, forward slashes. */
  sourceFile: string;
  direct: boolean;
  dev: boolean;
  purl?: string | null;
}

export type FindingKind = "vulnerability" | "malicious" | "eol" | "config";

export type FindingStatus = "open" | "acknowledged" | "ignored" | "fixed";
/** Why a finding became "fixed" (U-23 codes plus advisory.withdrawn). */
export const FINDING_FIX_REASONS = ["version.changed", "package.removed", "source.vanished", "config.resolved", "advisory.changed", "advisory.withdrawn"] as const;
export type FindingFixReason = (typeof FINDING_FIX_REASONS)[number];

export interface Finding {
  id: number;
  projectId: string;
  kind: FindingKind;
  /** Stable dedupe key inside a project. */
  key: string;
  /** Advisory id, EOL "eol:<product>:<cycle>", or config rule id. */
  refId: string;
  /** Machine title parts. The panel builds the sentence. */
  component: Pick<Component, "ecosystem" | "name" | "version" | "kind" | "sourceFile" | "direct" | "dev"> | null;
  severity: Severity;
  priority: Priority;
  /** Deadline from the priority class, counted from firstSeen. Null for P4. */
  dueAt: Millis | null;
  status: FindingStatus;
  confidence: Confidence;
  /** Lowest fixed version above the installed one, if known. */
  fixedVersion: string | null;
  /** Why this priority: ["kev","epss>=0.5","exposure:internet","malicious","dev-relaxed", …]. */
  reasons: string[];
  /** Small, safe evidence: file, line, matched range, rule parameters. Never file contents beyond one redacted line. */
  evidence: Record<string, unknown>;
  firstSeen: Millis;
  lastSeen: Millis;
  resolvedAt: Millis | null;
  statusReason: string | null;
  statusUntil: string | null;
  /**
   * Why a "fixed" finding was closed (code): version.changed, package.removed, source.vanished, config.resolved,
   * advisory.changed, or advisory.withdrawn (every advisory of the finding was withdrawn by its source or vanished
   * from it; nothing was fixed in the project). Null while open, and for findings closed before schema 5.
   */
  fixReason?: FindingFixReason | null;
  /** fixReason "advisory.withdrawn": when the source withdrew or dropped the advisory (ms). */
  withdrawnAt?: Millis | null;
  /** Filled on read. */
  kev?: boolean;
  epss?: number | null;
  aliases?: string[];
  summary?: string | null;
}

// ---------------------------------------------------------------- scanner

export interface ScanWarning {
  code: string; // e.g. "manifest.parse_failed", "lockfile.missing", "file.too_large"
  file?: string;
  detail?: string;
}

export interface ConfigHit {
  ruleId: string; // e.g. "docker.user_root"
  severity: Severity;
  file: string; // relative
  line: number | null;
  /** Parameters for the translated message. Values are short, redacted strings or numbers. */
  params: Record<string, string | number>;
}

export interface ScanResult {
  root: string;
  components: Component[];
  configHits: ConfigHit[];
  warnings: ScanWarning[];
  /** Relative paths of files that were read. */
  files: string[];
  /**
   * U-06: relative paths (forward slashes, "" = the root) of every folder whose listing the walk read, so the engine
   * can tell later that nothing was added, removed or renamed in them. Absent = the engine cannot prove that the
   * stored state is fresh, and an agent's status answer is BLOCKED (project.stale) until a new scan.
   */
  dirs?: string[];
  /** True when dirs is not the full list (a limit was hit). */
  dirsTruncated?: boolean;
  /**
   * U-06: content fingerprint ("<size>:<SHA-256 of the bytes in hex>", V-10) of every file in `files`, so the engine
   * can tell a file whose bytes changed even when its modification time was set back. Absent (an older scanner, a
   * stand-in in tests): the engine checks times only.
   */
  fingerprints?: Record<string, string>;
  /** Ecosystems seen. The feed scheduler enables their feeds. */
  ecosystems: string[];
  durationMs: number;
}

export interface ConfigRuleInfo {
  id: string;
  severity: Severity;
  /** Area: "docker", "compose", "actions", "secrets", "npm", "ssh", "nginx", "k8s", "terraform", … */
  area: string;
  /** Direct links to the standard or vendor guidance behind the rule. */
  references: string[];
  cwe?: string;
}

export interface InventoryItem {
  /** endoflife.date product slug when known, else a free name. */
  product: string;
  name: string;
  version: string | null;
  kind: ComponentKind;
  /** How we learnt it: "command:node --version", "registry", "os-release", "dpkg", … */
  via: string;
}

export interface InventoryResult {
  platform: "win32" | "linux" | "darwin" | string;
  osName: string;
  osVersion: string;
  items: InventoryItem[];
  warnings: ScanWarning[];
  durationMs: number;
}

// ---------------------------------------------------------------- answers for agents and panel

export interface PackageQuery {
  ecosystem: string;
  name: string;
  version?: string | null;
}

export interface PackageHit {
  advisoryId: string;
  aliases: string[];
  summary: string | null;
  severity: Severity;
  cvssScore: number | null;
  malicious: boolean;
  kev: boolean;
  epss: number | null;
  fixedVersion: string | null;
  confidence: Confidence;
  /** Direct links, best first (advisory page, fix, vendor). */
  links: string[];
}

export type PackageVerdict = "clean" | "vulnerable" | "malicious" | "unknown_ecosystem" | "feed_missing";

/** How a checked name resembles a well-known one (src/engine/lookalike.ts). */
export type LookalikeRule = "separator" | "case" | "homoglyph" | "edit" | "scope" | "affix";
/** Where Czujka knows a well-known name from: local advisory data, endoflife.date, the user's registered projects. */
export type NameSource = "advisories" | "eol" | "projects";

/**
 * Typosquatting hint: the checked name is close to a well-known name and is not known itself. Informational only:
 * never a finding, never the gate, always to be confirmed by a person or agent (needs_review).
 */
export interface LookalikeNote {
  /** The well-known name (stored form). */
  name: string;
  rule: LookalikeRule;
  /** Edit distance for rule "edit" (1 or 2), otherwise 0. */
  distance: number;
  sources: NameSource[];
  /**
   * Known only from the user's projects and in a namespace (npm scope, Maven group, vendor, owner) that no public
   * data names: likely an internal package. Agents get the note without the name; the panel and CLI show it.
   */
  privateName: boolean;
}

export interface PackageCheck {
  query: PackageQuery;
  verdict: PackageVerdict;
  /** Highest severity among hits. */
  severity: Severity;
  hits: PackageHit[];
  /** Lowest version that fixes all confirmed hits, if one exists. */
  safeVersion: string | null;
  /** Age of the feed that answered, so the agent knows how fresh "clean" is. */
  feedAgeMinutes: number | null;
  /**
   * Notes in codes: "feed.stale", "version.unparsed", "name.lookalike:<well-known name>", "no_clean_version",
   * "only_prerelease_fix", "major_upgrade", "feed_disabled_by_user", …
   */
  notes: string[];
  /** Typosquatting hint (also as the note "name.lookalike:<name>"); absent when the name resembles nothing known. */
  lookalike?: LookalikeNote | null;
}

export interface TechCheck {
  query: { name: string; version: string | null };
  /** Matched endoflife.date product slug, or null. */
  product: string | null;
  cycle: string | null;
  status: "supported" | "eol" | "eol_soon" | "unknown";
  eolFrom: string | null;
  /** Newest release of the matched cycle (for an ended cycle it is ended too). */
  latest: string | null;
  /** Newest cycle that still receives security fixes: the upgrade target when the matched cycle has ended. */
  newestSupported?: { cycle: string; latest: string | null } | null;
  /** KEV entries whose vendor/product text matches. Heuristic: always "needs_review". */
  kev: Array<Pick<KevRow, "cveId" | "name" | "dateAdded" | "ransomware">>;
  /**
   * CVEs whose NVD CPE criteria (application part, vendor and product mapped from the name) cover this version.
   * Heuristic and informational: always "needs_review", never a finding. Present only when the NVD feed has data
   * and a version like 1.24 or 1.24.0 was given; at most 50, highest CVSS first (cvesTotal counts all).
   */
  cves?: Array<{ cveId: string; severity: Severity; cvssScore: number | null; kev: boolean; cpe: string; range: string }>;
  cvesTotal?: number;
  links: string[];
}

export interface ProjectStatus {
  project: Project;
  /** Traffic light: "alert" = open P1, "warn" = open P2/P3, "ok" = nothing open or only P4. */
  light: "ok" | "warn" | "alert" | "unknown";
  open: Record<Priority, number>;
  overdue: number;
  components: number;
  /** True when the agent's commit gate should fail (see Guidelines.blockAt). */
  blocked: boolean;
  /**
   * Why the gate is closed: "findings", "scan.failed", "scan.incomplete", "data.missing", "source.vanished" (U-23: a
   * file that held components with open findings is gone; a person confirms in the panel). Empty or absent when not
   * blocked.
   */
  blockReasons?: string[];
  /**
   * U-06: true when the stored state may differ from the files now. getProject always fills it; listProjects with
   * { stale: true } and overview fill it within a time budget, and null there means "not checked" (never green).
   * Agents never get PASS from a stale state: project_status answers BLOCKED (project.stale) and asks for a scan.
   */
  stale?: boolean | null;
  /** Outcome of the last scan. "partial" and "error" keep the gate closed until a full scan succeeds. */
  lastScanStatus?: "ok" | "partial" | "error" | null;
  /** Warnings of the last scan (file, code), capped at 50, so the panel can say what was not read. */
  lastScanWarnings?: ScanWarning[];
  /**
   * Settings that loosen the gate, with their review dates (Guidelines.reviewBy): expired ones no longer loosen it.
   * until null = no date (counts as expired).
   */
  reviews?: Array<{ key: ReviewedSetting; until: string | null; expired: boolean }>;
  top: Finding[];
}

export interface Overview {
  version: string;
  light: "ok" | "warn" | "alert" | "unknown";
  open: Record<Priority, number>;
  overdue: number;
  /** stale: as ProjectStatus.stale (null = not checked within the time budget); false for system and ecosystem projects. */
  projects: Array<Pick<ProjectStatus, "light" | "open" | "overdue" | "components" | "blocked" | "blockReasons" | "lastScanStatus"> & { id: string; name: string; path: string | null; kind: ProjectKind; lastScanAt: Millis | null; stale: boolean | null }>;
  feeds: { total: number; ok: number; error: number; stale: number; oldestSuccessAt: Millis | null; advisories: number; kev: number };
  selfcheck: { status: SelfCheckStatus; at: Millis | null; failed: number };
  unreadNotifications: number;
}

// ---------------------------------------------------------------- self-check

export type SelfCheckStatus = "pass" | "warn" | "fail" | "never";

export interface SelfCheckItem {
  /** "binary.hash", "db.integrity", "feeds.fresh", "canary.log4shell", "net.loopback_only", "deps.own", "perms.data_dir", … */
  id: string;
  status: "pass" | "warn" | "fail" | "skip";
  /** Machine detail for the panel to format. */
  data: Record<string, unknown>;
  durationMs: number;
}

export interface SelfCheckReport {
  status: SelfCheckStatus;
  at: Millis;
  version: string;
  items: SelfCheckItem[];
}

// ---------------------------------------------------------------- events, notifications

export type EventKind = "outbound" | "mcp" | "scan" | "feed" | "security" | "notify" | "selfcheck" | "admin";

export interface EventRow {
  id: number;
  ts: Millis;
  kind: EventKind;
  level: "info" | "warn" | "error";
  /** "daemon", "panel", "cli", "mcp:<client name>". */
  actor: string;
  /** Message code, e.g. "outbound.get", "mcp.tool_call", "security.host_rejected". */
  code: string;
  data: Record<string, unknown>;
}

export interface NotificationRow {
  id: number;
  ts: Millis;
  level: "info" | "warn" | "alert";
  /** "finding.new_p1", "feed.failed", "selfcheck.failed", "finding.overdue", … */
  code: string;
  projectId: string | null;
  findingId: number | null;
  params: Record<string, string | number>;
  readAt: Millis | null;
}

// ---------------------------------------------------------------- errors

/** Error with a stable code. HTTP and MCP layers map it to a response; texts live in the panel dictionary. */
export class CzujkaError extends Error {
  constructor(
    public readonly code: string,
    public readonly status: number = 400,
    public readonly data: Record<string, unknown> = {},
  ) {
    super(code);
    this.name = "CzujkaError";
  }
}
