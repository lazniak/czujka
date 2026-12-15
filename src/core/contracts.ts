// Public surface of every module. Modules talk to each other only through these interfaces.
// Each module exports one factory (named below) from its index.ts. Wiring happens in src/daemon.ts.

import type { Bus } from "./bus.ts";
import type { Db } from "./db.ts";
import type { Logger } from "./log.ts";
import type { Paths } from "./paths.ts";
import type { SchemeId } from "./ecosystems.ts";
import type {
  CveData,
  AdvisoryRow,
  AffectedRow,
  AliasRow,
  Component,
  ConfigHit,
  ConfigRuleInfo,
  Confidence,
  Criticality,
  EolRow,
  EpssRow,
  EventKind,
  EventRow,
  Exposure,
  FeedInfo,
  FeedUpdateResult,
  Finding,
  FindingFixReason,
  FindingKind,
  FindingStatus,
  Guidelines,
  InventoryResult,
  KevRow,
  LookalikeNote,
  NotificationRow,
  OsvRange,
  Overview,
  PackageCheck,
  PackageQuery,
  Priority,
  Project,
  ProjectKind,
  ProjectStatus,
  ReferenceRow,
  ScanResult,
  SelfCheckReport,
  Severity,
  SourceInfo,
  TechCheck,
} from "./types.ts";

/** Handed to every factory. */
export interface Core {
  db: Db;
  bus: Bus;
  log: Logger;
  paths: Paths;
  /** Reads a setting with its default (core/config.ts). */
  setting<K extends keyof import("./config.ts").Settings>(key: K): import("./config.ts").Settings[K];
  now(): number;
}

// ================================================================ feeds  (src/feeds, factory: createFeeds)

/**
 * The only code allowed to open outbound connections.
 * Guarantees: HTTPS only, host on the allowlist of a registered source, no redirect to another host,
 * size cap, timeout, fixed User-Agent, no cookies, no request body (GET/HEAD only), every call written
 * to the audit log (event kind "outbound": method, host, path, status, bytes, ms).
 */
export interface Outbound {
  fetch(url: string, opts?: { headers?: Record<string, string>; method?: "GET" | "HEAD"; maxBytes?: number; signal?: AbortSignal; sourceId: string }): Promise<Response>;
  /**
   * Streams the body to a file in the cache (atomic: .tmp + rename), returns size and SHA-256. checkFile (U-11) is
   * called with the open descriptor of the .tmp file right after it is created and again before the rename; a throw
   * (CzujkaError) stops the download and removes the file.
   */
  download(url: string, destFile: string, opts: { headers?: Record<string, string>; maxBytes?: number; signal?: AbortSignal; sourceId: string; onProgress?: (done: number, total: number | null) => void; checkFile?: (fd: number, path: string) => void }): Promise<{ status: number; bytes: number; sha256: string; etag: string | null; lastModified: string | null }>;
  allowedHosts(): string[];
}

export interface FeedsModule {
  sources(): SourceInfo[];
  list(): FeedInfo[];
  /** Updates one feed now. Never throws: errors come back in the result and in feed_state. */
  update(feedId: string, opts?: { force?: boolean; signal?: AbortSignal; acceptShrink?: boolean; actor?: string }): Promise<FeedUpdateResult>;
  /** Updates every enabled feed that is due (or all enabled, with force). One at a time. */
  updateAll(opts?: { force?: boolean; signal?: AbortSignal }): Promise<FeedUpdateResult[]>;
  setEnabled(feedId: string, enabled: boolean, by: "user" | "auto"): FeedInfo;
  /**
   * Notes which ecosystems a scan found. Never switches a feed on (the set of downloads must not depend on
   * project content); logs "feed.needs_user_consent" for feeds that wait for a person. Always returns [].
   */
  ensureEcosystems(ecosystems: string[]): string[];
  /** Starts the background timer (respects setting feeds.autoUpdate). */
  startScheduler(): void;
  stopScheduler(): void;
  isBusy(): boolean;
  /** Cache folder size and cleanup (LRU, limits from settings). */
  cacheInfo(): { dir: string; bytes: number; files: number; maxBytes: number };
  cleanCache(opts?: { all?: boolean }): { removedFiles: number; freedBytes: number };
  /** Undo snapshots of the public data taken before update batches that changed it (newest first). */
  snapshots(): DbSnapshots;
  /**
   * Puts the public data back to the state before the newest recorded update batch (private tables untouched).
   * Only a person's command (panel, CLI) may call it, never MCP. Rejects with feeds.busy while feeds run and
   * db.no_snapshot when no snapshot applies to the current data.
   */
  rollback(opts: { actor: string }): Promise<DbRollbackResult>;
  outbound: Outbound;
}

export interface DbSnapshot {
  id: string;
  createdAt: number;
  /** Feeds whose update this snapshot can undo. */
  feeds: string[];
  /** Rows recorded (old images and added keys). */
  rows: number;
  bytes: number;
  /** True for the one snapshot a rollback would apply now. */
  applicable: boolean;
}

export interface DbSnapshots {
  dir: string;
  bytes: number;
  keep: number;
  maxBytes: number;
  maxAgeDays: number;
  items: DbSnapshot[];
}

export interface DbRollbackResult {
  snapshotId: string;
  createdAt: number;
  feeds: string[];
  restoredRows: number;
  advisories: number;
  durationMs: number;
}

// ================================================================ scanner  (src/scan, factory: createScanner)

export interface VersionScheme {
  id: SchemeId;
  /** Null when the string is not a version in this scheme. */
  parse(v: string): unknown | null;
  /** <0, 0, >0. Throws only on unparsable input; callers check with valid() first. */
  compare(a: string, b: string): number;
  valid(v: string): boolean;
}

export interface AffectedCheck {
  affected: boolean;
  confidence: Confidence;
  /** Lowest fixed version greater than the given one, in this entry. */
  fixedVersion: string | null;
  /** Human-readable range that matched, e.g. ">=4.0.0 <4.17.21". */
  matchedRange: string | null;
}

export interface ScannerModule {
  /** Walks a folder and reads manifests, lockfiles and config files. Read-only. Never executes project code. */
  scanPath(
    root: string,
    opts?: { exclude?: string[]; disabledRules?: string[]; signal?: AbortSignal; onProgress?: (phase: "walk" | "files", done: number, total: number | null) => void },
  ): Promise<ScanResult>;
  /** Config rules on one file. content is optional (else the file is read). */
  /** onError: called with the id of each rule that crashed or ran out of budget on this file (U-26). */
  checkConfig(file: string, content?: string, onError?: (ruleId: string) => void): Promise<ConfigHit[]>;
  rules(): ConfigRuleInfo[];
  /** Installed runtimes, OS version and applications. Fixed commands only, no shell, short timeouts. */
  inventory(opts?: { signal?: AbortSignal }): Promise<InventoryResult>;
  scheme(ecosystem: string): VersionScheme;
  /** OSV semantics: affected if version is in versions[] or inside any range. version null -> needs_review. */
  isAffected(ecosystem: string, version: string | null, entry: { ranges: OsvRange[]; versions: string[] }): AffectedCheck;
  /** File names (globs) the scanner understands, for docs and the panel. */
  supported(): Array<{ pattern: string; ecosystem: string | null; kind: "lockfile" | "manifest" | "config" }>;
}

// ================================================================ engine  (src/engine, factory: createEngine)

export interface AdvisorySearch {
  /** Full-text query (FTS5 syntax is escaped by the engine; plain words, quoted phrases, prefix*). Also matches ids and aliases. */
  q?: string;
  ecosystem?: string;
  package?: string;
  severity?: Severity[];
  kev?: boolean;
  malicious?: boolean;
  epssMin?: number;
  cwe?: string;
  /** Id family: GHSA, CVE, MAL, PYSEC, … */
  source?: string;
  publishedFrom?: string; // YYYY-MM-DD
  publishedTo?: string;
  modifiedFrom?: string;
  /** Only advisories that hit a component of a registered project. */
  affectsMe?: boolean;
  sort?: "relevance" | "published" | "modified" | "severity" | "epss";
  order?: "asc" | "desc";
  limit?: number;
  offset?: number;
}

export interface AdvisoryListItem extends Omit<AdvisoryRow, "details" | "cvssVector" | "feedId"> {
  aliases: string[];
  kev: boolean;
  epss: number | null;
  packages: Array<{ ecosystem: string; name: string }>;
  /** Number of local components hit. */
  localHits: number;
}

export interface AdvisoryDetail extends AdvisoryRow {
  aliases: AliasRow[];
  affected: AffectedRow[];
  references: ReferenceRow[];
  kev: KevRow | null;
  epss: EpssRow | null;
  cweInfo: Array<{ id: string; name: string | null }>;
  /** Best direct links, deduplicated, advisory page first. */
  links: Array<{ label: string; url: string; type: string }>;
  /** Components in registered projects this advisory hits. */
  local: Array<{ projectId: string; projectName: string; component: Component; findingId: number | null; status: FindingStatus | null }>;
  /** Licence and origin of the record, for the footer. */
  origin: { sourceId: string; feedId: string; licence: string; licenceUrl: string };
  /** CVE-level data of the optional NVD and CVE List feeds for the CVE ids of this record (empty when they are off). */
  cveData?: CveData[];
  /**
   * Fields of this answer filled from cveData because the record itself has none, with the feed that gave them
   * ("cvelist" or "nvd"). The record's own values always win.
   */
  enriched?: Partial<Record<"severity" | "cvss" | "cwe", string>>;
}

export interface FindingQuery {
  projectId?: string;
  status?: FindingStatus[];
  priority?: Priority[];
  kind?: FindingKind[];
  /** Only fixed findings closed for one of these reasons (e.g. ["advisory.withdrawn"]). */
  fixReason?: FindingFixReason[];
  q?: string;
  overdue?: boolean;
  sort?: "priority" | "due" | "firstSeen" | "severity";
  limit?: number;
  offset?: number;
}

export interface Page<T> {
  items: T[];
  total: number;
  limit: number;
  offset: number;
}

export interface ProjectInput {
  path?: string | null;
  name?: string;
  kind?: ProjectKind;
  exposure?: Exposure;
  criticality?: Criticality;
  guidelines?: Guidelines;
}

export interface ScanSummary {
  projectId: string;
  status: "ok" | "partial" | "error";
  components: number;
  newFindings: number;
  fixedFindings: number;
  open: Record<Priority, number>;
  blocked: boolean;
  /**
   * Why the gate is closed, in codes: "findings" (open findings at or above Guidelines.blockAt),
   * "scan.failed" (the scan threw), "scan.incomplete" (some manifest could not be read in full),
   * "data.missing" (no vulnerability data for an ecosystem the project uses: feed never downloaded, long in
   * error, or switched off), "source.vanished" (U-23: a file whose components had open findings is no longer read;
   * a person confirms with scanProject(id, actor, { confirmVanished: true })). A failed or incomplete scan, missing
   * data and a vanished source close the gate whatever blockAt says: silence must never read as "clean".
   */
  blockReasons?: string[];
  warnings: Array<{ code: string; file?: string; detail?: string }>;
  /** Feeds switched on because of this scan (their data may still be downloading). */
  enabledFeeds: string[];
  durationMs: number;
  /**
   * Composite gate (T-01, U-01; src/engine/composite.ts compositeSummary): set by REST POST /projects/:id/scan and
   * czujka scan, where blocked and blockReasons then include the registered projects around and inside this one
   * (project.enclosing, project.nested, project.enclosing_stale, project.nested_stale). engine.scanProject itself
   * returns the project's own gate and leaves these out.
   */
  ownBlocked?: boolean;
  ownBlockReasons?: string[];
  related?: Array<{ id: string; name: string; path: string | null; relation: "contains" | "inside"; blocked: boolean; stale: boolean; blockReasons: string[] }>;
  relatedTotal?: number;
  /** How many related projects were scanned again in the same call, and how many of those rescans failed. */
  rescanned?: { enclosing: number; inside: number; failed: number };
}

export interface Stats {
  advisories: { total: number; bySeverity: Record<Severity, number>; bySource: Record<string, number>; byEcosystem: Array<{ ecosystem: string; count: number }>; malicious: number; publishedPerMonth: Array<{ month: string; count: number }> };
  kev: { total: number; ransomware: number; addedLast30d: number };
  epss: { total: number; above50: number; above10: number };
  local: { projects: number; components: number; byEcosystem: Array<{ ecosystem: string; count: number }>; openByPriority: Record<Priority, number>; fixedLast30d: number; medianDaysToFix: number | null };
}

/** Who records an accepted risk: an agent through MCP, a person in the panel, a person or script through the CLI. */
export type RiskVia = "mcp" | "panel" | "cli";

export interface EngineModule {
  overview(): Overview;
  /** Work orders ("Zleć wdrożenie"); absent in test doubles. */
  orders?: import("../engine/orders.ts").OrdersApi;

  // projects
  /**
   * opts.stale: fill ProjectStatus.stale for repository projects within a time budget (true / false, null = not
   * checked this time); without it stale is left out (cheap: MCP and the engine call this often).
   */
  listProjects(opts?: { stale?: boolean }): ProjectStatus[];
  getProject(idOrPath: string): ProjectStatus;
  /**
   * T-01: the stored state of a repository project may differ from its files now (never scanned, a file it read or
   * a folder holding one changed after that scan started, folder gone or not local). Callers without it assume true.
   */
  isStale?(id: string): boolean;
  /** Creates or updates (same path = same project). Path must exist and be a folder. */
  registerProject(input: ProjectInput, actor: string): Project;
  updateProject(id: string, patch: ProjectInput, actor: string): Project;
  deleteProject(id: string, actor: string): void;
  setGuidelines(id: string, guidelines: Guidelines, actor: string): Project;
  /** Adds one accepted-risk rule (validates reason and end date). */
  addIgnore(id: string, rule: { id: string; package?: string; reason: string; until: string }, actor: string): Project;
  /**
   * Accepted risk with the channel it came through (N-04). Through "mcp" the engine refuses a malicious package, a P1
   * finding and a whole configuration rule (risk.needs_human, 403), more than 5 per project in 24 h (risk.too_many,
   * 429) and a reason that is not a sentence (risk.reason_too_short, 400), and raises risk.accepted_by_agent.
   * addIgnore is the same call with the channel read from the actor.
   */
  acceptRisk(projectId: string, rule: { id: string; package?: string; reason: string; until: string }, opts: { actor: string; via: RiskVia }): Project;
  /**
   * Scans the folder, stores components, matches, raises notifications.
   * U-23: opts.confirmVanished (a person only; an agent actor gets scan.confirm_human_only, 403) accepts that files
   * named by "source.vanished" warnings are gone: their components are dropped and their findings closed as fixed
   * with the reason "source.vanished" (event source.vanished_confirmed). Without it such files keep their
   * components and findings and close the gate.
   */
  scanProject(id: string, actor: string, opts?: { confirmVanished?: boolean }): Promise<ScanSummary>;
  /** The machine itself as a project of kind "system": OS, runtimes, applications against EOL and KEV. */
  scanSystem(actor: string): Promise<ScanSummary>;
  listComponents(projectId: string, opts?: { q?: string; ecosystem?: string; limit?: number; offset?: number }): Page<Component & { id: number; findings: number }>;
  /** CycloneDX 1.6 JSON of the stored components. */
  sbom(projectId: string): Record<string, unknown>;

  // findings
  listFindings(q: FindingQuery): Page<Finding>;
  getFinding(id: number): Finding & { advisory: AdvisoryDetail | null; rule: ConfigRuleInfo | null; eol: EolRow | null };
  setFindingStatus(id: number, status: FindingStatus, opts: { reason?: string; until?: string }, actor: string): Finding;
  /** Re-matches stored components of all (or one) projects against the current data. Called after feed updates. */
  rematch(projectId?: string, touchedAdvisories?: string[]): { projects: number; newFindings: number; fixedFindings: number };

  // public data
  checkPackages(queries: PackageQuery[]): PackageCheck[];
  checkTechnology(name: string, version: string | null): TechCheck;
  searchAdvisories(q: AdvisorySearch): Page<AdvisoryListItem>;
  getAdvisory(idOrAlias: string): AdvisoryDetail | null;
  /** All advisories of one package with affected ranges, newest first; lookalike: its typosquatting hint (check_packages note name.lookalike), null when none. */
  packageHistory(ecosystem: string, name: string): { ecosystem: string; name: string; registryUrl: string | null; advisories: Array<AdvisoryListItem & { ranges: string[]; fixed: string[] }>; usedBy: Array<{ projectId: string; projectName: string; version: string | null }>; lookalike?: LookalikeNote | null };
  stats(): Stats;

  // notifications and audit
  listNotifications(opts?: { unread?: boolean; limit?: number }): NotificationRow[];
  markNotificationsRead(ids?: number[]): void;
  listEvents(opts: { kind?: EventKind; limit?: number; beforeId?: number }): EventRow[];

  /** Background jobs: rescan after feed updates, lockfile watching, overdue reminders. */
  start(): void;
  stop(): void;
}

// ================================================================ self-check  (src/selfcheck, factory: createSelfCheck)

export interface SelfCheckModule {
  /** Runs every check. Stores the report (setting "selfcheck.last") and emits "selfcheck.finished". */
  run(): Promise<SelfCheckReport>;
  last(): SelfCheckReport | null;
  startScheduler(): void;
  stopScheduler(): void;
}

// ================================================================ platform  (src/platform, factory: createPlatform)

export interface AgentClient {
  /** Stable id from docs/research/klienci-mcp.json, e.g. "claude-code", "codex", "cursor". */
  id: string;
  name: string;
  /** Found on this machine (its config folder or binary exists). */
  detected: boolean;
  /** Our entry is present in its config. */
  connected: boolean;
  transport: "http" | "stdio";
  configFile: string | null;
  /** Instruction file where the standing rule can be added, if the client has one. */
  instructionsFile: string | null;
}

export interface PlatformModule {
  /** OS notification. Text is built by the platform layer from the code and params (PL/EN by OS language). Never throws. */
  notify(n: NotificationRow): Promise<void>;
  /** Opens the panel in the default browser with a one-time sign-in code. */
  openPanel(url: string): Promise<void>;
  autostart: {
    status(): Promise<{ installed: boolean; running: boolean; method: string }>;
    install(): Promise<void>;
    uninstall(): Promise<void>;
  };
  clients: {
    list(): Promise<AgentClient[]>;
    /** Writes our MCP entry into the client's config. Makes a timestamped backup first. Returns the files changed. */
    /**
     * redactToken (U-02, panel sessions): the token is never read; a manual client gets its snippet with a
     * placeholder (409 client.manual), an HTTP entry that would be written fails with 403 client.token_required.
     */
    connect(id: string, opts?: { transport?: "http" | "stdio"; withInstructions?: boolean; redactToken?: boolean }): Promise<{ files: string[]; backups: string[] }>;
    disconnect(id: string): Promise<{ files: string[] }>;
  };
}

// ================================================================ panel  (src/ui, factory: createUi)

export interface UiModule {
  /** Static file for a URL path ("/" -> index.html). Null = not found. Bodies are immutable per build. */
  asset(path: string): { body: Uint8Array; contentType: string; etag: string } | null;
}

// ================================================================ http + mcp  (src/http: createHttpServer, src/mcp: createMcp)

export interface Modules {
  core: Core;
  feeds: FeedsModule;
  scanner: ScannerModule;
  engine: EngineModule;
  selfcheck: SelfCheckModule;
  platform: PlatformModule;
  ui: UiModule;
}

export interface McpModule {
  /** Handles one JSON-RPC message (or batch) from any transport. Returns null for notifications. */
  handle(message: unknown, ctx: { client: string | null; transport: "http" | "stdio" }): Promise<unknown | null>;
  /** Tool list as sent to clients, for docs and the panel ("MCP map"). */
  describe(): { name: string; version: string; protocolVersions: readonly string[]; instructions: string; tools: Array<{ name: string; title: string; description: string; inputSchema: unknown; annotations: Record<string, unknown> }>; prompts: Array<{ name: string; description: string }>; resources: Array<{ uri: string; name: string; description: string }> };
}

export interface HttpServer {
  port: number;
  url: string;
  stop(): Promise<void>;
  /** One-time code that the panel exchanges for a session cookie. Valid 60 s, single use. */
  issueLoginCode(): string;
}
