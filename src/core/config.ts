// Constants and defaults. Settings the user can change live in the "setting" table under these keys.

export const APP_NAME = "Czujka";
/** Prototype, alpha. Shown as 0.0.1a; Windows resource version (numbers only) is 0.0.1.0 (scripts/build.ts). */
export const VERSION = "0.0.1a";

/** Loopback only. The daemon refuses to start on any other address. */
export const BIND_HOST = "127.0.0.1";
export const DEFAULT_PORT = 47650;

/** Host header values the HTTP server accepts (DNS-rebinding guard). Port is appended at runtime. */
export const ALLOWED_HOSTNAMES = ["127.0.0.1", "localhost", "czujka.localhost"] as const;

/** Sent with every outbound request. No user, machine or project data. */
export const USER_AGENT = `Czujka/${VERSION} (+https://github.com/lazniak/czujka; local vulnerability feed mirror)`;

/** initialize-based (legacy era) MCP versions, newest first. The stateless 2026-07-28 era is added in src/mcp/versions.ts. */
export const MCP_PROTOCOL_VERSIONS = ["2025-11-25", "2025-06-18", "2025-03-26", "2024-11-05"] as const;
export const MCP_SERVER_NAME = "czujka";

export interface Settings {
  /** UI language: "auto" follows the browser. */
  "ui.language": "auto" | "pl" | "en";
  "ui.theme": "auto" | "dark" | "light";
  /** OS notifications for new P1/P2 findings and failed self-checks. */
  "notify.os": boolean;
  /** Lowest priority that raises an OS notification. */
  "notify.minPriority": "P1" | "P2" | "P3";
  /** Master switch for the feed scheduler. Off = fully offline. */
  "feeds.autoUpdate": boolean;
  /** Rescan registered projects after feeds change. */
  "scan.autoRescan": boolean;
  /** Rescan a project when its lockfiles change (polling, minutes; 0 = off). */
  "scan.watchMinutes": number;
  /** Cache folder override; empty = default under home. */
  "cache.dir": string;
  "cache.maxMb": number;
  "cache.maxAgeDays": number;
  /** MCP over HTTP requires the bearer token. Turn off only on a single-user machine. */
  "mcp.requireToken": boolean;
  /** Run the self-check every N hours. */
  "selfcheck.everyHours": number;
  /** Advisory free text passed to agents is cut to this many characters. */
  "mcp.maxDetailChars": number;
}

export const DEFAULT_SETTINGS: Settings = {
  "ui.language": "auto",
  "ui.theme": "dark",
  "notify.os": true,
  "notify.minPriority": "P2",
  "feeds.autoUpdate": true,
  "scan.autoRescan": true,
  "scan.watchMinutes": 5,
  "cache.dir": "",
  "cache.maxMb": 2048,
  "cache.maxAgeDays": 30,
  "mcp.requireToken": true,
  "selfcheck.everyHours": 24,
  "mcp.maxDetailChars": 1200,
};

/** Hard limits. Not user-editable. */
export const LIMITS = {
  /** Largest single download (bytes). The npm OSV archive is the biggest default feed. */
  maxDownloadBytes: 1_500_000_000,
  /** Largest single entry inside a feed archive. */
  maxEntryBytes: 16_000_000,
  /** Largest manifest or config file the scanner reads. */
  maxScanFileBytes: 64_000_000,
  /** Files visited per project scan. */
  maxScanFiles: 200_000,
  /** Depth of folder walk. */
  // 32, not 12: reaching the limit marks the scan incomplete and closes the gate, and Java trees are deep.
  maxScanDepth: 32,
  /** HTTP request body (bytes). */
  maxBodyBytes: 1_000_000,
  /** Packages per check_packages call. */
  maxBatchPackages: 500,
  /** Rows per list answer. */
  maxPageSize: 200,
  /** A feed that loses more than this share of its records in one update is rejected (kept: previous data). */
  maxDropRatio: 0.3,
  /** Accepted-risk rules may run at most this long. */
  maxIgnoreDays: 180,
  /**
   * Review date given to a setting that loosens the gate (Guidelines.reviewBy) when a person sets it without one,
   * and to every such setting found without a date when the review dates were introduced. At most maxIgnoreDays.
   */
  defaultReviewDays: 90,
  outboundTimeoutMs: 120_000,
} as const;
