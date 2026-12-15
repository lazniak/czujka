// SQLite schema. One file, WAL. Migrations are append-only: add a new entry, never edit an old one.
// Time columns are Unix milliseconds unless the name ends with _date (then YYYY-MM-DD text).

import type { Database } from "bun:sqlite";

// ---- SQL fragments for migration 2 (search helpers). Kept here so the migration text stays readable.
const ECO_OVERFLOW = "4611686018427387904"; // 1 << 62
const isCve = (x: string) => `(upper(${x}) GLOB 'CVE-[0-9][0-9][0-9][0-9]-[0-9]*' AND substr(${x}, 10) NOT GLOB '*[^0-9]*')`;
const ecosOf = (adv: string) =>
  `(SELECT coalesce(sum(DISTINCT coalesce(1 << b.bit, ${ECO_OVERFLOW})), 0) FROM affected a LEFT JOIN eco_bit b ON b.ecosystem = a.ecosystem WHERE a.advisory_id = ${adv})`;
const KEV_OF_ROW = "kev = EXISTS (SELECT 1 FROM adv_cve c JOIN kev k ON k.cve_id = c.cve WHERE c.rid = adv_search.rowid)";
const EPSS_OF_ROW = "epss = (SELECT max(e.score) FROM adv_cve c JOIN epss e ON e.cve_id = c.cve WHERE c.rid = adv_search.rowid)";
const SEV = (x: string) => `CASE ${x} WHEN 'critical' THEN 4 WHEN 'high' THEN 3 WHEN 'medium' THEN 2 WHEN 'low' THEN 1 ELSE 0 END`;
const upsertSearch = (r: string) => `INSERT INTO adv_search (id, sev, cvss, published, modified, malicious, source, cwe, ecos)
    VALUES (${r}.id, ${SEV(`${r}.severity`)}, ${r}.cvss_score, ${r}.published, ${r}.modified, ${r}.malicious, ${r}.source, nullif(${r}.cwe, '[]'), ${ecosOf(`${r}.id`)})
    ON CONFLICT(id) DO UPDATE SET sev = excluded.sev, cvss = excluded.cvss, published = excluded.published, modified = excluded.modified,
      malicious = excluded.malicious, source = excluded.source, cwe = excluded.cwe, ecos = excluded.ecos;`;
/** Rebuilds the CVE set of one advisory and its KEV/EPSS columns. */
const refreshCves = (adv: string) => `DELETE FROM adv_cve WHERE rid = (SELECT rowid FROM adv_search WHERE id = ${adv});
  INSERT OR IGNORE INTO adv_cve (rid, cve)
    SELECT s.rowid, upper(s.id) FROM adv_search s WHERE s.id = ${adv} AND ${isCve("s.id")}
    UNION SELECT s.rowid, upper(al.alias) FROM adv_search s JOIN alias al ON al.advisory_id = s.id
      WHERE s.id = ${adv} AND al.kind != 'related' AND ${isCve("al.alias")};
  UPDATE adv_search SET ${KEV_OF_ROW}, ${EPSS_OF_ROW} WHERE id = ${adv};`;

/**
 * Full-text index without a copy of the text (migration 6): the text lives in advisory (summary, details) and is
 * only tokenised here. contentless_unindexed keeps the UNINDEXED id column readable (readers select id), and
 * contentless_delete lets the importer delete by rowid. Needs SQLite 3.48+ (Bun bundles a newer one); older
 * SQLite keeps the full table from migration 1 (meta fts.format = "full").
 * Never rename this table: SQLite 3.53 renames every shadow table except %_content of a contentless_unindexed
 * table, which breaks it. It is created under its final name.
 */
export const FTS_COLUMNS = "id UNINDEXED, summary, details, packages, aliases";
export const FTS_CONTENTLESS = `content = '', contentless_delete = 1, contentless_unindexed = 1, tokenize = 'unicode61 remove_diacritics 2'`;
/** Name of the full-text table with the copied text while migration 6 moves its rows (meta fts.phase = "copy"). */
export const FTS_OLD = "advisory_fts_old";

/** True when this SQLite can create the contentless full-text table. */
export function supportsContentlessFts(db: Database): boolean {
  try {
    db.run(`CREATE VIRTUAL TABLE temp.czujka_fts_probe USING fts5(${FTS_COLUMNS}, ${FTS_CONTENTLESS})`);
    db.run("DROP TABLE temp.czujka_fts_probe");
    return true;
  } catch {
    return false;
  }
}

const setMeta = (db: Database, key: string, value: string) =>
  db.run("INSERT INTO meta (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value", [key, value]);

/**
 * Migration 6: advisory_fts without its copy of the text (about a third of a full database). An empty index is
 * replaced at once. A filled one is renamed to advisory_fts_old and the engine copies its rows into the new table
 * in small steps in the background (src/engine/search.ts, meta fts.phase "copy"); readers use the old table until
 * the copy is done, the importer already writes the new one.
 */
function ftsWithoutCopy(db: Database): void {
  if (!supportsContentlessFts(db)) {
    setMeta(db, "fts.format", "full");
    return;
  }
  const filled = !!db.query("SELECT 1 FROM advisory_fts LIMIT 1").get();
  if (filled) db.run(`ALTER TABLE advisory_fts RENAME TO ${FTS_OLD}`);
  else db.run("DROP TABLE advisory_fts");
  db.run(`CREATE VIRTUAL TABLE advisory_fts USING fts5(${FTS_COLUMNS}, ${FTS_CONTENTLESS})`);
  setMeta(db, "fts.format", "contentless");
  setMeta(db, "fts.phase", filled ? "copy" : "");
  setMeta(db, "fts.cursor", "");
}

/**
 * Last part of migration 6, run by openDb: once the engine has copied every row (meta fts.phase = "drop"), the old
 * table goes. A drop of several hundred megabytes holds the database for a second or two, so it happens at start
 * (before the panel, the API or a feed run need the event loop), not in a background step. The freed pages are
 * reused by later imports; `VACUUM` gives them back to the file system.
 */
export function finishFtsMigration(db: Database): number {
  const phase = db.query<{ value: string }, [string]>("SELECT value FROM meta WHERE key = ?").get("fts.phase")?.value;
  if (phase !== "drop") return 0;
  const t0 = performance.now();
  db.transaction(() => {
    db.run(`DROP TABLE IF EXISTS ${FTS_OLD}`);
    setMeta(db, "fts.phase", "");
  })();
  return performance.now() - t0;
}

export interface Migration {
  version: number;
  /** DDL and data changes, run in one transaction with the version bump. */
  sql?: string;
  /** Code step after sql, same transaction (for decisions SQL cannot make, e.g. what this SQLite supports). */
  run?: (db: Database) => void;
}

export const MIGRATIONS: ReadonlyArray<Migration> = [
  {
    version: 1,
    sql: `
CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT NOT NULL) WITHOUT ROWID;
CREATE TABLE setting (key TEXT PRIMARY KEY, value TEXT NOT NULL) WITHOUT ROWID;

-- ---------- public data (rebuildable from feeds) ----------
CREATE TABLE feed_state (
  feed_id TEXT PRIMARY KEY,
  source_id TEXT NOT NULL,
  label TEXT NOT NULL,
  url TEXT NOT NULL,
  enabled INTEGER NOT NULL DEFAULT 0,
  enabled_by TEXT,                       -- default | user | auto
  status TEXT NOT NULL DEFAULT 'never',  -- never | running | ok | error | stale | disabled
  etag TEXT,
  last_modified TEXT,
  sha256 TEXT,
  bytes INTEGER,
  records INTEGER NOT NULL DEFAULT 0,
  last_attempt_at INTEGER,
  last_success_at INTEGER,
  last_changed_at INTEGER,
  next_due_at INTEGER,
  interval_minutes INTEGER NOT NULL DEFAULT 360,
  error_code TEXT,
  error_detail TEXT,
  cursor TEXT                            -- adapter-private JSON (incremental position)
) WITHOUT ROWID;

CREATE TABLE advisory (
  id TEXT PRIMARY KEY,
  feed_id TEXT NOT NULL,
  source TEXT NOT NULL,
  summary TEXT,
  details TEXT,
  published INTEGER,
  modified INTEGER,
  withdrawn INTEGER,
  severity TEXT NOT NULL DEFAULT 'unknown',
  cvss_score REAL,
  cvss_vector TEXT,
  cwe TEXT NOT NULL DEFAULT '[]',        -- JSON array
  malicious INTEGER NOT NULL DEFAULT 0,
  raw_sha256 TEXT
) WITHOUT ROWID;
CREATE INDEX advisory_by_feed ON advisory(feed_id);
CREATE INDEX advisory_modified ON advisory(modified);
CREATE INDEX advisory_published ON advisory(published);
CREATE INDEX advisory_sev ON advisory(severity);

-- Which feeds carry an advisory (one GHSA record sits in several ecosystem dumps). An advisory is removed
-- only when no feed carries it any more.
CREATE TABLE advisory_feed (
  feed_id TEXT NOT NULL,
  advisory_id TEXT NOT NULL,
  PRIMARY KEY (feed_id, advisory_id)
) WITHOUT ROWID;
CREATE INDEX advisory_feed_adv ON advisory_feed(advisory_id);

CREATE TABLE alias (
  advisory_id TEXT NOT NULL,
  alias TEXT NOT NULL,
  kind TEXT NOT NULL DEFAULT 'alias',    -- alias | related | upstream
  PRIMARY KEY (advisory_id, alias)
) WITHOUT ROWID;
CREATE INDEX alias_alias ON alias(alias);

CREATE TABLE affected (
  id INTEGER PRIMARY KEY,
  advisory_id TEXT NOT NULL,
  ecosystem TEXT NOT NULL,
  ecosystem_full TEXT NOT NULL,
  name TEXT NOT NULL,
  purl TEXT,
  ranges TEXT NOT NULL DEFAULT '[]',     -- JSON OsvRange[]
  versions TEXT NOT NULL DEFAULT '[]',   -- JSON string[]
  fixed TEXT NOT NULL DEFAULT '[]'       -- JSON string[]
);
CREATE INDEX affected_pkg ON affected(ecosystem, name);
CREATE INDEX affected_adv ON affected(advisory_id);

CREATE TABLE reference (
  advisory_id TEXT NOT NULL,
  type TEXT NOT NULL,
  url TEXT NOT NULL,
  PRIMARY KEY (advisory_id, url)
) WITHOUT ROWID;

CREATE TABLE kev (
  cve_id TEXT PRIMARY KEY,
  vendor TEXT NOT NULL,
  product TEXT NOT NULL,
  name TEXT NOT NULL,
  date_added TEXT NOT NULL,
  due_date TEXT,
  ransomware INTEGER NOT NULL DEFAULT 0,
  required_action TEXT,
  notes TEXT
) WITHOUT ROWID;

CREATE TABLE epss (
  cve_id TEXT PRIMARY KEY,
  score REAL NOT NULL,
  percentile REAL NOT NULL,
  date TEXT NOT NULL
) WITHOUT ROWID;

CREATE TABLE eol_product (
  product TEXT PRIMARY KEY,
  label TEXT NOT NULL,
  category TEXT,
  aliases TEXT NOT NULL DEFAULT '[]',    -- JSON string[]
  link TEXT
) WITHOUT ROWID;

CREATE TABLE eol (
  product TEXT NOT NULL,
  cycle TEXT NOT NULL,
  label TEXT,
  release_date TEXT,
  eol_from TEXT,
  is_eol INTEGER NOT NULL DEFAULT 0,
  is_maintained INTEGER NOT NULL DEFAULT 1,
  lts INTEGER NOT NULL DEFAULT 0,
  latest TEXT,
  latest_date TEXT,
  link TEXT,
  PRIMARY KEY (product, cycle)
) WITHOUT ROWID;

CREATE TABLE euvd (
  euvd_id TEXT PRIMARY KEY,
  cve_id TEXT,
  description TEXT,
  published INTEGER,
  updated INTEGER,
  base_score REAL,
  exploited INTEGER NOT NULL DEFAULT 0,
  vendor TEXT,
  product TEXT
) WITHOUT ROWID;
CREATE INDEX euvd_cve ON euvd(cve_id);

CREATE TABLE cwe (
  id TEXT PRIMARY KEY,                   -- "CWE-79"
  name TEXT NOT NULL,
  description TEXT
) WITHOUT ROWID;

-- Full-text index for the explorer. Rows are written by the feed adapters together with the advisory.
CREATE VIRTUAL TABLE advisory_fts USING fts5(
  id UNINDEXED,
  summary,
  details,
  packages,
  aliases,
  tokenize = 'unicode61 remove_diacritics 2'
);

-- ---------- private data (never leaves the machine) ----------
CREATE TABLE project (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL,
  path TEXT UNIQUE,
  kind TEXT NOT NULL DEFAULT 'repo',     -- repo | system | ecosystem
  exposure TEXT NOT NULL DEFAULT 'internal',
  criticality TEXT NOT NULL DEFAULT 'normal',
  guidelines TEXT NOT NULL DEFAULT '{}',
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL,
  created_by TEXT NOT NULL,
  last_scan_at INTEGER,
  last_scan_status TEXT
) WITHOUT ROWID;

CREATE TABLE component (
  id INTEGER PRIMARY KEY,
  project_id TEXT NOT NULL REFERENCES project(id) ON DELETE CASCADE,
  ecosystem TEXT NOT NULL,
  name TEXT NOT NULL,
  version TEXT,
  spec TEXT,
  kind TEXT NOT NULL DEFAULT 'package',
  source_file TEXT NOT NULL,
  direct INTEGER NOT NULL DEFAULT 1,
  dev INTEGER NOT NULL DEFAULT 0,
  purl TEXT,
  first_seen INTEGER NOT NULL,
  last_seen INTEGER NOT NULL
);
CREATE UNIQUE INDEX component_uq ON component(project_id, ecosystem, name, ifnull(version, ''), source_file);
CREATE INDEX component_pkg ON component(ecosystem, name);

CREATE TABLE finding (
  id INTEGER PRIMARY KEY,
  project_id TEXT NOT NULL REFERENCES project(id) ON DELETE CASCADE,
  kind TEXT NOT NULL,                    -- vulnerability | malicious | eol | config
  key TEXT NOT NULL,
  ref_id TEXT NOT NULL,
  component TEXT,                        -- JSON snapshot
  severity TEXT NOT NULL,
  priority TEXT NOT NULL,
  due_at INTEGER,
  status TEXT NOT NULL DEFAULT 'open',   -- open | acknowledged | ignored | fixed
  confidence TEXT NOT NULL DEFAULT 'confirmed',
  fixed_version TEXT,
  reasons TEXT NOT NULL DEFAULT '[]',
  evidence TEXT NOT NULL DEFAULT '{}',
  first_seen INTEGER NOT NULL,
  last_seen INTEGER NOT NULL,
  resolved_at INTEGER,
  status_reason TEXT,
  status_until TEXT,
  UNIQUE (project_id, key)
);
CREATE INDEX finding_open ON finding(status, priority);
CREATE INDEX finding_ref ON finding(ref_id);

CREATE TABLE event (
  id INTEGER PRIMARY KEY,
  ts INTEGER NOT NULL,
  kind TEXT NOT NULL,
  level TEXT NOT NULL DEFAULT 'info',
  actor TEXT NOT NULL,
  code TEXT NOT NULL,
  data TEXT NOT NULL DEFAULT '{}'
);
CREATE INDEX event_kind_ts ON event(kind, ts);

CREATE TABLE notification (
  id INTEGER PRIMARY KEY,
  ts INTEGER NOT NULL,
  level TEXT NOT NULL,
  code TEXT NOT NULL,
  project_id TEXT,
  finding_id INTEGER,
  params TEXT NOT NULL DEFAULT '{}',
  read_at INTEGER,
  dedupe TEXT UNIQUE
);

CREATE TABLE saved_query (
  id INTEGER PRIMARY KEY,
  name TEXT NOT NULL,
  query TEXT NOT NULL,                   -- JSON: explorer filter state
  created_at INTEGER NOT NULL
);
`,
  },
  {
    // Search helpers (docs/research/wydajnosc-zapytan.md). Only DDL here, so the migration is instant even on a
    // 1 GB database; the engine fills adv_search in the background in small steps (meta "search.phase") and uses
    // the old queries until it is ready. Triggers keep every helper in sync with any writer from then on.
    version: 2,
    sql: `
-- Narrow copy of the advisory columns the explorer filters and sorts on (one row per advisory).
CREATE TABLE adv_search (
  id TEXT NOT NULL UNIQUE,
  fts INTEGER,                           -- advisory_fts rowid; NULL = not mapped yet, 0 = no FTS row
  sev INTEGER NOT NULL DEFAULT 0,        -- 0 unknown, 1 low, 2 medium, 3 high, 4 critical
  cvss REAL,
  published INTEGER,
  modified INTEGER,
  malicious INTEGER NOT NULL DEFAULT 0,
  source TEXT NOT NULL DEFAULT '',
  cwe TEXT,                              -- advisory.cwe, NULL when empty
  ecos INTEGER NOT NULL DEFAULT 0,       -- bit set of ecosystems (eco_bit); bit 62 = ecosystem without a bit
  kev INTEGER NOT NULL DEFAULT 0,        -- id or an alias is in KEV
  epss REAL                              -- highest EPSS of the id and aliases
);
CREATE INDEX adv_search_fts ON adv_search(fts);
CREATE INDEX adv_search_nofts ON adv_search(id) WHERE fts IS NULL;
CREATE INDEX adv_search_mod ON adv_search(modified, id);
CREATE INDEX adv_search_pub ON adv_search(published, id);
CREATE INDEX adv_search_sev ON adv_search(sev, cvss, id);
CREATE INDEX adv_search_epss ON adv_search(epss, id);
CREATE INDEX adv_search_kev ON adv_search(kev) WHERE kev = 1;

CREATE TABLE eco_bit (ecosystem TEXT PRIMARY KEY, bit INTEGER NOT NULL UNIQUE) WITHOUT ROWID;

-- CVE ids of an advisory (its id and aliases of kind alias/upstream), for KEV and EPSS.
CREATE TABLE adv_cve (rid INTEGER NOT NULL, cve TEXT NOT NULL, PRIMARY KEY (rid, cve)) WITHOUT ROWID;
CREATE INDEX adv_cve_cve ON adv_cve(cve);

INSERT OR REPLACE INTO meta (key, value) VALUES ('search.phase', 'fill'), ('search.cursor', '');

-- Warnings of the last scan (JSON ScanWarning[], at most 50). With last_scan_status "partial"/"error" they keep
-- the commit gate closed until a full scan succeeds (S-01, S-08).
ALTER TABLE project ADD COLUMN last_scan_warnings TEXT NOT NULL DEFAULT '[]';

CREATE TRIGGER adv_search_ai AFTER INSERT ON advisory BEGIN
  ${upsertSearch("new")}
  ${refreshCves("new.id")}
END;
CREATE TRIGGER adv_search_au AFTER UPDATE ON advisory BEGIN
  DELETE FROM adv_cve WHERE old.id != new.id AND rid = (SELECT rowid FROM adv_search WHERE id = old.id);
  DELETE FROM adv_search WHERE old.id != new.id AND id = old.id;
  ${upsertSearch("new")}
  ${refreshCves("new.id")}
END;
CREATE TRIGGER adv_search_ad AFTER DELETE ON advisory BEGIN
  DELETE FROM adv_cve WHERE rid = (SELECT rowid FROM adv_search WHERE id = old.id);
  DELETE FROM adv_search WHERE id = old.id;
END;

CREATE TRIGGER adv_search_affected_ai AFTER INSERT ON affected BEGIN
  INSERT INTO eco_bit (ecosystem, bit) SELECT new.ecosystem, (SELECT count(*) FROM eco_bit)
    WHERE NOT EXISTS (SELECT 1 FROM eco_bit WHERE ecosystem = new.ecosystem) AND (SELECT count(*) FROM eco_bit) < 62;
  UPDATE adv_search SET ecos = ecos | coalesce((SELECT 1 << bit FROM eco_bit WHERE ecosystem = new.ecosystem), ${ECO_OVERFLOW})
    WHERE id = new.advisory_id;
END;
CREATE TRIGGER adv_search_affected_ad AFTER DELETE ON affected BEGIN
  UPDATE adv_search SET ecos = ${ecosOf("old.advisory_id")} WHERE id = old.advisory_id;
END;
CREATE TRIGGER adv_search_affected_au AFTER UPDATE ON affected BEGIN
  INSERT INTO eco_bit (ecosystem, bit) SELECT new.ecosystem, (SELECT count(*) FROM eco_bit)
    WHERE NOT EXISTS (SELECT 1 FROM eco_bit WHERE ecosystem = new.ecosystem) AND (SELECT count(*) FROM eco_bit) < 62;
  UPDATE adv_search SET ecos = ${ecosOf("old.advisory_id")} WHERE id = old.advisory_id;
  UPDATE adv_search SET ecos = ${ecosOf("new.advisory_id")} WHERE id = new.advisory_id;
END;

CREATE TRIGGER adv_search_alias_ai AFTER INSERT ON alias WHEN new.kind != 'related' AND ${isCve("new.alias")} BEGIN
  ${refreshCves("new.advisory_id")}
END;
CREATE TRIGGER adv_search_alias_ad AFTER DELETE ON alias WHEN old.kind != 'related' AND ${isCve("old.alias")} BEGIN
  ${refreshCves("old.advisory_id")}
END;
CREATE TRIGGER adv_search_alias_au AFTER UPDATE ON alias BEGIN
  ${refreshCves("old.advisory_id")}
  ${refreshCves("new.advisory_id")}
END;

CREATE TRIGGER adv_search_kev_ai AFTER INSERT ON kev BEGIN
  UPDATE adv_search SET kev = 1 WHERE rowid IN (SELECT rid FROM adv_cve WHERE cve = new.cve_id);
END;
CREATE TRIGGER adv_search_kev_ad AFTER DELETE ON kev BEGIN
  UPDATE adv_search SET ${KEV_OF_ROW} WHERE rowid IN (SELECT rid FROM adv_cve WHERE cve = old.cve_id);
END;
CREATE TRIGGER adv_search_kev_au AFTER UPDATE ON kev BEGIN
  UPDATE adv_search SET ${KEV_OF_ROW} WHERE rowid IN (SELECT rid FROM adv_cve WHERE cve IN (old.cve_id, new.cve_id));
END;

-- No triggers on epss: the feed replaces 400k rows at once and per-row triggers made that 3-12x slower.
-- adv_search.epss is set when an advisory or alias is written and refreshed by the engine after an EPSS update.
`,
  },
  {
    // GitHub files malware in real packages (event-stream 3.3.6, ua-parser-js 0.7.29) as GHSA records with
    // CWE-506 "Embedded Malicious Code", not as MAL-*. They are malicious all the same. New imports set the flag
    // in the parser; this marks the rows already stored (triggers carry it into adv_search).
    version: 3,
    sql: `
UPDATE advisory SET malicious = 1 WHERE malicious = 0 AND cwe LIKE '%"CWE-506"%';
`,
  },
  {
    // Work orders: a person asks, from the panel, for a fix to be rolled out in a project. Coding agents of that
    // project pick them up (Claude Code hook, MCP list_orders / claim_order / complete_order). Private data.
    version: 4,
    sql: `
CREATE TABLE work_order (
  id INTEGER PRIMARY KEY,
  project_id TEXT NOT NULL REFERENCES project(id) ON DELETE CASCADE,
  finding_ids TEXT NOT NULL DEFAULT '[]',   -- JSON number[]
  title TEXT NOT NULL,
  ecosystem TEXT,
  name TEXT,
  version TEXT,
  target_version TEXT,
  note TEXT,
  status TEXT NOT NULL DEFAULT 'pending',   -- pending | claimed | done | failed | cancelled
  created_at INTEGER NOT NULL,
  created_by TEXT NOT NULL,
  claimed_at INTEGER,
  claimed_by TEXT,
  closed_at INTEGER,
  closed_by TEXT,
  result TEXT
);
CREATE INDEX work_order_status ON work_order(status, project_id);
`,
  },
  {
    // "Withdrawn by source": an advisory that vanished from every feed carrying it leaves a tombstone (id, source,
    // when, last summary, its packages for the narrowed re-match). A finding closed because its advisories were
    // withdrawn or vanished says so (fix_reason "advisory.withdrawn", withdrawn_at); every other closure keeps its
    // reason too (U-23 codes), so the panel and agents see why a finding is no longer open. When the advisory comes
    // back, the import removes the tombstone and the next match reopens the finding as usual.
    version: 5,
    sql: `
CREATE TABLE advisory_tombstone (
  id TEXT PRIMARY KEY,
  source TEXT NOT NULL,
  feed_id TEXT,
  vanished_at INTEGER NOT NULL,
  summary TEXT,
  aliases TEXT NOT NULL DEFAULT '[]',    -- JSON string[] (alias and upstream ids)
  packages TEXT NOT NULL DEFAULT '[]'    -- JSON [{ecosystem, name}] (bounded)
) WITHOUT ROWID;
CREATE INDEX advisory_tombstone_at ON advisory_tombstone(vanished_at);
ALTER TABLE finding ADD COLUMN fix_reason TEXT;      -- why a finding is fixed: version.changed, advisory.withdrawn, ...
ALTER TABLE finding ADD COLUMN withdrawn_at INTEGER; -- fix_reason advisory.withdrawn: when the source withdrew or dropped it
`,
  },
  {
    // Full-text index without its copy of the text, see ftsWithoutCopy(). Shortened MAL reports (osv-parse.ts
    // shortenMalDetails) reach existing rows through the same background copy.
    version: 6,
    run: ftsWithoutCopy,
  },
  {
    // Optional CVE-level feeds (off by default): NVD JSON 2.0 data feeds and CVE List V5. One row per CVE and feed.
    // They never create advisories or findings on their own: the engine reads them to fill CVSS, severity and CWE
    // that an advisory with a CVE id or alias lacks, and the technology check lists NVD CPE ranges as needs_review.
    version: 7,
    sql: `
CREATE TABLE cve_info (
  cve_id TEXT NOT NULL,
  feed_id TEXT NOT NULL,                 -- nvd | cvelist
  state TEXT,                            -- NVD vulnStatus (Analyzed, Rejected, ...) or CVE state (PUBLISHED, REJECTED)
  published INTEGER,
  modified INTEGER,
  cvss3_score REAL,
  cvss3_vector TEXT,
  cvss4_score REAL,
  cvss4_vector TEXT,
  cwe TEXT NOT NULL DEFAULT '[]',        -- JSON string[]
  summary TEXT,                          -- first sentence of the English description, at most 300 characters
  sig TEXT NOT NULL,                     -- hash of the stored fields and CPE rows (change detection)
  PRIMARY KEY (cve_id, feed_id)
) WITHOUT ROWID;
CREATE INDEX cve_info_feed ON cve_info(feed_id, cve_id);

-- Vulnerable CPE match criteria from NVD configurations (application part only, bounded per CVE). Used only by
-- the technology check, never for package findings.
CREATE TABLE cve_cpe (
  id INTEGER PRIMARY KEY,
  cve_id TEXT NOT NULL,
  vendor TEXT NOT NULL,
  product TEXT NOT NULL,
  version TEXT,                          -- exact version from the CPE name; NULL when "*"
  start_incl TEXT,
  start_excl TEXT,
  end_incl TEXT,
  end_excl TEXT
);
CREATE INDEX cve_cpe_product ON cve_cpe(product, vendor);
CREATE INDEX cve_cpe_cve ON cve_cpe(cve_id);
`,
  },
];

/** Tables that hold only public data. "Rebuild data" may drop them; nothing private is lost. */
export const PUBLIC_TABLES = ["advisory", "advisory_feed", "alias", "affected", "reference", "kev", "epss", "eol", "eol_product", "euvd", "cwe", "advisory_fts", "advisory_tombstone", "cve_info", "cve_cpe"] as const;

/** Tables that describe the user's machine. Never exported, never sent anywhere. */
export const PRIVATE_TABLES = ["project", "component", "finding", "event", "notification", "saved_query", "setting", "work_order"] as const;
