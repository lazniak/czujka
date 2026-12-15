// A database file at schema version 5 (full-text table with a copy of the text), filled with synthetic advisories
// shaped like the live data: mostly malicious npm packages with the ossf template text, the rest longer prose.
// Used by the migration 6 test and by bench-fts-size.ts.

import { Database } from "bun:sqlite";
import { MIGRATIONS } from "../../src/core/schema.ts";
import { ftsRowid } from "../../src/feeds/osv-store.ts";

const WORDS = Array.from({ length: 6000 }, (_, i) => {
  const s = (i * 2654435761) >>> 0;
  return s.toString(36).slice(0, 3 + (i % 7));
});

function rng(seed: number): () => number {
  let x = seed >>> 0 || 1;
  return () => {
    x ^= x << 13;
    x ^= x >>> 17;
    x ^= x << 5;
    return (x >>> 0) / 4294967296;
  };
}

function prose(r: () => number, chars: number): string {
  const out: string[] = [];
  let n = 0;
  while (n < chars) {
    const w = WORDS[Math.floor(Math.pow(r(), 2.2) * WORDS.length)]!;
    out.push(w);
    n += w.length + 1;
  }
  return out.join(" ");
}

export const MAL_TEMPLATE = (name: string, hash: string) =>
  `\n---\n_-= Per source details. Do not edit below this line.=-_\n\n## Source: amazon-inspector (${hash})\nThis package appears to be part of the tea.xyz token reward campaign that flooded npm. These packages typically contain autopublish scripts (auto.js, autopublish.js, autopublish2.js, autopublish3.js) designed to automatically generate and publish derivative packages with randomized names to inflate developer reputation scores for tea protocol token rewards. The malicious payload in ${name} modifies package.json to remove private flags.\n`;

export interface V4Options {
  advisories: number;
  /** Share of malicious (MAL-*) records, the live database has about two thirds. */
  malShare?: number;
  /** Records whose full-text row has an automatic rowid (written by an older importer). */
  legacy?: number;
}

export const advId = (i: number, mal: boolean) => (mal ? `MAL-2025-${100000 + i}` : `GHSA-${(i * 7919).toString(36).padStart(4, "0").slice(-4)}-${i.toString(36).padStart(4, "0")}-test`);

/** Creates `file` at schema version 5 and fills it. Returns the ids written. */
export function buildV4Db(file: string, o: V4Options): { ids: string[]; mal: string[] } {
  const db = new Database(file, { create: true, readwrite: true });
  db.run("PRAGMA journal_mode = WAL");
  db.run("PRAGMA synchronous = OFF");
  for (const m of MIGRATIONS) {
    if (m.version > 5) break;
    db.transaction(() => {
      if (m.sql) db.run(m.sql);
      m.run?.(db);
      db.run(`PRAGMA user_version = ${m.version}`);
    })();
  }
  const r = rng(42);
  const ids: string[] = [];
  const mal: string[] = [];
  const malShare = o.malShare ?? 0.67;
  const legacy = o.legacy ?? 0;
  const insAdv = db.query(
    "INSERT INTO advisory (id, feed_id, source, summary, details, published, modified, severity, cwe, malicious, raw_sha256) VALUES (?, 'osv:npm', ?, ?, ?, ?, ?, ?, ?, ?, ?)",
  );
  const insAff = db.query("INSERT INTO affected (advisory_id, ecosystem, ecosystem_full, name, ranges, versions, fixed) VALUES (?, 'npm', 'npm', ?, ?, ?, '[]')");
  const insAlias = db.query("INSERT INTO alias (advisory_id, alias, kind) VALUES (?, ?, 'alias')");
  const insFeed = db.query("INSERT INTO advisory_feed (feed_id, advisory_id) VALUES ('osv:npm', ?)");
  const insFtsAuto = db.query("INSERT INTO advisory_fts (id, summary, details, packages, aliases) VALUES (?, ?, ?, ?, ?)");
  const insFts = db.query("INSERT INTO advisory_fts (rowid, id, summary, details, packages, aliases) VALUES (?, ?, ?, ?, ?, ?)");
  const rows: Array<{ id: string; isMal: boolean; summary: string; details: string; pkg: string; alias: string | null }> = [];
  for (let i = 0; i < o.advisories; i++) {
    const isMal = r() < malShare;
    const id = advId(i, isMal);
    const pkg = `${prose(r, 6).replace(/ /g, "-")}-${i.toString(36)}`;
    const hash = Array.from({ length: 64 }, () => "0123456789abcdef"[Math.floor(r() * 16)]).join("");
    const summary = isMal ? `Malicious code in ${pkg} (npm)` : prose(r, 60);
    const details = isMal ? (i % 3 === 0 ? `The package ${pkg} was found to contain malicious code.` : MAL_TEMPLATE(pkg, hash)) : prose(r, 600 + Math.floor(r() * 1800));
    const alias = isMal ? null : `CVE-2025-${String(10000 + i)}`;
    rows.push({ id, isMal, summary, details, pkg, alias });
    ids.push(id);
    if (isMal) mal.push(id);
  }
  db.transaction(() => {
    rows.forEach((x, i) => {
      insAdv.run(x.id, x.isMal ? "MAL" : "GHSA", x.summary, x.details, 1_700_000_000_000 + i * 1000, 1_750_000_000_000 + i * 1000, x.isMal ? "critical" : "high", x.isMal ? '["CWE-506"]' : "[]", x.isMal ? 1 : 0, "f".repeat(64));
      insAff.run(x.id, x.pkg, JSON.stringify(x.isMal ? [] : [{ type: "SEMVER", events: [{ introduced: "0" }, { fixed: "1.2.3" }] }]), x.isMal ? '["1.0.0"]' : "[]");
      if (x.alias) insAlias.run(x.id, x.alias);
      insFeed.run(x.id);
    });
    // older importer: automatic rowids first (small numbers), then the hashed ones
    rows.forEach((x, i) => {
      if (i < legacy) insFtsAuto.run(x.id, x.summary, x.details, `npm/${x.pkg}`, x.alias ?? "");
    });
    rows.forEach((x, i) => {
      if (i >= legacy) insFts.run(ftsRowid(x.id), x.id, x.summary, x.details, `npm/${x.pkg}`, x.alias ?? "");
    });
  })();
  db.run("PRAGMA wal_checkpoint(TRUNCATE)");
  db.close();
  return { ids, mal };
}
