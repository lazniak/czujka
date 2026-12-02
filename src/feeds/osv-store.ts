// Prepared statements for advisory rows. One instance per import run (statements are cheap to create).
//
// advisory_fts keeps "id" UNINDEXED, so deleting by id would scan the whole index. We therefore set the
// FTS rowid ourselves to a 63-bit hash of the advisory id and delete by rowid. Readers keep using the id column.

import type { Db } from "../core/db.ts";
import type { ParsedOsv } from "./osv-parse.ts";

/** An advisory that can still raise a finding: not withdrawn and with at least one affected package. */
const ACTIVE = "a.withdrawn IS NULL AND EXISTS (SELECT 1 FROM affected x WHERE x.advisory_id = a.id)";

/** Same rule on a parsed record, before it is written. */
export function isActiveParsed(p: ParsedOsv): boolean {
  return p.advisory.withdrawn === null && p.affected.length > 0;
}

export function ftsRowid(id: string): bigint {
  const h = BigInt.asUintN(63, BigInt(Bun.hash.wyhash(id, 0x637a756a6bn)));
  return h === 0n ? 1n : h;
}

export class AdvisoryStore {
  private qHash;
  private qExists;
  private qUpsert;
  private qDelAlias;
  private qDelAffected;
  private qDelRef;
  private qDelFts;
  private qInsAlias;
  private qInsAffected;
  private qInsRef;
  private qInsFts;
  private qLink;
  private qUnlink;
  private qFeedCount;
  private qOtherFeeds;
  private qDelAdv;
  private qDelFeedLinks;
  private qSetFts;
  private qActive;
  private qActiveIn;

  constructor(private db: Db) {
    this.qHash = db.query<{ raw_sha256: string | null }, [string]>("SELECT raw_sha256 FROM advisory WHERE id = ?");
    this.qExists = db.query<{ id: string }, [string]>("SELECT id FROM advisory WHERE id = ?");
    this.qUpsert = db.query(
      `INSERT INTO advisory (id, feed_id, source, summary, details, published, modified, withdrawn, severity, cvss_score, cvss_vector, cwe, malicious, raw_sha256)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
       ON CONFLICT(id) DO UPDATE SET feed_id = excluded.feed_id, source = excluded.source, summary = excluded.summary, details = excluded.details,
         published = excluded.published, modified = excluded.modified, withdrawn = excluded.withdrawn, severity = excluded.severity,
         cvss_score = excluded.cvss_score, cvss_vector = excluded.cvss_vector, cwe = excluded.cwe, malicious = excluded.malicious, raw_sha256 = excluded.raw_sha256`,
    );
    this.qDelAlias = db.query("DELETE FROM alias WHERE advisory_id = ?");
    this.qDelAffected = db.query("DELETE FROM affected WHERE advisory_id = ?");
    this.qDelRef = db.query("DELETE FROM reference WHERE advisory_id = ?");
    this.qDelFts = db.query("DELETE FROM advisory_fts WHERE rowid = ?");
    this.qInsAlias = db.query("INSERT OR IGNORE INTO alias (advisory_id, alias, kind) VALUES (?, ?, ?)");
    this.qInsAffected = db.query("INSERT INTO affected (advisory_id, ecosystem, ecosystem_full, name, purl, ranges, versions, fixed) VALUES (?, ?, ?, ?, ?, ?, ?, ?)");
    this.qInsRef = db.query("INSERT OR IGNORE INTO reference (advisory_id, type, url) VALUES (?, ?, ?)");
    this.qInsFts = db.query("INSERT INTO advisory_fts (rowid, id, summary, details, packages, aliases) VALUES (?, ?, ?, ?, ?, ?)");
    this.qLink = db.query("INSERT OR IGNORE INTO advisory_feed (feed_id, advisory_id) VALUES (?, ?)");
    this.qUnlink = db.query("DELETE FROM advisory_feed WHERE feed_id = ? AND advisory_id = ?");
    this.qFeedCount = db.query<{ n: number }, [string]>("SELECT count(*) AS n FROM advisory_feed WHERE feed_id = ?");
    this.qOtherFeeds = db.query<{ n: number }, [string]>("SELECT count(*) AS n FROM advisory_feed WHERE advisory_id = ?");
    this.qDelAdv = db.query("DELETE FROM advisory WHERE id = ?");
    this.qDelFeedLinks = db.query("DELETE FROM advisory_feed WHERE advisory_id = ?");
    // adv_search (migration 2) gets its row from a trigger on advisory; the FTS rowid is only known here.
    this.qSetFts = db.query("UPDATE adv_search SET fts = ? WHERE id = ?");
    this.qActive = db.query<{ n: number }, [string]>(`SELECT 1 AS n FROM advisory a WHERE a.id = ? AND ${ACTIVE}`);
    this.qActiveIn = db.query<{ n: number }, [string, string]>(
      `SELECT 1 AS n FROM advisory_feed f JOIN advisory a ON a.id = f.advisory_id WHERE f.feed_id = ? AND f.advisory_id = ? AND ${ACTIVE}`,
    );
  }

  /** Ids of this feed's active advisories: carried by the feed, not withdrawn, at least one affected package. */
  activeIds(feedId: string): Set<string> {
    const out = new Set<string>();
    const q = this.db.query<{ id: string }, [string]>(`SELECT f.advisory_id AS id FROM advisory_feed f JOIN advisory a ON a.id = f.advisory_id WHERE f.feed_id = ? AND ${ACTIVE}`);
    for (const r of q.iterate(feedId)) out.add(r.id);
    return out;
  }

  activeCount(feedId: string): number {
    return this.db.query<{ n: number }, [string]>(`SELECT count(*) AS n FROM advisory_feed f JOIN advisory a ON a.id = f.advisory_id WHERE f.feed_id = ? AND ${ACTIVE}`).get(feedId)?.n ?? 0;
  }

  /** Active in any feed (used for records a dump links without rewriting). */
  isActive(id: string): boolean {
    return !!this.qActive.get(id);
  }

  isActiveIn(feedId: string, id: string): boolean {
    return !!this.qActiveIn.get(feedId, id);
  }

  /** Stored hash of the raw record; undefined when the advisory does not exist. */
  hash(id: string): string | null | undefined {
    const row = this.qHash.get(id);
    return row ? row.raw_sha256 : undefined;
  }

  feedIds(feedId: string): Set<string> {
    const out = new Set<string>();
    for (const r of this.db.query<{ advisory_id: string }, [string]>("SELECT advisory_id FROM advisory_feed WHERE feed_id = ?").iterate(feedId)) out.add(r.advisory_id);
    return out;
  }

  count(feedId: string): number {
    return this.qFeedCount.get(feedId)?.n ?? 0;
  }

  /** Writes one advisory with all child rows. Returns "added" or "changed". */
  upsert(feedId: string, p: ParsedOsv, sha: string): "added" | "changed" {
    const a = p.advisory;
    const existed = !!this.qExists.get(a.id);
    const rowid = ftsRowid(a.id);
    if (existed) {
      this.qDelAlias.run(a.id);
      this.qDelAffected.run(a.id);
      this.qDelRef.run(a.id);
    }
    this.qDelFts.run(rowid); // also clears a (very unlikely) hash collision left by another id
    this.qUpsert.run(
      a.id, feedId, a.source, a.summary, a.details, a.published, a.modified, a.withdrawn, a.severity,
      a.cvssScore, a.cvssVector, JSON.stringify(a.cwe), a.malicious ? 1 : 0, sha,
    );
    for (const al of p.aliases) this.qInsAlias.run(al.advisoryId, al.alias, al.kind);
    for (const af of p.affected) {
      this.qInsAffected.run(af.advisoryId, af.ecosystem, af.ecosystemFull, af.name, af.purl, JSON.stringify(af.ranges), JSON.stringify(af.versions), JSON.stringify(af.fixed));
    }
    for (const r of p.references) this.qInsRef.run(r.advisoryId, r.type, r.url);
    this.qInsFts.run(rowid, a.id, a.summary ?? "", a.details ?? "", p.ftsPackages, p.ftsAliases);
    this.qSetFts.run(rowid, a.id);
    this.qLink.run(feedId, a.id);
    return existed ? "changed" : "added";
  }

  link(feedId: string, id: string): void {
    this.qLink.run(feedId, id);
  }

  /** Detaches an advisory from one feed and deletes it when no feed carries it. Returns true when deleted. */
  unlink(feedId: string, id: string): boolean {
    this.qUnlink.run(feedId, id);
    if ((this.qOtherFeeds.get(id)?.n ?? 0) > 0) return false;
    this.remove(id);
    return true;
  }

  remove(id: string): void {
    this.qDelAlias.run(id);
    this.qDelAffected.run(id);
    this.qDelRef.run(id);
    this.qDelFts.run(ftsRowid(id));
    this.qDelFeedLinks.run(id);
    this.qDelAdv.run(id);
  }
}
