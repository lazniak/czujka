// U-11: a cache folder outside the data folder is checked right before every use, not once per ten minutes.
//
// Two levels. The quick check runs before each download, after it, and before a cached file is read for import: it
// costs a few lstat calls and two handle opens, no program. It takes the identity of the folder and of feeds in it
// (volume serial and file index, i.e. dev and ino, plus the change time of the root, which Windows and POSIX move
// whenever an entry is added, removed or renamed in it and whenever its owner or rights change), checks that neither
// is a link and that their open handles point to the expected path (no junction above, no share), and lists the names
// at both levels. The full inspection (platform/harden.ts verifyCacheDir: owners and rights as SIDs, read by a
// program) runs only when that identity differs from the one it last passed, and at least every 10 minutes; its
// fingerprint of owners and rights is kept with the identity. A failure of either stops the run with
// feed.cache_insecure and is never cached.
//
// Writes: the feeds folder is pinned for the whole run (localpath.ts openVerifiedDir: while the handle is open,
// Windows refuses to rename or delete it or any folder above it), every file the download writes is checked by its
// open descriptor (checkOpenFile: same file as the expected path, reached without a link or share), and so is every
// cached file before its bytes are read for import.

import { lstatSync, opendirSync } from "node:fs";
import { join, normalize } from "node:path";
import { FEEDS_SUBDIR, isBadWinName, isFeedsDirName, isOwnFeedFile } from "../core/cache-layout.ts";
import { checkOpenFile, openVerifiedDir, type VerifiedDir } from "../core/localpath.ts";
import { CzujkaError } from "../core/types.ts";

const WIN = process.platform === "win32";
/** A passed full inspection is trusted at most this long, even when nothing visible changed. */
export const CACHE_VERIFY_TTL_MS = 10 * 60_000;
/** Names read per level by the quick check before it gives up (the full inspection lists foreign entries). */
const QUICK_MAX_NAMES = 20_000;

/** What the full inspection returns (platform/harden.ts CacheVerdict; tests pass a subset). */
export interface CacheVerdict {
  ok: boolean;
  insecure: string[];
  foreign?: string[];
  foreignCount?: number;
  fingerprint?: string;
}

/** The part of the guard an adapter run uses (adapter.ts). */
export interface CacheCheck {
  /** Quick check; the full inspection when the folder changed or the last one is old. Throws feed.cache_insecure. */
  check(stage: string): Promise<void>;
  /** Quick check only: any change since the last full inspection is a refusal (feed.cache_insecure). */
  checkSync(stage: string): void;
  /** Descriptor fd, opened by path, is the file at `path` in the checked folder. Throws feed.cache_insecure. */
  checkFile(fd: number, path: string, stage: string): void;
  /** After our own write into feeds: its new change time is ours. */
  wrote(): void;
}

export interface CacheGuardOptions {
  /** The cache folder when it lies outside the data folder, else null (the data folder is tightened at start). */
  root(): string | null;
  /** Full inspection (the daemon passes verifyCacheDir). Without it only the quick check runs. */
  verify?: (dir: string) => Promise<CacheVerdict>;
  /** A refusal, for the audit log (once per refusal). */
  onInsecure(paths: string[], stage: string): void;
  /** Foreign entries in the folder (a warning), called when the list changes. */
  onForeign(paths: string[], count: number): void;
  now?: () => number;
  ttlMs?: number;
}

interface Identity {
  /** dev:ino of the root. */
  root: string;
  /** ctime of the root (moves when an entry is added, removed or renamed in it, or its owner or rights change). */
  rootTime: string;
  /** dev:ino of feeds, "" when it does not exist. */
  feeds: string;
  /** ctime of feeds (moves with every download: refreshed by wrote()). */
  feedsTime: string;
  /** Names at both levels that are not Czujka's own, sorted. */
  foreign: string;
}

interface Verified {
  root: string;
  id: Identity;
  at: number;
  fingerprint: string;
}

function insecure(paths: string[]): CzujkaError {
  return new CzujkaError("feed.cache_insecure", 409, { paths: paths.slice(0, 5) });
}

/** Names in dir, sorted into own and foreign; links and bad names among them are refusals. */
function names(dir: string, own: (name: string, dir: boolean, file: boolean) => boolean): { foreign: string[]; bad: string[]; ownNames: string[] } {
  const out = { foreign: [] as string[], bad: [] as string[], ownNames: [] as string[] };
  const d = opendirSync(dir);
  try {
    let n = 0;
    for (let ent = d.readSync(); ent !== null; ent = d.readSync()) {
      if (++n > QUICK_MAX_NAMES) {
        out.bad.push(`${dir} (more than ${QUICK_MAX_NAMES} entries)`);
        break;
      }
      if (WIN && isBadWinName(ent.name)) out.bad.push(`${join(dir, ent.name)} (name)`);
      else if (ent.isSymbolicLink()) out.bad.push(`${join(dir, ent.name)} (link)`);
      else if (own(ent.name, ent.isDirectory(), ent.isFile())) out.ownNames.push(ent.name);
      else out.foreign.push(ent.name);
    }
  } finally {
    d.closeSync();
  }
  return out;
}

/** The quick check: identity of the folder, or a refusal (CzujkaError feed.cache_insecure). */
function identify(root: string): Identity {
  let st;
  try {
    st = lstatSync(root, { bigint: true });
  } catch {
    throw insecure([`${root} (missing)`]);
  }
  if (st.isSymbolicLink() || !st.isDirectory()) throw insecure([`${root} (link)`]);
  const handle = (p: string) => {
    try {
      openVerifiedDir(p).close();
    } catch (e) {
      throw insecure([`${p} (${e instanceof CzujkaError ? e.code : "unreadable"})`]);
    }
  };
  handle(root);
  const top = names(root, (n, dir) => dir && isFeedsDirName(n));
  const id: Identity = { root: `${st.dev}:${st.ino}`, rootTime: String(st.ctimeNs), feeds: "", feedsTime: "", foreign: "" };
  const foreign = [...top.foreign];
  const bad = [...top.bad];
  const feeds = join(root, FEEDS_SUBDIR);
  if (top.ownNames.length > 0) {
    let f;
    try {
      f = lstatSync(feeds, { bigint: true });
    } catch {
      throw insecure([`${feeds} (unreadable)`]);
    }
    if (f.isSymbolicLink() || !f.isDirectory()) throw insecure([`${feeds} (link)`]);
    handle(feeds);
    const inner = names(feeds, (n, _dir, file) => file && isOwnFeedFile(n));
    bad.push(...inner.bad);
    foreign.push(...inner.foreign.map((n) => `${FEEDS_SUBDIR}/${n}`));
    id.feeds = `${f.dev}:${f.ino}`;
    id.feedsTime = String(f.ctimeNs);
  }
  if (bad.length) throw insecure(bad);
  id.foreign = foreign.sort().join("\n");
  return id;
}

/** all: nothing changed; write: only our own write into feeds (its time); mkdir: we just created feeds in the root. */
type Level = "all" | "write" | "mkdir";
const sameId = (a: Identity, b: Identity, level: Level) =>
  a.root === b.root &&
  a.foreign === b.foreign &&
  (level === "mkdir" || (a.rootTime === b.rootTime && a.feeds === b.feeds && (level === "write" || a.feedsTime === b.feedsTime)));

export class CacheGuard implements CacheCheck {
  private verified: Verified | null = null;
  private lastForeign = "";
  private readonly now: () => number;
  private readonly ttl: number;

  constructor(private o: CacheGuardOptions) {
    this.now = o.now ?? Date.now;
    this.ttl = o.ttlMs ?? CACHE_VERIFY_TTL_MS;
  }

  /** The guarded folder, or null when the cache lies in the data folder (nothing to check). */
  active(): string | null {
    return this.o.root();
  }

  private fail(paths: string[], stage: string): never {
    this.verified = null;
    this.o.onInsecure(paths.slice(0, 5), stage);
    throw insecure(paths);
  }

  private quick(root: string, stage: string): Identity {
    try {
      return identify(root);
    } catch (e) {
      const paths = e instanceof CzujkaError && Array.isArray((e.data as { paths?: unknown })?.paths) ? ((e.data as { paths: string[] }).paths) : [`${root} (${(e as Error).message})`];
      return this.fail(paths, stage);
    }
  }

  async check(stage: string): Promise<void> {
    const root = this.o.root();
    if (root === null) return;
    const id = this.quick(root, stage);
    const v = this.verified;
    if (v && v.root === root && sameId(v.id, id, "all") && this.now() - v.at < this.ttl) return;
    if (!this.o.verify) {
      this.verified = { root, id, at: this.now(), fingerprint: "" };
      return;
    }
    const verdict = await this.o.verify(root);
    if (!verdict.ok) return this.fail(verdict.insecure.length ? verdict.insecure : [root], stage);
    // Taken again: a change during the inspection (it runs for a while) is not covered by its verdict.
    const after = this.quick(root, stage);
    if (!sameId(id, after, "all")) return this.fail([`${root} (changed during the check)`], stage);
    this.verified = { root, id: after, at: this.now(), fingerprint: verdict.fingerprint ?? "" };
    const foreign = (verdict.foreign ?? []).join("\n");
    if (foreign !== this.lastForeign) {
      this.lastForeign = foreign;
      if (foreign) this.o.onForeign(verdict.foreign ?? [], verdict.foreignCount ?? verdict.foreign?.length ?? 0);
    }
  }

  checkSync(stage: string): void {
    const root = this.o.root();
    if (root === null) return;
    const id = this.quick(root, stage);
    const v = this.verified;
    if (!v || v.root !== root || !sameId(v.id, id, "all")) this.fail([`${root} (changed since the check)`], stage);
  }

  checkFile(fd: number, path: string, stage: string): void {
    const root = this.o.root();
    if (root === null) return;
    try {
      checkOpenFile(fd, path);
    } catch (e) {
      this.fail([`${path} (${e instanceof CzujkaError ? e.code : "unreadable"})`], stage);
    }
  }

  /** created: we have just created feeds in the checked root (the first run), so the root's time moved too. */
  wrote(created = false): void {
    const v = this.verified;
    const root = this.o.root();
    if (!v || root === null || v.root !== root) return;
    let id: Identity;
    try {
      id = identify(root);
    } catch {
      this.verified = null; // the next check refuses with the reason
      return;
    }
    // Only the change time of feeds may move by our own write; anything else waits for the full inspection.
    if (sameId(v.id, id, created ? "mkdir" : "write")) v.id = id;
    else this.verified = null;
  }

  /**
   * For the cleanup, which only deletes own file names in feeds: true when the quick check passes (no link, no
   * junction, handles where expected) and nothing but our own writes changed since the last full inspection, if any.
   * Never throws.
   */
  safe(): boolean {
    const root = this.o.root();
    if (root === null) return true;
    try {
      const id = identify(root);
      const v = this.verified;
      return !v || v.root !== root || sameId(v.id, id, "write");
    } catch {
      return false;
    }
  }

  /**
   * Pins the feeds folder (and so every folder above it) for a run; close() when the run ends. Without a pin
   * (POSIX, another program holds the folder) the checks before each use still apply.
   */
  pin(): VerifiedDir {
    const root = this.o.root();
    const none: VerifiedDir = { pinned: false, close() {} };
    if (root === null) return none;
    try {
      return openVerifiedDir(normalize(join(root, FEEDS_SUBDIR)), { pin: true });
    } catch {
      return none; // the checks report it
    }
  }
}
