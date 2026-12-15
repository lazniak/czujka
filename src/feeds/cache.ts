// Download cache of the feeds module: <cache>/feeds. Re-creatable data only (the database holds the result).
// LRU by mtime (a cache hit touches the file), size and age limits from settings, orphaned temp files
// older than an hour removed. Only our own, known file names in our own sub-folder are ever deleted.

import { mkdirSync, readdirSync, statSync, unlinkSync } from "node:fs";
import { join } from "node:path";
import { OWN_FILE, TMP_FILE } from "../core/cache-layout.ts";
const TMP_MAX_AGE_MS = 3_600_000;
/** Cleanup goes down to this share of the limit, so it does not run again on the next download. */
const LOW_WATER = 0.9;

export interface CacheLimits {
  maxBytes: number;
  maxAgeMs: number;
}

export class FeedCache {
  private held = new Set<string>();

  constructor(
    private dirOf: () => string,
    private limits: () => CacheLimits,
    private now: () => number = Date.now,
    /**
     * U-11: false while the cache folder outside the data folder fails its quick check (swapped for a link,
     * changed since the last inspection): then nothing is listed and nothing deleted, so a cleanup never follows a
     * swapped folder elsewhere. Called before every listing.
     */
    private safe: () => boolean = () => true,
  ) {}

  dir(): string {
    const d = this.dirOf();
    mkdirSync(d, { recursive: true });
    return d;
  }

  /** The folder, without creating it (U-11: created only after the cache folder passed its check). */
  path(): string {
    return this.dirOf();
  }

  /** Marks a file (and its temp siblings) as in use until release(). */
  hold(file: string): void {
    this.held.add(file);
  }

  releaseAll(): void {
    this.held.clear();
  }

  private isHeld(path: string): boolean {
    return this.held.has(path);
  }

  private list(): Array<{ path: string; name: string; bytes: number; mtime: number; tmpOf: string | null }> {
    const d = this.dirOf();
    if (!this.safe()) return [];
    let names: string[];
    try {
      names = readdirSync(d);
    } catch {
      return [];
    }
    const out = [];
    for (const name of names) {
      const tmp = TMP_FILE.exec(name);
      if (!tmp && !OWN_FILE.test(name)) continue;
      const path = join(d, name);
      try {
        const st = statSync(path);
        if (!st.isFile()) continue;
        out.push({ path, name, bytes: st.size, mtime: st.mtimeMs, tmpOf: tmp ? join(d, tmp[1]!) : null });
      } catch {
        // vanished meanwhile
      }
    }
    return out;
  }

  info(): { dir: string; bytes: number; files: number; maxBytes: number } {
    const files = this.list();
    return { dir: this.dirOf(), bytes: files.reduce((s, f) => s + f.bytes, 0), files: files.length, maxBytes: this.limits().maxBytes };
  }

  clean(opts: { all?: boolean } = {}): { removedFiles: number; freedBytes: number } {
    const now = this.now();
    const { maxBytes, maxAgeMs } = this.limits();
    let removedFiles = 0;
    let freedBytes = 0;
    const drop = (f: { path: string; bytes: number }) => {
      try {
        unlinkSync(f.path);
        removedFiles++;
        freedBytes += f.bytes;
        return true;
      } catch {
        return false; // locked or gone: try next time
      }
    };
    let files = this.list();
    // 1. orphaned temp files (a running download holds its target name)
    for (const f of files) {
      if (f.tmpOf && !this.isHeld(f.tmpOf) && now - f.mtime > TMP_MAX_AGE_MS) drop(f);
    }
    files = this.list().filter((f) => !f.tmpOf && !this.isHeld(f.path));
    if (opts.all) {
      for (const f of files) drop(f);
      return { removedFiles, freedBytes };
    }
    // 2. too old
    const young = [];
    for (const f of files) {
      if (now - f.mtime > maxAgeMs) drop(f);
      else young.push(f);
    }
    // 3. least recently used until under the low-water mark
    let total = this.list().reduce((s, f) => s + f.bytes, 0);
    if (total > maxBytes) {
      young.sort((a, b) => a.mtime - b.mtime);
      for (const f of young) {
        if (total <= maxBytes * LOW_WATER) break;
        if (drop(f)) total -= f.bytes;
      }
    }
    return { removedFiles, freedBytes };
  }
}
