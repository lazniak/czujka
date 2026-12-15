// U-11: what Czujka itself keeps in a cache folder. The feeds module writes only <cache>/feeds/<own file>; the
// platform layer inspects exactly these entries (owner, rights, links) and lists everything else as foreign.
// One definition for both, so the cleanup, the inspection and the downloads agree on what is ours.

/** The only folder Czujka creates in the cache folder. */
export const FEEDS_SUBDIR = "feeds";
/**
 * A finished download in <cache>/feeds. Also the optional CVE feeds' files: nvdcve-2.0-<year>.json.gz,
 * nvdcve-2.0-modified.json.gz, cvelist-baseline.zip, cvelist-delta.zip, cvelist-delta-prev.zip and the extracted
 * cvelist-baseline-inner.zip (test/feeds/cvefeeds.test.ts checks them; downloadGuarded refuses any other name).
 */
export const OWN_FILE = /^[a-z0-9][a-z0-9_.-]{0,120}\.(zip|json|csv|gz)$/;
/** A download in progress (outbound.ts: <name>.tmp-<pid>-<8 hex>). */
export const TMP_FILE = /^([a-z0-9][a-z0-9_.-]{0,120}\.(?:zip|json|csv|gz))\.tmp-\d+-[0-9a-f]{8}$/;

const WIN = process.platform === "win32";

/** Whether name (a direct entry of the cache folder) is the feeds folder. Windows names ignore letter case. */
export function isFeedsDirName(name: string): boolean {
  return WIN ? name.toLowerCase() === FEEDS_SUBDIR : name === FEEDS_SUBDIR;
}

/** Whether name (a direct entry of <cache>/feeds) is a file Czujka writes there. Always lowercase, as written. */
export function isOwnFeedFile(name: string): boolean {
  return OWN_FILE.test(name) || TMP_FILE.test(name);
}

/** Windows drops a trailing dot or space, so such a name is another file than the one the tools see (U-11b). */
export function isBadWinName(name: string): boolean {
  return /[. ]$/.test(name);
}
