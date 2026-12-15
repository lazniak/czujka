// S-12: the data folder holds the access token, the database and the tray script that runs at logon. Only the
// current user (and the system) may write there; otherwise another local account could plant a script or read
// the token.
//
// Windows: icacls with SIDs only (names are localised): inheritance off, full control for SYSTEM (S-1-5-18),
// Administrators (S-1-5-32-544) and the user (SID from whoami), then the ACL is read back as SIDs and any other
// account that may write is removed. POSIX: folders 0700, files 0600, owner must be us.
// N-11: owners too. The folders and run/token, data/czujka.db, service.json, install.json must be owned by the user,
// Administrators or SYSTEM (an owner can always give itself rights back). A token owned by anyone else is removed
// and created anew (another account may know it); any other foreign owner stops the start.
// Failures are reported to the caller (logged and recorded as a security event); only a folder that others can
// still write to after all of that stops the daemon (daemon.home_insecure).

import { createHash, randomBytes } from "node:crypto";
import { chmodSync, existsSync, lstatSync, mkdirSync, opendirSync, readFileSync, renameSync, statSync, unlinkSync, writeFileSync } from "node:fs";
import { basename, dirname, join, normalize, win32 } from "node:path";
import { FEEDS_SUBDIR, isBadWinName, isFeedsDirName, isOwnFeedFile, OWN_FILE, TMP_FILE } from "../core/cache-layout.ts";
import { assertLocalPath, resolveLocalPath } from "../core/localpath.ts";
import type { Paths } from "../core/paths.ts";
import { CzujkaError } from "../core/types.ts";
import { appDir } from "./app-files.ts";
import type { PlatformEnv } from "./env.ts";
import { psArgs, systemRoot, windowsPowerShell } from "./env.ts";
import type { Runner } from "./runner.ts";

export const SID_SYSTEM = "S-1-5-18";
export const SID_ADMINISTRATORS = "S-1-5-32-544";
/** CREATOR OWNER and OWNER RIGHTS stand for the owner (us); TrustedInstaller never appears in a user folder. */
const OWNER_PLACEHOLDERS = new Set(["S-1-3-0", "S-1-3-4"]);

/** FileSystemRights bits that allow changing the folder or its contents. */
const WRITE_MASK = 0x2 | 0x4 | 0x10 | 0x40 | 0x100 | 0x10000 | 0x40000 | 0x80000 | 0x10000000 | 0x40000000;

export interface HardenResult {
  /** What was done, for the log. */
  actions: string[];
  /** Steps that failed (the start goes on unless `insecure` is non-empty). */
  errors: string[];
  /** Folders or files other accounts can still write to, or own: the daemon refuses to start. */
  insecure: string[];
  /** N-11: run/token was owned by another account and has been removed (a new one is created): a security event. */
  tokenReset?: boolean;
}

/** N-11: an owner that may own our files: the user, Administrators (an admin account creates files owned by the group) or SYSTEM. */
export function ownerAllowed(sid: string, userSid: string): boolean {
  return sid === userSid || sid === SID_ADMINISTRATORS || sid === SID_SYSTEM;
}

/** Files whose owner is checked (N-11): token, database, service and install records. */
export function ownedFiles(paths: Paths): string[] {
  return [paths.tokenFile, paths.db, join(paths.home, "service.json"), join(paths.home, "install.json")];
}

/** Removes run/token (another account owns it and may know it); ensureToken then creates a new one. */
function dropToken(paths: Paths, r: HardenResult, owner: string): void {
  try {
    unlinkSync(paths.tokenFile);
    r.tokenReset = true;
    r.actions.push(`token: owned by ${owner}, removed (a new one is created)`);
  } catch (e) {
    r.insecure.push(`${paths.tokenFile} (owner ${owner}, cannot be removed: ${(e as Error).message})`);
  }
}

function sys32(env: PlatformEnv, exe: string): string {
  return win32.join(systemRoot(env), "System32", exe);
}

/** "host\\user","S-1-5-21-..." from `whoami /user /fo csv /nh`. */
export function parseWhoamiSid(stdout: string): string | null {
  const m = /"(S-1-5-[0-9-]+)"\s*$/m.exec(stdout.trim());
  return m ? m[1]! : null;
}

export interface AclEntry {
  path: string;
  sid: string;
  allow: boolean;
  rights: number;
}

/**
 * A path field of the listing. The scripts print paths as "b64:" + Base64 of the UTF-8 bytes: Windows PowerShell
 * writes redirected output in the console code page (852 on Polish, 437 on English, 850 on German Windows), which
 * turns "ł", "ü" or "Ω" into "?" and made a folder with such a name look like another one (U-11, any language).
 * A plain field (older listings, tests) is taken as is.
 */
export function decodeListedPath(field: string): string {
  if (!field.startsWith("b64:")) return field;
  return Buffer.from(field.slice(4), "base64").toString("utf8");
}

/**
 * Reads the PowerShell listing (O|path|owner, A|path|sid|type|rights). Owners and accounts are SIDs, the rule type
 * (0 allow, 1 deny; "Allow" in older listings) and the rights are numbers: nothing in it depends on the system
 * language (no account names such as "Administratoren" or "ZARZĄDZANIE NT").
 */
export function parseAclListing(stdout: string): { owners: Map<string, string>; entries: AclEntry[] } {
  const owners = new Map<string, string>();
  const entries: AclEntry[] = [];
  for (const line of stdout.split(/\r?\n/)) {
    const f = line.split("|");
    if (f[0] === "O" && f.length >= 3) owners.set(decodeListedPath(f[1]!), f[2]!);
    if (f[0] === "A" && f.length >= 5) entries.push({ path: decodeListedPath(f[1]!), sid: f[2]!, allow: f[3] === "0" || f[3] === "Allow", rights: Number(f[4]) >>> 0 });
  }
  return { owners, entries };
}

/** Prints a path as "b64:" + Base64 of its UTF-8 bytes (see decodeListedPath). */
const PS_ENCODE_PATH = "function E($s) { 'b64:' + [Convert]::ToBase64String([System.Text.Encoding]::UTF8.GetBytes([string]$s)) }";

/** SIDs other than SYSTEM, Administrators and the user that may write somewhere in the listing. */
export function foreignWriters(entries: AclEntry[], userSid: string): Map<string, Set<string>> {
  const out = new Map<string, Set<string>>();
  for (const e of entries) {
    if (!e.allow || !(e.rights & WRITE_MASK)) continue;
    if (e.sid === userSid || e.sid === SID_SYSTEM || e.sid === SID_ADMINISTRATORS || OWNER_PLACEHOLDERS.has(e.sid)) continue;
    const s = out.get(e.path) ?? new Set<string>();
    s.add(e.sid);
    out.set(e.path, s);
  }
  return out;
}

// Fixed script; the paths come through CZUJKA_ACL_PATHS separated by "|" (not allowed in Windows paths).
const ACL_SCRIPT = [
  "$ErrorActionPreference = 'Stop'",
  "$sidType = [System.Security.Principal.SecurityIdentifier]",
  PS_ENCODE_PATH,
  "foreach ($p in $env:CZUJKA_ACL_PATHS.Split([char]124)) {",
  "  if (-not $p) { continue }",
  "  $acl = Get-Acl -LiteralPath $p",
  "  'O|' + (E $p) + '|' + $acl.GetOwner($sidType).Value",
  "  foreach ($r in $acl.GetAccessRules($true, $true, $sidType)) {",
  "    'A|' + (E $p) + '|' + $r.IdentityReference.Value + '|' + [int]$r.AccessControlType + '|' + $r.FileSystemRights.value__",
  "  }",
  "}",
].join("\n");

async function hardenWindows(paths: Paths, runner: Runner, env: PlatformEnv): Promise<HardenResult> {
  const r: HardenResult = { actions: [], errors: [], insecure: [] };
  const who = await runner.run(sys32(env, "whoami.exe"), ["/user", "/fo", "csv", "/nh"], { timeoutMs: 10_000 });
  const sid = who.code === 0 ? parseWhoamiSid(who.stdout) : null;
  if (!sid) {
    r.errors.push(`whoami: ${who.stderr.trim() || `exit ${who.code}`}`);
    return r;
  }
  const icacls = sys32(env, "icacls.exe");
  const grant = await runner.run(
    icacls,
    [paths.home, "/inheritance:r", "/grant:r", `*${SID_SYSTEM}:(OI)(CI)F`, `*${SID_ADMINISTRATORS}:(OI)(CI)F`, `*${sid}:(OI)(CI)F`, "/C", "/Q"],
    { timeoutMs: 60_000 },
  );
  if (grant.code !== 0) r.errors.push(`icacls: ${grant.stderr.trim() || grant.stdout.trim() || `exit ${grant.code}`}`);
  else r.actions.push("acl: inheritance removed, SYSTEM, Administrators and the user only");

  // Folders and the files that matter (N-11): explicit entries on a file survive the folder's new ACL.
  const watched = [paths.home, paths.run, join(paths.home, "data"), appDir(paths), ...ownedFiles(paths)].filter((p) => existsSync(p));
  const read = async () => {
    const out = await runner.run(windowsPowerShell(env), psArgs(ACL_SCRIPT), { env: { CZUJKA_ACL_PATHS: watched.join("|") }, timeoutMs: 30_000 });
    if (out.code !== 0) return null;
    return parseAclListing(out.stdout);
  };
  let acl = await read();
  if (!acl) {
    r.errors.push("acl: could not be read back");
    return r;
  }
  let foreign = foreignWriters(acl.entries, sid);
  if (foreign.size > 0) {
    // Explicit entries of other accounts survive /inheritance:r: remove them, then look again.
    for (const [p, sids] of foreign) {
      const rm = await runner.run(icacls, [p, "/remove:g", ...[...sids].map((s) => `*${s}`), "/C", "/Q"], { timeoutMs: 30_000 });
      if (rm.code !== 0) r.errors.push(`icacls remove: ${rm.stderr.trim() || `exit ${rm.code}`}`);
      else r.actions.push(`acl: removed write access of ${[...sids].join(", ")} on ${p}`);
    }
    acl = await read();
    foreign = acl ? foreignWriters(acl.entries, sid) : foreign;
  }
  r.insecure = [...foreign.keys()];
  // N-11: the owner may always rewrite the ACL (implicit WRITE_DAC): only the user, Administrators or SYSTEM.
  for (const [p, owner] of (acl ?? { owners: new Map<string, string>() }).owners) {
    if (ownerAllowed(owner, sid)) continue;
    if (p === paths.tokenFile) dropToken(paths, r, owner);
    else r.insecure.push(`${p} (owner ${owner})`);
  }
  return r;
}

function hardenPosix(paths: Paths): HardenResult {
  const r: HardenResult = { actions: [], errors: [], insecure: [] };
  const dirs = [paths.home, join(paths.home, "data"), paths.logs, paths.run, appDir(paths), paths.snapshots];
  const files = [paths.db, `${paths.db}-wal`, `${paths.db}-shm`, paths.tokenFile, paths.pidFile, join(paths.run, "daemon.lock"), join(paths.home, "service.json"), join(paths.home, "install.json")];
  for (const [list, mode] of [
    [dirs, 0o700],
    [files, 0o600],
  ] as const) {
    for (const p of list) {
      if (!existsSync(p)) continue;
      try {
        if ((statSync(p).mode & 0o777) !== mode) {
          chmodSync(p, mode);
          r.actions.push(`chmod ${mode.toString(8)} ${p}`);
        }
      } catch (e) {
        r.errors.push(`chmod ${p}: ${(e as Error).message}`);
      }
    }
  }
  const uid = process.getuid?.();
  for (const p of [paths.home, join(paths.home, "data"), paths.run]) {
    try {
      const st = statSync(p);
      if (st.mode & 0o022 || (uid !== undefined && st.uid !== uid)) r.insecure.push(p);
    } catch {
      // created later by ensureDirs
    }
  }
  // N-11: files must be ours too (root may own them when the user ran an installer with sudo: root is allowed).
  for (const p of ownedFiles(paths)) {
    try {
      const st = lstatSync(p);
      if (uid === undefined || st.uid === uid || st.uid === 0) continue;
      if (p === paths.tokenFile) dropToken(paths, r, `uid ${st.uid}`);
      else r.insecure.push(`${p} (owner uid ${st.uid})`);
    } catch {
      // not created yet
    }
  }
  return r;
}

// ---------------------------------------------------------------- cache folder (T-07, U-11)

/**
 * U-11: at most this many of Czujka's own entries (the feeds folder and the files in it) are inspected one by one;
 * more is refused (the cleanup keeps far fewer). Foreign entries do not count against it.
 */
export const CACHE_MAX_ENTRIES = 2000;
/** U-11: foreign names read before the listing of a folder stops (they are reported, never opened). */
export const CACHE_MAX_FOREIGN_SCAN = 100_000;
/** Foreign entries named in a warning. */
export const CACHE_FOREIGN_LISTED = 20;
/** Marker list of cache folders Czujka created or accepted, kept in the protected data folder (never in the cache). */
const MAX_MARKS = 20;

export function cacheMarkerFile(paths: Paths): string {
  return join(paths.home, "data", "cache-dirs.json");
}

const sameDir = (a: string, b: string): boolean => (process.platform === "win32" ? a.toLowerCase() === b.toLowerCase() : a === b);

function readMarks(file: string | undefined): string[] {
  if (!file) return [];
  try {
    const v = JSON.parse(readFileSync(file, "utf8")) as unknown;
    return Array.isArray(v) ? v.filter((x): x is string => typeof x === "string").slice(0, MAX_MARKS) : [];
  } catch {
    return [];
  }
}

/** Atomic write of the marker list, newest first. Best effort: an unmarked folder is merely refused later if it fills. */
function addMark(file: string | undefined, real: string): void {
  if (!file) return;
  const list = [real, ...readMarks(file).filter((x) => !sameDir(x, real))].slice(0, MAX_MARKS);
  const tmp = `${file}.${process.pid}.${randomBytes(6).toString("hex")}.tmp`;
  try {
    mkdirSync(dirname(file), { recursive: true });
    writeFileSync(tmp, JSON.stringify(list), { encoding: "utf8", mode: 0o600, flag: "wx" });
    renameSync(tmp, file);
  } catch {
    try {
      unlinkSync(tmp);
    } catch {
      // never written
    }
  }
}

/** Whether Czujka created or accepted this folder before (its real path is in the marker list). */
export function isMarkedCacheDir(markerFile: string | undefined, real: string): boolean {
  return readMarks(markerFile).some((x) => sameDir(x, real));
}

interface TreeWalk {
  /** Czujka's own entries below the root (the feeds folder and its own files), seen without following a link. */
  entries: Array<{ path: string; dir: boolean; uid: number; mode: number }>;
  /** Links and junctions at the two levels Czujka uses (the root and the feeds folder): refused. */
  links: string[];
  /** Windows names ending in a dot or a space at those levels (only reachable through \\?\; the Win32 tools see another file). */
  badNames: string[];
  /** More own entries than the limit: the walk stopped. */
  over: boolean;
  /** Entries Czujka did not make, first CACHE_FOREIGN_LISTED (never opened, never descended into). */
  foreign: string[];
  /** Foreign entries seen; the listing stops at CACHE_MAX_FOREIGN_SCAN. */
  foreignCount: number;
  /** Foreign folders among them, first CACHE_FOREIGN_LISTED. */
  foreignDirs: string[];
}

/**
 * U-11: walks what Czujka uses in a cache folder with lstat only: the root, the feeds folder in it and the files in
 * there. An entry counts as own only by its known name and type (cache-layout.ts); anything else is foreign: listed,
 * never descended into, opened or counted against the limit. Throws on a read error (the caller refuses).
 */
function walkTree(root: string, max: number): TreeWalk {
  const out: TreeWalk = { entries: [], links: [], badNames: [], over: false, foreign: [], foreignCount: 0, foreignDirs: [] };
  const win = process.platform === "win32";
  const visit = (dir: string, depth: 0 | 1): void => {
    const d = opendirSync(dir);
    try {
      for (let ent = d.readSync(); ent !== null; ent = d.readSync()) {
        if (out.over || out.foreignCount >= CACHE_MAX_FOREIGN_SCAN) return;
        const p = join(dir, ent.name);
        if (win && isBadWinName(ent.name)) {
          out.badNames.push(p);
          continue;
        }
        const st = lstatSync(p);
        if (st.isSymbolicLink()) {
          out.links.push(p);
          continue;
        }
        const own = depth === 0 ? isFeedsDirName(ent.name) && st.isDirectory() : isOwnFeedFile(ent.name) && st.isFile();
        if (!own) {
          out.foreignCount++;
          if (out.foreign.length < CACHE_FOREIGN_LISTED) out.foreign.push(p);
          if (st.isDirectory() && out.foreignDirs.length < CACHE_FOREIGN_LISTED) out.foreignDirs.push(p);
          continue;
        }
        if (out.entries.length >= max) {
          out.over = true;
          return;
        }
        out.entries.push({ path: p, dir: st.isDirectory(), uid: st.uid, mode: st.mode });
        if (depth === 0) visit(p, 1);
      }
    } finally {
      d.closeSync();
    }
  };
  visit(root, 0);
  return out;
}

// Like ACL_SCRIPT, but walks the root itself, only through Czujka's own entries (the folder named CZUJKA_ACL_SUBDIR,
// in it the files matching CZUJKA_ACL_OWN, case-sensitive like cache-layout.ts), never into a reparse point:
// R| marks a link or junction, L| the entry limit (CZUJKA_ACL_MAX). Foreign entries are not read.
const ACL_TREE_SCRIPT = [
  "$ErrorActionPreference = 'Stop'",
  "$sidType = [System.Security.Principal.SecurityIdentifier]",
  PS_ENCODE_PATH,
  "$max = [int]$env:CZUJKA_ACL_MAX",
  "$sub = $env:CZUJKA_ACL_SUBDIR",
  "$own = $env:CZUJKA_ACL_OWN",
  "$n = 0",
  "$stack = New-Object System.Collections.Stack",
  "foreach ($p in $env:CZUJKA_ACL_PATHS.Split([char]124)) { if ($p) { $stack.Push(@($p, 0)) } }",
  "while ($stack.Count -gt 0) {",
  "  $e = $stack.Pop()",
  "  $p = $e[0]",
  "  $d = $e[1]",
  "  $n++",
  "  if ($n -gt $max + 1) { 'L|' + (E $p); break }",
  "  $item = Get-Item -LiteralPath $p -Force",
  "  if ($item.Attributes -band [System.IO.FileAttributes]::ReparsePoint) { 'R|' + (E $p); continue }",
  "  $acl = Get-Acl -LiteralPath $p",
  "  'O|' + (E $p) + '|' + $acl.GetOwner($sidType).Value",
  "  foreach ($r in $acl.GetAccessRules($true, $true, $sidType)) {",
  "    'A|' + (E $p) + '|' + $r.IdentityReference.Value + '|' + [int]$r.AccessControlType + '|' + $r.FileSystemRights.value__",
  "  }",
  "  if (-not $item.PSIsContainer -or $d -ge 2) { continue }",
  "  foreach ($c in Get-ChildItem -LiteralPath $p -Force) {",
  "    if ($d -eq 0 -and $c.PSIsContainer -and $c.Name -ieq $sub) { $stack.Push(@($c.FullName, 1)) }",
  "    elseif ($d -eq 1 -and -not $c.PSIsContainer -and $c.Name -cmatch $own) { $stack.Push(@($c.FullName, 2)) }",
  "  }",
  "}",
].join("\n");

interface TreeAcl {
  owners: Map<string, string>;
  entries: AclEntry[];
  reparse: string[];
  over: boolean;
  /** SHA-256 of the owner and rule lines, sorted: changes whenever an owner or a right of an own entry changes. */
  fingerprint: string;
}

async function readTreeAcl(root: string, runner: Runner, env: PlatformEnv): Promise<TreeAcl | null> {
  const out = await runner.run(windowsPowerShell(env), psArgs(ACL_TREE_SCRIPT), {
    env: { CZUJKA_ACL_PATHS: root, CZUJKA_ACL_MAX: String(CACHE_MAX_ENTRIES), CZUJKA_ACL_SUBDIR: FEEDS_SUBDIR, CZUJKA_ACL_OWN: `(?:${OWN_FILE.source})|(?:${TMP_FILE.source})` },
    timeoutMs: 120_000,
  });
  if (out.code !== 0) return null;
  const { owners, entries } = parseAclListing(out.stdout);
  const reparse: string[] = [];
  let over = false;
  const lines: string[] = [];
  for (const line of out.stdout.split(/\r?\n/)) {
    if (line.startsWith("R|")) reparse.push(decodeListedPath(line.slice(2)));
    if (line.startsWith("L|")) over = true;
    if (line.startsWith("O|") || line.startsWith("A|")) {
      const f = line.split("|");
      f[1] = decodeListedPath(f[1] ?? "").toLowerCase();
      lines.push(f.join("|"));
    }
  }
  const fingerprint = createHash("sha256").update(lines.sort().join("\n")).digest("hex");
  return { owners, entries, reparse, over, fingerprint };
}

/** Problems in a tree listing: links, the limit, foreign owners, other accounts that may write (except on skipRoot). */
function treeProblems(acl: TreeAcl, sid: string, skipWritersOn: string | null): string[] {
  const bad: string[] = [...acl.reparse.map((p) => `${p} (link)`)];
  if (acl.over) bad.push(`more than ${CACHE_MAX_ENTRIES} own entries`);
  for (const [p, owner] of acl.owners) if (!ownerAllowed(owner, sid)) bad.push(`${p} (owner ${owner})`);
  for (const [p, sids] of foreignWriters(acl.entries, sid)) if (skipWritersOn === null || !sameDir(p, skipWritersOn)) bad.push(`${p} (writable by ${[...sids].join(", ")})`);
  return bad;
}

/**
 * POSIX: every folder above the cache must be ours or root's and not writable by others unless it has the sticky
 * bit (/tmp): otherwise another account could rename the cache folder away and put its own in its place (U-11e).
 */
function posixAncestorsInsecure(real: string): string[] {
  const uid = process.getuid?.();
  const bad: string[] = [];
  let cur = dirname(real);
  for (let i = 0; i < 64; i++) {
    try {
      const st = statSync(cur);
      const ownerOk = uid === undefined || st.uid === uid || st.uid === 0;
      if (!ownerOk || (st.mode & 0o022 && !(st.mode & 0o1000))) bad.push(cur);
    } catch {
      bad.push(cur);
    }
    const up = dirname(cur);
    if (up === cur) break;
    cur = up;
  }
  return bad;
}

export type CacheDirCheck =
  | {
      ok: true;
      real: string;
      actions: string[];
      /** U-11: entries Czujka did not make (first CACHE_FOREIGN_LISTED): accepted, never used, reported as a warning. */
      foreign?: string[];
      foreignCount?: number;
    }
  | { ok: false; reason: "not_local" | "path_invalid" | "not_directory" | "not_empty" | "create_failed" | "harden_failed" | "insecure"; errors: string[]; insecure: string[] };

export interface CacheDirOptions {
  /** Marker list in the data folder (cacheMarkerFile). Without it, only a new or empty folder is accepted. */
  markerFile?: string;
}

/** Refusals in a walk: links, bad names, the own-entry limit. */
function walkProblems(tree: TreeWalk): string[] {
  const bad = [...tree.links.map((p) => `${p} (link)`), ...(process.platform === "win32" ? tree.badNames.map((p) => `${p} (name)`) : [])];
  if (tree.over) bad.push(`more than ${CACHE_MAX_ENTRIES} own entries`);
  return bad;
}

/**
 * T-07, U-11: makes a cache folder fit for use, or says why it is not. Rule: a cache folder is accepted only when
 * Czujka creates it now, when it is empty, or when Czujka created or accepted it before (its real path is in the
 * marker list in the data folder); anything else is refused before any right is changed (not_empty).
 * Steps: the path goes through resolveLocalPath (no share, device or link to a share is touched; names ending in a
 * dot or space are refused); the missing part is created under the real folder above it; Czujka's own entries are
 * walked with lstat (links, junctions or bad names at the two levels it uses, or more than CACHE_MAX_ENTRIES own
 * entries: refused); foreign files are listed in `foreign` (a warning, never opened); on Windows a foreign folder is
 * refused, because tightening the root reaches into every folder below it and a foreign folder is not walked. Every
 * own entry must be owned by the user (Administrators or SYSTEM on Windows, root on POSIX) and nobody else may write
 * to it; only then is the folder tightened like the data folder and read back. Used when cache.dir changes and at
 * every daemon start. Never throws.
 */
export async function prepareCacheDir(dir: string, runner: Runner, env: PlatformEnv, opts: CacheDirOptions = {}): Promise<CacheDirCheck> {
  const refuse = (reason: Extract<CacheDirCheck, { ok: false }>["reason"], errors: string[] = [], insecure: string[] = []): CacheDirCheck => ({ ok: false, reason, errors, insecure });
  try {
    assertLocalPath(dir);
  } catch (e) {
    return refuse(e instanceof CzujkaError && e.code === "path.invalid" ? "path_invalid" : "not_local");
  }
  // The nearest folder that exists, resolved without following anything off the local disks.
  let base = normalize(dir);
  const missing: string[] = [];
  let realBase: string | null = null;
  for (let i = 0; i < 64 && realBase === null; i++) {
    try {
      realBase = resolveLocalPath(base);
    } catch (e) {
      if (!(e instanceof CzujkaError) || e.code !== "path.not_found") return refuse("not_local");
      const up = dirname(base);
      if (up === base) return refuse("create_failed");
      missing.unshift(basename(base));
      base = up;
    }
  }
  if (realBase === null) return refuse("create_failed");
  const posix = env.os !== "win32" && process.platform !== "win32";
  const target = missing.length ? join(realBase, ...missing) : realBase;
  if (posix) {
    const above = posixAncestorsInsecure(target);
    if (above.length) return refuse("insecure", [], above.slice(0, 5));
  }
  try {
    if (missing.length) mkdirSync(target, { recursive: true, mode: 0o700 });
  } catch (e) {
    return refuse("create_failed", [(e as Error).message]);
  }
  let real: string;
  try {
    real = resolveLocalPath(target);
    if (!statSync(real).isDirectory()) return refuse("not_directory");
  } catch {
    return refuse("not_local");
  }

  // U-11: what is inside, seen without following anything. Nothing is changed before this passes.
  let tree: TreeWalk;
  try {
    tree = walkTree(real, CACHE_MAX_ENTRIES);
  } catch (e) {
    return refuse("insecure", [`cache: ${(e as Error).message}`]);
  }
  if (tree.entries.length > 0 || tree.links.length > 0 || tree.badNames.length > 0 || tree.over || tree.foreignCount > 0) {
    if (!isMarkedCacheDir(opts.markerFile, real)) return refuse("not_empty");
    const bad = walkProblems(tree);
    if (env.os === "win32") {
      for (const p of tree.foreignDirs) bad.push(`${p} (foreign folder)`);
      if (tree.foreignCount >= CACHE_MAX_FOREIGN_SCAN) bad.push(`more than ${CACHE_MAX_FOREIGN_SCAN} foreign entries`);
    }
    if (bad.length) return refuse("insecure", [], bad.slice(0, 5));
  }

  const actions: string[] = [];
  try {
    if (env.os === "win32") {
      const who = await runner.run(sys32(env, "whoami.exe"), ["/user", "/fo", "csv", "/nh"], { timeoutMs: 10_000 });
      const sid = who.code === 0 ? parseWhoamiSid(who.stdout) : null;
      if (!sid) return refuse("harden_failed", [`whoami: ${who.stderr.trim() || `exit ${who.code}`}`]);
      // Before: a foreign owner, a link, or another writer on anything below the root is refused untouched (U-11c).
      // The root alone may still carry inherited rights: tightening it is what comes next.
      const before = await readTreeAcl(real, runner, env);
      if (!before) return refuse("harden_failed", ["cache acl: could not be read"]);
      const early = treeProblems(before, sid, real);
      if (early.length) return refuse("insecure", [], early.slice(0, 5));
      const grant = await runner.run(sys32(env, "icacls.exe"), [real, "/inheritance:r", "/grant:r", `*${SID_SYSTEM}:(OI)(CI)F`, `*${SID_ADMINISTRATORS}:(OI)(CI)F`, `*${sid}:(OI)(CI)F`, "/C", "/Q"], { timeoutMs: 60_000 });
      if (grant.code !== 0) return refuse("harden_failed", [`icacls cache: ${grant.stderr.trim() || grant.stdout.trim() || `exit ${grant.code}`}`]);
      actions.push("cache acl: inheritance removed, SYSTEM, Administrators and the user only");
      const after = await readTreeAcl(real, runner, env);
      if (!after) return refuse("harden_failed", ["cache acl: could not be read back"]);
      const late = treeProblems(after, sid, null);
      if (late.length) return refuse("insecure", [], late.slice(0, 5));
    } else if (posix) {
      const uid = process.getuid?.();
      const bad = tree.entries.filter((e) => (uid !== undefined && e.uid !== uid) || e.mode & 0o022).map((e) => e.path);
      if (bad.length) return refuse("insecure", [], bad.slice(0, 5));
      if ((statSync(real).mode & 0o777) !== 0o700) {
        chmodSync(real, 0o700);
        actions.push(`chmod 700 ${real}`);
      }
      const st = statSync(real);
      if (st.mode & 0o022 || (uid !== undefined && st.uid !== uid)) return refuse("insecure", [], [real]);
    }
  } catch (e) {
    return refuse("harden_failed", [`cache: ${(e as Error).message}`]);
  }
  addMark(opts.markerFile, real);
  return { ok: true, real, actions, ...(tree.foreignCount > 0 ? { foreign: tree.foreign, foreignCount: tree.foreignCount } : {}) };
}

/** Result of the full inspection of an accepted cache folder (verifyCacheDir). */
export interface CacheVerdict {
  /** false: stop using the folder (feed.cache_insecure). */
  ok: boolean;
  /** Why not (first five). */
  insecure: string[];
  /** U-11: entries Czujka did not make (first CACHE_FOREIGN_LISTED): never used, reported as a warning. */
  foreign?: string[];
  foreignCount?: number;
  /** SHA-256 of the owners and rights of Czujka's own entries; "" when not read. */
  fingerprint?: string;
}

/**
 * U-11e: the same inspection without any change, for a folder already accepted: own entries walked with lstat,
 * their owners and other writers read back (SIDs only), foreign entries listed. ok:false means stop using the folder.
 * The feeds module runs it when its quick check (cache-guard.ts) sees the folder changed, and at least every
 * 10 minutes.
 */
export async function verifyCacheDir(real: string, runner: Runner, env: PlatformEnv): Promise<CacheVerdict> {
  const fail = (insecure: string[]): CacheVerdict => ({ ok: false, insecure: insecure.slice(0, 5) });
  try {
    const tree = walkTree(real, CACHE_MAX_ENTRIES);
    const bad = walkProblems(tree);
    if (bad.length) return fail(bad);
    const extra = tree.foreignCount > 0 ? { foreign: tree.foreign, foreignCount: tree.foreignCount } : {};
    if (env.os === "win32") {
      const who = await runner.run(sys32(env, "whoami.exe"), ["/user", "/fo", "csv", "/nh"], { timeoutMs: 10_000 });
      const sid = who.code === 0 ? parseWhoamiSid(who.stdout) : null;
      const acl = sid ? await readTreeAcl(real, runner, env) : null;
      if (!sid || !acl) return fail(["acl: could not be read"]);
      const late = treeProblems(acl, sid, null);
      return late.length ? fail(late) : { ok: true, insecure: [], ...extra, fingerprint: acl.fingerprint };
    }
    if (process.platform === "win32") return { ok: true, insecure: [], ...extra, fingerprint: "" };
    const uid = process.getuid?.();
    const st = statSync(real);
    const bad2 = [...(st.mode & 0o022 || (uid !== undefined && st.uid !== uid) ? [real] : []), ...tree.entries.filter((e) => (uid !== undefined && e.uid !== uid) || e.mode & 0o022).map((e) => e.path)];
    if (bad2.length) return fail(bad2);
    const lines = [`${real}|${st.uid}|${st.mode}`, ...tree.entries.map((e) => `${e.path}|${e.uid}|${e.mode}`)].sort();
    return { ok: true, insecure: [], ...extra, fingerprint: createHash("sha256").update(lines.join("\n")).digest("hex") };
  } catch (e) {
    return fail([`cache: ${(e as Error).message}`]);
  }
}

/** Tightens the data folder. Never throws: the caller logs `errors` and refuses to start when `insecure` is set. */
export async function hardenHome(paths: Paths, runner: Runner, env: PlatformEnv): Promise<HardenResult> {
  try {
    if (env.os === "win32") return await hardenWindows(paths, runner, env);
    // POSIX modes mean nothing on a Windows file system (tests run a Linux environment there).
    if (process.platform === "win32") return { actions: [], errors: [], insecure: [] };
    return hardenPosix(paths);
  } catch (e) {
    return { actions: [], errors: [(e as Error).message], insecure: [] };
  }
}
