// One gate for every path that comes from outside (MCP tool arguments, REST bodies, settings).
// Why: on Windows, touching \\host\share makes the OS authenticate to that host and hand over the user's
// NTLM hash. That is outbound traffic outside the allowlist and a classic credential-theft trick, so
// network and device paths are refused before the file system ever sees them.
//
// Three ways lead to a share: a UNC string (refused from the text alone), a drive letter mapped to a share
// (refused by drive type, read from the system without opening the drive), and a link or junction on a local
// disk that points at a share (found by walking the path one segment at a time and reading each link's target
// before following it). Only after all three does realpath run. A checked path is then opened before it is read, and
// the handle's real path compared with the checked one (readVerifiedFile, openVerifiedDir), which closes the race
// between check and use (S-13, U-16).

import { closeSync, constants as fsc, fstatSync, lstatSync, openSync, readFileSync, readlinkSync, readSync, realpathSync, statSync } from "node:fs";
import { dirname, isAbsolute, normalize, parse, resolve, sep } from "node:path";
import { CzujkaError } from "./types.ts";

const WIN = process.platform === "win32";
const DEVICE = /^(con|prn|aux|nul|com[0-9¹²³]|lpt[0-9¹²³])(\.[^\\/]*)?$/i;
const MAX_LINK_HOPS = 40;

/** Throws CzujkaError("path.not_local") unless p is an absolute path on a local disk. Does not touch the file system. */
export function assertLocalPath(p: unknown): asserts p is string {
  if (typeof p !== "string" || p.length === 0 || p.length > 4096) throw new CzujkaError("path.invalid", 400);
  if (p.includes("\0")) throw new CzujkaError("path.invalid", 400);
  // UNC (\\host\share, //host/share), long/device namespaces (\\?\, \\.\), in either slash style
  if (/^[\\/]{2}/.test(p)) throw new CzujkaError("path.not_local", 400, { reason: "network_or_device" });
  if (!isAbsolute(p)) throw new CzujkaError("path.not_absolute", 400);
  if (WIN) {
    if (!/^[A-Za-z]:[\\/]/.test(p)) throw new CzujkaError("path.not_local", 400, { reason: "no_drive" });
    // a second colon means an alternate data stream (file.txt:stream) or a device
    if (p.indexOf(":", 2) !== -1) throw new CzujkaError("path.not_local", 400, { reason: "stream_or_device" });
    for (const seg of p.slice(3).split(/[\\/]+/)) {
      if (DEVICE.test(seg)) throw new CzujkaError("path.not_local", 400, { reason: "device_name" });
      // U-11b: Win32 strips a trailing dot or space, so "X. " names another folder than the one Bun creates and
      // icacls tightens; such names are refused outright ("." and ".." are path steps, not names).
      if (seg !== "." && seg !== ".." && /[. ]$/.test(seg)) throw new CzujkaError("path.invalid", 400, { reason: "trailing_dot_or_space" });
    }
  }
}

// ---------------------------------------------------------------- drive types (Windows)

const DRIVE_UNKNOWN = 0;
const DRIVE_NO_ROOT_DIR = 1;
const DRIVE_REMOTE = 4;
let driveTypeFn: ((letter: string) => number | null) | null | undefined;
const driveTypes = new Map<string, { type: number | null; at: number }>();

/**
 * U-16: whether drive types can be read on this system. "unavailable" (bun:ffi or kernel32 missing) means a drive
 * mapped to a share is not recognised by its type; the daemon records daemon.drive_type_unavailable once and the
 * self-check paths.drive_type warns. Links to shares and UNC text are still refused. "n/a" off Windows.
 */
export function driveTypeSupport(): "ok" | "unavailable" | "n/a" {
  if (!WIN) return "n/a";
  driveType("C");
  return driveTypeFn ? "ok" : "unavailable";
}

/** The kernel32.dll functions Czujka uses (drive types here, handle checks below); the only library it loads. */
function loadKernel32() {
  const { dlopen, FFIType, ptr } = require("bun:ffi") as typeof import("bun:ffi");
  const lib = dlopen("kernel32.dll", {
    GetDriveTypeW: { args: [FFIType.ptr], returns: FFIType.u32 },
    CreateFileW: { args: [FFIType.ptr, FFIType.u32, FFIType.u32, FFIType.ptr, FFIType.u32, FFIType.u32, FFIType.ptr], returns: FFIType.i64 },
    GetFinalPathNameByHandleW: { args: [FFIType.i64, FFIType.ptr, FFIType.u32, FFIType.u32], returns: FFIType.u32 },
    GetFileSizeEx: { args: [FFIType.i64, FFIType.ptr], returns: FFIType.i32 },
    GetFileInformationByHandle: { args: [FFIType.i64, FFIType.ptr], returns: FFIType.i32 },
    ReadFile: { args: [FFIType.i64, FFIType.ptr, FFIType.u32, FFIType.ptr, FFIType.ptr], returns: FFIType.i32 },
    CloseHandle: { args: [FFIType.i64], returns: FFIType.i32 },
  });
  return { lib, ptr };
}

let k32: ReturnType<typeof loadKernel32> | null | undefined;

/** kernel32 through bun:ffi, loaded once per thread; null off Windows or when bun:ffi cannot load it. */
function kernel32(): ReturnType<typeof loadKernel32> | null {
  if (!WIN) return null;
  if (k32 === undefined) {
    try {
      k32 = loadKernel32();
    } catch {
      k32 = null;
    }
  }
  return k32;
}

/** GetDriveTypeW for "X:\". Asks the mount manager, never opens the drive, so a mapped share is not contacted. */
function driveType(letter: string): number | null {
  if (driveTypeFn === undefined) {
    const k = kernel32();
    driveTypeFn = k
      ? (l) => {
          try {
            return k.lib.symbols.GetDriveTypeW(k.ptr(new Uint16Array([l.toUpperCase().charCodeAt(0), 58, 92, 0]))) as number;
          } catch {
            return null;
          }
        }
      : null;
  }
  if (!driveTypeFn) return null;
  const key = letter.toUpperCase();
  const hit = driveTypes.get(key);
  const now = Date.now();
  if (hit && now - hit.at < 30_000) return hit.type;
  const type = driveTypeFn(key);
  driveTypes.set(key, { type, at: now });
  return type;
}

/**
 * Test seam: pretend drive letters have the given types (GetDriveTypeW values). "unavailable": as if bun:ffi could
 * not load. Pass null to restore.
 */
export function setDriveTypesForTest(fake: ((letter: string) => number | null) | "unavailable" | null): void {
  driveTypeFn = fake === "unavailable" ? null : (fake ?? undefined);
  driveTypes.clear();
}

/**
 * U-16: remote, unknown and missing drives are not local. With drive types unreadable altogether (no FFI) the check
 * is skipped rather than blocking every path; that state is reported (driveTypeSupport). A single failed call while
 * FFI works is a refusal.
 */
function assertLocalDrive(p: string): void {
  if (!WIN) return;
  const t = driveType(p[0]!);
  if (t === DRIVE_REMOTE) throw new CzujkaError("path.not_local", 400, { reason: "mapped_drive" });
  if (t === DRIVE_UNKNOWN) throw new CzujkaError("path.not_local", 400, { reason: "drive_unknown" });
  if (t === DRIVE_NO_ROOT_DIR) throw new CzujkaError("path.not_local", 400, { reason: "drive_missing" });
  if (t === null && driveTypeFn) throw new CzujkaError("path.not_local", 400, { reason: "drive_type_unreadable" });
}

// ---------------------------------------------------------------- resolve

/**
 * Returns the real, normalised path of p, or throws: path.not_local when the path leaves the local disks at any
 * point (a mapped drive, a link to a share), path.not_found when it does not exist. The share is never contacted.
 */
export function resolveLocalPath(p: unknown): string {
  assertLocalPath(p);
  assertLocalDrive(p);
  // Walk segment by segment. A link's target is read (readlink reads the link itself, on the local disk) and
  // checked before anything inside it is touched.
  let pending = normalize(p);
  for (let hops = 0; ; hops++) {
    if (hops > MAX_LINK_HOPS) throw new CzujkaError("path.not_local", 400, { reason: "too_many_links" });
    const root = parse(pending).root;
    const segments = pending.slice(root.length).split(/[\\/]+/).filter(Boolean);
    let current = root;
    let jumped = false;
    for (let i = 0; i < segments.length; i++) {
      const next = current.endsWith(sep) ? current + segments[i]! : current + sep + segments[i]!;
      let isLink: boolean;
      try {
        isLink = lstatSync(next).isSymbolicLink();
      } catch {
        throw new CzujkaError("path.not_found", 404);
      }
      if (!isLink) {
        current = next;
        continue;
      }
      let target: string;
      try {
        target = readlinkSync(next);
      } catch {
        throw new CzujkaError("path.not_found", 404);
      }
      // \\?\C:\dir and \??\C:\dir are how Windows stores a local link target; \\?\UNC\host\share is a share
      const local = /^\\\\\?\\[A-Za-z]:\\/.test(target) ? target.slice(4) : /^\\\?\?\\[A-Za-z]:\\/.test(target) ? target.slice(4) : target;
      const abs = isAbsolute(local) || /^[\\/]{2}/.test(local) ? local : resolve(current, local);
      assertLocalPath(abs);
      assertLocalDrive(abs);
      pending = normalize([abs, ...segments.slice(i + 1)].join(sep));
      jumped = true;
      break;
    }
    if (!jumped) break;
  }
  // Every hop is local: now the system may resolve it (true letter case, short names).
  let real: string;
  try {
    real = realpathSync.native(pending);
  } catch {
    throw new CzujkaError("path.not_found", 404);
  }
  assertLocalPath(real);
  assertLocalDrive(real);
  return normalize(real);
}

// ---------------------------------------------------------------- open first, then check the handle (S-13, U-16)
//
// resolveLocalPath checks a path, and the caller opens it a moment later. In between, a folder on the way can be
// swapped for a junction or link to somewhere else (a time-of-check to time-of-use race). So a file is opened first
// and the path the open handle really points to is compared with the checked one; the content is read from that same
// handle. Windows: CreateFileW, GetFinalPathNameByHandleW and ReadFile (kernel32 only). POSIX: open with O_NOFOLLOW,
// then /proc/self/fd/<fd> where it exists, else st_dev and st_ino of the descriptor against lstat of the path.
// While a handle is open, Windows refuses to rename any folder above it, so the checked path stays put until the
// handle is closed. Without bun:ffi on Windows (handleCheckSupport "unavailable") files are read by path, as before.

const GENERIC_READ = 0x80000000;
const FILE_LIST_DIRECTORY = 0x1;
const FILE_READ_ATTRIBUTES = 0x80;
const SHARE_READ_WRITE = 0x1 | 0x2;
const SHARE_ALL = 0x1 | 0x2 | 0x4;
const OPEN_EXISTING = 3;
const FILE_FLAG_BACKUP_SEMANTICS = 0x02000000;
/** Read in chunks of at most this many bytes (ReadFile takes a 32-bit length). */
const READ_CHUNK = 16 * 1024 * 1024;

interface Win32Files {
  open(path: string, access: number, share: number, flags: number): bigint | null;
  finalPath(h: bigint): string | null;
  size(h: bigint): number | null;
  /** Volume serial number and file index: the same numbers fstat reports as dev and ino. */
  fileId(h: bigint): { dev: bigint; ino: bigint } | null;
  read(h: bigint, buf: Uint8Array, offset: number, length: number): number | null;
  close(h: bigint): void;
}

let win32: Win32Files | null | undefined;

function win32Files(): Win32Files | null {
  if (win32 !== undefined) return win32;
  const k32 = kernel32();
  if (!k32) return (win32 = null);
  const k = k32.lib;
  const ptr = k32.ptr;
  {
    // scratch buffers, reused (each thread loads its own copy of this module)
    let pathBuf = new Uint16Array(1024);
    let finalBuf = new Uint16Array(1024);
    const sizeOut = new BigInt64Array(1);
    const readOut = new Uint32Array(1);
    // BY_HANDLE_FILE_INFORMATION: 52 bytes, dwVolumeSerialNumber at 28, nFileIndexHigh at 44, nFileIndexLow at 48
    const infoOut = new Uint32Array(13);
    win32 = {
      open(path, access, share, flags) {
        // \\?\ turns off Win32 name rewriting and the MAX_PATH limit; the path is already normalised and checked
        const s = `\\\\?\\${path}`;
        if (s.length + 1 > pathBuf.length) pathBuf = new Uint16Array(s.length + 1);
        for (let i = 0; i < s.length; i++) pathBuf[i] = s.charCodeAt(i);
        pathBuf[s.length] = 0;
        const h = k.symbols.CreateFileW(ptr(pathBuf), access, share, null, OPEN_EXISTING, flags, null) as bigint;
        return h === -1n || h === 0n ? null : h;
      },
      finalPath(h) {
        for (let tries = 0; tries < 2; tries++) {
          // 8 = FILE_NAME_OPENED | VOLUME_NAME_DOS: the path after every junction and link was followed, as opened
          // (cheaper than FILE_NAME_NORMALIZED, which looks up every component's spelling again). The result is the
          // length without the NUL, or the size needed.
          const n = k.symbols.GetFinalPathNameByHandleW(h, ptr(finalBuf), finalBuf.length, 8) as number;
          if (n === 0) return null;
          if (n < finalBuf.length) return Buffer.from(finalBuf.buffer, 0, n * 2).toString("utf16le");
          if (n > 32_768) return null;
          finalBuf = new Uint16Array(n + 1);
        }
        return null;
      },
      size(h) {
        if (!k.symbols.GetFileSizeEx(h, ptr(sizeOut))) return null;
        return sizeOut[0]! > BigInt(Number.MAX_SAFE_INTEGER) ? null : Number(sizeOut[0]);
      },
      fileId(h) {
        if (!k.symbols.GetFileInformationByHandle(h, ptr(infoOut))) return null;
        return { dev: BigInt(infoOut[7]!), ino: (BigInt(infoOut[11]!) << 32n) | BigInt(infoOut[12]!) };
      },
      read(h, buf, offset, length) {
        if (!k.symbols.ReadFile(h, ptr(buf, offset), length, ptr(readOut), null)) return null;
        return readOut[0]!;
      },
      close(h) {
        k.symbols.CloseHandle(h);
      },
    };
  }
  return win32;
}

/** Whether files are opened by handle and checked (Windows with bun:ffi, every POSIX system). */
export function handleCheckSupport(): "ok" | "unavailable" {
  return !WIN || win32Files() ? "ok" : "unavailable";
}

const trimSep = (p: string) => (p.length > 3 ? p.replace(/[\\/]+$/, "") : p);
const sameLocal = (a: string, b: string) => (WIN || process.platform === "darwin" ? trimSep(a).toLowerCase() === trimSep(b).toLowerCase() : trimSep(a) === trimSep(b));

/** Throws path.not_local or path.changed unless the open handle points to `expected` (Windows). */
function checkWinHandle(w: Win32Files, h: bigint, expected: string): void {
  const final = w.finalPath(h);
  if (final === null) throw new CzujkaError("path.changed", 409);
  if (/^\\\\\?\\UNC\\/i.test(final) || !/^\\\\\?\\[A-Za-z]:\\/.test(final)) throw new CzujkaError("path.not_local", 400, { reason: "handle_not_local" });
  if (!sameLocal(final.slice(4), normalize(expected))) throw new CzujkaError("path.changed", 409);
}

/** Throws path.changed unless descriptor fd (stat st) is the object at `expected` (POSIX). */
/**
 * POSIX open failed. O_NOFOLLOW refuses a link in the last place of the path with ELOOP (EMLINK on FreeBSD): the
 * checked file or folder was swapped for a link after the check, so that is path.changed, like a link found on the
 * way by checkPosixFd. ENOTDIR from O_DIRECTORY on a link is the same case. Anything else: path.not_found.
 */
function posixOpenError(e: unknown, expected: string): CzujkaError {
  const code = (e as { code?: string })?.code;
  if (code === "ELOOP" || code === "EMLINK") return new CzujkaError("path.changed", 409);
  try {
    if (lstatSync(expected).isSymbolicLink()) return new CzujkaError("path.changed", 409);
  } catch {
    // gone: not found
  }
  return new CzujkaError("path.not_found", 404);
}

function checkPosixFd(fd: number, st: { dev: number; ino: number }, expected: string): void {
  let viaProc: string | null = null;
  try {
    viaProc = readlinkSync(`/proc/self/fd/${fd}`);
  } catch {
    viaProc = null; // no /proc (macOS, BSD): compare the identity of the descriptor with the path
  }
  if (viaProc !== null && viaProc.startsWith("/")) {
    if (!sameLocal(viaProc, normalize(expected))) throw new CzujkaError("path.changed", 409);
    return;
  }
  let l;
  let real: string;
  try {
    l = lstatSync(expected);
    real = realpathSync(expected);
  } catch {
    throw new CzujkaError("path.changed", 409);
  }
  if (l.dev !== st.dev || l.ino !== st.ino || !sameLocal(real, normalize(expected))) throw new CzujkaError("path.changed", 409);
}

/**
 * Reads a file whose path was checked before (resolveLocalPath, the scanner's walk): opens it, checks that the open
 * handle points to that same path, and reads from the handle. Throws path.not_found (cannot be opened), path.changed
 * (the handle points somewhere else: something on the way was swapped after the check), path.not_local (it points to
 * a share), path.not_file, and file.too_large (over maxBytes; data.size).
 */
export function readVerifiedFile(expected: string, maxBytes: number): Uint8Array {
  if (WIN) {
    const w = win32Files();
    if (!w) return readByPath(expected, maxBytes);
    const h = w.open(normalize(expected), GENERIC_READ, SHARE_ALL, 0);
    if (h === null) throw new CzujkaError("path.not_found", 404);
    try {
      checkWinHandle(w, h, expected);
      const size = w.size(h);
      if (size === null) throw new CzujkaError("path.not_file", 400);
      if (size > maxBytes) throw new CzujkaError("file.too_large", 413, { size });
      const buf = new Uint8Array(size);
      let off = 0;
      while (off < size) {
        const n = w.read(h, buf, off, Math.min(READ_CHUNK, size - off));
        if (n === null) throw new CzujkaError("path.not_file", 400);
        if (n === 0) break;
        off += n;
      }
      return off === size ? buf : buf.subarray(0, off);
    } finally {
      w.close(h);
    }
  }
  let fd: number;
  try {
    // O_NONBLOCK: a FIFO swapped in after the check must not hang the open
    fd = openSync(expected, fsc.O_RDONLY | (fsc.O_NOFOLLOW ?? 0) | (fsc.O_NONBLOCK ?? 0));
  } catch (e) {
    throw posixOpenError(e, expected);
  }
  try {
    const st = fstatSync(fd);
    if (!st.isFile()) throw new CzujkaError("path.not_file", 400);
    checkPosixFd(fd, st, expected);
    if (st.size > maxBytes) throw new CzujkaError("file.too_large", 413, { size: st.size });
    const buf = new Uint8Array(st.size);
    let off = 0;
    while (off < st.size) {
      const n = readSync(fd, buf, off, Math.min(READ_CHUNK, st.size - off), null);
      if (n === 0) break;
      off += n;
    }
    return off === st.size ? buf : buf.subarray(0, off);
  } finally {
    closeSync(fd);
  }
}

/**
 * U-11: checks that descriptor fd, opened by path a moment ago, is the file at `expected` reached without any link,
 * junction or share on the way: the path is opened again and checked like readVerifiedFile, and both must be the same
 * file (volume serial and file index on Windows). Throws path.changed, path.not_local or path.not_found. Without
 * bun:ffi on Windows only the identity of fd and of the path (lstat, no link) is compared.
 */
export function checkOpenFile(fd: number, expected: string): void {
  let st;
  try {
    st = fstatSync(fd, { bigint: true });
  } catch {
    throw new CzujkaError("path.not_found", 404);
  }
  if (!WIN) {
    checkPosixFd(fd, { dev: Number(st.dev), ino: Number(st.ino) }, expected);
    return;
  }
  const w = win32Files();
  if (!w) {
    let l;
    try {
      l = lstatSync(expected, { bigint: true });
    } catch {
      throw new CzujkaError("path.changed", 409);
    }
    if (l.isSymbolicLink() || l.dev !== st.dev || l.ino !== st.ino) throw new CzujkaError("path.changed", 409);
    return;
  }
  const h = w.open(normalize(expected), FILE_READ_ATTRIBUTES, SHARE_ALL, FILE_FLAG_BACKUP_SEMANTICS);
  if (h === null) throw new CzujkaError("path.changed", 409);
  try {
    checkWinHandle(w, h, expected);
    const id = w.fileId(h);
    if (id === null || id.dev !== st.dev || id.ino !== st.ino) throw new CzujkaError("path.changed", 409);
  } finally {
    w.close(h);
  }
}

/** Without a handle check (Windows without bun:ffi): the path is read as before. */
function readByPath(p: string, maxBytes: number): Uint8Array {
  let st;
  try {
    st = statSync(p);
  } catch {
    throw new CzujkaError("path.not_found", 404);
  }
  if (!st.isFile()) throw new CzujkaError("path.not_file", 400);
  if (st.size > maxBytes) throw new CzujkaError("file.too_large", 413, { size: st.size });
  return readFileSync(p);
}

/**
 * S-13: an error raised while a scan of an already checked folder runs, when the folder vanished (ENOENT, ENOTDIR,
 * path.not_found) or is no longer the one that was checked (path.changed). Returns scan.path_refused with reason
 * path_changed, so the answer says what happened instead of a generic internal error; null for any other error.
 * The scan still fails: the caller stores nothing and the gate stays closed.
 */
export function pathRaceError(e: unknown, path: string): CzujkaError | null {
  const code = e instanceof CzujkaError ? e.code : e && typeof e === "object" && "code" in e && typeof e.code === "string" ? e.code : "";
  if (code === "ENOENT" || code === "ENOTDIR" || code === "path.changed" || code === "path.not_found") {
    return new CzujkaError("scan.path_refused", 400, { path, reason: "path_changed" });
  }
  return null;
}

export interface VerifiedDir {
  /** True when, until close(), neither this folder nor any folder above it can be renamed or deleted (Windows). */
  readonly pinned: boolean;
  close(): void;
}

/**
 * Opens a folder whose path was checked before and checks where the handle points (same errors as readVerifiedFile).
 * pin: keep the handle until close(). On Windows it is opened without delete sharing, so the folder cannot be renamed
 * or deleted and, as with any open handle, no folder above it can be renamed: the checked path keeps naming the same
 * folder. When another program holds the folder in a way that forbids this, the check is made without the pin.
 * Elsewhere the descriptor is closed at once (POSIX has no such lock).
 */
export function openVerifiedDir(expected: string, opts: { pin?: boolean } = {}): VerifiedDir {
  const none: VerifiedDir = { pinned: false, close() {} };
  if (WIN) {
    const w = win32Files();
    if (!w) return none;
    const p = normalize(expected);
    let h = opts.pin ? w.open(p, FILE_LIST_DIRECTORY | FILE_READ_ATTRIBUTES, SHARE_READ_WRITE, FILE_FLAG_BACKUP_SEMANTICS) : null;
    const pinned = h !== null;
    h ??= w.open(p, FILE_READ_ATTRIBUTES, SHARE_ALL, FILE_FLAG_BACKUP_SEMANTICS);
    if (h === null) throw new CzujkaError("path.not_found", 404);
    const handle = h;
    try {
      checkWinHandle(w, handle, expected);
    } catch (e) {
      w.close(handle);
      throw e;
    }
    if (!pinned) {
      w.close(handle);
      return none;
    }
    let open = true;
    return {
      pinned: true,
      close() {
        if (open) w.close(handle);
        open = false;
      },
    };
  }
  let fd: number;
  try {
    fd = openSync(expected, fsc.O_RDONLY | (fsc.O_DIRECTORY ?? 0) | (fsc.O_NOFOLLOW ?? 0));
  } catch (e) {
    throw posixOpenError(e, expected);
  }
  try {
    const st = fstatSync(fd);
    if (!st.isDirectory()) throw new CzujkaError("path.not_found", 404);
    checkPosixFd(fd, st, expected);
  } finally {
    closeSync(fd);
  }
  return none;
}

/**
 * U-16: the data folder (CZUJKA_HOME, --home) passes the same gate as any path from outside: no share, device,
 * mapped or unknown drive, or link to one, checked on the nearest folder that exists before anything is created.
 * The daemon checks it at start; V-11: the CLI, the hook and the MCP bridge check it too before they read the token
 * or daemon.json from it.
 */
export function assertLocalHome(home: string): void {
  let cur = resolve(home);
  for (let i = 0; i < 64; i++) {
    try {
      resolveLocalPath(cur);
      return;
    } catch (e) {
      const code = e instanceof CzujkaError ? e.code : "";
      if (code !== "path.not_found") throw new CzujkaError("daemon.home_not_local", 500, { reason: (e as CzujkaError).data?.reason ?? code });
      const up = dirname(cur);
      if (up === cur) return;
      cur = up;
    }
  }
}
