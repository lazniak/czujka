// The run/daemon.json file and the "is the daemon alive" checks shared by the daemon, the CLI and autostart.
// S-05: "alive" means "proved that it holds our token" (verifyDaemon), never just "something answers ping": a
// program that took the port must not receive the token, a login code or a session.

import { randomBytes, timingSafeEqual } from "node:crypto";
import { existsSync, readFileSync, readlinkSync, realpathSync, unlinkSync } from "node:fs";
import { uptime } from "node:os";
import { basename, join } from "node:path";
import type { Paths } from "../core/paths.ts";
import { BIND_HOST, DEFAULT_PORT } from "../core/config.ts";
import { pingProof } from "../http/auth.ts";
import { readTokenFile, writeAtomic } from "./fsutil.ts";
import { LoopbackError, loopbackRequest, type LoopbackRequest, type LoopbackResponse } from "./loopback.ts";

export const VERIFY_TIMEOUT_MS = 3000;
/** N-09: a busy answer (429, 503, a timeout) is tried again this many times, this far apart. */
export const VERIFY_RETRIES = 3;
export const VERIFY_RETRY_MS = 200;

/**
 * ours: the server proved it holds our token. impostor: something answers but gives no valid proof. busy: 429, 503
 * or a timeout, still so after the retries (a flood or an overloaded daemon: never "another program"). none: nothing
 * listens on the port.
 */
export type DaemonProbe = "ours" | "impostor" | "busy" | "none";

type Request = (r: LoopbackRequest) => Promise<LoopbackResponse>;

/** One proof attempt. */
async function proofOnce(port: number, token: string, request: Request, timeoutMs: number): Promise<DaemonProbe> {
  const nonce = randomBytes(32).toString("base64url");
  let r: LoopbackResponse;
  try {
    // A constant loopback address: the S-16 test checks that this file never targets anything else.
    r = await request({ port, path: `/api/v1/ping?nonce=${nonce}`, timeoutMs, address: BIND_HOST });
  } catch (e) {
    return e instanceof LoopbackError && e.code === "timeout" ? "busy" : "none";
  }
  if (r.status === 429 || r.status === 503 || r.status === 408) return "busy";
  if (r.status !== 200) return "impostor";
  let j: { name?: unknown; proof?: unknown } | null = null;
  try {
    j = r.json<{ name?: unknown; proof?: unknown }>();
  } catch {
    j = null;
  }
  if (!j || j.name !== "czujka" || typeof j.proof !== "string") return "impostor";
  const want = Buffer.from(pingProof(token, nonce, port), "utf8");
  const got = Buffer.from(j.proof, "utf8");
  return got.length === want.length && timingSafeEqual(got, want) ? "ours" : "impostor";
}

/**
 * Checks the server on 127.0.0.1:port with a fresh random nonce: it must answer
 * HMAC-SHA256(token, "czujka-ping|" + nonce + "|" + port), compared in constant time. The token itself never leaves
 * this process. A busy answer is tried again VERIFY_RETRIES times VERIFY_RETRY_MS apart (N-09).
 */
export async function checkDaemon(
  port: number,
  token: string,
  request: Request = loopbackRequest,
  opts: { timeoutMs?: number; retries?: number; retryMs?: number; sleep?: (ms: number) => Promise<void> } = {},
): Promise<DaemonProbe> {
  if (!token || !Number.isInteger(port) || port < 1 || port > 65535) return "none";
  const retries = opts.retries ?? VERIFY_RETRIES;
  const sleep = opts.sleep ?? ((ms: number) => Bun.sleep(ms));
  let last: DaemonProbe = "none";
  for (let i = 0; i <= retries; i++) {
    last = await proofOnce(port, token, request, opts.timeoutMs ?? VERIFY_TIMEOUT_MS);
    if (last !== "busy") return last;
    if (i < retries) await sleep(opts.retryMs ?? VERIFY_RETRY_MS);
  }
  return last;
}

/** True only when the daemon on the port proved it holds our token (checkDaemon). Call before EVERY request with Authorization. */
export async function verifyDaemon(port: number, token: string, request: Request = loopbackRequest, timeoutMs = VERIFY_TIMEOUT_MS): Promise<boolean> {
  return (await checkDaemon(port, token, request, { timeoutMs })) === "ours";
}

/** ours, busy or impostor from the proof; without a token, anything that answers is an impostor; none: nothing answers. */
export async function probeDaemon(port: number, token: string | null, request: Request = loopbackRequest, opts: { sleep?: (ms: number) => Promise<void> } = {}): Promise<DaemonProbe> {
  if (token) {
    const p = await checkDaemon(port, token, request, opts);
    if (p !== "none") return p;
  }
  try {
    const r = await request({ port, path: "/api/v1/ping", timeoutMs: 1500, address: BIND_HOST });
    if (r.status === 429 || r.status === 503) return "busy";
    return r.status > 0 ? "impostor" : "none";
  } catch {
    return "none";
  }
}

export interface DaemonInfo {
  pid: number;
  port: number;
  startedAt: number;
  version: string;
}

export function readDaemonInfo(paths: Paths): DaemonInfo | null {
  try {
    const v = JSON.parse(readFileSync(paths.pidFile, "utf8")) as Partial<DaemonInfo>;
    if (typeof v.pid !== "number" || typeof v.port !== "number") return null;
    return { pid: v.pid, port: v.port, startedAt: Number(v.startedAt ?? 0), version: String(v.version ?? "") };
  } catch {
    return null;
  }
}

export function writeDaemonInfo(paths: Paths, info: DaemonInfo): void {
  writeAtomic(paths.pidFile, JSON.stringify(info, null, 2) + "\n", { mode: 0o600 });
}

export function removeDaemonInfo(paths: Paths, pid = process.pid): void {
  const cur = readDaemonInfo(paths);
  if (cur && cur.pid !== pid) return; // another instance owns it
  try {
    unlinkSync(paths.pidFile);
  } catch {
    // already gone
  }
}

export function isAlive(pid: number): boolean {
  if (!Number.isInteger(pid) || pid <= 0) return false;
  try {
    process.kill(pid, 0);
    return true;
  } catch (e) {
    return (e as NodeJS.ErrnoException).code === "EPERM";
  }
}

/** GET /api/v1/ping without proof: "something that calls itself czujka answers". Never enough to send a token. */
export async function ping(port: number, timeoutMs = 1500): Promise<{ ok: boolean; version: string | null }> {
  try {
    const r = await loopbackRequest({ port, path: "/api/v1/ping", timeoutMs, address: BIND_HOST });
    const j = r.json<{ name?: string; version?: string; ok?: boolean }>();
    if (r.status === 200 && j?.name === "czujka") return { ok: true, version: j.version ?? null };
  } catch {
    // not reachable
  }
  return { ok: false, version: null };
}

/** Port the daemon uses now (daemon.json) or the default. */
export function daemonPort(paths: Paths): number {
  return readDaemonInfo(paths)?.port ?? DEFAULT_PORT;
}

/** True when our daemon (live pid from daemon.json, or the default port) proves that it holds our token. */
export async function daemonRunning(paths: Paths): Promise<{ running: boolean; info: DaemonInfo | null; impostor: boolean; busy: boolean }> {
  const info = readDaemonInfo(paths);
  const token = readTokenFile(paths.tokenFile);
  const p = await probeDaemon(info?.port ?? DEFAULT_PORT, token);
  return { running: p === "ours", info, impostor: p === "impostor", busy: p === "busy" };
}

/** `czujka stop` drops this file; the daemon polls for it and shuts down gracefully (works the same on every OS). */
export function stopRequestFile(paths: Paths): string {
  return join(paths.run, "stop.request");
}

export function lockFile(paths: Paths): string {
  return join(paths.run, "daemon.lock");
}

export interface LockInfo {
  pid: number;
  startedAt: number;
}

/**
 * N-09: is the owner of run/daemon.lock a running Czujka? Its pid must be alive and started after this boot (a
 * lock from before a restart names a pid that may now belong to anything). On Linux the process image is compared
 * with ours through /proc/<pid>/exe (no program is started); elsewhere a live pid counts as Czujka.
 */
export function lockOwnerAlive(lock: LockInfo, alive: (pid: number) => boolean = isAlive): boolean {
  if (!lock.pid || lock.pid === process.pid || !alive(lock.pid)) return false;
  const bootedAt = Date.now() - uptime() * 1000;
  if (lock.startedAt > 0 && lock.startedAt < bootedAt - 60_000) return false;
  if (process.platform === "linux") {
    try {
      const exe = readlinkSync(`/proc/${lock.pid}/exe`).replace(/ \(deleted\)$/, "");
      const ours = realpathSync(process.execPath);
      return exe === ours || basename(exe) === basename(ours) || /czujka/i.test(basename(exe));
    } catch {
      // another user's process: /proc hides it; alive is all we know
      return true;
    }
  }
  return true;
}

/** run/daemon.lock: {pid, startedAt} (a bare pid from an earlier build is read too). Null when missing or unreadable. */
export function readLock(paths: Paths): LockInfo | null {
  try {
    const raw = readFileSync(lockFile(paths), "utf8").trim();
    if (/^\d+$/.test(raw)) return { pid: Number(raw), startedAt: 0 };
    const v = JSON.parse(raw) as Partial<LockInfo>;
    return typeof v.pid === "number" ? { pid: v.pid, startedAt: Number(v.startedAt ?? 0) } : null;
  } catch {
    return null;
  }
}

export function clearStopRequest(paths: Paths): void {
  const f = stopRequestFile(paths);
  if (existsSync(f)) {
    try {
      unlinkSync(f);
    } catch {
      // ignore
    }
  }
}
