// Who may talk to the daemon: the bearer token (CLI, stdio bridge, MCP clients) and panel sessions.
// Token: 32 random bytes, base64url, in run/token (0600 on POSIX, written atomically).
// Sessions (S-06, N-07): 128 random bits the panel keeps in sessionStorage of its own origin (scheme, host AND
// port) and sends in the X-Czujka-Session header; 12 hours idle, 7 days at most, all of them end on token rotation.
// No cookie: cookies are shared by every port of 127.0.0.1, so any other local server could collect them. Only the
// SHA-256 is stored (setting "auth.sessions").

import { createHash, createHmac, randomBytes, timingSafeEqual } from "node:crypto";
import { chmodSync, existsSync, mkdirSync, readFileSync, renameSync, unlinkSync, writeFileSync } from "node:fs";
import { platform } from "node:os";
import { dirname } from "node:path";
import type { Db } from "../core/db.ts";
import { getSetting, setSetting } from "../core/db.ts";
import type { Paths } from "../core/paths.ts";

const TOKEN_RE = /^[A-Za-z0-9_-]{43}$/;

function sha256(s: string): Buffer {
  return createHash("sha256").update(s, "utf8").digest();
}

function sha256hex(s: string): string {
  return createHash("sha256").update(s, "utf8").digest("hex");
}

/** Reads the token file. Null when missing or malformed. */
export function readToken(paths: Paths): string | null {
  try {
    const t = readFileSync(paths.tokenFile, "utf8").trim();
    return TOKEN_RE.test(t) ? t : null;
  } catch {
    return null;
  }
}

/** Returns the existing token or creates one (atomic write, owner-only permissions). */
export function ensureToken(paths: Paths): string {
  const existing = readToken(paths);
  if (existing) return existing;
  writeTokenFile(paths, randomBytes(32).toString("base64url"));
  // Another process may have won the race: the file on disk is the truth.
  return readToken(paths)!;
}

/** New token on disk (`czujka token rotate`): the old one stops working at once. Returns the new token. */
export function rotateToken(paths: Paths): string {
  const token = randomBytes(32).toString("base64url");
  writeTokenFile(paths, token);
  return token;
}

function writeTokenFile(paths: Paths, token: string): void {
  mkdirSync(dirname(paths.tokenFile), { recursive: true });
  const tmp = `${paths.tokenFile}.${process.pid}.${randomBytes(6).toString("hex")}.tmp`;
  try {
    writeFileSync(tmp, token, { encoding: "utf8", mode: 0o600, flag: "wx" });
    if (platform() !== "win32") chmodSync(tmp, 0o600);
    renameSync(tmp, paths.tokenFile);
  } finally {
    if (existsSync(tmp)) {
      try {
        unlinkSync(tmp);
      } catch {
        // best effort
      }
    }
  }
}

// ---------------------------------------------------------------- ping proof (S-05)

/** Nonce of GET /api/v1/ping?nonce=: base64url of 16 to 64 random bytes. */
export function isValidNonce(n: string | null): n is string {
  if (n === null || !/^[A-Za-z0-9_-]{22,86}$/.test(n)) return false;
  const len = Buffer.from(n, "base64url").length;
  return len >= 16 && len <= 64;
}

/**
 * Proof that the server on this port holds our token, without the token ever leaving the client:
 * base64url(HMAC-SHA256(key = token, msg = "czujka-ping|" + nonce + "|" + port)).
 */
export function pingProof(token: string, nonce: string, port: number): string {
  return createHmac("sha256", token).update(`czujka-ping|${nonce}|${port}`, "utf8").digest("base64url");
}

/** Constant-time comparison of two secrets (hashing first makes the lengths equal). */
export function secretEquals(expected: string, presented: string): boolean {
  return timingSafeEqual(sha256(expected), sha256(presented));
}

export function bearerOf(req: Request): string | null {
  const h = req.headers.get("authorization");
  if (!h) return null;
  const m = /^Bearer[ ]+([A-Za-z0-9._~+/=-]{1,512})$/.exec(h.trim());
  return m ? m[1]! : null;
}

// ---------------------------------------------------------------- sessions

/** Header that carries the panel session (S-06). */
export const SESSION_HEADER = "x-czujka-session";
/** Cookie of an earlier build. Never set or read any more; a browser that still sends it gets it deleted. */
export const LEGACY_COOKIE = "czujka_session";
/** Rolling idle limit (N-07): a session nobody used for 12 hours is gone. */
export const SESSION_IDLE_HOURS = 12;
/** Hard ceiling from creation, however active the session is. */
export const SESSION_MAX_DAYS = 7;
export const MAX_SESSIONS = 20;
const IDLE_MS = SESSION_IDLE_HOURS * 3_600_000;
const MAX_MS = SESSION_MAX_DAYS * 86_400_000;
/** Rolling expiry is written at most this often per session, to avoid a DB write per request. */
const TOUCH_EVERY_MS = 15 * 60_000;
const SESSION_RE = /^[A-Za-z0-9_-]{22}$/;

interface StoredSession {
  h: string;
  created: number;
  expires: number;
}

export class SessionStore {
  constructor(
    private readonly db: Db,
    private readonly now: () => number,
  ) {}

  private load(): StoredSession[] {
    const raw = getSetting<unknown>(this.db, "auth.sessions", []);
    if (!Array.isArray(raw)) return [];
    const t = this.now();
    return raw.filter(
      (s): s is StoredSession =>
        typeof s === "object" && s !== null && typeof s.h === "string" && /^[0-9a-f]{64}$/.test(s.h) && typeof s.expires === "number" && typeof s.created === "number" && s.expires > t && s.created + MAX_MS > t,
    );
  }

  private save(list: StoredSession[]): void {
    setSetting(this.db, "auth.sessions", list);
  }

  /** New session: returns the raw secret (never stored). The oldest sessions drop out above MAX_SESSIONS. */
  create(): string {
    const raw = randomBytes(16).toString("base64url");
    const t = this.now();
    const list = this.load();
    list.push({ h: sha256hex(raw), created: t, expires: Math.min(t + IDLE_MS, t + MAX_MS) });
    list.sort((a, b) => b.created - a.created);
    this.save(list.slice(0, MAX_SESSIONS));
    return raw;
  }

  /** Valid session? Moves the rolling expiry (never past the hard ceiling). Returns the session key (hash) or null. */
  check(raw: string | null): string | null {
    if (!raw || !SESSION_RE.test(raw)) return null;
    const h = Buffer.from(sha256hex(raw), "hex");
    const list = this.load();
    let hit: StoredSession | undefined;
    for (const x of list) if (timingSafeEqual(Buffer.from(x.h, "hex"), h)) hit = x;
    if (!hit) return null;
    const t = this.now();
    const next = Math.min(t + IDLE_MS, hit.created + MAX_MS);
    if (next - hit.expires >= TOUCH_EVERY_MS) {
      hit.expires = next;
      this.save(list);
    }
    return hit.h;
  }

  /**
   * T-02: is the session with this key (hash) still valid? Unlike check() it never moves the expiry: an open event
   * stream must not keep a session alive.
   */
  isActive(h: string): boolean {
    return this.load().some((x) => x.h === h);
  }

  /** Ends one session. Returns its key (hash) when the secret was well formed, so its streams can be closed. */
  revoke(raw: string | null): string | null {
    if (!raw || !SESSION_RE.test(raw)) return null;
    const h = sha256hex(raw);
    this.save(this.load().filter((x) => x.h !== h));
    return h;
  }

  /** N-06: every panel session ends (token rotation). Returns how many there were. */
  revokeAll(): number {
    const n = this.load().length;
    this.save([]);
    return n;
  }
}

/** N-06 for `czujka token rotate` without a running daemon: the stored sessions are dropped in the database. */
export function revokeAllSessions(db: Db): void {
  setSetting(db, "auth.sessions", []);
}

/** Deletes the earlier-build cookie in a browser that still sends it. */
export function clearedLegacyCookie(): string {
  return `${LEGACY_COOKIE}=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0`;
}

export function hasLegacyCookie(req: Request): boolean {
  const h = req.headers.get("cookie");
  if (!h) return false;
  return h.split(";").some((part) => part.split("=")[0]!.trim() === LEGACY_COOKIE);
}

// ---------------------------------------------------------------- one-time login codes

export const LOGIN_CODE_TTL_MS = 60_000;
/** S-11: a failed exchange waits this long; there is no global lock-out any more (it let anyone lock the user out). */
export const LOGIN_FAIL_DELAY_MS = 250;

export class LoginCodes {
  /** sha256(code) -> expiry. Codes live in memory only. */
  private codes = new Map<string, number>();

  constructor(private readonly now: () => number) {}

  /** 128 random bits, valid 60 s, single use. */
  issue(): string {
    this.prune();
    const code = randomBytes(16).toString("base64url");
    this.codes.set(sha256hex(code), this.now() + LOGIN_CODE_TTL_MS);
    return code;
  }

  /** Single use: a valid code is removed on the first try. */
  redeem(code: string | null): boolean {
    this.prune();
    if (!code || !/^[A-Za-z0-9_-]{22}$/.test(code)) return false;
    const h = sha256hex(code);
    const exp = this.codes.get(h);
    this.codes.delete(h);
    return exp !== undefined && exp > this.now();
  }

  private prune(): void {
    const t = this.now();
    for (const [h, exp] of this.codes) if (exp <= t) this.codes.delete(h);
    while (this.codes.size > 100) {
      // Never more than 100 live codes; drop the oldest.
      const first = this.codes.keys().next().value;
      if (first === undefined) break;
      this.codes.delete(first);
    }
  }
}

// ---------------------------------------------------------------- stream tickets (EventSource cannot send headers)

export const TICKET_TTL_MS = 30_000;
export const MAX_TICKETS = 200;
/** U-17: one credential never holds more live tickets than this; its own oldest go first. */
export const MAX_TICKETS_PER_OWNER = 8;

/** A redeemed ticket: who asked for it and, for the token, which token generation was current at issue (U-05). */
export interface TicketGrant {
  owner: string;
  gen: number;
}

export class StreamTickets {
  /** sha256(ticket) -> owner, token generation at issue and expiry. Memory only; insertion order = age. */
  private tickets = new Map<string, { owner: string; gen: number; expires: number }>();

  constructor(private readonly now: () => number) {}

  /**
   * 128 random bits, 30 s, single use. owner: "s:<session hash>", or "token". gen: the token generation the request
   * was authenticated under (U-05: a ticket asked for with a token that was rotated meanwhile is void at redeem).
   */
  issue(owner: string, gen = 0): { ticket: string; expiresInMs: number } {
    this.prune();
    // U-17: an owner over its share drops its own oldest ticket, never someone else's.
    const mine = [...this.tickets].filter(([, x]) => x.owner === owner);
    for (let i = 0; i <= mine.length - MAX_TICKETS_PER_OWNER; i++) this.tickets.delete(mine[i]![0]);
    if (this.tickets.size >= MAX_TICKETS) this.evictFromLargestOwner();
    const ticket = randomBytes(16).toString("base64url");
    this.tickets.set(sha256hex(ticket), { owner, gen, expires: this.now() + TICKET_TTL_MS });
    return { ticket, expiresInMs: TICKET_TTL_MS };
  }

  /** Pool full: the oldest ticket of the owner holding the most goes (ties: the one whose oldest ticket is oldest). */
  private evictFromLargestOwner(): void {
    const counts = new Map<string, number>();
    for (const x of this.tickets.values()) counts.set(x.owner, (counts.get(x.owner) ?? 0) + 1);
    let top: string | null = null;
    for (const [o, n] of counts) if (top === null || n > counts.get(top)!) top = o;
    for (const [h, x] of this.tickets) {
      if (x.owner !== top) continue;
      this.tickets.delete(h);
      return;
    }
  }

  /** N-06: every ticket is void (token rotation). */
  clear(): void {
    this.tickets.clear();
  }

  /** T-02: the tickets of one owner are void (that session signed out). Returns how many there were. */
  revokeOwner(owner: string): number {
    let n = 0;
    for (const [h, x] of this.tickets) {
      if (x.owner !== owner) continue;
      this.tickets.delete(h);
      n++;
    }
    return n;
  }

  /** Owner and token generation of a valid ticket (and the ticket is used up), or null. */
  redeem(ticket: string | null): TicketGrant | null {
    this.prune();
    if (!ticket || !/^[A-Za-z0-9_-]{22}$/.test(ticket)) return null;
    const h = sha256hex(ticket);
    const t = this.tickets.get(h);
    this.tickets.delete(h);
    return t && t.expires > this.now() ? { owner: t.owner, gen: t.gen } : null;
  }

  /** Live tickets of one owner (tests, diagnostics). */
  countOf(owner: string): number {
    let n = 0;
    for (const x of this.tickets.values()) if (x.owner === owner) n++;
    return n;
  }

  private prune(): void {
    const t = this.now();
    for (const [h, x] of this.tickets) if (x.expires <= t) this.tickets.delete(h);
  }
}

// ---------------------------------------------------------------- token redaction (U-02)

/**
 * Every spelling of the token a response could carry by accident: the token itself, its 32 bytes as base64 (with
 * and without padding) and hex in either case, and the token text as base64, base64url and hex (a Basic header,
 * an encoded config). Used as a last guard on everything sent to a panel session.
 */
export function tokenNeedles(token: string): string[] {
  const bytes = Buffer.from(token, "base64url");
  const text = Buffer.from(token, "utf8");
  const out = new Set<string>([
    token,
    bytes.toString("base64"),
    bytes.toString("base64").replace(/=+$/, ""),
    bytes.toString("hex"),
    bytes.toString("hex").toUpperCase(),
    text.toString("base64"),
    text.toString("base64").replace(/=+$/, ""),
    text.toString("base64url"),
    text.toString("hex"),
    text.toString("hex").toUpperCase(),
  ]);
  return [...out].filter((s) => s.length >= 16);
}

export const REDACTED = "[redacted]";

/** Replaces every needle in text. Returns the text and whether anything was replaced. */
export function redactNeedles(text: string, needles: readonly string[]): { text: string; hit: boolean } {
  let hit = false;
  let out = text;
  for (const n of needles) {
    if (!out.includes(n)) continue;
    hit = true;
    out = out.split(n).join(REDACTED);
  }
  return { text: out, hit };
}
