// Panel session: the secret from the login link (/#k=<secret>), kept in sessionStorage or, when that fails, in memory.
// sessionStorage, not localStorage: the secret dies with the tab. A stored secret belongs to the origin
// 127.0.0.1:47650, and that origin belongs to whoever holds the port; when the daemon is down another local
// program could serve a page there and read what the browser kept (review 2, N-07). The less is kept, the better.
// The secret never goes into the DOM, the console, an address or an event: the address is cleaned at once.
// Pure enough for Bun tests: storage, location and history can be passed in.

export const STORAGE_KEY = "czujka.session";
/** base64url, 16 to 128 characters. Anything else is refused. */
const SECRET_RE = /^[A-Za-z0-9_-]{16,128}$/;

/** @type {string | null} */
let memory = null;

/** @typedef {{ getItem(k: string): string | null, setItem(k: string, v: string): void, removeItem(k: string): void }} StorageLike */

/** @type {string | null} A secret from a login link that waits for the daemon's word before it replaces the current one. */
let pending = null;

/** @returns {StorageLike | null} */
function defaultStorage() {
  try {
    return globalThis.sessionStorage ?? null;
  } catch {
    return null;
  }
}

/** Earlier builds kept the secret in localStorage: remove what they left. Runs once when the module loads. */
export function forgetLegacy() {
  try {
    globalThis.localStorage?.removeItem(STORAGE_KEY);
  } catch {
    /* blocked storage */
  }
}
forgetLegacy();

/** True for a well formed secret. @param {unknown} s */
export function isSecret(s) {
  return typeof s === "string" && SECRET_RE.test(s);
}

/**
 * Secret from a location hash: "#k=<secret>" (other parameters next to it are ignored). Null when absent or malformed.
 * @param {string} hash
 * @returns {{ present: boolean, secret: string | null }}
 */
export function parseFragment(hash) {
  const raw = String(hash ?? "").replace(/^#/, "");
  if (!/^k=|&k=/.test(raw)) return { present: false, secret: null };
  const v = new URLSearchParams(raw).get("k");
  return { present: true, secret: isSecret(v) ? v : null };
}

/** @param {StorageLike | null} [storage] */
export function getSecret(storage = defaultStorage()) {
  if (memory) return memory;
  try {
    const v = storage?.getItem(STORAGE_KEY) ?? null;
    if (isSecret(v)) {
      memory = v;
      return v;
    }
  } catch {
    /* blocked storage: memory only */
  }
  return null;
}

/** @param {string} secret @param {StorageLike | null} [storage] */
export function setSecret(secret, storage = defaultStorage()) {
  if (!isSecret(secret)) return false;
  memory = secret;
  try {
    storage?.setItem(STORAGE_KEY, secret);
  } catch {
    /* private window or blocked storage: the secret lives in memory until the tab closes */
  }
  return true;
}

/** Forgets the secret in memory and in storage. @param {StorageLike | null} [storage] */
export function clearSecret(storage = defaultStorage()) {
  memory = null;
  pending = null;
  try {
    storage?.removeItem(STORAGE_KEY);
  } catch {
    /* nothing stored */
  }
}

/**
 * Reads "#k=<secret>" from the address before the router runs and cleans the address at once, so the secret is
 * not in the history, a bookmark or a screenshot. Without a session the secret is stored and true comes back.
 * With a session it only waits (see confirmPending): any web page can send the browser to /#k=<anything>, and a
 * bogus value must not throw out a good session (review 2, N-12).
 * @param {{ location?: { hash: string, pathname: string }, history?: { replaceState(d: unknown, t: string, u: string): void }, storage?: StorageLike | null }} [env]
 */
export function takeSecretFromUrl(env = {}) {
  const loc = env.location ?? globalThis.location;
  const hist = env.history ?? globalThis.history;
  if (!loc) return false;
  const { present, secret } = parseFragment(loc.hash);
  if (!present) return false;
  try {
    hist?.replaceState(null, "", loc.pathname + "#/");
  } catch {
    /* replaceState refused: the router replaces the hash anyway */
  }
  if (!secret) return false;
  const storage = env.storage === undefined ? defaultStorage() : env.storage;
  const current = getSecret(storage);
  if (current && current !== secret) {
    pending = secret;
    return false;
  }
  return setSecret(secret, storage);
}

/** True when a login link brought a secret that still waits for confirmPending. */
export function hasPending() {
  return pending !== null;
}

/**
 * Asks the daemon whether the waiting secret is a live session (GET /api/v1/session with it) and only then lets
 * it replace the current one. Returns true when it was adopted.
 * @param {(secret: string) => Promise<boolean>} [verify]
 * @param {StorageLike | null} [storage]
 */
export async function confirmPending(verify = verifyWithDaemon, storage = defaultStorage()) {
  const candidate = pending;
  pending = null;
  if (!candidate) return false;
  let ok = false;
  try {
    ok = (await verify(candidate)) === true;
  } catch {
    ok = false;
  }
  return ok ? setSecret(candidate, storage) : false;
}

/** @param {string} secret */
async function verifyWithDaemon(secret) {
  const r = await fetch("/api/v1/session", { headers: { "X-Czujka-Session": secret, Accept: "application/json" }, credentials: "omit", cache: "no-store" });
  return r.status === 200;
}

/** Header of every /api/v1 request. Empty without a session. @param {StorageLike | null} [storage] */
export function sessionHeaders(storage) {
  const s = getSecret(storage);
  return s ? { "X-Czujka-Session": s } : {};
}
