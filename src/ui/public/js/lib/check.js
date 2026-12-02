// Safe versions for component groups: POST /check in one batch for the visible groups, cached for a few minutes.
// The request only reads the local database.

import { api } from "./api.js";
import { checkKey } from "./groups.js";
import { safeFromCheck } from "./data.js";

const TTL = 5 * 60_000;
/** @type {Map<string, { at: number, safe: string | null }>} */
const cache = new Map();

/**
 * @param {Array<{ ecosystem: string, name: string, version: string }>} queries
 * @param {AbortSignal} [signal]
 * @returns {Promise<Map<string, string | null>>} key -> safe version (null: none exists, "review": a person must judge)
 */
export async function safeVersions(queries, signal) {
  const now = Date.now();
  /** @type {Map<string, string | null>} */
  const out = new Map();
  const missing = [];
  for (const q of queries) {
    const k = checkKey(q.ecosystem, q.name, q.version);
    const hit = cache.get(k);
    if (hit && now - hit.at < TTL) out.set(k, hit.safe);
    else missing.push(q);
  }
  for (let i = 0; i < missing.length; i += 500) {
    const part = missing.slice(i, i + 500);
    const r = await api.post("/check", { packages: part }, { timeout: 60_000, signal });
    for (const item of r?.items ?? []) {
      const q = item.query ?? {};
      const k = checkKey(q.ecosystem, q.name, q.version);
      const safe = safeFromCheck(item);
      cache.set(k, { at: now, safe });
      out.set(k, safe);
    }
  }
  return out;
}

/** Forget cached answers (after a feed update the safe version can change). */
export function clearSafeVersions() {
  cache.clear();
}
