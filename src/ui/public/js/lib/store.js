// Small shared state with subscribers, and safe browser storage.

/** @typedef {{ session: any, settings: any, overview: any, mode: "simple" | "expert", theme: string, streamState: string }} State */

/** @type {State} */
const state = { session: null, settings: null, overview: null, mode: "simple", theme: "dark", streamState: "connecting" };
/** @type {Set<(s: State, changed: string[]) => void>} */
const subs = new Set();

export function get() {
  return state;
}

/** @param {Partial<State>} patch */
export function set(patch) {
  const changed = [];
  for (const [k, v] of Object.entries(patch)) {
    if (/** @type {any} */ (state)[k] !== v) {
      /** @type {any} */ (state)[k] = v;
      changed.push(k);
    }
  }
  if (changed.length) for (const fn of subs) fn(state, changed);
}

/** @param {(s: State, changed: string[]) => void} fn */
export function subscribe(fn) {
  subs.add(fn);
  return () => subs.delete(fn);
}

const PREFIX = "czujka.";
/** @param {string} key */
export function load(key) {
  try {
    return globalThis.localStorage?.getItem(PREFIX + key) ?? null;
  } catch {
    return null;
  }
}
/** @param {string} key @param {string | null} value */
export function save(key, value) {
  try {
    if (value === null) globalThis.localStorage?.removeItem(PREFIX + key);
    else globalThis.localStorage?.setItem(PREFIX + key, value);
  } catch {
    // private mode or blocked storage: the panel works without it
  }
}
