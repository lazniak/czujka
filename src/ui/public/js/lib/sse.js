// Live events from /api/v1/stream. EventSource cannot send headers, so every connection first asks for a one-time
// ticket (POST /api/v1/stream/ticket, valid 30 s) and opens /api/v1/stream?ticket=<ticket>. A ticket is never reused:
// each reconnect gets a new one. Own reconnect with pauses of 1, 2, 5, 10 and 30 s; one connection per tab.

import { api, ApiError } from "./api.js";

export const BUS_EVENTS = [
  "feed.started", "feed.progress", "feed.finished", "scan.started", "scan.progress", "scan.finished", "findings.changed",
  "project.changed", "notification", "selfcheck.finished", "settings.changed", "db.restored",
];

export const DELAYS = [1000, 2000, 5000, 10000, 30000];

/**
 * @typedef {{
 *   getTicket?: () => Promise<string>,
 *   EventSource?: new (url: string) => EventSource,
 *   setTimeout?: (fn: () => void, ms: number) => any,
 *   clearTimeout?: (t: any) => void,
 *   doc?: { visibilityState: string, addEventListener(n: string, f: () => void): void, removeEventListener(n: string, f: () => void): void } | null,
 * }} StreamDeps
 */

/** Ticket from the daemon. @returns {Promise<string>} */
async function fetchTicket() {
  const r = await api.post("/stream/ticket", {}, { timeout: 10_000 });
  if (!r || typeof r.ticket !== "string" || !r.ticket) throw new ApiError(0, "stream.ticket_invalid");
  return r.ticket;
}

/**
 * @param {(name: string, data: any) => void} onEvent
 * @param {(state: "connecting" | "open" | "retry") => void} onState
 * @param {StreamDeps} [deps]
 * @returns {() => void} stop
 */
export function connectStream(onEvent, onState, deps = {}) {
  const getTicket = deps.getTicket ?? fetchTicket;
  const ES = deps.EventSource ?? globalThis.EventSource;
  const later = deps.setTimeout ?? ((fn, ms) => setTimeout(fn, ms));
  const cancel = deps.clearTimeout ?? ((t) => clearTimeout(t));
  const doc = deps.doc === undefined ? globalThis.document ?? null : deps.doc;
  /** @type {EventSource | null} */
  let es = null;
  let attempt = 0;
  /** @type {any} */
  let timer;
  let stopped = false;
  let wasOpen = false;
  /** True from asking for a ticket until the connection fails: guards against a second connection. */
  let busy = false;

  function retry() {
    busy = false;
    if (stopped) return;
    onState("retry");
    const delay = DELAYS[Math.min(attempt++, DELAYS.length - 1)] ?? 30000;
    cancel(timer);
    timer = later(open, delay);
    // Tell the app, so it can check whether the session has ended.
    onEvent("stream.error", { attempt });
  }

  async function open() {
    if (stopped || busy) return;
    busy = true;
    onState("connecting");
    let ticket;
    try {
      ticket = await getTicket();
    } catch (e) {
      // 401: the api client has already switched to the locked screen; do not knock again.
      if (e instanceof ApiError && e.status === 401) {
        busy = false;
        stopped = true;
        return;
      }
      retry();
      return;
    }
    if (stopped) {
      busy = false;
      return;
    }
    const source = new ES("/api/v1/stream?ticket=" + encodeURIComponent(ticket));
    es = source;
    source.onopen = () => {
      attempt = 0;
      onState("open");
      // After a gap, views refresh everything they show.
      if (wasOpen) onEvent("stream.reconnected", {});
      wasOpen = true;
    };
    for (const name of BUS_EVENTS) {
      source.addEventListener(name, (ev) => {
        let data;
        try {
          data = JSON.parse(/** @type {MessageEvent} */ (ev).data);
        } catch {
          return;
        }
        onEvent(name, data);
      });
    }
    source.onerror = () => {
      // EventSource would retry by itself with the spent ticket: close it and start again with a new one.
      source.close();
      if (es === source) es = null;
      retry();
    };
  }

  // Do not keep a hidden tab connected forever; reconnect when it is visible again.
  const onVisible = () => {
    if (doc && doc.visibilityState === "visible" && !es && !busy && !stopped) {
      cancel(timer);
      attempt = 0;
      open();
    }
  };
  doc?.addEventListener("visibilitychange", onVisible);
  open();
  return () => {
    stopped = true;
    cancel(timer);
    es?.close();
    es = null;
    doc?.removeEventListener("visibilitychange", onVisible);
  };
}
