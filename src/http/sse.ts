// GET /api/v1/stream: every bus event as an SSE event, a comment ping every 25 s, bounded number of streams:
// MAX_STREAMS in total and MAX_PER_OWNER per session (S-18). A new stream over the per-session limit closes that
// session's oldest stream, so one tab that keeps reconnecting cannot use up the pool.
// U-17: a full pool never refuses a new credential: the oldest stream of the owner holding the most streams is
// closed instead, so a holder of one credential cannot lock the others out.
//
// T-02: a stream lives only as long as the credential that opened it. The caller passes `alive` (session still
// valid without extending it, or the token generation unchanged); it is asked before every event and at every
// ping. Rotation and logout close streams at once through closeWhere; expiry is found by those checks, so nothing
// is sent after it and an idle stream ends within one ping interval.

import type { Bus } from "../core/bus.ts";
import { errorJson, securityHeaders } from "./respond.ts";

export const MAX_STREAMS = 20;
export const MAX_PER_OWNER = 4;
export const PING_MS = 25_000;

export class SseHub {
  /** Insertion order = age: the first entry of an owner is its oldest stream. */
  private closers = new Map<() => void, string>();

  /**
   * scrub: applied to every event payload before it is sent (U-02: the token never reaches a panel session, even
   * if some module put it on the bus by mistake). Identity by default.
   */
  constructor(
    private readonly bus: Bus,
    private readonly pingMs = PING_MS,
    private readonly scrub: (owner: string, data: string) => string = (_o, d) => d,
  ) {}

  get count(): number {
    return this.closers.size;
  }

  /** Streams held by one owner (tests, diagnostics). */
  countOf(owner: string): number {
    let n = 0;
    for (const o of this.closers.values()) if (o === owner) n++;
    return n;
  }

  /** owner: "s:<session hash>", or "token" for bearer clients. alive: false once the credential is gone. */
  open(req: Request, owner = "token", alive: () => boolean = () => true): Response {
    const mine = [...this.closers].filter(([, o]) => o === owner).map(([c]) => c);
    if (mine.length >= MAX_PER_OWNER) mine[0]!();
    if (this.closers.size >= MAX_STREAMS) this.evictFromLargestOwner();
    // Cannot happen after an eviction; kept as the hard ceiling.
    if (this.closers.size >= MAX_STREAMS) return errorJson("stream.limit", 429, { max: MAX_STREAMS });
    const enc = new TextEncoder();
    let close: () => void = () => {};
    const stream = new ReadableStream<Uint8Array>({
      start: (controller) => {
        let closed = false;
        const send = (chunk: string) => {
          if (closed) return;
          try {
            controller.enqueue(enc.encode(chunk));
          } catch {
            close();
          }
        };
        /** True while the credential holds; closes the stream otherwise (a failing check counts as gone). */
        const holds = (): boolean => {
          let ok = false;
          try {
            ok = alive();
          } catch {
            ok = false;
          }
          if (!ok) close();
          return ok;
        };
        const off = this.bus.onAny((name, payload) => {
          if (closed || !holds()) return;
          let data: string;
          try {
            data = JSON.stringify(payload ?? null);
          } catch {
            data = "null";
          }
          send(`event: ${name}\ndata: ${this.scrub(owner, data)}\n\n`);
        });
        const timer = setInterval(() => {
          if (holds()) send(": ping\n\n");
        }, this.pingMs);
        close = () => {
          if (closed) return;
          closed = true;
          off();
          clearInterval(timer);
          this.closers.delete(close);
          req.signal.removeEventListener("abort", close);
          try {
            controller.close();
          } catch {
            // already closed by the client
          }
        };
        this.closers.set(close, owner);
        req.signal.addEventListener("abort", close);
        send(": connected\n\n");
      },
      cancel: () => close(),
    });
    const h = new Headers({ "Content-Type": "text/event-stream; charset=utf-8", "X-Accel-Buffering": "no", Connection: "keep-alive" });
    return new Response(stream, { status: 200, headers: securityHeaders(h, "api") });
  }

  /** Pool full: closes the oldest stream of the owner holding the most (ties: the owner of the oldest stream). */
  private evictFromLargestOwner(): void {
    const counts = new Map<string, number>();
    for (const o of this.closers.values()) counts.set(o, (counts.get(o) ?? 0) + 1);
    let top: string | null = null;
    for (const [o, n] of counts) if (top === null || n > counts.get(top)!) top = o;
    for (const [c, o] of [...this.closers]) {
      if (o !== top) continue;
      c();
      return;
    }
  }

  closeAll(): void {
    for (const c of [...this.closers.keys()]) c();
  }

  /** Closes the streams whose owner matches (token rotation: all of them; logout: that session's). */
  closeWhere(match: (owner: string) => boolean): number {
    let n = 0;
    for (const [c, o] of [...this.closers]) {
      if (!match(o)) continue;
      c();
      n++;
    }
    return n;
  }
}
