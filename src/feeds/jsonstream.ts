// Streaming reader for one large JSON document of the shape { ..., "<key>": [ {...}, {...}, ... ], ... }.
//
// The NVD 2.0 data feeds are single JSON objects of up to several hundred megabytes with every record in the
// "vulnerabilities" array. This scanner walks the text once, keeps only the record being read (each record is
// handed out as its own JSON text and parsed alone) and the small part outside the array (capped), so memory
// stays bounded by the largest record, not by the file. Strings and escapes are tracked, so brackets inside text
// never count.

import { FeedError } from "./adapter.ts";

export interface JsonArrayLimits {
  /** Largest single array element, in characters. */
  maxItemChars: number;
  /** Text outside the array kept for the header (totalResults, format, ...). */
  maxOutsideChars: number;
}

const DEFAULT_LIMITS: JsonArrayLimits = { maxItemChars: 8_000_000, maxOutsideChars: 64 * 1024 };

export class JsonArrayStream {
  private depth = 0;
  private inStr = false;
  private esc = false;
  /** A string at depth 1 is being read (candidate key). */
  private keyOn = false;
  private keyParts: string[] = [];
  private keyStart = 0;
  private pendingKey: string | null = null;
  private inArray = false;
  private arrayDone = false;
  private inItem = false;
  private item: string[] = [];
  private itemChars = 0;
  private outside: string[] = [];
  private outsideChars = 0;
  private limits: JsonArrayLimits;
  /** Elements read so far. */
  count = 0;

  constructor(
    private key: string,
    private onItem: (json: string) => void,
    limits: Partial<JsonArrayLimits> = {},
  ) {
    this.limits = { ...DEFAULT_LIMITS, ...limits };
  }

  /** Feeds the next piece of text (any split point, also inside strings and escapes). */
  push(s: string): void {
    const n = s.length;
    let itemFrom = this.inItem ? 0 : -1;
    let outFrom = this.inArray ? -1 : 0;
    if (this.keyOn) this.keyStart = 0;
    for (let i = 0; i < n; i++) {
      const c = s.charCodeAt(i);
      if (this.inStr) {
        if (this.esc) this.esc = false;
        else if (c === 92) this.esc = true;
        else if (c === 34) {
          this.inStr = false;
          if (this.keyOn) {
            this.keyOn = false;
            this.keyParts.push(s.slice(this.keyStart, i));
            const k = this.keyParts.join("");
            this.keyParts = [];
            this.pendingKey = k.length <= 64 ? k : null;
          }
        }
        continue;
      }
      switch (c) {
        case 34: // "
          if (this.inArray && this.depth === 2) throw new FeedError("feed.bad_format", { reason: "array element is not an object" });
          this.inStr = true;
          if (this.depth === 1 && !this.inArray) {
            this.keyOn = true;
            this.keyStart = i + 1;
            this.keyParts = [];
          }
          break;
        case 123: // {
        case 91: // [
          if (this.inArray && this.depth === 2) {
            if (c !== 123) throw new FeedError("feed.bad_format", { reason: "array element is not an object" });
            this.inItem = true;
            itemFrom = i;
          } else if (!this.inArray && !this.arrayDone && this.depth === 1 && c === 91 && this.pendingKey === this.key) {
            this.keepOutside(s.slice(outFrom, i + 1));
            outFrom = -1;
            this.inArray = true;
          }
          this.depth++;
          break;
        case 125: // }
        case 93: // ]
          this.depth--;
          if (this.depth < 0) throw new FeedError("feed.bad_format", { reason: "unbalanced" });
          if (this.inItem && this.depth === 2) {
            this.item.push(s.slice(itemFrom, i + 1));
            this.itemChars += i + 1 - itemFrom;
            this.emit();
            itemFrom = -1;
          } else if (this.inArray && this.depth === 1 && c === 93) {
            this.inArray = false;
            this.arrayDone = true;
            outFrom = i;
          }
          break;
        case 44: // ,
          if (this.depth === 1) this.pendingKey = null;
          break;
        default:
          if (this.inArray && this.depth === 2 && c > 32 && !this.inItem) throw new FeedError("feed.bad_format", { reason: "array element is not an object" });
      }
    }
    if (this.inItem && itemFrom >= 0) {
      this.item.push(s.slice(itemFrom));
      this.itemChars += n - itemFrom;
      if (this.itemChars > this.limits.maxItemChars) throw new FeedError("feed.bad_format", { reason: "record too large", chars: this.itemChars });
    }
    if (this.keyOn) this.keyParts.push(s.slice(this.keyStart));
    if (outFrom >= 0) this.keepOutside(s.slice(outFrom));
  }

  private keepOutside(t: string): void {
    if (this.outsideChars + t.length > this.limits.maxOutsideChars) throw new FeedError("feed.bad_format", { reason: "header too large" });
    this.outside.push(t);
    this.outsideChars += t.length;
  }

  private emit(): void {
    const json = this.item.length === 1 ? this.item[0]! : this.item.join("");
    this.item = [];
    this.itemChars = 0;
    this.inItem = false;
    if (json.length > this.limits.maxItemChars) throw new FeedError("feed.bad_format", { reason: "record too large", chars: json.length });
    this.count++;
    this.onItem(json);
  }

  /**
   * Checks that the document ended cleanly and returns the parsed object outside the array (with the array left
   * empty), so the caller can read header fields such as totalResults.
   */
  finish(): Record<string, unknown> {
    if (this.inStr || this.depth !== 0 || this.inItem) throw new FeedError("feed.bad_format", { reason: "truncated" });
    if (!this.arrayDone) throw new FeedError("feed.bad_format", { reason: `no ${this.key} array` });
    const text = this.outside.join("");
    // the kept text runs up to and including "[" and resumes at "]": together a document with an empty array
    let parsed: unknown;
    try {
      parsed = JSON.parse(text);
    } catch {
      throw new FeedError("feed.bad_format", { reason: "header" });
    }
    if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed)) throw new FeedError("feed.bad_format", { reason: "header" });
    return parsed as Record<string, unknown>;
  }
}
