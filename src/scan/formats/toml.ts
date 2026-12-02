// Small TOML reader (TOML 1.0 subset) for Cargo, Poetry, uv, PDM and pyproject files.
// Supported: tables, arrays of tables, dotted and quoted keys, basic/literal/multi-line strings,
// integers, floats, booleans, date-times (kept as strings), arrays (multi-line) and inline tables.
// Redefinition checks are relaxed: a later value overwrites an earlier one.

import { FormatError } from "./jsonc.ts";

export type TomlTable = Record<string, unknown>;

function put(obj: TomlTable, key: string, value: unknown): void {
  Object.defineProperty(obj, key, { value, enumerable: true, writable: true, configurable: true });
}

function isTable(v: unknown): v is TomlTable {
  return typeof v === "object" && v !== null && !Array.isArray(v);
}

class Toml {
  private i = 0;
  private line = 1;
  readonly root: TomlTable = {};
  private cur: TomlTable;

  constructor(
    private s: string,
    private maxDepth: number,
  ) {
    this.cur = this.root;
  }

  private err(reason: string): never {
    throw new FormatError("toml", reason, this.line);
  }

  private peek(k = 0): string | undefined {
    return this.s[this.i + k];
  }

  /** Spaces and tabs only. */
  private sp() {
    while (this.peek() === " " || this.peek() === "\t") this.i++;
  }

  /** Whitespace, newlines and comments (inside arrays). */
  private wsnl() {
    for (;;) {
      const c = this.peek();
      if (c === " " || c === "\t" || c === "\r") this.i++;
      else if (c === "\n") {
        this.i++;
        this.line++;
      } else if (c === "#") this.comment();
      else break;
    }
  }

  private comment() {
    while (this.i < this.s.length && this.s[this.i] !== "\n") this.i++;
  }

  /** Rest of the line must be empty or a comment. */
  private eol() {
    this.sp();
    if (this.peek() === "#") this.comment();
    if (this.peek() === "\r") this.i++;
    if (this.i < this.s.length) {
      if (this.peek() !== "\n") this.err("expected_newline");
      this.i++;
      this.line++;
    }
  }

  parse(): TomlTable {
    while (this.i < this.s.length) {
      this.wsnl();
      if (this.i >= this.s.length) break;
      if (this.peek() === "[") this.header();
      else this.keyValue(this.cur, 0);
      this.eol();
    }
    return this.root;
  }

  private header() {
    const arr = this.peek(1) === "[";
    this.i += arr ? 2 : 1;
    this.sp();
    const keys = this.key();
    this.sp();
    if (arr) {
      if (this.s.slice(this.i, this.i + 2) !== "]]") this.err("expected_]]");
      this.i += 2;
    } else {
      if (this.peek() !== "]") this.err("expected_]");
      this.i++;
    }
    let t = this.root;
    for (let k = 0; k < keys.length; k++) {
      const name = keys[k]!;
      const last = k === keys.length - 1;
      let next = Object.prototype.hasOwnProperty.call(t, name) ? t[name] : undefined;
      if (last && arr) {
        if (next === undefined) put(t, name, (next = []));
        if (!Array.isArray(next)) this.err("not_an_array");
        const fresh: TomlTable = {};
        next.push(fresh);
        t = fresh;
        break;
      }
      if (next === undefined) put(t, name, (next = {}));
      if (Array.isArray(next)) next = next[next.length - 1];
      if (!isTable(next)) this.err("not_a_table");
      t = next;
    }
    this.cur = t;
  }

  private key(): string[] {
    const parts: string[] = [];
    for (;;) {
      this.sp();
      const c = this.peek();
      if (c === '"') parts.push(this.basicString());
      else if (c === "'") parts.push(this.literalString());
      else {
        const m = /^[A-Za-z0-9_-]+/.exec(this.s.slice(this.i, this.i + 512));
        if (!m) this.err("expected_key");
        parts.push(m[0]);
        this.i += m[0].length;
      }
      this.sp();
      if (this.peek() !== ".") break;
      this.i++;
    }
    return parts;
  }

  private keyValue(table: TomlTable, depth: number) {
    const keys = this.key();
    this.sp();
    if (this.peek() !== "=") this.err("expected_=");
    this.i++;
    this.sp();
    const v = this.value(depth);
    let t = table;
    for (let k = 0; k < keys.length - 1; k++) {
      const name = keys[k]!;
      let next = Object.prototype.hasOwnProperty.call(t, name) ? t[name] : undefined;
      if (next === undefined) put(t, name, (next = {}));
      if (!isTable(next)) this.err("not_a_table");
      t = next;
    }
    put(t, keys[keys.length - 1]!, v);
  }

  private value(depth: number): unknown {
    if (depth > this.maxDepth) this.err("too_deep");
    const c = this.peek();
    if (c === '"') return this.s.startsWith('"""', this.i) ? this.multiBasic() : this.basicString();
    if (c === "'") return this.s.startsWith("'''", this.i) ? this.multiLiteral() : this.literalString();
    if (c === "[") return this.array(depth + 1);
    if (c === "{") return this.inlineTable(depth + 1);
    const m = /^[^\s,\]}#]+(?: \d\d:\d\d[^\s,\]}#]*)?/.exec(this.s.slice(this.i, this.i + 256));
    if (!m) this.err("expected_value");
    const raw = m[0];
    this.i += raw.length;
    if (raw === "true") return true;
    if (raw === "false") return false;
    const num = raw.replace(/_/g, "");
    if (/^[+-]?(0|[1-9]\d*)$/.test(num)) {
      const n = Number(num);
      return Number.isSafeInteger(n) ? n : raw;
    }
    if (/^0x[0-9a-fA-F]+$|^0o[0-7]+$|^0b[01]+$/.test(num)) return Number(num);
    if (/^[+-]?(\d+)(\.\d+)?([eE][+-]?\d+)?$/.test(num) || /^[+-]?(inf|nan)$/.test(num)) return Number(num.replace("inf", "Infinity"));
    // dates, times and anything else readable stay as text
    if (/^\d{4}-\d\d-\d\d|^\d\d:\d\d/.test(raw)) return raw;
    this.err("bad_value");
  }

  private basicString(): string {
    this.i++;
    let out = "";
    for (;;) {
      const c = this.s[this.i];
      if (c === undefined || c === "\n") this.err("unterminated_string");
      this.i++;
      if (c === '"') return out;
      if (c === "\\") out += this.escape();
      else out += c;
    }
  }

  private escape(): string {
    const d = this.s[this.i++];
    switch (d) {
      case "b": return "\b";
      case "t": return "\t";
      case "n": return "\n";
      case "f": return "\f";
      case "r": return "\r";
      case "e": return "\x1b";
      case '"': return '"';
      case "\\": return "\\";
      case "u":
      case "U": {
        const len = d === "u" ? 4 : 8;
        const hex = this.s.slice(this.i, this.i + len);
        if (!/^[0-9a-fA-F]+$/.test(hex) || hex.length !== len) this.err("bad_escape");
        this.i += len;
        const cp = parseInt(hex, 16);
        return cp <= 0x10ffff ? String.fromCodePoint(cp) : "\ufffd";
      }
      default:
        this.err("bad_escape");
    }
  }

  private literalString(): string {
    const end = this.s.indexOf("'", this.i + 1);
    const nl = this.s.indexOf("\n", this.i + 1);
    if (end < 0 || (nl >= 0 && nl < end)) this.err("unterminated_string");
    const v = this.s.slice(this.i + 1, end);
    this.i = end + 1;
    return v;
  }

  private multiBasic(): string {
    this.i += 3;
    if (this.peek() === "\r") this.i++;
    if (this.peek() === "\n") {
      this.i++;
      this.line++;
    }
    let out = "";
    for (;;) {
      if (this.i >= this.s.length) this.err("unterminated_string");
      if (this.s.startsWith('"""', this.i)) {
        // up to two extra quotes may close the string
        let extra = 0;
        while (extra < 2 && this.s[this.i + 3 + extra] === '"') extra++;
        out += '"'.repeat(extra);
        this.i += 3 + extra;
        return out;
      }
      const c = this.s[this.i++]!;
      if (c === "\n") this.line++;
      if (c === "\\") {
        // line-ending backslash trims the newline and following whitespace
        const m = /^[ \t]*\r?\n/.exec(this.s.slice(this.i, this.i + 256));
        if (m) {
          this.i += m[0].length;
          this.line++;
          while (/\s/.test(this.peek() ?? "")) {
            if (this.peek() === "\n") this.line++;
            this.i++;
          }
        } else out += this.escape();
      } else out += c;
    }
  }

  private multiLiteral(): string {
    this.i += 3;
    if (this.peek() === "\r") this.i++;
    if (this.peek() === "\n") {
      this.i++;
      this.line++;
    }
    const end = this.s.indexOf("'''", this.i);
    if (end < 0) this.err("unterminated_string");
    let stop = end;
    while (this.s[stop + 3] === "'" && stop - end < 2) stop++;
    const v = this.s.slice(this.i, stop);
    for (const ch of v) if (ch === "\n") this.line++;
    this.i = stop + 3;
    return v;
  }

  private array(depth: number): unknown[] {
    this.i++;
    const out: unknown[] = [];
    for (;;) {
      this.wsnl();
      if (this.peek() === "]") {
        this.i++;
        return out;
      }
      if (this.i >= this.s.length) this.err("unterminated_array");
      out.push(this.value(depth));
      this.wsnl();
      if (this.peek() === ",") this.i++;
      else if (this.peek() !== "]") this.err("expected_comma");
    }
  }

  private inlineTable(depth: number): TomlTable {
    this.i++;
    const out: TomlTable = {};
    this.sp();
    if (this.peek() === "}") {
      this.i++;
      return out;
    }
    for (;;) {
      // newlines inside inline tables are allowed by TOML 1.1 and common in the wild
      this.wsnl();
      this.keyValue(out, depth);
      this.wsnl();
      if (this.peek() === ",") {
        this.i++;
        this.wsnl();
        if (this.peek() === "}") {
          this.i++;
          return out;
        }
        continue;
      }
      if (this.peek() === "}") {
        this.i++;
        return out;
      }
      this.err("expected_comma");
    }
  }
}

/** Parses a TOML document. Throws FormatError with the line number. */
export function parseToml(text: string, opts: { maxDepth?: number } = {}): TomlTable {
  const s = text.charCodeAt(0) === 0xfeff ? text.slice(1) : text;
  return new Toml(s, opts.maxDepth ?? 64).parse();
}
