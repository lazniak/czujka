// Small YAML reader for lockfiles, workflows and compose files. Covers the subset these files use:
// block mappings and sequences, flow collections, plain/quoted/block scalars, comments, anchors,
// aliases, merge keys and multiple documents. Not supported: complex keys ("? "), tags with meaning.
// Scalars stay strings (versions like 1.10 must not become numbers); only null and booleans are typed.
// Aliases share the anchored object (no copy), but every consumer walks the tree as if they were copies, so each
// parse has a node budget counted on the expanded tree (U-22): an alias use costs the size of what it names, a
// "<<" merge the keys it copies. A map key must be a scalar (an alias to a collection as a key was stringified).

import { FormatError } from "./jsonc.ts";

export interface YamlOptions {
  /** Nesting limit (blocks and flow collections). Default 64. */
  maxDepth?: number;
  /** Max documents in one stream. Default 1000. */
  maxDocs?: number;
  /** Node budget of the expanded tree for the whole stream. Default 250,000 + text length. */
  maxNodes?: number;
}

/**
 * Node budget of one parse. Fresh nodes cost 1, an alias the expanded size of its target, a merge the keys and
 * values it copies, so the counter is never below the expanded size of the result (what any walker visits).
 */
class NodeBudget {
  private readonly sizes = new WeakMap<object, number>();
  constructor(private left: number) {}

  charge(n: number): void {
    this.left -= n;
    if (this.left < 0) throw new FormatError("yaml", "too_many_nodes");
  }

  /** Expanded size of a value (1 for scalars). */
  sizeOf(v: unknown): number {
    return v !== null && typeof v === "object" ? (this.sizes.get(v) ?? 1) : 1;
  }

  /** Records the expanded size of a finished collection (capped: only the comparison with the budget matters). */
  done<T extends object>(obj: T, children: Iterable<unknown>, keys = 0): T {
    let n = 1 + keys;
    for (const c of children) {
      n += this.sizeOf(c);
      if (n > 1e15) break;
    }
    this.sizes.set(obj, n);
    return obj;
  }

  /** Value of an alias: costs the expanded size of the anchored value. */
  alias(v: unknown): unknown {
    this.charge(this.sizeOf(v));
    return v;
  }
}

/** Key of a flow mapping: only scalars (an alias to a collection would be stringified, U-22). */
function scalarKey(k: unknown, no: number): string {
  if (k === null) return "";
  if (typeof k === "object") throw new FormatError("yaml", "non_scalar_key", no);
  return String(k);
}

interface Line {
  indent: number;
  /** Text after the indentation (raw, comments included). */
  text: string;
  no: number;
}

type YMap = Record<string, unknown>;

const MAX_FLOW_JOIN_LINES = 5000;

/** Sets a key without triggering the __proto__ setter. */
function put(obj: YMap, key: string, value: unknown): void {
  Object.defineProperty(obj, key, { value, enumerable: true, writable: true, configurable: true });
}

/** Removes a trailing comment: "#" at the start or after whitespace, outside quotes. */
export function stripComment(s: string): string {
  let q: string | null = null;
  for (let i = 0; i < s.length; i++) {
    const c = s[i]!;
    if (q) {
      if (c === "\\" && q === '"') i++;
      else if (c === q) q = null;
      continue;
    }
    if ((c === '"' || c === "'") && (i === 0 || /[\s,[{:]/.test(s[i - 1]!))) q = c;
    else if (c === "#" && (i === 0 || s[i - 1] === " " || s[i - 1] === "\t")) return s.slice(0, i).trimEnd();
  }
  return s.trimEnd();
}

/**
 * Same as stripComment(s) === "" but O(leading whitespace) instead of O(line): the block parser asks this
 * for every nesting level of a line, and "- - - - …" on one long line made that quadratic (S-07 review).
 */
function isBlankText(s: string): boolean {
  for (let i = 0; i < s.length; i++) {
    const c = s[i]!;
    if (c === "#" && (i === 0 || s[i - 1] === " " || s[i - 1] === "\t")) return true;
    if (c !== " " && c !== "\t" && !/\s/.test(c)) return false;
  }
  return true;
}

function resolvePlain(s: string): unknown {
  switch (s) {
    case "":
    case "~":
    case "null":
    case "Null":
    case "NULL":
      return null;
    case "true":
    case "True":
    case "TRUE":
      return true;
    case "false":
    case "False":
    case "FALSE":
      return false;
    default:
      return s;
  }
}

function unescapeDouble(s: string, no: number): string {
  let out = "";
  for (let i = 0; i < s.length; i++) {
    const c = s[i]!;
    if (c !== "\\") {
      out += c;
      continue;
    }
    const d = s[++i];
    switch (d) {
      case "n": out += "\n"; break;
      case "t": out += "\t"; break;
      case "r": out += "\r"; break;
      case "0": out += "\0"; break;
      case "\\": out += "\\"; break;
      case '"': out += '"'; break;
      case "/": out += "/"; break;
      case " ": out += " "; break;
      case "e": out += "\x1b"; break;
      case "x":
      case "u":
      case "U": {
        const len = d === "x" ? 2 : d === "u" ? 4 : 8;
        const hex = s.slice(i + 1, i + 1 + len);
        if (!/^[0-9a-fA-F]+$/.test(hex) || hex.length !== len) throw new FormatError("yaml", "bad_escape", no);
        const cp = parseInt(hex, 16);
        out += cp <= 0x10ffff ? String.fromCodePoint(cp) : "�";
        i += len;
        break;
      }
      case undefined:
        break;
      default:
        out += d;
    }
  }
  return out;
}

/** Index just past the closing quote of a quoted scalar starting at s[start], or -1. */
function quoteEnd(s: string, start: number): number {
  const q = s[start];
  for (let i = start + 1; i < s.length; i++) {
    const c = s[i]!;
    if (q === '"' && c === "\\") {
      i++;
      continue;
    }
    if (c === q) {
      if (q === "'" && s[i + 1] === "'") {
        i++;
        continue;
      }
      return i + 1;
    }
  }
  return -1;
}

function unquote(raw: string, no: number): string {
  const body = raw.slice(1, -1);
  return raw[0] === '"' ? unescapeDouble(body, no) : body.replace(/''/g, "'");
}

/** Splits "key: rest" (key plain or quoted). Null when the text is not a mapping entry. */
function splitKey(text: string, no: number): { key: string; rest: string } | null {
  const c = text[0];
  if (c === undefined || c === "[" || c === "{" || c === "#" || c === "|" || c === ">" || c === "*" || c === "!" || c === "&") return null;
  if (c === "-" && (text.length === 1 || text[1] === " " || text[1] === "\t")) return null;
  if (c === "?" && (text.length === 1 || text[1] === " ")) throw new FormatError("yaml", "complex_key_unsupported", no);
  if (c === '"' || c === "'") {
    const end = quoteEnd(text, 0);
    if (end < 0) return null;
    let j = end;
    while (text[j] === " " || text[j] === "\t") j++;
    if (text[j] !== ":" || (j + 1 < text.length && text[j + 1] !== " " && text[j + 1] !== "\t")) return null;
    return { key: unquote(text.slice(0, end), no), rest: text.slice(j + 1) };
  }
  for (let i = 0; i < text.length; i++) {
    const ch = text[i]!;
    if (ch === "#" && i > 0 && (text[i - 1] === " " || text[i - 1] === "\t")) return null;
    if (ch === ":" && (i + 1 === text.length || text[i + 1] === " " || text[i + 1] === "\t")) {
      const key = text.slice(0, i).trimEnd();
      return key === "" ? null : { key, rest: text.slice(i + 1) };
    }
  }
  return null;
}

const isDash = (t: string) => t === "-" || t.startsWith("- ") || t.startsWith("-\t");

/** Flow collection parser over one string. */
class Flow {
  private i = 0;
  constructor(
    private s: string,
    private no: number,
    private maxDepth: number,
    private anchors: Map<string, unknown>,
    private budget: NodeBudget,
  ) {}

  parseAll(): unknown {
    const v = this.value(0, false);
    this.ws();
    if (this.i < this.s.length) throw new FormatError("yaml", "flow_trailing", this.no);
    return v;
  }

  private ws() {
    while (this.i < this.s.length && /\s/.test(this.s[this.i]!)) this.i++;
  }

  private value(depth: number, inMap: boolean): unknown {
    if (depth > this.maxDepth) throw new FormatError("yaml", "too_deep", this.no);
    this.ws();
    const c = this.s[this.i];
    if (c === "[") return this.seq(depth + 1);
    if (c === "{") return this.map(depth + 1);
    if (c === '"' || c === "'") {
      const end = quoteEnd(this.s, this.i);
      if (end < 0) throw new FormatError("yaml", "unterminated_string", this.no);
      const v = unquote(this.s.slice(this.i, end), this.no);
      this.i = end;
      this.budget.charge(1);
      return v;
    }
    if (c === "*") {
      const m = /^\*([^\s,[\]{}]+)/.exec(this.s.slice(this.i, this.i + 1100));
      if (m) {
        this.i += m[0].length;
        return this.budget.alias(this.anchors.get(m[1]!) ?? null);
      }
    }
    const start = this.i;
    while (this.i < this.s.length) {
      const ch = this.s[this.i]!;
      if (ch === "," || ch === "]" || ch === "}") break;
      if (inMap && ch === ":" && /[\s,}\]]/.test(this.s[this.i + 1] ?? " ")) break;
      this.i++;
    }
    this.budget.charge(1);
    return resolvePlain(this.s.slice(start, this.i).trim());
  }

  private seq(depth: number): unknown[] {
    this.i++;
    const out: unknown[] = [];
    this.budget.charge(1);
    for (;;) {
      this.ws();
      if (this.s[this.i] === "]") {
        this.i++;
        return this.budget.done(out, out);
      }
      if (this.i >= this.s.length) throw new FormatError("yaml", "unterminated_flow", this.no);
      out.push(this.value(depth, false));
      this.ws();
      if (this.s[this.i] === ",") this.i++;
      else if (this.s[this.i] !== "]") throw new FormatError("yaml", "flow_expected_comma", this.no);
    }
  }

  private map(depth: number): YMap {
    this.i++;
    const out: YMap = {};
    this.budget.charge(1);
    let keys = 0;
    for (;;) {
      this.ws();
      if (this.s[this.i] === "}") {
        this.i++;
        return this.budget.done(out, Object.values(out), keys);
      }
      if (this.i >= this.s.length) throw new FormatError("yaml", "unterminated_flow", this.no);
      const k = scalarKey(this.value(depth, true), this.no);
      this.ws();
      let v: unknown = null;
      if (this.s[this.i] === ":") {
        this.i++;
        this.ws();
        const nx = this.s[this.i];
        v = nx === "," || nx === "}" ? null : this.value(depth, false);
      }
      keys++;
      put(out, k, v);
      this.ws();
      if (this.s[this.i] === ",") this.i++;
      else if (this.s[this.i] !== "}") throw new FormatError("yaml", "flow_expected_comma", this.no);
    }
  }
}

/**
 * Bracket balance of a flow collection that grows line by line. Incremental: each appended part is scanned once
 * (recomputing over the joined text for every new line was quadratic in the number of lines).
 */
class BracketBalance {
  depth = 0;
  private q: string | null = null;
  private skip = false;
  private prev = "";
  private stopped = false;

  /** Scans the next part of the joined text (only the new part, so the joined string is never re-read). */
  feed(part: string): number {
    for (let i = 0; !this.stopped && i < part.length; i++) {
      const c = part[i]!;
      const prev = this.prev;
      this.prev = c;
      if (this.skip) {
        this.skip = false;
        continue;
      }
      if (this.q) {
        if (c === "\\" && this.q === '"') this.skip = true;
        else if (c === this.q) this.q = null;
        continue;
      }
      if (c === '"' || c === "'") this.q = c;
      else if (c === "[" || c === "{") this.depth++;
      else if (c === "]" || c === "}") this.depth--;
      else if (c === "#" && prev !== "" && /\s/.test(prev)) this.stopped = true;
    }
    return this.depth;
  }
}

/** quoteEnd(text, 0) for a quoted scalar that grows line by line; each part is scanned once. */
class QuoteScan {
  private skip = false;
  private offset = 0;

  constructor(private q: string) {}

  /** Returns the index just past the closing quote in the joined text, or -1. */
  feed(part: string, first: boolean): number {
    const start = first ? 1 : 0;
    for (let i = start; i < part.length; i++) {
      const c = part[i]!;
      if (this.skip) {
        this.skip = false;
        continue;
      }
      if (this.q === '"' && c === "\\") {
        this.skip = true;
        continue;
      }
      if (c === this.q) {
        if (this.q === "'" && part[i + 1] === "'") {
          i++;
          continue;
        }
        return this.offset + i + 1;
      }
    }
    this.offset += part.length;
    return -1;
  }
}

class DocParser {
  private pos = 0;
  readonly anchors = new Map<string, unknown>();

  constructor(
    private lines: Line[],
    private maxDepth: number,
    private budget: NodeBudget,
  ) {}

  run(): unknown {
    this.skipBlank();
    if (this.pos >= this.lines.length) return null;
    const v = this.block(0, 0);
    this.skipBlank();
    if (this.pos < this.lines.length) throw new FormatError("yaml", "unexpected_content", this.lines[this.pos]!.no);
    return v;
  }

  private skipBlank() {
    while (this.pos < this.lines.length && isBlankText(this.lines[this.pos]!.text)) this.pos++;
  }

  private block(minIndent: number, depth: number): unknown {
    if (depth > this.maxDepth) throw new FormatError("yaml", "too_deep", this.lines[this.pos]?.no ?? null);
    this.skipBlank();
    const l = this.lines[this.pos];
    if (!l || l.indent < minIndent) return null;
    if (isDash(l.text)) return this.seq(l.indent, depth + 1);
    if (splitKey(stripComment(l.text), l.no)) return this.map(l.indent, depth + 1);
    return this.inline(stripComment(l.text).trim(), minIndent, depth);
  }

  private seq(ind: number, depth: number): unknown[] {
    const out: unknown[] = [];
    this.budget.charge(1);
    for (;;) {
      this.skipBlank();
      const l = this.lines[this.pos];
      if (!l || l.indent !== ind || !isDash(l.text)) break;
      let off = 1;
      while (l.text[off] === " " || l.text[off] === "\t") off++;
      const rest = l.text.slice(off);
      if (isBlankText(rest)) {
        this.pos++;
        this.skipBlank();
        const n = this.lines[this.pos];
        out.push(n && n.indent > ind ? this.block(ind + 1, depth) : null);
      } else {
        // "- item" is parsed as if the item started on its own line at the item's column
        this.lines[this.pos] = { indent: ind + off, text: rest, no: l.no };
        out.push(this.block(ind + off, depth));
      }
    }
    return this.budget.done(out, out);
  }

  private map(ind: number, depth: number): YMap {
    const out: YMap = {};
    this.budget.charge(1);
    let keys = 0;
    for (;;) {
      this.skipBlank();
      const l = this.lines[this.pos];
      if (!l || l.indent < ind) break;
      if (l.indent > ind) throw new FormatError("yaml", "bad_indent", l.no);
      if (isDash(l.text)) break;
      const kv = splitKey(stripComment(l.text), l.no);
      if (!kv) throw new FormatError("yaml", "expected_key", l.no);
      const value = this.value(kv.rest, ind, depth, l.no);
      if (kv.key === "<<") {
        const sources = Array.isArray(value) ? value : [value];
        for (const src of sources) {
          if (src && typeof src === "object" && !Array.isArray(src)) {
            // copying keys is real work and real memory: charged before it happens
            const names = Object.keys(src);
            this.budget.charge(names.length);
            for (const k of names) {
              if (Object.prototype.hasOwnProperty.call(out, k)) continue;
              const v = (src as YMap)[k];
              this.budget.charge(this.budget.sizeOf(v));
              put(out, k, v);
              keys++;
            }
          }
        }
        continue;
      }
      keys++;
      put(out, kv.key, value);
    }
    return this.budget.done(out, Object.values(out), keys);
  }

  /** Value after "key:". Advances past every line it consumes. */
  private value(restRaw: string, ind: number, depth: number, no: number): unknown {
    let rest = stripComment(restRaw).trim();
    let anchor: string | null = null;
    const am = /^&([^\s,[\]{}]+)\s*/.exec(rest);
    if (am) {
      anchor = am[1]!;
      rest = rest.slice(am[0].length);
    }
    const tm = /^!\S*\s*/.exec(rest);
    if (tm) rest = rest.slice(tm[0].length);
    let v: unknown;
    if (rest === "") {
      this.pos++;
      this.skipBlank();
      const n = this.lines[this.pos];
      if (n && n.indent > ind) v = this.block(ind + 1, depth);
      else if (n && n.indent === ind && isDash(n.text)) v = this.seq(ind, depth + 1);
      else {
        v = null;
        this.budget.charge(1);
      }
    } else if (rest[0] === "|" || rest[0] === ">") {
      v = this.blockScalar(rest, ind, no);
    } else if (rest[0] === "*") {
      this.pos++;
      v = this.budget.alias(this.anchors.get(rest.slice(1).trim()) ?? null);
    } else {
      v = this.inline(rest, ind + 1, depth);
    }
    if (anchor) this.anchors.set(anchor, v);
    return v;
  }

  /** Scalar or flow collection starting on the current line; continuation lines need indent >= contMin. */
  private inline(first: string, contMin: number, depth: number): unknown {
    const l = this.lines[this.pos]!;
    if (first[0] === "[" || first[0] === "{") {
      const parts = [first];
      let used = 1;
      const balance = new BracketBalance();
      let bal = balance.feed(first);
      while (bal > 0 && this.pos + used < this.lines.length && used < MAX_FLOW_JOIN_LINES) {
        const part = " " + stripComment(this.lines[this.pos + used]!.text).trim();
        parts.push(part);
        bal = balance.feed(part);
        used++;
      }
      this.pos += used;
      return new Flow(parts.join(""), l.no, this.maxDepth - depth, this.anchors, this.budget).parseAll();
    }
    this.budget.charge(1);
    if (first[0] === '"' || first[0] === "'") {
      const parts = [first];
      let used = 1;
      const scan = new QuoteScan(first[0]);
      let found = scan.feed(first, true);
      while (found < 0 && this.pos + used < this.lines.length && used < MAX_FLOW_JOIN_LINES) {
        const t = this.lines[this.pos + used]!.text.trim();
        const part = t === "" ? "\n" : " " + t;
        parts.push(part);
        found = scan.feed(part, false);
        used++;
      }
      const text = parts.join("");
      const end = quoteEnd(text, 0);
      if (end < 0) throw new FormatError("yaml", "unterminated_string", l.no);
      this.pos += used;
      return unquote(text.slice(0, end), l.no);
    }
    let text = first;
    this.pos++;
    for (;;) {
      const n = this.lines[this.pos];
      if (!n) break;
      const t = stripComment(n.text).trim();
      if (t === "") {
        // blank line inside a multi-line plain scalar only if more continuation follows
        let k = this.pos + 1;
        while (k < this.lines.length && stripComment(this.lines[k]!.text).trim() === "") k++;
        const nn = this.lines[k];
        if (!nn || nn.indent < contMin || contMin === 0) break;
        this.pos = k;
        text += "\n";
        continue;
      }
      if (n.indent < contMin || (contMin === 0 && n.indent === 0)) break;
      if (isDash(n.text) || splitKey(t, n.no)) break;
      text += " " + t;
      this.pos++;
    }
    return resolvePlain(text);
  }

  private blockScalar(header: string, ownerIndent: number, no: number): string {
    const m = /^([|>])([+-]?)(\d?)([+-]?)$/.exec(header.trim());
    if (!m) throw new FormatError("yaml", "bad_block_header", no);
    const folded = m[1] === ">";
    const chomp = m[2] || m[4] || "";
    const explicit = m[3] ? Number(m[3]) : 0;
    this.budget.charge(1);
    this.pos++;
    const body: string[] = [];
    let contentIndent = explicit ? ownerIndent + explicit : -1;
    while (this.pos < this.lines.length) {
      const l = this.lines[this.pos]!;
      const blank = l.text.trim() === "";
      if (!blank) {
        if (contentIndent < 0) {
          if (l.indent <= ownerIndent) break;
          contentIndent = l.indent;
        } else if (l.indent < contentIndent) break;
        body.push(" ".repeat(l.indent - contentIndent) + l.text);
      } else body.push("");
      this.pos++;
    }
    // trailing blank lines belong to chomping, not to the next node
    let trailing = 0;
    while (body.length && body[body.length - 1] === "") {
      body.pop();
      trailing++;
    }
    let text: string;
    if (folded) {
      text = "";
      for (let i = 0; i < body.length; i++) {
        const cur = body[i]!;
        if (i === 0) text = cur;
        else if (cur === "" || body[i - 1] === "" || cur.startsWith(" ")) text += "\n" + cur;
        else text += " " + cur;
      }
    } else text = body.join("\n");
    if (body.length === 0) return "";
    if (chomp === "-") return text;
    if (chomp === "+") return text + "\n".repeat(trailing + 1);
    return text + "\n";
  }
}

function toLines(text: string): Line[] {
  const raw = (text.charCodeAt(0) === 0xfeff ? text.slice(1) : text).split(/\r?\n/);
  const out: Line[] = [];
  for (let i = 0; i < raw.length; i++) {
    const r = raw[i]!;
    let ind = 0;
    while (ind < r.length && (r[ind] === " " || r[ind] === "\t")) ind++;
    out.push({ indent: ind, text: r.slice(ind), no: i + 1 });
  }
  return out;
}

/** All documents of a YAML stream. Throws FormatError on structure it cannot read. */
export function parseYamlAll(text: string, opts: YamlOptions = {}): unknown[] {
  const maxDepth = opts.maxDepth ?? 64;
  const maxDocs = opts.maxDocs ?? 1000;
  // a real file has far fewer nodes than characters: the budget only stops amplification by aliases and merges
  const budget = new NodeBudget(opts.maxNodes ?? 250_000 + text.length);
  const lines = toLines(text);
  const docs: Line[][] = [];
  let cur: Line[] = [];
  let sawMarker = false;
  for (const l of lines) {
    if (l.indent === 0 && /^---(\s|$)/.test(l.text)) {
      if (cur.some((x) => stripComment(x.text) !== "") || sawMarker) docs.push(cur);
      cur = [];
      sawMarker = true;
      const rest = l.text.slice(3).trim();
      if (rest && !rest.startsWith("#")) cur.push({ indent: 0, text: rest, no: l.no });
      continue;
    }
    if (l.indent === 0 && /^\.\.\.(\s|$)/.test(l.text)) {
      docs.push(cur);
      cur = [];
      sawMarker = false;
      continue;
    }
    if (l.indent === 0 && l.text.startsWith("%") && !sawMarker) continue;
    cur.push(l);
  }
  if (cur.some((x) => stripComment(x.text) !== "") || (sawMarker && cur.length)) docs.push(cur);
  if (docs.length > maxDocs) throw new FormatError("yaml", "too_many_documents");
  return docs.map((d) => new DocParser(d, maxDepth, budget).run());
}

/** First document (null when empty). */
export function parseYaml(text: string, opts?: YamlOptions): unknown {
  return parseYamlAll(text, opts)[0] ?? null;
}
