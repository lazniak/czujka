// Line-based YAML reader for config rules: indentation, keys, list items, block scalars and documents.
// Robust rather than complete: anchors, flow mappings and multi-line plain scalars are kept as text.

export interface YLine {
  /** 0-based line index. */
  n: number;
  /** Leading spaces. */
  indent: number;
  /** Column of the key or scalar (after "- " on list items). */
  col: number;
  /** Line starts a list item. */
  dash: boolean;
  /** Mapping key on this line, unquoted, or null. */
  key: string | null;
  /** Value after "key:", or the scalar of a list item; comments stripped, still quoted. */
  value: string;
  /** Blank or comment line. */
  blank: boolean;
  /** Content line of a block scalar (run: |, script: >-). */
  scalar: boolean;
  /** Document index (split at ---). */
  doc: number;
}

function leadingSpaces(s: string): number {
  let i = 0;
  while (i < s.length && s.charCodeAt(i) === 32) i++;
  return i;
}

export function stripComment(v: string): string {
  const s = v.trim();
  if (s.startsWith("#")) return "";
  const q = s[0];
  if (q === '"' || q === "'") {
    const end = s.indexOf(q, 1);
    if (end > 0) return s.slice(0, end + 1);
    return s;
  }
  const hash = s.indexOf(" #");
  return (hash >= 0 ? s.slice(0, hash) : s).trim();
}

function splitKey(body: string): { key: string; value: string } | null {
  const c0 = body[0];
  if (c0 === undefined) return null;
  if (c0 === '"' || c0 === "'") {
    const end = body.indexOf(c0, 1);
    if (end < 0) return null;
    const after = body.slice(end + 1);
    const m = /^\s{0,10}:(?:\s|$)/.exec(after);
    if (!m) return null;
    return { key: body.slice(1, end), value: after.slice(m[0].length).trim() };
  }
  if ("[{|>&*!%@`#?".includes(c0)) return null;
  let idx = body.indexOf(": ");
  const tab = body.indexOf(":\t");
  if (tab >= 0 && (idx < 0 || tab < idx)) idx = tab;
  if (idx < 0 && body.endsWith(":")) idx = body.length - 1;
  if (idx <= 0) return null;
  const hash = body.indexOf(" #");
  if (hash >= 0 && hash < idx) return null;
  const key = body.slice(0, idx).trim();
  if (key.includes("://")) return null;
  return { key, value: body.slice(idx + 1).trim() };
}

export function parseYaml(lines: string[]): YLine[] {
  const out: YLine[] = [];
  let blockCol = -1;
  let doc = 0;
  for (let n = 0; n < lines.length; n++) {
    const raw = lines[n] ?? "";
    const trimmed = raw.trim();
    const indent = leadingSpaces(raw);
    if (blockCol >= 0) {
      if (trimmed === "" || indent > blockCol) {
        out.push({ n, indent, col: indent, dash: false, key: null, value: trimmed, blank: trimmed === "", scalar: true, doc });
        continue;
      }
      blockCol = -1;
    }
    if (trimmed === "" || trimmed.startsWith("#")) {
      out.push({ n, indent, col: indent, dash: false, key: null, value: "", blank: true, scalar: false, doc });
      continue;
    }
    if (indent === 0 && (trimmed === "---" || trimmed.startsWith("--- ") || trimmed === "...")) {
      doc++;
      out.push({ n, indent, col: indent, dash: false, key: null, value: "", blank: true, scalar: false, doc });
      continue;
    }
    let col = indent;
    let body = trimmed;
    let dash = false;
    if (body === "-" || body.startsWith("- ")) {
      dash = true;
      const rest = body.slice(1);
      col = indent + 1 + leadingSpaces(rest);
      body = rest.trim();
    }
    const kv = splitKey(body);
    const key = kv ? kv.key : null;
    const value = stripComment(kv ? kv.value : body);
    out.push({ n, indent, col, dash, key, value, blank: false, scalar: false, doc });
    if (key !== null && /^[|>][-+0-9]{0,3}$/.test(value)) blockCol = col;
  }
  return out;
}

export function isBlockScalar(y: YLine): boolean {
  return y.key !== null && /^[|>][-+0-9]{0,3}$/.test(y.value);
}

/** Exclusive end index of the block under the key at i (children are deeper, or list items at the key's column). */
export function childrenEnd(ys: YLine[], i: number): number {
  const base = ys[i];
  if (!base) return i + 1;
  let j = i + 1;
  for (; j < ys.length; j++) {
    const y = ys[j] as YLine;
    if (y.blank || y.scalar) continue;
    if (y.doc !== base.doc) break;
    if (y.indent > base.col) continue;
    if (y.indent === base.col && y.dash && base.value === "") continue;
    break;
  }
  return j;
}

/** Exclusive end index of the list item that starts at the dash line i. */
export function itemEnd(ys: YLine[], i: number): number {
  const base = ys[i];
  if (!base) return i + 1;
  let j = i + 1;
  for (; j < ys.length; j++) {
    const y = ys[j] as YLine;
    if (y.blank || y.scalar) continue;
    if (y.doc !== base.doc || y.indent <= base.indent) break;
  }
  return j;
}

/** Index of the dash line of the list item that holds line i, or -1. */
export function enclosingItem(ys: YLine[], i: number): number {
  const t = ys[i];
  if (!t) return -1;
  if (t.dash) return i;
  for (let j = i - 1; j >= 0; j--) {
    const y = ys[j] as YLine;
    if (y.blank || y.scalar) continue;
    if (y.dash && y.col === t.col) return j;
    if (y.indent < t.indent) return -1;
  }
  return -1;
}

/** Index of the nearest line above i with a smaller indent (the parent key), or -1. */
export function parentIndex(ys: YLine[], i: number): number {
  const t = ys[i];
  if (!t) return -1;
  for (let j = i - 1; j >= 0; j--) {
    const y = ys[j] as YLine;
    if (y.blank || y.scalar) continue;
    if (y.doc !== t.doc) return -1;
    if (y.indent < t.indent) return j;
  }
  return -1;
}

/** Scalars of a list under the key at i: flow list ([a, b]), a single inline scalar, or block list items. */
export function listValues(ys: YLine[], i: number): Array<{ value: string; n: number }> {
  const y = ys[i];
  if (!y) return [];
  const v = y.value;
  if (v.startsWith("[")) {
    const close = v.lastIndexOf("]");
    const inner = v.slice(1, close > 0 ? close : v.length);
    return inner
      .split(",")
      .map((s) => unq(s))
      .filter((s) => s !== "")
      .map((value) => ({ value, n: y.n }));
  }
  if (v !== "" && !isBlockScalar(y)) return [{ value: unq(v), n: y.n }];
  const out: Array<{ value: string; n: number }> = [];
  const end = childrenEnd(ys, i);
  let itemIndent = -1;
  for (let j = i + 1; j < end; j++) {
    const c = ys[j] as YLine;
    if (c.blank || c.scalar || !c.dash) continue;
    if (itemIndent < 0) itemIndent = c.indent;
    if (c.indent !== itemIndent || c.key !== null) continue;
    out.push({ value: unq(c.value), n: c.n });
  }
  return out;
}

/** Keys directly inside the list item that starts at dash line i (same column as the first key). */
export function itemFields(ys: YLine[], i: number): Map<string, YLine> {
  const out = new Map<string, YLine>();
  const d = ys[i];
  if (!d) return out;
  const end = itemEnd(ys, i);
  for (let j = i; j < end; j++) {
    const y = ys[j] as YLine;
    if (y.blank || y.scalar || y.key === null) continue;
    if (y.col !== d.col) continue;
    if (j !== i && y.dash) continue;
    if (!out.has(y.key)) out.set(y.key, y);
  }
  return out;
}

function unq(s: string): string {
  const t = s.trim();
  if (t.length >= 2 && (t[0] === '"' || t[0] === "'") && t[t.length - 1] === t[0]) return t.slice(1, -1);
  return t;
}
