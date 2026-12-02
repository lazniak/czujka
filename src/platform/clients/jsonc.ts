// JSON / JSONC reader with source positions, and surgical edits that touch only our member. Everything else
// in the file (comments, order, formatting, other servers) stays byte for byte.

export class JsoncError extends Error {
  constructor(public readonly pos: number, msg: string) {
    super(`${msg} at ${pos}`);
  }
}

export type JNode = JObject | JArray | JValue;
export interface JMember {
  key: string;
  keyStart: number;
  value: JNode;
  /** Index of the comma after the value, or -1. */
  commaAfter: number;
}
export interface JObject {
  type: "object";
  start: number;
  end: number;
  members: JMember[];
}
export interface JArray {
  type: "array";
  start: number;
  end: number;
  items: JNode[];
}
export interface JValue {
  type: "value";
  start: number;
  end: number;
  value: unknown;
}

export function parseJsonc(text: string): JNode | null {
  let i = 0;
  const n = text.length;
  const trivia = () => {
    for (;;) {
      while (i < n && /\s/.test(text[i]!)) i++;
      if (text.startsWith("//", i)) {
        while (i < n && text[i] !== "\n") i++;
      } else if (text.startsWith("/*", i)) {
        const e = text.indexOf("*/", i + 2);
        if (e < 0) throw new JsoncError(i, "unterminated comment");
        i = e + 2;
      } else return;
    }
  };
  const str = (): JValue => {
    const s = i;
    i++;
    while (i < n && text[i] !== '"') {
      if (text[i] === "\\") i++;
      if (text[i] === "\n") throw new JsoncError(i, "newline in string");
      i++;
    }
    if (i >= n) throw new JsoncError(s, "unterminated string");
    i++;
    try {
      return { type: "value", start: s, end: i, value: JSON.parse(text.slice(s, i)) };
    } catch {
      throw new JsoncError(s, "bad string");
    }
  };
  const value = (): JNode => {
    trivia();
    const c = text[i];
    if (c === "{") {
      const start = i++;
      const members: JMember[] = [];
      for (;;) {
        trivia();
        if (text[i] === "}") {
          i++;
          return { type: "object", start, end: i, members };
        }
        if (text[i] !== '"') throw new JsoncError(i, "expected key");
        const k = str();
        trivia();
        if (text[i] !== ":") throw new JsoncError(i, "expected colon");
        i++;
        const v = value();
        trivia();
        let commaAfter = -1;
        if (text[i] === ",") {
          commaAfter = i;
          i++;
        } else if (text[i] !== "}") throw new JsoncError(i, "expected comma");
        members.push({ key: k.value as string, keyStart: k.start, value: v, commaAfter });
      }
    }
    if (c === "[") {
      const start = i++;
      const items: JNode[] = [];
      for (;;) {
        trivia();
        if (text[i] === "]") {
          i++;
          return { type: "array", start, end: i, items };
        }
        items.push(value());
        trivia();
        if (text[i] === ",") i++;
        else if (text[i] !== "]") throw new JsoncError(i, "expected comma");
      }
    }
    if (c === '"') return str();
    const m = /^(?:-?(?:0|[1-9]\d*)(?:\.\d+)?(?:[eE][+-]?\d+)?|true|false|null)/.exec(text.slice(i, i + 64));
    if (!m) throw new JsoncError(i, "unexpected token");
    const start = i;
    i += m[0].length;
    return { type: "value", start, end: i, value: JSON.parse(m[0]) };
  };
  trivia();
  if (i >= n) return null; // empty file
  const root = value();
  trivia();
  if (i < n) throw new JsoncError(i, "trailing content");
  return root;
}

export function toPlain(node: JNode | null): unknown {
  if (!node) return undefined;
  if (node.type === "value") return node.value;
  if (node.type === "array") return node.items.map(toPlain);
  const o: Record<string, unknown> = {};
  for (const m of node.members) o[m.key] = toPlain(m.value);
  return o;
}

function member(obj: JObject, key: string): JMember | undefined {
  // JSON semantics: the last duplicate wins.
  for (let k = obj.members.length - 1; k >= 0; k--) if (obj.members[k]!.key === key) return obj.members[k];
  return undefined;
}

export function getAt(root: JNode | null, path: string[]): JNode | undefined {
  let cur: JNode | undefined = root ?? undefined;
  for (const seg of path) {
    if (!cur || cur.type !== "object") return undefined;
    cur = member(cur, seg)?.value;
  }
  return cur;
}

// ---------------------------------------------------------------- formatting helpers

export function detectIndent(text: string): string {
  const m = /\n([ \t]+)["}\]]/.exec(text);
  if (!m) return "  ";
  if (m[1]!.startsWith("\t")) return "\t";
  let unit = m[1]!.length;
  for (const x of text.matchAll(/\n( +)"/g)) unit = Math.min(unit, x[1]!.length);
  return " ".repeat(Math.max(1, Math.min(unit, 8)));
}

function lineIndent(text: string, pos: number): string {
  const ls = text.lastIndexOf("\n", pos - 1) + 1;
  return /^[ \t]*/.exec(text.slice(ls))![0];
}

function eolOf(text: string): string {
  return text.includes("\r\n") ? "\r\n" : "\n";
}

function serialize(value: unknown, unit: string, base: string, eol: string): string {
  return JSON.stringify(value, null, unit).split("\n").join(eol + base);
}

/** After pos: spaces/tabs and a same-line comment, up to (not including) the newline. */
function endOfLineTrivia(text: string, pos: number): number {
  let i = pos;
  while (i < text.length && (text[i] === " " || text[i] === "\t")) i++;
  if (text.startsWith("//", i)) {
    while (i < text.length && text[i] !== "\n" && text[i] !== "\r") i++;
  } else if (text.startsWith("/*", i)) {
    const e = text.indexOf("*/", i);
    if (e >= 0 && !text.slice(i, e).includes("\n")) i = e + 2;
  }
  return i;
}

function nest(path: string[], leaf: Record<string, unknown>): Record<string, unknown> {
  let v: Record<string, unknown> = leaf;
  for (let k = path.length - 1; k >= 0; k--) v = { [path[k]!]: v };
  return v;
}

function insertMember(text: string, obj: JObject, key: string, value: unknown): string {
  const unit = detectIndent(text);
  const eol = eolOf(text);
  if (obj.members.length === 0) {
    const inner = text.slice(obj.start + 1, obj.end - 1);
    const braceIndent = lineIndent(text, obj.start);
    const child = braceIndent + unit;
    const mtext = `${JSON.stringify(key)}: ${serialize(value, unit, child, eol)}`;
    if (inner.trim() === "") return text.slice(0, obj.start + 1) + eol + child + mtext + eol + braceIndent + text.slice(obj.end - 1);
    return text.slice(0, obj.start + 1) + inner.replace(/\s+$/, "") + eol + child + mtext + eol + braceIndent + text.slice(obj.end - 1);
  }
  const first = obj.members[0]!;
  const last = obj.members[obj.members.length - 1]!;
  const multiline = text.slice(obj.start, first.keyStart).includes("\n");
  if (!multiline) {
    // Compact object on one line: add ", "key": value" after the last value.
    const pos = last.commaAfter >= 0 ? last.commaAfter + 1 : last.value.end;
    return text.slice(0, pos) + (last.commaAfter >= 0 ? " " : ", ") + `${JSON.stringify(key)}: ${JSON.stringify(value)}` + text.slice(pos);
  }
  const indent = lineIndent(text, first.keyStart);
  const memberText = `${JSON.stringify(key)}: ${serialize(value, unit, indent, eol)}`;
  const after = last.commaAfter >= 0 ? last.commaAfter + 1 : last.value.end;
  const at = endOfLineTrivia(text, after);
  let out = text.slice(0, at) + eol + indent + memberText + text.slice(at);
  if (last.commaAfter < 0) out = out.slice(0, last.value.end) + "," + out.slice(last.value.end);
  return out;
}

/** Sets obj-at-path[key] = value, creating missing parents. Returns the new text. Throws JsoncError on bad input. */
export function setMember(text: string, path: string[], key: string, value: unknown): string {
  const root = parseJsonc(text);
  if (!root) return JSON.stringify(nest(path, { [key]: value }), null, 2) + "\n";
  if (root.type !== "object") throw new JsoncError(0, "root is not an object");
  let obj: JObject = root;
  for (let k = 0; k < path.length; k++) {
    const m = member(obj, path[k]!);
    if (!m) return insertMember(text, obj, path[k]!, nest(path.slice(k + 1), { [key]: value }));
    if (m.value.type !== "object") throw new JsoncError(m.value.start, "not an object");
    obj = m.value;
  }
  const existing = member(obj, key);
  if (!existing) return insertMember(text, obj, key, value);
  const unit = detectIndent(text);
  return text.slice(0, existing.value.start) + serialize(value, unit, lineIndent(text, existing.keyStart), eolOf(text)) + text.slice(existing.value.end);
}

/** Removes obj-at-path[key]. Returns null when there is nothing to remove. */
export function removeMember(text: string, path: string[], key: string): string | null {
  const root = parseJsonc(text);
  const obj = getAt(root, path);
  if (!obj || obj.type !== "object") return null;
  const idx = obj.members.findIndex((m) => m.key === key);
  if (idx < 0) return null;
  let out = text;
  // Remove from the back so earlier positions stay valid; handle duplicates by repeating.
  const m = obj.members[idx]!;
  const n = obj.members.length;
  if (idx < n - 1) {
    out = text.slice(0, m.keyStart) + text.slice(obj.members[idx + 1]!.keyStart);
  } else if (idx > 0) {
    const prev = obj.members[idx - 1]!;
    const end = m.commaAfter >= 0 ? m.commaAfter + 1 : m.value.end;
    out = text.slice(0, prev.commaAfter) + text.slice(end);
  } else {
    const end = m.commaAfter >= 0 ? m.commaAfter + 1 : m.value.end;
    out = text.slice(0, m.keyStart) + text.slice(end);
    const close = out.indexOf("}", obj.start);
    const inner = out.slice(obj.start + 1, close);
    if (inner.trim() === "") out = out.slice(0, obj.start + 1) + out.slice(close);
  }
  return removeMember(out, path, key) ?? out;
}
