// TOML: only what Codex needs. We add, replace or remove the table [mcp_servers.czujka] (and its sub-tables)
// as a block of lines and leave the rest of the file untouched. A light structural check refuses broken files.

export class TomlError extends Error {}

/** Header line -> dotted key segments, or null when the line is not a table header. */
export function headerSegments(line: string): { segs: string[]; array: boolean } | null {
  const t = line.replace(/\s+#.*$/, "").trim();
  const m = /^(\[\[?)(.+?)(\]\]?)$/.exec(t);
  if (!m || m[1]!.length !== m[3]!.length) return null;
  const segs: string[] = [];
  const re = /\s*(?:"((?:[^"\\]|\\.)*)"|'([^']*)'|([A-Za-z0-9_-]+))\s*(\.|$)/y;
  const body = m[2]!;
  let pos = 0;
  while (pos < body.length) {
    re.lastIndex = pos;
    const s = re.exec(body);
    if (!s) return null;
    segs.push(s[1] !== undefined ? JSON.parse(`"${s[1]}"`) : (s[2] ?? s[3]!));
    pos = re.lastIndex;
    if (s[4] === "") break;
  }
  return { segs, array: m[1] === "[[" };
}

/** Light check: balanced brackets and strings, every top-level line is a header, a key = value, or a comment. */
export function tomlLooksValid(text: string): boolean {
  let depth = 0;
  let ml: string | null = null; // open multi-line string delimiter
  for (const raw of text.split(/\r?\n/)) {
    let line = raw;
    if (ml) {
      const e = line.indexOf(ml);
      if (e < 0) continue;
      line = line.slice(e + 3);
      ml = null;
    } else if (depth === 0) {
      const t = line.trim();
      if (t === "" || t.startsWith("#")) continue;
      if (t.startsWith("[")) {
        if (!headerSegments(t)) return false;
        continue;
      }
      if (!/^(?:"(?:[^"\\]|\\.)*"|'[^']*'|[A-Za-z0-9_-]+)(?:\s*\.\s*(?:"(?:[^"\\]|\\.)*"|'[^']*'|[A-Za-z0-9_-]+))*\s*=/.test(t)) return false;
      line = line.slice(line.indexOf("=") + 1);
    }
    for (let i = 0; i < line.length; i++) {
      const c = line[i]!;
      if (c === "#") break;
      if (line.startsWith('"""', i) || line.startsWith("'''", i)) {
        const d = line.slice(i, i + 3);
        const e = line.indexOf(d, i + 3);
        if (e < 0) {
          ml = d;
          break;
        }
        i = e + 2;
      } else if (c === '"') {
        let j = i + 1;
        while (j < line.length && line[j] !== '"') j += line[j] === "\\" ? 2 : 1;
        if (j >= line.length) return false;
        i = j;
      } else if (c === "'") {
        const e = line.indexOf("'", i + 1);
        if (e < 0) return false;
        i = e;
      } else if (c === "[" || c === "{") depth++;
      else if (c === "]" || c === "}") {
        depth--;
        if (depth < 0) return false;
      }
    }
  }
  return depth === 0 && ml === null;
}

function tomlValue(v: unknown): string {
  if (typeof v === "string") return JSON.stringify(v); // JSON escapes are valid TOML basic-string escapes
  if (typeof v === "number" || typeof v === "boolean") return String(v);
  if (Array.isArray(v)) return `[${v.map(tomlValue).join(", ")}]`;
  if (v && typeof v === "object") {
    const parts = Object.entries(v as Record<string, unknown>).map(([k, x]) => `${/^[A-Za-z0-9_-]+$/.test(k) ? k : JSON.stringify(k)} = ${tomlValue(x)}`);
    return parts.length ? `{ ${parts.join(", ")} }` : "{}";
  }
  throw new TomlError("unsupported value");
}

export function tomlTable(segs: string[], obj: Record<string, unknown>): string[] {
  const head = segs.map((s) => (/^[A-Za-z0-9_-]+$/.test(s) ? s : JSON.stringify(s))).join(".");
  return [`[${head}]`, ...Object.entries(obj).map(([k, v]) => `${k} = ${tomlValue(v)}`)];
}

function startsWith(a: string[], b: string[]): boolean {
  return b.every((s, i) => a[i] === s);
}

/** Line ranges [from, to) of our table and its sub-tables. */
function ourBlocks(lines: string[], segs: string[]): Array<[number, number]> {
  const out: Array<[number, number]> = [];
  let cur: number | null = null;
  for (let i = 0; i < lines.length; i++) {
    const h = lines[i]!.trim().startsWith("[") ? headerSegments(lines[i]!) : null;
    if (!h) continue;
    if (cur !== null) {
      out.push([cur, i]);
      cur = null;
    }
    if (startsWith(h.segs, segs)) cur = i;
  }
  if (cur !== null) out.push([cur, lines.length]);
  // Keep blank lines that separate us from the next table out of the block.
  return out.map(([a, b]) => {
    while (b > a + 1 && lines[b - 1]!.trim() === "") b--;
    return [a, b];
  });
}

/** Our server defined some other way (inline table or dotted keys): we refuse to guess. */
export function hasForeignDefinition(text: string, segs: string[]): boolean {
  const lines = text.split(/\r?\n/);
  let table: string[] = [];
  for (const l of lines) {
    const t = l.trim();
    if (t.startsWith("[")) {
      table = headerSegments(t)?.segs ?? table;
      continue;
    }
    if (startsWith(table, segs)) continue; // inside our own table
    const km = /^((?:"(?:[^"\\]|\\.)*"|'[^']*'|[A-Za-z0-9_-]+)(?:\s*\.\s*(?:"(?:[^"\\]|\\.)*"|'[^']*'|[A-Za-z0-9_-]+))*)\s*=/.exec(t);
    if (!km) continue;
    const keySegs = headerSegments(`[${km[1]}]`)?.segs ?? [];
    const full = [...table, ...keySegs];
    if (startsWith(full, segs) || (startsWith(segs, full) && full.length < segs.length)) return true;
  }
  return false;
}

export function tomlHasTable(text: string, segs: string[]): boolean {
  return ourBlocks(text.split(/\r?\n/), segs).length > 0;
}

/** Text of our table (first block only), or null. */
export function tomlTableText(text: string, segs: string[]): string | null {
  const lines = text.split(/\r?\n/);
  const b = ourBlocks(lines, segs)[0];
  return b ? lines.slice(b[0], b[1]).join("\n") : null;
}

/** Replaces (or appends) our table. Returns the new text. */
export function tomlUpsert(text: string, segs: string[], obj: Record<string, unknown>): string {
  if (!tomlLooksValid(text)) throw new TomlError("invalid");
  if (hasForeignDefinition(text, segs)) throw new TomlError("foreign_definition");
  const eol = text.includes("\r\n") ? "\r\n" : "\n";
  const lines = text.length ? text.split(/\r?\n/) : [];
  const block = tomlTable(segs, obj);
  const blocks = ourBlocks(lines, segs);
  if (blocks.length) {
    const [a0, b0] = blocks[0]!;
    // Drop every later block (sub-tables), then replace the first.
    for (const [a, b] of blocks.slice(1).reverse()) lines.splice(a, b - a);
    lines.splice(a0, b0 - a0, ...block);
  } else {
    while (lines.length && lines[lines.length - 1]!.trim() === "") lines.pop();
    if (lines.length) lines.push("");
    lines.push(...block);
  }
  return lines.join(eol).replace(/(\r?\n)*$/, "") + eol;
}

/** Removes our table and sub-tables. Null when absent. */
export function tomlRemove(text: string, segs: string[]): string | null {
  const eol = text.includes("\r\n") ? "\r\n" : "\n";
  const lines = text.split(/\r?\n/);
  const blocks = ourBlocks(lines, segs);
  if (!blocks.length) return null;
  for (const [a, b] of blocks.reverse()) {
    lines.splice(a, b - a);
    // Collapse a double blank line left behind.
    if (a > 0 && a < lines.length && lines[a - 1]!.trim() === "" && lines[a]!.trim() === "") lines.splice(a, 1);
  }
  const out = lines.join(eol).replace(/(\r?\n)*$/, "");
  return out.length ? out + eol : "";
}
