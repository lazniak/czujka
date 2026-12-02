// YAML: a careful line editor for one entry in a top-level block mapping (Goose: extensions.czujka), plus a tiny
// emitter for our own values. Anything unusual (tabs, flow style, several documents) is refused, never guessed.

export class YamlError extends Error {}

function yamlScalar(v: unknown): string {
  if (v === null || v === undefined) return "null";
  if (typeof v === "boolean" || typeof v === "number") return String(v);
  if (typeof v === "string") return JSON.stringify(v); // a JSON string is a valid YAML double-quoted scalar
  throw new YamlError("unsupported scalar");
}

/** Block YAML for a plain object (strings, numbers, booleans, arrays of scalars, nested objects). */
export function yamlLines(obj: Record<string, unknown>, indent = ""): string[] {
  const out: string[] = [];
  for (const [k, v] of Object.entries(obj)) {
    const key = /^[A-Za-z_][A-Za-z0-9_-]*$/.test(k) ? k : JSON.stringify(k);
    if (Array.isArray(v)) {
      if (!v.length) out.push(`${indent}${key}: []`);
      else {
        out.push(`${indent}${key}:`);
        for (const x of v) {
          if (x && typeof x === "object" && !Array.isArray(x)) {
            // Map inside a list: first key on the dash line, the rest aligned under it.
            const sub = yamlLines(x as Record<string, unknown>, indent + "    ");
            out.push(...sub.map((l, i) => (i === 0 ? `${indent}  - ${l.slice(indent.length + 4)}` : l)));
          } else out.push(`${indent}  - ${yamlScalar(x)}`);
        }
      }
    } else if (v && typeof v === "object") {
      const entries = Object.keys(v);
      if (!entries.length) out.push(`${indent}${key}: {}`);
      else {
        out.push(`${indent}${key}:`);
        out.push(...yamlLines(v as Record<string, unknown>, indent + "  "));
      }
    } else out.push(`${indent}${key}: ${yamlScalar(v)}`);
  }
  return out;
}

const indentOf = (l: string) => /^ */.exec(l)![0].length;
const isContent = (l: string) => l.trim() !== "" && !l.trim().startsWith("#");

function checkShape(lines: string[]): void {
  if (lines.some((l) => /^ *\t/.test(l))) throw new YamlError("tab_indent");
  if (lines.filter((l) => /^---(\s|$)/.test(l)).length > 1) throw new YamlError("multi_document");
}

interface Located {
  top: number; // index of "topKey:" line, -1 when absent
  blockEnd: number; // first line after the block
  childIndent: number;
  child: [number, number] | null; // our entry [from, to)
}

function locate(lines: string[], topKey: string, key: string): Located {
  checkShape(lines);
  const topRe = new RegExp(`^${topKey}:\\s*(.*)$`);
  const top = lines.findIndex((l) => topRe.test(l));
  if (top < 0) return { top: -1, blockEnd: lines.length, childIndent: 2, child: null };
  const rest = topRe.exec(lines[top]!)![1]!.replace(/\s+#.*$/, "").trim();
  if (rest !== "" && rest !== "{}") throw new YamlError("flow_style");
  let end = top + 1;
  while (end < lines.length && (!isContent(lines[end]!) || indentOf(lines[end]!) > 0)) end++;
  // Trailing blank lines and comments at column 0 belong to whatever follows.
  while (end > top + 1 && (!isContent(lines[end - 1]!) && indentOf(lines[end - 1]!) === 0)) end--;
  const firstChild = lines.slice(top + 1, end).find(isContent);
  const childIndent = firstChild ? indentOf(firstChild) : 2;
  if (firstChild && childIndent === 0) throw new YamlError("bad_indent");
  let child: [number, number] | null = null;
  const keyRe = new RegExp(`^ {${childIndent}}(?:${key}|"${key}"|'${key}'):\\s*(#.*)?$`);
  const keyPrefix = new RegExp(`^ {${childIndent}}(?:${key}|"${key}"|'${key}'):`);
  for (let i = top + 1; i < end; i++) {
    if (!keyPrefix.test(lines[i]!)) continue;
    if (!keyRe.test(lines[i]!)) throw new YamlError("flow_style"); // e.g. "czujka: {…}" on one line
    let j = i + 1;
    while (j < end && (!isContent(lines[j]!) || indentOf(lines[j]!) > childIndent)) j++;
    while (j > i + 1 && !isContent(lines[j - 1]!)) j--;
    child = [i, j];
    break;
  }
  return { top, blockEnd: end, childIndent, child };
}

export function yamlHasEntry(text: string, topKey: string, key: string): boolean {
  try {
    return locate(text.split(/\r?\n/), topKey, key).child !== null;
  } catch {
    return false;
  }
}

export function yamlUpsert(text: string, topKey: string, key: string, value: Record<string, unknown>): string {
  const eol = text.includes("\r\n") ? "\r\n" : "\n";
  const lines = text.length ? text.split(/\r?\n/) : [];
  if (lines.length && lines[lines.length - 1] === "") lines.pop();
  const loc = locate(lines, topKey, key);
  const pad = " ".repeat(loc.childIndent);
  const entry = [`${pad}${key}:`, ...yamlLines(value, pad + "  ")];
  if (loc.top < 0) {
    while (lines.length && lines[lines.length - 1]!.trim() === "") lines.pop();
    lines.push(`${topKey}:`, ...entry);
  } else {
    if (lines[loc.top]!.replace(/\s+#.*$/, "").trim() !== `${topKey}:`) lines[loc.top] = `${topKey}:`;
    if (loc.child) lines.splice(loc.child[0], loc.child[1] - loc.child[0], ...entry);
    else {
      let at = loc.blockEnd;
      while (at > loc.top + 1 && !isContent(lines[at - 1]!)) at--;
      lines.splice(at, 0, ...entry);
    }
  }
  return lines.join(eol) + eol;
}

export function yamlRemove(text: string, topKey: string, key: string): string | null {
  const eol = text.includes("\r\n") ? "\r\n" : "\n";
  const lines = text.split(/\r?\n/);
  const loc = locate(lines, topKey, key);
  if (!loc.child) return null;
  lines.splice(loc.child[0], loc.child[1] - loc.child[0]);
  // An emptied block mapping becomes "{}" so the file stays valid YAML for a map.
  const newEnd = loc.blockEnd - (loc.child[1] - loc.child[0]);
  if (!lines.slice(loc.top + 1, newEnd).some(isContent)) lines[loc.top] = `${topKey}: {}`;
  return lines.join(eol).replace(/(\r?\n)*$/, "") + eol;
}
