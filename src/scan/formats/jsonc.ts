// JSON with comments and trailing commas (bun.lock, tsconfig-style files). Strips them, then uses JSON.parse.
// Linear time, no recursion of its own; JSON.parse enforces structure.

export class FormatError extends Error {
  constructor(
    public readonly format: string,
    public readonly reason: string,
    public readonly line: number | null = null,
  ) {
    super(`${format}: ${reason}${line ? ` at line ${line}` : ""}`);
    this.name = "FormatError";
  }
}

/** Removes //, /* *\/ comments and trailing commas outside strings. */
export function stripJsonc(text: string): string {
  const src = text.charCodeAt(0) === 0xfeff ? text.slice(1) : text;
  let out = "";
  let i = 0;
  let chunk = 0;
  const n = src.length;
  // pending comma: index in `out` where the last comma was written, if only whitespace/comments followed it
  let pendingComma = -1;
  const dropped: number[] = [];
  while (i < n) {
    const c = src[i]!;
    if (c === '"') {
      let j = i + 1;
      while (j < n) {
        const d = src[j]!;
        if (d === "\\") j += 2;
        else if (d === '"') break;
        else j++;
      }
      out += src.slice(chunk, i) + src.slice(i, j + 1);
      i = j + 1;
      chunk = i;
      pendingComma = -1;
      continue;
    }
    if (c === "/" && src[i + 1] === "/") {
      out += src.slice(chunk, i);
      let j = i + 2;
      while (j < n && src[j] !== "\n") j++;
      i = j;
      chunk = i;
      continue;
    }
    if (c === "/" && src[i + 1] === "*") {
      out += src.slice(chunk, i);
      const end = src.indexOf("*/", i + 2);
      // keep newlines so JSON.parse error positions stay roughly right
      const body = src.slice(i, end < 0 ? n : end + 2);
      out += body.replace(/[^\n]/g, " ");
      i = end < 0 ? n : end + 2;
      chunk = i;
      continue;
    }
    if (c === ",") {
      out += src.slice(chunk, i);
      pendingComma = out.length;
      out += ",";
      i++;
      chunk = i;
      continue;
    }
    if (c === "}" || c === "]") {
      out += src.slice(chunk, i);
      // trailing comma: remembered and blanked in one pass at the end (rebuilding `out` here was quadratic)
      if (pendingComma >= 0) dropped.push(pendingComma);
      pendingComma = -1;
      out += c;
      i++;
      chunk = i;
      continue;
    }
    if (c !== " " && c !== "\t" && c !== "\n" && c !== "\r") pendingComma = -1;
    i++;
  }
  out += src.slice(chunk);
  if (dropped.length === 0) return out;
  const parts: string[] = [];
  let from = 0;
  for (const at of dropped) {
    parts.push(out.slice(from, at), " ");
    from = at + 1;
  }
  parts.push(out.slice(from));
  return parts.join("");
}

/** Parses JSONC. Throws FormatError. */
export function parseJsonc(text: string): unknown {
  try {
    return JSON.parse(stripJsonc(text));
  } catch (e) {
    throw new FormatError("jsonc", e instanceof Error ? e.message.slice(0, 120) : "invalid");
  }
}

/** Plain JSON with a BOM tolerated. Throws FormatError. */
export function parseJson(text: string): unknown {
  try {
    return JSON.parse(text.charCodeAt(0) === 0xfeff ? text.slice(1) : text);
  } catch (e) {
    throw new FormatError("json", e instanceof Error ? e.message.slice(0, 120) : "invalid");
  }
}

export function isRecord(v: unknown): v is Record<string, unknown> {
  return typeof v === "object" && v !== null && !Array.isArray(v);
}
