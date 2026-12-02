// Marker-delimited blocks in text files (agent instruction files, Crush crushrc). We own only what sits between
// our two markers; unbalanced markers mean someone edited them, so we refuse.

export class BlockError extends Error {}

export interface Markers {
  begin: string;
  end: string;
}

export const MD_MARKERS: Markers = { begin: "<!-- czujka:begin -->", end: "<!-- czujka:end -->" };
export const SH_MARKERS: Markers = { begin: "# czujka:begin", end: "# czujka:end" };

function find(text: string, m: Markers): [number, number] | null {
  const b = text.indexOf(m.begin);
  const e = text.indexOf(m.end);
  const b2 = b >= 0 ? text.indexOf(m.begin, b + 1) : -1;
  if (b < 0 && e < 0) return null;
  if (b < 0 || e < 0 || e < b || b2 >= 0) throw new BlockError("markers");
  return [b, e + m.end.length];
}

export function hasBlock(text: string, m: Markers): boolean {
  try {
    return find(text, m) !== null;
  } catch {
    return false;
  }
}

/** Inserts or replaces our block. body has no markers. Keeps the file's line endings. */
export function upsertBlock(text: string, m: Markers, body: string): string {
  const eol = text.includes("\r\n") ? "\r\n" : "\n";
  const block = [m.begin, ...body.replace(/\r?\n$/, "").split(/\r?\n/), m.end].join(eol);
  const at = find(text, m);
  if (at) return text.slice(0, at[0]) + block + text.slice(at[1]);
  const trimmed = text.replace(/(\r?\n)*$/, "");
  return (trimmed.length ? trimmed + eol + eol : "") + block + eol;
}

export function removeBlock(text: string, m: Markers): string | null {
  const at = find(text, m);
  if (!at) return null;
  const eol = text.includes("\r\n") ? "\r\n" : "\n";
  const before = text.slice(0, at[0]).replace(/(\r?\n)*$/, "");
  const after = text.slice(at[1]).replace(/^(\r?\n)+/, "");
  if (!before) return after;
  return before + eol + (after ? eol + after : "");
}
