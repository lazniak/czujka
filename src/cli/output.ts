// Text output: plain tables and colours only on a terminal without NO_COLOR.

export interface Out {
  write(s: string): void;
  isTTY?: boolean;
}

export type Tone = "gold" | "red" | "dim" | "bold" | "ok";

const CODES: Record<Tone, [string, string]> = {
  gold: ["\x1b[38;2;209;174;83m", "\x1b[39m"],
  red: ["\x1b[38;2;255;75;75m", "\x1b[39m"],
  dim: ["\x1b[2m", "\x1b[22m"],
  bold: ["\x1b[1m", "\x1b[22m"],
  ok: ["\x1b[1m", "\x1b[22m"],
};

export function useColor(out: Out, env: Record<string, string | undefined>, noColorFlag: boolean): boolean {
  return !!out.isTTY && !noColorFlag && env.NO_COLOR === undefined && env.TERM !== "dumb";
}

export function painter(enabled: boolean) {
  return (tone: Tone, s: string) => (enabled && s ? CODES[tone][0] + s + CODES[tone][1] : s);
}

/** Visible width: strips ANSI sequences. */
function width(s: string): number {
  // eslint-disable-next-line no-control-regex
  return [...s.replace(/\x1b\[[0-9;]*m/g, "")].length;
}

/**
 * C0 except \n and \t (ESC among them), DEL, C1, bidi marks, embeddings, overrides and isolates, zero-width and
 * other invisible format characters, line and paragraph separators.
 */
// eslint-disable-next-line no-control-regex
const UNPRINTABLE = /[\u0000-\u0008\u000B-\u001F\u007F-\u009F\u00AD\u061C\u180E\u200B-\u200F\u2028-\u202E\u2060-\u206F\uFEFF\uFFF9-\uFFFB\u{E0000}-\u{E007F}]/gu;

/**
 * N-13: every value from data (repository, feed, daemon answer) goes through this before it reaches a terminal:
 * no escape sequence can hide a line ("BLOCKED"), move the cursor or write the clipboard (OSC 52). Cut to max.
 */
export function printable(v: unknown, max = 500): string {
  const s = typeof v === "string" ? v : v === null || v === undefined ? "" : String(v);
  return clip(s.replace(/\r\n?/g, "\n").replace(UNPRINTABLE, ""), max);
}

/** printable on one line (table cells, list items): newlines and tabs become spaces. */
export function printableLine(v: unknown, max = 300): string {
  return clip(printable(v, max * 2).replace(/[\n\t]+/g, " "), max);
}

/**
 * JSON for --json: JSON.stringify already escapes C0 (ESC included); C1, bidi and invisible format characters are
 * escaped too (\\uXXXX), so the value stays exactly the same after parsing but nothing acts on a terminal.
 */
export function safeJson(v: unknown): string {
  return JSON.stringify(v, null, 2).replace(/[\u007F-\u009F\u00AD\u061C\u180E\u200B-\u200F\u2028-\u202E\u2060-\u206F\uFEFF\uFFF9-\uFFFB]/g, (c) => `\\u${c.charCodeAt(0).toString(16).padStart(4, "0")}`);
}

export function clip(s: string, max: number): string {
  const chars = [...s];
  return chars.length <= max ? s : chars.slice(0, Math.max(1, max - 1)).join("") + "\u2026";
}

/** Left-aligned text table. Cells are cut at maxCell characters. */
export function table(headers: string[], rows: string[][], opts: { maxCell?: number; header?: (s: string) => string } = {}): string {
  const max = opts.maxCell ?? 60;
  const cut = rows.map((r) => r.map((c) => (width(c) > max ? clip(c, max) : c)));
  const w = headers.map((h, i) => Math.max(width(h), ...cut.map((r) => width(r[i] ?? ""))));
  const line = (cells: string[]) =>
    cells
      .map((c, i) => (i === cells.length - 1 ? c : c + " ".repeat(Math.max(0, w[i]! - width(c)))))
      .join("  ")
      .trimEnd();
  const head = opts.header ?? ((s: string) => s);
  return [head(line(headers)), ...cut.map(line)].join("\n") + "\n";
}

/** Two-column "label  value" block. */
export function pairs(items: Array<[string, string]>): string {
  const w = Math.max(...items.map(([k]) => width(k)));
  return items.map(([k, v]) => k + " ".repeat(w - width(k) + 2) + v).join("\n") + "\n";
}

export function fmtTime(ms: number | null | undefined, lang: "pl" | "en"): string {
  if (!ms) return "";
  const d = new Date(ms);
  const p = (n: number) => String(n).padStart(2, "0");
  const date = lang === "pl" ? `${p(d.getDate())}.${p(d.getMonth() + 1)}.${d.getFullYear()}` : `${d.getFullYear()}-${p(d.getMonth() + 1)}-${p(d.getDate())}`;
  return `${date} ${p(d.getHours())}:${p(d.getMinutes())}`;
}
