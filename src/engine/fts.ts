// Safe FTS5 MATCH builder. User text never reaches FTS syntax: every term becomes a quoted string,
// so operators (AND, OR, NOT, NEAR), column filters (x:), ^, parentheses and stray quotes are literal.

const MAX_TERMS = 16;
const MAX_TERM_LEN = 64;

/** Words of letters and digits (unicode). Everything else separates. */
function words(s: string): string[] {
  return s.match(/[\p{L}\p{N}]+/gu) ?? [];
}

/**
 * Plain words are ANDed, "quoted phrases" stay phrases, a trailing * on a word (>= 2 chars) is a prefix query.
 * Returns null when nothing searchable remains.
 */
export function buildFtsQuery(input: string): string | null {
  const parts: string[] = [];
  const text = input.slice(0, 500);
  const re = /"([^"]*)"|(\S+)/g;
  let m: RegExpExecArray | null;
  while ((m = re.exec(text)) && parts.length < MAX_TERMS) {
    if (m[1] !== undefined) {
      const w = words(m[1]).map((x) => x.slice(0, MAX_TERM_LEN));
      if (w.length) parts.push(`"${w.join(" ")}"`);
      continue;
    }
    const raw = m[2]!;
    const prefix = raw.endsWith("*");
    const w = words(raw).map((x) => x.slice(0, MAX_TERM_LEN));
    if (w.length === 0) continue;
    if (w.length > 1) {
      // "CVE-2021-44228", "log4j-core": tokens next to each other, as a phrase
      parts.push(`"${w.join(" ")}"${prefix && w[w.length - 1]!.length >= 2 ? "*" : ""}`);
    } else {
      parts.push(`"${w[0]}"${prefix && w[0]!.length >= 2 ? "*" : ""}`);
    }
  }
  return parts.length ? parts.join(" ") : null;
}
