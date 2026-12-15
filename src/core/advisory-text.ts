// Advisory text rules shared by the importer (src/feeds) and the engine's background migration (src/engine).

import { advisoryLink } from "./ecosystems.ts";

/** Characters of a malicious-package report kept after the boilerplate is removed (the link leads to the rest). */
export const MAL_DETAILS_KEEP = 320;

/** Lines of the ossf/malicious-packages template that carry no information. */
const MAL_BOILERPLATE = [/^-{3,}$/, /^_-=.*=-_$/];
const MAL_SOURCE = /^#{1,6}\s*Source:\s*(.+?)\s*(?:\([0-9a-f]{16,}\))?$/i;

/**
 * Short text of a malicious-package report (MAL-*): template lines removed, "## Source: x (hash)" kept as
 * "Source: x", then the first MAL_DETAILS_KEEP characters (cut at a word) and the link to the full record.
 * Idempotent: a text it already shortened comes back unchanged (the migration and the importer both use it).
 * Other ids and null pass through.
 */
export function shortenMalDetails(id: string, details: string | null): string | null {
  if (details === null || !id.startsWith("MAL-")) return details;
  const link = advisoryLink(id);
  const tail = `\u2026 ${link}`;
  if (details.endsWith(tail) && details.length <= MAL_DETAILS_KEEP + tail.length) return details;
  const text = details
    .split(/\r?\n/)
    .map((l) => l.trim())
    .filter((l) => l && !MAL_BOILERPLATE.some((re) => re.test(l)))
    .map((l) => {
      const m = MAL_SOURCE.exec(l);
      return m ? `Source: ${m[1]}` : l;
    })
    .join("\n");
  if (!text) return null;
  if (text.length <= MAL_DETAILS_KEEP) return text;
  let cut = text.slice(0, MAL_DETAILS_KEEP);
  const sp = Math.max(cut.lastIndexOf(" "), cut.lastIndexOf("\n"));
  if (sp > MAL_DETAILS_KEEP * 0.6) cut = cut.slice(0, sp);
  return cut.trimEnd() + tail;
}

