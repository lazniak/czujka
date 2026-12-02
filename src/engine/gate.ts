// Commit gate inputs that do not come from findings (N-10): an ecosystem with components but no usable data.
// "Silence never means clean": a package we had nothing to check it against is not a clean package.

import { resolveEcosystem } from "../core/ecosystems.ts";
import type { ComponentKind, FeedInfo, ScanWarning } from "../core/types.ts";
import { osvFeedFor } from "./public.ts";
import { DAY_MS } from "./util.ts";

/**
 * Warning codes that mean "components of this ecosystem were not checked against any data". Each closes the gate
 * with the reason "data.missing" and makes the scan "partial".
 * - feed.missing: the OSV feed of the ecosystem never downloaded successfully (file: feed id, detail: ecosystem);
 * - feed.stale_error: the feed is failing (status error or stale) and its last success is older than 7 days;
 * - feed_disabled_by_user: the user switched the feed off in the panel (or it waits for licence consent);
 * - ecosystem.unknown: a package ecosystem Czujka has no data source for at all (detail: ecosystem).
 */
export const DATA_MISSING_CODES: ReadonlySet<string> = new Set(["feed.missing", "feed.stale_error", "feed_disabled_by_user", "ecosystem.unknown"]);

/** Block reason for the codes above. */
export const DATA_MISSING = "data.missing";

/** A failing feed keeps answering from its last download for this long; after that its silence is not trusted. */
export const STALE_ERROR_MS = 7 * DAY_MS;

/** Kinds matched against OSV records (the rest is checked against end-of-life data and KEV). */
const OSV_KINDS: ReadonlySet<string> = new Set<ComponentKind>(["package", "action", "os-package"]);
/** Pseudo ecosystems the scanner uses for runtimes, container images and inventory items: not OSV data. */
const NON_OSV_ECOSYSTEMS: ReadonlySet<string> = new Set(["runtime", "container", "system"]);

/**
 * Exemptions: Guidelines.gateExemptEcosystems, set only by a person in the panel. An exempt ecosystem reports no
 * gap (a "gate.exempt" note instead, so the exemption stays visible) when no public database covers it ("ecosystem.unknown": CocoaPods, JSR) or when its feed was switched off by
 * the user. A feed that never downloaded or keeps failing is never exempt: that is a fault, not a decision.
 * Names are compared in lower case, both the canonical id and the name as the scanner wrote it.
 */
export interface DataGapOptions {
  exempt?: ReadonlySet<string>;
  /** Collects one "gate.exempt" note per ecosystem an exemption covered: shown, never blocking. */
  exempted?: ScanWarning[];
}

/** Note stored with a scan when a human exemption covered an ecosystem without data. Information only. */
export const GATE_EXEMPT = "gate.exempt";

/** Lower-cased exemption set of a project's guidelines. */
export function exemptSet(list: readonly string[] | undefined | null): ReadonlySet<string> {
  return new Set((list ?? []).map((e) => e.toLowerCase()));
}

/**
 * One warning per ecosystem whose components have no usable data. `feeds` null = the feed list could not be read:
 * every ecosystem counts as missing (fail closed).
 */
export function dataGaps(
  comps: Iterable<{ ecosystem: string; kind: string }>,
  feeds: FeedInfo[] | null,
  now: number,
  opts: DataGapOptions = {},
): ScanWarning[] {
  const out: ScanWarning[] = [];
  const seen = new Set<string>();
  for (const c of comps) {
    if (!c || typeof c.ecosystem !== "string" || !OSV_KINDS.has(c.kind)) continue;
    const raw = c.ecosystem.trim();
    if (!raw || NON_OSV_ECOSYSTEMS.has(raw.toLowerCase())) {
      // inventory packages of a distribution Czujka has no feed for ("system") are unknown, not "not applicable"
      if (c.kind !== "os-package" || !raw) continue;
    }
    const info = NON_OSV_ECOSYSTEMS.has(raw.toLowerCase()) ? null : resolveEcosystem(raw);
    const key = info ? info.id : `?${raw.toLowerCase()}`;
    if (seen.has(key)) continue;
    seen.add(key);
    if (!info) {
      if (!opts.exempt?.has(raw.toLowerCase())) out.push({ code: "ecosystem.unknown", detail: raw.slice(0, 64) });
      else opts.exempted?.push({ code: GATE_EXEMPT, detail: raw.slice(0, 64) });
      continue;
    }
    const feed = feeds ? osvFeedFor(feeds, info.id) : null;
    const feedId = feed?.id ?? `osv:${info.id}`;
    if (!feed) {
      out.push({ code: "feed.missing", file: feedId, detail: info.id });
    } else if (!feed.enabled) {
      if (!opts.exempt?.has(info.id.toLowerCase()) && !opts.exempt?.has(raw.toLowerCase())) out.push({ code: "feed_disabled_by_user", file: feedId, detail: info.id });
      else opts.exempted?.push({ code: GATE_EXEMPT, file: feedId, detail: info.id });
    } else if (feed.lastSuccessAt === null) {
      out.push({ code: "feed.missing", file: feedId, detail: info.id });
    } else if ((feed.status === "error" || feed.status === "stale") && now - feed.lastSuccessAt > STALE_ERROR_MS) {
      out.push({ code: "feed.stale_error", file: feedId, detail: info.id });
    }
  }
  return out;
}
