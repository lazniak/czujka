// Advisory card (specialist): identifiers, CVSS taken apart, EPSS, KEV, CWE, quoted description,
// affected packages, timeline, references by type, "on this computer", origin and licence.

import { h, mount, icon } from "../lib/dom.js";
import { t, has, lang } from "../lib/i18n.js";
import { api, enc, ApiError } from "../lib/api.js";
import { btn, sevLabel, kevChip, malChip, chip, extLink, link, quote, pageHead, sectionHead, table, dl, emptyState, errorBox, skeleton } from "../lib/ui.js";
import { fmtDate, fmtNumber, fmtPercent } from "../lib/format.js";
import { parseCvss, rangesText } from "../lib/data.js";
import { advisoryUrl, nvdUrl, kevUrl, epssUrl, cweUrl } from "../lib/links.js";
import { statusLabel } from "./parts.js";

const REF_ORDER = ["ADVISORY", "FIX", "PACKAGE", "REPORT", "EVIDENCE", "ARTICLE", "WEB", "DETECTION", "INTRODUCED", "DISCUSSION", "GIT"];

/** @param {import("../app.js").ViewCtx} ctx */
export async function render(ctx) {
  const id = ctx.params[0] ?? "";
  ctx.setTitle(id);
  mount(ctx.el, skeleton("page"));
  try {
    const a = await api.get("/advisories/" + enc(id), undefined, ctx.signal);
    ctx.setTitle(a.id);
    mount(ctx.el, view(a, ctx));
  } catch (e) {
    if (e instanceof DOMException && e.name === "AbortError") return;
    if (e instanceof ApiError && e.code === "advisory.not_found") {
      mount(ctx.el, emptyState({ title: t("adv.notFound", { id }), text: t("adv.notFoundText"), actions: [btn(t("adv.searchFor", { id }), { onClick: () => ctx.navigate("#/explore?q=" + enc(id)) }), extLink(advisoryUrl(id), t("adv.lookOnline"))] }));
    } else mount(ctx.el, errorBox(e, () => render(ctx)));
  }
}

/** @param {any} a @param {import("../app.js").ViewCtx} ctx */
function view(a, ctx) {
  const L = lang();
  const cve = [a.id, ...a.aliases.map((/** @type {any} */ x) => x.alias)].find((x) => String(x).startsWith("CVE-")) ?? null;

  const head = h(
    "header",
    { class: "adv-head" },
    h("p", { class: "hx-kicker", text: t("adv.kicker", { source: a.source }) }),
    h("h1", { class: "adv-id", text: a.id }),
    a.summary ? h("p", { class: "page-lead", text: a.summary }) : h("p", { class: "page-lead muted", text: t("adv.noSummary") }),
    h("div", { class: "row row--wrap" }, sevLabel(a.severity), a.cvssScore ? chip(t("adv.cvssScore", { score: fmtNumber(a.cvssScore, L, { minimumFractionDigits: 1 }) })) : null, a.kev ? kevChip() : null, a.malicious ? malChip() : null, a.local.length ? chip(t("adv.localCount", { n: a.local.length }), { kind: "warn", icon: "i-alert" }) : null),
    a.aliases.length
      ? h("div", { class: "aliases", "aria-label": t("adv.aliases") }, h("span", { class: "hx-label", text: t("adv.aliases") }), a.aliases.map((/** @type {any} */ x) => extLink(advisoryUrl(x.alias), x.alias, { domain: false })))
      : null,
  );

  const out = [head];
  if (a.withdrawn) out.push(h("div", { class: "banner banner--warn", role: "note" }, icon("i-info"), h("p", { class: "banner__text", text: t("adv.withdrawnOn", { date: fmtDate(a.withdrawn, L) }) })));
  if (a.malicious) out.push(h("div", { class: "banner", role: "note" }, icon("i-alert"), h("p", { class: "banner__text", text: t("adv.maliciousBanner") })));

  // Local hits first: this is what the reader can act on.
  out.push(
    h(
      "section",
      { class: "section", "aria-labelledby": "adv-local" },
      sectionHead(t("adv.local"), [], "adv-local"),
      a.local.length
        ? table({
            caption: t("adv.local"),
            columns: [
              { label: t("col.project"), render: (r) => h("a", { href: "#/projects/" + enc(r.projectId) + (r.findingId ? "?finding=" + r.findingId : ""), text: r.projectName }) },
              { label: t("comp.name"), render: (r) => r.component.name },
              { label: t("comp.version"), cls: "mono", render: (r) => r.component.version ?? r.component.spec ?? t("comp.noVersion") },
              { label: t("comp.file"), cls: "mono", render: (r) => r.component.sourceFile },
              { label: t("col.status"), render: (r) => (r.status ? statusLabel(r.status) : "") },
            ],
            rows: a.local,
            onActivate: (r) => ctx.navigate("#/projects/" + enc(r.projectId) + (r.findingId ? "?finding=" + r.findingId : "")),
          })
        : h("p", { class: "muted", text: t("adv.localNone") }),
    ),
  );

  out.push(h("div", { class: "grid-2" }, scoreBlock(a, cve, L), exploitBlock(a, cve, L)));

  if (a.cweInfo.length)
    out.push(
      h(
        "section",
        { class: "section", "aria-labelledby": "adv-cwe" },
        sectionHead(t("adv.cwe"), [], "adv-cwe"),
        h("ul", { class: "stack stack--sm" }, a.cweInfo.map((/** @type {any} */ c) => h("li", null, cweUrl(c.id) ? extLink(/** @type {string} */ (cweUrl(c.id)), c.id, { domain: false }) : c.id, c.name ? h("span", { class: "muted", text: " " + c.name }) : null, " ", link("#/explore?cwe=" + enc(c.id), t("adv.cweSearch"))))),
      ),
    );

  if (a.cveData?.length) out.push(cveDataBlock(a, L));

  if (a.details) out.push(h("section", { class: "section", "aria-labelledby": "adv-desc" }, sectionHead(t("adv.description"), [], "adv-desc"), quote(a.details, { source: a.id, max: 700 })));

  out.push(
    h(
      "section",
      { class: "section", "aria-labelledby": "adv-aff" },
      sectionHead(t("adv.affected"), [], "adv-aff"),
      table({
        caption: t("adv.affected"),
        columns: [
          { label: t("comp.ecosystem"), render: (x) => x.ecosystemFull || x.ecosystem },
          { label: t("comp.name"), render: (x) => h("a", { href: "#/packages/" + enc(x.ecosystem) + "/" + enc(x.name), text: x.name }) },
          { label: t("adv.ranges"), cls: "mono", render: (x) => { const r = rangesText(x.ranges); return r.length ? r.map((v, i) => [i ? h("br") : null, v === "*" ? t("adv.allVersions") : v]) : x.versions.length ? t("adv.versionsList", { n: x.versions.length }) : t("adv.allVersions"); } },
          { label: t("adv.fixed"), cls: "mono", render: (x) => (x.fixed.length ? x.fixed.join(", ") : h("span", { class: "subtle", text: t("adv.noFix") })) },
        ],
        rows: a.affected,
      }),
    ),
  );

  out.push(h("div", { class: "grid-2" }, timelineBlock(a, L), refsBlock(a)));

  out.push(
    h(
      "footer",
      { class: "legal" },
      h("p", null, t("adv.origin", { source: a.origin.sourceId.toUpperCase(), feed: a.origin.feedId }), " ", extLink(a.origin.licenceUrl, a.origin.licence), " ", link("#/sources", t("adv.allSources"))),
      h("p", { text: t("adv.untrusted") }),
    ),
  );
  return h("div", { class: "stack stack--lg" }, out);
}

/** @param {any} a @param {string | null} cve @param {string} L */
function scoreBlock(a, cve, L) {
  const v = parseCvss(a.cvssVector);
  return h(
    "section",
    { class: "panel stack", "aria-labelledby": "adv-cvss" },
    h("h2", { class: "section__title", id: "adv-cvss", text: t("adv.cvss") }),
    a.cvssScore !== null ? h("div", { class: "metric" }, h("span", { class: "metric__value", text: fmtNumber(a.cvssScore, L, { minimumFractionDigits: 1 }) }), h("span", { class: "metric__label" }, t("adv.cvssOf", { version: v?.version ?? "" }), " ", sevLabel(a.severity))) : h("p", { class: "muted", text: t("adv.cvssNone") }),
    v
      ? h(
          "details",
          { class: "fold" },
          h("summary", null, icon("i-chevron"), h("span", { text: t("adv.vector") }), h("span", { class: "mono small subtle ellipsis", text: a.cvssVector })),
          dl(v.metrics.map((m) => [metricName(m.key), metricValue(m.key, m.value)])),
        )
      : null,
    a.enriched?.cvss || a.enriched?.severity ? h("p", { class: "small muted", text: t("adv.enrichedScore", { feed: feedName(a.enriched.cvss || a.enriched.severity) }) }) : null,
    cve ? h("p", { class: "small" }, extLink(nvdUrl(cve), t("adv.nvd"))) : null,
  );
}

/** @param {string} feedId */
function feedName(feedId) {
  return feedId === "nvd" ? "NVD" : t("adv.cveListName");
}

/**
 * CVE-level data of the optional NVD and CVE List feeds: scores, CWE and state per CVE id, with the notice each
 * source asks for. The summary is publisher text, shown as an untrusted quote.
 * @param {any} a @param {string} L
 */
function cveDataBlock(a, L) {
  const feeds = [...new Set(a.cveData.map((/** @type {any} */ c) => c.feedId))];
  return h(
    "section",
    { class: "section", "aria-labelledby": "adv-cvedata" },
    sectionHead(t("adv.cveData"), [], "adv-cvedata"),
    a.enriched?.cwe ? h("p", { class: "small muted", text: t("adv.enrichedCwe", { feed: feedName(a.enriched.cwe) }) }) : null,
    table({
      caption: t("adv.cveData"),
      columns: [
        { label: t("adv.cveDataId"), cls: "mono", render: (/** @type {any} */ c) => c.cveId },
        { label: t("adv.cveDataFeed"), render: (/** @type {any} */ c) => [feedName(c.feedId), c.state ? h("span", { class: "subtle", text: " " + c.state }) : null] },
        { label: t("adv.cveDataScores"), cls: "mono", render: (/** @type {any} */ c) => [c.cvss3Score !== null ? "CVSS 3 " + fmtNumber(c.cvss3Score, L, { minimumFractionDigits: 1 }) : null, c.cvss3Score !== null && c.cvss4Score !== null ? h("br") : null, c.cvss4Score !== null ? "CVSS 4 " + fmtNumber(c.cvss4Score, L, { minimumFractionDigits: 1 }) : null, c.cvss3Score === null && c.cvss4Score === null ? h("span", { class: "subtle", text: t("adv.cveDataNoScore") }) : null] },
        { label: t("adv.cwe"), cls: "mono", render: (/** @type {any} */ c) => c.cwe.join(", ") },
        { label: t("adv.cveDataModified"), render: (/** @type {any} */ c) => (c.modified ? fmtDate(c.modified, L) : "") },
      ],
      rows: a.cveData,
    }),
    ...a.cveData.filter((/** @type {any} */ c) => c.summary).slice(0, 2).map((/** @type {any} */ c) => quote(c.summary, { source: c.cveId, max: 300 })),
    feeds.includes("nvd") ? h("p", { class: "small muted", text: t("sources.notice.nvd") }) : null,
    feeds.includes("cvelist") ? h("p", { class: "small muted", text: t("sources.notice.cve") }) : null,
  );
}

/** @param {string} k */
function metricName(k) {
  return has("cvss." + k) ? t("cvss." + k) : k;
}
/** @param {string} k @param {string} v */
function metricValue(k, v) {
  const key = "cvss." + k + "." + v;
  return h("span", null, has(key) ? t(key) : v, h("span", { class: "mono subtle small", text: ` ${k}:${v}` }));
}

/** @param {any} a @param {string | null} cve @param {string} L */
function exploitBlock(a, cve, L) {
  const e = a.epss;
  const k = a.kev;
  return h(
    "section",
    { class: "panel stack", "aria-labelledby": "adv-exploit" },
    h("h2", { class: "section__title", id: "adv-exploit", text: t("adv.exploit") }),
    e
      ? h(
          "div",
          { class: "stack stack--sm" },
          h("div", { class: "metric" }, h("span", { class: "metric__value", text: fmtPercent(e.score, L) }), h("span", { class: "metric__label", text: t("adv.epssMeaning") })),
          h("div", { class: "meter", role: "img", "aria-label": t("adv.epssBar", { score: fmtPercent(e.score, L), pct: fmtPercent(e.percentile, L, 0) }), vars: { "--p": String(e.score), "--m": String(e.percentile) } }, h("span", { class: "meter__fill" }), h("span", { class: "meter__mark" })),
          h("p", { class: "small muted", text: t("adv.epssPercentile", { pct: fmtPercent(e.percentile, L, 0), date: fmtDate(e.date, L) }) }),
          cve ? h("p", { class: "small" }, extLink(epssUrl(cve), t("adv.epssSource"))) : null,
        )
      : h("p", { class: "muted", text: t("adv.epssNone") }),
    k
      ? h(
          "div",
          { class: "banner", role: "note" },
          icon("i-alert"),
          h(
            "div",
            { class: "stack stack--sm" },
            h("p", { class: "banner__text" }, h("strong", { text: t("adv.kevTitle") }), " ", t("adv.kevAdded", { date: fmtDate(k.dateAdded, L) }), k.dueDate ? " " + t("adv.kevDue", { date: fmtDate(k.dueDate, L) }) : ""),
            k.ransomware ? h("p", { class: "banner__text small", text: t("adv.kevRansomware") }) : null,
            k.requiredAction ? quote(k.requiredAction, { source: "CISA KEV", max: 300 }) : null,
            h("p", { class: "small" }, extLink(kevUrl(k.cveId), t("adv.kevSource"))),
          ),
        )
      : h("p", { class: "small muted", text: t("adv.kevNone") }),
  );
}

/** @param {any} a @param {string} L */
function timelineBlock(a, L) {
  /** @type {Array<[number, string]>} */
  const ev = [];
  if (a.published) ev.push([a.published, t("adv.tl.published")]);
  if (a.modified && a.modified !== a.published) ev.push([a.modified, t("adv.tl.modified")]);
  if (a.kev) ev.push([Date.parse(a.kev.dateAdded), t("adv.tl.kev")]);
  if (a.epss) ev.push([Date.parse(a.epss.date), t("adv.tl.epss", { score: fmtPercent(a.epss.score, L) })]);
  if (a.withdrawn) ev.push([a.withdrawn, t("adv.tl.withdrawn")]);
  ev.sort((x, y) => x[0] - y[0]);
  return h(
    "section",
    { class: "panel stack", "aria-labelledby": "adv-tl" },
    h("h2", { class: "section__title", id: "adv-tl", text: t("adv.timeline") }),
    h("ol", { class: "timeline" }, ev.map(([ts, label]) => h("li", null, h("time", { datetime: new Date(ts).toISOString(), text: fmtDate(ts, L) }), h("span", { text: label })))),
  );
}

/** @param {any} a */
function refsBlock(a) {
  /** @type {Map<string, string[]>} */
  const groups = new Map();
  for (const r of a.references) {
    const list = groups.get(r.type) ?? [];
    if (!list.includes(r.url)) list.push(r.url);
    groups.set(r.type, list);
  }
  const types = [...groups.keys()].sort((x, y) => (REF_ORDER.indexOf(x) + 100) % 100 - (REF_ORDER.indexOf(y) + 100) % 100);
  return h(
    "section",
    { class: "panel stack", "aria-labelledby": "adv-refs" },
    h("h2", { class: "section__title", id: "adv-refs", text: t("adv.references") }),
    types.length
      ? types.map((ty) => h("div", { class: "stack stack--sm" }, h("h3", { class: "hx-label", text: has("ref." + ty) ? t("ref." + ty) : ty }), h("ul", { class: "stack stack--sm" }, (groups.get(ty) ?? []).map((u) => h("li", null, extLink(u))))))
      : h("p", { class: "muted", text: t("adv.noRefs") }),
  );
}
