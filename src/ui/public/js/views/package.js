// Package card (specialist): advisories on a version axis, registry link, who uses it here.

import { h, s, mount } from "../lib/dom.js";
import { t, lang } from "../lib/i18n.js";
import { api, enc } from "../lib/api.js";
import { pageHead, sectionHead, sevLabel, kevChip, malChip, chip, extLink, link, table, emptyState, errorBox, skeleton } from "../lib/ui.js";
import { fmtDate, fmtNumber } from "../lib/format.js";
import { compareLoose } from "../lib/data.js";
import { registryUrl } from "../lib/links.js";
import { lookalikeLine } from "./packages.js";

/** @param {import("../app.js").ViewCtx} ctx */
export async function render(ctx) {
  const [eco = "", name = ""] = ctx.params;
  ctx.setTitle(name);
  mount(ctx.el, skeleton("page"));
  try {
    const d = await api.get("/packages/" + enc(eco) + "/" + enc(name), undefined, ctx.signal);
    mount(ctx.el, view(d, ctx));
  } catch (e) {
    if (e instanceof DOMException && e.name === "AbortError") return;
    mount(ctx.el, errorBox(e, () => render(ctx)));
  }
}

/** @param {any} d @param {import("../app.js").ViewCtx} ctx */
function view(d, ctx) {
  const L = lang();
  const reg = d.registryUrl ?? registryUrl(d.ecosystem, d.name);
  const head = pageHead({
    kicker: d.ecosystem,
    title: d.name,
    lead: t("pkgcard.lead", { n: d.advisories.length }),
    actions: [reg ? extLink(reg, t("pkgcard.registry")) : null, link("#/packages?eco=" + enc(d.ecosystem) + "&name=" + enc(d.name), t("pkgcard.check"), "hx-btn hx-btn--secondary hx-btn--sm")].filter(Boolean),
  });

  const look = lookalikeLine(d.ecosystem, d.lookalike);

  const used = h(
    "section",
    { class: "section", "aria-labelledby": "pc-used" },
    sectionHead(t("pkgcard.used"), [], "pc-used"),
    d.usedBy.length
      ? h("ul", { class: "row row--wrap" }, d.usedBy.map((/** @type {any} */ u) => h("li", { class: "chip" }, h("a", { class: "plain", href: "#/projects/" + enc(u.projectId), text: u.projectName }), h("span", { class: "mono", text: u.version ?? t("comp.noVersion") }))))
      : h("p", { class: "muted", text: t("pkgcard.usedNone") }),
  );

  if (!d.advisories.length) return h("div", { class: "stack stack--lg" }, head, look, used, emptyState({ title: t("pkgcard.clean"), text: t("pkgcard.cleanText") }));

  return h(
    "div",
    { class: "stack stack--lg" },
    head,
    look,
    used,
    h("section", { class: "section", "aria-labelledby": "pc-axis" }, sectionHead(t("pkgcard.axis"), [], "pc-axis"), h("p", { class: "small muted", text: t("pkgcard.axisHelp") }), versionAxis(d)),
    h(
      "section",
      { class: "section", "aria-labelledby": "pc-list" },
      sectionHead(t("pkgcard.history"), [], "pc-list"),
      table({
        caption: t("pkgcard.history"),
        columns: [
          { label: t("col.id"), cls: "col-id", render: (a) => h("a", { href: "#/advisory/" + enc(a.id), text: a.id }) },
          { label: t("col.summary"), cls: "col-sum", render: (a) => h("span", { class: "clamp2", text: a.summary ?? t("adv.noSummary") }) },
          { label: t("col.severity"), render: (a) => h("span", { class: "row row--wrap" }, sevLabel(a.severity), a.kev ? kevChip() : null, a.malicious ? malChip() : null) },
          { label: t("adv.ranges"), cls: "mono", render: (a) => a.ranges.map((/** @type {string} */ r, /** @type {number} */ i) => [i ? h("br") : null, r === "*" ? t("adv.allVersions") : r]) },
          { label: t("adv.fixed"), cls: "mono", render: (a) => (a.fixed.length ? a.fixed.join(", ") : h("span", { class: "subtle", text: t("adv.noFix") })) },
          { label: t("col.published"), cls: "nowrap", render: (a) => fmtDate(a.published, L) },
          { label: t("col.local"), cls: "col-num", render: (a) => (a.localHits ? chip(fmtNumber(a.localHits, L), { kind: "warn" }) : "") },
        ],
        rows: d.advisories,
        onActivate: (a) => ctx.navigate("#/advisory/" + enc(a.id)),
      }),
    ),
  );
}

/**
 * Parses "≥ 2.0.0, < 2.15.0", "< 4.17.21", "≤ 1.2", "= 3.3.6", "≥ 1.0" into bounds.
 * @param {string} r
 * @returns {{ lo: string | null, hi: string | null, hiIncl: boolean, eq: string | null }}
 */
export function parseRangeText(r) {
  const eq = /^=\s*(\S+)$/.exec(r);
  if (eq) return { lo: null, hi: null, hiIncl: false, eq: /** @type {string} */ (eq[1]) };
  const lo = /(?:≥|>=)\s*([^,\s]+)/.exec(r);
  const hi = /(?:<|≤|<=)\s*([^,\s]+)/.exec(r.replace(/≥|>=/g, ""));
  return { lo: lo ? /** @type {string} */ (lo[1]) : null, hi: hi ? /** @type {string} */ (hi[1]) : null, hiIncl: /≤|<=/.test(r), eq: null };
}

/**
 * Ordinal version axis: every version that appears (bounds, fixes, installed) is a tick, in loose order.
 * Bars show affected stretches; gold lines show versions installed here. The table above carries the same data.
 * @param {any} d
 */
function versionAxis(d) {
  const rows = d.advisories.map((/** @type {any} */ a) => ({ id: a.id, malicious: a.malicious, parts: (a.ranges.length ? a.ranges : ["*"]).map(parseRangeText) }));
  const set = new Set();
  for (const r of rows) for (const p of r.parts) for (const v of [p.lo, p.hi, p.eq]) if (v && v !== "0") set.add(v);
  for (const u of d.usedBy) if (u.version) set.add(u.version);
  const ticks = /** @type {string[]} */ ([...set]).sort(compareLoose);
  const labelW = 170, W = 760, rowH = 22, top = 8, axisH = 44;
  const plotW = W - labelW - 16;
  const n = Math.max(1, ticks.length + 1);
  const x = (/** @type {string | null} */ v, /** @type {"lo"|"hi"} */ side) => {
    if (v === null || v === "0") return side === "lo" ? labelW : labelW + plotW;
    const i = ticks.indexOf(v);
    return labelW + ((i + 1) * plotW) / n;
  };
  const H = top + rows.length * rowH + axisH;
  const svg = s("svg", { class: "vaxis", viewBox: `0 0 ${W} ${H}`, role: "img", "aria-label": t("pkgcard.axisAria", { n: rows.length, v: ticks.length }) });
  rows.forEach((/** @type {any} */ r, /** @type {number} */ i) => {
    const y = top + i * rowH;
    svg.appendChild(s("text", { x: labelW - 8, y: y + rowH / 2 + 4, "text-anchor": "end" }, r.id.length > 24 ? r.id.slice(0, 23) + "…" : r.id));
    for (const p of r.parts) {
      const x1 = p.eq ? x(p.eq, "lo") - 3 : x(p.lo, "lo");
      const x2 = p.eq ? x(p.eq, "lo") + 3 : x(p.hi, "hi") + (p.hiIncl ? 3 : 0);
      svg.appendChild(s("rect", { class: ["vaxis__bar", r.malicious && "vaxis__bar--hl"], x: x1, y: y + 5, width: Math.max(4, x2 - x1), height: rowH - 10 }));
    }
  });
  const baseY = top + rows.length * rowH + 4;
  svg.appendChild(s("line", { x1: labelW, x2: labelW + plotW, y1: baseY, y2: baseY }));
  ticks.forEach((v, i) => {
    const xx = labelW + ((i + 1) * plotW) / n;
    svg.appendChild(s("line", { x1: xx, x2: xx, y1: baseY, y2: baseY + 5 }));
    if (ticks.length <= 14 || i % Math.ceil(ticks.length / 14) === 0) svg.appendChild(s("text", { x: xx, y: baseY + 18, "text-anchor": "middle" }, v.length > 10 ? v.slice(0, 9) + "…" : v));
  });
  for (const u of d.usedBy) {
    if (!u.version) continue;
    const xx = x(u.version, "lo");
    svg.appendChild(s("line", { class: "vaxis__used", x1: xx, x2: xx, y1: top, y2: baseY }));
    svg.appendChild(s("text", { class: "vaxis__usedLabel", x: xx, y: baseY + 34, "text-anchor": "middle" }, u.projectName.length > 14 ? u.projectName.slice(0, 13) + "…" : u.projectName));
  }
  return h("div", { class: "hx-table-wrap", tabindex: "0", role: "region", "aria-label": t("pkgcard.axis") }, h("div", { class: "vaxis-wrap" }, svg));
}
