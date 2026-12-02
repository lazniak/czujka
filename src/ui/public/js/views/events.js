// Outbound traffic and log (specialist): the principle, the allowed hosts and every recorded event.

import { h, mount, shape } from "../lib/dom.js";
import { t, has, lang } from "../lib/i18n.js";
import { api, isAbort } from "../lib/api.js";
import * as store from "../lib/store.js";
import { btn, busy, pageHead, sectionHead, select, table, errorBox, skeleton, chip } from "../lib/ui.js";
import { buildHash, readParams } from "../lib/filters.js";
import { fmtDateTime } from "../lib/format.js";
import { eventText as sentence, outboundParts } from "../lib/logtext.js";

const KINDS = ["", "outbound", "mcp", "scan", "feed", "security", "notify", "selfcheck", "admin"];
const LEVEL_TONE = { info: "ok", warn: "warn", error: "alert" };

/** @param {import("../app.js").ViewCtx} ctx */
export async function render(ctx) {
  ctx.setTitle(t("nav.events"));
  const L = lang();
  let st = readParams(ctx.query, { kind: "text" });
  if (!KINDS.includes(st.kind)) st.kind = "";
  /** @type {any[]} */
  let rows = [];
  const out = h("div");
  const hostsBox = h("ul", { class: "hostlist" });
  const kind = select(KINDS.map((k) => /** @type {[string,string]} */ ([k, k ? t("event.kind." + k) : t("events.allKinds")])), st.kind, (v) => ctx.navigate(buildHash("/events", { kind: v })));
  kind.setAttribute("aria-label", t("events.kind"));
  const more = btn(t("events.more"), { variant: "secondary", size: "sm" });
  more.addEventListener("click", () => busy(more, () => load(true)));
  const reload = btn(t("events.refresh"), { variant: "ghost", size: "sm", icon: "i-refresh", onClick: () => load(false) });

  /** @type {AbortController | null} */
  let pending = null;
  async function load(append = false) {
    pending?.abort();
    const ctrl = new AbortController();
    pending = ctrl;
    const onLeave = () => ctrl.abort();
    ctx.signal.addEventListener("abort", onLeave, { once: true });
    if (!append) {
      rows = [];
      mount(out, skeleton("table"));
    }
    try {
      const before = append && rows.length ? rows[rows.length - 1].id : undefined;
      const r = await api.get("/events", { kind: st.kind, limit: 100, beforeId: before }, ctrl.signal);
      rows = [...rows, ...r.items];
      more.hidden = r.items.length < 100;
      mount(
        out,
        table({
          caption: t("events.title"),
          columns: [
            { label: t("events.time"), cls: "nowrap", render: (e) => h("time", { datetime: new Date(e.ts).toISOString(), text: fmtDateTime(e.ts, L) }) },
            { label: t("events.level"), render: (e) => { const tone = /** @type {any} */ (LEVEL_TONE)[e.level] ?? "unknown"; return h("span", { class: "row" }, shape(tone, "tone-" + tone), h("span", { text: t("event.level." + e.level) })); } },
            { label: t("events.kind"), render: (e) => chip(t("event.kind." + e.kind)) },
            { label: t("events.actor"), cls: "mono", render: (e) => e.actor },
            { label: t("events.what"), cls: "col-sum", render: (e) => eventCell(e, L) },
          ],
          rows,
          empty: t("events.empty"),
        }),
        more,
      );
    } catch (e) {
      if (!isAbort(e)) mount(out, errorBox(e, () => load(false)));
    } finally {
      ctx.signal.removeEventListener("abort", onLeave);
    }
  }

  async function loadHosts() {
    try {
      const r = await api.get("/sources", undefined, ctx.signal);
      const hosts = [...new Set(r.items.flatMap((/** @type {any} */ s) => s.hosts))].sort();
      mount(hostsBox, hosts.map((x) => h("li", { text: x })));
    } catch {
      mount(hostsBox);
    }
  }

  mount(
    ctx.el,
    h(
      "div",
      { class: "stack stack--lg" },
      pageHead({ kicker: t("nav.group.trust"), title: t("nav.events"), lead: t("events.lead") }),
      h("section", { class: "panel stack", "aria-labelledby": "ev-principle" }, h("h2", { class: "hx-label", id: "ev-principle", text: t("events.principleTitle") }), h("p", { class: "principle", text: t("events.principle") }), h("h3", { class: "hx-label", text: t("events.hosts") }), hostsBox, h("p", { class: "small subtle", text: t("events.hostsHelp") })),
      h("section", { class: "section", "aria-labelledby": "ev-t" }, sectionHead(t("events.title"), [kind, reload], "ev-t"), out),
    ),
  );
  loadHosts();
  load();
  return {
    /** @param {URLSearchParams} p */
    onQuery(p) {
      st = readParams(p, { kind: "text" });
      if (!KINDS.includes(st.kind)) st.kind = "";
      kind.value = st.kind;
      load();
      return true;
    },
  };
}

/** Project names for sentences, from the overview the shell keeps. @param {string} id */
function projectName(id) {
  const p = (store.get().overview?.projects ?? []).find((/** @type {any} */ x) => x.id === id);
  return p ? (p.kind === "system" ? t("project.systemName") : p.name) : null;
}

/**
 * Event sentence from its code and data (see lib/logtext.js).
 * @param {any} e
 * @param {string} L
 */
export function eventText(e, L) {
  return sentence(e, { t, has, lang: L, projectName });
}

/**
 * Cell of the log table. Outbound requests show method, host, path, status, size and time.
 * @param {any} e
 * @param {string} L
 */
function eventCell(e, L) {
  if (e.kind !== "outbound") return h("span", { text: eventText(e, L) });
  const o = outboundParts(e, { t, has, lang: L });
  return h(
    "span",
    { class: "out-req" },
    h("span", { class: "mono out-req__url" }, h("strong", { text: o.method }), " ", o.host, h("span", { class: "subtle", text: o.path })),
    h(
      "span",
      { class: "out-req__facts small" },
      chip(t("events.out.status", { status: o.status }), { kind: /^2|^3/.test(o.status) ? "ok" : "warn" }),
      o.size ? h("span", { text: t("events.out.size", { size: o.size }) }) : null,
      o.time ? h("span", { text: t("events.out.time", { time: o.time }) }) : null,
      o.source ? h("span", { class: "subtle", text: t("events.out.source", { source: o.source }) }) : null,
    ),
    o.error ? h("span", { class: "small hx-error-text", text: o.error }) : null,
  );
}
