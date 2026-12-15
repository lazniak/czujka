// Pieces shared by views: finding card, add-project dialog, accept-risk dialog, labels.

import { h, icon, mount, nextId } from "../lib/dom.js";
import { t, lang } from "../lib/i18n.js";
import { api, enc } from "../lib/api.js";
import { btn, busy, prioBadge, kevChip, malChip, epssChip, reviewChip, extLink, link, copyBox, quote, dialog, field, radioCards, toast, errorText, skeleton, errorBox, sevLabel, chip } from "../lib/ui.js";
import { findingWhat, findingTodo, dueText, reasonText, shortName, parseEolRef, productLabel, groupWhat, groupTodo } from "../lib/sentences.js";
import { checkKey } from "../lib/groups.js";
import { describeDue, fmtDate, fmtDateShort, isoDay, DAY } from "../lib/format.js";
import { advisoryUrl, kevUrl, registryUrl, eolUrl, nvdUrl, cweUrl } from "../lib/links.js";
import { untilProblem, MAX_IGNORE_DAYS } from "../lib/data.js";

/** @param {{ name: string, kind: string }} p */
export function projectTitle(p) {
  return p.kind === "system" ? t("project.systemName") : p.name;
}

/** @param {string} status */
export function statusLabel(status) {
  return t("status." + status);
}

/**
 * Direct links for a finding, built from its identifiers (no extra request).
 * @param {any} f
 * @param {{ registry?: boolean }} [o]
 */
export function quickLinks(f, o = {}) {
  const out = [];
  if (f.kind === "vulnerability" || f.kind === "malicious") {
    out.push(extLink(advisoryUrl(f.refId), f.refId));
    for (const a of f.aliases ?? []) {
      const alias = typeof a === "string" ? a : a.alias;
      if (alias && alias.startsWith("CVE-")) out.push(extLink(advisoryUrl(alias), alias));
    }
    const cve = [f.refId, ...(f.aliases ?? []).map((/** @type {any} */ a) => (typeof a === "string" ? a : a.alias))].find((x) => String(x).startsWith("CVE-"));
    if (f.kev && cve) out.push(extLink(kevUrl(cve), t("link.kev")));
    if (o.registry !== false && f.component && f.fixedVersion) {
      const reg = registryUrl(f.component.ecosystem, f.component.name);
      if (reg) out.push(extLink(reg, t("link.registry")));
    }
  } else if (f.kind === "eol") {
    const e = parseEolRef(f.refId);
    if (e) out.push(extLink(eolUrl(e.product), t("link.eol", { product: productLabel(e.product) })));
  }
  return out;
}

/**
 * Finding as a card: what, where, what to do, deadline, badges, links, actions.
 * @param {any} f Finding
 * @param {{ now: number, projectName?: string | null, projectId?: string, onChanged?: () => void, target?: boolean, actions?: boolean }} o
 */
/** Closed because the source withdrew or dropped every advisory of the finding ("withdrawn by source"). @param {any} f */
export const isWithdrawn = (f) => f?.status === "fixed" && f?.fixReason === "advisory.withdrawn";

/** Chip "withdrawn by source <date>". @param {any} f @param {string} L */
export const withdrawnChip = (f, L) => chip(f.withdrawnAt ? t("finding.withdrawn", { date: fmtDateShort(f.withdrawnAt, L) }) : t("finding.withdrawnNoDate"), { kind: "ok", title: t("finding.withdrawnText") });

export function findingCard(f, o) {
  const L = lang();
  const withdrawn = isWithdrawn(f);
  const due = describeDue(f.dueAt, o.now);
  const todo = findingTodo(f, t);
  const what = findingWhat(f, t, L);
  const c = f.component;
  const where = [];
  if (o.projectName) where.push(link("#/projects/" + encodeURIComponent(f.projectId), o.projectName, "plain"));
  if (c?.sourceFile) where.push(h("span", { class: "mono", text: c.sourceFile }));
  if (c && f.kind !== "eol" && f.kind !== "config") where.push(h("span", { text: c.direct ? t("finding.direct") : t("finding.transitive") }));
  if (c?.dev) where.push(h("span", { text: t("finding.dev") }));

  const more = h("div", { class: "fcard__more", hidden: true });
  const moreBtn = btn(t("finding.details"), { variant: "ghost", size: "sm", icon: "i-chevron", attrs: { "aria-expanded": "false" } });
  let loaded = false;
  moreBtn.addEventListener("click", () => {
    const open = more.hidden;
    more.hidden = !open;
    moreBtn.setAttribute("aria-expanded", String(open));
    if (open && !loaded) {
      loaded = true;
      loadDetails(f, more, o.now);
    }
  });

  const actions = [];
  if (o.actions !== false && f.status !== "fixed") {
    if (f.status === "open") {
      const ack = btn(t("finding.ack"), { variant: "secondary", size: "sm", icon: "hx-i-check" });
      ack.addEventListener("click", () => busy(ack, () => setStatus(f, "acknowledged", {}, o.onChanged), t("state.saving")));
      actions.push(ack);
      actions.push(btn(t("finding.accept"), { variant: "ghost", size: "sm", onClick: () => acceptRiskDialog(f, o.onChanged) }));
    } else {
      const undo = btn(t("finding.undo"), { variant: "ghost", size: "sm", icon: "i-refresh" });
      undo.addEventListener("click", () => busy(undo, () => setStatus(f, "open", {}, o.onChanged), t("state.saving")));
      actions.push(undo);
    }
    actions.push(...orderButtons([f], { what, onChanged: o.onChanged }));
  }
  actions.push(moreBtn);

  const badges = [prioBadge(f.priority)];
  if (f.kind === "malicious") badges.push(malChip());
  if (f.kev) badges.push(kevChip());
  if (typeof f.epss === "number" && f.epss >= 0.1) badges.push(epssChip(f.epss));
  if (f.confidence === "needs_review") badges.push(reviewChip());
  if (f.status === "acknowledged") badges.push(chip(statusLabel("acknowledged"), { kind: "gold" }));
  if (f.status === "ignored") badges.push(chip(t("finding.ignoredUntil", { date: fmtDateShort(f.statusUntil, L) }), { kind: "gold" }));
  if (withdrawn) badges.push(withdrawnChip(f, L));
  badges.push(...orderChips([f]));

  const card = h(
    "article",
    { class: ["fcard", "fcard--" + String(f.priority).toLowerCase(), o.target && "is-target"], id: "finding-" + f.id, "aria-labelledby": "fw-" + f.id, tabindex: o.target ? "-1" : null },
    h("div", { class: "fcard__meta" }, badges, withdrawn ? null : h("span", { class: ["fcard__due", due.state === "overdue" && "fcard__due--over"] }, icon(due.state === "overdue" ? "i-alert" : "hx-i-zegar", "ic ic--sm"), " ", dueText(f.dueAt, o.now, t, L))),
    h("h3", { class: "fcard__what", id: "fw-" + f.id, text: what }),
    where.length ? h("p", { class: "fcard__where" }, where.map((w, i) => [i ? " · " : null, w])) : null,
    withdrawn
      ? h("div", { class: "fcard__todo" }, h("span", { class: "fcard__todo-label", text: t("finding.todo") }), h("p", { class: "hx-small", text: t("finding.withdrawnText") }))
      : h("div", { class: "fcard__todo" }, h("span", { class: "fcard__todo-label", text: t("finding.todo") }), h("p", { class: "hx-small", text: todo.text }), todo.command ? copyBox(todo.command, t("finding.command")) : null),
    f.status === "ignored" && f.statusReason ? h("p", { class: "small muted" }, t("finding.reason"), " ", h("span", { text: f.statusReason })) : null,
    h("div", { class: "fcard__links" }, quickLinks(f)),
    h("div", { class: "fcard__actions" }, actions),
    more,
  );
  if (o.target) queueMicrotask(() => { card.scrollIntoView({ block: "center" }); card.focus({ preventScroll: true }); });
  return card;
}

// ---------------------------------------------------------------- group cards

/** Renderers of "what to do" boxes waiting for POST /check, by element. */
const todoSlots = new WeakMap();

/**
 * Fills the "what to do" boxes of component groups inside root with safe versions from POST /check.
 * @param {ParentNode} root
 * @param {Map<string, string | null> | "error"} safe
 */
export function applySafeVersions(root, safe) {
  root.querySelectorAll("[data-check-key]").forEach((el) => {
    const render = todoSlots.get(el);
    if (!render) return;
    const key = /** @type {HTMLElement} */ (el).dataset.checkKey ?? "";
    if (safe === "error") render("error");
    else if (safe.has(key)) render(safe.get(key) ?? null);
  });
}

/**
 * Runs fn on every finding with at most 4 requests at a time.
 * @param {any[]} list
 * @param {(f: any) => Promise<void>} fn
 */
async function eachLimited(list, fn) {
  let i = 0;
  const worker = async () => {
    while (i < list.length) await fn(list[i++]);
  };
  await Promise.all(Array.from({ length: Math.min(4, list.length) }, worker));
}

/**
 * "Seen" or "undo" for every entry of a group at once.
 * @param {any[]} findings
 * @param {"acknowledged" | "open"} to
 * @param {(() => void) | undefined} onChanged
 */
async function setGroupStatus(findings, to, onChanged) {
  const from = to === "acknowledged" ? "open" : "acknowledged";
  const list = findings.filter((f) => f.status === from);
  let done = 0;
  let failed = /** @type {unknown} */ (null);
  await eachLimited(list, async (f) => {
    try {
      await api.patch("/findings/" + f.id, { status: to });
      done++;
    } catch (e) {
      failed = failed ?? e;
    }
  });
  if (failed) toast(errorText(failed), { kind: "error" });
  if (done) toast(t(to === "acknowledged" ? "grp.toast.acked" : "grp.toast.reopened", { n: done }), { kind: "ok" });
  onChanged?.();
}

/**
 * Badges shared by group cards.
 * @param {import("../lib/groups.js").Group} g
 */
function groupBadges(g) {
  const L = lang();
  const out = [prioBadge(g.priority)];
  out.push(...orderChips(g.findings));
  if (g.malicious) out.push(malChip());
  if (g.kev) out.push(g.kevCount > 1 ? chip(t("grp.kevCount", { n: g.kevCount }), { kind: "kev", icon: "i-alert", title: t("badge.kev.title") }) : kevChip());
  if (typeof g.epss === "number" && g.epss >= 0.1) out.push(epssChip(g.epss));
  if (g.needsReview) out.push(reviewChip());
  if (g.status === "acknowledged") out.push(chip(statusLabel("acknowledged"), { kind: "gold" }));
  if (g.status === "ignored") {
    const until = g.findings.map((f) => f.statusUntil).filter(Boolean).sort()[0];
    out.push(chip(until ? t("finding.ignoredUntil", { date: fmtDateShort(until, L) }) : statusLabel("ignored"), { kind: "gold" }));
  }
  return out;
}

/**
 * One entry of a group: identifier, one-line description as a quote, severity, fixed version, links, actions.
 * @param {any} f
 * @param {{ onChanged?: () => void, target?: boolean, fileRule?: boolean }} o
 */
function groupEntry(f, o) {
  const L = lang();
  const actions = [];
  if (f.status === "open") {
    const ack = btn(t("finding.ack"), { variant: "ghost", size: "sm", icon: "hx-i-check" });
    ack.addEventListener("click", () => busy(ack, () => setStatus(f, "acknowledged", {}, o.onChanged), t("state.saving")));
    actions.push(ack, btn(t("finding.accept"), { variant: "ghost", size: "sm", onClick: () => acceptRiskDialog(f, o.onChanged) }));
  } else if (f.status === "acknowledged" || f.status === "ignored") {
    const undo = btn(t("finding.undo"), { variant: "ghost", size: "sm", icon: "i-refresh" });
    undo.addEventListener("click", () => busy(undo, () => setStatus(f, "open", {}, o.onChanged), t("state.saving")));
    actions.push(undo);
  }
  const head = [];
  if (o.fileRule) {
    const key = "rule." + f.refId + ".title";
    const title = t(key);
    head.push(sevLabel(f.severity), h("strong", { class: "gentry__title", text: title === key ? f.refId : title }), f.evidence?.line ? h("span", { class: "small subtle", text: t("grp.line", { line: f.evidence.line }) }) : null);
  } else {
    head.push(sevLabel(f.severity), h("span", { class: "mono gentry__id", text: f.refId }));
    if (f.kind === "malicious") head.push(malChip());
    if (f.kev) head.push(kevChip());
    if (typeof f.epss === "number" && f.epss >= 0.1) head.push(epssChip(f.epss));
  }
  if (f.status === "acknowledged") head.push(chip(statusLabel("acknowledged"), { kind: "gold" }));
  if (f.status === "ignored") head.push(chip(t("finding.ignoredUntil", { date: fmtDateShort(f.statusUntil, L) }), { kind: "gold" }));
  if (isWithdrawn(f)) head.push(withdrawnChip(f, L));
  let body = null;
  if (o.fileRule) {
    const fixKey = "rule." + f.refId + ".fix";
    const fix = t(fixKey);
    body = fix === fixKey ? null : h("p", { class: "small", text: fix });
  } else {
    body = [
      f.summary ? quote(f.summary, { source: f.refId, max: 220 }) : null,
      h("p", { class: "small muted", text: f.fixedVersion ? t("grp.fixedIn", { version: f.fixedVersion }) : f.kind === "malicious" ? t("grp.noFixMalicious") : t("grp.noFixedVersion") }),
    ];
  }
  return h(
    "li",
    { class: ["gentry", o.target && "is-target"], id: "finding-" + f.id, tabindex: o.target ? "-1" : null },
    h("div", { class: "gentry__head" }, head),
    body,
    f.status === "ignored" && f.statusReason ? h("p", { class: "small muted" }, t("finding.reason"), " ", h("span", { text: f.statusReason })) : null,
    o.fileRule ? null : h("div", { class: "fcard__links" }, quickLinks(f, { registry: false })),
    actions.length ? h("div", { class: "fcard__actions" }, actions) : null,
  );
}

/**
 * Card of a group: a component with all its vulnerabilities, or a configuration file with all its rules.
 * Single findings use findingCard().
 * @param {import("../lib/groups.js").Group} g
 * @param {{ now: number, projectName?: string | null, onChanged?: () => void, targetId?: number | null, actions?: boolean }} o
 */
export function groupCard(g, o) {
  if (g.type === "single") return findingCard(/** @type {any} */ (g.findings[0]), { now: o.now, projectName: o.projectName, onChanged: o.onChanged, target: o.targetId === g.findings[0]?.id, actions: o.actions });
  const L = lang();
  const file = g.type === "file";
  const due = describeDue(g.dueAt, o.now);
  const titleId = "g-" + g.key.replace(/[^a-zA-Z0-9_-]/g, "_");
  const c = g.component;
  const hasTarget = g.findings.some((f) => f.id === o.targetId);

  const where = [];
  if (o.projectName) where.push(link("#/projects/" + encodeURIComponent(g.projectId), o.projectName, "plain"));
  if (!file) for (const sf of g.sourceFiles.slice(0, 3)) where.push(h("span", { class: "mono", text: sf }));
  if (!file && c) where.push(h("span", { text: g.direct ? t("finding.direct") : t("finding.transitive") }));
  if (!file && g.dev) where.push(h("span", { text: t("finding.dev") }));

  /** @type {string | null} */
  let safeVersion = null;
  /** @type {HTMLElement | null} */
  let todoBox = null;
  if (!file) {
    todoBox = h("div", { class: "fcard__todo", "aria-live": "polite" });
    const box = todoBox;
    const render = (/** @type {string | null | undefined} */ safe) => {
      if (typeof safe === "string" && safe) safeVersion = safe;
      const todo = groupTodo(g, safe, t);
      mount(box, h("span", { class: "fcard__todo-label", text: t("finding.todo") }), h("p", { class: ["hx-small", todo.pending && "subtle"], text: todo.text }), todo.command ? copyBox(todo.command, t("finding.command")) : null);
    };
    render(g.malicious || !c?.version ? null : undefined);
    if (!g.malicious && c?.version) {
      box.dataset.checkKey = checkKey(c.ecosystem, c.name, c.version);
      todoSlots.set(box, render);
    }
  }

  const list = h("ul", { class: "gentries", hidden: !file && !hasTarget }, g.findings.map((f) => groupEntry(f, { onChanged: o.onChanged, target: f.id === o.targetId, fileRule: file })));
  const actions = [];
  if (o.actions !== false) {
    if (g.findings.some((f) => f.status === "open")) {
      const ack = btn(t("grp.ackAll"), { variant: "secondary", size: "sm", icon: "hx-i-check", attrs: { title: t("grp.ackAllHelp") } });
      ack.addEventListener("click", () => busy(ack, () => setGroupStatus(g.findings, "acknowledged", o.onChanged), t("state.saving")));
      actions.push(ack);
    } else if (g.findings.some((f) => f.status === "acknowledged")) {
      const undo = btn(t("grp.undoAll"), { variant: "ghost", size: "sm", icon: "i-refresh" });
      undo.addEventListener("click", () => busy(undo, () => setGroupStatus(g.findings, "open", o.onChanged), t("state.saving")));
      actions.push(undo);
    }
    actions.push(...orderButtons(g.findings, { what: groupWhat(g, t), target: () => safeVersion, onChanged: o.onChanged, label: t("order.buttonAll") }));
  }
  if (!file) {
    const toggle = btn(t("grp.entries", { n: g.count }), { variant: "ghost", size: "sm", icon: "i-chevron", attrs: { "aria-expanded": String(!list.hidden), "aria-controls": titleId + "-list" } });
    toggle.addEventListener("click", () => {
      list.hidden = !list.hidden;
      toggle.setAttribute("aria-expanded", String(!list.hidden));
    });
    actions.push(toggle);
  }
  list.id = titleId + "-list";
  const reg = !file && c && !g.malicious ? registryUrl(c.ecosystem, c.name) : null;

  const card = h(
    "article",
    { class: ["fcard", "gcard", "fcard--" + String(g.priority).toLowerCase()], "aria-labelledby": titleId, dataset: { group: g.key } },
    h("div", { class: "fcard__meta" }, groupBadges(g), h("span", { class: ["fcard__due", due.state === "overdue" && "fcard__due--over"] }, icon(due.state === "overdue" ? "i-alert" : "hx-i-zegar", "ic ic--sm"), " ", dueText(g.dueAt, o.now, t, L))),
    h("h3", { class: "fcard__what", id: titleId, text: groupWhat(g, t) }),
    where.length ? h("p", { class: "fcard__where" }, where.map((w, i) => [i ? " · " : null, w])) : null,
    todoBox,
    reg ? h("div", { class: "fcard__links" }, extLink(reg, t("link.registry"))) : null,
    actions.length ? h("div", { class: "fcard__actions" }, actions) : null,
    list,
  );
  if (hasTarget) queueMicrotask(() => {
    const el = /** @type {HTMLElement | null} */ (card.querySelector(".gentry.is-target"));
    el?.scrollIntoView({ block: "center" });
    el?.focus({ preventScroll: true });
  });
  return card;
}

/**
 * @param {any} f
 * @param {HTMLElement} el
 * @param {number} now
 */
async function loadDetails(f, el, now) {
  mount(el, skeleton("list"));
  try {
    const d = await api.get("/findings/" + f.id);
    const L = lang();
    const parts = [];
    const reasons = (d.reasons ?? []).map((/** @type {string} */ r) => reasonText(r, t));
    parts.push(h("p", { class: "small" }, h("span", { class: "subtle", text: t("finding.why") + " " }), reasons.join(", ")));
    if (d.advisory) {
      const a = d.advisory;
      if (a.summary) parts.push(quote(a.summary, { source: a.id, max: 300 }));
      const refs = (a.links ?? []).map((/** @type {any} */ l) => extLink(l.url, l.type === "FIX" ? t("link.fix") : l.label));
      parts.push(h("div", { class: "fcard__links" }, refs, link("#/advisory/" + enc(a.id), t("finding.openCard"))));
      parts.push(h("p", { class: "small muted" }, t("finding.severity"), " ", sevLabel(a.severity), a.cvssScore ? " CVSS " + a.cvssScore : ""));
    }
    if (d.rule) {
      parts.push(h("div", { class: "fcard__links" }, (d.rule.references ?? []).map((/** @type {string} */ u) => extLink(u)), d.rule.cwe && cweUrl(d.rule.cwe) ? extLink(/** @type {string} */ (cweUrl(d.rule.cwe)), d.rule.cwe) : null));
    }
    if (d.eol) parts.push(h("p", { class: "small" }, t("finding.eolInfo", { cycle: d.eol.label ?? d.eol.cycle, date: fmtDate(d.eol.eolFrom, L), latest: d.eol.latest ?? "" })));
    const ev = d.evidence ?? {};
    const evPairs = Object.entries(ev).filter(([, v]) => v !== null && v !== undefined && typeof v !== "object");
    if (evPairs.length) parts.push(h("p", { class: "small subtle" }, t("finding.evidence") + " ", h("span", { class: "mono", text: evPairs.map(([k, v]) => `${k}: ${v}`).join("  ") })));
    parts.push(h("p", { class: "small subtle", text: t("finding.firstSeen", { date: fmtDate(d.firstSeen, L) }) }));
    mount(el, h("div", { class: "stack stack--sm" }, parts));
  } catch (e) {
    mount(el, errorBox(e, () => loadDetails(f, el, now)));
  }
}

/**
 * @param {any} f
 * @param {string} status
 * @param {{ reason?: string, until?: string }} extra
 * @param {(() => void) | undefined} onChanged
 */
async function setStatus(f, status, extra, onChanged) {
  try {
    await api.patch("/findings/" + f.id, { status, ...extra });
    toast(t("toast.status." + status), { kind: "ok" });
    onChanged?.();
  } catch (e) {
    toast(errorText(e), { kind: "error" });
  }
}

/**
 * Accept the risk: reason is required, end date at most 180 days ahead.
 * @param {any} f
 * @param {(() => void) | undefined} onChanged
 */
export function acceptRiskDialog(f, onChanged) {
  const now = Date.now();
  const reason = /** @type {HTMLTextAreaElement} */ (h("textarea", { class: "hx-textarea", rows: "4", required: true, maxlength: "500" }));
  const until = /** @type {HTMLInputElement} */ (h("input", { class: "hx-input", type: "date", required: true, min: isoDay(now + DAY), max: isoDay(now + MAX_IGNORE_DAYS * DAY), value: isoDay(now + 30 * DAY) }));
  const errBox = h("div", { role: "alert" });
  const save = btn(t("risk.save"), { icon: "hx-i-check" });
  const d = dialog({
    title: t("risk.title"),
    body: h(
      "div",
      { class: "stack" },
      h("p", { class: "muted", text: t("risk.intro", { what: findingWhat(f, t, lang()) }) }),
      field({ label: t("risk.reason"), control: reason, help: t("risk.reasonHelp") }),
      field({ label: t("risk.until"), control: until, help: t("risk.untilHelp", { n: MAX_IGNORE_DAYS }) }),
      errBox,
    ),
    foot: [btn(t("action.cancel"), { variant: "ghost", onClick: () => d.close() }), save],
    initialFocus: reason,
  });
  save.addEventListener("click", () => {
    const problems = [];
    if (reason.value.trim().length < 3) problems.push(t("risk.errReason"));
    const up = untilProblem(until.value, now);
    if (up) problems.push(t("risk.err." + up.slice(3), { max: MAX_IGNORE_DAYS }));
    reason.toggleAttribute("aria-invalid", reason.value.trim().length < 3);
    until.toggleAttribute("aria-invalid", !!up);
    if (problems.length) return mount(errBox, h("ul", { class: "errors" }, problems.map((p) => h("li", { text: p }))));
    busy(save, async () => {
      try {
        await api.patch("/findings/" + f.id, { status: "ignored", reason: reason.value.trim(), until: until.value });
        toast(t("toast.status.ignored"), { kind: "ok" });
        d.close();
        onChanged?.();
      } catch (e) {
        mount(errBox, h("p", { class: "hx-error-text", text: errorText(e) }));
      }
    }, t("state.saving"));
  });
}

export const EXPOSURE_OPTS = () => [
  { value: "local", title: t("exposure.local"), desc: t("exposure.local.desc") },
  { value: "internal", title: t("exposure.internal"), desc: t("exposure.internal.desc") },
  { value: "internet", title: t("exposure.internet"), desc: t("exposure.internet.desc") },
];
export const CRITICALITY_OPTS = () => [
  { value: "low", title: t("criticality.low"), desc: t("criticality.low.desc") },
  { value: "normal", title: t("criticality.normal"), desc: t("criticality.normal.desc") },
  { value: "high", title: t("criticality.high"), desc: t("criticality.high.desc") },
];

/**
 * Add a project: browse folders (names only, never files), pick exposure and importance in plain words.
 * @param {(projectId: string) => void} onDone
 */
export function addProjectDialog(onDone) {
  let path = "";
  let exposure = "internal";
  let criticality = "normal";
  const pathInput = /** @type {HTMLInputElement} */ (h("input", { class: "hx-input mono", type: "text", spellcheck: "false", autocomplete: "off", placeholder: t("add.pathPlaceholder") }));
  const nameInput = /** @type {HTMLInputElement} */ (h("input", { class: "hx-input", type: "text", maxlength: "120", autocomplete: "off" }));
  const crumbs = h("nav", { class: "crumbs", "aria-label": t("add.where") });
  const dirs = h("ul", { class: "dirs", "aria-label": t("add.folders") });
  const errBox = h("div", { role: "alert" });
  const listId = nextId("dirs");
  dirs.id = listId;

  /** @param {string} p */
  async function browse(p) {
    mount(dirs, h("li", null, skeleton("list")));
    try {
      const r = await api.get("/fs/dirs", { path: p });
      renderCrumbs(r.path ?? "", r.parent);
      mount(
        dirs,
        r.parent !== null && r.parent !== undefined ? h("li", null, h("button", { type: "button", on: { click: () => browse(r.parent) } }, icon("i-up"), h("span", { text: t("add.up") }))) : null,
        (r.dirs ?? []).length
          ? r.dirs.map((/** @type {any} */ d) =>
              h(
                "li",
                null,
                h(
                  "button",
                  {
                    type: "button",
                    "aria-pressed": String(d.path === path),
                    dataset: { path: d.path },
                    on: { click: () => choose(d.path, d.name), dblclick: () => browse(d.path), keydown: (/** @type {KeyboardEvent} */ e) => { if (e.key === "ArrowRight") { e.preventDefault(); browse(d.path); } } },
                  },
                  icon(d.isRepo ? "i-repo" : "i-folder"),
                  h("span", { class: "grow ellipsis", text: d.name }),
                  d.isRepo ? chip(t("add.repo"), { kind: "gold" }) : null,
                ),
                h("button", { type: "button", class: "dirs__open", "aria-label": t("add.openNamed", { name: d.name }), title: t("add.open"), on: { click: () => browse(d.path) } }, icon("i-chevron")),
              ),
            )
          : h("li", { class: "muted small", text: t("add.noFolders") }),
      );
    } catch (e) {
      mount(dirs, h("li", null, errorBox(e)));
    }
  }

  /** @param {string} p @param {any} parent */
  function renderCrumbs(p, parent) {
    const parts = p ? p.split(/[\\/]/).filter(Boolean) : [];
    const sep = p.includes("\\") ? "\\" : "/";
    const items = [h("button", { type: "button", on: { click: () => browse("") }, text: t("add.root") })];
    let acc = p.startsWith("/") ? "/" : "";
    parts.forEach((seg, i) => {
      acc = i === 0 ? (p.startsWith("/") ? "/" + seg : seg + sep) : acc + (acc.endsWith(sep) ? "" : sep) + seg;
      const target = acc;
      items.push(h("span", { class: "subtle", "aria-hidden": "true", text: "/" }), h("button", { type: "button", on: { click: () => browse(target) }, text: seg }));
    });
    mount(crumbs, items);
    void parent;
  }

  /** @param {string} p @param {string} name */
  function choose(p, name) {
    path = p;
    pathInput.value = p;
    if (!nameInput.dataset.touched) nameInput.value = name;
    dirs.querySelectorAll("button[aria-pressed]").forEach((b) => b.setAttribute("aria-pressed", String(/** @type {HTMLElement} */ (b).dataset.path === p)));
  }

  pathInput.addEventListener("input", () => (path = pathInput.value.trim()));
  nameInput.addEventListener("input", () => (nameInput.dataset.touched = "1"));

  const save = btn(t("add.save"), { icon: "hx-i-plus" });
  const d = dialog({
    title: t("add.title"),
    size: "wide",
    body: h(
      "div",
      { class: "stack" },
      h("p", { class: "muted", text: t("add.intro") }),
      h("div", { class: "stack stack--sm" }, h("span", { class: "hx-label", text: t("add.folder") }), crumbs, dirs),
      field({ label: t("add.path"), control: pathInput, help: t("add.pathHelp") }),
      field({ label: t("add.name"), control: nameInput, help: t("add.nameHelp") }),
      radioCards("exposure", EXPOSURE_OPTS(), exposure, (v) => (exposure = v), t("add.exposure")),
      radioCards("criticality", CRITICALITY_OPTS(), criticality, (v) => (criticality = v), t("add.criticality")),
      errBox,
    ),
    foot: [btn(t("action.cancel"), { variant: "ghost", onClick: () => d.close() }), save],
  });
  save.addEventListener("click", () => {
    if (!path) {
      pathInput.setAttribute("aria-invalid", "true");
      return mount(errBox, h("p", { class: "hx-error-text", text: t("add.errPath") }));
    }
    busy(save, async () => {
      try {
        const p = await api.post("/projects", { path, name: nameInput.value.trim() || undefined, kind: "repo", exposure, criticality });
        d.close();
        toast(t("add.added", { name: p.name }), { kind: "ok" });
        onDone(p.id);
      } catch (e) {
        mount(errBox, h("p", { class: "hx-error-text", text: errorText(e) }));
      }
    }, t("state.saving"));
  });
  browse("");
}

/**
 * Scan the computer (system project), with the button busy while it runs.
 * @param {HTMLButtonElement} button
 * @param {(hash: string) => void} navigate
 */
export function scanComputer(button, navigate) {
  return busy(button, async () => {
    try {
      const r = await api.post("/system/scan", {});
      const n = (r.open?.P1 ?? 0) + (r.open?.P2 ?? 0) + (r.open?.P3 ?? 0) + (r.open?.P4 ?? 0);
      toast(t("system.done", { n, components: r.components }), { kind: "ok", action: { label: t("action.show"), onClick: () => navigate("#/projects/" + encodeURIComponent(r.projectId)) } });
    } catch (e) {
      toast(errorText(e), { kind: "error" });
    }
  }, t("system.scanning"));
}

export { nvdUrl, shortName, sevLabel };

// ---------------------------------------------------------------- work orders ("Zleć wdrożenie")

/**
 * Findings an order may still change: open or acknowledged, without an active order.
 * @param {any[]} findings
 */
function orderable(findings) {
  return findings.filter((f) => (f.status === "open" || f.status === "acknowledged") && !f.order);
}

/**
 * Chips for active orders of the findings (one per order).
 * @param {any[]} findings
 */
export function orderChips(findings) {
  const seen = new Map();
  for (const f of findings) if (f.order && !seen.has(f.order.id)) seen.set(f.order.id, f.order);
  return [...seen.values()].map((o) =>
    chip(t(o.status === "claimed" ? "order.chip.claimed" : "order.chip.pending", { id: o.id }), { kind: o.status === "claimed" ? "gold" : "warn", icon: "hx-i-zegar", title: t("order.chip.title") }),
  );
}

/**
 * Buttons for one finding or a group: "Zleć wdrożenie" when something is left to order, "Anuluj zlecenie" for each
 * pending order (a claimed one is in an agent's hands; the person sees it as a chip).
 * @param {any[]} findings
 * @param {{ what: string, target?: () => string | null, onChanged?: () => void, label?: string }} o
 */
export function orderButtons(findings, o) {
  const out = [];
  const todo = orderable(findings);
  if (todo.length) out.push(btn(o.label ?? t("order.button"), { variant: "secondary", size: "sm", icon: "hx-i-zegar", attrs: { title: t("order.buttonHelp") }, onClick: () => orderDialog(todo, { what: o.what, target: o.target?.() ?? null }, o.onChanged) }));
  const pending = new Map();
  for (const f of findings) if (f.order?.status === "pending") pending.set(f.order.id, f.order);
  for (const ord of pending.values()) {
    const cancel = btn(t("order.cancel", { id: ord.id }), { variant: "ghost", size: "sm", icon: "hx-i-zamknij" });
    cancel.addEventListener("click", () =>
      busy(cancel, async () => {
        try {
          await api.post("/orders/" + ord.id + "/cancel", {});
          toast(t("order.toast.cancelled", { id: ord.id }), { kind: "ok" });
          o.onChanged?.();
        } catch (e) {
          toast(errorText(e), { kind: "error" });
        }
      }, t("state.saving")),
    );
    out.push(cancel);
  }
  return out;
}

/**
 * Asks for an optional target version and a note, then creates the order.
 * @param {any[]} findings
 * @param {{ what: string, target: string | null }} ctx
 * @param {() => void} [onChanged]
 */
export function orderDialog(findings, ctx, onChanged) {
  const target = /** @type {HTMLInputElement} */ (h("input", { class: "hx-input mono", type: "text", maxlength: "200", autocomplete: "off", spellcheck: "false", value: ctx.target ?? "" }));
  const note = /** @type {HTMLTextAreaElement} */ (h("textarea", { class: "hx-textarea", rows: "4", maxlength: "2000" }));
  const errBox = h("div", { role: "alert" });
  const save = btn(t("order.save"), { icon: "hx-i-check" });
  const kinds = new Set(findings.map((f) => f.kind));
  const pkg = !kinds.has("config") && !kinds.has("eol");
  const d = dialog({
    title: t("order.title"),
    body: h(
      "div",
      { class: "stack" },
      h("p", { class: "muted", text: t("order.intro", { what: ctx.what, n: findings.length }) }),
      pkg ? field({ label: t("order.target"), control: target, help: t("order.targetHelp") }) : null,
      field({ label: t("order.note"), control: note, help: t("order.noteHelp") }),
      h("p", { class: "small subtle", text: t("order.how") }),
      errBox,
    ),
    foot: [btn(t("action.cancel"), { variant: "ghost", onClick: () => d.close() }), save],
    initialFocus: note,
  });
  save.addEventListener("click", () =>
    busy(save, async () => {
      try {
        const body = { findingIds: findings.map((f) => f.id) };
        if (pkg && target.value.trim()) body.targetVersion = target.value.trim();
        if (note.value.trim()) body.note = note.value.trim();
        const r = await api.post("/orders", body);
        toast(t("order.toast.created", { id: r.id }), { kind: "ok" });
        d.close();
        onChanged?.();
      } catch (e) {
        mount(errBox, h("p", { class: "hx-error-text", text: errorText(e) }));
      }
    }, t("state.saving")),
  );
}
