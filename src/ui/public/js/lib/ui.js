// Panel components built on hexart.css (.hx-*) and app.css. All text through t().

import { h, s, icon, shape, mount, nextId } from "./dom.js";
import { t, tCode, has, lang } from "./i18n.js";
import { safeExternalUrl, urlDomain } from "./links.js";
import { fmtNumber, fmtPercent } from "./format.js";
import { ApiError } from "./api.js";

// ---------------------------------------------------------------- buttons

/**
 * @param {string} label
 * @param {{ variant?: "primary"|"secondary"|"ghost", size?: "sm"|"lg", icon?: string, onClick?: (e: Event) => void, type?: string, cls?: string, attrs?: Record<string, any>, block?: boolean }} [o]
 */
export function btn(label, o = {}) {
  const cls = ["hx-btn", o.variant === "secondary" && "hx-btn--secondary", o.variant === "ghost" && "hx-btn--ghost", o.size && `hx-btn--${o.size}`, o.block && "hx-btn--block", o.cls];
  return h("button", { type: o.type ?? "button", class: cls, on: o.onClick ? { click: o.onClick } : null, ...(o.attrs ?? {}) }, o.icon ? icon(o.icon) : null, h("span", { class: "btn-label", text: label }));
}

/**
 * Icon-only button (always with an accessible name).
 * @param {string} name
 * @param {string} label
 * @param {(e: Event) => void} [onClick]
 * @param {{ variant?: "ghost"|"secondary"|"primary", size?: "sm", attrs?: Record<string, any>, cls?: string }} [o]
 */
export function iconBtn(name, label, onClick, o = {}) {
  const cls = ["hx-btn", "hx-btn--icon", (o.variant ?? "ghost") === "ghost" && "hx-btn--ghost", o.variant === "secondary" && "hx-btn--secondary", o.size && `hx-btn--${o.size}`, o.cls];
  return h("button", { type: "button", class: cls, "aria-label": label, title: label, on: onClick ? { click: onClick } : null, ...(o.attrs ?? {}) }, icon(name));
}

/**
 * Runs an async action with the button busy: spinner, aria-busy, label of the action in progress.
 * @template T
 * @param {HTMLButtonElement} button
 * @param {() => Promise<T>} fn
 * @param {string} [busyLabel]
 * @returns {Promise<T | undefined>}
 */
export async function busy(button, fn, busyLabel) {
  if (button.getAttribute("aria-busy") === "true") return undefined;
  const labelEl = button.querySelector(".btn-label");
  const before = labelEl?.textContent ?? "";
  const spinner = h("span", { class: "hx-btn__spinner", "aria-hidden": "true" });
  button.setAttribute("aria-busy", "true");
  button.prepend(spinner);
  spinPart(spinner);
  if (labelEl && busyLabel) labelEl.textContent = busyLabel;
  try {
    return await fn();
  } finally {
    spinner.remove();
    button.removeAttribute("aria-busy");
    if (labelEl && busyLabel) labelEl.textContent = before;
  }
}

/** Spinners carry information (work in progress), so they turn even with reduced motion: Web Animations, not CSS. */
/** @param {Element} el */
function spinPart(el) {
  try {
    el.animate([{ transform: "rotate(0deg)" }, { transform: "rotate(360deg)" }], { duration: 720, iterations: Infinity });
  } catch {
    /* no Web Animations: the spinner stays still, the busy label still says what is going on */
  }
}

// ---------------------------------------------------------------- status

/**
 * Light of a project or of the whole machine: shape plus word, never colour alone.
 * @param {"ok"|"warn"|"alert"|"unknown"} kind
 * @param {{ label?: boolean, cls?: string }} [o]
 */
export function light(kind, o = {}) {
  const k = kind ?? "unknown";
  const word = t("light." + k);
  const sh = shape(k, "tone-" + k + " " + (o.cls ?? ""));
  if (o.label === false) {
    sh.setAttribute("role", "img");
    sh.setAttribute("aria-label", word);
    sh.removeAttribute("aria-hidden");
    return sh;
  }
  return h("span", { class: "light" }, sh, h("span", { class: "light__label", text: word }));
}

/** @param {string} p "P1".."P4" */
export function prioBadge(p) {
  return h("span", { class: ["prio", "tone-" + p.toLowerCase()], title: t("prio." + p + ".long") }, shape(/** @type {any} */ (p)), h("span", { class: "prio__text", text: p }), h("span", { class: "sr", text: t("prio." + p + ".long") }));
}

/** @param {string} p @param {number} n */
export function countChip(p, n) {
  return h("span", { class: ["count-chip", "tone-" + p.toLowerCase(), !n && "count-chip--zero"], title: t("prio." + p + ".long") }, shape(/** @type {any} */ (p)), h("span", { class: "sr", text: p + ": " }), h("span", { text: p + " " }), h("span", { class: "num", text: fmtNumber(n, lang()) }));
}

/** @param {string} sev */
export function sevLabel(sev) {
  const k = sev || "unknown";
  return h("span", { class: ["sev", "sev--" + k] }, h("span", { class: "sev__bar", "aria-hidden": "true" }), h("span", { class: "sev__text", text: t("sev." + k) }));
}

/**
 * @param {string} text
 * @param {{ kind?: string, icon?: string, title?: string }} [o]
 */
export function chip(text, o = {}) {
  return h("span", { class: ["chip", o.kind && "chip--" + o.kind], title: o.title }, o.icon ? icon(o.icon) : null, h("span", { text }));
}

export const kevChip = () => chip(t("badge.kev"), { kind: "kev", icon: "i-alert", title: t("badge.kev.title") });
export const malChip = () => chip(t("badge.malicious"), { kind: "mal", icon: "i-alert", title: t("badge.malicious.title") });
/** @param {number} score */
export const epssChip = (score) => chip(t("badge.epss", { value: fmtPercent(score, lang()) }), { kind: "epss", title: t("badge.epss.title") });
export const reviewChip = () => chip(t("badge.review"), { kind: "warn", title: t("badge.review.title") });

// ---------------------------------------------------------------- links

/**
 * External link: https only, new tab, no referrer, domain visible. Unsafe URLs become plain text.
 * @param {string} url
 * @param {string} [label]
 * @param {{ cls?: string, domain?: boolean }} [o]
 */
export function extLink(url, label, o = {}) {
  const safe = safeExternalUrl(url);
  const text = label ?? urlDomain(url) ?? url;
  if (!safe) return h("span", { class: "subtle", text: label ?? t("link.blocked"), title: t("link.blocked.title") });
  const domain = urlDomain(safe);
  return h(
    "a",
    { class: ["ext", "hx-link", o.cls], href: safe, target: "_blank", rel: "noopener noreferrer" },
    h("span", { text }),
    o.domain === false || text === domain ? null : h("span", { class: "ext__domain", text: domain }),
    icon("i-external"),
    h("span", { class: "sr", text: t("link.newTab") }),
  );
}

/** @param {string} href @param {any} label @param {string} [cls] */
export function link(href, label, cls) {
  return h("a", { href, class: cls ?? "hx-link" }, label);
}

// ---------------------------------------------------------------- copy

/** @param {string} text */
export async function copyText(text) {
  try {
    await navigator.clipboard.writeText(text);
    toast(t("toast.copied"), { kind: "ok", timeout: 2500 });
    return true;
  } catch {
    toast(t("toast.copyFailed"), { kind: "error" });
    return false;
  }
}

/**
 * Command line with a copy button.
 * @param {string} command
 * @param {string} [label] accessible name of the box
 */
export function copyBox(command, label) {
  const id = nextId("cmd");
  return h(
    "div",
    { class: "cmd", role: "group", "aria-label": label ?? t("cmd.label") },
    h("pre", { class: "cmd__text", id, tabindex: "0", text: command }),
    h("button", { type: "button", class: "hx-btn hx-btn--ghost hx-btn--sm", "aria-describedby": id, on: { click: () => copyText(command) } }, icon("i-copy"), h("span", { class: "btn-label", text: t("action.copy") })),
  );
}

// ---------------------------------------------------------------- untrusted quotes

/**
 * Text from a public database: shown as a quote, labelled, cut with "show more". Never parsed as HTML.
 * @param {string | null | undefined} text
 * @param {{ source?: string, max?: number }} [o]
 */
export function quote(text, o = {}) {
  const full = String(text ?? "").trim();
  const max = o.max ?? 600;
  const p = h("p", { class: "quote__text" });
  const box = h("blockquote", { class: "quote" }, h("div", { class: "quote__label" }, icon("hx-i-czat", "ic ic--sm"), h("span", { text: o.source ? t("quote.from", { source: o.source }) : t("quote.label") })), p);
  if (full.length <= max) {
    p.textContent = full;
    return box;
  }
  let open = false;
  const more = h("button", { type: "button", class: "hx-btn hx-btn--ghost hx-btn--sm", "aria-expanded": "false" });
  const render = () => {
    p.textContent = open ? full : full.slice(0, max).replace(/\s+\S*$/, "") + "…";
    more.textContent = open ? t("action.showLess") : t("action.showMore");
    more.setAttribute("aria-expanded", String(open));
  };
  more.addEventListener("click", () => {
    open = !open;
    render();
  });
  render();
  box.appendChild(more);
  return box;
}

// ---------------------------------------------------------------- states

/** @param {"page"|"cards"|"list"|"table"} [kind] */
export function skeleton(kind = "page") {
  const wrap = h("div", { class: "stack", "aria-busy": "true" }, h("span", { class: "sr", role: "status", text: t("state.loading") }));
  if (kind === "page") wrap.append(h("span", { class: "sk sk--title" }), h("span", { class: "sk sk--line sk--w80" }), h("span", { class: "sk sk--line sk--w60" }));
  const n = kind === "table" ? 6 : 3;
  const grid = h("div", { class: kind === "cards" ? "grid-auto" : "stack" });
  for (let i = 0; i < n; i++) grid.appendChild(h("span", { class: kind === "table" ? "sk sk--line" : "sk sk--card" }));
  wrap.appendChild(grid);
  return wrap;
}

/**
 * @param {{ title: string, text?: string, actions?: any[], children?: any[] }} o
 */
export function emptyState(o) {
  return h("div", { class: "empty" }, h("h3", { class: "empty__title", text: o.title }), o.text ? h("p", { class: "empty__text", text: o.text }) : null, o.children ?? null, o.actions?.length ? h("div", { class: "actions" }, o.actions) : null);
}

/** @param {unknown} e */
export function errorText(e) {
  if (e instanceof ApiError) {
    const data = /** @type {Record<string, unknown>} */ (e.data ?? {});
    // A reason the server names (path.not_local: mapped_drive, settings.cache_dir_refused: not_empty …) picks the
    // precise sentence when the dictionary has one.
    if (typeof data.reason === "string" && has("error." + e.code + "." + data.reason)) return t("error." + e.code + "." + data.reason, data);
    return tCode("error.", e.code, data);
  }
  return t("error.unexpected");
}

/**
 * @param {unknown} e
 * @param {() => void} [retry]
 */
export function errorBox(e, retry) {
  const code = e instanceof ApiError ? e.code : "unexpected";
  return h(
    "div",
    { class: "err", role: "alert" },
    h("p", { class: "err__title", text: t("error.title") }),
    h("p", { class: "muted", text: errorText(e) }),
    h("p", { class: "small subtle" }, t("error.code"), " ", h("span", { class: "mono", text: code })),
    retry ? h("div", null, btn(t("action.retry"), { variant: "secondary", size: "sm", icon: "i-refresh", onClick: retry })) : null,
  );
}

// ---------------------------------------------------------------- progress

/**
 * Progress bar. Indeterminate motion runs through Web Animations, so it keeps moving with reduced motion:
 * it tells the user that work is going on.
 * @param {{ label: string, value?: number | null, max?: number | null }} o
 */
export function progress(o) {
  const bar = h("span", { class: "progress__bar" });
  const track = h("div", { class: "progress", role: "progressbar", "aria-label": o.label, "aria-valuemin": "0", "aria-valuemax": "100" }, bar);
  /** @type {Animation | null} */
  let anim = null;
  const api = {
    el: track,
    /** @param {number | null | undefined} value @param {number | null | undefined} max */
    set(value, max) {
      if (value === null || value === undefined || !max) {
        track.classList.add("progress--indet");
        track.removeAttribute("aria-valuenow");
        if (!anim) {
          try {
            anim = bar.animate([{ transform: "translateX(-100%)" }, { transform: "translateX(290%)" }], { duration: 1400, iterations: Infinity, easing: "cubic-bezier(0.25, 0.46, 0.45, 0.94)" });
          } catch {
            anim = null;
          }
        }
        return;
      }
      anim?.cancel();
      anim = null;
      track.classList.remove("progress--indet");
      const p = Math.max(0, Math.min(1, value / max));
      bar.style.setProperty("--p", String(p));
      track.setAttribute("aria-valuenow", String(Math.round(p * 100)));
    },
    stop() {
      anim?.cancel();
      anim = null;
    },
  };
  api.set(o.value ?? null, o.max ?? null);
  return api;
}

// ---------------------------------------------------------------- dialogs

const FOCUSABLE = 'a[href], button:not([disabled]), input:not([disabled]), select:not([disabled]), textarea:not([disabled]), [tabindex]:not([tabindex="-1"])';

/**
 * Modal dialog. Fits the screen: header and actions stay visible, the body scrolls.
 * @param {{ title: string, body: any, foot?: any, size?: "wide"|"narrow", top?: boolean, onClose?: () => void, cls?: string, labelledBy?: string, initialFocus?: HTMLElement | null }} o
 */
export function dialog(o) {
  const titleId = nextId("dlg");
  const prev = /** @type {HTMLElement | null} */ (document.activeElement);
  const panel = h(
    "div",
    { class: ["dlg", "hx-chamfer", "hx-chamfer--lg", o.size && "dlg--" + o.size, o.cls], role: "dialog", "aria-modal": "true", "aria-labelledby": o.labelledBy ?? titleId },
    h("div", { class: "dlg__head" }, h("h2", { class: "dlg__title", id: titleId, text: o.title }), iconBtn("hx-i-zamknij", t("action.close"), () => close())),
    h("div", { class: "dlg__body" }, o.body),
    o.foot ? h("div", { class: "dlg__foot" }, o.foot) : null,
  );
  const root = h("div", { class: ["dlg-root", o.top && "dlg-root--top"] }, panel);
  let closed = false;
  function close() {
    if (closed) return;
    closed = true;
    document.removeEventListener("keydown", onKey, true);
    root.remove();
    document.body.classList.remove("has-modal");
    o.onClose?.();
    if (prev && document.contains(prev)) prev.focus();
  }
  /** @param {KeyboardEvent} e */
  function onKey(e) {
    if (!document.contains(root)) return;
    if (e.key === "Escape") {
      e.preventDefault();
      e.stopPropagation();
      close();
    } else if (e.key === "Tab") {
      const items = /** @type {HTMLElement[]} */ ([...panel.querySelectorAll(FOCUSABLE)]).filter((x) => x.offsetParent !== null);
      if (!items.length) return;
      const first = /** @type {HTMLElement} */ (items[0]);
      const last = /** @type {HTMLElement} */ (items[items.length - 1]);
      if (e.shiftKey && document.activeElement === first) {
        e.preventDefault();
        last.focus();
      } else if (!e.shiftKey && document.activeElement === last) {
        e.preventDefault();
        first.focus();
      }
    }
  }
  root.addEventListener("mousedown", (e) => {
    if (e.target === root) close();
  });
  document.addEventListener("keydown", onKey, true);
  document.body.appendChild(root);
  document.body.classList.add("has-modal");
  const focusTarget = o.initialFocus ?? /** @type {HTMLElement | null} */ (panel.querySelector(".dlg__body " + FOCUSABLE)) ?? /** @type {HTMLElement | null} */ (panel.querySelector(FOCUSABLE));
  queueMicrotask(() => focusTarget?.focus());
  return { root, panel, close };
}

/**
 * @param {{ title: string, text: string, confirm: string, danger?: boolean }} o
 * @returns {Promise<boolean>}
 */
export function confirmDialog(o) {
  return new Promise((resolve) => {
    let result = false;
    const ok = btn(o.confirm, { variant: o.danger ? "secondary" : "primary", onClick: () => { result = true; d.close(); } });
    const cancel = btn(t("action.cancel"), { variant: "ghost", onClick: () => d.close() });
    const d = dialog({ title: o.title, size: "narrow", body: h("p", { text: o.text }), foot: [cancel, ok], onClose: () => resolve(result), initialFocus: cancel });
  });
}

/**
 * Side drawer (notifications). Same rules as a dialog.
 * @param {{ title: string, body: any, foot?: any, head?: any, onClose?: () => void }} o
 */
export function drawer(o) {
  const titleId = nextId("drw");
  const prev = /** @type {HTMLElement | null} */ (document.activeElement);
  const panel = h(
    "aside",
    { class: "drawer", role: "dialog", "aria-modal": "true", "aria-labelledby": titleId },
    h("div", { class: "dlg__head" }, h("h2", { class: "dlg__title", id: titleId, text: o.title }), h("div", { class: "row" }, o.head ?? null, iconBtn("hx-i-zamknij", t("action.close"), () => close()))),
    h("div", { class: "dlg__body" }, o.body),
    o.foot ? h("div", { class: "dlg__foot" }, o.foot) : null,
  );
  const root = h("div", { class: "drawer-root" }, panel);
  /** @param {KeyboardEvent} e */
  const onKey = (e) => {
    if (e.key === "Escape") {
      e.preventDefault();
      close();
    } else if (e.key === "Tab") {
      const items = /** @type {HTMLElement[]} */ ([...panel.querySelectorAll(FOCUSABLE)]);
      if (!items.length) return;
      const first = /** @type {HTMLElement} */ (items[0]);
      const last = /** @type {HTMLElement} */ (items[items.length - 1]);
      if (e.shiftKey && document.activeElement === first) { e.preventDefault(); last.focus(); }
      else if (!e.shiftKey && document.activeElement === last) { e.preventDefault(); first.focus(); }
    }
  };
  let closed = false;
  function close() {
    if (closed) return;
    closed = true;
    document.removeEventListener("keydown", onKey, true);
    root.remove();
    o.onClose?.();
    if (prev && document.contains(prev)) prev.focus();
  }
  root.addEventListener("mousedown", (e) => { if (e.target === root) close(); });
  document.addEventListener("keydown", onKey, true);
  document.body.appendChild(root);
  queueMicrotask(() => /** @type {HTMLElement | null} */ (panel.querySelector(FOCUSABLE))?.focus());
  return { root, panel, close };
}

// ---------------------------------------------------------------- toasts

/**
 * @param {string} text
 * @param {{ kind?: "info"|"ok"|"error"|"alert", action?: { label: string, onClick: () => void }, timeout?: number }} [o]
 */
export function toast(text, o = {}) {
  const region = document.getElementById("toasts");
  if (!region) return;
  const kind = o.kind ?? "info";
  const loud = kind === "alert" || kind === "error";
  const tone = kind === "ok" ? "ok" : loud ? "alert" : "unknown";
  const el = h(
    "div",
    { class: ["toast", "toast--" + kind], role: loud ? "alert" : "status" },
    shape(kind === "ok" ? "ok" : loud ? "alert" : "unknown", "tone-" + tone),
    h("div", null, h("p", { class: "toast__text", text }), o.action ? h("div", { class: "toast__action" }, btn(o.action.label, { size: "sm", variant: "secondary", onClick: () => { o.action?.onClick(); remove(); } })) : null),
    iconBtn("hx-i-zamknij", t("action.close"), () => remove()),
  );
  let timer = setTimeout(remove, o.timeout ?? (loud ? 12000 : 6000));
  el.addEventListener("mouseenter", () => clearTimeout(timer));
  el.addEventListener("focusin", () => clearTimeout(timer));
  el.addEventListener("mouseleave", () => { timer = setTimeout(remove, 4000); });
  function remove() {
    clearTimeout(timer);
    el.remove();
  }
  region.appendChild(el);
  while (region.children.length > 4) region.firstElementChild?.remove();
}

// ---------------------------------------------------------------- tables

/**
 * Dense table with keyboard navigation: arrows move between rows, Enter opens.
 * @param {{ caption: string, columns: Array<{ label: string, cls?: string, render: (row: any) => any, sr?: boolean }>, rows: any[], onActivate?: (row: any) => void, empty?: string, rowClass?: (row: any) => string | false }} o
 */
export function table(o) {
  const thead = h("thead", null, h("tr", null, o.columns.map((c) => h("th", { scope: "col", class: c.cls }, c.sr ? h("span", { class: "sr", text: c.label }) : c.label))));
  const tbody = h("tbody");
  o.rows.forEach((row, i) => {
    const tr = h("tr", { class: o.rowClass?.(row) || null, tabindex: o.onActivate ? (i === 0 ? "0" : "-1") : null, dataset: { i } });
    for (const c of o.columns) tr.appendChild(h("td", { class: c.cls }, c.render(row)));
    tbody.appendChild(tr);
  });
  if (!o.rows.length) tbody.appendChild(h("tr", null, h("td", { colspan: String(o.columns.length), class: "muted", text: o.empty ?? t("state.noRows") })));
  const tbl = h("table", { class: "hx-table hx-table--compact hx-table--hover tbl" }, h("caption", { class: "sr", text: o.caption }), thead, tbody);
  if (o.onActivate) {
    const rows = () => /** @type {HTMLElement[]} */ ([...tbody.querySelectorAll("tr[tabindex]")]);
    const go = (/** @type {HTMLElement} */ from, /** @type {number} */ delta) => {
      const all = rows();
      const idx = all.indexOf(from);
      const next = all[Math.max(0, Math.min(all.length - 1, idx + delta))];
      if (next && next !== from) {
        from.setAttribute("tabindex", "-1");
        next.setAttribute("tabindex", "0");
        next.focus();
      }
    };
    tbody.addEventListener("keydown", (e) => {
      const tr = /** @type {HTMLElement | null} */ (/** @type {HTMLElement} */ (e.target).closest("tr[tabindex]"));
      if (!tr || e.target !== tr) return;
      if (e.key === "ArrowDown") { e.preventDefault(); go(tr, 1); }
      else if (e.key === "ArrowUp") { e.preventDefault(); go(tr, -1); }
      else if (e.key === "Home") { e.preventDefault(); go(tr, -1e6); }
      else if (e.key === "End") { e.preventDefault(); go(tr, 1e6); }
      else if (e.key === "Enter") { e.preventDefault(); o.onActivate?.(o.rows[Number(tr.dataset.i)]); }
    });
    tbody.addEventListener("click", (e) => {
      const target = /** @type {HTMLElement} */ (e.target);
      if (target.closest("a, button, input, select, textarea")) return;
      const tr = /** @type {HTMLElement | null} */ (target.closest("tr[tabindex]"));
      if (tr) o.onActivate?.(o.rows[Number(tr.dataset.i)]);
    });
  }
  return h("div", { class: "hx-table-wrap", role: "region", "aria-label": o.caption, tabindex: "0" }, tbl);
}

/**
 * @param {{ page: number, size: number, total: number, onPage: (p: number) => void }} o
 */
export function pager(o) {
  const pages = Math.max(1, Math.ceil(o.total / o.size));
  const from = o.total ? (o.page - 1) * o.size + 1 : 0;
  const to = Math.min(o.total, o.page * o.size);
  const L = lang();
  return h(
    "nav",
    { class: "pager", "aria-label": t("pager.label") },
    h("span", { text: t("pager.range", { from: fmtNumber(from, L), to: fmtNumber(to, L), total: fmtNumber(o.total, L) }) }),
    h(
      "div",
      { class: "actions" },
      btn(t("pager.prev"), { variant: "ghost", size: "sm", icon: "i-chevron-left", onClick: () => o.onPage(o.page - 1), attrs: { disabled: o.page <= 1 } }),
      h("span", { text: t("pager.page", { page: fmtNumber(o.page, L), pages: fmtNumber(pages, L) }) }),
      btn(t("pager.next"), { variant: "ghost", size: "sm", icon: "i-chevron", onClick: () => o.onPage(o.page + 1), attrs: { disabled: o.page >= pages } }),
    ),
  );
}

// ---------------------------------------------------------------- form fields

/**
 * @param {{ label: string, control: HTMLElement, help?: string, error?: string, id?: string }} o
 */
export function field(o) {
  const id = o.control.id || (o.control.id = nextId("f"));
  const helpId = o.help ? id + "-h" : null;
  const errId = o.error ? id + "-e" : null;
  const desc = [helpId, errId].filter(Boolean).join(" ");
  if (desc) o.control.setAttribute("aria-describedby", desc);
  if (o.error) o.control.setAttribute("aria-invalid", "true");
  return h("div", { class: "hx-field" }, h("label", { class: "hx-label", for: id, text: o.label }), o.control, o.help ? h("p", { class: "hx-help", id: helpId, text: o.help }) : null, o.error ? h("p", { class: "hx-error-text", id: errId, text: o.error }) : null);
}

/**
 * Search field: label, then the input and its button in one row (the input shrinks, the button stays), then help.
 * @param {{ label: string, control: HTMLInputElement, button: HTMLElement, help?: string }} o
 */
export function searchField(o) {
  const id = o.control.id || (o.control.id = nextId("q"));
  const helpId = o.help ? id + "-h" : null;
  if (helpId) o.control.setAttribute("aria-describedby", helpId);
  return h("div", { class: "hx-field search-field" }, h("label", { class: "hx-label", for: id, text: o.label }), h("div", { class: "search-row" }, o.control, o.button), o.help ? h("p", { class: "hx-help", id: helpId, text: o.help }) : null);
}

/**
 * @param {Array<[string, string]>} options value, label
 * @param {string} value
 * @param {(v: string) => void} [onChange]
 * @param {string} [cls]
 */
export function select(options, value, onChange, cls = "hx-select") {
  const el = /** @type {HTMLSelectElement} */ (h("select", { class: cls, on: onChange ? { change: (e) => onChange(/** @type {HTMLSelectElement} */ (e.target).value) } : null }, options.map(([v, l]) => h("option", { value: v, text: l }))));
  el.value = value;
  return el;
}

/**
 * Switch with a label (role=switch).
 * @param {string} label
 * @param {boolean} checked
 * @param {(v: boolean, el: HTMLInputElement) => void} onChange
 * @param {string} [help]
 */
export function switchField(label, checked, onChange, help) {
  const input = /** @type {HTMLInputElement} */ (h("input", { class: "hx-switch", type: "checkbox", role: "switch" }));
  input.checked = checked;
  input.addEventListener("change", () => onChange(input.checked, input));
  const helpEl = help ? h("span", { class: "hx-help", text: help }) : null;
  if (helpEl) {
    helpEl.id = nextId("sw");
    input.setAttribute("aria-describedby", helpEl.id);
  }
  return h("div", { class: "stack stack--sm" }, h("label", { class: "hx-choice" }, input, h("span", { text: label })), helpEl);
}

/**
 * Toggle chip (multi-select filter).
 * @param {string} label
 * @param {boolean} checked
 * @param {(v: boolean) => void} onChange
 */
export function toggleChip(label, checked, onChange) {
  const input = /** @type {HTMLInputElement} */ (h("input", { type: "checkbox" }));
  input.checked = checked;
  input.addEventListener("change", () => onChange(input.checked));
  return h("label", { class: "toggle-chip" }, input, h("span", { text: label }));
}

/**
 * Radio cards with a title and a plain-words description.
 * @param {string} name
 * @param {Array<{ value: string, title: string, desc?: string }>} opts
 * @param {string} value
 * @param {(v: string) => void} onChange
 * @param {string} legend
 */
export function radioCards(name, opts, value, onChange, legend) {
  return h(
    "fieldset",
    { class: "choices stack stack--sm" },
    h("legend", { class: "hx-label", text: legend }),
    h(
      "div",
      { class: "opts" },
      opts.map((o) => {
        const input = /** @type {HTMLInputElement} */ (h("input", { type: "radio", name, value: o.value }));
        input.checked = o.value === value;
        input.addEventListener("change", () => input.checked && onChange(o.value));
        return h("label", { class: "opt" }, input, h("span", { class: "opt__title", text: o.title }), o.desc ? h("span", { class: "opt__desc", text: o.desc }) : null);
      }),
    ),
  );
}

// ---------------------------------------------------------------- page parts

/**
 * @param {{ kicker?: string, title: string, lead?: string, actions?: any[], titleNode?: any }} o
 */
export function pageHead(o) {
  return h(
    "header",
    { class: "page-head" },
    h("div", { class: "page-head__text" }, o.kicker ? h("p", { class: "hx-kicker", text: o.kicker }) : null, o.titleNode ?? h("h1", { class: "page-title", text: o.title }), o.lead ? h("p", { class: "page-lead", text: o.lead }) : null),
    o.actions?.length ? h("div", { class: "actions" }, o.actions) : null,
  );
}

/**
 * @param {string} title
 * @param {any[]} [actions]
 * @param {string} [id]
 */
export function sectionHead(title, actions, id) {
  return h("div", { class: "section__head" }, h("h2", { class: "section__title", id, text: title }), actions?.length ? h("div", { class: "actions" }, actions) : null);
}

/** @param {Array<[string, any]>} pairs */
export function dl(pairs) {
  return h("dl", { class: "dl" }, pairs.filter((p) => p[1] !== null && p[1] !== undefined && p[1] !== "").map(([k, v]) => [h("dt", { text: k }), h("dd", null, v)]));
}

/**
 * Part of a page that reloads in place: the first load shows a skeleton, later loads keep the old
 * content until the new one is ready (no flicker), and keep focus where it was when they can.
 * @param {HTMLElement} el
 * @param {() => Promise<any>} load
 * @param {(data: any) => any} render
 * @param {{ skeleton?: "page"|"cards"|"list"|"table", signal?: AbortSignal }} [o]
 */
export function liveSection(el, load, render, o = {}) {
  let first = true;
  let seq = 0;
  async function refresh() {
    const my = ++seq;
    if (first) mount(el, skeleton(o.skeleton ?? "list"));
    try {
      const data = await load();
      if (my !== seq || o.signal?.aborted) return;
      const active = /** @type {HTMLElement | null} */ (document.activeElement);
      const key = active && el.contains(active) ? active.dataset.focusKey : null;
      const scrollers = [...el.querySelectorAll(".hx-table-wrap")].map((x) => x.scrollLeft);
      mount(el, render(data));
      el.querySelectorAll(".hx-table-wrap").forEach((x, i) => (x.scrollLeft = scrollers[i] ?? 0));
      if (key) /** @type {HTMLElement | null} */ (el.querySelector(`[data-focus-key="${CSS.escape(key)}"]`))?.focus();
    } catch (e) {
      if (my !== seq || o.signal?.aborted) return;
      if (e instanceof DOMException && e.name === "AbortError") return;
      if (first) mount(el, errorBox(e, refresh));
      else toast(errorText(e), { kind: "error" });
    } finally {
      if (my === seq) first = false;
    }
  }
  refresh();
  return { refresh };
}

export { h, s, icon, shape, mount };
