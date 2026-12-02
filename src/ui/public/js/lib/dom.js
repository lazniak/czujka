// Safe DOM builder. Every piece of text goes in through textContent or text nodes. There is no way to pass
// HTML: "innerHTML", "style" and "on*" attributes are refused, and URLs go through safeHref().

import { safeHref } from "./links.js";

const SVG_NS = "http://www.w3.org/2000/svg";
const URL_ATTRS = new Set(["href", "src", "action", "formaction", "xlink:href", "poster"]);
const FORBIDDEN = /^(on|style$|innerhtml$|outerhtml$|srcdoc$)/i;

/**
 * Creates an element.
 * @param {string} tag
 * @param {Record<string, any> | null} [props] class, text, on:{event:fn}, dataset, aria-*, any attribute
 * @param {...any} children strings, numbers, nodes, arrays; null/false are skipped
 * @returns {HTMLElement}
 */
export function h(tag, props, ...children) {
  const el = document.createElement(tag);
  setProps(el, props);
  append(el, children);
  return el;
}

/**
 * Same as h() for SVG elements.
 * @param {string} tag
 * @param {Record<string, any> | null} [props]
 * @param {...any} children
 * @returns {SVGElement}
 */
export function s(tag, props, ...children) {
  const el = document.createElementNS(SVG_NS, tag);
  setProps(el, props);
  append(el, children);
  return el;
}

/** @param {Element} el @param {Record<string, any> | null | undefined} props */
function setProps(el, props) {
  if (!props) return;
  for (const [k, v] of Object.entries(props)) {
    if (v === null || v === undefined || v === false) continue;
    if (k === "class") {
      const cls = Array.isArray(v) ? v.filter(Boolean).join(" ") : String(v);
      if (cls) el.setAttribute("class", cls);
    } else if (k === "text") {
      el.textContent = String(v);
    } else if (k === "on") {
      for (const [ev, fn] of Object.entries(v)) if (typeof fn === "function") el.addEventListener(ev, fn);
    } else if (k === "dataset") {
      for (const [dk, dv] of Object.entries(v)) if (dv !== null && dv !== undefined) /** @type {HTMLElement} */ (el).dataset[dk] = String(dv);
    } else if (k === "vars") {
      // CSS custom properties through CSSOM (allowed by CSP style-src 'self').
      for (const [vk, vv] of Object.entries(v)) /** @type {HTMLElement} */ (el).style.setProperty(vk, String(vv));
    } else if (k === "props") {
      Object.assign(el, v);
    } else if (FORBIDDEN.test(k)) {
      throw new Error("dom: forbidden property " + k);
    } else if (URL_ATTRS.has(k)) {
      const safe = safeHref(String(v));
      if (safe) el.setAttribute(k, safe);
    } else if (v === true) {
      el.setAttribute(k, "");
    } else {
      el.setAttribute(k, String(v));
    }
  }
}

/** @param {Node} el @param {any[]} children */
export function append(el, children) {
  for (const c of children) {
    if (c === null || c === undefined || c === false || c === true) continue;
    if (Array.isArray(c)) append(el, c);
    else if (c instanceof Node) el.appendChild(c);
    else el.appendChild(document.createTextNode(String(c)));
  }
  return el;
}

/** Replaces all children. @param {Element} el @param {...any} children */
export function mount(el, ...children) {
  const frag = document.createDocumentFragment();
  append(frag, children);
  el.replaceChildren(frag);
  return el;
}

/**
 * Icon from the sprite.
 * @param {string} name symbol id
 * @param {string} [cls]
 */
export function icon(name, cls = "ic") {
  const svg = s("svg", { class: cls, "aria-hidden": "true", focusable: "false", viewBox: "0 0 24 24" });
  const use = document.createElementNS(SVG_NS, "use");
  use.setAttribute("href", "/img/ui.svg#" + name);
  svg.appendChild(use);
  return svg;
}

/** Status shapes: never colour alone. Each shape has its own outline. */
const SHAPES = {
  // octagon with exclamation mark
  alert: "M7 1h6l5 5v6l-5 5H7l-5-5V6z",
  // triangle
  warn: "M10 1.5 19 17.5H1z",
  // hexagon (pointy top)
  ok: "M10 1 17.8 5.5v9L10 19l-7.8-4.5v-9z",
  // diamond
  p2: "M10 1 19 10 10 19 1 10z",
  // square
  p3: "M3 3h14v14H3z",
};

/**
 * @param {"alert"|"warn"|"ok"|"unknown"|"P1"|"P2"|"P3"|"P4"} kind
 * @param {string} [cls]
 */
export function shape(kind, cls = "") {
  const svg = s("svg", { class: ["shape", cls], viewBox: "0 0 20 20", "aria-hidden": "true", focusable: "false" });
  const k = String(kind);
  if (k === "alert" || k === "P1") {
    svg.appendChild(s("path", { d: SHAPES.alert }));
    svg.appendChild(s("path", { class: "shape__glyph", d: "M9 4.5h2v7H9zM9 13h2v2H9z" }));
  } else if (k === "warn") {
    svg.appendChild(s("path", { d: SHAPES.warn }));
    svg.appendChild(s("path", { class: "shape__glyph", d: "M9.1 7h1.8v5.5H9.1zM9.1 13.6h1.8v1.8H9.1z" }));
  } else if (k === "ok") {
    svg.appendChild(s("path", { d: SHAPES.ok }));
    svg.appendChild(s("path", { class: "shape__glyph", d: "M6 10.2 7.3 8.9l1.9 1.9 3.6-4.3 1.4 1.2-4.9 5.6z" }));
  } else if (k === "P2") {
    svg.appendChild(s("path", { d: SHAPES.p2 }));
  } else if (k === "P3") {
    svg.appendChild(s("path", { d: SHAPES.p3 }));
  } else {
    svg.classList.add("shape--hollow");
    svg.appendChild(s("circle", { cx: "10", cy: "10", r: "7" }));
  }
  return svg;
}

/** @param {string} id */
export const byId = (id) => document.getElementById(id);

/**
 * Debounce.
 * @template {(...a: any[]) => void} F
 * @param {F} fn
 * @param {number} ms
 * @returns {F & { cancel(): void }}
 */
export function debounce(fn, ms) {
  /** @type {ReturnType<typeof setTimeout> | undefined} */
  let t;
  const d = /** @type {any} */ ((...args) => {
    clearTimeout(t);
    t = setTimeout(() => fn(...args), ms);
  });
  d.cancel = () => clearTimeout(t);
  return d;
}

let uid = 0;
/** @param {string} [prefix] */
export const nextId = (prefix = "u") => `${prefix}-${++uid}`;
