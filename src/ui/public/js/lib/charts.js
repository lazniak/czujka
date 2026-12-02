// Charts in plain SVG, hairlines, one gold series. Each chart has its data as a table (accessible alternative).
// The grow-in carries information (values arriving), so it uses Web Animations and also runs with reduced motion,
// only shorter.

import { h, s } from "./dom.js";
import { t, lang } from "./i18n.js";
import { fmtNumber } from "./format.js";

const reduced = () => globalThis.matchMedia?.("(prefers-reduced-motion: reduce)").matches ?? false;

/** @param {Element} el @param {Keyframe[]} frames @param {number} delay */
function grow(el, frames, delay) {
  try {
    el.animate(frames, { duration: reduced() ? 200 : 600, delay: reduced() ? 0 : delay, easing: "cubic-bezier(0.2, 0, 0, 1)", fill: "backwards" });
  } catch {
    /* static chart */
  }
}

/** @param {number} max */
function niceMax(max) {
  if (max <= 0) return 1;
  const p = Math.pow(10, Math.floor(Math.log10(max)));
  for (const m of [1, 2, 2.5, 5, 10]) if (m * p >= max) return m * p;
  return 10 * p;
}

/**
 * @param {string} title
 * @param {string} [kicker]
 * @param {Array<[string, number]>} rows
 * @param {string} valueLabel
 * @param {SVGElement} svg
 */
function figure(title, kicker, rows, valueLabel, svg) {
  const L = lang();
  return h(
    "figure",
    { class: "chart" },
    h("figcaption", null, kicker ? h("span", { class: "hx-kicker", text: kicker }) : null, h("span", { class: "section__title", text: title })),
    svg,
    h(
      "details",
      { class: "chart__table" },
      h("summary", { text: t("chart.showTable") }),
      h("div", { class: "hx-table-wrap" }, h("table", { class: "hx-table hx-table--compact" }, h("caption", { class: "sr", text: title }), h("thead", null, h("tr", null, h("th", { scope: "col", text: t("chart.category") }), h("th", { scope: "col", class: "hx-num", text: valueLabel }))), h("tbody", null, rows.map(([k, v]) => h("tr", null, h("td", { text: k }), h("td", { class: "hx-num", text: fmtNumber(v, L) })))))),
    ),
  );
}

/**
 * Vertical bars. `hl` marks the highlighted bar (gold), `alert` the alarm bar.
 * @param {{ title: string, kicker?: string, data: Array<{ label: string, value: number, hl?: boolean, alert?: boolean, tone?: "s2"|"s4" }>, valueLabel?: string }} o
 */
export function barChart(o) {
  const W = 560, H = 240, padL = 48, padB = 34, padT = 18, padR = 8;
  const max = niceMax(Math.max(0, ...o.data.map((d) => d.value)));
  const L = lang();
  const svg = s("svg", { viewBox: `0 0 ${W} ${H}`, role: "img", "aria-label": o.title });
  const plotH = H - padB - padT;
  for (let i = 0; i <= 4; i++) {
    const y = padT + plotH - (plotH * i) / 4;
    svg.appendChild(s("line", { class: "ch-grid", x1: padL, x2: W - padR, y1: y, y2: y }));
    svg.appendChild(s("text", { class: "ch-axis", x: padL - 6, y: y + 4, "text-anchor": "end" }, compact((max * i) / 4, L)));
  }
  const n = o.data.length || 1;
  const slot = (W - padL - padR) / n;
  const bw = Math.min(56, slot * 0.62);
  o.data.forEach((d, i) => {
    const bh = max ? (plotH * d.value) / max : 0;
    const x = padL + slot * i + (slot - bw) / 2;
    const y = padT + plotH - bh;
    const rect = s("rect", { class: ["ch-bar", d.hl && "ch-bar--hl", d.alert && "ch-bar--alert", d.tone && "ch-bar--" + d.tone], x, y, width: bw, height: Math.max(0, bh) });
    svg.appendChild(rect);
    grow(rect, [{ transform: "scaleY(0)" }, { transform: "scaleY(1)" }], i * 40);
    svg.appendChild(s("text", { class: "ch-value", x: x + bw / 2, y: y - 5, "text-anchor": "middle" }, compact(d.value, L)));
    svg.appendChild(s("text", { class: "ch-axis", x: x + bw / 2, y: H - padB + 16, "text-anchor": "middle" }, truncate(d.label, Math.max(4, Math.floor(slot / 7)))));
  });
  return figure(o.title, o.kicker, o.data.map((d) => [d.label, d.value]), o.valueLabel ?? t("chart.value"), svg);
}

/**
 * Horizontal bars (long category names).
 * @param {{ title: string, kicker?: string, data: Array<{ label: string, value: number, hl?: boolean }>, valueLabel?: string }} o
 */
export function hbarChart(o) {
  const rowH = 26, W = 560, labelW = 150, padR = 64;
  const H = o.data.length * rowH + 8;
  const max = Math.max(1, ...o.data.map((d) => d.value));
  const L = lang();
  const svg = s("svg", { viewBox: `0 0 ${W} ${H}`, role: "img", "aria-label": o.title });
  o.data.forEach((d, i) => {
    const y = 4 + i * rowH;
    const bw = ((W - labelW - padR) * d.value) / max;
    svg.appendChild(s("text", { class: "ch-axis", x: labelW - 8, y: y + rowH / 2 + 4, "text-anchor": "end" }, truncate(d.label, 22)));
    const rect = s("rect", { class: ["ch-bar", "ch-bar--h", d.hl && "ch-bar--hl"], x: labelW, y: y + 5, width: Math.max(1, bw), height: rowH - 10 });
    svg.appendChild(rect);
    grow(rect, [{ transform: "scaleX(0)" }, { transform: "scaleX(1)" }], i * 40);
    svg.appendChild(s("text", { class: "ch-value", x: labelW + bw + 6, y: y + rowH / 2 + 4 }, fmtNumber(d.value, L)));
  });
  return figure(o.title, o.kicker, o.data.map((d) => [d.label, d.value]), o.valueLabel ?? t("chart.value"), svg);
}

/**
 * One line, gold, with a light area.
 * @param {{ title: string, kicker?: string, data: Array<{ label: string, value: number }>, valueLabel?: string }} o
 */
export function lineChart(o) {
  const W = 560, H = 220, padL = 48, padB = 30, padT = 16, padR = 12;
  const max = niceMax(Math.max(0, ...o.data.map((d) => d.value)));
  const L = lang();
  const svg = s("svg", { viewBox: `0 0 ${W} ${H}`, role: "img", "aria-label": o.title });
  const plotH = H - padB - padT;
  const plotW = W - padL - padR;
  for (let i = 0; i <= 4; i++) {
    const y = padT + plotH - (plotH * i) / 4;
    svg.appendChild(s("line", { class: "ch-grid", x1: padL, x2: W - padR, y1: y, y2: y }));
    svg.appendChild(s("text", { class: "ch-axis", x: padL - 6, y: y + 4, "text-anchor": "end" }, compact((max * i) / 4, L)));
  }
  const n = Math.max(1, o.data.length - 1);
  const pts = o.data.map((d, i) => [padL + (plotW * i) / n, padT + plotH - (max ? (plotH * d.value) / max : 0)]);
  const line = pts.map((p, i) => (i ? "L" : "M") + p[0].toFixed(1) + " " + p[1].toFixed(1)).join("");
  if (pts.length) {
    const last = /** @type {number[]} */ (pts[pts.length - 1]);
    const first = /** @type {number[]} */ (pts[0]);
    svg.appendChild(s("path", { class: "ch-area", d: `${line}L${last[0]} ${padT + plotH}L${first[0]} ${padT + plotH}Z` }));
    const path = s("path", { class: "ch-line", d: line, pathLength: "1", "stroke-dasharray": "1" });
    svg.appendChild(path);
    grow(path, [{ strokeDashoffset: 1 }, { strokeDashoffset: 0 }], 0);
    svg.appendChild(s("circle", { class: "ch-dot", cx: last[0], cy: last[1], r: 3.5 }));
    const lastD = /** @type {{ value: number }} */ (o.data[o.data.length - 1]);
    svg.appendChild(s("text", { class: "ch-value", x: Math.min(last[0], W - padR - 2), y: last[1] - 8, "text-anchor": "end" }, fmtNumber(lastD.value, L)));
  }
  const step = Math.ceil(o.data.length / 6);
  o.data.forEach((d, i) => {
    if (i % step && i !== o.data.length - 1) return;
    const p = /** @type {number[]} */ (pts[i]);
    svg.appendChild(s("text", { class: "ch-axis", x: p[0], y: H - 8, "text-anchor": "middle" }, d.label));
  });
  return figure(o.title, o.kicker, o.data.map((d) => [d.label, d.value]), o.valueLabel ?? t("chart.value"), svg);
}

/** @param {number} n @param {string} L */
function compact(n, L) {
  return new Intl.NumberFormat(L, { notation: "compact", maximumFractionDigits: 1 }).format(n);
}

/** @param {string} txt @param {number} max */
function truncate(txt, max) {
  return txt.length > max ? txt.slice(0, Math.max(1, max - 1)) + "…" : txt;
}
