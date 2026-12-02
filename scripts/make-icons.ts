// Czujka app icon. Geometry is defined once here and rendered to SVG (master) and to PNG/ICO by a small
// supersampling rasteriser. No dependencies. Run: bun scripts/make-icons.ts
//
// Mark: a sensor in the lower-left corner of the mark field sends concentric waves; one gold point on the
// outer wave is the detection. HEXART app-icon construction (brandbook 1.3, ch. 11): Onyx plate 896 on a 1024
// canvas, top-right corner cut at 30 degrees, white drawing, one gold accent under 8 % of the plate.

import { mkdirSync, writeFileSync } from "node:fs";
import { join, dirname } from "node:path";
import { encodeIco, encodePng } from "../src/platform/icon-codec.ts";

const ONYX = "#0A0A0C";
const SLATE = "#24242A";
const WHITE = "#FFFFFF";
const GOLD = "#D1AE53";
const RED = "#FF4B4B";

type Pt = [number, number];
type Shape =
  | { kind: "poly"; pts: Pt[]; color: string }
  | { kind: "polyStroke"; pts: Pt[]; width: number; color: string }
  | { kind: "sector"; cx: number; cy: number; r: number; a0: number; a1: number; color: string }
  | { kind: "arc"; cx: number; cy: number; r: number; width: number; a0: number; a1: number; color: string }
  | { kind: "disc"; cx: number; cy: number; r: number; color: string }
  | { kind: "ring"; cx: number; cy: number; r: number; width: number; color: string };

interface Drawing {
  name: string;
  canvas: number;
  shapes: Shape[];
}

type DotState = "ok" | "warn" | "alert";

interface MarkSpec {
  plate: Pt[] | "square";
  edge: number; // Slate edge width, 0 = none
  origin: Pt; // sensor point = lower-left corner of the mark field
  sensor: number; // quarter-disc radius
  arcs: number[]; // centre-line radii
  line: number;
  dotAngle: number; // degrees above horizontal, on the outer arc
  dot: number; // gold dot radius
  gap: number; // Onyx gap around the dot
}

function mark(spec: MarkSpec, canvas: number, state: DotState = "ok", scale = 1): Shape[] {
  const out: Shape[] = [];
  if (spec.plate === "square") out.push({ kind: "poly", pts: [[0, 0], [canvas, 0], [canvas, canvas], [0, canvas]], color: ONYX });
  else {
    out.push({ kind: "poly", pts: spec.plate, color: ONYX });
    if (spec.edge > 0) out.push({ kind: "polyStroke", pts: spec.plate, width: spec.edge, color: SLATE });
  }
  // Optional scaling around the canvas centre (maskable / apple-touch variants).
  const c = canvas / 2;
  const tx = (x: number) => c + (x - c) * scale;
  const ty = (y: number) => c + (y - c) * scale;
  const [ox, oy] = spec.origin;
  const cx = tx(ox);
  const cy = ty(oy);
  out.push({ kind: "sector", cx, cy, r: spec.sensor * scale, a0: 0, a1: 90, color: WHITE });
  for (const r of spec.arcs) out.push({ kind: "arc", cx, cy, r: r * scale, width: spec.line * scale, a0: 0, a1: 90, color: WHITE });
  const outer = spec.arcs[spec.arcs.length - 1]!;
  const a = (spec.dotAngle * Math.PI) / 180;
  const dx = cx + Math.cos(a) * outer * scale;
  const dy = cy - Math.sin(a) * outer * scale;
  const dotR = spec.dot * scale;
  out.push({ kind: "disc", cx: dx, cy: dy, r: (spec.gap + (state === "alert" ? spec.dot * 0.2 : 0)) * scale, color: ONYX });
  if (state === "ok") out.push({ kind: "disc", cx: dx, cy: dy, r: dotR, color: GOLD });
  else if (state === "warn") {
    const w = Math.max(dotR * 0.45, 1);
    out.push({ kind: "ring", cx: dx, cy: dy, r: dotR + w * 0.1, width: w, color: GOLD });
  } else out.push({ kind: "disc", cx: dx, cy: dy, r: dotR * 1.2, color: RED });
  return out;
}

// ---------------------------------------------------------------- the four drawings (master, 64, 32, 16)

const MASTER: MarkSpec = {
  plate: [[64, 64], [738.3, 64], [960, 192], [960, 960], [64, 960]],
  edge: 12,
  origin: [192, 832],
  sensor: 152,
  arcs: [272, 416, 560],
  line: 48,
  dotAngle: 45,
  dot: 54,
  gap: 84,
};
const D64: MarkSpec = {
  plate: [[4, 4], [46.1, 4], [60, 12], [60, 60], [4, 60]],
  edge: 0,
  origin: [12, 52],
  sensor: 10,
  arcs: [17.5, 26.5, 35.5],
  line: 3,
  dotAngle: 45,
  dot: 4,
  gap: 6,
};
const D32: MarkSpec = {
  plate: [[1, 1], [24, 1], [31, 5], [31, 31], [1, 31]],
  edge: 0,
  origin: [5, 27],
  sensor: 4,
  arcs: [9, 15, 21],
  line: 2,
  dotAngle: 45,
  dot: 2.6,
  gap: 4,
};
const D16: MarkSpec = {
  plate: [[0, 0], [12, 0], [16, 2.31], [16, 16], [0, 16]],
  edge: 0,
  origin: [2, 14],
  sensor: 3,
  arcs: [7, 11],
  line: 2,
  dotAngle: 45,
  dot: 2,
  gap: 3,
};

const drawings = {
  master: (s: DotState = "ok"): Drawing => ({ name: "master", canvas: 1024, shapes: mark(MASTER, 1024, s) }),
  d64: (s: DotState = "ok"): Drawing => ({ name: "64", canvas: 64, shapes: mark(D64, 64, s) }),
  d32: (s: DotState = "ok"): Drawing => ({ name: "32", canvas: 32, shapes: mark(D32, 32, s) }),
  d16: (s: DotState = "ok"): Drawing => ({ name: "16", canvas: 16, shapes: mark(D16, 16, s) }),
  /** Full Onyx square, mark at 0.75 around the centre (PWA maskable, apple-touch). */
  square: (): Drawing => ({ name: "maskable", canvas: 1024, shapes: mark({ ...MASTER, plate: "square", edge: 0, origin: [192 + 16, 832 - 16] }, 1024, "ok", 0.75) }),
};

// ---------------------------------------------------------------- SVG

const f = (n: number) => String(Math.round(n * 100) / 100);

function arcPath(cx: number, cy: number, r: number, a0: number, a1: number): string {
  const p = (deg: number): Pt => [cx + Math.cos((deg * Math.PI) / 180) * r, cy - Math.sin((deg * Math.PI) / 180) * r];
  const [sx, sy] = p(a1);
  const [ex, ey] = p(a0);
  return `M${f(sx)} ${f(sy)}A${f(r)} ${f(r)} 0 ${a1 - a0 > 180 ? 1 : 0} 1 ${f(ex)} ${f(ey)}`;
}

function toSvg(d: Drawing, title: string): string {
  const polyD = (pts: Pt[]) => "M" + pts.map(([x, y]) => `${f(x)} ${f(y)}`).join("L") + "Z";
  const body = d.shapes
    .map((s) => {
      switch (s.kind) {
        case "poly":
          return `<path d="${polyD(s.pts)}" fill="${s.color}"/>`;
        case "polyStroke":
          return `<path d="${polyD(s.pts)}" fill="none" stroke="${s.color}" stroke-width="${f(s.width)}"/>`;
        case "sector":
          return `<path d="M${f(s.cx)} ${f(s.cy)}L${arcPath(s.cx, s.cy, s.r, s.a0, s.a1).slice(1)}Z" fill="${s.color}"/>`;
        case "arc":
          return `<path d="${arcPath(s.cx, s.cy, s.r, s.a0, s.a1)}" fill="none" stroke="${s.color}" stroke-width="${f(s.width)}"/>`;
        case "disc":
          return `<circle cx="${f(s.cx)}" cy="${f(s.cy)}" r="${f(s.r)}" fill="${s.color}"/>`;
        case "ring":
          return `<circle cx="${f(s.cx)}" cy="${f(s.cy)}" r="${f(s.r)}" fill="none" stroke="${s.color}" stroke-width="${f(s.width)}"/>`;
      }
    })
    .join("\n  ");
  return `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 ${d.canvas} ${d.canvas}" width="${d.canvas}" height="${d.canvas}">\n  <title>${title}</title>\n  ${body}\n</svg>\n`;
}

// ---------------------------------------------------------------- rasteriser (4x4 supersampling)

function hex(c: string): [number, number, number] {
  return [parseInt(c.slice(1, 3), 16), parseInt(c.slice(3, 5), 16), parseInt(c.slice(5, 7), 16)];
}

function angleOk(dx: number, dy: number, a0: number, a1: number): boolean {
  let a = (Math.atan2(-dy, dx) * 180) / Math.PI;
  if (a < 0) a += 360;
  return a >= a0 - 1e-9 && a <= a1 + 1e-9;
}

function inPoly(x: number, y: number, pts: Pt[]): boolean {
  let inside = false;
  for (let i = 0, j = pts.length - 1; i < pts.length; j = i++) {
    const [xi, yi] = pts[i]!;
    const [xj, yj] = pts[j]!;
    if (yi > y !== yj > y && x < ((xj - xi) * (y - yi)) / (yj - yi) + xi) inside = !inside;
  }
  return inside;
}

function segDist(x: number, y: number, a: Pt, b: Pt): number {
  const [ax, ay] = a;
  const [bx, by] = b;
  const dx = bx - ax;
  const dy = by - ay;
  const t = Math.max(0, Math.min(1, ((x - ax) * dx + (y - ay) * dy) / (dx * dx + dy * dy)));
  return Math.hypot(x - ax - t * dx, y - ay - t * dy);
}

function covers(s: Shape, x: number, y: number): boolean {
  switch (s.kind) {
    case "poly":
      return inPoly(x, y, s.pts);
    case "polyStroke": {
      for (let i = 0; i < s.pts.length; i++) if (segDist(x, y, s.pts[i]!, s.pts[(i + 1) % s.pts.length]!) <= s.width / 2) return true;
      return false;
    }
    case "sector": {
      const dx = x - s.cx;
      const dy = y - s.cy;
      return dx * dx + dy * dy <= s.r * s.r && angleOk(dx, dy, s.a0, s.a1);
    }
    case "arc": {
      const dx = x - s.cx;
      const dy = y - s.cy;
      return Math.abs(Math.hypot(dx, dy) - s.r) <= s.width / 2 && angleOk(dx, dy, s.a0, s.a1);
    }
    case "disc":
      return (x - s.cx) ** 2 + (y - s.cy) ** 2 <= s.r * s.r;
    case "ring":
      return Math.abs(Math.hypot(x - s.cx, y - s.cy) - s.r) <= s.width / 2;
  }
}

function bbox(s: Shape): [number, number, number, number] {
  switch (s.kind) {
    case "poly":
    case "polyStroke": {
      const pad = s.kind === "polyStroke" ? s.width / 2 : 0;
      const xs = s.pts.map((p) => p[0]);
      const ys = s.pts.map((p) => p[1]);
      return [Math.min(...xs) - pad, Math.min(...ys) - pad, Math.max(...xs) + pad, Math.max(...ys) + pad];
    }
    case "arc":
    case "ring": {
      const r = s.r + s.width / 2;
      return [s.cx - r, s.cy - r, s.cx + r, s.cy + r];
    }
    default:
      return [s.cx - s.r, s.cy - s.r, s.cx + s.r, s.cy + s.r];
  }
}

export function rasterize(d: Drawing, size: number, ss = 4): Uint8Array {
  const out = new Uint8Array(size * size * 4);
  const k = d.canvas / size;
  const shapes = d.shapes.map((s) => ({ s, b: bbox(s), rgb: hex(s.color) }));
  const n = ss * ss;
  for (let py = 0; py < size; py++) {
    for (let px = 0; px < size; px++) {
      let r = 0;
      let g = 0;
      let b = 0;
      let a = 0;
      for (let sy = 0; sy < ss; sy++) {
        for (let sx = 0; sx < ss; sx++) {
          const x = (px + (sx + 0.5) / ss) * k;
          const y = (py + (sy + 0.5) / ss) * k;
          let hit: [number, number, number] | null = null;
          for (const { s, b: bb, rgb } of shapes) {
            if (x < bb[0] || x > bb[2] || y < bb[1] || y > bb[3]) continue;
            if (covers(s, x, y)) hit = rgb;
          }
          if (hit) {
            r += hit[0];
            g += hit[1];
            b += hit[2];
            a += 1;
          }
        }
      }
      const o = (py * size + px) * 4;
      if (a > 0) {
        out[o] = Math.round(r / a);
        out[o + 1] = Math.round(g / a);
        out[o + 2] = Math.round(b / a);
        out[o + 3] = Math.round((a / n) * 255);
      }
    }
  }
  return out;
}

/** Share of plate area covered by gold in the master (brand limit 8 %). */
function goldShare(): number {
  const d = drawings.master();
  const size = 512;
  const px = rasterize(d, size, 2);
  let gold = 0;
  let plate = 0;
  for (let i = 0; i < px.length; i += 4) {
    if (px[i + 3]! < 128) continue;
    plate++;
    if (Math.abs(px[i]! - 0xd1) < 8 && Math.abs(px[i + 1]! - 0xae) < 8 && Math.abs(px[i + 2]! - 0x53) < 8) gold++;
  }
  return gold / plate;
}

// ---------------------------------------------------------------- output

function pickDrawing(size: number, state: DotState = "ok"): Drawing {
  if (size <= 20) return drawings.d16(state);
  if (size <= 40) return drawings.d32(state);
  if (size <= 64) return drawings.d64(state);
  return drawings.master(state);
}

function png(size: number, d: Drawing = pickDrawing(size)): Uint8Array {
  return encodePng(size, size, rasterize(d, size));
}

function main(): void {
  const dir = join(dirname(import.meta.dir), "assets", "icon");
  mkdirSync(dir, { recursive: true });
  const write = (name: string, data: Uint8Array | string) => writeFileSync(join(dir, name), data);

  write("icon.svg", toSvg(drawings.master(), "Czujka"));
  write("icon-64.svg", toSvg(drawings.d64(), "Czujka 64"));
  write("icon-32.svg", toSvg(drawings.d32(), "Czujka 32"));
  write("icon-16.svg", toSvg(drawings.d16(), "Czujka 16"));
  write("icon-maskable.svg", toSvg(drawings.square(), "Czujka maskable"));

  for (const size of [16, 24, 32, 48, 64, 128, 192, 256, 512]) write(`icon-${size}.png`, png(size));
  write("icon-180.png", png(180, drawings.square())); // apple-touch: full square, no transparency
  write("icon-maskable-512.png", png(512, drawings.square()));

  const icoSizes = [16, 24, 32, 48, 64, 256];
  write("icon.ico", encodeIco(icoSizes.map((size) => ({ size, png: png(size) }))));
  for (const state of ["ok", "warn", "alert"] as const) {
    const sizes = [16, 20, 24, 32];
    write(`tray-${state}.ico`, encodeIco(sizes.map((size) => ({ size, png: png(size, pickDrawing(size, state)) }))));
    write(`tray-${state}-32.png`, png(32, pickDrawing(32, state)));
  }
  console.error(`[make-icons] written to ${dir}; gold share of plate ${(goldShare() * 100).toFixed(2)} %`);
}

if (import.meta.main) main();
