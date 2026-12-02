// GitHub Actions workflows, Dockerfiles, compose files and runtime version files
// (.nvmrc, .node-version, .python-version, .tool-versions, runtime.txt).

import type { Component } from "../../core/types.ts";
import { FormatError } from "../formats/jsonc.ts";
import { parseYaml } from "../formats/yaml.ts";
import { comp, IMAGE_ECOSYSTEM, out, recordOf, runtime, strOf, versionFromSpec, type ParseOutput, type ParserDef } from "./common.ts";
import { deriveFromImage, parseImageRef } from "./images.ts";

// ---------------------------------------------------------------- images

/** Image component plus the runtimes and OS its name reveals. */
export function imageComponents(ref: string, rel: string): Component[] {
  const img = parseImageRef(ref);
  if (!img || img.name === "scratch") return [];
  const version = img.tag && !img.tag.includes("$") ? img.tag : null;
  const spec = version ? null : img.digest ? `@${img.digest}`.slice(0, 120) : img.tag ? img.tag : "latest";
  const comps = [comp(IMAGE_ECOSYSTEM, img.name, rel, { version, spec, kind: "image", direct: true })];
  for (const d of deriveFromImage(img)) comps.push(runtime(d.product, rel, d.version, null, d.kind));
  return comps;
}

// ---------------------------------------------------------------- GitHub Actions

const SHA_RE = /^[0-9a-f]{40}$/i;
const VERSIONISH = /^v?\d+(\.\d+){0,2}([-+][0-9A-Za-z.-]+)?$/;

export function parseWorkflow(content: string, rel: string): ParseOutput {
  // line based on purpose: the "# v4.1.1" comment after a SHA pin carries the version
  const comps: Component[] = [];
  for (const line of content.split(/\r?\n/)) {
    const m = /^\s*(?:-\s+)?uses\s*:\s*(["']?)([^\s"'#]+)\1\s*(?:#\s*(.*))?$/.exec(line);
    if (!m) continue;
    const target = m[2]!;
    if (target.startsWith("./") || target.startsWith(".\\")) continue;
    if (target.startsWith("docker://")) {
      comps.push(...imageComponents(target.slice("docker://".length), rel));
      continue;
    }
    const at = target.lastIndexOf("@");
    if (at <= 0) continue;
    const path = target.slice(0, at).split("/");
    if (path.length < 2 || !path[0] || !path[1]) continue;
    const name = `${path[0]}/${path[1]}`;
    const ref = target.slice(at + 1);
    let version: string | null = null;
    if (SHA_RE.test(ref)) {
      const c = /^v?\d+(\.\d+){0,2}\b/.exec((m[3] ?? "").trim().replace(/^(tag|version|ratchet:[^@]+@)\s*[:=]?\s*/i, ""));
      version = c ? c[0] : null;
    } else if (VERSIONISH.test(ref)) version = ref;
    comps.push(comp("GitHub Actions", name, rel, { version, spec: version ? null : ref, kind: "action", direct: true }));
  }
  return out(comps);
}

// ---------------------------------------------------------------- Dockerfile

/** Logical instructions with continuations joined; returns [instruction, args, line]. */
export function dockerInstructions(content: string): Array<{ op: string; args: string; line: number }> {
  const lines = content.split(/\r?\n/);
  const outList: Array<{ op: string; args: string; line: number }> = [];
  let escape = "\\";
  let buf = "";
  let start = 0;
  for (let i = 0; i < lines.length; i++) {
    const raw = lines[i]!;
    const t = raw.trim();
    if (!buf) {
      const dir = /^#\s*escape\s*=\s*(\S)/i.exec(t);
      if (dir && outList.length === 0) escape = dir[1]!;
      if (!t || t.startsWith("#")) continue;
      start = i + 1;
    } else if (t.startsWith("#")) continue;
    if (t.endsWith(escape)) {
      buf += t.slice(0, -1) + " ";
      continue;
    }
    buf += t;
    const m = /^(\w+)\s*(.*)$/s.exec(buf);
    if (m) outList.push({ op: m[1]!.toUpperCase(), args: m[2]!.trim(), line: start });
    buf = "";
  }
  if (buf) {
    const m = /^(\w+)\s*(.*)$/s.exec(buf);
    if (m) outList.push({ op: m[1]!.toUpperCase(), args: m[2]!.trim(), line: start });
  }
  return outList;
}

function substitute(s: string, vars: Map<string, string>): string {
  return s.replace(/\$\{([A-Za-z_]\w*)(?:(:?)-([^}]*))?\}|\$([A-Za-z_]\w*)/g, (m, a: string | undefined, colon: string | undefined, def: string | undefined, b: string | undefined) => {
    const v = vars.get((a ?? b)!);
    if (def !== undefined) return colon === ":" ? v || def : v !== undefined ? v : def;
    return v || m;
  });
}

export function parseDockerfile(content: string, rel: string): ParseOutput {
  const vars = new Map<string, string>();
  const stages = new Set<string>();
  const comps: Component[] = [];
  for (const ins of dockerInstructions(content)) {
    if (ins.op === "ARG") {
      const m = /^([A-Za-z_]\w*)(?:=(.*))?$/.exec(ins.args);
      if (m && m[2] !== undefined) vars.set(m[1]!, m[2]!.replace(/^["']|["']$/g, ""));
      else if (m && !vars.has(m[1]!)) vars.set(m[1]!, "");
      continue;
    }
    if (ins.op !== "FROM") continue;
    const toks = ins.args.split(/\s+/).filter((t) => !t.startsWith("--"));
    const image = toks[0];
    if (!image) continue;
    const asIdx = toks.findIndex((t) => t.toLowerCase() === "as");
    const ref = substitute(image, vars);
    if (!stages.has(ref.toLowerCase())) comps.push(...imageComponents(ref, rel));
    if (asIdx > 0 && toks[asIdx + 1]) stages.add(toks[asIdx + 1]!.toLowerCase());
  }
  return out(comps);
}

// ---------------------------------------------------------------- docker-compose

export function parseCompose(content: string, rel: string): ParseOutput {
  const comps: Component[] = [];
  const env = (s: string) => s.replace(/\$\{([A-Za-z_]\w*)(?::?-([^}]*))?\}/g, (m, _k: string, def: string | undefined) => def ?? m);
  let services: Record<string, unknown> | null = null;
  try {
    services = recordOf(recordOf(parseYaml(content))?.services);
  } catch (e) {
    // an alias or merge bomb is hostile, not merely unusual: reported as unreadable, never read line by line (U-22)
    if (e instanceof FormatError && (e.reason === "too_many_nodes" || e.reason === "non_scalar_key")) throw e;
    services = null;
  }
  if (services) {
    for (const svc of Object.values(services)) {
      const image = strOf(recordOf(svc)?.image);
      if (image) comps.push(...imageComponents(env(image), rel));
    }
    return out(comps);
  }
  // fallback for files the YAML reader does not understand. Blanks only, never "\s": with /m, "^\s+" ran
  // across line breaks from every line start, O(n²) on a file of blank lines (security review S-07).
  for (const m of content.matchAll(/^[ \t]{1,200}image[ \t]{0,20}:[ \t]{0,20}["']?([^\s"'#]{1,500})/gm)) comps.push(...imageComponents(env(m[1]!), rel));
  if (!comps.length) throw new Error("no_services");
  return out(comps);
}

// ---------------------------------------------------------------- runtime version files

const NODE_LTS: Record<string, string> = { argon: "4", boron: "6", carbon: "8", dubnium: "10", erbium: "12", fermium: "14", gallium: "16", hydrogen: "18", iron: "20", jod: "22", krypton: "24" };

function nodeVersion(raw: string): { version: string | null; spec: string } {
  const t = raw.trim();
  const lts = /^lts\/([a-z]+)$/i.exec(t);
  if (lts && NODE_LTS[lts[1]!.toLowerCase()]) return { version: NODE_LTS[lts[1]!.toLowerCase()]!, spec: t };
  return { version: versionFromSpec(t), spec: t };
}

export function parseNodeVersionFile(content: string, rel: string): ParseOutput {
  const first = content.split(/\r?\n/).map((l) => l.replace(/#.*/, "").trim()).find(Boolean);
  if (!first) return out();
  const v = nodeVersion(first);
  return out([runtime("nodejs", rel, v.version, v.spec)]);
}

export function parsePythonVersionFile(content: string, rel: string): ParseOutput {
  const comps: Component[] = [];
  for (const l of content.split(/\r?\n/)) {
    const t = l.replace(/#.*/, "").trim();
    const m = /^(?:python-?|cpython-)?(\d+\.\d+(?:\.\d+)?)/i.exec(t);
    if (m) comps.push(runtime("python", rel, m[1]!));
  }
  return out(comps);
}

const ASDF_TOOLS: Record<string, string> = {
  nodejs: "nodejs", node: "nodejs", python: "python", ruby: "ruby", golang: "go", go: "go", php: "php", erlang: "erlang", elixir: "elixir",
  deno: "deno", bun: "bun", rust: "rust", dotnet: "dotnet", "dotnet-core": "dotnet", terraform: "terraform", kubectl: "kubernetes",
  postgres: "postgresql", postgresql: "postgresql", redis: "redis", mysql: "mysql", nginx: "nginx", perl: "perl", gradle: "gradle", maven: "apache-maven",
  yarn: "yarn", pnpm: "pnpm",
};

function javaProduct(v: string): { product: string; version: string | null } {
  const lower = v.toLowerCase();
  const num = /(\d+(?:\.\d+){0,2})/.exec(lower)?.[1] ?? null;
  const product = lower.startsWith("temurin") || lower.startsWith("adoptopenjdk")
    ? "eclipse-temurin"
    : lower.startsWith("corretto")
      ? "amazon-corretto"
      : lower.startsWith("zulu")
        ? "azul-zulu"
        : lower.startsWith("microsoft")
          ? "microsoft-build-of-openjdk"
          : lower.startsWith("oracle")
            ? "oracle-jdk"
            : lower.startsWith("openjdk")
              ? "openjdk-builds-from-oracle"
              : "java";
  return { product, version: num };
}

export function parseToolVersions(content: string, rel: string): ParseOutput {
  const comps: Component[] = [];
  for (const l of content.split(/\r?\n/)) {
    const [tool, ...versions] = l.replace(/#.*/, "").trim().split(/\s+/);
    if (!tool || !versions.length) continue;
    for (const v of versions) {
      if (v === "system" || v.startsWith("ref:") || v.startsWith("path:")) continue;
      if (tool === "java") {
        const j = javaProduct(v);
        comps.push(runtime(j.product, rel, j.version, v));
        continue;
      }
      const product = ASDF_TOOLS[tool.toLowerCase()];
      if (!product) continue;
      const version = product === "nodejs" ? nodeVersion(v).version : versionFromSpec(v.replace(/^(python|ruby|go)-?/, ""));
      comps.push(runtime(product, rel, version, v));
    }
  }
  return out(comps);
}

export function parseRuntimeTxt(content: string, rel: string): ParseOutput {
  const t = content.trim();
  const m = /^(python|pypy\d*|ruby|php|node(?:js)?)-?(\d+(?:\.\d+){0,2})/i.exec(t);
  if (!m) return out();
  const tool = m[1]!.toLowerCase();
  const product = tool.startsWith("python") ? "python" : tool.startsWith("pypy") ? "pypy" : tool.startsWith("node") ? "nodejs" : tool;
  return out([runtime(product, rel, m[2]!)]);
}

const isWorkflow = (_b: string, rel: string) => /(^|\/)\.github\/workflows\/[^/]+\.ya?ml$/i.test(rel) || /(^|\/)\.github\/actions\/.+\/action\.ya?ml$/i.test(rel);
export const isDockerfile = (b: string) => /^(Dockerfile|Containerfile)([._-].*)?$/i.test(b) || /\.(dockerfile|containerfile)$/i.test(b);
export const isCompose = (b: string) => /^(docker-)?compose([._-].*)?\.ya?ml$/i.test(b);

export const infraParsers: ParserDef[] = [
  { id: "actions.workflow", pattern: ".github/workflows/*.yml", ecosystem: "GitHub Actions", kind: "config", role: "manifest", match: isWorkflow, parse: parseWorkflow },
  { id: "docker.dockerfile", pattern: "Dockerfile*", ecosystem: null, kind: "config", role: "manifest", match: isDockerfile, parse: parseDockerfile },
  { id: "docker.compose", pattern: "docker-compose*.yml", ecosystem: null, kind: "config", role: "manifest", match: isCompose, parse: parseCompose },
  { id: "runtime.nvmrc", pattern: ".nvmrc", ecosystem: null, kind: "config", role: "manifest", match: (b) => b === ".nvmrc" || b === ".node-version", parse: parseNodeVersionFile },
  { id: "runtime.python-version", pattern: ".python-version", ecosystem: null, kind: "config", role: "manifest", match: (b) => b === ".python-version", parse: parsePythonVersionFile },
  { id: "runtime.tool-versions", pattern: ".tool-versions", ecosystem: null, kind: "config", role: "manifest", match: (b) => b === ".tool-versions", parse: parseToolVersions },
  { id: "runtime.runtime-txt", pattern: "runtime.txt", ecosystem: null, kind: "config", role: "manifest", match: (b) => b === "runtime.txt", parse: parseRuntimeTxt },
];
