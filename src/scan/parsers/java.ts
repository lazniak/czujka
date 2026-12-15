// Maven: pom.xml (with properties and local parents, never downloaded), gradle.lockfile,
// build.gradle(.kts) simple declarations and gradle/libs.versions.toml version catalogs.

import type { Component, ScanWarning } from "../../core/types.ts";
import { parseToml } from "../formats/toml.ts";
import { kid, kids, kidText, parseXml, type XmlElement } from "../formats/xml.ts";
import { RegistryNotes } from "../registries.ts";
import { comp, directSpec, dirname, joinRel, out, recordOf, strOf, Unresolved, type ParseContext, type ParseOutput, type ParserDef } from "./common.ts";

const ECO = "Maven";
const MAX_PARENTS = 5;
const MAX_PROP_ROUNDS = 10;

const isTestScope = (scope: string | null) => scope === "test";

/** Exact Maven version or null for ranges ("[1.0,2.0)") and unresolved properties. */
function mavenExact(v: string): string | null {
  const t = v.trim();
  if (!t || /[[\](),$]/.test(t) || /\s/.test(t)) return null;
  return t;
}

// ---------------------------------------------------------------- pom.xml

interface PomModel {
  props: Map<string, string>;
  managed: Map<string, string>;
}

function interpolate(v: string, props: Map<string, string>): string {
  let cur = v;
  for (let i = 0; i < MAX_PROP_ROUNDS && cur.includes("${"); i++) {
    const next = cur.replace(/\$\{([^}]{1,200})\}/g, (m, k: string) => props.get(k) ?? m);
    if (next === cur) break;
    cur = next;
  }
  return cur;
}

/** Collects properties and dependencyManagement of a pom and its local parents (child wins). */
function loadModel(root: XmlElement, rel: string, ctx: ParseContext, warnings: ScanWarning[]): PomModel {
  const chain: Array<{ el: XmlElement; rel: string }> = [{ el: root, rel }];
  let cur = root;
  let curRel = rel;
  for (let i = 0; i < MAX_PARENTS; i++) {
    const parent = kid(cur, "parent");
    if (!parent) break;
    const relPath = kidText(parent, "relativePath");
    if (relPath === "") break; // explicit empty relativePath: parent only in a repository
    let target = joinRel(dirname(curRel), relPath ?? "../pom.xml");
    if (target && !target.endsWith(".xml")) target = joinRel(target, "pom.xml");
    if (!target || target === curRel) break;
    const text = ctx.read(target);
    if (text === null) break;
    let el: XmlElement;
    try {
      el = parseXml(text);
    } catch {
      warnings.push({ code: "manifest.parent_unreadable", file: rel, detail: target.slice(0, 200) });
      break;
    }
    // only follow when the file is really the declared parent
    const aid = kidText(el, "artifactId");
    if (aid && kidText(parent, "artifactId") && aid !== kidText(parent, "artifactId")) break;
    chain.push({ el, rel: target });
    cur = el;
    curRel = target;
  }
  const props = new Map<string, string>();
  const managed = new Map<string, string>();
  // oldest ancestor first, so children override
  for (const { el } of [...chain].reverse()) {
    const parent = kid(el, "parent");
    const gid = kidText(el, "groupId") ?? kidText(parent, "groupId");
    const ver = kidText(el, "version") ?? kidText(parent, "version");
    if (gid) props.set("project.groupId", gid).set("pom.groupId", gid).set("groupId", gid);
    if (ver) props.set("project.version", ver).set("pom.version", ver).set("version", ver);
    const aid = kidText(el, "artifactId");
    if (aid) props.set("project.artifactId", aid);
    if (parent) {
      const pv = kidText(parent, "version");
      const pg = kidText(parent, "groupId");
      if (pv) props.set("project.parent.version", pv).set("parent.version", pv);
      if (pg) props.set("project.parent.groupId", pg);
    }
    for (const p of kid(el, "properties")?.children ?? []) props.set(p.name, p.text);
  }
  for (const { el } of [...chain].reverse()) {
    for (const d of kids(kid(kid(el, "dependencyManagement"), "dependencies"), "dependency")) {
      const g = interpolate(kidText(d, "groupId") ?? "", props);
      const a = interpolate(kidText(d, "artifactId") ?? "", props);
      const v = kidText(d, "version");
      if (g && a && v && kidText(d, "scope") !== "import") managed.set(`${g}:${a}`, interpolate(v, props));
    }
  }
  return { props, managed };
}

export function parsePom(content: string, rel: string, ctx: ParseContext): ParseOutput {
  const root = parseXml(content);
  if (root.name !== "project") throw new Error("not_a_pom");
  const warnings: ScanWarning[] = [];
  const model = loadModel(root, rel, ctx, warnings);
  const comps: Component[] = [];
  const deps = [...kids(kid(root, "dependencies"), "dependency")];
  for (const prof of kids(kid(root, "profiles"), "profile")) deps.push(...kids(kid(prof, "dependencies"), "dependency"));
  const un = new Unresolved();
  for (const d of deps) {
    const g = interpolate(kidText(d, "groupId") ?? "", model.props);
    const a = interpolate(kidText(d, "artifactId") ?? "", model.props);
    if (!g || !a) continue;
    // a coordinate built from a property the reader cannot resolve (profile, settings.xml, -D): unseen (U-13)
    if (g.includes("${") || a.includes("${")) {
      un.unnamed++;
      continue;
    }
    const scope = kidText(d, "scope");
    if (scope === "import") continue;
    // system scope: a jar from a path on disk, on the classpath like any other (U-13)
    if (scope === "system") {
      comps.push(comp(ECO, `${g}:${a}`, rel, { spec: directSpec("file"), direct: true }));
      continue;
    }
    const raw = kidText(d, "version") ?? model.managed.get(`${g}:${a}`) ?? null;
    const v = raw === null ? null : interpolate(raw, model.props);
    const version = v ? mavenExact(v) : null;
    comps.push(comp(ECO, `${g}:${a}`, rel, { version, spec: version ? null : v, direct: true, dev: isTestScope(scope) }));
  }
  // <modules>: read by the scan when they lie in a skipped folder (T-05 b), counted when outside the root
  const modules = [...kids(kid(root, "modules"), "module")];
  for (const prof of kids(kid(root, "profiles"), "profile")) modules.push(...kids(kid(prof, "modules"), "module"));
  for (const m of modules) {
    const t = (m.text ?? "").trim();
    if (t) un.local(dirname(rel), t.replace(/[\\/]?pom\.xml$/i, "") || ".", ["pom.xml"]);
  }
  warnings.push(...un.warnings(rel));
  // <repositories> and <pluginRepositories> outside Maven Central (U-20): informational, the coordinates are still
  // checked against the Maven data; <distributionManagement> is where the project publishes, not where it installs from
  const notes = new RegistryNotes(rel, "Maven");
  for (const el of [root, ...kids(kid(root, "profiles"), "profile")]) {
    for (const r of kids(kid(el, "repositories"), "repository")) notes.add("repository", interpolate(kidText(r, "url") ?? "", model.props));
    for (const r of kids(kid(el, "pluginRepositories"), "pluginRepository")) notes.add("repository", interpolate(kidText(r, "url") ?? "", model.props));
  }
  warnings.push(...notes.warnings);
  return out(comps, warnings, un.refs);
}

// ---------------------------------------------------------------- gradle.lockfile

const TEST_CONF = /^(test|androidTest|integrationTest|testFixtures|functionalTest|jmh)/i;

export function parseGradleLockfile(content: string, rel: string): ParseOutput {
  const comps: Component[] = [];
  for (const raw of content.split(/\r?\n/)) {
    const line = raw.trim();
    if (!line || line.startsWith("#") || line.startsWith("empty=")) continue;
    const m = /^([^:\s]+):([^:\s]+):([^=\s]+)=(.*)$/.exec(line);
    if (!m) continue;
    const confs = m[4]!.split(",").map((s) => s.trim()).filter(Boolean);
    const dev = confs.length > 0 && confs.every((c) => TEST_CONF.test(c));
    comps.push(comp(ECO, `${m[1]}:${m[2]}`, rel, { version: m[3]!, dev }));
  }
  return out(comps);
}

// ---------------------------------------------------------------- build.gradle(.kts)

const GRADLE_CONF = "implementation|api|compile|compileOnly|runtimeOnly|runtime|annotationProcessor|kapt|ksp|classpath|testImplementation|testCompile|testCompileOnly|testRuntimeOnly|testRuntime|androidTestImplementation|debugImplementation|releaseImplementation|integrationTestImplementation|testFixturesImplementation|testFixturesApi";

/**
 * Replaces block comments with spaces (newlines kept), in one pass. The lazy regex /\/\*[\s\S]*?\*\// rescanned
 * to the end of the file for every unclosed "/*", which is O(n²) on a file full of them.
 */
export function blankBlockComments(content: string): string {
  const parts: string[] = [];
  let from = 0;
  for (;;) {
    const open = content.indexOf("/*", from);
    if (open < 0) break;
    const close = content.indexOf("*/", open + 2);
    if (close < 0) break; // unclosed: the rest stays as it is, like the regex did
    parts.push(content.slice(from, open), content.slice(open, close + 2).replace(/[^\n]/g, " "));
    from = close + 2;
  }
  parts.push(content.slice(from));
  return parts.join("");
}

/**
 * Properties from gradle.properties next to the build script and in every folder above it up to the scan root (the
 * root project's file applies to every subproject; the nearer file wins). Only key=value and key: value lines;
 * comments (# and !) and continued lines are skipped. Values that hold "$" are not used.
 */
export function gradleProperties(rel: string, ctx: ParseContext | undefined): Map<string, string> {
  const props = new Map<string, string>();
  if (!ctx) return props;
  let dir = dirname(rel);
  for (let i = 0; i < 32; i++) {
    const text = ctx.read(dir ? `${dir}/gradle.properties` : "gradle.properties");
    if (text !== null) {
      for (const raw of text.split(/\r?\n/).slice(0, 5000)) {
        const line = raw.trim();
        if (!line || line.startsWith("#") || line.startsWith("!") || line.endsWith("\\")) continue;
        const m = /^([A-Za-z_][\w.-]{0,80})\s*[=:]\s*(.{1,100})$/.exec(line);
        if (!m || m[2]!.includes("$")) continue;
        if (!props.has(m[1]!)) props.set(m[1]!, m[2]!.trim());
      }
    }
    if (!dir) break;
    dir = dirname(dir);
  }
  return props;
}

export function parseBuildGradle(content: string, rel: string, ctx?: ParseContext): ParseOutput {
  // strip comments, keep line structure
  const text = blankBlockComments(content).replace(/(^|[^:"'])\/\/.*$/gm, "$1");
  const vars = new Map<string, string>();
  const varRe = /(?:^|[;{\s])(?:(?:def|val|var|String)\s+|extra\[")?([A-Za-z_][\w.]{0,80})"?\]?[ \t]*(?::[ \t]*String[ \t]*)?=[ \t]*["']([^"'$\n]{1,100})["']/gm;
  let vm: RegExpExecArray | null;
  while ((vm = varRe.exec(text))) {
    const k = vm[1]!.replace(/^(ext|extra|project\.ext)\./, "");
    if (!vars.has(k)) vars.set(k, vm[2]!);
  }
  // set("name", "1.0") in kts extra blocks
  for (const m of text.matchAll(/\bset\(\s*"([\w.]+)"\s*,\s*"([^"$\n]{1,100})"\s*\)/g)) if (!vars.has(m[1]!)) vars.set(m[1]!, m[2]!);
  // gradle.properties of this folder and the folders above: used when the script itself does not set the name
  for (const [k, v] of gradleProperties(rel, ctx)) if (!vars.has(k)) vars.set(k, v);
  const resolve = (v: string): string | null => {
    const r = v.replace(/\$\{?([A-Za-z_][\w.]*)\}?/g, (m, k: string) => vars.get(k) ?? vars.get(k.replace(/^(project|rootProject|ext)\./, "")) ?? m);
    return r.includes("$") ? null : r;
  };
  const comps: Component[] = [];
  const push = (conf: string, g: string, a: string, v: string | null) => {
    if (!g || !a) return;
    const resolved = v ? resolve(v) : null;
    const version = resolved ? mavenExact(resolved.replace(/@.*$/, "")) : null;
    const dev = /^(test|androidTest|integrationTest|testFixtures)/.test(conf);
    comps.push(comp(ECO, `${g}:${a}`, rel, { version: version && !/[+]/.test(version) ? version : null, spec: version && !/[+]/.test(version) ? null : (v ?? "*"), direct: true, dev }));
  };
  // implementation("g:a:v"), implementation 'g:a:v', implementation(platform("g:a:v"))
  // Whitespace runs are bounded and never adjacent to another whitespace quantifier ("\s*\(?\s*" was O(k²) on
  // a long run of blanks after a configuration name).
  const strRe = new RegExp(`\\b(${GRADLE_CONF})\\s{0,100}(?:\\(\\s{0,100})?(?:(?:platform|enforcedPlatform)\\s{0,100}\\(\\s{0,100})?["']([^"':\\s]{1,300}):([^"':\\s]{1,300})(?::([^"'\\s]{1,300}))?["']`, "g");
  for (const m of text.matchAll(strRe)) {
    const v = m[4] ? m[4].split(":")[0]! : null;
    push(m[1]!, m[2]!, m[3]!, v);
  }
  // implementation group: 'g', name: 'a', version: 'v'  (Groovy map notation)
  const mapRe = new RegExp(`\\b(${GRADLE_CONF})\\s{0,100}(?:\\(\\s{0,100})?group\\s{0,100}[:=]\\s{0,100}["']([^"']{1,300})["']\\s{0,100},\\s{0,100}name\\s{0,100}[:=]\\s{0,100}["']([^"']{1,300})["'](?:\\s{0,100},\\s{0,100}version\\s{0,100}[:=]\\s{0,100}["']([^"']{1,300})["'])?`, "g");
  for (const m of text.matchAll(mapRe)) push(m[1]!, m[2]!, m[3]!, m[4] ?? null);
  // kotlin("stdlib") and kotlin("reflect", "1.9.0"): modules of org.jetbrains.kotlin
  const kotlinRe = new RegExp(`\\b(${GRADLE_CONF})\\s{0,100}\\(\\s{0,100}kotlin\\(\\s{0,100}"([\\w-]{1,100})"(?:\\s{0,100},\\s{0,100}"([^"\\n]{1,100})")?`, "g");
  for (const m of text.matchAll(kotlinRe)) push(m[1]!, "org.jetbrains.kotlin", `kotlin-${m[2]!}`, m[3] ?? null);
  // Declarations the simple reader does not understand (a variable, a function call) are counted: the list of
  // dependencies is then partial and the scan says so (manifest.partial, INCOMPLETE_WARNING_CODES).
  const unknown = countUnknownGradleDeclarations(text);
  const warnings: ScanWarning[] = unknown > 0 ? [{ code: "manifest.partial", file: rel, detail: `declarations:${unknown}` }] : [];
  // a file Gradle cannot compile (an unclosed block, string or comment) is not the list Gradle uses (U-29)
  const problem = gradleStructureProblem(content);
  if (problem) warnings.push({ code: "manifest.parse_failed", file: rel, detail: `gradle:${problem.reason}@${problem.line}` });
  warnings.push(...gradleRepositoryNotes(text, rel));
  return out(comps, warnings);
}

/**
 * First structural problem of a Groovy or Kotlin build script, or null (U-29): brackets that do not pair up, a string
 * or block comment never closed, a line break inside a one-line string, NUL characters (not a text file). One pass,
 * linear: strings ('…', "…", '''…''', """…"""), "${…}" inside double-quoted strings, // and /* *\/ comments. Slashy
 * strings (/…/) are not recognised (rare in build scripts).
 */
export function gradleStructureProblem(src: string): { reason: string; line: number } | null {
  if (src.includes("\u0000")) return { reason: "not_text", line: 1 };
  const stack: Array<{ close: string; line: number; resume?: string }> = [];
  let quote: string | null = null;
  let quoteLine = 0;
  let line = 1;
  const pairs: Record<string, string> = { "{": "}", "(": ")", "[": "]" };
  for (let i = 0; i < src.length; i++) {
    const c = src[i]!;
    if (c === "\n") line++;
    if (quote !== null) {
      if (c === "\\") {
        if (src[i + 1] === "\n") line++;
        i++;
      } else if (quote.length === 3 ? src.startsWith(quote, i) : c === quote) {
        i += quote.length - 1;
        quote = null;
      } else if (c === "\n" && quote.length === 1) return { reason: "unclosed_string", line: quoteLine };
      else if (c === "$" && src[i + 1] === "{" && quote[0] === '"') {
        stack.push({ close: "}", line, resume: quote });
        quote = null;
        i++;
      }
      continue;
    }
    if (c === "/" && src[i + 1] === "/") {
      const nl = src.indexOf("\n", i);
      if (nl < 0) break;
      i = nl - 1;
    } else if (c === "/" && src[i + 1] === "*") {
      const end = src.indexOf("*/", i + 2);
      if (end < 0) return { reason: "unclosed_comment", line };
      for (let k = i; k < end; k++) if (src[k] === "\n") line++;
      i = end + 1;
    } else if (c === '"' || c === "'") {
      quote = src.startsWith(c.repeat(3), i) ? c.repeat(3) : c;
      quoteLine = line;
      i += quote.length - 1;
    } else if (pairs[c]) stack.push({ close: pairs[c]!, line });
    else if (c === "}" || c === ")" || c === "]") {
      const top = stack.pop();
      if (!top || top.close !== c) return { reason: "unbalanced", line };
      if (top.resume) quote = top.resume;
    }
  }
  if (quote !== null) return { reason: "unclosed_string", line: quoteLine };
  if (stack.length) return { reason: "unbalanced", line: stack[stack.length - 1]!.line };
  return null;
}

// ---------------------------------------------------------------- Gradle repositories (U-20)

/** Most maven/ivy repository declarations one Gradle file is read for, and characters looked at per block. */
const MAX_REPO_DECLS = 200;
const MAX_REPO_BLOCK = 200_000;

/**
 * Index of the "}" closing the "{" at `open` (strings skipped, comments already blanked), or the end of the text
 * (at most MAX_REPO_BLOCK characters on).
 */
function blockEnd(text: string, open: number): number {
  let depth = 0;
  const stop = Math.min(text.length, open + MAX_REPO_BLOCK);
  for (let i = open; i < stop; i++) {
    const c = text[i]!;
    if (c === '"' || c === "'") {
      const close = text.indexOf(c, i + 1);
      const nl = text.indexOf("\n", i + 1);
      if (close < 0 || (nl >= 0 && nl < close)) continue;
      i = close;
    } else if (c === "{") depth++;
    else if (c === "}" && --depth === 0) return i;
  }
  return stop;
}

/**
 * manifest.custom_registry notes (informational, U-20) for repositories a Gradle build or settings file installs from:
 * maven { url "…" }, maven { url = uri("…") }, maven { setUrl("…") }, maven("…"), maven(url = "…") and the same for
 * ivy. mavenCentral(), google() and gradlePluginPortal() name the public repositories and give no note; repositories
 * inside publishing { } are where the project publishes, not a source. `text` has its comments blanked.
 */
export function gradleRepositoryNotes(text: string, rel: string): ScanWarning[] {
  const notes = new RegistryNotes(rel, "Maven");
  const publishing: Array<[number, number]> = [];
  for (const m of text.matchAll(/\bpublishing\s{0,100}\{/g)) {
    const open = m.index! + m[0].length - 1;
    publishing.push([open, blockEnd(text, open)]);
    if (publishing.length >= MAX_REPO_DECLS) break;
  }
  let n = 0;
  for (const m of text.matchAll(/\b(maven|ivy)\s{0,100}([{(])/g)) {
    if (++n > MAX_REPO_DECLS) break;
    if (publishing.some(([a, b]) => m.index! > a && m.index! < b)) continue;
    const open = m.index! + m[0].length - 1;
    const option = m[1] === "ivy" ? "ivy" : "repository";
    if (m[2] === "(") {
      const arg = /^\(\s{0,100}(?:url\s{0,100}=\s{0,100})?(?:uri\s{0,100}\(\s{0,100})?["']([^"'\n]{1,2000})["']/.exec(text.slice(open, open + 2400));
      if (arg) notes.add(option, arg[1]!);
      continue;
    }
    const body = text.slice(open, blockEnd(text, open));
    const url = /\b(?:url|setUrl)\s{0,100}(?:=\s{0,100}|\(\s{0,100})?(?:uri\s{0,100}\(\s{0,100})?["']([^"'\n]{1,2000})["']/.exec(body);
    if (url) notes.add(option, url[1]!);
  }
  return notes.warnings;
}

// ---------------------------------------------------------------- settings.gradle(.kts)

const GRADLE_BUILD_FILES = ["build.gradle", "build.gradle.kts"] as const;
const GRADLE_BUILD_AND_SETTINGS = [...GRADLE_BUILD_FILES, "settings.gradle", "settings.gradle.kts"] as const;
/** Arguments of one include statement read at most (characters), and include statements read at most. */
const MAX_INCLUDE_ARGS = 4000;
const MAX_INCLUDE_STATEMENTS = 5000;

/** Text of the arguments after "include": up to the matching ")" or, without one, to the end of the line (more lines after a trailing comma). */
function includeArgs(text: string, from: number): string {
  if (text[from] === "(") {
    let depth = 0;
    for (let i = from; i < text.length && i < from + MAX_INCLUDE_ARGS; i++) {
      if (text[i] === "(") depth++;
      else if (text[i] === ")" && --depth === 0) return text.slice(from + 1, i);
    }
    return text.slice(from + 1, from + MAX_INCLUDE_ARGS);
  }
  let end = from;
  for (;;) {
    const nl = text.indexOf("\n", end);
    const stop = nl < 0 ? text.length : nl;
    if (stop - from > MAX_INCLUDE_ARGS || nl < 0 || !/,\s*$/.test(text.slice(end, stop))) return text.slice(from, Math.min(stop, from + MAX_INCLUDE_ARGS));
    end = stop + 1;
  }
}

/**
 * settings.gradle(.kts): the subprojects of a Gradle build (include ":a:b" is folder a/b, includeFlat "x" is ../x,
 * project(":a").projectDir = file("dir") moves one) and included builds (includeBuild "path"). It lists no
 * dependencies: each folder is a ref to its build files, read by the scan when it lies in a skipped folder (T-05 b)
 * and counted as outside the root otherwise (manifest.partial "outside:<n>", never dropped: a lockfile here does not
 * lock another build). An include the simple reader cannot resolve (a variable, a loop over folders, a projectDir it
 * cannot read) gives manifest.partial "includes:<n>" (incomplete): the scan cannot tell that it saw every build file.
 */
export function parseGradleSettings(content: string, rel: string): ParseOutput {
  const text = blankBlockComments(content).replace(/(^|[^:"'])\/\/.*$/gm, "$1");
  const from = dirname(rel);
  const un = new Unresolved();
  let unresolved = 0;
  const projectPath = (p: string) => (p.startsWith(":") ? p : `:${p}`);
  const moved = new Map<string, string>();
  const moveRe = /\bproject\s{0,20}\(\s{0,20}["']([^"'\n]{1,300})["']\s{0,20}\)\s{0,20}\.projectDir\s{0,20}=\s{0,20}(?:file\s{0,20}\(\s{0,20}["']([^"'$\n]{1,300})["']\s{0,20}\)|(?:new\s{1,20})?File\s{0,20}\(\s{0,20}(?:rootDir|settingsDir|rootProject\.projectDir)\s{0,20},\s{0,20}["']([^"'$\n]{1,300})["']\s{0,20}\))/g;
  for (const m of text.matchAll(moveRe)) moved.set(projectPath(m[1]!), (m[2] ?? m[3])!);
  unresolved += Math.max(0, (text.match(/\.projectDir\s{0,20}=/g)?.length ?? 0) - [...text.matchAll(moveRe)].length);
  // a statement: at the start of a line or after "{" or ";", followed by "(" or an argument (never a word in a string)
  let statements = 0;
  for (const m of text.matchAll(/(^|[{;])[ \t]{0,100}(include|includeFlat|includeBuild)(?=[ \t]{0,100}\(|[ \t]{1,100}["'A-Za-z_*])[ \t]{0,100}/gm)) {
    // each statement reads at most MAX_INCLUDE_ARGS characters; past MAX_INCLUDE_STATEMENTS the rest is not resolved
    if (++statements > MAX_INCLUDE_STATEMENTS) {
      unresolved++;
      break;
    }
    const args = includeArgs(text, m.index! + m[0].length);
    const literals = [...args.matchAll(/"([^"$\n]{1,300})"|'([^'\n]{1,300})'/g)].map((x) => (x[1] ?? x[2])!);
    // anything but string literals and commas is code the reader does not run
    if (args.replace(/"[^"$\n]{1,300}"|'[^'\n]{1,300}'|[\s,]/g, "")) unresolved++;
    for (const lit of literals) {
      if (m[2] === "includeBuild") un.local(from, lit, GRADLE_BUILD_AND_SETTINGS);
      else if (m[2] === "includeFlat") un.local(from, `../${lit.replace(/^:/, "")}`, GRADLE_BUILD_FILES);
      else {
        const p = projectPath(lit);
        un.local(from, moved.get(p) ?? p.slice(1).replace(/:/g, "/"), GRADLE_BUILD_FILES);
      }
    }
  }
  const warnings = un.warnings(rel);
  if (unresolved > 0) warnings.push({ code: "manifest.partial", file: rel, detail: `includes:${unresolved}` });
  // dependencyResolutionManagement { repositories { … } } and pluginManagement { repositories { … } } (U-20)
  warnings.push(...gradleRepositoryNotes(text, rel));
  return out([], warnings, un.refs);
}

/** Local projects, files and version-catalog references: not registry coordinates, nothing is missing. */
const GRADLE_KNOWN_ARG = /^(?:(?:platform|enforcedPlatform|testFixtures)\s{0,100}\(\s{0,100})*(?:project\b|projects\.|files\s{0,100}\(|fileTree\s{0,100}\(|libs\.|gradleApi\s{0,100}\(|localGroovy\s{0,100}\(|gradleTestKit\s{0,100}\(|kotlin\s{0,100}\(\s{0,100}"|["'][^"':\s]{1,300}:[^"':\s]{1,300}|group\s{0,100}[:=])/;

function countUnknownGradleDeclarations(text: string): number {
  // a declaration starts a line or follows "{" or ";" (single-line dependencies blocks)
  const declRe = new RegExp(`(?:^|[{;])[ \\t]{0,100}(${GRADLE_CONF})(?:[ \\t]{0,100}\\(|[ \\t]{1,100}(?=["'A-Za-z_]))`, "gm");
  let unknown = 0;
  for (const m of text.matchAll(declRe)) {
    const rest = text.slice(m.index! + m[0].length, m.index! + m[0].length + 400).replace(/^[ \t(]{0,100}/, "");
    if (!GRADLE_KNOWN_ARG.test(rest)) unknown++;
  }
  return unknown;
}

// ---------------------------------------------------------------- gradle/libs.versions.toml

export function parseVersionCatalog(content: string, rel: string): ParseOutput {
  const t = parseToml(content);
  const versions = recordOf(t.versions) ?? {};
  const verOf = (v: unknown): string | null => {
    const s = strOf(v);
    if (s) return s;
    const r = recordOf(v);
    if (!r) return null;
    const ref = strOf(r.ref);
    if (ref) return verOf(versions[ref]);
    return strOf(r.strictly) ?? strOf(r.require) ?? strOf(r.prefer);
  };
  const comps: Component[] = [];
  for (const raw of Object.values(recordOf(t.libraries) ?? {})) {
    let g: string | null = null;
    let a: string | null = null;
    let v: string | null = null;
    const s = strOf(raw);
    if (s) [g, a, v] = [s.split(":")[0] ?? null, s.split(":")[1] ?? null, s.split(":")[2] ?? null];
    const r = recordOf(raw);
    if (r) {
      const module = strOf(r.module);
      if (module) [g, a] = [module.split(":")[0] ?? null, module.split(":")[1] ?? null];
      else [g, a] = [strOf(r.group), strOf(r.name)];
      const vv = r.version;
      const ref = strOf(r["version.ref"]) ?? strOf(recordOf(vv)?.ref);
      v = ref ? verOf(versions[ref]) : verOf(vv);
    }
    if (!g || !a) continue;
    const version = v ? mavenExact(v) : null;
    comps.push(comp(ECO, `${g}:${a}`, rel, { version, spec: version ? null : v, direct: true }));
  }
  return out(comps);
}

export const javaParsers: ParserDef[] = [
  { id: "maven.gradle-lockfile", pattern: "gradle.lockfile", ecosystem: ECO, kind: "lockfile", role: "lock", devInfo: true, match: (b) => b === "gradle.lockfile" || /^.+\.lockfile$/.test(b) && b.startsWith("buildscript-gradle"), parse: parseGradleLockfile },
  { id: "maven.pom", pattern: "pom.xml", ecosystem: ECO, kind: "manifest", role: "manifest", match: (b) => b === "pom.xml", parse: parsePom },
  { id: "maven.build-gradle", pattern: "build.gradle(.kts)", ecosystem: ECO, kind: "manifest", role: "manifest", match: (b) => b === "build.gradle" || b === "build.gradle.kts", parse: parseBuildGradle },
  // subprojects and included builds only, no dependencies (refs)
  { id: "maven.gradle-settings", pattern: "settings.gradle(.kts)", ecosystem: ECO, kind: "manifest", role: "manifest", match: (b) => b === "settings.gradle" || b === "settings.gradle.kts", parse: parseGradleSettings },
  { id: "maven.version-catalog", pattern: "gradle/libs.versions.toml", ecosystem: ECO, kind: "manifest", role: "manifest", match: (b) => b.endsWith(".versions.toml"), parse: parseVersionCatalog },
];
