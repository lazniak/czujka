// Minimal XML reader for pom.xml, *.csproj, packages.config and Directory.Packages.props.
// No DTD processing and no external entities (XXE-safe): DOCTYPE is skipped, only the five predefined
// entities and numeric character references are decoded. Namespace prefixes are dropped from names.

import { FormatError } from "./jsonc.ts";

export interface XmlElement {
  /** Local name (prefix removed). */
  name: string;
  attrs: Record<string, string>;
  children: XmlElement[];
  /** Concatenated direct text content, trimmed. */
  text: string;
  line: number;
}

function decode(s: string, line: number): string {
  if (!s.includes("&")) return s;
  return s.replace(/&(#x[0-9a-fA-F]{1,6}|#\d{1,7}|[a-zA-Z]{2,8});/g, (m, ent: string) => {
    if (ent[0] === "#") {
      const cp = ent[1] === "x" ? parseInt(ent.slice(2), 16) : parseInt(ent.slice(1), 10);
      return cp > 0 && cp <= 0x10ffff ? String.fromCodePoint(cp) : "�";
    }
    switch (ent) {
      case "lt": return "<";
      case "gt": return ">";
      case "amp": return "&";
      case "quot": return '"';
      case "apos": return "'";
      default:
        // unknown entity: leave as written (we never expand DTD entities)
        void line;
        return m;
    }
  });
}

const localName = (n: string) => {
  const i = n.indexOf(":");
  return i < 0 ? n : n.slice(i + 1);
};

/** Parses a document and returns its root element. Throws FormatError. */
export function parseXml(text: string, opts: { maxDepth?: number; maxElements?: number } = {}): XmlElement {
  const s = text.charCodeAt(0) === 0xfeff ? text.slice(1) : text;
  const maxDepth = opts.maxDepth ?? 256;
  const maxElements = opts.maxElements ?? 2_000_000;
  let i = 0;
  let line = 1;
  let count = 0;
  const stack: XmlElement[] = [];
  const texts: string[][] = [];
  let root: XmlElement | null = null;

  const advanceTo = (j: number) => {
    for (let k = i; k < j; k++) if (s.charCodeAt(k) === 10) line++;
    i = j;
  };
  const skipPast = (token: string, reason: string) => {
    const j = s.indexOf(token, i);
    if (j < 0) throw new FormatError("xml", reason, line);
    advanceTo(j + token.length);
  };

  while (i < s.length) {
    const lt = s.indexOf("<", i);
    if (lt < 0) {
      if (stack.length) texts[texts.length - 1]!.push(s.slice(i));
      advanceTo(s.length);
      break;
    }
    if (lt > i) {
      if (stack.length) texts[texts.length - 1]!.push(decode(s.slice(i, lt), line));
      advanceTo(lt);
    }
    if (s.startsWith("<!--", i)) {
      skipPast("-->", "unterminated_comment");
      continue;
    }
    if (s.startsWith("<![CDATA[", i)) {
      const j = s.indexOf("]]>", i);
      if (j < 0) throw new FormatError("xml", "unterminated_cdata", line);
      if (stack.length) texts[texts.length - 1]!.push(s.slice(i + 9, j));
      advanceTo(j + 3);
      continue;
    }
    if (s.startsWith("<?", i)) {
      skipPast("?>", "unterminated_pi");
      continue;
    }
    if (s.startsWith("<!", i)) {
      // DOCTYPE (possibly with an internal subset in brackets): skipped, never interpreted
      let depth = 0;
      let j = i + 2;
      for (; j < s.length; j++) {
        const c = s[j];
        if (c === "[") depth++;
        else if (c === "]") depth--;
        else if (c === ">" && depth <= 0) break;
      }
      if (j >= s.length) throw new FormatError("xml", "unterminated_doctype", line);
      advanceTo(j + 1);
      continue;
    }
    if (s[i + 1] === "/") {
      const j = s.indexOf(">", i);
      if (j < 0) throw new FormatError("xml", "unterminated_tag", line);
      const name = localName(s.slice(i + 2, j).trim());
      const el = stack.pop();
      const tx = texts.pop();
      if (!el || el.name !== name) throw new FormatError("xml", "mismatched_tag", line);
      el.text = (tx ?? []).join("").trim();
      advanceTo(j + 1);
      continue;
    }
    // start tag
    const tagLine = line;
    const m = /^<([A-Za-z_][\w.:-]*)/.exec(s.slice(i, i + 300));
    if (!m) throw new FormatError("xml", "bad_tag", line);
    let j = i + m[0].length;
    const attrs: Record<string, string> = {};
    let selfClose = false;
    for (;;) {
      while (j < s.length && /\s/.test(s[j]!)) j++;
      if (j >= s.length) throw new FormatError("xml", "unterminated_tag", line);
      if (s[j] === ">") {
        j++;
        break;
      }
      if (s[j] === "/" && s[j + 1] === ">") {
        selfClose = true;
        j += 2;
        break;
      }
      const am = /^([A-Za-z_][\w.:-]*)\s*=\s*("([^"]*)"|'([^']*)')/.exec(s.slice(j, j + 8192));
      if (!am) throw new FormatError("xml", "bad_attribute", line);
      Object.defineProperty(attrs, localName(am[1]!), { value: decode(am[3] ?? am[4] ?? "", line), enumerable: true, writable: true, configurable: true });
      j += am[0].length;
    }
    const el: XmlElement = { name: localName(m[1]!), attrs, children: [], text: "", line: tagLine };
    if (++count > maxElements) throw new FormatError("xml", "too_many_elements", line);
    const parent = stack[stack.length - 1];
    if (parent) parent.children.push(el);
    else if (!root) root = el;
    else throw new FormatError("xml", "multiple_roots", line);
    advanceTo(j);
    if (!selfClose) {
      if (stack.length >= maxDepth) throw new FormatError("xml", "too_deep", line);
      stack.push(el);
      texts.push([]);
    }
  }
  if (stack.length) throw new FormatError("xml", "unclosed_element", line);
  if (!root) throw new FormatError("xml", "no_root", line);
  return root;
}

/** Direct children with a given local name. */
export function kids(el: XmlElement | null | undefined, name: string): XmlElement[] {
  return el ? el.children.filter((c) => c.name === name) : [];
}

export function kid(el: XmlElement | null | undefined, name: string): XmlElement | null {
  return el?.children.find((c) => c.name === name) ?? null;
}

/** Text of a direct child, or null. */
export function kidText(el: XmlElement | null | undefined, name: string): string | null {
  const k = kid(el, name);
  return k ? k.text : null;
}

/** Every descendant with a given local name, depth-first, iterative. */
export function descendants(el: XmlElement, name: string): XmlElement[] {
  const out: XmlElement[] = [];
  const stack: XmlElement[] = [...el.children].reverse();
  while (stack.length) {
    const e = stack.pop()!;
    if (e.name === name) out.push(e);
    for (let k = e.children.length - 1; k >= 0; k--) stack.push(e.children[k]!);
  }
  return out;
}
