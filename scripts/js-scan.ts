// A small JavaScript / TypeScript tokenizer shared by the repository's own checks (scripts/i18n-lint.ts and the
// network-surface scan in test/feeds/network-scan.ts). It is not a parser: it only tells code from strings,
// template literals, comments and regular expression literals, which is all a pattern based check needs.

export interface ScannedSource {
  /** Raw (not unescaped) text of every string literal and every chunk of a template literal, in source order. */
  strings: string[];
  /** The source with comments replaced by spaces (newlines kept), so offsets and line numbers stay the same. */
  code: string;
  /** Like `code`, and the text of strings and template chunks is blanked too (quotes stay): only identifiers, operators and `${}` expressions are left. */
  bare: string;
}

/** After these words a "/" starts a regular expression, not a division. */
const REGEX_AFTER_WORD = new Set(["return", "typeof", "instanceof", "in", "of", "new", "delete", "void", "throw", "case", "do", "else", "yield", "await"]);
const ID_START = /[\p{ID_Start}$_]/u;
const ID_PART = /[\p{ID_Continue}$‌‍]/u;

const blankOut = (s: string) => s.replace(/[^\n\r]/g, " ");

/**
 * A small JavaScript tokenizer: just enough to tell code from strings ('…', "…"), template literals (with nested
 * ${…} expressions, nested templates and braces inside them), line and block comments, and regular expression
 * literals (heuristic: a "/" begins a regex unless the previous token ends a value). Not a parser: it never fails,
 * an unterminated construct simply ends at the line (quotes) or at the end of the file (template, block comment).
 */
export function scanSource(src: string): ScannedSource {
  const n = src.length;
  const strings: string[] = [];
  const code: string[] = [];
  /** Ranges of string and template text, blanked in `bare`. */
  const masks: Array<[number, number]> = [];
  /** Brace depth of each template expression that is currently open (the depth of the enclosing code is saved here). */
  const stack: number[] = [];
  let depth = 0;
  let i = 0;
  let copyFrom = 0; // code[] gets src.slice(copyFrom, …) minus comments
  let valueEnded = false; // the previous significant token ends a value, so "/" divides
  let lastWord = "";

  const blank = (from: number, to: number) => {
    code.push(src.slice(copyFrom, from), blankOut(src.slice(from, to)));
    copyFrom = to;
  };
  const text = (from: number, to: number) => {
    strings.push(src.slice(from, to));
    masks.push([from, to]);
  };

  /** Scans template text from i (just after the opening backtick or a closing "}") up to "`" or "${". Returns true when an expression follows. */
  const template = (): boolean => {
    const from = i;
    while (i < n) {
      const c = src[i]!;
      if (c === "\\") i += 2;
      else if (c === "`") {
        text(from, i);
        i++;
        return false;
      } else if (c === "$" && src[i + 1] === "{") {
        text(from, i);
        i += 2;
        return true;
      } else i++;
    }
    text(from, Math.min(i, n));
    i = n;
    return false;
  };

  const openExpression = () => {
    stack.push(depth);
    depth = 0;
    valueEnded = false;
    lastWord = "";
  };

  while (i < n) {
    const c = src[i]!;
    const next = src[i + 1];
    if (c === " " || c === "\t" || c === "\n" || c === "\r") {
      i++;
    } else if (c === "/" && next === "/") {
      const start = i;
      while (i < n && src[i] !== "\n" && src[i] !== "\r") i++;
      blank(start, i);
    } else if (c === "/" && next === "*") {
      const start = i;
      const end = src.indexOf("*/", i + 2);
      i = end < 0 ? n : end + 2;
      blank(start, i);
    } else if (c === '"' || c === "'") {
      const from = ++i;
      while (i < n && src[i] !== c && src[i] !== "\n" && src[i] !== "\r") i += src[i] === "\\" ? 2 : 1;
      text(from, Math.min(i, n));
      if (src[i] === c) i++;
      valueEnded = true;
      lastWord = "";
    } else if (c === "`") {
      i++;
      if (template()) openExpression();
      else {
        valueEnded = true;
        lastWord = "";
      }
    } else if (c === "/" && (!valueEnded || REGEX_AFTER_WORD.has(lastWord))) {
      // regular expression literal: "/" inside a [class] does not end it, a newline means it was not a regex after all
      const reFrom = i;
      i++;
      let inClass = false;
      while (i < n && src[i] !== "\n" && src[i] !== "\r") {
        const r = src[i]!;
        if (r === "\\") i += 2;
        else {
          i++;
          if (r === "[") inClass = true;
          else if (r === "]") inClass = false;
          else if (r === "/" && !inClass) break;
        }
      }
      masks.push([reFrom, i]); // the body of a regex is not code (only blanked in `bare`, it is not a string)
      while (i < n && ID_PART.test(src[i]!)) i++; // flags
      valueEnded = true;
      lastWord = "";
    } else if (c === "{") {
      depth++;
      i++;
      valueEnded = false;
      lastWord = "";
    } else if (c === "}") {
      i++;
      if (depth === 0 && stack.length) {
        depth = stack.pop()!;
        if (template()) openExpression();
        else {
          valueEnded = true;
          lastWord = "";
        }
      } else {
        if (depth > 0) depth--;
        valueEnded = true; // after a block "}" a regex is possible, but a division after an object literal is far commoner
        lastWord = "";
      }
    } else if (ID_START.test(c)) {
      const from = i;
      i++;
      while (i < n && ID_PART.test(src[i]!)) i++;
      lastWord = src.slice(from, i);
      valueEnded = true;
    } else if (c >= "0" && c <= "9") {
      i++;
      while (i < n && /[\w.]/.test(src[i]!)) i++;
      valueEnded = true;
      lastWord = "";
    } else if ((c === "+" || c === "-") && next === c) {
      i += 2; // ++ and -- keep the state: "a++ / 2" divides, "++/x/.lastIndex" does not
      lastWord = "";
    } else {
      valueEnded = c === ")" || c === "]";
      lastWord = "";
      i++;
    }
  }
  code.push(src.slice(copyFrom));
  const codeText = code.join("");
  const bare: string[] = [];
  let at = 0;
  for (const [from, to] of masks) {
    bare.push(codeText.slice(at, from), blankOut(codeText.slice(from, to)));
    at = to;
  }
  bare.push(codeText.slice(at));
  return { strings, code: codeText, bare: bare.join("") };
}

/** String literals in a JS source ("…", '…', every chunk of a template literal; comments and regexes are skipped). */
export function stringLiterals(src: string): string[] {
  return scanSource(src).strings;
}

/** The source with comments blanked out: what pattern based checks should look at. */
export function stripComments(src: string): string {
  return scanSource(src).code;
}

/** The source with comments and the text of strings blanked out (see ScannedSource.bare). */
export function bareCode(src: string): string {
  return scanSource(src).bare;
}
