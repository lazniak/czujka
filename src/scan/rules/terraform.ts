// Terraform (AWS provider) rules. A small block parser tracks brace depth outside strings and skips heredocs and comments.

import { memo, type Rule, type RuleHit, type SourceFile } from "./model.ts";
import { REF } from "./refs.ts";
import { clip, DB_PORTS, isLiteralSecret, isSensitiveName } from "./text.ts";

interface TfAttr {
  name: string;
  value: string;
  line: number;
}

interface TfBlock {
  kind: string;
  labels: string[];
  line: number;
  attrs: Map<string, TfAttr>;
  children: TfBlock[];
}

const newBlock = (kind: string, labels: string[], line: number): TfBlock => ({ kind, labels, line, attrs: new Map(), children: [] });

/** Removes comments outside strings. state.comment carries an open block comment across lines. */
function clean(s: string, state: { comment: boolean }): string {
  let out = "";
  let i = 0;
  let q = false;
  if (state.comment) {
    const e = s.indexOf("*/");
    if (e < 0) return "";
    i = e + 2;
    state.comment = false;
  }
  let seg = i;
  for (; i < s.length; i++) {
    const c = s.charCodeAt(i);
    if (q) {
      if (c === 92) i++;
      else if (c === 34) q = false;
      continue;
    }
    if (c === 34) {
      q = true;
      continue;
    }
    const next = s.charCodeAt(i + 1);
    if (c === 35 || (c === 47 && next === 47)) return out + s.slice(seg, i); // "#" or "//"
    if (c === 47 && next === 42) {
      // "/*"
      out += s.slice(seg, i);
      const e = s.indexOf("*/", i + 2);
      if (e < 0) {
        state.comment = true;
        return out;
      }
      i = e + 1;
      seg = e + 2;
    }
  }
  return out + s.slice(seg);
}

/** Bracket balance outside strings. */
function balance(s: string): number {
  let b = 0;
  let q = false;
  for (let i = 0; i < s.length; i++) {
    const c = s[i];
    if (q) {
      if (c === "\\") i++;
      else if (c === '"') q = false;
      continue;
    }
    if (c === '"') q = true;
    else if (c === "[" || c === "{" || c === "(") b++;
    else if (c === "]" || c === "}" || c === ")") b--;
  }
  return b;
}

const ATTR_RE = /^([A-Za-z_][\w-]{0,100})\s{0,20}=(?!=)\s{0,20}(.*)$/;
const HEAD_RE = /^([A-Za-z_][\w-]{0,100})((?:\s{1,20}(?:"[^"]{0,300}"|[A-Za-z_][\w-]{0,100})){0,4})\s{0,20}\{(.*)$/;

export function parseTerraform(lines: string[]): TfBlock {
  const root = newBlock("root", [], 0);
  const stack: TfBlock[] = [root];
  const state = { comment: false };
  let heredoc: string | null = null;
  let pending: { attr: TfAttr; bal: number; lines: number } | null = null;
  for (let i = 0; i < lines.length; i++) {
    const raw = lines[i] ?? "";
    if (heredoc !== null) {
      if (raw.trim() === heredoc) heredoc = null;
      continue;
    }
    const t = clean(raw, state).trim();
    if (t === "") continue;
    if (pending) {
      if (pending.attr.value.length < 10_000) pending.attr.value += " " + t;
      pending.bal += balance(t);
      if (pending.bal <= 0 || ++pending.lines > 500) pending = null;
      continue;
    }
    const top = stack[stack.length - 1] as TfBlock;
    if (t.startsWith("}")) {
      if (stack.length > 1) stack.pop();
      continue;
    }
    const a = ATTR_RE.exec(t);
    if (a) {
      const attr: TfAttr = { name: a[1] as string, value: (a[2] ?? "").trim(), line: i + 1 };
      const hd = /^<<-?\s{0,3}([A-Za-z_]\w{0,40})\s{0,10}$/.exec(attr.value);
      if (hd) {
        heredoc = hd[1] as string;
        attr.value = "<<heredoc>>";
      } else {
        const b = balance(attr.value);
        if (b > 0) pending = { attr, bal: b, lines: 0 };
      }
      if (!top.attrs.has(attr.name)) top.attrs.set(attr.name, attr);
      continue;
    }
    const h = HEAD_RE.exec(t);
    if (h) {
      const labels = [...(h[2] ?? "").matchAll(/"([^"]{0,300})"|([A-Za-z_][\w-]{0,100})/g)].map((m) => m[1] ?? m[2] ?? "");
      const b = newBlock(h[1] as string, labels, i + 1);
      top.children.push(b);
      const rest = (h[3] ?? "").trim();
      if (rest.endsWith("}")) {
        const inner = ATTR_RE.exec(rest.slice(0, -1).trim());
        if (inner) b.attrs.set(inner[1] as string, { name: inner[1] as string, value: (inner[2] ?? "").trim(), line: i + 1 });
      } else stack.push(b);
    }
  }
  return root;
}

function tree(src: SourceFile): TfBlock {
  return memo(src, "tf", () => parseTerraform(src.lines));
}

function resources(src: SourceFile, ...types: string[]): TfBlock[] {
  return tree(src).children.filter((b) => b.kind === "resource" && types.includes(b.labels[0] ?? ""));
}

/** Every block below b, depth first, without recursion (a file nested 100,000 levels deep blew the stack, U-26). */
function allBlocks(b: TfBlock): TfBlock[] {
  const out: TfBlock[] = [];
  const stack: TfBlock[] = [...b.children].reverse();
  while (stack.length) {
    const c = stack.pop()!;
    out.push(c);
    for (let i = c.children.length - 1; i >= 0; i--) stack.push(c.children[i]!);
  }
  return out;
}

const strLit = (v: string | undefined): string | null => {
  const m = /^"([^"]{0,4000})"$/.exec((v ?? "").trim());
  return m ? (m[1] as string) : null;
};

const isFalse = (a: TfAttr | undefined): boolean => (a?.value ?? "").trim() === "false";
const isTrue = (a: TfAttr | undefined): boolean => (a?.value ?? "").trim() === "true";

function intOf(a: TfAttr | undefined): number | null {
  const v = (a?.value ?? "").trim().replace(/^"(.*)"$/, "$1");
  return /^-?\d{1,6}$/.test(v) ? Number(v) : null;
}

interface IngressRule {
  attrs: Map<string, TfAttr>;
  cidrKeys: string[];
  protoKey: string;
}

function ingressRules(src: SourceFile): IngressRule[] {
  return memo(src, "tf.ingress", () => {
    const out: IngressRule[] = [];
    const v4v6 = ["cidr_blocks", "ipv6_cidr_blocks"];
    for (const r of resources(src, "aws_security_group")) {
      for (const c of r.children) if (c.kind === "ingress") out.push({ attrs: c.attrs, cidrKeys: v4v6, protoKey: "protocol" });
    }
    for (const r of resources(src, "aws_security_group_rule")) {
      if (strLit(r.attrs.get("type")?.value) === "ingress") out.push({ attrs: r.attrs, cidrKeys: v4v6, protoKey: "protocol" });
    }
    for (const r of resources(src, "aws_vpc_security_group_ingress_rule")) {
      out.push({ attrs: r.attrs, cidrKeys: ["cidr_ipv4", "cidr_ipv6"], protoKey: "ip_protocol" });
    }
    return out;
  });
}

interface OpenRange {
  line: number;
  from: number;
  to: number;
  all: boolean;
}

/** World-open ingress rules with their port range. */
function worldOpen(src: SourceFile): OpenRange[] {
  const out: OpenRange[] = [];
  for (const r of ingressRules(src)) {
    const world = r.cidrKeys.map((k) => r.attrs.get(k)).find((a) => a !== undefined && /"(?:0\.0\.0\.0\/0|::\/0)"/.test(a.value));
    if (!world) continue;
    const protoAttr = r.attrs.get(r.protoKey);
    const proto = (strLit(protoAttr?.value) ?? protoAttr?.value ?? "").trim().toLowerCase();
    if (["icmp", "icmpv6", "1", "58"].includes(proto)) continue;
    const all = proto === "-1" || proto === "all";
    const from = intOf(r.attrs.get("from_port"));
    const to = intOf(r.attrs.get("to_port"));
    if (all) out.push({ line: world.line, from: 0, to: 65535, all: true });
    else if (from !== null && to !== null) out.push({ line: world.line, from, to, all: from <= 1 && to >= 65535 });
  }
  return out;
}

const base = { area: "terraform", files: (f: { ext: string }) => f.ext === ".tf" } as const;

export const terraformRules: Rule[] = [
  {
    ...base,
    id: "terraform.s3_public_acl",
    severity: "high",
    cwe: "CWE-284",
    references: [REF.tfS3Acl, REF.awsS3Bpa, REF.cisAws],
    check(src) {
      const out: RuleHit[] = [];
      for (const r of resources(src, "aws_s3_bucket", "aws_s3_bucket_acl")) {
        const a = r.attrs.get("acl");
        const v = strLit(a?.value);
        if (a && (v === "public-read" || v === "public-read-write")) out.push({ line: a.line, params: { acl: v } });
      }
      return out;
    },
  },
  {
    ...base,
    id: "terraform.s3_public_access_block",
    severity: "medium",
    cwe: "CWE-284",
    references: [REF.tfS3Pab, REF.awsS3Bpa, REF.cisAws],
    check(src) {
      const out: RuleHit[] = [];
      for (const r of resources(src, "aws_s3_bucket_public_access_block", "aws_s3_account_public_access_block")) {
        for (const s of ["block_public_acls", "block_public_policy", "ignore_public_acls", "restrict_public_buckets"]) {
          const a = r.attrs.get(s);
          if (a && isFalse(a)) out.push({ line: a.line, params: { setting: s } });
        }
      }
      return out;
    },
  },
  {
    ...base,
    id: "terraform.sg_admin_port_open",
    severity: "critical",
    cwe: "CWE-284",
    references: [REF.tfSecurityGroup, REF.awsSgRules, REF.cisAws],
    check(src) {
      const out: RuleHit[] = [];
      for (const o of worldOpen(src)) {
        const port = [22, 3389].find((p) => o.from <= p && p <= o.to);
        if (port !== undefined) out.push({ line: o.line, params: { port } });
      }
      return out;
    },
  },
  {
    ...base,
    id: "terraform.sg_all_ports_open",
    severity: "high",
    cwe: "CWE-284",
    references: [REF.tfSecurityGroup, REF.awsSgRules, REF.cisAws],
    check: (src) => worldOpen(src).filter((o) => o.all).map((o) => ({ line: o.line })),
  },
  {
    ...base,
    id: "terraform.sg_db_port_open",
    severity: "high",
    cwe: "CWE-284",
    references: [REF.tfSecurityGroup, REF.awsSgRules, REF.cisAws],
    check(src) {
      const out: RuleHit[] = [];
      const ports = [...DB_PORTS].sort((a, b) => a - b);
      for (const o of worldOpen(src)) {
        if (o.all) continue;
        const port = ports.find((p) => o.from <= p && p <= o.to);
        if (port !== undefined) out.push({ line: o.line, params: { port } });
      }
      return out;
    },
  },
  {
    ...base,
    id: "terraform.ebs_unencrypted",
    severity: "medium",
    cwe: "CWE-311",
    references: [REF.tfEbs, REF.awsEbsEncryption, REF.cisAws],
    check(src) {
      const byDefault = resources(src, "aws_ebs_encryption_by_default").some((r) => !isFalse(r.attrs.get("enabled")));
      const out: RuleHit[] = [];
      for (const r of resources(src, "aws_ebs_volume")) {
        const a = r.attrs.get("encrypted");
        if (a && isFalse(a)) out.push({ line: a.line, params: { resource: "aws_ebs_volume", reason: "false" } });
        else if (!a && !byDefault && !r.attrs.has("snapshot_id")) out.push({ line: r.line, params: { resource: "aws_ebs_volume", reason: "missing" } });
      }
      return out;
    },
  },
  {
    ...base,
    id: "terraform.rds_unencrypted",
    severity: "medium",
    cwe: "CWE-311",
    references: [REF.tfDbInstance, REF.tfRdsCluster, REF.awsRdsEncryption, REF.cisAws],
    check(src) {
      const out: RuleHit[] = [];
      for (const r of resources(src, "aws_db_instance", "aws_rds_cluster")) {
        const type = r.labels[0] as string;
        const a = r.attrs.get("storage_encrypted");
        if (a && isFalse(a)) {
          out.push({ line: a.line, params: { resource: type, reason: "false" } });
          continue;
        }
        if (a) continue;
        if (r.attrs.has("replicate_source_db") || r.attrs.has("snapshot_identifier") || r.attrs.has("kms_key_id")) continue;
        if (strLit(r.attrs.get("engine_mode")?.value) === "serverless") continue;
        out.push({ line: r.line, params: { resource: type, reason: "missing" } });
      }
      return out;
    },
  },
  {
    ...base,
    id: "terraform.rds_public",
    severity: "high",
    cwe: "CWE-284",
    references: [REF.tfDbInstance, REF.awsRdsPublic, REF.cisAws],
    check(src) {
      const out: RuleHit[] = [];
      for (const r of resources(src, "aws_db_instance", "aws_rds_cluster_instance")) {
        const a = r.attrs.get("publicly_accessible");
        if (a && isTrue(a)) out.push({ line: a.line, params: { resource: r.labels[0] as string } });
      }
      return out;
    },
  },
  {
    ...base,
    id: "terraform.iam_wildcard_action",
    severity: "high",
    cwe: "CWE-250",
    references: [REF.awsIamLeastPrivilege, REF.tfIamPolicy, REF.cisAws],
    check(src) {
      const out: RuleHit[] = [];
      src.lines.forEach((line, i) => {
        if (!line.includes("*")) return;
        const t = line.trim();
        if (t.startsWith("#") || t.startsWith("//")) return;
        if (
          /"Action"\s{0,5}:\s{0,5}(?:"\*"|\[\s{0,5}"\*"\s{0,5}\])/.test(line) ||
          /\b(?:actions|Action)\s{0,5}=\s{0,5}(?:"\*"|\[\s{0,5}"\*"\s{0,5}\])/.test(line)
        ) {
          out.push({ line: i + 1 });
        }
      });
      return out;
    },
  },
  {
    ...base,
    id: "terraform.hardcoded_secret",
    severity: "high",
    cwe: "CWE-798",
    references: [REF.tfAwsAuth, REF.tfSensitive, REF.owaspIac, REF.owaspSecrets],
    check(src) {
      const out: RuleHit[] = [];
      for (const b of allBlocks(tree(src))) {
        if (b.kind === "variable" && isSensitiveName(b.labels[0] ?? "")) {
          const d = b.attrs.get("default");
          const v = strLit(d?.value);
          if (d && v !== null && !v.includes("${") && isLiteralSecret(v)) {
            out.push({ line: d.line, params: { variable: clip(b.labels[0] ?? "", 80), block: "variable" } });
          }
          continue;
        }
        for (const a of b.attrs.values()) {
          if (!isSensitiveName(a.name)) continue;
          const v = strLit(a.value);
          if (v === null || v.includes("${") || !isLiteralSecret(v)) continue;
          const block = b.kind === "resource" || b.kind === "data" ? (b.labels[0] ?? b.kind) : b.kind;
          out.push({ line: a.line, params: { variable: clip(a.name, 80), block: clip(block, 80) } });
        }
      }
      return out;
    },
  },
];
