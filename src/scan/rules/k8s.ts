// Kubernetes workload rules (Pod Security Standards baseline/restricted, resources, images).
// Only YAML documents with apiVersion and a workload kind are checked; multi-document files are split at ---.

import { memo, type FileInfo, type Rule, type RuleHit, type SourceFile } from "./model.ts";
import { REF } from "./refs.ts";
import { isWorkflow } from "./actions.ts";
import { isComposeFile } from "./compose.ts";
import { clip, imagePin, truthy, unquote, falsy } from "./text.ts";
import { childrenEnd, itemFields, listValues, parentIndex, parseYaml, type YLine } from "./yaml.ts";

export function isK8sCandidate(f: FileInfo): boolean {
  return (f.ext === ".yml" || f.ext === ".yaml") && !f.base.endsWith("-lock.yaml") && !isWorkflow(f) && !isComposeFile(f);
}

const WORKLOAD_LINE = /^[ \t-]*kind:[ \t]*["']?(?:Pod|Deployment|StatefulSet|DaemonSet|Job|CronJob|ReplicaSet|ReplicationController|PodTemplate)["']?[ \t]*(?:#.*)?$/m;

/**
 * V-04: a YAML file too big for the rules that has apiVersion and a workload kind line. Any YAML is a Kubernetes
 * candidate by name, so for a big one the content decides whether skipping it hides a workload (an OpenAPI spec or a
 * data file does not).
 */
export function looksLikeK8sWorkload(content: string): boolean {
  return content.includes("apiVersion") && WORKLOAD_LINE.test(content);
}

const WORKLOADS = new Set(["Pod", "Deployment", "StatefulSet", "DaemonSet", "Job", "CronJob", "ReplicaSet", "ReplicationController", "PodTemplate"]);

/** Capabilities allowed by the Pod Security Standards baseline profile. */
const BASELINE_CAPS = new Set([
  "AUDIT_WRITE", "CHOWN", "DAC_OVERRIDE", "FOWNER", "FSETID", "KILL", "MKNOD", "NET_BIND_SERVICE", "SETFCAP", "SETGID",
  "SETPCAP", "SETUID", "SYS_CHROOT",
]);

interface K8sView {
  ys: YLine[];
  /** Lines of workload documents (non-blank, non-scalar). */
  idx: number[];
}

function view(src: SourceFile): K8sView {
  return memo(src, "k8s", () => {
    if (!src.content.includes("apiVersion") || !src.content.includes("kind")) return { ys: [], idx: [] };
    const ys = memo(src, "yaml", () => parseYaml(src.lines));
    const kinds = new Map<number, string>();
    const api = new Set<number>();
    for (const y of ys) {
      if (y.blank || y.scalar || y.indent !== 0 || y.dash) continue;
      if (y.key === "kind") kinds.set(y.doc, unquote(y.value));
      if (y.key === "apiVersion") api.add(y.doc);
    }
    const docs = new Set<number>();
    for (const [doc, kind] of kinds) if (api.has(doc) && WORKLOADS.has(kind)) docs.add(doc);
    const idx: number[] = [];
    ys.forEach((y, i) => {
      if (!y.blank && !y.scalar && docs.has(y.doc)) idx.push(i);
    });
    return { ys, idx };
  });
}

function keyHits(src: SourceFile, test: (y: YLine, ys: YLine[], i: number) => RuleHit["params"] | boolean): RuleHit[] {
  const { ys, idx } = view(src);
  const out: RuleHit[] = [];
  for (const i of idx) {
    const y = ys[i] as YLine;
    if (y.key === null) continue;
    const r = test(y, ys, i);
    if (r === false) continue;
    out.push(r === true ? { line: y.n + 1 } : { line: y.n + 1, params: r });
  }
  return out;
}

const parentKey = (ys: YLine[], i: number): string | null => ys[parentIndex(ys, i)]?.key ?? null;

interface Container {
  dash: YLine;
  name: string;
  fields: Map<string, YLine>;
}

function containers(src: SourceFile): Container[] {
  return memo(src, "k8s.containers", () => {
    const { ys, idx } = view(src);
    const out: Container[] = [];
    for (const i of idx) {
      const y = ys[i] as YLine;
      if (y.key !== "containers" && y.key !== "initContainers") continue;
      const end = childrenEnd(ys, i);
      let dashIndent = -1;
      for (let j = i + 1; j < end; j++) {
        const d = ys[j] as YLine;
        if (d.blank || d.scalar || !d.dash) continue;
        if (dashIndent < 0) dashIndent = d.indent;
        if (d.indent !== dashIndent) continue;
        const fields = itemFields(ys, j);
        out.push({ dash: d, fields, name: unquote(fields.get("name")?.value ?? "") });
      }
    }
    return out;
  });
}

const base = { area: "k8s", files: isK8sCandidate } as const;

export const k8sRules: Rule[] = [
  {
    ...base,
    id: "k8s.privileged",
    severity: "high",
    cwe: "CWE-250",
    references: [REF.k8sPss, REF.k8sSecurityContext, REF.owaspK8s, REF.cisK8s],
    check: (src) => keyHits(src, (y) => y.key === "privileged" && truthy(y.value)),
  },
  {
    ...base,
    id: "k8s.host_network",
    severity: "high",
    cwe: "CWE-668",
    references: [REF.k8sPss, REF.owaspK8s, REF.cisK8s],
    check: (src) => keyHits(src, (y) => y.key === "hostNetwork" && truthy(y.value)),
  },
  {
    ...base,
    id: "k8s.host_pid",
    severity: "high",
    cwe: "CWE-668",
    references: [REF.k8sPss, REF.owaspK8s, REF.cisK8s],
    check: (src) => keyHits(src, (y) => y.key === "hostPID" && truthy(y.value)),
  },
  {
    ...base,
    id: "k8s.host_ipc",
    severity: "high",
    cwe: "CWE-668",
    references: [REF.k8sPss, REF.owaspK8s, REF.cisK8s],
    check: (src) => keyHits(src, (y) => y.key === "hostIPC" && truthy(y.value)),
  },
  {
    ...base,
    id: "k8s.host_path",
    severity: "medium",
    cwe: "CWE-668",
    references: [REF.k8sPss, REF.owaspK8s],
    check: (src) =>
      keyHits(src, (y, ys, i) => {
        if (y.key !== "hostPath") return false;
        const end = childrenEnd(ys, i);
        for (let j = i + 1; j < end; j++) {
          const c = ys[j] as YLine;
          if (c.key === "path" && !c.scalar) return { path: clip(unquote(c.value)) };
        }
        const inline = /path:\s{0,5}["']?([^"',}\s]{1,200})/.exec(y.value);
        return inline ? { path: clip(inline[1] as string) } : true;
      }),
  },
  {
    ...base,
    id: "k8s.run_as_root",
    severity: "medium",
    cwe: "CWE-250",
    references: [REF.k8sPss, REF.k8sSecurityContext, REF.owaspK8s],
    check: (src) =>
      keyHits(src, (y) => {
        if (y.key === "runAsUser" && unquote(y.value) === "0") return { setting: "runAsUser" };
        if (y.key === "runAsNonRoot" && falsy(y.value)) return { setting: "runAsNonRoot" };
        return false;
      }),
  },
  {
    ...base,
    id: "k8s.allow_privilege_escalation",
    severity: "medium",
    cwe: "CWE-269",
    references: [REF.k8sPss, REF.k8sSecurityContext, REF.owaspK8s],
    check: (src) => keyHits(src, (y) => y.key === "allowPrivilegeEscalation" && truthy(y.value)),
  },
  {
    ...base,
    id: "k8s.capabilities_add",
    severity: "high",
    cwe: "CWE-250",
    references: [REF.k8sPss, REF.k8sSecurityContext, REF.owaspK8s],
    check(src) {
      const { ys, idx } = view(src);
      const out: RuleHit[] = [];
      for (const i of idx) {
        const y = ys[i] as YLine;
        if (y.key !== "add" || parentKey(ys, i) !== "capabilities") continue;
        for (const e of listValues(ys, i)) {
          const cap = e.value.toUpperCase().replace(/^CAP_/, "");
          if (cap !== "" && !BASELINE_CAPS.has(cap)) out.push({ line: e.n + 1, params: { capability: clip(cap, 40) } });
        }
      }
      return out;
    },
  },
  {
    ...base,
    id: "k8s.unconfined_profile",
    severity: "high",
    cwe: "CWE-693",
    references: [REF.k8sPss, REF.k8sSecurityContext],
    check: (src) =>
      keyHits(src, (y, ys, i) => {
        const v = unquote(y.value).toLowerCase();
        if (y.key === "type" && v === "unconfined") {
          const p = parentKey(ys, i);
          if (p === "seccompProfile") return { profile: "seccomp" };
          if (p === "appArmorProfile") return { profile: "apparmor" };
          return false;
        }
        const k = (y.key ?? "").toLowerCase();
        if (v === "unconfined" && k.includes("seccomp")) return { profile: "seccomp" };
        if (v === "unconfined" && k.includes("apparmor")) return { profile: "apparmor" };
        return false;
      }),
  },
  {
    ...base,
    id: "k8s.host_port",
    severity: "low",
    references: [REF.k8sPss, REF.k8sConfigBest],
    check: (src) =>
      keyHits(src, (y) => {
        if (y.key !== "hostPort") return false;
        const n = Number(unquote(y.value));
        return Number.isInteger(n) && n > 0 ? { port: n } : false;
      }),
  },
  {
    ...base,
    id: "k8s.image_unpinned",
    severity: "medium",
    cwe: "CWE-1357",
    references: [REF.k8sImages, REF.k8sConfigBest],
    check(src) {
      const out: RuleHit[] = [];
      for (const c of containers(src)) {
        const img = c.fields.get("image");
        if (!img) continue;
        const v = unquote(img.value);
        if (v === "" || v.includes("{{") || v.includes("$")) continue;
        const pin = imagePin(v);
        if (pin === "latest" || pin === "untagged") out.push({ line: img.n + 1, params: { image: clip(v), reason: pin } });
      }
      return out;
    },
  },
  {
    ...base,
    id: "k8s.no_resource_limits",
    severity: "low",
    cwe: "CWE-770",
    references: [REF.k8sResources, REF.owaspK8s],
    check(src) {
      const { ys } = view(src);
      const out: RuleHit[] = [];
      for (const c of containers(src)) {
        const res = c.fields.get("resources");
        let limited = false;
        if (res) {
          const ri = ys.indexOf(res);
          const end = childrenEnd(ys, ri);
          for (let j = ri + 1; j < end; j++) {
            const y = ys[j] as YLine;
            if (y.key === "limits" && !y.scalar && y.value !== "{}") limited = true;
          }
          if (/\blimits\s{0,5}:/.test(res.value)) limited = true;
        }
        if (!limited) out.push({ line: c.dash.n + 1, params: c.name ? { container: clip(c.name, 80) } : {} });
      }
      return out;
    },
  },
];
