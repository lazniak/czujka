// purl per ecosystem (https://github.com/package-url/purl-spec) and CycloneDX 1.6 JSON. No vulnerability data in the SBOM.

import { VERSION } from "../core/config.ts";
import { resolveEcosystem } from "../core/ecosystems.ts";
import type { Component, ComponentKind, Project } from "../core/types.ts";

const enc = (s: string) => encodeURIComponent(s);
const encPath = (s: string) => s.split("/").filter(Boolean).map(enc).join("/");

/** OS ecosystems: purl type plus the namespace (distro). */
const DISTRO_NS: Record<string, string> = {
  Debian: "debian",
  Ubuntu: "ubuntu",
  Alpine: "alpine",
  "Rocky Linux": "rocky-linux",
  AlmaLinux: "almalinux",
  "Red Hat": "redhat",
  SUSE: "suse",
  openSUSE: "opensuse",
  Wolfi: "wolfi",
  Chainguard: "chainguard",
};

/** Builds a purl for a component, or null when the ecosystem has no purl type. */
export function buildPurl(ecosystem: string, name: string, version: string | null): string | null {
  const info = resolveEcosystem(ecosystem);
  if (!info?.purl || !name) return null;
  const type = info.purl;
  let ns = "";
  let n = name;
  switch (info.id) {
    case "npm":
      if (n.startsWith("@") && n.includes("/")) {
        const i = n.indexOf("/");
        ns = enc(n.slice(0, i).toLowerCase());
        n = n.slice(i + 1);
      }
      n = enc(n.toLowerCase());
      break;
    case "PyPI":
      n = enc(n.toLowerCase().replace(/[-_.]+/g, "-"));
      break;
    case "Maven": {
      const i = n.indexOf(":");
      if (i > 0) {
        ns = enc(n.slice(0, i));
        n = enc(n.slice(i + 1));
      } else n = enc(n);
      break;
    }
    case "Go":
    case "Packagist":
    case "GitHub Actions":
    case "SwiftURL": {
      const clean = info.id === "Packagist" || info.id === "GitHub Actions" ? n.toLowerCase() : n;
      const i = clean.lastIndexOf("/");
      if (i > 0) {
        ns = encPath(clean.slice(0, i));
        n = enc(clean.slice(i + 1));
      } else n = enc(clean);
      break;
    }
    default:
      if (DISTRO_NS[info.id]) ns = DISTRO_NS[info.id]!;
      n = enc(["crates.io", "Hex", "Pub"].includes(info.id) ? n.toLowerCase() : n);
  }
  return `pkg:${type}/${ns ? ns + "/" : ""}${n}${version ? "@" + enc(version) : ""}`;
}

const CDX_TYPE: Record<ComponentKind, string> = {
  package: "library",
  "os-package": "library",
  action: "library",
  runtime: "platform",
  os: "operating-system",
  image: "container",
  application: "application",
};

export function cycloneDx(project: Project, components: Array<Component & { id: number }>, now: number): Record<string, unknown> {
  const merged = new Map<string, { c: Component; files: Set<string>; dev: boolean; purl: string | null }>();
  for (const c of components) {
    const purl = buildPurl(c.ecosystem, c.name, c.version) ?? c.purl ?? null;
    const k = purl ?? `${c.ecosystem}\u0000${c.name}\u0000${c.version ?? ""}`;
    const m = merged.get(k);
    if (m) {
      m.files.add(c.sourceFile);
      m.dev &&= c.dev;
    } else merged.set(k, { c, files: new Set([c.sourceFile]), dev: c.dev, purl });
  }
  const list = [...merged.values()].sort((a, b) => a.c.ecosystem.localeCompare(b.c.ecosystem) || a.c.name.localeCompare(b.c.name));
  const refs = new Set<string>();
  const comps = list.map(({ c, files, dev, purl }, i) => {
    let ref = purl ?? `czujka:${c.ecosystem}/${c.name}@${c.version ?? ""}`;
    if (refs.has(ref)) ref = `${ref}#${i}`;
    refs.add(ref);
    const out: Record<string, unknown> = { type: CDX_TYPE[c.kind] ?? "library", "bom-ref": ref, name: c.name };
    if (c.version) out.version = c.version;
    if (purl) out.purl = purl;
    out.scope = dev ? "optional" : "required";
    const props: Array<{ name: string; value: string }> = [{ name: "czujka:ecosystem", value: c.ecosystem }];
    if (!c.version && c.spec) props.push({ name: "czujka:spec", value: c.spec });
    props.push({ name: "czujka:direct", value: String(c.direct) });
    for (const f of [...files].sort()) props.push({ name: "czujka:sourceFile", value: f });
    out.properties = props;
    return out;
  });
  return {
    $schema: "http://cyclonedx.org/schema/bom-1.6.schema.json",
    bomFormat: "CycloneDX",
    specVersion: "1.6",
    serialNumber: `urn:uuid:${crypto.randomUUID()}`,
    version: 1,
    metadata: {
      timestamp: new Date(now).toISOString(),
      tools: { components: [{ type: "application", name: "Czujka", version: VERSION, publisher: "HEXART" }] },
      component: { type: "application", "bom-ref": project.id, name: project.name },
    },
    components: comps,
  };
}
