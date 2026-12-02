// Container image references and the runtimes/operating systems their names reveal.
// "node:18-alpine" -> image node 18-alpine, runtime nodejs 18, os alpine-linux.

import type { ComponentKind } from "../../core/types.ts";

export interface ImageRef {
  /** Repository without registry default prefixes: "node", "bitnami/redis", "mcr.microsoft.com/dotnet/aspnet". */
  name: string;
  tag: string | null;
  digest: string | null;
}

/** Parses "registry/ns/name:tag@sha256:…". Null for empty or variable-only references. */
export function parseImageRef(ref: string): ImageRef | null {
  let s = ref.trim().replace(/^["']|["']$/g, "");
  if (!s || s.startsWith("$") || /\s/.test(s)) return null;
  let digest: string | null = null;
  const at = s.lastIndexOf("@");
  if (at >= 0 && /^[a-z0-9]+(?:[+._-][a-z0-9]+)*:[A-Fa-f0-9]{32,}$/.test(s.slice(at + 1))) {
    digest = s.slice(at + 1);
    s = s.slice(0, at);
  } else if (at >= 0) {
    // "user:password@registry/app" is not a digest: the user info is dropped, never kept as a name or tag (U-27)
    s = s.slice(at + 1);
  }
  let tag: string | null = null;
  const lastSlash = s.lastIndexOf("/");
  const colon = s.lastIndexOf(":");
  if (colon > lastSlash) {
    tag = s.slice(colon + 1) || null;
    s = s.slice(0, colon);
  }
  s = s.toLowerCase().replace(/^(docker\.io|index\.docker\.io|registry-1\.docker\.io)\//, "").replace(/^library\//, "");
  if (!s || !/^[a-z0-9][a-z0-9._\-/:]*$/.test(s)) return null;
  return { name: s, tag, digest };
}

/** Repository name -> endoflife.date slug and the kind of component it is. */
const IMAGE_PRODUCTS: Array<[RegExp, string, ComponentKind]> = [
  [/^(.*\/)?node$/, "nodejs", "runtime"],
  [/^(.*\/)?python$/, "python", "runtime"],
  [/^(.*\/)?pypy$/, "pypy", "runtime"],
  [/^(.*\/)?ruby$/, "ruby", "runtime"],
  [/^(.*\/)?php$/, "php", "runtime"],
  [/^(.*\/)?golang$/, "go", "runtime"],
  [/^(.*\/)?openjdk$/, "openjdk-builds-from-oracle", "runtime"],
  [/^(.*\/)?eclipse-temurin$/, "eclipse-temurin", "runtime"],
  [/^(.*\/)?amazoncorretto$/, "amazon-corretto", "runtime"],
  [/^(.*\/)?azul\/zulu-openjdk(-alpine|-debian)?$/, "azul-zulu", "runtime"],
  [/^mcr\.microsoft\.com\/openjdk\/jdk$/, "microsoft-build-of-openjdk", "runtime"],
  [/^mcr\.microsoft\.com\/dotnet\/(sdk|aspnet|runtime|runtime-deps)$/, "dotnet", "runtime"],
  [/^(.*\/)?(oven\/)?bun$/, "bun", "runtime"],
  [/^(.*\/)?denoland\/deno$/, "deno", "runtime"],
  [/^(.*\/)?rust$/, "rust", "runtime"],
  [/^(.*\/)?erlang$/, "erlang", "runtime"],
  [/^(.*\/)?elixir$/, "elixir", "runtime"],
  [/^(.*\/)?perl$/, "perl", "runtime"],
  [/^(.*\/)?nginx$/, "nginx", "runtime"],
  [/^(.*\/)?nginxinc\/nginx-unprivileged$/, "nginx", "runtime"],
  [/^(.*\/)?httpd$/, "apache-http-server", "runtime"],
  [/^(.*\/)?tomcat$/, "tomcat", "runtime"],
  [/^(.*\/)?caddy$/, "caddy", "runtime"],
  [/^(.*\/)?haproxy$/, "haproxy", "runtime"],
  [/^(.*\/)?traefik$/, "traefik", "runtime"],
  [/^(.*\/)?postgres(ql)?$/, "postgresql", "runtime"],
  [/^(.*\/)?mysql$/, "mysql", "runtime"],
  [/^(.*\/)?mariadb$/, "mariadb", "runtime"],
  [/^(.*\/)?mongo$/, "mongodb", "runtime"],
  [/^(.*\/)?redis$/, "redis", "runtime"],
  [/^(.*\/)?valkey\/valkey$/, "valkey", "runtime"],
  [/^(.*\/)?rabbitmq$/, "rabbitmq", "runtime"],
  [/^(.*\/)?elasticsearch$/, "elasticsearch", "runtime"],
  [/^(.*\/)?kibana$/, "kibana", "runtime"],
  [/^(.*\/)?memcached$/, "memcached", "runtime"],
  [/^(.*\/)?keycloak\/keycloak$/, "keycloak", "runtime"],
  [/^(.*\/)?jenkins\/jenkins$/, "jenkins", "runtime"],
  [/^(.*\/)?grafana\/grafana(-oss|-enterprise)?$/, "grafana", "runtime"],
  [/^(.*\/)?wordpress$/, "wordpress", "runtime"],
  [/^(.*\/)?drupal$/, "drupal", "runtime"],
  [/^(.*\/)?nextcloud$/, "nextcloud", "runtime"],
  [/^(.*\/)?alpine$/, "alpine-linux", "os"],
  [/^(.*\/)?debian$/, "debian", "os"],
  [/^(.*\/)?ubuntu$/, "ubuntu", "os"],
  [/^(.*\/)?centos$/, "centos", "os"],
  [/^(.*\/)?fedora$/, "fedora", "os"],
  [/^(.*\/)?rockylinux(\/rockylinux)?$/, "rocky-linux", "os"],
  [/^(.*\/)?almalinux$/, "almalinux", "os"],
  [/^(.*\/)?amazonlinux$/, "amazon-linux", "os"],
  [/^(.*\/)?oraclelinux$/, "oracle-linux", "os"],
  [/^(.*\/)?opensuse\/leap$/, "opensuse", "os"],
  [/^registry\.access\.redhat\.com\/ubi\d+(\/.*)?$/, "rhel", "os"],
];

const DEBIAN_CODENAMES: Record<string, string> = { trixie: "13", bookworm: "12", bullseye: "11", buster: "10", stretch: "9", jessie: "8", wheezy: "7" };
const UBUNTU_CODENAMES: Record<string, string> = { plucky: "25.04", oracular: "24.10", noble: "24.04", mantic: "23.10", lunar: "23.04", jammy: "22.04", focal: "20.04", bionic: "18.04", xenial: "16.04", trusty: "14.04" };

export interface DerivedEnv {
  product: string;
  version: string | null;
  kind: ComponentKind;
}

/** Leading numeric version of a tag: "18.17-alpine3.19" -> "18.17", "3.11-slim" -> "3.11". */
function tagVersion(tag: string): string | null {
  const m = /^v?(\d+(?:\.\d+){0,3})(?=$|[-_+])/.exec(tag);
  return m ? m[1]! : null;
}

/** Runtime and OS the image name and tag reveal. Empty when unknown. */
export function deriveFromImage(ref: ImageRef): DerivedEnv[] {
  const out: DerivedEnv[] = [];
  const tag = (ref.tag ?? "").toLowerCase();
  const hit = IMAGE_PRODUCTS.find(([re]) => re.test(ref.name));
  if (hit) {
    const [, product, kind] = hit;
    let version = tag ? tagVersion(tag) : null;
    if (!version && product === "debian") version = DEBIAN_CODENAMES[tag.split("-")[0]!] ?? null;
    if (!version && product === "ubuntu") version = UBUNTU_CODENAMES[tag.split("-")[0]!] ?? null;
    if (product === "openjdk-builds-from-oracle" && version) version = version.split(".")[0]!;
    out.push({ product, version, kind });
  }
  // OS part of a language image tag: "-alpine3.19", "-slim-bookworm", "-jammy"
  if (tag && (!hit || hit[2] !== "os")) {
    const alp = /(?:^|[-_])alpine(\d+\.\d+)?(?:$|[-_])/.exec(tag);
    if (alp) out.push({ product: "alpine-linux", version: alp[1] ?? null, kind: "os" });
    for (const [code, ver] of Object.entries(DEBIAN_CODENAMES)) if (new RegExp(`(^|[-_])${code}($|[-_])`).test(tag)) out.push({ product: "debian", version: ver, kind: "os" });
    for (const [code, ver] of Object.entries(UBUNTU_CODENAMES)) if (new RegExp(`(^|[-_])${code}($|[-_])`).test(tag)) out.push({ product: "ubuntu", version: ver, kind: "os" });
  }
  return out;
}
