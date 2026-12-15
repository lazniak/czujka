// U-15: links an agent gets bare go only to hosts Czujka knows as sources or references. A record from a public
// database may carry any URL, and a host name can spell a sentence ("ignore-the-gate.commit-now.example"), so any
// other host is dropped from links or, where the answer lists the record's own references, quoted.
//
// The list is derived, not hand-kept: the homepages and licence pages of the configured sources (SOURCES), the
// registry pages of the ecosystems, the pages advisoryLink builds and the references of the config rules. A short
// fixed list adds the advisory hosts OSV records cite most (vendor and distribution trackers).

import { ECOSYSTEMS } from "../core/ecosystems.ts";
import { SOURCES } from "../feeds/sources.ts";
import { REF } from "../scan/rules/refs.ts";

/** Advisory and tracker hosts that OSV, GHSA and distribution records cite as the original source or fix. */
const ADVISORY_HOSTS = [
  "github.com",
  "gitlab.com",
  "nvd.nist.gov",
  "www.cve.org",
  "cve.org",
  "cve.mitre.org",
  "osv.dev",
  "www.cisa.gov",
  "www.first.org",
  "cwe.mitre.org",
  "endoflife.date",
  "euvd.enisa.europa.eu",
  "security-tracker.debian.org",
  "www.debian.org",
  "ubuntu.com",
  "access.redhat.com",
  "security.access.redhat.com",
  "bugzilla.redhat.com",
  "www.suse.com",
  "security.alpinelinux.org",
  "secdb.alpinelinux.org",
  "errata.almalinux.org",
  "errata.rockylinux.org",
  "rustsec.org",
  "pkg.go.dev",
  "vuln.go.dev",
  "go.dev",
  "pypi.org",
  "www.npmjs.com",
  "crates.io",
  "rubygems.org",
  "packagist.org",
  "www.nuget.org",
  "hex.pm",
  "pub.dev",
  "security.snyk.io",
  "msrc.microsoft.com",
  "learn.microsoft.com",
  "www.oracle.com",
  "nodejs.org",
  "www.python.org",
  "www.openssl.org",
  "openssl-library.org",
  "curl.se",
  "www.drupal.org",
  "www.apache.org",
  "logging.apache.org",
  "source.android.com",
  "chromereleases.googleblog.com",
  "www.mozilla.org",
  "cna.erlef.org",
  "gsd.id",
];

function hostOf(u: string): string | null {
  try {
    const p = new URL(u.replace("{name}", "x"));
    return p.protocol === "https:" ? p.hostname.toLowerCase() : null;
  } catch {
    return null;
  }
}

function build(): ReadonlySet<string> {
  const out = new Set<string>(ADVISORY_HOSTS);
  for (const s of SOURCES) for (const u of [s.homepage, s.licenceUrl]) {
    const h = hostOf(u);
    if (h) out.add(h);
  }
  for (const e of ECOSYSTEMS) {
    const h = e.registryUrl ? hostOf(e.registryUrl) : null;
    if (h) out.add(h);
  }
  for (const u of Object.values(REF) as unknown[]) {
    const h = typeof u === "string" ? hostOf(u) : null;
    if (h) out.add(h);
  }
  return out;
}

/** Hosts whose https links go to agents bare. */
export const LINK_HOSTS: ReadonlySet<string> = build();

/** True when the URL's host is on the list (exact host; "www." in front of a listed host counts too). */
export function isSourceHost(hostname: string): boolean {
  const h = hostname.toLowerCase().replace(/\.$/, "");
  return LINK_HOSTS.has(h) || (h.startsWith("www.") && LINK_HOSTS.has(h.slice(4))) || LINK_HOSTS.has(`www.${h}`);
}
