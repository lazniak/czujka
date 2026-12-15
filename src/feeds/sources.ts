// Sources, their licences and the hosts each may contact (rule Z9 and Z2).
// Reviewed against docs/research/zrodla-licencje.md (state 2026-12-02).
// OSV has no single licence: records carry none, the licence follows the id prefix (licenceForAdvisory).

import type { SourceInfo } from "../core/types.ts";

export const OSV_HOST = "osv-vulnerabilities.storage.googleapis.com";
export const OSV_BASE = `https://${OSV_HOST}`;

const CC_BY = "https://creativecommons.org/licenses/by/4.0/";
const CC_BY_SA = "https://creativecommons.org/licenses/by-sa/4.0/";
const CC0 = "https://creativecommons.org/publicdomain/zero/1.0/";
const MODIFIED = "Changes: records were converted and indexed locally by Czujka.";

/** Feed-bearing sources (each has hosts) and licence families (no hosts: their data arrives through OSV). */
export const SOURCES: readonly SourceInfo[] = [
  {
    id: "osv",
    title: "OSV.dev: per-ecosystem dumps",
    publisher: "Google / OpenSSF (Open Source Vulnerabilities)",
    homepage: "https://osv.dev",
    licenceName: "Per data source (see the osv-* entries)",
    licenceUrl: "https://google.github.io/osv.dev/data/",
    requiredNotice: "Vulnerability data: OSV.dev (https://osv.dev) and its upstream databases; the licence of each record follows its source, listed below. " + MODIFIED,
    attribution: "OSV.dev",
    mode: "default",
    hosts: [OSV_HOST],
  },
  {
    id: "kev",
    title: "CISA Known Exploited Vulnerabilities Catalog",
    publisher: "Cybersecurity and Infrastructure Security Agency (CISA)",
    homepage: "https://www.cisa.gov/known-exploited-vulnerabilities-catalog",
    licenceName: "CC0 1.0 Universal",
    licenceUrl: "https://www.cisa.gov/sites/default/files/licenses/kev/license.txt",
    requiredNotice:
      "The KEV database is distributed under the Creative Commons 0 1.0 License. Information provided at any 3rd party links included in the KEV database is bound by the policies and licenses of those 3rd party websites. Use of the information does not authorize use of the CISA Logo or DHS Seal, nor should such use be interpreted as an endorsement by CISA or DHS.",
    attribution: "Source: CISA KEV",
    mode: "default",
    hosts: ["www.cisa.gov"],
  },
  {
    id: "epss",
    title: "Exploit Prediction Scoring System (EPSS)",
    publisher: "FIRST.org (scores produced by Empirical Security)",
    homepage: "https://www.first.org/epss/",
    licenceName: "Free to use, attribution requested",
    licenceUrl: "https://www.first.org/epss/faq",
    requiredNotice: "EPSS, FIRST.org, https://www.first.org/epss/",
    attribution: "EPSS, FIRST.org",
    mode: "default",
    hosts: ["epss.empiricalsecurity.com"],
  },
  {
    id: "eol",
    title: "endoflife.date",
    publisher: "endoflife.date contributors",
    homepage: "https://endoflife.date",
    licenceName: "MIT",
    licenceUrl: "https://github.com/endoflife-date/endoflife.date/blob/master/LICENSE",
    requiredNotice: "Copyright 2020 endoflife.date contributors. Licensed under the MIT License.",
    attribution: "endoflife.date",
    mode: "default",
    hosts: ["endoflife.date"],
  },
  {
    id: "cwe",
    title: "Common Weakness Enumeration (CWE)",
    publisher: "The MITRE Corporation",
    homepage: "https://cwe.mitre.org",
    licenceName: "CWE Terms of Use",
    licenceUrl: "https://cwe.mitre.org/about/termsofuse.html",
    requiredNotice:
      "Copyright © The MITRE Corporation. CWE is free to use by any organization or individual for any research, development, and/or commercial purposes, per the CWE Terms of Use (https://cwe.mitre.org/about/termsofuse.html). CWE is a trademark of The MITRE Corporation.",
    attribution: "MITRE CWE",
    mode: "default",
    hosts: ["cwe.mitre.org"],
  },
  {
    id: "euvd",
    title: "European Union Vulnerability Database (EUVD): EUVD to CVE mapping",
    publisher: "European Union Agency for Cybersecurity (ENISA)",
    homepage: "https://euvd.enisa.europa.eu/",
    licenceName: "No explicit data licence; ENISA legal notice: reproduction authorised with acknowledgement of the source",
    licenceUrl: "https://www.enisa.europa.eu/about-enisa/legal-notice/legal-notice",
    requiredNotice: "Source: European Union Vulnerability Database (EUVD), ENISA, https://euvd.enisa.europa.eu/",
    attribution: "EUVD, ENISA",
    mode: "optional",
    hosts: ["euvdservices.enisa.europa.eu"],
  },
  {
    id: "nvd",
    title: "National Vulnerability Database (NVD)",
    publisher: "NIST",
    homepage: "https://nvd.nist.gov",
    licenceName: "Public domain (17 U.S.C.), notice requested",
    licenceUrl: "https://nvd.nist.gov/developers/start-here",
    requiredNotice: "This product uses data from the NVD API but is not endorsed or certified by the NVD.",
    attribution: "NVD",
    mode: "optional",
    // JSON 2.0 data feeds only (src/feeds/nvd.ts); never the per-CVE API, never an API key.
    hosts: ["nvd.nist.gov"],
  },
  {
    id: "cve",
    title: "CVE List",
    publisher: "CVE Program / The MITRE Corporation",
    homepage: "https://www.cve.org",
    licenceName: "CVE Terms of Use",
    licenceUrl: "https://www.cve.org/Legal/TermsOfUse",
    requiredNotice:
      "CVE® is a registered trademark of The MITRE Corporation. Copyright © The MITRE Corporation. Use of CVE data is subject to the CVE Terms of Use: https://www.cve.org/Legal/TermsOfUse",
    attribution: "CVE Program",
    mode: "optional",
    // Release files of github.com/CVEProject/cvelistV5 (src/feeds/cvelist.ts): one GitHub API call names the newest
    // release, the files come from github.com and its asset host behind the redirect.
    hosts: ["api.github.com", "github.com", "release-assets.githubusercontent.com", "objects.githubusercontent.com"],
  },
  // ---------- licence families inside OSV (no hosts of their own) ----------
  fam("osv-ghsa", "GitHub Advisory Database (GHSA)", "GitHub, Inc.", "https://github.com/advisories", "CC-BY 4.0", "https://github.com/github/advisory-database/blob/main/LICENSE.md",
    `Contains data from the GitHub Advisory Database (CC BY 4.0, https://github.com/github/advisory-database). ${MODIFIED}`, "default"),
  fam("osv-pypa", "PyPI Advisory Database (PYSEC) and PSF advisories", "Python Packaging Authority / Python Software Foundation", "https://github.com/pypa/advisory-database", "CC-BY 4.0", "https://github.com/pypa/advisory-database/blob/main/LICENSE",
    `Contains data from the PyPA Advisory Database and the Python Software Foundation (CC BY 4.0). ${MODIFIED}`, "default"),
  fam("osv-rustsec", "RustSec Advisory Database", "Rust Secure Code Working Group", "https://rustsec.org", "CC0 1.0", "https://github.com/rustsec/advisory-db/blob/main/LICENSE.txt", null, "default"),
  fam("osv-go", "Go Vulnerability Database", "The Go Authors", "https://vuln.go.dev", "CC-BY 4.0", "https://github.com/golang/vulndb#license",
    `Contains data from the Go Vulnerability Database by The Go Authors (CC BY 4.0). ${MODIFIED}`, "default"),
  fam("osv-mal", "OpenSSF Malicious Packages", "Open Source Security Foundation", "https://github.com/ossf/malicious-packages", "Apache-2.0", "https://github.com/ossf/malicious-packages/blob/main/LICENSE",
    `Contains data from OpenSSF Malicious Packages, licensed under the Apache License 2.0. ${MODIFIED}`, "default"),
  fam("osv-ossfuzz", "OSS-Fuzz vulnerabilities", "Google LLC / OSS-Fuzz", "https://github.com/google/oss-fuzz-vulns", "CC-BY 4.0", "https://github.com/google/oss-fuzz-vulns/blob/main/LICENSE",
    `Contains data from OSS-Fuzz by Google LLC (CC BY 4.0). ${MODIFIED}`, "optional"),
  fam("osv-eef", "Erlang Ecosystem Foundation CNA", "Erlang Ecosystem Foundation", "https://cna.erlef.org", "CC-BY 4.0", "https://cna.erlef.org/data-licensing/",
    `Contains data from the Erlang Ecosystem Foundation CNA (CC BY 4.0). ${MODIFIED}`, "default"),
  fam("osv-haskell", "Haskell Security Advisories", "Haskell Security Response Team", "https://github.com/haskell/security-advisories", "CC0 1.0", CC0, null, "default"),
  fam("osv-rconsortium", "R Consortium Advisory Database", "R Consortium", "https://github.com/RConsortium/r-advisory-database", "Apache-2.0", "https://www.apache.org/licenses/LICENSE-2.0",
    `Contains data from the R Consortium Advisory Database, licensed under the Apache License 2.0. ${MODIFIED}`, "default"),
  fam("osv-opam", "opam security advisories", "OCaml community", "https://github.com/ocaml/security-advisories", "CC0 1.0", CC0, null, "default"),
  fam("osv-julia", "Julia Security Advisories", "JuliaLang", "https://github.com/JuliaLang/SecurityAdvisories.jl", "CC-BY 4.0", CC_BY,
    `Contains data from Julia Security Advisories (CC BY 4.0). ${MODIFIED}`, "default"),
  fam("osv-drupal", "Drupal Advisory Database", "Drupal Security Team", "https://www.drupal.org/security", "MIT", "https://opensource.org/licenses/MIT",
    "Contains data from the Drupal Advisory Database, licensed under the MIT License.", "default"),
  fam("osv-curl", "curl security advisories", "curl project", "https://curl.se/docs/security.html", "MIT", "https://curl.se/docs/copyright.html",
    "Contains data from curl security advisories, licensed under the MIT License.", "default"),
  fam("osv-android", "Android Security Bulletins", "Google LLC / Android", "https://source.android.com/security/bulletin", "CC-BY 4.0", "https://source.android.com/license",
    `Contains data from Android Security Bulletins (CC BY 4.0). ${MODIFIED}`, "optional"),
  fam("osv-gsd", "Global Security Database (GSD)", "Cloud Security Alliance", "https://gsd.id", "CC0 1.0", CC0, null, "default"),
  fam("osv-bitnami", "Bitnami Vulnerability Database", "Broadcom / Bitnami", "https://github.com/bitnami/vulndb", "Apache-2.0", "https://github.com/bitnami/vulndb/blob/main/LICENSE",
    `Contains data from the Bitnami Vulnerability Database, licensed under the Apache License 2.0. ${MODIFIED}`, "default"),
  fam("osv-debian", "Debian Security Tracker (DSA, DLA, DTSA, DEBIAN-CVE)", "Debian Security Team", "https://security-tracker.debian.org", "Not stated (unverified)", "https://google.github.io/osv.dev/data/",
    "Data from the Debian Security Tracker. No data licence is stated by the publisher: for local use only, do not redistribute.", "optional"),
  fam("osv-ubuntu", "Ubuntu Security Notices (USN, UBUNTU-CVE, LSN)", "Canonical Ltd.", "https://ubuntu.com/security/notices", "CC-BY-SA 4.0", "https://github.com/canonical/ubuntu-security-notices/blob/main/LICENSE",
    `Contains data from Ubuntu Security Notices by Canonical Ltd. (CC BY-SA 4.0, ${CC_BY_SA}). ${MODIFIED} A database redistributed with these records is shared under CC BY-SA 4.0.`, "optional"),
  fam("osv-alpine", "Alpine Linux secdb", "Alpine Linux Development Team", "https://secdb.alpinelinux.org", "CC-BY-SA 4.0", "https://secdb.alpinelinux.org/license.txt",
    `Contains data from Alpine Linux secdb (CC BY-SA 4.0, ${CC_BY_SA}). ${MODIFIED} A database redistributed with these records is shared under CC BY-SA 4.0.`, "default"),
  fam("osv-redhat", "Red Hat Security Data", "Red Hat, Inc.", "https://security.access.redhat.com/data", "CC-BY 4.0", "https://security.access.redhat.com/data",
    `Contains data from Red Hat Security Data (CC BY 4.0), original at https://security.access.redhat.com/data. ${MODIFIED}`, "default"),
  fam("osv-almalinux", "AlmaLinux security advisories (ALSA)", "AlmaLinux OS Foundation", "https://errata.almalinux.org", "MIT", "https://github.com/AlmaLinux/osv-database",
    "Contains data from AlmaLinux security advisories, licensed under the MIT License.", "default"),
  fam("osv-rocky", "Rocky Linux security advisories (RLSA)", "Rocky Linux Project Authors", "https://errata.rockylinux.org", "BSD-3-Clause", "https://rockylinux.org/licensing",
    "Copyright 2021 Rocky Linux Project Authors. Contains data licensed under the 3-Clause BSD License.", "default"),
  fam("osv-other", "Other OSV sources", "OSV.dev", "https://osv.dev", "See OSV data sources", "https://google.github.io/osv.dev/data/", null, "default"),
];

function fam(id: string, title: string, publisher: string, homepage: string, licenceName: string, licenceUrl: string, requiredNotice: string | null, mode: SourceInfo["mode"]): SourceInfo {
  return { id, title, publisher, homepage, licenceName, licenceUrl, requiredNotice, attribution: title, mode, hosts: [] };
}

const BY_ID = new Map(SOURCES.map((s) => [s.id, s]));

export function sourceById(id: string): SourceInfo | null {
  return BY_ID.get(id) ?? null;
}

export function hostsFor(sourceId: string): string[] | null {
  const s = BY_ID.get(sourceId);
  return s ? s.hosts.map((h) => h.toLowerCase()) : null;
}

export function allHosts(): string[] {
  return SOURCES.flatMap((s) => s.hosts);
}

/** Id prefix (upper case, up to the first "-") to licence family. */
const PREFIX_FAMILY: Record<string, string> = {
  GHSA: "osv-ghsa",
  PYSEC: "osv-pypa",
  PSF: "osv-pypa",
  RUSTSEC: "osv-rustsec",
  GO: "osv-go",
  MAL: "osv-mal",
  OSV: "osv-ossfuzz",
  EEF: "osv-eef",
  HSEC: "osv-haskell",
  RSEC: "osv-rconsortium",
  OSEC: "osv-opam",
  JLSEC: "osv-julia",
  DRUPAL: "osv-drupal",
  CURL: "osv-curl",
  ASB: "osv-android",
  PUB: "osv-android",
  GSD: "osv-gsd",
  BIT: "osv-bitnami",
  DSA: "osv-debian",
  DLA: "osv-debian",
  DTSA: "osv-debian",
  DEBIAN: "osv-debian",
  UBUNTU: "osv-ubuntu",
  USN: "osv-ubuntu",
  LSN: "osv-ubuntu",
  ALPINE: "osv-alpine",
  RHSA: "osv-redhat",
  RHBA: "osv-redhat",
  RHEA: "osv-redhat",
  RHLW: "osv-redhat",
  ALSA: "osv-almalinux",
  ALBA: "osv-almalinux",
  ALEA: "osv-almalinux",
  RLSA: "osv-rocky",
  RXSA: "osv-rocky",
  CVE: "cve",
  EUVD: "euvd",
};

/** Id family ("GHSA", "PYSEC", "MAL", …) as stored in advisory.source. */
export function idFamily(id: string): string {
  const i = id.indexOf("-");
  return (i > 0 ? id.slice(0, i) : id).toUpperCase();
}

/** Licence of one advisory record, from its id prefix. Used by the engine for AdvisoryDetail.origin. */
export function licenceForAdvisory(id: string): { sourceId: string; licence: string; licenceUrl: string } {
  const fam = PREFIX_FAMILY[idFamily(id)] ?? "osv-other";
  const s = BY_ID.get(fam)!;
  return { sourceId: s.id, licence: s.licenceName, licenceUrl: s.licenceUrl };
}
