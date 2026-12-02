// Real OSV record shapes (abridged from osv-vulnerabilities.storage.googleapis.com, 2026-12-02).

export const GHSA_NPM = {
  schema_version: "1.9.0",
  id: "GHSA-35jh-r3h4-6jhm",
  published: "2021-05-06T16:05:51Z",
  modified: "2026-10-17T02:55:38.085813876Z",
  aliases: ["CVE-2021-23337"],
  summary: "Command Injection in lodash",
  details: "`lodash` versions prior to 4.17.21 are vulnerable to Command Injection via the template function.",
  severity: [{ type: "CVSS_V3", score: "CVSS:3.1/AV:N/AC:L/PR:H/UI:N/S:U/C:H/I:H/A:H" }],
  affected: [
    { package: { name: "lodash", ecosystem: "npm", purl: "pkg:npm/lodash" }, ranges: [{ type: "SEMVER", events: [{ introduced: "0" }, { fixed: "4.17.21" }] }] },
    { package: { name: "lodash.template", ecosystem: "npm", purl: "pkg:npm/lodash.template" }, ranges: [{ type: "SEMVER", events: [{ introduced: "0" }, { last_affected: "4.5.0" }] }] },
    {
      package: { name: "lodash-rails", ecosystem: "RubyGems", purl: "pkg:gem/lodash-rails" },
      ranges: [{ type: "ECOSYSTEM", events: [{ introduced: "0" }, { fixed: "4.17.21" }] }],
      versions: ["0.10.0", "4.17.15", "4.17.2"],
    },
  ],
  references: [
    { type: "ADVISORY", url: "https://nvd.nist.gov/vuln/detail/CVE-2021-23337" },
    { type: "WEB", url: "https://github.com/lodash/lodash/commit/3469357cff396a26c363f8c1b5a91dde28ba4b1c" },
    { type: "WEB", url: "javascript:alert(1)" },
  ],
  database_specific: { cwe_ids: ["CWE-77", "CWE-94"], github_reviewed: true, severity: "HIGH" },
};

export const PYSEC = {
  schema_version: "1.7.3",
  id: "PYSEC-2021-59",
  published: "2021-03-15T18:15:00Z",
  modified: "2023-11-08T04:05:29.804412Z",
  aliases: ["CVE-2021-28363", "GHSA-5phf-pp7p-vc2r"],
  details: "The urllib3 library 1.26.x before 1.26.4 for Python omits SSL certificate validation in some cases involving HTTPS to HTTPS proxies. More text follows here.",
  affected: [
    {
      package: { name: "urllib3", ecosystem: "PyPI", purl: "pkg:pypi/urllib3" },
      ranges: [
        { type: "GIT", repo: "https://github.com/urllib3/urllib3", events: [{ introduced: "0" }, { fixed: "8d65ea1ecf6e2cdc27d42124e587c1b83a3118b0" }] },
        { type: "ECOSYSTEM", events: [{ introduced: "1.26.0" }, { fixed: "1.26.4" }] },
      ],
      versions: ["1.26.0", "1.26.1", "1.26.2", "1.26.3"],
    },
  ],
  references: [{ type: "FIX", url: "https://github.com/urllib3/urllib3/commit/8d65ea1ecf6e2cdc27d42124e587c1b83a3118b0" }],
};

export const MAL = {
  schema_version: "1.9.2",
  id: "MAL-2026-20949",
  published: "2026-11-29T04:31:15Z",
  modified: "2026-12-02T02:45:03.886119508Z",
  summary: "Malicious code in @lekzyoung/baileys (npm)",
  details: "@lekzyoung/baileys is a modified copy of a library that silently subscribes the user's account to a channel.",
  affected: [
    {
      package: { name: "@lekzyoung/baileys", ecosystem: "npm", purl: "pkg:npm/%40lekzyoung/baileys" },
      versions: ["1.0.0"],
      database_specific: { cwes: [{ cweId: "CWE-506", name: "Embedded Malicious Code" }] },
    },
  ],
};

export const GO = {
  schema_version: "1.7.3",
  id: "GO-2022-0236",
  published: "2022-07-15T23:04:18Z",
  modified: "2026-02-04T02:54:01.110291Z",
  aliases: ["BIT-golang-2021-31525", "CVE-2021-31525", "GHSA-h86h-8ppg-mxmh"],
  related: ["CGA-gp75-g599-6fr2"],
  summary: "Panic due to large headers in net/http and golang.org/x/net/http/httpguts",
  details: "A malicious HTTP server or client can cause the net/http client or server to panic.",
  affected: [
    {
      package: { name: "stdlib", ecosystem: "Go", purl: "pkg:golang/stdlib" },
      ranges: [{ type: "SEMVER", events: [{ introduced: "0" }, { fixed: "1.15.12" }, { introduced: "1.16.0-0" }, { fixed: "1.16.4" }] }],
    },
    { package: { name: "golang.org/x/net", ecosystem: "Go" }, ranges: [{ type: "SEMVER", events: [{ introduced: "0" }, { fixed: "0.0.0-20210428140749-89ef3d95e781" }] }] },
  ],
  references: [{ type: "FIX", url: "https://go.dev/cl/313069" }],
  database_specific: { review_status: "REVIEWED", url: "https://pkg.go.dev/vuln/GO-2022-0236" },
};

export const DEBIAN = {
  schema_version: "1.9.2",
  id: "DEBIAN-CVE-2026-124040",
  published: "2026-11-06T20:17:22.203Z",
  modified: "2026-12-02T00:00:05.965881601Z",
  upstream: ["CVE-2026-124040"],
  details: "CivetWeb through 1.16, when built with USE_HTTP2 and enable_http2 on, contains a use-after-free vulnerability in handle_http2().",
  affected: [
    {
      package: { name: "civetweb", ecosystem: "Debian:12", purl: "pkg:deb/debian/civetweb?arch=source&distro=bookworm" },
      ranges: [{ type: "ECOSYSTEM", events: [{ introduced: "0" }] }],
      versions: ["1.15+dfsg-4", "1.16+dfsg-1"],
      ecosystem_specific: { urgency: "unimportant" },
    },
  ],
};

export function rec(id: string, extra: Record<string, unknown> = {}): Record<string, unknown> {
  return {
    id,
    modified: "2026-11-01T00:00:00Z",
    summary: `summary of ${id}`,
    affected: [{ package: { name: `pkg-${id.toLowerCase()}`, ecosystem: "npm" }, ranges: [{ type: "SEMVER", events: [{ introduced: "0" }, { fixed: "1.0.1" }] }] }],
    ...extra,
  };
}
