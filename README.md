<p align="center">
  <img src="docs/img/banner.webp" alt="Czujka: local vulnerability sentinel for AI coding agents. MCP server, browser panel, offline CVE database, commit gate." width="100%">
</p>

<p align="center">
  <a href="LICENSE"><img alt="Licence: MIT" src="https://img.shields.io/badge/licence-MIT-D1AE53?style=flat-square&labelColor=0A0A0C"></a>
  <img alt="Version 0.0.1a alpha" src="https://img.shields.io/badge/version-0.0.1a%20alpha-B0B8C4?style=flat-square&labelColor=0A0A0C">
  <img alt="MCP server" src="https://img.shields.io/badge/MCP-server-D1AE53?style=flat-square&labelColor=0A0A0C">
  <img alt="Tested on Windows 11" src="https://img.shields.io/badge/tested-Windows%2011-B0B8C4?style=flat-square&labelColor=0A0A0C">
  <img alt="Runtime dependencies: zero" src="https://img.shields.io/badge/runtime%20deps-0-B0B8C4?style=flat-square&labelColor=0A0A0C">
</p>

<p align="center">
  <a href="#quick-start">Quick start</a> ·
  <a href="#what-you-get">What you get</a> ·
  <a href="#use-cases">Use cases</a> ·
  <a href="#a-tour-of-the-panel">Screenshots</a> ·
  <a href="#faq">FAQ</a> ·
  <a href="README.pl.md">Polski</a>
</p>

# Czujka: a local vulnerability scanner and MCP security server for AI coding agents

**Czujka stops your AI coding agent from adding vulnerable or malicious packages, and tells you in one sentence what to fix first.**

It runs on your own computer. It keeps a local copy of the public vulnerability databases (OSV, GitHub Security Advisories, CISA KEV, FIRST EPSS, endoflife.date) and checks your projects against it. Claude Code, Cursor, Codex, Copilot, Gemini CLI and 19 other agents ask it through MCP before they install anything. You see the result in a calm browser panel: a light, a deadline and the exact command that fixes the problem.

Nothing about your projects leaves your computer. No account, no cloud, no telemetry. Free and open source under the MIT licence.

> Czujka (Polish for "sensor", the kind on a smoke alarm) is pronounced *CHOOY-ka*.

<p align="center">
  <img src="docs/img/panel-start-simple.webp" alt="Czujka panel start screen: 19 things to fix, 4 urgent by tomorrow, tiles for priorities P1 to P4 with deadlines" width="100%">
</p>

## Why Czujka

AI agents write code fast and install packages faster. They pick versions from memory, and that memory is months old. A single `npm install` can pull a package with a known remote code execution flaw, or a package already reported as malware.

Czujka puts a check in that loop, where it costs nothing:

- **Your agent checks before it installs.** It asks Czujka about every new or upgraded dependency and gets a safe version back. You do not have to remember to run a scanner.
- **You know what to fix first.** Every finding gets a priority from P1 to P4. Each priority has a deadline: 3 days, 14 days, 60 days or "at the next upgrade". Actively exploited flaws (CISA KEV) and malicious packages go to the top.
- **You get the fix, not just the alert.** Each card says what to do in plain words and gives the command to copy: `npm install lodash@4.17.21`, `mvn versions:use-dep-version ...`, and so on.
- **Commits stop when they should.** The commit gate blocks while a P1 is open, and also when a scan could not read a file. Silence never counts as "clean".
- **Your code stays private.** Only whole public data files are downloaded, the same ones every user downloads. Package names, versions, paths and results never leave the machine.
- **It works offline.** After the first download Czujka keeps working on the last data and tells you how old it is.

## What you get

| | |
|---|---|
| **MCP server for AI agents** | 14 tools, 3 prompts, 3 resources. `check_packages`, `scan_project`, `check_config`, `check_technology`, `search_advisories` and more. HTTP and stdio transports. |
| **One-command agent setup** | `czujka connect claude-code` (or `--all`) for 24 clients, with a backup of every file it touches. |
| **Project scanner (SCA)** | Lockfiles and manifests for npm, pnpm, Yarn, Bun, Deno, PyPI (pip, Poetry, uv, Pipenv), crates.io, Go, Maven, Gradle, NuGet, Packagist, RubyGems, Hex, Pub, Swift, CocoaPods and GitHub Actions. |
| **Configuration checks** | 117 rules for Dockerfile, Docker Compose, GitHub Actions, Kubernetes, Terraform, nginx, SSH, npm and Python settings, plus leaked secrets (reported by type, never by value). |
| **"Check this computer"** | Operating system, runtimes on `PATH` and installed programs: end of support and known exploited flaws. |
| **Priorities with deadlines** | P1 to P4, driven by CISA KEV, EPSS, severity and how exposed the project is (internet, internal, local). |
| **Commit gate** | Exit code 1 for `czujka scan`, `blocked: true` for agents. Each reason is named. The panel, the CLI and agents get the same answer, including projects nested inside the repository. Exceptions to the gate carry a review date and stop working after it. |
| **Work orders** | Click "Order the fix" in the panel. The next agent session in that project picks it up, fixes it, rescans and closes it. |
| **Browser panel** | Simple mode with one light and a to-do list, specialist mode with a database explorer, package and advisory cards, KEV and end-of-life views, CycloneDX 1.6 SBOM export. English and Polish, dark and light theme, `Ctrl+K` command palette. |
| **Self-check** | 17 tests every 24 hours, including canary packages with known answers (Log4Shell, lodash, event-stream, requests). |
| **Small footprint** | One binary. Zero runtime dependencies beyond Bun's built-in modules. Listens on `127.0.0.1` only. Scans run in a worker thread, so a large monorepo never freezes the panel or the agent's answers. |

## How it works

```mermaid
flowchart LR
  subgraph internet[Public data, downloaded whole]
    OSV[OSV.dev dumps<br/>GHSA, PYSEC, RUSTSEC, GO, MAL]
    KEV[CISA KEV]
    EPSS[FIRST EPSS]
    EOL[endoflife.date]
  end
  subgraph pc[Your computer]
    DB[(Local SQLite<br/>copy)]
    ENG[Czujka daemon<br/>127.0.0.1:47650]
    REPO[Your projects<br/>lockfiles, configs]
    AGENT[AI coding agent]
    YOU[Browser panel]
  end
  OSV --> DB
  KEV --> DB
  EPSS --> DB
  EOL --> DB
  DB --> ENG
  REPO -. read only .-> ENG
  AGENT <-- MCP --> ENG
  YOU <-- HTTP --> ENG
```

Data flows in one direction. Czujka downloads complete public files on its own schedule. It never asks a server about a specific package, so the set of downloads reveals nothing about what you build. Matching happens locally.

## Quick start

You need [Bun](https://bun.sh). Prebuilt binaries are not published yet.

**Windows**

```powershell
git clone https://github.com/lazniak/czujka.git
cd czujka
bun install
bun scripts/build.ts --target bun-windows-x64
powershell -ExecutionPolicy Bypass -File scripts\install.ps1
```

**Linux and macOS**

```sh
git clone https://github.com/lazniak/czujka.git
cd czujka
bun install
bun scripts/build.ts --target bun-linux-x64   # or bun-linux-arm64, bun-darwin-x64, bun-darwin-arm64
sh scripts/install.sh
```

The installer needs no administrator rights. It copies the program to your user folder, adds it to `PATH`, sets up autostart and starts the daemon. The first data download takes a few minutes. The database is about 1.1 GB after it.

**Connect your agent and open the panel**

```sh
czujka connect claude-code   # or: czujka connect --all
czujka open
```

Restart the agent. From now on it checks packages with Czujka on its own. To try it by hand:

```sh
czujka check npm lodash 4.17.20
```

```
Vulnerable: lodash 4.17.20 (npm). Hits: 4.

Id                   Severity  KEV  EPSS  Fix      Source
GHSA-35jh-r3h4-6jhm  high           21%   4.17.21  https://github.com/advisories/GHSA-35jh-r3h4-6jhm
GHSA-r5fr-rjxr-66jc  high           3%    4.18.0   https://github.com/advisories/GHSA-r5fr-rjxr-66jc
GHSA-29mw-wpgm-hmr9  medium         7%    4.17.21  https://github.com/advisories/GHSA-29mw-wpgm-hmr9
GHSA-xxjr-mmjv-4gpg  medium         2%    4.17.23  https://github.com/advisories/GHSA-xxjr-mmjv-4gpg
Safe version: 4.18.0
```

Scan a whole project:

```sh
czujka scan ~/code/my-project
```

## Use cases

### A developer working with Claude Code, Cursor or Codex

You ask the agent to add PDF export. It reaches for a library it remembers. Before it runs `npm install`, it calls `check_packages`, learns that the version has a known flaw and installs the fixed one instead. You never see the vulnerable version in your lockfile.

### A team that wants one light per project

Each project gets green, amber or red, and a sentence like "4 urgent by tomorrow". The team lead does not read CVE identifiers. They see what is overdue and what to do about it.

### A pre-commit or CI gate

`czujka scan` exits with code 1 when the gate blocks, so it fits a Git hook or a CI step. Agents get the same answer through MCP and are told not to commit while it says `blocked`. In Claude Code, `czujka hook claude-code` can also run after every edit: change a lockfile or a Dockerfile and the agent hears about a bad package or a risky setting before it moves on.

### Handing a project over to a client

Before delivery, scan the repository and export a CycloneDX 1.6 SBOM from the panel. You hand over a list of components and the state of known flaws, with the date of the data behind it.

### Organisations that cannot send code outside

Public sector, finance, healthcare, defence suppliers. Czujka sends no package names, no paths and no results anywhere. It talks only to the public data hosts listed for each source. The panel logs every outbound request, so your security team can check that.

### Checking a laptop, not only a repository

"Check this computer" lists the operating system, runtimes and installed programs that are past end of support or have flaws exploited in attacks. Useful before an audit, or on a machine that has not been updated for a while.

### Security triage

The specialist view combines severity (CVSS), the chance of exploitation in the next 30 days (EPSS) and the CISA catalogue of exploited flaws. Search the local database by identifier, keyword or weakness class (CWE), and save queries.

## A tour of the panel

**A finding with its fix.** What is wrong, how urgent, and the command that fixes it. "Order the fix" hands it to your agent.

<img src="docs/img/finding-card.webp" alt="Finding card: log4j-core 2.14.1 has 2 known vulnerabilities, 2 exploited in attacks, P1, EPSS 94.4%, what to do: upgrade to 2.16.0, with a copyable mvn command and an Order the fix button" width="100%">

**A project page with the commit gate.** The gate says whether a commit may go ahead and why.

<img src="docs/img/panel-project.webp" alt="Project page with the commit gate status and findings grouped by deadline" width="100%">

**This computer.** End of support for runtimes and the operating system, with the date and the supported line to move to.

<img src="docs/img/panel-this-computer.webp" alt="This computer: Node.js 20 lost security support, move to Node.js 24, commit gate passes" width="100%">

**Advisory card.** CVSS, EPSS, CISA KEV status and where the advisory hits on this machine, with links to the sources.

<img src="docs/img/panel-advisory.webp" alt="Advisory card for Log4Shell, GHSA-jfh8-c2jp-5v3q, CVE-2021-44228: CVSS 10.0, EPSS 94.4%, exploited in the wild, one hit in project acme-payments-api" width="100%">

**Agents.** Which AI agents are on this computer and which are connected. One click to connect or disconnect.

<img src="docs/img/panel-agents.webp" alt="Agents view: Claude Code and Cursor connected, Codex CLI and VS Code GitHub Copilot ready to connect" width="100%">

**Sources and licences.** Where every record comes from, its licence, size, checksum and freshness.

<img src="docs/img/panel-sources.webp" alt="Sources and licences: OSV feeds for npm, PyPI, Maven, crates.io, Go, NuGet, Packagist with status, record count, size and next check" width="100%">

**Self-check.** Czujka tests itself: listening address, HTTP guards, token strength, database integrity, data age and canary packages.

<img src="docs/img/panel-selfcheck.webp" alt="Self-check: listens only on this computer, HTTP guards, access token strength, all passed" width="100%">

**Light theme and phone.** Dark, light or automatic theme, and a layout that works on a narrow screen.

<p>
  <img src="docs/img/panel-light.webp" alt="Panel in light theme, specialist mode with sidebar" width="72%">
  <img src="docs/img/panel-mobile.webp" alt="Panel on a phone screen" width="26%">
</p>

Screenshots show the built-in sample data (`bun src/ui/dev/mock-server.ts`), not a real machine.

## Supported AI agents

`czujka connect` writes its own entry to the agent's configuration, keeps a backup and touches nothing else. `--dry-run` shows the change first.

Claude Code, Claude Desktop, OpenAI Codex, Cursor, VS Code with GitHub Copilot, GitHub Copilot CLI, Gemini CLI, Windsurf, Zed, Cline, Roo Code, Kilo Code, Continue, Goose, Kiro, Amp, Qwen Code, Crush, Warp, LM Studio, opencode, Antigravity, Visual Studio and JetBrains AI Assistant.

Any other MCP client can use `czujka mcp` (stdio) or `http://127.0.0.1:47650/mcp`. Details: [docs/KLIENCI.md](docs/KLIENCI.md).

### MCP tools

| Tool | When the agent calls it |
|---|---|
| `check_packages` | Before adding, upgrading or pinning a dependency. Up to 500 packages at once. |
| `scan_project` | When it starts work in a repository and before every commit. |
| `project_status` | To read the state without a new scan. |
| `list_findings` | For a filtered list of findings. |
| `search_advisories` | For a question about a technology, a weakness class (CWE) or an identifier. |
| `get_advisory` | For details and source links of one advisory. |
| `check_technology` | When choosing a runtime, database, server or OS version: end of support and KEV. |
| `check_config` | After editing a Dockerfile, compose file, CI workflow, nginx, SSH, Kubernetes or Terraform. |
| `set_guidelines` | When you give project rules. Agents can only tighten them. |
| `system_scan` | When you ask about the state of this computer. |
| `czujka_status` | Before relying on a clean answer: data age and source health. |
| `list_orders`, `claim_order`, `complete_order` | To pick up fixes you ordered in the panel. |

Text that comes from advisories or repositories reaches the agent trimmed and wrapped in `<untrusted_advisory_text>` delimiters, so a hostile description cannot pass itself off as an instruction.

## Supported ecosystems and files

| Ecosystem | Files read |
|---|---|
| npm and friends | `package-lock.json`, `npm-shrinkwrap.json`, `pnpm-lock.yaml`, `yarn.lock`, `bun.lock`, `deno.lock`, `package.json` |
| Python | `requirements*.txt`, `poetry.lock`, `uv.lock`, `Pipfile.lock`, `pdm.lock`, `pyproject.toml` |
| Rust | `Cargo.lock`, `Cargo.toml` |
| Go | `go.mod`, `go.sum` |
| Java and Kotlin | `pom.xml`, `build.gradle`, `build.gradle.kts`, `gradle.lockfile` |
| .NET | `packages.lock.json`, `*.csproj`, `packages.config` |
| PHP | `composer.lock`, `composer.json` |
| Ruby | `Gemfile.lock` |
| Elixir | `mix.lock` |
| Dart and Flutter | `pubspec.lock`, `pubspec.yaml` |
| Swift | `Package.resolved` |
| CocoaPods | `Podfile.lock` |
| GitHub Actions | `.github/workflows/*.yml` |
| Runtimes | `Dockerfile`, `.nvmrc`, `.python-version`, `.tool-versions`, `global.json` and others |

A known format Czujka cannot read (for example `bun.lockb` without `bun.lock`, or `conan.lock`) is reported, and the scan counts as incomplete. It never passes quietly.

## Where the data comes from

23 sources are enabled from installation, all with a clear licence. They are 19 OSV.dev ecosystem dumps (GitHub Security Advisories, PYSEC, RUSTSEC, Go, malicious packages MAL, Alpine, Rocky Linux, AlmaLinux, Red Hat and more), CISA KEV, FIRST EPSS, endoflife.date and MITRE CWE. Debian, Ubuntu, ENISA EUVD, NVD and the CVE List are available, off by default, and only you can switch them on. NVD and the CVE List add CVSS scores and CWE to advisories that lack them and list CVEs for a technology version; they never create package findings on their own.

| Source | What it gives | Licence |
|---|---|---|
| OSV.dev | Package vulnerabilities and malicious packages | Per record: CC0, CC-BY 4.0, Apache-2.0, MIT, BSD, CC-BY-SA 4.0 |
| CISA KEV | Vulnerabilities exploited in attacks | CC0 1.0 |
| FIRST EPSS | Probability of exploitation in 30 days | Free to use, attribution requested |
| endoflife.date | End of support for runtimes and systems | MIT |
| MITRE CWE | Weakness classes | CWE Terms of Use |
| NVD (optional) | CVSS and CWE for CVEs, CPE for technology checks | Public domain. This product uses data from the NVD API but is not endorsed or certified by the NVD. |
| CVE List V5 (optional) | CVE records with CNA and CISA-ADP scores | CVE Terms of Use |

Full analysis: [docs/ZRODLA-I-LICENCJE.md](docs/ZRODLA-I-LICENCJE.md) (Polish). It is an indicative analysis, not legal advice.

## Privacy and security by design

1. **Loopback only.** The server listens on `127.0.0.1`. A foreign `Host` gets 421, a foreign `Origin` gets 403. Access needs a 256-bit token or a panel session. The CLI proves the server is real before it sends the token.
2. **One door to the internet.** HTTPS, GET and HEAD only, no body, no cookies, only hosts on each source's list. Every request is logged and visible in the panel.
3. **Data is not instructions.** Advisory text and repository names reach the agent wrapped in delimiters. The panel renders them as text, under a strict Content Security Policy.
4. **Read only, fail closed.** The scanner never runs project code, never calls a package manager and never leaves the project root. An unreadable file or an ecosystem without data closes the gate.
5. **Agents can only tighten.** Through MCP an agent cannot accept a malicious package, a P1 finding or a whole configuration rule. Only a person can, in the panel, with a reason and an end date of at most 180 days.

Threat model: [docs/BEZPIECZENSTWO.md](docs/BEZPIECZENSTWO.md). Architecture: [docs/ARCHITEKTURA.md](docs/ARCHITEKTURA.md) (both in Polish).

## FAQ

**Does Czujka send my code or my package list anywhere?**
No. It downloads whole public files, the same for every user, and matches locally. Package names, versions, paths and results stay on your computer. The panel shows a log of every outbound request.

**Does it work without internet?**
Yes. Turn off `feeds.autoUpdate` and Czujka keeps working on the last data. Every answer says how old the data is.

**Which agents does it work with?**
24 clients have one-command setup, including Claude Code, Cursor, Codex, GitHub Copilot in VS Code, Gemini CLI, Windsurf, Zed and Cline. Any MCP client works through `czujka mcp`.

**Is it a replacement for Dependabot, npm audit or a commercial SCA tool?**
It overlaps with them for known vulnerabilities in dependencies. The difference: it answers the agent before the install, works offline, needs no account and keeps everything on your machine. It does not open pull requests and it is not a SAST tool. Many teams will want both.

**Does it fix things by itself?**
No. It gives the fixed version and the command. A person or an agent decides. With work orders, you decide in the panel and the agent does the work.

**How big is the database?**
About 1.1 GB after the first full download (December 2026). After that Czujka downloads increments, and a full dump of each OSV ecosystem at least once every 7 days.

**Is it ready for production?**
It is an alpha. It has had five internal security reviews and runs a self-check daily, but it has not had an independent audit. Treat a clean result as "no known entries", not as proof of safety.

**Why "Czujka"?**
It is the Polish word for a detector, like the smoke detector on your ceiling. Quiet until it matters.

## Commands

| Command | What it does |
|---|---|
| `czujka open [--print]` | Opens the panel with a one-time login link. |
| `czujka scan [path] [--confirm-vanished]` | Scans a folder. Exit code 1 when the gate blocks. |
| `czujka check <ecosystem> <name> [version]` | Checks one package. Exit code 1 for a vulnerable or malicious one. |
| `czujka connect [client\|--all] [--http] [--rules] [--dry-run]` | Connects an agent. |
| `czujka disconnect <client>` | Disconnects an agent. |
| `czujka clients` | Lists MCP agents found on this computer. |
| `czujka update [source] [--force] [--no-wait] [--accept-shrink --yes]` | Downloads data now. |
| `czujka doctor` | Runs the self-check. |
| `czujka status` | Daemon, projects, sources and autostart. |
| `czujka start`, `czujka stop`, `czujka daemon [--port N]` | Controls the background service. |
| `czujka service install\|uninstall\|status` | Autostart and tray icon. |
| `czujka hook claude-code` | Feeds pending work orders into a Claude Code session and checks edited manifests and configs after each edit. |
| `czujka db snapshots`, `czujka db rollback [--yes]` | Lists the snapshots taken before data updates and undoes the last update. |
| `czujka mcp` | The stdio bridge for MCP clients. |
| `czujka settings get [key]`, `czujka settings set <key> <value>` | Reads and changes settings. |
| `czujka token rotate` | Replaces the access token and ends all sessions. |
| `czujka tray`, `czujka version`, `czujka help` | Tray icon, version, help. |

Common options: `--json`, `--no-color`, `--help`. Language: `CZUJKA_LANG=en` or `pl`, otherwise the system language. Exit codes: 0 fine, 1 blocking findings or an error, 2 usage error, 3 daemon unavailable.

## Main settings

Change them in the panel (Settings), with `czujka settings set` or through `PATCH /api/v1/settings`.

| Setting | Default | Meaning |
|---|---|---|
| `feeds.autoUpdate` | on | Off means offline mode on the last data. |
| `scan.autoRescan` | on | Rescan projects after the data changes. |
| `scan.watchMinutes` | 5 | How often to look for lockfile changes (0 turns it off). |
| `mcp.requireToken` | on | MCP over HTTP requires the token. Turn it off only on a single-user computer, and only with the token: `czujka settings set mcp.requireToken false`. |
| `mcp.maxDetailChars` | 1200 | How much of an advisory description the agent receives. |
| `selfcheck.everyHours` | 24 | Self-check interval, 1 to 168 hours. |
| `notify.os`, `notify.minPriority` | on, P2 | System notifications. |
| `cache.dir`, `cache.maxMb`, `cache.maxAgeDays` | default folder, 2048 MB, 30 days | Download cache location and limits. |

Data lives in `%LOCALAPPDATA%\HEXART\Czujka` on Windows, `~/.local/share/czujka` on Linux and `~/Library/Application Support/Czujka` on macOS. `CZUJKA_HOME` changes it.

## Project status and limitations

- Version 0.0.1a, alpha. Tested on Windows 11 x64. Linux and macOS builds exist but have not been tested on live systems.
- Five internal security reviews, all done with AI models. No independent audit yet.
- Czujka knows publicly known vulnerabilities only. It cannot see zero-days.
- Data sources do not sign their dumps. Authenticity rests on TLS and cross-checks.
- Matching installed programs to KEV by vendor name is a heuristic and is always marked "needs review".
- Parsers cover popular formats, not all of them. A format Czujka has never heard of is invisible to it.
- Ecosystems without a public database (CocoaPods, JSR, Conan, vcpkg) keep the gate closed until a person decides.
- It protects against flaws in dependencies, not against malicious code already running under your account.

The full list of open work is in [TASKS.md](TASKS.md).

## Documentation

- [docs/MCP.md](docs/MCP.md): MCP server, tools, examples and typical flows.
- [docs/KLIENCI.md](docs/KLIENCI.md): agent setup and manual configuration.
- [docs/API.md](docs/API.md): REST API for the panel and the CLI.
- [docs/ARCHITEKTURA.md](docs/ARCHITEKTURA.md): architecture.
- [docs/BEZPIECZENSTWO.md](docs/BEZPIECZENSTWO.md): threat model.
- [docs/ZRODLA-I-LICENCJE.md](docs/ZRODLA-I-LICENCJE.md): data sources and licences.

Documents in `docs/` are in Polish. This README is the English reference.

## Development

```sh
bun install
bun src/cli/main.ts daemon          # daemon in the foreground on http://127.0.0.1:47650
bun src/ui/dev/mock-server.ts       # panel with sample data on http://127.0.0.1:47651/login?code=dev
bun run check                       # typecheck, tests, i18n lint
```

## Reporting a vulnerability

See [SECURITY.md](SECURITY.md). Email `biuro@hexart.pl` with the subject "Czujka: zgłoszenie luki".

## Licence

[MIT](LICENSE). Use it, change it and redistribute it, also commercially. The only condition is to keep the attribution: HEXART Sp. z o.o., Paweł Łaźniak. Component licences: [THIRD-PARTY-NOTICES.md](THIRD-PARTY-NOTICES.md).

Czujka was built pro bono, without a commission and without payment.

---

<p align="center"><sub>Built by <a href="https://hexart.pl">HEXART</a> in Gdynia, Poland.</sub></p>

<sub>HEXART Sp. z o.o., Aleja Zwycięstwa 96/98, 81-451 Gdynia. Sąd Rejonowy Gdańsk-Północ w Gdańsku, VIII Wydział Gospodarczy KRS, KRS 0000863158, NIP 5882462201, REGON 387221630, kapitał zakładowy 5 000 zł.</sub>

<sub>Text written with AI assistance.</sub>
